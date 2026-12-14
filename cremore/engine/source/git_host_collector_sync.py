"""
자체 운영·호스팅 Git 서버(Gitea·Forgejo·Bitbucket) 저장소 하나의 수집기 — 서비스마다 다른 것은 API 어댑터 하나에만 둔다

어댑터(서비스 패키지의 api_engine)가 주는 것: info(정보)·head(ref → 커밋)·tree(그 커밋의 파일 목록)·archive(압축 파일 받을 곳)·
raw(파일 하나)·git_url·git_auth(이력 pack 받기)·compare(두 커밋 사이 바뀐 파일)·last_change(작성자).

1. GitHostCollector — 지금 내용: 정보 → ref를 커밋 하나로 고정 → 트리 끝까지 → (범위 전체를 읽으면) 그 커밋의 압축 파일 →
   압축 파일에서 맞지 않은 것만 파일 하나씩. 트리를 끝까지 나열했으면 나열이 지운 파일을 확인한다(GitLab 수집기와 같은 뜻의
   listed_paths·confirmed_missing_keys·authoritative_listing)
2. GitHostHistoryCollector — 예전 커밋: ls-refs로 모든 브랜치·태그 head(주석 달린 태그는 가리키는 객체 — 기본 브랜치, 나머지
   브랜치, 태그를 이름 차례로, 진행 상태 크기 상한 HISTORY_REFS_BYTES까지) → 지난 진행과 같으면 읽을 것이 없다 → 다르면 그 head를 모두
   청한 git pack을 받아 Rust로 걷는다(collector/git_pack_engine, GitHub 이력 전체 검사와 같은 받기·걷기 — 여러 ref가 함께 가진 커밋은
   한 번만 걷는다). 시간 예산 절반에 닿으면 걸은 줄 수와 pack 폴더를 남겨 다음 실행이 잇는다
3. changes_since — 변경 피드: 지난 head와 지금 head 사이 바뀐 파일. 지난 head가 지금 head의 조상이 아니면 다시 쓴 이력

크기 상한을 넘는 파일(지금 내용의 트리 크기·받다가 넘은 응답, 이력 pack이 거른 blob)은 통째로 받지 않고 흘려 받기 길(ranges —
어댑터 raw_stream)을 달아 스캔이 글이면 조각 검사로 끝까지 보고, 글이 아니거나 1 GiB를 넘으면 크기 초과(skipped_oversize)로 센다.

한계: 따라잡은 뒤 head가 움직이면 pack을 다시 받아 처음부터 걷는다(이미 검사한 내용은 캐시가 답한다 — 받기·걷기 비용만 든다).
LFS 파일은 포인터만 읽는다. 하위 모듈은 읽지 못한 것으로 센다. 판(blob SHA)을 모르는 나열(Bitbucket)의 큰 파일은 캐시가 없어
전체 검사마다 다시 흘려 받는다.
"""

from __future__ import annotations

import hashlib
import ipaddress
import logging
import re
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass
from urllib.parse import urlsplit

from cremore.config import GITHUB_HISTORY_CLONE_DIR, HISTORY_READ_ATTEMPTS
from cremore.engine.collector import git_pack_engine as git_pack
from cremore.engine.collector.clone_disk_engine import (
    DISK_LOW,
    TOO_LARGE,
    CloneDisk,
    CloneUnavailableError,
    need_bytes,
)
from cremore.engine.collector.collector_base_engine import (
    TAG_REF,
    CollectedObject,
    CollectorError,
    RequestBudget,
    check_request_guard,
    history_refs,
    path_under,
)
from cremore.engine.collector.range_stream_sync import StreamRanges
from cremore.engine.detection.detection_engine import STREAM_LIMIT_BYTES
from cremore.engine.detection.detection_model import ResourceRef
from cremore.utils import network_addresses
from cremore.utils.http_client import HTTPResponseTooLargeError
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

HISTORY_VERSION = "history"
TREE_UNAVAILABLE = "GIT_HOST_TREE_UNAVAILABLE"
CHANGES_UNAVAILABLE = "GIT_HOST_CHANGES_UNAVAILABLE"
# 저장소 정보가 404: 지웠거나 옮겼거나 토큰이 더는 볼 수 없다(서버가 셋을 같은 404로 답한다). 실행 실패가 아니라 읽지 않은
# 까닭이고, 사라졌다고 확실하지 않아 나열을 완전하다고 하지 않는다 — 그 위치의 노출은 거두지 않고 운영자가 대상을 다시 고른다
REPOSITORY_NOT_FOUND = "GIT_HOST_REPOSITORY_NOT_FOUND"
# 자체 운영 서버의 기본 요청 간격(초 — 작업자의 프로세스가 함께 쓰는 간격은 0보다 커야 한다, 초당 약 33개)
REQUEST_INTERVAL = 0.03
COMPARE_COMMITS_MAX = 250  # 변경 피드가 비교로 받는 커밋 상한(넘으면 루트 전체)
# 어댑터의 비교가 돌려주는 표시: 서버에 두 커밋 비교 API가 없다(지난 커밋은 있다 — 다시 쓴 이력이 아니다)
COMPARE_UNSUPPORTED = "GIT_HOST_COMPARE_UNSUPPORTED"
_SHA = re.compile(r"[0-9a-f]{40}")
_GUARD_ROWS = 1024
_GITLINK = 0o160000
# 같은 head에서는 다시 받아도 같은 실패: head가 움직일 때까지 받지 않는다 / 세어서 HISTORY_READ_ATTEMPTS번이면 같은 대접
_BLOCKING = frozenset({TOO_LARGE, DISK_LOW, git_pack.PACK_LIMIT, git_pack.ENGINE_MISSING})
_COUNTED = frozenset({git_pack.FETCH_FAILED, git_pack.PACK_INVALID})
NO_VOLUME = "GIT_HISTORY_NO_VOLUME"
ADDRESS_REFUSED = "GIT_HOST_ADDRESS_REFUSED"
# 받기 실패의 자세한 표시 → 서비스 이름 없는 이력 코드
_DETAIL_CODES = {"PROTOCOL_VERSION": "GIT_HISTORY_PROTOCOL_V2_MISSING", "PROTOCOL": "GIT_HISTORY_PROTOCOL_V2_MISSING",
                 "OBJECT_FORMAT": "GIT_HISTORY_OBJECT_FORMAT", "HTTP 401": "GIT_HISTORY_DENIED",
                 "HTTP 403": "GIT_HISTORY_DENIED", "HTTP 404": "GIT_HISTORY_DENIED"}
# 서버의 능력 알림으로 확정되는 것(프로토콜 v2 없음·SHA-256 저장소): 바로 막는다. 401·403·404·모양 오류는 일시적일 수 있어 센다
_DEFINITIVE = frozenset({"PROTOCOL_VERSION", "OBJECT_FORMAT"})
# 막힘을 head와 상관없이 한 번 다시 시도하는 간격(서버를 v2로 올렸거나 권한·볼륨을 고친 경우 — 휴면 저장소도 이력을 다시 읽는다)
BLOCK_RETRY_SECONDS = 7 * 24 * 3600
_NUMERIC_HOST = re.compile(r"(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+))*")


def _key(name: str) -> str:
    # 브랜치·태그 이름은 진행 상태의 키가 되므로 그대로 쓰지 않는다(금지 키 — data·token 같은 이름의 브랜치, 길이)
    return hashlib.sha256(name.encode()).hexdigest()[:16]


def history_code(code: str, detail: str = "") -> str:
    """이력 받기 실패 코드의 서비스 이름 없는 꼴(공유 받기 코드는 GitHub 이름으로 시작한다): GIT_HISTORY_<뜻>. 받기 실패는 자세한
    표시가 있으면 그 뜻으로(프로토콜 v2 없음·git 받기 거절)"""
    if code == git_pack.FETCH_FAILED and detail in _DETAIL_CODES:
        return _DETAIL_CODES[detail]
    return "GIT_HISTORY_" + code.removeprefix("GITHUB_HISTORY_CLONE_") if code.startswith("GITHUB_HISTORY_CLONE_") else code


def check_address(base: str) -> None:
    """
    요청 때의 주소 검사: 서버 이름이 닿으면 안 되는 주소(loopback·link-local·메타데이터·플랫폼 주소 — 사설 주소는 받는다)로 풀리면
    CollectorError GIT_HOST_ADDRESS_REFUSED(송신 프록시를 거치는 주소는 프록시가 푼다 — network_addresses.url_allowed)
    """
    verdict = network_addresses.url_verdict(base)
    if verdict == network_addresses.UNRESOLVED:  # 이름이 풀리지 않는다: 보내지 않고 닿지 않음으로(닫힌 쪽)
        raise CollectorError("GIT_HOST_UNREACHABLE", "name")
    if verdict != network_addresses.OK:
        raise CollectorError(ADDRESS_REFUSED, "address")


def server_url(value, *, plain=False) -> str:
    """
    서버 주소를 정규화한다(끝 / 없음, 기본 포트 지움, scheme 없이 적으면 https — plain이면 http, 하위 경로 받음)

    Raises:
        ValueError: GIT_HOST_URL_INVALID(꼴·링크 로컬·사용자 정보·질의)·GIT_HOST_PLAIN_HTTP_UNCONFIRMED(http인데 확인 없음)

    Examples:
        "git.corp:8443/gitea/" -> "https://git.corp:8443/gitea"
        "http://10.0.0.5:3000" (plain=True) -> "http://10.0.0.5:3000"
    """
    text = str(value or "").strip()
    if "://" not in text:
        text = ("http://" if plain else "https://") + text
    try:
        parts = urlsplit(text)
        port = parts.port
        host = (parts.hostname or "").lower()
    except ValueError:
        raise ValueError("GIT_HOST_URL_INVALID") from None
    if (parts.scheme not in ("https", "http") or not host or parts.username or parts.password or parts.query
            or parts.fragment or len(text) > 512 or any(ord(ch) <= 32 for ch in text)):
        raise ValueError("GIT_HOST_URL_INVALID")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None  # 호스트 이름
    # IP로 적었으면 그 주소가 닿아도 되는 곳인지(loopback·link-local·메타데이터·플랫폼 주소는 거절, 사설 주소는 받는다). 10진·8진·
    # 16진으로 적은 IP(2130706433·0177.0.0.1)는 운영 체제마다 달리 풀려 받지 않는다. 이름은 요청 때 푼 주소로 본다(check_address)
    if (address is not None and network_addresses.classify(address) is None) or (
            address is None and _NUMERIC_HOST.fullmatch(host)):
        raise ValueError("GIT_HOST_URL_INVALID")
    if parts.scheme == "http" and not plain:
        raise ValueError("GIT_HOST_PLAIN_HTTP_UNCONFIRMED")
    default = 443 if parts.scheme == "https" else 80
    netloc = (f"[{host}]" if ":" in host else host) + (f":{port}" if port and port != default else "")
    return f"{parts.scheme}://{netloc}{parts.path.rstrip('/')}"


@dataclass(frozen=True)
class RepoInfo:
    """저장소 하나의 정보(어댑터가 서비스 응답에서 만든다)"""

    default_branch: str
    exposure: str  # public | internal
    size_kib: int | None = None
    empty: bool = False


def _info_or_gone(collector, api, repository: str):
    """
    저장소 정보. 404(REPOSITORY_NOT_FOUND)면 수집기에 읽지 않은 까닭·건너뜀 1을 남기고 None

    Raises:
        CollectorError: TREE_UNAVAILABLE — 404가 아닌 이유로 정보를 읽지 못함
    """
    try:
        info = api.info(repository)
    except CollectorError as exc:
        if exc.code != REPOSITORY_NOT_FOUND:
            raise
        collector.unread_reasons, collector.skipped_objects = {REPOSITORY_NOT_FOUND: 1}, 1
        logger.info("git host repository not found; skipped")
        return None
    if info is None:
        raise CollectorError(TREE_UNAVAILABLE, "repository")
    return info


def git_sha(data: bytes) -> str:
    """내용의 git blob SHA-1"""
    return hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()


class GitHostCollector:
    """저장소 하나의 파일을 커밋 하나에 고정해 읽는 수집기(지금 내용)"""

    counts_read_failures = True

    def __init__(self, api, *, source_type: str, repository: str, instance: str, ref: str = "HEAD", paths=None,
                 excluded_paths=None, exact_paths=None, max_object_bytes: int, request_budget: RequestBudget | None = None,
                 lazy: bool = False, use_archive: bool = False, read_concurrency: int = 1) -> None:
        """
        Args:
            api: 서비스 어댑터
            source_type: 노출의 소스 종류(gitea·bitbucket)
            repository: 저장소 전체 이름(소유자/저장소)
            instance: 서버 주소(노출 위치를 서버마다 나눈다)
            ref: 승인한 브랜치(HEAD면 기본 브랜치) 또는 커밋 SHA
            use_archive: 범위 전체를 읽을 때 압축 파일로 먼저 읽을지
            그 밖: 경로 범위·크기 상한·요청 예산·지연 읽기·동시 읽기 수
        """
        if max_object_bytes <= 0:
            raise ValueError("max_object_bytes must be positive")
        self.api, self.source_type, self.repository, self.instance = api, source_type, repository, instance
        self.ref = str(ref or "HEAD").removeprefix("refs/heads/")
        self.paths, self.excluded_paths = list(paths or []), list(excluded_paths or [])
        self.exact_paths = set(exact_paths) if exact_paths is not None else None
        self.max_object_bytes, self.lazy, self.use_archive = max_object_bytes, lazy, use_archive
        self.read_concurrency = read_concurrency
        self.request_budget = request_budget or RequestBudget()
        self.failed_objects = 0
        self.commit_sha = ""
        self.authoritative_listing = self.listing_complete = False
        self.listed_paths: set[str] = set()
        self.confirmed_missing_keys: set[str] = set()
        self.unread_reasons: dict[str, int] = {}
        self.skipped_objects = 0
        #: 크기 상한을 넘어 조각 검사로도 보지 않은 파일 수(글이 아니거나 1 GiB를 넘음 — 읽기 실패가 아니다)
        self.skipped_oversize = 0
        self._lock = threading.Lock()

    def _failed(self, count: int = 1) -> None:
        with self._lock:
            self.failed_objects += count
        if count:
            logger.warning("git host collection could not read %d object(s)", count)

    def _oversize(self) -> None:
        """크기 초과 하나를 센다(읽기 실패가 아니다)"""
        with self._lock:
            self.skipped_oversize += 1

    def _ranges(self, obj: CollectedObject, commit: str, path: str, size: int | None = None) -> None:
        """크기 상한을 넘은 파일: 통째로 받지 않고 같은 파일을 흘려 받는 길을 객체에 단다(스캔이 글이면 조각 검사로 끝까지)"""
        obj.ranges = StreamRanges(lambda: self.api.raw_stream(self.repository, commit, path), self._oversize, self._failed,
                                  size)

    def _selected(self, path: str) -> bool:
        if self.excluded_paths and path_under(path, self.excluded_paths):
            return False
        if self.paths and not path_under(path, self.paths):
            return False
        return self.exact_paths is None or path in self.exact_paths

    def collect(self) -> Iterator[CollectedObject]:
        """
        승인 범위 안의 파일을 검사할 객체로 내보냄

        Returns:
            Iterator[CollectedObject]: 경로마다 하나 (lazy면 내용 대신 loader)
        """
        info = _info_or_gone(self, self.api, self.repository)
        if info is None:
            return
        if info.empty:  # 커밋이 없는 저장소: 읽을 것이 없고 목록은 비어 완전하다
            self.listing_complete = True
            self.authoritative_listing = not self.paths and not self.excluded_paths and self.exact_paths is None
            self.confirmed_missing_keys = {p for p in self.exact_paths or () if self._selected(p)}
            return
        ref = info.default_branch if self.ref in ("", "HEAD") else self.ref
        sha = ref if _SHA.fullmatch(ref) else self.api.head(self.repository, ref)
        if not sha:
            raise CollectorError(TREE_UNAVAILABLE, "commit")
        self.commit_sha = sha
        entries, complete = self.api.tree(self.repository, sha)
        found, blobs = set(), []
        for entry in entries:
            path, kind = entry.get("path"), entry.get("type")
            if not isinstance(path, str) or not path or not self._selected(path) or kind not in ("blob", "commit"):
                continue
            found.add(path)
            if kind == "commit":  # 하위 모듈 — 읽지 않는다
                self._failed()
                continue
            blobs.append((path, entry.get("sha"), entry.get("size")))
        if not complete:
            self._failed()
        self.listing_complete = complete
        self.authoritative_listing = complete and not self.paths and not self.excluded_paths and self.exact_paths is None
        # 나열은 내보내기 전에 정한다: 도중에 멈춘 실행(예산·시간)도 읽지 않은 경로를 지워진 것으로 보지 않는다
        self.listed_paths = found
        if self.exact_paths is not None:
            missing = {p for p in self.exact_paths - found if self._selected(p)}
            if complete:  # 지워진 것이 확인된 경로는 읽기 실패가 아니다
                self.confirmed_missing_keys = missing
            else:
                self._failed(len(missing))
        # 판(blob SHA)을 모르는 나열(Bitbucket)은 캐시가 파일을 건너뛰지 못한다: 루트 전체를 읽는 모든 모드에서 압축 파일 먼저
        if self.authoritative_listing and (self.use_archive or not all(blob for _path, blob, _size in blobs)):
            blobs = yield from self._archive(blobs, info.exposure)
        for path, blob, size in blobs:
            if isinstance(size, int) and size > STREAM_LIMIT_BYTES:
                self._oversize()  # 1 GiB를 넘는 파일(받지 않는다 — 읽기 실패가 아니다)
                continue
            big = self._object(path, blob, info.exposure, None)
            if isinstance(size, int) and size > self.max_object_bytes:
                self._ranges(big, self.commit_sha, path, size)  # 통째로 받지 않고 흘려 받아 조각 검사
                yield big
                continue
            if self.lazy and blob:  # 판(blob SHA)을 모르는 나열(Bitbucket)은 읽은 내용으로 판을 만든다
                big.loader = lambda path=path, big=big: self._raw(path, big)
                yield big
                continue
            data = self._raw(path, big)
            if data is not None:
                yield self._object(path, blob or git_sha(data), info.exposure, data)
            elif big.ranges is not None:
                yield big

    def _raw(self, path: str, obj: CollectedObject | None = None) -> bytes | None:
        """파일 하나(크기 상한 — 넘거나 읽지 못하면 None, 읽지 못한 것으로 센다). obj를 주면 상한을 넘는 응답(나열이 크기를 주지
        않은 파일)은 실패가 아니라 그 객체에 흘려 받기 길을 단다"""
        try:
            data = self.api.raw(self.repository, self.commit_sha, path, self.max_object_bytes)
        except HTTPResponseTooLargeError:
            if obj is not None:
                self._ranges(obj, self.commit_sha, path)
                return None
            data = None
        if data is None or len(data) > self.max_object_bytes:
            self._failed()
            return None
        return data

    def _archive(self, blobs, exposure):
        """그 커밋의 압축 파일에서 트리와 맞는 파일을 내보내고 남은 것을 돌려줌(압축 파일을 못 받으면 모두)"""
        from cremore.engine.source.archive_stream_engine import (
            ArchiveUnavailableError,
            archive_blobs,
            origin_of,
        )

        entries = {path: {"sha": sha, **({"size": size} if isinstance(size, int) else {})} for path, sha, size in blobs}
        url, headers = self.api.archive(self.repository, self.commit_sha)
        done = set()
        try:
            for path, data in archive_blobs(self.api.client, url, headers, entries, self.max_object_bytes,
                                            self.api.request, origins={origin_of(url)},
                                            sized=all("size" in entry for entry in entries.values())):
                done.add(path)
                yield self._object(path, entries[path]["sha"] or git_sha(data), exposure, data)
        except ArchiveUnavailableError as exc:
            logger.debug("GitHostCollector._archive: %s — reading files", exc, extra=STACK_ONLY)
        return [item for item in blobs if item[0] not in done]

    def _object(self, path, sha, exposure, data, *, loader=None) -> CollectedObject:
        return CollectedObject(
            ResourceRef(source_type=self.source_type, resource=self.repository, location=path,
                        size=len(data) if data is not None else 0, revision=sha or None,
                        metadata={"exposure": exposure, "commit_sha": self.commit_sha,
                                  **({"blob_sha": sha} if sha else {}), "source_instance": self.instance}),
            data, loader=loader)


class GitHostHistoryCollector:
    """
    저장소 하나의 예전 커밋 수집기: 브랜치 head의 git pack을 받아 걸으며 커밋이 넣거나 바꾼 파일을 낸다

    진행(루트 상태의 history.progress): {"done": {ref: head}, "clone": {heads, default, cursor, pack, failures} | None,
    "blocked": {"code", "heads"} | None}. done과 지금 head가 같으면 읽을 것이 없다. 받을 수 없는 이유가 head가 같으면 다시 받아도
    같은 것이면(크기·한도·엔진 없음·전용 볼륨 없음·프로토콜 v2 없음·세어서 넘은 받기 실패) blocked로 남겨 head가 움직일 때까지
    받지 않는다.
    """

    counts_read_failures = True
    read_concurrency = 1

    def __init__(self, api, *, source_type: str, repository: str, instance: str, ref: str = "HEAD", paths=None,
                 excluded_paths=None, max_object_bytes: int, request_budget: RequestBudget | None = None,
                 history_state: dict | None = None, seconds: int | None = None, disk: CloneDisk | None = None) -> None:
        """
        Args:
            history_state: 지난 실행이 돌려준 진행(처음이면 None)
            seconds: 실행의 시간 예산(절반을 넘기면 걷기를 멈추고 자리를 남긴다)
            disk: pack 자리(없으면 작업자 볼륨)
            그 밖: GitHostCollector와 같다
        """
        self.api, self.source_type, self.repository, self.instance = api, source_type, repository, instance
        self.ref = str(ref or "HEAD").removeprefix("refs/heads/")
        self.paths, self.excluded_paths = list(paths or []), list(excluded_paths or [])
        self.max_object_bytes, self.seconds = max_object_bytes, seconds
        self.request_budget = request_budget or RequestBudget()
        state = history_state or {}
        self.done = dict(state.get("done") or {})
        self.clone = dict(state["clone"]) if isinstance(state.get("clone"), dict) else None
        self.blocked = dict(state["blocked"]) if isinstance(state.get("blocked"), dict) else None
        self.disk = disk or CloneDisk(GITHUB_HISTORY_CLONE_DIR)
        self.failed_objects = 0
        self.history_clone_code: str | None = None
        self.skipped_objects = 0
        self.skipped_oversize = 0  # 크기 상한을 넘어 조각 검사로도 보지 않은 파일 수(읽기 실패가 아니다)
        self.unread_reasons: dict[str, int] = {}
        self.history_deferred = False
        self.history_scope: dict | None = None
        self._caught_up = False
        self._pack = self._workspace = None
        self._keep = False
        self._lock = threading.Lock()

    @property
    def history_caught_up(self) -> bool:
        """걸을 커밋이 남지 않았는지"""
        return self._caught_up

    def history_progress(self) -> dict:
        """다음 실행이 이어 갈 진행"""
        return {"done": self.done, "clone": self.clone, "blocked": self.blocked}

    def _failed(self, count: int = 1) -> None:
        with self._lock:
            self.failed_objects += count

    def _oversize(self) -> None:
        with self._lock:
            self.skipped_oversize += 1

    def _selected(self, path: str) -> bool:
        if self.excluded_paths and path_under(path, self.excluded_paths):
            return False
        return not self.paths or path_under(path, self.paths)

    def _heads(self, default: str, refs: dict[str, str]) -> dict[str, str]:
        """걸을 ref head({ref 키: SHA} 기본 브랜치·나머지 브랜치·태그 차례). 승인한 브랜치가 기본 브랜치가 아니면 그 브랜치만(커밋이면 그
        커밋만)"""
        names = {ref.removeprefix("refs/heads/"): sha for ref, sha in refs.items() if ref.startswith("refs/heads/")}
        tags = {ref.removeprefix(TAG_REF): sha for ref, sha in refs.items() if ref.startswith(TAG_REF)}
        if self.ref not in ("", "HEAD", default):
            self.history_scope = {"branches": 1, "tags": 0, "refs_over_limit": False,
                                  "selected": "commit" if _SHA.fullmatch(self.ref) else "branch"}
            if _SHA.fullmatch(self.ref):
                return {_key(self.ref): self.ref}
            if self.ref not in names:
                raise CollectorError(TREE_UNAVAILABLE, "branch")
            return {_key(self.ref): names[self.ref]}
        heads, self.history_scope = history_refs(names, tags, default, _key)
        if self.history_scope["refs_over_limit"]:
            self._failed()  # 상한 밖 ref의 이력은 읽지 않았다
        return heads

    def collect(self) -> Iterator[CollectedObject]:
        """
        진행에서 이어 pack을 걸으며 커밋이 넣거나 바꾼 파일을 검사할 객체로 내보냄(내용은 pack에서 지연 읽기)

        Returns:
            Iterator[CollectedObject]: (경로, blob)마다 하나
        """
        started = time.monotonic()
        info = _info_or_gone(self, self.api, self.repository)
        if info is None:
            self._caught_up = True  # 이력 주기마다 다시 묻는다(되살아나거나 권한이 돌아오면 그때 읽는다)
            return
        if info.empty:
            self.done, self.clone, self._caught_up = {}, None, True
            return
        url, auth = self.api.git_url(self.repository), self.api.git_auth()
        if self.blocked and time.time() - float(self.blocked.get("at") or 0) >= BLOCK_RETRY_SECONDS:
            self.blocked = None  # 막은 지 오래다: head와 상관없이 한 번 다시 시도한다(실패하면 다시 막고 시각을 새로)
        if self.blocked and "api_head" not in self.blocked and "heads" not in self.blocked:
            self._skipped(self.blocked.get("code"))  # 시각만으로 막았다(head를 읽지 못함): 7일이 지날 때까지 묻지 않는다
            return
        if self.blocked and "api_head" in self.blocked:
            # 지난번 브랜치 목록(ls-refs)부터 받지 못했다: 기본 브랜치 head가 그대로면 다시 묻지 않는다
            api_head = self.api.head(self.repository, info.default_branch)
            if api_head and api_head == self.blocked["api_head"]:
                self._skipped(self.blocked.get("code"))
                return
        try:
            refs = git_pack.ls_refs(self.api.client, url, auth, before_attempt=self.request_budget.consume, tags=True)
        except CloneUnavailableError as exc:
            check_request_guard()
            # 지난 실행들이 센 실패를 더해 막을지 본다(세는 실패도 HISTORY_READ_ATTEMPTS번이면 막혀 다시 시도를 멈춘다)
            permanent = self._permanent(exc, self._failures(exc))
            api_head = self.api.head(self.repository, info.default_branch) if permanent else None
            self._unavailable(exc, {_key(info.default_branch): api_head} if api_head else {}, api_head=api_head)
            return
        current = self._heads(info.default_branch, refs)
        if not current:  # 브랜치가 없다
            self.done, self.clone, self._caught_up = {}, None, True
            return
        if self.clone is None and self.done == current:
            self._caught_up = True  # 지난 실행 뒤 움직인 브랜치가 없다
            return
        if self.blocked and self.blocked.get("heads") == current:
            self._skipped(self.blocked.get("code"))
            return
        if not self.disk.volume():
            # 전용 볼륨이 없다: 컨테이너 디스크에 받으면 노드·Docker 디스크가 차서 다른 서비스까지 멈출 수 있다
            self._unavailable(CloneUnavailableError(NO_VOLUME), current)
            return
        try:
            heads, first, downloaded = self._open(info, current, url, auth)
        except CloneUnavailableError as exc:
            check_request_guard()  # 취소·예산이 받기를 멈췄으면 받기 실패로 세지 않고 실행을 끝낸다
            self._unavailable(exc, current)
            return
        if downloaded and self._out_of_time(started):
            return  # 받기·인덱스 쓰기가 시간 예산 절반을 썼다: 받은 pack은 남기고 다음 실행이 걷는다
        skip, walked = int(self.clone.get("cursor") or 0), 0
        try:
            walkable = git_pack.commit_heads(self._pack, heads)  # 커밋이 아닌 것을 가리키는 태그는 걷지 않는다
            first = first and list(walkable)[:1] == list(heads)[:1]
            for commit, path, blob, _size, mode in self._pack.walk(list(walkable.values()), first):
                walked += 1
                if walked % _GUARD_ROWS == 0:
                    check_request_guard()
                if walked <= skip:
                    continue  # 지난 실행이 이미 낸 줄
                if self._selected(path):
                    if mode == _GITLINK:
                        self._failed()  # 하위 모듈 커밋 — 읽지 않는다
                    else:
                        yield self._object(info.exposure, commit, path, blob)
                if self._out_of_time(started):  # 이어 걷는 실행도 줄 하나는 낸다
                    self.clone["cursor"] = walked
                    return
        except (ValueError, OSError) as exc:  # Rust 걷기의 고정 코드: 이 pack은 버린다
            self._keep = False
            self._unavailable(CloneUnavailableError(
                git_pack.PACK_LIMIT if str(exc) == "GIT_PACK_LIMIT" else git_pack.PACK_INVALID), current)
            return
        self.done, self.clone, self.blocked, self._keep = dict(heads), None, None, False
        self._caught_up = heads == current

    def _open(self, info: RepoInfo, current: dict, url: str, auth) -> tuple[dict, bool, bool]:
        """걸을 pack을 연다: 남긴 것을 다시 열거나(기록한 head) 지금 head로 받는다 — (걸을 head, 맨 앞이 기본 브랜치인가, 받았는가)"""
        git_pack_class = git_pack.git_pack_class()
        if git_pack_class is None:
            raise CloneUnavailableError(git_pack.ENGINE_MISSING)
        self.disk.prepare()  # 이력 주기마다 정리(보관 시간이 지난 것·받다 만 것)
        clone = self.clone or {}
        workspace = self.disk.reopen(clone.get("pack")) if clone.get("heads") else None
        downloaded = workspace is None
        if downloaded:
            heads, first = current, next(iter(current)) == _key(info.default_branch)
            workspace = git_pack.download(self.api.client, url, auth, heads.values(), self.disk, need_bytes(info.size_kib),
                                          index_pack=git_pack.index_pack_function(), filter_bytes=self.max_object_bytes,
                                          before_attempt=self.request_budget.consume)
            self.clone = {"heads": heads, "default": first, "cursor": 0, "pack": workspace.id,
                          "failures": int(clone.get("failures") or 0)}
        else:
            heads, first = dict(clone["heads"]), bool(clone.get("default"))
        self._workspace, self._keep = workspace, True
        try:
            self._pack = git_pack_class(str(workspace.pack), str(workspace.index))
        except (ValueError, OSError):
            self._keep = False
            raise CloneUnavailableError(git_pack.PACK_INVALID) from None
        return heads, first, downloaded

    @staticmethod
    def _permanent(exc: CloneUnavailableError, failures: int = 0) -> bool:
        """같은 head에서 다시 받아도 같은 실패인지: 크기·한도·엔진·볼륨, 능력 알림으로 확정된 것(프로토콜 v2 없음·SHA-256), 세어서
        HISTORY_READ_ATTEMPTS번을 넘은 받기 실패(git 401·403·404·모양 오류·5xx도 여기 — 한 번으로는 막지 않는다)"""
        return (exc.code in _BLOCKING or exc.code == NO_VOLUME or exc.detail in _DEFINITIVE
                or (exc.code in _COUNTED and failures >= HISTORY_READ_ATTEMPTS))

    def _failures(self, exc: CloneUnavailableError) -> int:
        """지난 실행들이 센 받기 실패에 이번 것을 더한 수(능력 알림으로 확정된 실패는 세지 않고 바로 막는다)"""
        counted = exc.code in _COUNTED and exc.detail not in _DEFINITIVE
        return int((self.clone or {}).get("failures") or 0) + counted

    def _skipped(self, code: str | None) -> None:
        """이력을 이번에 읽지 못함: 읽지 못한 것으로 세고(검사 기록이 '일부'로 남는다) 그 까닭을 '읽지 않음'에 보인다"""
        self.history_clone_code = code
        self._caught_up = True  # 같은 head에서는 다시 서두르지 않는다(이력 주기마다 head만 본다)
        self._failed()
        if code:
            self.unread_reasons = {code: 1}

    def _unavailable(self, exc: CloneUnavailableError, current: dict, *, api_head: str | None = None) -> None:
        """pack을 쓰지 못함: 같은 head에서 다시 받아도 같은 실패면 blocked, 세는 실패는 세고 다음 실행에. API는 읽히는데 git만
        거절(401·403·404 — git HTTP를 끈 서버, git 범위가 없는 토큰)이면 연결 오류가 아니라 이력만 건너뛴다"""
        code = history_code(exc.code, exc.detail)
        failures = self._failures(exc)
        if self._permanent(exc, failures):
            # 막은 시각: BLOCK_RETRY_SECONDS가 지나면 head와 상관없이 한 번 다시 시도한다. 기준 head를 읽지 못했으면 시각만으로
            blocked = ({"code": code, "api_head": api_head} if api_head else
                       {"code": code, "heads": current} if current else {"code": code})
            blocked["at"] = int(time.time())
            self.blocked, self.clone = blocked, None
            self._skipped(code)
        else:
            self.history_clone_code = code
            self._failed()
            self.unread_reasons = {code: 1}
            if exc.code in _COUNTED:
                self.clone = {"failures": failures}  # 남긴 pack도 버리고 다음 실행이 다시 받는다
        logger.info("history pack not used in this run: %s", code)

    def _out_of_time(self, started: float) -> bool:
        """시간 예산의 절반을 썼는지(나머지 절반은 낸 객체의 검사·저장 몫)"""
        return bool(self.seconds) and time.monotonic() - started >= self.seconds / 2

    def _object(self, exposure: str, commit: str, path: str, blob: str) -> CollectedObject:
        ref = ResourceRef(source_type=self.source_type, resource=self.repository, location=path, revision=blob,
                          version_id=HISTORY_VERSION,
                          metadata={"exposure": exposure, "commit_sha": commit, "blob_sha": blob, "history": "commit",
                                    "history_ref": blob, "source_instance": self.instance})
        obj = CollectedObject(ref, None)
        obj.loader = lambda: self._blob(ref, obj)
        return obj

    def _blob(self, ref: ResourceRef, obj: CollectedObject | None = None) -> bytes | None:
        pack = self._pack
        try:
            data = pack.read_blob(ref.revision, self.max_object_bytes) if pack is not None else None
        except (ValueError, OSError):  # 망가진 객체
            self._failed()
            return None
        if data is None and pack is not None and obj is not None:
            # pack에 없음(받기가 크기 상한을 넘는 blob을 거른다 — blob:limit): 그 커밋의 파일을 흘려 받아 조각 검사
            commit, path = ref.metadata["commit_sha"], ref.location
            obj.ranges = StreamRanges(lambda: self.api.raw_stream(self.repository, commit, path), self._oversize,
                                      self._failed)
        elif data is None:
            self._failed()
        else:
            ref.size = len(data)
        return data

    def close(self) -> None:
        """검사가 끝난 뒤: 연 pack을 놓고(Windows는 연 파일을 지우지 못한다) 폴더를 지우거나(다 걸음·망가짐) 남긴다"""
        self._pack = None
        workspace, self._workspace = self._workspace, None
        if workspace is not None:
            if self._keep:
                workspace.close()
            else:
                workspace.remove()


def changes_since(api, repository: str, ref: str, cursor: str):
    """
    변경 피드: 승인한 저장소 루트 하나에서 cursor(지난번에 본 head 커밋) 이후 바뀐 경로

    1. 브랜치 head 커밋(ref가 HEAD면 기본 브랜치)
    2. 두 커밋 비교(어댑터 compare): 지난 커밋을 모르면(None) 또는 나열된 커밋 어느 것의 부모도 지난 커밋이 아니면 다시 쓴 이력
    3. 커밋이 상한을 넘거나 바뀐 파일을 다 받지 못했으면 경로를 모른다(루트 전체)

    Returns:
        Changes: 새 head와 바뀐 경로(지운·옮긴 파일은 removals와 옛 경로까지)

    Raises:
        CollectorError: GIT_HOST_CHANGES_UNAVAILABLE — head를 읽지 못함(cursor는 그대로, 다음 확인에 다시 묻는다)
    """
    from cremore.engine.collector.change_contract_engine import Changes

    branch = str(ref or "HEAD").removeprefix("refs/heads/")
    if branch == "HEAD":
        info = api.info(repository)
        if info is None:
            raise CollectorError(CHANGES_UNAVAILABLE, "repository")
        if info.empty:
            return Changes(head=cursor or "")
        branch = info.default_branch
    head = branch if _SHA.fullmatch(branch) else api.head(repository, branch)
    if not head:
        raise CollectorError(CHANGES_UNAVAILABLE, "commit")
    if not cursor or cursor == head:
        return Changes(head=head)
    compared = api.compare(repository, cursor, head, COMPARE_COMMITS_MAX)
    if compared is None:
        return Changes(head=head, paths=None, rewritten=True, reason="GIT_HOST_HISTORY_REWRITTEN")
    if compared == COMPARE_UNSUPPORTED:
        # 서버에 비교 API가 없다(Gitea 1.21 이전): 다시 쓴 이력과 같은 읽기(기준선부터 루트 전체 — 찾는 것이 같다), 사유만 따로
        return Changes(head=head, paths=None, rewritten=True, reason=COMPARE_UNSUPPORTED)
    commits, complete = compared
    if not complete:
        return Changes(head=head, paths=None, reason="GIT_HOST_COMPARE_INCOMPLETE")
    if not any(cursor in commit["parents"] for commit in commits):
        return Changes(head=head, paths=None, rewritten=True, reason="GIT_HOST_HISTORY_REWRITTEN")
    paths, removals = [], False
    for commit in commits:
        for path, status, previous in commit["files"]:
            paths.append(path)
            if status in ("removed", "deleted", "renamed"):
                removals = True
            if previous and previous != path:
                paths.append(previous)
                removals = True
    return Changes(head=head, paths=list(dict.fromkeys(paths)), removals=removals)
