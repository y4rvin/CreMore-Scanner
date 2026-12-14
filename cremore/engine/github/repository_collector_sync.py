"""
GitHub 저장소 수집기

GitHub REST API(git trees + blobs)로 저장소의 blob을 읽어 검사에 넘긴다. HTTP 클라이언트는 주입받는다.
저장소 공개 여부(public/private)는 한 번 읽어 노출 수준으로 남긴다.

1. 저장소 공개 여부를 읽음
2. ref를 커밋 하나로 고정하고 그 트리를 나열
    2-1. 재귀 응답이 잘리면 재귀 없는 하위 트리를 공통 요청 예산 안에서 하나씩 나열한다
3. 승인 범위 안의 blob을 고름 (서브모듈은 읽지 못한 객체로 센다)
4. 전체 저장소면 선택에 따라 같은 커밋의 tarball로 읽고, 남은 것은 같은 커밋에 고정한 blob API로 읽음. 크기 상한을 넘는 blob은
   통째로 받지 않고 흘려 받기 길(ranges — blob API의 raw 형식)을 달아 스캔이 글이면 조각 검사로 끝까지 보고, 글이 아니거나 1 GiB를
   넘으면 크기 초과(skipped_oversize)로 센다
5. 정확 경로 재검사에서 트리에 없는 경로를 읽지 못한 것으로 셈

조직·개인 계정의 저장소 나열은 수집 계획에서 맡고 이 모듈은 저장소 하나의 콘텐츠를 읽는다.

문서: https://docs.github.com/en/rest/git/trees, .../git/blobs (raw 형식 application/vnd.github.raw+json — 100 MB까지)
"""

from __future__ import annotations

import base64
import binascii
import logging
import re
import threading
from collections import deque
from collections.abc import Callable, Iterator
from urllib.parse import quote, urlsplit

from cremore.config import COLLECTOR_MAX_OBJECT_BYTES as DEFAULT_MAX_OBJECT_BYTES
from cremore.config import GITHUB_API_URL as _API
from cremore.config import (
    GITHUB_API_VERSION,
    GITHUB_REPOSITORY_PAGE_SIZE,
    GITHUB_REPOSITORY_READ_CONCURRENCY,
)
from cremore.config import GITHUB_REQUEST_INTERVAL_SECONDS as REQUEST_INTERVAL
from cremore.engine.collector.collector_base_engine import (
    RATE_LIMITED,
    UNAVAILABLE,
    CollectedObject,
    CollectorError,
    RequestBudget,
    request_pacer,
    run_stop,
)
from cremore.engine.collector.collector_base_engine import (
    path_under as _under,  # 이 모듈 안에서 쓰는 짧은 이름
)
from cremore.engine.collector.range_stream_sync import StreamRanges
from cremore.engine.detection.detection_engine import STREAM_LIMIT_BYTES
from cremore.engine.detection.detection_model import ResourceRef
from cremore.engine.github.app_auth_engine import GitHubToken, resolve_github_token
from cremore.engine.github.http_request_engine import bounded_request
from cremore.utils.failure import error_code
from cremore.utils.http_client import DEFAULT_MAX_RESPONSE_BYTES
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

_SHA = re.compile(r"[0-9a-f]{40}\Z")
# GitHub가 주는 시각 모양(예: 2026-12-12T09:00:00Z)
_PUSHED = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:[0-9]{2})\Z")
_MAX_TREE_ENTRIES = 200_000
_MAX_TREE_DEPTH = 128


def github_pacer(url: str, credential: GitHubToken, limit: float | None = None):
    """
    GitHub origin과 자격증명이 함께 쓰는 요청 속도 조절기

    키에는 digest만 쓴다. GitHub App이면 설치 단위(그 설치로 발급한 토큰은 모두 같은 한도를 쓴다), 아니면 토큰 자체가 키다.

    Args:
        url: 요청 URL (scheme://netloc만 쓴다)
        credential: 토큰 문자열 또는 App 설치 토큰 소스
        limit: 연결 고급 설정의 속도 상한 간격(초). 주면 설치 단위 간격과 다른 키의 조절기 — 같은 키면 두 간격이
            서로의 차례를 덮는다

    Returns:
        RequestPacer: 이 프로세스의 속도 조절기(스캔이 공유 간격 저장소를 두었으면 작업자의 모든 프로세스가 함께)
    """
    parts = urlsplit(url)
    identity = getattr(credential, "pacing_identity", None)
    name = identity() if callable(identity) else "token:" + resolve_github_token(credential)
    if limit:
        return request_pacer(f"{parts.scheme}://{parts.netloc}", name + "\0limit", limit)
    return request_pacer(f"{parts.scheme}://{parts.netloc}", name, REQUEST_INTERVAL)


def _bearer(headers: dict) -> str:
    value = next((str(value) for name, value in headers.items() if str(name).lower() == "authorization"), "")
    return value.removeprefix("Bearer ")


def fetch_json(
    client,
    url: str,
    headers: dict,
    *,
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    before_attempt: Callable[[], None] | None = None,
    credential: GitHubToken | None = None,
    pacer=None,
) -> tuple[object | None, str]:
    """
    GitHub API GET 하나를 크기 제한 안에서 읽어 JSON과 안전한 실패 표지를 돌려줌

    실행 중지(예산 소진, 취소되거나 양보하는 실행)는 예외로 올린다. 읽기 하나가 아니라 실행을 끝내는 일이기 때문이다.
    요청 속도는 credential(토큰 또는 App 토큰 소스, 없으면 Authorization 헤더의 토큰)로 조절하고, 보조 rate limit은
    모든 읽기가 기다린다(bounded_request). pacer를 주면 그 조절을 바꾼다: 변경 피드의 NoWaitPacer는 cooldown·재시도를
    기다리지 않고 RATE_LIMITED(바쁜 서버면 UNAVAILABLE)를 올린다.

    Args:
        client: HTTP 클라이언트
        url: 요청 URL
        headers: 요청 헤더
        max_response_bytes: 응답 크기 한도
        before_attempt: 요청 시도마다 먼저 부르는 함수 (예산 소비 등)
        credential: 속도 조절 키로 쓰는 자격증명
        pacer: 기본 속도 조절기 대신 쓸 조절기

    Returns:
        tuple: (json, label), 전송 오류·200 아님·잘못된 JSON이면 json은 None이고 label이 실패를 밝힌다
        (예: 'HTTP 404', 예외 종류)
    """

    try:
        resp = bounded_request(
            client, "GET", url, headers=headers, max_response_bytes=max_response_bytes,
            retry_429=True, before_attempt=before_attempt,
            pacer=pacer or github_pacer(url, _bearer(headers) if credential is None else credential),
        )
    except Exception as exc:  # 주입된 SaaS·클라우드 클라이언트마다 예외 종류가 다르다
        logger.warning("fetch_json: operation could not complete", exc_info=True, extra=STACK_ONLY)
        if run_stop(exc) or getattr(exc, "code", None) in (RATE_LIMITED, UNAVAILABLE):
            raise
        return None, error_code(exc)
    status = getattr(resp, "status_code", 200)
    if status != 200:
        return None, f"HTTP {status}"
    try:
        return resp.json(), "OK"
    except Exception as exc:  # 잘못된 SaaS·클라우드 JSON은 불완전 수집으로 보고한다
        logger.debug("fetch_json: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return None, error_code(exc)


class GitHubCollector:
    """저장소 하나의 blob을 고정한 커밋 기준으로 읽는 수집기"""

    # 지연 blob 읽기는 검사의 미리 읽기 스레드(cremore.engine.collector.prefetch_engine)에서 겹쳐 돈다.
    # 읽기가 건드리는 카운터는 모두 _lock 안에서 바뀌고, 읽기끼리 다른 상태는 나누지 않는다.
    read_concurrency = GITHUB_REPOSITORY_READ_CONCURRENCY
    # 연결 고급 설정의 속도 상한(초 간격, 없으면 설치 단위 간격만) — build_root가 정한다
    min_interval: float | None = None
    counts_read_failures = True

    def __init__(
        self,
        client,
        owner: str,
        repo: str,
        *,
        ref: str = "HEAD",
        token: GitHubToken = "",
        max_object_bytes: int = DEFAULT_MAX_OBJECT_BYTES,
        base_url: str = _API,
        paths: list[str] | None = None,
        excluded_paths: list[str] | None = None,
        exact_paths: list[str] | None = None,
        request_budget: RequestBudget | None = None,
        use_archive: bool = False,
        lazy: bool = False,
        actions: bool = False,
        provider_state: dict | None = None,
        durable_state: dict | None = None,
        watched_keys: list[str] | None = None,
    ) -> None:
        """
        저장소 하나의 수집기를 만듦

        Args:
            client: HTTP 클라이언트
            owner: 저장소 소유자 (조직 또는 계정)
            repo: 저장소 이름
            ref: 브랜치 이름 또는 SHA (기본 HEAD, refs/heads/ 접두사는 뗀다)
            token: 토큰 문자열 또는 App 설치 토큰 소스
            max_object_bytes: 객체 하나의 최대 크기
            base_url: GitHub REST API 기준 주소
            paths: 포함할 경로 뿌리 (파일 또는 디렉터리)
            excluded_paths: 제외할 경로 뿌리 (제외가 우선)
            exact_paths: 이 경로만 읽음 (재검사)
            request_budget: 공통 요청 예산 (없으면 새 예산)
            use_archive: 전체 저장소일 때 tarball로 읽을지
            lazy: blob 내용을 검사할 때 읽을지
            actions: 경로 제한이 없는 저장소에서 GitHub Actions 실행 로그·산출물도 읽을지(actions_collector_sync)
            provider_state: 루트 진행 상태(Actions 생성 시각 커서·산출물 안 자리)
            durable_state: 실행이 완전하지 않아도 남는 루트 상태(Actions 저장 위치를 어디까지 물었는지)
            watched_keys: 저장된 노출의 위치 — Actions 위치는 저장소 나열이 거두지 않는다
        """
        if max_object_bytes <= 0:
            raise ValueError("max_object_bytes must be positive")
        self.client = client
        self.owner = owner
        self.repo = repo
        # API에는 전체 ref 이름(refs/heads/…)이 아니라 브랜치 이름이나 SHA를 넘긴다
        self.ref = ref.removeprefix("refs/heads/")
        self.token = token
        self.max_object_bytes = max_object_bytes
        self.request_budget = request_budget or RequestBudget()
        self.base_url = base_url.rstrip("/")
        from cremore.engine.github.host_engine import host_from_api_base
        self.github_host = host_from_api_base(self.base_url)
        # 트리 안의 승인 범위: 포함 경로 뿌리(파일 또는 디렉터리), 제외 경로 뿌리(제외가 우선), 또는 정확 경로만
        # (재검사, 없는 정확 경로는 읽지 못한 것으로 센다)
        self.paths = list(paths or [])
        self.excluded_paths = list(excluded_paths or [])
        from cremore.engine.github.actions_collector_sync import ActionsReader, is_actions

        # Actions 위치(/actions/…)는 저장소 트리에 없다: 정확 경로 재검사에서 따로 읽는다
        exact = set(exact_paths) if exact_paths is not None else None
        self.actions_exact = {p for p in exact if is_actions(p)} if exact is not None else None
        self.exact_paths = exact - self.actions_exact if exact is not None else None
        self.watched_actions = {key for key in watched_keys or () if is_actions(key)}
        self.actions = (ActionsReader(self, provider_state, durable_state)
                        if actions and not self.paths and not self.excluded_paths
                        and (exact is None or self.actions_exact) else None)
        self.failed_objects = 0
        self._oversized = 0
        self.requests = 0
        self.use_archive = use_archive
        self.lazy = lazy
        self.commit_sha = ""
        self.pushed_at = ""
        self.skipped_submodules = 0
        self.authoritative_listing = False
        self.listing_complete = False
        self.listed_paths: set[str] = set()
        self.confirmed_missing_keys: set[str] = set()
        self._lock = threading.Lock()

    def _request(self) -> None:
        # 모든 요청(API·tarball·pack)이 시도마다 부른다: 속도 상한을 고른 연결은 그 간격을 더 기다린다
        if self.min_interval:
            github_pacer(self.base_url, self.token, self.min_interval).acquire()
        self.request_budget.consume()
        with self._lock:
            self.requests += 1

    def _failed(self, count: int = 1) -> None:
        with self._lock:
            self.failed_objects += count
        if count:
            logger.warning("GitHub repository collection could not read %d object(s)", count)

    def _oversize(self) -> None:
        """크기 초과 하나를 센다(읽기 실패가 아니다)"""
        with self._lock:
            self._oversized += 1

    def _ranges(self, obj: CollectedObject, sha: str, size: int | None = None) -> None:
        """크기 상한을 넘은 blob: 통째로 받지 않고 blob API의 raw 형식을 흘려 받는 길을 객체에 단다(스캔이 글이면 조각 검사로 끝까지)"""
        url = f"{self.base_url}/repos/{self.owner}/{self.repo}/git/blobs/{quote(sha, safe='')}"

        def open_body():
            github_pacer(url, self.token).acquire()
            self._request()
            return self.client.stream("GET", url, headers={**self._headers(), "Accept": "application/vnd.github.raw+json"},
                                      follow_redirects=False)

        obj.ranges = StreamRanges(open_body, self._oversize, self._failed, size)

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": GITHUB_API_VERSION}
        token = resolve_github_token(self.token)
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return headers

    def _get_json(self, path: str) -> tuple[dict | None, str]:
        limit = DEFAULT_MAX_RESPONSE_BYTES
        if "/git/blobs/" in path:
            _, wrapped = _base64_limits(self.max_object_bytes)
            limit = max(limit, wrapped + (64 << 10))
        data, label = fetch_json(
            self.client,
            self.base_url + path,
            self._headers(),
            max_response_bytes=limit,
            before_attempt=self._request,
            credential=self.token,
        )
        return (data if isinstance(data, dict) else None), label

    def _selected(self, path: str) -> bool:
        if self.excluded_paths and _under(path, self.excluded_paths):
            return False
        if self.paths and not _under(path, self.paths):
            return False
        return self.exact_paths is None or path in self.exact_paths

    def _tree_selected(self, path: str) -> bool:
        if self.excluded_paths and _under(path, self.excluded_paths):
            return False
        if self.exact_paths == set():
            return False
        roots = self.exact_paths if self.exact_paths is not None else self.paths
        return not roots or any(_under(path, [root]) or _under(root, [path]) for root in roots)

    def _entries(self) -> list[dict]:
        """ref를 한 번만 커밋으로 풀고, 모든 나열·다운로드가 그 스냅샷을 쓴다"""

        self.authoritative_listing = False
        self.listing_complete = False
        commit, label = self._get_json(
            f"/repos/{self.owner}/{self.repo}/commits/{quote(self.ref, safe='')}"
        )
        tree_sha = ((commit or {}).get("commit") or {}).get("tree", {}).get("sha", "")
        self.commit_sha = (commit or {}).get("sha", "")
        if not _SHA.fullmatch(str(self.commit_sha)) or not _SHA.fullmatch(str(tree_sha)):
            raise CollectorError("GITHUB_TREE_UNAVAILABLE", label if commit is None else "INVALID_COMMIT")
        path = f"/repos/{self.owner}/{self.repo}/git/trees/{tree_sha}"
        tree, label = self._get_json(path + "?recursive=1")
        if tree is None or not isinstance(tree.get("tree"), list):
            raise CollectorError("GITHUB_TREE_UNAVAILABLE", label)
        if not tree.get("truncated"):
            if len(tree["tree"]) > _MAX_TREE_ENTRIES:
                self._failed()
            else:
                self.authoritative_listing = not self.paths and not self.excluded_paths and self.exact_paths is None
                self.listing_complete = True
            return tree["tree"][:_MAX_TREE_ENTRIES]

        # 2-1. 재귀 응답은 같은 파일을 거듭 빠뜨릴 수 있다. 대신 재귀 없는 하위 트리를 공통 요청 예산 안에서 하나씩 나열한다
        entries: dict[str, dict] = {}
        pending = deque([(str(tree_sha), "", 0)])
        complete = True
        while pending:
            sha, prefix, depth = pending.popleft()
            if depth > _MAX_TREE_DEPTH:
                self._failed()
                complete = False
                continue
            subtree, _ = self._get_json(
                f"/repos/{self.owner}/{self.repo}/git/trees/{quote(sha, safe='')}"
            )
            if subtree is None or not isinstance(subtree.get("tree"), list):
                self._failed()
                complete = False
                continue
            if subtree.get("truncated"):
                self._failed()
                complete = False
            for entry in subtree["tree"]:
                relative = entry.get("path", "")
                if not isinstance(relative, str) or not relative or "/" in relative:
                    self._failed()
                    complete = False
                    continue
                full_path = prefix + relative
                if len(entries) + len(pending) >= _MAX_TREE_ENTRIES:
                    self._failed()
                    return list(entries.values())
                if entry.get("type") == "tree":
                    if self._tree_selected(full_path):
                        pending.append((str(entry.get("sha", "")), full_path + "/", depth + 1))
                else:
                    entries[full_path] = {**entry, "path": full_path}
        self.authoritative_listing = complete and not self.paths and not self.excluded_paths and self.exact_paths is None
        self.listing_complete = complete
        return list(entries.values())

    def _exposure(self) -> str:
        info, _ = self._get_json(f"/repos/{self.owner}/{self.repo}")
        if not info:
            return "unknown"
        # 저장소에 마지막으로 푸시한 시각: 커밋을 고정한 뒤에 읽었으면 그 커밋이 올라간 시각보다 늦지 않다(값이 이보다 먼저
        # 있었다는 근거 — 커밋 날짜는 작성자가 정하므로 쓰지 않는다)
        pushed = info.get("pushed_at")
        self.pushed_at = pushed if isinstance(pushed, str) and _PUSHED.fullmatch(pushed) else ""
        return "public" if info.get("private") is False else "internal"

    @property
    def durable_state(self) -> dict | None:
        """실행이 완전하지 않아도 남길 상태(Actions 저장 위치를 어디까지 물었는지 — 읽기 실패가 있는 실행도 이어서 묻게)"""
        return self.actions.durable if self.actions is not None else None

    @property
    def provider_state(self) -> dict | None:
        """루트에 남길 진행(Actions를 읽은 수집기만 — 아니면 저장된 상태를 그대로 둔다)"""
        return self.actions.state if self.actions is not None else None

    @property
    def unread_reasons(self) -> dict:
        """읽지 않은 것의 사유 코드별 수(Actions 권한 없음·허용하지 않은 받기 호스트 — 실패가 아니다)"""
        return dict(self.actions.unread) if self.actions is not None else {}

    @property
    def skipped_oversize(self) -> int:
        """파일 크기 상한을 넘어 읽지 않은 Actions 로그 파일과 조각 검사로도 보지 않은 저장소 파일(글이 아니거나 1 GiB를 넘음) 수"""
        return self._oversized + (self.actions.skipped_oversize if self.actions is not None else 0)

    def collect(self) -> Iterator[CollectedObject]:
        """
        승인 범위 안의 blob과 (켰으면) GitHub Actions 실행 로그·산출물을 검사할 객체로 내보냄

        Returns:
            Iterator[CollectedObject]: 경로마다 하나 (lazy면 내용 대신 loader)
        """
        files = not (self.exact_paths == set() and self.actions_exact)
        # 커밋을 먼저 고정하고 저장소 정보를 읽는다(그 pushed_at이 고정한 커밋보다 늦게)
        entries = self._entries() if files else None
        exposure = self._exposure()
        if files:
            yield from self._files(exposure, entries)
        if self.actions is not None:
            yield from self.actions.collect(exposure, self.actions_exact)
            self.confirmed_missing_keys |= self.actions.confirmed_missing
        elif self.actions_exact:
            self._failed(len(self.actions_exact))

    def _files(self, exposure: str, entries: list[dict]) -> Iterator[CollectedObject]:
        """저장소 파일(1의 공개 여부와 2. ref를 커밋 하나로 고정한 트리 나열은 collect가 읽었다)"""
        slug = f"{self.owner}/{self.repo}"
        # 3. 승인 범위 안의 blob 고르기
        found: set[str] = set()
        selected: dict[str, dict] = {}
        big: dict[str, dict] = {}
        for entry in entries:
            path = entry.get("path", "")
            sha = entry.get("sha", "")
            if not path or not sha or not self._selected(path):
                continue
            if entry.get("type") == "commit":
                found.add(path)
                self.skipped_submodules += 1
                self._failed()
                continue
            if entry.get("type") != "blob":
                continue
            found.add(path)
            size = int(entry.get("size", 0) or 0)
            if size < 0:
                self._failed()
                continue
            if size > STREAM_LIMIT_BYTES:
                self._oversize()  # 1 GiB를 넘는 파일(받지 않는다 — 읽기 실패가 아니다)
                continue
            if size > self.max_object_bytes:
                big[path] = entry  # 통째로 받지 않고 흘려 받아 조각 검사
                continue
            selected[path] = entry

        # Actions 위치의 노출은 저장소 나열이 거두지 않는다(실행·산출물이 지워져도 — 다시 검사가 확인한다)
        self.listed_paths = found | self.watched_actions
        if self.listing_complete and self.exact_paths is not None:
            self.confirmed_missing_keys = {p for p in self.exact_paths - found if self._selected(p)}

        # 4. 전체 저장소면 tarball, 남은 것은 blob API
        remaining = dict(selected)
        full_repo = not self.paths and not self.excluded_paths and self.exact_paths is None
        if self.use_archive and full_repo and callable(getattr(self.client, "stream", None)):
            from cremore.engine.github.archive_collector_sync import (
                TRUSTED_HOSTS,
                ArchiveUnavailableError,
                archive_blobs,
            )

            # Enterprise Server의 tarball은 리다이렉트가 서버 자신의 주소(호스트·포트)에 머물 때만 쓴다.
            # 다른 곳으로 가는 리다이렉트면 아래 blob API로 돌아간다.
            hosts = TRUSTED_HOSTS if self.base_url == _API else frozenset(
                host for host in (urlsplit(self.base_url).netloc, self.github_host) if host)
            url, headers = f"{self.base_url}/repos/{self.owner}/{self.repo}/tarball/{self.commit_sha}", self._headers()
            pacer = github_pacer(url, self.token)

            def request():
                pacer.acquire()
                self._request()

            try:
                for path, data in archive_blobs(
                    self.client, url, headers, selected, self.max_object_bytes, request, hosts=hosts,
                ):
                    entry = remaining.pop(path, None)
                    if entry is not None and self._selected(path):
                        yield self._object(slug, path, entry["sha"], exposure, data)
            except ArchiveUnavailableError as exc:
                # tarball 한도·tarball 없음·export-ignore·export-subst는 모두 같은 커밋에 고정한 blob API로 돌아간다
                logger.debug("GitHubCollector.collect: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        for path, entry in remaining.items():
            if not self._selected(path):
                continue
            sha = entry["sha"]
            if int(entry.get("size", 0) or 0) == 0:
                data = b""
            elif self.lazy:
                # 경로는 위에서 골랐다. None을 돌려주는 읽기는 실패를 스스로 센다
                yield self._object(slug, path, sha, exposure, None, size=int(entry["size"]),
                                   loader=lambda sha=sha: self._blob(sha))
                continue
            else:
                data = self._blob(sha)
            if data is None:
                continue
            yield self._object(slug, path, sha, exposure, data)
        for path, entry in big.items():
            obj = self._object(slug, path, entry["sha"], exposure, None, size=int(entry["size"]))
            self._ranges(obj, entry["sha"], int(entry["size"]))
            yield obj
        # 5. 정확 경로 재검사: 트리에 더 없는 정확 경로는 읽지 못한 것으로 센다
        if self.exact_paths is not None:
            self._failed(sum(1 for path in self.exact_paths - found if self._selected(path)))

    def _object(self, slug: str, path: str, sha: str, exposure: str, data: bytes | None,
                *, size: int = 0, loader: Callable[[], bytes | None] | None = None) -> CollectedObject:
        return CollectedObject(
            ResourceRef(source_type="github", resource=slug, location=path,
                        size=len(data) if data is not None else size, revision=sha,
                        metadata={"exposure": exposure, "commit_sha": self.commit_sha, "blob_sha": sha,
                                  **({"pushed_at": self.pushed_at} if self.pushed_at else {}),
                                  **({"github_host": self.github_host} if self.github_host else {})}),
            data, loader=loader,
        )

    def _blob(self, sha: str, *, obj: CollectedObject | None = None) -> bytes | None:
        """blob 하나(크기 상한 — 넘거나 읽지 못하면 None, 읽지 못한 것으로 센다). obj를 주면 상한을 넘는 응답은 실패가 아니라 그
        객체에 흘려 받기 길을 단다(None — 이력처럼 목록이 크기를 주지 않을 때)"""
        blob, label = self._get_json(f"/repos/{self.owner}/{self.repo}/git/blobs/{quote(sha, safe='')}")
        max_encoded, max_wrapped = _base64_limits(self.max_object_bytes)
        content = blob.get("content") if isinstance(blob, dict) else None
        size = blob.get("size") if isinstance(blob, dict) and type(blob.get("size")) is int else None
        if obj is not None and (label == "HTTPResponseTooLargeError" or (size or 0) > self.max_object_bytes
                                or (isinstance(content, str) and len(content.replace("\n", "")) > max_encoded)):
            self._ranges(obj, sha, size)  # 상한을 넘는 blob: 실패가 아니라 raw 형식을 흘려 받아 조각 검사
            return None
        if not blob or blob.get("encoding") != "base64":
            self._failed()
            return None
        content = blob.get("content") or ""
        if not isinstance(content, str):
            self._failed()
            return None
        # GitHub는 base64를 60열마다 줄바꿈한다. 디코드할 바이트를 잡기 전에 더 큰 것은 거절하고,
        # 디코드한 뒤의 길이 검사도 그대로 둔다
        if len(content) > max_wrapped:
            self._failed()
            return None
        content = content.replace("\n", "")
        if len(content) > max_encoded:
            self._failed()
            return None
        try:
            data = base64.b64decode(content, validate=True)
        except (binascii.Error, ValueError):
            logger.debug("_blob: operation could not complete", exc_info=True, extra=STACK_ONLY)
            self._failed()
            return None
        if len(data) > self.max_object_bytes:
            self._failed()
            return None
        return data


def _base64_limits(decoded_bytes: int) -> tuple[int, int]:
    encoded = 4 * ((decoded_bytes + 2) // 3)
    return encoded, encoded + 2 * ((encoded + 59) // 60)


def account_repos_path(get: Callable[[str], tuple[object | None, str]], base_url: str, owner: str) -> tuple[str, bool]:
    """
    개인 계정의 저장소 목록 경로 (/orgs가 모르는 소유자, HTTP 404)

    토큰 자신의 계정은 비공개 저장소까지 나열한다(/user/repos). 다른 계정은 공개 저장소만 나열하며 전체 목록이 아니다.
    문서: https://docs.github.com/en/rest/repos/repos#list-repositories-for-the-authenticated-user

    Args:
        get: URL 하나를 읽어 (json, label)을 돌려주는 함수
        base_url: GitHub REST API 기준 주소
        owner: 계정 이름

    Returns:
        tuple[str, bool]: ({page} 자리 표시가 있는 경로, 목록이 완전한지)
    """

    me, _ = get(f"{base_url}/user")
    if isinstance(me, dict) and str(me.get("login") or "").lower() == owner.lower():
        return f"/user/repos?type=owner&per_page={GITHUB_REPOSITORY_PAGE_SIZE}&page={{page}}", True
    return f"/users/{owner}/repos?type=owner&per_page={GITHUB_REPOSITORY_PAGE_SIZE}&page={{page}}", False
