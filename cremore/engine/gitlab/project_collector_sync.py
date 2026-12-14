"""
GitLab 프로젝트 하나의 저장소 파일을 커밋 하나에 고정해 읽는 수집기와 범위 화면의 프로젝트 목록(수집용 토큰)

연결의 수집용 토큰으로 collect_call_engine.send만 부른다: 프로젝트 하나(공개 여부·기본 브랜치), 커밋 하나(ref → SHA), 그 커밋의
트리(재귀, 쪽 넘김), blob 원문(SHA로), 그룹의 프로젝트 목록, 변경 피드의 공통 조상·두 커밋 비교(예전 커밋의 이력은
history_collector_sync). ref를 커밋 하나로 고정한 뒤 트리와
blob을 그 스냅샷으로 읽는다. 트리와 그룹의 프로젝트 목록은 keyset 쪽 넘김으로 읽는다(오프셋 쪽 번호는 GitLab이 쪽마다 재귀 트리를
처음부터 다시 만들어 큰 저장소에서 쪽마다 몇 초가 걸렸다 — keyset을 모르는 GitLab이면 오프셋으로, _listing).

트리를 끝까지 나열했으면 그 나열(listed_paths)이 지운 파일을 확인한다: 정확 경로 재검사에서 트리에 없는 경로는 없음으로
(confirmed_missing_keys), 승인 범위 전체를 읽은 실행은 나열에 없는 경로의 노출을 거둔다(scan_root_service — 소스 모듈의
CONFIRMS_REMOVALS). 나열은 객체를 내보내기 전에 정한다.

요청 속도: 수집 토큰(과 GitLab 주소)마다 간격을 두고(gitlab_pacer — 작업자의 모든 프로세스가 함께, 자체 운영은 더 넓은 기본 간격),
한도 응답(429·RateLimit 소진)과 바쁜 서버는 기다렸다 다시 보낸다. 검사 수집기는 시간 초과·연결 끊김·5xx도 그 토큰의 모든 읽기를
잠시 멈추고 다시 보내며, 그래도 바쁘면 권한 부족(GITLAB_TREE_UNAVAILABLE)과 다른 SERVER_BUSY로 끝낸다. 변경 피드는 작업자 제어
루프에서 돌아 기다리지 않는다(NoWaitPacer — 한도면 SOURCE_RATE_LIMITED를 올려 다음 회차에 다시 묻는다).

크기 상한을 넘는 파일: 트리가 크기를 알려 주지 않아 blob은 받을 때 크기 한도로 자른다. 한도를 넘는 응답이면 읽기 실패가 아니라
그 객체에 흘려 받기 길(ranges — StreamRanges, 같은 blob 원문을 흘려 받기로)을 달아 스캔이 글이면 조각 검사로 끝까지 보고, 글이
아니거나 1 GiB를 넘으면 크기 초과(skipped_oversize)로 센다. LFS 객체가 상한을 넘을 때도 같다.

한계: 트리 항목이 TREE_MAX를 넘거나 쪽을 끝까지 읽지 못하면 읽지 못한 것으로 세고 목록을 완전하다고 하지 않는다(그 실행은 지운
파일을 거두지 않는다). 간격은 토큰 하나에
하나라, 같은 토큰을 쓰는 연결끼리 속도 상한이 다르면 마지막에 잡은 간격을 따른다.
"""

from __future__ import annotations

import hashlib
import logging
import re
import threading
import time
from collections.abc import Iterator
from urllib.parse import parse_qsl, quote, unquote, urlsplit

import httpx

from cremore.config import (
    CATALOG_MAX_LISTED,
    GITLAB_BUSY_BACKOFF_SECONDS,
    GITLAB_BUSY_RETRIES,
    GITLAB_REQUEST_INTERVAL_SECONDS,
    GITLAB_SELF_MANAGED_REQUEST_INTERVAL_SECONDS,
    HTTP_MAX_RESPONSE_BYTES,
)
from cremore.engine.collector.collector_base_engine import (
    RATE_LIMITED,
    UNAVAILABLE,
    CollectedObject,
    CollectorError,
    NoWaitPacer,
    RequestBudget,
    request_pacer,
    run_stop,
)
from cremore.engine.collector.range_stream_sync import StreamRanges
from cremore.engine.detection.detection_model import ResourceRef
from cremore.engine.gitlab import collect_call_engine as collect_call
from cremore.engine.gitlab import oauth_engine as oauth
from cremore.engine.gitlab import read_call_engine as read_call
from cremore.engine.scanning.resource_model import resource
from cremore.engine.source.source_option_engine import request_interval
from cremore.utils.http_client import HTTPResponseTooLargeError
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

RESOURCE_TYPE = "GITLAB_PROJECT"
CHANGES_UNAVAILABLE = "GITLAB_CHANGES_UNAVAILABLE"
EMPTY_HEAD = "0" * 40  # 변경 피드 cursor: 커밋이 없는 저장소(git의 빈 커밋 표시와 같은 꼴 — 실제 커밋이 아니다)
# 다시 보내도 GitLab이 바빴다(시간 초과·연결 끊김·5xx·기다려도 남은 429) — 권한 부족이 아니다
SERVER_BUSY = "GITLAB_SERVER_BUSY"
_BUSY_ERRORS = (httpx.TimeoutException, httpx.RemoteProtocolError, httpx.ReadError, httpx.WriteError)
# GitLab이 프로젝트를 찾지 못했다(404 — 지웠거나 옮겼거나 이 토큰이 더는 볼 수 없다): 실패가 아니라 읽지 않은 까닭으로 센다
PROJECT_NOT_FOUND = "GITLAB_PROJECT_NOT_FOUND"
_VISIBILITY = {"private": "private", "internal": "org", "public": "public"}  # GitLab 공개 범위 → 노출 메타데이터 visibility
PAGE = 100
TREE_MAX = 100000  # 트리 항목 상한(쪽 1,000개)
_SHA = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
# 스니펫·위키의 위치 앞머리(git 경로는 /로 시작할 수 없다 — 저장소 경로와 겹치지 않는다)와 스니펫 목록의 쪽 상한(1만 개)
EXTRA_PREFIX = "/-/"
EXTRA_PAGES_MAX = 100


def _git_sha(data: bytes) -> str:
    """내용의 git blob SHA-1(스니펫·위키 객체의 판 — 저장소 파일과 같은 꼴)"""
    return hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()


def _under(path: str, roots) -> bool:
    """path가 roots 가운데 하나와 같거나 그 아래인가"""
    return any(path == root.rstrip("/") or path.startswith(root.rstrip("/") + "/") for root in roots)


# Git LFS 포인터 파일: GitLab의 blob·압축 파일은 LFS로 추적하는 파일의 내용 대신 이 작은 글(1024바이트 미만 — 첫 줄 판, 그 뒤
# 'oid sha256:<64자>'·'size <바이트>' 같은 줄)을 준다. 판 주소는 지금 것과 옛 이름(hawser) 둘
# 문서: https://github.com/git-lfs/git-lfs/blob/main/docs/spec.md
LFS_UNREAD = "GITLAB_LFS_NOT_INSPECTED"  # LFS 객체를 받지 못해 검사하지 못한 파일(읽지 못한 것 — unread_reasons의 까닭)
_LFS_POINTER = re.compile(rb"version https://(?:git-lfs|hawser)\.github\.com/spec/v1\n(?:[a-z0-9.-]+ [^\n]*\n)+")
_LFS_OID = re.compile(rb"^oid sha256:([0-9a-f]{64})$", re.MULTILINE)
_LFS_SIZE = re.compile(rb"^size ([0-9]{1,15})$", re.MULTILINE)


def lfs_pointer(data: bytes | None) -> tuple[str, int] | None:
    """
    Git LFS 포인터 파일이면 (객체의 sha256, 크기), 아니면 None

    Examples:
        b"version https://git-lfs.github.com/spec/v1\\noid sha256:<64자>\\nsize 12\\n" -> ("<64자>", 12)
        b"KEY=1" -> None
    """
    if not data or len(data) >= 1024 or not _LFS_POINTER.fullmatch(data):
        return None
    oid, size = _LFS_OID.search(data), _LFS_SIZE.search(data)
    return (oid.group(1).decode(), int(size.group(1))) if oid and size else None


def _json(response):
    """200 응답의 JSON(아니면 None)"""
    if response is None or response.status_code != 200:
        return None
    try:
        return response.json()
    except (ValueError, RecursionError):
        return None


_NEXT_LINK = re.compile(r'<([^>]*)>\s*;\s*rel="?next"?')


# keyset 넘김의 커서 칸(트리 page_token, 일반 cursor, 프로젝트 id_after·id_before)
_CURSOR_KEYS = frozenset({"page_token", "cursor", "id_after", "id_before"})


def _keyset_next(response, ours: dict) -> dict | None:
    """
    keyset 넘김의 다음 쪽 커서: 응답 Link 머리 rel="next" 주소의 질의 가운데 우리 질의(ours — 커서 밖)에 없는 것(page_token·cursor·
    id_after 같은 — 주소의 호스트·경로와 우리 질의의 값은 쓰지 않는다). 오프셋 링크(page)나 링크가 없으면 None
    """
    match = _NEXT_LINK.search(response.headers.get("link") or "")
    query = dict(parse_qsl(urlsplit(match.group(1)).query, keep_blank_values=True)) if match else {}
    # GitLab 19의 트리 keyset 링크는 page=1과 불투명한 page_token을 함께 싣는다: 커서 칸(page_token·cursor·id_after·id_before)이 있으면
    # keyset이다. 오프셋 링크(page와 기본 질의 칸 — membership·simple 같은)는 커서 칸이 없어 None
    if not _CURSOR_KEYS & query.keys():
        return None
    return {key: value for key, value in query.items() if key not in ours and key not in ("id", "page")}


def _listing(get, path: str, params: dict, keyset: dict | None = None, *, resume: dict | None = None,
             progress: dict | None = None):
    """
    GitLab 목록 하나를 쪽마다 (응답, 행 — 그 쪽을 읽지 못했으면 None이고 거기서 멈춘다, 다음 쪽이 있는가)로 내줌

    keyset 넘김(pagination=keyset — GitLab이 쪽마다 목록을 처음부터 다시 세지 않는다)을 먼저 묻고 다음 쪽은 응답 Link 머리의
    커서로 잇는다. keyset을 모르는 GitLab은 첫 쪽을 400·405로 거절하거나(같은 쪽을 오프셋으로 다시) 무시하고 오프셋 머리
    x-next-page로 답한다(그 쪽 번호로 잇는다). 끝: keyset은 다음 쪽 링크가 없을 때, 오프셋은 x-next-page가 비었을 때(머리가 없으면
    덜 찬 쪽). 문서: https://docs.gitlab.com/api/rest/#keyset-based-pagination

    Args:
        get: (경로, 질의) → 응답 (수집 호출 하나)
        path: 목록 경로
        params: 쪽 넘김 밖의 질의
        keyset: keyset 넘김에만 더할 질의(그룹 프로젝트의 order_by=id 같은)
        resume: 앞 구간이 남긴 다음 쪽 자리({"query": keyset 질의 또는 None(오프셋), "page", "asked"}) — 거기서부터 묻는다
        progress: 쪽을 내줄 때마다 다음 쪽 자리를 적는 dict(구간을 나눠 이어 읽는 호출자가 저장한다)

    한계: keyset 응답에서 Link 머리를 지우는 중간 장비가 있으면 첫 쪽에서 끝난 것으로 본다(GitLab은 끝을 링크가 없는 것으로만 알린다)
    """
    first = {"pagination": "keyset", **(keyset or {})}
    query, page, asked = first, 1, False
    if resume:
        query, page, asked = resume.get("query"), int(resume.get("page") or 1), bool(resume.get("asked"))
    while True:
        # 오프셋으로 바뀌어도 첫 쪽과 같은 차례(그룹 프로젝트의 order_by=id)로 묻는다 — 빼면 둘째 쪽부터 GitLab 기본 차례(만든 시각
        # 내림차순)라 쪽끼리 겹치고 빠졌다
        sent = {**params, **query} if query is not None else {**params, **(keyset or {}), "page": page}
        response = get(path, sent)
        if not asked and query is not None and response is not None and response.status_code in (400, 405):
            query, asked = None, True  # keyset을 모르는 GitLab: 같은 쪽을 오프셋으로
            continue
        asked = True
        rows = _json(response)
        if not isinstance(rows, list):
            yield response, None, False
            return
        cursor = _keyset_next(response, {**params, **first}) if query is not None else None
        following = response.headers.get("x-next-page")
        if cursor:
            query, more = {**first, **cursor}, True
        elif following is not None:  # 오프셋 머리(keyset을 무시한 GitLab이면 여기서 오프셋으로 바뀐다)
            more, page = bool(following.strip()), int(following) if following.strip().isdecimal() else page + 1
            query = None
        else:
            more, page = query is None and len(rows) >= PAGE, page + 1
        if progress is not None:
            progress.update(query=query, page=page, asked=True)
        yield response, rows, more
        if not more:
            return


def gitlab_pacer(base_url: str, token: str, options=None):
    """
    GitLab 주소·수집 토큰 하나의 요청 속도 조절기(키는 digest만 — 토큰을 보관하지 않는다)

    Args:
        base_url: API 기준 주소(scheme://netloc만 쓴다)
        token: 수집 토큰
        options: 소스 설정 options(속도 상한)

    Returns:
        RequestPacer: 이 프로세스의 속도 조절기(간격 = 기본 간격과 속도 상한 가운데 긴 쪽 — 기본 간격은 GitLab.com이 아니면
        자체 운영 기본값)
    """
    parts = urlsplit(base_url)
    default = GITLAB_REQUEST_INTERVAL_SECONDS if parts.hostname == "gitlab.com" else GITLAB_SELF_MANAGED_REQUEST_INTERVAL_SECONDS
    # OAuth 접근 토큰(oauth_engine.AccessToken)은 str()이 연결 이름이다 — 갱신돼도 같은 차례를 쓴다
    return request_pacer(f"{parts.scheme}://{parts.netloc}", "token:" + str(token), request_interval(default, options))


def _stops(exc) -> bool:
    """실행을 끝내는 오류(예산·취소)와 기다리지 않는 조절기의 한도·바쁜 서버 — 읽기 하나의 실패로 삼키지 않는다"""
    return run_stop(exc) or getattr(exc, "code", None) in (RATE_LIMITED, UNAVAILABLE) or isinstance(exc, oauth.OAuthError)


class GitLabCollector:
    """GitLab 프로젝트 하나의 blob을 고정한 커밋 기준으로 읽는 수집기"""

    counts_read_failures = True

    def __init__(self, client, *, base_url: str, project_id: str, host: str, ref: str = "HEAD", token: str = "",
                 paths=None, excluded_paths=None, exact_paths=None, max_object_bytes: int,
                 request_budget: RequestBudget | None = None, lazy: bool = False, options=None,
                 read_concurrency: int = 1, use_archive: bool = False, snippets_wikis: bool = False) -> None:
        """
        Args:
            options: 소스 설정 options(속도 상한 — gitlab_pacer)
            read_concurrency: 지연 읽기를 동시에 돌리는 수(스캔 service가 읽는다 — 지금 내용 수집만 1보다 크다)
            use_archive: 범위 전체를 읽을 때 그 커밋의 압축 파일로 먼저 읽을지(맞지 않는 것만 blob)
            snippets_wikis: 경로 제한이 없는 루트에서 프로젝트 스니펫·위키도 읽을지
            그 밖: 프로젝트·커밋·경로 범위·크기 상한·요청 예산
        """
        self.use_archive, self.snippets_wikis = use_archive, snippets_wikis
        if max_object_bytes <= 0:
            raise ValueError("max_object_bytes must be positive")
        self.client, self.base_url, self.project_id, self.host = client, base_url.rstrip("/"), project_id, host
        self.ref, self.token = ref.removeprefix("refs/heads/"), token
        self.read_concurrency = read_concurrency
        self._pacer = gitlab_pacer(self.base_url, token, options)
        self.paths, self.excluded_paths = list(paths or []), list(excluded_paths or [])
        self.exact_paths = set(exact_paths) if exact_paths is not None else None
        self.max_object_bytes, self.lazy = max_object_bytes, lazy
        self.request_budget = request_budget or RequestBudget()
        self.failed_objects = self.requests = 0
        #: 읽지 못한 것의 까닭별 수(LFS 객체를 받지 못한 파일 — LFS_UNREAD, 실행 기록의 "읽지 않음")
        self.unread_reasons: dict[str, int] = {}
        self.commit_sha = ""
        #: 노출 위치의 리소스 이름 '<그룹>/<프로젝트>'(프로젝트 정보의 path_with_namespace — 읽은 뒤에 정한다, 모르면 번호)
        self.project_path = ""
        #: 프로젝트를 볼 수 있는 사람(노출 메타데이터 visibility — private·org(internal: 로그인한 모든 사용자)·public, 모르면 없음)
        self.visibility: str | None = None
        self.authoritative_listing = self.listing_complete = False
        self.listed_paths: set[str] = set()
        self.confirmed_missing_keys: set[str] = set()
        #: 읽지 않은 까닭별 수(실패가 아니다 — 프로젝트를 찾지 못함)와 건너뛴 루트
        self.unread_reasons: dict[str, int] = {}
        self.skipped_objects = 0
        #: 크기 상한을 넘어 조각 검사로도 보지 않은 파일 수(글이 아니거나 1 GiB를 넘음 — 읽기 실패가 아니다)
        self.skipped_oversize = 0
        self._lock = threading.Lock()
        self._last = threading.local()  # 이 스레드의 마지막 읽기가 바빴는가(_read_error가 읽는다 — 지연 읽기 스레드와 섞이지 않게)

    def _failed(self, count: int = 1) -> None:
        with self._lock:
            self.failed_objects += count
        if count:
            logger.warning("GitLab repository collection could not read %d object(s)", count)

    def _oversize(self) -> None:
        """크기 초과 하나를 센다(읽기 실패가 아니다)"""
        with self._lock:
            self.skipped_oversize += 1

    def _stream(self, path: str, params=None):
        """목록 안의 받기 하나를 흘려 읽는 응답(StreamRanges가 연다 — 요청 예산·차례를 쓴다)"""
        url, headers = collect_call.stream(self.base_url, self.token, path, params)
        self.request_budget.consume()
        with self._lock:
            self.requests += 1
        self._pacer.acquire()
        return self.client.stream("GET", url, headers=headers, follow_redirects=False)

    def _ranges(self, obj: CollectedObject, path: str, params=None, size: int | None = None) -> None:
        """크기 상한을 넘은 파일: 통째로 받지 않고 같은 받기를 흘려 받는 길을 객체에 단다(스캔이 글이면 조각 검사로 끝까지)"""
        obj.ranges = StreamRanges(lambda: self._stream(path, params), self._oversize, self._failed, size)

    def _get(self, path: str, params=None, *, limit: int | None = None, method: str = "GET"):
        """
        수집 호출 하나(시도마다 예산을 쓴다). 전송 실패·크기 초과는 None

        GitLab이 바쁜 답(시간 초과·연결 끊김·5xx·기다려도 남은 429)이면 그 토큰의 모든 읽기를 잠시 멈추고(지수 대기) GITLAB_BUSY_RETRIES번
        다시 보낸다. 그래도 바쁘면 그 답(전송 실패는 None)을 돌려주고 _read_error가 SERVER_BUSY로 끝낸다

        한계: 연결 자체를 못 하는 실패(이름·방화벽·인증서)는 바쁜 것으로 보지 않는다(다시 보내도 같다)
        """
        for attempt in range(GITLAB_BUSY_RETRIES + 1):
            self.request_budget.consume()
            with self._lock:
                self.requests += 1
            try:
                response = collect_call.send(self.client, method, self.base_url, self.token, path, params=params,
                                             pacer=self._pacer, **({"max_response_bytes": limit} if limit else {}))
            except read_call.ReadCallError:
                raise
            except Exception as exc:
                if _stops(exc):
                    raise
                logger.debug("GitLabCollector._get: %s handled", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
                response = None
                busy = isinstance(exc, _BUSY_ERRORS)
                self._last.too_large = isinstance(exc, HTTPResponseTooLargeError)
            else:
                busy = response.status_code == 429 or response.status_code >= 500
                self._last.too_large = False
            self._last.busy = busy
            if not busy or attempt == GITLAB_BUSY_RETRIES:
                return response
            logger.info("GitLab answered busy; waiting before reading again")
            self._pacer.defer(GITLAB_BUSY_BACKOFF_SECONDS * 2 ** attempt)
        return None

    def _read_error(self, code: str, detail: str) -> CollectorError:
        """읽지 못해 끝낼 오류: 이 스레드의 마지막 읽기가 다시 보내도 바빴으면 SERVER_BUSY, 아니면 code(권한·없음 등)"""
        return CollectorError(SERVER_BUSY if getattr(self._last, "busy", False) else code, detail)

    def _not_found(self, response) -> bool:
        """
        프로젝트 정보가 404인가 — 그러면 이 루트는 실행 실패가 아니라 "프로젝트를 찾지 못함"으로 건너뛴 것으로 센다

        한계: GitLab은 지운 프로젝트와 이 토큰이 볼 수 없는 프로젝트를 똑같이 404로 답한다
        (https://docs.gitlab.com/api/rest/troubleshooting/). 사라졌다고 확실하지 않으니 나열을 완전하다고 하지 않는다 —
        그 위치의 노출은 거두지 않고 운영자가 검사 대상을 다시 고를 때까지 남는다
        """
        if response is None or response.status_code != 404:
            return False
        self.unread_reasons, self.skipped_objects = {PROJECT_NOT_FOUND: 1}, 1
        logger.info("GitLab project not found; skipped")
        return True

    def _selected(self, path: str) -> bool:
        if self.excluded_paths and _under(path, self.excluded_paths):
            return False
        if self.paths and not _under(path, self.paths):
            return False
        return self.exact_paths is None or path in self.exact_paths

    def _entries(self) -> list[dict]:
        """ref를 커밋 하나로 풀고 그 커밋의 트리를 쪽을 따라 끝까지(또는 TREE_MAX까지) 읽음"""
        commit = _json(self._get(f"/projects/{self.project_id}/repository/commits/{quote(self.ref, safe='')}"))
        sha = commit.get("id") if isinstance(commit, dict) else None
        if not isinstance(sha, str) or not _SHA.fullmatch(sha):
            raise self._read_error("GITLAB_TREE_UNAVAILABLE", "commit")
        self.commit_sha = sha
        entries = []
        for page, (_, body, more) in enumerate(_listing(self._get, f"/projects/{self.project_id}/repository/tree",
                                                        {"ref": sha, "recursive": "true", "per_page": PAGE}), 1):
            if not isinstance(body, list):
                if page == 1:
                    raise self._read_error("GITLAB_TREE_UNAVAILABLE", "tree")
                self._failed()
                return entries
            entries += [e for e in body if isinstance(e, dict)]
            if not more:
                break
            if len(entries) >= TREE_MAX:
                self._failed()
                return entries
        self.listing_complete = True
        self.authoritative_listing = not self.paths and not self.excluded_paths and self.exact_paths is None
        return entries

    def collect(self) -> Iterator[CollectedObject]:
        """
        승인 범위 안의 blob을 검사할 객체로 내보냄

        Returns:
            Iterator[CollectedObject]: 경로마다 하나 (lazy면 내용 대신 loader)
        """
        response = self._get(f"/projects/{self.project_id}")
        if self._not_found(response):
            return
        info = _json(response)
        self._project(info)
        exposure = "public" if isinstance(info, dict) and info.get("visibility") == "public" else (
            "internal" if isinstance(info, dict) else "unknown")
        if self.ref == "HEAD" and isinstance(info, dict) and isinstance(info.get("default_branch"), str):
            self.ref = info["default_branch"]
        # 커밋이 없는 저장소: 읽을 파일이 없다(브랜치·트리가 404라 실패로 세면 범위의 다른 프로젝트까지 실행 전체가 실패였다). 스니펫·위키는 읽는다
        empty = isinstance(info, dict) and info.get("empty_repo") is True
        if empty:
            self.listing_complete = True
            self.authoritative_listing = not self.paths and not self.excluded_paths and self.exact_paths is None
        found, blobs = set(), []
        for entry in [] if empty else self._entries():
            path, sha = entry.get("path"), entry.get("id")
            if not isinstance(path, str) or not path or not isinstance(sha, str) or not self._selected(path):
                continue
            if entry.get("type") == "commit":  # 하위 모듈 — 읽지 않는다
                found.add(path)
                self._failed()
                continue
            if entry.get("type") != "blob":
                continue
            found.add(path)
            if not _SHA.fullmatch(sha):
                self._failed()
                continue
            blobs.append((path, sha))
        extras, extras_complete = {}, True
        if self.snippets_wikis and not self.paths and not self.excluded_paths and (
                self.exact_paths is None or any(p.startswith(EXTRA_PREFIX) for p in self.exact_paths)):
            extras, extras_complete = self._extras()
            found |= set(extras)
            if not extras_complete:  # 스니펫·위키 목록을 끝까지 못 읽었으면 이 실행은 지운 것을 확인하지 않는다
                self.authoritative_listing = False
        # 나열은 내보내기 전에 정한다: 도중에 멈춘 실행(예산·시간)도 읽지 않은 경로를 지워진 것으로 보지 않는다
        self.listed_paths = found
        if self.exact_paths is not None:
            missing = {p for p in self.exact_paths - found if self._selected(p)}
            if self.listing_complete:  # 지워진 것이 확인된 경로는 읽기 실패가 아니다(GitHub 수집기와 같다)
                self.confirmed_missing_keys = {p for p in missing if extras_complete or not p.startswith(EXTRA_PREFIX)}
                self._failed(len(missing - self.confirmed_missing_keys))
            else:
                self._failed(len(missing))
        for location, data in extras.items():
            if data is not None:
                yield self._object(location, _git_sha(data), exposure, data)
        if blobs and self.use_archive and not self.paths and not self.excluded_paths and self.exact_paths is None \
                and callable(getattr(self.client, "build_request", None)):
            blobs = yield from self._archive(blobs, exposure)
        for path, sha in blobs:
            # 받다가 크기 상한을 넘으면 _blob이 그 객체에 흘려 받기 길(ranges)을 단다
            big = self._object(path, sha, exposure, None)
            if self.lazy:
                big.loader = lambda sha=sha, path=path, big=big: self._blob(sha, path, obj=big)
                yield big
                continue
            data = self._blob(sha, path, obj=big)
            if data is not None:
                yield self._object(path, sha, exposure, data)
            elif big.ranges is not None:
                yield big

    def _extras(self) -> tuple[dict[str, bytes | None], bool]:
        """
        프로젝트 스니펫 파일과 위키 쪽(위치 /-/snippets/<ID>/<파일>·/-/wikis/<slug> — git 경로는 /로 시작할 수 없어 저장소 경로와
        겹치지 않는다) 가운데 승인 범위의 것의 내용(읽지 못하면 None — 읽지 못한 것으로 센다)과 두 목록을 끝까지 읽었는가.
        403·404는 그 기능을 끈 프로젝트라 빈 목록이다
        """
        out, complete, pid = {}, True, self.project_id
        page = 1
        while True:
            response = self._get(f"/projects/{pid}/snippets", {"per_page": PAGE, "page": page})
            body = _json(response)
            if response is not None and response.status_code in (403, 404):
                break
            if not isinstance(body, list):
                complete = False
                self._failed()
                break
            for snippet in body:
                sid = snippet.get("id") if isinstance(snippet, dict) else None
                for file in (snippet.get("files") or []) if type(sid) is int else ():
                    path = file.get("path") if isinstance(file, dict) else None
                    ref = str(file.get("raw_url") or "").partition("/raw/")[2].partition("/")[0] if path else ""
                    if not isinstance(path, str) or not path or not ref:
                        complete = False
                        self._failed()
                        continue
                    location = f"{EXTRA_PREFIX}snippets/{sid}/{path}"
                    if self._selected(location):
                        out[location] = self._raw(f"/projects/{pid}/snippets/{sid}/files/{quote(unquote(ref), safe='')}/"
                                                  f"{quote(path, safe='').replace('.', '%2E')}/raw")
            following = response.headers.get("x-next-page")
            if (not following.strip()) if following is not None else len(body) < PAGE:
                break
            if page >= EXTRA_PAGES_MAX:
                complete = False
                self._failed()
                break
            page += 1
        response = self._get(f"/projects/{pid}/wikis", {"with_content": "1"}, limit=HTTP_MAX_RESPONSE_BYTES)
        pages = _json(response)
        if response is not None and response.status_code in (403, 404):
            return out, complete
        if not isinstance(pages, list):
            self._failed()
            return out, False
        for wiki in pages:
            slug, content = (wiki.get("slug"), wiki.get("content")) if isinstance(wiki, dict) else (None, None)
            if not isinstance(slug, str) or not slug:
                complete = False
                self._failed()
                continue
            location = f"{EXTRA_PREFIX}wikis/{slug}"
            if not self._selected(location):
                continue
            data = content.encode() if isinstance(content, str) else None
            if data is None or len(data) > self.max_object_bytes:
                self._failed()
                data = None
            out[location] = data
        return out, complete

    def _raw(self, path: str, obj: CollectedObject | None = None) -> bytes | None:
        """파일 원문 하나(크기 상한 — 넘거나 읽지 못하면 None, 읽지 못한 것으로 센다). obj를 주면 상한을 넘는 응답은 실패가 아니라
        그 객체에 흘려 받기 길을 단다(None)"""
        response = self._get(path, limit=self.max_object_bytes)
        if response is None and obj is not None and getattr(self._last, "too_large", False):
            self._ranges(obj, path)
            return None
        if response is None or response.status_code != 200 or len(response.content) > self.max_object_bytes:
            self._failed()
            return None
        return response.content

    def _archive(self, blobs, exposure):
        """
        그 커밋의 압축 파일에서 트리의 blob SHA와 git blob 해시가 같은 파일을 내보내고 남은 (경로, SHA)를 돌려줌 — 해시가 다른 것
        (export-subst)·없는 것(export-ignore)·크기 상한을 넘는 것, Git LFS 포인터(blob으로 읽어 LFS 객체를 받는다), 압축 파일을 못
        받으면 모두(blob으로 읽는다 — 객체는 같다). 압축 파일에는 LFS 객체를 넣지 않게 묻는다(include_lfs_blobs=false — 넣으면
        해시가 달라 버리면서 받는다, 모르는 GitLab은 무시한다)
        """
        from cremore.engine.source.archive_stream_engine import (
            ArchiveUnavailableError,
            archive_blobs,
            origin_of,
        )

        entries = {path: {"sha": sha} for path, sha in blobs}
        url, headers = collect_call.stream(self.base_url, self.token, f"/projects/{self.project_id}/repository/archive.tar.gz",
                                           {"sha": self.commit_sha, "include_lfs_blobs": "false"})

        def request():
            self.request_budget.consume()
            with self._lock:
                self.requests += 1
            self._pacer.acquire()

        done = set()
        try:
            for path, data in archive_blobs(self.client, url, headers, entries, self.max_object_bytes, request,
                                            origins={origin_of(url)}, sized=False):
                if lfs_pointer(data):
                    continue
                done.add(path)
                yield self._object(path, entries[path]["sha"], exposure, data)
        except ArchiveUnavailableError as exc:
            logger.debug("GitLabCollector._archive: %s — reading blobs", exc, extra=STACK_ONLY)
        return [(path, sha) for path, sha in blobs if path not in done]

    def _object(self, path, sha, exposure, data, *, loader=None) -> CollectedObject:
        return CollectedObject(
            ResourceRef(source_type="gitlab", resource=self.project_path or self.project_id, location=path,
                        size=len(data) if data is not None else 0, revision=sha,
                        metadata={"exposure": exposure, "commit_sha": self.commit_sha, "blob_sha": sha, **self._where()}),
            data, loader=loader)

    def _project(self, info) -> None:
        """
        프로젝트 정보의 네임스페이스 경로를 노출 위치의 리소스 이름으로 정한다(GitHub의 '<소유자>/<저장소>'와 같은 자리)

        한계: 프로젝트 이름·그룹을 바꾸면 다음 관측부터 새 경로로 보인다. 노출 행은 프로젝트 번호로 식별해(exposure_resource_id)
        같은 행의 이름이 바뀐다
        """
        path = info.get("path_with_namespace") if isinstance(info, dict) else None
        self.project_path = path if isinstance(path, str) and path else ""
        # GitLab 공개 범위: internal은 인스턴스에 로그인한 모든 사용자(외부 사용자 빼고)가 읽는다 — 화면 말로는 조직 전체(org)
        # (https://docs.gitlab.com/user/public_access/). 위험 판단의 exposure는 그대로 public·internal 둘이다
        self.visibility = _VISIBILITY.get(info.get("visibility")) if isinstance(info, dict) else None

    def _where(self) -> dict:
        """노출 메타데이터의 서버 이름, 원본 링크의 서버 주소(scheme·포트·하위 경로 포함)와 프로젝트 번호(행의 신원·API 호출),
        아는 경우 프로젝트를 볼 수 있는 사람(visibility)"""
        return {"source_instance": self.host, "server_url": self.base_url.removesuffix("/api/v4"), "project_id": self.project_id,
                **({"visibility": self.visibility} if self.visibility else {})}

    def _blob(self, sha: str, path: str = "", commit: str = "", *, obj: CollectedObject | None = None) -> bytes | None:
        """blob 원문 하나. Git LFS 포인터면 그 경로·커밋(기본은 읽는 커밋)의 LFS 객체를 받는다(_lfs). obj를 주면 크기 상한을 넘는
        파일은 그 객체에 흘려 받기 길을 달고 None"""
        data = self._raw(f"/projects/{self.project_id}/repository/blobs/{sha}/raw", obj)
        pointer = lfs_pointer(data) if path else None
        return data if pointer is None else self._lfs(path, commit or self.commit_sha, *pointer, obj=obj)

    def _lfs(self, path: str, commit: str, oid: str, size: int, *, obj: CollectedObject | None = None) -> bytes | None:
        """
        Git LFS 객체 하나의 내용: 원본 파일 API(lfs=true — 포인터 대신 객체)로 크기 상한 안에서 받아 포인터의 sha256·크기와 맞을
        때만 돌려준다. 상한을 넘거나 받지 못하면(객체 저장소로 리디렉션·lfs를 모르는 GitLab이 포인터를 다시 줌·서버에 객체 없음)
        None — 읽지 못한 것으로 세고 까닭 LFS_UNREAD를 남긴다(포인터 글만 읽고 다 읽은 것으로 세지 않는다).
        문서: https://docs.gitlab.com/api/repository_files/#get-raw-file-from-repository
        """
        data = None
        encoded = quote(path, safe="").replace(".", "%2E")
        if size > self.max_object_bytes and obj is not None and _SHA.fullmatch(commit or ""):
            # 한계: 흘려 받는 LFS 객체는 sha256을 맞춰 보지 않는다(받은 길이가 포인터의 크기보다 짧으면 덜 검사다)
            self._ranges(obj, f"/projects/{self.project_id}/repository/files/{encoded}/raw", {"ref": commit, "lfs": "true"},
                         size)
            return None
        if size <= self.max_object_bytes and _SHA.fullmatch(commit or ""):
            response = self._get(f"/projects/{self.project_id}/repository/files/{encoded}/raw",
                                 {"ref": commit, "lfs": "true"}, limit=self.max_object_bytes)
            body = response.content if response is not None and response.status_code == 200 else None
            if body is not None and len(body) == size and hashlib.sha256(body).hexdigest() == oid:
                data = body
        if data is None:
            self._failed()
            with self._lock:
                self.unread_reasons[LFS_UNREAD] = self.unread_reasons.get(LFS_UNREAD, 0) + 1
        return data


def catalog_resources(payload, kind, cid, client, now, budget: RequestBudget, *, progress: dict | None = None,
                      deadline: float | None = None) -> tuple[list[dict], str]:
    """
    연결 그룹의 프로젝트(하위 그룹 포함)를 범위 화면의 리소스로 나열(메타데이터만, CATALOG_MAX_LISTED까지). 보관(archived)
    프로젝트도 넣는다(행의 archived — 읽을 수 있는 사람에게는 노출이라 다른 프로젝트처럼 고를 수 있다)

    나눠 이어 읽기(progress를 주면): 시각 deadline(time.monotonic)을 넘기거나 요청 예산이 거의 다 되면 읽은 행과 다음 쪽 자리를
    progress에 적고 ([], 'PENDING')로 돌아온다 — 호출자가 progress를 저장하고 다음 구간에 같은 progress로 다시 부르면 그 자리부터 읽는다.
    다 읽기 전에는 목록을 내지 않는다(완전성·사라짐 판정은 끝까지 읽은 뒤에만). 쪽 하나를 읽지 못하면(바쁜 서버) 자리를 그대로 두고
    PENDING으로 돌아와 다음 구간이 그 쪽부터 다시 묻는다(LISTING_RETRIES번까지, 넘으면 첫 쪽 실패와 같은 오류). 프로젝트 번호로 겹침을
    거른다: keyset(id_after)은 번호 차례라 사이에 생긴 프로젝트는 뒤에 붙고, 오프셋으로 잇는 GitLab이면 앞 쪽 하나를 다시 읽는다.

    한계: 오프셋으로 잇는 GitLab에서 두 구간 사이에 앞쪽 프로젝트가 한 쪽(100개)보다 많이 지워지면 그만큼 뒤 프로젝트를 놓칠 수 있다

    Returns:
        tuple: (리소스 목록, 'COMPLETE'·'PARTIAL', 나눠 읽는 중이면 'PENDING')
    """
    base, token, host = payload["base_url"], payload.get("token", ""), payload["host"]
    pacer = gitlab_pacer(base, token, payload.get("options"))
    budget.consume()
    group = _json(_send(client, base, token, "/groups/" + quote(payload["group"], safe=""), pacer=pacer))
    if not isinstance(group, dict) or type(group.get("id")) is not int:
        raise CollectorError("GITLAB_GROUP_UNAVAILABLE", "group")

    def get(path, params):
        budget.consume()
        return _send(client, base, token, path, params, pacer=pacer)

    saved = progress if progress is not None and progress.get("group") == group["id"] else {}
    rows_by_id = {row["id"]: row for row in saved.get("rows") or [] if isinstance(row, dict) and type(row.get("id")) is int}
    resume = dict(saved["listing"]) if isinstance(saved.get("listing"), dict) else None
    if resume and resume.get("query") is None:  # 오프셋으로 잇는다: 사이에 앞쪽이 지워져 밀린 행을 놓치지 않게 앞 쪽 하나를 다시
        resume["page"] = max(1, int(resume.get("page") or 1) - 1)
    position = dict(resume or {})

    def pause(retries=0):
        progress.clear()
        progress.update(group=group["id"], listing=position, rows=list(rows_by_id.values()), retries=retries)
        return [], "PENDING"

    # 그룹 프로젝트의 keyset 넘김은 번호 차례(order_by=id)만 된다
    for page, (_, rows, more) in enumerate(_listing(get, f"/groups/{group['id']}/projects",
                                                    {"include_subgroups": "true", "per_page": PAGE},
                                                    {"order_by": "id", "sort": "asc"}, resume=resume, progress=position), 1):
        if not isinstance(rows, list):
            if (progress is not None and (resume or rows_by_id or page > 1)
                    and int(saved.get("retries") or 0) < LISTING_RETRIES):
                return pause(int(saved.get("retries") or 0) + 1)  # 자리는 읽지 못한 쪽 — 다음 구간이 그 쪽부터 다시
            if page == 1 and not rows_by_id:
                raise CollectorError("GITLAB_PROJECT_LIST_FAILED", "projects")
            break
        for row in rows:
            if isinstance(row, dict) and type(row.get("id")) is int and isinstance(row.get("path_with_namespace"), str):
                rows_by_id[row["id"]] = {key: row.get(key) for key in _LISTED_FIELDS}
        if not more:
            return _catalog_rows(rows_by_id, kind, cid, base, host, now), "COMPLETE"
        if len(rows_by_id) >= CATALOG_MAX_LISTED:
            break
        if progress is not None and ((deadline is not None and time.monotonic() >= deadline)
                                     or budget.used >= budget.limit - 2):
            return pause()
    return _catalog_rows(rows_by_id, kind, cid, base, host, now)[:CATALOG_MAX_LISTED], "PARTIAL"


# 목록에서 리소스로 옮기는 프로젝트 칸(나눠 읽는 동안 구간 사이에 저장하는 것도 이것뿐)
_LISTED_FIELDS = ("id", "path_with_namespace", "web_url", "visibility", "default_branch", "last_activity_at", "archived")
# 나눠 읽는 목록에서 한 쪽을 읽지 못했을 때 다음 구간이 다시 묻는 횟수
LISTING_RETRIES = 3


def _catalog_rows(rows_by_id, kind, cid, base, host, now) -> list[dict]:
    """저장해 둔 프로젝트 행(번호 차례)을 범위 화면의 리소스로"""
    return [resource(kind, cid, RESOURCE_TYPE, str(row["id"]), row["path_with_namespace"],
                     row.get("web_url") or f"{base.removesuffix('/api/v4')}/{row['path_with_namespace']}",
                     host, now=now,
                     visibility=str(row.get("visibility") or "").upper() or None,
                     default_branch=row.get("default_branch") or None,
                     last_edited_at=row.get("last_activity_at") or None,
                     archived=row.get("archived"))
            for _id, row in sorted(rows_by_id.items())]


def changes_since(payload, root, cursor, *, http_client, request_budget):
    """
    변경 피드: 승인한 프로젝트 루트 하나에서 cursor(지난번에 본 브랜치 head 커밋) 이후 바뀐 경로

    1. 브랜치 head 커밋(ref가 HEAD면 프로젝트의 기본 브랜치). 커밋이 없는 저장소(empty_repo)는 변경 없음(head EMPTY_HEAD),
       그 뒤 첫 커밋이 들어오면 루트 전체를 처음부터(GITLAB_FIRST_COMMIT)
    2. head가 움직였으면 공통 조상(merge_base)이 지난 커밋인지 본다: 모르는 커밋(400)·공통 조상 없음(404)·다른 조상이면
       다시 쓴 이력이다(기준선부터)
    3. 두 커밋 사이에 바뀐 파일(compare). 시간 초과·너무 큰 응답·읽기 실패·모양 틀림이면 경로를 모른다(루트 전체 변경분)

    Args:
        payload: 자격증명이 풀린 작업 payload (token — 수집용 토큰, base_url)
        root: 범위 root (provider_resource_id = 프로젝트 숫자 ID, ref)
        cursor: 지난 확인의 head 커밋 SHA (처음이면 빈 값)
        http_client: HTTP 클라이언트를 만드는 함수
        request_budget: 공통 요청 예산

    Returns:
        Changes: 새 head cursor와 바뀐 경로(지운·옮긴 파일은 removals와 옛 경로까지), 경로를 모르면 paths=None과 사유

    Raises:
        CollectorError: GITLAB_CHANGES_UNAVAILABLE — head·공통 조상을 읽지 못함(cursor는 그대로, 다음 확인에 다시 묻는다),
            GITLAB_PROJECT_NOT_FOUND — 기본 브랜치를 보려던 프로젝트가 404(지웠거나 옮겼거나 이 토큰이 볼 수 없음)
    """
    from cremore.engine.collector.change_contract_engine import Changes

    project = str(root["provider_resource_id"])
    if not project.isdecimal():
        raise CollectorError("OUT_OF_CONNECTION_SCOPE", "project")
    client, base, token = http_client(), payload["base_url"], payload.get("token", "")
    # 이 토큰의 검사 속도를 따르되, 제어 루프에서 한도 대기를 기다리지는 않는다
    pacer = NoWaitPacer(gitlab_pacer(base, token, payload.get("options")))

    def get(path, params=None, **limits):
        request_budget.consume()
        return _send(client, base, token, f"/projects/{project}{path}", params, pacer=pacer, **limits)

    def project_info():
        response = get("")
        if response is not None and response.status_code == 404:
            raise CollectorError(PROJECT_NOT_FOUND, "project")  # 읽지 못함이 아니라 찾지 못함(지웠거나 옮겼다 — 대상을 다시 고른다)
        return _json(response)

    # 1. 브랜치 head. 커밋이 없는 저장소는 변경 없음이다(실패로 두면 피드 실패가 영원히 남았다) — head는 EMPTY_HEAD
    branch, info = (root.get("ref") or "HEAD").removeprefix("refs/heads/"), None
    if branch == "HEAD":
        info = project_info()
        if isinstance(info, dict) and info.get("empty_repo") is True:
            return Changes(head=EMPTY_HEAD)
        branch = info.get("default_branch") if isinstance(info, dict) else None
        if not isinstance(branch, str) or not branch:
            raise CollectorError(CHANGES_UNAVAILABLE, "project")
    commit = _json(get(f"/repository/commits/{quote(branch, safe='')}"))
    head = commit.get("id") if isinstance(commit, dict) else None
    if not isinstance(head, str) or not _SHA.fullmatch(head):
        info = project_info() if info is None else info
        if isinstance(info, dict) and info.get("empty_repo") is True:
            return Changes(head=EMPTY_HEAD)
        raise CollectorError(CHANGES_UNAVAILABLE, "commit")
    if not cursor or cursor == head:
        return Changes(head=head)
    if cursor == EMPTY_HEAD:  # 빈 저장소에 첫 커밋이 들어왔다: 지난 커밋이 없으니 루트 전체를 처음부터 읽는다
        return Changes(head=head, paths=None, rewritten=True, reason="GITLAB_FIRST_COMMIT")
    # 2. 지난 커밋이 아직 있고 head의 조상인가
    response = get("/repository/merge_base", [("refs[]", cursor), ("refs[]", head)])
    found = _json(response)
    if response is None or response.status_code not in (200, 400, 404) or (
            response.status_code == 200 and not isinstance(found, dict)):
        raise CollectorError(CHANGES_UNAVAILABLE, "merge_base")
    if response.status_code != 200 or found.get("id") != cursor:
        return Changes(head=head, paths=None, rewritten=True, reason="GITLAB_HISTORY_REWRITTEN")
    # 3. 바뀐 파일
    unknown = Changes(head=head, paths=None, reason="GITLAB_COMPARE_INCOMPLETE")
    body = _json(get("/repository/compare", {"from": cursor, "to": head}, max_response_bytes=HTTP_MAX_RESPONSE_BYTES))
    diffs = body.get("diffs") if isinstance(body, dict) else None
    if not isinstance(diffs, list) or body.get("compare_timeout"):
        return unknown
    paths, removals = [], False
    for item in diffs:
        new, old = (item.get("new_path"), item.get("old_path")) if isinstance(item, dict) else (None, None)
        if not (isinstance(new, str) and new and isinstance(old, str) and old):
            return unknown
        paths.append(new)
        if item.get("deleted_file") or item.get("renamed_file"):
            removals = True
            if old != new:
                paths.append(old)
    return Changes(head=head, paths=paths, removals=removals)


def _send(client, base, token, path, params=None, *, pacer=None, **limits):
    """수집 호출 하나(전송 실패·크기 초과는 None, 실행을 끝내는 오류와 기다리지 않는 조절기의 한도는 올린다)"""
    try:
        return collect_call.send(client, "GET", base, token, path, params=params, pacer=pacer, **limits)
    except read_call.ReadCallError:
        raise
    except Exception as exc:
        if _stops(exc):
            raise
        logger.debug("_send: %s handled", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return None
