"""
Gitea·Forgejo REST API v1 읽기 어댑터(공유 git_host_collector_sync가 부른다 — 두 서버의 API가 같다)

1. 인증: 접근 토큰을 `Authorization: token <토큰>`으로(https://docs.gitea.com/development/api-usage,
   https://forgejo.org/docs/latest/user/api-usage/). git pack 받기는 HTTP Basic(사용자 이름은 쓰지 않는다 — 토큰만 본다)
2. 권한: read:repository 하나(https://docs.gitea.com/development/oauth2-provider#scopes,
   https://forgejo.org/docs/latest/user/token-scope/)
3. 닫힌 읽기 목록(CALLS)의 GET만 보내고 리다이렉트는 따르지 않는다
4. 쪽: 목록은 limit·page(한 쪽 상한은 서버 설정 MAX_RESPONSE_ITEMS — 기본 50), 트리는 per_page 1000(DEFAULT_GIT_TREES_PER_PAGE)·
   page. Forgejo는 마지막 쪽에도 truncated가 참이라 끝은 total_count로 정한다
   (https://docs.gitea.com/administration/config-cheat-sheet)
"""

from __future__ import annotations

import base64
import re
from urllib.parse import quote

import httpx

from cremore.engine.collector.collector_base_engine import (
    CollectorError,
    RequestBudget,
    request_pacer,
)
from cremore.engine.collector.git_pack_engine import GitAuth
from cremore.engine.source.git_host_collector_sync import (
    COMPARE_UNSUPPORTED,
    REPOSITORY_NOT_FOUND,
    REQUEST_INTERVAL,
    RepoInfo,
    check_address,
)
from cremore.utils.http_client import HTTPResponseTooLargeError, bounded_request

PAGE = 50
TREE_PAGE = 1000
TREE_MAX = 100000  # 트리 항목 상한(넘으면 목록을 완전하다고 하지 않는다)
JSON_LIMIT = 8 * 1024 * 1024
TOKEN = re.compile(r"[!-~]{8,256}\Z")
_SHA = re.compile(r"[0-9a-f]{40}\Z")
_REPO = r"repos/[^/?#]+/[^/?#]+"
CALLS = (
    re.compile(r"api/v1/version\Z"),                                 # 서버 판(인증 없음)
    re.compile(r"api/v1/repos/search\Z"),                            # 토큰에 보이는 저장소
    re.compile(rf"api/v1/{_REPO}\Z"),                                # 저장소 정보
    re.compile(rf"api/v1/{_REPO}/branches/[^?#]+\Z"),                # 브랜치 head
    re.compile(rf"api/v1/{_REPO}/git/trees/[0-9a-f]{{40}}\Z"),        # 트리(재귀·쪽)
    re.compile(rf"api/v1/{_REPO}/raw/[^?#]+\Z"),                     # 파일 하나(ref=커밋)
    re.compile(rf"api/v1/{_REPO}/archive/[0-9a-f]{{40}}\.tar\.gz\Z"), # 압축 파일
    re.compile(rf"api/v1/{_REPO}/compare/[0-9a-f]{{40}}\.\.\.[0-9a-f]{{40}}\Z"),  # 두 커밋 비교
    re.compile(rf"api/v1/{_REPO}/commits\Z"),                        # 경로의 마지막 커밋(작성자)
    re.compile(rf"api/v1/{_REPO}/git/commits/[0-9a-f]{{40}}\Z"),     # 커밋 하나가 있는지(비교 API가 없는 판 가르기)
)


def _repo_path(repository: str) -> str:
    owner, _, name = repository.partition("/")
    if not owner or not name or "/" in name:
        raise CollectorError("OUT_OF_CONNECTION_SCOPE", "repository")
    return f"repos/{quote(owner, safe='')}/{quote(name, safe='')}"


def _is_json(response) -> bool:
    """JSON 답인지(Gitea·Forgejo의 401·403은 JSON — 다른 웹 서버의 HTML과 가른다)"""
    return "json" in str(response.headers.get("content-type") or "").lower()


def visibility(row: dict) -> str:
    """저장소 행의 공개 범위: 비공개면 PRIVATE, 소유자(조직·사용자)가 공개가 아니면(limited·private) INTERNAL, 아니면 PUBLIC"""
    if row.get("private"):
        return "PRIVATE"
    owner = row.get("owner") if isinstance(row.get("owner"), dict) else {}
    return "INTERNAL" if row.get("internal") or owner.get("visibility", "public") != "public" else "PUBLIC"


class GiteaApi:
    """서버 하나·토큰 하나의 읽기(요청마다 예산과 속도 조절)"""

    def __init__(self, client, base: str, token: str, *, budget: RequestBudget | None = None,
                 interval: float = REQUEST_INTERVAL) -> None:
        """
        Args:
            client: httpx 호환 클라이언트(리다이렉트를 따르지 않는다)
            base: 정규화한 서버 주소(git_host_collector_sync.server_url)
            token: 접근 토큰
            budget: 실행의 요청 예산(없으면 세지 않는다)
            interval: 요청 간격(초 — 연결 고급 설정의 속도 상한)
        """
        self.client, self.base, self.token = client, base, token
        self.budget = budget or RequestBudget()
        self.pacer = request_pacer(base, "token:" + token, interval)

    def request(self) -> None:
        """요청 하나를 쓰기 전에(압축 파일 받기도): 예산과 차례"""
        self.budget.consume()
        self.pacer.acquire()

    def get(self, relative: str, params=None, *, limit: int = JSON_LIMIT, auth: bool = True):
        """
        닫힌 목록의 GET 하나(429·바쁜 서버는 기다렸다 다시)

        Raises:
            ValueError: 목록에 없는 호출
            CollectorError: GIT_HOST_UNREACHABLE(전송 실패)
            HTTPResponseTooLargeError: 상한을 넘는 응답
        """
        if not any(pattern.fullmatch(relative) for pattern in CALLS):
            raise ValueError("GIT_HOST_CALL_NOT_ALLOWED")
        check_address(self.base)
        headers = {"Accept": "application/json", **({"Authorization": f"token {self.token}"} if auth else {})}
        try:
            return bounded_request(self.client, "GET", f"{self.base}/{relative}", max_response_bytes=limit, retry_429=True,
                                   before_attempt=self.budget.consume, pacer=self.pacer, params=params, headers=headers,
                                   follow_redirects=False)
        except (httpx.HTTPError, OSError) as exc:  # 전송 오류 문구에 주소가 실릴 수 있어 이름만
            raise CollectorError("GIT_HOST_UNREACHABLE", type(exc).__name__) from None

    def _json(self, relative: str, params=None, *, auth: bool = True, missing: str | None = None):
        """200 응답의 JSON(아니면 None — 토큰 거절은 GIT_HOST_TOKEN_REJECTED, missing을 주면 404는 그 코드의 CollectorError)"""
        try:
            response = self.get(relative, params, auth=auth)
        except HTTPResponseTooLargeError:
            return None
        if auth and response.status_code == 401:
            raise CollectorError("GIT_HOST_TOKEN_REJECTED", "HTTP 401")
        if missing and response.status_code == 404:
            raise CollectorError(missing, "HTTP 404")
        if response.status_code != 200:
            return None
        try:
            return response.json()
        except (ValueError, RecursionError):
            return None

    def _public_or_token(self, relative: str):
        """인증 없이 묻고, 로그인해야 보이는 서버(REQUIRE_SIGNIN_VIEW — 401·403 JSON)면 토큰을 붙여 다시"""
        response = self.get(relative, auth=False)
        if response.status_code in (401, 403) and _is_json(response):
            response = self.get(relative)
        return response

    def version(self) -> str | None:
        """서버 판(/api/v1/version의 version), Gitea·Forgejo API가 아니면 None"""
        try:
            body = self._public_or_token("api/v1/version").json()
        except (ValueError, AttributeError, HTTPResponseTooLargeError):
            return None
        version = body.get("version") if isinstance(body, dict) else None
        return version if isinstance(version, str) else None

    def info(self, repository: str) -> RepoInfo | None:
        """저장소 정보(기본 브랜치·공개 수준·크기 KiB·빈 저장소). 공개로 보이면 인증 없이 다시 읽어 정말 열려 있는지 본다
        (로그인해야 보이는 서버 설정 REQUIRE_SIGNIN_VIEW)"""
        row = self._json("api/v1/" + _repo_path(repository), missing=REPOSITORY_NOT_FOUND)
        if not isinstance(row, dict) or not isinstance(row.get("default_branch"), str):
            return None
        public = visibility(row) == "PUBLIC" and self.get("api/v1/" + _repo_path(repository), auth=False).status_code == 200
        size = row.get("size")
        return RepoInfo(default_branch=row["default_branch"], exposure="public" if public else "internal",
                        size_kib=size if type(size) is int else None, empty=row.get("empty") is True)

    def head(self, repository: str, branch: str) -> str | None:
        """브랜치 head 커밋 SHA(읽지 못하면 None)"""
        body = self._json("api/v1/" + _repo_path(repository) + "/branches/" + quote(branch, safe=""))
        sha = (body.get("commit") or {}).get("id") if isinstance(body, dict) else None
        return sha if isinstance(sha, str) and _SHA.fullmatch(sha) else None

    def tree(self, repository: str, sha: str) -> tuple[list[dict], bool]:
        """
        그 커밋의 트리 전체(재귀, 쪽마다 TREE_PAGE). 끝은 total_count로 정한다

        Returns:
            tuple: ([{path, type(blob·commit·tree), sha, size}], 끝까지 읽었는가)

        Raises:
            CollectorError: GIT_HOST_TREE_UNAVAILABLE(첫 쪽을 읽지 못함)
        """
        entries, seen, page = [], set(), 1
        while True:
            body = self._json("api/v1/" + _repo_path(repository) + f"/git/trees/{sha}",
                              {"recursive": "true", "per_page": TREE_PAGE, "page": page})
            rows = body.get("tree") if isinstance(body, dict) else None
            if not isinstance(rows, list):
                if page == 1:
                    raise CollectorError("GIT_HOST_TREE_UNAVAILABLE", "tree")
                return entries, False
            before = len(entries)
            for r in rows:  # 같은 쪽을 되풀이해 주는 서버: 경로로 중복을 거른다(끝은 거른 개수로 센다)
                if isinstance(r, dict) and r.get("path") not in seen:
                    seen.add(r.get("path"))
                    entries.append({"path": r.get("path"), "type": r.get("type"), "sha": r.get("sha"),
                                    "size": r.get("size") if type(r.get("size")) is int else None})
            total = body.get("total_count")
            # 끝은 받은 개수로 정한다: 서버가 쪽 크기를 줄일 수 있고(DEFAULT_GIT_TREES_PER_PAGE), Forgejo는 마지막 쪽에도
            # truncated가 참이다. total_count가 없는 옛 서버는 truncated와 빈 쪽으로
            if type(total) is int:
                if len(entries) >= total:
                    return entries, True
                if len(entries) == before:  # 빈 쪽이거나 새 항목이 없는 쪽(같은 쪽을 되풀이): 끝까지 읽지 못했다
                    return entries, False
            elif not rows or not body.get("truncated"):
                return entries, True
            if len(entries) >= TREE_MAX:
                return entries, False
            page += 1

    def archive(self, repository: str, sha: str) -> tuple[str, dict]:
        """그 커밋의 압축 파일 주소와 머리"""
        return (f"{self.base}/api/v1/{_repo_path(repository)}/archive/{sha}.tar.gz",
                {"Authorization": f"token {self.token}"})

    def raw(self, repository: str, sha: str, path: str, limit: int) -> bytes | None:
        """
        그 커밋의 파일 하나(LFS면 포인터). 없으면 None

        Raises:
            HTTPResponseTooLargeError: 상한을 넘는 파일(부르는 쪽이 raw_stream으로 흘려 받는다)
        """
        response = self.get("api/v1/" + _repo_path(repository) + "/raw/" + quote(path, safe="/"), {"ref": sha}, limit=limit)
        return response.content if response.status_code == 200 else None

    def raw_stream(self, repository: str, sha: str, path: str):
        """그 커밋의 파일 하나를 흘려 받는 응답(raw와 같은 호출 — 크기 상한을 넘는 파일의 조각 검사, 예산·차례를 쓴다)"""
        relative = "api/v1/" + _repo_path(repository) + "/raw/" + quote(path, safe="/")
        if not any(pattern.fullmatch(relative) for pattern in CALLS):
            raise ValueError("GIT_HOST_CALL_NOT_ALLOWED")
        check_address(self.base)
        self.request()
        return self.client.stream("GET", f"{self.base}/{relative}", params={"ref": sha},
                                  headers={"Authorization": f"token {self.token}"}, follow_redirects=False)

    def git_url(self, repository: str) -> str:
        """git 저장소 주소(자격증명 없음)"""
        owner, _, name = repository.partition("/")
        return f"{self.base}/{quote(owner, safe='')}/{quote(name, safe='')}.git"

    def git_auth(self) -> GitAuth:
        """git pack 받기: HTTP Basic(사용자 이름은 서버가 보지 않는다 — 토큰만)"""
        value = "Basic " + base64.b64encode(f"cremore:{self.token}".encode()).decode()
        return GitAuth(lambda: value, self.pacer)

    def compare(self, repository: str, base: str, head: str, max_commits: int):
        """
        두 커밋 사이 커밋과 그 커밋이 바꾼 파일

        Returns:
            tuple | None: ([{sha, parents, files: [(경로, 상태, 옛 경로)]}], 다 받았는가), 지난 커밋을 모르면 None
        """
        try:
            response = self.get("api/v1/" + _repo_path(repository) + f"/compare/{base}...{head}")
        except HTTPResponseTooLargeError:
            return [], False
        if response.status_code == 404:
            # 비교 API는 Gitea 1.22부터다: 지난 커밋이 있는데 비교가 404면 API가 없는 판(다시 쓴 이력이 아니다). 판 문자열은
            # Gitea("1.21.11")·Forgejo("11.0.16+gitea-1.22.0") 모양이 달라 보지 않고 커밋으로 가른다
            try:
                known = self.get("api/v1/" + _repo_path(repository) + f"/git/commits/{base}",
                                 {"stat": "false", "verification": "false", "files": "false"}).status_code == 200
            except HTTPResponseTooLargeError:  # 답이 크다는 것은 그 커밋이 있다는 것(변경 피드를 멈추지 않는다)
                known = True
            return COMPARE_UNSUPPORTED if known else None
        try:
            body = response.json() if response.status_code == 200 else None
        except ValueError:
            body = None
        rows = body.get("commits") if isinstance(body, dict) else None
        if not isinstance(rows, list):
            return [], False
        commits = []
        for row in rows:
            files = row.get("files") if isinstance(row, dict) else None
            if not isinstance(files, list):
                return [], False
            commits.append({"sha": row.get("sha"),
                            "parents": [p.get("sha") for p in row.get("parents") or [] if isinstance(p, dict)],
                            "files": [(f["filename"], str(f.get("status") or ""), f.get("previous_filename"))
                                      for f in files if isinstance(f, dict) and isinstance(f.get("filename"), str)]})
        total = body.get("total_commits")
        return commits, len(commits) <= max_commits and (type(total) is not int or total == len(commits))

    def last_change(self, repository: str, sha: str, path: str) -> dict | None:
        """그 커밋에서 그 경로를 마지막으로 바꾼 커밋의 작성자({login, at, revision}), 없으면 None"""
        rows = self._json("api/v1/" + _repo_path(repository) + "/commits",
                          {"sha": sha, "path": path, "limit": 1, "stat": "false", "verification": "false",
                           "files": "false"})
        if not isinstance(rows, list) or not rows or not isinstance(rows[0], dict):
            return None
        author = ((rows[0].get("commit") or {}).get("author") or {})
        return {"login": author.get("email") or author.get("name") or None, "at": author.get("date") or None,
                "revision": rows[0].get("sha")}

    def repositories(self, limit: int):
        """
        토큰에 보이는 저장소 행(쪽마다, limit개까지)

        Returns:
            tuple: ([저장소 행], 끝까지 읽었는가)

        Raises:
            CollectorError: GIT_HOST_TOKEN_REJECTED(401)·GIT_HOST_SCOPE_MISSING(403)·GIT_HOST_LIST_FAILED(첫 쪽)
        """
        out, page, seen = [], 1, 0
        while len(out) < limit:
            response = self.get("api/v1/repos/search", {"limit": PAGE, "page": page})
            if response.status_code == 401:
                raise CollectorError("GIT_HOST_TOKEN_REJECTED", "HTTP 401")
            if response.status_code == 403:
                raise CollectorError("GIT_HOST_SCOPE_MISSING", "HTTP 403")
            try:
                rows = response.json().get("data") if response.status_code == 200 else None
            except (ValueError, AttributeError):
                rows = None
            if not isinstance(rows, list):
                if page == 1:
                    raise CollectorError("GIT_HOST_LIST_FAILED", f"HTTP {response.status_code}")
                return out, False
            out += [row for row in rows if isinstance(row, dict) and isinstance(row.get("full_name"), str)]
            seen += len(rows)
            # 끝: x-total-count(받은 행 수가 닿음) 또는 빈 쪽 — 서버의 쪽 상한(MAX_RESPONSE_ITEMS)이 PAGE보다 작을 수 있다
            total = response.headers.get("x-total-count")
            if not rows or (total is not None and str(total).isdecimal() and seen >= int(total)):
                return out, True
            page += 1
        return out[:limit], False
