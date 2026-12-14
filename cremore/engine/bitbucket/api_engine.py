"""
Bitbucket Cloud(REST 2.0)·Data Center(REST 1.0) 읽기 어댑터 — 공유 git_host_collector_sync가 부른다

Cloud(https://developer.atlassian.com/cloud/bitbucket/rest/)
1. 인증: 접근 토큰(워크스페이스·프로젝트·저장소) 또는 사용자 API 토큰을 `Authorization: Bearer`로
   (https://support.atlassian.com/bitbucket-cloud/docs/using-access-tokens/,
   https://support.atlassian.com/bitbucket-cloud/docs/using-api-tokens/ — "Bitbucket also supports Bearer authentication"),
   git은 HTTP Basic `x-token-auth:<토큰>`(두 토큰 모두 받는 고정 사용자 이름). 권한은 저장소 읽기(`repository`·`read:repository:bitbucket`)
2. 나열은 blob SHA를 주지 않는다(`src/<커밋>/?max_depth` — 경로·크기만): 압축 파일(`bitbucket.org/<ws>/<repo>/get/<SHA>.tar.gz`)의
   내용으로 판을 만든다. 속도 상한: 저장소 API 시간당 1,000·원문 5,000·압축 1,500(https://support.atlassian.com/bitbucket-cloud/docs/api-request-limits/)
   — 429는 기다렸다 다시
Data Center(https://developer.atlassian.com/server/bitbucket/rest/v1005/intro/)
1. 인증: HTTP 접근 토큰을 REST·git 모두 `Authorization: Bearer`로, git이 거절하면 한 번 `x-token-auth` Basic으로
   (https://confluence.atlassian.com/bitbucketserver/http-access-tokens-939515499.html). 권한은 프로젝트·저장소 읽기
2. 나열(`files?at=`)은 경로만: 압축 파일(`archive?at=&format=tar.gz&prefix=<저장소>`)의 내용으로 판을 만든다

닫힌 읽기 목록(CALLS)의 GET만 보내고 리다이렉트는 따르지 않는다(LFS 원문의 301은 읽지 못한 것).
"""

from __future__ import annotations

import base64
import re
from email.utils import parseaddr
from urllib.parse import quote

import httpx

from cremore.engine.collector.collector_base_engine import (
    CollectorError,
    RequestBudget,
    request_pacer,
)
from cremore.engine.collector.git_pack_engine import GitAuth
from cremore.engine.source.git_host_collector_sync import (
    REPOSITORY_NOT_FOUND,
    REQUEST_INTERVAL,
    RepoInfo,
    check_address,
)
from cremore.utils.http_client import HTTPResponseTooLargeError, bounded_request

CLOUD_API = "https://api.bitbucket.org/2.0"
CLOUD_WEB = "https://bitbucket.org"
# 저장소 API 시간당 1,000개(속도 상한을 고르지 않은 연결의 기본 간격 — 넘으면 429를 기다린다)
CLOUD_INTERVAL = 1.0
PAGE = 100
DC_PAGE = 1000
TREE_MAX = 100000
JSON_LIMIT = 8 * 1024 * 1024
TOKEN = re.compile(r"[!-~]{8,4096}\Z")
WORKSPACE = re.compile(r"[a-z0-9][a-z0-9_.-]{0,61}\Z")
_SHA = re.compile(r"[0-9a-f]{40}\Z")
_NAME = r"[^/?#]+"
CLOUD_CALLS = (
    re.compile(rf"repositories/{_NAME}\Z"),                                  # 워크스페이스의 저장소
    re.compile(rf"repositories/{_NAME}/{_NAME}\Z"),                          # 저장소 정보
    re.compile(rf"repositories/{_NAME}/{_NAME}/refs/branches/[^?#]+\Z"),     # 브랜치 head
    re.compile(rf"repositories/{_NAME}/{_NAME}/src/[0-9a-f]{{40}}/[^?#]*\Z"),  # 나열·원문
    re.compile(rf"repositories/{_NAME}/{_NAME}/diffstat/[0-9a-f]{{40}}\.\.[0-9a-f]{{40}}\Z"),  # 두 커밋 차이
    re.compile(rf"repositories/{_NAME}/{_NAME}/commits/[0-9a-f]{{40}}\Z"),   # 경로의 마지막 커밋
    re.compile(rf"repositories/{_NAME}/{_NAME}/commits\Z"),                 # 빈 저장소 확인·커밋 범위(include·exclude)
)
_DC_REPO = rf"projects/{_NAME}/repos/{_NAME}"
DC_CALLS = (
    re.compile(r"rest/api/latest/application-properties\Z"),               # 서버 판(인증 없음)
    re.compile(r"rest/api/latest/repos\Z"),                                 # 토큰에 보이는 저장소
    re.compile(rf"rest/api/latest/{_DC_REPO}\Z"),                           # 저장소 정보
    re.compile(rf"rest/api/latest/{_DC_REPO}/default-branch\Z"),            # 기본 브랜치
    re.compile(rf"rest/api/latest/{_DC_REPO}/commits\Z"),                   # head·커밋 범위·경로의 마지막 커밋
    re.compile(rf"rest/api/latest/{_DC_REPO}/files\Z"),                     # 파일 나열
    re.compile(rf"rest/api/latest/{_DC_REPO}/raw/[^?#]+\Z"),                # 원문
    re.compile(rf"rest/api/latest/{_DC_REPO}/compare/changes\Z"),           # 두 커밋 차이
)


def split(repository: str) -> tuple[str, str]:
    """'워크스페이스(또는 프로젝트 키)/저장소'를 둘로(모양이 틀리면 범위 밖)"""
    owner, _, name = repository.partition("/")
    if not owner or not name or "/" in name:
        raise CollectorError("OUT_OF_CONNECTION_SCOPE", "repository")
    return owner, name


def _email(author: dict) -> str | None:
    """작성자 줄('이름 <전자우편>')의 전자우편(없으면 이름)"""
    raw = str(author.get("raw") or "")
    name, address = parseaddr(raw)
    return address or name or None


class _Api:
    """요청 하나의 예산·속도·닫힌 목록(두 판이 함께 쓴다)"""

    calls: tuple = ()

    def __init__(self, client, base: str, token: str, *, budget: RequestBudget | None, interval: float) -> None:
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
        if not any(pattern.fullmatch(relative) for pattern in self.calls):
            raise ValueError("GIT_HOST_CALL_NOT_ALLOWED")
        check_address(self.base)
        headers = {"Accept": "application/json", **({"Authorization": f"Bearer {self.token}"} if auth else {})}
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

    def _raw(self, relative: str, params, limit: int) -> bytes | None:
        """파일 하나(없으면 None — 상한을 넘으면 HTTPResponseTooLargeError, 부르는 쪽이 raw_stream으로 흘려 받는다)"""
        response = self.get(relative, params, limit=limit)
        return response.content if response.status_code == 200 else None

    def _stream(self, relative: str, params):
        """닫힌 목록의 받기 하나를 흘려 받는 응답(크기 상한을 넘는 파일의 조각 검사 — 예산·차례를 쓴다)"""
        if not any(pattern.fullmatch(relative) for pattern in self.calls):
            raise ValueError("GIT_HOST_CALL_NOT_ALLOWED")
        check_address(self.base)
        self.request()
        return self.client.stream("GET", f"{self.base}/{relative}", params=params,
                                  headers={"Authorization": f"Bearer {self.token}"}, follow_redirects=False)


class BitbucketCloudApi(_Api):
    """bitbucket.org 워크스페이스 하나·토큰 하나"""

    calls = CLOUD_CALLS

    def __init__(self, client, workspace: str, token: str, *, budget: RequestBudget | None = None,
                 interval: float = CLOUD_INTERVAL, api: str = CLOUD_API, web: str = CLOUD_WEB) -> None:
        super().__init__(client, api, token, budget=budget, interval=interval)
        self.workspace, self.web = workspace, web

    def _repo(self, repository: str) -> str:
        workspace, name = split(repository)
        if workspace != self.workspace:
            raise CollectorError("OUT_OF_CONNECTION_SCOPE", "workspace")
        return f"repositories/{quote(workspace, safe='')}/{quote(name, safe='')}"

    def info(self, repository: str) -> RepoInfo | None:
        """저장소 정보(기본 브랜치·공개 수준 — bitbucket.org의 공개 저장소는 누구나 읽는다·크기 바이트)"""
        row = self._json(self._repo(repository), missing=REPOSITORY_NOT_FOUND)
        if not isinstance(row, dict):
            return None
        branch = (row.get("mainbranch") or {}).get("name") if isinstance(row.get("mainbranch"), dict) else None
        if not branch:
            # 기본 브랜치가 없다: 커밋 목록이 비었다고 확인될 때만 빈 저장소(아니면 읽지 못함 — 지운 파일로 보지 않는다)
            commits = self._json(self._repo(repository) + "/commits", {"pagelen": 1})
            if not (isinstance(commits, dict) and commits.get("values") == []):
                return None
        size = row.get("size")
        return RepoInfo(default_branch=branch or "", exposure="internal" if row.get("is_private") is not False else "public",
                        size_kib=size // 1024 if type(size) is int else None, empty=not branch)

    def head(self, repository: str, branch: str) -> str | None:
        body = self._json(self._repo(repository) + "/refs/branches/" + quote(branch, safe=""))
        sha = ((body.get("target") or {}).get("hash")) if isinstance(body, dict) else None
        return sha if isinstance(sha, str) and _SHA.fullmatch(sha) else None

    def tree(self, repository: str, sha: str) -> tuple[list[dict], bool]:
        """
        그 커밋의 파일(재귀 나열 — max_depth, 쪽은 next). blob SHA는 없다(None — 압축 파일 내용으로 판을 만든다)

        Raises:
            CollectorError: GIT_HOST_TREE_UNAVAILABLE(첫 쪽을 읽지 못함)
        """
        relative, params, entries = self._repo(repository) + f"/src/{sha}/", {"max_depth": 100, "pagelen": PAGE}, []
        while True:
            body = self._json(relative, params)
            rows = body.get("values") if isinstance(body, dict) else None
            if not isinstance(rows, list):
                if not entries:
                    raise CollectorError("GIT_HOST_TREE_UNAVAILABLE", "tree")
                return entries, False
            for row in rows:
                if isinstance(row, dict) and row.get("type") == "commit_file" and isinstance(row.get("path"), str):
                    size = row.get("size")
                    kind = "commit" if "subrepository" in (row.get("attributes") or []) else "blob"
                    entries.append({"path": row["path"], "type": kind, "sha": None,
                                    "size": size if type(size) is int else None})
            following = body.get("next")
            if not following:
                return entries, True
            if len(entries) >= TREE_MAX or not isinstance(following, str) or "page=" not in following:
                return entries, False
            params = {**params, "page": following.split("page=", 1)[1].split("&", 1)[0]}

    def archive(self, repository: str, sha: str) -> tuple[str, dict]:
        workspace, name = split(repository)
        return (f"{self.web}/{quote(workspace, safe='')}/{quote(name, safe='')}/get/{sha}.tar.gz",
                {"Authorization": f"Bearer {self.token}"})

    def raw(self, repository: str, sha: str, path: str, limit: int) -> bytes | None:
        """그 커밋의 파일 하나(LFS 파일은 301 — 따라가지 않아 None)"""
        return self._raw(self._repo(repository) + f"/src/{sha}/" + quote(path, safe="/"), None, limit)

    def raw_stream(self, repository: str, sha: str, path: str):
        """그 커밋의 파일 하나를 흘려 받는 응답(raw와 같은 호출)"""
        return self._stream(self._repo(repository) + f"/src/{sha}/" + quote(path, safe="/"), None)

    def git_url(self, repository: str) -> str:
        workspace, name = split(repository)
        return f"{self.web}/{quote(workspace, safe='')}/{quote(name, safe='')}.git"

    def git_auth(self) -> GitAuth:
        value = "Basic " + base64.b64encode(f"x-token-auth:{self.token}".encode()).decode()
        return GitAuth(lambda: value, self.pacer)

    def compare(self, repository: str, base: str, head: str, max_commits: int):
        """
        두 커밋 트리의 차이(diffstat `<head>..<base>`, topic=false — 공통 조상이 아닌 두 커밋 그대로). 트리 차이라 다시 쓴 이력도
        빠짐없이 덮는다: 커밋 하나(부모 = base)로 돌려준다. 지난 커밋을 모르면 None
        """
        commits, params = [], {"include": head, "exclude": base, "pagelen": 100}
        while True:  # 지난 커밋 뒤의 커밋(부모 포함) — 지난 커밋이 head의 조상인지 부르는 쪽이 부모로 본다
            try:
                response = self.get(self._repo(repository) + "/commits", params)
            except HTTPResponseTooLargeError:
                return [], False
            if response.status_code == 404:
                return None
            try:
                body = response.json() if response.status_code == 200 else None
            except ValueError:
                body = None
            rows = body.get("values") if isinstance(body, dict) else None
            if not isinstance(rows, list):
                return [], False
            commits += [{"sha": r.get("hash"), "parents": [p.get("hash") for p in r.get("parents") or [] if isinstance(p, dict)],
                         "files": []} for r in rows if isinstance(r, dict)]
            following = body.get("next")
            if not following:
                break
            if len(commits) >= max_commits or not isinstance(following, str) or "page=" not in following:
                return [], False
            params = {**params, "page": following.split("page=", 1)[1].split("&", 1)[0]}
        relative, params, files = self._repo(repository) + f"/diffstat/{head}..{base}", {"topic": "false", "pagelen": 500}, []
        while True:
            try:
                response = self.get(relative, params)
            except HTTPResponseTooLargeError:
                return [], False
            if response.status_code == 404:
                return None
            try:
                body = response.json() if response.status_code == 200 else None
            except ValueError:
                body = None
            rows = body.get("values") if isinstance(body, dict) else None
            if not isinstance(rows, list):
                return [], False
            for row in rows:
                new, old = (row.get("new") or {}), (row.get("old") or {})
                path = new.get("path") or old.get("path")
                if not isinstance(path, str):
                    return [], False
                files.append((path, str(row.get("status") or ""), old.get("path") if old.get("path") != path else None))
            following = body.get("next")
            if not following:
                if commits:
                    commits[0]["files"] = files
                return commits, True
            if not isinstance(following, str) or "page=" not in following or len(files) > max_commits * 100:
                return [], False
            params = {**params, "page": following.split("page=", 1)[1].split("&", 1)[0]}

    def last_change(self, repository: str, sha: str, path: str) -> dict | None:
        body = self._json(self._repo(repository) + f"/commits/{sha}", {"path": path, "pagelen": 1})
        rows = body.get("values") if isinstance(body, dict) else None
        if not isinstance(rows, list) or not rows or not isinstance(rows[0], dict):
            return None
        return {"login": _email(rows[0].get("author") or {}), "at": rows[0].get("date") or None,
                "revision": rows[0].get("hash")}

    def repositories(self, limit: int):
        """
        워크스페이스의 저장소 행(쪽마다, limit개까지) — ([행], 끝까지 읽었는가)

        Raises:
            CollectorError: GIT_HOST_TOKEN_REJECTED(401)·GIT_HOST_SCOPE_MISSING(403)·GIT_HOST_WORKSPACE_NOT_FOUND(404)·
                GIT_HOST_LIST_FAILED
        """
        out, params = [], {"pagelen": PAGE}
        while len(out) < limit:
            response = self.get(f"repositories/{quote(self.workspace, safe='')}", params)
            status = response.status_code
            if status in (401, 403, 404):
                code = {401: "GIT_HOST_TOKEN_REJECTED", 403: "GIT_HOST_SCOPE_MISSING", 404: "GIT_HOST_WORKSPACE_NOT_FOUND"}
                raise CollectorError(code[status], f"HTTP {status}")
            try:
                body = response.json() if status == 200 else None
            except ValueError:
                body = None
            rows = body.get("values") if isinstance(body, dict) else None
            if not isinstance(rows, list):
                if not out:
                    raise CollectorError("GIT_HOST_LIST_FAILED", f"HTTP {status}")
                return out, False
            for row in rows:
                if isinstance(row, dict) and isinstance(row.get("full_name"), str):
                    out.append({"full_name": row["full_name"], "private": row.get("is_private") is not False,
                                "default_branch": (row.get("mainbranch") or {}).get("name"),
                                "html_url": ((row.get("links") or {}).get("html") or {}).get("href"),
                                "updated_at": row.get("updated_on")})
            following = body.get("next")
            if not following:
                return out, True
            if not isinstance(following, str) or "page=" not in following:
                return out, False
            params = {**params, "page": following.split("page=", 1)[1].split("&", 1)[0]}
        return out[:limit], False


class BitbucketDataCenterApi(_Api):
    """Bitbucket Data Center 서버 하나·HTTP 접근 토큰 하나"""

    calls = DC_CALLS

    def __init__(self, client, base: str, token: str, *, budget: RequestBudget | None = None,
                 interval: float = REQUEST_INTERVAL) -> None:
        super().__init__(client, base, token, budget=budget, interval=interval)

    @staticmethod
    def _repo(repository: str) -> str:
        project, slug = split(repository)
        return f"rest/api/latest/projects/{quote(project, safe='')}/repos/{quote(slug, safe='')}"

    def _paged(self, relative: str, params: dict, limit: int):
        """start·limit 쪽을 끝까지(limit개까지) — ([값], 끝까지 읽었는가), 첫 쪽 상태가 200이 아니면 (None, 상태)"""
        out, start = [], 0
        while True:
            try:
                response = self.get(relative, {**params, "start": start})
            except HTTPResponseTooLargeError:
                return (None, 413) if start == 0 else (out, False)
            if response.status_code == 401:
                raise CollectorError("GIT_HOST_TOKEN_REJECTED", "HTTP 401")
            try:
                body = response.json() if response.status_code == 200 else None
            except ValueError:
                body = None
            values = body.get("values") if isinstance(body, dict) else None
            if not isinstance(values, list):
                return (None, response.status_code) if start == 0 else (out, False)
            out += values
            if body.get("isLastPage") is not False:
                return out, True
            following = body.get("nextPageStart")
            if type(following) is not int or following <= start or len(out) >= limit:
                return out, False
            start = following

    def info(self, repository: str) -> RepoInfo | None:
        """저장소 정보(기본 브랜치·공개 수준 — 인증 없이 읽히면 public). 기본 브랜치가 없으면 빈 저장소"""
        row = self._json(self._repo(repository), missing=REPOSITORY_NOT_FOUND)
        if not isinstance(row, dict):
            return None
        branch = self._json(self._repo(repository) + "/default-branch")
        name = branch.get("displayId") if isinstance(branch, dict) else None
        if not isinstance(name, str) or not name:
            # 기본 브랜치를 읽지 못했다: 커밋 목록이 비었다고 확인될 때만 빈 저장소(5xx·404·403·모양 오류는 읽지 못함 — 지운
            # 파일로 보지 않는다)
            commits = self._json(self._repo(repository) + "/commits", {"limit": 1})
            if not (isinstance(commits, dict) and commits.get("values") == []):
                return None
            name = ""
        public = bool(row.get("public") or (row.get("project") or {}).get("public")) and \
            self.get(self._repo(repository), auth=False).status_code == 200
        return RepoInfo(default_branch=name, exposure="public" if public else "internal", empty=not name)

    def head(self, repository: str, branch: str) -> str | None:
        ref = branch if branch.startswith("refs/") or _SHA.fullmatch(branch) else f"refs/heads/{branch}"
        body = self._json(self._repo(repository) + "/commits", {"until": ref, "limit": 1})
        rows = body.get("values") if isinstance(body, dict) else None
        sha = rows[0].get("id") if isinstance(rows, list) and rows and isinstance(rows[0], dict) else None
        return sha if isinstance(sha, str) and _SHA.fullmatch(sha) else None

    def tree(self, repository: str, sha: str) -> tuple[list[dict], bool]:
        """그 커밋의 파일 경로(쪽마다 DC_PAGE). 크기·blob SHA는 없다"""
        values, complete = self._paged(self._repo(repository) + "/files", {"at": sha, "limit": DC_PAGE}, TREE_MAX)
        if values is None:
            raise CollectorError("GIT_HOST_TREE_UNAVAILABLE", "tree")
        return [{"path": path, "type": "blob", "sha": None, "size": None} for path in values if isinstance(path, str)], complete

    def archive(self, repository: str, sha: str) -> tuple[str, dict]:
        _project, slug = split(repository)
        # prefix: 맨 위 폴더 하나(압축 파일 읽기가 첫 경로 구성요소를 뗀다)
        return (f"{self.base}/{self._repo(repository)}/archive?at={sha}&format=tar.gz&prefix={quote(slug, safe='')}",
                {"Authorization": f"Bearer {self.token}"})

    def raw(self, repository: str, sha: str, path: str, limit: int) -> bytes | None:
        return self._raw(self._repo(repository) + "/raw/" + quote(path, safe="/"), {"at": sha}, limit)

    def raw_stream(self, repository: str, sha: str, path: str):
        """그 커밋의 파일 하나를 흘려 받는 응답(raw와 같은 호출)"""
        return self._stream(self._repo(repository) + "/raw/" + quote(path, safe="/"), {"at": sha})

    def git_url(self, repository: str) -> str:
        project, slug = split(repository)
        return f"{self.base}/scm/{quote(project.lower(), safe='~')}/{quote(slug, safe='')}.git"

    def git_auth(self) -> GitAuth:
        """Bearer 먼저(프로젝트·저장소 토큰 — 문서), 거절되면 한 번 x-token-auth Basic"""
        value = {"header": f"Bearer {self.token}"}

        def renew() -> None:
            value["header"] = "Basic " + base64.b64encode(f"x-token-auth:{self.token}".encode()).decode()

        return GitAuth(lambda: value["header"], self.pacer, renew)

    def compare(self, repository: str, base: str, head: str, max_commits: int):
        """
        지난 커밋 뒤 커밋(commits?since=&until= — 부모 포함)과 바뀐 파일(compare/changes?from=<head>&to=<base>).
        지난 커밋을 모르면 None
        """
        commits, done = self._paged(self._repo(repository) + "/commits", {"since": base, "until": head, "limit": 100},
                                    max_commits)
        if commits is None:
            return None if done == 404 else ([], False)
        if not done:
            return [], False
        changes, complete = self._paged(self._repo(repository) + "/compare/changes", {"from": head, "to": base, "limit": 1000},
                                        TREE_MAX)
        if changes is None or not complete:
            return [], False
        files = []
        for change in changes:
            path = ((change.get("path") or {}).get("toString")) if isinstance(change, dict) else None
            if not isinstance(path, str):
                return [], False
            old = (change.get("srcPath") or {}).get("toString")
            status = {"DELETE": "removed", "MOVE": "renamed"}.get(str(change.get("type")), "modified")
            files.append((path, status, old if isinstance(old, str) and old != path else None))
        rows = [{"sha": c.get("id"), "parents": [p.get("id") for p in c.get("parents") or [] if isinstance(p, dict)],
                 "files": []} for c in commits if isinstance(c, dict)]
        if rows:
            rows[0]["files"] = files
        return rows, True

    def last_change(self, repository: str, sha: str, path: str) -> dict | None:
        body = self._json(self._repo(repository) + "/commits", {"path": path, "until": sha, "limit": 1})
        rows = body.get("values") if isinstance(body, dict) else None
        if not isinstance(rows, list) or not rows or not isinstance(rows[0], dict):
            return None
        author, stamp = rows[0].get("author") or {}, rows[0].get("authorTimestamp")
        when = None
        if type(stamp) is int:
            import datetime as _dt

            when = _dt.datetime.fromtimestamp(stamp / 1000, _dt.UTC).isoformat()
        return {"login": author.get("emailAddress") or author.get("name") or None, "at": when, "revision": rows[0].get("id")}

    def repositories(self, limit: int):
        """
        토큰에 보이는 저장소 행 — ([행], 끝까지 읽었는가)

        Raises:
            CollectorError: GIT_HOST_TOKEN_REJECTED(401)·GIT_HOST_SCOPE_MISSING(403)·GIT_HOST_LIST_FAILED
        """
        values, complete = self._paged("rest/api/latest/repos", {"limit": min(DC_PAGE, max(limit, 1))}, limit)
        if values is None:
            raise CollectorError("GIT_HOST_SCOPE_MISSING" if complete == 403 else "GIT_HOST_LIST_FAILED", f"HTTP {complete}")
        out = []
        for row in values:
            project = row.get("project") if isinstance(row, dict) else None
            if isinstance(project, dict) and isinstance(project.get("key"), str) and isinstance(row.get("slug"), str):
                links = ((row.get("links") or {}).get("self") or [{}])
                out.append({"full_name": f"{project['key']}/{row['slug']}", "archived": row.get("archived") is True,
                            "private": not (row.get("public") or project.get("public")),
                            "html_url": links[0].get("href") if links and isinstance(links[0], dict) else None})
        return out[:limit], complete
