"""
노출된 파일에 대해 GitHub가 알려 주는 것 (cremore.service.ownership_service)

소스 연결 자신의 자격증명으로, 검사가 읽은 커밋 기준으로 읽는다. 아무것도 쓰지 않는다.

1. CODEOWNERS 파일 (GitHub가 찾는 순서대로 .github/, 루트, docs/ 중 처음 것)
2. 그 경로의 커밋 한 페이지 (파일을 마지막으로 바꾼 커밋)
3. 저장소를 읽을 수 있는 사람: 저장소 collaborator 최대 MAX_MEMBER_PAGES 페이지와 각자의 역할
   (외부 collaborator, 팀·조직 기본 권한으로 들어온 멤버, 소유자)
"""

from __future__ import annotations

import logging
import re
from urllib.parse import quote

from cremore.config import (
    GITHUB_API_URL,
    GITHUB_API_VERSION,
    GITHUB_CODEOWNERS_MAX_BYTES,
    GITHUB_FILE_CONTEXT_RESPONSE_MAX_BYTES,
    GITHUB_MEMBER_PAGE_SIZE,
)
from cremore.config import GITHUB_MEMBER_MAX_PAGES as MAX_MEMBER_PAGES
from cremore.config import GITHUB_MEMBER_PAGE_SIZE as MAX_MEMBER_PAGE
from cremore.engine.github.http_request_engine import bounded_request
from cremore.utils.http_client import HTTPResponseTooLargeError
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

CODEOWNERS = (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS")
MAX_CODEOWNERS_BYTES = GITHUB_CODEOWNERS_MAX_BYTES
_REPOSITORY = re.compile(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}")
_SHA = re.compile(r"[0-9a-f]{40,64}")
_ROLES = ("admin", "maintain", "write", "triage", "read")


class _Reader:
    """소스 연결 자격증명으로 GitHub GET을 보내고 요청 수를 셈"""

    def __init__(self, payload, client):
        self.client, self.base = client, str(payload.get("base_url") or GITHUB_API_URL).rstrip("/")
        self.token, self.requests = payload.get("token", ""), 0

    def get(self, route, params=None, *, raw=False):
        """GET 하나

        Args:
            route: GitHub API 기준 주소 뒤에 붙일 경로.
            params: 선택적 쿼리 매개변수.
            raw: True이면 JSON 대신 원문 바이트를 요청한다.

        Returns:
            tuple: (status, body), 200이면 JSON(raw면 bytes), 아니면 (HTTP 상태, None),
            전송 실패·토큰 없음은 (0, None), 크기 한도를 넘으면 (413, None)
        """
        token = self.token() if callable(self.token) else self.token
        if not token:
            return 0, None
        self.requests += 1
        headers = {"Authorization": "Bearer " + token, "X-GitHub-Api-Version": GITHUB_API_VERSION,
                   "Accept": "application/vnd.github.raw" if raw else "application/vnd.github+json"}
        try:
            response = bounded_request(self.client, "GET", self.base + route, params=params, headers=headers,
                                       follow_redirects=False,
                                       max_response_bytes=MAX_CODEOWNERS_BYTES if raw else GITHUB_FILE_CONTEXT_RESPONSE_MAX_BYTES)
        except HTTPResponseTooLargeError:
            logger.debug("get: operation could not complete", exc_info=True, extra=STACK_ONLY)
            return 413, None
        except Exception as exc:  # 전송 실패는 상태로만 남기고 문구는 남기지 않는다
            logger.debug("_Reader.get: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            return 0, None
        if response.status_code != 200:
            return response.status_code, None
        if raw:
            return 200, response.content
        try:
            return 200, response.json()
        except ValueError:
            logger.debug("get: operation could not complete", exc_info=True, extra=STACK_ONLY)
            return 0, None


def _status(code):
    return "NOT_FOUND_OR_NOT_VISIBLE" if code == 404 else "FORBIDDEN" if code in (401, 403) else "UNAVAILABLE"


def _codeowners(reader, repository, ref):
    """CODEOWNERS 파일을 GitHub가 찾는 순서로 읽음 (크기 한도를 넘으면 TRUNCATED)"""
    for path in CODEOWNERS:
        code, body = reader.get(f"/repos/{repository}/contents/{quote(path)}", {"ref": ref} if ref else None, raw=True)
        if code == 404:
            continue
        if code == 413:
            return {"status": "TRUNCATED", "path": path}
        if code != 200:
            return {"status": _status(code)}
        return {"status": "OBSERVED", "path": path, "text": body.decode("utf-8", "replace")}
    return {"status": "NO_CODEOWNERS"}


def _last_commit(reader, repository, path, ref):
    """경로를 마지막으로 바꾼 커밋의 작성자·시각"""
    code, rows = reader.get(f"/repos/{repository}/commits", {"path": path, "per_page": 1, **({"sha": ref} if ref else {})})
    if code != 200:
        return {"status": _status(code)}
    if not isinstance(rows, list) or not rows or not isinstance(rows[0], dict):
        return {"status": "NOT_FOUND_OR_NOT_VISIBLE"}
    row = rows[0]
    commit = row.get("commit") if isinstance(row.get("commit"), dict) else {}
    author = commit.get("author") if isinstance(commit.get("author"), dict) else {}
    account = row.get("author") if isinstance(row.get("author"), dict) else {}
    return {"status": "OBSERVED", "name": author.get("name"), "email": author.get("email"), "login": account.get("login"),
            "at": author.get("date"), "commit": row.get("sha") if isinstance(row.get("sha"), str) else None}


def _role(row):
    """collaborator 행의 역할 (role_name, 없으면 permissions에서 가장 높은 것)"""
    if row.get("role_name") in _ROLES:
        return row["role_name"]
    permissions = row.get("permissions") if isinstance(row.get("permissions"), dict) else {}
    return next((name for name in ("admin", "maintain", "push", "triage", "pull") if permissions.get(name) is True), None)


def _audience(reader, repository):
    """저장소 공개 범위와 한계 (public·internal이면 읽을 수 있는 사람을 모두 나열할 수 없다)"""
    code, body = reader.get(f"/repos/{repository}")
    visibility = body.get("visibility") if code == 200 and isinstance(body, dict) else None
    if visibility not in ("public", "internal", "private"):
        return {"visibility": "UNKNOWN", "limitations": ["VISIBILITY_UNAVAILABLE"]}
    limitation = {"public": "PUBLIC_ACCESS_NOT_ENUMERATED", "internal": "INTERNAL_ACCESS_NOT_ENUMERATED"}.get(visibility)
    return {"visibility": visibility.upper(), "limitations": [limitation] if limitation else []}


def _collaborators(reader, repository, *, start_page=1):
    """저장소 collaborator를 start_page부터 페이지 한도까지 읽음 (남은 페이지가 있으면 next_page)"""
    if isinstance(start_page, bool) or not isinstance(start_page, int) or not 1 <= start_page <= MAX_MEMBER_PAGE:
        raise ValueError("INVALID_MEMBER_PAGE")
    result = {"basis": "GITHUB_REPOSITORY_COLLABORATORS", "evidence_kind": "PROVIDER_COLLABORATORS",
              **_audience(reader, repository)}
    people, seen, malformed = [], set(), False
    for page in range(start_page, min(start_page + MAX_MEMBER_PAGES, MAX_MEMBER_PAGE + 1)):
        if page > 1 and "PAGED_LIST_NOT_ATOMIC" not in result["limitations"]:
            result["limitations"].append("PAGED_LIST_NOT_ATOMIC")
        code, rows = reader.get(f"/repos/{repository}/collaborators", {"affiliation": "all", "per_page": GITHUB_MEMBER_PAGE_SIZE, "page": page})
        if code != 200 or not isinstance(rows, list):
            result["limitations"].append("MEMBER_PAGE_UNAVAILABLE")
            return {**result, "status": _status(code) if code != 200 else "UNAVAILABLE", "truncated": True,
                    **({"people": people} if people else {})}
        malformed = malformed or len(rows) > GITHUB_MEMBER_PAGE_SIZE
        for row in rows[:GITHUB_MEMBER_PAGE_SIZE]:
            if (not isinstance(row, dict) or not isinstance(row.get("login"), str)
                    or not 0 < len(row["login"]) <= 128):
                malformed = True
                continue
            login, role = row["login"], _role(row)
            if login.casefold() in seen:
                continue
            seen.add(login.casefold())
            people.append({"login": login, "role": role,
                           "principal_kind": {"User": "USER", "Bot": "SERVICE_PRINCIPAL"}.get(row.get("type"), "UNKNOWN")
                           if isinstance(row.get("type"), str) else "UNKNOWN",
                           "read_access": "REPORTED" if role else "UNKNOWN"})
        if malformed and "MALFORMED_MEMBER_ROWS" not in result["limitations"]:
            result["limitations"].append("MALFORMED_MEMBER_ROWS")
        if len(rows) < GITHUB_MEMBER_PAGE_SIZE:
            return {**result, "status": "OBSERVED", "people": people, "truncated": malformed}
    result["limitations"].append("MEMBER_PAGE_LIMIT")
    return {**result, "status": "OBSERVED", "people": people, "truncated": True,
            "next_page": page + 1 if page < MAX_MEMBER_PAGE else None}


def read(payload, location, *, http_client, members=True, member_page=1) -> dict:
    """
    노출 위치 하나의 CODEOWNERS·마지막 커밋·구성원

    Args:
        payload: 자격증명이 풀린 작업 payload (token·base_url)
        location: 노출 위치 (repository 'owner/repo', path, commit)
        http_client: HTTP 클라이언트
        members: 구성원도 읽을지
        member_page: 구성원 시작 페이지 (1보다 크면 구성원만 읽는다)

    Returns:
        dict: codeowners·author(·members), 저장소·경로 형식이 맞지 않으면 codeowners·author가 UNSUPPORTED
    """
    repository, path = location.get("repository") or "", location.get("path") or ""
    if not _REPOSITORY.fullmatch(repository) or not path:
        return {"codeowners": {"status": "UNSUPPORTED"}, "author": {"status": "UNSUPPORTED"}}
    ref = location.get("commit") if _SHA.fullmatch(str(location.get("commit") or "")) else ""
    reader = _Reader(payload, http_client)
    # 1. CODEOWNERS, 2. 마지막 커밋 (구성원의 다음 페이지만 읽을 때는 건너뛴다)
    out = {} if member_page > 1 else {
        "codeowners": _codeowners(reader, repository, ref), "author": _last_commit(reader, repository, path, ref)}
    # 3. 저장소를 읽을 수 있는 사람
    if members:
        out["members"] = _collaborators(reader, repository, start_page=member_page)
    return out
