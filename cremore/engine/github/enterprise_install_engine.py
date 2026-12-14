"""
엔터프라이즈의 조직들과 CreMore GitHub App 설치 읽기

엔터프라이즈 계정에 설치한 App이 엔터프라이즈 권한 "Enterprise organization installations"(read)를 가지면 엔터프라이즈의
조직 목록을 읽을 수 있다(GET /enterprises/{enterprise}/apps/installable_organizations). CreMore는 조직에 App을 설치하지
않는다 — 연결한 서비스에 쓰기 호출을 하지 않는다. 조직마다의 설치는 운영자가 GitHub 화면에서 하고, CreMore는 이미 설치된
조직만 연결한다.

1. 소유자가 엔터프라이즈 설정에서 internal App을 직접 만든다
2. 엔터프라이즈 소유자가 그 권한을 더하고 App을 엔터프라이즈 계정과 연결할 조직에 설치
3. 엔터프라이즈 설치가 조직을 나열하고, App 설치 목록(GET /app/installations)으로 설치된 조직을 가린다

소유자는 GitHub에서 App의 권한을 정하고 설치한다.
여기의 호출은 모두 App의 JWT나 엔터프라이즈 설치의 수명 짧은 토큰을 쓰며, 토큰은 메모리에만 두고 쓴 뒤 폐기한다.
페이지 한도(MAX_PAGES)보다 긴 목록은 완전한 목록으로 읽지 않고 GITHUB_LIST_TRUNCATED로 멈춘다.
"""

from __future__ import annotations

import logging
import re
import time
from urllib.parse import quote

import httpx

from cremore.config import (
    GITHUB_API_VERSION,
    GITHUB_ENTERPRISE_CONNECT_TIMEOUT_SECONDS,
    GITHUB_ENTERPRISE_REQUEST_TIMEOUT_SECONDS,
    GITHUB_INSTALLATION_PAGE_SIZE,
    GITHUB_SETUP_RESPONSE_MAX_BYTES,
)
from cremore.config import GITHUB_ENTERPRISE_INSTALL_MAX_PAGES as MAX_PAGES
from cremore.engine.github.app_auth_engine import (
    GitHubAppTokenSource,
    GitHubAuthError,
    app_assertion,
    app_identity,
)
from cremore.engine.github.host_engine import api_base
from cremore.engine.github.http_request_engine import bounded_request
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

_HEADERS = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": GITHUB_API_VERSION}
_LOGIN = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?")
_SLUG = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,98}[a-z0-9])?")
_TIMEOUT = httpx.Timeout(GITHUB_ENTERPRISE_REQUEST_TIMEOUT_SECONDS, connect=GITHUB_ENTERPRISE_CONNECT_TIMEOUT_SECONDS)  # 호출 하나의 한도. 나머지는 작업자 tick 예산이 묶는다


def _name(value, pattern, code) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise GitHubAuthError(code)
    return value


def _call(client, method, url, bearer, **kwargs):
    """bearer로 요청 하나를 보냄 (전송 오류는 코드로만 알린다)"""
    try:
        return bounded_request(client, method, url, headers={**_HEADERS, "Authorization": "Bearer " + bearer},
                               max_response_bytes=GITHUB_SETUP_RESPONSE_MAX_BYTES, follow_redirects=False, timeout=_TIMEOUT, **kwargs)
    except Exception:
        logger.warning("_call: operation could not complete", exc_info=True, extra=STACK_ONLY)
        raise GitHubAuthError("GITHUB_APP_UNAVAILABLE") from None


def _refused(response) -> GitHubAuthError:
    status = response.status_code
    if status in (401, 403):
        # 엔터프라이즈에 설치되지 않았거나 "Enterprise organization installations: read" 권한이 없다
        return GitHubAuthError("GITHUB_ENTERPRISE_PERMISSION_REQUIRED")
    if status == 404:
        return GitHubAuthError("GITHUB_ENTERPRISE_NOT_FOUND")  # 이 호스트에 그 엔터프라이즈가 없거나 API가 없는 서버다
    return GitHubAuthError("GITHUB_APP_UNAVAILABLE")


def _pages(client, url, bearer, pick, deadline=None):
    """목록 API를 페이지마다 읽어 행을 차례로 내보냄 (마감·페이지 한도를 넘으면 멈춘다)"""
    for page in range(1, MAX_PAGES + 1):
        if deadline is not None and page > 1 and time.monotonic() > deadline:
            raise GitHubAuthError("GITHUB_TOO_SLOW")  # 나머지는 다음 tick에 읽는다
        response = _call(client, "GET", url, bearer, params={"per_page": GITHUB_INSTALLATION_PAGE_SIZE, "page": page})
        if response.status_code != 200:
            raise _refused(response)
        try:
            rows = pick(response.json())
        except (ValueError, TypeError, KeyError, AttributeError):
            logger.debug("_pages: operation could not complete", exc_info=True, extra=STACK_ONLY)
            raise GitHubAuthError("GITHUB_APP_RESPONSE_MALFORMED") from None
        if not isinstance(rows, list):
            raise GitHubAuthError("GITHUB_APP_RESPONSE_MALFORMED")
        yield from rows
        if len(rows) < GITHUB_INSTALLATION_PAGE_SIZE:
            return
    # 잘린 목록은 "거기 설치되지 않음"으로 읽혀 잘못 보고하게 된다. 대신 멈춘다
    raise GitHubAuthError("GITHUB_LIST_TRUNCATED")


def app(client, host, app_id, private_key_base64) -> dict:
    """
    키가 서명하는 App (GET /app)

    Args:
        client: HTTP 클라이언트
        host: GitHub 호스트
        app_id: App ID 또는 Client ID
        private_key_base64: Base64로 감싼 PEM 개인키

    Returns:
        dict: app_identity가 줄인 App 신원 (client_id·slug가 반드시 있다)
    """
    response = _call(client, "GET", f"{api_base(host)}/app", app_assertion(app_id, private_key_base64))
    if response.status_code != 200:
        raise GitHubAuthError("GITHUB_APP_REJECTED" if response.status_code in (401, 403, 404) else "GITHUB_APP_UNAVAILABLE")
    try:
        found = app_identity(response.json(), app_id)
    except ValueError:
        logger.debug("app: operation could not complete", exc_info=True, extra=STACK_ONLY)
        raise GitHubAuthError("GITHUB_APP_RESPONSE_MALFORMED") from None
    if not found["client_id"] or not _SLUG.fullmatch(found["slug"] or ""):
        raise GitHubAuthError("GITHUB_APP_RESPONSE_MALFORMED")
    return found


def installations(client, host, app_id, private_key_base64, deadline=None) -> dict:
    """
    App이 설치된 곳 (GET /app/installations)

    Args:
        client: HTTP 클라이언트
        host: GitHub 호스트
        app_id: App ID 또는 Client ID
        private_key_base64: Base64로 감싼 PEM 개인키
        deadline: time.monotonic 기준 마감 (넘으면 GITHUB_TOO_SLOW)

    Returns:
        dict: {"enterprises": {slug(소문자): 설치 ID}, "organizations": {login(소문자): 설치 ID}}
    """
    out = {"enterprises": {}, "organizations": {}}
    assertion = app_assertion(app_id, private_key_base64)
    for row in _pages(client, f"{api_base(host)}/app/installations", assertion, lambda body: body, deadline):
        account = row.get("account") if isinstance(row, dict) else None
        if not isinstance(account, dict) or type(row.get("id")) is not int or row["id"] < 1:
            continue
        slug, login = account.get("slug"), account.get("login")
        if str(row.get("target_type") or "").casefold() == "enterprise" and isinstance(slug, str) and _LOGIN.fullmatch(slug):
            out["enterprises"][slug.lower()] = str(row["id"])
        elif str(row.get("target_type") or "").casefold() == "organization" and isinstance(login, str) and _LOGIN.fullmatch(login):
            out["organizations"][login.lower()] = str(row["id"])
    return out


def enterprise_token(client_factory, host, app_id, installation_id, private_key_base64) -> str:
    """
    아래 호출에 쓸 App 엔터프라이즈 설치의 토큰 (다 쓰면 revoke한다)

    Args:
        client_factory: HTTP 클라이언트를 만드는 함수
        host: GitHub 호스트
        app_id: App ID 또는 Client ID
        installation_id: 엔터프라이즈 설치 ID
        private_key_base64: Base64로 감싼 PEM 개인키

    Returns:
        str: 설치 토큰 (메모리에만 둔다)
    """

    def short():
        client = client_factory()
        client.timeout = _TIMEOUT  # 여기의 다른 호출과 같은 호출당 한도
        return client

    return GitHubAppTokenSource(short, app_id, installation_id, private_key_base64, base_url=api_base(host))()


def revoke(client, host, token) -> None:
    """
    설치 토큰을 한 시간이 다 되기 전에 끝냄 (DELETE /installation/token, 실패해도 넘어간다)

    Args:
        client: HTTP 클라이언트
        host: GitHub 호스트
        token: 끝낼 설치 토큰
    """
    try:
        _call(client, "DELETE", f"{api_base(host)}/installation/token", token)
    except GitHubAuthError as exc:
        # 어차피 한 시간 안에 만료된다
        logger.debug("revoke: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)


# 3. 엔터프라이즈의 조직 나열
def installable_organizations(client, host, token, enterprise, deadline=None) -> list[str]:
    """
    App을 설치할 수 있는 엔터프라이즈의 조직

    Args:
        client: HTTP 클라이언트
        host: GitHub 호스트
        token: 엔터프라이즈 설치 토큰
        enterprise: 엔터프라이즈 slug
        deadline: time.monotonic 기준 마감

    Returns:
        list[str]: 조직 로그인 목록
    """
    enterprise = _name(enterprise, _LOGIN, "GITHUB_ENTERPRISE_INVALID")
    url = f"{api_base(host)}/enterprises/{quote(enterprise, safe='')}/apps/installable_organizations"
    logins = []
    for row in _pages(client, url, token, lambda body: body, deadline):
        login = row.get("login") if isinstance(row, dict) else None
        if isinstance(login, str) and _LOGIN.fullmatch(login):
            logins.append(login)
    return logins
