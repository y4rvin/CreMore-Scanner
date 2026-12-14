"""
설정한 스캐너 자격증명으로 하는 GitHub 연결 신원 확인

1. 토큰 소스에서 지금 쓸 토큰을 꺼냄
2. GitHub App이면 GET /app으로 키가 서명하는 App을 설정한 ID와 대조
3. PAT는 GET /user, App은 GET /installation/repositories로 인증되는지와 소유자를 읽음
4. 소유자·권한 문자열이 토큰을 담지 않고 길이 안일 때만 ACTIVE
"""
from __future__ import annotations

import logging

from cremore.config import (
    GITHUB_API_URL,
    GITHUB_API_VERSION,
)
from cremore.engine.collector.credential_result_model import (
    ACTIVE,
    INDETERMINATE,
    REJECTED,
    CredentialCheck,
)
from cremore.engine.detection.safe_text_checker import safe_fact_text
from cremore.engine.github.app_auth_engine import (
    GitHubAuthError,
    GitHubToken,
    github_token_evidence,
    github_token_scopes,
    resolve_github_token,
)
from cremore.engine.github.http_request_engine import bounded_request
from cremore.utils.failure import error_code
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)


def check_github(client, token: GitHubToken, base_url: str = GITHUB_API_URL) -> CredentialCheck:
    """
    연결 자격증명이 인증되는지와 소유자·권한을 확인

    PAT는 GET /user와 X-OAuth-Scopes 헤더로, GitHub App은 GET /app으로 App을 대조한 뒤
    GET /installation/repositories로 설치 소유자를 읽는다. SaaS·클라우드 실패는 안전한 상태·코드로만 남긴다.

    Args:
        client: HTTP 클라이언트
        token: 토큰 문자열 또는 GitHubAppTokenSource
        base_url: GitHub REST API 기준 주소

    Returns:
        CredentialCheck: ACTIVE(소유자·권한), REJECTED(401·App 거절) 또는 INDETERMINATE(그 밖)
    """
    # 1. 토큰 소스에서 지금 쓸 토큰
    try:
        resolved = resolve_github_token(token)
    except GitHubAuthError as exc:
        logger.debug("check_github: operation could not complete", exc_info=True, extra=STACK_ONLY)
        rejected = exc.code in ("GITHUB_APP_REJECTED", "GITHUB_APP_PRIVATE_KEY_INVALID")
        return CredentialCheck(REJECTED if rejected else INDETERMINATE, error=exc.code)
    if not resolved:
        return CredentialCheck(INDETERMINATE, error="NO_CREDENTIAL")
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": GITHUB_API_VERSION,
               "Authorization": f"Bearer {resolved}"}
    detail = github_token_evidence(token)
    identity = getattr(token, "identity", None)
    if detail.get("credential_mode") == "GITHUB_APP" and callable(identity):
        # 2. GET /app: 키가 서명하는 App이 설정한 App ID 또는 Client ID여야 한다. 그 응답은 저장하지 않는다.
        # 소유자와 workspace는 검사 승인 revision(cremore.engine.scanning.scope_engine.auth_revision)에 들어가며,
        # 같은 자격증명은 승인을 그대로 유지해야 한다.
        try:
            identity()
        except GitHubAuthError as exc:
            logger.debug("check_github: operation could not complete", exc_info=True, extra=STACK_ONLY)
            rejected = exc.code in ("GITHUB_APP_REJECTED", "GITHUB_APP_IDENTITY_MISMATCH")
            return CredentialCheck(REJECTED if rejected else INDETERMINATE, error=exc.code)
    # 3. PAT는 GET /user, App은 GET /installation/repositories로 인증되는지와 소유자를 읽음
    path = "/installation/repositories?per_page=1" \
        if detail.get("credential_mode") == "GITHUB_APP" else "/user"
    try:
        resp = bounded_request(client, "GET", base_url.rstrip("/") + path, headers=headers)
    except Exception as exc:  # SaaS·클라우드 실패는 안전한 상태·코드만 남긴다. 자격증명이 실릴 수 있는 예외 문구는 남기지 않는다
        logger.debug("check_github: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return CredentialCheck(INDETERMINATE, error=error_code(exc))
    status = getattr(resp, "status_code", 0)
    if status == 401:
        return CredentialCheck(REJECTED, error="HTTP 401")
    if status != 200:
        return CredentialCheck(INDETERMINATE, error=f"HTTP {status}")
    try:
        body = resp.json()
    except Exception as exc:  # SaaS·클라우드 실패는 안전한 상태·코드만 남긴다. 자격증명이 실릴 수 있는 예외 문구는 남기지 않는다
        logger.debug("check_github: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return CredentialCheck(INDETERMINATE, error=error_code(exc))
    if not isinstance(body, dict):
        return CredentialCheck(INDETERMINATE, error="MALFORMED_RESPONSE")

    def checked(owner, scopes, owner_id=None):
        """소유자·권한 문자열이 토큰을 담지 않고 길이 안일 때만 ACTIVE. 소유자의 숫자 ID는 양의 정수일 때만 남긴다"""
        if len(scopes) > 100:
            return CredentialCheck(INDETERMINATE, error="UNSAFE_RESPONSE_METADATA")
        safe_owner = safe_fact_text(owner, secrets=(resolved,))
        safe_scopes = tuple(safe_fact_text(scope, secrets=(resolved,)) for scope in scopes)
        if (safe_owner is None or len(safe_owner) > 256
                or any(scope is None or len(scope) > 256 for scope in safe_scopes)):
            return CredentialCheck(INDETERMINATE, error="UNSAFE_RESPONSE_METADATA")
        ident = str(owner_id) if type(owner_id) is int and 0 < owner_id < 10 ** 19 else ""
        return CredentialCheck(ACTIVE, owner=safe_owner, owner_id=ident, scopes=safe_scopes, detail=detail)

    # 4. 응답의 소유자·권한을 checked로 걸러 ACTIVE로 돌려줌
    if detail.get("credential_mode") == "GITHUB_APP":
        repositories = body.get("repositories") or []
        first = repositories[0] if isinstance(repositories, list) and repositories else {}
        owner = first.get("owner") if isinstance(first, dict) else None
        owner = owner.get("login", "") if isinstance(owner, dict) else ""
        return checked(owner, github_token_scopes(token))
    headers_out = getattr(resp, "headers", {}) or {}
    raw_scopes = headers_out.get("x-oauth-scopes") or headers_out.get("X-OAuth-Scopes") or ""
    if not isinstance(raw_scopes, str) or len(raw_scopes) > 8192:
        return CredentialCheck(INDETERMINATE, error="UNSAFE_RESPONSE_METADATA")
    scopes = tuple(s.strip() for s in raw_scopes.split(",") if s.strip())
    return checked(body.get("login", ""), scopes, body.get("id"))
