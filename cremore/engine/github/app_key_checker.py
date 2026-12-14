"""
발견한 RSA 키가 명시적으로 설정한 GitHub App 하나의 키인지 확인

GET /app은 App과의 관계만 인증한다. 고유한 서명 키 ID, 설치 토큰, 설치가 접근할 수 있는 서비스는 입증하지 않는다.

1. 발견한 값이 크기 제한 안의 암호화되지 않은 RSA 개인키(PEM)인지 확인
2. 등록한 호스트와 설정한 App ID로 App JWT를 만듦
3. 취소·재승인을 확인한 뒤 GET /app 요청 하나를 보냄
4. 응답의 App이 설정한 ID와 같으면 CONFIRMED, 아니면 UNRESOLVED
"""

from __future__ import annotations

import base64
import logging

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from cremore.config import (
    GITHUB_API_VERSION,
    GITHUB_APP_KEY_RESPONSE_MAX_BYTES,
    GITHUB_APP_KEY_TIMEOUT_SECONDS,
)
from cremore.engine.collector.collector_base_engine import CollectorError
from cremore.engine.github.app_auth_engine import GitHubAuthError, app_assertion, app_identity
from cremore.engine.github.host_engine import api_base, normalize_host
from cremore.engine.github.http_request_engine import bounded_request
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)


def rsa_private_key(value):
    """
    App RS256에 쓸 수 있는 키인지 (크기 제한 안의 암호화되지 않은 PEM RSA 개인키만)

    Args:
        value: 발견한 키 문자열

    Returns:
        bool: 쓸 수 있으면 True
    """
    if not isinstance(value, str) or not 1 <= len(value) <= 65536:
        return False
    try:
        return isinstance(serialization.load_pem_private_key(value.encode("ascii"), password=None), rsa.RSAPrivateKey)
    except (ValueError, TypeError, UnicodeError, UnsupportedAlgorithm):
        logger.debug("rsa_private_key: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return False


def confirm_app_key(client, *, secret, app_id, host, check, timeout=GITHUB_APP_KEY_TIMEOUT_SECONDS):
    """
    등록한 호스트에 크기 제한 요청 하나(GET /app)를 보내 키가 그 App의 것인지 확인

    요청 예산은 호출자가 미리 잡는다. check는 요청 앞뒤로 불러 취소·재승인이 먼저 이기게 한다.

    Args:
        client: HTTP 클라이언트
        secret: 발견한 PEM RSA 개인키 (메모리에서만 쓴다)
        app_id: 설정한 App ID 또는 Client ID
        host: 등록한 GitHub 호스트 (없으면 github.com)
        check: 요청 앞뒤로 부르는 확인 함수
        timeout: 요청 제한 시간(초)

    Returns:
        dict | None: RSA 키가 아니면 None, 아니면 status(CONFIRMED·UNRESOLVED)와 reason 또는 facts
    """
    # 1. RSA 개인키가 아니면 App 키가 아니다
    if not rsa_private_key(secret):
        return None
    # 2. 등록한 호스트와 App ID로 App JWT
    try:
        selected = normalize_host(host)
        assertion = app_assertion(app_id, base64.b64encode(secret.encode("ascii")).decode("ascii"))
    except (GitHubAuthError, ValueError):
        logger.debug("confirm_app_key: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return {"status": "UNRESOLVED", "reason": "GITHUB_APP_CONTEXT_INVALID"}
    # 3. 취소·재승인을 확인한 뒤 GET /app 한 번
    check()
    failed = False
    try:
        response = bounded_request(client, "GET", api_base(selected) + "/app",
                                   headers={"Authorization": "Bearer " + assertion,
                                            "Accept": "application/vnd.github+json",
                                            "X-GitHub-Api-Version": GITHUB_API_VERSION},
                                   max_response_bytes=GITHUB_APP_KEY_RESPONSE_MAX_BYTES, timeout=timeout, follow_redirects=False)
    except CollectorError:
        raise
    except Exception as exc:  # 요청 예외 문구에 일시 JWT가 실릴 수 있다
        logger.debug("confirm_app_key: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        failed = True
    check()  # 취소·재승인은 전송 실패보다도 먼저 이긴다
    # 4. 응답의 App이 설정한 ID와 같은지 대조
    if failed:
        return {"status": "UNRESOLVED", "reason": "GITHUB_APP_REQUEST_FAILED"}
    if response.status_code != 200:
        # 이 App에서 실패한 키는 다른 App의 것일 수 있다. 키 자체를 거절로 보지 않는다
        return {"status": "UNRESOLVED", "reason": "GITHUB_APP_NOT_CONFIRMED"}
    try:
        identity = app_identity(response.json(), app_id)
    except (ValueError, TypeError, GitHubAuthError):
        logger.debug("confirm_app_key: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return {"status": "UNRESOLVED", "reason": "GITHUB_APP_IDENTITY_UNCONFIRMED"}
    return {"status": "CONFIRMED", "facts": {
        "app_id": str(identity["id"]), "host": selected or "github.com",
        "app_association_basis": "GITHUB_APP_AUTHENTICATION"}}
