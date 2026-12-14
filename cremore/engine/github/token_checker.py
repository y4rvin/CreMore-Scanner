"""
고객 자신의 OAuth 앱·GitHub App이 발급한 gho_/ghu_ 발견 토큰에 대한 GitHub "Check a token"

POST /applications/{client_id}/token에 Basic client_id:client_secret과 {"access_token": ...}을 보낸다
(https://docs.github.com/en/rest/apps/oauth-applications#check-a-token). GitHub 문서에 따르면 OAuth 앱과 OAuth 승인을
가진 GitHub App이 이 API로 토큰 유효성을 확인할 수 있고, 유효하지 않은 토큰은 404를 받는다. 200이면 토큰의 승인(id),
user, app을 알려 준다. 응답에 토큰이 되돌아오므로 다른 무엇이 본문을 읽기 전에 버리며, 응답의 hashed_token은 보낸
토큰과 메모리에서만 비교한다. 작업자(cremore.service.issuer_lookup_service)만, 연결 자신의 token_check 승인 아래에서
부른다.

1. 발견한 토큰이 gho_/ghu_ 형식인지, client 자격증명이 형식에 맞는지 확인
2. 취소·승인을 확인한 뒤 POST /applications/{client_id}/token 요청 하나를 보냄
3. 응답 상태를 NOT_FOUND(404)·거절(401·403)·조회 불가(그 밖)로 나눔
4. 200이면 응답의 App·사용자·hashed_token이 보낸 토큰과 client에 묶이는지 확인한 뒤 IDENTIFIED
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import re
from urllib.parse import quote

from cremore.config import (
    GITHUB_COVERAGE_USER_AGENT,
    GITHUB_SETUP_RESPONSE_MAX_BYTES,
    GITHUB_TOKEN_CHECK_TIMEOUT_SECONDS,
)
from cremore.engine.github.host_engine import api_base, normalize_host, web_base
from cremore.engine.github.http_request_engine import bounded_request
from cremore.engine.github.metadata import API_VERSION, SERVER_API_VERSION
from cremore.engine.github.metadata.digest_evidence_engine import any_sha256
from cremore.engine.github.metadata.identity_link_engine import TOKEN_FAMILIES
from cremore.engine.github.metadata.projection_engine import USER_LOGIN
from cremore.utils.http_client import HTTPResponseTooLargeError
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

# 토큰 접두사 -> GitHub Export가 붙이는 발급 목록 종류
PREFIXES = {prefix: export_type for export_type, (prefix, _family, _sso) in TOKEN_FAMILIES.items()}
_TOKEN = re.compile(r"gh[ou]_[A-Za-z0-9]{36,251}")
# Iv1.…·Iv23…·Ov23…와 16진수 20자리의 예전 OAuth client ID. 경로가 될 수는 없다
_CLIENT_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")


def _positive(value) -> bool:
    return type(value) is int and value > 0


def check_token(client, *, host, client_id, client_secret, token, check, timeout=GITHUB_TOKEN_CHECK_TIMEOUT_SECONDS) -> dict:
    """
    발견한 gho_/ghu_ 토큰을 자사 App의 client 자격증명으로 GitHub에 확인

    Args:
        client: HTTP 클라이언트
        host: GitHub 호스트
        client_id: 자사 OAuth 앱·GitHub App의 Client ID
        client_secret: 그 client secret (메모리에서만 쓴다)
        token: 발견한 토큰 (메모리에서만 쓴다)
        check: 요청 앞뒤로 부르는 취소·승인 확인 함수
        timeout: 요청 제한 시간(초)

    Returns:
        dict: status가 IDENTIFIED(토큰 ID·user·app 포함) 또는 NOT_FOUND, 아니면 UNRESOLVED·lookup_unavailable과
        고정 error_code
    """
    # 1. 토큰과 client 자격증명의 형식
    family = PREFIXES.get(token[:4]) if isinstance(token, str) and _TOKEN.fullmatch(token) else None
    if family is None:
        return {"status": "UNRESOLVED", "error_code": "GITHUB_TOKEN_NOT_CHECKABLE"}
    if (not isinstance(client_id, str) or not _CLIENT_ID.fullmatch(client_id)
            or not isinstance(client_secret, str) or not client_secret or len(client_secret) > 255):
        return {"status": "UNRESOLVED", "error_code": "GITHUB_TOKEN_CHECK_CLIENT_INVALID"}
    host = normalize_host(host)
    basic = base64.b64encode(f"{client_id}:{client_secret}".encode()).decode("ascii")
    # 2. 취소·승인을 확인한 뒤 Check a token 요청 한 번
    check()
    try:
        response = bounded_request(
            client, "POST", f"{api_base(host)}/applications/{quote(client_id, safe='')}/token",
            headers={"Accept": "application/vnd.github+json", "Authorization": "Basic " + basic,
                     # GHES 3.20 이하는 새 버전에 400으로 답한다(metadata_http_sync도 같다)
                     "X-GitHub-Api-Version": API_VERSION if not host or host.endswith(".ghe.com") else SERVER_API_VERSION,
                     "User-Agent": GITHUB_COVERAGE_USER_AGENT},
            json={"access_token": token}, max_response_bytes=GITHUB_SETUP_RESPONSE_MAX_BYTES, follow_redirects=False, timeout=timeout)
    except HTTPResponseTooLargeError:
        logger.debug("check_token: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return {"status": "lookup_unavailable", "error_code": "GITHUB_RESPONSE_LIMIT"}
    except Exception as exc:  # 전송 오류에 요청이 실릴 수 있다. 고정 코드만 내보낸다
        logger.debug("check_token: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return {"status": "lookup_unavailable", "error_code": "GITHUB_UNAVAILABLE"}
    finally:
        del basic
    check()
    # 3. 응답 상태 나누기
    status = response.status_code
    if status == 404:
        # 이 앱의 토큰이 아니거나 유효하지 않은 토큰이다. GitHub는 어느 쪽인지 말하지 않는다
        return {"status": "NOT_FOUND"}
    if status in (401, 403):
        logger.warning("[!] GitHub refused the configured token check")
        return {"status": "UNRESOLVED", "error_code": "GITHUB_TOKEN_CHECK_REFUSED"}
    if status != 200:
        return {"status": "lookup_unavailable",
                "error_code": "GITHUB_TOKEN_CHECK_RATE_LIMITED" if status in (422, 429) else f"GITHUB_HTTP_{status}"
                if 100 <= status < 600 else "GITHUB_UNAVAILABLE"}
    # 4. 200이면 응답이 보낸 토큰과 client에 묶이는지 확인
    try:
        body = response.json()
    except ValueError:
        logger.debug("check_token: operation could not complete", exc_info=True, extra=STACK_ONLY)
        body = None
    if not isinstance(body, dict):
        return {"status": "lookup_unavailable", "error_code": "GITHUB_INVALID_RESPONSE"}
    body.pop("token", None)
    app, user, hashed = body.get("app"), body.get("user"), body.get("hashed_token")
    if (not _positive(body.get("id")) or not isinstance(app, dict) or app.get("client_id") != client_id
            or not isinstance(user, dict) or not isinstance(user.get("login"), str)
            or len(user["login"]) > 39 or not USER_LOGIN.fullmatch(user["login"])):
        logger.warning("[!] GitHub token check response was not bound to the configured app")
        return {"status": "UNRESOLVED", "error_code": "GITHUB_TOKEN_CHECK_RESPONSE_UNBOUND"}
    if hashed is not None:
        try:
            same = hmac.compare_digest(any_sha256(hashed), hashlib.sha256(token.encode()).digest())
        except ValueError:
            logger.debug("check_token: operation could not complete", exc_info=True, extra=STACK_ONLY)
            same = False
        if not same:
            # 보낸 토큰에 대한 답이 아니다. 아무것도 남기지 않는다
            logger.warning("[!] GitHub token check digest did not match the submitted token")
            return {"status": "UNRESOLVED", "error_code": "GITHUB_TOKEN_CHECK_DIGEST_MISMATCH"}
    return {"status": "IDENTIFIED", "binding": "TOKEN_ID", "object_id": str(body["id"]), "type": family,
            "login": user["login"], "user_id": str(user["id"]) if _positive(user.get("id")) else "",
            "client_id": client_id, "origin": web_base(host)}
