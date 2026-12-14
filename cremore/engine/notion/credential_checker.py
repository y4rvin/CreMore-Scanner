"""Notion 연결 신원 확인: 설정한 스캐너 자격증명으로 /v1/users/me를 읽는다"""
from __future__ import annotations

import logging

from cremore.config import (
    NOTION_API_URL,
    NOTION_CONTENT_API_VERSION,
)
from cremore.engine.collector.credential_result_model import (
    ACTIVE,
    INDETERMINATE,
    REJECTED,
    CredentialCheck,
)
from cremore.engine.notion.request_pacing_engine import connection_limiter, paced
from cremore.utils.failure import error_code
from cremore.utils.http_client import bounded_request
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)


def check_notion(client, token: str, base_url: str = NOTION_API_URL,
                 notion_version: str = NOTION_CONTENT_API_VERSION) -> CredentialCheck:
    """
    Notion 통합 토큰이 지금 쓸 수 있는지 확인

    Args:
        client: HTTP 클라이언트
        token: 통합 토큰
        base_url: Notion API 주소
        notion_version: Notion-Version 헤더 값

    Returns:
        CredentialCheck: 200이면 ACTIVE(봇 이름·워크스페이스), 401이면 REJECTED, 그 밖은 INDETERMINATE
    """
    if not token:
        return CredentialCheck(INDETERMINATE, error="NO_CREDENTIAL")
    headers = {"Authorization": f"Bearer {token}", "Notion-Version": notion_version}
    base = base_url.rstrip("/")
    try:
        # 연결의 limiter: 같은 토큰을 스캔하는 중이면 확인도 차례를 기다린다
        resp = paced(connection_limiter(token, base),
                     lambda: bounded_request(client, "GET", base + "/v1/users/me", headers=headers))
    except Exception as exc:  # SaaS·클라우드 실패는 안전한 상태·코드로만 돌려주고 자격증명이 실린 예외 문구는 내보내지 않는다
        logger.debug("check_notion: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return CredentialCheck(INDETERMINATE, error=error_code(exc))
    status = getattr(resp, "status_code", 0)
    if status == 401:
        return CredentialCheck(REJECTED, error="HTTP 401")
    if status != 200:
        return CredentialCheck(INDETERMINATE, error=f"HTTP {status}")
    try:
        body = resp.json()
    except Exception as exc:  # SaaS·클라우드 실패는 안전한 상태·코드로만 돌려주고 자격증명이 실린 예외 문구는 내보내지 않는다
        logger.debug("check_notion: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return CredentialCheck(INDETERMINATE, error=error_code(exc))
    if not isinstance(body, dict):
        return CredentialCheck(INDETERMINATE, error="MALFORMED_RESPONSE")
    bot = body.get("bot") or {}
    workspace = str(bot.get("workspace_name") or "") if isinstance(bot, dict) else ""
    return CredentialCheck(ACTIVE, owner=str(body.get("name") or body.get("id") or ""), workspace=workspace)
