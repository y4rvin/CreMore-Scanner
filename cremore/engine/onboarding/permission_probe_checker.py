"""
SaaS·클라우드 권한 점검용 읽기 전용 탐침 (cremore.service.onboarding_check_service가 돌리는 점검)

자격증명이 가진 권한을 나열하지 못하는 SaaS·클라우드에는 그 권한이 필요한 작은 읽기 하나를 요청한다: 성공이면 있음, 거절이면
없음, 그 밖은 받은 상태 그대로 보고한다. 순수 모듈이라 SaaS·클라우드 라이브러리가 import한다.
"""

from __future__ import annotations

import logging

from cremore.config import (
    ONBOARDING_PROBE_RESPONSE_MAX_BYTES,
)
from cremore.utils.http_client import bounded_request
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

REFUSED = (401, 403)


def probe(client, method, url, *, ok=(200,), missing=REFUSED, max_bytes=ONBOARDING_PROBE_RESPONSE_MAX_BYTES, **kwargs):
    """
    읽기 요청 하나로 권한을 확인 (본문은 크기를 제한하고 로그에 남기지 않으며, 리디렉션은 따르지 않는다)

    Args:
        client: HTTP 클라이언트
        method: HTTP 메서드
        url: SaaS·클라우드 API URL
        ok: 권한 있음으로 볼 상태 코드
        missing: 권한 없음으로 볼 상태 코드 (기본 401·403)
        max_bytes: 응답 본문 최대 바이트
        **kwargs: bounded_request에 넘길 나머지 인자

    Returns:
        tuple: (GRANTED·MISSING·NOT_REPORTED·ERROR, 상세 코드 또는 None, 응답 또는 None)
    """
    try:
        response = bounded_request(client, method, url, max_response_bytes=max_bytes, follow_redirects=False,
                                   **kwargs)
    except Exception as exc:  # 전송 실패는 오류 문구가 아니라 코드로만 남긴다
        logger.debug("probe: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return "ERROR", "REQUEST_FAILED" if not getattr(exc, "code", None) else exc.code, None
    code = getattr(response, "status_code", 0)
    if code in ok:
        return "GRANTED", None, response
    if code in missing:
        return "MISSING", f"HTTP_{code}", response
    return "NOT_REPORTED", f"HTTP_{code}", response


def item(permission, result, subject=None) -> dict:
    """
    probe 결과를 점검 항목 하나로 바꿈

    Args:
        permission: 권한 ID
        result: probe가 돌려준 (상태, 상세, 응답)
        subject: 점검 대상 (예: 저장소 이름, 없으면 넣지 않는다)

    Returns:
        dict: permission·status와 선택적 detail·subject
    """
    status, detail, _response = result
    row = {"permission": permission, "status": status}
    if detail:
        row["detail"] = detail
    if subject:
        row["subject"] = subject
    return row


def json_body(response):
    """
    응답 본문의 JSON

    Args:
        response: probe가 돌려준 응답 (None 가능)

    Returns:
        JSON 값, 응답·본문이 없거나 JSON이 아니면 None
    """
    try:
        return response.json() if response is not None and response.content else None
    except ValueError:
        logger.debug("json_body: handled exception", exc_info=True, extra=STACK_ONLY)
        return None
