"""
공개 Slack HTTP 입구. 관리자 Bearer가 아니라 Slack 서명으로 인증한다.

1. 요청 머리글 검사: JSON 본문, 압축 없음, 서명 머리글 하나씩
2. 본문을 상한까지만 읽어 모은다
3. 서명 검증 service에 넘기고 그 결과를 돌려준다
4. 어떤 오류든 응답 본문은 고정 코드뿐이다 (내부 예외 문구를 밖으로 내지 않는다)
"""

import logging

from fastapi import APIRouter, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse

from cremore.config import SLACK_DLP_EVENTS_PATH, SLACK_DLP_HTTP_MAX_BYTES
from cremore.controller.failure_response import http_status
from cremore.controller.response_helper import bounded_body
from cremore.engine.governance.contact_setting_store import ContactError
from cremore.service import slack_event_service
from cremore.utils.failure import FailureReason
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)
router = APIRouter()


# Slack 이벤트 받기 (Slack 서명으로 인증)
# SLACK_DLP_EVENTS_PATH
@router.post(SLACK_DLP_EVENTS_PATH)
async def incoming(request: Request):
    """
    원문 바이트를 제한하고 서명 검증 서비스로 전달한다. 오류 본문은 고정 코드뿐이다.

    Args:
        request: Slack이 보낸 요청 (본문은 상한까지만 읽고, 서명 헤더는 하나씩만 받는다)

    Returns:
        JSONResponse: url_verification이면 {'challenge'}, 그 밖에는 {'ok': True}.
            실패하면 {'error': 고정 코드}와 그 상태 코드 (415·403·413·503 등)
    """
    headers = {"Cache-Control": "no-store"}
    try:
        # 1. 요청 머리글 검사
        if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json":
            raise ContactError("SLACK_EVENTS_CONTENT_TYPE", FailureReason.MEDIA_TYPE)
        if request.headers.get("content-encoding", "identity").lower() != "identity":
            raise ContactError("SLACK_EVENTS_CONTENT_ENCODING", FailureReason.MEDIA_TYPE)
        if any(len(request.headers.getlist(key)) != 1 for key in ("x-slack-signature", "x-slack-request-timestamp")):
            logger.warning("[!] slack event rejected: SLACK_EVENTS_SIGNATURE_INVALID")
            raise ContactError("SLACK_EVENTS_SIGNATURE_INVALID", FailureReason.FORBIDDEN)
        # 2. 본문을 상한까지만 읽어 모은다
        raw = await bounded_body(request, SLACK_DLP_HTTP_MAX_BYTES,
                                 ContactError("SLACK_EVENTS_BODY_LIMIT", FailureReason.TOO_LARGE))
        # 3. 서명 검증 service에 넘기고 그 결과를 돌려준다
        body = await run_in_threadpool(slack_event_service.receive, request.app.state.slack_runtime, raw,
            request.headers.get("x-slack-signature"), request.headers.get("x-slack-request-timestamp"))
        return JSONResponse(body, headers=headers)
    # 4. 어떤 오류든 응답 본문은 고정 코드뿐이다
    except ContactError as exc:
        if exc.retry_after is not None:
            headers["Retry-After"] = str(exc.retry_after)
        return JSONResponse({"error": exc.code}, status_code=http_status(exc.reason), headers=headers)
    except Exception as exc:  # 외부 입구에서 내부 예외 본문·연결 비밀을 반환하지 않는다.
        logger.warning("incoming: slack event receiver failed: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        # DB/수신기 오류의 응답에 원문·봉인 재료·내부 경로를 넣지 않는다.
        return JSONResponse({"error": "SLACK_EVENTS_RECEIVER_UNAVAILABLE"}, status_code=503, headers=headers)
