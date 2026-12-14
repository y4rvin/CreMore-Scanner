"""
새 탐지 Slack 알림 controller

1. 관리자의 알림 설정과 발송 상태 조회·변경 (웹훅 주소는 도착하면 봉인하고 돌려주지 않는다)
2. 저장된 설정으로 시험 메시지 하나
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Response

from cremore.controller.control_dependency import Person, operator
from cremore.controller.dependency import app_context
from cremore.service import alert_delivery_service

router = APIRouter()


"""
새 탐지 알림 설정
/api/v1/settings/detection-alerts
"""
@router.get("/api/v1/settings/detection-alerts")
def get_detection_alerts(response: Response, _who: Person = Depends(operator),
                         ctx=Depends(app_context)) -> dict:
    """
    알림 설정과 발송 상태(웹훅 주소는 저장 여부만 보인다)

    Args:
        response: 응답 (Cache-Control: no-store 헤더를 단다)
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 알림 설정, 마지막으로 바꾼 사람과 시각, 발송 상태 (웹훅 주소는 저장 여부만)
    """
    response.headers["Cache-Control"] = "no-store"
    return alert_delivery_service.settings_view(ctx.repo)


@router.put("/api/v1/settings/detection-alerts")
def put_detection_alerts(body: dict, response: Response, who: Person = Depends(operator),
                         ctx=Depends(app_context)) -> dict:
    """
    보낸 칸만 바꾼다. 빈 웹훅은 저장된 것을 둔다(보내는 방법·언어·내용·콘솔 주소는 고르지 않는다)

    Args:
        body: 바꿀 칸 (보낸 칸만 바뀌고 빈 웹훅은 저장된 것을 둔다)
        response: 응답 (Cache-Control: no-store 헤더를 단다)
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 바뀐 알림 설정과 발송 상태
    """
    response.headers["Cache-Control"] = "no-store"
    return alert_delivery_service.save_settings(ctx.repo, ctx.settings, body, who.subject)


"""
새 탐지 알림 시험 메시지
/api/v1/settings/detection-alerts/test
"""
@router.post("/api/v1/settings/detection-alerts/test")
def test_detection_alerts(who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    저장된 설정으로 이 API 프로세스에서 시험 메시지 하나를 보낸다: {delivered, error_code}

    Args:
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: {'delivered': 보냈는지, 'error_code': 실패 코드}
    """
    return alert_delivery_service.test_message(ctx.repo, ctx.settings, who.subject)
