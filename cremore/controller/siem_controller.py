"""SIEM 전달 리소스의 HTTP 입구.

1. 요청 모델과 인증 의존성으로 입력을 확인한다.
2. 서비스가 처리한 결과를 기존 HTTP 형식으로 돌려준다.
3. 라우터 묶음은 main에서 기존 등록 순서를 유지하도록 조립한다.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends

from cremore.controller.control_dependency import Person, operator
from cremore.controller.dependency import app_context
from cremore.service import siem_destination_service

router = APIRouter()
siem_event_deliveries_router = APIRouter()


# SIEM 전달
# /api/v1/siem/status
@router.get("/api/v1/siem/status")
def siem_status(_who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    목적지마다 전달 상태

    Args:
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 생성 시각, 설치 ID, 목적지마다 전달 상태 (전달기가 살아 있는지·밀렸는지 포함)
    """
    return siem_destination_service.destination_status(ctx.repo)


# SIEM 전달
# /api/v1/siem/test-event
@router.post("/api/v1/siem/test-event")
def siem_test_event(who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    모든 목적지에 보낼 siem.test 이벤트를 큐에 넣는다. 결과는 이벤트의 전달 조회 route로 본다.

    Args:
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 큐에 넣은 이벤트 ID와 종류
    """
    return siem_destination_service.queue_test_event(ctx.repo, who.subject)


# SIEM 전달
# /api/v1/siem/events/{event_id}/deliveries
@siem_event_deliveries_router.get("/api/v1/siem/events/{event_id}/deliveries")
def siem_event_deliveries(event_id: str, _who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    이벤트 하나가 목적지마다 어디까지 갔는지 (예: 시험 이벤트)

    Args:
        event_id: 이벤트 ID
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 이벤트 ID와 목적지마다 전달 상태
    """
    return siem_destination_service.event_deliveries(ctx.repo, event_id)


# SIEM 전달
# /api/v1/siem/destinations/{destination}/release-held
@siem_event_deliveries_router.post("/api/v1/siem/destinations/{destination}/release-held")
def siem_release_held(destination: str, who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    목적지의 멈춘 전달에 새로 시도할 기회를 준다 (감사 행을 남긴다)

    Args:
        destination: 목적지 ID (소문자·숫자·-·_)
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 목적지와 다시 시도하게 된 전달 수
    """
    return siem_destination_service.release_held(ctx.repo, destination, who.subject)
