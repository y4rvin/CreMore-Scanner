"""스캔 트리거·설치 파일 크기 상한 리소스의 HTTP 입구.

1. 요청 모델과 인증 의존성으로 입력을 확인한다.
2. 서비스가 처리한 결과를 기존 HTTP 형식으로 돌려준다.
3. 라우터 묶음은 main에서 기존 등록 순서를 유지하도록 조립한다.
"""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Query

from cremore.config import SCAN_SCOPE_SETTING_PAGE_SIZE
from cremore.controller.control_dependency import Person, operator
from cremore.controller.dependency import app_context
from cremore.service import (
    settings_service,
)

router = APIRouter()


# 스캔 트리거
@router.get("/api/v1/settings/scan-triggers/bindable-profiles/page", operation_id="bindable_scope_profile_page")
def bindable_scope_profile_page(cursor: UUID | None = None, selected: UUID | None = None,
                                limit: int = Query(SCAN_SCOPE_SETTING_PAGE_SIZE, ge=1, le=200),
                                _who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """선택 후보와 현재 묶인 프로필을 독립적으로 확인한다."""
    return settings_service.bindable_profile_page(ctx.repo, cursor, selected, limit)


# /api/v1/settings/scan-triggers/bindable-profiles
@router.get("/api/v1/settings/scan-triggers/bindable-profiles")
def bindable_scope_profiles(_who: Person = Depends(operator), ctx=Depends(app_context)) -> list[dict]:
    """
    트리거를 묶을 수 있는 승인된 범위 프로필 (PUT이 받는 것과 같은 목록)

    대시보드가 UUID 입력란 대신 고를 목록을 보일 수 있게 한다.

    Args:
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        list[dict]: 프로필 ID·이름·판·대상 연결 이름·일정
    """
    return settings_service.bindable_profiles(ctx.repo)


# 스캔 트리거
# /api/v1/settings/scan-triggers
@router.get("/api/v1/settings/scan-triggers")
def get_scan_triggers(_who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    스캔 트리거: 지금 적용되는 것, 관리자가 고른 것, 설정이 고정한 것

    Args:
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 일정·변경 피드·큐마다의 상태와 마지막으로 바꾼 사람과 시각
    """
    return settings_service.triggers_view(ctx.repo, ctx.settings)


# 스캔 트리거
# /api/v1/settings/scan-triggers
@router.put("/api/v1/settings/scan-triggers")
def put_scan_triggers(body: dict, who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    트리거 켜기·끄기와 승인된 범위 프로필에 묶기

    프로필의 주기는 프로필에서 정하고, 여기서는 설치가 그 주기를 따를지와 자기 전체 스캔 주기가 없는 범위를 얼마나 자주
    (어느 UTC 분부터) 전체 스캔할지 정한다. 이벤트·대기열 소비가 쓸 프로필도 범위 소유자가 정할 스캔 결정이라 여기에 둔다.

    Args:
        body: 바꿀 트리거 필드 (켜기·끄기, 묶을 범위 프로필, 전체 스캔 주기)
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 저장 뒤의 스캔 트리거
    """
    return settings_service.save_scan_triggers(ctx.repo, ctx.settings, body, who.subject)


# 설치 파일 크기 상한
# /api/v1/settings/collector-limits
@router.get("/api/v1/settings/collector-limits")
def get_collector_limits(_who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    설치 파일 크기 상한(이보다 큰 파일은 읽지 못한 것으로 센다)

    Args:
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 고른 MiB·고를 수 있는 값·마지막으로 바꾼 사람과 시각
    """
    return settings_service.collector_limit_view(ctx.repo)


# 설치 파일 크기 상한
# /api/v1/settings/collector-limits
@router.put("/api/v1/settings/collector-limits")
def put_collector_limits(body: dict, who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    설치 파일 크기 상한 바꾸기(다시 시작 없이 다음 검사부터)

    Args:
        body: {'max_object_mib': 50 | 100 | 256}
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 저장 뒤의 설치 파일 크기 상한
    """
    return settings_service.save_collector_limit(ctx.repo, body, who.subject)
