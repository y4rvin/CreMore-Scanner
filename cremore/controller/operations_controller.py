"""
운영 상태 controller

1. 설치 전체의 운영 요약 (관리자)
2. 연결마다의 건강 상태와, SaaS·클라우드가 알려 주지 않는 만료 시각 입력
"""

from __future__ import annotations

import datetime as _dt

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, ConfigDict, field_validator

from cremore.controller.control_dependency import Person, operator
from cremore.controller.dependency import app_context
from cremore.service import operations_service

router = APIRouter()

# 운영 주기가 아니라 이 API가 받는 만료 날짜의 고정 계약이다.
_MIN_EXPIRY = _dt.datetime(2000, 1, 1, tzinfo=_dt.UTC)
_MAX_EXPIRY_FUTURE_DAYS = 3660


class ExpiryDeclaration(BaseModel):
    """SaaS·클라우드가 만료 시각을 알려 주지 않는 자격증명에 운영자가 입력한 만료 시각"""

    model_config = ConfigDict(extra="forbid")
    expires_at: _dt.datetime | None

    @field_validator("expires_at")
    @classmethod
    def bounded(cls, value):
        """
        만료 시각을 UTC로 맞추고 범위를 확인

        시간대가 없으면 EXPIRY_TIMEZONE_REQUIRED, 2000-01-01보다 이르거나 지금부터 3660일보다 늦으면
        EXPIRY_OUT_OF_RANGE로 거절한다.

        Args:
            value: 입력한 만료 시각 (예: '2027-01-31T00:00:00+09:00'), None이면 지운다

        Returns:
            datetime | None: UTC로 바꾼 만료 시각, 지우면 None
        """
        if value is None:
            return None
        if value.tzinfo is None:
            raise ValueError("EXPIRY_TIMEZONE_REQUIRED")
        value = value.astimezone(_dt.UTC)
        if not _MIN_EXPIRY <= value <= _dt.datetime.now(_dt.UTC) + _dt.timedelta(days=_MAX_EXPIRY_FUTURE_DAYS):
            raise ValueError("EXPIRY_OUT_OF_RANGE")
        return value


"""
운영 상태
/api/v1/operations/status
"""
@router.get("/api/v1/operations/status", operation_id="operations_status")
def operations_status(request: Request, worker_offset: int = Query(default=0, ge=0),
                      _who: Person = Depends(operator),
                      ctx=Depends(app_context)) -> dict:
    """
    설치 전체의 안전한 운영 요약. SaaS·클라우드 오류와 작업 payload는 드러내지 않는다.

    Args:
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 인증 상태 수, 연결 건강 요약, SIEM, 작업자, 작업 수, 경고(100개까지)와 잘렸는지. 키 회전·승인 구성 요소는
        collectors
    """
    out = operations_service.operations_status(ctx.repo, ctx.settings, worker_offset=worker_offset)
    if getattr(request.app.state, "control_store", None) is not None or ctx.settings.fingerprint_key:
        from cremore.controller.control_dependency import control_core
        from cremore.service import collector_status_service

        out["collectors"] = collector_status_service.status(control_core(request))
    return out


"""
설치 진단
/api/v1/operations/setup
"""
@router.get("/api/v1/operations/setup")
def setup_checks(_who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    첫 설치에서 확인할 것(DB·작업자·키·주소·첫 연결·첫 검사)을 할 일 순서대로 보인다. 밖으로 호출하지 않는다.

    Args:
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: checks(id·state·code 목록)와 ready(FAIL·TODO가 없는지)
    """
    return operations_service.setup_checks(ctx.repo, ctx.settings)


"""
연결 건강 상태
/api/v1/operations/connections
"""
@router.get("/api/v1/operations/connections")
def connection_health(_who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    모든 종류의 연결을 한 가지 건강 상태 어휘로 보인다. 코드만 보이고 비밀은 보이지 않는다.

    Args:
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 생성 시각, 요약, 연결마다의 상태
    """
    return operations_service.connection_health(ctx.repo, ctx.settings)


# 연결 자격증명 만료 시각 입력
# /api/v1/operations/connections/{key}/expiry
@router.put("/api/v1/operations/connections/{key}/expiry")
def declare_connection_expiry(key: str, body: ExpiryDeclaration,
                              who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    SaaS·클라우드가 알려 주지 않는 자격증명 만료 시각을 기록한다. null이면 지운다.

    Args:
        key: 연결 건강 항목의 키 (예: content:<연결 ID>)
        body (ExpiryDeclaration): 운영자가 입력한 만료 시각 (null이면 지운다)
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 바뀐 연결 건강 항목
    """
    return operations_service.declare_expiry(ctx.repo, ctx.settings, key, body.expires_at, who.subject)
