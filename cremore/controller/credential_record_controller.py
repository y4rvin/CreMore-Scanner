"""자격증명 기록 리소스의 HTTP 입구.

1. 요청 모델과 인증 의존성으로 입력을 확인한다.
2. 서비스가 처리한 결과를 기존 HTTP 형식으로 돌려준다.
3. 라우터 묶음은 main에서 기존 등록 순서를 유지하도록 조립한다.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Response
from pydantic import BaseModel, Field

from cremore.controller.control_dependency import Person, operator
from cremore.controller.dependency import app_context
from cremore.service import (
    credential_dashboard_service,
    credential_record_service,
    exposure_trend_service,
    inventory_exception_service,
)

router = APIRouter()
# 목록 한 쪽의 행 수: 기본·상한(행 하나가 약 2KB — 상한 쪽이 약 1MB)
PAGE_DEFAULT, PAGE_MAX = 100, 500


class InventoryRecordRequest(BaseModel):
    """발급 목록 자격증명 하나(자격증명 목록의 행 ID, 발급 목록 행은 issued:로 시작한다)"""

    record_id: str = Field(min_length=8, max_length=300, pattern=r"^issued:")


class InventoryExceptionRequest(InventoryRecordRequest):
    """발급 목록 자격증명 예외 처리: 행 ID와 판단 사유(꼭 받는다)"""

    reason: str = Field(min_length=1, max_length=500)


# 자격증명 기록
# /api/v1/credential-records
@router.get("/api/v1/credential-records", operation_id="credential_list")
def credential_list(q: str | None = Query(default=None, max_length=200),
                    limit: int | None = Query(default=None, ge=1, le=PAGE_MAX),
                    cursor: str | None = Query(default=None, pattern=r"^[0-9]{1,9}$"),
                    types: Annotated[list[str] | None, Query(max_length=256)] = None, _who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    자격증명 목록과 발급·노출 요약. 쿼리가 없으면 목록 전체(콘솔이 주기적으로 읽는 한 응답), q가 있으면 검색 결과 앞 limit개
    (기본 8), limit·cursor만 있으면 목록 한 쪽(limit 기본 PAGE_DEFAULT, 다음 쪽은 next_cursor)

    Args:
        q: 검색어
        limit: 검색 결과·쪽의 행 수
        cursor: 쪽의 시작(지난 쪽의 next_cursor)
        types: 검색에 더할 자격증명 유형
        _who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: items(행), total(목록 전체 수 — 검색이면 맞은 수), complete(상한 안에서 모두 읽었는지), coverage(발급·노출 요약),
            generated_at(계산 시각 — 쪽마다 같아야 같은 목록), 쪽이면 next_cursor(마지막 쪽은 None)
    """
    if q is None and limit is None and cursor is None:  # 화면이 주기적으로 읽는 전체 목록: 같은 계산 결과의 응답 JSON을 다시 쓴다
        return Response(credential_record_service.encoded(ctx.repo, ctx.settings, ctx.orchestrator),
                        media_type="application/json")
    snapshot = credential_record_service.cached(ctx.repo, ctx.settings, ctx.orchestrator)
    if q is not None:
        return credential_record_service.search_records(snapshot, q, types or [], limit or 8)
    return credential_record_service.page_records(snapshot, int(cursor or 0), limit or PAGE_DEFAULT)


@router.get("/api/v1/credential-records/dashboard", operation_id="credential_dashboard")
def credential_dashboard(provider: Annotated[list[str] | None, Query(max_length=256)] = None,
                         tz: Annotated[str | None, Query(max_length=64)] = None,
                         _who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """목록과 동일한 자격증명을 발급 서비스로 걸러 노출 현황을 집계한다. tz(콘솔 표시 시간대)로 대응 현황의 '오늘'을 정한다."""
    snapshot = credential_record_service.cached(ctx.repo, ctx.settings, ctx.orchestrator)
    now = datetime.now(UTC)
    return credential_dashboard_service.dashboard(snapshot, provider or (), now=now, tz=tz,
                                                  recorded=exposure_trend_service.recorded(ctx.repo, now))


@router.get("/api/v1/credential-records/notices", operation_id="credential_notices")
def credential_notices(_who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """알림을 만들 수 있는 열린 노출의 이름·첫 관측·회신 기한을 반환한다."""
    snapshot = credential_record_service.cached(ctx.repo, ctx.settings, ctx.orchestrator)
    return credential_dashboard_service.notices(snapshot)



# 발급 목록 자격증명 예외 처리 (행 ID에 ':'이 들어 있어 경로 대신 본문으로 받는다)
# /api/v1/credential-records/exceptions
@router.post("/api/v1/credential-records/exceptions", operation_id="inventory_exception_set")
def inventory_ignore(body: InventoryExceptionRequest, who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    노출이 없는 발급 목록 자격증명을 사유와 함께 예외로 정한다. 감사 기록이 남고 다시 풀 수 있다

    Args:
        body: {'record_id': 자격증명 목록의 행 ID, 'reason': 판단 사유}
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: record_id·status·exception
    """
    return inventory_exception_service.ignore(ctx, body.record_id, body.reason, who.subject)


# 발급 목록 자격증명 예외 해제
# /api/v1/credential-records/exceptions/remove
@router.post("/api/v1/credential-records/exceptions/remove", operation_id="inventory_exception_clear")
def inventory_reopen(body: InventoryRecordRequest, who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    발급 목록 자격증명의 예외를 풀어 다시 조치 필요 판정에 넣는다. 감사 기록이 남는다

    Args:
        body: {'record_id': 자격증명 목록의 행 ID}
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: record_id·status
    """
    return inventory_exception_service.reopen(ctx, body.record_id, who.subject)
