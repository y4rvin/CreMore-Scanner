"""스캔 실행 리소스의 HTTP 입구.

1. 요청 모델과 인증 의존성으로 입력을 확인한다.
2. 서비스가 처리한 결과를 기존 HTTP 형식으로 돌려준다.
3. 라우터 묶음은 main에서 기존 등록 순서를 유지하도록 조립한다.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel

from cremore.config import API_SCAN_PAGE_SIZE
from cremore.controller.control_dependency import Person, operator
from cremore.controller.dependency import app_context
from cremore.controller.response_helper import parse_uuid
from cremore.service import (
    scan_job_service,
)

router = APIRouter()
create_scan_run_router = APIRouter()


# 스캔 실행
# /api/v1/scan-runs
@router.get("/api/v1/scan-runs")
def scan_runs(_who: Person = Depends(operator), ctx=Depends(app_context)) -> list[dict]:
    """
    최근 스캔 작업 200개를 스캔 실행 모양으로 (범위 카운터, 진행 중이면 진행 상황)

    Args:
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        list[dict]: 최근 200개 실행 (범위 카운터, 진행 중이면 진행 상황)
    """
    return scan_job_service.list_scan_runs(ctx)


# 스캔 실행
# /api/v1/scan-runs/page
class ScanRunPage(BaseModel):
    """한 페이지의 작업과 선택한 연동 전체의 집계."""

    items: list[dict]
    next_offset: int | None
    total_count: int
    group_counts: dict[str, int]
    state_counts: dict[str, int]
    service_counts: dict[str, int]
    active_count: int
    recent_scan_findings: int
    recent_positive_runs: int
    recent_failures: int
    last_completed_at: datetime | None


@router.get("/api/v1/scan-runs/page", operation_id="scan_run_page", response_model=ScanRunPage)
def scan_run_page(limit: int = Query(API_SCAN_PAGE_SIZE, ge=1, le=200), offset: int = Query(0, ge=0),
                  active_only: bool = False, connection_ids: Annotated[list[uuid.UUID] | None, Query(max_length=200)] = None,
                  run_group: Literal["scan", "collect", "check", "catalog"] | None = None,
                  recent_scans_only: bool = False, findings_only: bool = False, recent_failures_only: bool = False, recent_only: bool = False, q: str = Query("", max_length=256),
                  states: Annotated[list[Literal["queued", "running", "done", "partial", "failed", "cancelled", "superseded"]] | None, Query(max_length=7)] = None,
                  services: Annotated[list[str] | None, Query(max_length=100)] = None,
                  search_kinds: Annotated[list[str] | None, Query(max_length=64)] = None,
                  search_codes: str = Query("", max_length=8192, pattern=r"^[a-zA-Z0-9_,]*$"),
                  _who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    실행 이력 한 쪽과 진행 중인 실행 수: 진행 중만 보기는 쪽 나누기 전에 거른다

    Args:
        limit: 쪽 크기 (1~200, 기본 100)
        offset: 건너뛸 개수 (0 이상, 기본 0)
        active_only: 진행 중인 실행만 볼지. 쪽 나누기 전에 거른다 (기본 False)
        connection_ids: 이 연결들의 실행만 (최대 200개, 생략하면 전부)
        recent_scans_only: 최근 7일 동안 생성된 콘텐츠 검사만 목록에 표시
        recent_failures_only: 최근 7일 실패·일부 완료만 목록에 표시
        recent_only: 작업 종류나 상태와 관계없이 최근 7일 이력만 표시
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 실행 이력 한 쪽, 다음 페이지 위치, 활성 작업 수, 최근 7일 탐지 건수
    """
    return scan_job_service.scan_run_page(ctx, limit=limit, offset=offset, active_only=active_only,
                                         connection_ids=connection_ids, recent_scans_only=recent_scans_only, findings_only=findings_only, run_group=run_group, recent_failures_only=recent_failures_only, recent_only=recent_only, q=q.strip(), search_kinds=search_kinds or (), search_codes=tuple(filter(None, search_codes.split(","))),
                                         states=states or (), services=services or ())


# 스캔 실행
# /api/v1/scan-runs/{job_id}
@router.get("/api/v1/scan-runs/{job_id}")
def scan_run(job_id: str, _who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    스캔 실행 하나와 그 수집 일정, GitHub Enterprise 내보내기 상태

    Args:
        job_id: 스캔 작업 ID
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 실행의 공개 모양 + schedule + enterprise_export (없으면 404 SCAN_RUN_NOT_FOUND)
    """
    return scan_job_service.get_scan_run(ctx, parse_uuid(job_id, "job_id"))


# 스캔 실행
# /api/v1/scan-runs
@create_scan_run_router.post("/api/v1/scan-runs", status_code=202)
def create_scan_run(body: dict, who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    실행할 수 있고 만료되지 않은 계획으로 실행 하나 시작 (같은 계획이면 처음 만든 실행)

    Args:
        body: {'plan_id', 'profile_version', 'mode'}
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 실행의 공개 모양, 202
    """

    return scan_job_service.create_scan_run(ctx, body, who.subject)


# 스캔 실행
# /api/v1/scan-runs/{run_id}/coverage
@create_scan_run_router.get("/api/v1/scan-runs/{run_id}/coverage")
def scan_run_coverage(run_id: str, _who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    범위 실행이 관측한 카운터 (객체·바이트·요청·예산 중단)

    Args:
        run_id: 범위 실행(작업) ID
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 실행의 공개 모양 (범위 실행이 아니거나 없으면 404)
    """

    return scan_job_service.scan_run_coverage(ctx.repo, parse_uuid(run_id, "run_id"))


# 스캔 실행
# /api/v1/scan-runs/{run_id}/cancel
@create_scan_run_router.post("/api/v1/scan-runs/{run_id}/cancel")
def cancel_scan_run(run_id: str, _who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    범위 실행 중지 요청

    Args:
        run_id: 범위 실행(작업) ID
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 중지를 요청한 뒤 실행의 공개 모양 (범위 실행이 아니거나 없으면 404)
    """
    return scan_job_service.cancel_scan_run(ctx.repo, parse_uuid(run_id, "run_id"))
