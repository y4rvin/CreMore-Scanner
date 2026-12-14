"""schema 1 수집 연결(AWS 인벤토리·고객 쪽 수집기)의 HTTP 입구.

1. 요청 모델과 인증 의존성으로 입력을 확인한다.
2. 서비스가 처리한 결과를 기존 HTTP 형식으로 돌려준다.
3. 라우터 묶음은 main에서 기존 등록 순서를 유지하도록 조립한다.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Header, Query, Request
from pydantic import Field

from cremore.config import (
    API_COVERAGE_RUN_PAGE_SIZE,
)
from cremore.controller.activity_audit_middleware import identify
from cremore.controller.activity_audit_middleware import machine as machine_actor
from cremore.controller.control_dependency import Person, operator
from cremore.controller.dependency import app_context
from cremore.engine.coverage.coverage_model import Batch, ConnectionSpec, Finish, Start, StrictModel
from cremore.service import coverage_service

change_router = APIRouter()
collector_config_router = APIRouter()




class Change(StrictModel):
    """schema 1 수집 연결 변경 요청 (revision은 바꾸기 전 연결 판)"""

    revision: int = Field(ge=1)
    spec: ConnectionSpec | None = None
    enabled: bool | None = None
    rotate_token: bool = False


def _machine(connection_id: uuid.UUID, request: Request, x_cremore_collector_token: str = Header(default="", max_length=1024),
            ctx=Depends(app_context)):
    """
    수집기 토큰 의존성: 이 schema 1 연결의 토큰이면 그 토큰을 돌려준다. 감사 행위자는 그 연결의 수집기

    Args:
        connection_id: 수집 연결 ID
        request: 요청 (감사 행위자를 둔다)
        x_cremore_collector_token: X-Cremore-Collector-Token 헤더 값
        ctx: AppContext

    Returns:
        str: 확인한 수집기 토큰, 맞지 않으면 CoverageError
    """
    if request.scope.get("state", {}).get("collector_pre_auth") == ("1", connection_id, x_cremore_collector_token):
        return x_cremore_collector_token
    row = coverage_service.authorize_collector(ctx.repo, connection_id, x_cremore_collector_token)
    identify(request, machine_actor("collector-connection", connection_id, (row.get("spec") or {}).get("name")))
    return x_cremore_collector_token


# 수집 연결
# /api/v1/coverage/connections/{connection_id}
@change_router.patch("/api/v1/coverage/connections/{connection_id}")
def change(connection_id: uuid.UUID, body: Change, who: Person = Depends(operator), ctx=Depends(app_context)):
    """
    schema 1 수집 연결의 설정·켜짐 변경과 수집기 토큰 교체 (자격증명은 SaaS·클라우드 연결의 것을 유지)

    Args:
        connection_id: 수집 연결 ID
        body (Change): schema 1 수집 연결 변경 요청 (revision은 바꾸기 전 연결 판)
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 연결의 공개 모양과 새 수집기 토큰 (교체하지 않았으면 None)
    """
    return coverage_service.change_connection(ctx.repo, connection_id, who.subject, revision=body.revision, spec=body.spec,
                                              enabled=body.enabled, rotate_token=body.rotate_token)


# 수집 연결
# /api/v1/coverage/connections/{connection_id}/runs
@change_router.get("/api/v1/coverage/connections/{connection_id}/runs")
def connection_runs(connection_id: uuid.UUID, limit: int = Query(default=API_COVERAGE_RUN_PAGE_SIZE, ge=1, le=200), _who: Person = Depends(operator),
                    ctx=Depends(app_context)):
    """
    수집 연결의 실행 기록(최신순): 상태·사유·항목 수·완전성·시각

    Args:
        connection_id: 수집 연결 ID
        limit: 돌려줄 실행 수 (1~200, 기본 50)
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: {'items': 실행마다 상태·사유·항목 수·완전성·시각}
    """
    return coverage_service.connection_runs(ctx.repo, connection_id, limit=limit)


# 수집 연결
# /api/v1/coverage/connections/{connection_id}/collect
@change_router.post("/api/v1/coverage/connections/{connection_id}/collect", status_code=202)
def collect(connection_id: uuid.UUID, who: Person = Depends(operator), ctx=Depends(app_context)):
    """
    수집 연결 하나의 수집 작업을 넣는다 (이미 있으면 그 작업)

    Args:
        connection_id: 수집 연결 ID
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 넣은 (또는 이미 있던) 수집 작업, 202
    """
    return coverage_service.request_collection(ctx, connection_id, who.subject)


# 수집 연결
# /api/v1/coverage/collector/{connection_id}
@collector_config_router.get("/api/v1/coverage/collector/{connection_id}")
def collector_config(connection_id: uuid.UUID, _token=Depends(_machine), ctx=Depends(app_context)):
    """
    고객 환경 수집기가 읽는 연결 설정과 탐지 규칙

    Args:
        connection_id: 수집 연결 ID
        _token: 수집기 토큰 (이 연결의 토큰인지 _machine 의존성이 확인한 값)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 연결 설정·판, 지문 계약, 켜진 규칙, 꺼진 탐지기
    """
    return coverage_service.collector_config(ctx, connection_id)


# 수집 연결
# /api/v1/coverage/collector/{connection_id}/runs
@collector_config_router.post("/api/v1/coverage/collector/{connection_id}/runs")
def start(connection_id: uuid.UUID, body: Start, token=Depends(_machine), ctx=Depends(app_context)):
    """
    수집기의 실행 시작 (같은 요청 ID는 같은 실행을 돌려준다)

    Args:
        connection_id: 수집 연결 ID
        body (Start): 수집기가 아는 연결 판, 요청 ID, 지문 계약
        token: 수집기 토큰 (이 연결의 토큰인지 _machine 의존성이 확인한 값)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 시작한 (또는 같은 요청 ID로 이미 있던) 실행
    """
    return coverage_service.start_run(ctx, connection_id, revision=body.revision, request_id=body.request_id,
                                      contract=body.contract.model_dump(), token=token)


# 수집 연결
# /api/v1/coverage/collector/{connection_id}/runs/{run_id}/batches
@collector_config_router.put("/api/v1/coverage/collector/{connection_id}/runs/{run_id}/batches")
def append(connection_id: uuid.UUID, run_id: uuid.UUID, body: Batch, token=Depends(_machine), ctx=Depends(app_context)):
    """
    수집기의 관측 배치 하나 저장 (같은 배치를 다시 보내도 멱등)

    Args:
        connection_id: 수집 연결 ID
        run_id: 실행 ID
        body (Batch): 배치 번호와 관측 목록
        token: 수집기 토큰 (이 연결의 토큰인지 _machine 의존성이 확인한 값)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: {'accepted': True, 'index': 저장한 배치 번호}
    """
    coverage_service.append_batch(ctx.repo, connection_id, run_id, body, token)
    return {"accepted": True, "index": body.index}


# 수집 연결
# /api/v1/coverage/collector/{connection_id}/runs/{run_id}/finish
@collector_config_router.post("/api/v1/coverage/collector/{connection_id}/runs/{run_id}/finish")
def finish(connection_id: uuid.UUID, run_id: uuid.UUID, body: Finish, token=Depends(_machine), ctx=Depends(app_context)):
    """
    수집기의 실행 종료

    Args:
        connection_id: 수집 연결 ID
        run_id: 실행 ID
        body (Finish): 배치 수·항목 수·상태·사유
        token: 수집기 토큰 (이 연결의 토큰인지 _machine 의존성이 확인한 값)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 끝난 실행
    """
    return coverage_service.finish_run(ctx.repo, connection_id, run_id, body, token)
