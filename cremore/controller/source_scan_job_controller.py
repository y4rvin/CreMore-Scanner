"""소스 스캔 작업 리소스의 HTTP 입구.

1. 요청 모델과 인증 의존성으로 입력을 확인한다.
2. 서비스가 처리한 결과를 기존 HTTP 형식으로 돌려준다.
3. 라우터 묶음은 main에서 기존 등록 순서를 유지하도록 조립한다.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends

from cremore.controller.control_dependency import Person, operator
from cremore.controller.dependency import app_context
from cremore.controller.response_helper import parse_uuid
from cremore.service import (
    connection_service,
)

router = APIRouter()
cancel_source_scan_router = APIRouter()


# 소스 스캔 작업
# /api/v1/source-scan-jobs
@router.get("/api/v1/source-scan-jobs")
def source_scan_jobs(_who: Person = Depends(operator), ctx=Depends(app_context)) -> list[dict]:
    """
    최근 작업 200개를 소스 스캔 작업 모양으로 (AWS 역할 확인 작업은 뺀다)

    Args:
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        list[dict]: 작업마다 연결 이름·상태·안전한 오류 코드 (끝난 콘텐츠 스캔은 지금 탐지 정책 대비 기준)
    """
    return connection_service.list_source_scan_jobs(ctx)


# 소스 스캔 작업
# /api/v1/source-scan-jobs/{job_id}/cancel
@cancel_source_scan_router.post("/api/v1/source-scan-jobs/{job_id}/cancel")
def cancel_source_scan(job_id: str, who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    소스 스캔 작업 중지 (기다리던 자격증명 확인을 거두면 확인 기록에 남긴다)

    Args:
        job_id: 소스 스캔 작업 ID
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 작업의 대시보드 모양 (없으면 404, 이미 멈출 수 없으면 409)
    """
    return connection_service.cancel_source_scan(ctx.repo, parse_uuid(job_id, "job_id"), who.subject)
