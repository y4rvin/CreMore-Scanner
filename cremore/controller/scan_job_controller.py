"""스캔 작업 리소스의 HTTP 입구.

1. 요청 모델과 인증 의존성으로 입력을 확인한다.
2. 서비스가 처리한 결과를 기존 HTTP 형식으로 돌려준다.
3. 라우터 묶음은 main에서 기존 등록 순서를 유지하도록 조립한다.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends

from cremore.config import API_SCAN_PAGE_SIZE
from cremore.controller.control_dependency import Person, operator
from cremore.controller.dependency import app_context
from cremore.service import (
    scan_job_service,
)

router = APIRouter()


# 스캔 작업
# /api/v1/scan-jobs
@router.get("/api/v1/scan-jobs")
def list_scan_jobs(_who: Person = Depends(operator), limit: int = API_SCAN_PAGE_SIZE, ctx=Depends(app_context)) -> list[dict]:
    """
    최근 스캔 작업 (limit은 1~500으로 자른다)

    Args:
        _who: 수행자 (값은 쓰지 않는다)
        limit: 돌려줄 작업 수 (1~500으로 잘린다, 기본 100)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        list[dict]: 최근 스캔 작업의 공개 모양 (payload와 SaaS·클라우드 예외 문장은 없다)
    """
    return scan_job_service.list_jobs(ctx.repo, limit)


# 스캔 작업
# /api/v1/scan-jobs/{job_id}
@router.get("/api/v1/scan-jobs/{job_id}")
def get_scan_job(job_id: uuid.UUID, _who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    스캔 작업 하나

    Args:
        job_id: 스캔 작업 ID
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 작업의 공개 모양 (없으면 404)
    """
    return scan_job_service.get_job(ctx.repo, job_id)
