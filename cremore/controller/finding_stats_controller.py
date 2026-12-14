"""발견 통계 리소스의 HTTP 입구.

1. 요청 모델과 인증 의존성으로 입력을 확인한다.
2. 서비스가 처리한 결과를 기존 HTTP 형식으로 돌려준다.
3. 라우터 묶음은 main에서 기존 등록 순서를 유지하도록 조립한다.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends

from cremore.controller.control_dependency import Person, operator
from cremore.controller.dependency import app_context
from cremore.service import finding_service

router = APIRouter()


# 발견 통계
# /api/v1/stats
@router.get("/api/v1/stats")
def stats(_who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    발견 수: 전체·열린 것과 심각도·처리 상태별 묶음

    Args:
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: total, open, by_severity, by_workflow_status 등
    """
    return finding_service.stats(ctx.repo)
