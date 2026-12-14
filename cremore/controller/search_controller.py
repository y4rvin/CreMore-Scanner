"""통합 검색 리소스의 HTTP 입구.

1. 요청 모델과 인증 의존성으로 입력을 확인한다.
2. 서비스가 처리한 결과를 기존 HTTP 형식으로 돌려준다.
3. 라우터 묶음은 main에서 기존 등록 순서를 유지하도록 조립한다.
"""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, Query

from cremore.config import API_SEARCH_GROUP_LIMIT
from cremore.controller.control_dependency import Person, operator
from cremore.controller.dependency import app_context
from cremore.service import credential_service

router = APIRouter()


# 통합 검색
# /api/v1/search
@router.get("/api/v1/search", operation_id="unified_search")
def unified_search(q: str = "", limit: int = API_SEARCH_GROUP_LIMIT,
                   kind: Literal["provider_connection", "connection", "aws_account", "finding", "asset", "managed_object"] | None = None,
                   offset: int = Query(default=0, ge=0), _who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    목록으로 볼 수 있는 객체들을 한 번에 검색

    Args:
        q: 검색어
        limit: 묶음마다의 개수 (1~50으로 잘린다, 기본 10)
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 검색어와 종류별 묶음
    """
    return credential_service.search(ctx.repo, q, limit, kind=kind, offset=offset)
