"""신원별 노출 면 리소스의 HTTP 입구.

1. 요청 모델과 인증 의존성으로 입력을 확인한다.
2. 서비스가 처리한 결과를 기존 HTTP 형식으로 돌려준다.
3. 라우터 묶음은 main에서 기존 등록 순서를 유지하도록 조립한다.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Response

from cremore.config import API_CREDENTIAL_PAGE_SIZE
from cremore.controller.control_dependency import Person, operator
from cremore.controller.dependency import app_context
from cremore.controller.response_helper import page_rows
from cremore.service import credential_service, finding_service

router = APIRouter()


# 신원별 노출 면
# /api/v1/exposure-surface
@router.get("/api/v1/exposure-surface")
def exposure_surface(response: Response, _who: Person = Depends(operator),
                     limit: int = Query(default=API_CREDENTIAL_PAGE_SIZE, ge=1, le=500), cursor: uuid.UUID | None = None,
                     ctx=Depends(app_context)) -> dict:
    """
    열린 발견을 자격증명이 속한 신원별로 묶은 노출 면

    Args:
        response: 응답 (쪽 넘김 헤더 X-Page-Limit·X-Next-Cursor를 단다)
        _who: 수행자 (값은 쓰지 않는다)
        limit: 쪽 크기 (1~500, 기본 200)
        cursor: 다음 쪽 커서 (직전 응답의 X-Next-Cursor 헤더 값, 첫 쪽이면 생략)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 신원 묶음, 신원 없는 수, 합계
    """

    page = page_rows(finding_service.finding_page(ctx.repo, limit, cursor), response, limit)
    return credential_service.exposure_surface(ctx.repo, ctx.settings, page)
