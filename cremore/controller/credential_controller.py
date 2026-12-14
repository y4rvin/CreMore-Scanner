"""발견된 자격증명 리소스의 HTTP 입구.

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
from cremore.controller.response_helper import accepted, page_rows
from cremore.service import credential_service, finding_service

credentials_router = APIRouter()
credential_usage_router = APIRouter()


# 발견된 자격증명
# /api/v1/credentials
@credentials_router.get("/api/v1/credentials")
def credentials(response: Response, _who: Person = Depends(operator),
                limit: int = Query(default=API_CREDENTIAL_PAGE_SIZE, ge=1, le=500), cursor: uuid.UUID | None = None,
                ctx=Depends(app_context)) -> list[dict]:
    """
    발견 한 쪽의 자격증명 (다음 쪽이 있으면 X-Next-Cursor 헤더)

    Args:
        response: 응답 (쪽 넘김 헤더 X-Page-Limit·X-Next-Cursor를 단다)
        _who: 수행자 (값은 쓰지 않는다)
        limit: 쪽 크기 (1~500, 기본 200)
        cursor: 다음 쪽 커서 (직전 응답의 X-Next-Cursor 헤더 값, 첫 쪽이면 생략)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        list[dict]: 자격증명의 표시 필드
    """
    page = page_rows(finding_service.finding_page(ctx.repo, limit, cursor), response, limit)
    return credential_service.list_credentials(ctx.repo, page)


# 발견된 자격증명
# /api/v1/credentials/{credential_id}/usage
@credential_usage_router.get("/api/v1/credentials/{credential_id}/usage")
def credential_usage(credential_id: str, _who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    저장된 관찰된 사용 스냅샷 (소유 계정이 확인되지 않은 것은 ACCOUNT_UNVERIFIED)

    Args:
        credential_id: 자격증명 ID
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 기법 표시를 붙인 사용 스냅샷 (진행 중인 백그라운드 수집이 있으면 refresh_job)
    """
    return credential_service.usage(ctx.repo, credential_id)


# 발견된 자격증명
# /api/v1/credentials/{credential_id}/usage/refresh
@credential_usage_router.post("/api/v1/credentials/{credential_id}/usage/refresh")
def refresh_credential_usage(credential_id: str, background: bool = False,
                             _who: Person = Depends(operator), ctx=Depends(app_context)):
    """
    키의 관찰된 사용을 지금 다시 모아 스냅샷으로 저장한다 (읽기 전용 AWS 호출, background면 202)

    Args:
        credential_id: 자격증명 ID
        background: True면 작업자에게 맡기고 202로 답한다 (기본 False)
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 다시 모은 사용 스냅샷 (맡겼으면 202와 작업)
    """

    queued, payload = credential_service.refresh_usage(ctx, credential_id, background)
    return accepted(payload) if queued else payload
