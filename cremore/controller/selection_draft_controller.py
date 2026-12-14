"""범위 선택 초안 리소스의 HTTP 입구.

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
    scope_catalog_service,
)

router = APIRouter()
create_selection_draft_router = APIRouter()


# 범위 선택 초안
# /api/v1/selection-drafts/{draft_id}
@router.get("/api/v1/selection-drafts/{draft_id}")
def get_selection_draft(draft_id: str, _who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    선택 초안 하나 (기한이 지났거나 고정한 리소스가 지금 카탈로그와 다르면 EXPIRED)

    Args:
        draft_id: 선택 초안 ID
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 초안의 공개 모양과 (READY면) 고른 리소스, 없으면 404
    """
    return scope_catalog_service.get_selection_draft(ctx, parse_uuid(draft_id, "draft_id"))


# 범위 선택 초안
# /api/v1/selection-drafts/{draft_id}/cancel
@router.post("/api/v1/selection-drafts/{draft_id}/cancel")
def cancel_selection_draft(draft_id: str, _who: Person = Depends(operator),
                           ctx=Depends(app_context)) -> dict:
    """
    선택 초안 취소 (QUEUED·PREPARING·READY일 때만 바뀐다)

    Args:
        draft_id: 선택 초안 ID
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 초안의 공개 모양, 없으면 404
    """
    return scope_catalog_service.cancel_selection_draft(ctx.repo, parse_uuid(draft_id, "draft_id"))


# 범위 선택 초안
# /api/v1/connections/{kind}/{connection_id}/selection-drafts
@create_selection_draft_router.post("/api/v1/connections/{kind}/{connection_id}/selection-drafts", status_code=201)
def create_selection_draft(kind: str, connection_id: str, body: dict, _who: Person = Depends(operator),
                           ctx=Depends(app_context)) -> dict:
    """
    질의에 맞는 카탈로그 항목 전부를 정확한 리소스 ID로 고정한다 (나중에 늘어나는 선택이 아니다)
    ``patterns``(선택): ``*``·``?``를 쓴 이름이나 경로(예: ``platform/*``), 이름이나 참조가 하나라도 맞으면 남긴다.

    Args:
        kind: 대상 종류: 'source'(소스 연결) 또는 'aws'(AWS 계정)
        connection_id: 대상 ID (kind가 'source'면 소스 연결, 'aws'면 AWS 계정의 ID)
        body: 카탈로그 질의와 선택적 patterns (*·?를 쓰는 이름·경로, 64개 이하)
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 초안의 공개 모양과 고른 리소스, 201
    """

    return scope_catalog_service.create_selection_draft(ctx, kind, connection_id, body)
