"""연동 설정의 기능 체크 HTTP 입구.

1. 자격을 넣기 전의 안내라 저장하는 것이 없다.
2. 서비스가 계산한 결과를 그대로 돌려준다 — 자격을 넣고 확인하고 저장하는 것은 연결 설정 세션 경로다.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Response
from pydantic import BaseModel

from cremore.controller.control_dependency import Person, operator
from cremore.controller.dependency import app_context
from cremore.service import (
    integration_setup_service,
    provider_connection_service,
)

router = APIRouter()


class SetupCatalog(BaseModel):
    """기능 목록과 서비스마다 받는 판·체크할 수 있는 기능"""

    features: list[dict]
    services: list[dict]


class SetupRequirements(BaseModel):
    """체크한 기능의 상태, 칸마다 필요한 권한, 다른 서비스·설치에 필요한 것"""

    provider: str
    edition: str
    features: list[dict]
    credentials: list[dict]
    needs: list[dict]


# 기능 체크 카탈로그
# /api/v1/integration-setup/catalog
@router.get("/api/v1/integration-setup/catalog", operation_id="integration_setup_catalog", response_model=SetupCatalog)
def integration_setup_catalog(_who: Person = Depends(operator)) -> dict:
    """서비스마다 받는 판과 체크할 수 있는 기능(지원하는 판·선택)

    Args:
        _who: 수행자 (값은 쓰지 않는다)

    Returns:
        dict: features·services.
    """
    return integration_setup_service.catalog_view()


# 체크한 기능에 필요한 칸·권한
# /api/v1/integration-setup/requirements
@router.post("/api/v1/integration-setup/requirements", operation_id="integration_setup_requirements",
             response_model=SetupRequirements)
def integration_setup_requirements(body: dict, _who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """체크한 기능에 필요한 자격 칸·권한과 다른 서비스·설치에 필요한 것 (저장하지 않는다)

    Args:
        body: provider·edition·features·options.
        _who: 수행자 (값은 쓰지 않는다)
        ctx: 저장소·설치 설정을 제공하는 앱 의존성.

    Returns:
        dict: provider·edition·features·credentials·needs.
    """
    return integration_setup_service.requirements(ctx.repo, body, ctx.settings)


class RenewCredential(BaseModel):
    connection_id: uuid.UUID
    expected_revision: int
    credential: dict[str, str]
    # 지울 선택 칸 이름(자기 역할이 있는 칸만 — 값은 받지 않는다)
    clear: list[str] = []


@router.post("/api/v1/integration-setup/credentials/renew", operation_id="integration_setup_renew_credential")
def integration_setup_renew_credential(body: RenewCredential, response: Response,
                                       who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """기존 인증 방식의 교체 자격을 확인에 맡긴다. 지금 자격은 확인을 통과할 때까지 유지한다. clear의 선택 칸은 지운다."""
    response.headers["Cache-Control"] = "no-store"
    return provider_connection_service.renew_credential(
        ctx.repo, ctx.settings, str(body.connection_id),
        {"expected_revision": body.expected_revision, "credential": body.credential, "clear": body.clear}, who.subject)
