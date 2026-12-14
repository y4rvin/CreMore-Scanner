"""AWS 자격증명 인벤토리 리소스의 HTTP 입구.

1. 요청 모델과 인증 의존성으로 입력을 확인한다.
2. 서비스가 처리한 결과를 기존 HTTP 형식으로 돌려준다.
3. 라우터 묶음은 main에서 기존 등록 순서를 유지하도록 조립한다.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query

from cremore.config import (
    API_AWS_INVENTORY_PAGE_SIZE,
)
from cremore.controller.control_dependency import Person, operator
from cremore.controller.dependency import app_context
from cremore.service import coverage_service

router = APIRouter()




# AWS 자격증명 인벤토리
# /api/v1/aws/accounts/{account_id}/credential-inventory
@router.get("/api/v1/aws/accounts/{account_id}/credential-inventory")
def aws_inventory(account_id: uuid.UUID, offset: int = Query(default=0, ge=0),
                  limit: int = Query(default=API_AWS_INVENTORY_PAGE_SIZE, ge=1, le=5000),
                  snapshot_revision: str = Query(default="", pattern=r"^(?:[a-f0-9]{64})?$"),
                  _who: Person = Depends(operator), ctx=Depends(app_context)):
    """
    AWS 계정 하나의 자격증명 인벤토리 한 쪽 (snapshot_revision은 넘겨 보는 동안 고정할 스냅샷 판)

    Args:
        account_id: 등록한 AWS 계정의 ID (CreMore UUID)
        offset: 건너뛸 개수 (0 이상, 기본 0)
        limit: 쪽 크기 (1~5000, 기본 5000)
        snapshot_revision: 넘겨 보는 동안 고정할 스냅샷 판 (처음이면 빈 글)
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 인벤토리 응답 한 쪽 (계정이 없으면 404 ACCOUNT_NOT_FOUND)
    """
    return coverage_service.aws_inventory(ctx, account_id, offset=offset, limit=limit,
                                          snapshot_revision=snapshot_revision)


# AWS 자격증명 인벤토리
# /api/v1/aws/accounts/{account_id}/credential-inventory/refresh
@router.post("/api/v1/aws/accounts/{account_id}/credential-inventory/refresh", status_code=202)
def refresh_aws_inventory(account_id: uuid.UUID, who: Person = Depends(operator), ctx=Depends(app_context)):
    """
    AWS 계정 하나의 IAM·CloudTrail 인벤토리를 다시 수집하도록 작업을 넣는다

    Args:
        account_id: 등록한 AWS 계정의 ID (CreMore UUID)
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 작업을 넣은 뒤의 인벤토리 응답, 202
    """
    return coverage_service.refresh_aws_inventory(ctx, account_id, who.subject)
