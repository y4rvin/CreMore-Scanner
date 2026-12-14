"""인벤토리 보고서 리소스의 HTTP 입구.

1. 요청 모델과 인증 의존성으로 입력을 확인한다.
2. 서비스가 처리한 결과를 기존 HTTP 형식으로 돌려준다.
3. 라우터 묶음은 main에서 기존 등록 순서를 유지하도록 조립한다.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends

from cremore.controller.control_dependency import Person, operator
from cremore.controller.dependency import app_context
from cremore.service import (
    settings_service,
)

router = APIRouter()


# 인벤토리 보고서
# /api/v1/settings/inventory-manifests
@router.get("/api/v1/settings/inventory-manifests")
def get_inventory_manifests(_who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    버킷마다 읽을 S3 Inventory 보고서 연결

    Args:
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 적용 중인 연결, 설정이 고정했는지, 마지막으로 바꾼 사람과 시각
    """
    return settings_service.inventory_manifests_view(ctx.repo, ctx.settings)


# 인벤토리 보고서
# /api/v1/settings/inventory-manifests
@router.put("/api/v1/settings/inventory-manifests")
def put_inventory_manifests(body: dict, who: Person = Depends(operator),
                            ctx=Depends(app_context)) -> dict:
    """
    연결의 버킷을 AWS가 쓰는 S3 Inventory 보고서에 잇는다 (이미 있는 보고서의 위치만 기록하고 아무것도 만들지 않는다)

    어느 보고서가 어느 버킷의 것인지는 배포를 고치는 사람이 아니라 스캔을 돌리는 사람이 안다. 지금 S3에 닿는지 확인해도
    스캔할 때 읽힌다는 보장이 없으므로 여기서는 확인하지 않는다.

    Args:
        body: {'bindings': {'<연결>/<버킷>': {manifest_bucket, manifest_key}}}
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 저장 뒤의 S3 Inventory 보고서 연결
    """
    return settings_service.save_inventory_manifests(ctx.repo, ctx.settings, body, who.subject)
