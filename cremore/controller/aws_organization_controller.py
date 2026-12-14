"""AWS Organizations 설정 리소스의 HTTP 입구.

1. 요청 모델과 인증 의존성으로 입력을 확인한다.
2. 서비스가 처리한 결과를 기존 HTTP 형식으로 돌려준다.
3. 라우터 묶음은 main에서 기존 등록 순서를 유지하도록 조립한다.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends

from cremore.controller.control_dependency import Person, operator
from cremore.controller.dependency import app_context
from cremore.service import (
    aws_setting_service,
)

router = APIRouter()


# AWS Organizations 설정
# /api/v1/settings/aws-organizations
@router.get("/api/v1/settings/aws-organizations")
def get_organizations(_who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    Organizations 탐색 설정 (StackSet의 공유 ExternalId, OU 범위, 제외 계정, Control Tower 정보)

    Args:
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 설정 값, 지금 탐색하는지(effective), 주기, 마지막으로 바꾼 사람과 시각
    """
    return aws_setting_service.organizations_view(ctx.repo, ctx.settings)


# AWS Organizations 설정
# /api/v1/settings/aws-organizations
@router.put("/api/v1/settings/aws-organizations")
def put_organizations(body: dict, who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    StackSet의 공유 ExternalId, OU 범위, 탐색 스위치 저장

    모두 비밀도 인프라도 아닌, 관리자가 AWS에서 옮겨 적는 값이다. 배포를 못 바꾸는 운영자도 조직 온보딩을 끝낼 수 있게 여기서 정한다.

    Args:
        body: 바꿀 필드 (external_id, ou_ids, excludes, enabled, Control Tower 필드)
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 저장 뒤의 Organizations 탐색 설정
    """
    return aws_setting_service.save_organizations(ctx.repo, ctx.settings, body, who.subject)
