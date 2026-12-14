"""AWS Identity Center 설정 리소스의 HTTP 입구.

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


# AWS Identity Center 설정
# /api/v1/settings/aws-identity-center
@router.get("/api/v1/settings/aws-identity-center")
def get_identity_center(_who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    IAM Identity Center의 권한 세트

    Args:
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 권한 세트와 마지막으로 바꾼 사람·시각
    """
    return aws_setting_service.identity_center_view(ctx.repo, ctx.settings)


# AWS Identity Center 설정
# /api/v1/settings/aws-identity-center
@router.put("/api/v1/settings/aws-identity-center")
def put_identity_center(body: dict, who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    권한 세트 고르기

    이 배포를 운영하는 사람이 환경을 못 바꾸는 경우가 많아 여기서 정한다. 설정이 고정한 값이 이기며, 조용히 무시하지 않고
    거절로 알린다.

    Args:
        body: 바꿀 필드 (permission_set)
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 저장 뒤의 Identity Center 설정
    """
    return aws_setting_service.save_identity_center(ctx.repo, ctx.settings, body, who.subject)
