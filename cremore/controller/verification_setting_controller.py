"""자격증명 검증 설정 리소스의 HTTP 입구.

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
get_cross_host_router = APIRouter()


# 자격증명 검증 설정
# /api/v1/settings/credential-verification
@router.get("/api/v1/settings/credential-verification")
def get_credential_verification(_who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    발견 자격증명 검증 스위치

    Args:
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 적용 여부, 스위치, 설치가 허용하는지, 마지막으로 바꾼 사람과 시각
    """
    return settings_service.verification_view(ctx.repo, ctx.settings)


# 자격증명 검증 설정
# /api/v1/settings/credential-verification
@router.put("/api/v1/settings/credential-verification")
def put_credential_verification(body: dict, who: Person = Depends(operator),
                                ctx=Depends(app_context)) -> dict:
    """
    발견 자격증명 검증 켜기·끄기 (CREDENTIAL_VERIFICATION_MODE=disabled면 켤 수 없다)

    Args:
        body: {'enabled': true|false}
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 저장 뒤의 검증 스위치
    """
    return settings_service.save_verification(ctx.repo, ctx.settings, body, who.subject)


# 자격증명 검증 설정
# /api/v1/settings/cross-host-verification
@get_cross_host_router.get("/api/v1/settings/cross-host-verification")
def get_cross_host(_who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    다른 호스트 검증 스위치 (거절된 GitHub 토큰을 등록한 다른 호스트에서 다시 확인)

    Args:
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 적용 여부, 스위치, 설치 허용, 검증 필요, 마지막으로 바꾼 사람과 시각
    """
    return settings_service.cross_host_view(ctx.repo, ctx.settings)


# 자격증명 검증 설정
# /api/v1/settings/cross-host-verification
@get_cross_host_router.put("/api/v1/settings/cross-host-verification")
def put_cross_host(body: dict, who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    다른 호스트 검증 켜기·끄기

    Args:
        body: {'enabled': true|false}
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 저장 뒤의 다른 호스트 검증 스위치
    """
    return settings_service.save_cross_host(ctx.repo, ctx.settings, body, who.subject)
