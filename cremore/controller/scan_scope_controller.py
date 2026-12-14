"""스캔 범위 프로필 리소스의 HTTP 입구.

1. 요청 모델과 인증 의존성으로 입력을 확인한다.
2. 서비스가 처리한 결과를 기존 HTTP 형식으로 돌려준다.
3. 라우터 묶음은 main에서 기존 등록 순서를 유지하도록 조립한다.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends

from cremore.controller.control_dependency import Person, operator
from cremore.controller.dependency import app_context
from cremore.service import (
    scope_service,
)

router = APIRouter()
scope_profiles_router = APIRouter()


# 스캔 범위 프로필
# /api/v1/scan-scope-profiles/{profile_id}
@router.patch("/api/v1/scan-scope-profiles/{profile_id}")
def update_scope_profile(profile_id: str, body: dict, who: Person = Depends(operator),
                         ctx=Depends(app_context)) -> dict:
    """
    범위 프로필의 새 판 저장 (expected_version이 다른 사람의 변경을 덮어쓰지 않게 막는다)

    Args:
        profile_id: 범위 프로필 ID
        body: 화면이 보낸 프로필 (expected_version 포함)
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 저장한 프로필의 공개 모양
    """

    return scope_service.update_profile(ctx, profile_id, body, who.subject)


# 스캔 범위 프로필
# /api/v1/scan-scope-profiles/{profile_id}/preview
@router.post("/api/v1/scan-scope-profiles/{profile_id}/preview")
def preview_scope_profile(profile_id: str, _who: Person = Depends(operator),
                          ctx=Depends(app_context)) -> dict:
    """
    저장된 프로필을 지금 카탈로그에 맞춰 만료가 있는 고정 계획으로 푼다

    Args:
        profile_id: 범위 프로필 ID
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 계획의 공개 모양 (프로필 포함)
    """

    return scope_service.preview_profile(ctx, profile_id)


# 스캔 범위 프로필
# /api/v1/connections/{kind}/{connection_id}/scan-scope-profiles
@scope_profiles_router.get("/api/v1/connections/{kind}/{connection_id}/scan-scope-profiles")
def scope_profiles(kind: str, connection_id: str, _who: Person = Depends(operator),
                   ctx=Depends(app_context)) -> dict:
    """
    대상 하나의 저장한 범위 프로필과 범위 실행, 범위 상태

    Args:
        kind: 대상 종류: 'source'(소스 연결) 또는 'aws'(AWS 계정)
        connection_id: 대상 ID (kind가 'source'면 소스 연결, 'aws'면 AWS 계정의 ID)
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: kind·connection_id·profiles(최대 200개)·runs·state
    """

    return scope_service.connection_profiles(ctx, kind, connection_id)


# 스캔 범위 프로필
# /api/v1/connections/{kind}/{connection_id}/scan-scope-profiles
@scope_profiles_router.post("/api/v1/connections/{kind}/{connection_id}/scan-scope-profiles", status_code=201)
def create_scope_profile(kind: str, connection_id: str, body: dict, who: Person = Depends(operator),
                         ctx=Depends(app_context)) -> dict:
    """
    승인한 새 범위 프로필 저장 (정확한 리소스 ID와 리소스별 옵션)

    Args:
        kind: 대상 종류: 'source'(소스 연결) 또는 'aws'(AWS 계정)
        connection_id: 대상 ID (kind가 'source'면 소스 연결, 'aws'면 AWS 계정의 ID)
        body: 화면이 보낸 프로필 (정확한 리소스 ID와 리소스별 옵션)
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 저장한 프로필의 공개 모양, 201
    """

    return scope_service.save_profile(ctx, kind, connection_id, body, who.subject)
