"""AWS 스캐너 신원 리소스의 HTTP 입구.

1. 요청 모델과 인증 의존성으로 입력을 확인한다.
2. 서비스가 처리한 결과를 기존 HTTP 형식으로 돌려준다.
3. 라우터 묶음은 main에서 기존 등록 순서를 유지하도록 조립한다.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends

from cremore.controller.control_dependency import Person, operator
from cremore.controller.dependency import app_context
from cremore.service import aws_service

router = APIRouter()
approve_aws_scanner_identity_router = APIRouter()


# AWS 스캐너 신원
# /api/v1/aws/scanner-identity
@router.get("/api/v1/aws/scanner-identity")
def aws_scanner_identity(_who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    API·작업자 프로세스가 각각 AWS에서 누구로 보이는지와 관리자가 승인한 신원

    Args:
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 두 프로세스가 AWS에서 보이는 신원, 승인할 수 있는지와 승인 정보, 보류 사유, 허브·권한 세트 정책
    """
    return aws_service.scanner_identity(ctx)


# AWS 스캐너 신원 다시 확인
# /api/v1/aws/scanner-identity/refresh
@router.post("/api/v1/aws/scanner-identity/refresh")
def refresh_aws_scanner_identity(who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    API 신원을 캐시 없이 다시 보고, 작업자에게도 곧바로 다시 확인해 보고하게 한 뒤(DB의 요청 — 작업자가 읽는다) 그 보고를 잠시 기다린다

    Args:
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: GET과 같은 모양
    """
    return aws_service.refresh_scanner_identity(ctx, who.subject)


# AWS 스캐너 신원
# /api/v1/aws/scanner-identity
@approve_aws_scanner_identity_router.put("/api/v1/aws/scanner-identity")
def approve_aws_scanner_identity(
    body: dict, who: Person = Depends(operator), ctx=Depends(app_context)
) -> dict:
    """
    두 프로세스가 도는 신원을 스캐너 신원으로 승인한다. 멤버 역할은 이 신원을 믿도록 배포된다

    Args:
        body: confirm: true 필수, role_arn·sso_region 선택
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 승인 뒤의 스캐너 신원 (GET과 같은 모양)
    """
    return aws_service.approve_scanner_identity(ctx, body, who.subject)
