"""AWS 계정 리소스의 HTTP 입구.

1. 요청 모델과 인증 의존성으로 입력을 확인한다.
2. 서비스가 처리한 결과를 기존 HTTP 형식으로 돌려준다.
3. 라우터 묶음은 main에서 기존 등록 순서를 유지하도록 조립한다.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends

from cremore.controller.control_dependency import Person, operator
from cremore.controller.dependency import app_context
from cremore.controller.response_helper import accepted, parse_uuid
from cremore.engine.aws.account_access_checker import SCANNER
from cremore.service import aws_account_service, aws_service

router = APIRouter()
aws_accounts_router = APIRouter()
aws_onboarding_router = APIRouter()
aws_account_onboarding_router = APIRouter()


# AWS 계정
# /api/v1/aws/accounts/discover
@router.post("/api/v1/aws/accounts/discover")
def discover_now(source: str = "org", who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    작업자의 다음 폴링을 기다리지 않고 발견 스윕을 지금 한 번 실행한다(읽기 전용, AWS에서는 아무것도 바꾸지 않는다)
    대시보드에서 켠 스위치의 결과가 한 시간 안이 아니라 바로 보인다. 계정을 등록하고 검증을 대기열에 넣는다

    Args:
        source: 발견 소스: 'org'(Organizations)만
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 발견 결과 (작업자에게 맡겼으면 202로 답한다)
    """
    queued, payload = aws_account_service.discover_now(ctx, source, who.subject)
    return accepted(payload) if queued else payload


# AWS 계정
# /api/v1/aws/accounts
@aws_accounts_router.get("/api/v1/aws/accounts")
def aws_accounts(_who: Person = Depends(operator), ctx=Depends(app_context)) -> list[dict]:
    """
    연결한 AWS 계정 목록

    Args:
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        list[dict]: 계정마다의 공개 모양
    """
    return aws_account_service.list_accounts(ctx)


# AWS 계정
# /api/v1/aws/accounts/onboarding
@aws_onboarding_router.get("/api/v1/aws/accounts/onboarding")
def aws_onboarding(_who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    계정을 연결하는 길(Identity Center·Organizations·직접)이 있는지, 이 설치의 상태만으로 답한다

    Args:
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 승인 여부, 리전, 스캐너 역할 이름, 소스별 지원(Organizations 자동 발견 설정 포함)
    """
    return aws_account_service.onboarding(ctx)


# AWS 계정
# /api/v1/aws/accounts/discoverable
@aws_onboarding_router.post("/api/v1/aws/accounts/discoverable")
def aws_discoverable(
    source: str = "org", who: Person = Depends(operator), ctx=Depends(app_context)
) -> dict:
    """
    발견 소스가 지금 등록할 수 있는 계정. 조직의 계정 목록 조회는 외부 API 비용을 쓰므로 명시적인 POST로만 시작한다.

    Args:
        source: 발견 소스: 'org'(Organizations)만
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 소스 상태와 계정마다 등록 여부·고를 수 있는지 (작업자에게 맡겼으면 202)
    """
    queued, payload = aws_account_service.discoverable(ctx, source, who.subject)
    return accepted(payload) if queued else payload


# AWS 계정
# /api/v1/aws/accounts/{account_id}/onboarding
@aws_account_onboarding_router.get("/api/v1/aws/accounts/{account_id}/onboarding", operation_id="aws_account_onboarding")
def aws_account_onboarding(
    account_id: str, _who: Person = Depends(operator), ctx=Depends(app_context)
) -> dict:
    """
    계정 하나와 그 계정에 멤버 스캐너 역할을 배포하는 CloudFormation 안내

    Args:
        account_id: AWS 계정 ID (aws_accounts.id)
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 계정의 공개 모양과 CloudFormation 배포 안내
    """
    return aws_account_service.account_onboarding(ctx, parse_uuid(account_id, "account_id"))


# AWS 계정
# /api/v1/aws/accounts/validate
@aws_account_onboarding_router.post("/api/v1/aws/accounts/validate")
def validate_all_aws_accounts(_who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    켜져 있고 검증할 수 있는 계정 모두의 스캐너 역할 검증

    Args:
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: {'accounts': 계정마다의 검증 결과}
    """
    return aws_account_service.validate_all(ctx)


# AWS 계정
# /api/v1/aws/accounts/{account_id}/validate
@aws_account_onboarding_router.post("/api/v1/aws/accounts/{account_id}/validate")
def validate_aws_account(
    account_id: str, purpose: str = SCANNER, _who: Person = Depends(operator), ctx=Depends(app_context)
) -> dict:
    """
    목적의 역할을 맡을 수 있는지와 맡은 신원이 등록한 계정에 있는지를 함께 확인한다 (읽기 전용 STS 호출)

    Args:
        account_id: AWS 계정 ID (aws_accounts.id)
        purpose: 접근 목적. scanner만 받는다 (기본 SCANNER)
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 검증 상태와 check (COMPLETED·SUPERSEDED·QUEUED)
    """
    return aws_account_service.validate_for_purpose(ctx, account_id, purpose)


# AWS 계정
# /api/v1/aws/accounts/{account_id}/onboarding/validate
@aws_account_onboarding_router.post("/api/v1/aws/accounts/{account_id}/onboarding/validate")
def validate_aws_onboarding(
    account_id: str, _who: Person = Depends(operator), ctx=Depends(app_context)
) -> dict:
    """
    계정 하나의 스캐너 역할 검증 (검증기가 없으면 작업자에게 맡긴다)

    Args:
        account_id: AWS 계정 ID (aws_accounts.id)
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 검증 상태와 check (COMPLETED·SUPERSEDED·QUEUED)
    """
    return aws_service.validate_account(ctx, account_id)


# AWS 계정
# /api/v1/aws/accounts/{account_id}
@aws_account_onboarding_router.patch("/api/v1/aws/accounts/{account_id}")
def update_aws_account(
    account_id: str, body: dict, _who: Person = Depends(operator), ctx=Depends(app_context)
) -> dict:
    """
    계정의 이름·환경·켜짐·스캐너 역할 변경 (검증 결과는 역할 검증만 정한다)

    Args:
        account_id: AWS 계정 ID (aws_accounts.id)
        body: 바꿀 값 (name·environment·enabled·scanner_role_arn 밖의 키는 무시한다)
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 바뀐 계정의 공개 모양
    """
    return aws_account_service.update_account(ctx, parse_uuid(account_id, "account_id"), body)


# AWS 계정
# /api/v1/aws/accounts/{account_id}/promote
@aws_account_onboarding_router.post("/api/v1/aws/accounts/{account_id}/promote", operation_id="promote_aws_account")
def promote_aws_account(
    account_id: str, _who: Person = Depends(operator), ctx=Depends(app_context)
) -> dict:
    """
    Identity Center로 닿던 계정을 그 계정의 멤버 스캐너 역할로 옮긴다(기록·발견·이력은 그대로)
    스캐너 판이 올라가 배포한 역할을 검증하기 전까지 저장된 VALID는 무효이고, 그동안 스캔은 조용히 계속되지 않고 멈춘다

    Args:
        account_id: AWS 계정 ID (aws_accounts.id)
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 바뀐 계정의 공개 모양과 CloudFormation 배포 안내
    """
    return aws_account_service.promote(ctx, parse_uuid(account_id, "account_id"))
