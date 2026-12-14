"""AWS 연결 안내 리소스의 HTTP 입구.

1. 요청 모델과 인증 의존성으로 입력을 확인한다.
2. 서비스가 처리한 결과를 기존 HTTP 형식으로 돌려준다.
3. 라우터 묶음은 main에서 기존 등록 순서를 유지하도록 조립한다.
"""

from __future__ import annotations

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query, Response
from pydantic import BaseModel, ConfigDict, Field

from cremore.config import AWS_SERVER_SCAN_TEMPLATE_FILE
from cremore.controller.control_dependency import Person, operator
from cremore.controller.dependency import app_context
from cremore.engine.aws.template_engine import TEMPLATE_FILE
from cremore.service import aws_account_service
from cremore.service.service_error import ServiceError
from cremore.utils.failure import FailureReason

router = APIRouter()


class AwsTerraformParameters(BaseModel):
    """계정 배포 안내와 같은 이름·형식의 매개변수만 허용한다."""

    model_config = ConfigDict(extra="forbid")
    target_account_id: str = Field(alias="TargetAccountId", pattern=r"^[0-9]{12}$")
    external_id: str = Field(alias="ExternalId", min_length=16, max_length=128, pattern=r"^[A-Za-z0-9+=,.@:/_-]{16,128}$")
    member_scanner_role_name: str = Field(alias="MemberScannerRoleName", pattern=r"^[A-Za-z0-9+=,.@_-]{1,64}$")
    trusted_principal_type: Literal["CentralRole", "IamRole", "IamUser", "IdentityCenter"] = Field("CentralRole", alias="TrustedPrincipalType")
    trusted_principal_arn: str = Field("", alias="TrustedPrincipalArn", pattern=r"^$|^arn:aws(-[a-z]+)*:iam::[0-9]{12}:(role|user)/[A-Za-z0-9+=,.@_/-]{1,512}$")
    identity_center_account_id: str = Field("", alias="IdentityCenterAccountId", pattern=r"^$|^[0-9]{12}$")
    trusted_principal_pattern: str = Field("", alias="TrustedPrincipalPattern", pattern=r"^$|^arn:aws(-[a-z]+)*:iam::[0-9]{12}:role/aws-reserved/sso\.amazonaws\.com/([a-z]{2,4}(-[a-z]+)+-[0-9]/)?AWSReservedSSO_[A-Za-z0-9+=,.@_-]{1,32}_[?]{16}$")
    collector_base_role_arn: str = Field("", alias="CollectorBaseRoleArn", pattern=r"^$|^arn:aws(-[a-z]+)*:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]{1,512}$")
    enable_inventory: Literal["true", "false"] = Field("false", alias="EnableInventory")
    enable_exposure: Literal["true", "false"] = Field("false", alias="EnableExposure")
    enable_creator_lookup: Literal["true", "false"] = Field("false", alias="EnableCreatorLookup")
    enable_s3_scan: Literal["true", "false"] = Field("true", alias="EnableS3Scan")
    enable_server_scan: Literal["true", "false"] = Field("false", alias="EnableServerScan")
    enable_kms_decrypt: Literal["true", "false"] = Field("false", alias="EnableKmsDecrypt")
    kms_key_arns: str = Field("arn:aws:kms:us-east-1:000000000000:key/00000000-0000-0000-0000-000000000000", alias="KmsKeyArns")
    trail_bucket: str = Field("", alias="TrailBucket", pattern=r"^$|^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
    trail_prefix: str = Field("AWSLogs", alias="TrailPrefix", pattern=r"^([A-Za-z0-9_+=.@-]+/)*AWSLogs(/o-[a-z0-9]{10,32})?$")
    trail_kms_key_arn: str = Field("", alias="TrailKmsKeyArn", pattern=r"^$|^arn:aws(-cn|-us-gov|-eusc)?:kms:[a-z0-9-]+:[0-9]{12}:key/([a-f0-9-]{36}|mrk-[a-f0-9]{32})$")


@router.get("/api/v1/aws/onboarding/terraform", operation_id="aws_onboarding_terraform",
            responses={200: {"content": {"application/zip": {"schema": {"type": "string", "format": "binary"}}}}})
def aws_onboarding_terraform(params: Annotated[AwsTerraformParameters, Query()], _who: Person = Depends(operator)):
    """같은 배포 매개변수로 계정 역할의 Terraform 묶음을 내려받는다. 상태는 바꾸지 않는다."""
    inventory, exposure = params.enable_inventory == "true", params.enable_exposure == "true"
    server = params.enable_server_scan == "true"
    if not (inventory or exposure) or server and not exposure:
        raise ServiceError(FailureReason.INVALID, "AWS_FEATURES_INVALID")
    if exposure and not (params.enable_s3_scan == "true" or server):
        raise ServiceError(FailureReason.INVALID, "FEATURE_OPTION_REQUIRED")
    return Response(aws_account_service.terraform_bundle(params.model_dump(by_alias=True)), media_type="application/zip",
                    headers={"Content-Disposition": 'attachment; filename="cremore-aws-terraform.zip"',
                             "Cache-Control": "no-store"})


# AWS 연결 안내
# /api/v1/aws/onboarding/template
@router.get("/api/v1/aws/onboarding/template")
def aws_onboarding_template(name: Literal["member-account-role", "server-scan"] = "member-account-role",
                            _who: Person = Depends(operator)):
    """
    계정 CloudFormation 템플릿 내려받기

    Args:
        name: 계정 역할 스택(member-account-role, 기본) 또는 EC2 서버 안 키 검사 스택(server-scan)
        _who: 수행자 (값은 쓰지 않는다)

    Returns:
        Response: CloudFormation 템플릿 (YAML 첨부 파일, 캐시하지 않는다)
    """
    file = TEMPLATE_FILE if name == "member-account-role" else AWS_SERVER_SCAN_TEMPLATE_FILE
    return Response(aws_account_service.onboarding_template(file), media_type="application/x-yaml",
                    headers={"Content-Disposition": f'attachment; filename="{file}"',
                             "Cache-Control": "no-store"})


# AWS 연결 안내
# /api/v1/aws/onboarding/server-scan-key
@router.get("/api/v1/aws/onboarding/server-scan-key")
def aws_server_scan_key(_who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    EC2 서버 검사 출력 암호화 공개 키(서버 검사 스택의 ServerScanPublicKey — 개인 키는 내보내지 않는다)

    Args:
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext

    Returns:
        dict: public_key(아직 없으면 null — 배포 안내를 처음 만들 때 생긴다)·created_at·previous_created_at
    """
    return aws_account_service.server_scan_key(ctx)


@router.post("/api/v1/aws/onboarding/server-scan-key/rotate")
def aws_rotate_server_scan_key(who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    EC2 서버 검사 출력 암호화 키 바꾸기(지금 키는 교체 전 키로 남는다 — 스택을 갱신하기 전 출력도 읽는다)

    Args:
        who: 수행자 (늘 operator)
        ctx: AppContext

    Returns:
        dict: 새 공개 키(public_key·created_at·previous_created_at)
    """
    return aws_account_service.rotate_server_scan_key(ctx, who.subject)


# AWS 연결 안내
# /api/v1/aws/onboarding/organization
@router.post("/api/v1/aws/onboarding/organization")
def aws_organization_onboarding(
    organization_id: str = "", features: Annotated[list[str] | None, Query()] = None, creator: bool = False,
    server_scan: bool = False, server_scan_targets: Literal["all", "tagged"] = "all", s3_scan: bool = True,
    who: Person = Depends(operator), ctx=Depends(app_context)
) -> dict:
    """
    조직 OU의 모든 계정에 스캐너 역할을 넣는 서비스 관리형 StackSet 안내
    스윕이 제외하는 계정은 배포에서도 뺀다(AccountFilterType=DIFFERENCE). 나중에 대상 OU에 들어오거나 옮긴 계정에는 AWS 자동 배포가 이 필터를 따르지 않는다

    Args:
        organization_id: 조직 ID (o-로 시작)
        features: 고른 기능 (반복 가능, 비우면 inventory·exposure)
        creator: 발급 목록에서 만든 사람을 CloudTrail로 찾을지 (EnableCreatorLookup)
        server_scan: EC2 서버 안 키 검사 (EnableServerScan — 노출 탐지를 고른 때만)
        server_scan_targets: 서버 검사 스택의 ServerScanTargets(all → AllInstances, tagged → TaggedInstances — 노출 탐지 계획과 같게)
        s3_scan: S3 버킷 객체 검사 (false면 EnableS3Scan=false — 노출 탐지를 고른 때만, 서버 검사와 둘 다 끌 수는 없다)
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 리전, StackSet 이름, 템플릿·매개변수 파일, 대상 OU·제외 계정, 실행할 CLI 명령
    """
    return aws_account_service.organization_onboarding(
        ctx, organization_id, who.subject, features or [], {"inventory": {"creator": creator},
                                                      "exposure": {"server_scan": server_scan, "server_scan_targets": server_scan_targets,
                                                                   "s3_scan": s3_scan}})
