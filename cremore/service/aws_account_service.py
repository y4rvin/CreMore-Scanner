"""
연결한 AWS 계정: 발견 → 계정 보기 → 멤버 역할 배포 안내 → 역할 검증 → 변경·승격

1. 발견: 스윕을 지금 한 번 돌려 계정을 등록하고 검증을 넣거나, 등록할 수 있는 계정을 읽기만 한다
   (격리 배포면 작업자에게 맡긴다)
2. 계정 보기: 현재 판의 검증 결과, 조직·Control Tower 맥락, 인벤토리 요약
3. 배포 안내: 계정 하나의 CloudFormation 스택, 조직 OU 전체의 StackSet, 멤버 역할 템플릿
4. 검증: 계정의 역할을 이 프로세스의 검증기나 작업자가 확인한다
5. 변경·승격: 이름·환경·역할 변경, Identity Center 계정을 멤버 역할 접근으로 옮긴다
"""

from __future__ import annotations

import logging
import re
import secrets

from cremore.engine.aws import account_access_checker as aws_access
from cremore.engine.aws import organization_setting_store as aws_org_settings
from cremore.engine.aws import scanner_identity_engine as aws_identity
from cremore.engine.aws import sso_setting_store as aws_sso_settings
from cremore.engine.aws import template_engine, terraform_engine
from cremore.engine.aws.account_registration_engine import SCANNER_ROLE_NAME
from cremore.engine.aws.onboarding_engine import kms_parameters
from cremore.engine.aws.template_engine import TEMPLATE_FILE, member_template_text
from cremore.engine.onboarding import connection_store
from cremore.service import aws_service
from cremore.service.aws_service import DISCOVERY_LIMIT, STACK_NAME
from cremore.service.service_error import ServiceError
from cremore.utils.failure import FailureReason, error_code
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

_ORGANIZATION_ID = re.compile(r"o-[a-z0-9]{10,32}")
# deploy/cloudformation/member-account-role.yaml이 받는 ExternalId (스윕 자체가 받는 것보다 좁다)
_TEMPLATE_EXTERNAL_ID = re.compile(r"[A-Za-z0-9+=,.@:/_-]{16,128}")
_STACKSET_PARAMETERS = "cremore-stackset-parameters.json"


def _account_public(ctx, a, approvals=None) -> dict:
    """
    계정 하나의 공개 모양

    Args:
        ctx: AppContext
        a: AwsAccount
        approvals: 목적별 현재 승인 (없으면 지금 읽는다)

    Returns:
        dict: 현재 판의 검증 결과, 발견 맥락(조직·Control Tower), 인벤토리 요약
    """
    from cremore.engine.aws.inventory_view_store import inventory_summary
    from cremore.engine.aws.organization_context_store import account_context
    return {**aws_service.present_aws_account(a, aws_service.approvals(ctx) if approvals is None else approvals),
            "discovery_context": account_context(ctx.repo, a.account_id),
            "inventory_summary": inventory_summary(ctx.repo, a, settings=ctx.settings)}


def discover_now(ctx, source: str, actor: str) -> tuple[bool, dict]:
    """
    작업자의 다음 폴링을 기다리지 않고 발견 스윕을 지금 한 번 실행

    작업자와 같은 읽기 전용 스윕이다. 계정을 등록하고 검증을 넣을 뿐 AWS에서는 아무것도 바꾸지 않는다.

    Args:
        ctx: AppContext
        source: "org"(Organizations)
        actor: 요청한 사람

    Returns:
        tuple[bool, dict]: (작업자에게 맡겼는지, 본문). 맡겼으면 202로 답한다
    """
    repo, settings = ctx.repo, ctx.settings
    source = (source or "").strip().lower()
    if source != "org":
        raise ServiceError(FailureReason.INVALID, "source must be org")
    approved = aws_service.approved_identity(ctx)
    if approved is None:
        raise ServiceError(FailureReason.CONFLICT, "IDENTITY_NOT_APPROVED: approve the AWS identity CreMore runs as first")
    if getattr(settings, "isolated_deployment", False):
        return True, aws_service.queue_aws_read(repo, settings, "discover", actor, {"source": source})
    pending = aws_access.pending_validations(repo)

    def queue(account):
        """스윕이 등록한 계정의 역할 검증을 작업자 대기열에 넣는다"""
        aws_access.queue_validation(repo, account, aws_access.SCANNER, approved["revision"], pending)

    if not aws_org_settings.config(settings, repo)["external_id"]:
        raise ServiceError(FailureReason.CONFLICT, "EXTERNAL_ID_NOT_SET: set the StackSet's shared ExternalId first")
    try:
        result = ctx.aws_discovery_sweep(source, approved, queue) or {}
    except ServiceError:
        raise
    except aws_identity.AwsLoginRequiredError:
        raise ServiceError(FailureReason.CONFLICT, "AWS_LOGIN_REQUIRED: sign in again on the computer running CreMore") from None
    except Exception as exc:  # 발견 실패는 안전한 코드로만 알린다
        raise ServiceError(FailureReason.CONFLICT, f"{error_code(exc)}: the discovery sweep could not be completed") from exc
    from cremore.service.onboarding_adoption_service import adopt

    # 스윕이 등록한 계정은 작업자의 다음 폴링이 아니라 지금 그 연결에 붙인다
    adopted = adopt(repo, settings, actor)
    return False, {"source": source, **{k: result.get(k) for k in ("registered", "changed", "skipped", "error")},
                   "adopted": len(adopted)}


def list_accounts(ctx) -> list[dict]:
    """
    연결한 AWS 계정 모두의 공개 모양

    Args:
        ctx: AppContext

    Returns:
        list[dict]: 계정마다 account_public
    """
    approvals = aws_service.approvals(ctx)
    return [_account_public(ctx, a, approvals) for a in ctx.repo.list_aws_accounts()]


def onboarding(ctx) -> dict:
    """
    계정을 연결하는 길(Identity Center·Organizations·직접)이 있는지, 이 설치의 상태만으로

    지금 실제로 되는지는 관리자가 연결 창을 열 때 묻는 discoverable이 확인한다.

    Args:
        ctx: AppContext

    Returns:
        dict: 승인 여부, 리전, 스캐너 역할 이름, 빠른 생성 링크 여부, 소스별 지원·자동 발견 설정
    """
    repo, settings = ctx.repo, ctx.settings
    approved = aws_service.approved_identity(ctx)
    configured = approved is not None
    return {
        "configured": configured,
        "region": settings.aws_region,
        "scanner_role_name": SCANNER_ROLE_NAME,
        "quick_create": bool(settings.aws_onboarding_template_url),
        # 어떤 길이 있는지는 이 설치의 상태로만 정한다. 지금 실제로 되는지는 관리자가 요청하는 실시간 조회
        # (/api/v1/aws/accounts/discoverable)이며 대시보드 새로 고침이 부르지 않는다
        "sources": {
            "sso": {
                "supported": bool(configured and approved.get("kind") == "IDENTITY_CENTER"
                                  and approved.get("sso_start_url")),
                "permission_set": aws_sso_settings.permission_set(settings, repo)["name"],
            },
            "org": {
                "supported": configured,
                "auto_discovery": aws_org_settings.effective(settings, repo),
                "external_id_configured": bool(aws_org_settings.config(settings, repo)["external_id"]),
                "ou_ids": aws_org_settings.config(settings, repo)["ou_ids"],
            },
            "manual": {"supported": configured},
        },
        "configuration": None if configured else "IDENTITY_NOT_APPROVED",
    }


def discoverable(ctx, source: str, actor: str) -> tuple[bool, dict]:
    """
    발견 소스가 지금 등록할 수 있는 계정 (읽기만 한다)

    한 조직의 계정 목록을 읽으므로 대시보드 새로 고침이 아니라 관리자가 연결 창을 열 때만 부른다.

    Args:
        ctx: AppContext
        source: "org"(Organizations)
        actor: 요청한 사람

    Returns:
        tuple[bool, dict]: (작업자에게 맡겼는지, 본문). 본문은 소스 상태와 계정마다 등록 여부·고를 수 있는지
    """
    repo, settings = ctx.repo, ctx.settings
    source = (source or "").strip().lower()
    if source != "org":
        raise ServiceError(FailureReason.INVALID, "source must be org")
    approved = aws_service.approved_identity(ctx)
    if getattr(settings, "isolated_deployment", False):
        return True, aws_service.queue_aws_read(repo, settings, "discoverable", actor, {"source": source})
    try:
        probed = ctx.aws_discovery_probe(source, approved) or {}
    except Exception as exc:  # SaaS·클라우드 문구가 아니라 안전한 코드로만 알린다
        logger.debug("discoverable: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        probed = {"available": False, "reason": error_code(exc), "accounts": []}
    listed = probed.get("accounts") or []
    known = {a.account_id: a for a in repo.list_aws_accounts()}
    accounts = []
    for entry in listed[:DISCOVERY_LIMIT]:
        account_id = str(entry.get("account_id") or entry.get("id") or "")
        roles = [str(r) for r in (entry.get("roles") or [])]
        record = known.get(account_id)
        selectable = record is None and entry.get("state") == "ACTIVE"
        accounts.append({
            "account_id": account_id,
            "name": str(entry.get("name") or account_id),
            "roles": roles,
            "state": entry.get("state"),
            "registered": record is not None,
            "registered_access": record.access if record is not None else None,
            "selectable": selectable,
        })
    return False, {
        "source": source,
        "available": bool(probed.get("available")),
        "reason": probed.get("reason"),
        "region": probed.get("region"),
        "external_id_configured": probed.get("external_id_configured"),
        "total": len(listed),
        "truncated": len(listed) > DISCOVERY_LIMIT,
        "accounts": accounts,
    }


def _deployment(ctx, acct) -> dict:
    """계정 하나에 멤버 스캐너 역할을 만드는 CloudFormation 스택 (빠른 생성 링크·CLI 명령)"""
    settings = ctx.settings
    approved = aws_service.approved_identity(ctx)
    if approved is None:
        raise ServiceError(FailureReason.CONFLICT, "AWS_SCANNER_IDENTITY_NOT_APPROVED: approve the AWS identity CreMore runs as first")
    if acct.access == aws_access.SSO_PERMISSION_SET:
        # 이 접근 방식에는 배포하는 것이 없어 보일 명령도 없다. 명령은 승격이 만들고, 승격은 기록을 바꾼다
        raise ServiceError(FailureReason.CONFLICT, "IDENTITY_CENTER_ACCESS: this account is reached through its Identity Center "
                                "assignment; promote it to member-role access to deploy a stack")
    # 명령은 이 계정 기록이 가리키는 역할을 만든다. 그래서 API로 등록한(기본값이 아닌) 이름도 검증이 가정하는 것과 맞는다
    params = aws_identity.stack_parameters(approved["trust"], target_account=acct.account_id,
                                           external_id=acct.external_id or "",
                                           role_name=aws_service.role_name(acct.scanner_role_arn, SCANNER_ROLE_NAME))
    # 노출 탐지 권한 확인이 이 계정 버킷의 기본 암호화에서 찾은 고객 관리 KMS 키(스택을 갱신하면 kms:Decrypt가 열린다)
    params.update(kms_parameters(connection_store.owner_check_items(ctx.repo, "aws", acct.id, "exposure"), acct.account_id))
    region = settings.aws_region
    return {
        "cloudformation_url": (aws_service.quick_create_url(settings, approved, params)
                               if settings.aws_onboarding_template_url else None),
        "deployment": {
            "stack_name": STACK_NAME,
            "region": region,
            "template_file": TEMPLATE_FILE,
            "template_path": "/api/v1/aws/onboarding/template",
            "parameters": params,
            "manual": template_engine.manual_policies(params),
            "cli_command": aws_identity.cli_command(params, region=region, template_file=TEMPLATE_FILE,
                                                    stack_name=STACK_NAME),
        },
    }


def onboarding_template(name: str = "member-account-role.yaml") -> str:
    """
    계정 CloudFormation 템플릿 본문(계정 역할 member-account-role.yaml 또는 EC2 서버 안 키 검사 server-scan.yaml)

    Args:
        name: 템플릿 파일 이름

    Returns:
        str: 템플릿 내용, 이 API에 들어 있지 않으면 404
    """
    text = member_template_text(name)
    if text is None:
        raise ServiceError(FailureReason.NOT_FOUND, f"{name} is not packaged with this API")
    return text


def _issue_external_id(repo, actor: str) -> str:
    """
    조직 StackSet이 쓸 공유 ExternalId를 만들어 저장 (그사이 다른 관리자가 넣었으면 그 값)

    Args:
        repo: Repository
        actor: 명령을 요청한 관리자

    Returns:
        str: 저장된 ExternalId
    """
    from cremore.engine.store.installation_settings_engine import (
        locked_installation_settings,
        setting_changed,
    )

    with locked_installation_settings(repo) as bound:
        value = dict(aws_org_settings.stored(bound))
        if not aws_org_settings.EXTERNAL_ID.fullmatch(str(value.get("external_id") or "")):
            value["external_id"] = secrets.token_urlsafe(24)
            bound.put_settings({aws_org_settings.KEY: value}, actor)
            setting_changed(bound, actor, aws_org_settings.KEY, {"external_id": value["external_id"]})
        return value["external_id"]


def organization_onboarding(ctx, organization_id: str, actor: str, features=(), options=None) -> dict:
    """
    조직 OU의 모든 계정에 스캐너 역할을 넣는 서비스 관리형 StackSet 안내

    역할은 계정 하나의 스택처럼 승인한 CreMore 신원을 믿고, aws:PrincipalOrgID와 조직 스윕이 쓰는 공유
    ExternalId로 좁힌다. ExternalId에 쉼표가 있을 수 있어 매개변수는 파일로 준다. 고른 기능마다 Enable* 매개변수를
    켠다.

    Args:
        ctx: AppContext
        organization_id: 조직 ID (o-로 시작)
        actor: 요청한 관리자 (ExternalId를 새로 만들면 기록에 남는다)
        features: 고른 기능 (inventory·exposure, 비우면 둘 다)
        options: 기능 선택 ({"inventory": {"creator": bool},
            "exposure": {"server_scan": bool, "server_scan_targets": str, "s3_scan": bool}})

    Returns:
        dict: 리전, StackSet 이름, 템플릿·매개변수 파일, 대상 OU·제외 계정, 실행할 CLI 명령

    Raises:
        ServiceError: 모르는 기능 (AWS_FEATURES_INVALID)
    """
    repo, settings = ctx.repo, ctx.settings
    approved = aws_service.approved_identity(ctx)
    if approved is None:
        raise ServiceError(FailureReason.CONFLICT, "AWS_SCANNER_IDENTITY_NOT_APPROVED: approve the AWS identity CreMore runs as first")
    if not _ORGANIZATION_ID.fullmatch(organization_id or ""):
        raise ServiceError(FailureReason.INVALID, "AWS_ORGANIZATION_ID_INVALID: the organization ID is o- and 10 to 32 lower-case "
                                "letters or digits")
    region = settings.aws_region
    if not aws_org_settings.REGION.fullmatch(region or ""):
        raise ServiceError(FailureReason.CONFLICT, "AWS_REGION_INVALID: AWS_REGION is not an AWS Region name")
    org = aws_org_settings.config(settings, repo)
    external_id = org["external_id"] or ""
    if not external_id:
        # 관리자가 이미 배포한 StackSet의 값을 넣지 않았으면 CreMore가 만든다(비밀이 아닌 confused-deputy 식별자)
        external_id = _issue_external_id(repo, actor)
    if not _TEMPLATE_EXTERNAL_ID.fullmatch(external_id):
        raise ServiceError(FailureReason.CONFLICT, "EXTERNAL_ID_TEMPLATE_LENGTH: the member role template takes an ExternalId of 16 to 128 "
                                "characters")
    if set(features) - set(aws_identity.FEATURE_FLAGS):
        raise ServiceError(FailureReason.INVALID, "AWS_FEATURES_INVALID: features are inventory and exposure")
    params = {"DeploymentMode": "Organization", "OrganizationId": organization_id,
              **aws_identity.stack_parameters(approved["trust"], target_account="", external_id=external_id,
                                              role_name=SCANNER_ROLE_NAME, features=features or None, options=options)}
    if params.get("EnableS3Scan") == "false" and params.get("EnableServerScan") != "true":
        raise ServiceError(FailureReason.INVALID, "FEATURE_OPTION_REQUIRED: exposure scanning needs S3 buckets or EC2 servers")
    targets, excludes = list(org["ou_ids"]), list(org["excludes"])
    deployment = f"OrganizationalUnitIds={','.join(targets) or 'r-xxxx'}"
    if excludes:
        deployment += f",Accounts={','.join(excludes)},AccountFilterType=DIFFERENCE"
    tagged = ((options or {}).get("exposure") or {}).get("server_scan_targets") == "tagged"
    server_scan = ({"server_scan": _server_scan_stack_set(ctx, region, external_id, deployment, actor, tagged=tagged)}
                   if params.get("EnableServerScan") == "true" else {})
    return {
        **server_scan,
        "region": region, "stack_set_name": STACK_NAME, "template_file": TEMPLATE_FILE,
        "template_path": "/api/v1/aws/onboarding/template", "parameters_file": _STACKSET_PARAMETERS,
        "parameters": [{"ParameterKey": key, "ParameterValue": value} for key, value in params.items()],
        "targets": targets, "excludes": excludes,
        "commands": [
            (f"aws cloudformation create-stack-set --region {region} --stack-set-name {STACK_NAME} "
             f"--template-body file://{TEMPLATE_FILE} --permission-model SERVICE_MANAGED "
             "--auto-deployment Enabled=true,RetainStacksOnAccountRemoval=false --capabilities CAPABILITY_NAMED_IAM "
             f"--parameters file://{_STACKSET_PARAMETERS}"),
            (f"aws cloudformation create-stack-instances --region {region} --stack-set-name {STACK_NAME} "
             f"--deployment-targets {deployment} --regions {region}"),
            aws_identity.cli_command(params, region=region, template_file=TEMPLATE_FILE, stack_name=STACK_NAME),
        ],
    }


def server_scan_key(ctx) -> dict:
    """
    EC2 서버 검사 출력 암호화 공개 키(없으면 만들지 않는다)

    Returns:
        dict: public_key(없으면 None)·created_at·previous_created_at
    """
    from cremore.engine.aws import server_scan_key_store

    return server_scan_key_store.current(ctx.repo)


def rotate_server_scan_key(ctx, actor: str) -> dict:
    """
    EC2 서버 검사 출력 암호화 키를 새로 만들고 지금 키를 교체 전 키로 남김. 서버 검사 스택의 ServerScanPublicKey를 새 값으로
    갱신하기 전까지 그 스택의 문서·출력은 교체 전 키로 읽는다

    Returns:
        dict: 새 공개 키의 모양(server_scan_key와 같다)
    """
    from cremore.engine.aws import server_scan_key_store
    from cremore.engine.secretstore.sealed_secret_error import SealedSecretError

    try:
        return server_scan_key_store.rotate(ctx.repo, ctx.settings, actor)
    except SealedSecretError as exc:
        logger.warning("rotate_server_scan_key: key store unavailable", exc_info=True, extra=STACK_ONLY)
        raise ServiceError(FailureReason.UNAVAILABLE, "SERVER_SCAN_KEY_UNAVAILABLE: the key store could not seal a new key") from exc


def _server_scan_stack_set(ctx, region: str, external_id: str, deployment: str, actor: str, *, tagged: bool = False) -> dict:
    """
    조직에 두 번째로 까는 서버 검사 StackSet(server-scan.yaml): 설치 리전에 역할·문서·출력 버킷, 다른 리전은 문서·출력 버킷만

    Returns:
        dict: StackSet 이름, 템플릿·매개변수 파일, 매개변수, 명령(만들기·설치 리전 인스턴스·다른 리전 인스턴스 자리 표시)
    """
    from cremore.config import AWS_SERVER_SCAN_TEMPLATE_FILE
    from cremore.engine.aws import server_scan_key_store

    name, file = "cremore-server-scan", "cremore-server-scan-parameters.json"
    params = {"ScannerRoleName": SCANNER_ROLE_NAME, "ExternalId": external_id, "Scope": "AccountAndRegion",
              "ServerScanRegions": region, "ServerScanTargets": "TaggedInstances" if tagged else "AllInstances",
              "ServerScanPublicKey": server_scan_key_store.public_key(ctx.repo, ctx.settings, actor=actor)}
    return {
        "stack_set_name": name, "template_file": AWS_SERVER_SCAN_TEMPLATE_FILE,
        "template_path": "/api/v1/aws/onboarding/template?name=server-scan", "parameters_file": file,
        "parameters": [{"ParameterKey": key, "ParameterValue": value} for key, value in params.items()],
        "commands": [
            (f"aws cloudformation create-stack-set --region {region} --stack-set-name {name} "
             f"--template-body file://{AWS_SERVER_SCAN_TEMPLATE_FILE} --permission-model SERVICE_MANAGED "
             "--auto-deployment Enabled=true,RetainStacksOnAccountRemoval=false --capabilities CAPABILITY_NAMED_IAM "
             f"--parameters file://{file}"),
            (f"aws cloudformation create-stack-instances --region {region} --stack-set-name {name} "
             f"--deployment-targets {deployment} --regions {region}"),
            # 다른 리전: 매개변수 파일의 ServerScanRegions에 그 리전을 더해 StackSet을 갱신한 뒤, 문서·버킷만 만든다
            (f"aws cloudformation create-stack-instances --region {region} --stack-set-name {name} "
             f"--deployment-targets {deployment} --regions <other-regions> "
             "--parameter-overrides ParameterKey=Scope,ParameterValue=RegionOnly"),
        ],
    }


def _account_or_404(repo, account_id):
    acct = repo.get_aws_account(account_id)
    if acct is None:
        raise ServiceError(FailureReason.NOT_FOUND, "account not found")
    return acct


def account_onboarding(ctx, account_id) -> dict:
    """
    계정 하나와 그 계정에 멤버 스캐너 역할을 배포하는 안내

    Args:
        ctx: AppContext
        account_id: aws_accounts.id (uuid.UUID)

    Returns:
        dict: 계정의 공개 모양과 CloudFormation 배포 안내
    """
    acct = _account_or_404(ctx.repo, account_id)
    return {**_account_public(ctx, acct), **_deployment(ctx, acct)}


def validate_all(ctx) -> dict:
    """
    켜져 있고 검증할 수 있는 계정 모두의 스캐너 역할 검증

    Args:
        ctx: AppContext

    Returns:
        dict: {"accounts": 계정마다의 검증 결과}
    """
    approved = aws_access.approval(ctx.repo, aws_access.SCANNER)
    return {"accounts": [aws_service.validate_account(ctx, str(a.id)) for a in ctx.repo.list_aws_accounts()
                         if a.enabled and aws_access.validation_refusal(a, aws_access.SCANNER, approved) is None]}


def validate_for_purpose(ctx, account_id: str, purpose: str) -> dict:
    """
    목적의 역할을 맡을 수 있고 맡은 신원이 등록한 계정에 있는지 확인 (읽기 전용 STS 호출)

    Args:
        ctx: AppContext
        account_id: aws_accounts.id (문자열 그대로, 형식은 검증에서 확인)
        purpose: 접근 목적 (scanner만)

    Returns:
        dict: 검증 상태와 check(COMPLETED·SUPERSEDED·QUEUED)
    """
    if purpose not in aws_access.PURPOSES:
        raise ServiceError(FailureReason.INVALID, "purpose must be scanner")
    return aws_service.validate_account(ctx, account_id, purpose)


def update_account(ctx, account_id, body: dict) -> dict:
    """
    계정의 이름·환경·켜짐·스캐너 역할 변경 (검증 결과는 역할 검증만 정한다)

    Args:
        ctx: AppContext
        account_id: aws_accounts.id (uuid.UUID)
        body: 바꿀 값 (name·environment·enabled·scanner_role_arn 밖의 키는 무시)

    Returns:
        dict: 바뀐 계정의 공개 모양
    """
    repo = ctx.repo
    acct = _account_or_404(repo, account_id)
    if "validation_status" in (body or {}):
        raise ServiceError(FailureReason.INVALID, "validation_status is set only by role validation")
    changes = {k: v for k, v in (body or {}).items()
               if k in ("name", "environment", "enabled", "scanner_role_arn")}
    updated = repo.update_aws_account(acct.id, **aws_access.access_changes(acct, changes))
    if updated is None:
        raise ServiceError(FailureReason.NOT_FOUND, "account not found")
    return _account_public(ctx, updated)


def promote(ctx, account_id) -> dict:
    """
    Identity Center로 닿던 계정을 그 계정의 멤버 스캐너 역할로 옮긴다

    기록·발견·이력은 그대로이고 CreMore가 계정에 닿는 방법만 바뀐다. access_changes가 스캐너 판을 올리므로
    배포한 역할을 검증하기 전까지는 저장된 VALID가 무효가 되고 스캔이 멈춘다.

    Args:
        ctx: AppContext
        account_id: aws_accounts.id (uuid.UUID)

    Returns:
        dict: 바뀐 계정의 공개 모양과 CloudFormation 배포 안내
    """
    repo = ctx.repo
    acct = _account_or_404(repo, account_id)
    if acct.access != aws_access.SSO_PERMISSION_SET:
        raise ServiceError(FailureReason.CONFLICT, "NOT_AN_IDENTITY_CENTER_ACCOUNT: only Identity Center access is promoted this way")
    approved = aws_service.approved_identity(ctx)
    if approved is None:
        raise ServiceError(FailureReason.CONFLICT, "IDENTITY_NOT_APPROVED: approve the AWS identity CreMore runs as first")
    partition = approved.get("partition") or "aws"
    changes = {
        "access": aws_access.ROLE,
        "sso_role_name": None,
        "scanner_role_arn": acct.scanner_role_arn
        or f"arn:{partition}:iam::{acct.account_id}:role/{SCANNER_ROLE_NAME}",
        "external_id": acct.external_id or secrets.token_urlsafe(24),
        # 멤버 역할로 들어가게 된 뒤에는 Identity Center 할당이 사라져도 계정을 막을 이유가 아니다
        # (account_access_checker는 source가 SSO인 계정만 할당 철회로 본다)
        "source": "MANUAL",
    }
    updated = repo.update_aws_account(acct.id, **aws_access.access_changes(acct, changes))
    if updated is None:
        raise ServiceError(FailureReason.NOT_FOUND, "account not found")
    logger.info("AWS account %s promoted to member-role access", acct.account_id)
    return {**_account_public(ctx, updated), **_deployment(ctx, updated)}


def terraform_bundle(params: dict) -> bytes:
    """AWS를 호출하지 않고 계정 역할의 순수 Terraform zip을 만든다(실은 파일의 변수 기본값만 받은 값으로).

    매개변수 모양과 템플릿 규칙은 CloudFormation·수동 JSON과 같은 풀이(``template_engine.resolve``)로 먼저 검사한다.
    """
    try:
        template_engine.resolve(params)
        return terraform_engine.bundle(params)
    except FileNotFoundError as exc:
        raise ServiceError(FailureReason.NOT_FOUND, "the AWS Terraform files are not packaged with this API") from exc
    except ValueError as exc:
        text = str(exc)
        if text.startswith("AWS_TEMPLATE_RULE_FAILED: "):
            raise ServiceError(FailureReason.INVALID, "AWS_TEMPLATE_RULE_FAILED",
                               details={"rule": text.split(": ", 1)[1]}) from exc
        raise ServiceError(FailureReason.INVALID, text) from exc
