"""
서버 온보딩 초안의 Organizations 메타데이터와 구성원 역할 증명

발견은 계정을 등록하거나 AWS를 바꾸지 않는다. 미리 배포한 StackSet의 ExternalId나 기존 계정의 정확한 역할 설정을
초안에 고정한다. 고르고 확인에 성공한 계정을 등록할 수 있는 것은 완료 단계뿐이다.
"""

import datetime as dt
import logging
import re
import secrets
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from cremore.config import (
    AWS_ONBOARDING_ACCOUNT_MAX_PAGES,
    AWS_ORGANIZATIONS_ACCOUNT_PAGE_SIZE,
    ONBOARDING_MAX_TARGETS,
)
from cremore.engine.aws import account_access_checker as aws_access
from cremore.engine.aws import organization_setting_store as aws_org_settings
from cremore.engine.aws import server_scan_key_store
from cremore.engine.aws.account_session_engine import AccountSession, assume_role_credentials
from cremore.engine.aws.organization_discovery_sync import SCANNER_ROLE_NAME, accounts_under_ous
from cremore.engine.aws.readonly_operation_checker import readonly_client
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)


def _error(code):
    from cremore.engine.aws.onboarding_contract_model import OnboardingValueError

    return OnboardingValueError(code)


def _config(repo, settings):
    """발견에 영향을 주는 조직 설정(ExternalId·OU·제외 계정)"""
    config = aws_org_settings.config(settings, repo)
    return {key: config[key] for key in ("external_id", "ou_ids", "excludes")}


def _known(account):
    """등록된 계정에서 접근에 영향을 주는 필드(초안에 고정해 나중에 비교한다)"""
    return {"id": str(account.id), "access_revision": account.access_revision,
            "access": account.access, "enabled": account.enabled, "scanner_role_arn": account.scanner_role_arn,
            "external_id": account.external_id, "source": account.source,
            "org_state": account.org_state, "org_present": account.org_present,
            "in_deployment_scope": account.in_deployment_scope}


def discover_roles(record, context, identity, approved):
    """
    Organizations에서 등록할 수 있는 구성원 계정을 찾고 역할 설정을 초안에 고정

    작업 하나에 최대 200개 계정(20개씩 10쪽)을 읽고 다음 쪽은 비공개 cursor로 남긴다. Organizations가 거절되거나
    쓰이지 않으면, OU 제한도 이어 읽기도 없을 때만 이미 등록된 역할 계정과 이 신원의 계정을 후보로 쓴다.

    Args:
        record: 온보딩 초안 레코드 (discovery_cursor가 있으면 이어 읽음)
        context: 온보딩 맥락
        identity: 지금 신원 (account_id)
        approved: 승인된 스캐너 신원

    Returns:
        tuple: (발견 항목 목록, 'COMPLETE' 또는 'PARTIAL', 다음 cursor 또는 None)

    Raises:
        OnboardingValueError: 설정이 바뀌었거나, 응답·쪽 넘김이 잘못됐거나, 계정이 ONBOARDING_MAX_TARGETS개를 넘거나, 거절을 대신할
            후보가 없을 때
    """
    from cremore.engine.aws.onboarding_client_engine import BoundClient
    from cremore.engine.aws.onboarding_contract_model import ACCOUNT_ID, access_denied

    client = readonly_client(BoundClient(context.aws_sessions.client_factory(
        aws_access.SCANNER, "organizations", context.settings.aws_region, None), context), "organizations")
    auth = record["target"]["auth"]
    config = _config(context.repo, context.settings)
    previous = auth.get("role_accounts", {}) if auth.get("role_config") == config else {}
    continuation = record.get("discovery_cursor") or {}
    if continuation and auth.get("role_config") != config:
        raise _error("AWS_ACCOUNT_SETTINGS_CHANGED")
    auth["role_config"] = config
    if not continuation:
        auth.pop("organization_id", None)
        auth.update(_directory(client))
    known = {a.account_id: a for a in context.repo.list_aws_accounts()}
    saved = auth.setdefault("role_accounts", {}) if continuation else {}
    auth["role_accounts"] = saved
    record.pop("discovery_notice", None)
    try:
        scoped = accounts_under_ous(client, config["ou_ids"]) if config["ou_ids"] else None
        token, seen, roots = continuation.get("next_token"), set(continuation.get("seen", [])), []
        # 작업 하나에 계정은 최대 200개다. 다음 쪽은 비공개 cursor로 남긴다
        for _ in range(AWS_ONBOARDING_ACCOUNT_MAX_PAGES):
            page = client.list_accounts(MaxResults=AWS_ORGANIZATIONS_ACCOUNT_PAGE_SIZE, **({"NextToken": token} if token else {}))
            if not isinstance(page, dict) or not isinstance(page.get("Accounts"), list) or len(page["Accounts"]) > AWS_ORGANIZATIONS_ACCOUNT_PAGE_SIZE:
                raise _error("AWS_ORGANIZATIONS_RESPONSE_INVALID")
            for item in page["Accounts"]:
                if not isinstance(item, dict) or not isinstance(item.get("Id"), str) or not ACCOUNT_ID.fullmatch(item["Id"]):
                    raise _error("AWS_ORGANIZATIONS_RESPONSE_INVALID")
                aid = item["Id"]
                state = item.get("State") or item.get("Status")
                if state != "ACTIVE" or aid in config["excludes"] or (scoped is not None and aid not in scoped):
                    continue
                current = known.get(aid)
                name = str(item.get("Name") or aid)[:128]
                saved[aid] = _account(current, aid, name, approved, config, source="ORGANIZATION", previous=previous.get(aid))
                roots.append(_root(f"{name} · {aid}", aid, saved[aid]))
            if len(saved) > ONBOARDING_MAX_TARGETS:
                raise _error("ONBOARDING_TARGET_LIMIT")
            token = page.get("NextToken")
            if not token:
                _setup(record, context, approved)
                return roots, "COMPLETE", None
            if not isinstance(token, str) or len(token) > 8192 or token in seen:
                raise _error("AWS_ORGANIZATIONS_PAGINATION_INVALID")
            seen.add(token)
        _setup(record, context, approved)
        return roots, "PARTIAL", {"next_token": token, "seen": sorted(seen)}
    except Exception as exc:
        logger.warning("discover_roles: operation could not complete", exc_info=True, extra=STACK_ONLY)
        no_org = getattr(exc, "response", {}).get("Error", {}).get("Code") == "AWSOrganizationsNotInUseException"
        if access_denied(exc) or no_org:
            # 실패한 OU 제한이나 이어 읽던 쪽을 다른 범위로 바꿔 해석하지 않는다. 로컬 계정 후보도 여전히 STS
            # 증명이 필요하다
            if config["ou_ids"] or continuation:
                raise _error("AWS_ORGANIZATIONS_ACCESS_DENIED") from None
            saved.clear()
            candidates = {aid: account for aid, account in known.items()
                          if account.enabled and account.access == aws_access.ROLE and not aws_access.org_blocks(account)}
            own = identity["account_id"]
            if own not in known:
                candidates[own] = None
            for aid, account in candidates.items():
                if aid not in config["excludes"]:
                    saved[aid] = _account(account, aid, account.name if account else aid, approved, config, source="MANUAL", previous=previous.get(aid))
            if not saved:
                raise _error("AWS_ORGANIZATIONS_ACCESS_DENIED") from None
            record["discovery_notice"] = "AWS_ORGANIZATIONS_NOT_AVAILABLE"
            _setup(record, context, approved)
            return [_root(a["name"], aid, a) for aid, a in saved.items()], "PARTIAL", None
        raise


def _directory(client):
    """
    조직 ID(읽지 못해도 발견은 계속한다)

    Args:
        client: 읽기 전용 Organizations client

    Returns:
        dict: 찾은 것만 — organization_id(DescribeOrganization)
    """
    found = {}
    try:
        organization = client.describe_organization().get("Organization") or {}
        if re.fullmatch(r"o-[a-z0-9]{10,32}", str(organization.get("Id"))):
            found["organization_id"] = organization["Id"]
    except Exception:
        logger.debug("_directory: organization unavailable", exc_info=True, extra=STACK_ONLY)
    return found


# 역할 방식으로 옮길 수 있는 예전 접근 방식(이 설치의 AWS 신원, Identity Center 권한 세트). 완료가 기록·발견·이력을
# 그대로 두고 접근 방식만 역할로 바꾼다(cremore.service.onboarding_child_service)
MOVABLE_ACCESS = frozenset({aws_access.RUNTIME_IDENTITY, aws_access.SSO_PERMISSION_SET})


def _root(label, aid, account):
    """발견 항목 하나: 예전 접근 방식에서 옮겨질 계정은 대상 목록에 '옮김'으로 보인다(moves)"""
    return {"label": label, "target": {"accounts": [aid]}, **({"moves": True} if account["moves_from"] else {})}


def _account(current, aid, name, approved, config, *, source, previous=None):
    """계정 하나의 초안 설정(역할로 등록된 계정은 그 역할 설정, 아니면 기본 스캐너 역할과 ExternalId)"""
    role = current is not None and current.access == aws_access.ROLE
    return {"name": name, "known": _known(current) if current else None, "source": source,
            "moves_from": current.access if current is not None and current.access in MOVABLE_ACCESS else None,
            "scanner_role_arn": current.scanner_role_arn if role else
                f"arn:{approved.get('partition') or 'aws'}:iam::{aid}:role/{SCANNER_ROLE_NAME}",
            "external_id": current.external_id if role else config["external_id"]
                or (current.external_id if current else None) or (previous or {}).get("external_id") or secrets.token_urlsafe(24)}


def server_scan_deployment(plan: dict, *, role_name: str, external_id: str, region: str, public_key: str) -> dict:
    """
    서버 검사 스택(server-scan.yaml)의 매개변수와 명령: 고른 리전 가운데 설치 리전(없으면 첫 리전)에 Scope=AccountAndRegion,
    나머지 리전마다 Scope=RegionOnly. 역할은 ServerScanRegions의 리전에만 닿는다

    Args:
        plan: 노출 탐지 계획(server_scan_targets·server_scan_regions)
        role_name: 계정 역할 스택의 스캐너 역할 이름
        external_id: 계정의 ExternalId
        region: 설치의 AWS 리전
        public_key: CreMore 공개 키(server_scan_key_store.public_key)

    Returns:
        dict: parameters(AccountAndRegion 스택의 것), commands(리전마다 하나 — 첫 것이 역할을 만든다), regions
    """
    from cremore.config import AWS_SERVER_SCAN_TEMPLATE_FILE
    from cremore.engine.aws.scanner_identity_engine import cli_command

    regions = sorted(set(plan.get("server_scan_regions") or [region]))
    home = region if region in regions else regions[0]
    parameters = {"ScannerRoleName": role_name, "ExternalId": external_id, "Scope": "AccountAndRegion",
                  "ServerScanRegions": ",".join(regions),
                  "ServerScanTargets": "TaggedInstances" if plan.get("server_scan_targets") == "tagged" else "AllInstances",
                  "ServerScanPublicKey": public_key}
    commands = [cli_command(parameters, region=home, template_file=AWS_SERVER_SCAN_TEMPLATE_FILE, stack_name="cremore-server-scan")]
    commands += [cli_command({**parameters, "Scope": "RegionOnly"}, region=other, template_file=AWS_SERVER_SCAN_TEMPLATE_FILE,
                             stack_name="cremore-server-scan") for other in regions if other != home]
    return {"parameters": parameters, "command": commands[0], "commands": commands, "regions": regions}


def _setup(record, context, approved):
    """승인 신뢰 설정이 있으면 계정마다 구성원 역할 스택 파라미터와 CLI 명령을 초안에 만듦"""
    from cremore.engine.aws.scanner_identity_engine import (
        cli_command,
        quick_create_url,
        stack_parameters,
    )
    from cremore.engine.aws.template_engine import manual_policies

    trust = approved.get("trust")
    if not trust:
        return
    deployments = []
    for aid, account in record["target"]["auth"]["role_accounts"].items():
        arn = account["scanner_role_arn"]
        if not arn or not account["external_id"]:
            continue
        parameters = _trail(stack_parameters(trust, target_account=aid, external_id=account["external_id"],
                                             role_name=arn.rsplit("/", 1)[-1], features=record.get("features"),
                                             options=record.get("feature_options")),
                            (record.get("plans") or {}).get("inventory") or {})
        deployment = {"manual": manual_policies(parameters),
                      "cloudformation_url": (quick_create_url(context.settings, approved, parameters)
                                             if getattr(context.settings, "aws_onboarding_template_url", "") else None),
                      "account_id": aid, "role_arn": arn, "existing": bool(account["known"]), "parameters": parameters,
                      "command": cli_command(parameters, region=context.settings.aws_region,
                                             template_file="member-account-role.yaml", stack_name="cremore-scanner")}
        if parameters.get("EnableServerScan") == "true":
            # 따로 켜는 EC2 서버 안 키 검사: 서버 검사 역할·고정 문서·출력 버킷을 만드는 두 번째 스택(계정 역할 스택 뒤에)
            deployment["server_scan"] = server_scan_deployment(
                ((record.get("plans") or {}).get("exposure") or {}), role_name=arn.rsplit("/", 1)[-1],
                external_id=account["external_id"], region=context.settings.aws_region,
                public_key=server_scan_key_store.public_key(context.repo, context.settings))
        deployments.append(deployment)
    record["target"]["generated"] = {"aws_roles": deployments}


def _trail(parameters, plan):
    """S3 CloudTrail 이력으로 생성자를 찾을 때만 Trail 매개변수 셋을 계획에서 채운다(없던 값은 지운다)"""
    params = {name: value for name, value in parameters.items() if name not in {"TrailBucket", "TrailPrefix", "TrailKmsKeyArn"}}
    if params.get("EnableCreatorLookup") == "true" and plan.get("cloudtrail_source") == "s3_history":
        params.update({"TrailBucket": plan.get("trail_bucket", ""), "TrailPrefix": plan.get("trail_prefix") or "AWSLogs"})
        if plan.get("trail_kms_key_arn"):
            params["TrailKmsKeyArn"] = plan["trail_kms_key_arn"]
    return params


def deployment_view(record):
    """
    저장한 계획과 마지막 권한 확인으로 세션 배포 안내를 투영한다. 원본 세션과 AWS 상태는 바꾸지 않는다.

    안내는 인증 때 만들어지지만 Trail·검사할 서버·서버 리전은 인증 뒤에 고르고, 버킷 KMS 키는 권한 확인이 찾는다.
    그래서 보일 때마다 계정 역할 스택의 Trail·KMS 매개변수와 서버 검사 스택을 저장한 값으로 다시 만든다.
    """
    from cremore.engine.aws.onboarding_engine import kms_parameters
    from cremore.engine.aws.scanner_identity_engine import STACK_NAME, cli_command
    from cremore.engine.aws.template_engine import TEMPLATE_FILE, manual_policies

    generated = record.get("target", {}).get("generated")
    plans = record.get("plans") or {}
    plan, exposure = plans.get("inventory"), plans.get("exposure")
    exposure_items = ((((record.get("checks") or {}).get("results") or {}).get("exposure") or {}).get("items")) or []
    if not generated or not (plan or exposure or exposure_items):
        return generated
    deployments = []
    for item in generated.get("aws_roles", []):
        params = _trail(item["parameters"], plan) if plan else dict(item["parameters"])
        params = {name: value for name, value in params.items() if name not in {"EnableKmsDecrypt", "KmsKeyArns"}}
        params.update(kms_parameters(exposure_items, item.get("account_id")))
        current = {**item, "parameters": params, "manual": manual_policies(params)}
        # 계정 역할 스택 명령의 리전이 설치 리전이다(_setup이 settings.aws_region으로 만든다)
        region = re.search(r"--region (\S+)", item.get("command") or "")
        if item.get("server_scan") and exposure is not None and region:
            old = item["server_scan"]["parameters"]
            current["server_scan"] = server_scan_deployment(
                exposure, role_name=old["ScannerRoleName"], external_id=old["ExternalId"], region=region[1],
                public_key=old["ServerScanPublicKey"])
        # 저장한 안내 문자열에서 리전·주소 꼴을 다시 읽는다. 꼴이 다르면(옛 세션 등) 그 칸은 저장한 그대로 둔다
        url = urlsplit(item.get("cloudformation_url") or "")
        if "?" in url.fragment:
            route, query = url.fragment.split("?", 1)
            values = {key: value for key, value in parse_qsl(query) if not key.startswith("param_")}
            values.update({f"param_{key}": value for key, value in params.items()})
            current["cloudformation_url"] = urlunsplit(url._replace(fragment=route + "?" + urlencode(values)))
        if region:
            current["command"] = cli_command(params, region=region[1], template_file=TEMPLATE_FILE, stack_name=STACK_NAME)
        deployments.append(current)
    return {**generated, "aws_roles": deployments}


def role_account(record, account_id, repo, settings):
    """
    AWS 호출 전과 완료 때 신뢰 설정을 다시 확인

    Args:
        record: 온보딩 초안 레코드
        account_id: AWS 계정 ID (12자리)
        repo: 저장소
        settings: 설정

    Returns:
        dict: 초안에 고정된 계정 설정 (scanner_role_arn·external_id·known·source)

    Raises:
        OnboardingValueError: 설정이 바뀌었거나, 발견되지 않은 계정이거나, 옮길 수 없는 접근 방식으로 등록됐거나,
            조직 차단이 있거나, 구성원 역할 설정이 없을 때(이 설치의 AWS 신원·Identity Center로 등록된 계정은 완료 때
            역할 방식으로 옮긴다)
    """
    auth = record["target"].get("auth", {})
    config = _config(repo, settings)
    if auth.get("role_config") != config:
        raise _error("AWS_ACCOUNT_SETTINGS_CHANGED")
    saved = auth.get("role_accounts", {}).get(account_id)
    if not isinstance(saved, dict):
        raise _error("AWS_ACCOUNT_NOT_DISCOVERED")
    current = next((a for a in repo.list_aws_accounts() if a.account_id == account_id), None)
    if (_known(current) if current else None) != saved.get("known"):
        raise _error("AWS_ACCOUNT_SETTINGS_CHANGED")
    if current:
        if current.access != aws_access.ROLE and current.access not in MOVABLE_ACCESS:
            raise _error("ACCOUNT_REGISTERED_WITH_ANOTHER_ACCESS")
        if blocks := aws_access.org_blocks(current):
            raise _error(blocks[0])
    if not saved.get("scanner_role_arn") or not saved.get("external_id"):
        raise _error("AWS_MEMBER_ROLE_SETUP_REQUIRED")
    return saved


def registration(record, account_id, repo, settings):
    """
    내부 등록 메타데이터(공개 요청 본문에서는 절대 받지 않는다)

    Args:
        record: 온보딩 초안 레코드
        account_id: AWS 계정 ID (12자리)
        repo: 저장소
        settings: 설정

    Returns:
        dict | None: external_id·source·in_deployment_scope, 이미 등록된 계정이면 None
    """
    saved = role_account(record, account_id, repo, settings)
    if saved["known"]:
        return None
    return {"external_id": saved["external_id"],
            "source": saved.get("source", "ORGANIZATION"),
            "in_deployment_scope": True if record["target"]["auth"]["role_config"]["ou_ids"] else None}


def open_role(record, context, approved):
    """
    초안 계정 하나의 구성원 스캐너 역할 세션(같은 맥락에서는 다시 쓴다)

    Args:
        record: 온보딩 초안 레코드 (target.accounts가 하나여야 함)
        context: 온보딩 맥락
        approved: 승인된 스캐너 신원

    Returns:
        AccountSession: ROLE 세션 (요청마다 before_request를 거친다)

    Raises:
        OnboardingValueError: 계정이 하나가 아니거나 설정이 바뀌었을 때
        AccessBlockedError: 위임이 거절되거나 계정이 다를 때
    """
    from cremore.engine.aws.onboarding_client_engine import BoundClient

    accounts = record["target"].get("accounts") or []
    if len(accounts) != 1:
        raise _error("AWS_ACCOUNT_IDS_INVALID")
    aid = accounts[0]
    saved = role_account(record, aid, context.repo, context.settings)
    key = ("onboarding-role", aid)
    if key in context.memo:
        return context.memo[key]

    def factory(*args):
        return BoundClient(context.aws_sessions.client_factory(*args), context)

    creds = assume_role_credentials(factory(aws_access.SCANNER, "sts", context.settings.aws_region, None),
        aid, saved["scanner_role_arn"], saved["external_id"], aws_access.SCANNER, now=lambda: dt.datetime.now(dt.UTC))
    session = AccountSession(aid, aws_access.SCANNER, aws_access.ROLE, creds, factory)
    context.memo[key] = session
    return session


def open_server_role(record, context, session):
    """
    초안 계정의 스캐너 세션에서 서버 검사 역할을 위임받아 신뢰를 증명하고, 문서를 읽을 그 역할 세션을 돌려줌

    Returns:
        tuple: (서버 검사 역할 ARN, 그 역할 세션 — 그 계정 기준 SERVER_SCAN_OPERATIONS만)

    Raises:
        AccessBlockedError: ROLE 세션이 아니거나(SERVER_SCAN_NEEDS_ROLE_ACCESS) 위임이 거절될 때
    """
    from cremore.config import AWS_SERVER_SCAN_ROLE
    from cremore.engine.aws.account_session_engine import chain_server_scanner, value_reader_arn

    if session.via != aws_access.ROLE:
        raise aws_access.AccessBlockedError("SERVER_SCAN_NEEDS_ROLE_ACCESS")
    saved = role_account(record, session.account_id, context.repo, context.settings)
    arn = value_reader_arn(saved["scanner_role_arn"], session.account_id, AWS_SERVER_SCAN_ROLE)
    return arn, chain_server_scanner(session, arn, saved["external_id"], "check", region=context.settings.aws_region,
                                     now=lambda: dt.datetime.now(dt.UTC))
