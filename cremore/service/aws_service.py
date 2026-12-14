"""
AWS 연결 준비·계정 세션 보호·읽기 전용 메타데이터 지원

계정·신원의 공개 모양, CloudFormation 빠른 생성 링크, 계정 발견 원본(Organizations)의 조회와
등록 스윕, 이 프로세스의 AWS 신원 확인과 스캐너 신원 승인, 계정 역할 검증, 계정 세션으로 여는 읽기 전용 조사
(Secrets Manager 목록·메타데이터, 사용 기록, 잠재 권한)를 맡는다.

클라이언트는 호출자가 조회나 service 함수를 부를 때만 만든다. 이 모듈을 import해도 route를 등록하거나 SaaS·클라우드에
닿지 않는다.
"""

from __future__ import annotations

import logging

from cremore.config import (
    AWS_DISCOVERABLE_ACCOUNT_LIMIT,
    AWS_IDENTITY_LOOKUP_CACHE_SECONDS,
    AWS_IDENTITY_REFRESH_WAIT_SECONDS,
    AWS_IDENTITY_REPORT_MAX_AGE_SECONDS,
    aws_sdk_environment,
)
from cremore.engine.aws import account_access_checker as aws_access
from cremore.engine.aws import organization_setting_store as aws_org_settings
from cremore.engine.aws import scanner_identity_engine as aws_identity
from cremore.engine.aws import sdk_client_engine as aws_sdk
from cremore.engine.aws.account_registration_engine import SCANNER_ROLE_NAME
from cremore.engine.aws.account_session_engine import account_of_arn
from cremore.service.health_service import aws_identity_hold
from cremore.service.service_error import ServiceError, parse_uuid
from cremore.utils.failure import FailureReason, error_code
from cremore.utils.logger import STACK_ONLY, log_safe
from cremore.utils.time_format import isoformat, utc_now

logger = logging.getLogger(__name__)
STACK_NAME = aws_identity.STACK_NAME
quick_create_url = aws_identity.quick_create_url


def present_aws_account(a, approvals: dict) -> dict:
    """
    AWS 계정 하나의 공개 모양

    검증 칸은 지금의 승인·접근 판에서 유효한 결과다(판이 바뀐 예전 결과는 쓰지 않는다).

    Args:
        a: 등록한 AWS 계정
        approvals: 목적별 현재 승인 (approvals(ctx)의 결과)

    Returns:
        dict: 계정 칸, 스캐너 검증 상태·사유·시각, 조직 차단 사유
    """
    scanner = aws_access.effective_validation(a, aws_access.SCANNER, approvals.get(aws_access.SCANNER))
    return {
        "id": str(a.id),
        "account_id": a.account_id,
        "name": a.name,
        "environment": a.environment,
        "access": a.access,
        "sso_role_name": a.sso_role_name,
        "scanner_role_arn": a.scanner_role_arn,
        "enabled": a.enabled,
        "validation_status": scanner["status"],
        "validation_detail": scanner["detail"],
        "validated_at": isoformat(scanner["validated_at"]),
        "source": a.source,
        "org_state": a.org_state,
        "org_blocks": aws_access.org_blocks(a),
    }


# 멤버 계정 스캐너 역할 템플릿 파일 이름


def hub_scope(repo) -> dict:
    """
    허브 정책(aws_identity.hub_policy)이 CreMore 신원에게 멤버 역할을 맡도록 허용하는 범위

    마지막 완전한 조직 동기화가 등록된 ROLE 계정을 모두 조직 안에 두었으면 그 조직, 아니면 그 계정들이다
    (등록한 계정이 없으면 빈 목록).

    Args:
        repo: Repository

    Returns:
        dict: {"organizations": [조직 ID]} 또는 {"accounts": [계정 ID]}
    """
    from cremore.engine.aws.organization_context_store import SUMMARY_KEY, account_context

    accounts = sorted(account.account_id for account in repo.list_aws_accounts() if account.access == "ROLE")
    summary = (repo.get_setting(SUMMARY_KEY) or {}).get("value") or {}
    organization = summary.get("organization_id") if summary.get("status") == "COMPLETE" else None
    # 동기화는 모든 계정에 조직 ID를 적는다. 계정이 조직 안에 있다는 근거는 경로(path)뿐이다
    if organization and accounts and all(account_context(repo, account)["organization"].get("path") for account in accounts):
        return {"organizations": [organization]}
    return {"accounts": accounts}


def role_name(role_arn: str | None, default: str) -> str:
    """
    역할 ARN의 마지막 경로 조각(역할 이름)

    Args:
        role_arn: 역할 ARN (없으면 default)
        default: ARN이 없을 때의 이름

    Returns:
        str: 역할 이름

    Examples:
        ("arn:aws:iam::123456789012:role/path/Scanner", "x") -> 'Scanner'
    """
    return (role_arn or "").rsplit("/", 1)[-1] or default


# 연결 창이 보여 주는 발견 계정 수 상한. 넘으면 truncated로 알린다
DISCOVERY_LIMIT = AWS_DISCOVERABLE_ACCOUNT_LIMIT


def default_discovery_probe(settings):
    """
    계정 발견 원본 하나를 지금 읽어 보는 읽기 전용 조회 함수

    AWS도 로컬 등록부도 바꾸지 않는다.

    Args:
        settings: 설정

    Returns:
        Callable: probe(source, approved) -> {"available", 안 되면 안전한 "reason", 원본이 내놓을 "accounts"}
    """

    def probe(source: str, approved: dict | None) -> dict:
        if source == "org":
            return probe_org(settings)
        return {"available": False, "reason": "UNKNOWN_SOURCE", "accounts": []}

    return probe


def probe_org(settings) -> dict:
    """
    Organizations 원본 조회: 이 프로세스 신원으로 읽은 조직 계정 목록

    Args:
        settings: 설정

    Returns:
        dict: available·reason·accounts·region (실패 사유는 고정 코드)
    """

    from cremore.engine.aws.organization_discovery_sync import list_org_accounts
    from cremore.engine.aws.readonly_operation_checker import readonly_client

    out = {"accounts": [], "start_url": None, "region": settings.aws_region}
    try:
        client = readonly_client(aws_sdk.client("organizations", region_name=settings.aws_region), "organizations")
        listed = list_org_accounts(client)
    except aws_identity.AwsLoginRequiredError:
        logger.debug("probe_org: handled with a fallback", exc_info=True, extra=STACK_ONLY)
        return {**out, "available": False, "reason": "AWS_LOGIN_REQUIRED"}
    except Exception as exc:  # 여기서는 AccessDeniedException이 예상한 답이다
        logger.debug("probe_org: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        code = "AWS_LOGIN_REQUIRED" if aws_identity.is_login_required(exc) else error_code(exc)
        return {**out, "available": False, "reason": code}
    return {**out, "available": True, "reason": None, "accounts": listed}


def default_discovery_sweep(settings, repo):
    """
    발견 원본 하나의 등록 스윕을 작업자와 똑같이 한 번 돌리는 함수

    AWS에는 읽기만 한다: 계정을 나열하고 로컬 등록부에 쓴다. 작업자의 조정 함수를 함께 쓰므로 여기서 시작한 스윕과
    작업자가 시작한 스윕이 서로 달라질 수 없다.

    Args:
        settings: 설정
        repo: Repository

    Returns:
        Callable: sweep(source, approved, queue_validation) -> 등록 요약
    """

    def sweep(source: str, approved: dict, queue_validation) -> dict:
        from cremore.engine.aws.organization_discovery_sync import reconcile_org_accounts
        from cremore.engine.aws.readonly_operation_checker import readonly_client

        config = aws_org_settings.config(settings, repo)
        client = readonly_client(aws_sdk.client("organizations", region_name=settings.aws_region), "organizations")
        return reconcile_org_accounts(repo, client, config, queue_validation=queue_validation)

    return sweep


def default_identity_probe(settings):
    """
    이 프로세스가 AWS에서 누구로 보이는지 확인하는 함수 (STS·IAM 읽기 전용)

    스캐너 목적이면 IAM Roles Anywhere 갱신 상태도 함께 본다. 갱신이 ERROR면 AWS를 부르지 않고 그 상태를 돌려준다.

    Args:
        settings: 설정

    Returns:
        Callable: probe(role_arn=None, sso_region=None, purpose=SCANNER) -> 신원 정보
    """
    def probe(role_arn=None, sso_region=None, purpose=aws_access.SCANNER):

        from cremore.engine.aws.readonly_operation_checker import readonly_client
        from cremore.engine.aws.roles_anywhere_engine import diagnostic

        renewal = diagnostic() if purpose == aws_access.SCANNER else None
        if renewal and renewal["state"] == "ERROR":
            return {"state": "ERROR", "error_code": renewal["error_code"], "renewal_health": renewal}

        region = settings.aws_region
        session = aws_sdk.session()
        local = aws_identity.local_sso_session()
        try:
            identity = aws_identity.describe(readonly_client(session.client("sts", region_name=region), "sts"),
                                         readonly_client(session.client("iam", region_name=region), "iam"),
                                         sso_region=sso_region or local["region"], role_arn=role_arn,
                                         sso_start_url=local["start_url"])
            identity["credential_source"] = aws_identity.server_workload_source(session)
        except Exception as exc:  # 고정 진단 코드만 남기고 SaaS·클라우드 출력은 담지 않는다
            if not renewal:
                raise
            identity = {"state": "ERROR", "error_code": error_code(exc)}
        if renewal:
            identity["renewal_health"] = diagnostic(identity)
        return identity

    return probe


def access_key_metadata(session, cred, user_name: str = "") -> dict:
    """
    이 접근 키 하나의 상태와 생성 시각 (그 사용자의 iam:ListAccessKeys, 읽기 전용)

    Args:
        session: 계정 세션
        cred: 자격증명 레코드 (principal_arn에서 사용자를 찾는다)
        user_name: IAM 사용자 이름 (모르면 "")

    Returns:
        dict: 키 메타데이터와 collection_status (사용자를 모르면 NOT_APPLICABLE)
    """
    from cremore.engine.aws.investigation.key_usage_engine import access_key_metadata as read

    return read(session, cred, user_name)


def open_account_session(aws_sessions, account_id: str | None, purpose: str):
    """
    계정을 확인한 세션을 연다

    Args:
        aws_sessions: 계정 세션 제공자 (없으면 503)
        account_id: AWS 계정 ID
        purpose: 접근 목적

    Returns:
        AccountSession: 열린 세션, 거절이면 안전한 거절 코드를 든 ServiceError(409)
    """
    from cremore.engine.aws.scanner_identity_engine import AwsLoginRequiredError

    if aws_sessions is None:
        raise ServiceError(FailureReason.UNAVAILABLE, "AWS_ACCESS_NOT_CONFIGURED: this API has no AWS session provider")
    try:
        return aws_sessions.open(account_id, purpose)
    except aws_access.AccessBlockedError as exc:
        raise ServiceError(FailureReason.CONFLICT, f"{exc.code}: AWS {purpose} access to account {account_id or 'unknown'} is not available")
    except AwsLoginRequiredError:
        raise ServiceError(FailureReason.CONFLICT, "AWS_LOGIN_REQUIRED: sign in to AWS again on the computer running CreMore")


def sign_in_diagnosis(settings, identity: dict | None) -> dict | None:
    """
    이 프로세스에 AWS 로그인이 없는 이유를 네트워크 없이 로컬에서 살핀다

    프로필 이름은 AWS CLI 설정에서 오며 비밀이 아니다. 자격증명 파일은 읽지 않는다.

    Args:
        settings: 설정
        identity: 신원 조회 결과

    Returns:
        dict | None: 상태·사유·워크로드 종류·설정 파일 여부·프로필 목록 등, 신원을 쓸 수 있으면 None(처방할 것이 없다)
    """
    state = (identity or {}).get("state")
    if state not in ("NO_CREDENTIALS", "LOGIN_REQUIRED", "ERROR"):
        return None
    env = aws_sdk_environment()
    workload = ("IRSA" if env["AWS_WEB_IDENTITY_TOKEN_FILE"] else
                "CONTAINER_ROLE" if env["AWS_CONTAINER_CREDENTIALS_FULL_URI"] or env["AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"] else
                "EC2_INSTANCE_ROLE" if env["AWS_EC2_METADATA_DISABLED"].lower() == "false" and not env["AWS_PROFILE"] else
                "SERVER_WORKLOAD" if not env["AWS_PROFILE"] else None)
    if workload:
        return {"state": state, "reason": "WORKLOAD_IDENTITY_UNAVAILABLE", "workload": workload,
                "config_present": False, "credentials_present": False, "profiles": [], "sso_cache_entries": 0}
    sources = aws_identity.local_credential_sources(env["AWS_PROFILE"])
    if state == "LOGIN_REQUIRED" and sources["reason"] is None:
        # 설정은 맞고 세션이 만료됐을 뿐이다
        sources["reason"] = "SIGN_IN_EXPIRED"
    return {**sources, "state": state}


def present_identity(identity: dict | None) -> dict | None:
    """
    신원 조회 결과의 공개 칸

    Args:
        identity: 신원 조회 결과 (없으면 None)

    Returns:
        dict | None: state·kind·account_id·caller_arn·principal_arn 등 정한 칸만, 입력이 없으면 None
    """
    if identity is None:
        return None
    return {k: identity.get(k) for k in ("state", "kind", "account_id", "caller_arn", "principal_arn",
                                          "permission_set", "sso_region", "sso_start_url", "requires",
                                          "error_code", "match_key", "credential_source", "renewal_health")}


def present_approved_identity(approved: dict | None) -> dict | None:
    """
    승인한 스캐너 신원의 공개 칸

    Args:
        approved: 승인 정보 (없으면 None)

    Returns:
        dict | None: kind·account_id·principal_arn·승인한 사람과 시각 등 정한 칸만, 승인이 없으면 None
    """
    if approved is None:
        return None
    return {k: approved.get(k) for k in ("kind", "account_id", "principal_arn", "permission_set", "sso_region",
                                          "sso_start_url", "approved_by", "approved_at", "source")}


def queue_aws_read(repo, settings, operation, actor, params):
    """
    상한이 있는 작업자 요청 하나를 넣는다 (202로 답한다)

    Args:
        repo: Repository
        settings: 설정
        operation: 읽기 이름 (aws_request_service.OPERATIONS)
        actor: 요청한 사람
        params: 읽기 대상

    Returns:
        dict: 상태·요청 ID·요청한 사람만 볼 수 있는 확인 주소(poll_url)
    """
    from cremore.engine.collector.collector_base_engine import CollectorError
    from cremore.service import aws_request_service as aws_requests
    try:
        job = aws_requests.enqueue(repo, settings, operation, actor, params)
    except CollectorError as exc:
        raise ServiceError(FailureReason.CONFLICT, exc.code) from None
    except (TypeError, ValueError):
        raise ServiceError(FailureReason.INVALID, "AWS_REQUEST_TARGET_INVALID") from None
    return {"status": job.status, "request_id": str(job.id), "poll_url": f"/api/v1/aws/requests/{job.id}"}


def api_identity(ctx, role_arn=None, sso_region=None, *, fresh=False, purpose=aws_access.SCANNER) -> dict:
    """
    이 API 프로세스(격리 배포면 작업자)가 AWS에서 누구로 보이는지

    역할·리전을 지정하지 않은 조회는 목적별로 15초 동안 같은 답을 쓴다.

    Args:
        ctx: AppContext
        role_arn: 확인할 스캐너 역할 ARN (없으면 기본 신원)
        sso_region: Identity Center 리전
        fresh: True면 캐시를 쓰지 않음
        purpose: 접근 목적 (기본 SCANNER)

    Returns:
        dict: 신원 정보, 실패하면 {"state": "ERROR", "error_code": ...}
    """
    now = utc_now()
    if getattr(ctx.settings, "isolated_deployment", False):
        record = ctx.repo.get_setting(aws_identity.WORKER_IDENTITY_KEY)
        updated = (record or {}).get("updated_at")
        if not updated or (now - updated).total_seconds() > AWS_IDENTITY_REPORT_MAX_AGE_SECONDS:
            return {"state": "ERROR", "error_code": "WORKER_IDENTITY_UNKNOWN"}
        value = dict(record["value"])
        if role_arn and role_arn != value.get("principal_arn"):
            return {"state": "ERROR", "error_code": "WORKER_IDENTITY_MISMATCH"}
        if sso_region and sso_region != value.get("sso_region"):
            return {"state": "ERROR", "error_code": "WORKER_IDENTITY_MISMATCH"}
        return value
    cached = ctx.identity_cache.get(purpose)
    if not fresh and not role_arn and not sso_region and cached and (now - cached[0]).total_seconds() < AWS_IDENTITY_LOOKUP_CACHE_SECONDS:
        return cached[1]
    try:
        kwargs = {"role_arn": role_arn, "sso_region": sso_region}
        if purpose != aws_access.SCANNER:
            kwargs["purpose"] = purpose
        value = ctx.aws_identity_probe(**kwargs)
    except Exception as exc:  # SDK나 설정이 없는 것도 알릴 상태다
        logger.debug("api_identity: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        value = {"state": "ERROR", "error_code": error_code(exc)}
    if not role_arn and not sso_region:
        ctx.identity_cache[purpose] = (now, value)
    return value


def worker_identity(ctx) -> tuple[dict | None, bool]:
    """
    작업자가 마지막으로 알린 AWS 신원과, 5분 넘게 소식이 없는지

    Args:
        ctx: AppContext

    Returns:
        tuple[dict | None, bool]: (신원, 오래됐는지), 알린 적이 없으면 (None, True)
    """
    record = ctx.repo.get_setting(aws_identity.WORKER_IDENTITY_KEY)
    if not record:
        return None, True
    stale = record["updated_at"] is None or (utc_now() - record["updated_at"]).total_seconds() > AWS_IDENTITY_REPORT_MAX_AGE_SECONDS
    return record["value"], stale


def approvals(ctx) -> dict:
    """
    목적별 현재 접근 승인

    Args:
        ctx: AppContext

    Returns:
        dict: 목적 -> 승인 정보 (승인이 없으면 None)
    """
    return {purpose: aws_access.approval(ctx.repo, purpose) for purpose in aws_access.PURPOSES}


def approved_identity(ctx, purpose: str = aws_access.SCANNER) -> dict | None:
    """
    관리자가 승인한 AWS 신원과, 대시보드에서 승인했으면 누가 언제 했는지

    Args:
        ctx: AppContext
        purpose: 접근 목적 (기본 SCANNER)

    Returns:
        dict | None: 대시보드 승인 정보(approved_by·approved_at·source="DASHBOARD"), 승인이 없으면 None
    """
    approved = aws_access.approval(ctx.repo, purpose)
    record = ctx.repo.get_setting(aws_access.APPROVAL_KEYS[purpose])
    if approved is not None:  # 승인은 이 설정 행에서만 온다
        approved.update(approved_by=record["updated_by"], approved_at=isoformat(record["updated_at"]),
                        source="DASHBOARD")
    return approved


def scanner_identity(ctx) -> dict:
    """
    API·작업자 프로세스가 각각 AWS에서 누구로 보이는지와 관리자가 승인한 신원

    Args:
        ctx: AppContext

    Returns:
        dict: 두 프로세스의 신원, 로그인이 없는 이유, 승인할 수 있는지·승인 정보, 보류 사유,
            이 콘솔에서 로그인할 수 있는지, 허브·권한 세트 정책
    """
    settings = ctx.settings
    api = api_identity(ctx)
    worker, stale = worker_identity(ctx)
    approved = approved_identity(ctx)
    partition = (approved or {}).get("partition") or api.get("partition") or "aws"
    both_ready = bool(worker) and not stale and api.get("state") == worker.get("state") == "READY"
    return {
        "identity_source": "collector" if getattr(settings, "isolated_deployment", False) else "api",
        "api": present_identity(api),
        "worker": present_identity(worker) if worker else None,
        # 로그인이 없을 때 그 이유. describe()는 없다는 사실만 알릴 수 있는데, 세 가지 원인은 고치는 법이 달라
        # 대시보드가 어느 것인지 말할 수 있어야 한다
        "sign_in": sign_in_diagnosis(settings, api),
        "worker_stale": stale,
        "same_identity": both_ready and api.get("match_key") == worker.get("match_key"),
        "approvable": aws_identity.approvable(api),
        "approved": present_approved_identity(approved),
        "hold": aws_identity_hold(ctx.repo),
        "scanner_role_name": SCANNER_ROLE_NAME,
        "policy": aws_identity.hub_policy(partition, SCANNER_ROLE_NAME, **hub_scope(ctx.repo)),
        # SSO_PERMISSION_SET 계정은 역할을 맡지 않으므로 위의 허브 정책만으로는 권한 세트가 객체 하나도 읽지 못한다.
        # 그 방식에 필요한 것은 읽기 전용 작업 권한 자체다
        "permission_set_policy": aws_identity.permission_set_policy(partition),
    }


def refresh_scanner_identity(ctx, actor: str, *, wait: float = AWS_IDENTITY_REFRESH_WAIT_SECONDS,
                             sleep=None) -> dict:
    """
    콘솔 "AWS 신원 다시 확인": API 신원을 캐시 없이 다시 보고, 작업자에게 다시 확인을 요청한 뒤(설정 REFRESH_REQUEST_KEY — API는
    작업자에 붙지 않고 DB에 남긴다. 작업자는 트리거 조회마다 읽는다) 그 표지를 실은 작업자 보고를 wait초까지 기다린다

    작업자가 남긴 신원 실패(예: 송신 프록시를 고치기 전)가 작업자의 다음 정기 보고까지 남아, 고친 뒤 다시 확인해도 실패로 보였다.

    Args:
        ctx: AppContext
        actor: 누른 사람
        wait: 작업자 보고를 기다리는 최대 시간(초)
        sleep: 기다리는 함수(시험용, 없으면 time.sleep)

    Returns:
        dict: scanner_identity와 같은 모양(기다리는 동안 작업자가 답하지 않으면 그때까지의 보고)
    """
    import time
    import uuid

    api_identity(ctx, fresh=True)
    token = uuid.uuid4().hex
    ctx.repo.put_setting(aws_identity.REFRESH_REQUEST_KEY, {"request": token}, actor)
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline:
        record = ctx.repo.get_setting(aws_identity.WORKER_IDENTITY_KEY)
        if ((record or {}).get("value") or {}).get("refresh_request") == token:
            break
        (sleep or time.sleep)(1)
    return scanner_identity(ctx)


def approve_scanner_identity(ctx, body: dict, actor: str) -> dict:
    """
    두 프로세스가 같은 AWS 신원으로 도는지 확인하고 그 신원을 스캐너 신원으로 승인

    멤버 역할은 이 신원을 믿도록 배포된다. 승인 판이 바뀌므로 검증할 수 있는 계정마다 검증을 다시 넣는다.

    Args:
        ctx: AppContext
        body: 요청 본문 (confirm: true 필수, role_arn·sso_region 선택)
        actor: 승인한 관리자

    Returns:
        dict: 승인 뒤의 스캐너 신원 (scanner_identity와 같은 모양)
    """
    repo = ctx.repo
    body = body or {}
    if body.get("confirm") is not True:
        raise ServiceError(FailureReason.INVALID, "confirm must be true")
    role_arn = body.get("role_arn") if isinstance(body.get("role_arn"), str) else None
    sso_region = body.get("sso_region") if isinstance(body.get("sso_region"), str) else None
    api = api_identity(ctx, role_arn, sso_region, fresh=True)
    if reason := aws_identity.approvable(api):
        raise ServiceError(FailureReason.CONFLICT, f"{reason}: the API process cannot use this AWS identity as the scanner identity")
    worker, stale = worker_identity(ctx)
    if not worker or stale:
        raise ServiceError(FailureReason.CONFLICT, "WORKER_IDENTITY_UNKNOWN: start the worker; it reports its AWS identity every minute")
    if worker.get("state") != "READY":
        raise ServiceError(FailureReason.CONFLICT, f"WORKER_{worker.get('state') or 'UNKNOWN'}: the worker process cannot sign in to AWS")
    if worker.get("match_key") != api.get("match_key"):
        raise ServiceError(FailureReason.CONFLICT, "WORKER_IDENTITY_MISMATCH: the API and worker run as different AWS identities")
    value = aws_access.save_approval(repo, aws_access.SCANNER, api, actor)
    logger.info("AWS scanner identity approved by %s: %s", log_safe(actor), log_safe(value["principal_arn"]))
    # 예전 결과는 더는 인정되지 않는다(그 키가 이전 판을 가리킨다). 아직 확인할 수 있는 계정은 모두 다시 증명한다
    pending = aws_access.pending_validations(repo)
    for acct in repo.list_aws_accounts():
        if aws_access.validation_refusal(acct, aws_access.SCANNER, value) is None:
            aws_access.queue_validation(repo, acct, aws_access.SCANNER, value["revision"], pending)
    return scanner_identity(ctx)


def account_session(ctx, account_id: str | None, purpose: str):
    """
    계정을 확인한 세션

    Args:
        ctx: AppContext
        account_id: AWS 계정 ID
        purpose: 접근 목적

    Returns:
        AccountSession: 열린 세션, 안 되면 거절 사유를 든 ServiceError
    """
    return open_account_session(ctx.aws_sessions, account_id, purpose)


def secret_metadata(ctx, arn: str) -> dict:
    """
    Secrets Manager 비밀 하나의 메타데이터(값은 읽지 않음)

    Args:
        ctx: AppContext
        arn: 비밀의 정확한 ARN

    Returns:
        dict: 메타데이터와 조회에 쓴 세션 근거
    """
    from cremore.engine.aws.investigation.secret_metadata_sync import SecretMetadataError

    if ctx.secret_metadata_factory is None:
        raise ServiceError(FailureReason.UNSUPPORTED, "SECRETS_INVENTORY_UNAVAILABLE: this process has no AWS access for secret metadata")
    session = account_session(ctx, account_of_arn(arn), aws_access.SCANNER)
    try:
        metadata = ctx.secret_metadata_factory(session, arn.split(":")[3]).describe(arn)
    except SecretMetadataError as exc:
        raise ServiceError(FailureReason.UPSTREAM, f"SECRET_METADATA_UNAVAILABLE: {exc.code}")
    return {"secret_value_returned": False, "last_access_semantics": "SECRET_STORAGE_ACCESS_NOT_CREDENTIAL_USE",
            "observed_at": utc_now().isoformat(), "metadata": metadata, **session.evidence()}


def validate_account(ctx, account_id: str, purpose: str = aws_access.SCANNER) -> dict:
    """
    계정 하나의 역할 검증: 검증기가 있으면 이 프로세스에서 바로, 없으면 작업자에게 맡긴다

    역할을 실제로 맡는 것은 스캔하는 작업자이므로 기본은 작업자 큐에 넣는다.

    Args:
        ctx: AppContext
        account_id: aws_accounts.id
        purpose: 접근 목적

    Returns:
        dict: 검증 상태와 check(COMPLETED·SUPERSEDED·QUEUED)
    """
    repo, settings = ctx.repo, ctx.settings
    acct = repo.get_aws_account(parse_uuid(account_id, "account_id"))
    if acct is None:
        raise ServiceError(FailureReason.NOT_FOUND, "account not found")
    approved = aws_access.approval(repo, purpose)
    if refusal := aws_access.validation_refusal(acct, purpose, approved):
        raise ServiceError(FailureReason.CONFLICT, f"{refusal}: this account cannot be validated for {purpose} access")
    revision = approved["revision"]
    validator = None if getattr(settings, "isolated_deployment", False) else ctx.aws_role_validator
    if validator is not None:
        result = validator(acct)
        stored = aws_access.record_validation(
            repo, acct, purpose, access_revision=aws_access.access_revision(acct, purpose), approval_revision=revision,
            current_approval_revision=(aws_access.approval(repo, purpose) or {}).get("revision"),
            status=result.status, detail=getattr(result, "code", "") or "ASSUME_ROLE_DENIED")
        current = aws_access.effective_validation(repo.get_aws_account(acct.id), purpose, approved)
        return {"id": str(acct.id), "account_id": acct.account_id, "purpose": purpose, "status": current["status"],
                "detail": current["detail"], "assumed_arn": result.assumed_arn,
                "check": "COMPLETED" if stored else "SUPERSEDED"}
    job_id = aws_access.queue_validation(repo, acct, purpose, revision)
    current = aws_access.effective_validation(acct, purpose, approved)
    return {"id": str(acct.id), "account_id": acct.account_id, "purpose": purpose, "status": current["status"],
            "detail": current["detail"], "validated_at": isoformat(current["validated_at"]),
            "check": "QUEUED", "check_job_id": job_id}


def investigation_factories(settings, repo) -> dict:
    """
    이 설치 설정이 허용하는 AWS 계정 세션과 읽기 전용 조사 생성기

    AWS 조사는 모두 그 조사가 다루는 계정에서 세션을 연다. 이 프로세스의 신원으로 AWS를 직접 부르지 않는다.
    생성기가 연결돼 있다는 것은 설정이 허용한다는 뜻일 뿐이고, 실제로 도는지는 요청마다 읽는 관리자 스위치가 정한다.
    격리 배포에서는 AWS 읽기를 작업자(수집기)에게 맡기므로, 허용된 생성기는 부르면 거절하는 자리표시로 바뀐다.

    Args:
        settings: 설정
        repo: 저장소

    Returns:
        dict: aws_sessions, secret_metadata_factory, usage_service_factory,
            potential_access_factory (허용하지 않은 생성기는 None)
    """
    from cremore.engine.aws.account_session_engine import (
        AccountSessions,
        boto3_client_factory,
        identity_probe,
    )

    isolated = getattr(settings, "isolated_deployment", False)

    def worker_only(*args, **kwargs):
        raise RuntimeError("AWS_READ_REQUIRES_COLLECTOR")

    client_factory = worker_only if isolated else boto3_client_factory(settings)
    if isolated:
        from cremore.service.aws_request_service import DeclaredSessions
        aws_sessions = DeclaredSessions(repo, settings)
    else:
        aws_sessions = AccountSessions(repo, settings, client_factory=client_factory, identity=identity_probe(client_factory))
    region = settings.aws_region

    # 1. 소스 연결이 쓰는 Secrets Manager 비밀 하나의 메타데이터(DescribeSecret, ARN의 계정·리전)
    # 2. 사용 기록 조회(CloudTrail 이벤트 기록 + IAM 마지막 사용)와 IAM 잠재 권한 평가
    # 셋 다 읽기 전용이고 스위치가 없다: 스캐너 신원에 권한이 있으면 하고, 없으면 그 조사만 권한 거절로 끝난다.
    # 수집 역할 템플릿의 기본 정책이 이 권한을 준다
    from cremore.engine.aws.investigation.key_usage_engine import CredentialUsageService
    from cremore.engine.aws.investigation.potential_access_engine import service_for
    from cremore.engine.aws.investigation.secret_metadata_sync import SecretMetadataService

    def secret_metadata_factory(session, secret_region):
        return SecretMetadataService(session.client("secretsmanager", secret_region))

    def usage_service_factory(session):
        return CredentialUsageService(lambda r: session.client("cloudtrail", r), session.client("ec2", region),
                                      session.client("iam", region))

    def potential_access_factory(session):
        return service_for(session, region)

    # 3. 격리 배포: 허용된 생성기만 거절 자리표시로 바꾼다
    if isolated:
        secret_metadata_factory = worker_only if secret_metadata_factory else None
        usage_service_factory = worker_only if usage_service_factory else None
        potential_access_factory = worker_only if potential_access_factory else None
    return {"aws_sessions": aws_sessions,
            "secret_metadata_factory": secret_metadata_factory, "usage_service_factory": usage_service_factory,
            "potential_access_factory": potential_access_factory}
