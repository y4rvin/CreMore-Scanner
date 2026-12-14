"""
계정 등록 전에 승인된 서버 신원으로 하는 예산 안의 발견

온보딩 단계 함수: 인증(authenticate), 발견(discover), 초안 권한 점검(check_draft), 범위 목록(list_onboarding_scope),
역할 계정 확인(role_account). 모두 승인된 스캐너 신원이 지금도 그대로인지 다시 확인하고, SaaS·클라우드 요청마다
before_request를 거친다.
"""

import datetime as dt
import logging
import uuid

from cremore.config import ONBOARDING_MAX_RESOURCES
from cremore.engine.aws.onboarding_client_engine import BoundClient
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)


def _identity(record, context):
    """승인된 스캐너 신원이 지금 이 프로세스의 서버 워크로드 신원과 같은지 확인하고 (신원, 승인)을 돌려줌"""
    from cremore.engine.aws import account_access_checker as aws_access
    from cremore.engine.aws.onboarding_contract_model import OnboardingValueError

    approved = aws_access.approval(context.repo, aws_access.SCANNER)
    if approved is None or context.aws_sessions is None:
        raise OnboardingValueError("AWS_SCANNER_IDENTITY_NOT_APPROVED")
    if context.before_request:
        context.before_request()
    identity = context.aws_sessions.identity(aws_access.SCANNER, True)
    expected = record["target"].get("auth", {}).get("scanner_approval_revision", approved["revision"])
    matches = identity.get("match_key") == approved["match_key"] if approved.get("match_key") else (
        identity.get("principal_arn") == approved.get("principal_arn"))
    if identity.get("state") != "READY" or not matches or expected != approved["revision"]:
        raise OnboardingValueError("AWS_SCANNER_IDENTITY_CHANGED")
    from cremore.engine.aws.scanner_identity_engine import require_server_workload

    require_server_workload(identity)
    require_server_workload(approved)
    account = identity.get("account_id")
    if not isinstance(account, str) or len(account) != 12 or not account.isdigit():
        raise OnboardingValueError("AWS_ACCOUNT_IDS_INVALID")
    record["target"].setdefault("auth", {})["scanner_approval_revision"] = approved["revision"]
    return identity, approved


def open_session(record, context):
    """초안의 계정 세션: 역할 방식은 구성원 역할을 열고, 실행 신원 방식은 그 신원의 계정 하나만

    Args:
        record: 인증 방식과 계정 대상을 가진 온보딩 초안.
        context: 저장소·스캐너 세션·요청 전 승인 검사를 제공하는 온보딩 문맥.

    Returns:
        AccountSession: 승인된 실행 신원 계정 또는 위임받은 구성원 역할의 세션. 신원이나 계정이 맞지 않으면 OnboardingValueError.
    """
    from cremore.engine.aws import account_access_checker as aws_access
    from cremore.engine.aws.account_session_engine import AccountSession
    from cremore.engine.aws.onboarding_contract_model import OnboardingValueError

    identity, approved = _identity(record, context)
    if record["auth_method"] == "role":
        from cremore.engine.aws.onboarding_role_checker import open_role

        return open_role(record, context, approved)
    account = identity["account_id"]
    if record["target"].get("accounts") and record["target"]["accounts"] != [account]:
        raise OnboardingValueError("RUNTIME_IDENTITY_IS_ONE_ACCOUNT")

    def factory(*args):
        raw = context.aws_sessions.client_factory(*args)
        return BoundClient(raw, context)

    return AccountSession(account, aws_access.SCANNER, aws_access.RUNTIME_IDENTITY, None, factory)






def authenticate(record, secrets, context):
    """
    온보딩 인증 단계: 승인된 스캐너 신원이 지금도 그대로인지 확인

    Args:
        record: 온보딩 초안 레코드
        secrets: 쓰지 않음 (서버 신원을 쓴다)
        context: 온보딩 맥락 (repo·settings·aws_sessions·before_request)

    Returns:
        dict: {'status': 'GRANTED', 'subject': 계정 ID}

    Raises:
        OnboardingValueError: 신원이 승인되지 않았거나 바뀌었을 때
    """
    identity, _approved = _identity(record, context)
    return {"status": "GRANTED", "subject": identity["account_id"]}


def discover(record, secrets, context):
    """
    온보딩 발견 단계

    역할 방식은 조직의 구성원 계정을 찾고(discover_roles), 실행 신원 방식은 그 계정 하나와 활성 리전을 돌려준다.

    Args:
        record: 온보딩 초안 레코드
        secrets: 쓰지 않음
        context: 온보딩 맥락

    Returns:
        tuple: 발견 항목 목록과 완전성(역할 방식은 다음 쪽 cursor도)

    Raises:
        OnboardingValueError: 리전 읽기가 거절됐거나 응답이 잘못됐을 때
    """
    if record["auth_method"] == "role":
        from cremore.engine.aws.onboarding_role_checker import discover_roles

        identity, approved = _identity(record, context)
        return discover_roles(record, context, identity, approved)
    session = open_session(record, context)
    # 명시적 실패는 실패로 둔다. 기본 리전으로 대신하지 않는다
    names = _enabled_regions(session, context)
    return [{"label": session.account_id, "target": {"accounts": [session.account_id]},
             "plan_options": {"regions": names, "inventory_regions": names, "cloudtrail_regions": names}}], "COMPLETE"


def _enabled_regions(session, context):
    """
    계정에서 켜진 리전 (따로 켠 opt-in 리전 포함, ec2:DescribeRegions)

    Args:
        session: 계정 세션
        context: 온보딩 맥락

    Returns:
        list[str]: 리전 이름

    Raises:
        OnboardingValueError: AWS_REGIONS_ACCESS_DENIED·AWS_REGIONS_RESPONSE_INVALID
    """
    from cremore.engine.aws.onboarding_contract_model import (
        REGION,
        OnboardingValueError,
        access_denied,
    )

    try:
        regions = session.client("ec2", context.settings.aws_region).describe_regions(AllRegions=False)
    except Exception as exc:  # SaaS·클라우드 문구를 남기지 않고 거절된 읽기의 이름만 댄다
        logger.warning("_enabled_regions: operation could not complete", exc_info=True, extra=STACK_ONLY)
        if access_denied(exc):
            raise OnboardingValueError("AWS_REGIONS_ACCESS_DENIED") from None
        raise
    rows = regions.get("Regions")
    if not isinstance(rows, list) or len(rows) > 100:
        raise OnboardingValueError("AWS_REGIONS_RESPONSE_INVALID")
    return sorted({r["RegionName"] for r in rows if isinstance(r, dict)
                   and isinstance(r.get("RegionName"), str) and REGION.fullmatch(r["RegionName"])})




def list_onboarding_scope(record, sid, context, budget):
    """
    노출 용도 계정마다 고를 수 있는 S3 범위 목록(S3 검사를 끈 계획이면 없음), 서버 검사를 켠 계획이면 리전마다 서버 항목도
    (작업자의 목록 새로 고침과 같은 규칙 — 없으면 기능 고르기에서 서버 리전을 고를 수 없었다)

    Args:
        record: 온보딩 초안 레코드
        sid: 온보딩 세션 ID (UUID, 항목 ID를 만드는 이름 공간)
        context: 온보딩 맥락
        budget: 목록 예산

    Returns:
        tuple: (항목 목록, 'COMPLETE' 또는 'PARTIAL', {})

    Raises:
        OnboardingValueError: 신원이 바뀌었거나 파티션을 모르거나 항목이 ONBOARDING_MAX_RESOURCES개를 넘을 때
    """
    from cremore.engine.aws import account_access_checker as aws_access
    from cremore.engine.aws.onboarding_contract_model import OnboardingValueError
    from cremore.engine.aws.s3_catalog_engine import catalog_resources
    from cremore.engine.aws.server_source_engine import list_resources as server_resources
    from cremore.engine.onboarding.target_engine import records_of

    listed, complete = [], "COMPLETE"
    plan = ((record.get("checks") or {}).get("requested_plans") or {}).get("exposure") or {}
    servers = ({"regions": sorted(set(plan.get("server_scan_regions") or [context.settings.aws_region])),
                "tagged": plan.get("server_scan_targets") == "tagged"} if plan.get("server_scan") is True else None)
    for root in records_of(record, "exposure"):
        session = open_session(root, context)
        approved = aws_access.approval(context.repo, aws_access.SCANNER)
        if approved is None or approved["revision"] != root["target"]["auth"]["scanner_approval_revision"]:
            raise OnboardingValueError("AWS_SCANNER_IDENTITY_CHANGED")
        partition = approved.get("partition")
        if partition not in ("aws", "aws-cn", "aws-us-gov", "aws-eusc"):
            raise OnboardingValueError("AWS_PARTITION_UNAVAILABLE")
        key = "aws:" + session.account_id
        now = dt.datetime.now(dt.UTC)
        items, completeness = (catalog_resources({"account_id": session.account_id}, "aws", uuid.uuid5(sid, key),
                                                 session.client("s3"), now, budget, partition=partition)
                               if plan.get("s3_scan") is not False else ([], "COMPLETE"))
        if servers:
            more, _complete = server_resources({"account_id": session.account_id, "partition": partition, "server_scan": servers},
                                               "aws", uuid.uuid5(sid, key), now=now)
            items = [*items, *more]
        listed.extend({**item, "source_key": key} for item in items)
        if len(listed) > ONBOARDING_MAX_RESOURCES:
            raise OnboardingValueError("ONBOARDING_RESOURCE_LIMIT")
        if completeness != "COMPLETE":
            complete = "PARTIAL"
    return listed, complete, {}


def role_account(record, account_id, repo, settings):
    """
    역할 방식 초안에 고정된 계정 설정을 다시 확인(onboarding_role_checker.role_account에 맡긴다)

    Args:
        record: 온보딩 초안 레코드
        account_id: AWS 계정 ID (12자리)
        repo: 저장소
        settings: 설정

    Returns:
        dict: 초안에 고정된 계정 설정 (scanner_role_arn·external_id·known·source)
    """
    from cremore.engine.aws.onboarding_role_checker import role_account as read

    return read(record, account_id, repo, settings)
