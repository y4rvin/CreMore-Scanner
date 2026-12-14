"""
저장된 AWS 자격증명 근거를 계정 범위로 읽기 전용 투영

AWS를 부르지 않고 저장된 수집 결과(snapshot)만 읽는다. 오래됐거나 서로 다르거나 기존 실행 묶음이 잘린 근거는
현재 상태로 보이지 않는다. CloudTrail 색인의 과거 이력 잘림은 이미 확인한 현재 사실과 구분한다.

1. 계정의 IAM·CloudTrail 연결과 그 실행(snapshot)을 관측 한도 안에서 읽는다
2. 관측을 나눈다: 자격증명(발급·세션 발급·사용), 사용자·root 상태, 맥락·저장 값·키 소유자, 작업 보고
3. 자격증명마다 근거를 합쳐 한 행으로 만들고(_record) 충돌은 STALE_OR_CONFLICTING으로 표시한다
4. 요약, snapshot revision(응답이 바뀌었는지 확인용), 새로 고침 작업 상태를 붙인다
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from pydantic import ValidationError

from cremore.config import (
    AWS_INVENTORY_FRESHNESS_HOURS,
    AWS_INVENTORY_MAX_OBSERVATIONS,
)
from cremore.engine.aws import account_access_checker as aws_access
from cremore.engine.aws import resource_inventory_sync as resource_inventory
from cremore.engine.aws.cloudtrail_view_store import CloudTrailViewStore
from cremore.engine.coverage.aws_inventory_policy_engine import scheduled_refusal
from cremore.engine.coverage.coverage_error import CoverageError
from cremore.engine.coverage.coverage_model import (
    AWS_RESOURCE_TYPES,
    ConnectionSpec,
    Observation,
    digest,
    in_scope,
)
from cremore.engine.coverage.coverage_store import CoverageStore
from cremore.engine.coverage.inventory_schedule_store import connection_job
from cremore.utils.logger import STACK_ONLY
from cremore.utils.time_format import utc

logger = logging.getLogger(__name__)

MAX_OBSERVATIONS = AWS_INVENTORY_MAX_OBSERVATIONS
MAX_EVIDENCE_ITEMS = 100
# IAM이 보고한 키 상태. 오래됐거나 충돌하거나 잘린 근거로는 더 이상 이 상태라고 말하지 않는다
_PROVIDER_STATES = ("Active", "Inactive", "Expired", "Revoked")
_FLAGS = ("password_enabled", "mfa_active", "access_key_1_active", "access_key_2_active",
          "cert_1_active", "cert_2_active")
_REPORT_FIELDS = {"generated_at", "user_created_at", "password_last_used_at", "password_last_changed_at",
                  "password_next_rotation_at", "field_status", "access_keys", "certificates"}
_LAST_USED_FIELDS = {"status", "checked_at", "service", "region", "reason"}
_OPERATION_SOURCES = {"LIST_USERS": "IAM_INVENTORY", "LIST_ACCESS_KEYS": "IAM_ACCESS_KEYS",
    "CREDENTIAL_REPORT": "IAM_CREDENTIAL_REPORT", "GET_ACCESS_KEY_LAST_USED": "IAM_INVENTORY",
    "LOOKUP_EVENTS": "EVENT_HISTORY", "READ_TRAIL_LOGS": "TRAIL_S3",
    "LIST_SSH_PUBLIC_KEYS": "IAM_SSH_PUBLIC_KEYS", "LIST_SIGNING_CERTIFICATES": "IAM_SIGNING_CERTIFICATES",
    "LIST_ROLES_ANYWHERE": "ROLES_ANYWHERE",
    "ASSUME_ROOT": "ROOT_AUDIT", "ROOT_LIST_ACCESS_KEYS": "ROOT_AUDIT",
    "ROOT_LIST_SIGNING_CERTIFICATES": "ROOT_AUDIT",
    "DESCRIBE_EC2_KEY_PAIRS": "EC2_KEY_PAIRS",
    "LIST_SERVER_CERTIFICATES": "IAM_SERVER_CERTIFICATES", "LIST_CLOUDFRONT_PUBLIC_KEYS": "CLOUDFRONT_PUBLIC_KEYS",
    "LIST_IOT_CERTIFICATES": "IOT_CERTIFICATES", "LIST_ACM_CERTIFICATES": "ACM_CERTIFICATES",
    "GET_API_GATEWAY_KEYS": "API_GATEWAY_KEYS",
    "LIST_APPSYNC_API_KEYS": "APPSYNC_API_KEYS", "LIST_COGNITO_CLIENT_SECRETS": "COGNITO_CLIENT_SECRETS",
    "LIST_APPSYNC_EVENT_API_KEYS": "APPSYNC_EVENT_API_KEYS",
    "LIST_LOCATION_KEYS": "LOCATION_API_KEYS", "LOOKUP_ACCESS_KEY_OWNERS": "IAM_KEY_OWNER_LOOKUP"}
# IAM 사용자 키가 아닌 발급 유형마다 그 목록을 가져온 원본
_TYPE_SOURCES = {"AWS_SSH_PUBLIC_KEY": "IAM_SSH_PUBLIC_KEYS",
                 "AWS_SIGNING_CERTIFICATE": "IAM_SIGNING_CERTIFICATES",
                 "AWS_ROLES_ANYWHERE_TRUST_ANCHOR": "ROLES_ANYWHERE", "AWS_ROLES_ANYWHERE_CERTIFICATE": "ROLES_ANYWHERE",
                 "AWS_EC2_KEY_PAIR": "EC2_KEY_PAIRS",
                 "AWS_IAM_SERVER_CERTIFICATE": "IAM_SERVER_CERTIFICATES", "AWS_CLOUDFRONT_PUBLIC_KEY": "CLOUDFRONT_PUBLIC_KEYS",
                 "AWS_IOT_CERTIFICATE": "IOT_CERTIFICATES", "AWS_ACM_CERTIFICATE": "ACM_CERTIFICATES",
                 "AWS_API_GATEWAY_API_KEY": "API_GATEWAY_KEYS", "AWS_APPSYNC_API_KEY": "APPSYNC_API_KEYS",
                 "AWS_COGNITO_CLIENT_SECRET": "COGNITO_CLIENT_SECRETS", "AWS_LOCATION_API_KEY": "LOCATION_API_KEYS"}

for _choice, _operation in resource_inventory.OPERATIONS.items():
    _OPERATION_SOURCES.setdefault(_operation, _choice.upper())
_TYPE_SOURCES.update({
    "AWS_LIGHTSAIL_DB_PASSWORD": "LIGHTSAIL_PASSWORDS",
    "AWS_IVS_STREAM_KEY": "IVS_STREAM_KEYS",
})


def _stamp(value):
    """저장된 시각(문자열 또는 datetime)을 UTC ISO 문자열로 바꿈 (값이 없으면 빈 문자열)"""
    if not value:
        return ""
    if isinstance(value, str):
        value = datetime.fromisoformat(value)
    return utc(value).isoformat()


def _codes(values):
    """고정 사유 코드 모양(대문자·숫자·밑줄)의 값만"""
    return {value for value in values if isinstance(value, str) and re.fullmatch(r"[A-Z][A-Z0-9_]{0,95}", value)}


def _connections(store, account):
    """계정의 schema 1 IAM·CloudTrail 연결(ID 순)"""
    return sorted((row for row in store.list_connections()
        if row["spec"].get("schema_version", 1) == 1
        and row["spec"].get("provider") in ("aws_iam", "aws_cloudtrail")
        and row["spec"].get("account_id") == account.account_id), key=lambda row: str(row["id"]))


def _reasons(connection, latest, now):
    """연결의 최신 실행이 현재 근거가 될 수 없는 이유(꺼짐·수집 없음·범위 변경·미완료·오래됨·실행 사유)"""
    reasons = set()
    if not connection["enabled"]:
        reasons.add("CONNECTION_DISABLED")
    if not latest:
        return reasons | {"NEVER_COLLECTED"}
    if latest["revision"] != connection["revision"]:
        reasons.add("SCOPE_CHANGED")
    if latest["status"] != "COMPLETE":
        reasons.add("COLLECTION_" + latest["status"])
    if not latest["finished_at"] or utc(latest["started_at"]) + timedelta(
            hours=connection["spec"].get("freshness_hours", AWS_INVENTORY_FRESHNESS_HOURS)) < now:
        reasons.add("STALE_OR_RUNNING")
    return reasons | _codes(latest["reasons"])


def _summary(repo, account, connections, runs, settings, now, refusal):
    """계정 요약: 상태, 최근 성공·시도 시각, 실제로 도는 가장 짧은 예약 주기, 사유"""
    reasons = {refusal} if refusal else set()
    for connection in connections:
        reasons.update(_reasons(connection, runs[str(connection["id"])][0], now))
    latest = [pair[0] for pair in runs.values() if pair[0]]
    successes = [pair[1] for pair in runs.values() if pair[1]]
    schedule = 0
    for row in connections:
        spec = ConnectionSpec.model_validate(row["spec"])
        if row["enabled"] and not scheduled_refusal(repo, spec):
            minutes = spec.schedule_minutes
            if minutes and (not schedule or minutes < schedule):
                schedule = minutes
    statuses = {run["status"] for run in latest}
    if refusal:
        status = "BLOCKED"
    elif not latest:
        status = "NEVER_COLLECTED"
        reasons.add(status)
    elif "RUNNING" in statuses:
        status = "RUNNING"
    elif statuses == {"FAILED"}:
        status = "FAILED"
    elif statuses != {"COMPLETE"} or len(latest) != len(connections):
        status = "PARTIAL"
    else:
        status = "STALE" if reasons else "COMPLETE"
    return {"status": status, "last_success_at": max((_stamp(run["finished_at"]) for run in successes), default=None),
            "last_attempt_at": max((_stamp(run["started_at"]) for run in latest), default=None),
            "schedule_minutes": schedule, "reasons": sorted(reasons)}


def _complete_run(views, connection, latest, now):
    """페이지 색인은 이미 읽은 범위 판정을 쓰고 이전 방식만 완전 실행 이력을 따로 읽는다."""
    if latest and latest.get("cloudtrail_indexed"):
        return latest if latest["status"] == "COMPLETE" else None
    return views.latest(connection, status="COMPLETE", now=now)


def inventory_summary(repo, account, settings=None, now=None):
    """
    계정 목록에 보일 인벤토리 수집 상태(저장된 관측 묶음은 읽지 않는다)

    Args:
        repo: 저장소
        account: AWS 계정 행
        settings: 설정
        now: 기준 시각 (없으면 지금)

    Returns:
        dict: status(BLOCKED·NEVER_COLLECTED·RUNNING·FAILED·PARTIAL·STALE·COMPLETE)·last_success_at·
            last_attempt_at·schedule_minutes·reasons
    """
    now = utc(now or datetime.now(UTC))
    store = CoverageStore(repo)
    connections = _connections(store, account)
    views = CloudTrailViewStore(repo)
    runs = {}
    for row in connections:
        latest = views.latest(row, now=now)
        runs[str(row["id"])] = (latest, _complete_run(views, row, latest, now))
    refusal = aws_access.use_refusal(account, aws_access.SCANNER, aws_access.approval(repo, aws_access.SCANNER))
    return _summary(repo, account, connections, runs, settings, now, refusal)


def key_owner(repo, identifier, *, now=None):
    """
    완전하게 저장된 IAM 인벤토리에서 정확한 키 하나의 소유자를 찾음(AWS I/O 없음)

    없거나 충돌하거나 불완전한 결과는 모름이며 키가 없다는 증거가 아니다. 전체 snapshot 한도가 이 조회도 제한한다.

    Args:
        repo: 저장소
        identifier: 액세스 키 ID (AKIA…)
        now: 기준 시각 (없으면 지금)

    Returns:
        tuple | None: (KeyOwner, 근거{source·connection_id·run_id·observed_at}), 정할 수 없으면 None
    """
    from cremore.engine.aws.investigation.key_usage_engine import KeyOwner

    if not re.fullmatch(r"AKIA[A-Z0-9]{16}", identifier or ""):
        return None
    now = utc(now or datetime.now(UTC))
    store = CoverageStore(repo)
    approved = aws_access.approval(repo, aws_access.SCANNER)
    accounts = {account.account_id for account in repo.list_aws_accounts()
                if not aws_access.use_refusal(account, aws_access.SCANNER, approved)}
    remaining, matches = MAX_OBSERVATIONS, {}
    for connection in store.list_connections():
        raw_spec = connection["spec"]
        if (raw_spec.get("schema_version", 1) != 1 or raw_spec.get("provider") != "aws_iam"
                or not connection["enabled"] or raw_spec.get("account_id") not in accounts):
            continue
        snapshots = store.snapshots(connection["id"], limit=1, max_items=remaining)
        latest = snapshots[0] if snapshots else None
        if _reasons(connection, latest, now) or latest["truncated"]:
            return None
        remaining -= len(latest["items"])
        spec = ConnectionSpec.model_validate(raw_spec)
        for raw in latest["items"]:
            try:
                item = Observation.model_validate(raw)
            except ValidationError:
                logger.debug("key_owner: operation could not complete", exc_info=True, extra=STACK_ONLY)
                return None
            if item.identifier != identifier or item.evidence != "ISSUED" or item.credential_type != "AWS_ACCESS_KEY":
                continue
            if item.version_state != "CURRENT" or not in_scope(spec, item):
                return None
            arn = item.principal_arn or item.reference
            owner = KeyOwner(item.account_id, arn, arn.rsplit("/", 1)[-1] if ":user/" in arn else "")
            evidence = {"source": "IAM_INVENTORY", "connection_id": str(connection["id"]),
                        "run_id": str(latest["id"]), "observed_at": _stamp(latest["finished_at"])}
            matches[owner] = evidence
            if len(matches) > 1:
                return None
    return next(iter(matches.items())) if matches else None


def iam_users(repo, account_id, *, now=None):
    """
    완전하게 저장된 IAM 인벤토리가 그 계정에서 보이는 IAM 사용자 이름(자격증명 보고서의 사용자 행과 키의 주인, AWS I/O 없음)

    그 계정을 나열하는 켜진 연결이 없거나, 하나라도 오래됐거나 불완전하거나 잘렸으면 모름(None)이다.

    Args:
        repo: 저장소
        account_id: AWS 계정 번호
        now: 기준 시각 (없으면 지금)

    Returns:
        set[str] | None: 사용자 이름, 모르면 None
    """
    now = utc(now or datetime.now(UTC))
    store = CoverageStore(repo)
    approved = aws_access.approval(repo, aws_access.SCANNER)
    if not any(account.account_id == account_id and not aws_access.use_refusal(account, aws_access.SCANNER, approved)
               for account in repo.list_aws_accounts()):
        return None
    remaining, names, seen = MAX_OBSERVATIONS, set(), False
    for connection in store.list_connections():
        spec = connection["spec"]
        if (spec.get("schema_version", 1) != 1 or spec.get("provider") != "aws_iam" or not connection["enabled"]
                or spec.get("account_id") != account_id):
            continue
        snapshots = store.snapshots(connection["id"], limit=1, max_items=remaining)
        latest = snapshots[0] if snapshots else None
        if _reasons(connection, latest, now) or latest["truncated"]:
            return None
        remaining, seen = remaining - len(latest["items"]), True
        names |= {raw["principal_arn"].rsplit("/", 1)[-1] for raw in latest["items"]
                  if raw.get("evidence") in ("USER_STATUS", "ISSUED") and ":user/" in (raw.get("principal_arn") or "")}
    return names if seen else None


# 식별자가 노출된 장기 키 ID인 자격증명 유형(SES SMTP 사용자 이름도 그렇다)
_EXPOSED_KEY_TYPES = {"AWS_ACCESS_KEY", "AWS_ACCESS_KEY_ID", "AWS_SES_SMTP_CREDENTIAL"}


def exposed_unlisted_key_ids(repo):
    """
    아직 어딘가 노출된 열린 finding의 AKIA ID 중 저장된 IAM 인벤토리가 발급으로 나열하지 않은 것

    이 ID만 켰을 때 도는 소유자 조회(iam_inventory_sync._owner_lookup)에 넘긴다. 그 조회는 키 ID만 보내고 비밀은
    보내지 않는다. 현재 것이든 아니든 모든 계정의 저장된 인벤토리를 센다: 나열된 키는 다시 묻지 않는다.

    Args:
        repo: 저장소

    Returns:
        list[str]: 정렬한 AKIA ID 목록
    """
    exposed = set()
    findings = [finding.id for finding in repo.list_findings() if finding.workflow_status != "FALSE_POSITIVE"]
    for _finding, credential, exposures in repo.findings_with_exposures(findings):
        if (credential is not None and credential.provider == "aws" and credential.credential_type in _EXPOSED_KEY_TYPES
                and re.fullmatch(r"AKIA[A-Z0-9]{16}", credential.identifier or "")
                and any(exposure.status not in ("REMOVED", "FALSE_POSITIVE") for exposure in exposures)):
            exposed.add(credential.identifier)
    if not exposed:
        return []
    store, listed, remaining = CoverageStore(repo), set(), MAX_OBSERVATIONS
    for connection in store.list_connections():
        spec = connection["spec"]
        if spec.get("schema_version", 1) != 1 or spec.get("provider") != "aws_iam":
            continue
        for snapshot in store.snapshots(connection["id"], max_items=remaining):
            remaining -= len(snapshot["items"])
            listed.update(item.get("identifier") for item in snapshot["items"]
                          if item.get("evidence") == "ISSUED" and item.get("credential_type") == "AWS_ACCESS_KEY")
    return sorted(exposed - listed)



@dataclass(frozen=True)
class _Evidence:
    """저장된 관측 하나와 그것이 현재 근거인지·관측 시각·정렬 순위"""

    item: Observation
    current: bool
    observed_at: str
    rank: tuple


def _one(values):
    """비지 않은 값이 하나면 (그 값, False), 여럿이면 ('', True)"""
    values = {value for value in values if value}
    return (next(iter(values)) if len(values) == 1 else ""), len(values) > 1


def _source(item):
    """관측 하나가 어느 수집 원본에서 왔는지 (발급 유형과 근거 종류로 정함)"""
    if item.evidence == "ISSUED":
        return _TYPE_SOURCES.get(item.credential_type, "IAM_ACCESS_KEYS")
    return "CLOUDTRAIL_STS_ISSUANCE" if item.evidence == "SESSION_ISSUED" else "CLOUDTRAIL_SESSION_USE"


def _principal(evidence):
    """자격증명 보고서의 사용자·root 상태 행"""
    item = evidence.item
    result = {"principal_arn": item.principal_arn or item.reference,
              "principal_name": "root" if item.evidence == "ROOT_STATUS" else item.reference.rsplit("/", 1)[-1],
              "created_at": (item.iam_report.user_created_at if item.iam_report else
                             item.created_at if item.evidence == "USER_STATUS" else ""),
              "evidence_source": "IAM_CREDENTIAL_REPORT", "current_evidence": evidence.current,
              **{field: getattr(item, field) for field in _FLAGS}}
    if item.iam_report:
        result["iam_report"] = item.iam_report.model_dump(include=_REPORT_FIELDS)
    return result


def _record(evidence, account_id, now, limitations):
    """
    자격증명 하나의 근거를 합친 인벤토리 행

    IAM 발급 근거가 있으면 그 최신 근거를 기준으로 하고, 임시 STS 자격증명은 CloudTrail 세션 근거로 발급·만료·사용
    시각을 채운다. 값이 서로 다르면 그 필드를 STALE_OR_CONFLICTING으로 두고 current_evidence를 내린다.
    """
    evidence.sort(key=lambda row: row.rank)
    identity = evidence[0].item
    temporary = identity.identifier.startswith("ASIA")
    issued = [row for row in evidence if row.item.evidence == "ISSUED"]
    sessions = [row for row in evidence if row.item.session]
    issuance = [row for row in sessions if row.item.evidence == "SESSION_ISSUED" and row.item.session.outcome == "SUCCEEDED"]
    successful = [row for row in sessions if row.item.evidence == "USAGE" and row.item.session.outcome == "SUCCEEDED"]
    latest_iam = issued[-1] if issued else None
    record = {"match_id": identity.identifier, "identifier_hint": identity.identifier[:4] + "…" + identity.identifier[-4:],
              "credential_type": identity.credential_type, "account_id": account_id,
              "credential_class": "TEMPORARY_STS" if temporary else
                  "RESOURCE" if identity.credential_type in AWS_RESOURCE_TYPES else "LONG_LIVED",
              "provider_status": "OBSERVED_ISSUANCE" if issuance else "OBSERVED_SESSION" if temporary else "UNKNOWN",
              "evidence_source": _source(latest_iam.item if latest_iam else issuance[-1].item if issuance else evidence[-1].item),
              "current_evidence": latest_iam.current if latest_iam else any(row.current for row in evidence),
              "field_status": {"current_validity": "NOT_VERIFIABLE", "potential_access": "NOT_COLLECTED"}}
    fields = record["field_status"]
    conflict = False
    if latest_iam:
        record.update(principal_arn=latest_iam.item.principal_arn or latest_iam.item.reference,
                      issuer_account_id=account_id, service=latest_iam.item.service,
                      observed_provider_status=latest_iam.item.state,
                      provider_status_observed_at=latest_iam.observed_at)
        if latest_iam.current:
            record["provider_status"] = latest_iam.item.state
        candidates = [row for row in issued if row.current or row.rank == latest_iam.rank]
        for field, values in (
            ("principal_arn", (row.item.principal_arn or row.item.reference for row in candidates)),
            ("provider_status", (row.item.state for row in candidates)),
        ):
            _, multiple = _one(values)
            if multiple:
                record[field] = "UNKNOWN" if field == "provider_status" else ""
                fields[field] = "STALE_OR_CONFLICTING"
                record["current_evidence"] = False
                limitations.add("INVENTORY_MATCH_AMBIGUOUS")
        record["created_at"] = next((_stamp(row.item.created_at) for row in reversed(issued) if row.item.created_at), "")
        used = max((row for row in issued if row.item.last_used_at),
                   key=lambda row: _stamp(row.item.last_used_at), default=None)
        if used:
            record.update(last_used_at=_stamp(used.item.last_used_at),
                          last_used_service=used.item.iam_last_used.service if used.item.iam_last_used else used.item.service,
                          last_used_region=used.item.iam_last_used.region if used.item.iam_last_used else used.item.region)
        lookup = next((row.item.iam_last_used for row in reversed(issued) if row.item.iam_last_used), None)
        if lookup:
            record["iam_last_used"] = lookup.model_dump(include=_LAST_USED_FIELDS)
            fields["last_used_at"] = {"DENIED": "ACCESS_DENIED", "FAILED": "COLLECTION_FAILED",
                                      "NOT_REQUESTED": "NOT_COLLECTED"}.get(lookup.status, lookup.status)
    else:
        record["principal_arn"], conflict = _one(row.item.principal_arn for row in evidence)
        if conflict:
            record["current_evidence"] = False
            fields["principal_arn"] = "STALE_OR_CONFLICTING"
    if temporary:
        for row in sessions:
            session = row.item.session
            owners = {arn.split(":", 5)[4] for arn in (session.issuer_arn, session.session_arn)
                      if len(arn.split(":", 5)) == 6}
            if session.issuer_account_id:
                owners.add(session.issuer_account_id)
            if (len(owners) > 1 or (session.recipient_account_id and session.recipient_account_id != account_id)
                    or (session.session_arn and row.item.principal_arn and session.session_arn != row.item.principal_arn)):
                conflict = True
                fields["issuer_account_id"] = "STALE_OR_CONFLICTING"
    for field, values in (
        ("issuer_account_id", (row.item.session.issuer_account_id for row in sessions)),
        ("recipient_account_id", (row.item.session.recipient_account_id for row in sessions)),
        ("issuer_arn", (row.item.session.caller_arn for row in issuance)),
        ("session_issuer_arn", (row.item.session.issuer_arn for row in sessions)),
        ("source_identity", (row.item.session.source_identity for row in sessions)),
    ):
        value, multiple = _one(values)
        if value and field not in record:
            record[field] = value
        if multiple:
            fields[field] = "STALE_OR_CONFLICTING"
            record["current_evidence"] = False
            conflict = True
    for field, values in (
        ("issued_at", (_stamp(row.item.session.issued_at) for row in issuance)),
        ("created_at", (_stamp(row.item.session.issued_at) for row in sessions)),
        ("expires_at", (_stamp(row.item.session.expires_at) for row in issuance)),
    ):
        if not temporary:
            continue
        value, multiple = _one(values)
        record[field] = value
        if multiple:
            conflict = True
            fields[field] = "STALE_OR_CONFLICTING"
    first_use = [_stamp(row.item.session.first_used_at or row.item.last_used_at) for row in successful]
    last_use = [_stamp(row.item.session.last_used_at or row.item.last_used_at) for row in successful]
    record["first_observed_use_at"] = min((value for value in first_use if value), default="")
    record["last_observed_use_at"] = max((value for value in last_use if value), default="")
    # 거절·알 수 없는 이벤트는 관측으로만 남고 성공한 사용 시각이 되지 않는다
    seen = [_stamp(value) for row in evidence for value in
            ((row.item.session.issued_at,) if row.item.evidence == "SESSION_ISSUED" and row.item.session else
             (row.item.session.first_used_at, row.item.session.last_used_at) if row.item.session else
             (row.item.last_used_at or row.observed_at,)) if value]
    record["first_seen_at"] = min(seen, default="")
    record["last_seen_at"] = max(seen, default="")
    expiry = record.get("expires_at", "")
    if expiry and any(value and value > expiry for value in
                      (record.get("issued_at"), record.get("created_at"), record["last_observed_use_at"])):
        conflict = True
    if temporary and conflict:
        record["expires_at"] = ""
        record["current_evidence"] = False
        fields["expires_at"] = "STALE_OR_CONFLICTING"
        limitations.add("INVENTORY_LIFECYCLE_CONFLICT")
    record["expiry_status"] = ("EXPIRED" if record["expires_at"] <= now.isoformat() else "NOT_EXPIRED") \
        if temporary and record.get("expires_at") else "UNKNOWN"
    for field, values in (
        ("evidence_sources", {_source(row.item) for row in evidence} | {row.item.session.evidence_source for row in sessions}),
        ("observed_regions", {row.item.region for row in evidence if row.item.region}),
        ("evidence_event_ids", {row.item.session.event_id for row in sessions}),
    ):
        record[field] = sorted(values)[:MAX_EVIDENCE_ITEMS]
        if len(values) > MAX_EVIDENCE_ITEMS:
            limitations.add("SESSION_EVIDENCE_CONFLICT_OR_CAPPED")
    record["principal_name"] = record.get("principal_arn", "").rsplit("/", 1)[-1]
    if record["principal_name"].endswith(":root"):
        record["principal_name"] = "root"
    for field in ("principal_arn", "issuer_account_id", "recipient_account_id", "issuer_arn", "session_issuer_arn",
                  "source_identity", "created_at", "issued_at", "expires_at", "last_used_at", "last_used_service",
                  "last_used_region", "first_observed_use_at", "last_observed_use_at"):
        fields.setdefault(field, "AVAILABLE" if record.get(field) else "NOT_RECORDED")
    if not temporary:
        fields.update(issued_at="NOT_APPLICABLE", expires_at="NOT_APPLICABLE")
        # 서비스 API 키·인증서·서비스 토큰은 자체 만료를 가질 수 있지만 액세스 키는 그렇지 않다
        if latest_iam and latest_iam.item.expires_at:
            record["expires_at"] = _stamp(latest_iam.item.expires_at)
            fields["expires_at"] = "AVAILABLE"
            record["expiry_status"] = "EXPIRED" if record["expires_at"] <= now.isoformat() else "NOT_EXPIRED"
        if latest_iam and latest_iam.item.aws_resource:
            record["aws_resource"] = latest_iam.item.aws_resource.model_dump()
    if not record["current_evidence"]:
        fields["provider_status"] = "STALE_OR_CONFLICTING"
        if record["provider_status"] in _PROVIDER_STATES:
            record["provider_status"] = "UNKNOWN"
    return record


def _refresh(repo, account, connections, saved):
    """가장 최근 새로 고침 작업의 상태(진행 중인 작업이 있으면 그것), 작업이 없으면 None"""
    jobs = [job for row in connections if (job := connection_job(repo, row["id"], active=True))]
    if not jobs:
        jobs = [job for row in connections if (job := connection_job(repo, row["id"]))]
    job = max(jobs, key=lambda value: (_stamp(value.created_at), str(value.id)), default=None)
    if not job:
        return None
    def result_status(candidate):
        state = "RUNNING" if candidate.status == "CANCELLING" else candidate.status
        if state == "SUCCEEDED":
            match = next((run for runs in saved.values() for run in runs if run["request_id"] == str(candidate.id)), None)
            state = match["status"] if match and match["status"] in ("COMPLETE", "PARTIAL") else "FAILED"
        return state if state in ("QUEUED", "RUNNING", "COMPLETE", "PARTIAL") else "FAILED"

    statuses = {result_status(candidate) for candidate in jobs}
    status = next(value for value in ("RUNNING", "QUEUED", "FAILED", "PARTIAL", "COMPLETE") if value in statuses)
    result = {"id": str(job.id), "aws_account_id": str(account.id), "status": status,
              "requested_at": _stamp(job.created_at), "started_at": _stamp(job.started_at),
              "finished_at": _stamp(job.finished_at), "attempts": int(job.status != "QUEUED")}
    if status == "FAILED":
        result["error_code"] = "SCANNER_ROLE_UNAVAILABLE" if any(candidate.error == "SCANNER_ROLE_UNAVAILABLE" for candidate in jobs) else "AWS_INVENTORY_REFRESH_FAILED"
    return result


def inventory_response(repo, account, *, settings=None, now=None, offset=0, limit=5000, snapshot_revision=""):
    """
    예산 안의 저장된 사실을 계정 인벤토리 응답으로 투영

    쪽 나눔이 돌려주지 않은 행을 조용히 없애지 않는다(total·next_offset으로 알린다).

    Args:
        repo: 저장소
        account: AWS 계정 행
        settings: 설정
        now: 기준 시각 (없으면 지금)
        offset: 자격증명·IAM 사용자 행의 시작 위치
        limit: 쪽 크기 (1~5000)
        snapshot_revision: 앞 쪽 응답의 snapshot_revision (다르면 INVENTORY_SNAPSHOT_CHANGED)

    Returns:
        dict: inventory(수집을 마친 실행이 없으면 None)·refresh(최근 새로 고침 작업 상태)·regions

    Raises:
        CoverageError: 쪽 값이 잘못됐거나(INVALID_INVENTORY_PAGE) 그사이 근거가 바뀌었을 때
    """
    if type(offset) is not int or offset < 0 or type(limit) is not int or not 1 <= limit <= 5000:
        raise CoverageError("INVALID_INVENTORY_PAGE")
    now = utc(now or datetime.now(UTC))
    store = CoverageStore(repo)
    connections = _connections(store, account)
    views = CloudTrailViewStore(repo)
    approved = aws_access.approval(repo, aws_access.SCANNER)
    refusal = aws_access.use_refusal(account, aws_access.SCANNER, approved)
    saved, runs, revisions = {}, {}, []
    credentials, principals, roots, contexts, owners = {}, {}, {}, {}, {}
    coverage, windows = [], []
    limitations = {"INVENTORY_IS_METADATA_NOT_EXPOSURE", "ROOT_KEYS_NOT_ENUMERATED"}
    remaining, truncated, legacy_truncated, invalid = MAX_OBSERVATIONS, False, False, False
    partial_usage_keys = set()
    regions = sorted({region for row in connections for region in row["spec"].get("regions", [])})
    # 1. 연결별 실행을 관측 한도 안에서 읽기
    # 누적 사용 기록이 IAM 발급·상태 근거의 조회 예산을 먼저 소진하지 않게 한다.
    for connection in sorted(connections, key=lambda row: row["spec"].get("provider") == "aws_cloudtrail"):
        cid = str(connection["id"])
        snapshots = views.snapshots(connection, max_items=remaining, now=now)
        saved[cid] = snapshots
        remaining -= sum(len(run["items"]) for run in snapshots)
        truncated |= any(run["truncated"] for run in snapshots)
        legacy_truncated |= any(run["truncated"] and not run.get("cloudtrail_indexed") for run in snapshots)
        latest = snapshots[0] if snapshots else None
        runs[cid] = (latest, _complete_run(views, connection, latest, now))
        reasons = _reasons(connection, latest, now)
        limitations.update(reasons)
        spec = ConnectionSpec.model_validate(connection["spec"])
        if spec.provider == "aws_cloudtrail":
            limitations.add("STS_OBSERVED_SESSIONS_ONLY")
            if latest:
                end = utc(latest["started_at"])
                windows.append((latest.get("window_start", end - timedelta(days=spec.window_days)),
                                latest.get("window_end", end)))
        # 색인 경로는 누적 이벤트에 보고 관측을 섞지 않고 리전별 진행 상태를 따로 투영한다.
        operation_rows = list(latest.get("operation_reports", [])) if latest and latest.get("cloudtrail_indexed") else []
        # 2. 관측 나누기
        for run in snapshots:
            # 과거 이력 보충이 끝나기 전에도 승인된 최신 페이지의 관측은 현재 근거다.
            current = bool(not refusal and latest and run["id"] == latest["id"]
                           and (run["current_evidence"] if run.get("cloudtrail_indexed") else not reasons))
            observed_at = _stamp(run["finished_at"] or run["started_at"])
            for raw in run["items"]:
                try:
                    item = Observation.model_validate(raw)
                except ValidationError:
                    logger.debug("inventory_response: operation could not complete", exc_info=True, extra=STACK_ONLY)
                    limitations.add("INVENTORY_INVALID_SAVED_OBSERVATION")
                    invalid = True
                    continue
                # 저장된 연결이 수정됐을 수 있다: 이전 사실은 고른 계정 안의 것만 남기고, 범위 밖 사실은 과거
                # 근거로 표시한다
                if item.account_id != account.account_id:
                    continue
                valid = current and item.version_state == "CURRENT" and in_scope(spec, item)
                evidence = _Evidence(item, valid, observed_at,
                    (observed_at, run["sequence"], cid, str(run["id"])))
                if item.evidence in ("ISSUED", "SESSION_ISSUED", "USAGE"):
                    credentials.setdefault((item.credential_type, item.identifier), []).append(evidence)
                    if run.get("cloudtrail_indexed") and run["truncated"]:
                        partial_usage_keys.add((item.credential_type, item.identifier))
                elif item.evidence in ("USER_STATUS", "ROOT_STATUS"):
                    target = roots if item.evidence == "ROOT_STATUS" else principals
                    key = item.principal_arn or item.reference
                    previous = target.get(key)
                    if previous is None or evidence.rank > previous.rank:
                        target[key] = evidence
                elif item.evidence in ("RESOURCE", "VALUE", "KEY_OWNER"):
                    # 저장 값과 리소스·소유자 맥락은 발급 자격증명이 아니다
                    target = owners if item.evidence == "KEY_OWNER" else contexts
                    key = (item.credential_type, item.identifier)
                    if key not in target or evidence.rank > target[key].rank:
                        target[key] = evidence
                elif (item.operation and latest and run["id"] == latest["id"]
                      and item.operation.name not in {"LIST_SERVICE_CREDENTIALS", "IAM_IDENTITY_POLICIES"}):
                    operation_rows.append({"source": _OPERATION_SOURCES.get(item.operation.name, item.operation.name),
                        "operation": item.operation.name, "region": item.region,
                        "status": item.operation.status, "records_observed": item.operation.records,
                        "requests": item.operation.requests, "error_code": item.operation.reason,
                        **({"lookup_results": [result.model_dump() for result in item.operation.lookup_results]}
                           if item.operation.lookup_results else {}),
                        "connection_id": cid})
        coverage.extend(operation_rows or [{"source": "IAM_INVENTORY" if spec.provider == "aws_iam" else
            "TRAIL_S3" if spec.cloudtrail_source == "s3" else "EVENT_HISTORY",
            "status": latest["status"] if latest else "NOT_COLLECTED", "records_observed": latest["item_count"] if latest else 0,
            "error_code": next(iter(sorted(_codes(latest["reasons"])))) if latest and _codes(latest["reasons"]) else None,
            "connection_id": cid}])
        revisions.append({"id": cid, "revision": connection["revision"], "enabled": connection["enabled"],
                          "spec": connection["spec"], "reasons": sorted(reasons), "runs": [
            {"id": str(run["id"]), "revision": run["revision"], "status": run["status"],
             "item_count": run["item_count"], "loaded": len(run["items"]), "reasons": sorted(_codes(run["reasons"])),
             **({"epoch": run["epoch"], "state_version": run["state_version"]} if run.get("cloudtrail_indexed") else {})}
            for run in snapshots]})
    # 3. 자격증명·사용자·root·맥락·소유자 행
    records = [_record(credentials[key], account.account_id, now, limitations) for key in sorted(credentials)]
    users = [_principal(principals[key]) for key in sorted(principals)]
    root_rows = [_principal(roots[key]) for key in sorted(roots)]
    context_rows = [{"credential_type": row.item.credential_type, "identifier": row.item.identifier,
                     "reference": row.item.reference, "region": row.item.region, "state": row.item.state,
                     "created_at": _stamp(row.item.created_at), "current_evidence": row.current,
                     "aws_resource": row.item.aws_resource.model_dump() if row.item.aws_resource else None}
                    for row in (contexts[key] for key in sorted(contexts))]
    owner_rows = [{"match_id": row.item.identifier, "principal_arn": row.item.principal_arn,
                   "account_id": row.item.account_id, "basis": "IAM_ACCESS_KEY_LAST_USED",
                   "user_returned": bool(row.item.principal_arn), "last_used_at": _stamp(row.item.last_used_at),
                   "current_evidence": row.current, "observed_at": row.observed_at}
                  for row in (owners[key] for key in sorted(owners))]
    if refusal:
        limitations.add(refusal)
    if truncated:
        limitations.add("INVENTORY_OBSERVATION_LIMIT_REACHED")
    # 색인에서 최근 순으로 읽은 양성 사실은 과거 페이지가 생략돼도 유효하다. 다만 최초 시각은
    # 전체 기간의 최초값이라고 보장하지 않으며, 기존 실행 묶음의 잘림·잘못된 관측은 종전처럼 낮춘다.
    for row in records:
        if (row["credential_type"], row["match_id"]) in partial_usage_keys:
            for field in ("first_observed_use_at", "first_seen_at"):
                if row.get(field):
                    row["field_status"][field] = "PARTIAL"
    if legacy_truncated or invalid:
        for row in records + users + root_rows:
            row["current_evidence"] = False
            if row.get("provider_status") in _PROVIDER_STATES:
                row["provider_status"] = "UNKNOWN"
    # 4. 요약·snapshot revision·새로 고침 상태
    summary = _summary(repo, account, connections, runs, settings, now, refusal)
    revision = digest({"account": {field: getattr(account, field) for field in
        ("account_id", "enabled", "access_revision", "validation_key", "validation_status", "source",
         "org_state", "org_present", "in_deployment_scope")}, "approval_revision": approved.get("revision") if approved else None,
        "refusal": refusal, "connections": revisions, "truncated": truncated, "invalid": invalid,
        "expiry": [(row["match_id"], row["expiry_status"]) for row in records if row["credential_class"] == "TEMPORARY_STS"]})
    if snapshot_revision and snapshot_revision != revision:
        raise CoverageError("INVENTORY_SNAPSHOT_CHANGED")
    inventory = None
    completed = [run for snapshots in saved.values() for run in snapshots if run["finished_at"]]
    if completed:
        observed = [run for run in completed if run["status"] in ("COMPLETE", "PARTIAL")]
        status = summary["status"]
        if status in ("STALE", "BLOCKED") or truncated or invalid:
            status = "PARTIAL"
        inventory = {"account_id": account.account_id, "collection_status": status,
            "collected_at": max(_stamp(run["finished_at"]) for run in observed or completed),
            "report_generated_at": max((row.get("iam_report", {}).get("generated_at", "") for row in users + root_rows), default=""),
            "window_start": min((_stamp(start) for start, _ in windows), default=""),
            "window_end": max((_stamp(end) for _, end in windows), default=""), "regions": regions,
            "records": records[offset:offset + limit], "iam_users": users[offset:offset + limit], "root_status": root_rows,
            # 관측 한도 안이라 쪽으로 나누지 않고 통째로 돌려줘도 될 만큼 작다
            "context_resources": context_rows, "key_owner_lookups": owner_rows,
            "total": len(records), "iam_user_total": len(users), "offset": offset, "limit": limit,
            "next_offset": offset + limit if offset + limit < max(len(records), len(users)) else None,
            "snapshot_revision": revision, "coverage": coverage, "limitations": sorted(limitations)}
    return {"inventory": inventory, "refresh": _refresh(repo, account, connections, saved), "regions": regions}
