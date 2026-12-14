"""
모든 연결을 한 화면에서 보는 상태: 인증, 갱신 방식, 만료, 최신성

1. 콘텐츠 연결: 연결 인증 상태, 최근 성공·실패 작업, 일정 주기로 정한 최신성
2. 수집 연결(schema 1·2)과 AWS 계정: 최근 실행, 계정 검증, 계정에 딸린 AWS 인벤토리 수집
3. 작업자의 AWS 신원 보고(Roles Anywhere 갱신 상태)를 AWS 항목에 반영
4. 요약·경보·변경 피드 경보

읽기만 한다. 이미 있는 저장소(콘텐츠 연결과 그 작업·변경 피드 커서, schema 1/2 수집 연결과 그 실행, AWS 계정, 작업자의
AWS 신원 보고)를 읽고 아무것도 바꾸지 않는다. 밖으로 나가는 것은 코드·시각과 대시보드가 이미 보이는 이름뿐이고, SaaS·클라우드
글이나 비밀은 절대 나가지 않는다.
"""

from __future__ import annotations

import logging

from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

import datetime as _dt
import math

from cremore.config import (
    OPERATIONS_EXPIRY_URGENT_WINDOW,
    OPERATIONS_EXPIRY_WARNING_WINDOW,
    OPERATIONS_STALE_INTERVAL_FACTOR,
)
from cremore.config import OPERATIONS_FEED_ALERT_AFTER as FEED_ALERT_AFTER
from cremore.config import OPERATIONS_STALE_FLOOR_HOURS as STALE_FLOOR_HOURS
from cremore.config import OPERATIONS_WORKER_REPORT_TTL as WORKER_REPORT_TTL

AUTH_STATES = ("READY", "EXPIRING", "REAUTH_REQUIRED", "PERMISSION_LIMITED",
               "SECRET_UNAVAILABLE", "DISABLED", "UNKNOWN")
# EXTERNAL: 고객 측 수집기가 자격증명을 가지므로 CreMore는 올림이 계속 오는지만 본다.
# UNKNOWN: 아무것도 신원을 알리지 않았다.
RENEWALS = ("AUTO", "MANUAL", "HUMAN_SESSION", "EXTERNAL", "UNKNOWN")
FRESHNESS = ("FRESH", "STALE", "NEVER_COLLECTED", "NOT_SCHEDULED")
EXPIRY_STAGES = ("NONE", "D14", "D3", "EXPIRED")
KINDS = ("CONTENT", "METADATA", "AWS_ACCOUNT", "AWS_INVENTORY")
LAST_STATUSES = ("FAILED", "NOT_COLLECTED", "PARTIAL", "COMPLETE")
EXPIRY_PREFIX = "connection-expiry:"
AWS_INVENTORY = ("aws_iam", "aws_cloudtrail")
_AUTO_AUTH_TYPES = ("github_app",)
_REAUTH_CODES = frozenset({
    "NO_CREDENTIALS", "NO_CREDENTIAL", "AUTH_EXPIRED", "CREDENTIAL_REJECTED", "AWS_SCANNER_IDENTITY_CHANGED",
    "GITLAB_OAUTH_REFRESH_FAILED",  # GitLab OAuth 갱신 토큰 거절 — 다시 연결해야 한다
})
_PRIORITY = ("SECRET_UNAVAILABLE", "REAUTH_REQUIRED", "PERMISSION_LIMITED")
# present_connection의 예전 콘텐츠 상태를 공통 어휘로
_CONTENT_STATES = {"READY": "READY", "DISABLED": "DISABLED", "REAUTH_REQUIRED": "REAUTH_REQUIRED",
                   "SECRET_UNAVAILABLE": "SECRET_UNAVAILABLE", "AUTH_EXPIRED": "REAUTH_REQUIRED",
                   "AUTH_LIFETIME_TOO_SHORT": "READY", "AUTH_FRESHNESS_UNKNOWN": "UNKNOWN"}


def classify(code: str | None) -> str | None:
    """
    실패 코드가 뜻하는 인증 상태

    Args:
        code: 실패 코드 (예: 'CREDENTIAL_REJECTED')

    Returns:
        str | None: REAUTH_REQUIRED·SECRET_UNAVAILABLE·PERMISSION_LIMITED, 인증과 관계없으면 None

    Examples:
        CREDENTIAL_REJECTED -> 'REAUTH_REQUIRED'
        S3_ACCESS_DENIED -> 'PERMISSION_LIMITED'
        SCAN_FAILED -> None
    """
    if not code:
        return None
    if code.startswith("AWS_ROLES_ANYWHERE_"):
        return "REAUTH_REQUIRED"
    if code in ("SECRET_UNAVAILABLE", "METADATA_SECRET_UNAVAILABLE") or code.startswith("SECRET_STORE_"):
        return "SECRET_UNAVAILABLE"
    if code in _REAUTH_CODES or "REAUTH" in code or code.endswith(
            ("_REJECTED", "AUTHENTICATION_FAILED", "UNAUTHORIZED", "LOGIN_REQUIRED")):
        return "REAUTH_REQUIRED"
    if "PERMISSION" in code or "DENIED" in code or "FORBIDDEN" in code or code.endswith("NOT_AUTHORIZED"):
        return "PERMISSION_LIMITED"
    return None


def _worst(codes) -> tuple[str | None, str | None]:
    """
    코드들 중 가장 심한 인증 상태와 그것을 뜻하는 코드

    Args:
        codes: 실패 코드 목록

    Returns:
        tuple: (상태, 코드), 인증에 관한 코드가 없으면 (None, None)
    """
    implied = {code: classify(code) for code in codes or ()}
    for state in _PRIORITY:
        for code in sorted(implied):
            if implied[code] == state:
                return state, code
    return None, None


def utc(value):
    """
    datetime이나 ISO 글자를 UTC datetime으로

    Args:
        value: datetime 또는 ISO 문자열

    Returns:
        datetime | None: UTC datetime (시간대가 없으면 UTC로 본다), 읽을 수 없으면 None
    """
    if isinstance(value, str):
        try:
            value = _dt.datetime.fromisoformat(value)
        except ValueError:
            logger.debug("utc: handled with a fallback", exc_info=True, extra=STACK_ONLY)
            return None
    if not isinstance(value, _dt.datetime):
        return None
    return value.replace(tzinfo=_dt.UTC) if value.tzinfo is None else value.astimezone(_dt.UTC)


def _iso(value):
    """UTC ISO 문자열, 읽을 수 없으면 None"""
    value = utc(value)
    return value.isoformat() if value else None


def expiry_stage(expires_at, renewal: str, now) -> str:
    """
    스스로 갱신하지 않는 자격증명이 만료에 얼마나 가까운지

    Args:
        expires_at: 만료 시각 (없으면 NONE)
        renewal: 갱신 방식 (AUTO면 NONE)
        now: 지금 시각

    Returns:
        str: NONE·D14(14일 안)·D3(3일 안)·EXPIRED
    """
    if expires_at is None or renewal == "AUTO":
        return "NONE"
    left = expires_at - now
    if left <= _dt.timedelta(0):
        return "EXPIRED"
    if left <= OPERATIONS_EXPIRY_URGENT_WINDOW:
        return "D3"
    return "D14" if left <= OPERATIONS_EXPIRY_WARNING_WINDOW else "NONE"


def aws_identity_hold(repo, now=None) -> str | None:
    """
    AWS 작업이 기다려야 하는 이유: 만료된 로그인, 아무도 승인하지 않은 신원 변경, Roles Anywhere 갱신 실패

    승인이 없거나 작업자 보고가 WORKER_REPORT_TTL보다 오래됐으면 이유를 정하지 않는다.

    Args:
        repo: Repository
        now: 지금 시각 (없으면 지금)

    Returns:
        str | None: 이유 코드 (예: 'AWS_LOGIN_REQUIRED'), 기다릴 이유가 없으면 None
    """
    approved, report = _aws_reports(repo)
    return _identity_hold(approved, report, now)


def _aws_reports(repo):
    from cremore.engine.aws.scanner_identity_engine import (
        APPROVED_IDENTITY_KEY,
        WORKER_IDENTITY_KEY,
    )

    reports = repo.get_settings((APPROVED_IDENTITY_KEY, WORKER_IDENTITY_KEY))
    return reports.get(APPROVED_IDENTITY_KEY), reports.get(WORKER_IDENTITY_KEY) or {}


def _identity_hold(approved, record, now):
    if not approved or not record or record["updated_at"] is None:
        return None
    if (utc(now) or _dt.datetime.now(_dt.UTC)) - utc(record["updated_at"]) > WORKER_REPORT_TTL:
        return None
    worker = record["value"] or {}
    renewal = worker.get("renewal_health") or {}
    if renewal.get("state") == "ERROR":
        return renewal.get("error_code") or "AWS_ROLES_ANYWHERE_RENEWAL_FAILED"
    if worker.get("state") in ("LOGIN_REQUIRED", "NO_CREDENTIALS"):
        return "AWS_LOGIN_REQUIRED"
    if worker.get("state") == "READY" and worker.get("match_key") != approved["value"].get("match_key"):
        return "AWS_SCANNER_IDENTITY_CHANGED"
    return None


def _aws_renewal(report) -> str:
    """
    작업자 자신의 AWS 신원이 어떻게 갱신되는지 (마지막 보고로)

    Args:
        report: 이번 요청에서 읽은 작업자 신원 보고

    Returns:
        str: AUTO(IAM 역할)·MANUAL(IAM 사용자·루트)·HUMAN_SESSION(Identity Center·로그인 필요)·UNKNOWN
    """
    worker = report.get("value") or {}
    if worker.get("state") == "LOGIN_REQUIRED" or worker.get("kind") == "IDENTITY_CENTER":
        return "HUMAN_SESSION"
    return {"IAM_ROLE": "AUTO", "IAM_USER": "MANUAL", "ROOT": "MANUAL"}.get(worker.get("kind"), "UNKNOWN")


def _freshness(success_at, stale_after_hours: int, now) -> str:
    """최근 성공이 stale_after_hours 안인지 (FRESH·STALE·NEVER_COLLECTED)"""
    if success_at is None:
        return "NEVER_COLLECTED"
    return "STALE" if now - utc(success_at) > _dt.timedelta(hours=stale_after_hours) else "FRESH"


def _scoped_profiles(repo) -> dict:
    """(범위 종류, 대상 ID) → 대상을 고른(또는 새 리소스도 읽는) 검사 범위들 — 쪽으로 한 번에 읽는다(연결마다 묻지 않는다)"""
    from cremore.engine.scanning.scope_engine import effective_roots

    out: dict = {}
    cursor = None
    while True:
        rows, cursor = repo.list_scope_profiles_page(cursor, 1000)
        for profile in rows:
            if effective_roots(profile) or profile.include_new_resources:
                out.setdefault((profile.kind, profile.connection_id), []).append(profile)
        if cursor is None:
            return out


def scope_review(profiles: dict, kind: str, target, enabled: bool) -> bool:
    """
    대상의 승인한 검사 범위가 지금 인증과 어긋나 다시 승인해야 하는지(NEEDS_SCOPE_REVIEW — 그동안 정기 검사·변경 검사가 돌지 않는다)

    Args:
        profiles: _scoped_profiles 결과
        kind: "source"(콘텐츠 연결) 또는 "aws"(AWS 계정)
        target: 소스 연결 또는 AWS 계정
        enabled: 대상이 켜져 있는지(꺼진 대상은 묻지 않는다)

    Returns:
        bool: 다시 승인해야 하면 True
    """
    from cremore.engine.scanning.scope_engine import auth_revision

    mine = profiles.get((kind, target.id)) or ()
    if not enabled or not mine:
        return False
    auth = auth_revision(kind, target)
    return any(profile.auth_revision != auth for profile in mine)


def _item(key, kind, ident, provider, name, *, state, reason, renewal, now, expires_at=None, declared=None,
          success_at=None, failure_at=None, failure_code=None, last_status="NOT_COLLECTED",
          freshness="NOT_SCHEDULED", stale_after_hours=None, deferred_until=None, scope_review=False) -> dict:
    """연결 상태 항목 하나 (만료가 가까우면 READY·UNKNOWN을 EXPIRING·REAUTH_REQUIRED로 올린다). scope_review는 승인한 검사
    범위를 다시 승인해야 하는지(인증이 바뀌어 정기 검사·변경 검사가 멈춤 — 콘텐츠 항목만)"""
    source = "PROVIDER" if expires_at else None
    if expires_at is None and declared:
        expires_at, source = utc(declared), "OPERATOR"
    stage = expiry_stage(expires_at, renewal, now)
    # 아직 쓰지 않은 자격증명(UNKNOWN)도 똑같이 만료된다: 동작하는 것처럼 경고한다
    if state in ("READY", "UNKNOWN") and stage == "EXPIRED":
        state, reason = "REAUTH_REQUIRED", "AUTH_EXPIRED"
    elif state in ("READY", "UNKNOWN") and stage in ("D14", "D3"):
        state, reason = "EXPIRING", "AUTH_EXPIRING"
    return {"key": key, "kind": kind, "id": str(ident), "provider": provider, "name": name,
            "auth_state": state, "auth_reason": reason, "auth_renewal": renewal,
            "expires_at": _iso(expires_at), "expires_source": source, "expiry_stage": stage,
            "last_success_at": _iso(success_at), "last_failure_at": _iso(failure_at),
            "last_failure_code": failure_code, "last_status": last_status,
            "freshness": freshness, "stale_after_hours": stale_after_hours, "deferred_until": _iso(deferred_until),
            "scope_review": bool(scope_review)}


def _content_items(repo, settings, now, declared, aws, hold, aws_accounts):
    """콘텐츠 연결마다 상태 항목"""
    from cremore.engine.scanning import trigger_plan_engine as triggers
    from cremore.engine.scanning import trigger_setting_store as trigger_settings
    from cremore.engine.scanning.scope_engine import job_error_code, job_is_partial
    from cremore.engine.source.source_contract_model import CONTENT_SCAN_KINDS
    from cremore.service.source_view_service import present_connection

    kinds = tuple(kind for kind in CONTENT_SCAN_KINDS if kind != "inline")
    successes = repo.latest_connection_jobs(kinds, "SUCCEEDED")
    failures = repo.latest_connection_jobs(kinds, "FAILED")
    intervals = {}
    # 일정 폴러가 실제로 돌릴 프로필만 주기를 정한다. 자기 전체 스캔 주기가 없는 프로필은 설치 기본값을 따른다
    default = trigger_settings.FULL_SCAN_DEFAULT
    for profile in repo.list_scheduled_profiles(default):
        cadences = [v for v in (profile.schedule_minutes, triggers.full_scan_cadence(profile, default)) if v]
        if profile.state == "READY" and profile.approved_at and profile.approved_by and cadences:
            minutes = min(cadences)
            known = intervals.get(profile.connection_id, minutes)
            intervals[profile.connection_id] = min(known, minutes)
    def scans(target, state, reason, checked_at):
        """대상(콘텐츠 연결이나 AWS 계정)의 마지막 성공·실패 검사가 말하는 상태와 최신성"""
        success, failure = successes.get(target), failures.get(target)
        if failure and success and utc(failure.finished_at) <= utc(success.finished_at):
            failure = None
        failure_code = (job_error_code(failure) or "SCAN_FAILED") if failure else None
        implied = classify(failure_code)
        if state != "DISABLED" and implied and (checked_at is None or utc(failure.finished_at) > checked_at):
            state, reason = implied, failure_code
        elif state == "UNKNOWN" and success and not failure:
            state = "READY"  # 소스를 읽은 스캔이 자격증명이 동작했다는 증거다
        interval = intervals.get(target)
        if state == "DISABLED" or not interval:
            freshness, stale_after = "NOT_SCHEDULED", None
        else:
            stale_after = max(STALE_FLOOR_HOURS, math.ceil(OPERATIONS_STALE_INTERVAL_FACTOR * interval / 60))
            freshness = _freshness(success.finished_at if success else None, stale_after, now)
        partial = success and job_is_partial(success)
        if partial and not failure:
            attachment_reasons = (success.coverage or {}).get("failure_reasons") or {}
            failure_code = next((code for code in ("NOTION_ATTACHMENT_ADDRESS_BLOCKED", "NOTION_ATTACHMENT_DNS_FAILED")
                                 if attachment_reasons.get(code)), failure_code)
        return state, reason, {"success_at": success.finished_at if success else None,
                               "failure_at": failure.finished_at if failure else None, "failure_code": failure_code,
                               "last_status": ("FAILED" if failure else "PARTIAL" if partial else
                                               "COMPLETE" if success else "NOT_COLLECTED"),
                               "freshness": freshness, "stale_after_hours": stale_after}

    scoped = _scoped_profiles(repo)
    for c in repo.list_connections():
        view = present_connection(c)
        auth = view["connection_auth"]
        state = _CONTENT_STATES.get(auth["state"], "UNKNOWN")
        reason = auth["reason_code"] if state not in ("READY", "DISABLED") else None
        state, reason, fields = scans(c.id, state, reason, utc(auth["checked_at"]))
        fields["scope_review"] = scope_review(scoped, "source", c, state != "DISABLED")
        if view["credential_source"] == "GITHUB_APP" or auth["refresh_supported"]:
            renewal = "AUTO"
        elif view["source_type"] == "s3":
            renewal = aws  # S3 읽기는 스캐너 자신의 AWS 신원을 쓴다
            if hold and state != "DISABLED":
                state, reason = "REAUTH_REQUIRED", hold
        else:
            renewal = "MANUAL"
        yield _item(f"content:{c.id}", "CONTENT", c.id, view["source_type"], c.name, state=state, reason=reason,
                    renewal=renewal, now=now, expires_at=utc(auth["expires_at"]),
                    declared=declared.get(f"content:{c.id}"), **fields)
    # AWS 계정의 S3 노출 검사(scope)는 계정으로 돈다. 계정 항목(aws_account)은 그 계정의 발급 목록 수집 상태라
    # 검사 결과는 따로 보인다. 계정 접근 확인은 계정 항목이 맡는다
    from cremore.engine.aws import account_access_checker as aws_access
    from cremore.engine.onboarding.connection_store import paused_children

    # 이 목록은 몇 초마다 다시 읽힌다: 계정마다 쿼리하지 않고 멈춘 계정을 한 번에 읽는다
    paused_accounts = paused_children(repo, "aws", "exposure")
    for account in aws_accounts:
        if not (account.id in successes or account.id in failures or account.id in intervals):
            continue
        # 노출 검사 기능만 멈춰도(계정은 발급 목록과 함께 쓰여 켜져 있다) 검사는 돌지 않는다: 오래됨으로 알리지 않는다
        paused = not account.enabled or str(account.id) in paused_accounts
        state, reason, fields = scans(account.id, "DISABLED" if paused else "UNKNOWN", None, None)
        fields["scope_review"] = scope_review(scoped, "aws", account, not paused)
        if hold and state != "DISABLED":
            state, reason = "REAUTH_REQUIRED", hold
        # 검사는 계정의 세션으로 돈다: 갱신 방식과 운영자가 적은 만료는 계정 항목과 같다
        renewal = "HUMAN_SESSION" if account.access == aws_access.SSO_PERMISSION_SET else aws
        yield _item(f"aws_scan:{account.id}", "CONTENT", account.id, "s3", f"Amazon S3 · {account.name}", state=state,
                    reason=reason, renewal=renewal, now=now,
                    declared=declared.get(f"aws_scan:{account.id}") or declared.get(f"aws_account:{account.id}"), **fields)


def _coverage_parts(row, entry, now, deferred_until=None) -> dict:
    """
    수집 연결 하나의 실행이 보여 주는 인증 상태와 최신성. deferred_until = 사용량 제한으로 미룬 그 연결 작업의 다음 시도 시각.

    마지막 성공(success_at)과 최신성(freshness)은 선언한 범위를 끝까지 읽은(COMPLETE) 가장 최근 실행만 센다: 일부만 읽은(PARTIAL) 실행은
    최근 시도(last_status·실행 기록)로만 남고 연결 전체의 최신성을 늘리지 않는다(일부만 읽기를 되풀이하면 오래됨이 된다 — 그 실행이 본
    개체의 관측 시각은 수집 기록에 따로 남는다). 인증 상태는 지금처럼 일부만 읽은 실행도 본다(읽기가 됐다는 뜻이다).
    """
    spec, finished, success, complete = row["spec"], entry.get("finished"), entry.get("success"), entry.get("complete")
    implied, code = _worst(finished["reasons"]) if finished and finished["status"] != "COMPLETE" else (None, None)
    if not row["enabled"]:
        state, reason = "DISABLED", None
    elif implied:
        state, reason = implied, code
    else:
        state, reason = ("READY" if success else "UNKNOWN"), None
    failed = finished if finished and finished["status"] == "FAILED" else None
    failure_code = (code or (sorted(failed["reasons"]) or ["COLLECTION_FAILED"])[0]) if failed else None
    if not row["enabled"]:
        freshness, stale_after = "NOT_SCHEDULED", None
    else:
        stale_after = max(int(spec.get("freshness_hours") or STALE_FLOOR_HOURS),
                          math.ceil(OPERATIONS_STALE_INTERVAL_FACTOR * int(spec.get("schedule_minutes") or 0) / 60))
        # 기존 대조가 최신성을 판단하는 대로 실행의 시작 시각을 쓴다(끝까지 읽은 실행만)
        freshness = _freshness(complete["started_at"] if complete else None, stale_after, now)
    return {"state": state, "reason": reason, "success_at": complete["finished_at"] if complete else None,
            "failure_at": failed["finished_at"] if failed else None, "failure_code": failure_code,
            "last_status": finished["status"] if finished else "NOT_COLLECTED",
            "freshness": freshness, "stale_after": stale_after,
            "deferred_until": deferred_until if row["enabled"] else None}


def _coverage_renewal(spec, settings, aws) -> str:
    """수집 연결의 갱신 방식"""
    if spec.get("schema_version", 1) == 2:
        refreshes = "refresh_token" in (spec.get("secret_refs") or {})
        return "AUTO" if spec.get("auth_type") in _AUTO_AUTH_TYPES or refreshes else "MANUAL"
    if spec["provider"] in AWS_INVENTORY:
        return aws
    return "EXTERNAL"


def _coverage_items(repo, settings, now, declared, aws, hold, aws_accounts):
    """수집 연결과 AWS 계정마다 상태 항목 (계정의 AWS 인벤토리 수집은 그 계정 항목에 합친다)"""
    from cremore.engine.aws import account_access_checker as aws_access
    from cremore.engine.aws.cloudtrail_view_store import CloudTrailViewStore
    from cremore.engine.coverage.collection_schedule_engine import deferred_collections
    from cremore.engine.coverage.coverage_store import CoverageStore

    store = CoverageStore(repo)
    runs = store.latest_runs()
    deferred = deferred_collections(repo, now)
    accounts = {account.account_id: account for account in aws_accounts}
    inventory: dict[str, list] = {}
    for row in store.list_connections():
        spec, entry = row["spec"], runs.get(row["id"], {})
        schema = spec.get("schema_version", 1)
        if schema == 1 and spec["provider"] == "aws_cloudtrail" and spec.get("cloudtrail_source", "event_history") in ("event_history", "s3_history"):
            latest = CloudTrailViewStore(repo).latest(row, now=now)
            # 첫 페이지 전 RUNNING은 완료 이력이 아니다. 실제 실패·부분 수집은 기존 상태 계약으로 읽는다.
            entry = {"finished": latest if latest and latest["status"] in LAST_STATUSES else None,
                     "success": latest if latest and latest["status"] == "COMPLETE" else None,
                     "complete": latest if latest and latest["status"] == "COMPLETE" else None}
        if schema == 1 and spec["provider"] in AWS_INVENTORY and spec.get("account_id") in accounts:
            inventory.setdefault(spec["account_id"], []).append((row, entry))  # 그 계정 항목에 보인다
            continue
        kind = "METADATA" if schema == 2 else "AWS_INVENTORY"
        part = _coverage_parts(row, entry, now, deferred.get(str(row["id"])))
        yield _item(f"coverage:{row['id']}", kind, row["id"], spec["provider"], spec["name"], state=part["state"],
                    reason=part["reason"], renewal=_coverage_renewal(spec, settings, aws), now=now,
                    declared=declared.get(f"coverage:{row['id']}"), success_at=part["success_at"],
                    failure_at=part["failure_at"], failure_code=part["failure_code"],
                    last_status=part["last_status"], freshness=part["freshness"],
                    stale_after_hours=part["stale_after"], deferred_until=part["deferred_until"])
    approval = aws_access.approval(repo, aws_access.SCANNER)
    for account in accounts.values():
        result = aws_access.effective_validation(account, aws_access.SCANNER, approval)
        if not account.enabled:
            state, reason = "DISABLED", None
        elif hold:
            state, reason = "REAUTH_REQUIRED", hold
        elif result["status"] == "VALID":
            state, reason = "READY", None
        elif result["status"] == "INVALID":
            state = classify(result["detail"]) or "PERMISSION_LIMITED"
            reason = result["detail"] or "ACCOUNT_NOT_VALIDATED"
        else:
            state, reason = "UNKNOWN", result["detail"] or result["status"]
        parts = [_coverage_parts(row, entry, now) for row, entry in inventory.get(account.account_id, ())
                 if row["enabled"]]
        limited = sorted((p for p in parts if p["state"] in _PRIORITY), key=lambda p: _PRIORITY.index(p["state"]))
        if state == "READY" and limited:
            state, reason = limited[0]["state"], limited[0]["reason"]
        fields = {"last_status": "NOT_COLLECTED", "freshness": "NOT_SCHEDULED"}
        if parts and account.enabled:
            successes = [p["success_at"] for p in parts]
            failed = [p for p in parts if p["failure_at"]]
            newest = max(failed, key=lambda p: utc(p["failure_at"])) if failed else None
            fields = {"success_at": None if None in successes else min(successes, key=utc),
                      "failure_at": newest and newest["failure_at"],
                      "failure_code": newest and newest["failure_code"],
                      "last_status": min((p["last_status"] for p in parts), key=LAST_STATUSES.index),
                      "freshness": min((p["freshness"] for p in parts), key=("STALE", "NEVER_COLLECTED", "FRESH").index),
                      "stale_after_hours": min(p["stale_after"] for p in parts)}
        renewal = "HUMAN_SESSION" if account.access == aws_access.SSO_PERMISSION_SET else aws
        yield _item(f"aws_account:{account.id}", "AWS_ACCOUNT", account.id, "aws", account.name, state=state,
                    reason=reason, renewal=renewal, now=now, declared=declared.get(f"aws_account:{account.id}"),
                    **fields)


def evaluate(repo, settings, *, now=None) -> list[dict]:
    """
    모든 연결의 상태, 안정된 순서로 (모듈 설명의 1~3단계)

    Args:
        repo: Repository
        settings: cremore.config.Settings
        now: 지금 시각 (없으면 지금)

    Returns:
        list[dict]: 연결마다 상태 항목 (종류·이름·ID 순)
    """
    now = utc(now) or _dt.datetime.now(_dt.UTC)
    declared = {record["key"][len(EXPIRY_PREFIX):]: (record["value"] or {}).get("expires_at")
                for record in repo.list_settings(EXPIRY_PREFIX)}
    declared = {key: value for key, value in declared.items() if value}
    approved, report = _aws_reports(repo)
    aws, hold = _aws_renewal(report), _identity_hold(approved, report, now)
    accounts = repo.list_aws_accounts()
    # 1. 콘텐츠 연결, 2. 수집 연결과 AWS 계정
    items = [*_content_items(repo, settings, now, declared, aws, hold, accounts),
             *_coverage_items(repo, settings, now, declared, aws, hold, accounts)]
    # 3. 작업자의 AWS 신원 보고(Roles Anywhere 갱신 상태)
    renewed = (report.get("value") or {}).get("renewal_health") or {}
    checked = utc(report.get("updated_at"))
    if checked and now - checked <= WORKER_REPORT_TTL:
        for item in items:
            if item["provider"] not in {"aws", "s3", "aws_iam", "aws_cloudtrail"} or item["auth_state"] == "DISABLED":
                continue
            if item["auth_renewal"] == "EXTERNAL":
                continue  # 고객 측 수집기는 이 작업자의 인증서를 쓰지 않는다
            if renewed.get("state") == "ERROR":
                item.update(auth_state="REAUTH_REQUIRED", auth_reason=renewed.get("error_code"))
            elif renewed.get("state") == "EXPIRING" and item["auth_state"] in {"READY", "UNKNOWN"}:
                item.update(auth_state="EXPIRING", auth_reason="AWS_ROLES_ANYWHERE_CERTIFICATE_EXPIRING")
            if renewed:
                item["renewal_health"] = renewed
    return sorted(items, key=lambda item: (KINDS.index(item["kind"]), item["name"].lower(), item["id"]))


def summarize(items) -> dict:
    """
    상태 항목 요약

    Args:
        items: evaluate 결과

    Returns:
        dict: total과 인증 상태·최신성·갱신 방식·만료 단계별 수
    """
    def count(field, values):
        """항목의 field 값별 개수 (정해진 값은 0이어도 키를 두고, 모르는 값은 새 키로 센다)"""
        counts = dict.fromkeys(values, 0)
        for item in items:
            counts[item[field]] = counts.get(item[field], 0) + 1
        return counts

    return {"total": len(items), "auth_states": count("auth_state", AUTH_STATES),
            "freshness": count("freshness", FRESHNESS), "renewals": count("auth_renewal", RENEWALS),
            "expiry_stages": count("expiry_stage", EXPIRY_STAGES)}


def alerts(items, settings) -> list[dict]:
    """
    예전 콘텐츠 전용 요약이 내지 않는 운영 경보

    Args:
        items: evaluate 결과
        settings: cremore.config.Settings

    Returns:
        list[dict]: 경보 (code·resource_type·resource_id)
    """
    out = []
    for item in items:
        # AWS 계정의 S3 검사 항목(aws_scan)은 콘텐츠 연결이 아니라 그 계정을 가리킨다
        resource = {"resource_type": "aws_account" if item["key"].startswith("aws_scan:") else
                    "connection" if item["kind"] == "CONTENT" else item["kind"].lower(), "resource_id": item["id"]}
        if item["kind"] != "CONTENT" and item["auth_state"] not in ("READY", "DISABLED", "UNKNOWN"):
            out.append({"code": f"{item['kind']}_{item['auth_state']}", **resource})
        elif item["kind"] == "CONTENT" and item["auth_state"] == "EXPIRING":
            out.append({"code": "CONTENT_EXPIRING", **resource})
        if item["freshness"] == "STALE":
            out.append({"code": f"{item['kind']}_STALE", **resource})
    # 사람의 로그인으로는 공용 서버가 하루 종일 수집하게 할 수 없다
    if any(
            item["auth_renewal"] == "HUMAN_SESSION" and item["auth_state"] != "DISABLED" for item in items):
        out.append({"code": "HUMAN_SESSION_IN_SERVER_DEPLOYMENT", "resource_type": "aws_identity",
                    "resource_id": "worker"})
    return out


def feed_alerts(repo, settings, items, *, now=None) -> list[dict]:
    """
    변경 피드가 FEED_ALERT_AFTER보다 오래 실패한 콘텐츠 연결마다 경보 하나

    실패한 루트의 변경 스캔은 확인이 성공할 때까지 기다리고, 다른 루트와 일정 스캔은 계속 돈다. 지금 실패하는 루트를
    모두 세고 가장 이른 실패 시각을 적으며, 이른 것부터 낸다. 밖으로 나가는 것은 코드·수·시각뿐이다.

    Args:
        repo: Repository
        settings: cremore.config.Settings
        items: evaluate 결과 (꺼지지 않은 콘텐츠 연결만 본다)
        now: 지금 시각 (없으면 지금)

    Returns:
        list[dict]: 경보 (CHANGE_FEED_RATE_LIMITED·CHANGE_FEED_UNAVAILABLE·CHANGE_FEED_FAILING)
    """
    from cremore.engine.collector.collector_base_engine import RATE_LIMITED, UNAVAILABLE
    from cremore.service import change_feed_service as changes

    now = utc(now) or _dt.datetime.now(_dt.UTC)
    live = {item["id"]: item for item in items if item["kind"] == "CONTENT" and item["auth_state"] != "DISABLED"}
    failing = {}
    for connection, error, roots, since in changes.failing_roots(repo, settings, now=now):
        connection, since = str(connection), utc(since)
        if connection in live and since is not None:
            codes, total, first = failing.get(connection, (set(), 0, since))
            failing[connection] = (codes | {error or "CHANGE_FEED_FAILED"}, total + roots, min(first, since))
    out = []
    for connection, (codes, roots, since) in sorted(failing.items(), key=lambda item: (item[1][2], item[0])):
        if now - since <= FEED_ALERT_AFTER:
            continue
        why = ("RATE_LIMITED" if codes <= {RATE_LIMITED, "NOTION_RATE_LIMITED"}
               else "UNAVAILABLE" if codes <= {UNAVAILABLE} else "FAILING")
        out.append({"code": f"CHANGE_FEED_{why}", "resource_type": "connection", "resource_id": connection,
                    "provider": live[connection]["provider"], "failing_roots": roots, "failing_since": since.isoformat(),
                    "error_codes": sorted(codes)})
    return out
