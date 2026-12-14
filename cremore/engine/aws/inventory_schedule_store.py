"""
계정 승인 아래의 AWS schema 1 인벤토리 연결 준비와 수집 일정(연결의 최근 작업은 engine/coverage/inventory_schedule_store)

1. 연결 준비(ensure_*): 계정마다 예약 ID의 IAM 연결을 만들거나 기존 연결을 씀(꺼진 연결은 바꾸지 않음)
2. 작업 넣기(enqueue_*): 계정 승인·기능 중지·연결 revision을 다시 확인하고 연결당 진행 중인 작업은 하나만 둠
3. 일정 확인(poll_*): 연결의 주기에 따라 차례가 된 연결만 넣음

대기 중인 일정은 권한이 아니다. 실행·checkpoint 때 scheduled_refusal로 다시 확인한다.
"""

from __future__ import annotations

import logging
import uuid
from datetime import UTC, datetime

from cremore.engine.aws import account_access_checker as aws_access
from cremore.engine.aws import inventory_setting_store as aws_inventory_settings
from cremore.engine.coverage import JOB_KIND
from cremore.engine.coverage.aws_inventory_policy_engine import feature_refusal
from cremore.engine.coverage.collection_schedule_engine import next_collection_at
from cremore.engine.coverage.coverage_model import ConnectionSpec, worker_collected
from cremore.engine.coverage.coverage_store import CoverageError, CoverageStore
from cremore.engine.coverage.inventory_schedule_store import connection_job
from cremore.engine.model.domain_model import ScanJob
from cremore.engine.store.task_store import TaskStore
from cremore.utils.logger import STACK_ONLY
from cremore.utils.time_format import utc

logger = logging.getLogger(__name__)




def _connections(repo, account_id, provider):
    """계정·SaaS·클라우드가 같은 schema 1 연결"""
    return [row for row in CoverageStore(repo).list_connections()
            if row["spec"].get("schema_version", 1) == 1
            and row["spec"].get("provider") == provider and row["spec"].get("account_id") == account_id]


def _ensure(repo, account, actor, provider, **options):
    """계정의 예약 ID(uuid5) 연결을 만들거나 같은 계정·SaaS·클라우드의 기존 연결을 돌려줌"""
    store = CoverageStore(repo)
    cid = uuid.uuid5(uuid.NAMESPACE_URL, "cremore:" + ("iam-inventory/" if provider == "aws_iam"
                                                   else "cloudtrail-inventory/") + account.account_id)
    rows = _connections(repo, account.account_id, provider)
    if rows:
        # 꺼진 연결은 명시적인 선택이다. 몰래 바꾸지 않는다.
        return next((row for row in rows if row["id"] == cid), rows[0])
    spec = ConnectionSpec(name=("IAM " if provider == "aws_iam" else "CloudTrail ") + account.account_id,
                          provider=provider, account_id=account.account_id, **options)
    try:
        return store.create(spec, actor, connection_id=cid)[0]
    except CoverageError as exc:
        logger.debug("_ensure: handled exception", exc_info=True, extra=STACK_ONLY)
        if str(exc) != "CONNECTION_EXISTS":
            raise
        row = store.get(cid)
        if not row or row["spec"].get("provider") != provider or row["spec"].get("account_id") != account.account_id:
            raise CoverageError("AWS_INVENTORY_CONNECTION_CONFLICT") from None
        return row


def ensure_iam_connection(repo, account, actor, *, schedule_minutes=0):
    """
    계정의 IAM 인벤토리 연결을 준비(자격증명 보고서·마지막 사용 조회 켬)

    Args:
        repo: 저장소
        account: AWS 계정 레코드
        actor: 작업한 사람
        schedule_minutes: 연결 수집 주기(분), 0이면 요청할 때만

    Returns:
        dict: 연결 행
    """
    return _ensure(repo, account, actor, "aws_iam",
                   credential_report=True, last_used=True, schedule_minutes=schedule_minutes)


def ensure_aws_inventory_connections(repo, account, actor, *, schedule_minutes=0):
    """
    계정의 IAM 인벤토리 연결을 준비 (CloudTrail 수집은 연결 마법사의 계획이 만든다)

    Args:
        repo: 저장소
        account: AWS 계정 레코드
        actor: 작업한 사람
        schedule_minutes: 연결 수집 주기(분)

    Returns:
        list[dict]: 연결 행 (IAM)
    """
    return [ensure_iam_connection(repo, account, actor, schedule_minutes=schedule_minutes)]


def enqueue_aws_inventory(repo, settings, aws_sessions, connection_id, *, actor="aws-inventory",
                          scheduled=False, now=None):
    """
    AWS 인벤토리 수집 작업 하나를 넣음

    worker가 수집하는 AWS 연결만 받는다. scanner 접근 승인을 확인해 고정값(access_pin)을 payload에 담고,
    같은 트랜잭션에서 승인·연결 revision을 다시 확인한다. 진행 중인 작업이 있으면 그 작업을, 일정 실행인데
    아직 차례가 아니면 NOT_DUE를 돌려준다.

    Args:
        repo: 저장소
        settings: 설치 설정
        aws_sessions: AWS 세션 관리자 (없으면 AWS_SESSION_UNAVAILABLE)
        connection_id: coverage 연결 ID
        actor: 수집 표지에 남길 이름
        scheduled: 일정 실행인지
        now: 기준 시각 (없으면 현재 UTC)

    Returns:
        dict: job_id·status·enqueued
    """
    store = CoverageStore(repo)
    cid = uuid.UUID(str(connection_id))
    candidate = store.get(cid)
    if not candidate or not candidate["enabled"]:
        raise CoverageError("CONNECTION_DISABLED_OR_MISSING")
    if candidate["spec"].get("schema_version", 1) != 1:
        raise CoverageError("COVERAGE_SCHEMA_MISMATCH")
    spec = ConnectionSpec.model_validate(candidate["spec"])
    if not worker_collected(spec) or not spec.provider.startswith("aws_"):
        raise CoverageError("INVALID_INVENTORY_PROVIDER")
    if code := feature_refusal(repo, spec):
        raise aws_access.AccessBlockedError(code)
    if aws_sessions is None:
        raise aws_access.AccessBlockedError("AWS_SESSION_UNAVAILABLE")
    # 신원 확인은 외부 I/O를 할 수 있으므로 DB 트랜잭션보다 먼저 한다.
    code, account, approval = aws_sessions.refusal(spec.account_id, aws_access.SCANNER)
    if code:
        raise aws_access.AccessBlockedError(code)
    pin = aws_access.validation_key(account, aws_access.SCANNER, approval["revision"])
    now = utc(now or datetime.now(UTC))
    with store.transaction() as conn:
        bound = TaskStore(repo).bound_repository(conn)
        from cremore.engine.aws.account_access_checker import require_current_access
        # 수집 작업과 같은 잠금 순서: 계정·승인 → 연결
        require_current_access(bound, spec.account_id, pin, settings, scheduled_spec=spec if scheduled else None,
                               feature_spec=spec)
        row = CoverageStore(bound).get_row(conn, "connections", cid, lock=True)
        if not row or not row["enabled"] or row["revision"] != candidate["revision"]:
            raise CoverageError("CONNECTION_REVISION_CONFLICT")
        existing = connection_job(bound, cid, active=True)
        if existing:
            return {"job_id": existing.id, "status": existing.status, "enqueued": False}
        if scheduled:
            interval = spec.schedule_minutes
            latest = connection_job(bound, cid)
            if now < next_collection_at(bound, "aws-inventory-schedule:" + str(cid), latest, interval,
                                        revision=row["revision"], now=now):
                return {"job_id": latest.id if latest else None, "status": "NOT_DUE", "enqueued": False}
        payload = {"provider": "aws", "account_id": spec.account_id,
                   "coverage_connection_id": str(cid), "coverage_revision": row["revision"], "access_pin": pin}
        if scheduled:
            payload.update(aws_inventory_scheduled=True, trigger="SCHEDULE")
        job = bound.enqueue_job(ScanJob(kind=JOB_KIND, payload=payload))
        bound.put_setting("aws-inventory-schedule:" + str(cid),
                          {"queued_at": now.isoformat(), "revision": row["revision"], "job_id": str(job.id)}, actor)
        return {"job_id": job.id, "status": job.status, "enqueued": True}


MIGRATION_KEY = "migration:aws-inventory-connection-schedule"


def migrate_installation_schedule(repo, actor="aws-inventory-migration") -> int:
    """
    예전 설치 범위 자동 수집 설정을 연결의 주기로 옮김 (한 번만, 표지 설정을 남긴다)

    설치 설정을 따르던 연결(schedule_source=installation): 설정이 그 계정을 자동 수집했으면 그 주기, 아니면 자기 주기(없으면 0)

    Args:
        repo: 저장소
        actor: 바꾼 주체

    Returns:
        int: 바꾼 연결 수 (이미 옮겼으면 0)
    """
    if repo.get_setting(MIGRATION_KEY):
        return 0
    config = aws_inventory_settings.legacy(repo)
    store, changed = CoverageStore(repo), 0
    for row in store.list_connections():
        spec = row["spec"]
        if spec.get("schema_version", 1) != 1 or not str(spec.get("provider", "")).startswith("aws_"):
            continue
        try:
            typed = ConnectionSpec.model_validate(spec)
            if not worker_collected(typed):
                continue  # 고객 환경 CLI가 수집하는 연결은 일정이 없다
            allowed = aws_inventory_settings.allowed(config, typed.account_id)
            if typed.schedule_source != "connection":
                minutes = typed.schedule_minutes or (config["interval_minutes"] if allowed else 0)
            else:
                continue
            store.change(row["id"], row["revision"], actor, spec=ConnectionSpec.model_validate(
                {**spec, "schedule_minutes": minutes, "schedule_source": "connection"}))
            changed += 1
        except Exception as exc:  # 한 연결의 실패(그사이 바뀐 판 등)가 다른 연결의 이관을 막지 않는다
            logger.warning("migrate_installation_schedule: %s skipped a connection", type(exc).__name__, exc_info=True,
                           extra=STACK_ONLY)
    _plan_schedules(repo, store, actor)
    repo.put_setting(MIGRATION_KEY, {"changed": changed}, actor)
    if changed:
        logger.info("moved %d AWS collections from the installation schedule to their own schedule", changed)
    return changed


def _plan_schedules(repo, store, actor) -> None:
    """
    이관한 주기를 SaaS·클라우드 연결의 계획에도 적음 (연결 마법사는 계획의 주기를 보이고 고친다)

    기능 하나의 AWS 수집이 모두 같은 주기로 끝났고 그 기능의 계획에 주기가 없을 때만 적는다. 계정마다 주기가 달라졌으면
    계획을 두고(마법사에서 주기를 고르면 그 값으로 맞춰진다), 계획에 이미 주기가 있으면 바꾸지 않는다.
    """
    from cremore.engine.onboarding.connection_store import ProviderConnectionStore

    providers = ProviderConnectionStore(repo)
    specs = {str(row["id"]): row["spec"] for row in store.list_connections()}
    for record in providers.list():
        if record.get("provider") != "aws":
            continue
        cadences = {}
        for child in providers.children(record["id"]):
            spec = specs.get(str(child["child_id"]))
            if spec and str(spec.get("provider", "")).startswith("aws_") and spec.get("schedule_source") == "connection":
                cadences.setdefault(child["purpose"], set()).add(spec.get("schedule_minutes") or 0)
        plans = dict(record.get("plans") or {})
        missing = {purpose: values.pop() for purpose, values in cadences.items()
                   if len(values) == 1 and isinstance(plans.get(purpose), dict)
                   and not isinstance(plans[purpose].get("schedule_minutes"), int)}
        if not missing:
            continue
        try:
            providers.update(record["id"], record["revision"], actor, plans={
                **plans, **{purpose: {**plans[purpose], "schedule_minutes": minutes} for purpose, minutes in missing.items()}})
        except Exception as exc:  # 한 연결의 실패(그사이 바뀐 판)가 다른 연결을 막지 않는다. 그 연결은 기본값을 보인다
            logger.warning("migrate_installation_schedule: %s left a plan without its schedule", type(exc).__name__,
                           exc_info=True, extra=STACK_ONLY)


def poll_aws_inventory_schedules(repo, settings, aws_sessions, *, now=None):
    """
    자기 주기가 있는 AWS 수집 가운데 차례가 된 것을 넣음

    처음 한 번은 예전 설치 범위 자동 수집 설정을 연결 주기로 옮긴다(migrate_installation_schedule).

    Args:
        repo: 저장소
        settings: 설치 설정
        aws_sessions: AWS 세션 관리자 (없으면 아무것도 하지 않음)
        now: 기준 시각

    Returns:
        dict: {'enqueued': 넣은 수, 'skipped': 건너뛴 수, 'blocked': 막힌 수}
    """
    result = {"enqueued": 0, "skipped": 0, "blocked": 0}
    if aws_sessions is None:
        return result
    migrate_installation_schedule(repo)
    scheduled_by_account = {}
    for row in CoverageStore(repo).list_connections():
        spec = row["spec"]
        if (row["enabled"] and spec.get("schema_version", 1) == 1 and spec.get("schedule_minutes")
                and str(spec.get("provider", "")).startswith("aws_")):
            scheduled_by_account.setdefault(spec.get("account_id"), []).append(row)
    for account_id, rows in scheduled_by_account.items():
        try:
            code, _, _ = aws_sessions.refusal(account_id, aws_access.SCANNER)
        except Exception as exc:  # 실패한 계정 하나가 뒤의 승인된 계정을 굶기면 안 된다.
            logger.debug("poll_aws_inventory_schedules: %s handled with a fallback", type(exc).__name__, exc_info=True,
                         extra=STACK_ONLY)
            code = "AWS_REFUSAL_FAILED"
        if code:
            result["blocked"] += 1
            continue
        for row in rows:
            try:
                queued = enqueue_aws_inventory(repo, settings, aws_sessions, row["id"],
                                               actor="aws-inventory-schedule", scheduled=True, now=now)
                result["enqueued" if queued["enqueued"] else "skipped"] += 1
            except Exception as exc:  # SaaS·클라우드 오류 문구는 남기지 않고 다음 확인에서 이 계정을 다시 시도한다.
                logger.debug("poll_aws_inventory_schedules: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
                result["blocked"] += 1
    return result
