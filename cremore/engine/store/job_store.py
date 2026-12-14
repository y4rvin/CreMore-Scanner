"""
공용 작업 대기열·lane별 접수·취소·이력 저장소

1. 접수(enqueue_job·insert_job): QUEUED로 넣고 lane(job_lane)을 정한다. 자리가 차 있어도 접수는 사라지지 않는다
2. 잡기(claim_next_job): 실행 역할에 맞는 가장 오래된 QUEUED를 SKIP LOCKED로 잡아 RUNNING으로 바꾼다
3. 끝내기(complete_job·fail_job·finish_cancelled_job): 멈춤 요청을 받은 작업은 뒤늦은 결과가 덮어쓰지 못한다
4. 취소·조회(request_job_cancel·cancel_job·cancel_connection_jobs·list_jobs 등): 이력과 대기열 요약을 읽는다
"""

from __future__ import annotations

import uuid
from datetime import timedelta

from sqlalchemy import (
    Integer,
    String,
    and_,
    bindparam,
    case,
    cast,
    exists,
    func,
    insert,
    literal,
    or_,
    select,
    text,
    union_all,
    update,
)

from cremore.config import (
    JOB_LIST_LIMIT,
    JOB_RUN_PAGE_SIZE,
    JOB_SCOPE_RUN_LIMIT,
)
from cremore.engine.coverage import JOB_KIND, METADATA_JOB_KIND, SUPERSEDED_REASON
from cremore.engine.model.domain_model import JobStatus, ScanJob
from cremore.engine.operations.process_role_checker import DETECTION_SAVE_JOB_KIND
from cremore.engine.source.source_contract_model import CONTENT_SCAN_KINDS
from cremore.engine.store.record_store import to_model, utc_now
from cremore.engine.store.schema import (
    ACTIVE_QUEUE_STATUSES,
    CANCELLING_JOB_STATUS,
    QUEUED_JOB_STATUS,
    RUNNING_JOB_STATUS,
    coverage_connections,
    coverage_runs,
    provider_connection_children,
    provider_connections,
    scan_jobs,
    scan_task_memberships,
    scan_tasks,
)
from cremore.utils.database import Database

_STOPPED = (JobStatus.CANCELLING.value, JobStatus.CANCELLED.value)
_ENDED = (JobStatus.SUCCEEDED.value, JobStatus.FAILED.value, JobStatus.CANCELLED.value)
# 끝난 작업에 남기지 않는 입력 칸(작업 종류마다). 작업 행은 보존하므로 성공·실패·취소 어느 쪽으로 끝나든 다 쓴 입력을 비운다
SPENT_INPUTS = {DETECTION_SAVE_JOB_KIND: ("detections", "sealed_verification")}

ADVISORY_XACT_LOCK_QUERY = text("SELECT pg_advisory_xact_lock(:key)")

# 상태별 첫 행은 (status, created_at, id) 순서로 찾고 세 후보 중 가장 오래된 작업을 고른다.
_oldest_content_by_status = union_all(*(
    select(scan_jobs)
    .where(scan_jobs.c.status == status, scan_jobs.c.kind.in_(CONTENT_SCAN_KINDS))
    .order_by(scan_jobs.c.created_at, scan_jobs.c.id)
    .limit(1)
    for status in ACTIVE_QUEUE_STATUSES
)).subquery()
SELECT_ACTIVE_CONTENT_JOB_QUERY = (
    select(_oldest_content_by_status)
    .order_by(_oldest_content_by_status.c.created_at, _oldest_content_by_status.c.id)
    .limit(1)
)

CANCEL_QUEUED_JOB_QUERY = (
    update(scan_jobs)
    .where(
        scan_jobs.c.id == bindparam("job_id"),
        scan_jobs.c.status == JobStatus.QUEUED.value,
    )
    .values(status=JobStatus.CANCELLED.value, finished_at=bindparam("finished_at"))
)

STOP_RUNNING_JOB_QUERY = (
    update(scan_jobs)
    .where(
        scan_jobs.c.id == bindparam("job_id"),
        scan_jobs.c.status == JobStatus.RUNNING.value,
    )
    .values(status=JobStatus.CANCELLING.value)
)

SELECT_JOB_QUERY = select(scan_jobs).where(scan_jobs.c.id == bindparam("job_id"))

FINISH_CANCELLED_JOB_QUERY = (
    update(scan_jobs)
    .where(
        scan_jobs.c.id == bindparam("job_id"),
        scan_jobs.c.status == JobStatus.CANCELLING.value,
    )
    .values(
        status=JobStatus.CANCELLED.value,
        coverage=bindparam("coverage"),
        finished_at=bindparam("finished_at"),
    )
)

CLAIM_JOB_QUERY = (
    update(scan_jobs)
    .where(
        scan_jobs.c.id == bindparam("job_id"),
        scan_jobs.c.status == JobStatus.QUEUED.value,
    )
    .values(status=JobStatus.RUNNING.value, started_at=bindparam("started_at"))
)

COMPLETE_JOB_QUERY = (
    update(scan_jobs)
    .where(
        scan_jobs.c.id == bindparam("job_id"),
        scan_jobs.c.status.notin_(_STOPPED),
    )
    .values(
        status=JobStatus.SUCCEEDED.value,
        objects=bindparam("objects"),
        findings=bindparam("findings"),
        objects_failed=bindparam("objects_failed"),
        coverage=bindparam("coverage"),
        finished_at=bindparam("finished_at"),
    )
)

FAIL_JOB_QUERY = (
    update(scan_jobs)
    .where(
        scan_jobs.c.id == bindparam("job_id"),
        scan_jobs.c.status.notin_(_STOPPED),
    )
    .values(
        status=JobStatus.FAILED.value,
        error=bindparam("error"),
        finished_at=bindparam("finished_at"),
    )
)

SELECT_RECENT_JOBS_QUERY = (
    select(scan_jobs)
    .order_by(scan_jobs.c.created_at.desc())
    .limit(bindparam("limit", type_=Integer))
)

OLDEST_QUEUED_JOB_ID = (
    select(scan_jobs.c.id)
    .where(scan_jobs.c.status == QUEUED_JOB_STATUS)
    .order_by(scan_jobs.c.created_at, scan_jobs.c.id)
    .limit(1)
    .correlate(None)
    .scalar_subquery()
)

QUEUED_JOBS_SUMMARY_QUERY = select(
    func.count().filter(scan_jobs.c.status == QUEUED_JOB_STATUS),
    func.min(scan_jobs.c.created_at).filter(scan_jobs.c.status == QUEUED_JOB_STATUS),
    func.count().filter(scan_jobs.c.status.in_((RUNNING_JOB_STATUS, CANCELLING_JOB_STATUS))),
    OLDEST_QUEUED_JOB_ID,
    func.count().filter(scan_jobs.c.status == CANCELLING_JOB_STATUS),
).where(scan_jobs.c.status.in_(ACTIVE_QUEUE_STATUSES))

SELECT_ACTIVE_FINDING_JOB_QUERY = (
    select(scan_jobs)
    .where(
        scan_jobs.c.kind == bindparam("kind"),
        scan_jobs.c.status.in_(ACTIVE_QUEUE_STATUSES),
        scan_jobs.c.payload["finding_id"].as_string() == bindparam("finding_id"),
    )
    .order_by(scan_jobs.c.created_at)
    .limit(1)
)

CANCEL_CONNECTION_JOBS_QUERY = (
    update(scan_jobs)
    .where(
        scan_jobs.c.connection_id == bindparam("target_connection_id"),
        scan_jobs.c.status == "QUEUED",
    )
    .values(status="CANCELLED", finished_at=bindparam("finished_at"))
    .returning(scan_jobs)
)

# 이력(예전 커밋) 검사는 지금 내용의 검사가 아니다: 연결 상태·최신성·마지막 검사에 넣지 않는다
_NOT_HISTORY = func.coalesce(scan_jobs.c.payload["mode"].as_string(), "") != "HISTORY"
_CHOSEN_JOBS = (
    scan_jobs.c.kind.in_(bindparam("kinds", expanding=True)),
    scan_jobs.c.status == bindparam("status"),
    scan_jobs.c.connection_id.isnot(None),
    scan_jobs.c.finished_at.isnot(None),
    _NOT_HISTORY,
)

_NEWEST_JOBS = (
    select(scan_jobs.c.connection_id, func.max(scan_jobs.c.finished_at).label("finished_at"))
    .where(*_CHOSEN_JOBS)
    .group_by(scan_jobs.c.connection_id)
    .subquery()
)

LATEST_CONNECTION_JOBS_QUERY = (
    select(scan_jobs)
    .join(
        _NEWEST_JOBS,
        and_(
            scan_jobs.c.connection_id == _NEWEST_JOBS.c.connection_id,
            scan_jobs.c.finished_at == _NEWEST_JOBS.c.finished_at,
        ),
    )
    .where(*_CHOSEN_JOBS)
)


SELECT_SCOPE_RUNS_QUERY = (select(scan_jobs).where(
    scan_jobs.c.kind == "scope",
    scan_jobs.c.payload["connection_kind"].as_string() == bindparam("connection_kind"),
    scan_jobs.c.payload["connection_id"].as_string() == bindparam("connection_id"),
).order_by(scan_jobs.c.created_at.desc(), scan_jobs.c.id.desc()).limit(bindparam("limit", type_=Integer)))
SELECT_CONNECTION_SCAN_SUMMARY_QUERY = select(
    func.count().label("scan_count"),
    func.min(scan_jobs.c.finished_at).label("first_scan_at"),
    func.max(scan_jobs.c.finished_at).label("last_scan_at"),
).where(scan_jobs.c.connection_id == bindparam("connection_id"), scan_jobs.c.kind.in_(CONTENT_SCAN_KINDS), _NOT_HISTORY)


def _insert_job_query(values, lane):
    return insert(scan_jobs).values(**values, lane=lane)


def _claim_job_query(predicate):
    """
    잡을 수 있는 가장 오래된 QUEUED 작업(행 잠금, SKIP LOCKED)

    predicate는 실행 역할의 필터(job_predicate)다. 콘텐츠 작업은 같은 연결·lane에 실행 중인 콘텐츠 작업이 없고 더
    오래된 범위 없는 콘텐츠 작업이 대기 중이지 않을 때만 잡는다.
    """
    # 범위 없는(NULL) 예전 작업은 보수적으로 모든 콘텐츠 실행과 충돌한다. lane이 NULL인 행(lane 이전의 행)은 unique
    # index와 같게 sweep으로 본다.
    running = scan_jobs.alias("running_content")
    conflict = exists(
        select(running.c.id).where(
            running.c.kind.in_(CONTENT_SCAN_KINDS),
            running.c.status.in_((RUNNING_JOB_STATUS, CANCELLING_JOB_STATUS)),
            or_(
                and_(
                    running.c.connection_id == scan_jobs.c.connection_id,
                    func.coalesce(running.c.lane, "sweep")
                    == func.coalesce(scan_jobs.c.lane, "sweep"),
                ),
                running.c.connection_id.is_(None),
                scan_jobs.c.connection_id.is_(None),
            ),
        )
    )
    older = scan_jobs.alias("older_unscoped_content")
    global_barrier = exists(
        select(older.c.id).where(
            older.c.kind.in_(CONTENT_SCAN_KINDS),
            older.c.status == QUEUED_JOB_STATUS,
            older.c.connection_id.is_(None),
            or_(
                older.c.created_at < scan_jobs.c.created_at,
                and_(older.c.created_at == scan_jobs.c.created_at, older.c.id < scan_jobs.c.id),
            ),
        )
    )
    return (
        select(scan_jobs.c.id)
        .where(
            scan_jobs.c.status == QUEUED_JOB_STATUS,
            predicate,
            or_(scan_jobs.c.kind.not_in(CONTENT_SCAN_KINDS), and_(~conflict, ~global_barrier)),
        )
        .order_by(scan_jobs.c.created_at, scan_jobs.c.id)
        .limit(1)
        .with_for_update(skip_locked=True)
    )


def _customer_runs():
    children, parents = provider_connection_children, provider_connections
    return select(coverage_runs, children.c.kind.label("child_kind"), parents.c.id.label("parent_id")).select_from(
        coverage_runs.join(children, and_(children.c.child_id == cast(coverage_runs.c.connection_id, String),
                                          children.c.kind.in_(("coverage", "metadata"))))
        .join(parents, parents.c.id == children.c.provider_connection_id)).where(parents.c.auth_method == "customer_cli")


def _customer_job(row):
    finished = row["finished_at"]
    status = {"PARTIAL": "PARTIAL", "COMPLETE": "SUCCEEDED"}.get(row["status"], "FAILED") if finished else "RUNNING"
    metadata = row["child_kind"] == "metadata"
    return ScanJob(id=row["id"], kind="customer-collection", status=status, connection_id=row["connection_id"],
                   payload={"provider_connection_id": str(row["parent_id"]), "trigger": "UNKNOWN"},
                   coverage={"customer_metadata": metadata, "coverage_reasons": row["reasons"]},
                   objects=row["item_count"], error=next(iter(row["reasons"] or []), None),
                   created_at=row["started_at"], started_at=row["started_at"], finished_at=finished)


def _partial_job():
    """
    SUCCEEDED로 저장했지만 범위의 일부만 읽은 작업(실행 목록이 '일부 완료'로 보이는 것) — scope_engine.job_is_partial과
    source_view_service의 메타데이터 PARTIAL을 SQL로. 작업 상태 열에는 PARTIAL이 없다
    """
    cov = scan_jobs.c.coverage

    def counted(key):
        return func.coalesce(cov[key].as_float(), 0) > 0

    return and_(scan_jobs.c.status == "SUCCEEDED", or_(
        func.coalesce(cov["failed"].as_float(), scan_jobs.c.objects_failed, 0) > 0,
        *(counted(key) for key in ("skipped", "skipped_unsupported", "skipped_media", "skipped_oversize", "roots_failed")),
        cov["root_coverage_complete"].as_boolean().is_(False),
        func.coalesce(cov["stopped_reason"].as_string(), "") != "",
        and_(scan_jobs.c.kind.in_((JOB_KIND, METADATA_JOB_KIND)), cov["coverage_status"].as_string() == "PARTIAL")))


RUN_GROUPS = ("scan", "collect", "check", "catalog")


def _scan_run_queries(limit, offset, active_only, connection_ids, recent_scans_only, recent_failures_only, q="", search_kinds=(), search_codes=(), *, recent_only=False, findings_only=False, run_group=None, states=(), services=()):
    """서버 작업과 고객 환경 수집의 시간순 인덱스. 집계는 검색·페이지에 관계없이 같은 연동 범위에서 계산한다."""
    jobs = select(scan_jobs)
    cli = _customer_runs()
    parents, children = provider_connections, provider_connection_children
    parent = scan_jobs.c.payload["provider_connection_id"].as_string()
    child = scan_jobs.c.payload["coverage_connection_id"].as_string()
    if connection_ids is not None:
        ids = [str(value) for value in connection_ids]
        jobs = jobs.where(or_(scan_jobs.c.connection_id.in_(connection_ids), parent.in_(ids), child.in_(ids)))
        cli = cli.where(or_(coverage_runs.c.connection_id.in_(connection_ids), parents.c.id.in_(connection_ids)))
    now = utc_now()
    since = now - timedelta(days=7)
    recent_jobs = scan_jobs.c.created_at.between(since, now)
    recent = and_(scan_jobs.c.kind.in_(CONTENT_SCAN_KINDS), recent_jobs)
    positive = and_(scan_jobs.c.kind.in_(CONTENT_SCAN_KINDS), scan_jobs.c.findings > 0)
    # 연결 설정이 바뀌어 새 수집으로 이어진 이전 수집(대체됨)은 실패로 세지 않는다 — scope_engine.job_superseded와 같은 기준
    superseded_job = func.coalesce(func.split_part(scan_jobs.c.error, ":", 1), "") == SUPERSEDED_REASON
    superseded_cli = and_(coverage_runs.c.status == "FAILED",
                          func.coalesce(coverage_runs.c.reasons[0].as_string(), "") == SUPERSEDED_REASON)
    failed_job = and_(recent_jobs, or_(and_(scan_jobs.c.status == "FAILED", ~superseded_job), _partial_job()))
    failed_cli = and_(coverage_runs.c.started_at.between(since, now), coverage_runs.c.finished_at.is_not(None),
                      coverage_runs.c.status != "COMPLETE", ~superseded_cli)
    status = scan_jobs.c.status
    state = case(
        (and_(status == "FAILED", superseded_job), "superseded"),
        (status == "FAILED", "failed"),
        (status == "CANCELLED", "cancelled"),
        (status.in_(("RUNNING", "CANCELLING")), "running"),
        (or_(status == "PARTIAL", _partial_job()), "partial"),
        (status.in_(("SUCCEEDED", "COMPLETED")), "done"),
        else_="queued",
    )
    completed_positive = jobs.where(recent_jobs, positive, state == "done")

    def scalar(query, value):
        return query.with_only_columns(value, maintain_column_froms=True).scalar_subquery()
    active_jobs = jobs.where(scan_jobs.c.status.in_(ACTIVE_QUEUE_STATUSES))
    active_cli = cli.where(coverage_runs.c.finished_at.is_(None))
    last = jobs.with_only_columns(scan_jobs.c.finished_at).where(
        scan_jobs.c.finished_at.is_not(None), ~scan_jobs.c.status.in_(ACTIVE_QUEUE_STATUSES)).union_all(
        cli.with_only_columns(coverage_runs.c.finished_at).where(coverage_runs.c.finished_at.is_not(None))).subquery()
    totals = select((scalar(active_jobs, func.count()) + scalar(active_cli, func.count())).label("active_count"),
                    (scalar(jobs.where(failed_job), func.count()) + scalar(cli.where(failed_cli), func.count())).label("recent_failures"),
                    scalar(completed_positive, func.count()).label("recent_positive_runs"),
                    scalar(completed_positive, func.coalesce(func.sum(scan_jobs.c.findings), 0)).label("recent_scan_findings"),
                    select(func.max(last.c.finished_at)).scalar_subquery().label("last_completed_at"))
    if active_only:
        jobs, cli = active_jobs, active_cli
    if recent_only:
        jobs = jobs.where(recent_jobs)
        cli = cli.where(coverage_runs.c.started_at.between(since, now))
    if recent_failures_only:
        jobs, cli = jobs.where(failed_job), cli.where(failed_cli)
    # Match the owner shown by the console, preferring the explicit parent over child IDs.
    owners = select(cast(parents.c.id, String).label("id"), parents.c.provider).union_all(
        select(children.c.child_id, parents.c.provider).select_from(
            children.join(parents, parents.c.id == children.c.provider_connection_id))
    ).cte("run_owners")

    def provider_for(key):
        return select(owners.c.provider).where(owners.c.id == key).limit(1).scalar_subquery()

    provider = func.coalesce(provider_for(parent), provider_for(child), provider_for(cast(scan_jobs.c.connection_id, String)))
    if q:
        def text_match(field):
            return field.icontains(q, autoescape=True)
        matched_parents = select(parents.c.id).where(or_(text_match(parents.c.name), text_match(parents.c.provider)))
        matched_children = select(children.c.child_id).where(children.c.provider_connection_id.in_(matched_parents))
        named_collections = select(cast(coverage_connections.c.id, String)).where(text_match(coverage_connections.c.spec["name"].as_string()))
        # 오류의 내부 예외 메시지는 검색에도 쓰지 않는다. 공개 코드 부분만 대상으로 한다.
        def code_match(field):
            match = or_(text_match(field), field.in_(search_codes)) if search_codes else text_match(field)
            return and_(field.op("~")(r"^[A-Za-z][A-Za-z0-9_]{0,95}$"), match)

        # Match failed child tasks without duplicating their parent in counts or pages.
        members = scan_task_memberships
        failed_runs = select(members.c.run_id).select_from(
            members.join(scan_tasks, members.c.task_id == scan_tasks.c.id)
        ).where(scan_tasks.c.status == "FAILED", code_match(scan_tasks.c.error))
        kind_match = scan_jobs.c.kind.in_(search_kinds)
        if "github:provider-metadata-inventory" in search_kinds:
            kind_match = or_(kind_match, and_(provider == "github", scan_jobs.c.kind == "provider-metadata-inventory"))
        jobs = jobs.where(or_(kind_match, text_match(scan_jobs.c.kind),
                              code_match(func.split_part(scan_jobs.c.error, ":", 1)),
                              scan_jobs.c.id.in_(failed_runs),
                              parent.in_(select(cast(parents.c.id, String)).where(parents.c.id.in_(matched_parents))),
                              cast(scan_jobs.c.connection_id, String).in_(matched_children), child.in_(matched_children),
                              child.in_(named_collections), cast(scan_jobs.c.connection_id, String).in_(named_collections)))
        if "customer-collection" not in search_kinds:
            codes = coverage_runs.c.reasons
            reasons = func.json_array_elements_text(
                case((func.json_typeof(codes) == "array", codes), else_=None)
            ).table_valued("value")
            reason_match = exists(select(1).select_from(reasons).where(code_match(reasons.c.value)))
            cli = cli.where(or_(parents.c.id.in_(matched_parents), cast(coverage_runs.c.connection_id, String).in_(named_collections),
                                reason_match))
    base = jobs.where(recent) if recent_scans_only else jobs
    if findings_only:
        base = base.where(positive)
    # logs.tsx의 kindOf와 동일하게 미분류 작업은 노출 검사에 포함한다.
    kind = scan_jobs.c.kind
    category = case(
        (kind == "catalog-refresh", "catalog"),
        (kind.in_(("credential-check", "provider-check", "finding-context", "aws-role-check",
                   "github-secret-scanning")), "check"),
        (kind.in_(("provider-metadata-inventory", "aws-credential-inventory", "credential-usage",
                   "customer-collection")), "collect"),
        else_="scan",
    )
    index = base.with_only_columns(scan_jobs.c.id, scan_jobs.c.created_at.label("time"),
                                   literal(False).label("cli"), category.label("category"),
                                   state.label("state"), provider.label("service"))
    if not recent_scans_only and not findings_only:
        cli_state = case(
            (coverage_runs.c.finished_at.is_(None), "running"),
            (coverage_runs.c.status == "COMPLETE", "done"),
            (coverage_runs.c.status == "PARTIAL", "partial"),
            (superseded_cli, "superseded"),
            else_="failed",
        )
        index = index.union_all(cli.with_only_columns(coverage_runs.c.id, coverage_runs.c.started_at,
                                literal(True), literal("collect"), cli_state, parents.c.provider))
    timeline = index.subquery()
    cols = timeline.c
    # Count combinations before paging so each menu can omit its own filter.
    facets = select(cols.category, cols.state, cols.service, func.count().label("n")).group_by(
        cols.category, cols.state, cols.service)
    page = select(timeline)
    if run_group:
        page = page.where(cols.category == run_group)
    if states:
        page = page.where(cols.state.in_(states))
    if services:
        page = page.where(cols.service.in_(services))
    return page.order_by(cols.time.desc(), cols.id.desc()).limit(limit + 1).offset(offset), totals, facets


def _run_counts(buckets, run_group, states, services):
    groups = dict.fromkeys(RUN_GROUPS, 0)
    state_counts, service_counts = {}, {}
    for bucket in buckets:
        group, state, service, n = (bucket[k] for k in ("category", "state", "service", "n"))
        matches_state = not states or state in states
        matches_service = not services or service in services
        if matches_state and matches_service:
            groups[group] += n
        if run_group and group != run_group:
            continue
        if matches_service:
            state_counts[state] = state_counts.get(state, 0) + n
        if matches_state and service:
            service_counts[service] = service_counts.get(service, 0) + n
    groups["all"] = sum(groups.values())
    return {
        "total_count": groups[run_group or "all"],
        "group_counts": groups,
        "state_counts": state_counts,
        "service_counts": service_counts,
    }


class JobStore:
    """공용 작업 대기열·lane별 접수·취소·이력을 소유하는 저장소"""

    def __init__(self, engine, coordinate_settings=None):
        self.engine = engine
        self.coordinate_settings = coordinate_settings

    def enqueue_job(self, job: ScanJob) -> ScanJob:
        """
        작업을 QUEUED로 넣음(자리가 차 있어도 접수는 남는다)

        Args:
            job: ScanJob (kind·payload·connection_id)

        Returns:
            ScanJob: 새 ID를 받은 작업
        """
        with self.engine.begin() as conn:
            from cremore.engine.store.source_coordinate_store import transform

            new_id = uuid.uuid4()
            now = utc_now()
            values = {
                "id": new_id,
                "kind": job.kind,
                "status": JobStatus.QUEUED.value,
                "payload": (transform(conn, job.connection_id, job.payload, self.coordinate_settings)
                            if job.kind in {"catalog-refresh", "scope", "s3", "github", "gitlab", "svn"} else job.payload),
                "connection_id": job.connection_id,
                "objects": 0,
                "findings": 0,
                "created_at": now,
            }
            self.insert_job(conn, values)
            return to_model(ScanJob, values)

    @staticmethod
    def _active_content_job(conn) -> ScanJob | None:
        """가장 오래된 활성(QUEUED·RUNNING·CANCELLING) 콘텐츠 작업"""
        row = Database.first(conn, SELECT_ACTIVE_CONTENT_JOB_QUERY)
        return to_model(ScanJob, dict(row)) if row else None

    def active_content_job(self) -> ScanJob | None:
        """
        가장 오래된 활성(QUEUED·RUNNING·CANCELLING) 콘텐츠 작업

        Returns:
            ScanJob | None: 작업, 없으면 None
        """
        with self.engine.connect() as conn:
            return self._active_content_job(conn)

    def insert_job(self, conn, values: dict) -> None:
        """
        작업 행을 lane과 함께 넣음(자리가 차 있어도 접수는 남고, 실행이 그 lane의 연결 자리를 차지한다)

        Args:
            conn: 열려 있는 트랜잭션의 Connection
            values: 작업 행 값 (kind·payload 필수, lane은 여기서 정한다)
        """
        Database.execute(
            conn, _insert_job_query(values, job_lane(values["kind"], values.get("payload")))
        )

    def request_job_cancel(self, job_id: uuid.UUID) -> ScanJob | None:
        """
        작업 멈춤: 대기 중이면 철회(CANCELLED), 실행 중이면 CANCELLING

        CANCELLING은 worker가 모든 task를 멈추고 실행이 CANCELLED로 마무리될 때까지 스캔 자리를 지킨다. 그 뒤의 어떤
        결과도 이를 덮어쓰지 못한다.

        Args:
            job_id: 작업 ID

        Returns:
            ScanJob | None: 바뀐 작업, 없으면 None
        """
        with self.engine.begin() as conn:
            Database.execute(
                conn, CANCEL_QUEUED_JOB_QUERY, {"job_id": job_id, "finished_at": utc_now()}
            )
            Database.execute(conn, STOP_RUNNING_JOB_QUERY, {"job_id": job_id})
            _drop_spent_inputs(conn, job_id)
            row = Database.first(conn, SELECT_JOB_QUERY, {"job_id": job_id})
            return to_model(ScanJob, dict(row)) if row else None

    def finish_cancelled_job(self, job_id: uuid.UUID, coverage: dict | None = None) -> None:
        """
        CANCELLING 작업을 CANCELLED로 마무리(다른 상태면 그대로)

        Args:
            job_id: 작업 ID
            coverage: 멈추기 전까지의 집계
        """
        with self.engine.begin() as conn:
            Database.execute(
                conn,
                FINISH_CANCELLED_JOB_QUERY,
                {"job_id": job_id, "coverage": coverage, "finished_at": utc_now()},
            )
            _drop_spent_inputs(conn, job_id)

    def claim_next_job(self, *, execution_role="mixed", collection_only=False, check_only=False) -> ScanJob | None:
        """
        실행 역할이 맡을 다음 작업을 잡아 RUNNING으로 바꿈

        Args:
            execution_role: 실행 역할 ('mixed'·'collector'·'control')
            collection_only: True면 발급 목록·메타데이터 수집과 알림이 가리킨 사람 다시 읽기만 접수한다.
            check_only: True면 연동 권한·AWS 역할 확인과 탐지 저장만 맡는다.

        Returns:
            ScanJob | None: 잡은 작업, 없거나 다른 worker가 먼저 잡았으면 None
        """
        from cremore.engine.operations.process_role_checker import job_predicate

        with self.engine.begin() as conn:
            # 전역인 것은 짧은 접수 트랜잭션뿐이다. 외부 I/O와 실행은 연결·lane마다 독립이다.
            Database.execute(conn, ADVISORY_XACT_LOCK_QUERY, {"key": 0x6372655F61646D})
            row = Database.execute(
                conn, _claim_job_query(job_predicate(scan_jobs, execution_role, collection_only=collection_only, check_only=check_only))
            ).first()
            if row is None:
                return None
            job_id = row[0]
            now = utc_now()
            # 원자적 claim: QUEUED → RUNNING은 worker 하나만 바꿀 수 있다.
            result = Database.execute(conn, CLAIM_JOB_QUERY, {"job_id": job_id, "started_at": now})
            if result.rowcount != 1:
                return None
            claimed = Database.first(conn, SELECT_JOB_QUERY, {"job_id": job_id})
            return to_model(ScanJob, dict(claimed))

    def complete_job(
        self,
        job_id: uuid.UUID,
        objects: int,
        findings: int,
        objects_failed: int = 0,
        coverage: dict | None = None,
    ) -> None:
        """
        작업을 SUCCEEDED로 끝냄(멈춤 요청을 받은 작업은 바꾸지 않는다)

        Args:
            job_id: 작업 ID
            objects: 읽은 객체 수
            findings: 찾은 finding 수
            objects_failed: 읽지 못한 객체 수
            coverage: 실행 집계
        """
        with self.engine.begin() as conn:
            from cremore.engine.store.source_coordinate_store import transform

            def scope():
                return conn.scalar(select(scan_jobs.c.connection_id).where(scan_jobs.c.id == job_id))

            coverage = transform(conn, scope, coverage, self.coordinate_settings)
            Database.execute(
                conn,
                COMPLETE_JOB_QUERY,
                {
                    "job_id": job_id,
                    "objects": objects,
                    "findings": findings,
                    "objects_failed": objects_failed,
                    "coverage": coverage,
                    "finished_at": utc_now(),
                },
            )
            _drop_spent_inputs(conn, job_id)

    def fail_job(self, job_id: uuid.UUID, error: str) -> None:
        """
        작업을 FAILED로 끝냄(멈춤 요청을 받은 작업은 바꾸지 않는다)

        Args:
            job_id: 작업 ID
            error: 오류 코드 (2000자까지 저장)
        """
        with self.engine.begin() as conn:
            Database.execute(
                conn,
                FAIL_JOB_QUERY,
                {"job_id": job_id, "error": error[:2000], "finished_at": utc_now()},
            )
            _drop_spent_inputs(conn, job_id)

    def get_job(self, job_id: uuid.UUID) -> ScanJob | None:
        """
        작업 하나

        Args:
            job_id: 작업 ID

        Returns:
            ScanJob | None: 작업, 없으면 None
        """
        with self.engine.connect() as conn:
            row = Database.first(conn, SELECT_JOB_QUERY, {"job_id": job_id})
            return to_model(ScanJob, dict(row)) if row else None

    def list_jobs(self, limit: int = JOB_LIST_LIMIT) -> list[ScanJob]:
        """
        최근 작업(최신 순)

        Args:
            limit: 최대 수

        Returns:
            list[ScanJob]: 작업 목록
        """
        with self.engine.connect() as conn:
            rows = Database.rows(conn, SELECT_RECENT_JOBS_QUERY, {"limit": limit})
            return [to_model(ScanJob, dict(r)) for r in rows]

    def scope_runs_for_connection(self, kind, connection_id, *, limit=JOB_SCOPE_RUN_LIMIT) -> list[ScanJob]:
        """
        연결 하나의 scope 실행 작업(최신 순)

        Args:
            kind: 연결 종류 (payload.connection_kind와 비교)
            connection_id: 연결 ID
            limit: 최대 수

        Returns:
            list[ScanJob]: scope 작업 목록
        """
        with self.engine.connect() as conn:
            return [to_model(ScanJob, dict(row)) for row in Database.rows(conn, SELECT_SCOPE_RUNS_QUERY,
                {"connection_kind": kind, "connection_id": str(connection_id), "limit": limit})]

    def connection_scan_summary(self, connection_id) -> dict:
        """
        연결의 콘텐츠 스캔 작업 수와 끝난 시각의 처음·마지막

        Args:
            connection_id: 연결 ID

        Returns:
            dict: {scan_count: 작업 수, first_scan_at: 가장 이른 끝난 시각, last_scan_at: 가장 늦은 끝난 시각}
        """
        with self.engine.connect() as conn:
            return dict(Database.first(conn, SELECT_CONNECTION_SCAN_SUMMARY_QUERY,
                                       {"connection_id": connection_id}))

    def scan_run_page(self, *, limit=JOB_RUN_PAGE_SIZE, offset=0, active_only=False, connection_ids=None,
                      recent_scans_only=False, findings_only=False, run_group=None, recent_failures_only=False, recent_only=False, q="", search_kinds=(), search_codes=(), states=(), services=()) -> dict:
        """
        전체 활성 작업 수와 별개로 실행 이력을 한 페이지씩 읽음

        Args:
            limit: 한 페이지 크기
            offset: 시작 위치
            active_only: True면 활성(QUEUED·RUNNING·CANCELLING) 작업만
            connection_ids: 이 연결(콘텐츠·SaaS·클라우드·수집 연결)의 작업만 (없으면 전체)
            recent_scans_only: 최근 7일 동안 생성된 콘텐츠 검사만 목록에 표시
            recent_failures_only: 최근 7일 실패·일부 완료만 목록에 표시
            recent_only: 작업 종류나 상태와 관계없이 최근 7일 이력만 표시

        Returns:
            dict: 작업 목록, 다음 페이지 위치, 연결 범위의 활성 작업 수와 최근 7일 탐지 건수
        """
        query, totals_query, facets = _scan_run_queries(limit, offset, active_only, connection_ids, recent_scans_only, recent_failures_only, q, search_kinds, search_codes=search_codes, recent_only=recent_only, findings_only=findings_only, run_group=run_group, states=states, services=services)
        with self.engine.connect() as conn:
            rows = Database.rows(conn, query)
            totals = dict(Database.execute(conn, totals_query).mappings().one())
            totals.update(_run_counts(Database.rows(conn, facets), run_group, states, services))
            page = rows[:limit]
            job_ids = [row["id"] for row in page if not row["cli"]]
            cli_ids = [row["id"] for row in page if row["cli"]]
            jobs = {row["id"]: to_model(ScanJob, row) for row in Database.rows(conn, select(scan_jobs).where(scan_jobs.c.id.in_(job_ids)))} if job_ids else {}
            uploads = {row["id"]: _customer_job(row) for row in Database.rows(conn, _customer_runs().where(coverage_runs.c.id.in_(cli_ids)))} if cli_ids else {}
        return {
            "items": [job for row in page if (job := (uploads if row["cli"] else jobs).get(row["id"])) is not None],
            "next_offset": offset + limit if len(rows) > limit else None,
            **totals, "last_finished_at": totals["last_completed_at"],
        }

    def customer_run(self, run_id):
        """고객 환경에서 업로드한 실행 하나. 일반 서버 작업과 같은 상세 화면에서 사용한다."""
        with self.engine.connect() as conn:
            row = Database.first(conn, _customer_runs().where(coverage_runs.c.id == run_id))
        return _customer_job(row) if row else None

    def job_queue_summary(self) -> dict:
        """
        잡히기를 기다리는 작업 수와 가장 오래 기다린 작업의 접수 시각

        Returns:
            dict: {queued: 대기 수, running: 실행·취소 중 수, oldest_queued_at: 가장 오래된 대기 작업의 접수 시각 또는 None}
        """
        with self.engine.connect() as conn:
            count, oldest, running, job_id, cancelling = Database.execute(conn, QUEUED_JOBS_SUMMARY_QUERY).one()
        return {"queued": int(count), "running": int(running), "oldest_queued_at": oldest,
                "oldest_queued_id": job_id, "cancelling": int(cancelling)}

    def active_finding_job(self, kind: str, finding_id) -> ScanJob | None:
        """
        최근 이력과 무관하게 정체성(종류·finding)으로 활성 작업을 찾음

        Args:
            kind: 작업 종류
            finding_id: finding ID

        Returns:
            ScanJob | None: 가장 오래된 활성 작업, 없으면 None
        """
        with self.engine.connect() as conn:
            row = Database.first(
                conn, SELECT_ACTIVE_FINDING_JOB_QUERY, {"kind": kind, "finding_id": str(finding_id)}
            )
            return to_model(ScanJob, dict(row)) if row else None

    def cancel_connection_jobs(self, connection_id) -> list[ScanJob]:
        """
        연결의 아직 대기 중인 작업을 모두 원자적으로 취소

        Args:
            connection_id: 연결 ID

        Returns:
            list[ScanJob]: 취소된 작업
        """
        with self.engine.begin() as conn:
            rows = Database.rows(
                conn,
                CANCEL_CONNECTION_JOBS_QUERY,
                {"target_connection_id": connection_id, "finished_at": utc_now()},
            )
            return [to_model(ScanJob, dict(row)) for row in rows]

    def latest_connection_jobs(
        self, kinds: tuple[str, ...], status: str
    ) -> dict[uuid.UUID, ScanJob]:
        """
        연결마다 이 종류·상태로 가장 최근에 끝난 작업

        Args:
            kinds: 작업 종류 목록
            status: 작업 상태 (예: 'SUCCEEDED')

        Returns:
            dict: {연결 ID: ScanJob}
        """
        with self.engine.connect() as conn:
            rows = Database.rows(
                conn, LATEST_CONNECTION_JOBS_QUERY, {"kinds": list(kinds), "status": status}
            )
        return {row["connection_id"]: to_model(ScanJob, dict(row)) for row in rows}

    def cancel_job(self, job_id: uuid.UUID) -> ScanJob | None:
        """
        아직 대기 중인 작업만 철회(CANCELLED)

        Args:
            job_id: 작업 ID

        Returns:
            ScanJob | None: 작업(그사이 RUNNING이 됐으면 그대로), 없으면 None
        """
        with self.engine.begin() as conn:
            # 아직 대기 중인 작업만 철회할 수 있다. claim은 상태에 대해 원자적이므로 그사이 RUNNING이 된 작업은 그대로 둔다.
            Database.execute(
                conn, CANCEL_QUEUED_JOB_QUERY, {"job_id": job_id, "finished_at": utc_now()}
            )
            _drop_spent_inputs(conn, job_id)
            row = Database.first(conn, SELECT_JOB_QUERY, {"job_id": job_id})
            return to_model(ScanJob, dict(row)) if row else None


def _drop_spent_inputs(conn, job_id) -> None:
    """
    끝난 작업(성공·실패·취소)의 다 쓴 입력 칸(SPENT_INPUTS)을 빈 목록으로 (같은 트랜잭션, 다른 종류·아직 안 끝난 작업은 그대로)

    Args:
        conn: 작업을 끝낸 트랜잭션의 연결
        job_id: 작업 ID
    """
    row = conn.execute(select(scan_jobs.c.kind, scan_jobs.c.status, scan_jobs.c.payload).where(scan_jobs.c.id == job_id)).first()
    spent = SPENT_INPUTS.get(row.kind, ()) if row is not None and row.status in _ENDED else ()
    if any((row.payload or {}).get(key) for key in spent):
        conn.execute(update(scan_jobs).where(scan_jobs.c.id == job_id).values(payload={**row.payload, **{key: [] for key in spent}}))


def job_lane(kind: str, payload: dict | None) -> str:
    """
    연결 실행 자리에서 콘텐츠 작업이 쓰는 lane(scan_jobs.lane)

    변경 이벤트 실행은 자기 lane을 받아 같은 연결의 긴 sweep을 기다리지 않는다. 그래도 runtime의 루트별 task 잠금이
    둘이 같은 bucket·저장소·페이지를 동시에 읽지 않게 한다. 모드는 runtime이 계획하는 대로 읽는다(없으면 BASELINE).
    변경 피드가 이력 재작성 뒤 요청하는 BASELINE 다시 읽기는 sweep처럼 루트 전체를 읽으므로 sweep lane에서 기다린다.

    Args:
        kind: 작업 종류
        payload: 작업 payload

    Returns:
        str: 'event'·'sweep', 이력 검사는 'history:<번호>'

    Examples:
        ('scope', {'trigger': 'EVENT', 'mode': 'DELTA'}) -> 'event'
        ('scope', {'trigger': 'EVENT'}) -> 'sweep'
    """
    payload = payload or {}
    if kind == "scope" and str(payload.get("mode", "")).upper() == "HISTORY":
        # 이력 검사는 지금 내용 검사(sweep)를 기다리지 않고 자기 자리에서 나란히 돈다(trigger_service.poll_history가 번호를 고른다).
        # 같은 루트를 함께 읽지 않는 것은 루트 task 잠금(lock_key)이 지킨다
        return str(payload.get("history_lane") or "history:0")
    event = (
        kind == "scope"
        and payload.get("trigger") == "EVENT"
        and str(payload.get("mode", "BASELINE")).upper() != "BASELINE"
    )
    return "event" if event else "sweep"
