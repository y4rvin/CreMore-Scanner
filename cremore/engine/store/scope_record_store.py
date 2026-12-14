"""
스캔 선택 초안·scope 프로필·계획·멱등 트리거 영수증 저장소

1. 카탈로그 헤더와 예전 items JSON(save_catalog·get_catalog)
2. 프로필·초안·계획(create_*·get_*·update_*): 프로필은 판(version)을 비교하며 바꾼다
3. 계획으로 작업 만들기(consume_scope_plan·enqueue_triggered_scope·coalesce_scheduled_scope): 영수증(receipt_key)으로
   같은 트리거가 작업을 두 번 만들지 못하게 한다
4. 영수증 정리와 일정 칸 조회(prune_trigger_receipts·slot_receipt_state·slot_run_ended)
"""

from __future__ import annotations

import datetime as _dt
import uuid

from sqlalchemy import (
    Integer,
    and_,
    bindparam,
    delete,
    func,
    insert,
    or_,
    select,
    update,
)
from sqlalchemy.dialects.postgresql import insert as pg_insert

from cremore.config import (
    SCOPE_PROFILE_PAGE_SIZE,
    TRIGGER_RECEIPT_PRUNE_LIMIT,
)
from cremore.engine.model.domain_model import (
    JobStatus,
    ScanJob,
    ScopeCatalog,
    ScopePlan,
    ScopeProfile,
    SelectionDraft,
)
from cremore.engine.store.job_store import SELECT_JOB_QUERY, JobStore
from cremore.engine.store.record_store import RecordStore, to_model, utc_now
from cremore.engine.store.schema import (
    scan_jobs,
    scope_catalogs,
    scope_plans,
    scope_profiles,
    selection_drafts,
    trigger_receipts,
)
from cremore.engine.store.source_coordinate_store import transform
from cremore.utils.database import Database

SELECT_CATALOG_QUERY = select(scope_catalogs).where(
    scope_catalogs.c.kind == bindparam("kind"),
    scope_catalogs.c.connection_id == bindparam("connection_id"),
)



SELECT_SCOPE_PROFILES_QUERY = (
    select(scope_profiles)
    .where(
        scope_profiles.c.kind == bindparam("kind"),
        scope_profiles.c.connection_id == bindparam("connection_id"),
    )
    .order_by(scope_profiles.c.created_at)
)

SELECT_SLOT_RECEIPT_QUERY = (
    select(
        trigger_receipts.c.job_id,
        scan_jobs.c.status,
        scan_jobs.c.payload["slot_receipt"].as_string(),
        scan_jobs.c.payload["requested_by"].as_string(),
        scan_jobs.c.created_at,
    )
    .select_from(trigger_receipts.outerjoin(scan_jobs, scan_jobs.c.id == trigger_receipts.c.job_id))
    .where(trigger_receipts.c.receipt_key == bindparam("receipt_key"))
)

DELETE_REPLACED_RECEIPT_QUERY = delete(trigger_receipts).where(
    trigger_receipts.c.receipt_key == bindparam("receipt_key"),
    trigger_receipts.c.job_id == bindparam("replaces"),
)

SELECT_PRUNABLE_RECEIPTS_QUERY = (
    select(trigger_receipts.c.receipt_key)
    .join(scan_jobs, scan_jobs.c.id == trigger_receipts.c.job_id)
    .where(
        trigger_receipts.c.created_at < bindparam("before"),
        scan_jobs.c.status.in_(("SUCCEEDED", "FAILED", "CANCELLED")),
        func.coalesce(scan_jobs.c.payload["mode"].as_string(), "") != "POLICY_SWEEP",
        func.coalesce(scan_jobs.c.payload["trigger"].as_string(), "") != "POLICY_SWEEP",
    )
    .order_by(trigger_receipts.c.created_at, trigger_receipts.c.receipt_key)
    .limit(bindparam("limit", type_=Integer))
)

DELETE_RECEIPTS_QUERY = delete(trigger_receipts).where(
    trigger_receipts.c.receipt_key.in_(bindparam("keys", expanding=True))
)

LOCK_SCOPE_PLAN_QUERY = (
    select(scope_plans).where(scope_plans.c.id == bindparam("plan_id")).with_for_update()
)

SET_PLAN_JOB_QUERY = (
    update(scope_plans)
    .where(scope_plans.c.id == bindparam("plan_id"))
    .values(job_id=bindparam("job_id"))
)

INSERT_RECEIPT_QUERY = (
    pg_insert(trigger_receipts)
    .values(
        receipt_key=bindparam("receipt_key"),
        job_id=bindparam("job_id"),
        plan_id=bindparam("plan_id"),
        created_at=bindparam("created_at"),
    )
    .on_conflict_do_nothing()
)

INSERT_NEW_RECEIPT_QUERY = INSERT_RECEIPT_QUERY.returning(trigger_receipts.c.job_id)

SELECT_RECEIPT_JOB_QUERY = (
    select(scan_jobs)
    .join(trigger_receipts, trigger_receipts.c.job_id == scan_jobs.c.id)
    .where(trigger_receipts.c.receipt_key == bindparam("receipt_key"))
)

INSERT_SCOPE_PLAN_QUERY = insert(scope_plans)  # 열은 매개변수로 받는다: 계획 필드

SELECT_COALESCIBLE_SCOPE_RUN_QUERY = (
    select(scan_jobs)
    .where(
        scan_jobs.c.kind == "scope",
        scan_jobs.c.connection_id == bindparam("connection_id"),
        or_(
            scan_jobs.c.status == JobStatus.QUEUED.value,
            and_(
                scan_jobs.c.status.in_((JobStatus.RUNNING.value, JobStatus.SUCCEEDED.value)),
                scan_jobs.c.started_at >= bindparam("since"),
            ),
        ),
        scan_jobs.c.payload["profile_id"].as_string() == bindparam("profile_id"),
        scan_jobs.c.payload["profile_version"].as_integer() == bindparam("profile_version"),
        scan_jobs.c.payload["auth_revision"].as_string() == bindparam("auth_revision"),
        scan_jobs.c.payload["trigger"].as_string().in_(("BASELINE", "SCHEDULE")),
        func.coalesce(scan_jobs.c.payload["mode"].as_string(), "BASELINE").in_(
            bindparam("modes", expanding=True)
        ),
    )
    .order_by(scan_jobs.c.created_at)
    .limit(1)
)

SELECT_ACTIVE_SCOPE_RUNS_QUERY = (
    select(scan_jobs)
    .where(
        scan_jobs.c.kind == "scope",
        scan_jobs.c.connection_id == bindparam("connection_id"),
        scan_jobs.c.status.in_((JobStatus.QUEUED.value, JobStatus.RUNNING.value)),
        scan_jobs.c.payload["profile_id"].as_string() == bindparam("profile_id"),
        scan_jobs.c.payload["profile_version"].as_integer() == bindparam("profile_version"),
        func.coalesce(scan_jobs.c.payload["trigger"].as_string(), "BASELINE").in_(
            bindparam("triggers", expanding=True)
        ),
    )
    .order_by(scan_jobs.c.created_at.desc())
)


def _scheduled_profiles_query(full_scan_default):
    """일정이 있는 scope 프로필(설치 기본 전체 검사 주기가 있으면 주기를 정하지 않은 프로필도)"""
    scheduled = [scope_profiles.c.schedule_minutes > 0, scope_profiles.c.full_scan_minutes > 0]
    if full_scan_default > 0:
        scheduled.append(scope_profiles.c.full_scan_minutes.is_(None))
    return select(scope_profiles).where(or_(*scheduled))


def _scope_profiles_page_query(cursor, limit, bindable_only=False):
    """scope 프로필 keyset 페이지(다음이 있는지 알도록 한 행 더)"""
    query = select(scope_profiles).order_by(scope_profiles.c.id).limit(limit + 1)
    if bindable_only:
        query = query.where(scope_profiles.c.approved_at.is_not(None), scope_profiles.c.event_mode == "ENABLED")
    if cursor:
        query = query.where(scope_profiles.c.id > uuid.UUID(cursor))
    return query


class ScopeRecordStore:
    """스캔 선택 초안·scope 프로필·계획·멱등 트리거 영수증을 소유하는 저장소"""

    def __init__(self, engine, coordinate_settings=None):
        self.engine = engine
        self.coordinate_settings = coordinate_settings
        self.records = RecordStore(engine)


    def get_catalog(self, kind: str, connection_id: uuid.UUID) -> ScopeCatalog | None:
        """
        카탈로그 헤더와 예전 items JSON

        Args:
            kind: 카탈로그 종류
            connection_id: 연결 ID

        Returns:
            ScopeCatalog | None: 카탈로그, 없으면 None
        """
        with self.engine.connect() as conn:
            row = Database.first(
                conn, SELECT_CATALOG_QUERY, {"kind": kind, "connection_id": connection_id}
            )
            return to_model(ScopeCatalog, dict(row)) if row else None

    def create_scope_profile(self, profile: ScopeProfile) -> ScopeProfile:
        """
        scope 프로필 만들기

        Args:
            profile: ScopeProfile

        Returns:
            ScopeProfile: 저장된 프로필
        """
        with self.engine.begin() as conn:
            fields = transform(conn, profile.connection_id, {"selected_roots": profile.selected_roots}, self.coordinate_settings)
            return self.records.create(scope_profiles, ScopeProfile, profile.model_copy(update=fields), connection=conn)

    def list_scope_profiles(self, kind: str, connection_id: uuid.UUID) -> list[ScopeProfile]:
        """
        연결의 scope 프로필(만든 순서)

        Args:
            kind: 카탈로그 종류
            connection_id: 연결 ID

        Returns:
            list[ScopeProfile]: 프로필 목록
        """
        with self.engine.connect() as conn:
            rows = Database.rows(
                conn, SELECT_SCOPE_PROFILES_QUERY, {"kind": kind, "connection_id": connection_id}
            )
            return [to_model(ScopeProfile, dict(r)) for r in rows]

    def get_scope_profile(self, profile_id: uuid.UUID) -> ScopeProfile | None:
        """
        scope 프로필 하나

        Args:
            profile_id: 프로필 ID

        Returns:
            ScopeProfile | None: 프로필, 없으면 None
        """
        return self.records.get(scope_profiles, ScopeProfile, profile_id)

    def update_scope_profile(
        self, profile_id: uuid.UUID, *, expected_version: int | None = None, **changes
    ) -> ScopeProfile | None:
        """
        scope 프로필 변경(expected_version을 주면 그 판일 때만)

        Args:
            profile_id: 프로필 ID
            expected_version: 호출자가 읽은 판
            **changes: 바꿀 필드

        Returns:
            ScopeProfile | None: 바뀐 프로필, 없거나 판이 다르면 None
        """
        expected = {"version": expected_version} if expected_version is not None else None
        if "selected_roots" in changes:
            with self.engine.begin() as conn:
                cid = conn.scalar(select(scope_profiles.c.connection_id).where(scope_profiles.c.id == profile_id))
                if cid is None:
                    return None
                changes = transform(conn, cid, changes, self.coordinate_settings)
                return self.records.update(scope_profiles, ScopeProfile, profile_id, changes, expected=expected, connection=conn)
        return self.records.update(scope_profiles, ScopeProfile, profile_id, changes, expected=expected)

    def create_draft(self, draft: SelectionDraft) -> SelectionDraft:
        """
        선택 초안 만들기

        Args:
            draft: SelectionDraft

        Returns:
            SelectionDraft: 저장된 초안
        """
        with self.engine.begin() as conn:
            fields = transform(conn, draft.connection_id, {"query": draft.query}, self.coordinate_settings)
            return self.records.create(selection_drafts, SelectionDraft, draft.model_copy(update=fields), connection=conn)

    def get_draft(self, draft_id: uuid.UUID) -> SelectionDraft | None:
        """
        선택 초안 하나

        Args:
            draft_id: 초안 ID

        Returns:
            SelectionDraft | None: 초안, 없으면 None
        """
        return self.records.get(selection_drafts, SelectionDraft, draft_id)

    def update_draft(self, draft_id: uuid.UUID, **changes) -> SelectionDraft | None:
        """
        선택 초안 변경

        Args:
            draft_id: 초안 ID
            **changes: 바꿀 필드

        Returns:
            SelectionDraft | None: 바뀐 초안, 없으면 None
        """
        return self.records.update(selection_drafts, SelectionDraft, draft_id, changes)

    def create_plan(self, plan: ScopePlan) -> ScopePlan:
        """
        scope 계획 만들기

        Args:
            plan: ScopePlan

        Returns:
            ScopePlan: 저장된 계획
        """
        with self.engine.begin() as conn:
            fields = {key: getattr(plan, key) for key in ("resources", "roots", "rescan_target")}
            saved = plan.model_copy(update=transform(conn, plan.connection_id, fields, self.coordinate_settings))
            return self.records.create(scope_plans, ScopePlan, saved, connection=conn)

    def get_plan(self, plan_id: uuid.UUID) -> ScopePlan | None:
        """
        scope 계획 하나

        Args:
            plan_id: 계획 ID

        Returns:
            ScopePlan | None: 계획, 없으면 None
        """
        return self.records.get(scope_plans, ScopePlan, plan_id)

    def update_plan(self, plan_id: uuid.UUID, **changes) -> ScopePlan | None:
        """
        scope 계획 변경

        Args:
            plan_id: 계획 ID
            **changes: 바꿀 필드

        Returns:
            ScopePlan | None: 바뀐 계획, 없으면 None
        """
        return self.records.update(scope_plans, ScopePlan, plan_id, changes)

    def list_scheduled_profiles(self, full_scan_default: int = 0) -> list[ScopeProfile]:
        """
        일정이 돌리는 프로필: 자기 주기가 있거나, 설치에 전체 검사 기본 주기가 있을 때 주기를 정하지 않은 것

        Args:
            full_scan_default: 설치의 전체 검사 기본 주기(분), 0이면 없음

        Returns:
            list[ScopeProfile]: 프로필 목록
        """
        query = _scheduled_profiles_query(full_scan_default)
        with self.engine.connect() as conn:
            return [to_model(ScopeProfile, row) for row in Database.execute(conn, query).mappings()]

    def list_scope_profiles_page(
        self, cursor: str | None = None, limit: int = SCOPE_PROFILE_PAGE_SIZE, *, bindable_only: bool = False
    ) -> tuple[list[ScopeProfile], str | None]:
        """
        scope 프로필 keyset 페이지(ID 순)

        Args:
            cursor: 이전 페이지의 다음 cursor (없으면 처음부터)
            limit: 페이지 크기 (1~1000)
            bindable_only: 승인되었고 변경 검사에 사용할 수 있는 프로필만 조회

        Returns:
            tuple: (프로필 목록, 다음 cursor 또는 None)
        """
        limit = max(1, min(int(limit), 1000))
        query = _scope_profiles_page_query(cursor, limit, bindable_only)
        with self.engine.connect() as conn:
            rows = Database.rows(conn, query)
        return [to_model(ScopeProfile, r) for r in rows[:limit]], str(rows[limit - 1]["id"]) if len(
            rows
        ) > limit else None

    def _slot_receipt_row(self, key: str):
        """일정 칸 영수증이 가리키는 실행의 (job_id, status, slot_receipt, requested_by, created_at), 없으면 None"""
        with self.engine.connect() as conn:
            return Database.execute(conn, SELECT_SLOT_RECEIPT_QUERY, {"receipt_key": key}).first()

    def slot_receipt_state(self, key: str, begins: _dt.datetime) -> tuple[bool, uuid.UUID | None]:
        """
        일정 칸이 이미 답을 받았는지

        Args:
            key: 칸 영수증 키
            begins: 칸 시작 시각

        Returns:
            tuple: (답했으면 True, 다시 열린 칸이면 바꿀 끝난 실행 ID)
        """
        row = self._slot_receipt_row(key)
        if row is None:
            return False, None
        if receipt_reopens(key, begins, *row[1:]):
            return False, row[0]
        return True, None


    @staticmethod
    def _swap_receipt(conn, receipt_key: str, replaces: uuid.UUID | None) -> None:
        """
        다시 열린 칸의 영수증을, 아직 replaces(끝난 실행)를 가리킬 때만 새 영수증을 넣는 트랜잭션에서 지움

        다른 복제본이 먼저 바꿨으면 다른 job_id가 남아 있으므로 여기서는 아무것도 지우지 않고 뒤따르는 insert가 충돌한다.
        worker 역할이 영수증에 할 수 있는 일은 없을 때 넣기와 지우기뿐이다.
        """
        if replaces is not None:
            Database.execute(
                conn,
                DELETE_REPLACED_RECEIPT_QUERY,
                {"receipt_key": receipt_key, "replaces": replaces},
            )

    def prune_trigger_receipts(self, before: _dt.datetime, limit: int = TRIGGER_RECEIPT_PRUNE_LIMIT) -> int:
        """
        before 전에 만든, 끝난 작업의 트리거 영수증 정리(POLICY_SWEEP 작업의 영수증은 남김)

        Args:
            before: 이 시각 전 영수증 (시간대 필수)
            limit: 한 번에 지울 최대 수 (1~10000)

        Returns:
            int: 지운 수
        """
        if before.tzinfo is None:
            raise ValueError("receipt retention requires a timezone")
        with self.engine.begin() as conn:
            keys = list(
                Database.execute(
                    conn,
                    SELECT_PRUNABLE_RECEIPTS_QUERY,
                    {"before": before, "limit": max(1, min(int(limit), 10000))},
                ).scalars()
            )
            if not keys:
                return 0
            return Database.execute(conn, DELETE_RECEIPTS_QUERY, {"keys": keys}).rowcount

    def _scope_job(self, conn, job, plan_id, *, job_id=None):
        """계획 ID를 payload에 담은 scope 작업을 QUEUED로 넣음"""
        now = utc_now()
        values = {
            "id": job_id or uuid.uuid4(),
            "kind": "scope",
            "status": "QUEUED",
            "payload": transform(conn, job.connection_id, {**job.payload, "plan_id": str(plan_id)}, self.coordinate_settings),
            "connection_id": job.connection_id,
            "objects": 0,
            "findings": 0,
            "objects_failed": 0,
            "created_at": now,
        }
        JobStore(self.engine).insert_job(conn, values)
        return to_model(ScanJob, values)

    def consume_scope_plan(
        self, plan_id: uuid.UUID, expected_version: int, job: ScanJob
    ) -> tuple[ScanJob, bool]:
        """
        scope 계획으로 작업을 한 번만 만듦(계획을 잠그고, 이미 만들었으면 그 작업)

        판이 다르거나 실행할 수 없거나 만료된 계획은 SCOPE_PLAN_STALE로 거절한다.

        Args:
            plan_id: 계획 ID
            expected_version: 호출자가 읽은 프로필 판
            job: 만들 scope 작업 (같은 연결)

        Returns:
            tuple: (작업, 새로 만들었으면 True)
        """
        with self.engine.begin() as conn:
            plan = Database.first(conn, LOCK_SCOPE_PLAN_QUERY, {"plan_id": plan_id})
            if plan is None or plan["profile_version"] != expected_version:
                raise ValueError("SCOPE_PLAN_STALE")
            if job.kind != "scope" or job.connection_id != plan["connection_id"]:
                raise ValueError("SCOPE_PLAN_JOB_MISMATCH")
            if plan["job_id"] is not None:
                existing = Database.first(conn, SELECT_JOB_QUERY, {"job_id": plan["job_id"]})
                if existing is None:
                    raise ValueError("SCOPE_PLAN_JOB_MISSING")
                return to_model(ScanJob, existing), False
            expiry = plan["expires_at"]
            if expiry is not None and expiry.tzinfo is None:
                expiry = expiry.replace(tzinfo=_dt.UTC)
            if not plan["executable"] or (expiry is not None and expiry <= utc_now()):
                raise ValueError("SCOPE_PLAN_STALE")
            queued = self._scope_job(conn, job, plan_id)
            Database.execute(conn, SET_PLAN_JOB_QUERY, {"plan_id": plan_id, "job_id": queued.id})
            return queued, True

    def enqueue_triggered_scope(
        self, plan: ScopePlan, job: ScanJob, receipt_key: str, replaces: uuid.UUID | None = None
    ) -> tuple[ScanJob, bool]:
        """
        트리거(일정·이벤트) 한 번에 계획과 scope 작업을 영수증과 함께 한 번만 만듦

        같은 영수증이 이미 있으면 그 작업을 돌려준다. replaces를 주면 다시 열린 칸의 끝난 실행 영수증을 바꾼다.

        Args:
            plan: 저장할 ScopePlan
            job: 만들 scope 작업 (같은 연결)
            receipt_key: 64자 소문자 16진수 영수증 키
            replaces: 바꿀 끝난 실행 ID

        Returns:
            tuple: (작업, 새로 만들었으면 True)
        """
        if len(receipt_key) != 64 or any(c not in "0123456789abcdef" for c in receipt_key):
            raise ValueError("INVALID_TRIGGER_RECEIPT")
        if job.kind != "scope" or job.connection_id != plan.connection_id:
            raise ValueError("SCOPE_PLAN_JOB_MISMATCH")
        with self.engine.begin() as conn:
            plan_id, job_id = plan.id or uuid.uuid4(), uuid.uuid4()
            self._swap_receipt(conn, receipt_key, replaces)
            inserted = Database.execute(
                conn,
                INSERT_NEW_RECEIPT_QUERY,
                {
                    "receipt_key": receipt_key,
                    "job_id": job_id,
                    "plan_id": plan_id,
                    "created_at": utc_now(),
                },
            ).scalar_one_or_none()
            if inserted is None:
                original = (
                    Database.execute(conn, SELECT_RECEIPT_JOB_QUERY, {"receipt_key": receipt_key})
                    .mappings()
                    .one()
                )
                return to_model(ScanJob, original), False
            values = plan.model_dump(exclude={"id", "created_at", "updated_at", "job_id"})
            values = transform(conn, plan.connection_id, values, self.coordinate_settings)
            values.update(id=plan_id, job_id=job_id, created_at=utc_now())
            Database.execute(conn, INSERT_SCOPE_PLAN_QUERY, values)
            return self._scope_job(conn, job, plan_id, job_id=job_id), True

    def coalesce_scheduled_scope(
        self,
        receipt_key: str,
        profile: ScopeProfile,
        auth_revision: str,
        modes: tuple[str, ...],
        since: _dt.datetime,
        replaces: uuid.UUID | None = None,
    ) -> ScanJob | None:
        """
        일정 칸을 이 승인(profile 판·auth_revision)의 기존 전체 범위 실행으로 답함

        modes 중 하나인 일정 실행이나 관리자 실행(이벤트·재검사·이어 하기 실행은 아님)이 아직 QUEUED이거나 칸 시작
        (since) 이후 시작했고 실패하지 않았으면, 칸 영수증이 그 실행을 가리키게 한다. 영수증이 아직 replaces(다시 열린
        칸의 끝난 실행)를 가리키면 바꾼다.

        Args:
            receipt_key: 64자 소문자 16진수 영수증 키
            profile: ScopeProfile
            auth_revision: 인증 revision
            modes: 받아들일 실행 모드 (예: ('BASELINE',))
            since: 칸 시작 시각
            replaces: 바꿀 끝난 실행 ID

        Returns:
            ScanJob | None: 답으로 쓴 작업, 없으면 None
        """
        if len(receipt_key) != 64 or any(c not in "0123456789abcdef" for c in receipt_key):
            raise ValueError("INVALID_TRIGGER_RECEIPT")
        with self.engine.begin() as conn:
            row = Database.first(
                conn,
                SELECT_COALESCIBLE_SCOPE_RUN_QUERY,
                {
                    "connection_id": profile.connection_id,
                    "since": since,
                    "profile_id": str(profile.id),
                    "profile_version": profile.version,
                    "auth_revision": auth_revision,
                    "modes": list(modes),
                },
            )
            if row is None:
                return None
            self._swap_receipt(conn, receipt_key, replaces)
            Database.execute(
                conn,
                INSERT_RECEIPT_QUERY,
                {
                    "receipt_key": receipt_key,
                    "job_id": row["id"],
                    "plan_id": uuid.UUID(row["payload"]["plan_id"]),
                    "created_at": utc_now(),
                },
            )
            return to_model(ScanJob, row)

    def active_scope_runs(
        self, connection_id: uuid.UUID, profile_id: str, profile_version: int,
        triggers: tuple[str, ...] = ("BASELINE", "SCHEDULE"),
    ) -> list[ScanJob]:
        """
        연결에서 이 프로필 판의 대기·실행 중인 실행(기본은 전체 범위의 BASELINE·SCHEDULE, 트리거가 없으면 BASELINE), 최신 순

        Args:
            connection_id: 연결 ID
            profile_id: 프로필 ID 문자열
            profile_version: 프로필 판
            triggers: 찾을 실행 트리거 (예: 이력 검사는 ("HISTORY",))

        Returns:
            list[ScanJob]: 작업 목록
        """
        with self.engine.connect() as conn:
            rows = Database.rows(
                conn,
                SELECT_ACTIVE_SCOPE_RUNS_QUERY,
                {
                    "connection_id": connection_id,
                    "profile_id": profile_id,
                    "profile_version": profile_version,
                    "triggers": list(triggers),
                },
            )
        return [to_model(ScanJob, row) for row in rows]


def receipt_reopens(
    key: str,
    begins: _dt.datetime,
    status: str | None,
    slot_receipt: str | None,
    requested_by: str | None,
    created_at: _dt.datetime | None,
) -> bool:
    """
    일정 칸 영수증 key가 더는 그 칸(begins에 시작)의 답이 아닌지

    영수증이 칸을 합쳐 넣은 다른 실행(관리자 실행이나 다른 칸의 일정 실행)을 가리키는데 그 실행이 CANCELLED·FAILED로
    끝났으면 다시 연다. 일정이 이 칸을 위해 넣은 실행은 어떻게 끝났든 칸을 소비하므로, 운영자가 취소해도 그 칸은
    건너뛴다. 그런 실행은 payload의 slot_receipt가 key이거나, 그 필드가 생기기 전의 일정 실행으로 칸 안에서 넣은
    것이다(앞 칸에서 넣은 것은 그 칸의 실행이다).

    Args:
        key: 칸 영수증 키
        begins: 칸 시작 시각
        status: 영수증이 가리키는 작업 상태
        slot_receipt: 그 작업 payload의 slot_receipt
        requested_by: 그 작업 payload의 requested_by
        created_at: 그 작업의 생성 시각

    Returns:
        bool: 다시 열어야 하면 True
    """
    own = slot_receipt == key or (
        slot_receipt is None
        and requested_by == "schedule"
        and created_at is not None
        and created_at >= begins
    )
    return status in (JobStatus.CANCELLED.value, JobStatus.FAILED.value) and not own
