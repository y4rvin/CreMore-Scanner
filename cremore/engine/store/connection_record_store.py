"""
SaaS·클라우드 중립 콘텐츠 연결 행과 연결 자격증명 확인의 완료 처리

1. 연결(connections): 만들기·조회·상태를 확인하며 바꾸기
2. 확인 기록부(connection_check_events): 작업·단계마다 한 번만 추가하는 추가 전용 기록
3. 확인 작업 종료(finish_credential_check): 작업 상태·연결 근거·TERMINAL 기록부 항목을 한 트랜잭션에서 끝낸다
"""

from __future__ import annotations

import datetime as _dt
import logging
import uuid

from sqlalchemy import (
    and_,
    bindparam,
    exists,
    func,
    insert,
    or_,
    select,
    update,
)
from sqlalchemy.dialects.postgresql import insert as pg_insert

from cremore.engine.model.domain_model import (
    Connection,
    ConnectionCheckEvent,
    ScanJob,
)
from cremore.engine.store.job_store import SELECT_JOB_QUERY
from cremore.engine.store.record_store import RecordStore, to_model, utc_now
from cremore.engine.store.schema import (
    UNSTARTED_CHECK_JOBS,
    connection_check_events,
    connections,
    scan_jobs,
)
from cremore.utils.database import Database

logger = logging.getLogger(__name__)

LOCK_CONNECTION_QUERY = (
    select(connections.c.id).where(connections.c.id == bindparam("connection_id")).with_for_update()
)

SELECT_CHECK_EVENT_QUERY = select(connection_check_events).where(
    connection_check_events.c.job_id == bindparam("job_id"),
    connection_check_events.c.stage == bindparam("stage"),
)

LATEST_CHECK_RECORDED_AT_QUERY = select(func.max(connection_check_events.c.recorded_at)).where(
    connection_check_events.c.connection_id == bindparam("connection_id")
)

INSERT_CHECK_EVENT_QUERY = pg_insert(connection_check_events).on_conflict_do_nothing(
    index_elements=[connection_check_events.c.job_id, connection_check_events.c.stage],
)  # 열은 매개변수로 받는다: 이벤트 필드

LOCK_JOB_QUERY = SELECT_JOB_QUERY.with_for_update()

SELECT_TERMINAL_CHECK_EVENT_QUERY = select(connection_check_events.c.id).where(
    connection_check_events.c.job_id == bindparam("job_id"),
    connection_check_events.c.stage == "TERMINAL",
)

LOCK_CHECKED_CONNECTION_QUERY = (
    select(
        connections.c.status,
        connections.c.secret_ref,
        connections.c.credential_evidence,
    )
    .where(connections.c.id == bindparam("connection_id"))
    .with_for_update()
)

FINISH_CHECK_JOB_QUERY = (
    update(scan_jobs)
    .where(scan_jobs.c.id == bindparam("job_id"))
    .values(
        status=bindparam("status"),
        finished_at=bindparam("finished_at"),
        error=bindparam("error"),
        objects=bindparam("objects"),
        findings=bindparam("findings"),
    )
)

SELECT_CHECK_EVENTS_QUERY = (
    select(connection_check_events)
    .where(connection_check_events.c.connection_id == bindparam("connection_id"))
    .order_by(connection_check_events.c.recorded_at.desc(), connection_check_events.c.id)
)

SELECT_CONNECTION_ID_BY_NAME_QUERY = select(connections.c.id).where(
    connections.c.provider == bindparam("provider"), connections.c.name == bindparam("name")
)

INSERT_CONNECTION_QUERY = insert(connections)  # 열은 매개변수로 받는다: 연결 필드

SELECT_CONNECTION_QUERY = select(connections).where(connections.c.id == bindparam("connection_id"))

SHARE_LOCK_CONNECTION_QUERY = SELECT_CONNECTION_QUERY.with_for_update(read=True)


def _pending_check_events_query(limit):
    """미처리 조건을 먼저 거른 뒤 대기·미실행 취소 작업만 잠근다(실행 중 행은 복구하지 않는다).
    시작 전 점검 작업만 담은 부분 색인(scan_jobs_unstarted_check)을 읽는다 — 끝난 작업이 쌓여도 폴링 비용이 늘지 않는다."""
    def recorded(stage):
        return exists(select(connection_check_events.c.id).where(
            connection_check_events.c.job_id == scan_jobs.c.id, connection_check_events.c.stage == stage))

    missing = or_(~recorded("REQUESTED"), and_(scan_jobs.c.status == "CANCELLED", ~recorded("TERMINAL")))
    return (select(scan_jobs).where(UNSTARTED_CHECK_JOBS, scan_jobs.c.status.in_(("QUEUED", "CANCELLED")), missing)
            .order_by(scan_jobs.c.created_at, scan_jobs.c.id).limit(limit).with_for_update(skip_locked=True))


def _request_event(job):
    """접수 때 저장한 스냅샷(요청자·원천 이름·시각 — queue_credential_check)으로 요청 기록을 만든다(기록시각은 저장소가 정한다)."""
    from cremore.engine.model.actor_model import actor_uuid

    requester = (job.payload or {}).get("requested_by")
    return ConnectionCheckEvent(connection_id=job.connection_id, job_id=job.id,
                                source_type=(job.payload or {}).get("source_type", ""), stage="REQUESTED",
                                job_status="QUEUED", requested_by=actor_uuid(str(requester)) if requester else None,
                                requested_at=job.created_at)


def _update_checked_connection_query(connection_id, changes, updated_at):
    """확인이 끝난 연결의 근거 필드를 바꾸는 UPDATE문(바꿀 열은 호출자가 정한다)"""
    return (
        update(connections)
        .where(connections.c.id == connection_id)
        .values(**changes, updated_at=updated_at)
    )


class ConnectionRecordStore:
    """SaaS·클라우드 중립 콘텐츠 연결 행과 자격증명 확인 완료를 소유하는 저장소"""

    def __init__(self, engine):
        self.engine = engine
        self.records = RecordStore(engine)

    def _record_check_event(self, conn, event: ConnectionCheckEvent) -> ConnectionCheckEvent:
        """확인 기록부 항목을 작업·단계마다 한 번만 추가(시각은 연결 안에서 단조 증가)"""
        values = event.model_dump(exclude={"id"})
        # 단계 시각 기록을 연결의 마지막 근거 갱신과 직렬화한다.
        Database.execute(
            conn, LOCK_CONNECTION_QUERY, {"connection_id": event.connection_id}
        ).first()
        existing = Database.first(
            conn, SELECT_CHECK_EVENT_QUERY, {"job_id": event.job_id, "stage": event.stage}
        )
        if existing:
            if existing["connection_id"] != event.connection_id:
                raise ValueError("credential check identity mismatch")
            return to_model(ConnectionCheckEvent, existing)
        latest = Database.scalar(
            conn, LATEST_CHECK_RECORDED_AT_QUERY, {"connection_id": event.connection_id}
        )
        stamp = event.recorded_at or utc_now()
        if latest is not None:
            if latest.tzinfo is None:
                latest = latest.replace(tzinfo=_dt.UTC)
            if stamp <= latest:
                stamp = latest + _dt.timedelta(microseconds=1)
        values.update(id=uuid.uuid4(), recorded_at=stamp)
        Database.execute(conn, INSERT_CHECK_EVENT_QUERY, values)
        row = (
            Database.execute(
                conn, SELECT_CHECK_EVENT_QUERY, {"job_id": event.job_id, "stage": event.stage}
            )
            .mappings()
            .one()
        )
        return to_model(ConnectionCheckEvent, row)

    def record_check_event(self, event: ConnectionCheckEvent) -> ConnectionCheckEvent:
        """
        연결 자격증명 확인 기록부에 항목 하나를 추가(같은 작업·단계는 기존 항목)

        Args:
            event: ConnectionCheckEvent

        Returns:
            ConnectionCheckEvent: 저장된(또는 이미 있던) 항목
        """
        with self.engine.begin() as conn:
            return self._record_check_event(conn, event)

    def record_check_request(self, job: ScanJob) -> ConnectionCheckEvent:
        """수집기가 접수한 작업의 요청 기록을 추가한다. 작업 잠금 뒤 연결 잠금을 잡는다."""
        with self.engine.begin() as conn:
            current = Database.first(conn, LOCK_JOB_QUERY, {"job_id": job.id})
            if current is None or current["kind"] != "credential-check":
                raise ValueError("credential check identity mismatch")
            return self._record_check_event(conn, _request_event(to_model(ScanJob, current)))

    def reconcile_check_events(self, limit: int = 100) -> int:
        """수집기가 대기·미실행 취소의 누락 단계를 제한된 묶음으로 멱등 기록한다."""
        if not 1 <= limit <= 100:
            raise ValueError("credential check reconciliation limit must be between 1 and 100")
        with self.engine.begin() as conn:
            rows = Database.rows(conn, _pending_check_events_query(limit))
            # 서로 다른 job 묶음이 같은 연결들을 포함할 수 있다. 모든 묶음에서 연결 잠금 순서도 맞춘다.
            rows.sort(key=lambda row: (str(row["connection_id"]), row["created_at"], str(row["id"])))
            for row in rows:
                job = to_model(ScanJob, dict(row))
                request = self._record_check_event(conn, _request_event(job))
                if job.status == "CANCELLED":
                    self._record_check_event(conn, request.model_copy(update={
                        "stage": "TERMINAL", "job_status": "CANCELLED", "outcome": "NOT_DISPATCHED",
                        "reason_code": "JOB_CANCELLED", "recorded_at": None}))
            return len(rows)

    def fail_credential_check(self, job: ScanJob, error: str) -> ScanJob:
        """
        실행 오류·임대 한도 종료를 작업 상태와 같은 트랜잭션의 마지막 원장 행으로 남긴다

        원장에 종료를 이어 쓸 수 없는 작업(이미 종료 기록이 있는 옛 작업, 실행 중이 아닌 작업, 지운 연결)은 원장 없이
        작업만 실패로 닫는다 — 여러 작업을 한 트랜잭션에서 닫는 마무리 묶음이 이 작업 하나 때문에 통째로 되돌아가 계속
        남지 않게.
        """
        with self.engine.begin() as conn:
            current = Database.first(conn, LOCK_JOB_QUERY, {"job_id": job.id})
            if current is None or current["kind"] != "credential-check":
                raise ValueError("credential check identity mismatch")
            claimed = Database.first(conn, SELECT_CHECK_EVENT_QUERY, {"job_id": job.id, "stage": "CLAIMED_FOR_CHECK"})
            event = _request_event(to_model(ScanJob, current)).model_copy(update={
                "stage": "TERMINAL", "job_status": "FAILED", "outcome": "UNCERTAIN" if claimed else "NOT_DISPATCHED",
                "reason_code": "JOB_FAILED"})
            try:
                with conn.begin_nested():
                    return self._finish_credential_check(conn, job, {}, event, error, current=current)
            except ValueError as exc:
                logger.warning("check job %s closed without a ledger row: %s", current["id"], exc)
            changes = {"status": "FAILED", "finished_at": utc_now(), "error": (error or "CHECK_FAILED")[:2000],
                       "objects": 0, "findings": 0}
            Database.execute(conn, FINISH_CHECK_JOB_QUERY, {"job_id": current["id"], **changes})
            return to_model(ScanJob, {**dict(current), **changes})

    def finish_credential_check(
        self,
        job: ScanJob,
        connection_changes: dict,
        event: ConnectionCheckEvent,
        error: str | None = None,
    ) -> ScanJob:
        """
        연결 자격증명 확인 작업을 마지막 기록부 항목과 함께 한 트랜잭션에서 끝냄

        연결 근거는 그 연결이 꺼지지 않았고 폐기되지 않았으며 작업이 확인한 비밀 참조가 그대로일 때만 바꾼다(같은 행
        잠금 아래 비교). 이미 끝난 작업은 그대로 돌려준다.

        Args:
            job: credential-check 작업
            connection_changes: 연결에 쓸 근거(credential_evidence·last_error·last_verified_at·status만)
            event: TERMINAL 단계 기록부 항목
            error: 실패 코드 (FAILED일 때만)

        Returns:
            ScanJob: 끝난 작업
        """
        with self.engine.begin() as conn:
            return self._finish_credential_check(conn, job, connection_changes, event, error)

    def _finish_credential_check(self, conn, job, connection_changes, event, error, *, current=None):
        """현재 트랜잭션에서 작업→연결 순서로 잠그고 상태·근거·원장을 함께 끝낸다(current: 호출자가 이미 잠가 읽은 작업 행)."""
        allowed_changes = {"credential_evidence", "last_error", "last_verified_at", "status"}
        if set(connection_changes) - allowed_changes:
            raise ValueError("unsupported credential check connection update")
        if current is None:
            current = Database.first(conn, LOCK_JOB_QUERY, {"job_id": job.id})
        if (
            current is None
            or current["kind"] != "credential-check"
            or event.stage != "TERMINAL"
            or event.job_id != current["id"]
            or event.connection_id != current["connection_id"]
        ):
            raise ValueError("credential check identity mismatch")
        if current["status"] in ("SUCCEEDED", "FAILED", "CANCELLED"):
            return to_model(ScanJob, current)
        expected = "QUEUED" if event.job_status == "CANCELLED" else "RUNNING"
        if current["status"] != expected:
            raise ValueError("credential check has incompatible job state")
        if event.job_status not in ("COMPLETED", "FAILED", "CANCELLED"):
            raise ValueError("invalid terminal credential check event")
        existing = Database.execute(
            conn, SELECT_TERMINAL_CHECK_EVENT_QUERY, {"job_id": job.id}
        ).first()
        if existing:
            raise ValueError("incomplete legacy credential check requires a new job")
        connection = Database.first(
            conn, LOCK_CHECKED_CONNECTION_QUERY, {"connection_id": current["connection_id"]}
        )
        if connection is None:
            raise ValueError("credential check connection missing")
        # 마지막 근거 쓰기와 같은 행 잠금 아래에서 비교한다.
        if (
            connection_changes
            and connection["status"] != "DISABLED"
            and not (connection["credential_evidence"] or {}).get("revoked_at")
            and connection["secret_ref"] == (current["payload"] or {}).get("secret_ref")
        ):
            Database.execute(
                conn,
                _update_checked_connection_query(
                    current["connection_id"], connection_changes, utc_now()
                ),
            )
        self._record_check_event(conn, event)
        status = {"COMPLETED": "SUCCEEDED", "FAILED": "FAILED", "CANCELLED": "CANCELLED"}[
            event.job_status
        ]
        if error is not None and status != "FAILED":
            raise ValueError("credential check error requires FAILED event")
        changes = {
            "status": status,
            "finished_at": utc_now(),
            "error": (error or "CHECK_FAILED")[:2000] if status == "FAILED" else None,
            "objects": 1 if status == "SUCCEEDED" else 0,
            "findings": 0,
        }
        Database.execute(conn, FINISH_CHECK_JOB_QUERY, {"job_id": current["id"], **changes})
        return to_model(ScanJob, {**dict(current), **changes})

    def list_check_events(self, connection_id: uuid.UUID) -> list[ConnectionCheckEvent]:
        """
        연결의 확인 기록부(최신 순)

        Args:
            connection_id: 연결 ID

        Returns:
            list[ConnectionCheckEvent]: 기록부 항목
        """
        with self.engine.connect() as conn:
            rows = Database.rows(conn, SELECT_CHECK_EVENTS_QUERY, {"connection_id": connection_id})
            return [to_model(ConnectionCheckEvent, dict(r)) for r in rows]

    def create_connection(self, connection: Connection) -> Connection:
        """
        콘텐츠 연결 만들기(같은 SaaS·클라우드·이름이 있으면 ValueError)

        Args:
            connection: Connection (비밀은 secret_ref 참조로만)

        Returns:
            Connection: 저장된 연결
        """
        with self.engine.begin() as conn:
            existing = Database.execute(
                conn,
                SELECT_CONNECTION_ID_BY_NAME_QUERY,
                {"provider": connection.provider, "name": connection.name},
            ).first()
            if existing is not None:
                raise ValueError(
                    f"connection {connection.provider}/{connection.name} already exists"
                )
            new_id = uuid.uuid4()
            now = utc_now()
            values = connection.model_dump(exclude={"id", "created_at", "updated_at"})
            values.update(id=new_id, created_at=now, updated_at=now)
            Database.execute(conn, INSERT_CONNECTION_QUERY, values)
            return to_model(Connection, values)

    def get_connection(
        self, connection_id: uuid.UUID, *, for_update: bool = False
    ) -> Connection | None:
        """
        콘텐츠 연결 하나(for_update면 공유 잠금)

        Args:
            connection_id: 연결 ID
            for_update: True면 FOR SHARE 잠금

        Returns:
            Connection | None: 연결, 없으면 None
        """
        # fencing된 저장소는 결과 트랜잭션이 끝날 때까지 이 잠금을 쥔다.
        query = SHARE_LOCK_CONNECTION_QUERY if for_update else SELECT_CONNECTION_QUERY
        with self.engine.begin() as conn:
            row = Database.first(conn, query, {"connection_id": connection_id})
            return to_model(Connection, row) if row else None

    def list_connections(self) -> list[Connection]:
        """
        모든 콘텐츠 연결(만든 최신 순)

        Returns:
            list[Connection]: 연결 목록
        """
        return self.records.list(connections, Connection)

    def update_connection(
        self, connection_id: uuid.UUID, *, expected_status: str | None = None, **changes
    ) -> Connection | None:
        """
        콘텐츠 연결 변경(expected_status를 주면 그 상태일 때만)

        Args:
            connection_id: 연결 ID
            expected_status: 호출자가 읽은 상태
            **changes: 바꿀 필드

        Returns:
            Connection | None: 바뀐 연결, 없거나 상태가 다르면 None
        """
        expected = {"status": expected_status} if expected_status is not None else None
        return self.records.update(
            connections, Connection, connection_id, changes, expected=expected
        )
