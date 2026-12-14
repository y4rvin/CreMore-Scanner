"""
기존 DB 위의 lease 기반 루트 작업(task)과 트랜잭션으로 fencing한 관측 저장

1. 부모 작업 잡기(seed_next_job): 작업을 잡는 트랜잭션에서 계획(PLAN) task도 넣어 lease 없는 계획 공백을 없앰
2. task 넣기(enqueue): 실행·루트·시작 키마다 task 하나(같은 키를 다시 넣으면 같은 task, 범위가 바뀌면 거절)
    2-1. 변경 이벤트(EVENT) task는 루트마다 대기 중인 하나로 합치고 debounce·최대 지연 안에서 시작 시각을 정한다
3. task 잡기(claim): lease가 끝난 task를 회수하고 멈춘 실행의 대기 task를 취소한 뒤, lock_key·연결 잠금이 빈 후보를
   실행 사이에 공정하게 고름
4. 실행 중 쓰기: heartbeat·checkpoint·finish·fail·defer·fenced는 모두 lease 토큰을 확인한다
    4-1. lease가 끝났거나 다른 실행이 가져갔거나 부모 실행이 멈췄으면 LeaseLost로 아무것도 쓰지 않는다
5. 부모 작업 후보(finalization_batch): 마무리할 후보를 같은 트랜잭션에서 잠그고 서비스에 제공

lease와 속도 조절은 worker 호스트 시계가 아니라 DB 시계(clock_timestamp)를 쓴다.
"""
from __future__ import annotations

import hashlib
import logging
import uuid
from contextlib import contextmanager
from copy import deepcopy
from datetime import UTC, datetime, timedelta

from sqlalchemy import (
    Uuid,
    and_,
    bindparam,
    exists,
    func,
    or_,
    select,
    text,
    update,
)
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import IntegrityError

from cremore.config import (
    EVENT_DEBOUNCE_SECONDS,
    EVENT_MAX_DELAY_SECONDS,
    TASK_CLAIM_CANDIDATES,
    TASK_DEFER_SECONDS,
    TASK_ENQUEUE_ATTEMPTS,
    TASK_FINALIZE_LIMIT,
    TASK_LEASE_SECONDS,
    TASK_MAX_ATTEMPTS,
)
from cremore.engine.coverage import JOB_KIND as COVERAGE_JOB_KIND
from cremore.engine.coverage import METADATA_JOB_KIND
from cremore.engine.detection.coordinate_engine import protected
from cremore.engine.model.task_state_engine import public_collection_progress, safe_task_state
from cremore.engine.store.schema import (
    CANCELLING_JOB_STATUS,
    QUEUED_JOB_STATUS,
    RUNNING_JOB_STATUS,
    scan_jobs,
    scan_task_memberships,
    scan_tasks,
)
from cremore.engine.store.source_coordinate_store import transform
from cremore.engine.store.transaction import bind_repository
from cremore.utils.database import Database
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

# 실행의 task가 시작·재개·쓰기를 하면 안 되는 부모 작업 상태
STOPPED_RUN_STATUSES = ("CANCELLING", "CANCELLED")

SELECT_TASK_QUERY = select(scan_tasks).where(scan_tasks.c.id == bindparam("task_id"))
SELECT_TASK_FOR_UPDATE_QUERY = SELECT_TASK_QUERY.with_for_update()
SELECT_RUN_STATUS_QUERY = select(scan_jobs.c.status).where(scan_jobs.c.id == bindparam("run_id"))
SELECT_RUN_STATUS_FOR_SHARE_QUERY = SELECT_RUN_STATUS_QUERY.with_for_update(read=True)
SELECT_MEMBER_TASK_ID_QUERY = select(scan_task_memberships.c.task_id).where(
    scan_task_memberships.c.run_id == bindparam("run_id"), scan_task_memberships.c.root_id == bindparam("root_id"),
    scan_task_memberships.c.start_key == bindparam("start_key"))
# task의 모든 열을 열 이름과 같은 매개변수로 받는다.
INSERT_TASK_QUERY = pg_insert(scan_tasks).on_conflict_do_nothing().returning(scan_tasks)
INSERT_MEMBERSHIP_QUERY = pg_insert(scan_task_memberships).on_conflict_do_nothing()
SELECT_PENDING_EVENT_FOR_UPDATE_QUERY = select(scan_tasks).where(
    scan_tasks.c.root_id == bindparam("root_id"), scan_tasks.c.status == "QUEUED",
    scan_tasks.c.kind == "EVENT").with_for_update()
# UPDATE는 SET 값에 열 이름을 쓰므로 거르는 bind 이름은 따로 둔다.
MOVE_MEMBERSHIPS_QUERY = update(scan_task_memberships).where(
    scan_task_memberships.c.task_id == bindparam("from_task_id")).values(
    task_id=bindparam("to_task_id", type_=Uuid))
TRY_CONNECTION_LOCK_QUERY = text("SELECT pg_try_advisory_xact_lock(:namespace, :key)")
SELECT_RUN_TASKS_QUERY = select(scan_tasks).where(scan_tasks.c.run_id == bindparam("run_id"))
SELECT_RUN_TASKS_FOR_UPDATE_QUERY = select(scan_tasks).where(scan_tasks.c.run_id == bindparam("run_id")).order_by(
    scan_tasks.c.id).with_for_update()
SELECT_RUN_MEMBER_TASKS_QUERY = select(scan_tasks).where(scan_tasks.c.id.in_(
    select(scan_task_memberships.c.task_id).where(scan_task_memberships.c.run_id == bindparam("run_id")))).order_by(
    scan_tasks.c.created_at, scan_tasks.c.id)


def _cancel_stopped_tasks_query(now, execution_role, collection_only=False, check_only=False):
    """멈춘 실행(실행 역할이 맡는 것)의 대기 task를 CANCELLED로 바꾸는 조회문"""
    changes = {"status": "CANCELLED", "token": None, "lease_until": None, "finished_at": now}
    from cremore.engine.operations.process_role_checker import job_predicate
    stopped = select(scan_jobs.c.id).where(scan_jobs.c.status.in_(STOPPED_RUN_STATUSES),
                                           job_predicate(scan_jobs, execution_role, collection_only=collection_only, check_only=check_only))
    return update(scan_tasks).where(scan_tasks.c.status == "QUEUED", scan_tasks.c.run_id.in_(stopped)).values(**changes)


def _update_task_query(task_id, changes):
    return update(scan_tasks).where(scan_tasks.c.id == task_id).values(**changes)


def _conflicting_task_query(kind, run_id, root_id, start_key):
    """넣으려다 충돌한 task 조회문(EVENT는 같은 루트의 대기 EVENT task도, FOR UPDATE)"""
    if kind == "EVENT":
        predicate = or_(and_(scan_tasks.c.root_id == root_id, scan_tasks.c.kind == "EVENT", scan_tasks.c.status == "QUEUED"),
            and_(scan_tasks.c.run_id == run_id, scan_tasks.c.root_id == root_id, scan_tasks.c.start_key == start_key))
    else:
        predicate = and_(scan_tasks.c.run_id == run_id, scan_tasks.c.root_id == root_id, scan_tasks.c.start_key == start_key)
    return select(scan_tasks).where(predicate).with_for_update()


def _expired_tasks_query(now, run_predicate):
    """lease가 끝난 RUNNING task 최대 100개(다른 worker가 잠근 행은 건너뜀)"""
    return select(scan_tasks).where(scan_tasks.c.status == "RUNNING", scan_tasks.c.lease_until <= now,
                                    run_predicate).limit(100).with_for_update(skip_locked=True)


def _claim_candidates_query(now, run_id, execution_role, collection_only=False, check_only=False):
    """지금 잡을 수 있는 대기 task 후보 16개(lock_key·연결 배타 잠금이 비어 있는 것, FOR UPDATE SKIP LOCKED)"""
    # 실행 사이에 공정하게: 같은 우선순위에서는 실행 중 task가 적은 실행이 먼저다. 그래서 오래된 실행의 많은 루트가
    # 모든 runner를 차지하는 동안 다른 연결의 새 실행이 기다리지 않는다. 동률이면 준비된 시각 순서다.
    # 회차를 양보한 작업은 기존 대기 작업 뒤에 서야 실행기가 하나여도 특정 수집이 독점하지 않는다.
    running = scan_tasks.alias("running_root")
    # RUNNING 행은 적으므로(runner마다 하나) 실행별로 한 번 세는 비용이 작고 색인도 필요 없다.
    busy = scan_tasks.alias("running_run")
    load = (select(busy.c.run_id, func.count().label("running")).where(busy.c.status == "RUNNING")
            .group_by(busy.c.run_id).subquery("run_load"))
    query = select(scan_tasks).select_from(scan_tasks.outerjoin(load, load.c.run_id == scan_tasks.c.run_id)).where(
        scan_tasks.c.status == "QUEUED", scan_tasks.c.available_at <= now,
        ~exists(select(running.c.id).where(running.c.lock_key == scan_tasks.c.lock_key, running.c.status == "RUNNING")))
    query = query.where(~exists(select(running.c.id).where(
        running.c.status == "RUNNING", running.c.connection_lock == scan_tasks.c.connection_lock,
        or_(running.c.exclusive_connection.is_(True), scan_tasks.c.exclusive_connection.is_(True)))))
    if run_id is not None:
        query = query.where(scan_tasks.c.id.in_(select(scan_task_memberships.c.task_id).where(
            scan_task_memberships.c.run_id == run_id)))
    from cremore.engine.operations.process_role_checker import job_predicate
    query = query.where(scan_tasks.c.run_id.in_(select(scan_jobs.c.id).where(
        job_predicate(scan_jobs, execution_role, collection_only=collection_only, check_only=check_only))))
    # OF scan_tasks: 후보 행만 잠근다. 묶어 센 load는 잠글 수도 없고 잠글 필요도 없다.
    return (query.order_by(scan_tasks.c.priority.desc(), func.coalesce(load.c.running, 0), scan_tasks.c.available_at, scan_tasks.c.created_at,
                           scan_tasks.c.id).limit(TASK_CLAIM_CANDIDATES).with_for_update(skip_locked=True, of=scan_tasks))


def _connection_conflict_query(connection_lock, exclusive_connection):
    """같은 연결 잠금으로 RUNNING인 task가 충돌하는지(배타 task면 모든 task, 아니면 배타 task만)"""
    query = select(scan_tasks.c.id).where(scan_tasks.c.status == "RUNNING",
        scan_tasks.c.connection_lock == connection_lock)
    if not exclusive_connection:
        query = query.where(scan_tasks.c.exclusive_connection.is_(True))
    return query.limit(1)


def _waiting_event_query(lock_key, now, skip):
    """같은 lock_key로 지금 시작할 수 있는 대기 EVENT task 하나(skip은 뺀다)"""
    query = select(scan_tasks.c.id).where(scan_tasks.c.status == "QUEUED", scan_tasks.c.kind == "EVENT",
                                          scan_tasks.c.lock_key == lock_key, scan_tasks.c.available_at <= now)
    if skip is not None:
        query = query.where(scan_tasks.c.id != uuid.UUID(str(skip)))
    return query.order_by(scan_tasks.c.priority.desc(), scan_tasks.c.created_at, scan_tasks.c.id).limit(1)


def _finalizable_jobs_query(terminal, limit, execution_role):
    """소속 task가 모두 끝난 RUNNING·CANCELLING 부모 작업(task 없이 멈춘 작업 포함) 조회문"""
    from cremore.engine.operations.process_role_checker import job_predicate
    members = select(scan_tasks.c.id).select_from(scan_task_memberships.join(
        scan_tasks, scan_task_memberships.c.task_id == scan_tasks.c.id)).where(
        scan_task_memberships.c.run_id == scan_jobs.c.id)
    # 묶음 한도는 앞서 세워 둔 작업이 아니라 마무리할 준비가 된 부모에 적용한다.
    return (select(scan_jobs).where(
        scan_jobs.c.status.in_((RUNNING_JOB_STATUS, CANCELLING_JOB_STATUS)),
        job_predicate(scan_jobs, execution_role),
        ~exists(members.where(scan_tasks.c.status.not_in(terminal))),
        or_(exists(members), scan_jobs.c.status == CANCELLING_JOB_STATUS))
        .order_by(scan_jobs.c.created_at, scan_jobs.c.id).limit(limit).with_for_update(skip_locked=True))


def _work_waiting_query(execution_role):
    """
    실행 역할의 작업 실행기가 지금 대기열을 볼 이유가 있는지 묻는 조회문 하나(잠그지 않는다)

    잡을 수 있는 것을 정확히 고르지 않고 넓게 본다: 대기 작업, 멈춤 요청을 받은 작업, 시작 시각이 된 대기 task,
    lease가 끝난 RUNNING task. 실행 중인 작업의 마무리는 그 task를 끝낸 실행기가 바로 다음 조회에서 한다.
    """
    from cremore.engine.operations.process_role_checker import job_predicate
    owned = job_predicate(scan_jobs, execution_role)
    now = func.clock_timestamp()
    jobs = exists(select(scan_jobs.c.id).where(scan_jobs.c.status.in_((QUEUED_JOB_STATUS, CANCELLING_JOB_STATUS)), owned))
    tasks = exists(select(scan_tasks.c.id).where(
        or_(and_(scan_tasks.c.status == "QUEUED", scan_tasks.c.available_at <= now),
            and_(scan_tasks.c.status == "RUNNING", scan_tasks.c.lease_until <= now)),
        exists(select(scan_jobs.c.id).where(scan_jobs.c.id == scan_tasks.c.run_id, owned))))
    return select(or_(jobs, tasks))


class LeaseLostError(RuntimeError):
    """lease가 끝났거나 다른 실행이 가져간 실행은 관측을 게시할 수 없다(TASK_LEASE_LOST·RUN_CANCELLED)."""


def _utc(value):
    """시간대 없는 datetime은 UTC로 봄"""
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value


def _scope(payload):
    """EVENT payload에서 이벤트 힌트(keys·full_delta·not_before)를 뺀 범위 부분"""
    # 이 세 필드는 이벤트 힌트일 뿐 승인·범위 입력이 아니다.
    return {k: v for k, v in payload.items() if k not in {"keys", "full_delta", "not_before"}}


def _merge_events(old, new):
    """두 EVENT payload의 키를 합침(범위가 다르면 EVENT_SCOPE_CONFLICT, 키가 256개를 넘으면 full_delta)"""
    if _scope(old) != _scope(new):
        raise ValueError("EVENT_SCOPE_CONFLICT")
    if any(not isinstance(p.get("keys", []), list) or any(not isinstance(k, str) for k in p.get("keys", [])) for p in (old, new)):
        raise ValueError("INVALID_EVENT_KEYS")
    keys = sorted(set(old.get("keys", [])) | set(new.get("keys", [])))
    full = bool(old.get("full_delta") or new.get("full_delta") or len(keys) > 256)
    return {**old, "keys": [] if full else keys, "full_delta": full}


def _available(payload, now):
    """EVENT task의 시작 시각: not_before가 없으면 debounce 뒤, 있으면 지금부터 최대 지연 사이로 자름"""
    value = payload.get("not_before")
    if value is None:
        return now + timedelta(seconds=EVENT_DEBOUNCE_SECONDS)
    stamp = datetime.fromtimestamp(value, UTC) if isinstance(value, (int, float)) else datetime.fromisoformat(value)
    return min(max(now, _utc(stamp)), now + timedelta(seconds=EVENT_MAX_DELAY_SECONDS))


class TaskStore:
    """scan task의 lease·fencing 저장소(흐름은 모듈 설명 참고)"""

    def __init__(self, repo):
        self.repo, self.engine = repo, repo.engine
        self.tasks, self.members = scan_tasks, scan_task_memberships

    @contextmanager
    def _transaction(self):
        with self.engine.begin() as conn:
            yield conn

    def bound_repository(self, conn):
        """task 트랜잭션을 쓰는 SaaS·클라우드 저장소가 이어서 쓰는 호환 진입점(같은 트랜잭션에 묶인 저장소를 만든다)

        Args:
            conn: task 잠금을 유지하는 현재 DB 연결.

        Returns:
            Repository: 같은 트랜잭션을 공유하고 캐시는 새로 만든 저장소.
        """
        return bind_repository(self.repo, conn)

    def get(self, task_id):
        """
        task 행 하나 (잠그지 않는다)

        Args:
            task_id: task ID

        Returns:
            dict | None: task 행, 없으면 None
        """
        with self._transaction() as conn:
            return self._get(conn, uuid.UUID(str(task_id)))

    def _get(self, conn, task_id, *, lock=False):
        return Database.first(conn, SELECT_TASK_FOR_UPDATE_QUERY if lock else SELECT_TASK_QUERY, {"task_id": task_id})

    def _owned(self, conn, task_id, token, *, terminal=False):
        """
        task를 잠그고 이 토큰의 유효한 lease인지 확인(terminal이면 SUCCEEDED·FAILED도 허용)

        lease가 없거나 끝났거나 토큰이 다르면 LeaseLostError('TASK_LEASE_LOST'), 부모 실행이 멈췄으면 LeaseLostError('RUN_CANCELLED')다.
        """
        row = self._get(conn, task_id, lock=True)
        statuses = {"RUNNING", "SUCCEEDED", "FAILED"} if terminal else {"RUNNING"}
        # 4-1. lease가 끝났거나 다른 실행이 가져갔으면 LeaseLost로 아무것도 쓰지 않는다
        if (not row or row["status"] not in statuses or row["token"] != token
                or row["lease_until"] is None or _utc(row["lease_until"]) <= Database.now(conn)):
            raise LeaseLostError("TASK_LEASE_LOST")
        # 부모 행을 공유 잠금하므로 멈춤 요청과 이 쓰기는 직렬화된다: CANCELLING이 커밋되면 그 실행의 checkpoint나
        # 결과는 더 저장할 수 없고, 이미 진행 중인 쓰기는 멈춤보다 먼저 커밋된다.
        if self._run_stopped(conn, row["run_id"], lock=True):
            raise LeaseLostError("RUN_CANCELLED")
        return row

    def _run_stopped(self, conn, run_id, *, lock=False):
        """부모 실행이 멈췄는지(lock이면 FOR SHARE로 멈춤 요청과 직렬화)"""
        status = Database.execute(conn, SELECT_RUN_STATUS_FOR_SHARE_QUERY if lock else SELECT_RUN_STATUS_QUERY,
                                  {"run_id": run_id}).scalar_one_or_none()
        return status in STOPPED_RUN_STATUSES

    def _cancel_stopped_tasks(self, conn, now, execution_role="mixed", collection_only=False, check_only=False):
        """멈춘 실행의 대기 task는 시작하지 않고 CANCELLED로 끝낸다."""
        Database.execute(conn, _cancel_stopped_tasks_query(now, execution_role, collection_only, check_only))

    def release_cancelled(self, task_id, token):
        """
        멈춘 실행의 실행 중 task를 lease가 끝나길 기다리지 않고 지금 CANCELLED로 끝냄

        Args:
            task_id: task ID
            token: 이 task의 lease 토큰

        Returns:
            bool: 끝냈으면 True, 이 토큰의 RUNNING task가 아니거나 실행이 멈추지 않았으면 False
        """
        with self._transaction() as conn:
            row = self._get(conn, task_id, lock=True)
            if (row and row["status"] == "RUNNING" and row["token"] == token
                    and self._run_stopped(conn, row["run_id"])):
                self._update(conn, task_id, {"status": "CANCELLED", "token": None, "lease_until": None,
                                             "finished_at": Database.now(conn)})
                return True
            logger.debug("TaskStore.release_cancelled: task %s is not releasable", task_id)
            return False

    def _update(self, conn, task_id, changes):
        if any(k in changes for k in ("payload", "checkpoint", "result")):
            def scope():
                return conn.scalar(select(scan_jobs.c.connection_id).join(scan_tasks, scan_tasks.c.run_id == scan_jobs.c.id)
                                   .where(scan_tasks.c.id == task_id))
            changes = transform(conn, scope, changes, getattr(self.repo, "coordinate_settings", None))
        Database.execute(conn, _update_task_query(task_id, changes))

    def enqueue(self, run_id, root_id, payload, priority=0, start_key=""):
        """
        실행의 루트 task 하나를 넣음(실행·루트·시작 키마다 하나)

        같은 키를 다시 넣으면 같은 task를 돌려주며, 범위(payload)가 바뀌었으면 IMMUTABLE_TASK_SCOPE_CHANGED로 거절한다.
        EVENT는 루트마다 대기 중인 하나로 키를 합치고, 우선순위는 높은 쪽, 시작 시각은 최대 지연 안에서 정한다.
        멈춘 실행에는 넣지 않는다(LeaseLostError('RUN_CANCELLED')).

        Args:
            run_id: 부모 작업 ID
            root_id: 루트 ID (128자 이하)
            payload: task payload (mode: PLAN·BASELINE·DELTA·EVENT·RECONCILE·POLICY_SWEEP·INVENTORY·HISTORY)
            priority: 우선순위 (클수록 먼저)
            start_key: 루트 안 시작 위치 키 (2048자 이하)

        Returns:
            dict: task 행
        """
        run_id = uuid.UUID(str(run_id))
        if not isinstance(root_id, str) or not root_id or len(root_id) > 128 or not isinstance(start_key, str) or len(start_key) > 2048:
            raise ValueError("INVALID_TASK_ROOT_OR_START_KEY")
        payload = safe_task_state(payload)
        if not isinstance(payload, dict):
            raise TypeError("TASK_PAYLOAD_MUST_BE_OBJECT")
        kind = str(payload.get("mode", "BASELINE")).upper()
        if kind not in {"PLAN", "BASELINE", "DELTA", "EVENT", "RECONCILE", "POLICY_SWEEP", "INVENTORY", "HISTORY"}:
            raise ValueError("INVALID_TASK_MODE")
        lock_key = payload.get("lock_key", root_id)
        if not isinstance(lock_key, str) or not lock_key or len(lock_key) > 256:
            raise ValueError("INVALID_TASK_LOCK_KEY")
        connection_lock = payload.get("connection_lock")
        if connection_lock is not None and (not isinstance(connection_lock, str) or len(connection_lock) > 128):
            raise ValueError("INVALID_CONNECTION_LOCK")
        if kind == "EVENT":
            payload = _merge_events(payload, payload)
        with self._transaction() as conn:
            def scope():
                return conn.scalar(select(scan_jobs.c.connection_id).where(scan_jobs.c.id == run_id))
            protected = transform(conn, scope, {"payload": payload, "start_key": start_key}, getattr(self.repo, "coordinate_settings", None))
            payload, start_key = protected["payload"], protected["start_key"]
            if self._run_stopped(conn, run_id):
                raise LeaseLostError("RUN_CANCELLED")
            now = Database.now(conn)
            current_id = Database.execute(conn, SELECT_MEMBER_TASK_ID_QUERY, {
                "run_id": run_id, "root_id": root_id, "start_key": start_key}).scalar_one_or_none()
            current = self._get(conn, current_id, lock=True) if current_id else None
            if current is not None:
                if (kind != "EVENT" and current["payload"] != payload) or (kind == "EVENT" and _scope(current["payload"]) != _scope(payload)):
                    raise ValueError("IMMUTABLE_TASK_SCOPE_CHANGED")
                if kind == "EVENT":
                    merged = _merge_events(current["payload"], payload)
                    if merged != current["payload"]:
                        if current["status"] != "QUEUED":
                            raise ValueError("IMMUTABLE_RUNNING_EVENT_HINTS")
                        self._update(conn, current["id"], {"payload": merged})
                        current["payload"] = merged
                return deepcopy(current)
            values = {"id": uuid.uuid4(), "run_id": run_id, "root_id": root_id, "lock_key": lock_key,
                      "connection_lock": connection_lock, "exclusive_connection": bool(payload.get("exclusive_connection")),
                      "start_key": start_key, "kind": kind, "payload": payload, "priority": int(priority),
                      "status": "QUEUED", "token": None, "lease_until": None, "attempts": 0, "checkpoint": {},
                      "result": None, "error": None, "created_at": now, "finished_at": None,
                      "available_at": _available(payload, now) if kind == "EVENT" else now}
            for _ in range(TASK_ENQUEUE_ATTEMPTS):
                inserted = Database.first(conn, INSERT_TASK_QUERY, values)
                if inserted:
                    current = inserted
                    break
                row = Database.first(conn, _conflicting_task_query(kind, run_id, root_id, start_key))
                if row:
                    current = row
                    break
            else:
                raise RuntimeError("TASK_ENQUEUE_CONTENTION_RETRY")
            # 2-1. 변경 이벤트(EVENT)는 루트마다 대기 중인 하나로 합치고 시작 시각을 최대 지연 안에서 정한다
            if kind == "EVENT" and current["status"] == "QUEUED":
                merged = _merge_events(current["payload"], payload)
                initial = _available(current["payload"], _utc(current["created_at"]))
                cap = max(initial, _utc(current["created_at"]) + timedelta(seconds=EVENT_MAX_DELAY_SECONDS))
                changes = {"payload": merged, "priority": max(int(priority), current["priority"]),
                           "available_at": min(max(_utc(current["available_at"]), _available(payload, now)), cap)}
                self._update(conn, current["id"], changes)
                current.update(changes)
            elif current["payload"] != payload:
                raise ValueError("IMMUTABLE_TASK_SCOPE_CHANGED")
            Database.execute(conn, INSERT_MEMBERSHIP_QUERY, {"run_id": run_id, "root_id": root_id,
                                                             "start_key": start_key, "task_id": current["id"]})
            return deepcopy(current)

    def _recover(self, conn, now, max_attempts, execution_role="mixed", collection_only=False, check_only=False):
        """
        lease가 끝난 RUNNING task 회수

        EVENT는 같은 범위의 대기 EVENT에 합쳐 SUPERSEDED로, 시도 한도를 넘었거나 범위가 다른 대기 EVENT가 있으면
        FAILED로, 그 밖은 다시 QUEUED로 돌린다.
        """
        expired = Database.rows(conn, _expired_tasks_query(now, self._run_predicate_query(execution_role, collection_only, check_only)))
        for task in expired:
            pending = None
            if task["kind"] == "EVENT":
                pending = Database.first(conn, SELECT_PENDING_EVENT_FOR_UPDATE_QUERY, {"root_id": task["root_id"]})
            if pending and _scope(pending["payload"]) == _scope(task["payload"]):
                Database.execute(conn, MOVE_MEMBERSHIPS_QUERY, {"from_task_id": task["id"], "to_task_id": pending["id"]})
                self._update(conn, pending["id"], {"payload": _merge_events(pending["payload"], task["payload"]),
                    "priority": max(pending["priority"], task["priority"])})
                changes = {"status": "SUPERSEDED", "result": {"superseded_by": str(pending["id"])}, "finished_at": now}
            elif pending or task["attempts"] >= max_attempts:
                changes = {"status": "FAILED", "error": "EVENT_SCOPE_CONFLICT" if pending else "LEASE_RETRY_LIMIT", "finished_at": now}
            else:
                changes = {"status": "QUEUED", "available_at": now}
            self._update(conn, task["id"], {**changes, "token": None, "lease_until": None})

    def claim(self, lease_seconds=TASK_LEASE_SECONDS, max_attempts=TASK_MAX_ATTEMPTS, *, run_id=None,
              execution_role="mixed", collection_only=False, check_only=False):
        """
        실행할 task 하나를 lease로 잡음

        연결 잠금이 있는 task는 advisory lock과 RUNNING 충돌을 확인하고, 시도 한도를 넘은 task는 FAILED로 끝낸다.

        Args:
            lease_seconds: lease 길이(초)
            max_attempts: 최대 시도 횟수
            run_id: 이 실행의 task만 (없으면 전체)
            execution_role: 실행 역할 ('mixed'·'collector'·'control')
            collection_only: True면 발급 목록·메타데이터 수집과 알림이 가리킨 사람 다시 읽기만 맡는다.
            check_only: True면 연동 권한·AWS 역할 확인과 탐지 저장만 맡는다.

        Returns:
            dict | None: 새 토큰·lease_until을 담은 task, 잡을 것이 없으면 None
        """
        if lease_seconds <= 0 or max_attempts < 1:
            raise ValueError("INVALID_TASK_LEASE_OR_ATTEMPTS")
        if run_id is not None:
            run_id = uuid.UUID(str(run_id))
        with self._transaction() as conn:
            now = Database.now(conn)
            self._recover(conn, now, max_attempts, execution_role, collection_only, check_only)
            # 회수 뒤에 한다: 회수가 방금 다시 대기열에 넣은, 멈춘 실행의 만료 task가 다시 돌지 않고 여기서 CANCELLED로 끝난다.
            self._cancel_stopped_tasks(conn, now, execution_role, collection_only, check_only)
            candidates = Database.rows(conn, _claim_candidates_query(now, run_id, execution_role, collection_only, check_only))
            for task in candidates:
                connection_lock = task["connection_lock"]
                if connection_lock:
                    key = int.from_bytes(hashlib.sha256(connection_lock.encode()).digest()[:4], "big", signed=True)
                    if not Database.execute(conn, TRY_CONNECTION_LOCK_QUERY,
                                            {"namespace": 0x43455054, "key": key}).scalar_one():
                        continue
                    conflict = Database.execute(conn, _connection_conflict_query(
                        connection_lock, task["exclusive_connection"])).first() is not None
                    if conflict:
                        continue
                if task["attempts"] >= max_attempts:
                    self._update(conn, task["id"], {"status": "FAILED", "error": "LEASE_RETRY_LIMIT", "finished_at": now})
                    continue
                changes = {"status": "RUNNING", "token": uuid.uuid4(), "lease_until": now + timedelta(seconds=lease_seconds),
                           "attempts": task["attempts"] + 1, "error": None}
                try:
                    with conn.begin_nested():
                        self._update(conn, task["id"], changes)
                except IntegrityError as exc:
                    logger.debug("TaskStore.claim: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
                    continue  # 루트 claim 충돌은 경합일 뿐 스캔 실패가 아니다.
                return deepcopy({**task, **changes})
            return None

    def waiting_event(self, lock_key, *, skip=None):
        """
        이 루트 잠금으로 지금 시작할 수 있는 변경 스캔(EVENT) task

        잠금을 쥔 재개 가능한 sweep은 이 task에 자리를 양보한다(cremore.service.scan_runtime_service).

        Args:
            lock_key: 루트 잠금 키
            skip: 뺄 task ID

        Returns:
            str | None: task ID, 없으면 None
        """
        with self._transaction() as conn:
            now = Database.now(conn)
            found = Database.execute(conn, _waiting_event_query(lock_key, now, skip)).scalar_one_or_none()
            return str(found) if found is not None else None

    def heartbeat(self, task_id, token, lease_seconds=TASK_LEASE_SECONDS):
        """
        lease를 DB 시계 기준으로 연장(lease를 잃었으면 LeaseLostError)

        Args:
            task_id: task ID
            token: lease 토큰
            lease_seconds: 지금부터 연장할 초

        Returns:
            datetime: 새 lease_until
        """
        if lease_seconds <= 0:
            raise ValueError("INVALID_TASK_LEASE")
        with self._transaction() as conn:
            self._owned(conn, task_id, token)
            until = Database.now(conn) + timedelta(seconds=lease_seconds)
            self._update(conn, task_id, {"lease_until": until})
            return until

    def checkpoint(self, task_id, token, state):
        """
        lease를 확인하고 checkpoint를 통째로 저장(safe_task_state로 검사)

        Args:
            task_id: task ID
            token: lease 토큰
            state: 새 checkpoint
        """
        state = safe_task_state(state)
        with self._transaction() as conn:
            self._owned(conn, task_id, token)
            self._update(conn, task_id, {"checkpoint": state})

    def amend_checkpoint(self, task_id, token, changes):
        """
        changes를 마지막으로 커밋된 checkpoint에 합쳐 저장

        Args:
            task_id: task ID
            token: lease 토큰
            changes: 합칠 checkpoint 필드
        """
        with self._transaction() as conn:
            task = self._owned(conn, task_id, token)
            self._update(conn, task_id, {"checkpoint": safe_task_state({**(task["checkpoint"] or {}), **changes})})

    def finish(self, task_id, token, result):
        """
        lease를 확인하고 task를 SUCCEEDED로 끝냄

        Args:
            task_id: task ID
            token: lease 토큰
            result: task 결과 (safe_task_state로 검사)
        """
        result = safe_task_state(result)
        with self._transaction() as conn:
            self._owned(conn, task_id, token)
            self._update(conn, task_id, {"status": "SUCCEEDED", "result": result, "finished_at": Database.now(conn)})

    def defer(self, task_id, token, code, delay_seconds=TASK_DEFER_SECONDS, priority=None, checkpoint=None):
        """
        잡은 task를 재시도 횟수를 쓰지 않고 대기열로 돌려보냄

        task가 어쩔 수 없는 대기(만료된 AWS 로그인, 재승인을 기다리는 신원)에 쓴다. checkpoint는 남으므로 이어서 재개한다.
        checkpoint 인자의 필드는 같은 쓰기에서 마지막으로 커밋된 checkpoint에 합친다.

        Args:
            task_id: task ID
            token: lease 토큰
            code: 대기 이유 코드 (대문자·숫자·밑줄)
            delay_seconds: 다시 시도할 때까지 초(최소 1)
            priority: 새 우선순위 (없으면 그대로)
            checkpoint: 합칠 checkpoint 필드
        """
        if not isinstance(code, str) or not code or len(code) > 256 or any(c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_" for c in code):
            raise ValueError("TASK_ERROR_MUST_BE_SAFE_CODE")
        with self._transaction() as conn:
            task = self._owned(conn, task_id, token)
            self._update(conn, task_id, {
                "status": "QUEUED", "error": code, "token": None, "lease_until": None,
                "available_at": Database.now(conn) + timedelta(seconds=max(1, int(delay_seconds))),
                "attempts": max(0, int(task["attempts"]) - 1),
                **({"priority": int(priority)} if priority is not None else {}),
                **({"checkpoint": safe_task_state({**(task["checkpoint"] or {}), **checkpoint})} if checkpoint else {}),
            })

    def top_up_budget(self, task_id, token, keys):
        """
        같은 실행에서 끝난 다른 루트가 쓰지 않은 예산 몫을 이 루트에 줌

        루트는 고정 몫을 받아 동시에 도는 루트가 과하게 예약하지 않는다. 이것이 없으면 큰 bucket 하나는 몫이 모자라
        실패하는데 작은 형제는 몫 대부분을 남긴 채 끝난다. 끝난 형제의 몫은 쓴 만큼으로 줄고 그 차이가 여기로 오므로
        승인된 실행 총량은 늘지 않는다. 받은 것이 없는데 끝나지 않은 형제가 있으면 호출자는 그 뒤에서 기다린다. 형제가
        스스로 예산을 기다리는 중이면 기다릴 이유가 아니다(그런 두 루트는 서로 영원히 기다리므로, 그것만 남았으면
        호출자는 멈춘다).

        Args:
            task_id: task ID
            token: lease 토큰
            keys: 받을 예산 키 ('requests'·'bytes'·'seconds')

        Returns:
            tuple: (받은 총량, 끝나지 않은 형제의 가장 낮은 우선순위 또는 None)
        """
        keys = [k for k in keys if k in ("requests", "bytes", "seconds")]
        with self._transaction() as conn:
            me = self._get(conn, task_id)
            if me is None:
                raise LeaseLostError("TASK_LEASE_LOST")
            # 남는 몫이 없으면 실행 전체를 잠그지 않고 답한다: 기다리는 루트가 많은 큰 실행에서 다시 물을 때마다 모든 행을
            # 잠가 다른 루트의 마무리를 붙잡았다
            spare, pending = _spare_and_pending(Database.rows(conn, SELECT_RUN_TASKS_QUERY, {"run_id": me["run_id"]}),
                                                task_id, keys)
            if not spare:
                self._owned(conn, task_id, token)
                return 0, pending
            # 두 루트가 동시에 받아 같은 남는 몫을 둘 다 가져가지 않도록 실행 전체(이 task 포함)를 ID 순으로 잠근다.
            run = Database.rows(conn, SELECT_RUN_TASKS_FOR_UPDATE_QUERY, {"run_id": me["run_id"]})
            me = self._owned(conn, task_id, token)
            granted = {k: 0 for k in keys}
            pending = None  # 끝나지 않은 형제 중 가장 낮은 우선순위
            for task in run:
                if task["id"] == task_id or task["kind"] == "PLAN":
                    continue
                if task["status"] not in ("SUCCEEDED", "FAILED"):
                    waiting = (task["status"] == "QUEUED" and str(task["error"] or "").startswith("BUDGET_")
                               and (task["checkpoint"] or {}).get("budget_wait"))
                    if not waiting:
                        pending = int(task["priority"]) if pending is None else min(pending, int(task["priority"]))
                    continue
                budgets = dict((task["payload"] or {}).get("budgets") or {})
                changed = False
                for key in keys:
                    if key not in budgets:
                        continue
                    used = int((task["checkpoint"] or {}).get(key, 0))
                    spare = int(budgets[key]) - used
                    if spare > 0:
                        budgets[key], granted[key], changed = used, granted[key] + spare, True
                if changed:
                    self._update(conn, task["id"], {"payload": {**task["payload"], "budgets": budgets}})
            if any(granted.values()):
                budgets = dict((me["payload"] or {}).get("budgets") or {})
                for key, extra in granted.items():
                    budgets[key] = int(budgets.get(key, 0)) + extra
                self._update(conn, task_id, {"payload": {**me["payload"], "budgets": budgets}})
            return sum(granted.values()), pending

    def fail(self, task_id, token, code):
        """
        lease를 확인하고 task를 FAILED로 끝냄

        Args:
            task_id: task ID
            token: lease 토큰
            code: 실패 이유 코드 (대문자·숫자·밑줄만, 예외 문구는 넣지 않는다)
        """
        if not isinstance(code, str) or not code or len(code) > 256 or any(c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_" for c in code):
            raise ValueError("TASK_ERROR_MUST_BE_SAFE_CODE")
        with self._transaction() as conn:
            self._owned(conn, task_id, token)
            self._update(conn, task_id, {"status": "FAILED", "error": code, "finished_at": Database.now(conn)})

    def list_for_run(self, run_id):
        """
        실행에 속한 task 목록(만든 순서)

        Args:
            run_id: 부모 작업 ID

        Returns:
            list[dict]: task 행
        """
        run_id = uuid.UUID(str(run_id))
        with self._transaction() as conn:
            return Database.rows(conn, SELECT_RUN_MEMBER_TASKS_QUERY, {"run_id": run_id})

    def run_states(self, run_id, now=None):
        """
        실행의 진행과 대기·보류 이유(task로 계산)

        held는 defer로 세워 둔 task(만료된 AWS 로그인, 재승인을 기다리는 신원처럼 task가 어쩔 수 없는 이유)이며 각각
        안전한 코드와 다음 시도 시각을 담는다. done/total은 루트를 모두 나열한 뒤부터 실제 진행이다.

        Args:
            run_id: 부모 작업 ID
            now: 기준 시각 (없으면 현재 UTC)

        Returns:
            dict: total·done·running·queued·held·hold_code·next_attempt_at·failures(최대 50개), 선택 수집 진척
        """
        from datetime import datetime

        now = now or datetime.now(UTC)
        tasks = self.list_for_run(run_id)
        terminal = {"SUCCEEDED", "FAILED", "CANCELLED", "DONE"}
        done = running = queued = 0
        held, failures = [], []
        collection_progress = None
        for t in tasks:
            status = t.get("status")
            root = str(t.get("root_id") or "")
            if status == "FAILED":
                done += 1
                if t.get("error"):
                    # 루트의 화면 이름(계획이 실은 것 — 봉인된 표시값이면 싣지 않는다)
                    name = (t.get("payload") or {}).get("display_name")
                    failures.append({"root": root, "code": t["error"],
                                     **({"name": name} if isinstance(name, str) and not protected(name) else {})})
            elif status in terminal:
                done += 1
            elif status == "RUNNING":
                running += 1
            else:
                queued += 1
                available = t.get("available_at")
                if isinstance(available, str):
                    try:
                        available = datetime.fromisoformat(available)
                    except ValueError as exc:
                        logger.debug("TaskStore.run_states: %s handled with a fallback", type(exc).__name__,
                                     exc_info=True, extra=STACK_ONLY)
                        available = None
                if available is not None and available.tzinfo is None:
                    available = available.replace(tzinfo=UTC)  # 시간대 없는 시각은 UTC
                if t.get("error") and available is not None and available > now:
                    held.append({"code": t["error"], "next_attempt_at": available.isoformat()})
            # 페이지를 저장하고 실행기를 양보한 task도 마지막으로 확정한 진척은 유지한다.
            if status in ("RUNNING", "QUEUED"):
                checkpoint = t.get("checkpoint")
                progress = public_collection_progress(checkpoint.get("collection_progress") if isinstance(checkpoint, dict) else None)
                if progress and (collection_progress is None or progress["updated_at"] > collection_progress["updated_at"]):
                    collection_progress = progress
        codes = [h["code"] for h in held]
        hold_code = max(set(codes), key=codes.count) if codes else None
        next_attempt = min((h["next_attempt_at"] for h in held), default=None)
        result = {"total": len(tasks), "done": done, "running": running, "queued": queued,
                  "held": held, "hold_code": hold_code, "next_attempt_at": next_attempt, "failures": failures[:50]}
        if collection_progress is not None:
            result["collection_progress"] = collection_progress
        return result

    def work_waiting(self, *, execution_role="mixed"):
        """
        실행 역할의 실행기가 대기열을 볼 이유가 있는지 (잡거나 회수하거나 취소할 것이 있을 수 있으면 True)

        Args:
            execution_role: 실행 역할

        Returns:
            bool: 볼 것이 있을 수 있으면 True
        """
        with self._transaction() as conn:
            return bool(Database.execute(conn, _work_waiting_query(execution_role)).scalar())

    def _run_predicate_query(self, execution_role, collection_only=False, check_only=False):
        """실행 역할이 맡는 작업의 task만 고르는 조건"""
        from cremore.engine.operations.process_role_checker import job_predicate
        return self.tasks.c.run_id.in_(select(scan_jobs.c.id).where(
            job_predicate(scan_jobs, execution_role, collection_only=collection_only, check_only=check_only)))


    def seed_next_job(self, *, execution_role="mixed", collection_only=False, check_only=False):
        """
        부모 작업을 잡고 계획(PLAN) task를 같은 트랜잭션에 넣음(lease 없는 계획 공백이 없다)

        schema 1 수집은 연결 단위 배타 잠금의 PLAN task로, metadata·사용 근거 수집은 연결·계정 단위 배타 잠금의
        INVENTORY task로 넣는다. 콘텐츠 스캔(scope 제외)도 연결 배타 잠금을 쓴다.

        Args:
            execution_role: 실행 역할
            collection_only: True면 발급 목록·메타데이터 수집과 알림이 가리킨 사람 다시 읽기만 접수한다.
            check_only: True면 연동 권한·AWS 역할 확인과 탐지 저장만 맡는다.

        Returns:
            ScanJob | None: 잡은 작업, 없으면 None
        """
        with self._transaction() as conn:
            bound = bind_repository(self.repo, conn)
            job = bound.claim_next_job(execution_role=execution_role, collection_only=collection_only, check_only=check_only)
            if job is None:
                return None
            if job.kind == "credential-check":
                # 접수·원장·태스크가 함께 커밋된다. 시작 전 실패도 요청 기록을 잃지 않는다.
                bound.record_check_request(job)
            from cremore.engine.source.source_contract_model import CONTENT_SCAN_KINDS
            payload = {"mode": "PLAN", "job_id": str(job.id)}
            if job.kind == COVERAGE_JOB_KIND:
                # 접수 단계의 중복 검사와 별도로 실행도 같은 수집 연결 안에서만 직렬화한다.
                cid = str(job.payload["coverage_connection_id"])
                payload.update(lock_key="coverage:" + cid, connection_lock="coverage:" + cid,
                               exclusive_connection=True)
            if job.kind == METADATA_JOB_KIND:
                cid = str(job.payload["coverage_connection_id"])
                payload.update(mode="INVENTORY", lock_key="metadata:" + cid,
                               connection_lock="metadata:" + cid, exclusive_connection=True)
            if job.kind == "credential-usage":
                key = "credential-usage:" + job.payload["account_id"]
                payload.update(mode="INVENTORY", lock_key=key, connection_lock=key, exclusive_connection=True)
            if job.connection_id and job.kind in CONTENT_SCAN_KINDS and job.kind != "scope":
                payload.update(connection_lock=str(job.connection_id), exclusive_connection=True)
            TaskStore(bound).enqueue(job.id, f"plan:{job.id}", payload, priority=100)
            return job

    @contextmanager
    def finalization_batch(self, limit=TASK_FINALIZE_LIMIT, *, execution_role="mixed"):
        """마무리할 부모 후보와 같은 트랜잭션에 묶인 저장소를 제공한다.

        Args:
            limit: 최대 후보 수
            execution_role: 실행 역할

        Returns:
            Iterator[tuple]: bound 저장소와 행 잠금을 유지한 ScanJob 목록
        """
        terminal = ("SUCCEEDED", "FAILED", "CANCELLED")
        with self._transaction() as conn:
            from cremore.engine.model.domain_model import ScanJob

            bound = bind_repository(self.repo, conn)
            jobs = [ScanJob.model_validate(row) for row in Database.rows(
                conn, _finalizable_jobs_query(terminal, limit, execution_role))]
            yield bound, jobs

    @contextmanager
    def fenced(self, task_id, token):
        """
        lease를 확인한 트랜잭션에 묶인 저장소를 블록 동안 줌(저장 전용 짧은 문맥)

        블록 앞뒤에서 lease를 확인하고 같은 트랜잭션에서 커밋하므로, lease를 잃은 실행의 쓰기는 커밋되지 않는다.
        SaaS·클라우드 I/O는 이 문맥에 들어가기 전에 끝내야 한다.

        Args:
            task_id: task ID
            token: lease 토큰

        Returns:
            Iterator[Repository]: 같은 트랜잭션에 묶인 저장소
        """
        with self._transaction() as conn:
            self._owned(conn, task_id, token)
            yield bind_repository(self.repo, conn)
            self._owned(conn, task_id, token, terminal=True)


def _spare_and_pending(run, task_id, keys):
    """
    실행의 다른 루트 가운데 끝난 것이 남긴 몫이 있는지와 끝나지 않은 형제의 가장 낮은 우선순위 (잠그지 않고 읽은 행으로)

    Returns:
        tuple: (남는 몫이 있는가, 우선순위 또는 None — 스스로 예산을 기다리는 형제는 세지 않는다)
    """
    spare, pending = False, None
    for task in run:
        if task["id"] == task_id or task["kind"] == "PLAN":
            continue
        if task["status"] not in ("SUCCEEDED", "FAILED"):
            waiting = (task["status"] == "QUEUED" and str(task["error"] or "").startswith("BUDGET_")
                       and (task["checkpoint"] or {}).get("budget_wait"))
            if not waiting:
                pending = int(task["priority"]) if pending is None else min(pending, int(task["priority"]))
            continue
        budgets = (task["payload"] or {}).get("budgets") or {}
        spare = spare or any(k in budgets and int(budgets[k]) - int((task["checkpoint"] or {}).get(k, 0)) > 0 for k in keys)
    return spare, pending
