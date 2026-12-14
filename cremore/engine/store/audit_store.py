"""
감사 이벤트 저장과 체인 봉인(Repository 파사드와 독립)

1. 기록(record·append): 역할별 entry_mac을 붙여 finding_events에 넣는다. 전역 서명 행은 내보내기도 같은 트랜잭션에 넣는다
2. 봉인(seal): 순번과 chain_mac을 붙이고, 인증된 수집기 행의 SIEM 내보내기를 만든다. 체인이 사라졌는지도 가려낸다
3. 조회(page·unsealed·outside_chain·chain_events·macs_at·for_finding·recent): 봉인기와 검증기가 쓰는 읽기 쿼리

주입받은 발신 대기열 함수(enqueue)는 넘겨 준 connection을 써야 한다. 그래야 업무 변경·감사 이벤트·내보내기가
모두 커밋되거나 모두 롤백된다.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from sqlalchemy import (
    Connection,
    Integer,
    and_,
    bindparam,
    case,
    cast,
    func,
    insert,
    or_,
    select,
    text,
    tuple_,
    update,
)
from sqlalchemy.dialects.postgresql import JSONB

from cremore.config import (
    AUDIT_EVENT_LOOKUP_BATCH_SIZE,
    AUDIT_OUTSIDE_CHAIN_LIMIT,
    AUDIT_PENDING_BATCH_SIZE,
    AUDIT_RECENT_LIMIT,
    AUDIT_SEAL_BATCH,
    AUDIT_UNSEALED_LIMIT,
    AUDIT_VERIFY_PAGE,
)
from cremore.engine.model.domain_model import FindingEvent
from cremore.engine.siem.event_engine import audit_action, export_audit
from cremore.engine.store import audit_chain_engine as audit_chain
from cremore.engine.store.schema import finding_events
from cremore.utils.database import Database

# 스키마 해시와 함께 써서 스키마마다 봉인기를 하나로 제한한다.
_AUDIT_SEAL_LOCK = 0x617564

INSERT_FINDING_EVENT_QUERY = insert(finding_events)

# 감사 체인
TRY_AUDIT_SEAL_LOCK_QUERY = text("SELECT pg_try_advisory_xact_lock(hashtext(current_schema()), :key)")
SELECT_AUDIT_HEAD_QUERY = select(finding_events.c.chain_seq, finding_events.c.chain_mac).where(
    finding_events.c.chain_seq.is_not(None)).order_by(finding_events.c.chain_seq.desc()).limit(1)
SELECT_UNSEALED_REWINDS_QUERY = select(finding_events).where(
    finding_events.c.chain_seq.is_(None), finding_events.c.actor == audit_chain.CHAIN_ACTOR,
    finding_events.c.event_type == audit_chain.REWOUND_EVENT)
SELECT_CHAIN_EVENTS_QUERY = select(finding_events).where(
    finding_events.c.actor == audit_chain.CHAIN_ACTOR, finding_events.c.event_type.in_(audit_chain.CHAIN_EVENTS))
SELECT_AUDIT_MAC_QUERY = select(finding_events.c.chain_mac).where(finding_events.c.chain_seq == bindparam("seq"))
SELECT_AUDIT_ROW_QUERY = select(finding_events).where(finding_events.c.id == bindparam("row_id"))
SELECT_COLLECTOR_KEY_MARK_QUERY = select(finding_events).where(
    finding_events.c.actor == audit_chain.CHAIN_ACTOR, finding_events.c.event_type == audit_chain.COLLECTOR_KEY_EVENT,
    finding_events.c.chain_seq.is_not(None)).order_by(finding_events.c.chain_seq.desc()).limit(1)
SELECT_UNSEALED_AUDIT_QUERY = select(finding_events).where(finding_events.c.chain_seq.is_(None)).order_by(
    finding_events.c.created_at, finding_events.c.id).limit(bindparam("limit", type_=Integer))
SEAL_AUDIT_ROWS_QUERY = update(finding_events).where(
    finding_events.c.id == bindparam("row_id"), finding_events.c.chain_seq.is_(None),
).values(chain_seq=bindparam("row_seq"), chain_mac=bindparam("row_mac"))
SELECT_AUDIT_CHAIN_PAGE_QUERY = select(finding_events).where(
    finding_events.c.chain_seq > bindparam("after_seq")).order_by(finding_events.c.chain_seq).limit(
    bindparam("limit", type_=Integer))
SELECT_AUDIT_OUTSIDE_CHAIN_QUERY = select(finding_events).where(finding_events.c.chain_seq < 1).limit(
    bindparam("limit", type_=Integer))
SELECT_AUDIT_CHAIN_ROWS_QUERY = SELECT_CHAIN_EVENTS_QUERY.order_by(finding_events.c.chain_seq)
SELECT_AUDIT_MACS_QUERY = select(finding_events.c.chain_seq, finding_events.c.chain_mac).where(
    finding_events.c.chain_seq.in_(bindparam("seqs", expanding=True)))
SELECT_FINDING_EVENTS_QUERY = select(finding_events).where(
    finding_events.c.finding_id == bindparam("finding_id")).order_by(finding_events.c.created_at)
SELECT_RECENT_EVENTS_QUERY = select(finding_events).order_by(finding_events.c.created_at.desc()).limit(
    bindparam("limit", type_=Integer))
SELECT_UNLINKED_AUDIT_QUERY = select(finding_events).where(
    or_(finding_events.c.chain_seq.is_(None), finding_events.c.chain_seq < 1)
).order_by(finding_events.c.created_at, finding_events.c.id)


def _unsealed_batch_query(cursor):
    """이전 (created_at, id) 커서 뒤에서 봉인 대기 행을 최대 500개 가져오는 조회문"""
    query = select(finding_events).where(finding_events.c.chain_seq.is_(None))
    if cursor is not None:
        query = query.where(tuple_(finding_events.c.created_at, finding_events.c.id) > cursor)
    return query.order_by(finding_events.c.created_at, finding_events.c.id).limit(AUDIT_PENDING_BATCH_SIZE)


REQUEST_RESULT_WINDOW = timedelta(minutes=15)  # 요청 결과 행을 시작 행 뒤 이 안에서 찾는다(요청 시간 한도보다 길다)
SIGNAL_LIMIT = 20  # 이상 징후 종류마다 보이는 행위자 수


def _event(row) -> FindingEvent:
    """시간대 없는 예전 시각을 UTC로 읽는 저장소의 해석을 그대로 따름"""
    values = dict(row)
    stamp = values.get("created_at")
    if isinstance(stamp, datetime) and stamp.tzinfo is None:
        values["created_at"] = stamp.replace(tzinfo=UTC)
    return FindingEvent.model_validate(values)


class AuditStore:
    """
    감사 SQL과 봉인을 맡는 저장소

    업무 로직과 발신 대기열 전달은 호출자 몫이다.
    """

    def __init__(self, engine, *, audit_key: bytes | None, audit_role: str = "control",
                 collector_key: bytes | None = None,
                 enqueue: Callable[[Connection, dict], bool],
                 enqueue_verified: Callable[[Connection, dict], bool] | None = None) -> None:
        """역할별 서명과 동일 트랜잭션의 내보내기 함수를 저장소에 연결한다.

        Args:
            engine: DB 연결 또는 트랜잭션을 제공하는 엔진.
            audit_key: 이 프로세스가 일반 감사 행에 쓰는 서명 키.
            audit_role: collector 또는 전역 서명을 가진 control.
            collector_key: 제어 봉인기가 수집기 기록을 검증할 키.
            enqueue: 일반 감사 이벤트를 같은 연결에 저장하는 함수.
            enqueue_verified: 검증한 수집기 기록의 SIEM ID 선점을 복구하는 제어 전용 함수.

        Returns:
            None: 역할과 콜백을 보관한다.
        """
        self.engine = engine
        self.audit_key = audit_key
        self.audit_role = audit_role
        self.collector_key = collector_key
        self.enqueue = enqueue
        self.enqueue_verified = enqueue_verified or enqueue

    def iter_unlinked(self):
        """체인 밖 감사 행을 연결이 열린 동안 기존 내보내기 순서로 읽는다.

        Returns:
            Iterator[dict]: 생성 시각과 ID 순서의 감사 행.
        """
        with self.engine.connect() as conn:
            for row in Database.execute(conn, SELECT_UNLINKED_AUDIT_QUERY).mappings():
                yield dict(row)

    def record(self, event: FindingEvent) -> FindingEvent:
        """
        인증된 감사 이벤트와 그 내보내기를 한 트랜잭션에서 추가

        Args:
            event: 기록할 감사 이벤트 (id·created_at은 여기서 정한다)

        Returns:
            FindingEvent: 저장된 이벤트
        """
        with self.engine.begin() as conn:
            return self.append(conn, event)

    def append(self, conn, event: FindingEvent, secret: bytes | None = None) -> FindingEvent:
        """
        호출자가 연 트랜잭션 안에서 감사 이벤트를 추가(내보내기도 같은 트랜잭션의 운명을 따른다)

        Args:
            conn: 열려 있는 트랜잭션의 Connection
            event: 기록할 감사 이벤트
            secret: entry_mac 키 (없으면 self.audit_key, 둘 다 없으면 entry_mac 없이 기록)

        Returns:
            FindingEvent: 저장된 이벤트
        """
        values = event.model_dump(exclude={"id", "created_at"})
        values.update(id=uuid.uuid4(), created_at=datetime.now(UTC))
        secret = secret or self.audit_key
        if self.audit_role == "collector":
            values["actor"] = audit_chain.COLLECTOR_ACTOR_PREFIX + values["actor"]
            if secret is None:
                raise ValueError("AUDIT_COLLECTOR_KEY_REQUIRED")
            values["entry_mac"] = audit_chain.collector_entry(secret, values)
        else:
            values["entry_mac"] = audit_chain.entry(secret, values) if secret else None
        Database.execute(conn, INSERT_FINDING_EVENT_QUERY, values)
        saved = _event(values)
        if self.audit_role != "collector" and export_audit(saved):
            self.enqueue(conn, audit_action(saved))
        return saved

    def seal(self, secret: bytes, limit: int = AUDIT_SEAL_BATCH, expected: tuple[int, str] | None = None) -> dict:
        """
        스키마마다 반복 읽기(REPEATABLE READ) 스냅샷 하나에서 봉인 대기 행을 봉인

        인증된 이전 체인이나 기억해 둔 머리가 있으면 체인이 조용히 초기화되지 않는다. 되감긴 머리는 대기 행을 봉인하기
        전에 먼저 기록한다.

        1. 스키마당 봉인기 하나만 돌도록 advisory lock을 잡는다 (못 잡으면 아무것도 하지 않고 돌려준다)
        2. 체인 머리를 읽는다. 머리가 없으면
            2-1. 기억해 둔 머리(expected)가 있다면 체인이 사라진 것이다: REWOUND 행만 남기고 새 체인은 시작하지 않는다
            2-2. 기억한 머리가 없어도 인증된 체인 행이 남아 있으면 조용히 다시 시작하지 않고 reset으로 알린다
            2-3. 둘 다 아니면 예전 행을 봉인하고 GENESIS를 쓰는 새 체인을 시작한다
        3. 머리는 있는데 기억해 둔 머리의 MAC이 다르면 REWOUND 행을 기록하고 먼저 봉인한다
        4. 봉인 대기 행을 limit개까지 순서대로 봉인한다
        5. 대기 행을 다 봉인했고 수집기 감사 키가 체인의 마지막 표시와 다르면 표시(COLLECTOR_KEY_EVENT)를 남기고 봉인한다.
           그 뒤의 수집기 행은 그 키로만 인정된다(옛 키가 새도 회전 뒤 기록을 꾸미지 못한다). 표시 전에 이미 들어온 행은
           표시 앞에 봉인된다

        Args:
            secret: 감사 MAC 키
            limit: 한 번에 봉인할 최대 행 수
            expected: 봉인기가 기억하는 직전 머리 (순번, chain_mac), 없으면 None

        Returns:
            dict: {sealed: 봉인한 행 수, head: (순번, chain_mac) 또는 None, reset: 체인이 사라졌거나 새로 시작됨, rewound: REWOUND를 기록함}
        """
        done = {"sealed": 0, "head": None, "reset": False, "rewound": False}
        with self.engine.connect() as bare:
            conn = bare.execution_options(isolation_level="REPEATABLE READ")
            with conn.begin():
                # 1. 스키마당 봉인기 하나만 돌도록 잠금을 잡는다
                if not Database.scalar(conn, TRY_AUDIT_SEAL_LOCK_QUERY, {"key": _AUDIT_SEAL_LOCK}):
                    return done
                # 2. 체인 머리를 읽는다
                head = Database.execute(conn, SELECT_AUDIT_HEAD_QUERY).first()
                if head is None:
                    if expected is not None:
                        # 2-1. 사라진 머리의 증거를 남기고, 새 체인은 시작하지 않는다
                        if any(audit_chain.authentic(secret, row)
                               for row in Database.execute(conn, SELECT_UNSEALED_REWINDS_QUERY).mappings()):
                            return {**done, "reset": True}
                        self.append(conn, audit_chain.chain_event(
                            audit_chain.REWOUND_EVENT, f"expected_seq={expected[0]} head_seq=0"), secret)
                        return {**done, "reset": True, "rewound": True}
                    # 2-2. 인증된 체인 행이 남아 있으면 조용히 다시 시작하지 않는다
                    if any(audit_chain.authentic(secret, row)
                           for row in Database.execute(conn, SELECT_CHAIN_EVENTS_QUERY).mappings()):
                        return {**done, "reset": True}
                    # 2-3. 예전 행을 봉인하고 새 체인을 시작한다
                    return {**done, **self._baseline(conn, secret)}
                seq, previous = head.chain_seq, head.chain_mac
                # 3. 기억해 둔 머리의 MAC이 다르면 되감김을 기록하고 먼저 봉인한다
                if expected is not None and not audit_chain.same(
                        Database.scalar(conn, SELECT_AUDIT_MAC_QUERY, {"seq": expected[0]}), expected[1]):
                    rewound = self.append(conn, audit_chain.chain_event(
                        audit_chain.REWOUND_EVENT, f"expected_seq={expected[0]} head_seq={head.chain_seq}"), secret)
                    seq, previous = self._seal_rows(conn, secret, [Database.execute(
                        conn, SELECT_AUDIT_ROW_QUERY, {"row_id": rewound.id}).mappings().one()], seq, previous)
                    done["rewound"] = True
                # 4. 봉인 대기 행을 순서대로 봉인한다
                rows = list(Database.rows(conn, SELECT_UNSEALED_AUDIT_QUERY, {"limit": limit}))
                seq, previous = self._seal_rows(conn, secret, rows, seq, previous)
                sealed = len(rows) + done["rewound"]
                # 5. 수집기 감사 키가 바뀌었으면 그 지점을 남긴다(대기 행을 다 봉인한 뒤에만)
                # 한계: 회전 중 옛 키와 새 키의 봉인기가 번갈아 돌면 표시도 번갈아 남는다(모두 재시작하면 멈춘다)
                if len(rows) < limit and self.collector_key:
                    mark = "to:" + audit_chain.key_id(self.collector_key)
                    last = Database.execute(conn, SELECT_COLLECTOR_KEY_MARK_QUERY).mappings().first()
                    # 봉인기가 쓴(MAC이 맞는) 표시만 믿는다. 다른 DB 역할이 넣은 가짜 표시로 진짜 표시를 막지 못한다
                    if not (last and last["note"] == mark and audit_chain.authentic(secret, last)):
                        marked = self.append(conn, audit_chain.chain_event(audit_chain.COLLECTOR_KEY_EVENT, mark), secret)
                        seq, previous = self._seal_rows(conn, secret, [Database.execute(
                            conn, SELECT_AUDIT_ROW_QUERY, {"row_id": marked.id}).mappings().one()], seq, previous)
                        sealed += 1
                return {**done, "sealed": sealed, "head": (seq, previous)}

    def _baseline(self, conn, secret: bytes) -> dict:
        """인증된 시작(GENESIS) 행을 기록하기 전에 예전 행을 묶음 단위로 봉인"""
        seq, previous, cursor = 0, "", None
        while True:
            rows = Database.rows(conn, _unsealed_batch_query(cursor))
            if not rows:
                break
            seq, previous = self._seal_rows(conn, secret, rows, seq, previous)
            cursor = (rows[-1]["created_at"], rows[-1]["id"])
        started = self.append(conn, audit_chain.chain_event(
            audit_chain.GENESIS_EVENT, f"legacy_rows={seq} key={audit_chain.key_id(secret)}"), secret)
        seq, previous = self._seal_rows(conn, secret, [Database.execute(
            conn, SELECT_AUDIT_ROW_QUERY, {"row_id": started.id}).mappings().one()], seq, previous)
        return {"sealed": seq, "head": (seq, previous)}

    def _seal_rows(self, conn, secret: bytes, rows: list, seq: int, previous: str) -> tuple[int, str]:
        """봉인 대기 행에 연속 순번과 이어진 MAC을 붙임"""
        sealed = []
        for row in rows:
            seq += 1
            previous = audit_chain.link(secret, previous, seq, row)
            sealed.append({"row_id": row["id"], "row_seq": seq, "row_mac": previous})
            # 수집기는 SIEM 감사 payload를 직접 쓰지 않는다. 제어 봉인기가 인증된 원본에서만 만든다.
            if audit_chain.collector_authentic(self.collector_key, row):
                event = _event(row)
                if export_audit(event):
                    self.enqueue_verified(conn, audit_action(event))
        if sealed:
            Database.execute(conn, SEAL_AUDIT_ROWS_QUERY, sealed)
        return seq, previous

    def page(self, after_seq: int = 0, limit: int = AUDIT_VERIFY_PAGE) -> list[dict]:
        """
        봉인된 행을 체인 순서로, 주어진 순번 뒤부터 읽음

        Args:
            after_seq: 이 순번보다 큰 행부터 읽는다
            limit: 최대 행 수

        Returns:
            list[dict]: chain_seq 순 행
        """
        with self.engine.connect() as conn:
            return Database.rows(conn, SELECT_AUDIT_CHAIN_PAGE_QUERY, {"after_seq": after_seq, "limit": limit})

    def unsealed(self, limit: int = AUDIT_UNSEALED_LIMIT) -> list[dict]:
        """
        아직 봉인을 기다리는 가장 오래된 행을 읽음

        Args:
            limit: 최대 행 수

        Returns:
            list[dict]: created_at 순 행
        """
        with self.engine.connect() as conn:
            return Database.rows(conn, SELECT_UNSEALED_AUDIT_QUERY, {"limit": limit})

    def count_unsealed(self) -> int:
        """표시용 표본과 무관하게 전체 미봉인 행을 센다."""
        with self.engine.connect() as conn:
            return conn.scalar(select(func.count()).select_from(finding_events).where(finding_events.c.chain_seq.is_(None)))

    def outside_chain(self, limit: int = AUDIT_OUTSIDE_CHAIN_LIMIT) -> list[dict]:
        """
        체인 페이지 읽기로는 닿지 않는 잘못된 순번(chain_seq < 1)의 행을 읽음

        Args:
            limit: 최대 행 수

        Returns:
            list[dict]: 잘못된 위치의 행
        """
        with self.engine.connect() as conn:
            return Database.rows(conn, SELECT_AUDIT_OUTSIDE_CHAIN_QUERY, {"limit": limit})

    def chain_events(self) -> list[dict]:
        """
        체인 시작·앵커·되감기 행을 봉인되지 않은 것까지 포함해 읽음

        Returns:
            list[dict]: chain_seq 순 행
        """
        with self.engine.connect() as conn:
            return Database.rows(conn, SELECT_AUDIT_CHAIN_ROWS_QUERY)

    def macs_at(self, seqs: list[int]) -> dict[int, str | None]:
        """
        주장된 순번들의 chain_mac을 500개씩 나눠 읽음(정수가 아닌 값은 무시)

        Args:
            seqs: 확인할 chain_seq 목록

        Returns:
            dict[int, str | None]: {순번: chain_mac}, 해당 순번의 행이 없으면 빠진다
        """
        out: dict[int, str | None] = {}
        wanted = sorted({seq for seq in seqs if isinstance(seq, int)})
        with self.engine.connect() as conn:
            for start in range(0, len(wanted), AUDIT_EVENT_LOOKUP_BATCH_SIZE):
                chunk = wanted[start:start + AUDIT_EVENT_LOOKUP_BATCH_SIZE]
                out.update({row.chain_seq: row.chain_mac
                            for row in Database.execute(conn, SELECT_AUDIT_MACS_QUERY, {"seqs": chunk})})
        return out

    def for_finding(self, finding_id: uuid.UUID) -> list[FindingEvent]:
        """
        finding 하나의 감사 이력을 시간 순으로 읽음

        Args:
            finding_id: finding ID

        Returns:
            list[FindingEvent]: created_at 순 이벤트
        """
        with self.engine.connect() as conn:
            rows = Database.rows(conn, SELECT_FINDING_EVENTS_QUERY, {"finding_id": finding_id})
            return [_event(r) for r in rows]

    @staticmethod
    def _history_columns():
        c = finding_events.c
        target = func.coalesce(c.target_type, "finding")
        action = case((target == "finding", "FINDING_" + c.event_type), else_=c.event_type)
        return action, c.actor, target

    @staticmethod
    def _period(query, since, until):
        if since:
            query = query.where(finding_events.c.created_at >= since)
        if until:
            query = query.where(finding_events.c.created_at < until)
        return query

    def history_batches(self, since, until, before, filters, event_id, limit, batch_size, subject=None, *, exclude_actor=None):
        """기간과 열 조건을 먼저 적용하고 (시각, UUID) 순으로 한 묶음을 읽는다. subject는 대상 ID이거나 요청 행의 경로 변수 값"""
        c = finding_events.c
        query = self._period(select(finding_events), since, until)
        for column, values in zip(self._history_columns(), filters, strict=True):
            if values:
                query = query.where(column.in_(values))
        if exclude_actor:
            query = query.where(c.actor != exclude_actor)
        if event_id:
            query = query.where(c.id == event_id)
        if subject:
            # 한계: 요청 행의 경로 변수는 note JSON 안이라 LIKE로 훑는다 — 대상 하나의 기록 탭용, 표가 커지면 색인 열로 뺀다
            try:
                key = uuid.UUID(subject)
                # coalesce(target_id, finding_id)와 같은 뜻이되 각 열의 색인을 쓸 수 있는 꼴
                by_id = or_(c.target_id == key, and_(c.target_id.is_(None), c.finding_id == key))
            except ValueError:
                by_id = None
            text_match = and_(c.target_type == "api_request", c.note.contains(f'"{subject}"', autoescape=True))
            query = query.where(or_(by_id, text_match) if by_id is not None else text_match)
        if before:
            stamp, recovered, key = before
            query = query.where(c.created_at <= stamp if recovered else tuple_(c.created_at, c.id) < (stamp, uuid.UUID(key)))
        query = query.order_by(c.created_at.desc(), c.id.desc())
        if limit is not None:
            query = query.limit(limit)
        with self.engine.connect() as conn, conn.execute(query.execution_options(yield_per=batch_size)) as result:
            for batch in result.mappings().partitions(batch_size):
                yield [_event(row) for row in batch]

    def history_facets(self, since, until, actors=()):
        """행 본문을 읽지 않고 기간 안의 작업·행위자·대상별 건수를 구한다. 요청 시작 행은 결과 행과 한 건이라 세지 않는다"""
        action, actor, target = self._history_columns()
        query = self._period(select(action, actor, target, func.count()), since, until).where(
            finding_events.c.event_type != "API_REQUEST_STARTED")
        if actors:
            query = query.where(finding_events.c.actor.in_(actors))
        with self.engine.connect() as conn:
            return conn.execute(query.group_by(action, actor, target)).all()

    def finished_requests(self, started: list[tuple[uuid.UUID, datetime]]) -> set[uuid.UUID]:
        """시작 행(요청 ID, 시각) 가운데 결과 행이 있는 요청 ID. 결과는 시작 뒤 REQUEST_RESULT_WINDOW 안에만 찾는다(시각 색인)"""
        if not started:
            return set()
        c = finding_events.c
        query = select(c.target_id).where(
            c.created_at >= min(at for _, at in started), c.created_at < max(at for _, at in started) + REQUEST_RESULT_WINDOW,
            c.target_type == "api_request", c.event_type != "API_REQUEST_STARTED",
            c.target_id.in_([request for request, _ in started]))
        with self.engine.connect() as conn:
            return set(conn.scalars(query))

    def activity_signals(self, since, until, *, bulk_reads: int, bulk_rows: int, failures: int, actors=(), zone="UTC",
                         work_hours=(8, 20)) -> dict:
        """
        사람 활동 행에서 이상 징후 후보를 센다 (대량 조회·내려받기, 실패 반복, 업무시간 밖 행위)

        Args:
            since·until: 기간
            bulk_reads: 하루 개인정보 조회(사람 목록을 실은 응답)·내려받기 행이 이 수 이상이면 대량 조회
            bulk_rows: 하루에 본 사람 수 합이 이 수 이상이면 대량 조회
            failures: 기간 안의 거절·실패 행이 이 수 이상이면 실패 반복
            actors: 이 행위자만 (비면 모두)
            zone: 하루·업무시간을 나누는 IANA 시간대 (호출자가 검사한 이름)
            work_hours: 업무시간 [시작, 끝) 시, 주말(토·일)은 모두 업무시간 밖

        Returns:
            dict: {"bulk": [{actor, day, reads, rows}], "failures": [{actor, name, count, first_at, last_at}],
                "off_hours": [{actor, count, last_at}]} — name은 그 행위자의 요청 행 note 이름(기계 신원의 이름)
        """
        c = finding_events.c
        # CASE로 감싸 요청 행의 note만 JSON으로 읽는다(다른 행의 평문 note를 먼저 변환하다 실패하지 않게)
        note = case((c.target_type == "api_request", cast(c.note, JSONB)))
        base = self._period(select(), since, until).where(c.target_type == "api_request")
        if actors:
            base = base.where(c.actor.in_(actors))
        local = func.timezone(zone, c.created_at)
        day = func.date_trunc("day", local)
        rows = func.coalesce(func.sum(cast(note["rows"].astext, Integer)), 0)
        # 개인정보 조회 = 사람 목록을 실은 응답(요청 행에 rows가 있다 — activity_audit_middleware.counted)과 내려받기만. 모든 GET을 세면
        # 콘솔이 몇 초마다 다시 읽는 요청이 하루 수만 번으로 잡혀 모두가 대량 조회가 된다
        reads = (base.add_columns(c.actor, day.label("day"), func.count().label("reads"), rows.label("rows"))
                 .where(c.event_type.in_(("API_REQUEST_SUCCEEDED", "API_REQUEST_ACCEPTED")),
                        or_(note["rows"].astext.isnot(None), note["route"].astext.like("%/export")))
                 .group_by(c.actor, day)
                 .having(or_(func.count() >= bulk_reads, rows >= bulk_rows))
                 .order_by(func.count().desc()).limit(SIGNAL_LIMIT))
        failed = (base.add_columns(c.actor, func.max(note["name"].astext).label("name"), func.count().label("count"),
                                   func.min(c.created_at).label("first_at"), func.max(c.created_at).label("last_at"))
                  .where(c.event_type.in_(("API_REQUEST_DENIED", "API_REQUEST_FAILED")))
                  .group_by(c.actor).having(func.count() >= failures)
                  .order_by(func.count().desc()).limit(SIGNAL_LIMIT))
        hour = func.extract("hour", local)
        # 사람 요청만: 미확인 호출·시스템·기계 신원은 뺀다
        human = self._period(select(), since, until).where(c.target_type == "api_request",
                                                          c.actor != "UNKNOWN", ~c.actor.like("system:%"),
                                                          ~c.actor.like("machine:%"))
        if actors:
            human = human.where(c.actor.in_(actors))
        late = (human.add_columns(c.actor, func.count().label("count"), func.max(c.created_at).label("last_at"))
                .where(c.event_type != "API_REQUEST_STARTED",
                       or_(func.extract("isodow", local) >= 6, hour < work_hours[0], hour >= work_hours[1]))
                .group_by(c.actor).order_by(func.count().desc()).limit(SIGNAL_LIMIT))
        with self.engine.connect() as conn:
            return {"bulk": [dict(r) for r in conn.execute(reads).mappings()],
                    "failures": [dict(r) for r in conn.execute(failed).mappings()],
                    "off_hours": [dict(r) for r in conn.execute(late).mappings()]}

    def keeping(self, review_event: str) -> dict:
        """
        보존·점검 상태에 쓰는 값: 가장 오래된 감사 행의 시각, 마지막 점검 행, DB 시각

        Args:
            review_event: 점검 기록 행의 event_type

        Returns:
            dict: {"oldest_at", "last_review": FindingEvent | None, "db_at"}
        """
        c = finding_events.c
        with self.engine.connect() as conn:
            oldest = conn.scalar(select(func.min(c.created_at)))
            row = conn.execute(select(finding_events).where(c.event_type == review_event)
                               .order_by(c.created_at.desc(), c.id.desc()).limit(1)).mappings().first()
            db_at = conn.scalar(select(func.clock_timestamp()))
        return {"oldest_at": oldest, "last_review": _event(row) if row else None, "db_at": db_at}

    def recorded_stops(self, ids):
        c = finding_events.c
        with self.engine.connect() as conn:
            return set(conn.scalars(select(c.target_id).where(c.target_type == "connection",
                c.event_type == "CONNECTION_STOPPED", c.target_id.in_(ids)).distinct())) if ids else set()

    def event_time(self, event_id):
        with self.engine.connect() as conn:
            return conn.scalar(select(finding_events.c.created_at).where(finding_events.c.id == event_id))

    def recent(self, limit: int = AUDIT_RECENT_LIMIT) -> list[FindingEvent]:
        """
        최근 감사 이벤트를 최신 순으로 읽음

        Args:
            limit: 최대 이벤트 수

        Returns:
            list[FindingEvent]: 최신 이벤트부터
        """
        with self.engine.connect() as conn:
            rows = Database.rows(conn, SELECT_RECENT_EVENTS_QUERY, {"limit": limit})
            return [_event(r) for r in rows]
