"""
연결 revision에 묶인 coverage 수집 실행 저장(기존 저장소 DB 사용)

짧은 행 잠금 트랜잭션으로 원자적으로 쓴다. 실행 순서(sequence)는 도착 순서가 아니라 서버가 시작한 순서다.
잠금 순서는 언제나 연결 → 실행이다.

1. 연결 만들기·바꾸기: 바꿀 때마다 revision을 올리고, 수집기 토큰은 해시만 저장
2. 실행 시작(start): 연결 revision과 계약을 확인하고 sequence를 하나 올림(같은 request_id 재전송은 같은 실행)
3. 배치 추가(append): 범위·레코드 검사 후 저장(같은 번호 재전송은 digest가 같아야 함)
4. 실행 종료(finish): 배치가 빠짐없이 왔는지 확인하고 상태·이유·완전성 근거를 정함
5. 읽기(snapshots): 실패·빈 실행 뒤에도 마지막 관측과 마지막 완전 수집을 이력으로 함께 돌려줌
"""

from __future__ import annotations

import hashlib
import logging
import secrets
import uuid
from contextlib import contextmanager
from datetime import UTC, datetime

from sqlalchemy import (
    JSON,
    Text,
    and_,
    bindparam,
    case,
    cast,
    func,
    insert,
    literal_column,
    select,
    true,
    update,
)
from sqlalchemy.dialects.postgresql import aggregate_order_by
from sqlalchemy.exc import IntegrityError

from cremore.config import COVERAGE_RUN_LIFETIME as RUN_LIFETIME
from cremore.config import (
    COVERAGE_RUN_LIST_LIMIT,
)
from cremore.engine.coverage import SUPERSEDED_REASON

# SaaS·클라우드가 SQLAlchemy 없이 던질 수 있도록 coverage_error에 정의한다.
# 플랫폼 코드가 이 모듈에서 import하므로 여기서 다시 내보낸다.
from cremore.engine.coverage.coverage_error import CoverageError
from cremore.engine.coverage.coverage_model import (
    Batch,
    ConnectionSpec,
    Contract,
    Finish,
    digest,
    in_scope,
)
from cremore.engine.store.schema import (
    coverage_batches,
    coverage_connections,
    coverage_entities,
    coverage_records,
    coverage_runs,
)
from cremore.utils.database import Database
from cremore.utils.logger import STACK_ONLY
from cremore.utils.time_format import utc

logger = logging.getLogger(__name__)

SELECT_CONNECTIONS_QUERY = select(coverage_connections).order_by(coverage_connections.c.updated_at)
# 연결마다 (connection_id, sequence) 색인을 최근 실행부터 거꾸로 읽어 처음 맞는 행 하나만 본다. 실행 이력 전체를 묶어 세지 않는다
# (비신원 수집 실행은 지우지 않아 해마다 연결당 수천 행씩 늘고, 운영 상태 조회가 5초마다 부른다).
# 연결 설정이 바뀌어 새 수집으로 이어진 실행(대체됨 — 사유 SUPERSEDED_REASON)은 연결의 최근 시도로 세지 않는다
_NEWEST_RUN = (select(coverage_runs).where(
    coverage_runs.c.connection_id == coverage_connections.c.id,
    coverage_runs.c.status.in_(bindparam("statuses", expanding=True)), coverage_runs.c.finished_at.isnot(None),
    ~and_(coverage_runs.c.status == "FAILED",
          func.coalesce(coverage_runs.c.reasons[0].as_string(), "") == SUPERSEDED_REASON))
    .order_by(coverage_runs.c.sequence.desc()).limit(1).lateral())
SELECT_NEWEST_RUNS_QUERY = select(_NEWEST_RUN).select_from(coverage_connections.join(_NEWEST_RUN, true()))
SELECT_BATCH_QUERY = select(coverage_batches).where(coverage_batches.c.run_id == bindparam("run_id"),
                                                    coverage_batches.c.index == bindparam("index"))
INSERT_BATCH_QUERY = insert(coverage_batches)


def _get_row_query(table, row_id, lock):
    """id로 행 하나를 읽는 조회문(lock이면 SELECT … FOR UPDATE)"""
    query = select(table).where(table.c.id == row_id)
    return query.with_for_update() if lock else query


def _put_row_query(table, row, new):
    """새 행이면 INSERT, 아니면 id로 UPDATE"""
    statement = insert(table) if new else update(table).where(table.c.id == row["id"])
    return statement.values(**row)


def _connection_runs_query(cid, *, limit, request_id, observed, status):
    """연결의 실행 조회문(최신 순). observed면 항목이 있는 COMPLETE·PARTIAL 실행만"""
    query = select(coverage_runs).where(coverage_runs.c.connection_id == cid).order_by(coverage_runs.c.sequence.desc())
    if request_id is not None:
        query = query.where(coverage_runs.c.request_id == request_id)
    if status is not None:
        query = query.where(coverage_runs.c.status == status)
    if observed:
        query = query.where(coverage_runs.c.status.in_(("COMPLETE", "PARTIAL")), coverage_runs.c.item_count > 0)
    if limit is not None:
        query = query.limit(limit)
    return query


def _batches_query(rid, limit):
    return (select(coverage_batches).where(coverage_batches.c.run_id == rid)
            .order_by(coverage_batches.c.index).limit(limit))


# 사용 근거를 읽지 않는 조회는 배치의 사용(USAGE) 항목을 DB에서 빼고 읽는다. 파이썬에서 수십만 개를 만들고
# 버리지 않는다. read는 뺀 것까지 센 배치의 원래 항목 수다(잘림 판정용). json 함수만 써서 항목 본문·키 순서가 그대로고
# 거르는 규칙은 파이썬의 item.get("evidence") != "USAGE"와 같다(evidence가 없거나 null이면 남긴다). \u0000 이스케이프가
# 든 배치는 json 필드 접근이 오류라서 거르지 않고 그대로 돌려주고 호출자가 같은 규칙으로 뺀다(검사하지 않는 칸에 올 수 있다).
# 짝 없는 서로게이트 이스케이프(\ud800)도 필드 접근이 오류지만, 배치는 append가 저장한 model_dump뿐이고 길이·형식 제한이
# 있는 문자열 칸은 pydantic이 그 값을 거절해 들어오지 않는다(제한 없는 str 칸을 더하면 여기도 걸러야 한다).
# 배치마다 사용 항목 수를 저장하지 않아 DB는 읽는 실행의 배치를 모두 파싱한다. 이전 방식 연결이 계속 크면 append에서
# 사용 아닌 항목 수를 저장해 사용 항목만 든 배치를 건너뛴다
_BATCH_ITEMS = coverage_batches.c["items"]
_BATCH_ITEM = func.json_array_elements(_BATCH_ITEMS).table_valued("value", with_ordinality="ordinality").render_derived()
_BATCH_ITEMS_WITHOUT_USAGE = case(
    (func.strpos(cast(_BATCH_ITEMS, Text), "\\u0000") > 0, _BATCH_ITEMS),
    else_=select(func.coalesce(func.json_agg(aggregate_order_by(_BATCH_ITEM.c.value, _BATCH_ITEM.c.ordinality)),
                               literal_column("'[]'::json"), type_=JSON))
    .where(_BATCH_ITEM.c.value.op("->>")(literal_column("'evidence'")).is_distinct_from("USAGE")).scalar_subquery())


def _batches_without_usage_query(rid, limit):
    return (select(_BATCH_ITEMS_WITHOUT_USAGE.label("items"), func.json_array_length(_BATCH_ITEMS).label("read"))
            .where(coverage_batches.c.run_id == rid).order_by(coverage_batches.c.index).limit(limit))


def token_hash(value):
    """
    수집기 토큰의 SHA-256 16진수(DB에는 토큰 대신 이 값만 저장한다)

    Args:
        value: 수집기 토큰

    Returns:
        str: 64자 16진수
    """
    return hashlib.sha256(value.encode()).hexdigest()


class CoverageStore:
    """coverage 연결·실행·배치 저장소(흐름은 모듈 설명 참고)"""

    def __init__(self, repo):
        self.repo, self.engine = repo, repo.engine
        self.connections, self.runs, self.batches = coverage_connections, coverage_runs, coverage_batches
        self.entities, self.records = coverage_entities, coverage_records

    @contextmanager
    def transaction(self):
        """
        짧은 트랜잭션 하나(블록이 정상으로 끝나면 커밋, 예외면 롤백)

        Returns:
            Iterator[Connection]: 트랜잭션 연결
        """
        with self.engine.begin() as conn:
            yield conn

    def get_row(self, conn, name, row_id, lock=False):
        """현재 트랜잭션에서 coverage 행 하나를 읽는다.

        Args:
            conn: 호출자의 DB 연결.
            name: 저장소가 소유한 테이블 속성 이름.
            row_id: 조회할 행 ID.
            lock: 행 잠금을 함께 획득할지 여부.

        Returns:
            dict | None: 행이 없으면 None.
        """
        return Database.first(conn, _get_row_query(getattr(self, name), row_id, lock))

    def put_row(self, conn, name, row, new=False):
        """coverage 행을 삽입하거나 기존 행을 갱신한다.

        Args:
            conn: 호출자의 DB 연결.
            name: 저장소가 소유한 테이블 속성 이름.
            row: 저장할 행 값.
            new: 새 행 삽입이면 True, 기존 ID 갱신이면 False.

        Returns:
            None: 쓰기를 실행하며 바깥 트랜잭션이 커밋한다.
        """
        Database.execute(conn, _put_row_query(getattr(self, name), row, new))

    def create(self, spec: ConnectionSpec, actor: str, *, connection_id=None):
        """
        coverage 연결을 만들고 수집기 토큰을 한 번 발급

        토큰 원문은 돌려주기만 하고 DB에는 token_hash만 남긴다. 같은 ID가 있으면 CONNECTION_EXISTS로 거절한다.

        Args:
            spec: ConnectionSpec(schema 1) 또는 MetadataConnectionSpec(schema 2)
            actor: 만든 사람
            connection_id: 쓸 연결 ID (없으면 새 UUID)

        Returns:
            tuple: (연결 행, 수집기 토큰)
        """
        from cremore.engine.coverage.metadata_model import MetadataConnectionSpec
        if not isinstance(spec, (ConnectionSpec, MetadataConnectionSpec)):
            raise CoverageError("INVALID_COVERAGE_SPEC")
        token = secrets.token_urlsafe(32)
        row = {"id": connection_id or uuid.uuid4(), "spec": spec.model_dump(), "revision": 1, "sequence": 0,
               "enabled": True, "token_hash": token_hash(token), "created_by": actor,
               "updated_by": actor, "updated_at": datetime.now(UTC)}
        try:
            with self.transaction() as conn:
                if self.get_row(conn, "connections", row["id"]):
                    raise CoverageError("CONNECTION_EXISTS")
                self.put_row(conn, "connections", row, new=True)
        except IntegrityError:
            logger.debug("create: handled exception", exc_info=True, extra=STACK_ONLY)
            raise CoverageError("CONNECTION_EXISTS") from None
        return row, token

    def change(self, cid, revision, actor, *, spec=None, enabled=None, rotate=False):
        """
        연결의 spec·켜짐·토큰을 바꾸고 revision을 하나 올림

        알고 있는 revision이 현재와 다르면 CONNECTION_REVISION_CONFLICT, spec의 schema 버전을 바꾸려 하면
        COVERAGE_SCHEMA_MISMATCH로 거절한다. revision이 오르면 진행 중인 실행은 RUN_SCOPE_REVOKED가 된다.

        Args:
            cid: 연결 ID
            revision: 호출자가 알고 있는 현재 revision
            actor: 바꾼 사람
            spec: 새 spec (없으면 그대로)
            enabled: 새 켜짐 상태 (없으면 그대로)
            rotate: True면 수집기 토큰을 새로 발급

        Returns:
            tuple: (바뀐 연결 행, 새 토큰 또는 None)
        """
        with self.transaction() as conn:
            row = self.get_row(conn, "connections", cid, lock=True)
            if not row:
                raise CoverageError("CONNECTION_NOT_FOUND")
            if row["revision"] != revision:
                raise CoverageError("CONNECTION_REVISION_CONFLICT")
            token = secrets.token_urlsafe(32) if rotate else None
            if token:
                row["token_hash"] = token_hash(token)
            if spec is not None:
                if row["spec"].get("schema_version", 1) != spec.model_dump().get("schema_version", 1):
                    raise CoverageError("COVERAGE_SCHEMA_MISMATCH")
                row["spec"] = spec.model_dump()
            if enabled is not None:
                row["enabled"] = enabled
            row.update(revision=revision + 1, updated_by=actor, updated_at=datetime.now(UTC))
            self.put_row(conn, "connections", row)
        return row, token

    def get(self, cid):
        """
        연결 행 하나

        Args:
            cid: 연결 ID

        Returns:
            dict | None: 연결 행, 없으면 None
        """
        with self.transaction() as conn:
            return self.get_row(conn, "connections", cid)

    def list_connections(self):
        """
        모든 coverage 연결

        Returns:
            list[dict]: 갱신 시각 순서의 연결 행
        """
        with self.transaction() as conn:
            return Database.rows(conn, SELECT_CONNECTIONS_QUERY)

    def _connection_runs(self, conn, cid, *, limit=None, request_id=None, observed=False, status=None):
        return Database.rows(conn, _connection_runs_query(cid, limit=limit, request_id=request_id, observed=observed,
                                                          status=status))

    def connection_runs(self, cid, *, limit=COVERAGE_RUN_LIST_LIMIT):
        """
        연결의 실행 목록(최신 순, 관측 배치·계약은 빼고)

        Args:
            cid: 연결 ID
            limit: 최대 행 수

        Returns:
            list[dict]: id·revision·sequence·status·reasons·item_count·completeness·시작/종료 시각
        """
        with self.transaction() as conn:
            rows = self._connection_runs(conn, cid, limit=limit)
        return [{key: row.get(key) for key in ("id", "connection_id", "revision", "sequence", "status", "reasons",
                                               "item_count", "completeness", "started_at", "finished_at")} for row in rows]

    def latest_run(self, cid, *, status=None):
        """
        연결의 가장 최근 실행(관측 배치는 읽지 않음)

        Args:
            cid: 연결 ID
            status: 이 상태의 실행만 (예: 'COMPLETE', 없으면 상태 무관)

        Returns:
            dict | None: 실행 행, 없으면 None
        """
        with self.transaction() as conn:
            rows = self._connection_runs(conn, cid, limit=1, status=status)
            return rows[0] if rows else None

    def latest_runs(self):
        """
        연결마다 가장 최근에 끝난 실행, 가장 최근에 읽기가 된(COMPLETE·PARTIAL) 실행, 선언한 범위를 끝까지 읽은(COMPLETE) 가장 최근
        실행(배치는 빼고). 마지막 전체 성공 시각은 complete만 쓴다 — 일부만 읽은 실행이 그 시각을 덮지 않는다

        Returns:
            dict: {연결 ID: {'finished': 실행 행 | None, 'success': 실행 행 | None, 'complete': 실행 행 | None}}
        """
        slots = {"finished": ("COMPLETE", "PARTIAL", "FAILED"), "success": ("COMPLETE", "PARTIAL"), "complete": ("COMPLETE",)}
        result = {}
        with self.transaction() as conn:
            for slot, statuses in slots.items():
                newest = {row["connection_id"]: row
                          for row in Database.rows(conn, SELECT_NEWEST_RUNS_QUERY, {"statuses": statuses})}
                for cid, run in newest.items():
                    result.setdefault(cid, dict.fromkeys(slots))[slot] = run
        return result

    @staticmethod
    def authorize(owner, token):
        """
        수집기 토큰이 켜진 연결의 토큰과 같은지 상수 시간으로 비교(다르면 COLLECTOR_UNAUTHORIZED)

        Args:
            owner: 연결 행 (없으면 거절)
            token: 수집기가 보낸 토큰
        """
        if not owner or not owner["enabled"] or not secrets.compare_digest(owner["token_hash"], token_hash(token)):
            raise CoverageError("COLLECTOR_UNAUTHORIZED")

    def start(self, cid, revision, request_id, contract, *, token=None):
        """
        수집 실행을 시작하고 연결의 sequence를 하나 올림

        연결이 켜져 있고 revision·schema 버전이 맞아야 한다. schema 2는 계약의 scope_digest·수집기 주체 고정
        (principal_pin)·spec 사본을 확인하고 서버가 만든 계약으로 바꿔 저장한다. 같은 request_id 재전송은 계약과
        revision이 같을 때만 기존 실행을 돌려준다(다르면 RUN_REPLAY_CONFLICT). 같은 revision의 실행이 아직 유효하게
        RUNNING이면 COLLECTION_ALREADY_RUNNING이다.

        Args:
            cid: 연결 ID
            revision: 수집기가 아는 연결 revision
            request_id: 실행 요청 ID (UUID)
            contract: 실행 계약 dict
            token: 수집기 토큰 (worker 실행이면 None)

        Returns:
            dict: 실행 행
        """
        request_id = str(uuid.UUID(str(request_id)))
        with self.transaction() as conn:
            owner = self.get_row(conn, "connections", cid, lock=True)
            if token is not None:
                self._machine(owner, token)
            if not owner or not owner["enabled"]:
                raise CoverageError("CONNECTION_DISABLED_OR_MISSING")
            if owner["revision"] != revision:
                raise CoverageError("CONNECTION_REVISION_CONFLICT")
            version = owner["spec"].get("schema_version", 1)
            if contract.get("schema_version", 1) != version:
                raise CoverageError("COVERAGE_SCHEMA_MISMATCH")
            if version == 2:
                from cremore.engine.coverage.metadata_model import (
                    MetadataConnectionSpec,
                    MetadataContract,
                    metadata_contract,
                )
                spec = MetadataConnectionSpec.model_validate(owner["spec"])
                checked = MetadataContract.model_validate(contract)
                if checked.scope_digest != digest(spec.model_dump()):
                    raise CoverageError("CONNECTION_SCOPE_CONTRACT_MISMATCH")
                if spec.principal_pin and (not checked.principal_verified or checked.principal_id != spec.principal_pin):
                    raise CoverageError("COLLECTOR_PRINCIPAL_MISMATCH")
                expected = metadata_contract(spec, principal_id=checked.principal_id, principal_verified=checked.principal_verified)
                if checked.spec_snapshot is not None and checked.spec_snapshot != expected.spec_snapshot:
                    raise CoverageError("CONNECTION_SCOPE_CONTRACT_MISMATCH")
                contract = expected.model_dump()
            else:
                Contract.model_validate(contract)
            previous = next(iter(self._connection_runs(conn, cid, request_id=request_id)), None)
            if previous:
                if previous["contract"] != contract or previous["revision"] != revision:
                    raise CoverageError("RUN_REPLAY_CONFLICT")
                return previous
            latest = self._connection_runs(conn, cid, limit=1)
            if latest and latest[0]["revision"] == revision and latest[0]["status"] == "RUNNING" and utc(latest[0]["started_at"]) + RUN_LIFETIME > datetime.now(UTC):
                raise CoverageError("COLLECTION_ALREADY_RUNNING")
            owner["sequence"] += 1
            self.put_row(conn, "connections", owner)
            row = {"id": uuid.uuid4(), "connection_id": cid, "revision": revision,
                   "sequence": owner["sequence"], "request_id": request_id, "contract": contract,
                   "status": "RUNNING", "reasons": [], "item_count": 0,
                   "started_at": datetime.now(UTC), "finished_at": None, "completeness": None}
            self.put_row(conn, "runs", row, new=True)
            return row

    def _machine(self, owner, token):
        """수집기 토큰 호출 검사: 연결 자신의 토큰이어야 한다"""
        self.authorize(owner, token)

    def _owned(self, conn, cid, rid, token=None):
        """연결과 그 실행을 잠금. 연결이 꺼졌거나 revision이 바뀌었으면 RUN_SCOPE_REVOKED"""
        # 잠금 순서는 범위 변경을 포함해 언제나 연결 → 실행이다.
        owner = self.get_row(conn, "connections", cid, lock=True)
        if token is not None:
            self._machine(owner, token)
        run = self.get_row(conn, "runs", rid, lock=True)
        if not owner or not run or run["connection_id"] != cid:
            raise CoverageError("RUN_NOT_FOUND")
        if not owner["enabled"] or owner["revision"] != run["revision"]:
            raise CoverageError("RUN_SCOPE_REVOKED")
        return owner, run

    def _batches(self, conn, rid, limit=None, *, include_usage=True):
        query = _batches_query(rid, limit) if include_usage else _batches_without_usage_query(rid, limit)
        return Database.rows(conn, query)

    def append(self, cid, rid, batch: Batch, *, token=None, trusted_discovery=False):
        """
        실행에 관측 배치 하나를 저장

        수집기 토큰 문자열이 든 항목은 UNSAFE_METADATA로 거절한다. 같은 번호 배치 재전송은 digest가 같으면 무시하고
        다르면 BATCH_REPLAY_CONFLICT다. 닫혔거나 수명이 지난 실행, 범위 밖 항목, 레코드 예산 초과는 거절한다.
        schema 2 배치는 같은 트랜잭션에서 entity·record 투영(metadata_store.project_batch)까지 한다.

        Args:
            cid: 연결 ID
            rid: 실행 ID
            batch: Batch(schema 1) 또는 MetadataBatch(schema 2)
            token: 수집기 토큰 (worker 실행이면 None)
            trusted_discovery: worker가 직접 수집한 배치인지 (토큰 호출에서는 MACHINE_DISCOVERY_NOT_ALLOWED)
        """
        items = [item.model_dump() for item in batch.items]
        if token is not None and any(token in str(item) for item in items):
            raise CoverageError("UNSAFE_METADATA")
        checksum = digest(items)
        with self.transaction() as conn:
            owner, run = self._owned(conn, cid, rid, token)
            version = run["contract"].get("schema_version", 1)
            if batch.model_dump().get("schema_version", 1) != version:
                raise CoverageError("COVERAGE_SCHEMA_MISMATCH")
            if token is not None and trusted_discovery:
                raise CoverageError("MACHINE_DISCOVERY_NOT_ALLOWED")
            previous = Database.execute(conn, SELECT_BATCH_QUERY, {"run_id": rid, "index": batch.index}).mappings().first()
            if previous:
                if previous["digest"] != checksum:
                    raise CoverageError("BATCH_REPLAY_CONFLICT")
                return
            if run["status"] != "RUNNING" or utc(run["started_at"]) + RUN_LIFETIME < datetime.now(UTC):
                raise CoverageError("RUN_CLOSED_OR_EXPIRED")
            if version == 2:
                from cremore.engine.coverage.metadata_model import (
                    MetadataConnectionSpec,
                    in_metadata_scope,
                )
                from cremore.engine.coverage.provider_registry_engine import validate_record
                spec = MetadataConnectionSpec.model_validate(owner["spec"])
                if any(not in_metadata_scope(spec, item) or not validate_record(spec, item, trusted_discovery=trusted_discovery) for item in batch.items):
                    raise CoverageError("METADATA_OUTSIDE_APPROVED_SCOPE")
            else:
                spec = ConnectionSpec.model_validate(owner["spec"])
                if any(not in_scope(spec, item) for item in batch.items):
                    raise CoverageError("OBSERVATION_OUTSIDE_SCOPE")
            if run["item_count"] + len(items) > spec.max_records:
                raise CoverageError("RUN_ITEM_LIMIT")
            run["item_count"] += len(items)
            self.put_row(conn, "runs", run)
            row = {"run_id": rid, "index": batch.index, "digest": checksum, "items": items}
            Database.execute(conn, INSERT_BATCH_QUERY, row)
            if version == 2:
                from cremore.engine.coverage.metadata_projection_engine import project_batch
                project_batch(self, conn, run, batch)

    def finish(self, cid, rid, outcome: Finish, *, token=None, indexed_epoch=None):
        """
        실행을 닫고 상태·이유·완전성 근거를 정함

        배치 번호가 0부터 빠짐없고 항목 수가 맞아야 한다(아니면 INCOMPLETE_SUBMISSION). 미해결 항목·불완전한 원천
        보고가 있으면 COMPLETE를 PARTIAL로 낮춘다. 이미 닫힌 실행에 같은 결과를 다시 보내면 그 실행을 돌려주고,
        다르면 RUN_REPLAY_CONFLICT다.

        Args:
            cid: 연결 ID
            rid: 실행 ID
            outcome: Finish(schema 1) 또는 MetadataFinish(schema 2)
            token: 수집기 토큰 (worker 실행이면 None)
            indexed_epoch: 내부 Event History 작업의 승인 세대. 관측 수는 제출값 대신 DB 색인에서 확인한다.

        Returns:
            dict: 닫힌 실행 행
        """
        with self.transaction() as conn:
            owner, run = self._owned(conn, cid, rid, token)
            version = run["contract"].get("schema_version", 1)
            if outcome.model_dump().get("schema_version", 1) != version:
                raise CoverageError("COVERAGE_SCHEMA_MISMATCH")
            batches = self._batches(conn, rid)
            items = [item for batch in batches for item in batch["items"]]
            if [batch["index"] for batch in batches] != list(range(outcome.batch_count)) or len(items) != outcome.item_count:
                raise CoverageError("INCOMPLETE_SUBMISSION")
            item_count = len(items)
            reasons = sorted(set(outcome.reasons))
            if indexed_epoch is not None:
                # 외부 수집기의 배치 계약을 우회할 수 없고, 현재 작업이 저장한 색인만 마감한다.
                from cremore.engine.coverage.cloudtrail_store import CloudTrailStore
                from cremore.engine.store.transaction import bind_repository

                if token is not None or version != 1 or batches:
                    raise CoverageError("COVERAGE_SCHEMA_MISMATCH")
                indexed = CloudTrailStore(bind_repository(self.repo, conn))
                saved = indexed.get(cid)
                if (not saved or saved["epoch"] != indexed_epoch or saved["revision"] != run["revision"]
                        or saved["contract"] != run["contract"] or saved["state"].get("run_id") != str(rid)):
                    raise CoverageError("CLOUDTRAIL_SCOPE_REVOKED")
                state = saved["state"]
                item_count = indexed.count_items(cid, indexed_epoch, state["window_start"], state["window_end"])
                reasons = sorted(set(reasons) | set(state["reasons"]))
                if outcome.status == "COMPLETE" and not state.get("scope_complete"):
                    reasons = sorted(set(reasons) | {"BACKFILL_PENDING"})
            if version == 2:
                reports = [item for item in items if item["record_type"] == "operation_report"]
                if not reports:
                    reasons = sorted(set(reasons) | {"SOURCE_COVERAGE_NOT_REPORTED"})
                # 원천은 중간 페이지 보고를 낼 수 있다. 마지막 보고는 명시적이어야 하며,
                # 실패하거나 알 수 없는 원천을 빈 완전 결과로 만들지 않는다.
                terminal = {}
                for item in reports:
                    key = (item["provenance"]["operation"], digest(item["scope"]), item["provenance"]["resource_id"])
                    terminal[key] = item
                if any(item["status"] not in ("COMPLETE", "NOT_REQUESTED") for item in terminal.values()):
                    reasons = sorted(set(reasons) | {"SOURCE_COLLECTION_INCOMPLETE"})
                if any(item.get("value_match", {}).get("evidence") == "UNRESOLVED" for item in items if item.get("value_match")):
                    reasons = sorted(set(reasons) | {"UNRESOLVED_ITEMS"})
            else:
                if any(item["evidence"] == "UNRESOLVED" for item in items):
                    reasons = sorted(set(reasons) | {"UNRESOLVED_ITEMS"})
                operation_items = [item for item in items if item["evidence"] == "OPERATION"]
                operations = [item["operation"] for item in operation_items]
                if len({(item["operation"]["name"], item["reference"], item["region"]) for item in operation_items}) != len(operations):
                    raise CoverageError("DUPLICATE_OPERATION_REPORT")
                if any(op["status"] in ("PARTIAL", "FAILED") for op in operations):
                    reasons = sorted(set(reasons) | {"SOURCE_COLLECTION_INCOMPLETE"})
            status = "PARTIAL" if outcome.status == "COMPLETE" and reasons else outcome.status
            # 운영자가 지정한 비밀(references, AWS Secrets Manager)만 읽는 실행은 목록을 읽지 않는다. 완전한 것은
            # API 목록이 아니라 운영자의 목록이다.
            named = version == 1 and bool(owner["spec"].get("references"))
            completeness = ("OPERATOR_DECLARED" if named else "API_LISTING") if status == "COMPLETE" else None
            if run["status"] != "RUNNING":
                if ((run["status"], run["reasons"], run["item_count"], run.get("completeness"))
                        != (status, reasons, item_count, completeness)):
                    raise CoverageError("RUN_REPLAY_CONFLICT")
                return run
            if utc(run["started_at"]) + RUN_LIFETIME < datetime.now(UTC):
                raise CoverageError("RUN_EXPIRED")
            run.update(status=status, reasons=reasons, item_count=item_count, finished_at=datetime.now(UTC),
                       completeness=completeness)
            self.put_row(conn, "runs", run)
            if version == 2:
                from cremore.engine.coverage.metadata_projection_engine import finish_projection
                finish_projection(self, conn, run)
            return run

    def snapshots(self, cid, limit=2, *, max_items=None, include_usage=True):
        """
        연결의 최근 실행과 그 관측 항목

        limit가 2 이상이면 마지막으로 관측이 있던 실행과 마지막 COMPLETE 실행도 함께 돌려준다(이력이지 현재 보관·
        부재의 증거가 아니다). RUNNING 실행의 항목은 비운다.

        Args:
            cid: 연결 ID
            limit: 최근 실행 수
            max_items: 모든 실행을 합친 항목 수 상한 (없으면 제한 없음). 실행마다 남은 상한만큼의 배치까지 읽는다
            include_usage: False면 사용(USAGE) 항목을 DB에서 빼고 읽는다(\\u0000이 든 배치는 파이썬에서 같은 규칙으로
                뺀다). 뺀 항목은 항목 상한에 들지 않고 잘림으로 보지 않는다(읽은 배치 수 상한에 남은 배치가 잘리면 잘림이다)

        Returns:
            list[dict]: 실행 행마다 items와 truncated(항목이 잘렸는지)를 붙인 목록
        """
        with self.transaction() as conn:
            rows = self._connection_runs(conn, cid, limit=limit)
            # 실패·빈 수집이 몇 번이어도 마지막 관측 근거를 남긴다. 이력일 뿐 현재 보관의 증거가 아니다.
            if limit > 1:
                for previous in self._connection_runs(conn, cid, limit=1, observed=True):
                    if all(row["id"] != previous["id"] for row in rows):
                        rows.append(previous)
                # 부분 실행이 반복되면 마지막 완전 기준선이 밀려날 수 있다. 그 사실을 이력으로 남기며
                # 현재 부재로 보지 않는다.
                for previous in self._connection_runs(conn, cid, limit=1, status="COMPLETE"):
                    if all(row["id"] != previous["id"] for row in rows):
                        rows.append(previous)
            for row in rows:
                batches = [] if row["status"] == "RUNNING" else self._batches(conn, row["id"], max_items,
                                                                             include_usage=include_usage)
                # DB가 거르지 못한 배치(\u0000)의 사용 항목도 같은 규칙으로 뺀다
                kept = [item for batch in batches for item in batch["items"]
                        if include_usage or item.get("evidence") != "USAGE"]
                read = len(kept) if include_usage else sum(batch["read"] for batch in batches)
                row["items"] = kept[:max_items]
                # 뺀 사용 항목은 읽은 것으로 센다. 항목 상한이나 배치 수 상한에 잘린 경우만 truncated다
                row["truncated"] = (row["status"] != "RUNNING"
                                    and len(row["items"]) + read - len(kept) < row["item_count"])
                if max_items is not None:
                    max_items -= len(row["items"])
            return rows

    def abort(self, cid, rid, reason):
        """
        worker 내부 실패로 실행을 FAILED로 닫음(범위가 취소된 뒤에도 닫는다)

        Args:
            cid: 연결 ID
            rid: 실행 ID
            reason: 실패 이유 코드
        """
        with self.transaction() as conn:
            self.get_row(conn, "connections", cid, lock=True)
            row = self.get_row(conn, "runs", rid, lock=True)
            if row and row["connection_id"] == cid and row["status"] == "RUNNING":
                row.update(status="FAILED", reasons=[reason], finished_at=datetime.now(UTC))
                self.put_row(conn, "runs", row)
