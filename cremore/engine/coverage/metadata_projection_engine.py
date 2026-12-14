"""불변 metadata 배치의 행 투영.

1. 배치와 레코드를 같은 트랜잭션에서 쓴다.
2. 종료 상태와 원천 상태로 현재 관측을 고른다.
3. 확정 tenant와 사람 프로필 색인을 이어 붙인다.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import (
    bindparam,
    select,
)
from sqlalchemy.dialects.postgresql import insert as pg_insert

from cremore.engine.coverage.coverage_model import digest
from cremore.engine.coverage.metadata_model import (
    EntityIdentity,
    MetadataConnectionSpec,
    ProviderEvent,
    entity_id,
)
from cremore.engine.store.schema import (
    coverage_records,
)
from cremore.utils.database import Database
from cremore.utils.time_format import utc

SELECT_RUN_REPORTS_QUERY = (select(coverage_records.c.body)
                            .where(coverage_records.c.run_id == bindparam("run_id"),
                                   coverage_records.c.record_type == "operation_report")
                            .order_by(coverage_records.c.batch_index, coverage_records.c.item_index))


SELECT_RUN_ENTITY_RECORDS_QUERY = select(coverage_records).where(coverage_records.c.run_id == bindparam("run_id"),
                                                                 coverage_records.c.entity_id.is_not(None))


def _insert_ignore_query(table, values):
    """이미 있으면 아무것도 하지 않는 INSERT(PostgreSQL ON CONFLICT DO NOTHING)

    Args:
        table: SQLAlchemy 대상 테이블.
        values: 바인딩할 행 값.

    Returns:
        Insert: 기존 키가 있으면 그대로 두는 INSERT 문.
    """
    return pg_insert(table).values(**values).on_conflict_do_nothing()


def _insert_ignore(conn, table, values):
    """이미 있으면 건너뛰는 INSERT를 실행하고 넣은 행 수를 돌려줌

    Args:
        conn: 호출자가 연 트랜잭션의 DB 연결.
        table: SQLAlchemy 대상 테이블.
        values: 바인딩할 행 값.

    Returns:
        int: 실제로 삽입한 행 수.
    """
    return Database.execute(conn, _insert_ignore_query(table, values)).rowcount


def _identity(store, conn, run, identity, purpose, observed):
    """신원의 entity 행을 없을 때만 만들고 entity ID를 돌려줌

    Args:
        store: 관측·실행을 읽고 쓰는 coverage 저장소.
        conn: 호출자가 연 트랜잭션의 DB 연결.
        run: 관측의 원천 수집 실행.
        identity: 정규화된 SaaS·클라우드 객체 신원.
        purpose: SaaS·클라우드 연결에서 선택한 기능 용도.
        observed: 이 신원을 처음 관측한 시각.

    Returns:
        UUID: 기존 또는 새로 생성한 entity ID.
    """
    eid = entity_id(identity, run["connection_id"])
    row = {"id": eid, "canonical_key": identity.key(run["connection_id"]),
           "provider": identity.provider, "origin": identity.origin, "tenant": identity.tenant,
           "tenant_confirmed": identity.tenant_confirmed, "object_kind": identity.kind,
           "object_id": identity.object_id, "purpose": purpose, "summary": None,
           "current_record_id": None, "last_success_record_id": None, "latest_run_id": None,
           "observed_at": None, "first_observed_at": observed, "updated_at": datetime.now(UTC)}
    _insert_ignore(conn, store.entities, row)
    return eid


def _continue_tenancy(store, conn, entity, connection_id, *, actor="system"):
    """
    tenant가 확정된 entity에 이 연결의 미확정 신원을 이어 붙임(continued_by)

    이 연결의 미확정 신원만 잇는다. 불변 레코드는 자기 entity ID를 그대로 갖는다. 미확정 신원의 관측이 더 새로우면
    잇지 않는다. 이으면 ENTITY_TENANCY_CONFIRMED 감사 행을 같은 트랜잭션에 남긴다.

    Args:
        store: CoverageStore (같은 트랜잭션의 conn과 함께)
        conn: 트랜잭션 연결
        entity: tenant가 확정된 entity 행
        connection_id: 이 연결 ID
        actor: 감사 행에 남길 행위자

    Returns:
        bool: 이었으면 True
    """
    if not entity["tenant_confirmed"]:
        return False
    identity = EntityIdentity(provider=entity["provider"], origin=entity["origin"], tenant=entity["tenant"],
                              kind=entity["object_kind"], object_id=entity["object_id"])
    predecessor = store.get_row(conn, "entities", entity_id(identity, connection_id), lock=True)
    if (predecessor is None or predecessor["tenant_confirmed"] or predecessor["tenant"] != entity["tenant"]
            or predecessor["canonical_key"] != identity.key(connection_id)
            or (predecessor.get("summary") or {}).get("continued_by")):
        return False
    if predecessor["observed_at"] is not None and entity["observed_at"] is not None:
        def latest(row):
            run = store.get_row(conn, "runs", row["latest_run_id"])
            return utc(row["observed_at"]), utc(run["started_at"]), run["sequence"]
        if latest(predecessor) > latest(entity):
            return False
    from cremore.engine.model.domain_model import FindingEvent
    from cremore.engine.store.transaction import bind_repository

    predecessor["summary"] = {**(predecessor["summary"] or {}), "continued_by": str(entity["id"])}
    store.put_row(conn, "entities", predecessor)
    bind_repository(store.repo, conn).record_finding_event(FindingEvent(
        target_type="coverage_entity", target_id=predecessor["id"], actor=actor,
        event_type="ENTITY_TENANCY_CONFIRMED", note=f"tenancy confirmation; continued by {entity['id']}"))
    return True


def project_batch(store, conn, run, batch):
    """배치의 레코드를 coverage_records 행으로 투영하고 신원마다 entity 행을 만듦

    실행 항목 수·배치·작업 checkpoint와 같은 트랜잭션에서 부른다. 레코드 행 ID는 (실행, 배치 번호, 항목 번호)로
    정해지므로 다시 투영해도 같은 행이다.

    Args:
        store: CoverageStore
        conn: 트랜잭션 연결
        run: 실행 행
        batch: MetadataBatch

    Returns:
        None: 같은 트랜잭션에서 배치 레코드와 신원 행을 투영한다.
    """
    spec = run["contract"].get("spec_snapshot") or store.get_row(conn, "connections", run["connection_id"])["spec"]
    for index, item in enumerate(batch.items):
        body = item.model_dump()
        observed = datetime.fromisoformat(item.provenance.observed_at)
        # SaaS·클라우드에서 이 사실이 참이던 시각. 이벤트는 자기 발생 시각이 그것이므로, 이벤트 목록은 실행이 수집한
        # 시각이 아니라 일어난 시각으로 정렬된다.
        effective = (getattr(item, "effective_at", None) or getattr(item, "occurred_at", None)
                     or item.provenance.provider_generated_at or item.provenance.observed_at)
        ids = {}
        for key in ("identity", "subject", "target"):
            identity = getattr(item, key, None)
            ids[key] = _identity(store, conn, run, identity, item.purpose, observed) if identity else None
        event_key = None
        if isinstance(item, ProviderEvent):
            event_key = digest([spec["provider"], spec["origin"], spec["tenant"], item.event_id,
                                item.event_type, item.occurred_at, str(ids["subject"]), str(ids["target"]),
                                [f.model_dump() for f in item.facts]])
        row = {"id": uuid.uuid5(run["id"], f"{batch.index}:{index}"),
               "run_id": run["id"], "connection_id": run["connection_id"], "revision": run["revision"],
               "batch_index": batch.index, "item_index": index, "record_type": item.record_type,
               "entity_id": ids["identity"], "subject_id": ids["subject"], "target_id": ids["target"],
               "provider": spec["provider"], "scope_key": digest(item.scope.model_dump()), "purpose": item.purpose,
               "operation": item.provenance.operation, "observed_at": observed,
               "effective_at": datetime.fromisoformat(effective), "event_key": event_key, "body": body}
        _insert_ignore(conn, store.records, row)


def finish_projection(store, conn, run):
    """끝난 실행의 레코드로 entity의 현재 관측과 마지막 성공 관측을 갱신

    실패는 마지막으로 알려진 관측·성공 관측을 바꾸지 않는다. adapter가 current_record_status로 원천별 상태를
    알려 주면 COMPLETE·PARTIAL 원천의 레코드만 쓰고, 마지막 성공 관측은 실행과 원천이 모두 COMPLETE일 때만 바꾼다.
    순서는 (유효 시각, 관측 시각, 실행 시작·sequence, 배치·항목 번호)다.

    Args:
        store: CoverageStore
        conn: 트랜잭션 연결
        run: 닫힌 실행 행

    Returns:
        None: 현재/마지막 성공 관측을 같은 트랜잭션에 반영한다.
    """
    # 2-1. 실패한 실행은 마지막으로 알려진 관측과 마지막 성공 관측을 바꾸지 않는다
    if run["status"] not in ("COMPLETE", "PARTIAL"):
        return
    from cremore.engine.coverage.provider_registry_engine import adapter_for

    owner = store.get_row(conn, "connections", run["connection_id"])
    spec = MetadataConnectionSpec.model_validate(run["contract"].get("spec_snapshot") or owner["spec"])
    selector = getattr(adapter_for(spec.provider), "current_record_status", None)
    reports = Database.execute(conn, SELECT_RUN_REPORTS_QUERY, {"run_id": run["id"]}).scalars().all()
    rows = Database.execute(conn, SELECT_RUN_ENTITY_RECORDS_QUERY, {"run_id": run["id"]}).mappings()
    prepare = getattr(adapter_for(spec.provider), "prepare_current_records", None)
    if prepare is not None:
        reports = prepare(spec, reports)
    sequences = {}
    def order(record):
        if record["run_id"] not in sequences:
            source = store.get_row(conn, "runs", record["run_id"])
            sequences[record["run_id"]] = (utc(source["started_at"]), source["sequence"])
        return (utc(record["effective_at"]), utc(record["observed_at"]), sequences[record["run_id"]],
                record["batch_index"], record["item_index"])
    for record in rows:
        source_status = selector(spec, record["body"], reports) if selector else run["status"]
        if source_status not in ("COMPLETE", "PARTIAL"):
            continue
        entity = store.get_row(conn, "entities", record["entity_id"], lock=True)
        old = store.get_row(conn, "records", entity["current_record_id"]) if entity["current_record_id"] else None
        if old is None or order(record) > order(old):
            if continued_by := (entity["summary"] or {}).get("continued_by"):
                from cremore.engine.model.domain_model import FindingEvent
                from cremore.engine.store.transaction import bind_repository

                bind_repository(store.repo, conn).record_finding_event(FindingEvent(
                    target_type="coverage_entity", target_id=entity["id"], actor="system",
                    event_type="ENTITY_TENANCY_CONTINUATION_ENDED",
                    note=f"newer unconfirmed observation in run {run['id']}; no longer continued by {continued_by}"))
            entity.update(summary=record["body"], current_record_id=record["id"], latest_run_id=run["id"],
                          purpose=record["purpose"], observed_at=record["observed_at"], updated_at=datetime.now(UTC))
        if run["status"] == "COMPLETE" and source_status == "COMPLETE":
            success = store.get_row(conn, "records", entity["last_success_record_id"]) if entity["last_success_record_id"] else None
            if success is None or order(record) > order(success):
                entity["last_success_record_id"] = record["id"]
        store.put_row(conn, "entities", entity)
        # 2-2. tenant가 확정되면 이 연결의 미확정 신원을 이어 붙인다
        _continue_tenancy(store, conn, entity, run["connection_id"])
