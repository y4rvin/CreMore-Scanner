"""
기존 불변 coverage 배치 위의 색인 투영 두 가지(coverage_records·coverage_entities)

1. 배치 투영(project_batch): 배치를 저장하는 같은 트랜잭션에서 레코드 행을 넣고 신원마다 entity 행을 만듦
2. 실행 종료 투영(finish_projection): 끝난 COMPLETE·PARTIAL 실행의 레코드로 entity의 현재·마지막 성공 관측을 갱신
    2-1. 실패한 실행은 마지막으로 알려진 관측과 마지막 성공 관측을 바꾸지 않는다
    2-2. tenant가 확정되면 이 연결의 미확정 신원을 이어 붙이고 감사 행을 남긴다(continue_tenancy)
3. 읽기(MetadataStore): 인벤토리·실행·레코드·SaaS·클라우드 이벤트·사용 근거 조회

배치와 레코드는 바꾸지 않는다. 보존 기간이 정해진 신원 수집 이력을 지우는 prune_runs만 예외다.
"""

from __future__ import annotations

import copy
from bisect import insort
from datetime import UTC, datetime

from sqlalchemy import (
    Integer,
    Uuid,
    any_,
    bindparam,
    case,
    delete,
    func,
    or_,
    select,
    text,
    update,
)
from sqlalchemy.dialects.postgresql import ARRAY

from cremore.config import (
    COVERAGE_RUN_LIST_LIMIT,
    METADATA_EVENT_FACET_LIMIT,
    METADATA_MATCH_LIMIT,
    METADATA_RECENT_REPORT_LIMIT,
    METADATA_RECORD_ITERATION_PAGE_SIZE,
    METADATA_STORE_PAGE_SIZE,
)
from cremore.engine.coverage.coverage_store import CoverageError, CoverageStore
from cremore.engine.store.schema import (
    coverage_batches,
    coverage_connections,
    coverage_entities,
    coverage_records,
    coverage_runs,
)
from cremore.utils.database import Database
from cremore.utils.time_format import utc

EVENT_FACET_LIMIT = METADATA_EVENT_FACET_LIMIT

COUNT_CONNECTION_RUNS_QUERY = select(func.count()).select_from(coverage_runs).where(
    coverage_runs.c.connection_id == bindparam("connection_id"))
SELECT_RUN_PAGE_QUERY = (select(coverage_runs).where(coverage_runs.c.connection_id == bindparam("connection_id"))
                         .order_by(coverage_runs.c.sequence.desc())
                         .offset(bindparam("offset", type_=Integer)).limit(bindparam("limit", type_=Integer)))
SELECT_RECENT_RUNS_QUERY = (select(coverage_runs).where(coverage_runs.c.connection_id == bindparam("connection_id"))
                            .order_by(coverage_runs.c.sequence.desc()).limit(bindparam("limit", type_=Integer)))
_RANKED_REPORTS = select(coverage_records.c.run_id, coverage_records.c.body,
    func.row_number().over(partition_by=coverage_records.c.run_id,
        order_by=(coverage_records.c.batch_index, coverage_records.c.item_index)).label("position")
    ).where(coverage_records.c.run_id.in_(bindparam("run_ids", expanding=True)),
            coverage_records.c.record_type == "operation_report").subquery()
SELECT_FIRST_REPORTS_QUERY = (select(_RANKED_REPORTS.c.run_id, _RANKED_REPORTS.c.body)
                              .where(_RANKED_REPORTS.c.position <= 5)
                              .order_by(_RANKED_REPORTS.c.run_id, _RANKED_REPORTS.c.position))
# 마지막으로 쓴 연결이 아니라 소속으로 본다: 공유 entity는 한 수집이 멈춰도 남는다.
_ENABLED_ENTITY_IDS = select(coverage_records.c.entity_id).join(
    coverage_connections, coverage_connections.c.id == coverage_records.c.connection_id).where(
        coverage_records.c.entity_id.is_not(None), coverage_connections.c.enabled.is_(True))
SELECT_RUNS_BY_ID_QUERY = select(coverage_runs.c.id, coverage_runs.c.status, coverage_runs.c.connection_id,
                                 coverage_runs.c.revision, coverage_runs.c.started_at, coverage_runs.c.finished_at,
                                 coverage_runs.c.reasons).where(coverage_runs.c.id.in_(bindparam("ids", expanding=True)))
SELECT_ENTITY_COLLECTIONS_QUERY = text("""
    WITH memberships AS (
        SELECT DISTINCT entity_id, connection_id FROM coverage_records WHERE entity_id = ANY(:entity_ids)
    ), grouped AS (
        SELECT connection_id, array_agg(entity_id) AS entity_ids FROM memberships GROUP BY connection_id
    )
    SELECT g.entity_ids, c.id AS connection_id, c.spec, c.enabled, c.revision,
           r.id AS run_id, r.revision AS run_revision, r.status, r.started_at, r.finished_at, r.reasons
    FROM grouped g JOIN coverage_connections c ON c.id = g.connection_id
    LEFT JOIN LATERAL (
        SELECT id, revision, status, started_at, finished_at, reasons FROM coverage_runs
        WHERE connection_id = g.connection_id ORDER BY sequence DESC LIMIT 1
    ) r ON true
    ORDER BY c.id
""").bindparams(bindparam("entity_ids", type_=ARRAY(Uuid)))
SELECT_LATEST_COMPLETE_RUN_QUERY = (select(coverage_runs)
                                    .where(coverage_runs.c.connection_id == bindparam("connection_id"),
                                           coverage_runs.c.status == "COMPLETE")
                                    .order_by(coverage_runs.c.sequence.desc()).limit(1))
DELETE_RUN_RECORDS_QUERY = delete(coverage_records).where(
    coverage_records.c.run_id.in_(bindparam("run_ids", expanding=True)))
DELETE_RUN_BATCHES_QUERY = delete(coverage_batches).where(
    coverage_batches.c.run_id.in_(bindparam("run_ids", expanding=True)))
DELETE_RUNS_QUERY = delete(coverage_runs).where(coverage_runs.c.id.in_(bindparam("run_ids", expanding=True)))
DELETE_ENTITIES_QUERY = delete(coverage_entities).where(coverage_entities.c.id.in_(bindparam("ids", expanding=True)))
_LIVE_RECORD_IDS = select(coverage_records.c.id)
CLEAR_CURRENT_RECORD_QUERY = (update(coverage_entities)
                              .where(coverage_entities.c.id.in_(bindparam("ids", expanding=True)),
                                     coverage_entities.c.current_record_id.not_in(_LIVE_RECORD_IDS))
                              .values(summary=None, current_record_id=None, latest_run_id=None))
CLEAR_LAST_SUCCESS_QUERY = (update(coverage_entities)
                            .where(coverage_entities.c.id.in_(bindparam("ids", expanding=True)),
                                   coverage_entities.c.last_success_record_id.not_in(_LIVE_RECORD_IDS))
                            .values(last_success_record_id=None))


def _visible_inventory(snapshots, enabled_only):
    """인벤토리와 자격증명 목록이 공통으로 보여 줄 수 있는 발급처 관측의 조건."""
    table = coverage_entities
    predicate = [table.c.summary.is_not(None), *_active_entity_predicates(table)]
    if enabled_only:
        predicate.append(table.c.id.in_(_ENABLED_ENTITY_IDS))
    predicate.extend(~((table.c.provider == p) & table.c.object_id.startswith(prefix, autoescape=True))
                     for p, prefix in snapshots)
    return predicate


def _inventory_queries(snapshots, *, offset, limit, provider, object_kind, purpose, origin, tenant, connection_id, q,
                       exclude_purposes, enabled_only):
    """호출자가 볼 수 있는 모든 entity의 수·facet 조회문, 그리고 필터에 맞는 entity의 수·종류별 수·페이지 조회문"""
    table = coverage_entities
    predicate = _visible_inventory(snapshots, enabled_only)
    if exclude_purposes:
        predicate.append(table.c.purpose.not_in(tuple(exclude_purposes)))
    total_all = select(func.count()).select_from(table).where(*predicate)
    facets = select(table.c.provider, table.c.object_kind, table.c.purpose).where(*predicate).distinct()
    for column, value in ((table.c.provider, provider), (table.c.object_kind, object_kind),
                          (table.c.purpose, purpose), (table.c.origin, origin)):
        if value:
            predicate.append(column == value)
    if tenant is not None:
        predicate.append(table.c.tenant == tenant)
    if connection_id:
        predicate.append(table.c.id.in_(select(coverage_records.c.entity_id).where(
            coverage_records.c.connection_id == connection_id)))
    if q:
        predicate.append(or_(*(func.lower(c).contains(q, autoescape=True)
                               for c in (table.c.object_id, table.c.provider, table.c.tenant))))
    return (total_all, facets, select(func.count()).select_from(table).where(*predicate),
            select(table.c.object_kind, func.count()).where(*predicate).group_by(table.c.object_kind),
            select(table).where(*predicate).order_by(table.c.observed_at.desc(), table.c.id.desc())
            .offset(offset).limit(limit))


def _snapshot_matches_query(prefixes, fingerprints, limit):
    """값 지문이 일치하는 snapshot 발급 자격증명 entity(켜진 수집, 끝난 COMPLETE·PARTIAL 실행) 조회문"""
    table = coverage_entities
    return (select(table).join(coverage_runs, coverage_runs.c.id == table.c.latest_run_id).where(
                table.c.purpose == "issuer_inventory", table.c.object_kind == "credential",
                *_active_entity_predicates(table),
                table.c.id.in_(_ENABLED_ENTITY_IDS),
                or_(*((table.c.provider == p) & table.c.object_id.startswith(s, autoescape=True)
                      for p, s in prefixes)),
                table.c.summary[("value_match", "fingerprint")].as_string().in_(fingerprints),
                coverage_runs.c.status.in_(("COMPLETE", "PARTIAL")))
            .order_by(table.c.observed_at.desc(), table.c.id.desc()).limit(limit + 1))


def _any_id(column, ids):
    """ID 목록을 배열 바인딩 하나로 견준다. 발급 목록 전체(수만 개)를 IN 목록으로 펼치면 문장 변환·전송·계획 비용이 ID 수만큼 는다"""
    return column == any_(bindparam(None, list(ids), type_=ARRAY(Uuid)))


def _usage_counts_query(column, ids):
    """entity별 사용 레코드 수 조회문(토큰 활동 이벤트와 EXACT 'used' 관계만 사용으로 센다)"""
    table = coverage_records
    used = (table.c.purpose == "usage") & or_(
        (table.c.record_type == "provider_event") & (table.c.body["event_type"].as_string() == "token_activity"),
        (table.c.record_type == "relation") & (table.c.body["relation"].as_string() == "used")
        & (table.c.body["confidence"].as_string() == "EXACT"))
    return select(column, func.count()).where(used, _any_id(column, ids), *_active_record_predicates(table)).group_by(column)


def _latest_usage_query(column, ids):
    """entity·작업별 마지막 정확한 사용 시각 조회문(끝난 COMPLETE·PARTIAL 실행의 레코드만)"""
    table = coverage_records
    exact = (table.c.body["confidence"].as_string() == "EXACT")
    event = (table.c.record_type == "provider_event") & (table.c.body["event_type"].as_string() == "token_activity")
    relation = (table.c.record_type == "relation") & (table.c.body["relation"].as_string() == "used")
    stamp = case((event, table.c.body["occurred_at"].as_string()), else_=table.c.body["window_end"].as_string())
    return select(column, func.max(stamp), table.c.operation).join(
        coverage_runs, table.c.run_id == coverage_runs.c.id).where(
            _any_id(column, ids), table.c.purpose == "usage", exact, event | relation,
            *_active_record_predicates(table),
            coverage_runs.c.status.in_(("COMPLETE", "PARTIAL"))
        ).group_by(column, table.c.operation)


def _explicit_creators_query(ids):
    """자격증명 → 생성자 EXACT 'created_by' 관계의 생성자 객체 ID 조회문"""
    table = coverage_records
    return select(table.c.subject_id, coverage_entities.c.object_id).join(
        coverage_entities, table.c.target_id == coverage_entities.c.id).join(
        coverage_runs, table.c.run_id == coverage_runs.c.id).where(
            _any_id(table.c.subject_id, ids), table.c.record_type == "relation",
            *_active_record_predicates(table),
            table.c.body["relation"].as_string() == "created_by",
            table.c.body["confidence"].as_string() == "EXACT",
            coverage_runs.c.status.in_(("COMPLETE", "PARTIAL"))).distinct()


def _record_page_queries(*, run_id, entity_id, connection_id, record_type, object_prefix, offset, limit, incomplete_only=False):
    """필터에 맞는 레코드 수 조회문과 그 한 페이지 조회문(entity는 이어 붙인 이전 신원의 레코드도 포함)"""
    if entity_id is not None:
        history_ids = select(coverage_entities.c.id).where(or_(
            coverage_entities.c.id == entity_id,
            coverage_entities.c.summary["continued_by"].as_string() == str(entity_id)))
    table = coverage_records
    predicate = []
    if incomplete_only:
        predicate.extend((table.c.record_type == "operation_report", table.c.body["status"].as_string().not_in(("COMPLETE", "NOT_REQUESTED"))))
    for column, value in ((table.c.run_id, run_id), (table.c.connection_id, connection_id), (table.c.record_type, record_type)):
        if value:
            predicate.append(column == value)
    if entity_id:
        predicate.append(or_(*(column.in_(history_ids)
            for column in (table.c.entity_id, table.c.subject_id, table.c.target_id))))
    if object_prefix:
        predicate.append(table.c.entity_id.in_(select(coverage_entities.c.id).where(
            coverage_entities.c.object_id.startswith(object_prefix, autoescape=True))))
    return (select(func.count()).select_from(table).where(*predicate),
            select(table).where(*predicate).order_by(table.c.run_id, table.c.batch_index, table.c.item_index)
            .offset(offset).limit(limit))


def _summaries_query(provider, object_kind, enabled_only):
    """한 종류의 현재 entity 요약 조회문(이어 붙여진 이전 신원은 뺀다)"""
    table = coverage_entities
    query = select(table.c.summary).where(
        table.c.summary.is_not(None), table.c.provider == provider, table.c.object_kind == object_kind,
        table.c.summary["continued_by"].as_string().is_(None))
    if enabled_only:
        query = query.join(coverage_runs, coverage_runs.c.id == table.c.latest_run_id).join(
            coverage_connections, coverage_connections.c.id == coverage_runs.c.connection_id).where(
            coverage_connections.c.enabled.is_(True))
    return query


def _provider_events_queries(*, offset, limit, provider, event_type, connection_id, run_id, exclude_purposes):
    """이름별 facet 조회문, 그리고 필터에 맞는 이벤트의 수·페이지·이벤트 종류 조회문"""
    table = coverage_records
    predicate = [table.c.record_type == "provider_event", *_active_record_predicates(table)]
    if exclude_purposes:
        predicate.append(table.c.purpose.not_in(tuple(exclude_purposes)))
    provider_facet = select(table.c.provider).where(*predicate, table.c.provider.is_not(None),
        table.c.provider != "").distinct().order_by(table.c.provider).limit(EVENT_FACET_LIMIT + 1)
    for column, value in ((table.c.provider, provider), (table.c.connection_id, connection_id),
                          (table.c.run_id, run_id)):
        if value:
            predicate.append(column == value)
    event = table.c.body["event_type"].as_string()
    facets = {"provider": provider_facet, "event_type": select(event).where(
        *predicate, event.is_not(None), event != "").distinct().order_by(event).limit(EVENT_FACET_LIMIT + 1)}
    if event_type:
        predicate.append(table.c.body["event_type"].as_string() == event_type)
    if not run_id:
        rank = func.row_number().over(partition_by=(table.c.connection_id, table.c.event_key),
                                      order_by=(table.c.observed_at.desc(), table.c.id.desc())).label("rank")
        ranked = select(table.c.id, rank).where(table.c.record_type == "provider_event",
                                                 table.c.event_key.is_not(None),
                                                 *_active_record_predicates(table)).subquery()
        predicate.append(or_(table.c.event_key.is_(None),
                             table.c.id.in_(select(ranked.c.id).where(ranked.c.rank == 1))))
    column = table.c.body["event_type"].as_string()
    return (facets, select(func.count()).select_from(table).where(*predicate),
            select(table, coverage_connections.c.spec["name"].as_string().label("connection_name")).outerjoin(
                coverage_connections, table.c.connection_id == coverage_connections.c.id).where(*predicate).order_by(
                table.c.effective_at.desc(), table.c.observed_at.desc(), table.c.id.desc()).offset(offset).limit(limit),
            select(column).where(*predicate, column.is_not(None), column != "")
            .distinct().order_by(column).limit(EVENT_FACET_LIMIT + 1))


def _token_activity_query(fingerprints, limit):
    """keyed 토큰 digest가 일치하는 GitHub 토큰 활동 이벤트 조회문"""
    # 한계: GitHub 이벤트 레코드를 JSON 경로로 거른다. 감사 이력이 커서 finding 조회가 느려지면
    # 색인된 digest 열을 둔다.
    table = coverage_records
    return select(table).where(
        table.c.record_type == "provider_event", table.c.provider == "github",
        *_active_record_predicates(table),
        table.c.body["event_type"].as_string() == "token_activity",
        table.c.body[("value_match", "fingerprint")].as_string().in_(fingerprints)).order_by(
            table.c.effective_at.desc(), table.c.observed_at.desc(), table.c.id.desc()).limit(limit)


def _run_references_query(column, run_ids):
    """실행들의 레코드가 가리키는 entity ID 조회문"""
    return select(column).where(coverage_records.c.run_id.in_(run_ids), column.is_not(None))


def _references_query(column, entity_ids):
    """아직 레코드가 가리키는 entity ID 조회문"""
    return select(column).where(column.in_(entity_ids))


def _bounded_facets(values):
    """사전순으로 앞선 서로 다른 라벨을 EVENT_FACET_LIMIT개까지(끝없는 집합을 만들지 않는다)와 잘렸는지"""
    kept, truncated = [], False
    for value in values:
        if not isinstance(value, str) or not value or value in kept:
            continue
        insort(kept, value)
        if len(kept) > EVENT_FACET_LIMIT:
            kept.pop()
            truncated = True
    return kept, truncated


def _snapshot_prefixes():
    """SaaS·클라우드 descriptor가 선언한 snapshot 신원 접두사 [(SaaS·클라우드, 접두사)]: 인벤토리 목록에서 뺀다"""
    from cremore.engine.coverage.provider_registry_engine import ADAPTERS

    return [(provider, prefix) for provider, registration in ADAPTERS.items()
            for prefix in registration.descriptor.get("snapshot_identity_prefixes", ())]


def _active_entity_predicates(table):
    """등록된 SaaS·클라우드의 entity이고 다른 신원으로 이어 붙여지지 않았다는 SQL 조건(등록 해제된 SaaS·클라우드의 행은 읽기에서 뺀다)"""
    from cremore.engine.coverage.provider_registry_engine import ADAPTERS

    return [table.c.provider.in_(tuple(ADAPTERS)), table.c.summary["continued_by"].as_string().is_(None)]


def _active_record_predicates(table):
    """등록된 SaaS·클라우드의 레코드라는 SQL 조건"""
    from cremore.engine.coverage.provider_registry_engine import ADAPTERS

    return [table.c.provider.in_(tuple(ADAPTERS))]


class MetadataStore(CoverageStore):
    """schema 2 색인 인벤토리와, 바뀌지 않는 실행·원천 상세의 페이지 조회"""

    def require_connection(self, cid):
        """
        schema 2 연결 행(없으면 CONNECTION_NOT_FOUND, schema 1이면 COVERAGE_SCHEMA_MISMATCH)

        Args:
            cid: 연결 ID

        Returns:
            dict: 연결 행
        """
        row = self.get(cid)
        if row is None:
            raise CoverageError("CONNECTION_NOT_FOUND")
        if row["spec"].get("schema_version", 1) != 2:
            raise CoverageError("COVERAGE_SCHEMA_MISMATCH")
        return row

    def connection_runs(self, cid, *, offset=0, limit=COVERAGE_RUN_LIST_LIMIT):
        """
        schema 2 연결의 실행 목록 한 페이지(최신 순, 계약·배치는 빼고)

        Args:
            cid: 연결 ID
            offset: 시작 위치
            limit: 행 수

        Returns:
            dict: items·total·offset·limit
        """
        self.require_connection(cid)
        with self.transaction() as conn:
            total = Database.execute(conn, COUNT_CONNECTION_RUNS_QUERY, {"connection_id": cid}).scalar_one()
            rows = Database.rows(conn, SELECT_RUN_PAGE_QUERY, {"connection_id": cid, "offset": offset, "limit": limit})
        return {"items": [{k: row[k] for k in ("id", "connection_id", "revision", "sequence", "status", "reasons", "item_count", "started_at", "finished_at")} for row in rows],
                "total": total, "offset": offset, "limit": limit}

    def recent_run_reports(self, cid, *, limit=METADATA_RECENT_REPORT_LIMIT):
        """
        최근 실행 몇 개와 실행마다 처음 다섯 작업 보고(COUNT·N+1 조회 없이)

        Args:
            cid: 연결 ID
            limit: 실행 수

        Returns:
            tuple: (실행 목록, {실행 ID: 작업 보고 body 목록})
        """
        self.require_connection(cid)
        with self.transaction() as conn:
            runs = Database.rows(conn, SELECT_RECENT_RUNS_QUERY, {"connection_id": cid, "limit": limit})
            records = Database.execute(conn, SELECT_FIRST_REPORTS_QUERY,
                                       {"run_ids": [row["id"] for row in runs]}).mappings()
            reports = {run["id"]: [] for run in runs}
            for record in records:
                if len(reports[record["run_id"]]) < 5:
                    reports[record["run_id"]].append(copy.deepcopy(record["body"]))
        keys = ("id", "connection_id", "revision", "sequence", "status", "reasons", "item_count", "started_at", "finished_at")
        return [{key: run[key] for key in keys} for run in runs], reports

    def inventory(self, *, offset=0, limit=METADATA_STORE_PAGE_SIZE, provider="", object_kind="", purpose="", origin="", tenant=None, connection_id=None, q="",
                  details=True, exclude_purposes=(), enabled_only=True):
        """
        entity 한 페이지(보통 켜진 수집이 하나 이상 관측한 것)

        details=False면 행에 observation_run·verification·collections가 없다. 많은 행에 순위를 매기는 호출자는
        보여 줄 행에만 inventory_details()로 붙인다(큰 읽기에서는 행별 수집 조회가 대부분을 차지한다).
        snapshot 신원과 이어 붙여진 이전 신원은 목록에 없다.

        Args:
            offset: 시작 위치
            limit: 행 수
            provider: SaaS·클라우드로 거르기
            object_kind: 객체 종류로 거르기 (예: 'credential')
            purpose: 용도로 거르기 (예: 'issuer_inventory')
            origin: origin으로 거르기
            tenant: tenant로 거르기 (None이면 거르지 않음)
            connection_id: 이 연결이 관측한 entity만
            q: 객체 ID·SaaS·클라우드·tenant 검색어(대소문자 무시)
            details: 실행·수집 상세를 붙일지
            exclude_purposes: 수·facet까지 모든 곳에서 뺄 용도(읽을 권한이 없는 호출자)
            enabled_only: False면 꺼진 수집의 관측도 남김(수명 주기 안전 점검용, 표시 목록용이 아님)

        Returns:
            dict: items·total·total_all·counts(종류별)·facets·offset·limit
        """
        q = q.casefold()
        snapshots = _snapshot_prefixes()
        with self.transaction() as conn:
            count_all, facet_query, count, kind_counts, page = _inventory_queries(
                snapshots, offset=offset, limit=limit, provider=provider, object_kind=object_kind, purpose=purpose,
                origin=origin, tenant=tenant, connection_id=connection_id, q=q, exclude_purposes=exclude_purposes,
                enabled_only=enabled_only)
            total_all = Database.execute(conn, count_all).scalar_one()
            facet_rows = Database.execute(conn, facet_query).mappings().all()
            facets = {key: sorted({r[key] for r in facet_rows})
                      for key in ("provider", "object_kind", "purpose")}
            total = Database.execute(conn, count).scalar_one()
            counts = dict(Database.execute(conn, kind_counts).all())
            shown = Database.rows(conn, page)
            if details:
                self._attach_details(conn, shown)
            return {"schema_version": 2, "items": shown, "total": total, "total_all": total_all,
                    "counts": counts, "facets": facets, "offset": offset, "limit": limit}

    def issuer_items(self, *, limit, credentials_only=False):
        """발급 목록에 필요한 관측과 수집 상세, 종류별 상한을 넘었는지 반환한다.

        GitHub·Okta의 context는 각각 별도 상한을 쓴다. 전체 수나 검색 필터 집계는 필요하지 않다.
        """
        table = coverage_entities
        recent = (table.c.observed_at.desc(), table.c.id.desc())
        visible = _visible_inventory(_snapshot_prefixes(), True)
        visible.append(table.c.purpose == "issuer_inventory")
        if credentials_only:
            page = select(table).where(*visible, table.c.object_kind == "credential").order_by(*recent).limit(limit + 1)
        else:
            kinds = ("credential", "public_key", "installation", "resource", "principal", "trust")
            context_providers = ("github", "okta")
            context = table.c.object_kind == "context"
            group = case((context, table.c.provider), else_=table.c.object_kind)
            rank = func.row_number().over(partition_by=group, order_by=recent).label("position")
            ranked = select(table.c.id, group.label("bucket"), rank).where(*visible, or_(
                table.c.object_kind.in_(kinds), context & table.c.provider.in_(context_providers))).subquery()
            priority = {kind: i for i, kind in enumerate((*kinds, *context_providers))}
            page = select(table, ranked.c.bucket, ranked.c.position).join(ranked, table.c.id == ranked.c.id).where(
                ranked.c.position <= limit + 1)
        with self.transaction() as conn:
            rows = Database.rows(conn, page)
            if not credentials_only:
                # 요약 JSON이 든 넓은 행을 DB에서 정렬하면 작업 메모리를 넘겨 임시 파일로 정렬한다(2만 행에 약 25MB). 같은 순서를 여기서 맞춘다
                rows.sort(key=lambda row: (priority[row.pop("bucket")], row["position"]))
            shown = rows[:limit] if credentials_only else [row for row in rows if row.pop("position") <= limit]
            self._attach_details(conn, shown)
        return shown, len(rows) > len(shown)

    def inventory_details(self, rows):
        """
        details=False로 읽은 행에 observation_run·verification·collections를 붙임

        Args:
            rows: entity 행 목록 (제자리에서 바뀜)

        Returns:
            list[dict]: 같은 행 목록
        """
        with self.transaction() as conn:
            self._attach_details(conn, rows)
        return rows

    def snapshot_matches(self, fingerprints, *, limit=METADATA_MATCH_LIMIT):
        """
        snapshot 행의 비공개 일치 근거(인벤토리 수에는 넣지 않는다)

        크기 제한 읽기에서 비교 계약·발급자마다 가장 새로운 관측만 남긴다. 호출자는 그 계약을 자기 근거와 다시
        확인해야 한다. 나중에 수집이 빠지거나 실패해도 예전 일치가 현재 증거가 되지는 않는다.

        Args:
            fingerprints: 찾을 값 지문 집합
            limit: 최대 행 수

        Returns:
            dict: items(상세를 붙인 entity 행)와 truncated
        """
        fingerprints = set(fingerprints)
        if not fingerprints:
            return {"items": [], "truncated": False}
        prefixes = _snapshot_prefixes()
        with self.transaction() as conn:
            rows = Database.rows(conn, _snapshot_matches_query(prefixes, fingerprints, limit))
            seen, shown = set(), []
            for row in rows[:limit]:
                match = row["summary"]["value_match"]
                key = (row["provider"], row["origin"], row["tenant"],
                       *(match.get(name) for name in ("fingerprint", "key_id", "scheme", "credential_type",
                                                     "engine_digest", "policy_digest", "material_kind")))
                if key not in seen:
                    seen.add(key)
                    shown.append(row)
            self._attach_details(conn, shown)
            return {"items": shown, "truncated": len(rows) > limit}

    def _attach_details(self, conn, shown):
        """행마다 최신 관측 실행·verification(NOT_PERFORMED)·수집 상태를 붙임"""
        runs = {r["id"]: r for r in Database.execute(conn, SELECT_RUNS_BY_ID_QUERY, {
            "ids": {row["latest_run_id"] for row in shown}}).mappings()} if shown else {}
        collections = self._collections_for_entities(conn, [row["id"] for row in shown])
        for row in shown:
            run = runs.get(row["latest_run_id"])
            row["observation_run"] = None if run is None else {**run, "reasons": list(run["reasons"])}
            row["verification"] = "NOT_PERFORMED"
            row["collections"] = collections[row["id"]]

    def usage_counts(self, entity_ids):
        """
        entity마다 그 entity를 주체나 대상으로 가리키는 사용 레코드 수

        명시적인 토큰 활동과 정확히 관측한 사용 관계만 센다. 소유, 정책 부여, 자격증명 수명 주기 이벤트는 사용이
        아니다. 0은 사용 레코드를 수집하지 못했다는 뜻이지 객체를 쓴 적이 없다는 뜻이 아니다.

        Args:
            entity_ids: entity ID 목록

        Returns:
            dict: {entity ID: 사용 레코드 수}
        """
        ids = list(entity_ids)
        if not ids:
            return {}
        counts = dict.fromkeys(ids, 0)
        with self.transaction() as conn:
            table = self.records
            for column in (table.c.entity_id, table.c.subject_id, table.c.target_id):
                rows = Database.execute(conn, _usage_counts_query(column, ids)).all()
                for eid, count in rows:
                    counts[eid] = counts.get(eid, 0) + count
        return counts

    def latest_usage(self, entity_ids):
        """
        entity마다 마지막으로 정확히 관측한 사용 시각(수집 시각이나 소유가 아니다)

        지표 시각은 관측 구간의 끝이지 정확한 API 호출 시각이 아니다. 실패·실행 중 배치는 쓰지 않는다. 근거가 없으면
        모름이다. 집계는 SQL 안에서 하며 entity·작업마다 많아야 한 행이다.

        Args:
            entity_ids: entity ID 목록

        Returns:
            dict: {entity ID: {'at': ISO 시각, 'basis': 'AUDIT_OBSERVED'}}, 근거가 없는 entity는 빠짐
        """
        ids, result = set(entity_ids), {}
        if not ids:
            return result

        def remember(eid, stamp):
            if eid not in ids or not stamp:
                return
            stamp = utc(datetime.fromisoformat(stamp)).isoformat()
            basis = "AUDIT_OBSERVED"
            if eid not in result or stamp > result[eid]["at"]:
                result[eid] = {"at": stamp, "basis": basis}

        with self.transaction() as conn:
            table = self.records
            for column in (table.c.entity_id, table.c.subject_id, table.c.target_id):
                rows = Database.execute(conn, _latest_usage_query(column, ids))
                for eid, at, _operation in rows:
                    remember(eid, at)
        return result

    def explicit_creators(self, entity_ids):
        """
        entity마다 서로 다른 정확한 생성자 참조(충돌하면 비워 둔다)

        관계는 자격증명에서 생성자로 향한다. 소유자, 자격증명과 명시적 관계가 없는 설치자, 임의 감사 행위자는 이
        값을 채울 수 없다.

        Args:
            entity_ids: entity ID 목록

        Returns:
            dict: {entity ID: 생성자 객체 ID, 둘 이상이면 None}
        """
        ids, creators = set(entity_ids), {}
        if not ids:
            return {}
        with self.transaction() as conn:
            rows = Database.execute(conn, _explicit_creators_query(ids))
            for subject, creator in rows:
                creators.setdefault(subject, set()).add(creator)
        return {eid: next(iter(names)) if len(names) == 1 else None for eid, names in creators.items()}

    def _collections_for_entities(self, conn, entity_ids):
        """요청한 페이지의 수집 상태를 한 번에 읽음(여러 연결이 공유하는 객체 포함)"""
        entity_ids = set(entity_ids)
        if not entity_ids:
            return {}
        result = {eid: [] for eid in entity_ids}
        now = datetime.now(UTC)
        for row in Database.execute(conn, SELECT_ENTITY_COLLECTIONS_QUERY, {"entity_ids": list(entity_ids)}).mappings():
            reasons = list(row["reasons"] or [])
            if not row["enabled"]:
                reasons.append("CONNECTION_DISABLED")
            if row["run_id"] and row["run_revision"] != row["revision"]:
                reasons.append("CONNECTION_SCOPE_CHANGED")
            if row["started_at"] and (now - utc(row["started_at"])).total_seconds() > row["spec"]["freshness_hours"] * 3600:
                reasons.append("STALE_COLLECTION")
            view = {"connection_id": row["connection_id"], "name": row["spec"]["name"], "enabled": row["enabled"],
                    "latest_run_id": row["run_id"], "status": row["status"] if row["run_id"] else "NOT_COLLECTED",
                    "started_at": row["started_at"], "finished_at": row["finished_at"]}
            reasons = sorted(set(reasons))
            for eid in row["entity_ids"]:
                result[eid].append({**view, "reasons": reasons.copy()})
        return result

    def record_page(self, *, run_id=None, entity_id=None, connection_id=None, record_type="", object_prefix="", offset=0, limit=METADATA_STORE_PAGE_SIZE,
                    incomplete_only=False):
        """
        레코드 한 페이지(실행·배치·항목 순)

        Args:
            run_id: 실행으로 거르기
            entity_id: entity(주체·대상 포함, 이어 붙인 이전 신원까지)로 거르기
            connection_id: 연결로 거르기
            record_type: 레코드 종류로 거르기 (예: 'operation_report')
            object_prefix: entity 객체 ID 접두사로 거르기
            offset: 시작 위치
            limit: 행 수

        Returns:
            dict: items·total·offset·limit·next_offset(마지막 페이지면 None)
        """
        with self.transaction() as conn:
            count, page = _record_page_queries(run_id=run_id, entity_id=entity_id, connection_id=connection_id,
                                               record_type=record_type, object_prefix=object_prefix, incomplete_only=incomplete_only,
                                               offset=offset, limit=limit)
            total = Database.execute(conn, count).scalar_one()
            shown = Database.rows(conn, page)
            return {"items": shown, "total": total, "offset": offset, "limit": limit,
                    "next_offset": offset + len(shown) if offset + len(shown) < total else None}

    def summaries(self, *, provider, object_kind, enabled_only=False):
        """
        한 종류의 현재 entity 요약 전부를 한 번에 읽음

        전부 읽는 호출자용이다(페이지 인벤토리는 페이지마다 수·facet을 다시 센다). 읽기 전용이며 돌려준 값을 바꾸지 않는다.

        Args:
            provider: SaaS·클라우드
            object_kind: 객체 종류
            enabled_only: True면 최신 관측이 아직 켜진 수집에서 온 entity만

        Returns:
            list[dict]: entity 요약(summary) 목록
        """
        with self.transaction() as conn:
            return list(Database.execute(conn, _summaries_query(provider, object_kind, enabled_only)).scalars())


    def provider_events(self, *, offset=0, limit=METADATA_STORE_PAGE_SIZE, provider="", event_type="", connection_id=None, run_id=None,
                        exclude_purposes=()):
        """
        SaaS·클라우드가 알려 준 이벤트(최신 순)

        CreMore 자신의 감사 기록이 아니다: 여기서 누가 한 일이 아니며, SaaS·클라우드가 돌려주는 범위는 그 보존 기간과
        연결이 읽도록 허용된 범위에 묶인다. 이 경계가 로컬 작업 이력과 섞이지 않도록 따로 페이지를 나누고 센다.
        run_id가 없으면 여러 실행이 저장한 같은 이벤트(한 연결의 같은 event_key)는 그것을 저장한 가장 최근 실행의
        행으로 한 번만 보인다.

        Args:
            offset: 시작 위치
            limit: 행 수
            provider: SaaS·클라우드로 거르기
            event_type: 이벤트 종류로 거르기
            connection_id: 연결로 거르기
            run_id: 실행 하나의 이벤트만(실행마다 조회 기간 전체를 저장하는 수집기용)
            exclude_purposes: facet까지 모든 곳에서 뺄 용도

        Returns:
            dict: items·total·event_types·facets·잘림 표시·boundary(PROVIDER_REPORTED_NOT_CREMORE_ACTIONS)
        """
        with self.transaction() as conn:
            facet_queries, count, page, kinds_query = _provider_events_queries(
                offset=offset, limit=limit, provider=provider, event_type=event_type, connection_id=connection_id,
                run_id=run_id, exclude_purposes=exclude_purposes)
            facets, facets_cut = {}, False
            for name, query in facet_queries.items():
                values = Database.execute(conn, query).scalars()
                facets[name], cut = _bounded_facets(values)
                facets_cut |= cut
            total = Database.execute(conn, count).scalar_one()
            shown = Database.rows(conn, page)
            kinds, kinds_cut = _bounded_facets(Database.execute(conn, kinds_query).scalars())
            names = {}
            for row in shown:
                for key in ("subject_id", "target_id"):
                    if row[key] and row[key] not in names:
                        entity = self.get_row(conn, "entities", row[key])
                        names[row[key]] = None if entity is None else {
                            "entity_id": str(entity["id"]), "object_id": entity["object_id"],
                            "object_kind": entity["object_kind"]}
            items = [{"id": str(row["id"]), "provider": row["provider"],
                      "connection_id": str(row["connection_id"]), "connection_name": row["connection_name"],
                      "run_id": str(row["run_id"]),
                      "event_type": row["body"].get("event_type", ""),
                      "event_id": row["body"].get("event_id", ""),
                      "occurred_at": row["body"].get("occurred_at"),
                      "observed_at": row["observed_at"],
                      # SaaS·클라우드가 이 이벤트를 객체에 묶은 방식. 후보로 맞춘 이벤트는 그 객체에 관한 이벤트가 아니다.
                      "match_basis": row["body"].get("match_basis", "UNKNOWN"),
                      "confidence": row["body"].get("confidence", "UNKNOWN"),
                      "subject": names.get(row["subject_id"]), "target": names.get(row["target_id"]),
                      "facts": row["body"].get("facts", [])}
                     for row in shown]
        return {"schema_version": 2, "items": items, "total": total, "offset": offset,
                "limit": limit, "event_types": kinds, "facets": facets,
                "facets_truncated": facets_cut, "event_types_truncated": kinds_cut,
                # 이것이 무엇이 아닌지 밝히는 것도 응답의 일부다.
                "boundary": "PROVIDER_REPORTED_NOT_CREMORE_ACTIONS"}

    def token_activity(self, fingerprints, *, limit=METADATA_MATCH_LIMIT):
        """
        비공개 keyed 토큰 digest가 이 중 하나인 GitHub 감사 요약 레코드

        Args:
            fingerprints: 토큰 digest 집합
            limit: 최대 행 수

        Returns:
            list[dict]: 레코드 행
        """
        fingerprints = sorted(set(fingerprints))
        if not fingerprints:
            return []
        with self.transaction() as conn:
            rows = Database.rows(conn, _token_activity_query(fingerprints, limit))
        return rows

    def token_activity_batches(self, fingerprints):
        """목록의 GitHub 토큰 활동을 제한된 크기로 읽어 오래된 키도 마지막 사용 근거를 찾을 수 있게 한다."""
        keys = sorted(fingerprints)
        with self.engine.connect() as conn:
            for start in range(0, len(keys), METADATA_MATCH_LIMIT):
                query = _token_activity_query(keys[start:start + METADATA_MATCH_LIMIT], None).order_by(None)
                query = query.with_only_columns(coverage_records.c.body)
                with conn.execute(query.execution_options(yield_per=METADATA_STORE_PAGE_SIZE)) as result:
                    yield from result.mappings().partitions(METADATA_STORE_PAGE_SIZE)

    def entity_detail(self, eid, *, offset=0, limit=METADATA_STORE_PAGE_SIZE):
        """
        entity 하나의 상세(현재·마지막 성공 레코드, 수집 상태, 레코드 페이지)

        켜진 수집이 하나도 관측하지 않은 entity는 ENTITY_NOT_FOUND로 숨긴다.

        Args:
            eid: entity ID
            offset: 레코드 페이지 시작 위치
            limit: 레코드 페이지 행 수

        Returns:
            dict: entity·collections·verification·current_record·last_success_record·continued_by·records
        """
        with self.transaction() as conn:
            entity = self.get_row(conn, "entities", eid)
            collections = self._collections_for_entities(conn, [eid])[eid] if entity else []
            if entity is None or not any(collection["enabled"] for collection in collections):
                raise CoverageError("ENTITY_NOT_FOUND")
            current = self.get_row(conn, "records", entity["current_record_id"]) if entity and entity["current_record_id"] else None
            success = self.get_row(conn, "records", entity["last_success_record_id"]) if entity and entity["last_success_record_id"] else None
        return {"schema_version": 2, "entity": entity, "collections": collections, "verification": "NOT_PERFORMED",
                "current_record": current, "last_success_record": success,
                "continued_by": (entity["summary"] or {}).get("continued_by"),
                "records": self.record_page(entity_id=eid, offset=offset, limit=limit)}

    def latest_success(self, cid):
        """
        연결의 가장 최근 COMPLETE 실행 요약

        Args:
            cid: 연결 ID

        Returns:
            dict | None: 실행 요약, 없으면 None
        """
        with self.transaction() as conn:
            row = Database.execute(conn, SELECT_LATEST_COMPLETE_RUN_QUERY, {"connection_id": cid}).mappings().first()
        return None if row is None else {k: row[k] for k in ("id", "connection_id", "revision", "sequence", "status", "reasons", "item_count", "started_at", "finished_at")}

    def run_detail(self, rid, *, offset=0, limit=METADATA_STORE_PAGE_SIZE, record_type="", incomplete_only=False):
        """
        schema 2 실행 하나와 그 레코드 페이지(없으면 RUN_NOT_FOUND, schema 1이면 COVERAGE_SCHEMA_MISMATCH)

        Args:
            rid: 실행 ID
            offset: 레코드 시작 위치
            limit: 레코드 행 수
            record_type: 레코드 종류로 거르기

        Returns:
            dict: run과 records
        """
        with self.transaction() as conn:
            run = self.get_row(conn, "runs", rid)
        if run is None:
            raise CoverageError("RUN_NOT_FOUND")
        if run["contract"].get("schema_version") != 2:
            raise CoverageError("COVERAGE_SCHEMA_MISMATCH")
        return {"schema_version": 2, "run": run,
                "records": self.record_page(run_id=rid, record_type=record_type, offset=offset, limit=limit, incomplete_only=incomplete_only)}

    def iter_records(self, rid):
        """
        실행의 레코드 body를 250개 페이지씩 끝까지 돌려줌

        Args:
            rid: 실행 ID

        Returns:
            Iterator[dict]: 레코드 body
        """
        offset = 0
        while True:
            page = self.record_page(run_id=rid, offset=offset, limit=METADATA_RECORD_ITERATION_PAGE_SIZE)
            for row in page["items"]:
                yield row["body"]
            if page["next_offset"] is None:
                break
            offset = page["next_offset"]


    def prune_runs(self, cid, *, before, keep=(), conn=None):
        """
        before 이전에 끝난 연결의 실행을 배치·레코드와 함께 지우고, 남은 레코드가 가리키지 않는 entity도 지움

        남는 entity는 사라진 레코드를 가리키던 현재·마지막 성공 참조를 비운다. 수집 기록 정리(retention_service.prune_metadata)가
        부른다. conn을 주면 그 트랜잭션에서 지우고 커밋·되돌림은 부른 쪽 몫이다(지운 행과 감사 기록을 한 트랜잭션에 묶는다).
        없으면 자기 트랜잭션을 연다.

        Args:
            cid: 연결 ID
            before: 이 시각 전에 끝난 실행만 지움
            keep: 지우지 않을 실행 ID
            conn: 부른 쪽의 트랜잭션 연결 (없으면 새 트랜잭션)

        Returns:
            int: 지운 실행 수
        """
        if conn is None:
            with self.transaction() as own:
                return self.prune_runs(cid, before=before, keep=keep, conn=own)
        keep = set(keep)
        runs = [row for row in self._connection_runs(conn, cid) if row["finished_at"] is not None
                and utc(row["finished_at"]) < before and row["id"] not in keep and row["status"] != "RUNNING"]
        ids = {row["id"] for row in runs}
        if not ids:
            return 0
        records = self.records
        touched = set()
        for key in ("entity_id", "subject_id", "target_id"):
            column = getattr(records.c, key)
            touched |= set(Database.execute(conn, _run_references_query(column, ids)).scalars())
        Database.execute(conn, DELETE_RUN_RECORDS_QUERY, {"run_ids": ids})
        Database.execute(conn, DELETE_RUN_BATCHES_QUERY, {"run_ids": ids})
        Database.execute(conn, DELETE_RUNS_QUERY, {"run_ids": ids})
        if touched:
            used = set()
            for key in ("entity_id", "subject_id", "target_id"):
                column = getattr(records.c, key)
                used |= set(Database.execute(conn, _references_query(column, touched)).scalars())
            gone = touched - used
            if gone:
                Database.execute(conn, DELETE_ENTITIES_QUERY, {"ids": gone})
            remaining = touched & used
            if remaining:
                Database.execute(conn, CLEAR_CURRENT_RECORD_QUERY, {"ids": remaining})
                Database.execute(conn, CLEAR_LAST_SUCCESS_QUERY, {"ids": remaining})
        return len(ids)
