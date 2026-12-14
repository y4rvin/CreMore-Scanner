"""
scope 카탈로그(연결의 SaaS·클라우드 루트 리소스 목록) 저장

1. 헤더(scope_catalogs): 종류·연결마다 snapshot 정보. 예전 items JSON은 명시적 롤백·backfill용으로 남김
2. 정규화 행(catalog_resources): 루트 리소스마다 한 행, catalog_indexes가 색인된 snapshot을 가리킴
3. 읽기: 색인된 카탈로그는 SQL 필터와 keyset cursor 페이지, 아니면 명시적 backfill 전까지 예전 items JSON을 거름
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import logging
import uuid

from sqlalchemy import (
    Text,
    Uuid,
    and_,
    bindparam,
    delete,
    func,
    insert,
    or_,
    select,
    update,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import insert as pg_insert

from cremore.config import (
    CATALOG_STORE_BATCH_SIZE,
    CATALOG_STORE_MAX_BATCH_SIZE,
)
from cremore.engine.detection import coordinate_engine as coordinate
from cremore.engine.model.domain_model import ScopeCatalog
from cremore.engine.scanning import scope_engine as scope
from cremore.engine.store.schema import catalog_indexes, catalog_resources, scope_catalogs
from cremore.engine.store.source_coordinate_store import Coordinates
from cremore.utils.database import Database
from cremore.utils.failure import FailureReason
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

_HEADER_COLUMNS = [column for column in scope_catalogs.c if column.name != "items"]
_CATALOG_WHERE = and_(scope_catalogs.c.kind == bindparam("kind"),
                      scope_catalogs.c.connection_id == bindparam("connection_id"))
SELECT_HEADER_FOR_SHARE_QUERY = select(*_HEADER_COLUMNS).where(_CATALOG_WHERE).with_for_update(read=True)
SELECT_HEADER_FOR_UPDATE_QUERY = select(*_HEADER_COLUMNS).where(_CATALOG_WHERE).with_for_update()
SELECT_INDEX_SNAPSHOT_QUERY = select(catalog_indexes.c.snapshot_id).where(
    catalog_indexes.c.kind == bindparam("kind"), catalog_indexes.c.connection_id == bindparam("connection_id"))
# UPDATE는 SET 값에 열 이름을 쓰므로 거르는 bind 이름은 따로 둔다.
UPDATE_HEADER_REFRESH_QUERY = update(scope_catalogs).where(
    scope_catalogs.c.kind == bindparam("catalog_kind"),
    scope_catalogs.c.connection_id == bindparam("catalog_connection_id")).values(
    refresh_job_id=bindparam("refresh_job_id", type_=Uuid), reason_code=bindparam("reason_code", type_=Text))
SELECT_HEADER_ID_FOR_UPDATE_QUERY = select(scope_catalogs.c.id).where(_CATALOG_WHERE).with_for_update()
# 둘 다 헤더 필드를 열 이름과 같은 매개변수로 받는다.
INSERT_HEADER_QUERY = insert(scope_catalogs)
UPDATE_HEADER_QUERY = update(scope_catalogs).where(scope_catalogs.c.id == bindparam("header_id"))
SELECT_LEGACY_ITEMS_QUERY = select(scope_catalogs.c["items"]).where(_CATALOG_WHERE)
DELETE_STALE_RESOURCES_QUERY = delete(catalog_resources).where(
    catalog_resources.c.kind == bindparam("kind"), catalog_resources.c.connection_id == bindparam("connection_id"),
    catalog_resources.c.observed_snapshot != bindparam("snapshot_id"))
SELECT_RESOURCE_ITEMS_QUERY = select(catalog_resources.c.item).where(
    catalog_resources.c.kind == bindparam("kind"), catalog_resources.c.connection_id == bindparam("connection_id"),
    catalog_resources.c.resource_id.in_(bindparam("ids", expanding=True)))
SELECT_TYPED_ITEMS_QUERY = select(catalog_resources.c.item).where(
    catalog_resources.c.kind == bindparam("kind"), catalog_resources.c.connection_id == bindparam("connection_id"),
    catalog_resources.c.resource_type.in_(bindparam("types", expanding=True)))
# 그 종류 행을 리소스 ID 순으로 한 쪽(after 다음부터 size개)
SELECT_TYPED_PAGE_QUERY = select(catalog_resources.c.item, catalog_resources.c.resource_id).where(
    catalog_resources.c.kind == bindparam("kind"), catalog_resources.c.connection_id == bindparam("connection_id"),
    catalog_resources.c.resource_type.in_(bindparam("types", expanding=True)),
    catalog_resources.c.resource_id > bindparam("after")).order_by(catalog_resources.c.resource_id).limit(
    bindparam("size"))


def _upsert_query(table, values, keys):
    """values의 행을 한 번의 INSERT … ON CONFLICT로 넣음(VALUES 목록은 행 수만큼 늘어난다)"""
    statement = pg_insert(table).values(values)
    return statement.on_conflict_do_update(index_elements=keys, set_={
        column.name: statement.excluded[column.name] for column in table.c if column.name not in keys})


def _count_query(clauses):
    """페이지 조건(질의 필터를 따름)에 맞는 행 수 조회문"""
    return select(func.count()).select_from(catalog_resources).where(*clauses)


def _previous_key_query(key, kind, cid, last_id):
    """cursor가 끝난 행의 정렬 키 조회문(key는 페이지 정렬을 따름)"""
    return select(key).where(_where(catalog_resources, kind, cid), catalog_resources.c.resource_id == last_id)


def _page_query(clauses, order, size):
    """order 순서의 한 페이지 조회문(다음 페이지가 있는지 알도록 size보다 한 행 더 읽음)"""
    return select(catalog_resources.c.item, catalog_resources.c.resource_id).where(*clauses).order_by(
        *order).limit(size + 1)


def _where(table, kind, cid):
    """카탈로그 종류·연결 조건"""
    return and_(table.c.kind == kind, table.c.connection_id == cid)


def _model(row) -> ScopeCatalog | None:
    """헤더 행을 ScopeCatalog로(시간대 없는 시각은 UTC로 봄)"""
    if row is None:
        return None
    data = dict(row)
    for key in ("created_at", "updated_at", "refreshed_at"):
        if data.get(key) is not None and data[key].tzinfo is None:
            data[key] = data[key].replace(tzinfo=dt.UTC)
    return ScopeCatalog(**data)


def _cursor_query(query):
    """cursor·page_size를 뺀 질의의 digest(16자): 질의가 바뀌면 이전 cursor는 맞지 않는다"""
    return hashlib.sha256(json.dumps({k: v for k, v in query.items() if k not in ("cursor", "page_size")},
                                    sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:16]


def _public_item(item):
    return coordinate.map_fields(item, coordinate.public) if item.get("resource_type") in coordinate.RESOURCE_TYPES else item


class CatalogStore:
    """scope 카탈로그 저장소(흐름은 모듈 설명 참고)"""

    def __init__(self, repo):
        self.repo = repo
        self.engine = repo.engine

    def _header(self, conn, kind, cid, *, exclusive=False):
        """헤더 읽기(exclusive면 FOR UPDATE, 아니면 FOR SHARE 잠금)"""
        query = SELECT_HEADER_FOR_UPDATE_QUERY if exclusive else SELECT_HEADER_FOR_SHARE_QUERY
        row = Database.first(conn, query, {"kind": kind, "connection_id": cid})
        return _model(row)

    def header(self, kind: str, cid: uuid.UUID) -> ScopeCatalog | None:
        """
        카탈로그 헤더(items는 담지 않음)

        Args:
            kind: 카탈로그 종류
            cid: 연결 ID

        Returns:
            ScopeCatalog | None: 헤더, 없으면 None
        """
        with self.engine.begin() as conn:
            return self._header(conn, kind, cid)

    def _indexed(self, conn, catalog):
        """카탈로그가 정규화 행으로 색인됐는지(색인 snapshot이 헤더와 다르면 SCOPE_CATALOG_INDEX_STALE)"""
        if catalog is None:
            return False
        snapshot = Database.scalar(conn, SELECT_INDEX_SNAPSHOT_QUERY,
                                   {"kind": catalog.kind, "connection_id": catalog.connection_id})
        if snapshot is not None and snapshot != catalog.snapshot_id:
            raise scope.ScopeError("SCOPE_CATALOG_INDEX_STALE", "refresh the resource catalog", reason=FailureReason.CONFLICT)
        return snapshot is not None

    def save_header(self, catalog: ScopeCatalog) -> ScopeCatalog:
        """
        헤더 저장(없으면 새로 만들고, 있으면 갱신 작업 ID·이유 코드만 바꿈)

        Args:
            catalog: 저장할 헤더

        Returns:
            ScopeCatalog: 저장 뒤 헤더
        """
        with self.engine.begin() as conn:
            current = self._header(conn, catalog.kind, catalog.connection_id, exclusive=True)
            if current is None:
                self._write_header(conn, catalog)
            else:
                Database.execute(conn, UPDATE_HEADER_REFRESH_QUERY, {
                    "catalog_kind": catalog.kind, "catalog_connection_id": catalog.connection_id,
                    "refresh_job_id": catalog.refresh_job_id, "reason_code": catalog.reason_code})
        return self.header(catalog.kind, catalog.connection_id)

    def _write_header(self, conn, catalog):
        """헤더 행을 넣거나 갱신(items JSON은 건드리지 않음)"""
        values = catalog.model_dump(exclude={"id", "created_at", "updated_at", "items"})
        now = dt.datetime.now(dt.UTC)
        existing = Database.scalar(conn, SELECT_HEADER_ID_FOR_UPDATE_QUERY,
                                   {"kind": catalog.kind, "connection_id": catalog.connection_id})
        if existing is None:
            Database.execute(conn, INSERT_HEADER_QUERY,
                             {**values, "id": uuid.uuid4(), "items": [], "created_at": now, "updated_at": now})
        else:
            # 명시적 롤백·backfill을 위해 예전 JSON snapshot은 남긴다. 이관 뒤 정규화 읽기는 그 큰 필드를 읽지 않는다.
            Database.execute(conn, UPDATE_HEADER_QUERY, {**values, "updated_at": now, "header_id": existing})

    def _upsert(self, conn, table, values, keys):
        """keys가 같은 행은 마지막 것만 남기고 upsert"""
        if not values:
            return
        values = list({tuple(value[key] for key in keys): value for value in values}.values())
        Database.execute(conn, _upsert_query(table, values, keys))

    def refresh(self, catalog: ScopeCatalog, listed, *, replace: bool = True, batch_size: int = CATALOG_STORE_BATCH_SIZE) -> ScopeCatalog:
        """
        완전한(또는 명시적으로 부분인) 루트 snapshot 하나를 원자적으로 게시

        replace면 이번 snapshot에 없는 행을 지운다. replace가 아니고 아직 색인되지 않았으면 예전 items JSON을 먼저
        행으로 옮긴다.

        Args:
            catalog: 새 snapshot 헤더
            listed: 루트 리소스 항목 (id·resource_type 필수)
            replace: True면 이번 snapshot이 전체 목록
            batch_size: upsert 묶음 크기 (1~1000)

        Returns:
            ScopeCatalog: 게시 뒤 헤더
        """
        if not 1 <= batch_size <= CATALOG_STORE_MAX_BATCH_SIZE:
            raise ValueError("catalog batch_size must be between 1 and 1000")
        with self.engine.begin() as conn:
            # 이 연결의 짧은 게시·읽기 경계를 직렬화한다.
            old = self._header(conn, catalog.kind, catalog.connection_id, exclusive=True)
            indexed = self._indexed(conn, old)
            self._write_header(conn, catalog)
            if not replace and not indexed and old:
                legacy = Database.scalar(conn, SELECT_LEGACY_ITEMS_QUERY,
                                         {"kind": catalog.kind, "connection_id": catalog.connection_id}) or []
                self._write_rows(conn, catalog, legacy, batch_size)
            self._write_rows(conn, catalog, listed, batch_size)
            if replace:
                Database.execute(conn, DELETE_STALE_RESOURCES_QUERY, {
                    "kind": catalog.kind, "connection_id": catalog.connection_id, "snapshot_id": catalog.snapshot_id})
            self._upsert(conn, catalog_indexes, [{"kind": catalog.kind, "connection_id": catalog.connection_id,
                         "snapshot_id": catalog.snapshot_id}], ["kind", "connection_id"])
        return self.header(catalog.kind, catalog.connection_id)

    def _write_rows(self, conn, catalog, listed, batch_size):
        """루트 리소스 항목을 batch_size씩 upsert(시각은 UTC로 정규화, 정렬 키 계산)"""
        batch = []
        coordinates = Coordinates(conn, catalog.connection_id, getattr(self.repo, "coordinate_settings", None))
        for item in listed:
            if not item.get("id") or item.get("resource_type") not in scope.RESOURCE_TYPES:
                raise ValueError("catalog rows must identify provider roots")
            from cremore.engine.source.provider_content_engine import notion_content

            protect_catalog_item = notion_content().protect_catalog_item

            item = protect_catalog_item(dict(item))
            if item["resource_type"] in coordinate.RESOURCE_TYPES:
                item = coordinate.map_fields(item, coordinates.seal)
            for field in ("last_edited_at", "last_synced_at", "last_scan_at"):
                observed = scope.parse_stamp(item.get(field))
                if observed is not None:
                    item[field] = observed.astimezone(dt.UTC).isoformat()
            stamp = scope.parse_stamp(item.get("last_edited_at") or item.get("last_synced_at"))
            batch.append({"kind": catalog.kind, "connection_id": catalog.connection_id,
                          "resource_id": item["id"], "observed_snapshot": catalog.snapshot_id,
                          "name_key": str(item.get("display_name") or "").lower(),
                          "updated_key": stamp.astimezone(dt.UTC).isoformat() if stamp else "",
                          "resource_type": item["resource_type"], "account_id": item.get("account_id"),
                          "region": item.get("region"), "item": item})
            if len(batch) >= batch_size:
                self._upsert(conn, catalog_resources, batch, ["kind", "connection_id", "resource_id"])
                batch = []
        self._upsert(conn, catalog_resources, batch, ["kind", "connection_id", "resource_id"])


    def selected(self, kind: str, cid: uuid.UUID, ids) -> ScopeCatalog | None:
        """
        고른 루트 ID의 항목만 담은 카탈로그

        Args:
            kind: 카탈로그 종류
            cid: 연결 ID
            ids: 루트 리소스 ID (CATALOG_STORE_MAX_BATCH_SIZE개씩 나눠 읽는다)

        Returns:
            ScopeCatalog | None: items를 고른 것으로 바꾼 카탈로그, 없으면 None
        """
        ids = list(dict.fromkeys(ids))
        chosen = set(ids)
        with self.engine.begin() as conn:
            catalog = self._header(conn, kind, cid)
            if self._indexed(conn, catalog):
                items = [item for start in range(0, len(ids), CATALOG_STORE_MAX_BATCH_SIZE)
                         for item in Database.execute(conn, SELECT_RESOURCE_ITEMS_QUERY, {
                             "kind": kind, "connection_id": cid,
                             "ids": ids[start:start + CATALOG_STORE_MAX_BATCH_SIZE]}).scalars()]
                return catalog.model_copy(update={"items": [_public_item(item) for item in items]})
        legacy = self.repo.get_catalog(kind, cid)
        return legacy.model_copy(update={"items": [_public_item(i) for i in legacy.items if i["id"] in chosen]}) if legacy else None

    def of_types(self, kind: str, cid: uuid.UUID, types) -> list[dict]:
        """
        이 연결 카탈로그의 그 리소스 종류 항목 모두(새로 생기는 Notion 하위 페이지를 부모를 따라 펼칠 때)

        한계: 연결의 그 종류 항목을 한 번에 메모리로 읽는다(큰 워크스페이스는 범위 하나의 루트 수 상한을 없애는 일과 함께
        쪽으로 나눠 읽게 바꾼다).

        Args:
            kind: 카탈로그 종류
            cid: 연결 ID
            types: 리소스 종류

        Returns:
            list[dict]: 공개 모양 항목, 카탈로그가 없으면 빈 목록
        """
        types = list(types)
        with self.engine.begin() as conn:
            catalog = self._header(conn, kind, cid)
            if self._indexed(conn, catalog):
                return [_public_item(item) for item in Database.execute(conn, SELECT_TYPED_ITEMS_QUERY, {
                    "kind": kind, "connection_id": cid, "types": types}).scalars()]
        legacy = self.repo.get_catalog(kind, cid)
        return [_public_item(i) for i in legacy.items if i.get("resource_type") in types] if legacy else []

    def walk(self, kind: str, cid: uuid.UUID, types, *, opened: bool = False, size: int = CATALOG_STORE_BATCH_SIZE):
        """
        이 연결 카탈로그의 그 종류 항목을 리소스 ID 순으로 size개씩 쪽으로 읽어 하나씩(쪽마다 짧은 트랜잭션 — 큰 목록을
        한 번에 메모리로 읽지 않는다). 색인된 목록만 읽는다(색인 전 목록은 빈 것).

        Args:
            kind: 카탈로그 종류
            cid: 연결 ID
            types: 리소스 종류
            opened: 참이면 보호한 좌표를 메모리에서 연 항목(실행기·트리거 계획이 루트를 만들 때)
            size: 쪽 크기

        Yields:
            dict: 공개 모양 항목(opened면 좌표를 연 것)
        """
        types, after = list(types), ""
        while True:
            with self.engine.begin() as conn:
                if not self._indexed(conn, self._header(conn, kind, cid)):
                    return
                rows = Database.execute(conn, SELECT_TYPED_PAGE_QUERY, {
                    "kind": kind, "connection_id": cid, "types": types, "after": after, "size": size}).all()
            items = [_public_item(row.item) for row in rows]
            if opened and items:
                items = coordinate.opened_model(self.repo, ScopeCatalog(kind=kind, connection_id=cid, items=items),
                                                ("items",)).items
            yield from items
            if len(rows) < size:
                return
            after = rows[-1].resource_id

    def _array_contains(self, conn, field, value):
        """항목의 배열 필드에 value가 있는지(JSONB 포함 조건)"""
        return catalog_resources.c.item[field].cast(JSONB).contains([value])

    def _filters(self, conn, query):
        """질의를 SQL 조건으로(검색어·정확 필터·상태·보관·주제·날짜·선택·제외)"""
        table, clauses = catalog_resources, []
        field = lambda name: table.c.item[name].as_string()
        if query.get("q"):
            q = query["q"].lower()
            clauses.append(or_(table.c.name_key.contains(q, autoescape=True),
                               func.lower(field("provider_resource_id")).contains(q, autoescape=True),
                               table.c.resource_id == q))
        for key in scope.EXACT_FILTERS:
            if not query.get(key):
                continue
            column = table.c[key] if key in ("resource_type", "region", "account_id") else field(key)
            clauses.append(or_(column.is_(None), column.in_(["", "UNKNOWN"])) if query[key] == "UNKNOWN" else column == query[key])
        for query_key, name in (("access_status", "content_readiness"), ("last_sync_status", "last_sync_status"),
                                ("last_scan_status", "last_scan_status")):
            if query.get(query_key):
                clauses.append(func.coalesce(field(name), "UNKNOWN") == query[query_key])
        for key in ("archived", "fork"):
            if query.get(key):
                value = table.c.item[key].as_boolean()
                clauses.append(value.is_(None) if query[key] == "unknown" else value == (query[key] == "true"))
        for key, name in (("topic", "topics"), ("known_root_id", "known_root_ids")):
            if query.get(key):
                clauses.append(field(name).is_(None) if query[key] == "UNKNOWN" else self._array_contains(conn, name, query[key]))
        for key, (name, before) in scope.DATE_FILTERS.items():
            if query.get(key):
                # SQL 비교가 되도록 RFC3339 필드는 쓸 때 정규화해 둔다.
                column = field(name)
                bound = scope.parse_stamp(query[key]).astimezone(dt.UTC).isoformat()
                clauses.append(column <= bound if before else column >= bound)
        if query.get("selected"):
            chosen = table.c.resource_id.in_(query.get("selected_ids") or [])
            clauses.append(chosen if query["selected"] == "true" else ~chosen)
        if query.get("exclude"):
            clauses.append(~func.coalesce(and_(*self._filters(conn, query["exclude"])), False))
        return clauses

    def matching(self, kind, cid, query, *, limit=scope.MAX_ROOTS + 1):
        """
        질의에 맞고 고를 수 있는 루트 항목

        Args:
            kind: 카탈로그 종류
            cid: 연결 ID
            query: 필터 질의
            limit: 최대 항목 수 (기본 MAX_ROOTS + 1, 넘쳤는지 알기 위해)

        Returns:
            tuple: (카탈로그 헤더, 항목 목록)
        """
        catalog, items, _count, _cursor = self.page(kind, cid, query, limit=limit, selectable_only=True)
        return catalog, items

    def page(self, kind, cid, query, *, limit=None, selectable_only=False):
        """
        카탈로그 한 페이지(색인됐으면 SQL, 아니면 예전 items JSON)

        Args:
            kind: 카탈로그 종류
            cid: 연결 ID
            query: 필터·정렬·cursor·page_size 질의
            limit: 페이지 크기 (없으면 page_size, 기본 50)
            selectable_only: True면 보이고 고를 수 있는 항목만

        Returns:
            tuple: (카탈로그 헤더, 항목, 맞는 수, 다음 cursor 또는 None)
        """
        size = limit or query.get("page_size", 50)
        with self.engine.begin() as conn:
            catalog = self._header(conn, kind, cid)
            if self._indexed(conn, catalog):
                return self._sql_page(conn, catalog, query, size, selectable_only)
        catalog = self.repo.get_catalog(kind, cid)
        if catalog:
            catalog = catalog.model_copy(update={"items": [_public_item(item) for item in catalog.items]})
        if selectable_only:
            items = [i for i in scope.filter_items(catalog.items if catalog else [], query) if scope.selectable(i)]
            return catalog, items[:size], len(items), None
        # SaaS·클라우드별 표시 필터는 여기서 반환하지 않는다. 필요한 것은 공통 페이지·개수·커서뿐이다.
        page = scope.catalog_page(catalog, kind, cid, "", "", {**query, "page_size": size})
        return catalog, page["items"], page["known_count"], page.get("next_cursor")

    def folder_count(self, kind, cid, query):
        """
        질의에 맞는 항목 가운데 작업을 담는 폴더(항목의 folder — Jenkins)의 수. 화면은 작업만 센다(맞는 수 - 이 수)

        Args:
            kind: 카탈로그 종류
            cid: 연결 ID
            query: 필터 질의 (page와 같은 것)

        Returns:
            int: 폴더 수
        """
        with self.engine.begin() as conn:
            catalog = self._header(conn, kind, cid)
            if self._indexed(conn, catalog):
                table = catalog_resources
                clauses = [_where(table, catalog.kind, catalog.connection_id), *self._filters(conn, query),
                           table.c.item["folder"].as_boolean().is_(True)]
                return Database.execute(conn, _count_query(clauses)).scalar_one()
        catalog = self.repo.get_catalog(kind, cid)
        return sum(1 for item in scope.filter_items(catalog.items if catalog else [], query) if item.get("folder") is True)

    def _sql_page(self, conn, catalog, query, size, selectable_only):
        """
        색인된 카탈로그의 SQL keyset 페이지

        cursor는 snapshot·질의 digest에 묶인다. snapshot이나 질의가 바뀌었으면 SCOPE_CURSOR_EXPIRED(410)다.
        """
        table = catalog_resources
        clauses = [_where(table, catalog.kind, catalog.connection_id), *self._filters(conn, query)]
        if selectable_only:
            clauses.extend((table.c.item["list_visibility"].as_string() == "VISIBLE",
                            table.c.item["content_readiness"].as_string().in_(scope.SELECTABLE_READINESS)))
        total = Database.execute(conn, _count_query(clauses)).scalar_one()
        descending = query.get("sort") in ("name_desc", "updated_desc")
        key = table.c.updated_key if query.get("sort") == "updated_desc" else table.c.name_key
        cursor = query.get("cursor")
        if cursor:
            try:
                snapshot, mode, encoded = cursor.split(":", 2)
                last_id, digest = json.loads(base64.urlsafe_b64decode(encoded))
                if snapshot != catalog.snapshot_id or mode != "k" or digest != _cursor_query(query):
                    raise ValueError()
                previous = Database.execute(conn, _previous_key_query(
                    key, catalog.kind, catalog.connection_id, last_id)).scalar_one()
            except Exception as exc:
                logger.debug("_sql_page: handled exception", exc_info=True, extra=STACK_ONLY)
                raise scope.ScopeError("SCOPE_CURSOR_EXPIRED", "the catalog or query changed", reason=FailureReason.EXPIRED) from exc
            if descending:
                clauses.append(or_(key < previous, and_(key == previous, table.c.resource_id < last_id)))
            else:
                clauses.append(or_(key > previous, and_(key == previous, table.c.resource_id > last_id)))
        order = (key.desc(), table.c.resource_id.desc()) if descending else (key, table.c.resource_id)
        rows = Database.execute(conn, _page_query(clauses, order, size)).all()
        next_cursor = None
        if len(rows) > size:
            encoded = base64.urlsafe_b64encode(json.dumps([rows[size - 1].resource_id, _cursor_query(query)]).encode()).decode()
            next_cursor = f"{catalog.snapshot_id}:k:{encoded}"
        return catalog, [_public_item(row.item) for row in rows[:size]], total, next_cursor
