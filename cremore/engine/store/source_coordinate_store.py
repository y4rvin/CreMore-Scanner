"""SaaS·클라우드 위치의 안전한 표시값과 승인된 읽기에 한해 복원하는 원본 좌표."""

from __future__ import annotations

import hmac

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert

from cremore.engine.detection.coordinate_engine import (
    EXPOSURE_FIELDS,
    SOURCES,
    display,
    map_fields,
    protected,
    public,
)
from cremore.engine.secretstore.sealing_engine import SealingKeys, seal_fields, unseal
from cremore.engine.store.schema import source_coordinates
from cremore.utils.database import Database


def _keys(settings):
    # API와 수집기 모두 이미 보유한 설치 지문 키에서 별도 용도의 키를 유도한다.
    # 격리 설치에서 제어용 개인키를 수집기에 전달하지 않는다.
    if settings is None:
        from cremore.config import get_settings

        settings = get_settings()

    def derive(key):
        return hmac.digest(key, b"cremore.source-coordinate.v1", "sha256") if key else None

    return SealingKeys(
        derive(settings.fingerprint_key_bytes),
        previous=tuple(derive(key) for key in settings.fingerprint_keys_previous),
    )


class Coordinates:
    """연결·표시값 양쪽이 봉투 안에서도 일치해야 원본을 돌려준다."""

    def __init__(self, connection, scope, settings=None):
        self.connection, self.scope, self.settings = connection, str(scope or ""), settings
        self.memo = {}

    def seal(self, value):
        label = display(value)
        if label == value:
            return value
        if label not in self.memo:
            envelope = seal_fields(
                _keys(self.settings), {"value": value, "scope": self.scope or "-", "label": label}
            )
            statement = (
                insert(source_coordinates)
                .values(scope=self.scope, label=label, envelope=envelope)
                .on_conflict_do_nothing()
            )
            Database.execute(self.connection, statement)
            self.memo[label] = value
        return label

    def open(self, value):
        if not protected(value):
            return value
        if value not in self.memo:
            query = select(source_coordinates.c.envelope).where(
                source_coordinates.c.scope == self.scope, source_coordinates.c.label == value
            )
            ref = Database.execute(self.connection, query).scalar_one_or_none()
            if ref is None:
                raise ValueError("source coordinate unavailable")
            raw = unseal(_keys(self.settings), ref)
            if (
                raw.get("scope") != (self.scope or "-")
                or raw.get("label") != value
                or display(raw.get("value")) != value
            ):
                raise ValueError("source coordinate mismatch")
            self.memo[value] = raw["value"]
        return self.memo[value]


def transform(conn, scope, value, settings=None, *, opening=False):
    """이미 저장된 참조는 보존한다. 원본 접근이 필요한 경우에만 연결과 봉투를 조회한다."""
    box = None

    def convert(item):
        nonlocal box
        if opening:
            if not protected(item):
                return item
        elif protected(item) or display(item) == item:
            return item
        if box is None:
            box = Coordinates(conn, scope() if callable(scope) else scope, settings)
        return box.open(item) if opening else box.seal(item)

    return map_fields(value, convert)


def migrate(conn, settings):
    """기존 위치 및 파생 기록의 평문을 같은 트랜잭션에서 보호한다. 행 ID·신원 digest·상태는 유지한다."""
    from cremore.engine.store import schema

    counts = {}
    specs = (
        (schema.exposures, (*EXPOSURE_FIELDS, "metadata"), "source_connection_id"),
        (schema.catalog_resources, ("item",), "connection_id"),
        (schema.scope_catalogs, ("items",), "connection_id"),
        (schema.scope_plans, ("resources", "roots", "rescan_target"), "connection_id"),
        (schema.scope_profiles, ("selected_roots",), "connection_id"),
        (schema.selection_drafts, ("query",), "connection_id"),
        (schema.scan_jobs, ("payload", "coverage"), "connection_id"),
        (schema.scan_tasks, ("payload", "checkpoint", "result", "start_key"), None),
        (schema.scan_task_memberships, ("start_key",), None),
        (schema.scan_root_states, ("state",), "connection_id"),
        (schema.scan_detection_cache, ("subject", "revision"), "connection_id"),
        (schema.finding_contexts, ("body", "summary"), None),
        (schema.siem_events, ("payload",), None),
    )
    for table, fields, scope in specs:
        # 부모 작업의 연결 범위를 사용하므로 실행 중이던 작업도 같은 좌표를 계속 읽을 수 있다.
        query = select(
            *[table.c[k] for k in dict.fromkeys([*[c.name for c in table.primary_key], *fields])]
        )
        if scope:
            query = query.add_columns(table.c[scope].label("coordinate_scope"))
        elif table in (schema.scan_tasks, schema.scan_task_memberships):
            query = query.add_columns(
                schema.scan_jobs.c.connection_id.label("coordinate_scope")
            ).outerjoin(schema.scan_jobs, schema.scan_jobs.c.id == table.c.run_id)
        if table is schema.exposures:
            query = query.where(table.c.source_type.in_(SOURCES))
        n = 0
        with conn.execute(query.execution_options(yield_per=100)) as result:
            for row in result.mappings():
                box = Coordinates(conn, row.get("coordinate_scope"), settings)

                def replace(value, box=box):
                    if protected(value) and conn.scalar(
                        select(source_coordinates.c.label).where(
                            source_coordinates.c.scope == box.scope,
                            source_coordinates.c.label == value,
                        )
                    ):
                        return value
                    return box.seal(value)

                # 캐시는 원본을 복원하지 않는다. 식별자·판을 표시값으로만 비교한다.
                convert = public if table is schema.scan_detection_cache else replace
                changed = {
                    key: value
                    for key in fields
                    if (value := map_fields(row[key], convert, key)) != row[key]
                }
                if not changed:
                    continue
                if table is schema.catalog_resources:
                    changed["name_key"] = str(changed["item"].get("display_name") or "").lower()
                Database.execute(
                    conn,
                    table.update()
                    .where(*(col == row[col.name] for col in table.primary_key))
                    .values(**changed),
                )
                n += 1
        counts[table.name] = n
    return counts
