"""
명시적 schema 초기화와 DDL 없는 격리 실행 시작

1. 공유 설치: 시작할 때 schema를 만듦(create_all, advisory lock으로 직렬화)
2. 격리 설치: 격리 실행 프로세스를 띄우기 전에 schema 소유자의 DATABASE_URL로 python -m cremore.main_admin db-schema를
   실행한다. 실행 프로세스는 권한과 schema를 검증만 하고 DDL을 실행하지 않는다
"""

from __future__ import annotations

import logging

from sqlalchemy import (
    CheckConstraint,
    Float,
    UniqueConstraint,
    inspect,
    text,
)
from sqlalchemy.exc import DBAPIError, SQLAlchemyError

from cremore.engine.store.db_privilege_engine import (
    SELECT_SCHEMA_OWNER_QUERY,
    SELECT_SESSION_IDENTITY_QUERY,
    DatabasePrivilegeError,
    identifier,
    verify_runtime,
)
from cremore.utils.database import Database
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

SELECT_SCHEMA_INDEXES_QUERY = text("""
    SELECT t.relname AS table_name, i.relname AS index_name, x.indisunique, x.indisvalid, x.indisready,
           am.amname, x.indnullsnotdistinct,
           ARRAY(SELECT CASE WHEN op.opcdefault THEN NULL ELSE op.opcname::text END
                 FROM unnest(x.indclass) WITH ORDINALITY k(oid, pos)
                 JOIN pg_opclass op ON op.oid = k.oid ORDER BY k.pos) AS opclasses,
           ARRAY(SELECT pg_get_indexdef(i.oid, pos, true) || CASE x.indoption[pos - 1]
                         WHEN 1 THEN ' DESC NULLS LAST' WHEN 2 THEN ' NULLS FIRST' WHEN 3 THEN ' DESC' ELSE '' END
                 FROM generate_series(1, x.indnkeyatts) pos ORDER BY pos) AS key_columns,
           ARRAY(SELECT pg_get_indexdef(i.oid, pos, true) FROM generate_series(x.indnkeyatts+1, x.indnatts) pos
                 ORDER BY pos) AS included, pg_get_expr(x.indpred, x.indrelid, true) AS predicate
    FROM pg_index x JOIN pg_class i ON i.oid=x.indexrelid JOIN pg_am am ON am.oid=i.relam
    JOIN pg_class t ON t.oid=x.indrelid JOIN pg_namespace n ON n.oid=t.relnamespace WHERE n.nspname=:schema
""")
SELECT_SCHEMA_CONSTRAINTS_QUERY = text(
    "SELECT t.relname, c.conname, c.contype::text, pg_get_expr(c.conbin, c.conrelid, true), "
    "c.convalidated, c.condeferrable, c.condeferred "
    "FROM pg_constraint c JOIN pg_class t ON t.oid=c.conrelid JOIN pg_namespace n ON n.oid=t.relnamespace "
    "WHERE n.nspname=:schema AND c.contype IN ('c', 'f', 'p', 'u')")

# PostgreSQL이 모델 식을 카탈로그에 쓰면서 바꾸는 표기만 대응한다.
# 임의의 괄호·타입 캐스트를 지우면 의미가 다른 정의도 일치할 수 있다.
_CATALOG_SQL = {
    "coalesce(CAST(connection_id AS VARCHAR), 'unscoped')": "COALESCE(connection_id::character varying, 'unscoped'::character varying)",
    "coalesce(lane, 'sweep')": "COALESCE(lane, 'sweep'::text)",
    "decision NOT IN ('MATCHED', 'CONFIRMED') OR account_id IS NOT NULL":
        "(decision <> ALL (ARRAY['MATCHED'::text, 'CONFIRMED'::text])) OR account_id IS NOT NULL",
    "status IN ('RUNNING', 'CANCELLING') AND kind IN ('s3', 'github', 'github-org', 'notion', 'scope', 'inline')":
        "(status = ANY (ARRAY['RUNNING'::text, 'CANCELLING'::text])) AND "
        "(kind = ANY (ARRAY['s3'::text, 'github'::text, 'github-org'::text, 'notion'::text, 'scope'::text, 'inline'::text]))",
    "status IN ('QUEUED', 'RUNNING', 'CANCELLING')": "status = ANY (ARRAY['QUEUED'::text, 'RUNNING'::text, 'CANCELLING'::text])",
    "kind = 'credential-check' AND started_at IS NULL": "kind = 'credential-check'::text AND started_at IS NULL",
    "status = 'QUEUED' AND kind = 'EVENT'": "status::text = 'QUEUED'::text AND kind::text = 'EVENT'::text",
    "status = 'RUNNING'": "status::text = 'RUNNING'::text",
    "state = 'READY'": "state::text = 'READY'::text",
    "evidence != 'USAGE'": "evidence <> 'USAGE'::text",
    "evidence = 'USAGE'": "evidence = 'USAGE'::text",
}


def _catalog_sql(expr, dialect):
    """모델의 식을 PostgreSQL이 반영하는 표기로 렌더링한다."""
    sql = str(expr.compile(dialect=dialect, compile_kwargs={"include_table": False, "literal_binds": True}))
    return _CATALOG_SQL.get(sql, sql)


def _index_definition(index, dialect):
    """물리 저장 옵션과 무관한 키, 정렬, 포함 열과 부분 조건."""
    options = index.dialect_options["postgresql"]
    predicate = options["where"]
    return (options["using"] or "btree", bool(options["nulls_not_distinct"]),
            [options["ops"].get(expr.key) for expr in index.expressions],
            [_catalog_sql(expr, dialect) for expr in index.expressions], list(options["include"] or ()),
            _catalog_sql(predicate, dialect) if predicate is not None else None)
_SCHEMA_LOCK_KEY = 0x6372655f736368  # "cre_sch": schema를 쓰는 쪽은 한 번에 하나
SCHEMA_LOCK_QUERY = text("SELECT pg_advisory_xact_lock(:key)")
SCHEMA_LOCK_TIMEOUT_QUERY = text("SET LOCAL lock_timeout = '5s'")
CATALOG_QUOTING_QUERY = text("SET LOCAL quote_all_identifiers = off")


def lock_schema(conn):
    """기동 DDL과 이전 단계가 같은 DB에서 겹치지 않게 현재 트랜잭션을 직렬화한다."""
    Database.execute(conn, SCHEMA_LOCK_TIMEOUT_QUERY)
    try:
        Database.execute(conn, SCHEMA_LOCK_QUERY, {"key": _SCHEMA_LOCK_KEY})
    except DBAPIError as exc:
        if getattr(exc.orig, "sqlstate", None) == "55P03":
            raise DatabaseSchemaError("DATABASE_SCHEMA_LOCK_TIMEOUT") from exc
        raise
    Database.execute(conn, CATALOG_QUOTING_QUERY)


SELECT_RELATION_OWNED_BY_OTHERS_QUERY = text("SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace "
                                             "WHERE n.nspname=:schema AND pg_get_userbyid(c.relowner) <> :role "
                                             "AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')")
CLOUDTRAIL_READ_COLUMNS_QUERY = text(
    "ALTER TABLE cloudtrail_observations "
    "ADD COLUMN IF NOT EXISTS region TEXT GENERATED ALWAYS AS (item ->> 'region') STORED, "
    "ADD COLUMN IF NOT EXISTS evidence TEXT GENERATED ALWAYS AS (item ->> 'evidence') STORED, "
    "ADD COLUMN IF NOT EXISTS identifier TEXT GENERATED ALWAYS AS (item ->> 'identifier') STORED")
CLOUDTRAIL_READ_ANALYZE_QUERY = text("ANALYZE cloudtrail_observations")
CLOUDTRAIL_READ_VACUUM_QUERY = text("VACUUM (ANALYZE) cloudtrail_observations")


def _same_computed(actual, expected):
    """생성 식이 원본과 함께 갱신되는 STORED 열인지 반영된 식까지 확인한다.

    Args:
        actual: DB에서 읽은 열 정의
        expected: 모델이 요구하는 생성 식
    Returns:
        저장 방식과 생성 식이 모두 일치하면 True
    """
    computed = actual.get("computed") or {}
    # 세 JSON 투영에서 PostgreSQL이 덧붙이는 표기만 허용한다. JSON 키 안의 공백·괄호·콜론은 데이터다.
    expression = str(expected)
    return bool(computed.get("persisted") and computed.get("sqltext") in (
        expression, f"({expression})", f"{expression}::text", f"({expression}::text)"))


def _cloudtrail_read_indexes(conn):
    """원본 item을 보존하며 조회용 생성 열·색인만 멱등하게 추가한다.

    Args:
        conn: 스키마 초기화 잠금을 보유한 DB 연결
    Returns:
        bool: 이번에 열을 더해 테이블을 다시 썼으면 True. 기존 열의 생성 방식이 다르면 예외로 초기화를 중단한다.
    """
    from cremore.engine.store.schema import (
        CLOUDTRAIL_COUNT_INDEX,
        CLOUDTRAIL_ISSUANCE_INDEX,
        CLOUDTRAIL_USAGE_INDEX,
    )

    projected = ("region", "evidence", "identifier")
    columns = {column["name"]: column for column in inspect(conn).get_columns("cloudtrail_observations")}
    # region·evidence만 있는 DB도 열을 더하도록 세 열을 모두 본다(열을 더하면 테이블을 다시 쓴다)
    expanded = not set(projected) <= columns.keys()
    if expanded:
        Database.execute(conn, CLOUDTRAIL_READ_COLUMNS_QUERY)
        columns = {column["name"]: column for column in inspect(conn).get_columns("cloudtrail_observations")}
    for name in projected:
        if not _same_computed(columns[name], f"item ->> '{name}'"):
            raise DatabaseSchemaError("DATABASE_CLOUDTRAIL_PROJECTION_INCOMPATIBLE")
    for index in (CLOUDTRAIL_COUNT_INDEX, CLOUDTRAIL_ISSUANCE_INDEX, CLOUDTRAIL_USAGE_INDEX):
        index.create(conn, checkfirst=True)
    if expanded:
        # 기존 행을 투영한 뒤 분포를 알려 줘야 자동 분석 전에도 새 색인을 선택할 수 있다.
        Database.execute(conn, CLOUDTRAIL_READ_ANALYZE_QUERY)
    return expanded


# 기존 table에 더한 열(table, 열, SQL 타입). 이름·타입은 상수뿐이고 외부 입력이 아니다. Table의 Column과 같아야 한다.
# 첫 판의 표 정의가 모든 열을 담았다. 판을 올리며 남는 표에 열을 더할 때부터 채운다
ADDED_COLUMNS: tuple[tuple[str, str, str], ...] = (
    # 사용자 정의 탐지 규칙의 위험도 유형
    ("custom_rules", "credential_kind", "TEXT"),
    ("custom_rules", "verification", "JSON"),
)


def _added_columns(conn):
    """기존 table에 새 열을 멱등하게 더한다(새 DB에서는 metadata.create_all이 이미 만들어 아무것도 안 함)

    이미 있는 열에는 ALTER를 보내지 않는다 — ADD COLUMN IF NOT EXISTS도 ACCESS EXCLUSIVE 잠금을 잡으므로 기동마다
    표를 잠그지 않게 열 목록을 먼저 읽는다.

    Args:
        conn: 스키마 초기화 잠금을 보유한 DB 연결
    """
    inspector, have = inspect(conn), {}
    for table, col, typ in ADDED_COLUMNS:
        if table not in have:
            have[table] = {column["name"] for column in inspector.get_columns(table)}
        if col not in have[table]:
            Database.execute(conn, text(f"ALTER TABLE {identifier(table)} ADD COLUMN IF NOT EXISTS {identifier(col)} {typ}"))


def create_all(engine, on_fresh=None) -> None:
    """
    기준 schema(cremore/engine/store/schema.py)를 PostgreSQL DB에 만듦

    API와 worker가 함께 시작할 수 있으므로 트랜잭션 범위 advisory lock 하나로 DDL을 직렬화하고, 커밋·롤백 때 풀린다.
    이미 있는 table은 그대로 두되 CloudTrail 조회용 생성 열·색인은 같은 트랜잭션에서 추가한다.
    이 제품이 모르는 표가 있는 DB(예: 다른 제품이 쓰던 DB)에는 DDL을 하나도 하지 않고 DATABASE_UNKNOWN_TABLES로 멈춘다.

    Args:
        engine: SQLAlchemy engine (PostgreSQL이 아니면 DATABASE_POSTGRESQL_REQUIRED)
        on_fresh: 새 설치(이 schema에 표가 하나도 없던 DB)면 같은 트랜잭션·잠금 안에서 부를 함수(conn).
            service가 schema_revision을 적는다 — 잠금 밖에서 적으면 함께 뜬 프로세스가 기록 전에 읽는다
    """
    from cremore.engine.store.db_privilege_engine import UPGRADE_PENDING_TABLES
    from cremore.engine.store.schema import metadata
    from cremore.engine.store.schema_upgrade_engine import RENAMED_TABLES

    if engine.dialect.name != "postgresql":
        raise RuntimeError("DATABASE_POSTGRESQL_REQUIRED")
    with engine.begin() as conn:
        lock_schema(conn)
        names = set(inspect(conn).get_table_names())
        if names - set(metadata.tables) - UPGRADE_PENDING_TABLES:
            raise DatabaseSchemaError("DATABASE_UNKNOWN_TABLES")
        fresh = not names
        # 옛 이름의 표가 남은 DB에 새 이름의 빈 표를 만들지 않는다. db-upgrade의 이름 바꾸기 단계가 옛 표를 옮긴다
        pending = {new for old, new in RENAMED_TABLES.items() if old in names}
        metadata.create_all(conn, tables=[table for table in metadata.sorted_tables if table.name not in pending])
        _added_columns(conn)
        rewritten = _cloudtrail_read_indexes(conn)
        if fresh and on_fresh is not None:
            on_fresh(conn)
    if rewritten:
        # 열을 더하면 테이블을 다시 써서 가시성 맵이 비고, 자동 정리가 돌 때까지(며칠일 수 있다) 새 색인을
        # 색인만으로 읽지 못한다. VACUUM은 트랜잭션 안에서 돌 수 없어 커밋한 뒤 한 번 돌린다. 실패해도 시작은 막지 않는다
        try:
            with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
                Database.execute(conn, CLOUDTRAIL_READ_VACUUM_QUERY)
        except SQLAlchemyError as exc:
            logger.warning("cloudtrail_observations vacuum after column add failed: %s", type(exc).__name__,
                           exc_info=True, extra=STACK_ONLY)


class DatabaseSchemaError(RuntimeError):
    """이 실행 프로세스가 시작하기 전에 schema를 이관해야 한다."""


def _same_type(actual, expected, dialect) -> bool:
    """반영된 열 타입이 모델 타입과 같은지"""
    # PostgreSQL은 FLOAT를 DOUBLE PRECISION으로 반영할 수 있지만 선언한 의미는 같다.
    return (actual.compile(dialect=dialect) == expected.compile(dialect=dialect)
            or isinstance(actual, Float) and isinstance(expected, Float)
            and expected.precision is None and actual.precision in {None, 53})


def compatible_schema(conn, schema: str | None = None) -> None:
    """
    DB가 기준 schema와 맞는지 읽기만 하며 검증

    열·기본 키·unique, 검증된 CHECK와 외래 키, 색인의 키·순서·포함 열·부분 조건과 유효 상태를 본다.
    어긋나면 DatabaseSchemaError(예: DATABASE_TABLES_MISSING_RUN_MIGRATION)다.

    Args:
        conn: DB 연결
        schema: 검사할 schema (없으면 기본 schema)
    """
    from cremore.engine.store.schema import metadata

    Database.execute(conn, CATALOG_QUOTING_QUERY)
    inspector = inspect(conn)
    existing = set(inspector.get_table_names(schema=schema))
    if not set(metadata.tables) <= existing:
        raise DatabaseSchemaError("DATABASE_TABLES_MISSING_RUN_MIGRATION")
    columns_by_table = inspector.get_multi_columns(schema=schema)
    primary_by_table = inspector.get_multi_pk_constraint(schema=schema)
    uniques_by_table = inspector.get_multi_unique_constraints(schema=schema)
    foreign_by_table = inspector.get_multi_foreign_keys(schema=schema)
    namespace = schema or inspector.default_schema_name
    constraints, key_timing = {}, {}
    for table_name, name, kind, expression, valid, deferrable, deferred in Database.execute(
            conn, SELECT_SCHEMA_CONSTRAINTS_QUERY, {"schema": namespace}):
        if kind in ("p", "u"):
            key_timing[(table_name, name)] = (deferrable, deferred)
        else:
            constraints[(table_name, name)] = (expression, valid)
    for table in metadata.sorted_tables:
        columns = {column["name"]: column for column in columns_by_table[(schema, table.name)]}
        for expected in table.columns:
            actual = columns.get(expected.name)
            if (actual is None or not _same_type(actual["type"], expected.type, conn.dialect)
                    or actual["nullable"] != expected.nullable):
                raise DatabaseSchemaError(f"DATABASE_COLUMNS_INCOMPATIBLE_RUN_MIGRATION:{table.name}.{expected.name}")
            if expected.computed is not None and not _same_computed(actual, expected.computed.sqltext):
                raise DatabaseSchemaError("DATABASE_COMPUTED_COLUMN_INCOMPATIBLE")
        primary = primary_by_table[(schema, table.name)]
        if (primary["constrained_columns"] != [col.name for col in table.primary_key]
                or key_timing.get((table.name, primary["name"])) != _key_timing(table.primary_key)):
            raise DatabaseSchemaError("DATABASE_PRIMARY_KEY_INCOMPATIBLE")
        unique_columns = {(tuple(item["column_names"]), bool((item.get("dialect_options") or {}).get(
            "postgresql_nulls_not_distinct")), key_timing.get((table.name, item["name"]))) for item in uniques_by_table[(schema, table.name)]}
        for constraint in (*table.constraints, *(c for column in table.columns for c in column.constraints)):
            if (isinstance(constraint, CheckConstraint) and constraint.name
                    and constraints.get((table.name, constraint.name)) != (_catalog_sql(constraint.sqltext, conn.dialect), True)):
                raise DatabaseSchemaError("DATABASE_CHECK_CONSTRAINT_MISSING")
        for constraint in table.constraints:
            if isinstance(constraint, UniqueConstraint) and (
                    tuple(col.name for col in constraint.columns), bool(constraint.dialect_options["postgresql"].get(
                        "nulls_not_distinct")), _key_timing(constraint)) not in unique_columns:
                raise DatabaseSchemaError("DATABASE_UNIQUE_CONSTRAINT_MISSING")
        foreign = {(tuple(item["constrained_columns"]), item["referred_schema"] or schema,
                    item["referred_table"], tuple(item["referred_columns"]),
                    item["options"].get("ondelete")) for item in foreign_by_table[(schema, table.name)]
                   if constraints.get((table.name, item["name"])) == (None, True)}
        for constraint in table.foreign_key_constraints:
            expected = (tuple(col.name for col in constraint.columns), constraint.referred_table.schema or schema,
                        constraint.referred_table.name,
                        tuple(element.column.name for element in constraint.elements), constraint.ondelete)
            if expected not in foreign:
                raise DatabaseSchemaError("DATABASE_FOREIGN_KEY_INCOMPATIBLE")
    compatible_indexes(conn, namespace, (idx for table in metadata.sorted_tables for idx in table.indexes))


def _key_timing(constraint):
    """ON CONFLICT는 DEFERRABLE 키를 사용할 수 없으므로 모델과 검사 시점을 대조한다."""
    return bool(constraint.deferrable), constraint.initially == "DEFERRED"


def compatible_indexes(conn, namespace, expected_indexes):
    """현재 단계에서 요구하는 색인의 정의·유효성을 한 번의 카탈로그 조회로 확인한다."""
    indexes = {(row.table_name, row.index_name): (row.indisunique, row.indisvalid, row.indisready,
                                                 (row.amname, row.indnullsnotdistinct, row.opclasses,
                                                  row.key_columns, row.included, row.predicate))
               for row in Database.execute(conn, SELECT_SCHEMA_INDEXES_QUERY, {"schema": namespace})}
    for index in expected_indexes:
        if indexes.get((index.table.name, index.name)) != (bool(index.unique), True, True, _index_definition(index, conn.dialect)):
            raise DatabaseSchemaError("DATABASE_INDEXES_INCOMPATIBLE_RUN_MIGRATION")


def startup(settings, engine, *, runtime_role: str | None = None, on_fresh=None) -> None:
    """
    프로세스 시작 때 DB 준비

    공유 설치는 schema를 만들고, 격리 설치(isolated_deployment)는 실행 역할 권한과 schema를 검증만 하며 DDL을
    실행하지 않는다.

    Args:
        settings: 설치 설정
        engine: SQLAlchemy engine
        runtime_role: 실행 역할 용도 (없으면 worker_execution_role, 기본 'mixed')
        on_fresh: 공유 설치의 새 설치 기록 함수(create_all 참고). 격리 설치는 DDL이 없어 부르지 않는다
    """
    if not getattr(settings, "isolated_deployment", False):
        create_all(engine, on_fresh)
        return
    role = runtime_role or getattr(settings, "worker_execution_role", "mixed")
    with engine.connect() as conn:
        schema = verify_runtime(conn, role)
        compatible_schema(conn, schema)


def initialize(engine, on_fresh=None) -> None:
    """
    schema 소유자로 schema를 만들고 검증(db-schema 명령)

    따로 둔, 특권 없는 schema 소유자만 만들 수 있다. 세션 신원이 같고 schema와 그 안의 모든 객체가 지금 역할 소유여야 한다.

    Args:
        engine: schema 소유자의 DATABASE_URL로 만든 engine
        on_fresh: 새 설치 기록 함수(create_all 참고)
    """
    from cremore.engine.store.db_privilege_engine import (
        require_postgres,
        require_unprivileged_role,
        role_record,
    )

    with engine.connect() as conn:
        require_postgres(conn)
        current, session, schema = Database.execute(conn, SELECT_SESSION_IDENTITY_QUERY).one()
        identifier(schema)
        if current != session:
            raise DatabasePrivilegeError("DATABASE_SESSION_IDENTITY_MISMATCH")
        require_unprivileged_role(conn, role_record(conn, current))
        owner = Database.execute(conn, SELECT_SCHEMA_OWNER_QUERY, {"schema": schema}).scalar_one()
        if owner != current:
            raise DatabasePrivilegeError("DATABASE_MIGRATION_OWNER_REQUIRED")
        if Database.execute(conn, SELECT_RELATION_OWNED_BY_OTHERS_QUERY, {"schema": schema, "role": current}).first():
            raise DatabasePrivilegeError("DATABASE_TABLE_OWNER_MISMATCH")
    create_all(engine, on_fresh)
    with engine.connect() as conn:
        compatible_schema(conn, schema)
