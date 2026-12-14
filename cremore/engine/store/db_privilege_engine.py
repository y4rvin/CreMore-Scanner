"""
PostgreSQL 실행 역할의 명시적 권한(준비는 DB 관리자 권한으로 실행)

1. 역할·schema 준비(prepare_roles): 로그인 역할과 schema를 만들고 PUBLIC의 CREATE·TEMP를 회수
2. 권한 부여(grant_runtime): 직접 부여한 권한(남은 열 권한 포함)을 모두 회수한 뒤 TABLE_ACCESS·COLUMN_ACCESS대로 다시 부여
3. 시작 시 검증(verify_runtime): 실제 유효 권한이 정책과 정확히 같지 않으면 닫힌 쪽으로 실패
4. 기본 설치의 SIEM 역할(grant_siem): 설치 계정 하나가 표를 가진 스키마에 SIEM 내보내기 역할 하나만 만들고 권한을 준다
   (1·2는 격리 설치 전용 — 기본 설치의 DB에는 prepare_roles가 거절한다)

비밀번호는 받지도 출력하지도 않는다. 인증은 따로 설정한다. schema와 database는 이 설치 전용이어야 한다.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from sqlalchemy import DDL, text

from cremore.config import (
    DATABASE_API_ROLE,
    DATABASE_COLLECTOR_ROLE,
    DATABASE_CONTROL_ROLE,
    DATABASE_MIGRATION_ROLE,
    DATABASE_SCHEMA_NAME,
    DATABASE_SIEM_ROLE,
    SHARED_DATABASE_SCHEMA,
)
from cremore.engine.store import db_write_policy_engine as write_policy
from cremore.engine.store.configuration_store import ConfigurationStore
from cremore.engine.store.schema_upgrade_engine import RENAMED_TABLES, RETIRED_TABLES
from cremore.utils.database import Database

SHOW_SERVER_VERSION_QUERY = text("SHOW server_version_num")
SHOW_SEARCH_PATH_QUERY = text("SHOW search_path")
SET_LOCAL_SEARCH_PATH_QUERY = text("SELECT set_config('search_path', :path, true)")
SELECT_ROLE_QUERY = text("SELECT oid, rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, rolreplication, "
                         "rolbypassrls FROM pg_roles WHERE rolname = :name")
SELECT_ROLE_MEMBERSHIP_QUERY = text("SELECT 1 FROM pg_auth_members WHERE member = :oid")
SELECT_SCHEMA_OWNER_QUERY = text("SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname = :schema")
SELECT_CURRENT_DATABASE_QUERY = text("SELECT pg_catalog.quote_ident(pg_catalog.current_database())")
REVOKE_PUBLIC_SCHEMA_CREATE_QUERY = text("REVOKE CREATE ON SCHEMA public FROM PUBLIC")
SELECT_SCHEMA_RELATIONS_QUERY = text("SELECT c.relname, pg_get_userbyid(c.relowner) AS owner FROM pg_class c "
                                     "JOIN pg_namespace n ON n.oid = c.relnamespace "
                                     "WHERE n.nspname = :schema AND c.relkind IN ('r', 'p', 'v', 'm', 'f')")
SELECT_SESSION_IDENTITY_QUERY = text("SELECT current_user, session_user, current_schema()")
# 다른 스키마에 이미 CreMore 표가 있는지(기본 설치 DB에 격리 설치 준비를 돌리는 실수)
SELECT_TABLES_ELSEWHERE_QUERY = text("SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                                     "WHERE c.relname = ANY(:tables) AND n.nspname <> :schema "
                                     "AND n.nspname !~ '^pg_' AND n.nspname <> 'information_schema' "
                                     "AND c.relkind IN ('r', 'p') LIMIT 1")
SELECT_DATABASE_DDL_PRIVILEGE_QUERY = text("SELECT 1 FROM pg_database WHERE datname = current_database() AND "
                                           "(datdba = :oid OR has_database_privilege(:role, oid, 'CREATE,TEMP'))")
SELECT_SCHEMA_CREATE_PRIVILEGE_QUERY = text("SELECT 1 FROM pg_namespace WHERE nspowner = :oid OR "
                                            "(nspname !~ '^pg_' AND nspname <> 'information_schema' "
                                            "AND has_schema_privilege(:role, oid, 'CREATE'))")
SELECT_SEARCH_PATH_QUERY = text("SELECT current_schemas(false)")
SELECT_OWNED_OBJECT_QUERY = text("SELECT 1 FROM pg_shdepend WHERE refclassid='pg_authid'::regclass "
                                 "AND refobjid=:oid AND deptype='o' AND (dbid=0 OR "
                                 "dbid=(SELECT oid FROM pg_database WHERE datname=current_database()))")
SELECT_DEFINER_FUNCTION_QUERY = text("SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace "
                                     "WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema' "
                                     "AND p.prosecdef AND has_function_privilege(:role, p.oid, 'EXECUTE')")
# 카탈로그 조회로 금지된 데이터를 읽지 않고 유효 권한을 검사한다.
# 열·권한마다 왕복하지 않도록 PostgreSQL 안에서 한꺼번에 확인한다.
SELECT_SEQUENCE_PRIVILEGE_QUERY = text(
    "SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace "
    "WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema' AND CASE WHEN c.relkind='S' "
    "THEN has_sequence_privilege(:role, c.oid, 'USAGE,SELECT,UPDATE') ELSE false END")
SELECT_TABLE_PRIVILEGES_QUERY = text(
    "SELECT n.nspname, c.relname, p.privilege, has_table_privilege(:role, c.oid, p.privilege) AS actual, "
    "has_table_privilege(:role, c.oid, p.privilege || ' WITH GRANT OPTION') AS delegated "
    "FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace "
    "CROSS JOIN unnest(CAST(:privileges AS text[])) AS p(privilege) "
    "WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema' "
    "AND c.relkind IN ('r', 'p', 'v', 'm', 'f')")
SELECT_COLUMN_PRIVILEGES_QUERY = text(
    "SELECT n.nspname, c.relname, a.attname, p.privilege, "
    "has_column_privilege(:role, c.oid, a.attnum, p.privilege) AS actual, "
    "has_column_privilege(:role, c.oid, a.attnum, p.privilege || ' WITH GRANT OPTION') AS delegated "
    "FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace "
    "JOIN pg_attribute a ON a.attrelid=c.oid "
    "CROSS JOIN unnest(ARRAY['SELECT','INSERT','UPDATE','REFERENCES']) AS p(privilege) "
    "WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema' "
    "AND c.relkind IN ('r', 'p', 'v', 'm', 'f') AND a.attnum>0 AND NOT a.attisdropped")


# 아래 DDL은 서버가 인용한 현재 DB 이름, identifier()로 검증한 역할·스키마 이름, 고정된 권한·객체 키워드를 받는다.
def _create_role_query(role):
    return text(f"CREATE ROLE {role} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS")


def _create_schema_query(schema, owner):
    return text(f"CREATE SCHEMA {schema} AUTHORIZATION {owner}")


def _revoke_public_create_temp_query(database):
    return DDL("REVOKE CREATE, TEMPORARY ON DATABASE %(database)s FROM PUBLIC", context={"database": database})


def _revoke_schema_query(schema, grantee):
    return text(f"REVOKE ALL ON SCHEMA {schema} FROM {grantee}")


def _revoke_database_query(database, grantee):
    return DDL(f"REVOKE ALL ON DATABASE %(database)s FROM {grantee}", context={"database": database})


def _grant_connect_query(database, grantee):
    return DDL(f"GRANT CONNECT ON DATABASE %(database)s TO {grantee}", context={"database": database})


def _set_search_path_query(role, database, schema):
    return DDL(f"ALTER ROLE {role} IN DATABASE %(database)s SET search_path TO {schema}, pg_catalog", context={"database": database})


def _grant_schema_usage_query(schema, grantee):
    return text(f"GRANT USAGE ON SCHEMA {schema} TO {grantee}")


def _revoke_default_privileges_query(owner, objects, recipients, schema=None):
    scope = f" IN SCHEMA {schema}" if schema else ""
    return text(f"ALTER DEFAULT PRIVILEGES FOR ROLE {owner}{scope} REVOKE ALL ON {objects} FROM {recipients}")


def _revoke_all_in_schema_query(objects, schema, recipients):
    return text(f"REVOKE ALL ON ALL {objects} IN SCHEMA {schema} FROM {recipients}")


def _revoke_column_grants_query(columns, target, recipients):
    return text(f"REVOKE SELECT ({columns}), INSERT ({columns}), UPDATE ({columns}), "
                f"REFERENCES ({columns}) ON {target} FROM {recipients}")


def _grant_table_query(privileges, target, grantee):
    return text(f"GRANT {privileges} ON {target} TO {grantee}")


def _grant_columns_query(privilege, columns, target, grantee):
    return text(f"GRANT {privilege} ({columns}) ON {target} TO {grantee}")


class DatabasePrivilegeError(RuntimeError):
    """비밀을 담지 않는 고정 코드의 배포 오류(예: DATABASE_ROLE_PRIVILEGED)"""


RUNTIME_ROLES = ("api", "collector", "control", "siem")
# 이전 전 DB에만 있는 표(지금 metadata에 없다). 표를 지우거나 이름을 바꾸는 이전 단계를 더할 때 그 옛 이름이 들어간다
UPGRADE_PENDING_TABLES = frozenset(RETIRED_TABLES) | frozenset(RENAMED_TABLES)
_IDENTIFIER = re.compile(r"[a-z_][a-z0-9_]{0,62}\Z")
_PRIVILEGES = ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER")


def identifier(value: str) -> str:
    """
    PostgreSQL 식별자를 검사하고 큰따옴표로 감쌈(소문자·숫자·밑줄 63자 이하, pg_ 접두사 금지)

    Args:
        value: 역할·schema·table 이름

    Returns:
        str: 따옴표로 감싼 식별자

    Examples:
        'cremore_api' -> '"cremore_api"'
        'Robert; DROP' -> DatabasePrivilegeError('DATABASE_IDENTIFIER_INVALID')
    """
    if not isinstance(value, str) or not _IDENTIFIER.fullmatch(value) or value.startswith("pg_"):
        raise DatabasePrivilegeError("DATABASE_IDENTIFIER_INVALID")
    return '"' + value + '"'


@dataclass(frozen=True)
class Roles:
    """설치의 DB 역할 이름(이관 역할 하나와 실행 역할 넷)"""

    migration: str = DATABASE_MIGRATION_ROLE
    api: str = DATABASE_API_ROLE
    collector: str = DATABASE_COLLECTOR_ROLE
    control: str = DATABASE_CONTROL_ROLE
    siem: str = DATABASE_SIEM_ROLE

    def validated(self) -> dict[str, str]:
        """
        역할 이름 검사(식별자 형식, public·postgres 금지, 서로 달라야 함)

        Returns:
            dict[str, str]: {역할 용도: 역할 이름}
        """
        values = {name: getattr(self, name) for name in ("migration", *RUNTIME_ROLES)}
        for value in values.values():
            identifier(value)
            if value in {"public", "postgres"}:
                raise DatabasePrivilegeError("DATABASE_ROLE_RESERVED")
        if len(set(values.values())) != len(values):
            raise DatabasePrivilegeError("DATABASE_ROLES_MUST_DIFFER")
        return values


DEFAULT_ROLES = Roles()


# 모든 table에 검토한 역할 정책이 있다. 새 table은 실행 권한을 상속받지 않는다. S=SELECT, I=INSERT, U=UPDATE,
# D=DELETE. 아래 열 권한(COLUMN_ACCESS)은 여기에 더해진다.
# control 프로세스는 Slack 경보를 보낸다(cremore.service.alert_delivery_service): 자기 발송 행을 잡고 마무리하며, 한 번의
# 처리 결과를 기록하고, 메시지 속도를 조절하고, 메시지가 가리키는 것(S3 노출의 AWS 계정 포함)을 읽는다.
# 권한은 table 단위이고 이 schema는 행 수준 보안을 쓰지 않으므로, SIEM 역할처럼 다른 목적지(SIEM)의 발송 행과 상태도
# 마무리하거나 되돌릴 수 있다. API의 시험 메시지도 같은 속도 조절 칸을 쓴다.
TABLE_ACCESS = {
    # API    collector control SIEM
    "aws_accounts":                  ("SIU", "SIU",  "S",   ""),
    "catalog_indexes":               ("SIU", "SIU",  "",    ""),
    "catalog_resources":             ("SIUD","SIUD", "",    ""),
    "cloudtrail_observations":        ("S",   "SI",   "SD",  ""),
    "cloudtrail_states":              ("S",   "SIU",  "S",   ""),
    "connection_check_events":       ("S",   "SIU",  "",    ""),
    "connections":                   ("SIU", "SIU",  "S",   ""),
    "coverage_batches":              ("SI",  "SID",  "",    ""),
    "coverage_connections":          ("SIU", "SIU",  "S",   ""),
    "coverage_entities":             ("SIU", "SIUD", "S",   ""),
    "coverage_records":              ("SI",  "SIUD", "S",   ""),
    "coverage_runs":                 ("SIU", "SIUD", "S",   ""),
    "credentials":                   ("SU",  "SIU",  "S",   ""),
    "custom_rules":                  ("SIUD","S",    "S",   ""),
    # api: 콘솔이 자격증명 목록을 계산할 때 그날의 조치 필요 수를 쓰고(SIU), 보존 기간이 지난 날을 지운다(D)
    "exposure_trend_days":           ("SIUD","",     "",    ""),
    "exposures":                     ("S",   "SIU",  "S",   ""),
    "source_coordinates":            ("SI",  "SI",   "",    ""),
    "finding_annotations":           ("SIU", "S",    "S",   ""),
    # api: 운영자가 발급 목록 항목을 예외로 정하고(SIU) 풀며(D), 자격증명 목록을 계산할 때 읽는다(S)
    "inventory_exceptions":          ("SIUD","",     "",    ""),
    "finding_contexts":              ("S",   "SIU",  "S",   ""),
    "finding_events":                ("SI",  "SI",   "SI",  ""),
    "findings":                      ("SU",  "SIU",  "SU",  ""),
    "installation_settings":         ("SIUD","SIUD", "SIU", ""),
    # api D: 연결 삭제가 그 연결의 소유 링크만 지운다(하위 수집 행·관측·감사는 지우지 않는다 — ProviderConnectionStore.delete)
    "provider_connection_children":  ("SIUD","SIU",  "S",   ""),
    "provider_connections":          ("SIUD","SIU",  "S",   ""),
    "provider_onboarding_sessions":  ("SIU", "SU",   "",    ""),
    "scan_change_cursors":           ("S",   "SIU",  "",    ""),
    # api SIU: 콘솔 배포물 올리기가 자기 고정 연결 ID의 행만 읽고 쓴다(같은 빌드를 다시 읽지 않기). 정리(D)는 작업자
    "scan_detection_cache":          ("SIU", "SIUD", "",    ""),
    "scan_jobs":                     ("SIU", "SIU",  "SIU", ""),
    "scan_rescore_state":            ("SIU", "SIU",  "",    ""),
    "scan_request_pacing":           ("SIU", "SIU",  "SIU", ""),
    "scan_root_states":              ("",    "SIU",  "",    ""),
    "scan_task_memberships":         ("S",   "SIU",  "",    ""),
    # api U: 작업 취소가 task를 멈춘다
    "scan_tasks":                    ("SU",  "SIU",  "",    ""),
    "scan_trigger_receipts":         ("SI",  "SID",  "",    ""),
    "scope_catalogs":                ("SIU", "SIU",  "",    ""),
    "scope_plans":                   ("SIU", "SIU",  "S",   ""),
    "scope_profiles":                ("SIU", "S",    "",    ""),
    "selection_drafts":              ("SIU", "S",    "",    ""),
    "siem_deliveries":                ("SU",  "S",    "SIUD", "SIU"),
    "siem_destination_status":        ("S",   "S",    "SIU", "SIU"),
    "siem_events":                   ("SI",  "SI",   "SID", "S"),
    "slack_dlp_gaps":                ("S",   "SIUD", "",    ""),
    "slack_dlp_messages":            ("S",   "SIUD", "",    ""),
    "slack_dlp_receipts":            ("S",   "SID",  "",    ""),
    "user_preferences":              ("SIU", "",     "",    ""),
}
# 제어면 table의 정책은 control_schema가 정한다
from cremore.engine.store.control_schema import CONTROL_TABLE_ACCESS

TABLE_ACCESS.update(CONTROL_TABLE_ACCESS)
_CODES = {"S": "SELECT", "I": "INSERT", "U": "UPDATE", "D": "DELETE"}
COLUMN_ACCESS = {
    # 전역 감사 키를 가진 제어 역할만 봉인·검증된 감사 outbox 복구를 수행한다.
    ("control", "finding_events", "UPDATE"): {"chain_seq", "chain_mac"},
    ("control", "siem_events", "UPDATE"): {"payload", "occurred_at", "finding_id"},
    # PostgreSQL SELECT FOR UPDATE에는 열 하나 이상의 UPDATE 권한이 필요하다.
    ("siem", "siem_events", "UPDATE"): {"event_id"},
}


def _table_grants(role: str, table: str) -> set[str]:
    """
    실행 역할이 table에 받는 권한

    Args:
        role: 실행 역할 용도 ('api'·'collector'·'control'·'siem')
        table: table 이름

    Returns:
        set[str]: SELECT·INSERT·UPDATE·DELETE 중 허용한 것, 정책에 없는 table은 빈 집합

    Examples:
        ('api', 'finding_events') -> {'SELECT', 'INSERT'}
    """
    if role not in RUNTIME_ROLES:
        raise DatabasePrivilegeError("DATABASE_RUNTIME_ROLE_INVALID")
    return {_CODES[code] for code in TABLE_ACCESS.get(table, ("",) * len(RUNTIME_ROLES))[RUNTIME_ROLES.index(role)]}


def require_postgres(conn) -> None:
    """PostgreSQL 16 이상인지 확인

    Args:
        conn: 검증할 DB 연결.
    """
    if conn.dialect.name != "postgresql":
        raise DatabasePrivilegeError("DATABASE_POSTGRESQL_REQUIRED")
    if int(Database.execute(conn, SHOW_SERVER_VERSION_QUERY).scalar_one()) < 160000:
        raise DatabasePrivilegeError("DATABASE_POSTGRESQL_16_REQUIRED")


def role_record(conn, name):
    """PostgreSQL 역할의 로그인·특권 속성을 읽는다.

    Args:
        conn: 권한 검증에 사용할 DB 연결.
        name: 조회할 역할 이름.

    Returns:
        RowMapping | None: 역할 속성, 없는 역할이면 None.
    """
    return Database.execute(conn, SELECT_ROLE_QUERY, {"name": name}).mappings().one_or_none()


def require_unprivileged_role(conn, row) -> None:
    """역할이 특권(superuser·createdb·createrole·replication·bypassrls)도 다른 역할 소속도 없는 로그인 역할인지 확인

    Args:
        conn: 역할 소속을 읽을 DB 연결.
        row: 로그인·특권 속성을 읽은 pg_roles 행.
    """
    if row is None or any(row[key] for key in ("rolsuper", "rolcreatedb", "rolcreaterole", "rolreplication", "rolbypassrls")):
        raise DatabasePrivilegeError("DATABASE_ROLE_PRIVILEGED")
    if not row["rolcanlogin"]:
        raise DatabasePrivilegeError("DATABASE_LOGIN_ROLE_REQUIRED")
    # NOINHERIT는 SET ROLE을 막지 못하므로 역할 소속 자체를 거절한다.
    if Database.execute(conn, SELECT_ROLE_MEMBERSHIP_QUERY, {"oid": row["oid"]}).first():
        raise DatabasePrivilegeError("DATABASE_ROLE_MEMBERSHIP_FORBIDDEN")


def apply(engine, phase, schema, roles) -> None:
    """관리 명령의 준비 또는 권한 부여를 한 트랜잭션에서 실행한다.

    Args:
        engine: 관리자 DB 엔진
        phase: prepare이면 역할 준비, siem이면 기본 설치의 SIEM 역할, 그 외에는 실행 권한 부여
        schema: 설치 schema
        roles: 설치 역할 이름

    Returns:
        None: 커밋 성공 또는 기존 권한 오류
    """
    with engine.begin() as conn:
        if phase == "prepare":
            prepare_roles(conn, roles, schema)
        elif phase == "siem":
            grant_siem(conn, roles, schema)
        else:
            grant_runtime(conn, roles, schema)


def prepare_roles(conn, roles: Roles = DEFAULT_ROLES, schema: str = DATABASE_SCHEMA_NAME) -> None:
    """
    로그인 역할과 schema를 만듦(인증 비밀은 다루지 않는다)

    이미 있는 역할은 특권이 없어야 하고 schema 소유자는 이관 역할이어야 한다. 이 설치 전용 database이므로 PUBLIC의
    CREATE·TEMP와 schema 권한을 회수하고, 역할마다 CONNECT와 search_path(schema, pg_catalog)를 정한다. 이관 역할이 만들
    객체의 기본 권한도 PUBLIC과 실행 역할에서 회수한다.

    다른 스키마에 CreMore 표가 이미 있으면(기본 설치 DB) 아무것도 바꾸지 않고 DATABASE_SHARED_INSTALLATION으로 멈춘다.
    그대로 두면 설치 계정과 이름이 같은 스키마(cremore)가 생겨("$user", public) 설치 계정이 새로 만드는 표가 그쪽에 생기고,
    SIEM 역할의 search_path가 그 스키마라 기존 표를 찾지 못한다.

    Args:
        conn: DB 관리자 연결
        roles: 역할 이름
        schema: schema 이름
    """
    from cremore.engine.store.schema import metadata

    values, quoted_schema = roles.validated(), identifier(schema)
    require_postgres(conn)
    if Database.execute(conn, SELECT_TABLES_ELSEWHERE_QUERY, {"tables": list(metadata.tables), "schema": schema}).first():
        raise DatabasePrivilegeError("DATABASE_SHARED_INSTALLATION")
    for name in values.values():
        row = role_record(conn, name)
        if row is None:
            Database.execute(conn, _create_role_query(identifier(name)))
        else:
            require_unprivileged_role(conn, row)
    owner = Database.execute(conn, SELECT_SCHEMA_OWNER_QUERY, {"schema": schema}).scalar_one_or_none()
    if owner is None:
        Database.execute(conn, _create_schema_query(quoted_schema, identifier(roles.migration)))
    elif owner != roles.migration:
        raise DatabasePrivilegeError("DATABASE_SCHEMA_OWNER_MISMATCH")
    # 설치 전부터 있던 DB 이름은 서버가 인용한다. DDL의 치환 값으로만 넘겨 이름의 콜론과 %도 보존한다.
    database = Database.execute(conn, SELECT_CURRENT_DATABASE_QUERY).scalar_one()
    # 전용 database: PUBLIC의 CREATE·TEMP가 남으면 모든 역할 권한을 우회한다.
    Database.execute(conn, _revoke_public_create_temp_query(database))
    Database.execute(conn, REVOKE_PUBLIC_SCHEMA_CREATE_QUERY)
    Database.execute(conn, _revoke_schema_query(quoted_schema, "PUBLIC"))
    for name in values.values():
        quoted = identifier(name)
        Database.execute(conn, _revoke_database_query(database, quoted))
        Database.execute(conn, _grant_connect_query(database, quoted))
        Database.execute(conn, _set_search_path_query(quoted, database, quoted_schema))
        if name != roles.migration:
            Database.execute(conn, _revoke_schema_query(quoted_schema, quoted))
            Database.execute(conn, _grant_schema_usage_query(quoted_schema, quoted))
    recipients = ", ".join(["PUBLIC", *(identifier(values[name]) for name in RUNTIME_ROLES)])
    for objects in ("TABLES", "SEQUENCES", "FUNCTIONS"):
        Database.execute(conn, _revoke_default_privileges_query(identifier(roles.migration), objects, recipients))
        Database.execute(conn, _revoke_default_privileges_query(identifier(roles.migration), objects, recipients,
                                                                quoted_schema))


def grant_runtime(conn, roles: Roles = DEFAULT_ROLES, schema: str = DATABASE_SCHEMA_NAME) -> None:
    """
    실행 역할의 직접 권한을 정책대로 다시 부여(남은 열 권한까지 회수, 소유권은 넓히지 않는다)

    schema의 table이 모델(metadata)과 정확히 같고 모두 이관 역할 소유여야 한다(아니면 DATABASE_GRANT_SCHEMA_MISMATCH·
    DATABASE_TABLE_OWNER_MISMATCH).

    Args:
        conn: DB 관리자 연결
        roles: 역할 이름
        schema: schema 이름
    """
    from cremore.engine.store.schema import metadata

    values, quoted_schema = roles.validated(), identifier(schema)
    require_postgres(conn)
    for name in values.values():
        require_unprivileged_role(conn, role_record(conn, name))
    rows = Database.execute(conn, SELECT_SCHEMA_RELATIONS_QUERY, {"schema": schema}).mappings().all()
    if {row["relname"] for row in rows} != set(metadata.tables) or not set(metadata.tables) <= TABLE_ACCESS.keys():
        raise DatabasePrivilegeError("DATABASE_GRANT_SCHEMA_MISMATCH")
    if any(row["owner"] != roles.migration for row in rows):
        raise DatabasePrivilegeError("DATABASE_TABLE_OWNER_MISMATCH")
    # 초기 SIEM 설치 ID를 수집기가 만들 필요가 없도록 관리 단계에서 먼저 준비한다.
    # 스키마를 지정하므로 관리자 search_path와 무관하게 이 설치의 행을 쓴다.
    with conn.begin_nested():
        previous_path = Database.execute(conn, SHOW_SEARCH_PATH_QUERY).scalar_one()
        Database.execute(conn, SET_LOCAL_SEARCH_PATH_QUERY,
                         {"path": f"{quoted_schema}, pg_catalog"})
        ConfigurationStore(conn.engine).ensure_installation_id(conn)
        Database.execute(conn, SET_LOCAL_SEARCH_PATH_QUERY, {"path": previous_path})
    write_policy.install(conn, schema=schema, roles=values, quote=identifier)
    recipients = ", ".join(["PUBLIC", *(identifier(values[name]) for name in RUNTIME_ROLES)])
    for objects in ("TABLES", "SEQUENCES", "FUNCTIONS"):
        Database.execute(conn, _revoke_all_in_schema_query(objects, quoted_schema, recipients))
    for table in metadata.sorted_tables:
        target = f"{quoted_schema}.{identifier(table.name)}"
        columns = ", ".join(identifier(column.name) for column in table.columns)
        Database.execute(conn, _revoke_column_grants_query(columns, target, recipients))
        for role in RUNTIME_ROLES:
            granted = _table_grants(role, table.name)
            if granted:
                Database.execute(conn, _grant_table_query(", ".join(sorted(granted)), target, identifier(values[role])))
            for privilege in ("SELECT", "INSERT", "UPDATE", "REFERENCES"):
                allowed = COLUMN_ACCESS.get((role, table.name, privilege), set())
                if allowed:
                    names = ", ".join(identifier(name) for name in sorted(allowed))
                    Database.execute(conn, _grant_columns_query(privilege, names, target, identifier(values[role])))


def grant_siem(conn, roles: Roles = DEFAULT_ROLES, schema: str = SHARED_DATABASE_SCHEMA) -> None:
    """
    기본 설치(설치 계정 하나가 표를 가진 스키마)에 SIEM 내보내기 로그인 역할 하나만 만들고 권한을 준다(비밀번호는 다루지 않는다)

    권한은 격리 설치와 같은 정책(TABLE_ACCESS·COLUMN_ACCESS의 siem 칸)이다. 역할이 이미 있으면 특권·다른 역할 소속·객체
    소유가 없어야 하고, 직접 받은 권한(남은 열 권한 포함)을 회수한 뒤 다시 준다. search_path는 schema, pg_catalog로 정한다.
    한계: 설치 계정·PUBLIC의 권한은 건드리지 않는다 — PostgreSQL 기본으로 PUBLIC이 가진 database의 CONNECT·TEMP는 SIEM
    역할에도 남는다(격리 설치는 prepare_roles가 회수한다).

    Args:
        conn: DB 관리자 연결(동봉 DB면 설치 계정)
        roles: 역할 이름(siem만 쓴다)
        schema: 기본 설치의 표가 있는 schema
    """
    from cremore.engine.store.schema import metadata

    roles.validated()
    name, quoted_schema = roles.siem, identifier(schema)
    quoted = identifier(name)
    require_postgres(conn)
    present = {row["relname"] for row in Database.execute(conn, SELECT_SCHEMA_RELATIONS_QUERY, {"schema": schema}).mappings()}
    siem_tables = {table for table in TABLE_ACCESS if _table_grants("siem", table)}
    if not siem_tables <= present:
        raise DatabasePrivilegeError("DATABASE_GRANT_SCHEMA_MISMATCH")
    row = role_record(conn, name)
    if row is None:
        Database.execute(conn, _create_role_query(quoted))
    else:
        require_unprivileged_role(conn, row)
        if Database.execute(conn, SELECT_OWNED_OBJECT_QUERY, {"oid": row["oid"]}).first():
            raise DatabasePrivilegeError("DATABASE_OBJECT_OWNERSHIP_FORBIDDEN")
    database = Database.execute(conn, SELECT_CURRENT_DATABASE_QUERY).scalar_one()
    Database.execute(conn, _revoke_database_query(database, quoted))
    Database.execute(conn, _grant_connect_query(database, quoted))
    Database.execute(conn, _set_search_path_query(quoted, database, quoted_schema))
    Database.execute(conn, _revoke_schema_query(quoted_schema, quoted))
    Database.execute(conn, _grant_schema_usage_query(quoted_schema, quoted))
    for objects in ("TABLES", "SEQUENCES", "FUNCTIONS"):
        Database.execute(conn, _revoke_all_in_schema_query(objects, quoted_schema, quoted))
    for table in metadata.sorted_tables:
        if table.name not in present:
            continue
        target = f"{quoted_schema}.{identifier(table.name)}"
        Database.execute(conn, _revoke_column_grants_query(", ".join(identifier(c.name) for c in table.columns), target, quoted))
        granted = _table_grants("siem", table.name)
        if granted:
            Database.execute(conn, _grant_table_query(", ".join(sorted(granted)), target, quoted))
        for privilege in ("SELECT", "INSERT", "UPDATE", "REFERENCES"):
            allowed = COLUMN_ACCESS.get(("siem", table.name, privilege), set())
            if allowed:
                columns = ", ".join(identifier(column) for column in sorted(allowed))
                Database.execute(conn, _grant_columns_query(privilege, columns, target, quoted))


def verify_runtime(conn, runtime_role: str, schema: str | None = None) -> str:
    """
    지금 연결의 유효 권한이 실행 역할 정책과 정확히 같은지 검사(PUBLIC·열 권한 포함, 어긋나면 닫힌 쪽으로 실패)

    세션 신원·search_path·DDL·schema 생성·객체 소유·SECURITY DEFINER 함수·sequence 권한을 보고, table·열 권한은
    허용한 것만 있고 재부여(GRANT OPTION)는 없어야 한다.

    Args:
        conn: 실행 역할로 연 연결
        runtime_role: 실행 역할 용도 ('api'·'collector'·'control'·'siem')
        schema: 기대하는 schema (없으면 현재 schema)

    Returns:
        str: 검증한 schema 이름
    """
    if runtime_role not in RUNTIME_ROLES:
        raise DatabasePrivilegeError("DATABASE_RUNTIME_ROLE_INVALID")
    require_postgres(conn)
    current, session, active_schema = Database.execute(conn, SELECT_SESSION_IDENTITY_QUERY).one()
    schema = active_schema if schema is None else schema
    identifier(schema)
    if current != session or active_schema != schema:
        raise DatabasePrivilegeError("DATABASE_SESSION_IDENTITY_MISMATCH")
    row = role_record(conn, current)
    require_unprivileged_role(conn, row)
    params = {"role": current, "oid": row["oid"], "schema": schema}
    if Database.execute(conn, SELECT_DATABASE_DDL_PRIVILEGE_QUERY, params).first():
        raise DatabasePrivilegeError("DATABASE_DDL_PRIVILEGE_FORBIDDEN")
    if Database.execute(conn, SELECT_SCHEMA_CREATE_PRIVILEGE_QUERY, params).first():
        raise DatabasePrivilegeError("DATABASE_SCHEMA_PRIVILEGE_FORBIDDEN")
    search = Database.execute(conn, SELECT_SEARCH_PATH_QUERY).scalar_one()
    if [name for name in search if name != "pg_catalog"] != [schema]:
        raise DatabasePrivilegeError("DATABASE_SEARCH_PATH_INVALID")
    if Database.execute(conn, SELECT_OWNED_OBJECT_QUERY, params).first():
        raise DatabasePrivilegeError("DATABASE_OBJECT_OWNERSHIP_FORBIDDEN")
    if Database.execute(conn, SELECT_DEFINER_FUNCTION_QUERY, params).first():
        raise DatabasePrivilegeError("DATABASE_DEFINER_FUNCTION_FORBIDDEN")
    if Database.execute(conn, SELECT_SEQUENCE_PRIVILEGE_QUERY, params).first():
        raise DatabasePrivilegeError("DATABASE_SEQUENCE_PRIVILEGE_FORBIDDEN")
    _verify_data_privileges(conn, runtime_role, params)
    collector = write_policy.collector_role(conn, schema=schema)
    if not collector or (runtime_role == "collector" and collector != current):
        raise DatabasePrivilegeError("DATABASE_WRITE_POLICY_MISMATCH_RUN_GRANT")
    identifier(collector)
    require_unprivileged_role(conn, role_record(conn, collector))
    # 다른 프로세스도 인수가 실제 수집기 권한을 가진 역할인지 검사한다. 모든 트리거를 같은 잘못된 역할에
    # 붙인 배포 실수도 API·control 시작에서 드러나야 한다.
    if runtime_role != "collector":
        _verify_data_privileges(conn, "collector", {**params, "role": collector})
    return schema


def _verify_data_privileges(conn, runtime_role, params) -> None:
    """현재 연결과 트리거 대상 역할에 같은 table·column 권한 기준을 적용한다.

    Args:
        conn: 실행 역할의 연결.
        runtime_role: 기대하는 실행 역할 용도.
        params: 검증할 DB 역할 이름과 설치 스키마.

    Returns:
        None: 정책과 같음. 다른 권한은 기존 배포 오류로 거절한다.
    """
    schema = params["schema"]
    privileges = (*_PRIVILEGES, "MAINTAIN") if conn.dialect.server_version_info >= (17,) else _PRIVILEGES
    rights = Database.execute(conn, SELECT_TABLE_PRIVILEGES_QUERY,
                              {**params, "privileges": list(privileges)}).mappings()
    for right in rights:
        # 한계: db-upgrade가 지울 옛 표의 권한은 보지 않는다. 그래야 이전 전에도 권한 불일치가 아니라
        # SCHEMA_UPGRADE_REQUIRED로 멈춘다. 이전이 표를 지우면 그 권한도 사라진다
        if right["nspname"] == schema and right["relname"] in UPGRADE_PENDING_TABLES:
            continue
        allowed = _table_grants(runtime_role, right["relname"]) if right["nspname"] == schema else set()
        if right["actual"] != (right["privilege"] in allowed) or right["delegated"]:
            raise DatabasePrivilegeError("DATABASE_TABLE_PRIVILEGE_MISMATCH")
    columns = Database.execute(conn, SELECT_COLUMN_PRIVILEGES_QUERY, params).mappings()
    for right in columns:
        if right["nspname"] == schema and right["relname"] in UPGRADE_PENDING_TABLES:
            continue
        allowed = _table_grants(runtime_role, right["relname"]) if right["nspname"] == schema else set()
        extra = COLUMN_ACCESS.get((runtime_role, right["relname"], right["privilege"]), set()) if right["nspname"] == schema else set()
        expected = right["privilege"] in allowed or right["attname"] in extra
        if right["actual"] != expected or right["delegated"]:
            raise DatabasePrivilegeError("DATABASE_COLUMN_PRIVILEGE_MISMATCH")
