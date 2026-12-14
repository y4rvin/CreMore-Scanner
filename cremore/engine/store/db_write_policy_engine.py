"""격리 수집기의 행 쓰기 경계.

1. 실제 수집 작업이 쓰는 설정 키와 작업 종류만 허용한다.
2. 감사 행은 수집기 출처로 제한하고 전역 봉인·SIEM 감사 발행은 제어 역할에 둔다.
3. 권한 부여 때 트리거를 설치하고 시작 때 정의·소유자·활성 상태를 검사한다.
4. 작업자가 읽어 답하는 조회 결과(OBSERVATIONS — 지금은 없다)는 api가 만든 읽는 중 값에 관측 칸만 채운다: 키를 만들거나 지우지
   못하고, 결합 칸을 바꾸지 못하며, 끝난 결과를 덮어쓰지 못하고, 그 값을 맡긴 진행 중 조회 작업이 있어야 한다.

행 잠금은 유지해야 하므로 SELECT FOR UPDATE까지 숨기는 RLS 대신 쓰기 트리거를 쓴다.
"""

from __future__ import annotations

from sqlalchemy import text

from cremore.engine.model.domain_model import ACTIVE_JOB_STATUSES
from cremore.engine.store.audit_chain_engine import COLLECTOR_EVENTS
from cremore.utils.database import Database

SETTING_WRITE_KEYS = (
    "aws_identity:worker", "aws-organization-context", "aws-controltower-context",
    "aws-controltower-lifecycle",
    "governance:finding-context", "governance:finding-context:cursor",
    "operations:health-evaluation", "operations:health-state", "operations:metadata-retention",
    "migration:aws-inventory-connection-schedule", "onboarding:github-enterprise:lock",
)
SETTING_WRITE_PREFIXES = (
    "operations:worker:", "operations:heartbeat:",
    "aws-account-context:", "aws-inventory-schedule:",
    "metadata-schedule:", "github-audit-cursor:", "github-export:", "github_enterprise:",
    "onboarding:github-enterprise:sweep:",
    "metadata-purge:",
)
# 수집 기록 정리가 끝난 표식 키(metadata-purge:*)를 지운다 — 없으면 격리 설치의 수집기 DB 역할이 키를 지우지 못한다
SETTING_DELETE_PREFIXES = (
    "operations:worker:", "metadata-purge:",
)
GUARDED_TABLES = ("installation_settings", "finding_events", "siem_events")
FUNCTION_NAME = "collector_write_guard"
TRIGGER_NAME = "collector_write_guard"
COLLECTOR_EVENT_PAIRS_SQL = ", ".join(f"('{target}', '{event}')" for target, event in sorted(COLLECTOR_EVENTS))
# (키 접두, 작업 종류, 관측 칸, 끝난 상태, api가 지우게 두는 칸 — 작업자가 지우기만 할 수 있다). 비면 갈래 없이 트리거가 만들어진다
OBSERVATIONS = ()


def _allowed_setting_sql(keys, prefixes):
    """외부 입력이 아닌 위 정책 상수만 SQL 조건으로 만든다."""
    exact = ", ".join("'" + key + "'" for key in keys)
    parts = [f"setting_key IN ({exact})"] if keys else []
    parts.extend(f"starts_with(setting_key, '{prefix}')" for prefix in prefixes)
    return " OR ".join(parts)


def _texts_sql(values):
    """정책 상수 글자 목록 → SQL 배열(외부 입력 없음)"""
    return "ARRAY[" + ", ".join("'" + value + "'" for value in values) + "]::text[]"


# 조회 결과 갈래(OBSERVATIONS마다 하나): UPDATE만, 같은 키(32자 소문자 16진수 모양만 — alert: 같은 하위 키는 아니다), 읽는 중 → 끝남,
# 관측 칸 밖은 그대로(지우게 둔 칸은 지우기만), 그 값을 맡긴 조회 작업이 아직 진행 중이고 그 작업의 키가 이 키다. 스키마 이름을 본문에 두지
# 않아야 설치마다 정의가 같다(TG_TABLE_SCHEMA로 찾는다). %는 SQL 드라이버가 바꿀 수 있어 format() 대신 quote_ident를 잇는다
_OBSERVATION_BRANCH = """
            ELSIF starts_with(NEW.key, 'KEY_PREFIX') OR starts_with(OLD.key, 'KEY_PREFIX') THEN
                IF TG_OP <> 'UPDATE' OR NEW.key <> OLD.key OR NEW.key !~ '^KEY_PREFIX[0-9a-f]{32}$' THEN
                    RAISE EXCEPTION 'COLLECTOR_SETTING_WRITE_FORBIDDEN' USING ERRCODE = '42501';
                END IF;
                old_value := OLD.value::jsonb;
                new_value := NEW.value::jsonb;
                IF ((old_value ->> 'state') = 'PENDING' AND (new_value ->> 'state') = ANY (FINISHED)
                    AND new_value - OBSERVED = old_value - OBSERVEDSTRIPPED
                    AND (old_value ->> 'job_id') ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') IS NOT TRUE THEN
                    RAISE EXCEPTION 'COLLECTOR_SETTING_WRITE_FORBIDDEN' USING ERRCODE = '42501';
                END IF;
                EXECUTE 'SELECT EXISTS (SELECT 1 FROM ' || quote_ident(TG_TABLE_SCHEMA)
                        || '.scan_jobs WHERE id = $1 AND kind = $2 AND status = ANY ($3) AND payload ->> ''key'' = $4)'
                    INTO job_found USING (old_value ->> 'job_id')::uuid, 'JOB_KIND', ACTIVE_STATUSES, NEW.key;
                IF job_found IS NOT TRUE THEN
                    RAISE EXCEPTION 'COLLECTOR_SETTING_WRITE_FORBIDDEN' USING ERRCODE = '42501';
                END IF;"""


def _observation_branch(prefix, job_kind, observed, finished, stripped) -> str:
    """조회 결과 하나의 쓰기 갈래(정책 상수만 넣는다 — 외부 입력 없음)"""
    return (_OBSERVATION_BRANCH.replace("KEY_PREFIX", prefix).replace("JOB_KIND", job_kind)
            .replace("FINISHED", _texts_sql(finished)).replace("OBSERVEDSTRIPPED", _texts_sql(observed)
                                                               + "".join(f" - '{name}'" for name in stripped))
            .replace("OBSERVED", _texts_sql(observed)).replace("ACTIVE_STATUSES", _texts_sql(ACTIVE_JOB_STATUSES)))


OBSERVATION_BRANCHES = "".join(_observation_branch(*observation) for observation in OBSERVATIONS)

GUARD_BODY = """
DECLARE
    setting_key text;
    setting_keys text[];
    old_value jsonb;
    new_value jsonb;
    job_found boolean;
BEGIN
    IF current_user = TG_ARGV[0] THEN
        IF TG_TABLE_NAME = 'installation_settings' THEN
            IF TG_OP = 'DELETE' THEN
                setting_key := OLD.key;
                IF NOT (DELETE_ALLOWED) THEN
                    RAISE EXCEPTION 'COLLECTOR_SETTING_WRITE_FORBIDDEN' USING ERRCODE = '42501';
                END IF;OBSERVATION_BRANCHES
            ELSE
                setting_keys := ARRAY[NEW.key];
                IF TG_OP = 'UPDATE' THEN
                    setting_keys := array_append(setting_keys, OLD.key);
                END IF;
                FOREACH setting_key IN ARRAY setting_keys LOOP
                    IF NOT (WRITE_ALLOWED) THEN
                        RAISE EXCEPTION 'COLLECTOR_SETTING_WRITE_FORBIDDEN' USING ERRCODE = '42501';
                    END IF;
                END LOOP;
            END IF;
        ELSIF TG_TABLE_NAME = 'finding_events' THEN
            IF TG_OP <> 'INSERT' OR NOT starts_with(NEW.actor, 'collector:')
               OR NEW.entry_mac IS NULL OR NEW.entry_mac !~ '^collector:v1:[0-9a-f]{64}$'
               OR NEW.target_type IS NULL OR NEW.event_type IS NULL
               OR (NEW.target_type, NEW.event_type) NOT IN (EVENTS_ALLOWED)
               OR NEW.chain_seq IS NOT NULL OR NEW.chain_mac IS NOT NULL THEN
                RAISE EXCEPTION 'COLLECTOR_AUDIT_WRITE_FORBIDDEN' USING ERRCODE = '42501';
            END IF;
        ELSIF TG_TABLE_NAME = 'siem_events' THEN
            IF TG_OP <> 'INSERT' OR NEW.payload->>'event_type' IN ('audit.action', 'audit.chain_anchor') THEN
                RAISE EXCEPTION 'COLLECTOR_SIEM_AUDIT_FORBIDDEN' USING ERRCODE = '42501';
            END IF;
        END IF;
    END IF;
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END;
""".replace("OBSERVATION_BRANCHES", OBSERVATION_BRANCHES).replace(
    "WRITE_ALLOWED", _allowed_setting_sql(SETTING_WRITE_KEYS, SETTING_WRITE_PREFIXES)).replace(
    "DELETE_ALLOWED", _allowed_setting_sql((), SETTING_DELETE_PREFIXES)).replace("EVENTS_ALLOWED", COLLECTOR_EVENT_PAIRS_SQL)

CREATE_FUNCTION_QUERY = """CREATE OR REPLACE FUNCTION {schema}.{function}() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog AS $guard${body}$guard$"""
ALTER_FUNCTION_OWNER_QUERY = "ALTER FUNCTION {schema}.{function}() OWNER TO {owner}"
REVOKE_FUNCTION_QUERY = "REVOKE ALL ON FUNCTION {schema}.{function}() FROM {recipients}"
DROP_TRIGGER_QUERY = "DROP TRIGGER IF EXISTS {trigger} ON {schema}.{table}"
CREATE_TRIGGER_QUERY = """CREATE TRIGGER {trigger} BEFORE INSERT OR UPDATE OR DELETE ON {schema}.{table}
FOR EACH ROW EXECUTE FUNCTION {schema}.{function}('{collector}')"""
ENABLE_TRIGGER_QUERY = "ALTER TABLE {schema}.{table} ENABLE ALWAYS TRIGGER {trigger}"
SELECT_GUARDS_QUERY = text("""
SELECT c.relname, t.tgenabled, t.tgtype, t.tgnargs, t.tgargs, t.tgqual,
       t.tgattr::text AS columns, p.proname, p.prosrc, p.prosecdef, p.proconfig,
       l.lanname, pn.nspname AS function_schema,
       p.proowner = c.relowner AND c.relowner = n.nspowner AS correct_owner
FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
JOIN pg_proc p ON p.oid = t.tgfoid JOIN pg_namespace pn ON pn.oid = p.pronamespace
JOIN pg_language l ON l.oid = p.prolang
WHERE n.nspname = :schema AND t.tgname = :trigger AND NOT t.tgisinternal
""")


def install(conn, *, schema, roles, quote) -> None:
    """검증된 설치 역할에 맞춘 쓰기 트리거를 관리자 트랜잭션에 설치한다.

    Args:
        conn: DB 관리자 연결.
        schema: 설치 스키마.
        roles: 검증된 역할 이름 사전.
        quote: 기존 DB 식별자 검증 함수.

    Returns:
        None: 기존 함수를 갱신하고 모든 경계 트리거를 활성화한다.
    """
    values = {"schema": quote(schema), "function": quote(FUNCTION_NAME),
              "trigger": quote(TRIGGER_NAME), "owner": quote(roles["migration"]),
              "collector": roles["collector"], "body": GUARD_BODY,
              "recipients": ", ".join(["PUBLIC", *(quote(value) for key, value in roles.items()
                                                      if key != "migration")])}
    for query in (CREATE_FUNCTION_QUERY, ALTER_FUNCTION_OWNER_QUERY, REVOKE_FUNCTION_QUERY):
        Database.execute(conn, text(query.format(**values)))
    for table in GUARDED_TABLES:
        for query in (DROP_TRIGGER_QUERY, CREATE_TRIGGER_QUERY, ENABLE_TRIGGER_QUERY):
            Database.execute(conn, text(query.format(**values, table=quote(table))))


def collector_role(conn, *, schema) -> str | None:
    """쓰기 경계가 온전하면 실제 권한과 대조할 수집기 역할을 돌려준다.

    Args:
        conn: 실행 역할의 연결.
        schema: 검증한 설치 스키마.

    Returns:
        str | None: 검증할 역할 이름. 트리거 정의가 다르면 None.
    """
    rows = Database.rows(conn, SELECT_GUARDS_QUERY, {"schema": schema, "trigger": TRIGGER_NAME})
    if {row["relname"] for row in rows} != set(GUARDED_TABLES):
        return None
    arguments = {bytes(row["tgargs"]) for row in rows}
    if len(arguments) != 1:
        return None
    valid = all(row["tgenabled"] == "A" and row["tgtype"] == 31 and row["tgnargs"] == 1
               and row["tgqual"] is None and not row["columns"] and row["correct_owner"]
               and row["function_schema"] == schema and row["proname"] == FUNCTION_NAME
               and row["prosrc"] == GUARD_BODY and not row["prosecdef"]
               and row["proconfig"] in (["search_path=pg_catalog"], ['search_path="pg_catalog"'])
               and row["lanname"] == "plpgsql"
               for row in rows)
    argument = next(iter(arguments))
    if not valid or argument.count(b"\0") != 1 or not argument.endswith(b"\0") or not argument.isascii():
        return None
    return argument[:-1].decode("ascii")
