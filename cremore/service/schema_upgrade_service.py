"""
DB 이전: db-upgrade 단계, 새 설치의 버전 기록, 기동 때 버전 검사

1. STEPS: (이름, fn(conn, svc) -> 행 수 dict). 순번이 곧 revision이고 단계는 멱등이다. 첫 판은 표 정의 그대로라는 표시 하나다
2. upgrade: 추가형(create_all)을 먼저 보장하고, 단계의 데이터·감사·schema_revision을 같은 트랜잭션에 적는다
3. record_fresh: 새 설치는 표가 이미 최종 모양이라 모든 단계를 적용한 것으로 적는다(create_all의 잠금 안에서)
4. ensure: 프로세스 기동 때 startup + 버전 검사. 낮으면 DatabaseSchemaError("SCHEMA_UPGRADE_REQUIRED")
   (api는 이것만 잡아 떠 있고 /api/*에 503을 낸다. 기동 실패로 재시작을 되풀이하면 원인이 안 보인다)
"""

from __future__ import annotations

import logging

from sqlalchemy import inspect

from cremore.engine.store.configuration_store import ConfigurationStore
from cremore.engine.store.db_privilege_engine import verify_runtime
from cremore.engine.store.schema_startup_engine import (
    DatabaseSchemaError,
    compatible_schema,
    create_all,
    lock_schema,
)
from cremore.engine.store.schema_upgrade_engine import (
    COUNT_FINDINGS_ASSIGNED_QUERY,
    COUNT_OWNERSHIP_REVIEWS_QUERY,
    DROP_FINDINGS_ASSIGNED_TO_QUERY,
    DROP_OWNERSHIP_REVIEWS_QUERY,
    INSERT_REVISION_QUERY,
)
from cremore.engine.store.transaction import bind_engine
from cremore.utils.database import Database
from cremore.utils.logger import STACK_ONLY
from cremore.utils.time_format import isoformat, utc_now

logger = logging.getLogger(__name__)

SCHEMA_REVISION_KEY = "schema_revision"
ACTOR = "system:db-upgrade"
# 이보다 낮은 기록(또는 기록 없이 표만 있는 DB)은 올리지 않는다
MIN_UPGRADE_REVISION = 1


def _applied_before(conn, svc) -> dict:
    """이 판의 표 정의 그대로라는 표시. 하는 일이 없다(새 설치는 record_fresh가 적용한 것으로 적는다)"""
    return {}


def _retire_assignment(conn, svc) -> dict:
    """
    담당자 배정을 뺀 판: 그 기능만 쓰던 표 ownership_reviews와 열 findings.assigned_to를 지운다

    두 곳 모두 지금 코드가 읽지도 쓰지도 않는다. 표는 남아 있으면 기동이 DATABASE_UNKNOWN_TABLES로 멈추므로
    RETIRED_TABLES에 올려 이 단계 전까지만 봐준다. 열은 남아도 기동은 되지만(nullable, 검사는 모델의 열만 본다)
    더는 보이지 않는 담당자 값을 남기지 않고 새 설치와 같은 모양으로 맞추려고 함께 지운다.
    없는 표·열은 건너뛴다(배정을 뺀 뒤 이 단계 전의 코드로 새로 만든 DB는 표·열 없이 기록이 1이다).

    Returns:
        dict: 지운 행 수 {"ownership_reviews": n, "findings.assigned_to": 값이 있던 행 수} (지운 것만)
    """
    inspector, rows = inspect(conn), {}
    if inspector.has_table("ownership_reviews"):
        rows["ownership_reviews"] = Database.execute(conn, COUNT_OWNERSHIP_REVIEWS_QUERY).scalar_one()
        Database.execute(conn, DROP_OWNERSHIP_REVIEWS_QUERY)
    if any(column["name"] == "assigned_to" for column in inspector.get_columns("findings")):
        rows["findings.assigned_to"] = Database.execute(conn, COUNT_FINDINGS_ASSIGNED_QUERY).scalar_one()
        Database.execute(conn, DROP_FINDINGS_ASSIGNED_TO_QUERY)
    return rows


# 다음 판에서 제약을 바꾸거나 데이터를 옮기면 끝에 단계를 더한다. 새 열만이면 schema_startup_engine.ADDED_COLUMNS에 더한다
STEPS = (("detect_baseline", _applied_before), ("retire_assignment", _retire_assignment))
SCHEMA_REVISION_REQUIRED = len(STEPS)


def _value(revision: int, applied: list[str]) -> dict:
    return {"revision": revision, "applied": applied, "updated_at": isoformat(utc_now())}


def record_fresh(conn) -> None:
    """새 설치의 schema_revision = 코드 요구값(이미 있으면 그대로). create_all이 같은 트랜잭션에서 부른다"""
    Database.execute(conn, INSERT_REVISION_QUERY, {
        "key": SCHEMA_REVISION_KEY, "value": _value(SCHEMA_REVISION_REQUIRED, [name for name, _ in STEPS]),
        "updated_by": ACTOR, "updated_at": utc_now()})


def current(reader) -> dict:
    """
    지금 기록된 schema_revision (없으면 revision 0 — 기록 없이 표만 있는 DB)

    Args:
        reader: get_setting이 있는 저장소(Repository·ConfigurationStore)
    """
    return ((reader.get_setting(SCHEMA_REVISION_KEY) or {}).get("value")) or {"revision": 0, "applied": []}


def upgrade_required(reader) -> bool:
    """schema_revision이 코드 요구값보다 낮은지"""
    return int(current(reader).get("revision", 0)) < SCHEMA_REVISION_REQUIRED


def ensure(settings, engine, *, runtime_role: str | None = None) -> None:
    """
    프로세스 기동 때 DB 준비와 버전 검사. schema_startup_engine.startup 대신 부른다

    Raises:
        DatabaseSchemaError: SCHEMA_UPGRADE_REQUIRED(db-upgrade를 돌려야 한다) 또는 startup의 오류
    """
    if getattr(settings, "isolated_deployment", False):
        role = runtime_role or getattr(settings, "worker_execution_role", "mixed")
        with engine.begin() as conn:
            schema = verify_runtime(conn, role)
            if upgrade_required(ConfigurationStore(bind_engine(conn))):
                raise DatabaseSchemaError("SCHEMA_UPGRADE_REQUIRED")
            compatible_schema(conn, schema)
    else:
        create_all(engine, record_fresh)
        if upgrade_required(ConfigurationStore(engine)):
            raise DatabaseSchemaError("SCHEMA_UPGRADE_REQUIRED")


def upgrade(svc, *, to: int | None = None, dry_run: bool = False, actor: str = ACTOR) -> dict:
    """
    아직 적용하지 않은 단계를 순서대로. DB를 쓰는 다른 프로세스를 멈춘 뒤 돌린다

    단계마다 한 트랜잭션이고 감사 행도 그 안에 남는다. 실패한 단계는 롤백되고 기록하지 않는다(앞 단계 기록은 남는다).
    dry_run은 단계를 돌린 뒤 롤백하고 행 수만 돌려준다(앞의 create_all 추가형만은 실제로 적용된다).

    Args:
        svc: ControlCore(이관 역할 연결)
        to: 여기까지(revision). 없거나 단계 수보다 크면 전부
        dry_run: 롤백하고 행 수만
        actor: schema_revision 행의 updated_by

    Returns:
        dict: {"from", "to", "steps": [{"name", "rows"}]}, 실패면 "error"도
    """
    engine = svc.store.engine
    out = {"from": None, "to": None, "steps": [], **({"dry_run": True} if dry_run else {})}
    name = "schema"
    try:
        create_all(engine, record_fresh)
        start = int(current(svc.repo).get("revision", 0))
        out.update({"from": start, "to": start})
        if start < MIN_UPGRADE_REVISION:
            return {**out, "error": "SCHEMA_TOO_OLD", "required_revision": MIN_UPGRADE_REVISION}
        last = SCHEMA_REVISION_REQUIRED if to is None else min(to, SCHEMA_REVISION_REQUIRED)
        # 실제 적용은 성공한 단계마다 커밋한다. 미리보기는 같은 연결에서 다음 단계가 앞 단계의
        # 변경을 볼 수 있게 두고, 연결을 닫을 때 감사·revision을 포함한 트랜잭션 전체를 되돌린다.
        with engine.connect() as conn:
            for revision in range(start + 1, last + 1):
                name, step = STEPS[revision - 1]
                lock_schema(conn)
                settings_store = ConfigurationStore(bind_engine(conn))
                latest = current(settings_store)
                stored_revision = int(latest.get("revision", 0))
                if stored_revision >= revision:
                    out["to"] = stored_revision
                    continue
                rows = step(conn, svc)
                if "error" in rows:
                    return {**out, **rows}
                svc.audit(conn, "installation_setting", None, ACTOR, "INSTALLATION_SETTING_CHANGED",
                          note=f"{SCHEMA_REVISION_KEY}:{name}")
                if revision == SCHEMA_REVISION_REQUIRED:
                    compatible_schema(conn, inspect(conn).default_schema_name)
                settings_store.put_setting(
                    SCHEMA_REVISION_KEY, _value(revision, [*latest.get("applied", []), name]), actor)
                if not dry_run:
                    conn.commit()
                    out["to"] = revision
                out["steps"].append({"name": name, "rows": rows})
            if start >= SCHEMA_REVISION_REQUIRED:
                lock_schema(conn)
                compatible_schema(conn, inspect(conn).default_schema_name)
    except Exception as exc:  # 행 값이 든 드라이버 오류는 종류만 알린다.
        logger.warning("db-upgrade step %s failed: %s", name, type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return {**out, "error": str(exc) if isinstance(exc, DatabaseSchemaError) else type(exc).__name__}
    return out
