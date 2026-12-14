"""
설치 관리 작업: 운영자가 배포 전후에 한 번씩 돌리는 DB·키 작업 (python -m cremore.main_admin)

1. DB 스키마 만들기(initialize_schema): 스키마 소유자(마이그레이션 역할)로 스키마를 만들고 호환성을 확인한다
2. DB 역할 권한(apply_privileges): prepare는 로그인 역할과 스키마를, grant는 실행 역할마다 필요한 권한만 준다(격리 설치).
   siem은 기본 설치에 SIEM 내보내기 역할 하나만 만들고 권한을 준다
3. 프로세스 키 만들기(provision_keys): 격리 배포의 연결별 수신자 키와 프로세스별 개인 키 파일

드라이버·마이그레이션 예외 문구에는 비밀번호나 행 값이 들어 있을 수 있어 성공 여부나 고정 코드만 돌려준다.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

from cremore.config import AUDIT_VERIFY_PAGE
from cremore.engine.store.db_privilege_engine import DatabasePrivilegeError, Roles, identifier
from cremore.engine.store.db_privilege_engine import apply as apply_roles
from cremore.engine.store.repository import Repository
from cremore.engine.store.schema_startup_engine import initialize
from cremore.service.key_provision_service import provision
from cremore.service.schema_upgrade_service import record_fresh
from cremore.utils.database import Database
from cremore.utils.logger import STACK_ONLY
from cremore.utils.private_file import exclusive_text_output, read_bounded, sha256_file

logger = logging.getLogger(__name__)

# 키 만들기 계획 파일의 최대 크기
PLAN_MAX_BYTES = 4 * 1024 * 1024


def control_core(settings):
    """관리 명령의 제어부 서비스 생성. 호출자가 engine을 닫는다."""
    from cremore.engine.store.control_store import ControlStore
    from cremore.service import audit_integrity_service as audit_integrity
    from cremore.service.control_core_service import ControlCore

    engine = Database.engine(settings.sqlalchemy_url)
    try:
        repo = Repository(engine)
        # 관리 명령이 쓴 감사 행에도 MAC을 단다. 없으면 체인 검사가 CreMore가 쓰지 않은 행으로 본다
        audit_integrity.attach(repo, settings)
        return ControlCore(repo, settings, ControlStore(engine))
    except BaseException:
        engine.dispose()
        raise


def initialize_schema(database_url: str) -> bool:
    """
    스키마 소유자의 접속으로 스키마를 만든다 (격리 실행 프로세스는 DDL 없이 확인만 한다)

    Args:
        database_url: 스키마 소유자의 DATABASE_URL

    Returns:
        bool: 준비됐으면 True
    """
    engine = None
    try:
        engine = Database.engine(database_url)
        initialize(engine, record_fresh)  # 새 설치면 schema_revision도 적는다
        return True
    except Exception as exc:  # 접속·마이그레이션 오류 문구에는 비밀번호나 행 값이 들어 있을 수 있다
        logger.debug("initialize_schema: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return False
    finally:
        if engine is not None:
            engine.dispose()


def default_role_names() -> dict[str, str]:
    """
    역할(migration·api·collector·control·siem)마다 기본 DB 로그인 이름

    Returns:
        dict[str, str]: 역할 -> 기본 로그인 이름 (예: {"api": "cremore_api", ...})
    """
    return Roles().validated()


def apply_privileges(database_url: str, phase: str, schema: str, role_names: dict[str, str]) -> str | None:
    """
    DB 관리자 접속으로 역할·권한을 맞춘다 (비밀번호는 받지도 출력하지도 않는다)

    Args:
        database_url: DB 관리자의 DATABASE_URL
        phase: prepare(로그인 역할·스키마 만들기), grant(실행 역할 권한 다시 주기), siem(기본 설치의 SIEM 역할)
        schema: 설치 스키마 이름(prepare·grant는 이 설치 전용 스키마, siem은 기본 설치의 표가 있는 스키마)
        role_names: 역할마다 DB 로그인 이름

    Returns:
        str | None: 적용했으면 None, 아니면 고정 실패 코드(DatabasePrivilegeError 코드, 그 밖 — 접속·DB 권한 — 은 빈 문자열)
    """
    engine = None
    try:
        roles = Roles(**role_names)
        roles.validated()
        identifier(schema)
        engine = Database.engine(database_url)
        apply_roles(engine, phase, schema, roles)
        return None
    except DatabasePrivilegeError as exc:  # 비밀 없는 고정 코드다
        return str(exc)
    except Exception as exc:  # 드라이버 예외 문구에는 자격증명이 들어 있을 수 있다
        logger.debug("apply_privileges: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return ""
    finally:
        if engine is not None:
            engine.dispose()


def provision_keys(plan_path: Path, output: Path) -> dict:
    """
    계획 파일로 연결별 수신자 키와 프로세스별 개인 키를 새 디렉터리에 만든다 (있는 파일은 덮어쓰지 않는다)

    Args:
        plan_path: 계획 JSON (인증 맥락만 있고 자격증명은 없다)
        output: 새로 만들 비공개 디렉터리

    Returns:
        dict: 그룹 수와 키를 받은 역할 (키·자격증명은 없다)

    Raises:
        OSError, ValueError, TypeError, KeyError: 계획이 틀렸거나 출력 디렉터리를 쓸 수 없을 때
    """
    raw = read_bounded(plan_path, PLAN_MAX_BYTES)
    if len(raw) > PLAN_MAX_BYTES:
        raise ValueError("PROVISION_PLAN_TOO_LARGE")
    return provision(json.loads(raw), output)


def export_audit_file(settings, path) -> dict:
    """
    감사 기록 전체를 새 파일에 JSON Lines로 쓰고 그 파일의 SHA-256을 더함 (이미 있는 파일은 덮어쓰지 않는다)

    Args:
        settings: cremore.config.Settings (DB 주소와 체인 키)
        path: 만들 파일

    Returns:
        dict: export_audit의 요약에 sha256(만든 파일)을 더한 것

    Raises:
        FileExistsError: 같은 이름의 파일이 이미 있을 때
    """
    with exclusive_text_output(path) as file:
        result = export_audit(settings, file)
    return {**result, "sha256": sha256_file(path)}


def export_audit(settings, out) -> dict:
    """
    감사 기록 전체를 JSON Lines로 내보냄 (철수 전, docs/TEARDOWN.md)

    첫 줄은 내보낸 시점에 체인을 끝까지 검사한 결과(머리 위치·MAC, 문제 수), 그다음은 봉인된 행(체인 순서)과 아직 봉인하지
    않았거나 체인 밖에 있는 행(시각 순)이다. 행은 DB에 있는 그대로이며 감사 기록에는 비밀값을 쓰지 않는다. 행위자의 이름·
    이메일은 붙이지 않는다(행위자 ID만).

    Args:
        settings: cremore.config.Settings (DB 주소와 체인 키)
        out: 쓸 텍스트 스트림

    Returns:
        dict: events(행 수), state(검사 상태), head(체인 머리)
    """

    from cremore.service import audit_integrity_service as audit_integrity

    def line(value):
        """JSON Lines 한 줄 쓰기 (키를 정렬해 같은 기록이 같은 줄이 되게 한다)"""
        out.write(json.dumps(value, ensure_ascii=False, sort_keys=True, default=str) + "\n")

    engine = Database.engine(settings.sqlalchemy_url)
    try:
        repo = Repository(engine)
        report = audit_integrity.walk(repo, settings)
        line({"type": "audit_export", "verification": {key: report[key] for key in (
            "state", "checked_at", "verified_through", "head", "legacy_rows", "problem_count", "open_problems")}})
        count, after = 0, 0
        while rows := repo.audit_chain_page(after, AUDIT_VERIFY_PAGE):
            for row in rows:
                line({"type": "event", **row})
            count, after = count + len(rows), rows[-1]["chain_seq"]
        for row in repo.audit_store().iter_unlinked():
            line({"type": "event", **row})
            count += 1
        line({"type": "end", "events": count})
        return {"events": count, "state": report["state"], "head": report["head"]}
    finally:
        engine.dispose()
