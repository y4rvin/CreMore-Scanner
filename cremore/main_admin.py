"""
설치 관리 작업 진입점 (python -m cremore.main_admin <작업>)

1. db-schema: 스키마 소유자의 DATABASE_URL로 스키마를 만든다(격리 실행 프로세스를 띄우기 전)
2. db-privileges prepare|grant: DB 관리자의 DATABASE_URL로 로그인 역할을 만들고 실행 역할 권한을 준다(격리 설치).
   db-privileges siem: 기본 설치에 SIEM 내보내기 역할 하나만 만들고 권한을 준다. 실패하면 고정 코드를 함께 출력한다
3. keys-provision: 운영자 PC에서 격리 배포의 키 파일을 만든다(API·작업자에서 돌리지 않는다)
5. audit-export: 감사 기록 전체를 JSON Lines로 내보낸다(철수 전, docs/TEARDOWN.md). 끝에 행 수·검사 상태·파일 SHA-256을 알린다
6. keys backup-confirm|rotate-fingerprint: 키 회전. 실행은 감사에 남긴다
7. db-upgrade [--to <n>] [--dry-run]: 제약 변경·데이터 이전 단계. DB를 쓰는 프로세스를 멈춘 뒤 돌린다.
   단계별 행 수 JSON 한 줄과 DATABASE_UPGRADE_READY/FAILED

출력은 고정 코드·개수다. 비밀번호·키·자격증명 값은 출력하지 않는다. DB를 쓰는 작업은 모두 DATABASE_URL을 쓴다(비밀번호가
없으면 키 파일 POSTGRES_PASSWORD를 붙인다). 주소가 없거나 비밀번호가 비었거나 자리표시면 `코드: 안내` 한 줄로 끝난다.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from pathlib import Path

from cremore.config import (
    ADMIN_DATABASE_SCHEMA,
    SHARED_DATABASE_SCHEMA,
    DatabaseUrlError,
    admin_database_url,
)
from cremore.service import admin_task_service, schema_upgrade_service
from cremore.utils.logger import STACK_ONLY, configure_logging

logger = logging.getLogger(__name__)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m cremore.main_admin", description="CreMore installation tasks.")
    tasks = parser.add_subparsers(dest="task", required=True)
    tasks.add_parser("db-schema", help="create the schema as its owner (DATABASE_URL)")
    privileges = tasks.add_parser("db-privileges", help="create login roles or grant runtime privileges (DATABASE_URL); "
                                                        "siem: the SIEM role of a standard install")
    privileges.add_argument("phase", choices=("prepare", "grant", "siem"))
    privileges.add_argument("--schema", help=f"default {ADMIN_DATABASE_SCHEMA} (siem: {SHARED_DATABASE_SCHEMA})")
    for role, name in admin_task_service.default_role_names().items():
        privileges.add_argument(f"--{role}-role", default=name)
    keys = tasks.add_parser("keys-provision", help="generate separate connector and control keys offline")
    keys.add_argument("--plan", required=True, type=Path)
    keys.add_argument("--output", required=True, type=Path)
    export = tasks.add_parser("audit-export", help="write the whole audit log as JSON Lines before a teardown")
    export.add_argument("--output", type=Path, help="file to create (default: standard output)")
    rotate = tasks.add_parser("keys", help="key rotation").add_subparsers(dest="keys", required=True)
    confirm = rotate.add_parser("backup-confirm", help="record that a backup of the current keys exists")
    source = confirm.add_mutually_exclusive_group(required=True)
    source.add_argument("--manifest", type=Path, help="manifest.json written by cremore-setup backup")
    source.add_argument("--external", action="store_true", help="keys come from env/KMS and were backed up there")
    rotate.add_parser("reseal", help="re-seal every stored sealed value with the current sealing key")
    split = rotate.add_parser("split-audit", help="move the audit chain to a new AUDIT_CHAIN_KEY (other processes stopped)")
    split.add_argument("--out", type=Path, required=True, help="folder to write AUDIT_CHAIN_KEY and AUDIT_CHAIN_KEY_PREVIOUS")
    fp = rotate.add_parser("rotate-fingerprint", help="installation fingerprint key rotation, one step at a time")
    step = fp.add_mutually_exclusive_group(required=True)
    for name in ("check", "status", "start", "swap", "reopen", "finish", "rollback"):
        step.add_argument(f"--{name}", action="store_true")
    fp.add_argument("--mode", choices=("routine", "compromise"), default="routine")
    fp.add_argument("--secrets-dir", type=Path, help="folder with FINGERPRINT_KEY (swap, rollback)")
    upgrade = tasks.add_parser("db-upgrade", help="apply pending constraint/data steps with the other processes stopped")
    upgrade.add_argument("--to", type=int, choices=range(1, schema_upgrade_service.SCHEMA_REVISION_REQUIRED + 1),
                         help="stop after this revision (default: all)")
    upgrade.add_argument("--dry-run", action="store_true", help="run the steps, roll them back, print the row counts")
    return parser


def _actor() -> str:
    """
    감사 기록에 남길 실행자

    컨테이너처럼 로그인 이름도 USER·LOGNAME도 없으면 getpass.getuser()가 OSError를 낸다. 그때는 실행 uid로 남긴다

    Returns:
        str: 'admin:<이름>' 또는 'admin:uid-<번호>'
    """
    import getpass

    try:
        return f"admin:{getpass.getuser()}"
    except OSError:
        return f"admin:uid-{os.getuid()}" if hasattr(os, "getuid") else "admin:unknown"


def _keys(args, settings) -> dict:
    from cremore.service import key_rotation_service as keys

    svc, actor = admin_task_service.control_core(settings), _actor()
    if args.keys == "reseal":
        return keys.reseal(svc, actor)
    if args.keys == "split-audit":
        return keys.split_audit(svc, actor, args.out)
    if args.keys == "backup-confirm":
        return keys.backup_confirm(svc, actor, manifest=args.manifest, external=args.external)
    if args.check:
        return keys.fingerprint_check(svc, actor, mode=args.mode)
    if args.status:
        return keys.fingerprint_status(svc)
    step = next(s for s in ("start", "swap", "reopen", "finish", "rollback") if getattr(args, s))
    return keys.fingerprint_step(svc, actor, step, secrets_dir=args.secrets_dir)


def run(argv=None) -> int:
    """
    관리 작업 하나 실행

    Args:
        argv: 명령행 인자 (없으면 sys.argv)

    Returns:
        int: 종료 코드 (0 성공, 1 실패)
    """
    configure_logging()
    parser = _parser()
    args = parser.parse_args(argv)
    # 3. 키 만들기(DB를 쓰지 않는다)
    if args.task == "keys-provision":
        try:
            result = admin_task_service.provision_keys(args.plan, args.output)
        except (OSError, ValueError, TypeError, KeyError) as exc:
            logger.exception("key provisioning failed: %s", type(exc).__name__, extra=STACK_ONLY)
            parser.exit(1, "Key provisioning failed; use a valid plan and a new private directory. "
                           "Existing files were not replaced.\n")
        print(json.dumps(result))  # 개수만 출력한다. 키·자격증명은 출력하지 않는다
        print("Mount only each process's assigned files.")
        # 이미 도는 격리 설치에 다른 파일을 덮으면 봉인한 값·제어 키가 맞지 않는다
        print("Existing install: keep your current recipients.json, *-private.json and control-key.txt.")
        if os.name == "nt":
            print("Windows: mode bits do not verify DACLs. Restrict the parent directory and verify file ACLs before use.")
        return 0
    # 나머지는 DB를 쓴다: 주소가 없거나 비밀번호가 비었거나 자리표시면 한 줄로 멈춘다
    try:
        database_url = admin_database_url()
    except DatabaseUrlError as exc:
        parser.exit(1, f"{exc}\n")
    # 1. 스키마 만들기
    if args.task == "db-schema":
        ready = admin_task_service.initialize_schema(database_url)
        print("DATABASE_SCHEMA_READY" if ready else "DATABASE_SCHEMA_INITIALIZATION_FAILED")
        return 0 if ready else 1
    # 2. 역할·권한
    if args.task == "db-privileges":
        names = {role: getattr(args, role + "_role") for role in admin_task_service.default_role_names()}
        schema = args.schema or (SHARED_DATABASE_SCHEMA if args.phase == "siem" else ADMIN_DATABASE_SCHEMA)
        failed = admin_task_service.apply_privileges(database_url, args.phase, schema, names)
        print("DATABASE_PRIVILEGES_READY" if failed is None else f"DATABASE_PRIVILEGES_FAILED {failed}".rstrip())
        return 0 if failed is None else 1
    from cremore.config import Settings

    settings = Settings()
    # 6. 키 회전: 결과는 버전·개수·상태뿐이다
    if args.task == "keys":
        from cremore.service.control_errors import ControlPlaneError

        try:
            print(json.dumps(_keys(args, settings), default=str))
        except ControlPlaneError as exc:
            print(json.dumps({"error": exc.code, "message": exc.message, "details": exc.details}, default=str))
            return 1
        return 0
    # 7. 제약 변경·데이터 이전
    if args.task == "db-upgrade":
        result = schema_upgrade_service.upgrade(admin_task_service.control_core(settings), to=args.to, dry_run=args.dry_run,
                                                actor=_actor())
        print(json.dumps(result, default=str))
        print("DATABASE_UPGRADE_FAILED" if "error" in result else "DATABASE_UPGRADE_READY")
        return 1 if "error" in result else 0
    # 5. 감사 기록 내보내기(audit-export — 남은 작업): 요약은 표준 오류로(표준 출력은 내보낸 기록이다)
    if args.output is None:
        result = {**admin_task_service.export_audit(settings, sys.stdout), "sha256": None}
    else:
        result = admin_task_service.export_audit_file(settings, args.output)
    print(json.dumps(result), file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(run())
