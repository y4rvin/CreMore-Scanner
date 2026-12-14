"""
키 회전과 제어부 호스트 관리 명령(키 파일과 백업, cremore admin)

1. file_version·versions: 키 버전(sha256 16진 앞 16자). 값은 내보내지 않는다
2. backup_confirm: 백업 manifest의 버전이 지금 키와 같을 때(또는 --external) 회전 행에 백업 확인을 남긴다
3. fingerprint_check: 설치 지문 키 회전 전 검사. 확인할 수 없는 항목은 실패로 센다(fail-closed)
4. fingerprint_step: 배정 멈춤(DRAINING) → 키 교체(SWAPPED) → 배정 다시 열기(REINGESTING) → 끝(DONE), 되돌리기(ROLLED_BACK)
5. fingerprint_status: 테이블·키 버전별 행 수
6. reseal: DB의 봉인 값(v1·v2)을 지금 봉인 키로 다시 봉인. 열지 못한 값 수를 회전 전 검사의 legacy_rows로 남긴다
7. split_audit: 감사 체인을 새 AUDIT_CHAIN_KEY로(이전 키로 기준 행, 이전 루트는 AUDIT_CHAIN_KEY_PREVIOUS)

한계: 탐지 지문 별칭(credential_fingerprint_aliases)의 이전 키 비교는 CreMore 공통 부분이라
아직 없다(재연동이 새 키로 다시 만든다)
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import secrets
from contextlib import contextmanager
from pathlib import Path

from sqlalchemy import JSON, String, Text, cast, or_, select, text, tuple_, update

from cremore.config import key_bytes
from cremore.engine.control.plan_engine import key_version
from cremore.engine.store.settings_store import LOCK_RECORD_QUERY
from cremore.service.control_errors import ControlPlaneError
from cremore.utils import private_file

FP_STEPS = {"start": ("CHECKED", "DRAINING"), "swap": ("DRAINING", "SWAPPED"), "reopen": ("SWAPPED", "REINGESTING"),
            "finish": ("REINGESTING", "DONE")}


def file_version(text: str) -> str:
    """키 파일 내용의 버전(16진 키는 바이트로, 그 밖은 문자열로)"""
    text = text.strip()
    try:
        return key_version(bytes.fromhex(text))
    except ValueError:
        return key_version(text.encode())


def versions(settings) -> dict[str, str]:
    """지금 설치 키의 버전(있는 것만)"""
    values = {"FINGERPRINT_KEY": settings.fingerprint_key, "SEALING_KEY": settings.sealing_key,
              "AUDIT_CHAIN_KEY": settings.audit_chain_key,
              "POSTGRES_PASSWORD": getattr(settings, "postgres_password", "")}
    return {name: file_version(value) for name, value in values.items() if value}


def _rotation(svc, conn, key: str, actor: str, **values) -> dict:
    row = svc.store.insert(conn, "key_rotations", key=key, started_at=svc.now(), **values)
    svc.audit(conn, "key_rotation", row["id"], actor, f"keys.{key}.{row['state'].lower()}")
    return row


def _sync_directory(path: Path) -> None:
    if hasattr(os, "O_DIRECTORY"):
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def backup_confirm(svc, actor: str, *, manifest: Path | None = None, external: bool = False) -> dict:
    """새 백업 확인. manifest는 cremore-setup backup이 쓴 키 이름·버전 목록"""
    if not external:
        if manifest is None:
            raise ControlPlaneError("VALIDATION_FAILED", "--manifest or --external")
        saved = json.loads(manifest.read_text(encoding="utf-8")).get("keys") or {}
        stale = sorted(name for name, version in versions(svc.settings).items() if saved.get(name) != version)
        if stale:
            raise ControlPlaneError("VERSION_CONFLICT", "backup is older than the current keys: " + ", ".join(stale))
    with svc.store.tx() as conn:
        rows = svc.store.find(conn, "key_rotations", where={"backup_confirmed_at": None})
        for row in rows:
            svc.store.update(conn, "key_rotations", row["id"], backup_confirmed_at=svc.now())
        svc.audit(conn, "key_rotation", rows[0]["id"] if rows else None, actor, "keys.backup_confirmed",
                  note="external" if external else "manifest")
    return {"confirmed": len(rows)}


def pending_backup(svc, conn) -> bool:
    """"키가 바뀌었는데 새 백업이 없음"(운영 상태)"""
    return any(r["state"] in ("DONE", "SWAPPED", "REINGESTING", "ROLLED_BACK")
               for r in svc.store.find(conn, "key_rotations", where={"backup_confirmed_at": None}))


def _latest_rotation(svc, conn, key):
    columns = svc.store.table("key_rotations").c
    rows = svc.store.find(conn, "key_rotations", where={"key": key},
                          order_by=(columns.started_at.desc(), columns.id.desc()), limit=1)
    return rows[0] if rows else None


def _fingerprint_checks(svc, conn, sealing) -> dict:
    s = svc.settings
    latest = _latest_rotation(svc, conn, "sealing")
    return {
        "sealing_key_separate": bool(sealing.current and sealing.current != s.fingerprint_key_bytes),
        "legacy_sealed_rows_zero": s.isolated_deployment or bool(
            latest and latest["state"] == "DONE" and latest["to_version"] == sealing.current_id
            and (latest["prechecks"] or {}).get("legacy_rows") == 0),
        "passphrase_salt_fixed": not (s.sealing_passphrase or s.sealing_passphrase_previous)
        or bool(s.sealing_passphrase_salt),
        "audit_chain_key_separate": bool(s.audit_chain_key),
    }


@contextmanager
def _fingerprint_tx(svc):
    with svc.store.tx() as conn:
        conn.execute(LOCK_RECORD_QUERY, {"record_key": "keys:fingerprint"})
        yield conn


def fingerprint_check(svc, actor: str, *, mode: str = "routine") -> dict:
    """회전 전 검사(12.2 1번). 하나라도 거짓이면 거부"""
    from cremore.engine.secretstore.sealing_key_engine import sealing_keys

    sealing = sealing_keys(svc.settings)
    with _fingerprint_tx(svc) as conn:
        active = _active(svc, conn)
        if active and active["state"] != "CHECKED":
            raise ControlPlaneError("STAGE_GUARD_FAILED", details={"rotation_state": active["state"]})
        checks = _fingerprint_checks(svc, conn, sealing)
        ok = all(checks.values())
        values = {"from_version": key_version(svc._root()), "mode": mode, "state": "CHECKED" if ok else "REJECTED",
                  "prechecks": checks}
        if active:
            row = svc.store.update(conn, "key_rotations", active["id"], started_at=svc.now(), **values)
            svc.audit(conn, "key_rotation", row["id"], actor, f"keys.fingerprint.{row['state'].lower()}")
        else:
            row = _rotation(svc, conn, "fingerprint", actor, **values)
    return {"ok": ok, "checks": checks, "rotation": str(row["id"])}


def _active(svc, conn) -> dict | None:
    table = svc.store.table("key_rotations")
    rows = svc.store.find(conn, "key_rotations", where={"key": "fingerprint", "state": ["DRAINING", "SWAPPED", "REINGESTING"]},
                          order_by=(table.c.started_at.desc(), table.c.id.desc()), limit=1)
    if rows:
        return rows[0]
    latest = _latest_rotation(svc, conn, "fingerprint")
    return latest if latest and latest["state"] == "CHECKED" else None


def fingerprint_step(svc, actor: str, step: str, *, secrets_dir: Path | None = None) -> dict:
    """회전 한 단계. swap·rollback은 secrets_dir의 FINGERPRINT_KEY·FINGERPRINT_KEY_PREVIOUS 파일을 바꾼다"""
    from cremore.engine.secretstore.sealing_key_engine import sealing_keys

    sealing = sealing_keys(svc.settings) if step == "start" else None
    prepared = _prepare_swap(svc, secrets_dir) if step == "swap" else None
    with _fingerprint_tx(svc) as conn:
        row = _active(svc, conn)
        if step == "rollback":
            return _rollback(svc, conn, row, actor, secrets_dir)
        before, after = FP_STEPS[step]
        if row is None or row["state"] != before:
            raise ControlPlaneError("STAGE_GUARD_FAILED", details={"rotation_state": row["state"] if row else None,
                                                                "expected": before})
        if step == "start" and svc.now() - row["started_at"] > dt.timedelta(days=1):
            raise ControlPlaneError("STAGE_GUARD_FAILED", details={"guards": ["check_older_than_a_day"]})
        if step == "start":
            failed = [name for name, ok in _fingerprint_checks(svc, conn, sealing).items() if not ok]
            if failed:
                raise ControlPlaneError("STAGE_GUARD_FAILED", details={"guards": failed})
        values = {"state": after}
        if step == "swap":
            rotation_id, target = prepared
            if row["id"] != rotation_id or row["to_version"] != file_version(target):
                raise ControlPlaneError("STAGE_GUARD_FAILED", "another swap was prepared")
            _install_fingerprint(secrets_dir, row["from_version"], row["to_version"], target)
        if step == "finish":
            values["reingest_finished_at"] = svc.now()
        svc.store.update(conn, "key_rotations", row["id"], **values)
        svc.audit(conn, "key_rotation", row["id"], actor, f"keys.fingerprint.{after.lower()}")
    return {"rotation": str(row["id"]), "state": after,
            "next": {"swap": "재시작: cremore-api → cremore-worker·slack-monitor, 그다음 --reopen",
                     "reopen": "전체 재스캔·메타데이터 재수집을 한 번 돌린 뒤 --finish"}.get(step)}


def _read_fingerprint(path: Path) -> str:
    key = key_bytes(path.read_text(encoding="utf-8"), path.name)
    if not key:
        raise ControlPlaneError("STAGE_GUARD_FAILED", "fingerprint key file is empty")
    return key.hex()


def _prepare_swap(svc, secrets_dir):
    """파일을 바꾸기 전에 새 키 버전만 DB에 확정한다. 아직 설치하지 않은 난수는 버려도 된다."""
    if secrets_dir is None:
        raise ControlPlaneError("VALIDATION_FAILED", "--secrets-dir")
    with _fingerprint_tx(svc) as conn:
        row = _active(svc, conn)
        if not row or row["state"] != "DRAINING":
            raise ControlPlaneError("STAGE_GUARD_FAILED", details={"expected": "DRAINING"})
        current = _read_fingerprint(secrets_dir / "FINGERPRINT_KEY")
        current_version = file_version(current)
        if current_version == row["from_version"]:
            target = secrets.token_hex(32)
            svc.store.update(conn, "key_rotations", row["id"], to_version=file_version(target))
        elif current_version == row["to_version"]:
            target = current
        else:
            raise ControlPlaneError("STAGE_GUARD_FAILED", "fingerprint key does not match the active rotation")
    return row["id"], target


def _install_fingerprint(folder, source_version, target_version, candidate=None) -> None:
    """양쪽 키를 보존한 뒤 현재 파일을 교체한다. 같은 전환을 재시도하면 같은 키로 끝난다."""
    from cremore.engine.store.audit_chain_engine import collector_key

    current_file, previous_file = folder / "FINGERPRINT_KEY", folder / "FINGERPRINT_KEY_PREVIOUS"
    current = _read_fingerprint(current_file)
    previous = previous_file.read_text().replace(",", " ").split() if previous_file.exists() else []
    available = {file_version(current): current}
    for value in previous:
        key = key_bytes(value, previous_file.name)
        available[key_version(key)] = key.hex()
    if candidate:
        available[file_version(candidate)] = candidate
    if (file_version(current) not in (source_version, target_version)
            or source_version not in available or target_version not in available or source_version == target_version):
        raise ControlPlaneError("STAGE_GUARD_FAILED", "fingerprint keys do not match the active rotation")
    source, target = available[source_version], available[target_version]
    kept = [source, *(key for version, key in available.items() if version not in (source_version, target_version))]

    collectors = folder / "AUDIT_COLLECTOR_KEY_PREVIOUS"
    saved = collectors.read_text().replace(",", " ").split() if collectors.exists() else []
    roots = dict.fromkeys([collector_key(bytes.fromhex(source)).hex(), *saved])
    private_file.write_atomic(collectors, "\n".join(roots) + "\n")
    if current != target:
        # 되돌릴 때 target의 유일한 사본도 previous에 있다. current를 바꿀 때까지 함께 남긴다.
        private_file.write_atomic(previous_file, "\n".join(kept if candidate else [*kept, target]) + "\n")
        _sync_directory(folder)
        private_file.write_atomic(current_file, target + "\n")
        _sync_directory(folder)
    private_file.write_atomic(previous_file, "\n".join(kept) + "\n")
    _sync_directory(folder)


def _rollback(svc, conn, row, actor, secrets_dir) -> dict:
    """이전 키를 지우기 전이면 지금 키와 바로 앞 키를 맞바꾼다(9번)"""
    if row is None or row["state"] not in ("SWAPPED", "REINGESTING") or secrets_dir is None:
        raise ControlPlaneError("STAGE_GUARD_FAILED", details={"guards": ["nothing_to_roll_back"]})
    _install_fingerprint(secrets_dir, row["to_version"], row["from_version"])
    svc.store.update(conn, "key_rotations", row["id"], state="ROLLED_BACK")
    svc.audit(conn, "key_rotation", row["id"], actor, "keys.fingerprint.rolled_back")
    return {"rotation": str(row["id"]), "state": "ROLLED_BACK"}


def fingerprint_status(svc) -> dict:
    """지금 키·이전 키 버전과 진행 중인 회전(6번)"""
    with svc.store.tx() as conn:
        row = _active(svc, conn)
    return {"current": key_version(svc._root()), "previous": [key_version(k) for k in svc.settings.fingerprint_keys_previous],
            "rotation": row and {"id": str(row["id"]), "state": row["state"]}}


# 봉인 키 다시 봉인(keys reseal) ------------------------------------------------------------------
_SEALED = re.compile(r"^sealed:v[12]:[A-Za-z0-9_=:-]+$")

_RESEAL_BATCH_SIZE = 100
# 감사 키 나누기 전에 이 DB에 붙은 다른 CreMore 프로세스 수(관리 명령 자신은 뺀다)
OTHER_PROCESSES_QUERY = text("SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() "
                             "AND application_name LIKE 'cremore-%' AND pid <> pg_backend_pid() "
                             "AND application_name NOT LIKE 'cremore-%admin%'")


def _reseal_table(engine, table, walk) -> None:
    pk = list(table.primary_key.columns)
    columns = [c for c in table.c if not c.primary_key and c.computed is None and isinstance(c.type, String | JSON)]
    if not pk or not columns:
        return
    candidates = or_(*(cast(c, Text).like("%sealed:v%") for c in columns))
    query = select(*pk, *columns).where(candidates).order_by(*pk).limit(_RESEAL_BATCH_SIZE).with_for_update()
    last_pk = None
    while True:
        with engine.begin() as conn:
            page = query if last_pk is None else query.where(tuple_(*pk) > tuple_(*last_pk))
            rows = conn.execute(page).mappings().all()
            for row in rows:
                changes = {}
                for column in columns:
                    fresh = walk(row[column])
                    if fresh != row[column]:
                        changes[column.name] = fresh
                if changes:
                    conn.execute(update(table).where(*(c == row[c] for c in pk)).values(changes))
        if len(rows) < _RESEAL_BATCH_SIZE:
            return
        last_pk = tuple(rows[-1][c] for c in pk)


def reseal(svc, actor: str) -> dict:
    """
    DB의 모든 봉인 값(v1·v2)을 지금 봉인 키로 다시 봉인한다. 문자열·JSON 열을 모두 훑는다(v3 수신자 봉인은 keys-provision)

    Returns:
        dict: {"resealed", "unopenable", "legacy_only_left", "passphrase_salt"?}
    """
    from cremore.engine.secretstore.sealed_secret_error import SealedSecretError
    from cremore.engine.secretstore.sealing_engine import V2_PREFIX, seal_fields, unseal
    from cremore.engine.secretstore.sealing_key_engine import sealing_keys
    from cremore.engine.store.control_schema import metadata

    keys, settings = sealing_keys(svc.settings), svc.settings
    if not settings.isolated_deployment and keys.current == keys.legacy:
        raise ControlPlaneError("STAGE_GUARD_FAILED", "set SEALING_KEY (or KMS/passphrase) first; the fingerprint key "
                                                   "is the current sealing key")
    counts = {"resealed": 0, "unopenable": 0}
    current = V2_PREFIX + keys.current_id + ":"

    def walk(value):
        if isinstance(value, str):
            if _SEALED.fullmatch(value) and not value.startswith(current):
                try:
                    fresh = seal_fields(keys, unseal(keys, value))
                except SealedSecretError:
                    counts["unopenable"] += 1
                    return value
                counts["resealed"] += 1
                return fresh
            return value
        if isinstance(value, dict):
            return {k: walk(v) for k, v in value.items()}
        if isinstance(value, list):
            return [walk(v) for v in value]
        return value

    # 일부 묶음만 커밋한 채 중단되면 이전 성공 기록으로 지문 키를 교체할 수 없어야 한다.
    with svc.store.tx() as conn:
        run = svc.store.insert(conn, "key_rotations", key="sealing", to_version=keys.current_id,
                               mode="routine", state="RUNNING", started_at=svc.now())
    for table in metadata.sorted_tables:
        _reseal_table(svc.store.engine, table, walk)
    out = {**counts, "legacy_only_left": counts["unopenable"]}
    if settings.sealing_passphrase and not settings.sealing_passphrase_salt:
        from cremore.engine.secretstore.passphrase_engine import salt_hex

        out["passphrase_salt"] = salt_hex(settings.fingerprint_key_bytes)  # secrets/SEALING_PASSPHRASE_SALT에 적는다
    with svc.store.tx() as conn:
        svc.store.update(conn, "key_rotations", run["id"], state="DONE",
                         prechecks={"legacy_rows": counts["unopenable"], "resealed": counts["resealed"]})
        svc.audit(conn, "key_rotation", run["id"], actor, "keys.sealing.done")
    return out


# 감사 체인 키 나누기(keys split-audit) ----------------------------------------------------------
def split_audit(svc, actor: str, out_dir: Path) -> dict:
    """
    다른 프로세스를 멈춘 뒤 새 감사 키와 이전 루트들을 out_dir에 저장하고 DB에 전환 기준 행을 봉인한다.
    완료 후 두 파일을 secrets/에 설치하고 모든 프로세스를 다시 시작한다. 중단되면 같은 out_dir로 재개한다.

    Returns:
        dict: {"sealed", "baseline", "new_key_id", "files"}
    """
    from cremore.engine.store.settings_store import session_record_lock

    with session_record_lock(svc.repo, "keys:split-audit"):
        return _split_audit_locked(svc, actor, out_dir)


def _split_audit_locked(svc, actor: str, out_dir: Path) -> dict:
    from cremore.engine.store import audit_chain_engine as chain
    from cremore.utils.private_file import write_atomic

    settings, repo = svc.settings, svc.repo
    with svc.store.engine.connect() as conn:
        others = conn.execute(OTHER_PROCESSES_QUERY).scalar_one()
    if others:
        raise ControlPlaneError("STAGE_GUARD_FAILED", f"stop the other CreMore processes first ({others} connected)")
    old_root = settings.audit_chain_key_bytes or settings.fingerprint_key_bytes
    old = chain.key(None, old_root)
    new_file = out_dir / "AUDIT_CHAIN_KEY"
    new_root = key_bytes(new_file.read_text(), "AUDIT_CHAIN_KEY") if new_file.is_file() else secrets.token_bytes(32)
    if not new_root:
        raise ControlPlaneError("VALIDATION_FAILED", "the audit chain key file is empty")
    new = chain.key(None, new_root)
    if new == old:
        raise ControlPlaneError("VALIDATION_FAILED", "the new audit chain key equals the current one")

    target = f"to:{chain.key_id(new)}"
    marker = None
    with svc.store.tx() as conn:
        transitions = svc.store.find(conn, "finding_events", where={"actor": chain.CHAIN_ACTOR,
                                                                     "event_type": chain.KEY_CHANGED_EVENT})
    for row in transitions:
        if chain.authentic(old, row):
            if row["note"] != target:
                raise ControlPlaneError("STAGE_GUARD_FAILED", "a different audit key transition already exists")
            marker = row

    previous = out_dir / "AUDIT_CHAIN_KEY_PREVIOUS"
    configured = getattr(settings, "audit_chain_key_previous", "") or ""
    saved = previous.read_text() if previous.is_file() else ""
    roots = dict.fromkeys((configured + " " + saved + " " + old_root.hex()).replace(",", " ").split())
    for root in roots:
        key_bytes(root, "AUDIT_CHAIN_KEY_PREVIOUS")
    write_atomic(new_file, new_root.hex() + "\n")
    write_atomic(previous, "\n".join(roots) + "\n")
    _sync_directory(out_dir)

    def seal_all() -> int:
        total = 0
        while True:
            done = repo.seal_audit(old, 1000, None)
            if not done["head"]:
                raise ControlPlaneError("STAGE_GUARD_FAILED", "audit chain could not be sealed")
            total += done["sealed"]
            if not done["sealed"]:
                return total

    sealed = 0
    if marker is None:
        sealed = seal_all()
        with svc.store.tx() as conn:
            _rotation(svc, conn, "audit_chain", actor, from_version=chain.key_id(old), to_version=chain.key_id(new),
                      mode="routine", state="DONE")
            repo.audit_store().append(conn, chain.chain_event(chain.KEY_CHANGED_EVENT, target), old)
    if marker is None or marker["chain_seq"] is None:
        sealed += seal_all()
    return {"sealed": sealed, "baseline": marker is None, "new_key_id": chain.key_id(new),
            "files": [new_file.name, previous.name]}
