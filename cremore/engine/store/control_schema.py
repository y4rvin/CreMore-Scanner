"""
제어면 table: 키 회전, 지문 별칭, 멱등 키

schema.py의 같은 metadata에 정의하므로 create_all이 함께 만든다. 목록 열은 JSON으로 둔다.
"""

from __future__ import annotations

from sqlalchemy import (
    JSON,
    Column,
    DateTime,
    Integer,
    String,
    Table,
    Text,
    Uuid,
)

from cremore.engine.store.schema import _now, metadata


def _ts(name, **kw):
    return Column(name, DateTime(timezone=True), **kw)


def _created():
    return _ts("created_at", nullable=False, default=_now)


key_rotations = Table(
    "key_rotations", metadata,
    Column("id", Uuid, primary_key=True),
    Column("key", String(16), nullable=False),
    Column("from_version", Text),
    Column("to_version", Text),
    Column("mode", String(16), nullable=False),
    Column("state", String(24), nullable=False),
    Column("prechecks", JSON),
    _ts("started_at", nullable=False, default=_now),
    _ts("reingest_finished_at"),
    _ts("backup_confirmed_at"),
    _ts("previous_deleted_at"),
)

credential_fingerprint_aliases = Table(
    "credential_fingerprint_aliases", metadata,
    Column("fingerprint", Text, primary_key=True),
    Column("credential_type", String(64), primary_key=True),
    Column("credential_id", Uuid, nullable=False),
    Column("key_version", Text, nullable=False),
    _created(),
)

idempotency_keys = Table(
    "idempotency_keys", metadata,
    Column("key", Text, primary_key=True),
    Column("actor", Text, primary_key=True),
    Column("request_hash", Text, nullable=False),
    Column("response", JSON),
    Column("status_code", Integer),
    _created(),
)

# 격리 설치 DB 권한: 이 table들은 api가 쓰고, 지문 별칭은 collector 역할도 쓴다
CONTROL_TABLE_ACCESS = {
    name: ("SIUD", "", "", "") for name in (
        "idempotency_keys", "key_rotations")
}
CONTROL_TABLE_ACCESS["credential_fingerprint_aliases"] = ("SIU", "SIU", "", "")
