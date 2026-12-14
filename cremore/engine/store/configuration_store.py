"""
설치 설정(installation_settings) 저장소

키별 설정 행, 복제본 사이에서 한 호출자만 이기는 단조 증가 칸(slot), revision을 올리는 저장, 이 설치의 임의 ID
(SIEM 이벤트에 찍는다)를 다룬다.
"""

from __future__ import annotations

import datetime as _dt
import uuid

from sqlalchemy import (
    bindparam,
    cast,
    delete,
    select,
    update,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import insert as pg_insert

from cremore.engine.store.record_store import RecordStore, utc_now
from cremore.engine.store.schema import (
    installation_settings,
)
from cremore.utils.database import Database

INSTALLATION_KEY = "siem.installation"

SELECT_SETTING_VALUE_QUERY = select(installation_settings.c.value).where(
    installation_settings.c.key == bindparam("key")
)

INSERT_SETTING_IF_ABSENT_QUERY = (
    pg_insert(installation_settings)
    .values(
        key=bindparam("key"),
        value=bindparam("value"),
        updated_by=bindparam("updated_by"),
        updated_at=bindparam("updated_at"),
    )
    .on_conflict_do_nothing(index_elements=[installation_settings.c.key])
)

SELECT_SETTING_QUERY = select(installation_settings).where(
    installation_settings.c.key == bindparam("key")
)

SELECT_SETTINGS_QUERY = select(installation_settings).where(
    installation_settings.c.key.in_(bindparam("ids", expanding=True))
)

LOCK_SETTING_VALUE_QUERY = SELECT_SETTING_VALUE_QUERY.with_for_update()

UPDATE_SETTING_VALUE_QUERY = (
    update(installation_settings)
    .where(installation_settings.c.key == bindparam("setting_key"))
    .values(
        value=bindparam("value"),
        updated_by=bindparam("updated_by"),
        updated_at=bindparam("updated_at"),
    )
)

_UPSERT_SETTING = pg_insert(installation_settings)

UPSERT_SETTING_QUERY = _UPSERT_SETTING.on_conflict_do_update(
    index_elements=[installation_settings.c.key],
    set_={name: _UPSERT_SETTING.excluded[name] for name in ("value", "updated_by", "updated_at")},
)

UPDATE_REVISIONED_SETTING_QUERY = (
    update(installation_settings)
    .where(installation_settings.c.key == bindparam("setting_key"))
    .values(
        key=bindparam("key"),
        value=bindparam("value"),
        updated_by=bindparam("updated_by"),
        updated_at=bindparam("updated_at"),
    )
)


def _settings_with_prefix_query(prefix):
    """키가 prefix로 시작하는 설정 조회문(키 순)"""
    return (
        select(installation_settings)
        .where(installation_settings.c.key.startswith(prefix, autoescape=True))
        .order_by(installation_settings.c.key)
    )


def _delete_settings_before_query(prefix, cutoff):
    """키가 prefix로 시작하고 cutoff 전에 갱신된 설정을 지우고 키를 돌려주는 조회문"""
    return (
        delete(installation_settings)
        .where(
            installation_settings.c.key.startswith(prefix, autoescape=True),
            installation_settings.c.updated_at < cutoff,
        )
        .returning(installation_settings.c.key)
    )


class ConfigurationStore:
    """설치 설정·단조 증가 칸·revision·설치 ID를 소유하는 저장소"""

    def __init__(self, engine):
        self.engine = engine
        self.records = RecordStore(engine)

    def get_setting(self, key: str) -> dict | None:
        """
        설정 행 하나

        Args:
            key: 설정 키

        Returns:
            dict | None: {key, value, updated_by, updated_at}, 없으면 None
        """
        with self.engine.connect() as conn:
            row = Database.first(conn, SELECT_SETTING_QUERY, {"key": key})
        if not row:
            return None
        return dict(row)

    def get_settings(self, keys) -> dict[str, dict]:
        """
        요청한 설정만 읽음

        Args:
            keys: 설정 키 목록 (중복은 한 번만 읽는다)

        Returns:
            dict[str, dict]: {키: 설정 행}, 저장된 적 없는 키는 빠진다
        """
        return {
            row["key"]: dict(row) for row in self.records.read_many(SELECT_SETTINGS_QUERY, keys)
        }

    def list_settings(self, prefix: str) -> list[dict]:
        """
        키가 prefix로 시작하는 설정 행(키 순)

        Args:
            prefix: 키 접두사 (예: 'github-export:')

        Returns:
            list[dict]: 설정 행
        """
        with self.engine.connect() as conn:
            rows = Database.rows(conn, _settings_with_prefix_query(prefix))
        return [dict(row) for row in rows]

    def delete_settings_before(self, prefix: str, cutoff: _dt.datetime) -> int:
        """
        prefix 아래에서 cutoff 전에 마지막으로 쓴 설정 행을 지움

        Args:
            prefix: 키 접두사
            cutoff: 이 시각 전에 갱신된 행

        Returns:
            int: 지운 수
        """
        with self.engine.begin() as conn:
            deleted = Database.execute(conn, _delete_settings_before_query(prefix, cutoff)).all()
        return len(deleted)

    def delete_setting_if_unchanged(self, observed: dict) -> int:
        """읽었던 설정 한 행만 지운다. 그 뒤 같은 키에 쓴 새 요청은 남긴다.

        Args:
            observed: list_settings 또는 get_setting으로 읽었던 행.

        Returns:
            int: 키·갱신 시각·값이 모두 같아 지웠으면 1, 바뀌었거나 없으면 0.
        """
        query = delete(installation_settings).where(
            installation_settings.c.key == observed["key"],
            installation_settings.c.updated_at == observed["updated_at"],
            cast(installation_settings.c.value, JSONB) == observed["value"],
        )
        with self.engine.begin() as conn:
            return Database.execute(conn, query).rowcount

    def claim_slot(self, key: str, slot: int, updated_by: str) -> bool:
        """
        이름 붙은 칸을 slot으로 올림(복제본 전체에서 값마다 정확히 한 호출자만 이긴다)

        행이 없으면 먼저 만든다(잠금 부모 행 준비에도 쓴다).

        Args:
            key: 설정 키
            slot: 새 칸 번호 (저장된 값보다 커야 이김)
            updated_by: 쓴 쪽

        Returns:
            bool: 이 호출이 올렸으면 True
        """
        with self.engine.begin() as conn:
            Database.execute(
                conn,
                INSERT_SETTING_IF_ABSENT_QUERY,
                {"key": key, "value": {"slot": -1}, "updated_by": updated_by, "updated_at": utc_now()},
            )
            current = Database.execute(conn, LOCK_SETTING_VALUE_QUERY, {"key": key}).scalar_one()
            if int((current or {}).get("slot", -1)) >= slot:
                return False
            Database.execute(
                conn,
                UPDATE_SETTING_VALUE_QUERY,
                {
                    "setting_key": key,
                    "value": {"slot": slot},
                    "updated_by": updated_by,
                    "updated_at": utc_now(),
                },
            )
        return True

    def put_setting(self, key: str, value: dict, updated_by: str) -> dict:
        """
        설정 하나 저장(upsert)

        Args:
            key: 설정 키
            value: 값 dict
            updated_by: 쓴 쪽

        Returns:
            dict: 저장한 행
        """
        return self.put_settings({key: value}, updated_by)[key]

    def put_settings(self, values: dict[str, dict], updated_by: str) -> dict[str, dict]:
        """
        설정 여러 개를 함께 커밋(동시에 처음 쓰는 경우는 기본 upsert로 처리, 키 순서로 씀)

        Args:
            values: {키: 값}
            updated_by: 쓴 쪽

        Returns:
            dict[str, dict]: {키: 저장한 행}
        """
        now = utc_now()
        records = {
            key: {"key": key, "value": dict(value), "updated_by": updated_by, "updated_at": now}
            for key, value in values.items()
        }
        with self.engine.begin() as conn:
            for key in sorted(records):
                Database.execute(conn, UPSERT_SETTING_QUERY, records[key])
        return records

    def put_revisioned_setting(self, key: str, value: dict, updated_by: str) -> dict:
        """
        revision을 하나 올려 설정을 저장(첫 쓰기도 잠그고, revision·값·쓴 쪽을 함께 커밋)

        Args:
            key: 설정 키
            value: 새 값 (revision은 여기서 정함)
            updated_by: 쓴 쪽

        Returns:
            dict: 저장한 행
        """
        value = dict(value)
        with self.engine.begin() as conn:
            # FOR UPDATE는 있는 행을 잠근다. 없는 행은 이 트랜잭션 안에서 만든다.
            Database.execute(
                conn,
                INSERT_SETTING_IF_ABSENT_QUERY,
                {
                    "key": key,
                    "value": {"revision": 0},
                    "updated_by": updated_by,
                    "updated_at": utc_now(),
                },
            )
            current = Database.execute(conn, LOCK_SETTING_VALUE_QUERY, {"key": key}).scalar_one()
            # revision이 없는 예전 승인은 이미 1로 친다.
            value["revision"] = int(current.get("revision", 1)) + 1
            record = {"key": key, "value": value, "updated_by": updated_by, "updated_at": utc_now()}
            Database.execute(conn, UPDATE_REVISIONED_SETTING_QUERY, {"setting_key": key, **record})
        return record

    def ensure_installation_id(self, conn) -> str:
        """
        이벤트를 내보내는 같은 트랜잭션 안에서 설치 ID를 읽음(없으면 만든다)

        새로 넣은 ID는 롤백될 수 있다. 저장소에 캐시해 두면 이후 트랜잭션이 커밋된 적 없는 ID를 내보낼 수 있다.

        Args:
            conn: 열려 있는 트랜잭션의 Connection

        Returns:
            str: 설치 ID (UUID 문자열)
        """
        value = Database.execute(
            conn, SELECT_SETTING_VALUE_QUERY, {"key": INSTALLATION_KEY}
        ).scalar_one_or_none()
        if not value:
            Database.execute(
                conn,
                INSERT_SETTING_IF_ABSENT_QUERY,
                {
                    "key": INSTALLATION_KEY,
                    "value": {"id": str(uuid.uuid4())},
                    "updated_by": "system",
                    "updated_at": utc_now(),
                },
            )
            value = Database.execute(
                conn, SELECT_SETTING_VALUE_QUERY, {"key": INSTALLATION_KEY}
            ).scalar_one()
        return value["id"]

    def installation_id(self) -> str:
        """
        이 설치의 임의 ID(SIEM 이벤트에 찍는다)

        Returns:
            str: UUID 문자열
        """
        with self.engine.begin() as conn:
            return self.ensure_installation_id(conn)
