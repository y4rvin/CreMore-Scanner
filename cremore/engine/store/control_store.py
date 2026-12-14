"""
제어면 저장소

1. 공통 읽기·쓰기(insert·get·find·update): 표마다 함수를 만들지 않는다
2. version 비교 갱신(VersionConflict)과 UUIDv7
"""

from __future__ import annotations

import secrets
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import and_, delete, insert, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert

from cremore.engine.store.schema import _now, metadata
from cremore.engine.store.settings_store import LOCK_RECORD_QUERY


class VersionConflict(Exception):
    """expected_version이 지금 version과 다름(409 VERSION_CONFLICT)"""


def uuid7() -> uuid.UUID:
    """시간순 UUIDv7"""
    ms = int(time.time() * 1000)
    rand = int.from_bytes(secrets.token_bytes(10), "big")
    value = (ms & ((1 << 48) - 1)) << 80 | 0x7 << 76 | (rand >> 68 & 0xFFF) << 64 | 0b10 << 62
    return uuid.UUID(int=value | rand & ((1 << 62) - 1))


class ControlStore:
    """
    제어면 table 공통 접근. 트랜잭션은 tx()로 열고 conn을 넘긴다

    Args:
        engine: DB 엔진
    """

    def __init__(self, engine) -> None:
        self.engine = engine

    @contextmanager
    def tx(self) -> Iterator:
        """한 트랜잭션(블록이 끝나면 커밋, 예외면 롤백)"""
        with self.engine.begin() as conn:
            yield conn

    @staticmethod
    def table(name: str):
        """이름으로 table"""
        return metadata.tables[name]

    @staticmethod
    def _out(row) -> dict | None:
        return None if row is None else dict(row._mapping)

    def _where(self, name: str, where: dict | None):
        t = self.table(name)
        clauses = []
        for k, v in (where or {}).items():
            col = t.c[k]
            clauses.append(col.in_(v) if isinstance(v, (list, tuple, set, frozenset)) else
                           col.is_(None) if v is None else col == v)
        return and_(*clauses) if clauses else None

    @staticmethod
    def lock_record(conn, key: str) -> None:
        """트랜잭션 advisory 잠금(커밋·롤백 때 풀린다). 같은 key를 잠근 다른 트랜잭션이 끝날 때까지 기다린다"""
        conn.execute(LOCK_RECORD_QUERY, {"record_key": key})

    def insert(self, conn, name: str, /, **values) -> dict:
        """
        행 하나 넣기(id가 있는 table은 UUIDv7을 채운다)

        Returns:
            dict: 넣은 행
        """
        t = self.table(name)
        if "id" in t.c and "id" not in values:
            values["id"] = uuid7()
        row = conn.execute(insert(t).values(**values).returning(*t.c)).one()
        return self._out(row)

    def find(self, conn, name: str, *, where: dict | None = None, order_by=None, limit: int | None = None,
             lock: bool = False, skip_locked: bool = False) -> list[dict]:
        """
        조건에 맞는 행 목록(목록 값은 IN, None은 IS NULL)

        Returns:
            list[dict]: 행
        """
        t = self.table(name)
        query = select(t)
        clause = self._where(name, where)
        if clause is not None:
            query = query.where(clause)
        if order_by is not None:
            query = query.order_by(*(order_by if isinstance(order_by, (list, tuple)) else [order_by]))
        if limit:
            query = query.limit(limit)
        if lock:
            query = query.with_for_update(skip_locked=skip_locked)
        return [self._out(r) for r in conn.execute(query)]

    def get(self, conn, name: str, ident=None, /, *, lock: bool = False, **where) -> dict | None:
        """
        행 하나(id 또는 조건)

        Returns:
            dict | None: 행
        """
        rows = self.find(conn, name, where={"id": ident} if ident is not None else where, limit=1, lock=lock)
        return rows[0] if rows else None

    def update(self, conn, name: str, ident, /, *, expected_version: int | None = None, **values) -> dict:
        """
        id로 행 하나 바꾸기. version 열이 있으면 올리고, expected_version이 다르면 VersionConflict

        Returns:
            dict: 바꾼 행
        """
        t = self.table(name)
        query = update(t).where(t.c.id == ident)
        if "version" in t.c:
            values["version"] = t.c.version + 1
            if expected_version is not None:
                query = query.where(t.c.version == expected_version)
        if "updated_at" in t.c:
            values.setdefault("updated_at", _now())
        row = conn.execute(query.values(**values).returning(*t.c)).one_or_none()
        if row is None:
            raise VersionConflict(f"{name} {ident}")
        return self._out(row)

    def update_where(self, conn, name: str, where: dict, /, **values) -> int:
        """
        조건에 맞는 행을 모두 바꾸기

        Returns:
            int: 바꾼 행 수
        """
        t = self.table(name)
        return conn.execute(update(t).where(self._where(name, where)).values(**values)).rowcount

    def delete_where(self, conn, name: str, where: dict) -> int:
        """
        조건에 맞는 행 지우기

        Returns:
            int: 지운 행 수
        """
        t = self.table(name)
        return conn.execute(delete(t).where(self._where(name, where))).rowcount

    def upsert(self, conn, name: str, keys: tuple[str, ...], /, **values) -> dict:
        """
        유니크 키로 넣거나 바꾸기(키 열은 values에 있어야 한다)

        Returns:
            dict: 행
        """
        t = self.table(name)
        if "id" in t.c and "id" not in values:
            values["id"] = uuid7()
        data = values
        changes = {k: v for k, v in data.items() if k not in keys and k != "id"}
        query = pg_insert(t).values(**data)
        query = (query.on_conflict_do_update(index_elements=list(keys), set_=changes) if changes
                 else query.on_conflict_do_nothing(index_elements=list(keys)))
        conn.execute(query)
        return self.find(conn, name, where={k: values[k] for k in keys}, limit=1)[0]
