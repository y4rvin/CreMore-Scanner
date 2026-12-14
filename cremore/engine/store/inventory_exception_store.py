"""
발급 목록 자격증명의 예외 처리 저장소

노출이 없는 발급 목록 행(발견이 없어 finding의 처리 상태를 쓸 수 없다)을 운영자가 일부러 둔다고 정한 기록이다.
자격증명 목록의 행 ID 하나에 한 행이며, 정하면 덮어쓰고 풀면 지운다. 누가·언제·왜 정하고 풀었는지는
inventory_exception_service가 감사 기록에 남긴다. 여기에는 비밀을 저장하지 않는다.
"""

from __future__ import annotations

from sqlalchemy import bindparam, delete, select
from sqlalchemy.dialects.postgresql import insert as pg_insert

from cremore.engine.store.schema import inventory_exceptions
from cremore.utils.database import Database

SELECT_ALL_QUERY = select(inventory_exceptions)
DELETE_QUERY = (delete(inventory_exceptions).where(inventory_exceptions.c.record_id == bindparam("record_id"))
                .returning(inventory_exceptions.c.label))


def _upsert(row: dict):
    """같은 행이면 새 사유·사람·시각으로 덮어쓰는 INSERT"""
    statement = pg_insert(inventory_exceptions).values(**row)
    return statement.on_conflict_do_update(index_elements=["record_id"], set_={
        name: statement.excluded[name] for name in ("label", "reason", "created_by", "created_at")})


class InventoryExceptionStore:
    """발급 목록 예외 처리 행 읽기·쓰기 (쓰기는 부른 쪽 트랜잭션 안에서)"""

    def __init__(self, repo):
        self.repo, self.engine = repo, repo.engine

    def all(self) -> dict:
        """
        예외로 정한 발급 목록 행 전부

        Returns:
            dict: 행 ID -> 행(dict)
        """
        with self.engine.connect() as conn:
            return {row["record_id"]: row for row in Database.rows(conn, SELECT_ALL_QUERY)}

    def put(self, conn, row: dict) -> None:
        """
        예외로 정함(이미 있으면 덮어씀)

        Args:
            conn: 부른 쪽 트랜잭션 연결
            row: record_id·label·reason·created_by·created_at
        """
        Database.execute(conn, _upsert(row))

    def remove(self, conn, record_id: str) -> str | None:
        """
        예외를 풂

        Args:
            conn: 부른 쪽 트랜잭션 연결
            record_id: 자격증명 목록의 행 ID

        Returns:
            str | None: 지운 행의 이름(정할 때 남긴 label), 예외가 아니었으면 None
        """
        row = Database.first(conn, DELETE_QUERY, {"record_id": record_id})
        return row["label"] if row else None
