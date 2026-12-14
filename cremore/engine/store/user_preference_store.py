"""
콘솔 화면 설정 저장(user_preferences): 수행자마다 한 행을 읽고 통째로 바꾼다
"""

from __future__ import annotations

from sqlalchemy import bindparam, func, select
from sqlalchemy.dialects.postgresql import insert

from cremore.engine.store.schema import user_preferences
from cremore.utils.database import Database

READ_QUERY = select(user_preferences.c.value).where(user_preferences.c.subject == bindparam("subject"))
_UPSERT = insert(user_preferences).values(subject=bindparam("subject"), value=bindparam("value"), updated_at=func.now())
WRITE_QUERY = _UPSERT.on_conflict_do_update(index_elements=[user_preferences.c.subject],
                                            set_={"value": _UPSERT.excluded.value, "updated_at": func.now()})


def read(repo, subject: str) -> dict | None:
    """
    한 사람의 화면 설정

    Args:
        repo: 저장소
        subject: 수행자 ID

    Returns:
        dict | None: 저장한 값, 아직 없으면 None
    """
    with repo.engine.begin() as conn:
        return Database.scalar(conn, READ_QUERY, {"subject": subject})


def write(repo, subject: str, value: dict) -> None:
    """
    한 사람의 화면 설정을 통째로 저장(없으면 만든다)

    Args:
        repo: 저장소
        subject: 수행자 ID
        value: 검사를 마친 값
    """
    with repo.engine.begin() as conn:
        Database.execute(conn, WRITE_QUERY, {"subject": subject, "value": value})
