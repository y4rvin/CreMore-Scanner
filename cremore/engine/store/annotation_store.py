"""
분석가가 finding의 처리 상태 옆에 덧붙이는 주석: 태그, 검토 단계, 조치 단계별 상태, 마지막 소유자 연락

처리 상태(open·acknowledged·resolved·false positive·ignored)는 finding과 그 자체 전이에 남는다. acknowledged인
finding은 아직 검토 중이거나 이미 조치 중(stage)이며, 상태가 바뀌면 stage는 지워진다. 권장 조치 단계(폐기, 정리,
금고로 옮기기, 접근 축소)는 각자 상태와 메모를 가진다. 연락은 소유자에게 어떻게·언제까지 요청했는지만 남기고
메시지 자체는 저장하지 않는다. 모든 변경은 revision으로 보호하고, finding_annotation_service가 finding 이력에
남긴다. 여기에는 비밀을 저장하지 않는다.
"""

from __future__ import annotations

import datetime as _dt
import logging
import uuid

from sqlalchemy import DateTime, Text, bindparam, insert, select, update
from sqlalchemy.exc import IntegrityError

from cremore.engine.store.schema import finding_annotations
from cremore.utils.database import Database
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

STAGES = ("review", "action")
# rotate(만료 전 교체)·unused(미사용 키 조치): 조치 대상의 만료 임박·휴면 사유와 짝
STEP_IDS = ("revoke", "cleanup", "vault", "scope", "rotate", "unused")
STEP_STATES = ("open", "progress", "done", "na")

SELECT_ANNOTATIONS_QUERY = select(finding_annotations).where(finding_annotations.c.finding_id == bindparam("finding_id"))
SELECT_MANY_ANNOTATIONS_QUERY = select(finding_annotations).where(
    finding_annotations.c.finding_id.in_(bindparam("finding_ids", expanding=True)))
# UPDATE는 SET 값에 열 이름을 쓰므로 거르는 bind 이름은 따로 둔다.
CLEAR_STAGE_QUERY = update(finding_annotations).where(
    finding_annotations.c.finding_id == bindparam("annotated_finding_id"),
    finding_annotations.c.stage.is_not(None)).values(
    stage=None, revision=finding_annotations.c.revision + 1, updated_by=bindparam("updated_by", type_=Text),
    updated_at=bindparam("updated_at", type_=DateTime(timezone=True)))


def _insert_annotations_query(row):
    """row에 호출자의 변경이 들어 있으므로 열 목록은 그것을 따른다."""
    return insert(finding_annotations).values(**row)


def _update_annotations_query(finding_id, revision, actor, now, changes):
    """호출자의 changes가 SET 목록을 정하고, revision 조건이 오래된 쓰기를 거절한다."""
    return (update(finding_annotations).where(finding_annotations.c.finding_id == finding_id,
                                             finding_annotations.c.revision == revision)
            .values(**changes, revision=revision + 1, updated_by=actor, updated_at=now))


class AnnotationConflictError(ValueError):
    """읽은 뒤 주석이 바뀌었다(ANNOTATIONS_CHANGED)."""


def _now():
    return _dt.datetime.now(_dt.UTC)


def empty(finding_id) -> dict:
    """
    아직 주석이 없는 finding의 빈 주석

    Args:
        finding_id: finding ID

    Returns:
        dict: 빈 태그·단계·연락, revision 0
    """
    return {"finding_id": uuid.UUID(str(finding_id)), "tags": [], "stage": None, "steps": {}, "contact": None,
            "revision": 0, "updated_by": None, "updated_at": None}


class AnnotationStore:
    """finding 주석 저장소(revision으로 동시 변경을 막는다)"""

    def __init__(self, repo):
        self.repo, self.engine = repo, repo.engine

        self.table = finding_annotations

    def get(self, finding_id) -> dict:
        """
        finding 하나의 주석

        Args:
            finding_id: finding ID

        Returns:
            dict: 주석 행, 없으면 empty() 모양
        """
        finding_id = uuid.UUID(str(finding_id))
        with self.engine.connect() as conn:
            row = Database.first(conn, SELECT_ANNOTATIONS_QUERY, {"finding_id": finding_id})
        return dict(row) if row else empty(finding_id)

    def many(self, finding_ids) -> dict:
        """
        여러 finding의 주석(500개씩 나눠 읽음)

        Args:
            finding_ids: finding ID 목록

        Returns:
            dict: {finding ID: 주석}, 주석이 있는 finding만
        """
        ids = [uuid.UUID(str(i)) for i in finding_ids]
        if not ids:
            return {}
        out = {}
        with self.engine.connect() as conn:
            for start in range(0, len(ids), 500):
                chunk = ids[start:start + 500]
                for row in Database.execute(conn, SELECT_MANY_ANNOTATIONS_QUERY, {"finding_ids": chunk}).mappings():
                    out[row["finding_id"]] = dict(row)
        return out

    def change(self, finding_id, revision: int, actor: str, **changes) -> dict:
        """
        주석이 아직 revision일 때만 changes를 적용

        revision 0은 첫 쓰기다. 다른 쓰기가 먼저 바꿨거나 동시에 처음 만들었으면 AnnotationConflict를 던진다.

        Args:
            finding_id: finding ID
            revision: 호출자가 읽은 revision (첫 쓰기면 0)
            actor: 바꾼 사람
            **changes: 바꿀 칸 (tags·stage·steps·contact)

        Returns:
            dict: 바뀐 주석 행
        """
        finding_id = uuid.UUID(str(finding_id))
        now = _now()
        with self.engine.begin() as conn:
            if revision == 0:
                row = {**empty(finding_id), **changes, "revision": 1, "updated_by": actor, "updated_at": now}
                try:
                    with conn.begin_nested():
                        Database.execute(conn, _insert_annotations_query(row))
                except IntegrityError:  # 동시에 들어온 첫 쓰기가 먼저 만들었다
                    logger.debug("change: handled exception", exc_info=True, extra=STACK_ONLY)
                    raise AnnotationConflictError("ANNOTATIONS_CHANGED") from None
                return row
            done = Database.execute(conn, _update_annotations_query(finding_id, revision, actor, now, changes))
            if done.rowcount != 1:
                raise AnnotationConflictError("ANNOTATIONS_CHANGED")
            return dict(Database.execute(conn, SELECT_ANNOTATIONS_QUERY, {"finding_id": finding_id}).mappings().one())

    def clear_stage(self, finding_id, actor: str) -> None:
        """
        상태가 바뀌면 finding의 검토 단계(stage)를 지움(revision을 올린다)

        Args:
            finding_id: finding ID
            actor: 상태를 바꾼 사람
        """
        finding_id = uuid.UUID(str(finding_id))
        with self.engine.begin() as conn:
            Database.execute(conn, CLEAR_STAGE_QUERY,
                             {"annotated_finding_id": finding_id, "updated_by": actor, "updated_at": _now()})
