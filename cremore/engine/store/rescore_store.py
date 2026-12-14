"""
설치 하나의 재평가 checkpoint(scan_rescore_state의 행 하나)

짧은 트랜잭션마다 기존 저장소 잠금(자격증명 잠금)을 다시 쓴다. 평가 digest가 바뀌면 checkpoint를 처음부터 다시 시작한다.
"""

from __future__ import annotations

import uuid
from contextlib import contextmanager
from copy import deepcopy

from sqlalchemy import JSON, DateTime, String, bindparam, select, text, update
from sqlalchemy.dialects.postgresql import insert as pg_insert

from cremore.engine.model.domain_model import Exposure, Finding
from cremore.engine.store.schema import exposures, findings, scan_rescore_state
from cremore.engine.store.transaction import bind_repository
from cremore.utils.database import Database

# 다시 평가는 설치(스키마)마다 하나씩 돈다: 못 잡으면 다른 작업자가 도는 중이다. 행을 처음 만드는 INSERT보다 먼저 잡아, 처음
# 도는 작업자 둘이 같은 행 INSERT 앞에서 기다리지 않는다
TRY_RESCORE_LOCK_QUERY = text("SELECT pg_try_advisory_xact_lock(hashtext(current_schema()), hashtext('scan_rescore_state'))")
# 행의 열 이름을 그대로 매개변수 이름으로 받는다.
INSERT_RESCORE_STATE_QUERY = pg_insert(scan_rescore_state).on_conflict_do_nothing()
# 다른 작업자가 잡고 있으면 기다리지 않고 건너뛴다(행이 안 나온다)
SELECT_RESCORE_STATE_FOR_UPDATE_QUERY = select(scan_rescore_state).where(scan_rescore_state.c.id == 1).with_for_update(
    skip_locked=True)
UPDATE_RESCORE_STATE_QUERY = update(scan_rescore_state).where(scan_rescore_state.c.id == 1).values(
    digest=bindparam("digest", type_=String(64)), checkpoint=bindparam("checkpoint", type_=JSON),
    updated_at=bindparam("updated_at", type_=DateTime(timezone=True)))
SELECT_FINDING_FOR_UPDATE_QUERY = select(findings).where(findings.c.id == bindparam("finding_id")).with_for_update()


def _next_finding_query(current, after):
    """진행 중인 finding(current), 없으면 cursor(after) 다음 finding 하나의 조회문"""
    query = select(findings)
    if current:
        query = query.where(findings.c.id == uuid.UUID(current))
    elif after:
        query = query.where(findings.c.id > uuid.UUID(after))
    return query.order_by(findings.c.id).limit(1)


def _exposure_page_query(credential_id, after, limit):
    """자격증명의 제거되지 않은 노출을 cursor(after) 다음부터 limit개 읽는 조회문"""
    query = select(exposures).where(exposures.c.credential_id == credential_id, exposures.c.status != "REMOVED")
    if after:
        query = query.where(exposures.c.id > uuid.UUID(after))
    return query.order_by(exposures.c.id).limit(limit)


class RescoreStore:
    """재평가(RescoreService)의 checkpoint·finding·노출 읽기"""

    def __init__(self, repo):
        self.repo = repo
        self.engine = repo.engine
        self.table = scan_rescore_state

    @contextmanager
    def transaction(self, digest):
        """
        checkpoint 행을 잠그고 블록 동안 쓸 checkpoint를 줌(블록이 끝나면 같은 트랜잭션에 저장)

        저장된 digest가 지금 평가 digest와 다르면 빈 checkpoint로 다시 시작한다. 다른 작업자가 돌고 있으면(트랜잭션
        advisory 잠금을 못 잡거나 행이 잠겨 있으면) 기다리지 않고 None을 준다 — 작업자 여럿이 한 행 앞에, 처음 도는 때는 행을
        만드는 INSERT 앞에 줄 서며 주기를 쓰지 않게.

        Args:
            digest: 지금 평가 digest (규칙·정책·오탐 학습 설정)

        Returns:
            Iterator[tuple | None]: (트랜잭션에 묶인 저장소, checkpoint dict, 연결), 다른 작업자가 잡고 있으면 None
        """
        with self.engine.begin() as conn:
            if not Database.execute(conn, TRY_RESCORE_LOCK_QUERY).scalar_one():
                yield None
                return
            Database.execute(conn, INSERT_RESCORE_STATE_QUERY, {
                "id": 1, "digest": digest, "checkpoint": {}, "updated_at": Database.now(conn)})
            state = Database.execute(conn, SELECT_RESCORE_STATE_FOR_UPDATE_QUERY).mappings().one_or_none()
            if state is None:
                yield None
                return
            state = dict(state)
            if state["digest"] != digest:
                state = {"digest": digest, "checkpoint": {}}
            state["checkpoint"] = deepcopy(state["checkpoint"])
            yield bind_repository(self.repo, conn), state["checkpoint"], conn
            Database.execute(conn, UPDATE_RESCORE_STATE_QUERY, {
                "digest": digest, "checkpoint": state["checkpoint"], "updated_at": Database.now(conn)})

    def finding(self, conn, checkpoint):
        """
        다음에 재평가할 finding을 자격증명 잠금 → finding 잠금 순서로 읽음

        Args:
            conn: 트랜잭션 연결
            checkpoint: finding_id(진행 중) 또는 after_finding(cursor)을 담은 checkpoint

        Returns:
            Finding | None: 다음 finding, 끝났으면 None
        """
        current = checkpoint.get("finding_id")
        after = checkpoint.get("after_finding")
        row = Database.first(conn, _next_finding_query(current, after))
        if row is None:
            return None
        self.repo._lock_credential(conn, row["credential_id"])
        row = Database.first(conn, SELECT_FINDING_FOR_UPDATE_QUERY, {"finding_id": row["id"]})
        return Finding.model_validate(row) if row else None

    def page(self, conn, credential_id, after, limit):
        """
        자격증명의 제거되지 않은 노출 한 페이지(ID 순)

        Args:
            conn: 트랜잭션 연결
            credential_id: 자격증명 ID
            after: 이 노출 ID 다음부터 (없으면 처음부터)
            limit: 최대 노출 수

        Returns:
            list[Exposure]: 노출 목록
        """
        from cremore.engine.store.record_store import to_model
        return [to_model(Exposure, r) for r in
                Database.execute(conn, _exposure_page_query(credential_id, after, limit)).mappings()]
