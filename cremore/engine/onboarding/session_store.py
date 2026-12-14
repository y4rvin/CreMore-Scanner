"""
짧게 사는 인증 초안(온보딩 세션), 유효한 SaaS·클라우드 연결과 따로 둔다
"""

import copy
import uuid

from sqlalchemy import JSON, Integer, bindparam, insert, select, update
from sqlalchemy.exc import OperationalError

from cremore.config import (
    ONBOARDING_EXPIRED_SESSION_BATCH,
)
from cremore.engine.onboarding.connection_store import ProviderConnectionConflictError
from cremore.engine.store.schema import provider_onboarding_sessions
from cremore.utils.database import Database

# 세션 필드를 열 이름과 같은 이름의 매개변수로 받는다
INSERT_SESSION_QUERY = insert(provider_onboarding_sessions)
SELECT_SESSION_QUERY = select(provider_onboarding_sessions).where(provider_onboarding_sessions.c.id == bindparam("id"))
SELECT_SESSION_FOR_UPDATE_QUERY = SELECT_SESSION_QUERY.with_for_update()
# UPDATE는 열 이름을 SET 값에 쓰므로 필터의 바인드 이름은 따로 짓는다
SAVE_SESSION_QUERY = update(provider_onboarding_sessions).where(
    provider_onboarding_sessions.c.id == bindparam("session_id"),
    provider_onboarding_sessions.c.revision == bindparam("expected_revision")).values(
    data=bindparam("data", type_=JSON), revision=bindparam("revision", type_=Integer))
RENEW_SESSION_QUERY = update(provider_onboarding_sessions).where(
    provider_onboarding_sessions.c.id == bindparam("session_id"),
    provider_onboarding_sessions.c.revision == bindparam("expected_revision"),
    provider_onboarding_sessions.c.data["state"].as_string() == "WORKING",
    provider_onboarding_sessions.c.data["job_id"].as_string() == bindparam("job_id"),
    provider_onboarding_sessions.c.expires_at > bindparam("now")).values(expires_at=bindparam("renewed_until"))
SELECT_EXPIRED_SESSIONS_QUERY = select(provider_onboarding_sessions).where(
    provider_onboarding_sessions.c.expires_at <= bindparam("now"),
    provider_onboarding_sessions.c.data["state"].as_string().not_in(["EXPIRED", "CANCELLED", "COMPLETED"])).order_by(
    provider_onboarding_sessions.c.expires_at, provider_onboarding_sessions.c.id).limit(bindparam("limit", type_=Integer))
SELECT_CONNECTION_SESSIONS_FOR_UPDATE_QUERY = select(provider_onboarding_sessions.c.id).where(
    provider_onboarding_sessions.c.data["editing"].as_string() == bindparam("connection_id")).order_by(
    provider_onboarding_sessions.c.id).with_for_update(nowait=True)
CANCEL_CONNECTION_SESSIONS_QUERY = update(provider_onboarding_sessions).where(
    provider_onboarding_sessions.c.data["editing"].as_string() == bindparam("connection_id")).values(
    data={"state": "CANCELLED"}, revision=provider_onboarding_sessions.c.revision + 1)


class SessionStore:
    """온보딩 세션 저장소 (provider_onboarding_sessions)"""

    def __init__(self, repo):
        self.repo, self.engine = repo, repo.engine

        self.table = provider_onboarding_sessions

    def create(self, actor, binding_hash, data, expires_at):
        """
        새 온보딩 세션을 만듦

        Args:
            actor: 세션을 시작한 사람
            binding_hash: 세션을 시작한 브라우저 키의 SHA-256
            data: 세션 데이터 (깊은 복사해 저장한다)
            expires_at: 만료 시각

        Returns:
            dict: 저장한 행의 복사본
        """
        row = {"id": uuid.uuid4(), "actor": actor, "binding_hash": binding_hash,
               "revision": 1, "expires_at": expires_at, "data": copy.deepcopy(data)}
        with self.engine.begin() as conn:
            Database.execute(conn, INSERT_SESSION_QUERY, row)
        return copy.deepcopy(row)

    def get(self, sid, *, lock=False):
        """
        온보딩 세션 하나

        Args:
            sid: 세션 ID
            lock: True면 FOR UPDATE로 읽는다

        Returns:
            dict | None: 세션 행, 없으면 None
        """
        sid = uuid.UUID(str(sid))
        with self.engine.connect() as conn:
            row = Database.first(conn, SELECT_SESSION_FOR_UPDATE_QUERY if lock else SELECT_SESSION_QUERY, {"id": sid})
        return self._row(row)

    @staticmethod
    def _row(row):
        if row is None:
            return None
        return dict(row)

    def save(self, row, data):
        """
        세션 데이터를 저장하고 revision을 하나 올림 (읽은 뒤 바뀌지 않았을 때만)

        Args:
            row: 읽은 세션 행 (id·revision)
            data: 새 세션 데이터

        Returns:
            dict: 바뀐 행

        Raises:
            ProviderConnectionConflictError: ONBOARDING_SESSION_CHANGED
        """
        data = copy.deepcopy(data)
        with self.engine.begin() as conn:
            done = Database.execute(conn, SAVE_SESSION_QUERY, {"session_id": row["id"], "expected_revision": row["revision"],
                                                              "data": data, "revision": row["revision"] + 1})
            if done.rowcount != 1:
                raise ProviderConnectionConflictError("ONBOARDING_SESSION_CHANGED")
        return {**row, "data": data, "revision": row["revision"] + 1}

    def renew(self, row, job_id, ttl):
        """진행 중인 같은 확인의 수명만 늘린다. 판을 바꾸거나 만료된 초안을 되살리지 않는다.

        Args:
            row: 확인을 시작한 세션 행과 판 번호.
            job_id: 현재 세션이 참조해야 하는 확인 작업 ID.
            ttl: DB의 현재 시각부터 보장할 세션 수명.

        Returns:
            dict: 판과 데이터는 유지하고 만료 시각만 갱신한 행.

        Raises:
            ProviderConnectionConflictError: 만료됐거나 작업·판·상태가 바뀐 세션.
        """
        with self.engine.begin() as conn:
            # 행 잠금을 얻은 뒤 DB 시각을 읽어, 잠금을 기다리다 만료된 초안도 갱신하지 않는다.
            Database.first(conn, SELECT_SESSION_FOR_UPDATE_QUERY, {"id": row["id"]})
            now = Database.now(conn)
            expires_at = now + ttl
            done = Database.execute(conn, RENEW_SESSION_QUERY, {
                "session_id": row["id"], "expected_revision": row["revision"], "job_id": str(job_id),
                "now": now, "renewed_until": expires_at,
            })
            if done.rowcount != 1:
                raise ProviderConnectionConflictError("ONBOARDING_SESSION_CHANGED")
        return {**row, "expires_at": expires_at}

    def expired(self, now, limit=ONBOARDING_EXPIRED_SESSION_BATCH):
        """
        만료 시각이 지났지만 아직 끝나지 않은 세션 (만료 시각·ID 순서)

        Args:
            now: 현재 시각
            limit: 최대 개수

        Returns:
            list[dict]: 세션 행
        """
        with self.engine.connect() as conn:
            rows = Database.execute(conn, SELECT_EXPIRED_SESSIONS_QUERY, {"now": now, "limit": limit}).mappings()
            return [self._row(row) for row in rows]

    def cancel_for_connection(self, connection_id) -> int:
        """삭제할 연결의 편집 세션을 취소하고 복사해 둔 인증정보를 비운다.

        호출자가 부모 행을 먼저 잠가 새 편집 세션 생성을 막는다. 완료 요청은 세션을 먼저 잠그므로,
        잠긴 세션을 기다리지 않고 충돌로 되돌려 부모와 세션 사이의 교착을 피한다.

        Args:
            connection_id: 같은 트랜잭션에서 삭제할 부모 연결 ID.

        Returns:
            int: 취소한 세션 수.

        Raises:
            ProviderConnectionConflictError: 세션 변경이 진행 중이면 전체 삭제를 재시도해야 한다.
        """
        params = {"connection_id": str(uuid.UUID(str(connection_id)))}
        try:
            with self.engine.begin() as conn:
                Database.execute(conn, SELECT_CONNECTION_SESSIONS_FOR_UPDATE_QUERY, params).all()
                return Database.execute(conn, CANCEL_CONNECTION_SESSIONS_QUERY, params).rowcount
        except OperationalError as exc:
            if (getattr(exc.orig, "sqlstate", None) or getattr(exc.orig, "pgcode", None)) == "55P03":
                raise ProviderConnectionConflictError("ONBOARDING_SESSION_CHANGED") from None
            raise
