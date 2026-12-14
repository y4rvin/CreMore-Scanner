"""
변경 피드 커서 저장(scan_change_cursors)
"""

from __future__ import annotations

from sqlalchemy import and_, bindparam, func, or_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert

from cremore.engine.store.schema import scan_change_cursors
from cremore.utils.database import Database

SELECT_CURSOR_QUERY = select(scan_change_cursors).where(scan_change_cursors.c.id == bindparam("root_id"))
_UPSERT_CURSOR = pg_insert(scan_change_cursors)
UPSERT_CURSOR_QUERY = _UPSERT_CURSOR.on_conflict_do_update(
    index_elements=[scan_change_cursors.c.id],
    set_={name: _UPSERT_CURSOR.excluded[name] for name in ("profile_id", "connection_id", "state", "checked_at")})


def _failing_roots_query(profiles):
    """실패 중인 루트 집계 쿼리 (profiles: {since: [profile id]}, since마다 OR 가지 하나라 서로 다른 시각 수만큼 쿼리가 커진다)"""
    table, failing_since = scan_change_cursors, scan_change_cursors.c.state["failing_since"].as_string()
    # 하위 쿼리에서 이름을 붙여, 바깥 GROUP BY가 바인드한 JSON 경로를 되풀이하지 않고 열 이름을 쓰게 한다
    rows = select(table.c.connection_id, table.c.state["error"].as_string().label("error"),
                  failing_since.label("since")).where(failing_since.is_not(None), or_(*(
                      and_(table.c.profile_id.in_(ids), table.c.checked_at >= since)
                      for since, ids in profiles.items()))).subquery()
    return select(rows.c.connection_id, rows.c.error, func.count(), func.min(rows.c.since)).group_by(
        rows.c.connection_id, rows.c.error)


class CursorStore:
    """변경 피드 커서 저장소 (루트마다 한 행)"""

    def __init__(self, repo):
        self.repo, self.engine = repo, repo.engine
        self.table = scan_change_cursors

    def get(self, root_id):
        """
        루트의 커서 행

        Args:
            root_id: 루트 ID

        Returns:
            커서 행, 없으면 None
        """
        with self.engine.connect() as conn:
            return Database.first(conn, SELECT_CURSOR_QUERY, {"root_id": root_id})

    def put(self, root_id, profile_id, connection_id, state, checked_at):
        """
        루트의 커서를 저장 (있으면 덮어쓴다)

        Args:
            root_id: 루트 ID
            profile_id: 스캔 프로필 ID
            connection_id: 연결 ID
            state: 커서 상태 (cursor·error·failing_since 등)
            checked_at: 마지막으로 본 시각
        """
        with self.engine.begin() as conn:
            Database.execute(conn, UPSERT_CURSOR_QUERY, {"id": root_id, "profile_id": profile_id,
                                                         "connection_id": connection_id, "state": state,
                                                         "checked_at": checked_at})

    def with_cursor_prefix(self, connection_ids, prefix):
        """
        연결들의 루트 가운데 커서가 ``prefix``로 시작하는 행 (Subversion 커밋 알림 — 커서 "<저장소 UUID>:<판>")

        Args:
            connection_ids: 연결 ID 목록
            prefix: 커서 앞부분

        Returns:
            list[dict]: 커서 행(id·profile_id·connection_id·state·checked_at), 연결이 없으면 빈 목록
        """
        if not connection_ids:
            return []
        query = select(self.table).where(self.table.c.connection_id.in_(list(connection_ids)),
                                         self.table.c.state["cursor"].as_string().startswith(prefix, autoescape=True))
        with self.engine.connect() as conn:
            return [dict(row) for row in Database.rows(conn, query)]

    def failing(self, looked_since):
        """
        ``looked_since`` 프로필들의 실패 중인 루트 집계

        행은 마지막으로 본 시각이 그 프로필의 기준 시각 이후일 때만 센다. 실패한 루트가 몇 개든 연결·오류 코드마다 한
        줄이다.

        Args:
            looked_since: 프로필 ID -> 기준 시각

        Returns:
            list[tuple]: (connection_id, error, 루트 수, 가장 이른 failing_since), 프로필이 없으면 빈 목록
        """
        if not looked_since:
            return []
        profiles = {}
        for profile_id, since in looked_since.items():
            profiles.setdefault(since, []).append(profile_id)
        with self.engine.connect() as conn:
            return [tuple(row) for row in Database.execute(conn, _failing_roots_query(profiles))]
