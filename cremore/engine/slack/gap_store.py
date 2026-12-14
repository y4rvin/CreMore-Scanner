"""
Slack 실시간 감시의 끊긴 구간 저장(slack_dlp_gaps — 본문 없음)

1. 기록: 수신기가 다시 선 구간·큐가 가득 찬 구간·늦은 이벤트·처리 실패·채널을 넣을 때의 지난 기간을 한 행씩(같은 ID는 한 번)
2. 읽기: 다시 읽기 스레드가 열린 구간을 오래된 것부터 하나씩 잡아 쪽 커서를 남기며 끝까지 읽는다
3. 정리: 끝났거나 실패한 구간은 영수증 보존 기간(SLACK_DLP_RECEIPT_RETENTION_DAYS) 뒤 지운다
"""

from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import bindparam, delete, select, update
from sqlalchemy.dialects.postgresql import insert

from cremore.config import SLACK_DLP_MAX_GAPS, SLACK_DLP_RECEIPT_RETENTION_DAYS
from cremore.engine.store.schema import slack_dlp_gaps as gaps
from cremore.utils.database import Database

REASONS = ("restart", "queue_full", "late_event", "processing_failed", "backfill")
NEXT_QUERY = select(gaps).where(gaps.c.state.in_(("open", "reading"))).order_by(gaps.c.created_at, gaps.c.id).limit(1)
RECENT_QUERY = select(gaps).order_by(gaps.c.created_at.desc()).limit(SLACK_DLP_MAX_GAPS)
PRUNE_QUERY = delete(gaps).where(gaps.c.state.in_(("done", "failed")), gaps.c.updated_at < bindparam("before"))


def gap_id(*parts) -> uuid.UUID:
    """같은 구간을 두 번 기록하지 않게 하는 결정적 ID(구간을 이루는 값으로)"""
    return uuid.uuid5(uuid.NAMESPACE_URL, "cremore:slack_dlp_gap:" + "\0".join(str(p) for p in parts))


class GapStore:
    """끊긴 구간 표 하나만 다룬다(수신 프로세스가 쓰고 API는 읽기만)"""

    def __init__(self, repo):
        self.repo = repo

    def record(self, team_id, channel_id, from_ts, to_ts, reason, *, key=None):
        """
        구간 하나를 연다(같은 ID가 이미 있으면 그대로)

        Args:
            team_id: 워크스페이스 ID
            channel_id: 채널 ID(빈 값이면 감시하는 채널 모두 — 읽을 때 채널마다 나눈다)
            from_ts: 구간 시작 Slack ts(포함)
            to_ts: 구간 끝 Slack ts(포함)
            reason: REASONS 가운데 하나
            key: 결정적 ID를 만들 값(없으면 구간 값 그대로)
        """
        now = dt.datetime.now(dt.UTC)
        row = {"id": gap_id(*(key or (team_id, channel_id, from_ts, to_ts, reason))), "team_id": team_id,
               "channel_id": channel_id, "from_ts": from_ts, "to_ts": to_ts, "reason": reason, "state": "open",
               "cursor": "", "read_count": 0, "attempts": 0, "created_at": now, "updated_at": now}
        with self.repo.engine.begin() as conn:
            Database.execute(conn, insert(gaps).values(**row).on_conflict_do_nothing())

    def next(self):
        """다음에 읽을 구간(오래된 것부터, 읽다 멈춘 것 포함), 없으면 None"""
        with self.repo.engine.connect() as conn:
            return Database.first(conn, NEXT_QUERY)

    def update(self, row_id, **changes):
        """구간의 상태·커서·읽은 수·시도 수를 바꾼다"""
        with self.repo.engine.begin() as conn:
            Database.execute(conn, update(gaps).where(gaps.c.id == row_id).values(
                **changes, updated_at=dt.datetime.now(dt.UTC)))

    def recent(self):
        """감시 화면에 보일 최근 구간(본문 없음)"""
        with self.repo.engine.connect() as conn:
            return [{"from": row["from_ts"], "to": row["to_ts"], "reason": row["reason"], "state": row["state"],
                     "channel_id": row["channel_id"], "read_count": row["read_count"]}
                    for row in Database.rows(conn, RECENT_QUERY)]

    def prune(self, now):
        """끝났거나 실패한 구간을 보존 기간 뒤 지운다"""
        with self.repo.engine.begin() as conn:
            Database.execute(conn, PRUNE_QUERY, {"before": now - dt.timedelta(days=SLACK_DLP_RECEIPT_RETENTION_DAYS)})
