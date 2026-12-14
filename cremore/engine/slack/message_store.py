"""Slack DLP 저장소.

1. utils의 DB 헬퍼로 수신 영수증·정제 결과·경고 작업을 저장한다.
2. 바깥 설정 잠금 트랜잭션을 유지하고 공개 필드를 제한한다.
3. 기존 보관 정책에 해당하는 영수증·깨끗한 메시지만 정리한다.
"""

import datetime as dt
import uuid

from sqlalchemy import bindparam, delete, func, select, update
from sqlalchemy.dialects.postgresql import insert

from cremore.config import (
    SLACK_DLP_CLEAN_RETENTION_DAYS,
    SLACK_DLP_RECEIPT_RETENTION_DAYS,
    SLACK_DLP_RECENT_MESSAGE_LIMIT,
)
from cremore.engine.store.schema import exposures
from cremore.engine.store.schema import slack_dlp_messages as messages
from cremore.engine.store.schema import slack_dlp_receipts as receipts
from cremore.utils.database import Database

GET_QUERY = select(messages).where(messages.c.id == bindparam("key"))
RECEIPT_QUERY = insert(receipts).values(id=bindparam("key"), created_at=bindparam("now")).on_conflict_do_nothing().returning(receipts.c.id)
PENDING_QUERY = select(messages).where(
    messages.c.warning_state.in_(("pending", "retry")), messages.c.warning_due_at <= bindparam("now")
).order_by(messages.c.warning_due_at).limit(1)
RECENT_QUERY = select(messages).where(messages.c.state.in_(("detected", "deleted", "partial"))).order_by(messages.c.updated_at.desc()).limit(SLACK_DLP_RECENT_MESSAGE_LIMIT)
CANCEL_QUERY = update(messages).where(messages.c.warning_state.in_(("pending", "retry"))).values(warning_state="cancelled")
COUNTS_QUERY = select(messages.c.warning_state, func.count()).group_by(messages.c.warning_state)
PRUNE_QUERY = delete(receipts).where(receipts.c.created_at < bindparam("before"))
PRUNE_CLEAN_QUERY = delete(messages).where(messages.c.state == "clean", messages.c.updated_at < bindparam("before"))
RULE_EVIDENCE_QUERY = select(exposures.c.id, exposures.c.credential_id, exposures.c.metadata).where(
    exposures.c.id.in_(bindparam("exposure_ids", expanding=True)), exposures.c.source_type == "slack")
# 메시지의 파일 부분 행(지운 메시지의 파일, 지운 파일을 실은 메시지)
FILE_ROWS_QUERY = select(messages).where(messages.c.part != "", messages.c.state != "deleted")
PUBLIC_FIELDS = frozenset({"team_id", "channel_id", "channel_name", "message_ts", "part", "thread_ts", "author_id", "author_name",
                           "detections", "finding_ids", "state", "warning_state", "warning_error", "warning_ts", "updated_at"})


class MessageStore:
    """바인딩된 저장소를 사용해 탐지 결과와 댓글의 원자성을 보존한다."""

    def __init__(self, repo):
        self.repo = repo

    def get(self, key):
        """메시지 식별자로 기존 상태를 조회한다.

        Args:
            key: 기존 해시 규칙으로 생성한 메시지 ID.

        Returns:
            dict | None: 저장한 메시지 상태 또는 None.
        """
        with self.repo.engine.connect() as conn:
            return Database.first(conn, GET_QUERY, {"key": key})

    def file_rows(self, team_id, *, part=None, channel_id=None, message_ts=None):
        """
        지우지 않은 파일 부분 행: 메시지 하나의 것(channel_id·message_ts) 또는 파일 하나를 실은 모든 메시지의 것(part)

        Args:
            team_id: 워크스페이스 ID(None이면 가리지 않는다 — 조직 설치)
            part: "file:<파일 ID>"
            channel_id: 채널 ID
            message_ts: 메시지 타임스탬프

        Returns:
            list[dict]: 저장한 행
        """
        query = FILE_ROWS_QUERY
        if team_id is not None:
            query = query.where(messages.c.team_id == team_id)
        if part is not None:
            query = query.where(messages.c.part == part)
        if channel_id is not None:
            query = query.where(messages.c.channel_id == channel_id, messages.c.message_ts == message_ts)
        with self.repo.engine.connect() as conn:
            return Database.rows(conn, query)

    def receipt(self, key, now):
        """수신 영수증을 중복 없이 기록한다.

        Args:
            key: 이벤트 영수증 ID.
            now: 기존 처리 시각.

        Returns:
            bool: 새 영수증이면 True. 중복이면 False.
        """
        with self.repo.engine.begin() as conn:
            return Database.scalar(conn, RECEIPT_QUERY, {"key": key, "now": now}) is not None

    def put(self, value):
        """완전한 결과는 upsert하고 부분 경고 변경은 기존 행만 갱신한다.

        Args:
            value: 저장할 기존 스키마 필드. team_id가 없으면 부분 갱신이다.

        Returns:
            None: 오류는 전파해 바깥 트랜잭션도 함께 롤백한다.
        """
        if "team_id" not in value:
            with self.repo.engine.begin() as conn:
                Database.execute(conn, update(messages).where(messages.c.id == value["id"]).values(
                    **{key: item for key, item in value.items() if key != "id"}))
            return
        query = insert(messages).values(**value)
        query = query.on_conflict_do_update(index_elements=[messages.c.id], set_={
            key: getattr(query.excluded, key) for key in value if key != "id"})
        with self.repo.engine.begin() as conn:
            Database.execute(conn, query)

    def pending(self, now):
        """기존 기한 순서로 댓글 작업 한 건을 반환한다.

        Args:
            now: 실행 가능한 기한을 판별할 현재 시각.

        Returns:
            dict | None: 대기·재시도 작업 또는 None.
        """
        with self.repo.engine.connect() as conn:
            return Database.first(conn, PENDING_QUERY, {"now": now})

    def rule_evidence(self, exposure_ids):
        """이 메시지가 기록한 Slack 노출의 룰·자격증명 연결만 읽는다.

        Args:
            exposure_ids: 저장한 메시지의 노출 ID 목록.

        Returns:
            list[dict]: 원문 없이 노출 ID·자격증명 ID·내장/사용자 룰 ID만 반환한다.
        """
        if not exposure_ids:
            return []
        with self.repo.engine.connect() as conn:
            rows = Database.rows(conn, RULE_EVIDENCE_QUERY, {"exposure_ids": [uuid.UUID(item) for item in exposure_ids]})
            return [{"id": str(row["id"]), "credential_id": str(row["credential_id"]),
                     "detector_id": (row["metadata"] or {}).get("catalog_id", "")} for row in rows]

    def cancel(self, channel_ids=None):
        """정책 변경은 전체를, 채널 OFF는 그 채널의 남은 댓글 작업만 취소한다.

        Args:
            channel_ids: 취소할 채널 집합. None은 전체, 빈 집합은 변경 없음.

        Returns:
            None: 원문이나 새 작업은 만들지 않는다.
        """
        if channel_ids is not None and not channel_ids:
            return
        query = CANCEL_QUERY if channel_ids is None else CANCEL_QUERY.where(messages.c.channel_id.in_(sorted(channel_ids)))
        with self.repo.engine.begin() as conn:
            Database.execute(conn, query)

    def public_results(self):
        """기존 공개 허용 필드로 최근 결과를 투영한다.

        Returns:
            list[dict]: 원문·내부 지문·서명·봉인 토큰을 제외한 결과.
        """
        with self.repo.engine.connect() as conn:
            return [{key: value for key, value in row.items() if key in PUBLIC_FIELDS}
                    for row in Database.rows(conn, RECENT_QUERY)]

    def counts(self):
        """기존 댓글 상태별 건수를 반환한다.

        Returns:
            dict: 상태 코드와 행 개수.
        """
        with self.repo.engine.connect() as conn:
            return {state: count for state, count in Database.execute(conn, COUNTS_QUERY)}

    def prune(self, now):
        """기존 보관 기한을 넘긴 영수증·깨끗한 메시지만 제거한다.

        Args:
            now: 기한 계산 기준 시각.

        Returns:
            None: 탐지·삭제·부분 검사 결과 행은 정리 대상이 아니다.
        """
        with self.repo.engine.begin() as conn:
            Database.execute(conn, PRUNE_QUERY, {"before": now - dt.timedelta(days=SLACK_DLP_RECEIPT_RETENTION_DAYS)})
            Database.execute(conn, PRUNE_CLEAN_QUERY, {"before": now - dt.timedelta(days=SLACK_DLP_CLEAN_RETENTION_DAYS)})
