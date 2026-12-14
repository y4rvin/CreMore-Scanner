"""
바꿀 수 없는 SIEM 관측의 목적지별 영속 전달 임대(lease)

1. claim·claim_owed: 목적지가 아직 받지 않은 이벤트를 토큰과 lease를 붙여 가져간다
2. 보낸 결과로 끝낸다: acknowledge(성공) · retry(다시 시도 예약·보류) · defer(시도로 세지 않고 미룸)
3. record_status·status: 목적지의 exporter 상태와 밀림을 기록하고 읽는다
4. skip·prune: 보내지 않을 이력을 전달한 것으로 세거나, 모두 받은 오래된 이벤트를 지운다

여기서는 바깥으로 나가는 I/O가 없다. 성공한 전달은 지금의 만료되지 않은 토큰으로 확인(acknowledge)해야 하며, 장애나 보내기
실패는 스냅숏을 다시 시도할 수 있는 상태로 남긴다.
"""
from __future__ import annotations

import logging
import re
import uuid
from contextlib import contextmanager
from copy import deepcopy
from datetime import UTC, datetime, timedelta

from sqlalchemy import (
    DateTime,
    Integer,
    String,
    and_,
    bindparam,
    case,
    delete,
    false,
    func,
    literal,
    not_,
    null,
    or_,
    select,
    true,
    update,
)
from sqlalchemy.dialects.postgresql import insert as pg_insert

from cremore.config import (
    SIEM_OUTBOX_CLAIM_LIMIT,
    SIEM_OUTBOX_LEASE_SECONDS,
    SIEM_OUTBOX_MAX_DEFER_SECONDS,
    SIEM_OUTBOX_MAX_LEASE_SECONDS,
    SIEM_OUTBOX_MAX_RETRY_SECONDS,
    SIEM_OUTBOX_PRUNE_LIMIT,
    SIEM_OUTBOX_RETRY_SECONDS,
)
from cremore.engine.store.schema import siem_deliveries, siem_destination_status, siem_events
from cremore.utils.database import Database
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

SELECT_CLOCK_QUERY = select(func.clock_timestamp())
# join의 NULL 가능 쪽이 아니라 바뀌지 않는 이벤트 행을 잠근다. 그래서 목적지의 첫 전달 행 만들기도 직렬화된다
SELECT_CLAIMABLE_QUERY = select(siem_events.c.event_id, siem_events.c.payload).select_from(siem_events.outerjoin(
    siem_deliveries, and_(siem_events.c.event_id == siem_deliveries.c.event_id,
                          siem_deliveries.c.destination == bindparam("destination")))).where(or_(
    siem_deliveries.c.event_id.is_(None), and_(
        siem_deliveries.c.delivered_at.is_(None), siem_deliveries.c.held_at.is_(None),
        siem_deliveries.c.available_at <= bindparam("now"),
        or_(siem_deliveries.c.lease_until.is_(None), siem_deliveries.c.lease_until <= bindparam("now"))))).order_by(
    siem_events.c.occurred_at, siem_events.c.event_id).limit(bindparam("limit", type_=Integer)).with_for_update(
    of=siem_events, skip_locked=True)
SELECT_OWED_QUERY = select(siem_deliveries.c.event_id, siem_events.c.payload).select_from(siem_deliveries.join(
    siem_events, siem_events.c.event_id == siem_deliveries.c.event_id)).where(
    siem_deliveries.c.destination == bindparam("destination"), siem_deliveries.c.delivered_at.is_(None),
    siem_deliveries.c.held_at.is_(None), siem_deliveries.c.available_at <= bindparam("now"),
    or_(siem_deliveries.c.lease_until.is_(None), siem_deliveries.c.lease_until <= bindparam("now"))).order_by(
    siem_deliveries.c.available_at, siem_events.c.occurred_at, siem_events.c.event_id).limit(
    bindparam("limit", type_=Integer)).with_for_update(of=siem_deliveries, skip_locked=True)
# UPDATE는 열 이름과 같은 매개변수를 SET 값으로 읽으므로 WHERE 매개변수는 b_<열 이름>으로 짓는다
LEASE_OWED_QUERY = update(siem_deliveries).where(
    siem_deliveries.c.destination == bindparam("b_destination"), siem_deliveries.c.event_id == bindparam("b_event_id"),
    siem_deliveries.c.delivered_at.is_(None), siem_deliveries.c.held_at.is_(None),
    or_(siem_deliveries.c.lease_until.is_(None), siem_deliveries.c.lease_until <= bindparam("now"))).values(
    token=bindparam("token"), lease_until=bindparam("lease_until"),
    attempts=siem_deliveries.c.attempts + 1).returning(siem_deliveries.c.attempts)
COUNT_EVENTS_QUERY = select(func.count()).select_from(siem_events)
DELIVERY_COUNTS_QUERY = select(
    siem_deliveries.c.destination,
    func.count().filter(siem_deliveries.c.delivered_at.isnot(None)).label("delivered"),
    func.count().filter(and_(siem_deliveries.c.delivered_at.is_(None),
                             siem_deliveries.c.held_at.isnot(None))).label("held"),
).group_by(siem_deliveries.c.destination)
SELECT_STATUSES_QUERY = select(siem_destination_status)
OLDEST_PENDING_QUERY = select(func.min(siem_events.c.occurred_at)).select_from(siem_events.outerjoin(
    siem_deliveries, and_(siem_deliveries.c.event_id == siem_events.c.event_id,
                          siem_deliveries.c.destination == bindparam("destination")))).where(or_(
    siem_deliveries.c.event_id.is_(None),
    and_(siem_deliveries.c.delivered_at.is_(None), siem_deliveries.c.held_at.is_(None))))
SEEN_SINCE_QUERY = select(siem_destination_status.c.destination).where(
    siem_destination_status.c.last_seen_at >= bindparam("since"))
RELEASE_HELD_QUERY = update(siem_deliveries).where(
    siem_deliveries.c.destination == bindparam("b_destination"), siem_deliveries.c.held_at.isnot(None),
    siem_deliveries.c.delivered_at.is_(None)).values(held_at=None, available_at=bindparam("now"), attempts=0).returning(
    siem_deliveries.c.event_id)
OLDEST_UNCLAIMED_QUERY = select(siem_events.c.occurred_at).select_from(siem_events.outerjoin(siem_deliveries, and_(
    siem_deliveries.c.event_id == siem_events.c.event_id,
    siem_deliveries.c.destination == bindparam("destination")))).where(
    siem_deliveries.c.event_id.is_(None)).order_by(siem_events.c.occurred_at).limit(1)
OWED_COUNTS_QUERY = select(
    func.count().filter(siem_deliveries.c.held_at.is_(None)), func.count().filter(siem_deliveries.c.held_at.isnot(None)),
    func.min(siem_events.c.occurred_at).filter(siem_deliveries.c.held_at.is_(None))).select_from(siem_deliveries.join(
    siem_events, siem_events.c.event_id == siem_deliveries.c.event_id)).where(
    siem_deliveries.c.destination == bindparam("destination"), siem_deliveries.c.delivered_at.is_(None))
SELECT_STATUS_QUERY = select(siem_destination_status).where(
    siem_destination_status.c.destination == bindparam("destination"))
EVENT_DELIVERIES_QUERY = select(siem_deliveries.c.destination, *(siem_deliveries.c[key] for key in (
    "attempts", "delivered_at", "held_at", "error_code", "available_at"))).where(
    siem_deliveries.c.event_id == bindparam("event_id"))
DELETE_DELIVERIES_QUERY = delete(siem_deliveries).where(siem_deliveries.c.event_id.in_(bindparam("ids", expanding=True)))
DELETE_EVENTS_QUERY = delete(siem_events).where(siem_events.c.event_id.in_(bindparam("ids", expanding=True)))


def _claim_delivery_query(destination, event_id, token, now, lease_seconds):
    """전달 행을 만들거나, 받을 수 있는 상태(미전달·미보류·차례·lease 없음)일 때만 새 토큰·lease로 가져가는 쿼리"""
    deliveries = siem_deliveries
    statement = pg_insert(deliveries).values(destination=destination,
        event_id=event_id, attempts=1, token=token,
        lease_until=now + timedelta(seconds=lease_seconds), available_at=now)
    statement = statement.on_conflict_do_update(
        index_elements=[deliveries.c.destination, deliveries.c.event_id],
        set_={"attempts": deliveries.c.attempts + 1, "token": token,
              "lease_until": now + timedelta(seconds=lease_seconds)},
        where=and_(deliveries.c.delivered_at.is_(None), deliveries.c.held_at.is_(None),
                   deliveries.c.available_at <= now,
                   or_(deliveries.c.lease_until.is_(None), deliveries.c.lease_until <= now)))
    return statement.returning(deliveries.c.attempts)


def _finish_query(destination, event_id, token, now, *, error_code, delay_seconds, hold, uncounted):
    """지금 토큰과 만료 전 lease일 때만 전달을 끝내는 쿼리 (전달·재시도·보류·세지 않는 미루기)"""
    deliveries = siem_deliveries
    changes = {"token": None, "lease_until": None}
    if not uncounted:
        changes["error_code"] = error_code
    if delay_seconds is None:
        changes["delivered_at"] = now
    else:
        changes["available_at"] = now + timedelta(seconds=delay_seconds)
    if hold:
        changes["held_at"] = now
    if uncounted:
        changes["attempts"] = deliveries.c.attempts - 1
    return update(deliveries).where(deliveries.c.destination == destination,
        deliveries.c.event_id == event_id, deliveries.c.token == token,
        deliveries.c.delivered_at.is_(None), deliveries.c.lease_until > now).values(**changes)


def _record_status_query(destination, outcome, error_code, now):
    """목적지의 exporter 상태를 갱신하는 upsert (성공이면 연속 실패 0, 실패면 1 늘린다)"""
    table = siem_destination_status
    values = {"destination": destination, "last_seen_at": now, "consecutive_failures": 0}
    changes = {"last_seen_at": now}
    if outcome == "SUCCESS":
        values["last_success_at"] = changes["last_success_at"] = now
        changes["consecutive_failures"] = 0
    elif outcome == "FAILURE":
        values.update(last_failure_at=now, last_error_code=safe_code(error_code), consecutive_failures=1)
        changes.update(last_failure_at=now, last_error_code=safe_code(error_code),
                       consecutive_failures=table.c.consecutive_failures + 1)
    return pg_insert(table).values(**values).on_conflict_do_update(index_elements=[table.c.destination], set_=changes)


def _event_bounds(before, since):
    # INSERT ... SELECT에는 늘 WHERE가 있다(아무 제한이 없으면 true())
    events = siem_events
    return [true(), *([events.c.occurred_at < before] if before is not None else []),
            *([events.c.occurred_at >= since] if since is not None else [])]


def _newest_event_query(before, since):
    return select(func.max(siem_events.c.occurred_at)).where(*_event_bounds(before, since))


def _skip_query(destination, before, since, keep, queue_kept, now):
    """범위 안 이벤트를 보내지 않고 전달한 것으로 세는 INSERT ... SELECT (keep은 빼거나, queue_kept면 빚진 행으로 넣는다)"""
    deliveries, events = siem_deliveries, siem_events
    bounds = _event_bounds(before, since)
    stamp = literal(now, DateTime(timezone=True))
    delivered = stamp
    if keep:
        kind = events.c.payload["event_type"].as_string()
        change = func.coalesce(events.c.payload["change"].as_string(), "")
        kept = or_(*(kind == name if part is None else and_(kind == name, change == part) for name, part in keep))
        if queue_kept:
            delivered = case((kept, null()), else_=stamp)
        else:
            bounds.append(not_(kept))
    # 한 순서(이벤트 자체 색인)로: 범위가 겹치는 쓰기들이 같은 순서로 행 잠금을 잡으므로, PostgreSQL에서 둘이 교착 대신
    # 서로를 기다린다
    chosen = select(literal(destination, String(128)), events.c.event_id, literal(0, Integer),
                    case((events.c.occurred_at < stamp, events.c.occurred_at), else_=stamp), delivered).where(
        *bounds).order_by(events.c.occurred_at, events.c.event_id)
    return pg_insert(deliveries).from_select(
        ["destination", "event_id", "attempts", "available_at", "delivered_at"], chosen).on_conflict_do_nothing(
        index_elements=[deliveries.c.destination, deliveries.c.event_id])


def _fresh_counts_query(destination, since):
    """목적지가 아직 행을 갖지 않은, since 이후 이벤트의 (개수, 가장 이른 시각) 쿼리"""
    deliveries, events = siem_deliveries, siem_events
    return select(func.count(), func.min(events.c.occurred_at)).select_from(
        events.outerjoin(deliveries, and_(deliveries.c.event_id == events.c.event_id,
                                          deliveries.c.destination == destination))).where(
        deliveries.c.event_id.is_(None), *([events.c.occurred_at >= since] if since is not None else []))


def _prunable_events_query(before, short_lived_before, short_lived_types, active, limit):
    """보존 기간이 지났고 활성 목적지 모두가 받은 이벤트 ID 쿼리 (활성 목적지가 없으면 나이만 본다)"""
    deliveries, events = siem_deliveries, siem_events
    aged = or_(events.c.occurred_at < before if before is not None else false(), and_(
        events.c.payload["event_type"].as_string().in_(list(short_lived_types)),
        events.c.occurred_at < short_lived_before))
    if active:
        received = select(func.count()).where(
            deliveries.c.event_id == events.c.event_id, deliveries.c.destination.in_(active),
            deliveries.c.delivered_at.isnot(None)).scalar_subquery()
        aged = and_(aged, received == len(active))
    return select(events.c.event_id).where(aged).order_by(events.c.occurred_at).limit(limit)


def _clock(conn=None):
    """DB 시각(clock_timestamp), 연결이 없으면 이 프로세스의 UTC 시각"""
    if conn is not None:
        return Database.execute(conn, SELECT_CLOCK_QUERY).scalar_one()
    return datetime.now(UTC)


def _destination(value):
    """목적지 이름 검사 (아니면 SIEM_INVALID_DESTINATION)"""
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", value):
        raise ValueError("SIEM_INVALID_DESTINATION")
    return value


def _number(value, minimum, maximum):
    """minimum~maximum 정수 검사 (아니면 SIEM_INVALID_LIMIT)"""
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("SIEM_INVALID_LIMIT")
    return value


def _id(value):
    """UUID로 (아니면 SIEM_INVALID_ID)"""
    try:
        return uuid.UUID(str(value))
    except (ValueError, AttributeError, TypeError):
        logger.debug("_id: handled exception", exc_info=True, extra=STACK_ONLY)
        raise ValueError("SIEM_INVALID_ID") from None


def _utc(value):
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


# 오류 문구·URL·응답은 영속 전달 상태에 절대 들어가면 안 된다: 이 고정 코드만 들어가고 나머지는 DELIVERY_FAILED가 된다.
# 내장 출력이 던지는 코드와, Slack 탐지 알림(cremore.service.alert_delivery_service)의 설정·봇 코드(ALERTS_*·CONTACT_*·
# SLACK_*)도 여기에 있다
SAFE_CODES = frozenset({
    "DELIVERY_FAILED", "DELIVERY_TIMEOUT", "DELIVERY_REJECTED", "DELIVERY_RATE_LIMITED",
    "AUTH_FAILED", "INVALID_RESPONSE", "SINK_UNAVAILABLE",
    "HTTP_STATUS_REJECTED", "HEC_RESPONSE_REJECTED", "RESPONSE_TOO_LARGE", "HTTP_DELIVERY_FAILED",
    "STDOUT_DELIVERY_FAILED", "INVALID_EVENT", "INVALID_EVENT_TIME",
    "OAUTH_TOKEN_FAILED", "SYSLOG_CONNECT_FAILED", "SYSLOG_TLS_FAILED", "SYSLOG_DELIVERY_FAILED",
    "ALERTS_NOT_CONFIGURED", "ALERTS_SECRET_UNAVAILABLE", "ALERTS_WEBHOOK_INVALID", "CONTACT_CHANNEL_NOT_SET_UP",
    "CONTACT_RECIPIENT_NOT_ALLOWED", "CONTACT_SECRET_UNAVAILABLE", "SLACK_RATE_LIMITED", "SLACK_UNAVAILABLE",
    "SLACK_RESPONSE_LIMIT", "SLACK_REQUEST_REFUSED", "SLACK_INVALID_AUTH", "SLACK_NOT_AUTHED", "SLACK_TOKEN_REVOKED",
    "SLACK_ACCOUNT_INACTIVE", "SLACK_MISSING_SCOPE", "SLACK_CHANNEL_NOT_FOUND", "SLACK_NOT_IN_CHANNEL",
    "SLACK_IS_ARCHIVED", "SLACK_INVALID_BLOCKS", "SLACK_MSG_TOO_LONG", "SLACK_MSG_BLOCKS_TOO_LONG",
    "SLACK_INVALID_BLOCKS_FORMAT", "SLACK_INVALID_ARGUMENTS", "SLACK_NO_TEXT", "SLACK_TOO_MANY_ATTACHMENTS",
    "SLACK_RESTRICTED_ACTION", "SLACK_RATELIMITED", "SLACK_TEAM_ACCESS_NOT_GRANTED", "SLACK_INTERNAL_ERROR",
    "SLACK_FATAL_ERROR", "SLACK_SERVICE_UNAVAILABLE", "SLACK_REQUEST_TIMEOUT",
})
OUTCOMES = ("SUCCESS", "FAILURE", "IDLE")


def safe_code(value) -> str:
    """
    전달 상태에 남길 수 있는 오류 코드

    Args:
        value: 오류 코드

    Returns:
        str: SAFE_CODES에 있으면 그대로, 아니면 DELIVERY_FAILED
    """
    return value if value in SAFE_CODES else "DELIVERY_FAILED"


# CreMore가 스스로에게 보내는 목적지(cremore.service.alert_delivery_service)는 outbox를 함께 쓰지만 SIEM이 아니다: SIEM
# 상태·밀림 판정·전달 수에서는 빼고, 보존 정리는 보고하는 그런 목적지도 기다린다
INTERNAL_PREFIX = "cremore."


def _time(value):
    """선택적인 시각 경계를 UTC로 (시각이 아니면 SIEM_INVALID_TIME)"""
    if value is None:
        return None
    try:
        return _utc(value)
    except (AttributeError, TypeError):
        logger.debug("_time: handled exception", exc_info=True, extra=STACK_ONLY)
        raise ValueError("SIEM_INVALID_TIME") from None


class SiemOutbox:
    """SIEM 이벤트의 목적지별 전달 outbox (임대·확인·재시도·상태·정리)"""

    def __init__(self, repo):
        self.repo = repo
        self.engine = repo.engine

    @staticmethod
    def clock() -> datetime:
        """
        이 프로세스의 시각 (lease나 미루기 지연을 세는 기준, 이것으로 잰 간격을 그것들과 비교할 수 있다)

        Returns:
            datetime: UTC 시각
        """
        return _clock()

    @contextmanager
    def _transaction(self):
        with self.engine.begin() as conn:
            yield conn

    def claim(self, destination: str, limit=SIEM_OUTBOX_CLAIM_LIMIT, lease_seconds=SIEM_OUTBOX_LEASE_SECONDS) -> list[dict]:
        """
        목적지가 아직 받지 않은 이벤트를 최대 ``limit``개 가져감 (오래된 것부터, 이벤트마다 새 토큰과 lease)

        Args:
            destination: 목적지 이름
            limit: 최대 개수 (1~1000)
            lease_seconds: lease 길이(초, 1~86400)

        Returns:
            list[dict]: {event, token, attempts}
        """
        destination = _destination(destination)
        _number(limit, 1, 1000)
        _number(lease_seconds, 1, SIEM_OUTBOX_MAX_LEASE_SECONDS)
        with self._transaction() as conn:
            now = _clock(conn)
            rows = Database.execute(conn, SELECT_CLAIMABLE_QUERY, {"destination": destination, "now": now,
                                                                   "limit": limit}).mappings().all()
            claimed = []
            for row in rows:
                token = uuid.uuid4()
                attempts = Database.execute(conn, _claim_delivery_query(
                    destination, row["event_id"], token, now, lease_seconds)).scalar_one_or_none()
                if attempts is not None:
                    claimed.append({"event": deepcopy(row["payload"]), "token": str(token), "attempts": attempts})
            return claimed

    def claim_owed(self, destination: str, limit=SIEM_OUTBOX_CLAIM_LIMIT, lease_seconds=SIEM_OUTBOX_LEASE_SECONDS) -> list[dict]:
        """
        목적지가 이미 행을 가졌지만 받지 않은 이벤트를 최대 ``limit``개 가져감

        지금 차례가 된 재시도·미루기와 ``skip(queue_kept=True)``로 넣은 이벤트가 대상이며, 차례가 이른 것부터, 그다음
        오래된 것부터다. 남겨 둔 이벤트가 아니라 전달 행을 읽으므로 ``siem_deliveries_owed`` 색인(destination,
        available_at WHERE delivered_at IS NULL) 덕분에 이력이 아무리 길어도 가볍다.

        Args:
            destination: 목적지 이름
            limit: 최대 개수 (1~1000)
            lease_seconds: lease 길이(초)

        Returns:
            list[dict]: {event, token, attempts}
        """
        destination = _destination(destination)
        _number(limit, 1, 1000)
        _number(lease_seconds, 1, SIEM_OUTBOX_MAX_LEASE_SECONDS)
        with self._transaction() as conn:
            now = _clock(conn)
            lease = now + timedelta(seconds=lease_seconds)
            rows = Database.execute(conn, SELECT_OWED_QUERY, {"destination": destination, "now": now,
                                                              "limit": limit}).mappings().all()
            claimed = []
            for row in rows:
                token = uuid.uuid4()
                attempts = Database.execute(conn, LEASE_OWED_QUERY, {
                    "b_destination": destination, "b_event_id": row["event_id"], "now": now, "token": token,
                    "lease_until": lease}).scalar_one_or_none()
                if attempts is not None:
                    claimed.append({"event": deepcopy(row["payload"]), "token": str(token), "attempts": attempts})
            return claimed

    def acknowledge(self, destination, event_id, token) -> bool:
        """
        전달 성공을 확인 (지금 토큰과 만료 전 lease일 때만)

        Args:
            destination: 목적지 이름
            event_id: 이벤트 ID
            token: claim이 준 토큰

        Returns:
            bool: 확인했으면 True, 토큰이 바뀌었거나 lease가 끝났으면 False
        """
        return self._finish(destination, event_id, token, error_code=None, delay_seconds=None)

    def retry(self, destination, event_id, token, *, error_code="DELIVERY_FAILED", delay_seconds=SIEM_OUTBOX_RETRY_SECONDS,
              hold=False) -> bool:
        """
        다음 시도를 예약하거나, ``hold``면 관리자가 풀 때까지 재시도를 멈춤

        Args:
            destination: 목적지 이름
            event_id: 이벤트 ID
            token: claim이 준 토큰
            error_code: 오류 코드 (SAFE_CODES 밖이면 DELIVERY_FAILED)
            delay_seconds: 다음 시도까지(초, 0~604800)
            hold: 보류할지

        Returns:
            bool: 반영했으면 True
        """
        _number(delay_seconds, 0, SIEM_OUTBOX_MAX_RETRY_SECONDS)
        return self._finish(destination, event_id, token, error_code=safe_code(error_code),
                            delay_seconds=delay_seconds, hold=hold)

    def defer(self, destination, event_id, token, *, delay_seconds) -> bool:
        """
        가져간 이벤트를 시도로 세지 않고 ``delay_seconds`` 뒤로 돌려놓음

        실제로 시도하지 않았을 때 쓴다(상태가 아직 정해지지 않았거나 목적지가 쉬는 중). 마지막 오류 코드는 그대로 둔다.

        Args:
            destination: 목적지 이름
            event_id: 이벤트 ID
            token: claim이 준 토큰
            delay_seconds: 미룰 시간(초, 0~86400)

        Returns:
            bool: 반영했으면 True
        """
        _number(delay_seconds, 0, SIEM_OUTBOX_MAX_DEFER_SECONDS)
        return self._finish(destination, event_id, token, error_code=None, delay_seconds=delay_seconds, uncounted=True)

    def _finish(self, destination, event_id, token, *, error_code, delay_seconds, hold=False, uncounted=False):
        """지금 토큰과 만료 전 lease일 때만 전달 행을 끝냄 (반영했으면 True)"""
        destination, event_id, token = _destination(destination), _id(event_id), _id(token)
        with self._transaction() as conn:
            now = _clock(conn)
            result = Database.execute(conn, _finish_query(destination, event_id, token, now, error_code=error_code,
                                                          delay_seconds=delay_seconds, hold=hold, uncounted=uncounted))
            return result.rowcount == 1

    def record_status(self, destination, outcome, *, error_code=None) -> None:
        """
        exporter 한 번이 목적지에서 본 결과를 기록 (성공·실패·보낼 것 없음)

        Args:
            destination: 목적지 이름
            outcome: SUCCESS·FAILURE·IDLE
            error_code: 실패 코드 (SAFE_CODES 밖이면 DELIVERY_FAILED)

        Raises:
            ValueError: SIEM_INVALID_OUTCOME·SIEM_INVALID_DESTINATION
        """
        destination = _destination(destination)
        if outcome not in OUTCOMES:
            raise ValueError("SIEM_INVALID_OUTCOME")
        with self._transaction() as conn:
            now = _clock(conn)
            Database.execute(conn, _record_status_query(destination, outcome, error_code, now))

    def status(self, *, include_internal=False) -> list[dict]:
        """
        SIEM 목적지마다 exporter 상태와 대기·보류·가장 오래된 대기 (전달 행에서 센다)

        CreMore 자체 목적지(``INTERNAL_PREFIX``)는 ``include_internal``일 때만 넣는다.

        Args:
            include_internal: CreMore 자체 목적지도 넣을지

        Returns:
            list[dict]: 목적지 이름순 상태 행
        """
        with self.engine.connect() as conn:
            total = Database.execute(conn, COUNT_EVENTS_QUERY).scalar_one()
            counts = {row.destination: row for row in Database.execute(conn, DELIVERY_COUNTS_QUERY)}
            saved = {row["destination"]: row for row in Database.rows(conn, SELECT_STATUSES_QUERY)}
            out = []
            for name in sorted(name for name in set(counts) | set(saved)
                               if include_internal or not name.startswith(INTERNAL_PREFIX)):
                oldest = Database.execute(conn, OLDEST_PENDING_QUERY, {"destination": name}).scalar_one()
                delivered, held = (counts[name].delivered, counts[name].held) if name in counts else (0, 0)
                out.append(self._status_row(name, saved.get(name), total - delivered - held, held, oldest))
        return out

    def seen_since(self, since, *, include_internal=False) -> list[str]:
        """
        ``since`` 뒤로 exporter가 보고한 SIEM 목적지 (그보다 오래 조용한 목적지는 없어진 것으로 본다)

        상태 행만 가볍게 읽는다. CreMore 자체 목적지는 ``include_internal``일 때만 넣는다.

        Args:
            since: 기준 시각
            include_internal: CreMore 자체 목적지도 넣을지

        Returns:
            list[str]: 정렬한 목적지 이름
        """
        with self.engine.connect() as conn:
            names = list(Database.execute(conn, SEEN_SINCE_QUERY, {"since": since}).scalars())
        return sorted(name for name in names if include_internal or not name.startswith(INTERNAL_PREFIX))

    @staticmethod
    def _status_row(name, saved, pending, held, oldest) -> dict:
        """목적지 상태 행의 공개 모양"""
        saved = saved or {}

        def stamp(value):
            return _utc(value).isoformat() if value is not None else None

        return {"destination": name, "pending": pending, "held": held, "oldest_pending_at": stamp(oldest),
                "last_seen_at": stamp(saved.get("last_seen_at")), "last_success_at": stamp(saved.get("last_success_at")),
                "last_failure_at": stamp(saved.get("last_failure_at")), "last_error_code": saved.get("last_error_code"),
                "consecutive_failures": saved.get("consecutive_failures", 0)}

    def release_held(self, destination) -> int:
        """
        목적지 하나의 보류한 전달을 모두 풀어 시도 횟수를 새로 시작

        Args:
            destination: 목적지 이름

        Returns:
            int: 푼 전달 수
        """
        destination = _destination(destination)
        with self._transaction() as conn:
            now = _clock(conn)
            released = Database.execute(conn, RELEASE_HELD_QUERY, {"b_destination": destination, "now": now}).all()
            return len(released)

    def skip_before(self, destination, before, *, since=None) -> None:
        """
        ``before`` 전(과 ``since`` 이후)에 일어난 이벤트를 보내지 않고 ``destination``에 전달한 것으로 셈

        지금 켠 목적지가 남겨 둔 이력을 다시 보내지 않고 지금부터 시작하게 한다.

        Args:
            destination: 목적지 이름
            before: 이 시각 전의 이벤트 (필수)
            since: 이 시각 이후의 이벤트만

        Raises:
            ValueError: SIEM_INVALID_TIME (before가 없을 때)
        """
        if before is None:
            raise ValueError("SIEM_INVALID_TIME")
        self.skip(destination, before=before, since=since)

    def skip(self, destination, *, before=None, since=None, keep=(), queue_kept=False):
        """
        이벤트를 보내지 않고 ``destination``에 전달한 것으로 셈

        ``before`` 전·``since`` 이후(둘 다 열어 둘 수 있다)에 일어난 이벤트가 대상이며, ``keep``이 (이벤트 유형, change 또는
        None) 쌍으로 정한 것은 뺀다. ``queue_kept``면 뺀 것도 일어난 때부터 빚진 행으로 넣어, ``claim_owed``가 이벤트를 다시
        읽지 않고 찾게 한다. INSERT ... SELECT 한 번이며, 목적지가 이미 가진 이벤트는 상태를 그대로 둔다.

        Args:
            destination: 목적지 이름
            before: 이 시각 전 (None이면 제한 없음)
            since: 이 시각 이후 (None이면 제한 없음)
            keep: 건너뛰지 않을 (이벤트 유형, change 또는 None) 쌍
            queue_kept: 뺀 것을 빚진 행으로 넣을지

        Returns:
            datetime | None: 넣기 전에 읽은 범위 안 가장 최근 이벤트 시각, 없으면 None
        """
        destination, before, since, keep = _destination(destination), _time(before), _time(since), tuple(keep)
        with self._transaction() as conn:
            now = _clock(conn)
            newest = Database.execute(conn, _newest_event_query(before, since)).scalar_one()
            Database.execute(conn, _skip_query(destination, before, since, keep, queue_kept, now))
            return _utc(newest) if newest is not None else None

    def oldest_unclaimed(self, destination):
        """
        목적지가 행을 갖지 않은 가장 오래된 이벤트의 시각 (목적지의 reader가 찾아본 뒤에 쓰인 이벤트)

        남겨 둔 이력 전체를 읽는다.

        Args:
            destination: 목적지 이름

        Returns:
            datetime | None: 시각, 없으면 None
        """
        destination = _destination(destination)
        with self.engine.connect() as conn:
            value = Database.execute(conn, OLDEST_UNCLAIMED_QUERY, {"destination": destination}).scalar_one_or_none()
        return _utc(value) if value is not None else None

    def destination_status(self, destination, *, since=None) -> dict:
        """
        목적지 하나의 ``status()`` 행 (남겨 둔 이력 전체를 읽지 않는다)

        가졌지만 받지 않은 행(빚진 행 색인으로)과, ``since`` 이후 아직 행이 없는 이벤트를 더해 센다.

        Args:
            destination: 목적지 이름
            since: 행 없는 이벤트를 셀 시작 시각

        Returns:
            dict: 상태 행
        """
        destination, since = _destination(destination), _time(since)
        with self.engine.connect() as conn:
            owed, held, owed_oldest = Database.execute(conn, OWED_COUNTS_QUERY, {"destination": destination}).one()
            fresh, fresh_oldest = Database.execute(conn, _fresh_counts_query(destination, since)).one()
            saved = Database.first(conn, SELECT_STATUS_QUERY, {"destination": destination})
        times = [_utc(value) for value in (owed_oldest, fresh_oldest) if value is not None]
        return self._status_row(destination, dict(saved) if saved else None, owed + fresh, held,
                                min(times) if times else None)

    def deliveries(self, event_id) -> list[dict]:
        """
        이벤트 하나가 시도한 목적지마다 어떤 상태인지 (예: 시험 이벤트)

        Args:
            event_id: 이벤트 ID

        Returns:
            list[dict]: 목적지 이름순 전달 행 (destination·attempts·delivered_at·held_at·error_code·available_at)
        """
        event_id = _id(event_id)
        with self.engine.connect() as conn:
            rows = Database.rows(conn, EVENT_DELIVERIES_QUERY, {"event_id": event_id})
        for row in rows:
            for key in ("delivered_at", "held_at", "available_at"):
                row[key] = _utc(row[key]).isoformat() if row[key] is not None else None
        return sorted(rows, key=lambda row: row["destination"])

    def prune(self, *, before, short_lived_before, short_lived_types, active_since, limit=SIEM_OUTBOX_PRUNE_LIMIT) -> int:
        """
        보존 기간이 지났고 활성 목적지 모두가 받은 이벤트를 지움

        ``before``(None이면 지우지 않는다)는 모든 이벤트에, ``short_lived_before``는 ``short_lived_types``에만 적용한다.
        exporter가 ``active_since`` 전에 마지막으로 본 목적지는 없어진 것으로 본다. 활성 목적지가 없으면 나이만 본다.

        Args:
            before: 모든 이벤트의 보존 경계
            short_lived_before: 짧게 보존하는 유형의 경계
            short_lived_types: 짧게 보존하는 이벤트 유형
            active_since: 활성 목적지로 볼 마지막 보고 시각
            limit: 한 번에 지울 최대 개수 (1~100000)

        Returns:
            int: 지운 이벤트 수
        """
        _number(limit, 1, 100000)
        with self._transaction() as conn:
            active = list(Database.execute(conn, SEEN_SINCE_QUERY, {"since": active_since}).scalars())
            ids = list(Database.execute(conn, _prunable_events_query(
                before, short_lived_before, short_lived_types, active, limit)).scalars())
            if ids:
                Database.execute(conn, DELETE_DELIVERIES_QUERY, {"ids": ids})
                Database.execute(conn, DELETE_EVENTS_QUERY, {"ids": ids})
            return len(ids)
