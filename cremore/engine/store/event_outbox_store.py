"""
증거를 만든 같은 트랜잭션에서 SIEM 내보내기를 발신 대기열(siem_events)에 넣음

이벤트에 설치 ID를 찍고, 같은 event_id는 한 번만 넣으며, 딸린 감사 행은 같은 트랜잭션에서 함께 기록한다.
"""

from __future__ import annotations

import datetime as _dt
import uuid
from collections.abc import Callable

from sqlalchemy import (
    Connection,
    bindparam,
    delete,
)
from sqlalchemy.dialects.postgresql import insert as pg_insert

from cremore.engine.model.domain_model import (
    FindingEvent,
)
from cremore.engine.siem.event_engine import (
    stamped,
)
from cremore.engine.store.configuration_store import ConfigurationStore
from cremore.engine.store.schema import (
    siem_deliveries,
    siem_events,
)
from cremore.utils.database import Database

# finding_id 고유 열은 finding.created만 가진다. 다른 이벤트는 payload로 finding을 가리킨다.
# psycopg의 rowcount가 -1이어도 RETURNING은 동작한다.
QUEUE_SIEM_EVENT_QUERY = (
    pg_insert(siem_events)
    .values(
        event_id=bindparam("event_id"),
        finding_id=None,
        occurred_at=bindparam("occurred_at"),
        payload=bindparam("payload"),
    )
    .on_conflict_do_nothing(index_elements=[siem_events.c.event_id])
    .returning(siem_events.c.event_id)
)
_AUDIT_INSERT_QUERY = pg_insert(siem_events).values(
    event_id=bindparam("event_id"), finding_id=None,
    occurred_at=bindparam("occurred_at"), payload=bindparam("payload"))
_EXISTING_EVENT_TYPE = siem_events.c.payload["event_type"].as_string()
QUEUE_VERIFIED_AUDIT_QUERY = _AUDIT_INSERT_QUERY.on_conflict_do_update(
    index_elements=[siem_events.c.event_id],
    set_={"finding_id": None, "occurred_at": _AUDIT_INSERT_QUERY.excluded.occurred_at,
          "payload": _AUDIT_INSERT_QUERY.excluded.payload},
    where=(_EXISTING_EVENT_TYPE.is_distinct_from("audit.chain_anchor")
           & _EXISTING_EVENT_TYPE.is_distinct_from("audit.action")),
).returning(siem_events.c.event_id)
DELETE_PREEMPTED_AUDIT_DELIVERIES_QUERY = delete(siem_deliveries).where(
    siem_deliveries.c.event_id == bindparam("event_id"))


class EventOutboxStore:
    """증거를 만든 같은 트랜잭션에서 SIEM 내보내기를 발신 대기열에 넣는 저장소"""

    def __init__(
        self, engine, *, record_event: Callable[[Connection, FindingEvent], FindingEvent]
    ) -> None:
        """감사 기록 콜백은 넘겨 준 트랜잭션으로 추가해야 한다."""
        self.engine = engine
        self.record_event = record_event

    def enqueue(self, conn, event) -> bool:
        """
        SIEM 이벤트를 설치 ID로 찍어 발신 대기열에 넣음(같은 event_id는 한 번만, 넣었으면 True)

        Args:
            conn: 열려 있는 트랜잭션의 Connection
            event: SIEM 이벤트 dict (event_id·occurred_at 필수)

        Returns:
            bool: 새로 넣었으면 True, 이미 있던 event_id면 False
        """
        event = stamped(event, ConfigurationStore(self.engine).ensure_installation_id(conn))
        return (
            Database.execute(
                conn,
                QUEUE_SIEM_EVENT_QUERY,
                {
                    "event_id": uuid.UUID(event["event_id"]),
                    "occurred_at": _dt.datetime.fromisoformat(event["occurred_at"]),
                    "payload": event,
                },
            ).scalar_one_or_none()
            is not None
        )

    def record_siem_event(self, event: dict, audit: FindingEvent | None = None) -> bool:
        """
        운영 SIEM 이벤트 하나를 한 번만 대기열에 넣음(같은 event_id는 두 번 넣지 않는다)

        audit를 주면 지금 넣은 이벤트와 함께 커밋한다.

        Args:
            event: SIEM 이벤트 dict
            audit: 함께 남길 감사 행

        Returns:
            bool: 새로 넣었으면 True
        """
        with self.engine.begin() as conn:
            queued = self.enqueue(conn, event)
            if queued and audit is not None:
                self.record_event(conn, audit)
            return queued

    def record_audit_anchor(self, event: dict) -> bool:
        """신뢰한 anchor만 예약 ID를 선점한 일반 이벤트와 그 전달 상태를 교체한다.

        Args:
            event: 전역 검증기가 만든 audit.chain_anchor 이벤트.

        Returns:
            bool: 저장했으면 True, 같은 ID의 기존 anchor를 보존했으면 False.
        """
        if event.get("event_type") != "audit.chain_anchor":
            raise ValueError("AUDIT_ANCHOR_EVENT_REQUIRED")
        with self.engine.begin() as conn:
            return self.enqueue_audit(conn, event)

    def enqueue_audit(self, conn, event: dict) -> bool:
        """예약 감사 ID를 선점한 일반 payload만 교체하고 기존 감사 기록은 보존한다.

        Args:
            conn: 호출자의 감사 트랜잭션.
            event: 제어 봉인기가 만든 audit.action 또는 audit.chain_anchor 이벤트.

        Returns:
            bool: 새 감사 payload를 저장했으면 True.
        """
        if event.get("event_type") not in ("audit.action", "audit.chain_anchor"):
            raise ValueError("AUDIT_EXPORT_EVENT_REQUIRED")
        event = stamped(event, ConfigurationStore(self.engine).ensure_installation_id(conn))
        event_id = uuid.UUID(event["event_id"])
        saved = Database.execute(conn, QUEUE_VERIFIED_AUDIT_QUERY, {
            "event_id": event_id, "occurred_at": _dt.datetime.fromisoformat(event["occurred_at"]),
            "payload": event,
        }).scalar_one_or_none() is not None
        if saved:
            # 먼저 전달된 가짜 이벤트의 영수증이 진짜 감사 이벤트의 전달을 막지 않게 한다.
            Database.execute(conn, DELETE_PREEMPTED_AUDIT_DELIVERIES_QUERY, {"event_id": event_id})
        return saved
