"""
제어면 공통 바탕

관리 API가 함께 쓰는 것만 둔다: 저장소와 설정, 시각, 지문 키, 감사(+SIEM 대기열), 주기 작업

1. tick: 시간 트리거 한 번. 항목이 빠지면 오류 없이 조용히 멈추므로 항목별 호출 시험을 둔다
"""

from __future__ import annotations

import datetime as dt
import uuid
from collections.abc import Callable

from cremore.engine.model.domain_model import FindingEvent

# 감사 이름 → 발신 이벤트(전달은 SIEM 대기열)
EVENT_OF_AUDIT = {
    "risk_criteria.changed": "risk_criteria.changed",
}


class ControlCore:
    """
    제어면 공통 바탕

    Args:
        repo: CreMore 저장소(감사·발견 조회)
        settings: 설정
        store: ControlStore
        clock: 지금 시각 함수(시험은 시각을 정해 넣는다)
    """

    def __init__(self, repo, settings, store, *, clock: Callable[[], dt.datetime] | None = None) -> None:
        self.repo, self.settings, self.store = repo, settings, store
        self._clock = clock or (lambda: dt.datetime.now(dt.UTC))

    def now(self) -> dt.datetime:
        """지금 시각(UTC)"""
        return self._clock()

    # 키 ---------------------------------------------------------------------------------------------------------
    def _root(self) -> bytes:
        key = self.settings.fingerprint_key_bytes
        if not key:
            raise RuntimeError("FINGERPRINT_KEY is required")
        return key

    # 감사 -------------------------------------------------------------------------------------------------------
    def audit(self, conn, target_type: str, target_id, actor: str, event: str, *, from_status: str | None = None,
              to_status: str | None = None, note: str | None = None) -> None:
        """감사 행 하나(같은 트랜잭션, ID만 넣는다). 발신 이벤트 대상이면 SIEM 대기열에도 같은 트랜잭션으로 넣는다"""
        saved = self.repo.audit_store().append(conn, FindingEvent(
            target_type=target_type, target_id=target_id, actor=actor, event_type=event,
            from_status=from_status, to_status=to_status, note=note))
        kind = EVENT_OF_AUDIT.get(event)
        if kind:
            from cremore.engine.siem.event_engine import control_event
            from cremore.engine.store.event_outbox_store import EventOutboxStore

            EventOutboxStore(self.store.engine, record_event=None).enqueue(conn, control_event(
                kind, audit_id=getattr(saved, "id", None) or uuid.uuid4(),
                target_type=target_type, target_id=target_id, from_status=from_status, to_status=to_status,
                now=self.now()))

    # 스케줄러 ------------------------------------------------------------------------------------------------------
    def tick(self) -> dict:
        """
        시간 트리거 한 번. 리더 하나만 부른다(advisory lock)

        Returns:
            dict: 처리 수
        """
        out = {}
        from cremore.service import server_identity_service

        # 서버 기본 신원(AWS Roles Anywhere 수집 쪽·GCP X.509 연합)으로 임시 자격을 한 번 받아 보고 결과를 남긴다(6시간에 한 번, 설치 진단이 읽는다)
        out["server_identity"] = server_identity_service.probe_tick(self)
        return out
