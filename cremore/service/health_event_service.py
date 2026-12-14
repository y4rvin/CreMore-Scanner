"""
연결 상태 변화를 SIEM 이벤트로 한 번, 작업자 하나에서 발행

1. 슬롯: 모든 작업자 복제본이 유지 보수 회차마다 부르고, 설치 설정의 분 단위 슬롯으로 정확히 하나만 평가한다
2. 연결 상태: 연결마다 마지막으로 발행한 상태와 비교해 바뀐 것만 이벤트로 낸다(edge-triggered)
3. SIEM 목적지: 밀림(backlog)이 시작되거나 풀리면 이벤트를 낸다
4. 새 상태 저장

이벤트는 새 상태를 저장하기 전에 큐에 넣는다: 그 사이에 멈추면 다음 회차가 같은 변화를 같은 이벤트 ID로 다시 만들고,
발신 대기열은 사본 하나만 둔다.
"""

from __future__ import annotations

import datetime as _dt

from cremore.config import OPERATIONS_BACKLOG_AFTER as BACKLOG_AFTER
from cremore.config import OPERATIONS_EVALUATOR_INTERVAL_SECONDS as INTERVAL_SECONDS
from cremore.config import OPERATIONS_EXPORTER_SEEN_WITHIN as EXPORTER_SEEN_WITHIN
from cremore.config import (
    OPERATIONS_FAILURES_BEFORE_BACKLOG,
)
from cremore.engine.siem.event_engine import delivery_state, operational_event
from cremore.engine.siem.outbox_store import SiemOutbox
from cremore.service import health_service as health

SLOT_KEY = "operations:health-evaluation"
STATE_KEY = "operations:health-state"
STATE_FIELDS = ("auth_state", "expiry_stage", "last_status", "freshness")
_FAILED_AUTH = ("REAUTH_REQUIRED", "PERMISSION_LIMITED", "SECRET_UNAVAILABLE")
FAILURES_BEFORE_BACKLOG = OPERATIONS_FAILURES_BEFORE_BACKLOG


def exporter_active(row: dict, now) -> bool:
    """
    SIEM 내보내기가 최근(OPERATIONS_EXPORTER_SEEN_WITHIN 안)에 상태 행을 썼는지

    Args:
        row: 목적지 상태 행 (last_seen_at)
        now: 지금 시각

    Returns:
        bool: 돌고 있으면 True
    """
    seen = health.utc(row["last_seen_at"])
    return seen is not None and now - seen <= EXPORTER_SEEN_WITHIN


def backlogged(row: dict, now) -> bool:
    """
    목적지가 밀렸는지: 보류한 이벤트가 있거나, 계속 실패하거나, 이벤트 하나를 너무 오래 기다리게 했다

    Args:
        row: 목적지 상태 행 (held·consecutive_failures·oldest_pending_at)
        now: 지금 시각

    Returns:
        bool: 밀렸으면 True
    """
    oldest = health.utc(row["oldest_pending_at"])
    return bool(row["held"]) or row["consecutive_failures"] >= FAILURES_BEFORE_BACKLOG or (
        oldest is not None and now - oldest > BACKLOG_AFTER)


def _transitions(previous: dict | None, item: dict) -> list[tuple[str, str | None]]:
    """
    SOC가 들어야 할 변화마다 (이벤트 종류, 회복 전 상태)

    Args:
        previous: 마지막으로 발행한 상태 (처음이면 None)
        item: 지금 평가한 연결 상태 (auth_state·expiry_stage·last_status·freshness)

    Returns:
        list[tuple[str, str | None]]: 예: [("collection.recovered", "FAILED")], 꺼진 연결은 빈 목록
    """
    if item["auth_state"] == "DISABLED":
        return []  # 연결을 멈추는 것은 운영자의 결정이고 그 결정을 내린 곳에서 감사 기록에 남는다
    was = previous or {}
    out = []
    auth, before = item["auth_state"], was.get("auth_state")
    if auth in _FAILED_AUTH and auth != before:
        out.append(("connection.auth_failed", None))
    elif before in _FAILED_AUTH and auth in ("READY", "EXPIRING"):
        out.append(("connection.auth_recovered", None))
    # D14 뒤의 D3은 두 번째 경고다. D3 뒤의 D14는 더 늦은 만료가 기록됐다는 뜻이다
    if item["expiry_stage"] in ("D14", "D3") and item["expiry_stage"] != was.get("expiry_stage"):
        out.append(("connection.auth_expiring", None))
    status, last = item["last_status"], was.get("last_status")
    if status == "FAILED" and last != "FAILED":
        out.append(("collection.failed", None))
    elif last == "FAILED" and status in ("COMPLETE", "PARTIAL"):
        out.append(("collection.recovered", "FAILED"))
    fresh, was_fresh = item["freshness"], was.get("freshness")
    if fresh == "STALE" and was_fresh != "STALE":
        out.append(("collection.stale", None))
    elif was_fresh == "STALE" and fresh == "FRESH":
        out.append(("collection.recovered", "STALE"))
    return out


def publish(repo, settings, *, now=None, actor: str = "worker") -> dict:
    """
    슬롯마다 한 번 평가하고 변화마다 이벤트 하나를 큐에 넣는다 (모듈 설명의 1~4단계)

    Args:
        repo: Repository
        settings: cremore.config.Settings
        now: 지금 시각 (없으면 지금)
        actor: 슬롯을 잡는 주체

    Returns:
        dict: 평가했는지, 넣은 이벤트 수, 평가한 연결·목적지 수 (다른 복제본이 슬롯을 가졌으면 evaluated False)
    """
    # 1. 슬롯
    now = health.utc(now) or _dt.datetime.now(_dt.UTC)
    if not repo.claim_slot(SLOT_KEY, int(now.timestamp()) // INTERVAL_SECONDS, actor):
        return {"evaluated": False, "events": 0}
    # 2. 연결 상태
    stored = (repo.get_setting(STATE_KEY) or {}).get("value") or {}
    items = health.evaluate(repo, settings, now=now)
    states, queued = {}, 0
    for item in items:
        # AWS 계정의 S3 검사 항목(aws_scan)은 콘텐츠 연결이 아니다. 이벤트의 connection.kind=CONTENT 뜻이 바뀌지 않게
        # SIEM에는 보내지 않는다(계정 항목이 그 계정의 상태를 이미 보낸다)
        if item["key"].startswith("aws_scan:"):
            continue
        previous = stored.get(item["key"])
        changes = _transitions(previous, item)
        sequence = int((previous or {}).get("sequence", 0)) + bool(changes)
        for event_type, recovered_from in changes:
            queued += repo.record_siem_event(operational_event(
                event_type, item, previous=previous, sequence=sequence, now=now, recovered_from=recovered_from))
        states[item["key"]] = {**{field: item[field] for field in STATE_FIELDS}, "sequence": sequence}
    # 3. SIEM 목적지
    destinations = SiemOutbox(repo).status()
    for row in destinations:
        key, behind = "siem:" + row["destination"], backlogged(row, now)
        previous = stored.get(key) or {}
        was = bool(previous.get("backlogged"))
        change = ("siem.delivery_backlog" if behind and not was
                  else "siem.delivery_recovered" if was and not behind else None)
        sequence = int(previous.get("sequence", 0)) + bool(change)
        if change:
            queued += repo.record_siem_event(delivery_state(change, row, sequence=sequence, now=now))
        states[key] = {"backlogged": behind, "sequence": sequence}
    # 4. 새 상태 저장 (이벤트를 넣은 뒤)
    repo.put_setting(STATE_KEY, states, actor)
    return {"evaluated": True, "events": queued, "connections": len(items), "destinations": len(destinations)}
