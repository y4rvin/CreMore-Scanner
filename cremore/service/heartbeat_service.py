"""
SOC와 바깥 감시가 볼 수 있는 생존 신호: 작업자 신호와 platform.heartbeat

1. 작업자마다 유지 보수 회차마다 자기 신호를 기록한다(beat)
2. 주기마다 복제본 하나가 platform.heartbeat 이벤트를 큐에 넣는다(publish)

그래서 그 이벤트를 더 받지 못한 SIEM은 CreMore나 그 DB나 내보내기가 멈췄다는 것을 안다. CreMore가 자기 죽음을 스스로
알릴 필요가 없다.
"""

from __future__ import annotations

import datetime as _dt
import socket

from cremore import __version__
from cremore.config import HEARTBEAT_ALIVE_WITHIN as ALIVE_WITHIN
from cremore.config import HEARTBEAT_RETAIN as RETAIN
from cremore.config import OPERATIONS_HEARTBEAT_MINUTES
from cremore.engine.siem.event_engine import platform_heartbeat
from cremore.service.health_service import utc

WORKER_PREFIX = "operations:worker:"
SLOT_KEY = "operations:heartbeat"


def beat(repo, worker_id: str, started_at, *, now=None, role: str = "mixed") -> None:
    """
    작업자 하나의 생존 신호 기록 (호스트·판·시작 시각·신호 시각)

    Args:
        repo: Repository
        worker_id: 작업자 ID
        started_at: 작업자 시작 시각
        now: 지금 시각 (없으면 지금)
        role: 실행 역할
    """
    now = utc(now) or _dt.datetime.now(_dt.UTC)
    repo.put_setting(WORKER_PREFIX + worker_id, {
        "worker_id": worker_id, "role": role, "host": socket.gethostname()[:64], "version": __version__,
        "started_at": utc(started_at).isoformat(), "beat_at": now.isoformat()}, "worker")


def workers(repo, *, now=None) -> list[dict]:
    """
    보관 기간 안에 본 작업자, 최근 신호부터

    재시작으로 바뀐 작업자는 뺀다: 신호가 끊긴 작업자 뒤에 같은 역할의 작업자가 새로 시작해 살아 있으면 그 작업자로 대체된
    것이다(작업자 ID는 프로세스마다 새로 — api·worker를 한 번 재시작하면 "응답 중인 작업 서비스 1/2"가 하루 남았다). 살아 있는
    작업자가 시작한 뒤에 끊긴 작업자(같이 돌던 다른 복제본)는 그대로 남아 응답 없음으로 보인다.

    Args:
        repo: Repository
        now: 지금 시각 (없으면 지금)

    Returns:
        list[dict]: 작업자 신호와 살아 있는지(alive: HEARTBEAT_ALIVE_WITHIN 안에 신호가 있었는지)
    """
    now = utc(now) or _dt.datetime.now(_dt.UTC)
    rows = []
    for record in repo.list_settings(WORKER_PREFIX):
        value = dict(record["value"] or {})
        beat_at = utc(value.get("beat_at"))
        value["alive"] = beat_at is not None and now - beat_at <= ALIVE_WITHIN
        rows.append((value, beat_at))
    fresh = [(row.get("role"), utc(row.get("started_at"))) for row, _ in rows if row["alive"]]
    kept = [row for row, beat_at in rows if row["alive"] or not any(
        role == row.get("role") and started is not None and (beat_at is None or started >= beat_at) for role, started in fresh)]
    return sorted(kept, key=lambda row: row.get("beat_at") or "", reverse=True)


def queue(repo, *, now=None, summary=None) -> dict:
    """
    작업 대기열 요약

    Args:
        repo: Repository
        now: 지금 시각 (없으면 지금)
        summary: 이미 읽은 대기열 요약 또는 None

    Returns:
        dict: 기다리는 작업 수와 가장 오래 기다린 작업의 대기 초 (없으면 None)
    """
    now = utc(now) or _dt.datetime.now(_dt.UTC)
    summary = repo.job_queue_summary() if summary is None else summary
    oldest = utc(summary["oldest_queued_at"])
    job_id = summary.get("oldest_queued_id")
    return {"queued": summary["queued"],
            "oldest_queued_seconds": max(0, int((now - oldest).total_seconds())) if oldest else None,
            "oldest_queued_id": str(job_id) if job_id else None, "cancelling": summary.get("cancelling", 0)}


def publish(repo, settings, *, now=None, actor: str = "worker") -> bool:
    """
    모든 복제본을 통틀어 이번 주기의 platform.heartbeat를 한 번 큐에 넣는다 (오래된 작업자 신호도 지운다)

    Args:
        repo: Repository
        settings: cremore.config.Settings (OPERATIONS_HEARTBEAT_MINUTES)
        now: 지금 시각 (없으면 지금)
        actor: 슬롯을 잡는 주체

    Returns:
        bool: 이 호출이 넣었는지 (다른 복제본이 슬롯을 가졌으면 False)
    """
    now = utc(now) or _dt.datetime.now(_dt.UTC)
    interval = OPERATIONS_HEARTBEAT_MINUTES * 60
    slot = int(now.timestamp()) // interval
    # 주기도 키에 들어간다: 주기를 줄이거나 늘리면 새 카운터가 시작된다
    if not repo.claim_slot(f"{SLOT_KEY}:{interval}", slot, actor):
        return False
    repo.delete_settings_before(WORKER_PREFIX, now - RETAIN)
    waiting = queue(repo, now=now)
    repo.record_siem_event(platform_heartbeat(
        now=now, slot=slot, interval_seconds=interval,
        workers_alive=sum(row["alive"] for row in workers(repo, now=now)),
        queued_jobs=waiting["queued"], oldest_queued_seconds=waiting["oldest_queued_seconds"]))
    return True
