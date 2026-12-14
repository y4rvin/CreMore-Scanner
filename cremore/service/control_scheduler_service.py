"""
제어면 스케줄러

cremore-api 안의 스레드 하나가 시간 트리거(ControlCore.tick)를 돌린다. 제어부가 여러 대면 PostgreSQL advisory
lock을 잡은 하나만 리더가 된다. 리더는 잠금을 잡은 세션을 바퀴마다 확인하고, 세션이 끊기면 잠금을 내려놓고 다시
뽑는다. tick의 각 트리거는 멱등하므로 리더가 바뀌어도 두 번 반영되지 않는다.
"""

from __future__ import annotations

import logging
import threading

from sqlalchemy import text

from cremore.config import (
    CONTROL_SCHEDULER_LEASE_KEY,
    CONTROL_SCHEDULER_LEASE_NAMESPACE,
    CONTROL_SCHEDULER_SECONDS,
)

logger = logging.getLogger(__name__)
_ARGS = {"ns": CONTROL_SCHEDULER_LEASE_NAMESPACE, "key": CONTROL_SCHEDULER_LEASE_KEY}
LOCK = text("SELECT pg_try_advisory_lock(:ns, :key)")
UNLOCK = text("SELECT pg_advisory_unlock(:ns, :key)")


def run(engine, svc, *, every: float = CONTROL_SCHEDULER_SECONDS, stop: threading.Event | None = None) -> None:
    """
    리더가 되면 every초마다 tick, 아니면 every초 뒤 다시 뽑기(stop이 설정될 때까지)

    Args:
        engine: SQLAlchemy 엔진(잠금 세션용)
        svc: ControlCore
        every: 바퀴 간격(초)
        stop: 멈출 신호(시험)
    """
    stop = stop or threading.Event()
    while not stop.is_set():
        try:
            with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as session:
                if session.execute(LOCK, _ARGS).scalar():
                    try:
                        while not stop.is_set():
                            session.execute(text("SELECT 1"))  # 잠금 세션이 살아 있어야 리더다
                            out = svc.tick()
                            if any(out.values()):
                                logger.info("control scheduler: %s", {k: v for k, v in out.items() if v})
                            stop.wait(every)
                    finally:
                        session.execute(UNLOCK, _ARGS)
        except Exception as exc:  # noqa: BLE001  스케줄러는 멈추지 않는다(다음 바퀴에 다시 뽑는다)
            logger.warning("control scheduler: %s", type(exc).__name__)
        stop.wait(every)


def start(app) -> threading.Thread:
    """API 앱의 제어면 공통 바탕으로 스케줄러 스레드 시작"""
    from cremore.service.control_app_service import service_for

    thread = threading.Thread(target=run, args=(app.state.context.repo.engine, service_for(app)),
                              name="control-scheduler", daemon=True)
    thread.start()
    return thread
