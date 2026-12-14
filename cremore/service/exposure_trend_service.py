"""
노출 현황 8주 추이의 날짜별 기록

콘솔이 자격증명 목록을 새로 계산할 때(알림 종이 모든 화면에서 주기적으로 읽는다) 그날(UTC)의 조치 필요 노출 수를 발급
서비스별로 저장한다. 8주 추이는 저장값이 있는 날은 그 값을 그대로 쓰고, 없는 날만 지금 남은 기록으로 다시 센다(추정).
지난 점을 다시 세는 대신 매주 실제 값을 저장한다.
"""

from __future__ import annotations

import logging
import threading
import time
from datetime import UTC, datetime, timedelta

from sqlalchemy.exc import SQLAlchemyError

from cremore.engine.store.exposure_trend_store import ExposureTrendStore
from cremore.service.credential_dashboard_service import open_by_provider, week_points
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

# 한 프로세스에서 이 간격 안에는 다시 쓰지 않는다(목록 캐시는 15초마다 새로 계산될 수 있다)
TREND_RECORD_SECONDS = 300
# 8주 추이의 가장 먼 점(7주 전)에 여유를 둔 보존 기간
TREND_KEEP_DAYS = 70

_LOCK = threading.Lock()
_LAST = {"repo": None, "at": None}


def record(repo, snapshot, now=None) -> None:
    """
    그날의 발급 서비스별 조치 필요 노출 수를 저장한다(같은 날은 마지막 값으로 덮어씀, TREND_RECORD_SECONDS에 한 번)

    Args:
        repo: Repository
        snapshot: 새로 계산한 자격증명 목록
        now: 지금 시각
    """
    with _LOCK:
        if _LAST["repo"] is repo and _LAST["at"] is not None and time.monotonic() - _LAST["at"] < TREND_RECORD_SECONDS:
            return
        _LAST.update(repo=repo, at=time.monotonic())
    now = now or datetime.now(UTC)
    day = now.astimezone(UTC).date()
    try:
        ExposureTrendStore(repo).save(day, open_by_provider(snapshot), now, day - timedelta(days=TREND_KEEP_DAYS))
    except SQLAlchemyError as exc:  # 기록 실패가 목록을 막으면 안 된다. 다음 간격에 다시 쓴다
        logger.warning("exposure trend record failed: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)


def recorded(repo, now) -> dict:
    """
    8주 추이 지난 점(1~7주 전) 날짜 가운데 저장값이 있는 날의 값

    Args:
        repo: Repository
        now: 대시보드의 지금 시각(지난 점은 여기서 7일씩 앞선다)

    Returns:
        dict: 날짜(UTC) → {발급 서비스: 조치 필요 노출 수}. 읽지 못하면 빈 dict(모든 지난 점을 다시 센다)
    """
    try:
        return ExposureTrendStore(repo).days({point.astimezone(UTC).date() for point in week_points(now)})
    except SQLAlchemyError as exc:
        logger.warning("exposure trend read failed: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return {}
