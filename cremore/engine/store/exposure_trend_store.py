"""노출 현황 8주 추이의 날짜별 기록(exposure_trend_days) 읽기·쓰기"""

from __future__ import annotations

from datetime import date, datetime

from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert as pg_insert

from cremore.engine.store.schema import exposure_trend_days

_INSERT_TREND_DAY = pg_insert(exposure_trend_days)
# 같은 날은 마지막으로 잰 값으로 덮어쓴다
UPSERT_TREND_DAY_QUERY = _INSERT_TREND_DAY.on_conflict_do_update(
    index_elements=[exposure_trend_days.c.day],
    set_={"open_by_provider": _INSERT_TREND_DAY.excluded.open_by_provider,
          "measured_at": _INSERT_TREND_DAY.excluded.measured_at})


class ExposureTrendStore:
    """날짜별 조치 필요 노출 수"""

    def __init__(self, repo):
        self.engine = repo.engine

    def save(self, day: date, counts: dict[str, int], measured_at: datetime, keep_from: date) -> None:
        """
        그날의 값을 쓰고 보존 기간이 지난 날을 지운다 (한 트랜잭션)

        Args:
            day: 잰 날(UTC)
            counts: 발급 서비스 → 조치 필요 노출 수
            measured_at: 잰 시각
            keep_from: 이 날보다 앞선 기록은 지운다
        """
        with self.engine.begin() as conn:
            conn.execute(UPSERT_TREND_DAY_QUERY, {"day": day, "open_by_provider": counts, "measured_at": measured_at})
            conn.execute(delete(exposure_trend_days).where(exposure_trend_days.c.day < keep_from))

    def days(self, days) -> dict[date, dict[str, int]]:
        """
        주어진 날들 가운데 기록이 있는 날의 값

        Args:
            days: 날짜들

        Returns:
            dict: 날짜 → {발급 서비스: 조치 필요 노출 수}
        """
        with self.engine.connect() as conn:
            rows = conn.execute(select(exposure_trend_days.c.day, exposure_trend_days.c.open_by_provider)
                                .where(exposure_trend_days.c.day.in_(sorted(days)))).all()
        return {row.day: dict(row.open_by_provider or {}) for row in rows}
