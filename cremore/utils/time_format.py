"""
시각 헬퍼

1. 지금 시각(UTC, 시간대 포함)
2. 시각을 ISO 8601 문자열로
"""

from __future__ import annotations

import datetime as _dt


def utc(value: _dt.datetime) -> _dt.datetime:
    """시간대가 없는 저장 시각은 UTC로 해석하고 나머지는 UTC로 변환한다.

    Args:
        value: 정규화할 시각.

    Returns:
        datetime: UTC 시간대가 붙은 같은 시각.
    """
    return value.replace(tzinfo=_dt.UTC) if value.tzinfo is None else value.astimezone(_dt.UTC)


def utc_now() -> _dt.datetime:
    """
    지금 시각

    Returns:
        datetime: UTC 시간대가 붙은 현재 시각
    """
    return _dt.datetime.now(_dt.UTC)


def isoformat(value) -> str | None:
    """
    시각을 ISO 8601 문자열로 바꿈

    Args:
        value: datetime·date 또는 None

    Returns:
        str | None: ISO 문자열, 값이 없거나 시각이 아니면 None

    Examples:
        datetime(2026, 10, 17, tzinfo=UTC) -> '2026-10-17T00:00:00+00:00'
    """
    return value.isoformat() if value is not None and hasattr(value, "isoformat") else None
