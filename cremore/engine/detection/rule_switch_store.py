"""
설치의 탐지기 스위치 (명시적으로 켜야 하는 내장 규칙 포함)

탐지기 선택은 저마다 별도의 설치 설정(``detection_detector:<id>``)이라 동시에 바꿔도 서로를 덮어쓰지 않는다. 기본으로
꺼진 규칙은 명시적으로 켜야 한다. 스캔 엔진은 다음 규칙 갱신(worker는 1분마다 갱신)부터 꺼진 탐지기를 빼고, 그러면
detection digest도 바뀌어 캐시한 결과·값 비교·고객 쪽 해시 도구가 새 정책을 따른다. 꺼진 탐지기가 찾았던 노출은 이후
스캔에서 제거됨으로 표시하지 않는다.
"""

from __future__ import annotations

import logging
from functools import cache

from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

PREFIX = "detection_detector:"


@cache
def _catalog():
    """내장 탐지기 ID -> 카탈로그 항목 (한 번만 만든다)"""
    from cremore.engine.detection.detector_registry_engine import managed_definitions

    return {definition.catalog.id: definition.catalog for definition in managed_definitions()}


@cache
def _default_off() -> frozenset[str]:
    """기본으로 꺼진 내장 탐지기 ID"""
    return frozenset(detector_id for detector_id, entry in _catalog().items() if not entry.default_enabled)


def disabled(repo) -> frozenset[str]:
    """
    지금 꺼진 탐지기 ID

    저장한 스위치가 있으면 그것을, 없으면 카탈로그 기본값(default_enabled)을 따른다.

    Args:
        repo: 저장소

    Returns:
        frozenset[str]: 꺼진 내장 탐지기 ID
    """
    overrides = {row["key"][len(PREFIX):]: enabled for row in repo.list_settings(PREFIX)
                 if isinstance(enabled := (row.get("value") or {}).get("enabled"), bool)}
    defaults = _default_off()
    return frozenset(detector_id for detector_id in _catalog()
                     if not overrides.get(detector_id, detector_id not in defaults))


def changes(repo) -> dict:
    """
    한 번이라도 스위치를 바꾼 탐지기의 기록

    Args:
        repo: 저장소

    Returns:
        dict: {탐지기 ID: {enabled, updated_by, updated_at}}
    """
    return {row["key"][len(PREFIX):]: {"enabled": (row.get("value") or {}).get("enabled") is not False,
                                        "updated_by": row.get("updated_by"), "updated_at": row.get("updated_at")}
            for row in repo.list_settings(PREFIX)}


def require_known(detector_id: str):
    """
    알려진 내장 탐지기인지 확인

    Args:
        detector_id: 탐지기 ID

    Returns:
        CatalogEntry: 그 탐지기의 카탈로그 항목

    Raises:
        ValueError: DETECTOR_UNKNOWN
    """
    try:
        return _catalog()[detector_id]
    except KeyError:
        logger.debug("require_known: operation could not complete", exc_info=True, extra=STACK_ONLY)
        raise ValueError("DETECTOR_UNKNOWN") from None


def is_on(record, *, default=True) -> bool:
    """
    저장한 스위치가 카탈로그 기본값을 덮어쓴 결과로 탐지기가 켜져 있는지

    Args:
        record: 저장한 설정 행 (없으면 None)
        default: 스위치가 없을 때의 카탈로그 기본값

    Returns:
        bool: 저장한 enabled(없으면 default)가 False가 아니면 True
    """
    return ((record or {}).get("value") or {}).get("enabled", default) is not False
