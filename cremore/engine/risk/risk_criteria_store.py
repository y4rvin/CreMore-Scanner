"""
회사의 위험도 기준을 설치 설정에서 읽음

1. 키 risk_criteria(행이 없으면 기본 기준)
2. 저장 값이 틀렸으면(손으로 고친 DB 등) 기본 기준으로 읽는다 — 기본은 제품 기준이라 더 느슨해지지 않는다. 같은 틀린 값의
   경고는 프로세스마다 한 번만 남긴다
3. 판정 방식이 넷이던 판의 저장 값은 둘 중 하나로 읽는다(조건 규칙 먼저·둘 중 높은 등급 → 조건 규칙으로). 요청에서는
   이 두 값을 받지 않는다(RISK_MODE)
"""

from __future__ import annotations

import json
import logging

from cremore.engine.risk import risk_score_engine as risk

logger = logging.getLogger(__name__)

KEY = "risk_criteria"
_WARNED: set[str] = set()


def from_value(value) -> tuple[risk.Criteria, bool]:
    """
    저장 값을 기준으로 읽음

    Args:
        value: 설치 설정 행의 값(없으면 None)

    Returns:
        tuple: (기준, 저장 값을 그대로 썼는지 — 틀려서 기본으로 읽었으면 False)
    """
    if isinstance(value, dict) and value.get("mode") in risk.OLD_MODES:
        value = {**value, "mode": risk.OLD_MODES[value["mode"]]}
    try:
        return risk.criteria_from(value), True
    except ValueError as exc:
        mark = json.dumps(value, sort_keys=True, default=str)
        if mark not in _WARNED:
            _WARNED.add(mark)
            logger.warning("stored risk criteria ignored: %s", exc)
        return risk.DEFAULT_CRITERIA, False


def criteria(repo) -> risk.Criteria:
    """
    지금 적용되는 위험도 기준

    Args:
        repo: 저장소(get_setting)

    Returns:
        Criteria: 저장된 기준, 없거나 틀리면 기본
    """
    row = repo.get_setting(KEY)
    return from_value(row["value"] if row else None)[0]
