"""관리 화면의 내장 탐지기 레지스트리.

1. 공통 룰과 소스 전용 룰을 하나의 관리 목록으로 제공한다.
2. 전용 룰의 적용 범위를 공개하되 공통 스캐너의 기본 룰 집합은 넓히지 않는다.
3. 숨긴 규칙(HIDDEN_RULE_IDS)은 목록에 없다 — 엔진은 늘 켠 채로 쓰고 그 결과는 저장 전에 버린다.
"""

from cremore.engine.detection.rule_catalog_engine import HIDDEN_RULE_IDS, builtin_definitions
from cremore.engine.detection.slack_message_rule_engine import slack_message_definitions
from cremore.engine.detection.slack_rule_engine import slack_definitions


def managed_definitions():
    """설치에서 확인하고 켜고 끌 수 있는 내장 룰을 반환한다.

    Returns:
        list[Definition]: 공통 룰과 Slack 실시간 전용 룰(숨긴 규칙 제외). 실제 스캐너 구성과는 구별한다.
    """
    unique = {}
    for definition in builtin_definitions() + slack_definitions() + slack_message_definitions():
        if definition.catalog.id not in HIDDEN_RULE_IDS:
            unique.setdefault(definition.catalog.id, definition)
    return list(unique.values())


def scope_sources(detector_id: str) -> tuple[str, ...]:
    """탐지기의 소스 한정을 반환한다.

    Args:
        detector_id: 관리 목록의 내장 탐지기 ID.

    Returns:
        tuple[str, ...]: Definition에 소스 한정이 있으면 그 목록, Slack 전용이면 ('slack',), 그 밖(숨긴 규칙 포함)이면 빈 튜플.
    """
    if detector_id in HIDDEN_RULE_IDS:
        return ()
    for d in builtin_definitions():
        if d.catalog.id == detector_id:
            return tuple(d.sources)
    return ("slack",) if any(d.catalog.id == detector_id
                            for d in slack_definitions() + slack_message_definitions()) else ()
