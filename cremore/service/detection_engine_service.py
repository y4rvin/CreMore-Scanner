"""
탐지 엔진 정보와 내장 탐지기 스위치

1. 엔진 정보: 엔진 이름·판, 수집 소스, 네트워크 검증 여부, 위험·스캔 정책, 내장 탐지기마다 켜짐과 바꾼 사람·시각
2. 탐지기 스위치: 설치 설정 잠금 안에서 값이 바뀔 때만 감사 행과 함께 저장하고, 이 프로세스의 규칙을 바로 다시 읽는다
"""

from __future__ import annotations

from cremore.config import (
    DETECTION_ENGINE_NAME,
    DETECTION_ENGINE_VERSION,
)
from cremore.engine.risk.risk_score_engine import POLICY_VERSION
from cremore.engine.scanning import verification_switch_store as verification_switch
from cremore.engine.source.collector_builder_engine import installation_mib
from cremore.engine.source.source_contract_model import SOURCE_TYPES as _SOURCE_TYPES
from cremore.service.detection_catalog_service import detector_catalog as _detector_catalog
from cremore.service.service_error import ServiceError
from cremore.utils.failure import FailureReason
from cremore.utils.time_format import isoformat as _iso


def engine_view(repo, settings) -> dict:
    """
    탐지 엔진 정보와 내장 탐지기 목록

    Args:
        repo: Repository
        settings: cremore.config.Settings

    Returns:
        dict: 엔진 이름·판·모드, 수집 소스, 네트워크 검증, 위험·스캔 정책, 탐지기 목록
    """
    from cremore.engine.detection import rule_switch_store as switches

    changed = switches.changes(repo)
    detectors = _detector_catalog(switches.disabled(repo))
    for detector in detectors:
        if detector["id"] in changed:
            detector["switched_by"] = changed[detector["id"]]["updated_by"]
            detector["switched_at"] = _iso(changed[detector["id"]]["updated_at"])
    return {
        "name": DETECTION_ENGINE_NAME,
        "display_name": "CreMore native engine",
        "version": DETECTION_ENGINE_VERSION,
        "mode": "INDEPENDENT",
        "coverage_status": "BACKEND_MANAGED",
        "detector_scope": "CATALOG_ONLY",
        "collection_sources": _SOURCE_TYPES,
        "network_verification": verification_switch.effective(settings, repo),
        "risk_policy": POLICY_VERSION,
        "scan_policy": {"max_object_size_mb": installation_mib(repo), "archives_enabled": False},
        "detectors": detectors,
    }


def switch_detector(ctx, detector_id: str, enabled: bool, actor: str) -> dict:
    """
    내장 탐지기 하나를 다음 규칙 갱신부터 스캔에서 빼거나 되돌린다

    Args:
        ctx: AppContext (탐지 엔진이 이 프로세스의 규칙을 다시 읽는다)
        detector_id: 내장 탐지기 ID
        enabled: 켤지
        actor: 바꾼 사람

    Returns:
        dict: 탐지기 ID, 켜짐, 마지막으로 바꾼 사람·시각
    """
    from cremore.engine.detection import rule_switch_store as switches
    from cremore.engine.store.installation_settings_engine import (
        locked_installation_settings,
        setting_changed,
    )

    repo = ctx.repo
    try:
        detector = switches.require_known(detector_id)
    except ValueError as exc:
        raise ServiceError(FailureReason.NOT_FOUND, str(exc)) from None
    key = switches.PREFIX + detector_id
    with locked_installation_settings(repo) as bound:
        record = bound.get_setting(key)
        changed = switches.is_on(record, default=detector.default_enabled) != enabled
        if changed:
            record = bound.put_setting(key, {"enabled": enabled}, actor)
            setting_changed(bound, actor, key, {"enabled": enabled})
    orchestrator = ctx.orchestrator
    if changed and orchestrator is not None:
        orchestrator.refresh_rules()  # 이 프로세스의 인라인 스캔은 바로, 작업자는 1분 안에 따른다
    return {"id": detector_id, "enabled": enabled, "switched_by": (record or {}).get("updated_by"),
            "switched_at": _iso((record or {}).get("updated_at"))}
