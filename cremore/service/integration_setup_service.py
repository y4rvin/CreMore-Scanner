"""
연동 설정의 기능 체크 흐름: 서비스·판·기능 목록, 체크한 기능에 필요한 자격 칸·권한

1. 카탈로그: 서비스마다 받는 판과 체크할 수 있는 기능(지원하는 판·선택)
2. 권한 계산: 체크한 기능 → 잠겨 켜지는 기능·지원 안 함 → 칸마다 필요한 권한(저장하지 않는다)

자격을 넣고 확인하고 저장하는 것은 연결 설정 세션(onboarding_session_service)이 한다 — 세션 본문의 ``features``가 이 계산을 쓴다.
"""

from __future__ import annotations

from cremore.engine.onboarding import connection_catalog_engine as catalog
from cremore.engine.onboarding import feature_contract_engine as contracts
from cremore.service.service_error import ServiceError
from cremore.utils.failure import FailureReason


def _answer(function, *args):
    """계약 오류를 같은 코드의 400으로 (계약 자체가 틀린 것은 카탈로그를 불러올 때 이미 멈춘다)"""
    try:
        return function(*args)
    except (contracts.ContractError, catalog.CatalogError) as exc:
        code = str(exc) if str(exc) in ("PROVIDER_UNKNOWN", "EDITION_UNKNOWN", "FEATURE_UNKNOWN", "FEATURE_OPTION_UNKNOWN",
                                        "FEATURE_OPTION_REQUIRED") else "PROVIDER_UNKNOWN"
        raise ServiceError(FailureReason.INVALID, code) from None


def catalog_view() -> dict:
    """
    기능 체크 화면이 읽는 서비스·판·기능 목록

    Returns:
        dict: {features: [{id, use, label, label_ko}], services: [{provider, label, label_ko, category, editions, features}]}
    """
    return {"features": [{"id": fid, "use": use, "label": label, "label_ko": label_ko}
                         for fid, (use, label, label_ko) in contracts.FEATURES.items()],
            "services": [contracts.public(provider) for provider in contracts.contracts()]}


def requirements(repo, body, settings=None) -> dict:
    """
    체크한 기능에 필요한 자격 칸·권한 (저장하지 않는다)

    Args:
        repo: Repository
        body: {provider, edition, features: [기능 ID], options?: {기능 ID: {선택 이름: bool}}}
        settings: 설치 설정(지금 쓰는 칸이 없다)

    Returns:
        dict: {provider, edition, features, credentials, needs} — needs는 빈 목록

    Raises:
        ServiceError: 400 PROVIDER_UNKNOWN·EDITION_UNKNOWN·FEATURE_UNKNOWN·FEATURE_OPTION_UNKNOWN·FEATURE_OPTION_REQUIRED
    """
    body = body if isinstance(body, dict) else {}
    found = _answer(contracts.contract, body.get("provider"))
    return _answer(contracts.requirements, found, body.get("edition"), body.get("features"), body.get("options"))
