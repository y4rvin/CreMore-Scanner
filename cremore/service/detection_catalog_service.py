"""
탐지기·자격증명 유형 수명 주기 카탈로그 (읽기 전용 투영)

1. 탐지기 자격증명 유형의 분류(category)와 자격증명 목록의 네 종류(kind)
2. 내장 탐지기 목록과 자격증명 유형 목록
3. 검토한 수명 주기 의미(engine/detection/credential_semantics.json)로 만든 유형 카탈로그
"""

from __future__ import annotations

from cremore.config import DETECTION_ENGINE_NAME, DETECTION_ENGINE_VERSION
from cremore.engine.detection.detector_registry_engine import managed_definitions, scope_sources
from cremore.engine.detection.rule_catalog_engine import reviewed_semantics

_ACCOUNT_WORDS = {"PASSWORD", "PASSCODE", "PASSWD"}
# 이름에 TOKEN이 없어도 토큰인 발급 목록 유형: Slack 앱 설치는 그 워크스페이스에 봇·사용자 토큰을 낸 자리다
_TOKEN_TYPES = {"SLACK_APP_INSTALLATION"}
# 자격증명 목록이 이 SaaS·클라우드의 키를 클라우드 키로 묶는다
_CLOUD_PROVIDERS = {"aws"}
_STRATEGIES = {"labelled value (config key adjacent)": "label", "documented prefix and bounded format": "prefix",
               "documented format": "format"}


def category(credential_type: str) -> str:
    """
    탐지기의 자격증명 유형을 이름이 뜻하는 분류로 바꿈

    분류는 ``cremore.engine.detection.custom_rule_engine.CATEGORIES`` 가운데 하나다.

    Args:
        credential_type: 탐지기의 자격증명 유형 (예: 'AWS_SECRET_ACCESS_KEY')

    Returns:
        str: token·apikey·secret·account·privkey·conn·webhook·other 중 하나

    Examples:
        AWS_SECRET_ACCESS_KEY -> 'secret'
        GITHUB_TOKEN -> 'token'
        AWS_CODECOMMIT_PASSWORD -> 'account'
    """
    code = (credential_type or "").upper()
    words = set(code.split("_"))
    if code in _TOKEN_TYPES:
        return "token"
    if code.endswith("WEBHOOK") or "WEBHOOK_URL" in code:
        return "webhook"
    if "CONNECTION_STRING" in code or code.endswith("_DSN") or code in ("DB_URL", "DATABASE_URL"):
        return "conn"
    if "PRIVATE_KEY" in code or code.endswith("CERTIFICATE"):
        return "privkey"
    if words & _ACCOUNT_WORDS or code.endswith("BASIC_AUTH") or code in ("BASIC_AUTH_URL", "NEO4J_AUTH"):
        return "account"
    if code.endswith("_TOKEN") or code == "JWT":
        return "token"
    if "SECRET" in words:
        return "secret"
    if "TOKEN" in words or "PAT" in words:
        return "token"
    if words & {"KEY", "APIKEY", "KEYSTRING", "ACCOUNT"}:
        return "apikey"
    return "other"


def kind(credential_type: str, provider: str = "") -> str:
    """
    자격증명 목록의 네 종류: token, apikey(API 키와 비밀), cloud(클라우드 키), other

    Args:
        credential_type: 탐지기의 자격증명 유형
        provider: SaaS·클라우드 (예: 'aws')

    Returns:
        str: token·apikey·cloud·other 중 하나

    Examples:
        ('AWS_SECRET_ACCESS_KEY', 'aws') -> 'cloud'
        ('GITHUB_CLIENT_SECRET', 'github') -> 'apikey'
        ('PRIVATE_KEY', 'github') -> 'other'
    """
    return kind_of(category(credential_type), provider)


def kind_of(found: str, provider: str = "") -> str:
    """
    분류를 이미 아는 경우의 ``kind`` (운영자 규칙은 분류를 스스로 선언한다)

    Args:
        found: category의 분류 값 (예: 'secret')
        provider: SaaS·클라우드 (예: 'aws')

    Returns:
        str: token·apikey·cloud·other 중 하나
    """
    if (provider or "").lower() in _CLOUD_PROVIDERS and found in ("apikey", "secret", "privkey"):
        return "cloud"
    if found == "token":
        return "token"
    if found in ("apikey", "secret"):
        return "apikey"
    return "other"


def detector_catalog(disabled=None) -> list[dict]:
    """
    내장 탐지기 목록

    Args:
        disabled: 설치에서 끈 탐지기 ID 집합 (None이면 탐지기마다의 기본 켜짐을 쓴다)

    Returns:
        list[dict]: 탐지기마다 ID·이름·SaaS·클라우드·유형·분류·설명·신뢰도·키워드·전략·패턴·켜짐·유효성 확인·출처
    """
    from cremore.engine.detection.provider_verifier_engine import (
        load_default_verifiers,
        verification_support,
    )

    load_default_verifiers()
    out = []
    for d in managed_definitions():
        c = d.catalog
        out.append({
            "id": c.id,
            "name": c.name,
            "provider": c.provider,
            "credential_type": c.credential_type,
            "category": category(c.credential_type),
            "description": c.description,
            "confidence": c.confidence,
            "keywords": list(c.keywords),
            "strategy": _STRATEGIES.get(c.match_strategy, c.match_strategy),
            "patterns": [pattern.expr for pattern in d.patterns],
            "enabled": c.default_enabled if disabled is None else c.id not in disabled,
            # 유효성 확인 값(지원·로그인 필요·유료·회사 서버 주소 필요·짝 필요·미지원)과 어디로 가는지
            "verification": verification_support(c.id),
            "source_url": c.source_url,
            "provenance": c.provenance,
            "scope_sources": list(scope_sources(c.id)),
        })
    return out


def credential_types() -> list[dict]:
    """
    내장 탐지기가 찾는 자격증명 유형 목록

    Returns:
        list[dict]: 유형 이름순, 유형마다 SaaS·클라우드와 그 유형을 찾는 탐지기 수
    """
    seen: dict[str, dict] = {}
    for d in managed_definitions():
        ct = d.catalog.credential_type
        if ct not in seen:
            seen[ct] = {"credential_type": ct, "provider": d.catalog.provider,
                        "detector_count": 0}
        seen[ct]["detector_count"] += 1
    return sorted(seen.values(), key=lambda x: x["credential_type"])




def credential_type_catalog() -> dict:
    """
    대시보드의 읽기 전용 패널이 그리는 수명 주기 카탈로그

    유형은 검토한 의미 파일에 적힌 그대로다. 분류 수는 *지금* 있는 탐지기마다(대응 하나씩) 세므로 의미 파일 속
    없어진 탐지기 ID가 지원을 부풀리지 않는다: ``detectors``는 언제나 ``reviewed + ambiguous + unclassified``다.
    어댑터·실제 동작 왕복 수는 일부러 넣지 않는다. 잰 근거가 없고, 0을 넣으면 그 자체로 "지원 없음·시험 0건"을
    주장하게 된다.

    Returns:
        dict: 판·모드·평가 시각·유형·탐지기별 대응·수·호환 정보
    """

    semantics = reviewed_semantics()
    types = semantics.get("types", [])
    # ``rules``는 탐지기 ID 묶음을 분류하는데 일부는 없어진 탐지기를 가리킨다.
    # 탐지기 ID로 색인해 지금 있는 탐지기만 분류한다.
    reviewed_by_detector: dict[str, dict] = {}
    for rule in semantics.get("rules", []):
        for detector_id in rule.get("detector_ids", []):
            reviewed_by_detector[detector_id] = rule

    engine, version = DETECTION_ENGINE_NAME, DETECTION_ENGINE_VERSION
    mappings: list[dict] = []
    tally = {"REVIEWED": 0, "AMBIGUOUS": 0, "UNCLASSIFIED": 0}
    for d in managed_definitions():
        cat = d.catalog
        reviewed = reviewed_by_detector.get(cat.id)
        status = (reviewed or {}).get("classification_status", "UNCLASSIFIED")
        if status not in tally:
            status = "UNCLASSIFIED"
        tally[status] += 1
        mappings.append({
            "engine": engine, "engine_version": version, "detector_id": cat.id,
            "credential_type": cat.credential_type, "provider": cat.provider,
            "classification_status": status,
            "candidate_type_ids": (reviewed or {}).get("candidate_type_ids", []),
            "basis": (reviewed or {}).get("basis", "NO_REVIEWED_MAPPING"),
            "registration": "BUILT_IN",
        })

    reviewed_at = [s.get("reviewed_at") for t in types for s in t.get("sources", []) if s.get("reviewed_at")]
    evaluated_at = (max(reviewed_at) + "T00:00:00Z") if reviewed_at else None
    return {
        "revision": semantics.get("revision", ""),
        "mode": "SHADOW",
        "evaluated_at": evaluated_at,
        "coverage": "PARTIAL_SEMANTICS",
        "counts_scope": "SHARED_SEMANTICS_READ_PATH",
        "types": types,
        "mappings": mappings,
        "counts": {
            "detectors": len(mappings),
            "reviewed_mappings": tally["REVIEWED"],
            "ambiguous_mappings": tally["AMBIGUOUS"],
            "unclassified_mappings": tally["UNCLASSIFIED"],
            "reviewed_types": len(types),
        },
        "compatibility": {"engine": engine, "engine_version": version, "coverage": "NOT_ENUMERATED"},
    }
