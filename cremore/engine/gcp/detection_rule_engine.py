"""
GCP 서비스 계정 JSON 키·Google API 키·Google OAuth 클라이언트 비밀 탐지 규칙

1. 규칙: type이 service_account인 평평한 JSON 객체를 찾고, 서비스 계정 키 문서로 읽히며 개인키가 실제 키로 읽힐 때만 받는다
   (정규화가 값을 개인키 PEM으로 바꾼다 — 지문·공개키 지문은 그 PEM으로 낸다)
2. 발급자 비교 재료: 개인키에서 계산한 공개키 지문. 수집한 사용자 관리 키의 공개키 지문과 같으면 같은 키다
3. 같은 키를 일반 개인키 규칙(PRIVATE_KEY)도 JSON 이스케이프 표기 그대로 잡는다. 그 표기의 지문을 내 두어 탐지 엔진이 같은
   객체의 중복 결과를 버리게 한다(지문만, 키 문서 본문은 남기지 않는다)
일치는 키가 지금 살아 있다는 뜻이 아니다. 키 ID(private_key_id)는 글에 적힌 값일 뿐이라 대조에 쓰지 않는다
4. Google API 키(AIza 앞머리 39자)와 OAuth 클라이언트 비밀(GOCSPX- 앞머리 35자)은 모양만 본다. API 키는 Firebase 설정처럼
   앱에 넣도록 만든 키도 같은 모양이라, 일치는 키가 비밀이라는 뜻도 제한이 없다는 뜻도 아니다(제한은 발급 쪽에서 본다)
"""

from __future__ import annotations

import json

from cremore.engine.detection import fingerprint_engine
from cremore.engine.detection.detection_model import CatalogEntry, Definition, PatternDef
from cremore.engine.detection.public_key_engine import private_key_links
from cremore.engine.gcp.service_account_engine import GcpError, credential

RULE_ID = "gcp-service-account-key-json-v1"
CREDENTIAL_TYPE = "GCP_SERVICE_ACCOUNT_KEY"
API_KEY_RULE_ID = "gcp-api-key-v1"
API_KEY_CREDENTIAL_TYPE = "GCP_API_KEY"
OAUTH_SECRET_RULE_ID = "google-oauth-client-secret-v1"
OAUTH_SECRET_CREDENTIAL_TYPE = "GOOGLE_OAUTH_CLIENT_SECRET"


def material(value: bytes) -> bytes:
    """
    일치한 JSON 문서에서 검증한 개인키 PEM

    Args:
        value: 일치한 JSON 객체 바이트

    Returns:
        bytes: 개인키 PEM(앞뒤 공백 없이), 키 문서가 아니거나 키가 읽히지 않으면 빈 바이트(일치를 버린다)
    """
    try:
        pem = credential(value.decode("utf-8"))["private_key"].strip()
    except (GcpError, UnicodeError):
        return b""
    return pem.encode("utf-8") if private_key_links(pem) else b""


def issuer_facts(facts: dict, secret: bytes, _whole: bytes, _key: bytes) -> None:
    """발급자 비교 재료에 개인키의 공개키 지문(links)을 더함"""
    facts["links"] = private_key_links(secret.decode("utf-8"))


def escaped_fingerprint(secret: bytes, key: bytes | None) -> str:
    """같은 PEM을 JSON 문자열 안의 표기(줄바꿈이 \\n)로 낸 지문: 일반 개인키 규칙이 그 표기로 낸 결과와 같다"""
    return fingerprint_engine.fingerprint(json.dumps(secret.decode("utf-8"))[1:-1].encode("utf-8"), key=key)


def definitions() -> list[Definition]:
    """
    GCP 규칙 3개

    Returns:
        list[Definition]: Google API 키, OAuth 클라이언트 비밀, 서비스 계정 JSON 키 규칙
    """
    from cremore.engine.detection.rule_catalog_engine import prefix_detector

    return [prefix_detector(
        API_KEY_RULE_ID, "Google API key", "gcp", API_KEY_CREDENTIAL_TYPE, ("aiza",), r"AIza[0-9A-Za-z_-]{35}",
        "https://docs.cloud.google.com/docs/authentication/api-keys",
        description="A 39-character Google API key. Keys meant to ship in apps (Firebase) share the format; "
                    "detection does not read the key's API or application restrictions.",
    ), prefix_detector(
        OAUTH_SECRET_RULE_ID, "Google OAuth client secret", "gcp", OAUTH_SECRET_CREDENTIAL_TYPE, ("gocspx-",),
        r"GOCSPX-[0-9A-Za-z_-]{28}",
        "https://developers.google.com/identity/protocols/oauth2",
        description="A Google OAuth 2.0 client secret with the GOCSPX- prefix. The client ID is not captured.",
    ), Definition(
        catalog=CatalogEntry(
            id=RULE_ID, name="GCP service account JSON key", provider="gcp", credential_type=CREDENTIAL_TYPE,
            description="A service_account JSON document whose private key parses; issuer binding needs the key inventory.",
            keywords=("service_account", "private_key"), match_strategy="bounded JSON and private-key validation",
            source_url="https://docs.cloud.google.com/iam/docs/keys-create-delete"),
        patterns=(PatternDef(expr=r'(?P<secret>\{[^{}]*"type"\s*:\s*"service_account"[^{}]*\})', secret_group="secret"),),
        normalize=material, detector_name="CreMoreNativeGcpServiceAccountKey")]
