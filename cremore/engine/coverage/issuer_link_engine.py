"""
노출 자격증명과 발급자 인벤토리 항목의 정확한 연결(양쪽이 같은 키를 가리킬 때만)

키는 '<metadata SaaS·클라우드>:<종류>:<...>' 모양이고, 첫 구간은 그 키를 가질 수 있는 인벤토리 SaaS·클라우드
(cremore.engine.coverage.provider_registry_engine)다. 키가 같으면 같은 자격증명이다. SaaS·클라우드는 자격증명 하나를
식별하는 근거(발견 토큰에 대해 자기 API가 돌려준 토큰 ID, 발견 개인키에서 계산한 공개키 지문, GitHub PAT는 발견
토큰으로 부른 API가 알려 준 주인 ID와 초 단위 만료 시각의 짝)에만 키를 붙이며 소유자 하나·계정·후보에는 붙이지
않는다. 근거(basis)가 무엇으로 이었는지 밝히므로 화면은 값 일치와 구별해 보여 준다.

노출 쪽 키는 두 곳에서 온다.
- 탐지(외부 호출 없음): 노출의 비공개 issuer_comparison에 든 links의 [key, basis] 쌍. 다른 비교 근거처럼
  엔진이 finding을 설치 키로 묶었을 때만 쓴다
- SaaS·클라우드 links 모듈(MODULES): 검증 결과 같은 노출 자신의 근거에서 exposure_links(credential, metadata)가
  (key, basis)를 낸다

같은 모듈의 entity_links(entity)가 인벤토리 항목의 키를 낸다. 둘 다 저장된 근거만 읽고 SaaS·클라우드를 호출하지 않는다.
"""

from __future__ import annotations

import re
from functools import cache
from importlib import import_module

# 인벤토리 SaaS·클라우드(cremore.engine.coverage.provider_registry_engine) → 그 links 모듈. 모듈이 없는 SaaS·클라우드는
# 항목에 키를 붙이지 않는다.
MODULES = {
    "gcp": "cremore.engine.gcp.key_link_engine",
    "github": "cremore.engine.github.metadata.identity_link_engine",
    "gitlab": "cremore.engine.gitlab.inventory.token_link_engine",
}
# 공개키는 어디에 등록돼도 같은 키다: 'public:<종류>:<값>'은 공개키나 인증서 하나를 가리키며,
# PUBLIC_KEY_PROVIDERS의 어느 SaaS·클라우드 항목이든 가질 수 있다.
PUBLIC = "public"
PUBLIC_KINDS = {
    "ssh-sha256",   # SSH 공개키 blob의 SHA-256, 패딩 없는 표준 base64(OpenSSH 형식)
    "x509-sha1",    # 인증서 DER의 SHA-1, 소문자 16진수(Microsoft thumbprint)
    "x509-sha256",  # 인증서 DER의 SHA-256, 소문자 16진수
    "spki-sha256",  # DER SubjectPublicKeyInfo의 SHA-256, 소문자 16진수
    "pgp-fpr",      # OpenPGP 지문(RFC 9580 §5.5.4), 소문자 16진수: v4는 40자(SHA-1), v6은 64자(SHA-256)
}
# 후보를 좁힐 수는 있지만 정확한 연결은 되지 않는 미검증 공개 부분
REFERENCE_BASES = frozenset({"ENCRYPTED_OPENSSH_PUBLIC_HEADER", "ENCRYPTED_OPENPGP_PUBLIC_HEADER"})
# 공개키 키(public:…)를 항목에 가질 수 있는 SaaS·클라우드
PUBLIC_KEY_PROVIDERS: frozenset[str] = frozenset({"gcp", "github"})
MAX_KEY_LENGTH = 512


def public_key(kind: str, value: str) -> str:
    """
    공개키나 인증서 하나를 가리키는 키

    Args:
        kind: PUBLIC_KINDS 중 하나 (예: 'x509-sha256')
        value: 그 종류가 정한 형식의 값 (ssh-sha256은 base64, 그 밖은 16진수)

    Returns:
        str: 'public:<종류>:<값>' (ssh-sha256은 끝의 '='를 떼고, 그 밖은 소문자로)

    Examples:
        ('x509-sha256', 'AB12…') -> 'public:x509-sha256:ab12…'
        ('ssh-sha256', 'nThbg6…=') -> 'public:ssh-sha256:nThbg6…'
    """
    if kind not in PUBLIC_KINDS or not value:
        raise ValueError("UNKNOWN_PUBLIC_KEY_KIND")
    if kind == "pgp-fpr" and not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", value.lower()):
        raise ValueError("INVALID_OPENPGP_FINGERPRINT")  # 16자리 키 ID는 키 신원이 아니다
    return f"{PUBLIC}:{kind}:{value.rstrip('=') if kind == 'ssh-sha256' else value.lower()}"


@cache
def _module(provider: str):
    path = MODULES.get(provider)
    return import_module(path) if path else None


def _namespace(key) -> str:
    return key.split(":", 1)[0] if isinstance(key, str) else ""


def _valid(key, basis) -> bool:
    # 어느 SaaS·클라우드 항목도 가질 수 없는 키는 인벤토리 항목과 만날 수 없다.
    return (isinstance(key, str) and isinstance(basis, str) and len(key) <= MAX_KEY_LENGTH
            and key.count(":") >= 2 and 1 <= len(basis) <= 64
            and (_namespace(key) in MODULES
                 or _namespace(key) == PUBLIC and key.split(":", 2)[1] in PUBLIC_KINDS))


def exposure_links(credential, exposures, key_id=None) -> dict[str, str]:
    """
    자격증명 하나의 노출들이 가리키는 키

    Args:
        credential: 노출 자격증명
        exposures: 그 자격증명의 노출 목록
        key_id: 설치 지문 키 ID, 주면 탐지가 남긴 키는 이 키로 묶인 것만 씀

    Returns:
        dict[str, str]: {키: 근거(basis)}
    """
    out: dict[str, str] = {}
    for exposure in exposures:
        meta = exposure.metadata or {}
        private = meta.get("issuer_comparison") or {}
        if private.get("key_id") and (key_id is None or private["key_id"] == key_id):
            for pair in private.get("links") or []:
                if isinstance(pair, list | tuple) and len(pair) == 2 and _valid(*pair):
                    out.setdefault(pair[0], pair[1])
        for provider in MODULES:
            for key, basis in _module(provider).exposure_links(credential, meta):
                if _valid(key, basis) and _namespace(key) in (provider, PUBLIC):
                    out.setdefault(key, basis)
    return out


def entity_links(entity) -> set[str]:
    """
    인벤토리 항목 하나가 가리키는 키(그 항목 SaaS·클라우드의 links 모듈이 낸 것만)

    Args:
        entity: metadata entity 행

    Returns:
        set[str]: 키 집합, links 모듈이 없는 SaaS·클라우드면 빈 집합
    """
    provider = str(entity.get("provider") or "")
    module = _module(provider)
    if module is None:
        return set()
    return {key for key in module.entity_links(entity)
            if _valid(key, "entity") and _namespace(key) in (provider, PUBLIC)}


def exposure_references(exposures) -> dict[str, str]:
    """
    노출의 미검증 공개 헤더 참조(후보를 좁힐 뿐 정확한 연결을 만들지 않는다)

    Args:
        exposures: 노출 목록

    Returns:
        dict[str, str]: {public 키: REFERENCE_BASES 근거}
    """
    result = {}
    for exposure in exposures:
        private = (exposure.metadata or {}).get("issuer_comparison") or {}
        if not private.get("key_id"):
            continue
        for pair in private.get("references") or []:
            if isinstance(pair, list | tuple) and len(pair) == 2:
                key, basis = pair
                if _valid(key, basis) and _namespace(key) == PUBLIC and basis in REFERENCE_BASES:
                    result[key] = basis
    return result


def providers(keys) -> set[str]:
    """
    키 가운데 하나라도 항목에 가질 수 있는 인벤토리 SaaS·클라우드

    Args:
        keys: 키 목록

    Returns:
        set[str]: links 모듈이 있는 SaaS·클라우드 이름
    """
    out = set()
    for key in keys:
        out |= PUBLIC_KEY_PROVIDERS if _namespace(key) == PUBLIC else {_namespace(key)}
    return out & MODULES.keys()
