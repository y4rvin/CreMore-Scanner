"""
신원 값(이메일·로그인·사용자 id)의 키 digest

FINGERPRINT_KEY에서 파생한 키로 만든 digest만 남겨, DB가 유출돼도 원래 값을 뽑을 수 없다. 지금은 AWS 인벤토리 수집이
IAM 사용자 주인 태그 값을 비교할 때 쓴다(inventory_collection_sync의 Digester). digest는 값의 종류를 따지지 않는다.
"""

from __future__ import annotations

import hashlib
import hmac
import unicodedata

# IdP가 알려 주는 값의 종류. SaaS·클라우드 계정의 값은 대신 근거(basis)를 가진다
KINDS = ("IDP_USER_ID", "LOGIN", "EMAIL")
# 계정이 그 값을 갖게 된 근거. EXACT 근거는 그것만으로 잇고, 후보 근거는 관리자가 확인할 연결을 제안만 한다.
EXACT_BASES = ("SCIM_EXTERNAL_ID", "SAML_NAME_ID", "EXTERNAL_UID", "IDP_OBJECT_ID", "VERIFIED_EMAIL", "OKTA_APP_EXTERNAL_ID")
_CONTEXT = b"cremore-identity-key-v1"


def derive(fingerprint_key: bytes) -> bytes:
    """
    FINGERPRINT_KEY에서 신원 digest용 키를 파생

    Args:
        fingerprint_key: 32바이트 이상 지문 키

    Returns:
        bytes: HMAC-SHA256 파생 키, 키가 짧거나 bytes가 아니면 ValueError(IDENTITY_KEY_UNAVAILABLE)
    """
    if not isinstance(fingerprint_key, bytes | bytearray) or len(fingerprint_key) < 32:
        raise ValueError("IDENTITY_KEY_UNAVAILABLE")
    return hmac.new(bytes(fingerprint_key), _CONTEXT, hashlib.sha256).digest()


def key_id(derived: bytes) -> str:
    """
    저장 기록에 남길 키 이름: FINGERPRINT_KEY가 바뀌면 잘못 맞추지 않고 바뀐 것을 알아챈다

    Args:
        derived: derive()의 키

    Returns:
        str: SHA-256 16진수
    """
    return hashlib.sha256(b"cremore-identity-key-id|" + derived).hexdigest()


def normalize(value) -> str | None:
    """
    digest 전에 값을 정규화(NFKC, 앞뒤 공백 제거, casefold)

    Args:
        value: 신원 값

    Returns:
        str | None: 정규화한 값, 문자열이 아니거나 비었거나 512자를 넘거나 출력할 수 없는 글자가 있으면 None

    Examples:
        " Kim@Example.com " -> "kim@example.com"
    """
    if not isinstance(value, str):
        return None
    text = unicodedata.normalize("NFKC", value).strip().casefold()
    return text if 0 < len(text) <= 512 and text.isprintable() else None


def digest(derived: bytes, value) -> str | None:
    """
    신원 값 하나의 키 digest

    Args:
        derived: derive()의 키
        value: 신원 값

    Returns:
        str | None: HMAC-SHA256 16진수, 정규화할 수 없는 값이면 None
    """
    text = normalize(value)
    return None if text is None else hmac.new(derived, text.encode(), hashlib.sha256).hexdigest()


class Digester:
    """
    수집기가 받는 것: 값을 digest할 수는 있지만 키를 읽을 수는 없다

    Args:
        fingerprint_key: 지문 키 (파생 키만 쥐고 원래 키는 두지 않는다)
    """

    __slots__ = ("_key", "key_id")

    def __init__(self, fingerprint_key: bytes):
        self._key = derive(fingerprint_key)
        self.key_id = key_id(self._key)

    def __call__(self, value) -> str | None:
        """
        신원 값 하나의 키 digest

        Args:
            value: 신원 값

        Returns:
            str | None: HMAC-SHA256 16진수, 정규화할 수 없는 값이면 None
        """
        return digest(self._key, value)

    def __repr__(self) -> str:
        return "Digester(key_id=" + self.key_id[:12] + "...)"
