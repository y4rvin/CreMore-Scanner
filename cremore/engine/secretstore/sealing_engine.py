"""
CreMore가 직접 암호화하는 연결 자격증명(외부 비밀 저장소 없음)

대시보드에서 입력한 토큰은 AES-256-GCM으로 봉인해 연결의 ``secret_ref``에 둔다. 작업 payload에 복사되고(API로는
내보내지 않는다) 작업자가 스캔 직전에 연다.

공유 설치는 v1·v2 호환을 유지하고, 격리 배포는 v3를 쓴다.

``sealed:v1:<base64url(nonce || ciphertext)>``
    처음 형식. 어느 키로 봉인했는지 기록하지 않아 키를 바꾸면 저장된 자격증명을 한꺼번에 읽을 수 없게 되고, 옮기는
    동안 두 키를 함께 둘 방법이 없었다. 읽기만 하고 쓰지 않는다.

``sealed:v2:<key_id>:<base64url(nonce || ciphertext)>``
    공유 모드에서 쓴다. ``key_id``가 어느 마스터로 열지 알려 주므로 설치가 옮겨 갈 키와 옮겨 오는 키를 함께 둘 수
    있다. 이것이 키 교체를 가능하게 하고, 마스터를 이 디스크의 파일이 아닌 곳(KMS, OS 키링)에 둘 수 있게
    한다: 가져오는 곳을 바꾸는 것은 곧 키를 바꾸는 것이기 때문이다.

``sealed:v3:<header>.<wrapped_key>.<ciphertext>``
    RSA-OAEP-SHA256이 무작위 AES-256-GCM 키를 감싼다. header와 감싼 키는 SaaS·클라우드·실행 목적·바뀌지 않는 인증 주체까지
    포함해 인증된다. 개인키는 배정된 작업자만 가지고, API는 공개키로 자격증명을 받아들인다.
    :mod:`cremore.engine.secretstore.isolation_key_engine` 참고.

``key_id``는 마스터의 해시가 아니라 마스터에 대한 HKDF 출력이라 거꾸로 풀 수 없다. 비밀도 아니다: 자격증명을 열지
못한 오류는 필요한 id를 알린다. 운영자가 *어느* 키가 없는지 알아야 하기 때문이다.
"""

from __future__ import annotations

import base64
import json
import logging
import os
import re

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from cremore.engine.secretstore.sealed_secret_error import SealedSecretError
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

PREFIX = "sealed:"
V1_PREFIX = "sealed:v1:"
V2_PREFIX = "sealed:v2:"
V3_PREFIX = "sealed:v3:"
_INFO = b"cremore/connection-secret/v1"
_INFO_V2 = b"cremore/connection-secret/v2"
_ID_INFO = b"cremore/sealing-key-id/v1"
_ID_LENGTH = 8  # 16진수 16자
# GitHub App 개인키는 base64로 감싼 PEM이라 어떤 토큰보다 크다
_MAX_FIELD = 32768


def is_sealed(ref: str | None) -> bool:
    """
    CreMore가 봉인한 참조인지(v1·v2 접두사 또는 v3 형식)

    Args:
        ref: secret_ref

    Returns:
        bool: 봉인 형식이면 True
    """
    return isinstance(ref, str) and (ref.startswith((V1_PREFIX, V2_PREFIX))
        or bool(re.fullmatch(r"sealed:v3:[A-Za-z0-9_=-]+\.[A-Za-z0-9_=-]+\.[A-Za-z0-9_=-]+", ref)))


def public_ref(ref: str | None) -> str | None:
    """
    API가 암호문 대신 내보내는 값

    판은 비밀이 아니고, 읽는 사람이 v2 자격증명을 v1로 알면 안 되므로 판은 함께 내보낸다.

    Args:
        ref: secret_ref (없으면 None)

    Returns:
        str | None: 봉인 형식이면 'sealed:v1'·'sealed:v2'·'sealed:v3', 그 밖의 값은 "configured", 없으면 None

    Examples:
        "sealed:v2:0123456789abcdef:..." -> "sealed:v2"
    """
    if ref is None:
        return None
    if is_sealed(ref):
        return ref[:len(V1_PREFIX) - 1]
    # 예전 설치에는 봉인만 받기 전의 값이 남아 있을 수 있다. 공개 표현은 읽을 수 없는 값이라도 되풀이하지 않는다.
    return "configured"


def key_id(master: bytes) -> str:
    """
    마스터 키 하나의 고정된, 거꾸로 풀 수 없는 이름

    Args:
        master: 마스터 키 (없으면 SealedSecretError)

    Returns:
        str: HKDF 출력 16진수 16자
    """
    if not master:
        raise SealedSecretError("SEALING_KEY_REQUIRED")
    return HKDF(hashes.SHA256(), _ID_LENGTH, salt=None, info=_ID_INFO).derive(master).hex()


def _cipher(master: bytes | None, info: bytes) -> AESGCM:
    """마스터와 용도 문자열로 파생한 AES-256-GCM"""
    if not master:
        raise SealedSecretError("SEALING_KEY_REQUIRED: a key is needed to store credentials")
    return AESGCM(HKDF(hashes.SHA256(), 32, salt=None, info=info).derive(master))


class SealingKeys:
    """
    새 자격증명을 봉인하는 키와, 저장된 자격증명을 열 수 있는 모든 키

    ``current``로 봉인한다. ``previous``는 열기만 하므로 설치가 자격증명을 모두 다시 입력하지 않고 새 키로 옮길 수
    있고, ``legacy``는 찾을 key id가 없는 v1 형식을 연다.

    Args:
        current: 현재 마스터 키
        legacy: v1을 여는 키(FINGERPRINT_KEY에서 파생)
        previous: 열기 전용 키들
    """

    def __init__(self, current: bytes | None, legacy: bytes | None = None,
                 previous: tuple[bytes, ...] = ()) -> None:
        self.current = current or None
        self.legacy = legacy or None
        self.previous = tuple(key for key in previous if key)
        # 현재 키를 마지막에 두어 여러 칸에 있는 키가 봉인하는 쪽으로 풀리게 한다(운영자가 이름으로 보리라 기대하는 키다)
        held = [*self.previous, self.legacy, self.current]
        self._by_id: dict[str, bytes] = {key_id(key): key for key in held if key}

    @classmethod
    def of(cls, value) -> SealingKeys:
        """
        키 묶음, 마스터 바이트, None 중 무엇이든 SealingKeys로

        Args:
            value: SealingKeys 또는 마스터 바이트 또는 None

        Returns:
            SealingKeys: 키 묶음 (바이트면 현재 키이자 v1 키)
        """
        if isinstance(value, cls):
            return value
        return cls(value, value)

    @property
    def current_id(self) -> str | None:
        """
        현재 키의 key_id

        Returns:
            str | None: 현재 키의 key_id, 현재 키가 없으면 None
        """
        return key_id(self.current) if self.current else None

    def opener(self, wanted: str) -> bytes:
        """
        key_id로 여는 키를 찾음

        Args:
            wanted: key_id

        Returns:
            bytes: 마스터 키, 없으면 SealedSecretError(SEALING_KEY_NOT_AVAILABLE: <id>)
        """
        key = self._by_id.get(wanted)
        if key is None:
            # id를 알리는 것이 요점이다: 운영자가 어느 키를 되살려야 하는지 알아야 한다. id는 키가 아니라 HKDF 출력이다.
            raise SealedSecretError(f"SEALING_KEY_NOT_AVAILABLE: {wanted}")
        return key

    def known_ids(self) -> tuple[str, ...]:
        """
        열 수 있는 키의 key_id 목록

        Returns:
            tuple[str, ...]: 정렬한 key_id
        """
        return tuple(sorted(self._by_id))


def seal_fields(keys, fields: dict, *, binding=None) -> str:
    """
    이름 붙은 값 묶음을 현재 키로 봉인

    GitHub App은 함께여야만 뜻이 있는 세 값(app id, 설치 id, 개인키)이고, 비밀 저장소가 없는 설치는 그것을 담을 방법이
    없어 대신 수명이 긴 토큰을 썼다. 봉투는 이름 붙은 값 묶음을 담는 JSON 객체다.

    Args:
        keys: 키 묶음·마스터 바이트, 또는 격리 배포의 RecipientKeys
        fields: 이름 -> 값 (이름은 영문 식별자, 값은 1~32768자)
        binding: RecipientKeys로 봉인할 때 묶을 값 (필수)

    Returns:
        str: sealed:v2 참조, RecipientKeys면 sealed:v3 참조
    """
    if not isinstance(fields, dict) or not fields:
        raise SealedSecretError("a stored credential must have at least one field")
    for name, value in fields.items():
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,63}", name):
            raise SealedSecretError("field name must be a plain identifier")
        if not isinstance(value, str) or not value or len(value) > _MAX_FIELD:
            raise SealedSecretError(f"{name} must be 1-{_MAX_FIELD} characters")
    from cremore.engine.secretstore.recipient_key_engine import RecipientKeys

    if isinstance(keys, RecipientKeys):
        if binding is None:
            raise SealedSecretError("CREDENTIAL_BINDING_REQUIRED")
        return keys.seal(fields, binding)
    keys = SealingKeys.of(keys)
    if not keys.current:
        raise SealedSecretError("SEALING_KEY_REQUIRED: a key is needed to store credentials")
    identifier = keys.current_id
    nonce = os.urandom(12)
    # key id를 암호문과 함께 인증하므로 설치가 가진 다른 키를 가리키도록 고칠 수 없다
    associated = _INFO_V2 + identifier.encode()
    body = _cipher(keys.current, _INFO_V2).encrypt(nonce, json.dumps(fields).encode(), associated)
    return V2_PREFIX + identifier + ":" + base64.urlsafe_b64encode(nonce + body).decode()


def unseal(keys, ref: str, *, binding=None) -> dict:
    """
    저장된 자격증명을 엶(어느 형식·키로 썼든)

    Args:
        keys: 키 묶음·마스터 바이트, 또는 격리 배포의 RecipientKeys
        ref: 봉인 참조
        binding: v3를 열 때 맞춰 볼 값

    Returns:
        dict: 봉인한 값 묶음, 열 수 없으면 SealedSecretError
    """
    if not is_sealed(ref):
        raise SealedSecretError("stored credential is malformed")
    from cremore.engine.secretstore.recipient_key_engine import RecipientKeys

    if isinstance(keys, RecipientKeys):
        if not ref.startswith(V3_PREFIX):
            raise SealedSecretError("LEGACY_CREDENTIAL_MIGRATION_REQUIRED")
        return keys.open(ref, binding)
    if ref.startswith(V3_PREFIX):
        raise SealedSecretError("CREDENTIAL_PRIVATE_KEY_UNAVAILABLE")
    keys = SealingKeys.of(keys)
    try:
        if ref.startswith(V2_PREFIX):
            identifier, _, payload = ref[len(V2_PREFIX):].partition(":")
            if not re.fullmatch(r"[0-9a-f]{16}", identifier) or not payload:
                raise SealedSecretError("stored credential is malformed")
            master, info = keys.opener(identifier), _INFO_V2
            associated = _INFO_V2 + identifier.encode()
        else:
            # v1은 key id를 기록하지 않으므로 쓸 때의 키(FINGERPRINT_KEY에서 파생한 키)만 열 수 있다
            master, info, associated = keys.legacy or keys.current, _INFO, _INFO
            payload = ref[len(V1_PREFIX):]
        raw = base64.b64decode(payload.encode("ascii"), altchars=b"-_", validate=True)
        data = json.loads(_cipher(master, info).decrypt(raw[:12], raw[12:], associated))
    except SealedSecretError:
        raise
    except (InvalidTag, ValueError, TypeError) as exc:
        logger.debug("unseal: handled exception", exc_info=True, extra=STACK_ONLY)
        raise SealedSecretError(
            "stored credential could not be decrypted; the sealing key changed or data was altered"
        ) from exc
    if not isinstance(data, dict):
        raise SealedSecretError("stored credential is malformed")
    return data
