"""
입력한 passphrase로 봉인 마스터를 파생

AWS도 키를 둘 OS 키링도 없는 설치를 위한 것이다. SSH로 접속하는 헤드리스 Linux 서버가 다른 근원으로 다루지
못하는 경우다: ``secret-tool``은 데스크톱 세션이, KMS는 AWS 계정이 필요하다. passphrase는 사람만 있으면 된다.

입력하면 .env 사본을 피할 뿐, 디스크에 없다는 증명은 아니다. Docker는 기존 컨테이너를 다시 시작할 때 주입한 환경을
유지한다. 컨테이너를 다시 만들면 같은 문구를 다시 넣어야 한다::

    read -rs -p "CreMore sealing passphrase: " SEALING_PASSPHRASE
    export SEALING_PASSPHRASE
    docker compose up -d
    unset SEALING_PASSPHRASE

salt는 설정하지 않고 ``FINGERPRINT_KEY``에서 파생한다. 이 키는 모든 설치에 이미 있고 바꿀 수 없으므로 원래부터
고정되어 있어, 바뀌면 안 되는 변수를 새로 둘 필요가 없다. 또 passphrase만으로는 훔친 DB를 열 수 없고, 문구가 없는
훔친 ``.env``만으로도 열 수 없다. 두 입력이 모두 필요하며 실제 보관 여부는 배포의 주입 방식에 달렸다.
"""

from __future__ import annotations

import unicodedata

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

# NIST SP 800-63B는 기억하는 비밀에 구성 규칙 없이 8자 하한을 둔다. 이 문구는 저장된 모든 자격증명을 여므로 하한을
# 더 높인다. 도움이 되는 것은 길이뿐이며 거절 문구도 그렇게 말한다.
MIN_LENGTH = 12
_SALT_INFO = b"cremore/sealing-passphrase-salt/v1"
_SALT_LENGTH = 16
# 대화형 scrypt: 파생마다 약 0.25초와 64 MiB. 스캔마다가 아니라 자격증명을 봉인할 때와 작업자가 시작할 때 돈다.
_COST, _BLOCK, _PARALLEL = 2 ** 16, 8, 1


class SealingPassphraseError(ValueError):
    """passphrase를 마스터 키로 바꿀 수 없음"""


def _salt_for(fingerprint_key: bytes) -> bytes:
    """
    설치마다 고정된 salt(맞춰 둘 변수가 따로 없다)

    Args:
        fingerprint_key: 지문 키

    Returns:
        bytes: 16바이트 salt, 지문 키가 없으면 SealingPassphraseError
    """
    if not fingerprint_key:
        raise SealingPassphraseError("SEALING_PASSPHRASE requires FINGERPRINT_KEY to derive its salt")
    return HKDF(hashes.SHA256(), _SALT_LENGTH, salt=None, info=_SALT_INFO).derive(fingerprint_key)


def salt_hex(fingerprint_key: bytes) -> str:
    """지금 쓰는 salt(비밀이 아니다). keys reseal이 SEALING_PASSPHRASE_SALT로 고정하라고 보여 준다"""
    return _salt_for(fingerprint_key).hex()


def master(value: str, fingerprint_key: bytes, pinned_salt: str = "") -> bytes:
    """
    입력한 passphrase로 봉인 마스터를 파생(scrypt)

    Args:
        value: passphrase (NFKC 정규화 뒤 MIN_LENGTH자 이상)
        fingerprint_key: salt를 파생할 지문 키

    Returns:
        bytes: 32바이트 마스터, 짧으면 SealingPassphraseError
    """
    # NFKC: 한국어 키보드와 Mac에서 입력한 같은 문구도 같은 글자의 바이트가 다를 수 있고, 그러면 마스터가 아무
    # 설명 없이 달라진다.
    text = unicodedata.normalize("NFKC", value or "").strip()
    if len(text) < MIN_LENGTH:
        raise SealingPassphraseError(
            f"SEALING_PASSPHRASE must be at least {MIN_LENGTH} characters; length is the only thing that helps")
    # 고정한 salt(SEALING_PASSPHRASE_SALT)가 있으면 그것을 쓴다. 그래야 지문 키를 회전해도 같은 마스터가 나온다
    salt = bytes.fromhex(pinned_salt.strip()) if pinned_salt.strip() else _salt_for(fingerprint_key)
    return Scrypt(salt=salt, length=32,
                  n=_COST, r=_BLOCK, p=_PARALLEL).derive(text.encode("utf-8"))
