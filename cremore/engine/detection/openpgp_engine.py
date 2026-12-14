"""
제한된 오프라인 OpenPGP 키 해석 (RFC 9580): 암호화하지 않은 키의 연결과 암호화한 키의 공개 헤더

암호화한 재료는 절대 풀지 않으며, 그 공개 헤더는 참조로만 남는다.
근거: https://www.rfc-editor.org/rfc/rfc9580
"""

from __future__ import annotations

import base64
import hashlib
import logging
import math
import re

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, x448, x25519

from cremore.engine.detection.public_key_engine import EXACT_BASIS
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

MAX_ARMOR = 65536
MAX_PACKETS = 512
MAX_GROUP_BITS = 4096   # DSA·Elgamal 모듈러 거듭제곱 상한 (GnuPG 자체의 최대값)
MAX_RSA_BITS = 16384
SECRET_ARMOR = "PGP PRIVATE KEY BLOCK"
REFERENCE_BASIS = "ENCRYPTED_OPENPGP_PUBLIC_HEADER"

# 전송 가능한 키가 담을 수 있는 RFC 9580 §5 패킷 유형 ID
_SIGNATURE, _SECRET_KEY, _PUBLIC_KEY, _SECRET_SUBKEY = 2, 5, 6, 7
_MARKER, _TRUST, _USER_ID, _PUBLIC_SUBKEY, _USER_ATTRIBUTE, _PADDING = 10, 12, 13, 14, 17, 21
_KEYS = {_SECRET_KEY, _PUBLIC_KEY, _SECRET_SUBKEY, _PUBLIC_SUBKEY}
_OTHER = {_SIGNATURE, _MARKER, _TRUST, _USER_ID, _USER_ATTRIBUTE, _PADDING}

# RFC 9580 §9.2 표 19의 곡선 OID
_CURVES = {
    bytes.fromhex("2a8648ce3d030107"): ec.SECP256R1,
    bytes.fromhex("2b81040022"): ec.SECP384R1,
    bytes.fromhex("2b81040023"): ec.SECP521R1,
    bytes.fromhex("2b2403030208010107"): ec.BrainpoolP256R1,
    bytes.fromhex("2b240303020801010b"): ec.BrainpoolP384R1,
    bytes.fromhex("2b240303020801010d"): ec.BrainpoolP512R1,
}
_ED25519_LEGACY = bytes.fromhex("2b06010401da470f01")
_CURVE25519_LEGACY = bytes.fromhex("2b060104019755010501")
# 고유 키 알고리즘(RFC 9580 §5.5.5.7-10): 공개·비밀 옥텟 크기
_NATIVE = {25: (32, x25519.X25519PrivateKey), 26: (56, x448.X448PrivateKey),
           27: (32, ed25519.Ed25519PrivateKey), 28: (57, ed448.Ed448PrivateKey)}
# S2K 유형 옥텟 뒤의 옥텟 수(§3.7.1 표 1의 크기에서 1을 뺀 값): simple·salted·iterated·Argon2
_S2K_SIZE = {0: 1, 1: 9, 3: 10, 4: 19}
# IV 크기 = §9.3 표 21 각 암호의 블록 크기 (64비트: IDEA·3DES·CAST5·Blowfish, 128비트: AES·Twofish·Camellia)
_BLOCK = {1: 8, 2: 8, 3: 8, 4: 8, 7: 16, 8: 16, 9: 16, 10: 16, 11: 16, 12: 16, 13: 16}
_AEAD_NONCE = {1: 16, 2: 15, 3: 12}  # §9.6 표 25: EAX·OCB·GCM (모두 16옥텟 태그)

_ARMOR_HEADER = re.compile(r"[A-Za-z][A-Za-z0-9-]{0,63}: ?[^\x00-\x1f]{0,1024}")
_BASE64_LINE = re.compile(r"[A-Za-z0-9+/]{1,1024}={0,2}")
_CHECKSUM = re.compile(r"=[A-Za-z0-9+/]{4}")
_ERRORS = (ValueError, IndexError, OverflowError, TypeError, UnsupportedAlgorithm, MemoryError)


def _dearmor(text, label) -> bytes:
    """RFC 9580 §6.2 armor 해제: 머리 줄, armor 헤더, 빈 줄, base64, 선택적 CRC24, 꼬리 줄"""
    if not isinstance(text, str) or not 1 <= len(text) <= MAX_ARMOR:
        raise ValueError
    lines = [line.strip() for line in text.strip().splitlines()]
    if len(lines) < 3 or lines[0] != f"-----BEGIN {label}-----" or lines[-1] != f"-----END {label}-----":
        raise ValueError
    body, index = lines[1:-1], 0
    while index < len(body) and _ARMOR_HEADER.fullmatch(body[index]):
        index += 1
    if index < len(body) and not body[index]:
        index += 1
    elif index:
        raise ValueError  # armor 헤더는 빈 줄로 끝난다
    data = body[index:]
    # RFC 9580 §6.1: CRC24 꼬리가 있든 없든 틀리든 그것 때문에 거절하면 안 된다(MUST NOT)
    if data and _CHECKSUM.fullmatch(data[-1]):
        data = data[:-1]
    if not data or not all(_BASE64_LINE.fullmatch(line) for line in data):
        raise ValueError
    return base64.b64decode("".join(data), validate=True)


def _packets(data: bytes):
    """(패킷 유형 ID, 본문) 쌍 목록 (RFC 9580 §4.2 헤더를 읽고, 키 패킷이 쓰지 않는 형식은 거절)"""
    out, offset = [], 0
    while offset < len(data):
        if len(out) >= MAX_PACKETS:
            raise ValueError
        first = data[offset]
        if not first & 0x80:
            raise ValueError
        if first & 0x40:
            tag, octet = first & 0x3F, data[offset + 1]
            if octet < 192:
                length, offset = octet, offset + 2
            elif octet < 224:
                length, offset = ((octet - 192) << 8) + data[offset + 2] + 192, offset + 3
            elif octet == 255:
                length, offset = int.from_bytes(_slice(data, offset + 2, 4), "big"), offset + 6
            else:
                raise ValueError  # 키 패킷에는 Partial Body Length를 쓰면 안 된다(§4.2.1.4)
        else:
            tag, kind = (first >> 2) & 0x0F, first & 0x03
            if kind == 3:
                raise ValueError  # 길이를 정하지 않은 Legacy 형식: 해석해도 되는(MAY) 것일 뿐이다(§4.2.2)
            size = (1, 2, 4)[kind]
            length, offset = int.from_bytes(_slice(data, offset + 1, size), "big"), offset + 1 + size
        out.append((tag, _slice(data, offset, length)))
        offset += length
    return out


def _slice(data, offset, size):
    """범위를 벗어나면 ValueError인 슬라이스"""
    if size < 0 or offset + size > len(data):
        raise ValueError
    return data[offset:offset + size]


class _Reader:
    """바이트를 앞에서부터 읽는 커서 (범위를 벗어나면 ValueError)"""

    def __init__(self, data, offset=0):
        self.data, self.offset = data, offset

    def take(self, size):
        """현재 커서에서 지정 바이트를 읽고 읽은 길이만큼 이동한다.

        Args:
            size: 읽을 바이트 수. 음수이거나 입력 범위를 넘으면 ValueError.

        Returns:
            bytes: 요청한 길이의 원본 바이트.
        """
        value = _slice(self.data, self.offset, size)
        self.offset += size
        return value

    def octet(self):
        """다음 한 옥텟을 읽고 커서를 한 칸 이동한다.

        Args:
            없음.

        Returns:
            int: 0~255의 옥텟 값. 입력이 끝났으면 ValueError.
        """
        return self.take(1)[0]

    def mpi(self) -> bytes:
        """MPI 하나 (2옥텟 비트 수 + 값)

        Returns:
            bytes: 비트 수 접두사를 제외한 다중 정밀도 정수의 바이트. 범위를 넘으면 ValueError.
        """
        bits = int.from_bytes(self.take(2), "big")
        return self.take((bits + 7) // 8)

    def oid(self) -> bytes:
        """곡선 OID 하나 (1옥텟 길이 + 값)

        Returns:
            bytes: 길이 접두사를 제외한 곡선 OID. 예약 길이 또는 입력 범위 초과이면 ValueError.
        """
        size = self.octet()
        if size in (0, 0xFF):
            raise ValueError  # 앞으로의 확장용으로 예약된 값(§5.5.5.4)
        return self.take(size)


def _public_fields(algorithm, reader):
    """알고리즘별 공개키 재료(§5.5.5), 모르는 알고리즘이면 None"""
    if algorithm in (1, 2, 3):
        return [reader.mpi(), reader.mpi()]
    if algorithm == 16:
        return [reader.mpi(), reader.mpi(), reader.mpi()]
    if algorithm == 17:
        return [reader.mpi(), reader.mpi(), reader.mpi(), reader.mpi()]
    if algorithm in (19, 22):
        return [reader.oid(), reader.mpi()]
    if algorithm == 18:
        fields = [reader.oid(), reader.mpi()]
        kdf = reader.take(reader.octet())
        if len(kdf) != 3 or kdf[0] != 1:
            raise ValueError
        return fields
    if algorithm in _NATIVE:
        return [reader.take(_NATIVE[algorithm][0])]
    return None


def _secret_fields(algorithm, reader):
    """알고리즘별 비밀 재료(§5.5.3), 모르는 알고리즘이면 None"""
    if algorithm in (1, 2, 3):
        return [reader.mpi(), reader.mpi(), reader.mpi(), reader.mpi()]
    if algorithm in (16, 17, 18, 19, 22):
        return [reader.mpi()]
    if algorithm in _NATIVE:
        return [reader.take(_NATIVE[algorithm][0])]
    return None


def _key(body, *, public_packet=False):
    """
    (버전, 공개 부분, 알고리즘, 공개 필드, 공개 부분 끝에 놓인 reader)

    Public-Key 패킷은 이 모듈이 해석하지 못하는 알고리즘이라도 본문 전체가 공개 부분이다(§5.5.4).
    """
    reader = _Reader(body)
    version = reader.octet()
    reader.take(4)  # 생성 시각
    algorithm = reader.octet()
    if version == 6:
        size = int.from_bytes(reader.take(4), "big")
        end = reader.offset + size
        fields = _public_fields(algorithm, reader)
        if end > len(body) or (fields is not None and reader.offset != end):
            raise ValueError
        reader.offset = end
        if algorithm == 22 or (algorithm in (18, 19) and fields[0] in (_ED25519_LEGACY, _CURVE25519_LEGACY)):
            raise ValueError  # §9.2: 버전 6 키에서는 폐기된 OID를 받아들이면 안 된다
    elif version == 4:
        fields = _public_fields(algorithm, reader)
        if fields is None and not public_packet:
            raise ValueError  # v6의 길이 값이 없으면 모르는 알고리즘의 공개 부분이 어디서 끝나는지 알 수 없다
        if fields is None:
            reader.offset = len(body)
    else:
        raise ValueError  # v3(MD5)는 폐기됐고 v5는 RFC 9580이 아니다
    if public_packet and reader.offset != len(body):
        raise ValueError
    return version, body[:reader.offset], algorithm, fields, reader


def _fingerprint(version, public) -> str:
    """§5.5.4.2-3 지문: v4는 0x99‖2옥텟 길이‖본문의 SHA-1, v6은 0x9B‖4옥텟 길이‖본문의 SHA-256"""
    if version == 4:
        if len(public) > 0xFFFF:
            raise ValueError
        return hashlib.sha1(b"\x99" + len(public).to_bytes(2, "big") + public, usedforsecurity=False).hexdigest()
    return hashlib.sha256(b"\x9b" + len(public).to_bytes(4, "big") + public).hexdigest()


def _consistent(algorithm, public, secret) -> bool:
    """비밀 구성요소가 공개키 재료를 다시 만들어 내는지"""
    try:
        if algorithm in (1, 2, 3):
            n, e = (int.from_bytes(value, "big") for value in public)
            d, p, q, _ = (int.from_bytes(value, "big") for value in secret)
            return (n.bit_length() <= MAX_RSA_BITS and 1 < p < n and 1 < q < n and p * q == n
                    and e > 1 and (e * d) % math.lcm(p - 1, q - 1) == 1)
        if algorithm in (16, 17):
            p, g, y = (int.from_bytes(public[i], "big") for i in ((0, 1, 2) if algorithm == 16 else (0, 2, 3)))
            x = int.from_bytes(secret[0], "big")
            bound = int.from_bytes(public[1], "big") if algorithm == 17 else p
            return p.bit_length() <= MAX_GROUP_BITS and 0 < x < bound and pow(g, x, p) == y
        if algorithm in (18, 19) and public[0] in _CURVES:
            derived = ec.derive_private_key(int.from_bytes(secret[0], "big"), _CURVES[public[0]]())
            return derived.public_key().public_bytes(
                serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint) == public[1]
        if algorithm == 18 and public[0] == _CURVE25519_LEGACY:
            # §5.5.5.6.1.1: big-endian MPI라 RFC 7748의 고유 옥텟 순서와 반대다
            native = int.from_bytes(secret[0], "big").to_bytes(32, "big")[::-1]
            derived = x25519.X25519PrivateKey.from_private_bytes(native)
            return public[1] == b"\x40" + derived.public_key().public_bytes_raw()
        if algorithm == 22 and public[0] == _ED25519_LEGACY:
            seed = int.from_bytes(secret[0], "big").to_bytes(32, "big")
            derived = ed25519.Ed25519PrivateKey.from_private_bytes(seed)
            return public[1] == b"\x40" + derived.public_key().public_bytes_raw()
        if algorithm in _NATIVE:
            return _NATIVE[algorithm][1].from_private_bytes(secret[0]).public_key().public_bytes_raw() == public[0]
    except _ERRORS as exc:
        logger.debug("_consistent: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return False
    return False  # 지원하지 않는 곡선은 확인할 수 없다


def _secret(body):
    """Secret-Key·Secret-Subkey 패킷 하나의 (지문, "exact" | "encrypted" | None) (§5.5.3)"""
    version, public, algorithm, fields, reader = _key(body)
    fingerprint = _fingerprint(version, public)
    usage = reader.octet()
    if usage == 0:
        start = reader.offset
        secret = _secret_fields(algorithm, reader)
        if secret is None:
            return fingerprint, None  # 이 모듈이 모르는 알고리즘의 v6 키
        end = reader.offset
        if version == 4 and int.from_bytes(reader.take(2), "big") != sum(body[start:end]) % 65536:
            raise ValueError
        if reader.offset != len(body):
            raise ValueError
        return fingerprint, "exact" if fields is not None and _consistent(algorithm, fields, secret) else None
    protection = _encrypted(version, algorithm, usage, body, reader)
    if protection is None:
        return fingerprint, None
    return fingerprint, "encrypted"


def _encrypted(version, algorithm, usage, body, reader):
    """§3.7.2.1 틀 확인: 보호 필드, GnuPG 스텁이면 None (여기서 KDF는 돌리지 않는다)"""
    if version == 6 and usage not in (253, 254):
        raise ValueError  # §3.7.2.1: MalleableCFB·LegacyCFB로 보호한 v6 키는 거절해야 한다
    params = reader.octet() if version == 6 else None
    start = reader.offset
    if usage in (253, 254, 255):
        cipher = reader.octet()
        mode = reader.octet() if usage == 253 else None
        size = reader.octet() if version == 6 else None
        begin, specifier = reader.offset, reader.octet()
        if specifier == 101:
            # GnuPG 전용 S2K: 해시 옥텟, "GNU", 1 gnu-dummy 또는 2 divert-to-card. 비밀은 들어 있지 않다
            reader.take(1)
            if reader.take(3) != b"GNU" or reader.octet() not in (1, 2):
                raise ValueError
            return None
        if specifier not in _S2K_SIZE or (specifier == 4 and usage != 253):
            raise ValueError  # §3.7.2.1: AEAD 밖의 Argon2는 잘못된 형식으로 거절해야 한다
        reader.take(_S2K_SIZE[specifier])
        s2k = body[begin:reader.offset]
        if size is not None and reader.offset - begin != size:
            raise ValueError
        iv = _AEAD_NONCE.get(mode) if usage == 253 else _BLOCK.get(cipher)
    else:
        cipher, mode, s2k = usage, None, b"\x00\x01"
        iv = _BLOCK.get(usage)  # LegacyCFB: 사용 옥텟이 곧 암호 종류다
    if iv is None:
        raise ValueError
    iv = reader.take(iv)
    if params is not None and reader.offset - start != params:
        raise ValueError
    # 암호문: 비밀, 그다음 AEAD 태그·SHA-1 해시·2옥텟 체크섬 중 하나. 고유 키는 크기가 정확히 정해져 있다
    trailer, left = {253: 16, 254: 20}.get(usage, 2), len(body) - reader.offset
    if (left != _NATIVE[algorithm][0] + trailer) if algorithm in _NATIVE else (left < trailer + 3):
        raise ValueError
    return cipher, mode, s2k, iv, body[reader.offset:]


def _keys(armored, label):
    """키 패킷을 순서대로: [(지문, 상태)], 공개 패킷의 상태는 None"""
    keys, primary = [], False
    for tag, body in _packets(_dearmor(armored, label)):
        if tag in _KEYS:
            if tag in (_SECRET_KEY, _SECRET_SUBKEY) and label != SECRET_ARMOR:
                raise ValueError
            primary = primary or tag in (_SECRET_KEY, _PUBLIC_KEY)
            if not primary:
                raise ValueError  # 하위 키는 앞선 주 키에 속한다
            if tag in (_SECRET_KEY, _SECRET_SUBKEY):
                keys.append(_secret(body))
            else:
                version, public, *_ = _key(body, public_packet=True)
                keys.append((_fingerprint(version, public), None))
        elif tag not in _OTHER and tag < 40:
            raise ValueError  # §4.3: 모르는 중요(critical) 패킷이 있으면 순서 전체를 거절한다
    if not primary:
        raise ValueError
    return keys


def private_key_evidence(armored: str) -> tuple[list[tuple[str, str]], list[list[str]]]:
    """
    "PGP PRIVATE KEY BLOCK"에서 ``(links, references)``를 만듦

    연결(links)은 암호화하지 않은 비밀 구성요소를 공개키와 맞춰 본 키만 만든다. 암호화한 키는
    ENCRYPTED_OPENPGP_PUBLIC_HEADER 참조로만 남는다.

    Args:
        armored: armor 텍스트 (메모리 안에서만 쓴다)

    Returns:
        tuple: (links [("public:pgp-fpr:<지문>", EXACT_BASIS)], references [["public:pgp-fpr:<지문>", REFERENCE_BASIS]]),
        해석 오류가 하나라도 있으면 ([], [])
    """
    try:
        keys = _keys(armored, SECRET_ARMOR)
    except _ERRORS as exc:
        logger.debug("private_key_evidence: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return [], []
    exact = list(dict.fromkeys(fingerprint for fingerprint, state in keys if state == "exact"))
    encrypted = dict.fromkeys(fingerprint for fingerprint, state in keys if state == "encrypted")
    return ([("public:pgp-fpr:" + fingerprint, EXACT_BASIS) for fingerprint in exact],
            [["public:pgp-fpr:" + fingerprint, REFERENCE_BASIS] for fingerprint in encrypted if fingerprint not in exact])
