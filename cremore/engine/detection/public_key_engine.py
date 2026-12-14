"""
검증한 개인키 재료에서만 만드는 제한된 오프라인 공개키 신원

비밀번호는 정확한 UTF-8 인코딩 하나만 쓰고 추측하지 않는다. OpenSSH의 C 문자열 비밀번호 인터페이스는 NUL을 표현할 수
없으므로 자르지 않고 거절한다. 암호화한 OpenSSH 공개 헤더만으로는 믿을 수 없는 참조일 뿐 근거가 아니다.

근거:
OpenSSH V_10_0_P1 PROTOCOL.key, cipher.c, sshkey.c(순번 0), PROTOCOL.chacha20poly1305:
https://github.com/openssh/openssh-portable/tree/V_10_0_P1
PKCS#8·PBES2·scrypt·PKCS#12: https://www.rfc-editor.org/rfc/rfc5958
https://www.rfc-editor.org/rfc/rfc8018 https://www.rfc-editor.org/rfc/rfc7914
https://www.rfc-editor.org/rfc/rfc7292
예전 PEM: https://github.com/openssl/openssl/blob/openssl-3.5.0/crypto/pem/pem_lib.c
JWK: https://www.rfc-editor.org/rfc/rfc8037 (2절), https://www.rfc-editor.org/rfc/rfc7518 (6.4.1절)
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import logging
import re

from cryptography.exceptions import InvalidSignature, InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import (
    dsa,
    ec,
    ed448,
    ed25519,
    mldsa,
    rsa,
    x448,
    x25519,
)
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.poly1305 import Poly1305

from cremore.utils.bcrypt_pbkdf import bcrypt_pbkdf
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

MAX_KEY_BYTES = 65536
# 흔한 OpenSSH 작업 계수는 받으면서 순수 Python bcrypt 작업량을 제한한다
MAX_BCRYPT_ROUNDS = 128
MAX_SALT_BYTES = 64
MAX_PBKDF2_ITERATIONS = 10_000_000
MAX_SCRYPT_N = 1 << 20
MAX_SCRYPT_R = 32
MAX_SCRYPT_P = 16
MAX_SCRYPT_MEMORY = 1 << 30
MAX_SCRYPT_WORK = 1 << 23
_BLOCK = re.compile(
    r"-----BEGIN (RSA PRIVATE KEY|EC PRIVATE KEY|DSA PRIVATE KEY|PRIVATE KEY|OPENSSH PRIVATE KEY|ENCRYPTED PRIVATE KEY)-----\s+"
    r"(?:Proc-Type: 4,ENCRYPTED\r?\nDEK-Info: [A-Z0-9-]+,[0-9A-Fa-f]+\r?\n\r?\n)?"
    r"[A-Za-z0-9+/=\r\n]+-----END \1-----")
EXACT_BASIS = "PRIVATE_KEY_PUBLIC_KEY"


def _evidence(public):
    """공개키의 근거: SPKI SHA-256과 (SSH 인코딩이 있으면) 키 알고리즘·SSH SHA-256"""
    spki = public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    result = {"spki_sha256": hashlib.sha256(spki).hexdigest()}
    try:
        line = public.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
        algorithm, encoded = line.split()[:2]
        result.update(key_algorithm=algorithm.decode("ascii"),
                      ssh_sha256=base64.b64encode(hashlib.sha256(base64.b64decode(encoded)).digest()).decode("ascii").rstrip("="))
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        # 올바른 개인키 유형 중에도 SSH 인코딩이 없는 것이 있다
        logger.debug("_evidence: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
    return result


def _public_identities(public) -> list[str]:
    """
    공개키 하나를 가리키는 ``public:`` 키 목록 (cremore.engine.coverage.issuer_link_engine이 쓰는 형식)

    Args:
        public: cryptography 공개키 객체

    Returns:
        list[str]: "public:spki-sha256:<16진수>"와, SSH 인코딩이 있으면 "public:ssh-sha256:<base64>"
    """
    evidence = _evidence(public)
    return ["public:spki-sha256:" + evidence["spki_sha256"]] + (
        ["public:ssh-sha256:" + evidence["ssh_sha256"]] if evidence.get("ssh_sha256") else [])


def public_links(public, basis=EXACT_BASIS) -> list[tuple[str, str]]:
    """
    호출하는 쪽이 검증한 개인키 재료에서만 다시 만든 공개키의 정확한 연결

    Args:
        public: 개인키에서 다시 만든 공개키 (검증하지 않은 공개키를 넘기면 안 된다)
        basis: 연결 근거 (기본 PRIVATE_KEY_PUBLIC_KEY)

    Returns:
        list[tuple[str, str]]: (public: 키, 근거) 목록
    """
    return [(key, basis) for key in _public_identities(public)]


def ssh_public_key_evidence(value):
    """
    SSH 공개키 한 줄에서 표준 SSH blob·SPKI digest를 만듦

    Args:
        value: SSH 공개키 줄 (예: 'ssh-ed25519 AAAA... comment')

    Returns:
        dict: spki_sha256·key_algorithm·ssh_sha256, 형식이 틀렸거나 지원하지 않는 키면 {}
    """
    if not isinstance(value, str) or not 1 <= len(value) <= MAX_KEY_BYTES:
        return {}
    try:
        parts = value.encode("ascii").split()
        if len(parts) < 2:
            return {}
        public = serialization.load_ssh_public_key(b" ".join(parts[:2]))
        evidence = _evidence(public)
        # 파서가 받아 주더라도 뒤에 덧붙은 바이트와 표준이 아닌 키 본문은 거절한다
        canonical = public.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
        if base64.b64decode(parts[1], validate=True) != base64.b64decode(canonical.split()[1]):
            return {}
        return evidence
    except (ValueError, TypeError, UnicodeError, binascii.Error, UnsupportedAlgorithm) as exc:
        logger.debug("ssh_public_key_evidence: %s handled with a fallback", type(exc).__name__, exc_info=True,
                     extra=STACK_ONLY)
        return {}


def _validated_public_key(private_key):
    """
    개인키 구성요소로 키를 다시 만들고, 알려진 공개 부분이 모두 같을 때만 공개키를 돌려줌

    Args:
        private_key: cryptography 개인키 객체 (RSA·EC·DSA·ML-DSA·Ed25519·Ed448·X25519·X448)

    Returns:
        공개키 객체, 구성요소가 맞지 않거나 지원하지 않는 유형이면 None
    """
    try:
        if isinstance(private_key, rsa.RSAPrivateKey):
            numbers = private_key.private_numbers()
            public = numbers.public_numbers
            if public.n != numbers.p * numbers.q:
                return None
            rebuilt = rsa.RSAPrivateNumbers(
                numbers.p, numbers.q, numbers.d, numbers.dmp1, numbers.dmq1,
                numbers.iqmp, rsa.RSAPublicNumbers(public.e, numbers.p * numbers.q)).private_key()
        elif isinstance(private_key, ec.EllipticCurvePrivateKey):
            rebuilt = ec.derive_private_key(private_key.private_numbers().private_value, private_key.curve)
        elif isinstance(private_key, dsa.DSAPrivateKey):
            numbers = private_key.private_numbers()
            parameters = numbers.public_numbers.parameter_numbers
            if numbers.public_numbers.y != pow(parameters.g, numbers.x, parameters.p):
                return None
            rebuilt = numbers.private_key()
        elif isinstance(private_key, mldsa.MLDSA44PrivateKey | mldsa.MLDSA65PrivateKey | mldsa.MLDSA87PrivateKey):
            cls = next(cls for cls in (mldsa.MLDSA44PrivateKey, mldsa.MLDSA65PrivateKey, mldsa.MLDSA87PrivateKey)
                       if isinstance(private_key, cls))
            rebuilt = cls.from_seed_bytes(private_key.private_bytes_raw())
        else:
            cls = next((cls for cls in _OKP_CLASSES.values() if isinstance(private_key, cls[0])), None)
            if cls is None:
                return None
            rebuilt = cls[0].from_private_bytes(private_key.private_bytes_raw())
        derived = rebuilt.public_key()
        form = serialization.PublicFormat.SubjectPublicKeyInfo
        if derived.public_bytes(serialization.Encoding.DER, form) != private_key.public_key().public_bytes(serialization.Encoding.DER, form):
            return None
        return derived
    except (ValueError, TypeError, OverflowError, UnsupportedAlgorithm) as exc:
        logger.debug("validated_public_key: %s handled with a fallback", type(exc).__name__, exc_info=True,
                     extra=STACK_ONLY)
        return None


def private_key_links(value: str, password: str | None = None) -> list[tuple[str, str]]:
    """
    PEM·OpenSSH 개인키에서 정확한 공개키 신원을 만듦 (암호화한 키는 주어진 UTF-8 비밀번호로만 푼다)

    Args:
        value: PEM 블록 텍스트 (메모리 안에서만 쓴다)
        password: 비밀번호 (없으면 암호화한 키는 건너뛴다)

    Returns:
        list[tuple[str, str]]: (public: 키, PRIVATE_KEY_PUBLIC_KEY) 목록, 풀 수 없거나 검증에 실패하면 []
    """
    if not isinstance(value, str) or not 1 <= len(value) <= MAX_KEY_BYTES or not _BLOCK.fullmatch(value.strip()):
        return []
    try:
        raw = value.strip().encode("ascii")
        secret = _password(password)
        if raw.startswith(b"-----BEGIN OPENSSH"):
            key = _openssh_private(raw, secret)
        else:
            legacy = b"Proc-Type:" in raw
            if legacy:
                if not raw.startswith((b"-----BEGIN RSA ", b"-----BEGIN EC ", b"-----BEGIN DSA ")) or secret is None:
                    return []
                encrypted = True
            else:
                der = base64.b64decode(b"".join(raw.splitlines()[1:-1]), validate=True)
                encrypted = _der_precheck(der)
                if encrypted != raw.startswith(b"-----BEGIN ENCRYPTED "):
                    return []
            if encrypted and secret is None:
                return []
            key = serialization.load_pem_private_key(raw, secret if encrypted else None)
        public = _validated_public_key(key)
        if public is not None:
            return public_links(public)
    except (ValueError, TypeError, UnicodeError, OverflowError, UnsupportedAlgorithm, InvalidTag, InvalidSignature) as exc:
        logger.debug("private_key_links: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
    return []


def encrypted_openssh_public_reference(value):
    """
    암호화한 OpenSSH 개인키의 평문 공개 헤더를 읽음 (비밀 내용은 복호화하지도 믿지도 않는다)

    이 참조를 정확한 자격증명 일치 모음에 넣으면 안 된다. 헤더는 바꿔치기할 수 있고, 해석만으로는 키를 가졌다는 것을
    보일 수 없다.

    Args:
        value: OPENSSH PRIVATE KEY PEM 텍스트

    Returns:
        dict: ssh_public_key_evidence 결과와 basis=ENCRYPTED_OPENSSH_PUBLIC_HEADER, bcrypt로 암호화한 키가 아니거나 형식이
        틀리면 {}
    """
    if not isinstance(value, str) or not 1 <= len(value) <= MAX_KEY_BYTES or not _BLOCK.fullmatch(value.strip()):
        return {}
    if not value.strip().startswith("-----BEGIN OPENSSH PRIVATE KEY-----"):
        return {}
    try:
        body = b"".join(value.strip().encode("ascii").splitlines()[1:-1])
        raw = base64.b64decode(body, validate=True)
        magic = b"openssh-key-v1\x00"
        if not raw.startswith(magic):
            return {}
        offset = len(magic)

        def string():
            nonlocal offset
            if offset + 4 > len(raw):
                raise ValueError
            length = int.from_bytes(raw[offset:offset + 4], "big")
            offset += 4
            if length > MAX_KEY_BYTES or offset + length > len(raw):
                raise ValueError
            field = raw[offset:offset + length]
            offset += length
            return field

        cipher, kdf, options = string(), string(), string()
        if cipher == b"none" or kdf != b"bcrypt" or not options or raw[offset:offset + 4] != b"\x00\x00\x00\x01":
            return {}
        offset += 4
        public_blob, encrypted = string(), string()
        if offset != len(raw) or not encrypted or len(public_blob) < 4:
            return {}
        size = int.from_bytes(public_blob[:4], "big")
        algorithm = public_blob[4:4 + size].decode("ascii")
        result = ssh_public_key_evidence(algorithm + " " + base64.b64encode(public_blob).decode("ascii"))
        return {**result, "basis": "ENCRYPTED_OPENSSH_PUBLIC_HEADER"} if result else {}
    except (ValueError, TypeError, UnicodeError, binascii.Error) as exc:
        logger.debug("encrypted_openssh_public_reference: %s handled with a fallback", type(exc).__name__, exc_info=True,
                     extra=STACK_ONLY)
        return {}


def _password(password):
    """비밀번호를 UTF-8 바이트로 (None은 그대로, 너무 길면 ValueError)"""
    if password is None:
        return None
    if not isinstance(password, str) or len(password) > MAX_KEY_BYTES:
        raise ValueError
    raw = password.encode("utf-8")
    if len(raw) > MAX_KEY_BYTES:
        raise ValueError
    return raw


def _der_parts(data):
    """DER 본문 안의 TLV 목록 (최대 16개, 최소 형식 길이만)"""
    parts, offset = [], 0
    while offset < len(data):
        if len(parts) >= 16 or offset + 2 > len(data):
            raise ValueError
        tag, size = data[offset:offset + 2]
        offset += 2
        if tag & 31 == 31:
            raise ValueError
        if size & 128:
            count = size & 127
            if not 1 <= count <= 3 or offset + count > len(data) or data[offset] == 0:
                raise ValueError
            size = int.from_bytes(data[offset:offset + count], "big")
            offset += count
            if size < 128:
                raise ValueError
        if size > MAX_KEY_BYTES or offset + size > len(data):
            raise ValueError
        parts.append((tag, data[offset:offset + size]))
        offset += size
    return parts


def _sequence(field):
    """SEQUENCE의 하위 TLV 목록"""
    if field[0] != 48:
        raise ValueError
    return _der_parts(field[1])


def _positive(field):
    """최소 형식의 양수 DER INTEGER (최대 8바이트)"""
    tag, raw = field
    if tag != 2 or not 1 <= len(raw) <= 8 or raw[0] & 128 or (len(raw) > 1 and raw[0] == 0 and not raw[1] & 128):
        raise ValueError
    value = int.from_bytes(raw, "big")
    if value == 0:
        raise ValueError
    return value


def _algorithm(field):
    """AlgorithmIdentifier: (OID 본문, 매개변수 TLV)"""
    parts = _sequence(field)
    if len(parts) != 2 or parts[0][0] != 6:
        raise ValueError
    return parts[0][1], parts[1]


def _salt(field):
    """salt OCTET STRING의 길이 확인 (1~MAX_SALT_BYTES)"""
    if field[0] != 4 or not 1 <= len(field[1]) <= MAX_SALT_BYTES:
        raise ValueError


def _der_precheck(data):
    """
    DER 개인키를 불러오기 전 사전 점검

    암호화하지 않은 키면 False, 암호화한 PKCS#8이면 KDF(예전 PBE·PBKDF2·scrypt) 비용이 한도 안일 때 True, 그 밖은 ValueError다.
    """
    if not isinstance(data, bytes) or not 1 <= len(data) <= MAX_KEY_BYTES:
        raise ValueError
    outer = _der_parts(data)
    if len(outer) != 1:
        raise ValueError
    fields = _sequence(outer[0])
    if fields and fields[0][0] == 2:
        return False
    if len(fields) != 2 or fields[1][0] != 4 or not fields[1][1]:
        raise ValueError
    oid, params = _algorithm(fields[0])
    options = _sequence(params)
    if oid in {bytes.fromhex("2a864886f70d010c01") + bytes([n]) for n in range(1, 7)}:
        if len(options) != 2:
            raise ValueError
        _salt(options[0])
        if _positive(options[1]) > MAX_PBKDF2_ITERATIONS:
            raise ValueError
        return True
    if oid != bytes.fromhex("2a864886f70d01050d") or len(options) != 2:
        raise ValueError
    kdf, kdf_params = _algorithm(options[0])
    cipher, iv = _algorithm(options[1])
    ciphers = {bytes.fromhex("6086480165030401") + bytes([n]): (length, 16)
               for n, length in ((2, 16), (22, 24), (42, 32))}
    ciphers[bytes.fromhex("2a864886f70d0307")] = (24, 8)
    if cipher not in ciphers:
        raise ValueError
    keylen, blocklen = ciphers[cipher]
    if iv[0] != 4 or len(iv[1]) != blocklen or len(fields[1][1]) % blocklen:
        raise ValueError
    args = _sequence(kdf_params)
    if not args:
        raise ValueError
    _salt(args[0])
    if kdf == bytes.fromhex("2a864886f70d01050c"):
        if not 2 <= len(args) <= 4 or _positive(args[1]) > MAX_PBKDF2_ITERATIONS:
            raise ValueError
        index = 2
        if len(args) > index and args[index][0] == 2:
            if _positive(args[index]) != keylen:
                raise ValueError
            index += 1
        if len(args) > index:
            prf = _sequence(args[index])
            if (len(prf) not in (1, 2) or prf[0][0] != 6
                    or prf[0][1] not in {bytes.fromhex("2a864886f70d02") + bytes([n]) for n in range(7, 12)}
                    or len(prf) == 2 and prf[1] != (5, b"")):
                raise ValueError
            index += 1
        if index != len(args):
            raise ValueError
    elif kdf == bytes.fromhex("2b06010401da47040b"):
        if len(args) not in (4, 5):
            raise ValueError
        n, r, p = (_positive(arg) for arg in args[1:4])
        if (n < 2 or n & (n - 1) or n > MAX_SCRYPT_N or r > MAX_SCRYPT_R or p > MAX_SCRYPT_P
                or 128 * n * r > MAX_SCRYPT_MEMORY or n * r * p > MAX_SCRYPT_WORK
                or n.bit_length() > 16 * r or len(args) == 5 and _positive(args[4]) != keylen):
            raise ValueError
    else:
        raise ValueError
    return True


class _SSHReader:
    """OpenSSH 키 형식의 uint32·string 읽기 (범위를 벗어나면 ValueError)"""

    def __init__(self, data):
        self.data = data
        self.offset = 0

    def integer(self):
        """OpenSSH 필드 길이 등에 쓰는 빅엔디언 uint32를 읽는다.

        Args:
            없음.

        Returns:
            int: 다음 네 바이트의 정수 값. 네 바이트가 남지 않으면 ValueError.
        """
        if self.offset + 4 > len(self.data):
            raise ValueError
        value = int.from_bytes(self.data[self.offset:self.offset + 4], "big")
        self.offset += 4
        return value

    def string(self):
        """길이 접두사를 검증하고 OpenSSH string 필드의 바이트를 읽는다.

        Args:
            없음.

        Returns:
            bytes: 길이 접두사를 제외한 필드 값. 키 크기 한도나 입력 범위를 넘으면 ValueError.
        """
        size = self.integer()
        if size > MAX_KEY_BYTES or self.offset + size > len(self.data):
            raise ValueError
        value = self.data[self.offset:self.offset + size]
        self.offset += size
        return value

    def remaining(self):
        """커서를 움직이지 않고 아직 읽지 않은 바이트를 반환한다.

        Args:
            없음.

        Returns:
            bytes: 현재 위치부터 입력 끝까지의 바이트.
        """
        return self.data[self.offset:]


def _ssh_field(value):
    """SSH string 필드 인코딩 (uint32 길이 + 값)"""
    return len(value).to_bytes(4, "big") + value


def _openssh_private(raw, password):
    """OpenSSH 개인키를 불러옴 (필요하면 bcrypt KDF로 메모리에서 복호화하고, 헤더의 공개키 blob이 개인키와 같은지 확인)"""
    data = base64.b64decode(b"".join(raw.splitlines()[1:-1]), validate=True)
    magic = b"openssh-key-v1\x00"
    if not data.startswith(magic):
        raise ValueError
    reader = _SSHReader(data[len(magic):])
    cipher, kdf, options = reader.string(), reader.string(), reader.string()
    if reader.integer() != 1:
        raise ValueError
    public_blob, payload = reader.string(), reader.string()
    tag = reader.remaining()
    if cipher == b"none":
        if kdf != b"none" or options or tag:
            raise ValueError
    else:
        if password is None or not password or b"\x00" in password or kdf != b"bcrypt":
            raise ValueError
        ciphers = {f"aes{bits}-{mode}".encode(): (bits // 8, 16, 16, 0)
                   for bits in (128, 192, 256) for mode in ("ctr", "cbc")}
        ciphers.update({f"aes{bits}-gcm@openssh.com".encode(): (bits // 8, 12, 16, 16) for bits in (128, 256)})
        ciphers[b"chacha20-poly1305@openssh.com"] = (64, 0, 8, 16)
        if cipher not in ciphers:
            raise ValueError
        keylen, ivlen, blocklen, taglen = ciphers[cipher]
        if len(tag) != taglen or not payload or len(payload) % blocklen:
            raise ValueError
        reader = _SSHReader(options)
        salt, rounds = reader.string(), reader.integer()
        if reader.remaining() or not 1 <= len(salt) <= MAX_SALT_BYTES or not 1 <= rounds <= MAX_BCRYPT_ROUNDS:
            raise ValueError
        keyiv = bcrypt_pbkdf(password, salt, keylen + ivlen, rounds)
        key, iv = keyiv[:keylen], keyiv[keylen:]
        if cipher.startswith(b"chacha20"):
            # sshkey.c는 cipher_crypt(sequence=0, aadlen=0)로 부르므로 암호화한 길이 필드가 없다
            mac_cipher = Cipher(algorithms.ChaCha20(key[:32], bytes(16)), mode=None).encryptor()
            Poly1305.verify_tag(mac_cipher.update(bytes(32)), payload, tag)
            decryptor = Cipher(algorithms.ChaCha20(key[:32], b"\x01" + bytes(15)), mode=None).decryptor()
        else:
            mode = modes.GCM(iv, tag) if tag else (modes.CTR(iv) if cipher.endswith(b"ctr") else modes.CBC(iv))
            decryptor = Cipher(algorithms.AES(key), mode).decryptor()
        payload = decryptor.update(payload) + decryptor.finalize()
    decoded = (magic + _ssh_field(b"none") * 2 + _ssh_field(b"") + (1).to_bytes(4, "big")
               + _ssh_field(public_blob) + _ssh_field(payload))
    pem = b"-----BEGIN OPENSSH " b"PRIVATE KEY-----\n" + base64.b64encode(decoded) + b"\n-----END OPENSSH " b"PRIVATE KEY-----\n"
    key = serialization.load_ssh_private_key(pem, None)
    public = _validated_public_key(key)
    if public is None:
        raise ValueError
    canonical = public.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
    if base64.b64decode(canonical.split()[1], validate=True) != public_blob:
        raise ValueError
    return key


_OKP_CLASSES = {
    "Ed25519": (ed25519.Ed25519PrivateKey, 32),
    "Ed448": (ed448.Ed448PrivateKey, 57),
    "X25519": (x25519.X25519PrivateKey, 32),
    "X448": (x448.X448PrivateKey, 56),
}


def private_public_key(key):
    """개인키 구성요소로 공개키를 다시 만들어 맞는지 확인 (RSA·EC·Ed25519·Ed448, 맞지 않거나 다른 형식이면 ValueError)

    Args:
        key: RSA·EC·Ed25519·Ed448 개인키 객체.

    Returns:
        object: 개인키 구성요소와 맞는 공개키 객체. 구성요소가 불일치하거나 지원하지 않는 형식이면 ValueError.
    """
    if isinstance(key, rsa.RSAPrivateKey):
        numbers = key.private_numbers()
        public = numbers.public_numbers
        if public.n != numbers.p * numbers.q:
            raise ValueError
        rebuilt = rsa.RSAPrivateNumbers(numbers.p, numbers.q, numbers.d, numbers.dmp1, numbers.dmq1,
                                       numbers.iqmp, rsa.RSAPublicNumbers(public.e, numbers.p * numbers.q)).private_key()
        return rebuilt.public_key()
    if isinstance(key, ec.EllipticCurvePrivateKey):
        derived = ec.derive_private_key(key.private_numbers().private_value, key.curve).public_key()
        if derived.public_numbers() != key.public_key().public_numbers():
            raise ValueError
        return derived
    if isinstance(key, (ed25519.Ed25519PrivateKey, ed448.Ed448PrivateKey)):
        cls = ed25519.Ed25519PrivateKey if isinstance(key, ed25519.Ed25519PrivateKey) else ed448.Ed448PrivateKey
        derived = cls.from_private_bytes(key.private_bytes_raw()).public_key()
        if derived.public_bytes_raw() != key.public_key().public_bytes_raw():
            raise ValueError
        return derived
    raise ValueError
