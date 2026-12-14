"""
찾은 SSH 개인 키가 github.com·gitlab.com·Bitbucket Cloud에 등록된 키인지 확인

공개 키 질의만 한다: 서명 없는 USERAUTH_REQUEST(has_signature=FALSE)로 "이 공개 키를 받겠느냐"를 묻고, 서버는
SSH_MSG_USERAUTH_PK_OK(60) 또는 SSH_MSG_USERAUTH_FAILURE(51)로 답한다. 서명하지 않으니 인증·세션은 생기지 않는다.
개인 키는 메모리에서 공개 키를 다시 만드는 데만 쓰고, 밖으로 보내는 것은 공개 키 블롭뿐이다.

전송은 최소로: 판 교환 → KEXINIT → curve25519-sha256 → ssh-ed25519 호스트 키 서명 확인과 공식 지문 고정 → NEWKEYS →
aes128-ctr·aes256-ctr + hmac-sha2-256·hmac-sha2-512 → ssh-userauth → 질의 하나 → 끊기. 지문이 공식 문서 값과 다르면 질의를
보내지 않는다. 세 곳에서 모두 받지 않으면 다른 서버의 키일 수 있으니 무효가 아니라 결론 없음이다.

근거:
공개 키 질의 https://www.rfc-editor.org/rfc/rfc4252#section-7
전송·키 만들기 https://www.rfc-editor.org/rfc/rfc4253
curve25519-sha256 https://www.rfc-editor.org/rfc/rfc8731
ssh-ed25519 https://www.rfc-editor.org/rfc/rfc8709
aes-ctr https://www.rfc-editor.org/rfc/rfc4344
hmac-sha2 https://www.rfc-editor.org/rfc/rfc6668
rsa-sha2-512 https://www.rfc-editor.org/rfc/rfc8332
PuTTY 키 파일 https://the.earth.li/~sgtatham/putty/0.83/htmldoc/AppendixC.html
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import logging
import os
import socket
import threading
import time

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa, x25519
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from cremore.config import VERIFICATION_RECHECK_MAX_KEYS, VERIFICATION_RECHECK_SECONDS
from cremore.engine.detection.public_key_engine import MAX_KEY_BYTES, private_public_key
from cremore.engine.detection.service_check_engine import _take_turn as take_turn
from cremore.engine.detection.service_check_engine import result
from cremore.engine.detection.verifier_engine import (
    VerificationResult,
    VerificationState,
    VerifierConfig,
    register,
)
from cremore.utils.http_client import bounded_request, create_client
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

VERIFIED, INDETERMINATE = VerificationState.VERIFIED, VerificationState.INDETERMINATE
UNSUPPORTED = VerificationState.UNSUPPORTED

# (호스트, 포트, owner_kind, 공식 ssh-ed25519 호스트 키 지문 SHA256(base64, '=' 없음)). 지문 근거:
# GitHub https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/githubs-ssh-key-fingerprints
# GitLab.com https://docs.gitlab.com/user/gitlab_com/#ssh-host-keys-fingerprints
# Bitbucket Cloud https://support.atlassian.com/bitbucket-cloud/docs/configure-ssh-and-two-step-verification/
#   (2026-12-10 뒤 bitbucket.org는 SSH를 받지 않고 ssh.bitbucket.org가 받는다 — 같은 지문,
#   https://support.atlassian.com/bamboo/kb/prepare-bamboo-data-center-repositories-for-bitbucket-cloud-ssh-hostname-change/)
HOSTS = (
    ("github.com", 22, "github_ssh_key", "+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"),
    ("gitlab.com", 22, "gitlab_ssh_key", "eUXGGm1YGsMAS7vkcx6JOJdOGHPem5gQp4taiCfCLB8"),
    ("ssh.bitbucket.org", 22, "bitbucket_ssh_key", "ybgmFkzwOSotHTHLJgHO0QN8L0xErw6vd0VhFA9m3SM"),
)
USER = b"git"
VERSION = b"SSH-2.0-CreMore"
# 패킷 하나 상한(구현이 반드시 받아야 하는 크기), 연결 하나에서 받는 전체 상한, 판 줄 앞에 올 수 있는 줄 수
MAX_PACKET = 35000
MAX_RECEIVED = 1 << 18
MAX_BANNER_LINES = 32
# 클라이언트가 바라는 순서. 서버 목록과의 교집합에서 이 순서로 첫째를 고른다
KEX = (b"curve25519-sha256", b"curve25519-sha256@libssh.org")
HOST_KEY = (b"ssh-ed25519",)
CIPHERS = {b"aes128-ctr": 16, b"aes256-ctr": 32}
MACS = {b"hmac-sha2-256": hashlib.sha256, b"hmac-sha2-512": hashlib.sha512}
# 질의할 수 있는 공개 키 종류. RSA는 SHA-1 서명 이름(ssh-rsa)을 받지 않는 서버가 있어 rsa-sha2-512로 묻는다
KEY_KINDS = {b"ssh-ed25519": b"ssh-ed25519", b"ssh-rsa": b"rsa-sha2-512", b"ecdsa-sha2-nistp256": b"ecdsa-sha2-nistp256",
             b"ecdsa-sha2-nistp384": b"ecdsa-sha2-nistp384", b"ecdsa-sha2-nistp521": b"ecdsa-sha2-nistp521"}
# 기다리는 답 사이에 와도 되는 메시지: IGNORE·DEBUG·EXT_INFO·USERAUTH_BANNER
_SKIP = {2, 4, 7, 53}


class _Stop(Exception):
    """질의를 마치지 못한 안전한 까닭(오류 코드만 싣는다)"""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _string(value: bytes) -> bytes:
    """SSH string (uint32 길이 + 값)"""
    return len(value).to_bytes(4, "big") + value


def _mpint(value: bytes) -> bytes:
    """부호 없는 빅엔디언 바이트를 SSH mpint로 (앞의 0을 떼고, 최상위 비트가 서면 0 한 바이트를 붙인다)"""
    number = int.from_bytes(value, "big")
    return _string(number.to_bytes((number.bit_length() + 8) // 8, "big") if number else b"")


class _Reader:
    """SSH string 읽기 (범위를 벗어나면 ValueError)"""

    def __init__(self, data: bytes) -> None:
        self.data, self.offset = data, 0

    def string(self) -> bytes:
        size = int.from_bytes(self.data[self.offset:self.offset + 4], "big")
        if self.offset + 4 > len(self.data) or self.offset + 4 + size > len(self.data):
            raise ValueError
        self.offset += 4 + size
        return self.data[self.offset - size:self.offset]

    def take(self, size: int) -> bytes:
        if self.offset + size > len(self.data):
            raise ValueError
        self.offset += size
        return self.data[self.offset - size:self.offset]


def _text(secret: str) -> str:
    """JSON·코드 문자열의 줄바꿈 이스케이프(\\n)와 YAML 들여쓰기를 걷어 낸 키 글 (빈 줄은 둔다 — 예전 PEM 암호 머리글 뒤)"""
    text = secret.replace("\\r", "").replace("\\n", "\n").strip()
    return "\n".join(line.strip() for line in text.splitlines()) + "\n"


def public_key(secret: str) -> tuple[bytes, bytes] | VerificationResult:
    """
    개인 키(PEM·OpenSSH·PuTTY)에서 질의할 (알고리즘 이름, 공개 키 블롭)

    PEM·OpenSSH는 개인 키 구성요소로 공개 키를 다시 만든다(파일에 적힌 공개 부분을 믿지 않는다). PuTTY는 파일의
    Public-Lines를 그대로 쓴다.

    Args:
        secret: 탐지한 키 글 (메모리 안에서만 쓴다)

    Returns:
        tuple[bytes, bytes] | VerificationResult: (예: b"rsa-sha2-512", 블롭), 부를 수 없으면 UNSUPPORTED 결과
        (KEY_FORMAT·KEY_ENCRYPTED·KEY_TYPE_NOT_SUPPORTED)
    """
    if not isinstance(secret, str) or not 1 <= len(secret) <= MAX_KEY_BYTES:
        return result(UNSUPPORTED, "KEY_FORMAT")
    text = _text(secret)
    try:
        if text.startswith("PuTTY-User-Key-File-"):
            return _putty(text)
        data = text.encode("ascii")
        if text.startswith("-----BEGIN OPENSSH PRIVATE KEY-----"):
            key = serialization.load_ssh_private_key(data, None)
        else:
            key = serialization.load_pem_private_key(data, None)
    except TypeError:  # 암호가 걸린 키: 풀지 않는다
        return result(UNSUPPORTED, "KEY_ENCRYPTED")
    except UnsupportedAlgorithm:
        return result(UNSUPPORTED, "KEY_TYPE_NOT_SUPPORTED")
    except (ValueError, UnicodeError, binascii.Error) as exc:
        logger.debug("public_key: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return result(UNSUPPORTED, "KEY_FORMAT")
    if not isinstance(key, rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey | ed25519.Ed25519PrivateKey):
        return result(UNSUPPORTED, "KEY_TYPE_NOT_SUPPORTED")
    try:
        line = private_public_key(key).public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
    except ValueError:  # 구성요소가 맞지 않거나 SSH 인코딩이 없는 곡선
        return result(UNSUPPORTED, "KEY_TYPE_NOT_SUPPORTED")
    return _kind(base64.b64decode(line.split()[1]))


def _putty(text: str, *, encrypted_ok: bool = False) -> tuple[bytes, bytes] | VerificationResult:
    """
    PuTTY .ppk의 Public-Lines 블롭 — 암호가 없으면 Private-Lines에서 다시 만든 공개 키와 같을 때만(남의 공개 키를 붙인
    파일을 막는다). 암호가 걸렸으면 encrypted_ok일 때만 공개 줄을 그대로 쓴다(개인 키와 짝인지 볼 수 없다)
    """
    lines = text.splitlines()
    fields = dict(line.split(": ", 1) for line in lines if ": " in line)
    encrypted = fields.get("Encryption", "none") != "none"
    if encrypted and not encrypted_ok:
        return result(UNSUPPORTED, "KEY_ENCRYPTED")
    start = next((i + 1 for i, line in enumerate(lines) if line.startswith("Public-Lines: ")), 0)
    count = fields.get("Public-Lines", "")
    if not start or not count.isdigit():
        return result(UNSUPPORTED, "KEY_FORMAT")
    encoded = "".join(lines[start:start + int(count)])
    blob = base64.b64decode(encoded, validate=True)
    kind = lines[0].split(": ", 1)[-1]
    # 모양이 맞는 공개 키인지(덧붙은 바이트 없이)만 본다
    loaded = serialization.load_ssh_public_key(f"{kind} {encoded}".encode("ascii"))
    canonical = loaded.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
    if base64.b64decode(canonical.split()[1]) != blob:
        return result(UNSUPPORTED, "KEY_FORMAT")
    if not encrypted:
        private_start = next((i + 1 for i, line in enumerate(lines) if line.startswith("Private-Lines: ")), 0)
        private_count = fields.get("Private-Lines", "")
        if not private_start or not private_count.isdigit():
            return result(UNSUPPORTED, "KEY_FORMAT")
        private = base64.b64decode("".join(lines[private_start:private_start + int(private_count)]), validate=True)
        if not _putty_pair(loaded, private):
            return result(UNSUPPORTED, "KEY_PARTS_MISMATCH")
    return _kind(blob)


def _putty_pair(public, private: bytes) -> bool:
    """암호 없는 .ppk의 개인 키 줄이 공개 키와 짝인가 (ed25519 비밀 32바이트, RSA d·p·q·iqmp의 p×q, ECDSA 비밀 스칼라)"""
    reader = _Reader(private)
    try:
        if isinstance(public, ed25519.Ed25519PublicKey):
            derived = ed25519.Ed25519PrivateKey.from_private_bytes(reader.string()).public_key()
            return derived.public_bytes_raw() == public.public_bytes_raw()
        if isinstance(public, rsa.RSAPublicKey):
            reader.string()  # d
            p, q = (int.from_bytes(reader.string(), "big") for _ in range(2))
            return p * q == public.public_numbers().n
        if isinstance(public, ec.EllipticCurvePublicKey):
            derived = ec.derive_private_key(int.from_bytes(reader.string(), "big"), public.curve).public_key()
            return derived.public_numbers() == public.public_numbers()
    except ValueError:
        return False
    return False


def encrypted_public_key(secret: str) -> tuple[bytes, bytes] | VerificationResult:
    """
    암호가 걸린 개인 키 파일에 평문으로 함께 적힌 공개 키 (OpenSSH openssh-key-v1 머리, PuTTY Public-Lines) — 암호는 풀지 않는다.
    PEM(PKCS#8·PKCS#1) 암호 키는 공개 키가 없어 KEY_ENCRYPTED
    """
    text = _text(secret)
    try:
        if text.startswith("PuTTY-User-Key-File-"):
            return _putty(text, encrypted_ok=True)
        if text.startswith("-----BEGIN OPENSSH PRIVATE KEY-----"):
            body = "".join(line for line in text.splitlines() if not line.startswith("-----"))
            reader = _Reader(base64.b64decode(body, validate=True))
            if reader.take(15) != b"openssh-key-v1\x00":
                return result(UNSUPPORTED, "KEY_FORMAT")
            reader.string(), reader.string(), reader.string()  # 암호 이름, KDF 이름, KDF 옵션
            if int.from_bytes(reader.take(4), "big") != 1:
                return result(UNSUPPORTED, "KEY_FORMAT")
            blob = reader.string()
            serialization.load_ssh_public_key(_Reader(blob).string() + b" " + base64.b64encode(blob))
            return _kind(blob)
    except (ValueError, UnicodeError, binascii.Error, UnsupportedAlgorithm) as exc:
        logger.debug("encrypted_public_key: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return result(UNSUPPORTED, "KEY_FORMAT")
    return result(UNSUPPORTED, "KEY_ENCRYPTED")


def _kind(blob: bytes) -> tuple[bytes, bytes] | VerificationResult:
    """블롭의 키 종류로 질의 알고리즘 이름을 고른다"""
    algorithm = KEY_KINDS.get(_Reader(blob).string())
    return (algorithm, blob) if algorithm else result(UNSUPPORTED, "KEY_TYPE_NOT_SUPPORTED")


class _Wire:
    """마감 시간 안에서만 읽고 쓰는 SSH 패킷 전송 (패킷 MAX_PACKET, 받는 전체 MAX_RECEIVED 상한)"""

    def __init__(self, sock, deadline: float) -> None:
        self.sock, self.deadline, self.buffer, self.received = sock, deadline, b"", 0
        self.seq_out = self.seq_in = 0
        self.out = self.into = None  # NEWKEYS 뒤: (암호기, MAC 키, 해시)

    def _left(self) -> float:
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError
        return left

    def raw(self, data: bytes) -> None:
        self.sock.settimeout(self._left())
        self.sock.sendall(data)

    def take(self, size: int) -> bytes:
        while len(self.buffer) < size:
            self.sock.settimeout(self._left())
            chunk = self.sock.recv(4096)
            self.received += len(chunk)
            if not chunk or self.received > MAX_RECEIVED:
                raise ConnectionError
            self.buffer += chunk
        data, self.buffer = self.buffer[:size], self.buffer[size:]
        return data

    def version(self) -> bytes:
        """서버 판 줄 (그 앞에 다른 줄이 올 수 있다, 줄마다 255바이트까지)"""
        for _ in range(MAX_BANNER_LINES):
            line = b""
            while not line.endswith(b"\n"):
                line += self.take(1)
                if len(line) > 255:
                    raise ValueError
            if line.startswith((b"SSH-2.0-", b"SSH-1.99-")):
                return line.rstrip(b"\r\n")
        raise ValueError

    def send(self, payload: bytes) -> None:
        block = 16 if self.out else 8
        pad = block - (5 + len(payload)) % block
        pad += block if pad < 4 else 0
        packet = (1 + len(payload) + pad).to_bytes(4, "big") + bytes([pad]) + payload + os.urandom(pad)
        if self.out:
            cipher, key, digest = self.out
            packet = cipher.update(packet) + hmac.new(key, self.seq_out.to_bytes(4, "big") + packet, digest).digest()
        self.seq_out = (self.seq_out + 1) & 0xFFFFFFFF
        self.raw(packet)

    def read(self) -> bytes:
        head = self.take(16 if self.into else 4)
        if self.into:
            head = self.into[0].update(head)
        length = int.from_bytes(head[:4], "big")
        if not 16 <= length + 4 <= MAX_PACKET:  # 가장 작은 패킷도 16바이트다(채움 4바이트 이상, 블록 8 이상)
            raise ValueError
        rest = self.take(length + 4 - len(head))
        packet = head + (self.into[0].update(rest) if self.into else rest)
        if self.into:
            _, key, digest = self.into
            expected = hmac.new(key, self.seq_in.to_bytes(4, "big") + packet, digest).digest()
            if not hmac.compare_digest(self.take(len(expected)), expected):
                raise ValueError
        self.seq_in = (self.seq_in + 1) & 0xFFFFFFFF
        pad = packet[4]
        if not 4 <= pad < length:
            raise ValueError
        return packet[5:4 + length - pad]

    def expect(self, *types: int) -> bytes:
        """기다리는 종류의 메시지 (사이의 IGNORE·DEBUG·EXT_INFO·BANNER는 건너뛴다, 그 밖은 ValueError)"""
        while True:
            payload = self.read()
            if payload and payload[0] in types:
                return payload
            if not payload or payload[0] not in _SKIP:
                raise ValueError

    def start(self, shared: bytes, exchange_hash: bytes, chosen: dict) -> None:
        """NEWKEYS 뒤 암호·MAC을 켠다 (첫 키 교환이라 세션 ID = H)"""

        def derive(letter: bytes, size: int) -> bytes:
            out = hashlib.sha256(shared + exchange_hash + letter + exchange_hash).digest()
            while len(out) < size:
                out += hashlib.sha256(shared + exchange_hash + out).digest()
            return out[:size]

        def side(cipher: bytes, mac: bytes, letters: bytes, encrypt: bool):
            iv, key, mac_key = (derive(letters[i:i + 1], size) for i, size in
                                enumerate((16, CIPHERS[cipher], MACS[mac]().digest_size)))
            aes = Cipher(algorithms.AES(key), modes.CTR(iv))
            return aes.encryptor() if encrypt else aes.decryptor(), mac_key, MACS[mac]

        self.out = side(chosen["cipher_out"], chosen["mac_out"], b"ACE", True)
        self.into = side(chosen["cipher_in"], chosen["mac_in"], b"BDF", False)


def _negotiate(server_kexinit: bytes) -> dict:
    """서버 KEXINIT과 겹치는 알고리즘 (클라이언트 순서로 첫째, 하나라도 없으면 SSH_ALGORITHM_MISMATCH)"""
    reader = _Reader(server_kexinit[17:])
    lists = [set(reader.string().split(b",")) for _ in range(10)]
    # 한계: 서버가 추측한 첫 키 교환 패킷(first_kex_packet_follows)은 다루지 않는다 — 실제 서버들은 보내지 않는다
    wanted = {"kex": (KEX, 0), "host_key": (HOST_KEY, 1), "cipher_out": (CIPHERS, 2), "cipher_in": (CIPHERS, 3),
              "mac_out": (MACS, 4), "mac_in": (MACS, 5), "comp_out": ((b"none",), 6), "comp_in": ((b"none",), 7)}
    chosen = {name: next((a for a in ours if a in lists[index]), None) for name, (ours, index) in wanted.items()}
    if None in chosen.values():
        raise _Stop("SSH_ALGORITHM_MISMATCH")
    return chosen


def _client_kexinit() -> bytes:
    lists = (KEX, HOST_KEY, CIPHERS, CIPHERS, MACS, MACS, (b"none",), (b"none",), (), ())
    return bytes([20]) + os.urandom(16) + b"".join(_string(b",".join(names)) for names in lists) + bytes(5)


def ask(host: str, port: int, fingerprint: str | None, algorithm: bytes, blob: bytes, timeout: float, open_socket=None) -> bool:
    """
    서버 하나에 공개 키 질의 한 번 (연결 전체가 timeout 안에 끝나야 한다)

    Args:
        host: 호스트
        port: 포트
        fingerprint: 고정한 ssh-ed25519 호스트 키 지문 (SHA256 base64, '=' 없음)
        algorithm: 질의 알고리즘 이름 (예: b"ssh-ed25519")
        blob: 공개 키 블롭
        timeout: 연결 하나의 마감 시간(초)
        open_socket: 주입한 연결 함수 (socket.create_connection 꼴, 시험용)

    Returns:
        bool: 서버가 PK_OK면 True, FAILURE면 False. 질의를 마치지 못하면 _Stop·연결·프로토콜 예외
    """
    deadline = time.monotonic() + timeout
    with (open_socket or socket.create_connection)((host, port), timeout=timeout) as sock:
        wire = _Wire(sock, deadline)
        wire.raw(VERSION + b"\r\n")
        server_version = wire.version()
        client_kexinit = _client_kexinit()
        wire.send(client_kexinit)
        server_kexinit = wire.expect(20)
        chosen = _negotiate(server_kexinit)
        ephemeral = x25519.X25519PrivateKey.generate()
        q_c = ephemeral.public_key().public_bytes_raw()
        wire.send(bytes([30]) + _string(q_c))
        reply = _Reader(wire.expect(31)[1:])
        host_key, q_s, signature = reply.string(), reply.string(), reply.string()
        # 호스트 키: 공식 문서의 지문이 아니면 아무것도 더 보내지 않는다(회사 서버는 지문이 없어 고정하지 않는다)
        if fingerprint and base64.b64encode(hashlib.sha256(host_key).digest()).decode("ascii").rstrip("=") != fingerprint:
            raise _Stop("HOST_KEY_MISMATCH")
        shared = _mpint(ephemeral.exchange(x25519.X25519PublicKey.from_public_bytes(q_s)))
        exchange_hash = hashlib.sha256(b"".join(_string(part) for part in (
            VERSION, server_version, client_kexinit, server_kexinit, host_key, q_c, q_s)) + shared).digest()
        key_reader, sig_reader = _Reader(host_key), _Reader(signature)
        if key_reader.string() != b"ssh-ed25519" or sig_reader.string() != b"ssh-ed25519":
            raise _Stop("HOST_KEY_MISMATCH")
        try:
            ed25519.Ed25519PublicKey.from_public_bytes(key_reader.string()).verify(sig_reader.string(), exchange_hash)
        except InvalidSignature:
            raise _Stop("HOST_KEY_MISMATCH") from None
        wire.send(bytes([21]))
        wire.expect(21)
        wire.start(shared, exchange_hash, chosen)
        wire.send(bytes([5]) + _string(b"ssh-userauth"))
        wire.expect(6)
        wire.send(bytes([50]) + _string(USER) + _string(b"ssh-connection") + _string(b"publickey") + b"\x00"
                  + _string(algorithm) + _string(blob))
        return wire.expect(60, 51)[0] == 60


def company_hosts(config: VerifierConfig) -> list[tuple[str, int, str, None]]:
    """
    회사 서버: CreMore에 연동한 GitHub Enterprise Server·자체 GitLab, 환경 설정 "회사 서버 주소"(포트 없이 적은 것)의 SSH 22

    GHES는 그 서버의 메타 API가 HTTPS로 알려 주는 ed25519 지문으로 고정한다(verify에서). 자체 GitLab·회사 서버 주소는 지문을
    알릴 공식 API가 없어 고정하지 않는다. 한계: 사내망에서 가로챈 서버가 거짓으로 받아 준다고 답할 수 있다.
    """
    found: dict[str, str] = {}
    for hosts, kind, cloud in ((config.known_github_hosts, "ghes_ssh_key", "github.com"),
                               (config.known_gitlab_hosts, "gitlab_self_managed_ssh_key", "gitlab.com")):
        for host in hosts:
            name = host.split(":")[0].lower()
            if name and name != cloud:
                found.setdefault(name, kind)
    for host in sorted(config.allowed_hosts):
        if ":" not in host:
            found.setdefault(host, "company_ssh_key")
    return [(host, 22, kind, None) for host, kind in found.items()]


def ghes_fingerprint(host: str, client, timeout: float) -> str | None:
    """
    GitHub Enterprise Server가 메타 API(`GET /api/v3/meta`의 ssh_key_fingerprints.SHA256_ED25519)로 알리는 호스트 키 지문

    https://docs.github.com/en/enterprise-server@3.19/rest/meta/meta — 인증 없이 읽는 공개 메타 정보(HTTPS로 받아 SSH 호스트 키를
    고정한다). 받지 못하면 None(고정하지 않는다)
    """
    owns = client is None
    client = client or create_client(timeout=timeout, follow_redirects=False)
    try:
        response = bounded_request(client, "GET", f"https://{host}/api/v3/meta", headers={"Accept": "application/json"},
                                   max_response_bytes=1 << 20)
        value = (response.json().get("ssh_key_fingerprints") or {}).get("SHA256_ED25519") if response.status_code == 200 else None
    except Exception as exc:  # 메타를 못 받으면 고정 없이 묻는다(문서의 한계)
        logger.debug("ghes_fingerprint: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        value = None
    finally:
        if owns:
            client.close()
    return value.removeprefix("SHA256:").rstrip("=") if isinstance(value, str) and len(value) < 128 else None


class SshKeyQuery:
    """
    SSH 개인 키: 공개 키를 github.com·gitlab.com·ssh.bitbucket.org에 차례로 묻고 처음 받아 주는 곳에서 멈춘다

    받아 주면 그 서비스에 등록된 키(유효), 모두 받지 않으면 다른 서버의 키일 수 있어 결론 없음(NOT_REGISTERED_HERE).
    서명하지 않으니 로그인·세션은 생기지 않는다.
    """

    service, recheck, billable, intrusive = "ssh_key", True, False, False

    def __init__(self) -> None:
        # 어디서도 받지 않은 공개 키(SSH 키가 아닌 TLS 키 등)는 다시 확인 주기 동안 다시 묻지 않는다(엔진은 결론 없음을 기억하지 않는다)
        self._unregistered: dict[str, float] = {}
        self._lock = threading.Lock()

    def verify(self, *, secret: str, identifier: str, config: VerifierConfig, client=None, context=None,
               open_socket=None, hosts=None) -> VerificationResult:
        if not config.enabled:
            return VerificationResult(VerificationState.NOT_ATTEMPTED)
        key, encrypted = public_key(secret), False
        if isinstance(key, VerificationResult) and key.error_code == "KEY_ENCRYPTED":
            # 암호가 걸린 키도 평문 공개 키가 있으면 등록 여부를 묻는다(쓰려면 암호가 필요하다는 사실과 함께)
            key, encrypted = encrypted_public_key(secret), True
        if isinstance(key, VerificationResult):
            return key
        algorithm, blob = key
        digest = hashlib.sha256(blob).hexdigest()
        with self._lock:
            if time.monotonic() - self._unregistered.get(digest, -VERIFICATION_RECHECK_SECONDS) < VERIFICATION_RECHECK_SECONDS:
                return result(INDETERMINATE, "NOT_REGISTERED_HERE")
        called, problem = [], ""
        for host, port, owner_kind, fingerprint in hosts or (*HOSTS, *company_hosts(config)):
            if owner_kind == "ghes_ssh_key" and fingerprint is None:
                fingerprint = ghes_fingerprint(host, client, config.timeout)
            called.append(f"{host}:{port}")
            # 같은 서버에 SSH 연결이 몰리지 않게 HTTP 확인과 같은 서버별 간격·쉬기를 쓴다
            if not take_turn(host):
                problem = problem or "PROVIDER_RATE_LIMITED"
                continue
            try:
                accepted = ask(host, port, fingerprint, algorithm, blob, config.timeout, open_socket)
            except _Stop as stop:
                problem = problem or stop.code
                continue
            except Exception as exc:  # 연결·프로토콜 실패는 무효의 증거가 아니다
                logger.debug("SshKeyQuery: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
                problem = problem or "PROVIDER_UNREACHABLE"
                continue
            if accepted:
                found = result(VERIFIED, owner_kind=owner_kind, **({"key_encrypted": "1"} if encrypted else {}))
                found.called_host = ",".join(called)
                return found
        # 한 곳이라도 묻지 못했으면 그 까닭이 앞선다(그곳에 등록된 키일 수 있다)
        found = result(INDETERMINATE, problem or "NOT_REGISTERED_HERE")
        if not problem:
            with self._lock:
                if len(self._unregistered) >= VERIFICATION_RECHECK_MAX_KEYS:
                    self._unregistered.pop(next(iter(self._unregistered)))
                self._unregistered[digest] = time.monotonic()
        found.called_host = ",".join(called)
        return found


DETECTOR_IDS = ("private-key-v1", "gitleaks-private-key-v1", "putty-private-key-v1")


def register_all() -> None:
    """SSH 개인 키 탐지기에 공개 키 질의 검증기를 등록"""
    query = SshKeyQuery()
    for detector_id in DETECTOR_IDS:
        register(detector_id, query)


__all__ = ("DETECTOR_IDS", "HOSTS", "SshKeyQuery", "ask", "public_key", "register_all")
