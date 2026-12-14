"""
OpenBSD 정의 그대로의 bcrypt_pbkdf(lib/libutil/bcrypt_pbkdf.c, lib/libc/crypt/blowfish.c)

OpenSSH 개인키(``kdfname "bcrypt"``)와 signify 비밀 키가 이것으로 암호화 키를 파생한다. CreMore는 bcrypt 의존성이
없으므로 Python으로 쓴 참조 알고리즘이다: 작업량이 ``rounds``와 출력 길이에 비례하므로 호출하는 쪽이 부르기 전에
둘을 제한한다.

Blowfish 초기 상태는 원주율 소수부의 16진수다(Schneier, "Description of a New Variable-Length Key, 64-Bit Block
Cipher (Blowfish)"). OpenBSD 표가 적어 둔 것과 같은 18 + 4 x 256 워드다.
"""

from __future__ import annotations

import hashlib
from functools import cache

_MASK = 0xFFFFFFFF
_HASH_WORDS = 8
_HASH_BYTES = 4 * _HASH_WORDS
_MAGIC = b"OxychromaticBlowfishSwatDynamite"


@cache
def _pi_words() -> tuple[int, ...]:
    """원주율 소수부의 첫 32비트 워드 1042개(Machin 공식, 고정 소수점)"""
    words = 18 + 4 * 256
    bits = 32 * words + 64
    one = 1 << bits

    def arctan(inverse):
        """arctan(1/inverse)를 고정 소수점(2**bits가 1)으로 급수 전개해 구한다"""
        total, term, k, sign = 0, one // inverse, 1, 1
        square = inverse * inverse
        while term:
            total += sign * (term // k)
            term //= square
            k += 2
            sign = -sign
        return total

    pi = 16 * arctan(5) - 4 * arctan(239)
    fraction = (pi - 3 * one) >> 64
    return tuple((fraction >> (32 * (words - 1 - i))) & _MASK for i in range(words))


def _state():
    """Blowfish 초기 P 배열(18)과 S 상자(4 x 256)"""
    words = _pi_words()
    return list(words[:18]), list(words[18:])


def _stream(data: bytes):
    """Blowfish_stream2word: ``data``를 돌아가며 읽은 big-endian 워드"""
    position, size = 0, len(data)
    while True:
        word = 0
        for _ in range(4):
            word = (word << 8) | data[position]
            position = (position + 1) % size
        yield word


def _encipher(p, s, left, right):
    """Blowfish 블록 하나(16라운드) 암호화"""
    for i in range(0, 16, 2):
        left ^= p[i]
        right ^= ((((s[left >> 24] + s[0x100 | (left >> 16) & 0xFF]) & _MASK) ^ s[0x200 | (left >> 8) & 0xFF])
                  + s[0x300 | left & 0xFF]) & _MASK
        right ^= p[i + 1]
        left ^= ((((s[right >> 24] + s[0x100 | (right >> 16) & 0xFF]) & _MASK) ^ s[0x200 | (right >> 8) & 0xFF])
                 + s[0x300 | right & 0xFF]) & _MASK
    return right ^ p[17], left ^ p[16]


def _expand(p, s, key: bytes, data: bytes | None):
    """Blowfish_expandstate(``data``가 있을 때) 또는 Blowfish_expand0state(``data``가 None일 때)"""
    words = _stream(key)
    for i in range(18):
        p[i] ^= next(words)
    salt = _stream(data) if data is not None else None
    left = right = 0
    for table, size in ((p, 18), (s, 1024)):
        for i in range(0, size, 2):
            if salt is not None:
                left ^= next(salt)
                right ^= next(salt)
            left, right = _encipher(p, s, left, right)
            table[i], table[i + 1] = left, right


def _bcrypt_hash(sha2pass: bytes, sha2salt: bytes) -> bytes:
    """bcrypt_pbkdf 안의 bcrypt 해시 한 번(32바이트)"""
    p, s = _state()
    _expand(p, s, sha2pass, sha2salt)
    for _ in range(64):
        _expand(p, s, sha2salt, None)
        _expand(p, s, sha2pass, None)
    words = _stream(_MAGIC)
    data = [next(words) for _ in range(_HASH_WORDS)]
    for _ in range(64):
        for i in range(0, _HASH_WORDS, 2):
            data[i], data[i + 1] = _encipher(p, s, data[i], data[i + 1])
    return b"".join(word.to_bytes(4, "little") for word in data)


def bcrypt_pbkdf(password: bytes, salt: bytes, length: int, rounds: int) -> bytes:
    """
    OpenBSD bcrypt_pbkdf(3)

    Args:
        password: 비밀번호 (비어 있으면 안 된다)
        salt: salt (1 MiB 이하)
        length: 출력 길이(1~1024바이트)
        rounds: 라운드 수 (1 이상)

    Returns:
        bytes: 파생 키, OpenBSD가 거절하는 입력이면 ValueError(BCRYPT_PBKDF_INVALID_PARAMETERS)
    """
    if (rounds < 1 or not password or not salt or length < 1
            or length > _HASH_BYTES * _HASH_BYTES or len(salt) > 1 << 20):
        raise ValueError("BCRYPT_PBKDF_INVALID_PARAMETERS")
    stride = (length + _HASH_BYTES - 1) // _HASH_BYTES
    amount = (length + stride - 1) // stride
    sha2pass = hashlib.sha512(password).digest()
    key = bytearray(length)
    remaining, count = length, 1
    while remaining > 0:
        sha2salt = hashlib.sha512(salt + count.to_bytes(4, "big")).digest()
        block = _bcrypt_hash(sha2pass, sha2salt)
        out = bytearray(block)
        for _ in range(1, rounds):
            block = _bcrypt_hash(sha2pass, hashlib.sha512(block).digest())
            for j in range(_HASH_BYTES):
                out[j] ^= block[j]
        written = 0
        for i in range(min(amount, remaining)):
            destination = i * stride + (count - 1)
            if destination >= length:
                break
            key[destination] = out[i]
            written += 1
        remaining -= written
        count += 1
    return bytes(key)
