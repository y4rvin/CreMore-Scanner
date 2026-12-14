"""
가상 키 모양의 CRC 확인만 — 탐지 규칙 digest가 이 경로를 담아 옮기지 않는다

crc_valid: 탐지기 validate — 마지막 6자 == base62(crc32(앞부분))
"""

from __future__ import annotations

import zlib

ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
CRC_LENGTH = 6


def _crc(data: bytes) -> str:
    """CRC32(IEEE)의 base62 6자(앞을 '0'으로 채움). 62^6 > 2^32라 늘 6자에 들어간다"""
    v = zlib.crc32(data) & 0xFFFFFFFF
    out = ""
    for _ in range(CRC_LENGTH):
        v, r = divmod(v, 62)
        out = ALPHABET[r] + out
    return out


def crc_valid(token: bytes | str) -> bool:
    """마지막 6자가 base62(crc32(앞부분))인지(탐지기 validate는 일치한 원본 bytes로 부른다)"""
    raw = token if isinstance(token, bytes) else token.encode()
    return len(raw) >= CRC_LENGTH and _crc(raw[:-CRC_LENGTH]).encode() == raw[-CRC_LENGTH:]
