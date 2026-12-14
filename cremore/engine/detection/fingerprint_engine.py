"""
자격증명 지문과 가림

탐지 결과는 비밀을 저장하지 않고도 중복을 없애고 가리킬 수 있어야 한다. 지문은 자격증명 재료의 단방향 SHA-256
(tenant별로 분리하려면 키를 쓴다)이고, 힌트는 사람이 알아볼 만큼만 남긴 가린 형태다.
"""

from __future__ import annotations

import hashlib
import hmac

_FINGERPRINT_DOMAIN = b"cremore-credential-fingerprint-v1\x00"


def fingerprint(material: bytes, *, key: bytes | None = None) -> str:
    """
    자격증명 ``material``의 안정적이고 되돌릴 수 없는 지문

    ``key``가 있으면 HMAC이라 다른 키를 쓰는 tenant 사이에서 같은 비밀이 서로 연결되지 않는다. 두 경우 모두 도메인 구분
    접두사를 앞에 붙인다.

    Args:
        material: 지문을 낼 자격증명 바이트 (메모리 안에서만 쓴다)
        key: 설치 지문 키 (없으면 키 없는 SHA-256)

    Returns:
        str: 64자 16진수 지문
    """

    if key:
        return hmac.new(key, _FINGERPRINT_DOMAIN + material, hashlib.sha256).hexdigest()
    digest = hashlib.sha256()
    digest.update(_FINGERPRINT_DOMAIN)
    digest.update(material)
    return digest.hexdigest()


MASK_WIDTH = 4


def mask_hint(value: str, *, prefix: int = 4, suffix: int = 4, dot: str = "•") -> str:
    """
    자격증명 가운데를 가리고 짧은 앞뒤만 남김

    가림 문자는 늘 :data:`MASK_WIDTH`개라 힌트가 모두 같은 모양이고, 저장한 힌트가 비밀의 실제 길이를 드러내지 않는다
    (가림 폭이 길이에 따라 바뀌면 길이가 샌다). 드러내는 양은 값 길이에 맞춰 줄인다. 고정 4+4는 짧은 비밀의 대부분을
    드러내기 때문이다: 12자 미만(비밀번호·PIN·짧은 토큰)은 아무것도 보이지 않고, 20자 미만은 양쪽 2자만 보인다.

    Args:
        value: 자격증명 값 (메모리 안에서만 쓴다)
        prefix: 남길 앞 글자 수 (최대 4)
        suffix: 남길 뒤 글자 수 (최대 4)
        dot: 가림 문자

    Returns:
        str: 가린 힌트

    Examples:
        AKIAIOSFODNN7EXAMPLE -> AKIA••••MPLE
    """

    mask = dot * MASK_WIDTH
    length = len(value)
    if length < 12:
        return mask
    head, tail = (2, 2) if length < 20 else (max(0, min(prefix, 4)), max(0, min(suffix, 4)))
    return value[:head] + mask + (value[length - tail:] if tail else "")


def redact_line(line: bytes, spans: list[tuple[int, int]], dot: str = "•") -> str:
    """
    ``line``을 텍스트로 디코딩하면서 비밀 구간마다 점으로 바꿈

    오프셋은 ``line`` 안의 바이트 위치다. 겹치거나 범위를 벗어난 구간은 잘라 맞추므로 잘못된 오프셋이 주변 바이트를
    흘리지 못한다.

    Args:
        line: 원본 줄 바이트
        spans: 가릴 (시작, 끝) 바이트 구간 목록
        dot: 가림 문자

    Returns:
        str: 가린 줄 (UTF-8로 읽을 수 없는 바이트는 대체 문자)

    Examples:
        b"key=abcd", [(4, 8)] -> "key=••••"
    """

    if not spans:
        return line.decode("utf-8", "replace")
    ordered = sorted((max(0, s), min(len(line), e)) for s, e in spans if e > s)
    out = bytearray()
    cursor = 0
    for start, end in ordered:
        start = max(start, cursor)
        if start >= end:
            continue
        out += line[cursor:start]
        out += (dot * (end - start)).encode("utf-8")
        cursor = end
    out += line[cursor:]
    return out.decode("utf-8", "replace")
