"""
탐지기 일치의 구조 검증 함수 (오탐 줄이기)

탐지기는 ``validate`` 판정 함수를 붙일 수 있고, 엔진은 후보를 받기 전에 일치한 비밀 원본 바이트에 그것을 돌린다.
정규식에는 맞지만 실제 자격증명일 수 없는 값(사실은 엔트로피 낮은 채움인 40자 base64 구간, Luhn 체크섬이 틀린 카드
번호)을 걸러, 길이만 맞는 값이 아니라 구조상 그럴듯한 값만 일치로 인정한다.

검증 함수는 모두 순수 함수이며 검사의 공개 정의(Shannon 엔트로피, Luhn 알고리즘, base32 문자 집합 등)로 만들었다.
"""

from __future__ import annotations

import math
import re
from collections.abc import Callable

Validator = Callable[[bytes], bool]


def shannon_entropy(data: str | bytes) -> float:
    """
    문자 또는 바이트당 Shannon 엔트로피(비트), 인코딩을 바꾸지 않고 계산

    Args:
        data: 문자열 또는 바이트

    Returns:
        float: 엔트로피, 비었으면 0.0

    Examples:
        "aaaa" -> 0.0, "abcd" -> 2.0
    """
    if not data:
        return 0.0
    counts: dict[str | int, int] = {}
    for b in data:
        counts[b] = counts.get(b, 0) + 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def min_entropy(threshold: float) -> Validator:
    """
    일치한 바이트의 엔트로피가 ``threshold`` 비트/기호 이상이어야 하는 검증 함수

    ``AAAA...``·``0000...`` 같은 채움은 엔트로피가 0에 가까워 거절되고, 실제 무작위 비밀은 적당한 기준을 넉넉히 넘는다.

    Args:
        threshold: 최소 엔트로피 (예: 3.0)

    Returns:
        Validator: bytes -> bool 판정 함수
    """

    def _check(data: bytes) -> bool:
        return shannon_entropy(data) >= threshold

    return _check


_PEM_LINE = re.compile(rb"-----(?:BEGIN|END) [A-Z ]+-----")
_PEM_ESCAPE = re.compile(rb"\\[nrt]")
_PEM_BASE64_RUN = re.compile(rb"[A-Za-z0-9+/=]{20,}")


def pem_body_is_key_material(data: bytes) -> bool:
    """
    PEM 블록의 몸통이 키 재료인지 본다

    ``"-----BEGIN PRIVATE KEY-----\\n"; … pem.replace("-----END PRIVATE KEY-----", "")``처럼 머리줄과 꼬리줄만 적은 코드는
    몸통이 코드라서 키가 아니다. 줄바꿈 이스케이프(``\\n``)·공백·따옴표·이어 붙이기 기호를 뺀 몸통의 절반 이상이 20자 이상
    이어지는 base64 문자여야 한다. 암호화 머리글(``Proc-Type``·``DEK-Info``)·OpenPGP ``Version:`` 줄, 코드 문자열로 나눠
    적은 키, 들여 쓴 YAML 블록은 이 기준을 넘는다.
    """

    body = _PEM_ESCAPE.sub(b" ", _PEM_LINE.sub(b" ", data))
    kept = bytes(byte for byte in body if byte not in b" \t\r\n\"'`+,\\")
    if not kept:
        return False
    return sum(len(run) for run in _PEM_BASE64_RUN.findall(body)) * 2 >= len(kept)
