"""
계획 해시·무결성 해시·대상 키

1. canonical: RFC 8785처럼 키를 정렬하고 공백 없이 만든 JSON 바이트
2. plan_hash / integrity: 그 바이트의 SHA-256
3. keyed_fingerprint: hmac-sha256:<key_version>:<base64url> 지문
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json


def canonical(value) -> bytes:
    """
    정렬한 키와 공백 없는 JSON 바이트(정수·문자열·목록·객체만 쓴다)

    Args:
        value: JSON으로 바꿀 값

    Returns:
        bytes: UTF-8 바이트
    """
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode()


def plan_hash(plan: dict) -> str:
    """
    실행 계획의 해시. 승인은 이 해시에 묶인다

    Args:
        plan: 계획(대상 동작·대상·창·받는 사람·능력 digest 등)

    Returns:
        str: "sha256:<hex>"
    """
    return "sha256:" + hashlib.sha256(canonical(plan)).hexdigest()


def integrity(record: dict) -> str:
    """
    위치·증거 레코드의 무결성 값: integrity 필드를 뺀 레코드의 해시

    Args:
        record: 레코드

    Returns:
        str: "sha256:<hex>"
    """
    return plan_hash({k: v for k, v in record.items() if k != "integrity"})


def hkdf(root: bytes, info: bytes, length: int = 32) -> bytes:
    """
    HKDF-SHA256(RFC 5869, salt 없음)

    Args:
        root: 루트 키(설치 지문 키)
        info: 용도 문자열(예: b"cremore/proxy/v1/actor")
        length: 출력 길이

    Returns:
        bytes: 파생 키
    """
    prk = hmac.new(b"\x00" * 32, root, hashlib.sha256).digest()
    out, block = b"", b""
    for i in range(1, -(-length // 32) + 1):
        block = hmac.new(prk, block + info + bytes([i]), hashlib.sha256).digest()
        out += block
    return out[:length]


def token_hash(token: str) -> str:
    """토큰 해시(토큰은 저장하지 않고 이 값으로만 비교한다)"""
    return "sha256:" + hashlib.sha256(token.encode()).hexdigest()


def key_version(key: bytes) -> str:
    """키 버전: sha256(키) 16진의 앞 16자"""
    return hashlib.sha256(key).hexdigest()[:16]


def keyed_fingerprint(key: bytes, key_version: str | int, value: bytes) -> str:
    """
    keyed 지문(HMAC-SHA256)

    Args:
        key: 지문 키
        key_version: 키 버전
        value: 값 바이트

    Returns:
        str: "hmac-sha256:<버전>:<base64url>"
    """
    digest = hmac.new(key, value, hashlib.sha256).digest()
    return f"hmac-sha256:{key_version}:" + base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
