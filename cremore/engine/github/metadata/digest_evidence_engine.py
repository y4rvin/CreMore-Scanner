"""
자격증명 HMAC 계약과 구별되는 GitHub 해시(hashed_token)의 비공개 근거

GitHub는 hashed_token에 표준 Base64 SHA-256을 준다. 메모리에서만 디코드하고 곧바로 이 설치의 키로 지문화하며,
SaaS·클라우드 해시는 fact·checkpoint·native export·일반 API 응답에 넣지 않는다.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import logging
import re

from cremore.engine.coverage.metadata_model import MetadataValueMatch
from cremore.engine.github.token_digest_engine import SCHEME, comparison_fingerprint
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

TOKEN_TYPES = frozenset({"classic_pat", "fine_grained_pat", "oauth_app_user_token", "github_app_user_token"})


def _provider_sha256(value):
    """
    GitHub hashed_token(표준 Base64 SHA-256)을 32바이트로 디코드

    길이 44의 정규 Base64이고 32바이트로 풀릴 때만 받으며, 아니면 ValueError(GITHUB_INVALID_PROVIDER_DIGEST)를 올린다.

    Args:
        value: hashed_token 문자열

    Returns:
        bytes: SHA-256 digest 32바이트
    """
    if not isinstance(value, str) or len(value) != 44:
        raise ValueError("GITHUB_INVALID_PROVIDER_DIGEST")
    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error):
        logger.debug("provider_sha256: operation could not complete", exc_info=True, extra=STACK_ONLY)
        raise ValueError("GITHUB_INVALID_PROVIDER_DIGEST") from None
    if len(decoded) != 32 or base64.b64encode(decoded).decode("ascii") != value:
        raise ValueError("GITHUB_INVALID_PROVIDER_DIGEST")
    return decoded


def any_sha256(value):
    """
    GitHub가 인코딩을 문서화하지 않은 hashed_token(Authorization 객체)을 디코드

    Export와 감사 로그는 Base64라고 하고 REST 스키마 예시는 16진수 64자리를 보인다. 어느 쪽이든 정확히 32바이트로
    풀려야 하며, 다른 해시라면 일치하지 않을 뿐 잘못 연결되지는 않는다.

    Args:
        value: hashed_token 문자열 (Base64 또는 16진수 64자리)

    Returns:
        bytes: SHA-256 digest 32바이트
    """
    if isinstance(value, str) and re.fullmatch(r"[0-9a-fA-F]{64}", value):
        return bytes.fromhex(value)
    return _provider_sha256(value)


def context_key(context):
    """
    값 대조 맥락을 확인하고 설치 지문 키를 꺼냄

    키는 32바이트 이상이고 key_id는 키의 SHA-256이어야 하며, engine_digest·policy_digest는 16진수 64자리여야 한다.
    하나라도 어긋나면 ValueError(GITHUB_COMPARISON_CONTEXT_REQUIRED)를 올린다.

    Args:
        context: 값 대조 맥락 (engine·key_id·engine_digest·policy_digest)

    Returns:
        bytes: 설치 지문 키
    """
    try:
        key = context["engine"].config.fingerprint_key
        if (not isinstance(key, bytes) or len(key) < 32
                or context["key_id"] != hashlib.sha256(key).hexdigest()):
            raise ValueError
        for field in ("engine_digest", "policy_digest"):
            if not isinstance(context[field], str) or not re.fullmatch(r"[0-9a-f]{64}", context[field]):
                raise ValueError
    except (KeyError, TypeError, AttributeError, ValueError):
        logger.debug("context_key: operation could not complete", exc_info=True, extra=STACK_ONLY)
        raise ValueError("GITHUB_COMPARISON_CONTEXT_REQUIRED") from None
    return key


def keyed(value, context, *, any_encoding=False):
    """
    GitHub hashed_token 하나를 설치 키로 지문화

    Args:
        value: hashed_token 문자열
        context: 값 대조 맥락
        any_encoding: True면 16진수 64자리 표기도 받음 (Authorization 객체)

    Returns:
        str: 설치 키로 만든 비교 지문
    """
    return comparison_fingerprint((any_sha256 if any_encoding else _provider_sha256)(value), context_key(context))


def value_match(row, reference, context, *, observed_at):
    """
    행의 hashed_token을 PROVIDER_DIGEST 값 일치 근거로 바꿈

    토큰 종류(TOKEN_TYPES)의 자격증명 행이 아닌데 hashed_token이 있으면 ValueError(GITHUB_INVALID_PROVIDER_DIGEST)를 올린다.

    Args:
        row: 정규화한 행 (item_type·credential_type·hashed_token)
        reference: 근거가 가리키는 참조
        context: 값 대조 맥락
        observed_at: 관측 시각

    Returns:
        MetadataValueMatch | None: hashed_token이 없으면 None
    """
    if row.get("hashed_token") is None:
        return None
    if row.get("item_type") != "credential" or row.get("credential_type") not in TOKEN_TYPES:
        raise ValueError("GITHUB_INVALID_PROVIDER_DIGEST")
    return match(keyed(row["hashed_token"], context), reference, context, observed_at=observed_at)


def match(fingerprint, reference, context, *, observed_at):
    """
    설치 키 지문 하나로 PROVIDER_DIGEST 근거를 만듦

    Args:
        fingerprint: keyed로 만든 비교 지문
        reference: 근거가 가리키는 참조
        context: 값 대조 맥락 (key_id·engine_digest·policy_digest)
        observed_at: 관측 시각

    Returns:
        MetadataValueMatch: credential_type이 GITHUB_TOKEN인 근거
    """
    return MetadataValueMatch(
        evidence="PROVIDER_DIGEST", reference=reference, credential_type="GITHUB_TOKEN",
        fingerprint=fingerprint, scheme=SCHEME, key_id=context["key_id"], material_kind="credential",
        engine_digest=context["engine_digest"], policy_digest=context["policy_digest"], read_at=observed_at,
    )
