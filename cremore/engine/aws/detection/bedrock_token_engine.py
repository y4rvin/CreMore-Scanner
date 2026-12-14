"""외부 호출 없이 읽는 Bedrock 토큰 맥락(디코딩한 비밀 재료는 이 함수들 밖으로 나가지 않는다)"""

import base64
import binascii
import logging
import re
from urllib.parse import parse_qs

from cremore.engine.detection.fingerprint_engine import fingerprint
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

PREFIX = b"bedrock-api-key-"
MAX_TOKEN_BYTES = 16384


def signing_key_id(value: bytes) -> str | None:
    """
    Bedrock 단기 API 키가 주장하는 SigV4 서명 키 ID

    서명 검증이나 토큰 동일성 확인이 아니다. 사전 서명 요청의 형식(CallWithBearerToken·AWS4-HMAC-SHA256·host
    서명 헤더·유효 기간 1~43200초, ASIA 키는 세션 토큰 포함)만 확인한다.

    Args:
        value: 토큰 바이트 (예: b'bedrock-api-key-<base64>')

    Returns:
        str | None: 액세스 키 ID (AKIA… 또는 ASIA…), 형식이 맞지 않으면 None
    """
    if not value.startswith(PREFIX) or len(value) > MAX_TOKEN_BYTES:
        return None
    try:
        decoded = base64.b64decode(value[len(PREFIX):], validate=True).decode("ascii")
        host, separator, query = decoded.partition("?")
        if host != "bedrock.amazonaws.com/" or not separator:
            return None
        fields = parse_qs(query, keep_blank_values=True, strict_parsing=True, max_num_fields=12)
        if any(len(values) != 1 for values in fields.values()):
            return None
        if (fields.get("Action") != ["CallWithBearerToken"]
                or fields.get("X-Amz-Algorithm") != ["AWS4-HMAC-SHA256"]
                or fields.get("Version") != ["1"]
                or fields.get("X-Amz-SignedHeaders") != ["host"]):
            return None
        credential = fields.get("X-Amz-Credential", [""])[0]
        match = re.fullmatch(r"((?:AKIA|ASIA)[A-Z0-9]{16})/[0-9]{8}/[a-z0-9-]{1,64}/bedrock/aws4_request", credential)
        if (not match or not re.fullmatch(r"[0-9]{8}T[0-9]{6}Z", fields.get("X-Amz-Date", [""])[0])
                or not re.fullmatch(r"[a-f0-9]{64}", fields.get("X-Amz-Signature", [""])[0])):
            return None
        expires = fields.get("X-Amz-Expires", [""])[0]
        if not expires.isascii() or not expires.isdecimal() or not 1 <= int(expires) <= 43200:
            return None
        if match[1].startswith("ASIA") and not fields.get("X-Amz-Security-Token", [""])[0]:
            return None
        return match[1]
    except (ValueError, UnicodeError, binascii.Error):
        logger.debug("signing_key_id: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return None


def _service_alias_digest(alias, key: bytes | None) -> str | None:
    """
    IAM 공개 별칭의 설치 키 기반 식별값

    후보 별칭을 평문으로 저장하지 않도록 지문만 만든다.

    Args:
        alias: 서비스 자격증명 별칭
        key: 설치 지문 키 (32바이트 이상)

    Returns:
        str | None: 별칭 지문, 키가 없거나 짧거나 별칭 형식이 아니면 None
    """
    if (not key or len(key) < 32 or not isinstance(alias, str)
            or not re.fullmatch(r"[A-Za-z0-9_+=,.@-]{1,200}", alias)):
        return None
    return fingerprint(b"aws-service-credential-alias-v1\0" + alias.encode("ascii"), key=key)


def long_term_alias_digest(value: bytes, key: bytes | None) -> str | None:
    """
    장기 Bedrock API 키(ABSK…)에서 별칭을 꺼내 그 지문을 만듦

    'alias:secret'을 base64로 담는다는 형식은 추정이며 SaaS·클라우드가 확인한 형식이 아니므로 모양을 엄격히 확인한다.

    Args:
        value: 키 바이트 (b'ABSK' 뒤에 base64로 인코딩한 'BedrockAPIKey…:<secret>')
        key: 설치 지문 키

    Returns:
        str | None: 별칭 지문(service_alias_digest), 형식이 맞지 않으면 None
    """
    if not value.startswith(b"ABSKQmVkcm9ja0FQSUtleS") or len(value) > 1100:
        return None
    try:
        alias, separator, rest = base64.b64decode(value[4:], validate=True).partition(b":")
        if not separator or not rest:
            return None
        return _service_alias_digest(alias.decode("ascii"), key)
    except (ValueError, UnicodeError, binascii.Error):
        logger.debug("long_term_alias_digest: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return None


def cloudwatch_alias_digest(value: bytes, key: bytes | None) -> str | None:
    """
    CloudWatch Logs API 키(ACWL…)에서 별칭을 꺼내 그 지문을 만듦 — 키는 'ACWL' + base64('별칭:비밀')이다
    (실제로 만든 키로 확인, CreateServiceSpecificCredential logs.amazonaws.com)

    Args:
        value: 키 바이트
        key: 설치 지문 키

    Returns:
        str | None: 별칭 지문, 형식이 맞지 않으면 None
    """
    if not value.startswith(b"ACWL") or len(value) > 1100:
        return None
    try:
        alias, separator, rest = base64.b64decode(value[4:], validate=True).partition(b":")
        if not separator or not rest:
            return None
        return _service_alias_digest(alias.decode("ascii"), key)
    except (ValueError, UnicodeError, binascii.Error):
        logger.debug("cloudwatch_alias_digest: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return None


def service_alias_digest(alias, key: bytes | None) -> str | None:
    """IAM 목록이 알린 서비스 자격 별칭의 지문 (키 값에서 꺼낸 별칭 지문과 견준다)"""
    return _service_alias_digest(alias, key)


def cloudwatch_issuer_facts(facts: dict, secret: bytes, match: bytes, key: bytes) -> None:
    """CloudWatch Logs API 키 별칭의 지문을 facts에 더함 (형식이 아니면 그대로 둔다)"""
    if alias_digest := cloudwatch_alias_digest(secret, key):
        facts["aws_service_credential_alias_digest"] = alias_digest


def short_term_issuer_facts(facts: dict, secret: bytes, match: bytes, key: bytes) -> None:
    """
    Bedrock 단기 API 키가 주장하는 서명 키 ID를 facts에 더함 (형식이 아니면 그대로 둔다)

    Args:
        facts: 탐지 결과의 issuer_comparison
        secret: 토큰 바이트
        match: 탐지기가 잡은 전체 일치 (쓰지 않는다)
        key: 설치 지문 키 (쓰지 않는다)
    """
    if signer := signing_key_id(secret):
        facts["aws_bedrock_signer"] = signer


def long_term_issuer_facts(facts: dict, secret: bytes, match: bytes, key: bytes) -> None:
    """
    장기 Bedrock API 키 별칭의 지문을 facts에 더함 (형식이 아니면 그대로 둔다)

    Args:
        facts: 탐지 결과의 issuer_comparison
        secret: 키 바이트
        match: 탐지기가 잡은 전체 일치 (쓰지 않는다)
        key: 설치 지문 키
    """
    if alias_digest := long_term_alias_digest(secret, key):
        facts["aws_service_credential_alias_digest"] = alias_digest
