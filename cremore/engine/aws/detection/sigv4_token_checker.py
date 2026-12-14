"""외부 호출 없이 크기 한도 안에서 하는 토큰 구조 확인(서명 키 ID는 주장일 뿐 검증한 신원이 아니다)"""

import base64
import binascii
import logging
import re
from datetime import datetime, timedelta
from urllib.parse import parse_qs, urlsplit

from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

_CLAUDE_PREFIX = b"aws-external-anthropic-api-key-"
_EKS_PREFIX = b"k8s-aws-v1."
_HOST = r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?"


def _query_signer(query: str, service: str, max_expiry: int, *, eks: bool = False) -> str | None:
    """사전 서명 쿼리의 SigV4 필드를 서비스별로 엄격히 확인하고 주장된 서명 키 ID를 돌려줌"""
    if (not query or len(query) > 16384
            or re.search(r"[^\x21-\x7e]|[#?\\]", query)
            or re.search(r"%(?![A-Fa-f0-9]{2})", query)):
        return None
    try:
        fields = parse_qs(query, keep_blank_values=True, strict_parsing=True,
                          max_num_fields=32, encoding="ascii", errors="strict")
        if any(len(values) != 1 or not values[0] for values in fields.values()):
            return None
        params = {name: values[0] for name, values in fields.items()}
        if any(re.search(r"[^\x20-\x7e]", name + value) for name, value in params.items()):
            return None
        if params.get("X-Amz-Algorithm") != "AWS4-HMAC-SHA256":
            return None
        scope = re.fullmatch(r"((?:AKIA|ASIA)[A-Z0-9]{16})/([0-9]{8})/([a-z0-9-]{1,32})/"
                             + re.escape(service) + r"/aws4_request", params.get("X-Amz-Credential", ""))
        date = params.get("X-Amz-Date", "")
        if (not scope or not re.fullmatch(r"[0-9]{8}T[0-9]{6}Z", date)
                or scope[2] != date[:8]
                or not re.fullmatch(r"[a-f0-9]{64}", params.get("X-Amz-Signature", ""))):
            return None
        datetime.strptime(date, "%Y%m%dT%H%M%S%z")
        expires = params.get("X-Amz-Expires", "")
        if not re.fullmatch(r"[0-9]{1,6}", expires) or not 1 <= int(expires) <= max_expiry:
            return None
        headers = params.get("X-Amz-SignedHeaders", "")
        if not re.fullmatch(r"[a-z0-9-]{1,64}(?:;[a-z0-9-]{1,64}){0,15}", headers):
            return None
        names = headers.split(";")
        if names != sorted(set(names)) or "host" not in names:
            return None
        if eks and "x-k8s-aws-id" not in names:
            return None
        if service in {"rds-db", "aws-external-anthropic"} and headers != "host":
            return None
        if scope[1].startswith("ASIA") and not params.get("X-Amz-Security-Token"):
            return None
        if service == "rds-db" and (params.get("Action") != "connect" or not params.get("DBUser")):
            return None
        if service == "sts" and (params.get("Action") != "GetCallerIdentity"
                                 or params.get("Version") != "2011-06-15"):
            return None
        if service == "aws-external-anthropic" and (params.get("Action") != "CallWithBearerToken"
                                                   or params.get("Version") != "1"):
            return None
        # S3가 아닌 생성기는 이 필드만 만든다. 끼워 넣은 호스트·경로 파라미터는 거절한다
        if service != "s3" and set(params) - {
            "Action", "DBUser" if service == "rds-db" else "Version", "X-Amz-Algorithm",
            "X-Amz-Credential", "X-Amz-Date", "X-Amz-Expires", "X-Amz-SignedHeaders",
            "X-Amz-Signature", "X-Amz-Security-Token",
        }:
            return None
        return scope[1]
    except (ValueError, UnicodeError):
        logger.debug("_query_signer: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return None


def token_scope(value: bytes, prefix: bytes) -> tuple[str, datetime] | None:
    """
    서명자 확인(signing_key_id·claude_signer)을 통과한 사전 서명 토큰의 서명 지역과 만료 시각

    Args:
        value: 토큰 바이트 (prefix + base64 사전 서명 URL)
        prefix: 토큰 앞머리

    Returns:
        tuple[str, datetime] | None: (지역, UTC 만료 시각), 읽지 못하면 None
    """
    try:
        query = base64.b64decode(value[len(prefix):], validate=True).decode("ascii").partition("?")[2]
        params = {name: values[0] for name, values in parse_qs(query, max_num_fields=32).items()}
        region = params["X-Amz-Credential"].split("/")[2]
        signed = datetime.strptime(params["X-Amz-Date"] + "+0000", "%Y%m%dT%H%M%SZ%z")
        return region, signed + timedelta(seconds=int(params["X-Amz-Expires"]))
    except (ValueError, UnicodeError, binascii.Error, KeyError, IndexError):
        logger.debug("token_scope: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return None


def claude_signer(value: bytes) -> str | None:
    """
    aws-external-anthropic-api-key- 토큰이 주장하는 서명 키 ID

    AWS 생성기의 base64 봉투만 읽으며 서명이나 만료 시각은 확인하지 않는다.

    Args:
        value: 토큰 바이트 (b'aws-external-anthropic-api-key-' + base64)

    Returns:
        str | None: 액세스 키 ID, 형식이 맞지 않으면 None
    """
    if not value.startswith(_CLAUDE_PREFIX) or len(value) > 16384:
        return None
    try:
        encoded = value[len(_CLAUDE_PREFIX):]
        decoded = base64.b64decode(encoded, validate=True)
        if base64.b64encode(decoded) != encoded:
            return None
        host, separator, query = decoded.decode("ascii").partition("?")
        if host != "aws-external-anthropic.amazonaws.com/" or not separator:
            return None
        return _query_signer(query, "aws-external-anthropic", 43200)
    except (ValueError, UnicodeError, binascii.Error):
        logger.debug("claude_signer: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return None


def rds_signer(value: bytes) -> str | None:
    """
    스킴 없는 RDS IAM 데이터베이스 인증 토큰이 주장하는 서명 키 ID

    Args:
        value: 토큰 바이트 (예: b'db.example.us-east-1.rds.amazonaws.com:5432/?Action=connect&DBUser=app&…')

    Returns:
        str | None: 액세스 키 ID, 형식이 맞지 않으면 None
    """
    if len(value) > 8192:
        return None
    try:
        host, separator, query = value.decode("ascii").partition("?")
        match = re.fullmatch(rf"({_HOST}):([0-9]{{1,5}})/", host)
        if not match or not separator or not 1 <= int(match[2]) <= 65535:
            return None
        return _query_signer(query, "rds-db", 900)
    except (ValueError, UnicodeError):
        logger.debug("rds_signer: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return None


def s3_signer(value: bytes) -> str | None:
    """
    경로식·가상 호스트식 S3 사전 서명 URL이 주장하는 서명 키 ID

    URL에는 접속하지 않는다.

    Args:
        value: URL 바이트 (예: b'https://bucket.s3.us-east-1.amazonaws.com/key?X-Amz-Algorithm=…')

    Returns:
        str | None: 액세스 키 ID, 형식이 맞지 않으면 None
    """
    if len(value) > 8192:
        return None
    try:
        text = value.decode("ascii")
        if re.search(r"[\x00-\x20\x7f\\]", text):
            return None
        url = urlsplit(text)
        if (url.scheme != "https" or url.fragment or not url.path.startswith("/")
                or not re.fullmatch(r"[a-z0-9.-]{1,253}\.amazonaws\.com(?:\.cn)?", url.netloc)
                or "s3" not in url.netloc.split(".")
                or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                       for label in url.netloc.split("."))):
            return None
        return _query_signer(url.query, "s3", 604800)
    except (ValueError, UnicodeError):
        logger.debug("s3_signer: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return None


def eks_signer(value: bytes) -> str | None:
    """
    EKS 토큰에 든 패딩 없는 base64url STS 요청이 주장하는 서명 키 ID

    CLI는 만료 60초로 만든다. 이 확인은 900초까지 받는다.

    Args:
        value: 토큰 바이트 (b'k8s-aws-v1.' + base64url)

    Returns:
        str | None: 액세스 키 ID, 형식이 맞지 않으면 None
    """
    if not value.startswith(_EKS_PREFIX) or len(value) > len(_EKS_PREFIX) + 8192:
        return None
    try:
        encoded = value[len(_EKS_PREFIX):]
        if not re.fullmatch(rb"[A-Za-z0-9_-]{100,8192}", encoded):
            return None
        decoded = base64.b64decode(encoded + b"=" * (-len(encoded) % 4), altchars=b"-_", validate=True)
        if base64.urlsafe_b64encode(decoded).rstrip(b"=") != encoded:
            return None
        host, separator, query = decoded.decode("ascii").partition("?")
        if not separator or not re.fullmatch(r"https://sts(?:\.[a-z0-9-]{1,32})?\.amazonaws\.com(?:\.cn)?/", host):
            return None
        return _query_signer(query, "sts", 900, eks=True)
    except (ValueError, UnicodeError, binascii.Error):
        logger.debug("eks_signer: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return None


def is_ses_smtp_password(secret: bytes) -> bool:
    """
    SES SMTP 비밀번호 형식인지

    AWS 문서상 버전 바이트 4 뒤에 32바이트 SMTP 서명이 온다(base64 44자).

    Args:
        secret: 탐지된 값

    Returns:
        bool: 형식이 맞으면 True
    """
    if not re.fullmatch(rb"[A-Za-z0-9+/]{44}", secret):
        return False
    try:
        decoded = base64.b64decode(secret, validate=True)
        return len(decoded) == 33 and decoded[0] == 4
    except (ValueError, binascii.Error):
        logger.debug("is_ses_smtp_password: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return False


def is_ecr_authorization_token(secret: bytes) -> bool:
    """
    ECR 인증 토큰 형식인지

    ECR 문서는 'AWS:password'의 base64라고만 하며 비밀번호 문법은 정하지 않는다.

    Args:
        secret: 탐지된 값

    Returns:
        bool: base64를 풀면 'AWS:' 뒤에 값이 있으면 True
    """
    if not 16 <= len(secret) <= 16386:
        return False
    try:
        decoded = base64.b64decode(secret, validate=True)
        return decoded.startswith(b"AWS:") and len(decoded) > 4
    except (ValueError, binascii.Error):
        logger.debug("is_ecr_authorization_token: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return False


def _signer_facts(signer):
    """서명 키 ID를 읽는 함수로 facts["aws_sigv4_signer"]를 채우는 발급자 비교 함수를 만듦"""
    def issuer_facts(facts: dict, secret: bytes, match: bytes, key: bytes) -> None:
        if value := signer(secret):
            facts["aws_sigv4_signer"] = value

    return issuer_facts


# 토큰이 주장하는 서명 키 ID를 issuer_comparison에 더하는 함수 (형식이 아니면 그대로 둔다)
claude_issuer_facts = _signer_facts(claude_signer)
rds_issuer_facts = _signer_facts(rds_signer)
s3_issuer_facts = _signer_facts(s3_signer)
eks_issuer_facts = _signer_facts(eks_signer)
