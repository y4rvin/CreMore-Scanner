"""
외부 호출 없이 읽는 IAM 서비스 자격증명(CodeCommit·Keyspaces) 참조

서비스 사용자 이름은 어느 비밀번호(세대)인지 증명하지 않는다.
"""

from __future__ import annotations

import json
import logging
import re
from urllib.parse import unquote

from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

SERVICE = "codecommit.amazonaws.com"
SERVICES = {SERVICE, "cassandra.amazonaws.com"}
_USERNAME = re.compile(r"[A-Za-z0-9_+=,.@-]{1,200}")
_ACCOUNT = re.compile(r".+-at-([0-9]{12})")
_URL = re.compile(
    rb"https://(?P<username>[A-Za-z0-9_+=,.@%-]{1,128}-at-[0-9]{12}):"
    rb"(?P<password>[A-Za-z0-9_~.+/=-]{20,256})@git-codecommit\."
    rb"(?P<region>[a-z]{2}(?:-[a-z]+){1,2}-[0-9])\.amazonaws\.com(?P<china>\.cn)?/v1/repos/")


def from_match(value: bytes, password: bytes) -> dict:
    """
    탐지기가 잡은 전체 맥락에서만 서비스 사용자 이름·계정·파티션을 읽음

    맥락은 CodeCommit HTTPS Git URL이나 서비스 자격증명 JSON(ServiceName·ServiceUserName·ServicePassword)이어야
    하고, 그 안의 비밀번호가 탐지된 비밀번호와 정확히 같아야 한다.

    Args:
        value: 탐지기가 잡은 전체 맥락
            (예: b'https://alice-at-123456789012:<password>@git-codecommit.us-east-1.amazonaws.com/v1/repos/')
        password: 탐지된 비밀번호

    Returns:
        dict: account_id·service·service_username·partition(JSON 맥락은 ''), 맞지 않으면 빈 dict
    """
    if len(value) > 4096:
        return {}
    parsed = _URL.fullmatch(value)
    partition = ""
    service = SERVICE
    if parsed:
        region = parsed["region"].decode()
        if parsed["china"] and region in {"cn-north-1", "cn-northwest-1"}:
            partition = "aws-cn"
        elif not parsed["china"] and region in {"us-gov-east-1", "us-gov-west-1"}:
            partition = "aws-us-gov"
        elif not parsed["china"] and re.fullmatch(
                r"(?:af|ap|ca|eu|il|me|mx|sa|us)-(?:central|east|west|north|south|northeast|southeast)-[1-9]", region):
            partition = "aws"
        else:
            return {}
    else:
        try:
            fields = json.loads(value, object_pairs_hook=list)
        except (ValueError, UnicodeError):
            logger.debug("from_match: operation could not complete", exc_info=True, extra=STACK_ONLY)
            return {}
        if not value.startswith(b"{") or not isinstance(fields, list):
            return {}
        record = dict(fields)
        service = record.get("ServiceName")
        if len(record) != len(fields) or not isinstance(service, str) or service not in SERVICES:
            return {}
        username, stored_password = record.get("ServiceUserName"), record.get("ServicePassword")
        if not isinstance(username, str) or not isinstance(stored_password, str):
            return {}
        parsed = {"username": username.encode(), "password": stored_password.encode()}
    if parsed is None or parsed["password"] != password:
        return {}
    try:
        username = unquote(parsed["username"].decode(), errors="strict")
    except (UnicodeError, ValueError):
        logger.debug("from_match: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return {}
    account = _ACCOUNT.fullmatch(username)
    if (not _USERNAME.fullmatch(username) or not account
            or password.decode() in username):
        return {}
    return {"account_id": account[1], "service": service, "service_username": username, "partition": partition}


def _reference_key(context) -> tuple[str, str, str] | None:
    """
    맥락의 참조 키

    Args:
        context: from_match 결과

    Returns:
        tuple | None: (account_id, service, service_username), 사용자 이름의 계정이 다르거나 형식이 아니면 None
    """
    if not isinstance(context, dict) or context.get("service") not in SERVICES:
        return None
    username, account_id = context.get("service_username"), context.get("account_id")
    if not isinstance(username, str) or not _USERNAME.fullmatch(username):
        return None
    account = _ACCOUNT.fullmatch(username)
    if not account or account[1] != account_id or context.get("partition", "") not in {"", "aws", "aws-cn", "aws-us-gov", "aws-eusc"}:
        return None
    return account_id, context["service"], username


def combine(contexts, *, complete=True) -> dict:
    """
    여러 탐지·보기의 맥락에서 하나로 일관된 신원만 남김

    모호하면 첫 일치를 고르지 않고 AMBIGUOUS로 둔다.

    Args:
        contexts: 맥락 목록 (from_match 결과)
        complete: 맥락을 모두 모았는지 (아니면 INCOMPLETE)

    Returns:
        dict: 신원(account_id·service·service_username·partition), {'state': 'AMBIGUOUS'|'INCOMPLETE'},
            아는 신원이 없으면 빈 dict
    """
    if not complete:
        return {"state": "INCOMPLETE"}
    if any(context.get("state") in {"AMBIGUOUS", "INCOMPLETE"} for context in contexts):
        return {"state": "AMBIGUOUS"}
    known = [context for context in contexts if _reference_key(context)]
    identities = {_reference_key(context) for context in known}
    partitions = {context.get("partition") for context in known} - {"", None}
    if len(identities) > 1 or len(partitions) > 1:
        return {"state": "AMBIGUOUS"}
    if not identities:
        return {}
    account_id, service, username = identities.pop()
    return {"account_id": account_id, "service": service, "service_username": username,
            "partition": next(iter(partitions), "")}


def issuer_facts(facts: dict, secret: bytes, match: bytes, key: bytes) -> None:
    """
    탐지기가 잡은 맥락에서 읽은 서비스 신원을 facts["codecommit"]에 둠 (사용자 이름이 안전하지 않으면 빈 dict)

    여러 탐지·보기의 맥락은 탐지 엔진이 결과를 닫을 때 combine으로 합친다.

    Args:
        facts: 탐지 결과의 issuer_comparison
        secret: 탐지된 비밀번호
        match: 탐지기가 잡은 전체 맥락
        key: 설치 지문 키 (쓰지 않는다)
    """
    # 함수 안 import: 탐지 엔진 → 등록 지점 → 이 모듈 → 안전 문구 검사 → 규칙 목록 → 등록 지점 순환을 피한다
    from cremore.engine.detection.safe_text_checker import safe_fact_text

    context = from_match(match, secret)
    facts["codecommit"] = (context if safe_fact_text(
        context.get("service_username", ""), secrets=(secret.decode("utf-8", "replace"),)) is not None else {})
