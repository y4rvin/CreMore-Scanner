"""Notion의 서명된 이벤트 봉투 검사: 이벤트 본문은 저장 기록이 되지 않는다"""

import hashlib
import hmac
import json
import logging
import re
import uuid
from datetime import UTC, datetime, timedelta

from cremore.config import (
    NOTION_WEBHOOK_FUTURE_TOLERANCE_MINUTES,
    NOTION_WEBHOOK_MAX_AGE_DAYS,
)
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

MAX_BODY = 64 * 1024
PAGE_EVENTS = {"page.created", "page.content_updated", "page.properties_updated", "page.moved", "page.deleted", "page.undeleted"}
DATA_EVENTS = {"data_source.content_updated", "data_source.schema_updated", "data_source.deleted", "data_source.undeleted",
               "database.content_updated", "database.schema_updated", "database.deleted", "database.undeleted"}


class WebhookError(ValueError):
    """Notion 웹훅을 받아들일 수 없음 (메시지는 고정 오류 코드)"""


def token(value):
    """
    웹훅 검증 토큰 형식 검사

    Args:
        value: 검증 토큰

    Returns:
        str: 그대로의 토큰, 형식이 틀리면 WebhookError(NOTION_WEBHOOK_TOKEN_INVALID)
    """
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{32,256}", value):
        raise WebhookError("NOTION_WEBHOOK_TOKEN_INVALID")
    return value


def body(raw):
    """
    웹훅 본문을 크기 제한 안에서 JSON 객체로 읽음

    Args:
        raw: 요청 본문 바이트 (MAX_BODY 이하)

    Returns:
        dict: 본문, 너무 크거나 JSON 객체가 아니면 WebhookError
    """
    if len(raw) > MAX_BODY:
        raise WebhookError("NOTION_WEBHOOK_BODY_LIMIT")
    try:
        value = json.loads(raw)
    except (ValueError, UnicodeError, RecursionError):
        logger.debug("body: handled exception", exc_info=True, extra=STACK_ONLY)
        raise WebhookError("NOTION_WEBHOOK_BODY_INVALID") from None
    if not isinstance(value, dict):
        raise WebhookError("NOTION_WEBHOOK_BODY_INVALID")
    return value


def event(raw, signature, verification_token, *, now=None):
    """
    서명을 확인하고 이벤트에서 필요한 식별자만 꺼냄

    서명은 검증 토큰으로 만든 본문의 HMAC-SHA256(``sha256=<16진수>``)이고, 이벤트 시각은 3일 전부터 5분 뒤까지만 받는다.

    Args:
        raw: 요청 본문 바이트
        signature: 서명 헤더 값
        verification_token: 구독의 검증 토큰
        now: 현재 시각 (없으면 지금)

    Returns:
        dict: id·workspace_id·subscription_id·integration_id·entity_id·type·supported, 맞지 않으면 WebhookError
    """
    if len(raw) > MAX_BODY:
        raise WebhookError("NOTION_WEBHOOK_BODY_LIMIT")
    expected = "sha256=" + hmac.new(token(verification_token).encode(), raw, hashlib.sha256).hexdigest()
    if not isinstance(signature, str) or not re.fullmatch(r"sha256=[0-9a-f]{64}", signature) or not hmac.compare_digest(expected, signature):
        raise WebhookError("NOTION_WEBHOOK_SIGNATURE_INVALID")
    value = body(raw)
    try:
        identity = {k: str(uuid.UUID(value[k])) for k in ("id", "workspace_id", "subscription_id", "integration_id")}
        entity = value["entity"]
        entity_id = str(uuid.UUID(entity["id"]))
        stamp = datetime.fromisoformat(value["timestamp"])
        now = now or datetime.now(UTC)
        if (stamp.tzinfo is None or not now - timedelta(days=NOTION_WEBHOOK_MAX_AGE_DAYS)
                <= stamp <= now + timedelta(minutes=NOTION_WEBHOOK_FUTURE_TOLERANCE_MINUTES)):
            raise ValueError
        kind = value["type"]
        if not isinstance(kind, str) or len(kind) > 96:
            raise ValueError
    except (KeyError, ValueError, TypeError, AttributeError):
        logger.debug("event: handled exception", exc_info=True, extra=STACK_ONLY)
        raise WebhookError("NOTION_WEBHOOK_EVENT_INVALID") from None
    # 작성자·바뀐 텍스트·임의 데이터·재시도 횟수는 일부러 버린다
    return {**identity, "entity_id": entity_id, "type": kind,
            "supported": kind in PAGE_EVENTS | DATA_EVENTS}


def targets(plan, event):
    """
    이벤트가 가리키는, 이미 승인된 페이지·행의 루트만 내줌(새 페이지 이벤트가 범위를 넓히지 않는다)

    Args:
        plan: 승인된 범위 계획 (roots)
        event: event()의 결과

    Returns:
        Iterator[dict]: {resource_id, page_ids}, 데이터 소스 이벤트면 page_ids는 비어 있다
    """
    identity = event["entity_id"].replace("-", "")
    for root in plan.roots:
        root_id = str(root["provider_resource_id"]).replace("-", "").lower()
        children = {str(v).replace("-", "").lower() for v in root.get("descendant_ids", [])} if root.get("page_mode") != "PAGE_ONLY" else set()
        if (root["resource_type"] == "NOTION_PAGE" and identity == root_id) or identity in children:
            yield {"resource_id": root["resource_id"], "page_ids": [event["entity_id"]]}
        elif root["resource_type"] == "NOTION_DATA_SOURCE" and identity == root_id and event["type"] in DATA_EVENTS:
            yield {"resource_id": root["resource_id"], "page_ids": []}
