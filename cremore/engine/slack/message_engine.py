"""Slack Events API 메시지 대상 판별.

1. 워크스페이스·채널·작성 시각·현재 ON 구간을 검사한다.
2. 자기 메시지와 허용하지 않은 본문을 제외하고 메모리용 메시지로 정규화한다.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import logging
import re
from dataclasses import dataclass, replace
from decimal import Decimal

from cremore.config import (
    SLACK_DLP_EVENT_MAX_AGE_SECONDS,
    SLACK_DLP_FUTURE_TOLERANCE_SECONDS,
    SLACK_DLP_MAX_TEXT_BYTES,
)
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

ID = re.compile(r"[A-Z][A-Z0-9]{7,20}\Z")
STAMP = re.compile(r"[0-9]{10,12}\.[0-9]{1,6}\Z")


def utcnow():
    """서버 시간대를 섞지 않도록 UTC 현재 시각을 반환한다.

    Returns:
        datetime: UTC 시간대가 있는 현재 시각.
    """
    return dt.datetime.now(dt.UTC)


def time_value(value):
    """Slack 타임스탬프를 기존 정밀도의 정수로 바꾼다.

    Args:
        value: 소수 여섯 자리 이내의 Slack 타임스탬프 문자열.

    Returns:
        int | None: 마이크로초 단위 시각. 형식이 잘못되면 None.
    """
    if not isinstance(value, str) or not STAMP.fullmatch(value):
        return None
    return int(Decimal(value) * 1_000_000)


def iso_value(value):
    """시간대 없는 설정 시각은 추측하지 않고 거절한다.

    Args:
        value: ISO 형식 설정 시각.

    Returns:
        int | None: 마이크로초 단위 시각 또는 None.
    """
    try:
        stamp = dt.datetime.fromisoformat(value)
        return int(stamp.timestamp() * 1_000_000) if stamp.tzinfo else None
    except (TypeError, ValueError, OverflowError):
        logger.debug("iso_value: handled exception", exc_info=True, extra=STACK_ONLY)
        return None


def identity(*parts):
    """기존 이벤트·메시지·경고 식별자를 같은 구분자로 계산한다.

    Args:
        parts: 순서가 고정된 문자열 조각.

    Returns:
        str: 널 문자로 구분한 UTF-8 입력의 SHA-256 16진수.
    """
    return hashlib.sha256("\0".join(parts).encode()).hexdigest()


@dataclass(frozen=True, repr=False)
class Message:
    """본문을 포함하므로 repr/log/직렬화하지 않고 제한된 메모리 큐에서만 사용한다."""

    event_id: str
    team_id: str
    channel_id: str
    message_ts: str
    thread_ts: str
    revision: int
    author_id: str
    text: str
    deleted: bool
    config_version: int
    files: tuple = ()  # 올린 파일의 위치·크기·판(file_meta — 내용은 소비 스레드가 받는다)
    part: str = ""  # "" = 본문, "file:<파일 ID>" = 그 파일(file_deleted 이벤트는 채널 없이 이 칸만)
    backfill: bool = False  # 끊긴 구간·지난 기간을 다시 읽은 메시지(경고 댓글을 달지 않고 이벤트 나이를 보지 않는다)

    @property
    def key(self):
        """
        기존 DB 메시지 키와 같은 식별자를 반환한다(파일 부분은 그 파일 ID를 더한다).

        Returns:
            str: 워크스페이스·채널·메시지 타임스탬프(·부분)로 만든 SHA-256 16진수.
        """
        return part_key(self.team_id, self.channel_id, self.message_ts, self.part)


def part_key(team_id, channel_id, message_ts, part=""):
    """메시지 행 ID: 본문은 예전 그대로, 파일 부분은 부분 이름을 더한다"""
    return identity(team_id, channel_id, message_ts, *((part,) if part else ()))


def file_meta(item):
    """
    메시지의 파일 객체에서 받기·판 비교에 쓸 칸만(https://docs.slack.dev/reference/objects/file-object/)

    Args:
        item: 메시지 이벤트 files[]의 파일 객체

    Returns:
        dict | None: id·url(url_private_download, 없으면 url_private)·size·version(updated 또는 created, 마이크로초)·
            external(Slack 밖에 있는 파일)·gone(지웠거나 한도로 가려짐)·partial(Slack Connect의 file_access
            check_file_info — files.info로 다시 읽는다). ID가 없으면 None
    """
    if not isinstance(item, dict) or not isinstance(item.get("id"), str) or not ID.fullmatch(item["id"]):
        return None
    stamp = item.get("updated") or item.get("created")
    return {"id": item["id"], "url": item.get("url_private_download") or item.get("url_private") or "",
            "size": item["size"] if type(item.get("size")) is int else -1,
            "version": int(stamp) * 1_000_000 if type(stamp) is int and stamp > 0 else 0,
            "external": item.get("mode") == "external" or item.get("is_external") is True,
            "gone": bool(item.get("is_tombstoned")) or bool(item.get("is_hidden_by_limit")),
            "partial": item.get("file_access") == "check_file_info"}


def _file_deleted(payload, event, config):
    """file_deleted 이벤트(https://docs.slack.dev/reference/events/file_deleted/ — 파일 ID만 온다)를 그 파일 부분의 지움으로"""
    file_id = event.get("file_id") or event.get("file")
    revision = time_value(event.get("event_ts"))
    if not isinstance(file_id, str) or not ID.fullmatch(file_id) or revision is None:
        return None, "invalid"
    return Message(payload["event_id"], payload["team_id"], "", "", "", revision, "", "", True, config["version"],
                   part="file:" + file_id), "accepted"


def from_installation(payload, config):
    """
    이벤트가 감시 설정이 받는 워크스페이스(team_ids)의 것인지 — 조직 설치면 조직(enterprise_id)도 같아야 한다
    (https://docs.slack.dev/enterprise/developing-for-enterprise-orgs/ — 조직 앱은 이벤트를 한 번만 받는다)
    """
    return (payload.get("team_id") in (config.get("team_ids") or ())
            and (not config.get("enterprise_id") or payload.get("enterprise_id") == config["enterprise_id"]))


def eligible(payload, config, *, now=None):
    """원본 작성 시각과 현재 ON 구간을 함께 검사한다.

    Args:
        payload: 서명 검증을 통과한 Events API 본문.
        config: 현재 설정 세대와 허용 범위.
        now: 합성 시험에서 고정할 UTC 현재 시각.

    Returns:
        tuple: (Message 또는 None, 고정 사유 코드). 이전 본문·첨부·이력은 사용하지 않는다.
    """
    # 1. 워크스페이스·채널·작성 시각·현재 ON 구간 검사
    now = now or utcnow()
    if not config.get("enabled"):
        return None, "off"
    if not isinstance(payload, dict) or payload.get("type") != "event_callback":
        return None, "unsupported"
    if not from_installation(payload, config) or payload.get("api_app_id") != config.get("app_id"):
        return None, "wrong_workspace_or_app"
    event_id, event = payload.get("event_id"), payload.get("event")
    if not isinstance(event_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", event_id):
        return None, "invalid"
    if isinstance(event, dict) and event.get("type") == "file_deleted":
        return _file_deleted(payload, event, config)
    if not isinstance(event, dict) or event.get("type") != "message":
        return None, "unsupported"
    channel = event.get("channel")
    selected = config.get("channels", {}).get(channel) if isinstance(channel, str) else None
    if not selected or event.get("channel_type") in ("im", "mpim"):
        return None, "channel_not_watched"
    subtype = event.get("subtype", "")
    if subtype not in ("", "message_changed", "message_deleted", "bot_message", "file_share", "thread_broadcast"):
        return None, "unsupported"
    deleted = subtype == "message_deleted"
    message = event.get("message") if subtype == "message_changed" else event
    if not isinstance(message, dict):
        return None, "invalid"
    ts = event.get("deleted_ts") if deleted else message.get("ts")
    created = time_value(ts)
    edited = message.get("edited")
    revision_ts = edited.get("ts") if subtype == "message_changed" and isinstance(edited, dict) else None
    revision_ts = revision_ts or event.get("event_ts") or ts
    revision = time_value(revision_ts)
    boundary = max(iso_value(config.get("connected_at")) or 2**63,
                   iso_value(selected.get("watch_started_at")) or 2**63)
    enabled_at = iso_value(config.get("enabled_at")) or 2**63
    current = int(now.timestamp() * 1_000_000)
    if created is None or revision is None or revision < created:
        return None, "invalid"
    if created < boundary or revision < enabled_at:
        return None, "before_watch_or_off_interval"
    if (revision > current + SLACK_DLP_FUTURE_TOLERANCE_SECONDS * 1_000_000
            or current - revision > SLACK_DLP_EVENT_MAX_AGE_SECONDS * 1_000_000):
        return None, "late_or_future"
    # 2. 자기 메시지와 허용하지 않은 본문을 제외하고 메모리용 메시지로 정규화
    return _normalize(event_id, payload["team_id"], channel, message, subtype, ts, revision, deleted, config)


def history_message(raw, team_id, channel_id, config):
    """
    다시 읽은 지난 메시지(conversations.history·replies의 한 줄)를 이벤트와 같은 규칙으로 정규화한다

    감시 시작·켠 구간·이벤트 나이 경계는 보지 않는다(그 구간을 다시 읽으려는 것이다). 영수증 키는 history:<채널>:<ts>(이벤트
    ID가 없다), 판은 고친 시각(edited.ts) 또는 ts — 이벤트와 같은 오래된 판 막기가 늦게 읽은 예전 판을 막는다.

    Args:
        raw: Slack 메시지 객체
        team_id: 워크스페이스 ID
        channel_id: 채널 ID
        config: 지금 감시 설정(세대·봇·자기 ID)

    Returns:
        Message | None: 검사할 메시지(backfill), 대상이 아니면 None
    """
    if not isinstance(raw, dict) or raw.get("type", "message") != "message":
        return None
    subtype = raw.get("subtype", "")
    if subtype not in ("", "bot_message", "file_share", "thread_broadcast"):
        return None
    ts = raw.get("ts")
    edited = raw.get("edited")
    revision = time_value(edited.get("ts") if isinstance(edited, dict) and edited.get("ts") else ts)
    if time_value(ts) is None or revision is None:
        return None
    message, _reason = _normalize(f"history:{channel_id}:{ts}", team_id, channel_id, raw, subtype, ts, revision, False, config)
    return replace(message, backfill=True) if message else None


def _normalize(event_id, team_id, channel, message, subtype, ts, revision, deleted, config):
    """이벤트와 다시 읽은 메시지가 함께 쓰는 정규화: 자기 메시지·봇 규칙·작성자·본문 상한·스레드·올린 파일"""
    author = message.get("user") or ""
    bot_profile = message.get("bot_profile")
    bot = message.get("bot_id") or (bot_profile.get("id") if isinstance(bot_profile, dict) else None)
    if author == config.get("user_id") or bot == config.get("bot_id"):
        return None, "own_message"
    # 봇·연동이 올린 메시지도 검사한다(감시 설정 scan_bot_messages, 기본 켬 — 끄면 사람 메시지만). 작성자는 봇 ID.
    # 옛 include_bots 값은 보지 않는다.
    if not deleted and ("bot_id" in message or "bot_profile" in message
                        or subtype == "bot_message" or message.get("subtype") == "bot_message"):
        if config.get("scan_bot_messages", True) is not True:
            return None, "bot_message"
        author = author or bot or ""
    if not deleted and not author:
        return None, "non_user_message"
    if author and (not isinstance(author, str) or not ID.fullmatch(author)):
        return None, "invalid"
    text = "" if deleted else message.get("text")
    if not isinstance(text, str) or len(text) > SLACK_DLP_MAX_TEXT_BYTES or len(text.encode("utf-8")) > SLACK_DLP_MAX_TEXT_BYTES:
        return None, "body_limit"
    thread = message.get("thread_ts") or ts
    if time_value(thread) is None:
        return None, "invalid"
    # 올린 파일은 받을 위치·판만 싣는다(내용은 소비 스레드가 받아 본문과 따로 검사한다 — 한계: 메시지마다 앞 20개)
    raw = message.get("files") if not deleted and isinstance(message.get("files"), list) else []
    files = tuple(meta for meta in map(file_meta, raw[:20]) if meta)
    return Message(event_id, team_id, channel, ts, thread, revision, author, text,
                   deleted, config["version"], files), "accepted"
