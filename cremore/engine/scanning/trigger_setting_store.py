"""
스캔 트리거의 대시보드 설정: 고객 자신의 대기열

일정과 변경 피드는 스위치·주기 설정이 없다. 승인한 범위는 자기 전체 스캔 주기(정하지 않았으면 하루 한 번)로
설치의 시작 분부터 전체 스캔을 받고, 변경 피드는 SaaS·클라우드마다 5분마다 바뀐 곳을 읽는다. 범위의 주기를 0으로 두면 그 범위는
요청할 때만 돈다. 저장된 일정·변경 피드 값(스위치·기본 주기·시작 분·확인 간격)은 읽지 않는다.

대기열은 켜고 프로필을 묶기 전까지 꺼져 있고, 필요한 것이 모두 있을 때만 *실제로* 켜진다: 묶은 승인 프로필, 명시적 주소,
대기열이 CreMore 전용이라는 확인. 반만 설정한 대기열은 메시지가 올 때 실패하지 않고 꺼진 것으로 읽힌다.
"""

from __future__ import annotations

import logging
import re
import uuid as _uuid
from urllib.parse import urlsplit

from cremore.config import (
    CHANGE_FEED_DEFAULT_MINUTES,
)
from cremore.engine.scanning.change_feed_engine import has_feed
from cremore.engine.scanning.trigger_contract_model import (
    FULL_SCAN_DEFAULT,
    FULL_SCAN_START,
    QUEUES,
)
from cremore.engine.source.source_registry_engine import PROVIDERS as SOURCES
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

KEY = "scan_triggers"

_QUEUE_HOST = re.compile(r"sqs\.[a-z0-9-]+\.amazonaws\.com(?:\.cn)?")
_QUEUE_PATH = re.compile(r"/[0-9]{12}/[A-Za-z0-9_-]+(?:\.fifo)?")

# CreMore가 읽을 수 있는 대기열과 그 주소를 담는 필드. 대기열은 고객의 것이며 읽기만 한다: 메시지는 그 작업이 영속
# 저장된 뒤에 확인(ack)한다
FIELDS = tuple(f"{kind}_{name}" for kind, address in QUEUES.items()
               for name in ("enabled", "profile_id", address, "dedicated_acknowledged"))
# 자체 전체 스캔 주기가 없는 범위(full_scan_minutes NULL)의 전체 스캔 주기와, 칸을 세기 시작하는 UTC 분(KST 02:00)
# 변경 피드가 저장소·페이지를 확인하는 SaaS·클라우드(cremore.service.change_feed_service — 콘텐츠 소스 모듈에 changes_since가 있는 것)와
# 확인 간격(분)
CHANGE_FEED_PROVIDERS = tuple(provider for provider, module in SOURCES.items() if has_feed(module))
CHANGE_FEED_MINUTES = {provider: CHANGE_FEED_DEFAULT_MINUTES for provider in CHANGE_FEED_PROVIDERS}


class TriggerSettingError(ValueError):
    """대시보드가 번역할 수 있는 고정 코드 (원래 값은 담지 않는다)"""


def _profile_uuid(value) -> str:
    """
    묶은 프로필 ID의 표준 형식

    Args:
        value: 프로필 ID (없으면 "")

    Returns:
        str: 표준 UUID 문자열, 묶은 것이 없으면 ""

    Raises:
        TriggerSettingError: TRIGGER_PROFILE_INVALID
    """
    if not value:
        return ""
    try:
        return str(_uuid.UUID(str(value)))
    except (ValueError, AttributeError, TypeError):
        logger.debug("profile_uuid: handled exception", exc_info=True, extra=STACK_ONLY)
        raise TriggerSettingError("TRIGGER_PROFILE_INVALID") from None


def queue_url(value) -> str:
    """
    명시적인 AWS SQS 대기열 URL 검사

    CreMore는 대기열을 찾아내지 않으므로 이것이 읽을 대상의 전부다: 계정 정보·쿼리·443이 아닌 포트는 받지 않는다.

    Args:
        value: 대기열 URL (예: 'https://sqs.ap-northeast-2.amazonaws.com/123456789012/cremore-events')

    Returns:
        str: 같은 URL, 없으면 ""

    Raises:
        TriggerSettingError: TRIGGER_QUEUE_URL_INVALID
    """
    if not value:
        return ""
    try:
        parsed = urlsplit(str(value))
        port = parsed.port
    except ValueError:
        logger.debug("queue_url: handled exception", exc_info=True, extra=STACK_ONLY)
        raise TriggerSettingError("TRIGGER_QUEUE_URL_INVALID") from None
    if (parsed.scheme != "https" or parsed.username or parsed.password or parsed.query
            or parsed.fragment or port not in (None, 443)
            or not _QUEUE_HOST.fullmatch(parsed.hostname or "")
            or not _QUEUE_PATH.fullmatch(parsed.path)):
        raise TriggerSettingError("TRIGGER_QUEUE_URL_INVALID")
    return str(value)


_ADDRESSES = {"sqs_queue_url": queue_url}


def normalize(body: dict) -> dict:
    """
    관리자가 낸 대기열 값을 저장할 수 있는 필드로 검사

    Args:
        body: 요청 본문 (FIELDS 중 일부)

    Returns:
        dict: 검사한 필드 값

    Raises:
        TriggerSettingError: TRIGGER_FIELD_UNKNOWN·TRIGGER_FIELD_NOT_BOOLEAN 또는 필드별 검사 오류
    """
    unknown = set(body) - set(FIELDS)
    if unknown:
        raise TriggerSettingError(f"TRIGGER_FIELD_UNKNOWN: {sorted(unknown)}")
    out = {}
    for name in FIELDS:
        if name not in body:
            continue
        value = body[name]
        if name.endswith(("_enabled", "_acknowledged")):
            if not isinstance(value, bool):
                raise TriggerSettingError(f"TRIGGER_FIELD_NOT_BOOLEAN: {name}")
            out[name] = value
        elif name.endswith("_profile_id"):
            out[name] = _profile_uuid(value)
        else:
            out[name] = _ADDRESSES[name](value)
    return out


def stored(repo) -> dict:
    """
    관리자가 저장한 대기열 선택 (쓸 수 없는 값은 설정 안 함으로 읽는다)

    더 이상 검사를 통과하지 못하는 저장값은 그대로 따르지 않고 그 대기열을 끈다. 그러지 않으면 알 수 없는 대기열 URL을
    읽게 된다. 스위치는 True가 아니면 모두 꺼짐이다.

    Args:
        repo: 저장소

    Returns:
        dict: FIELDS 값과 updated_by·updated_at
    """
    record = repo.get_setting(KEY) or {}
    saved = record.get("value") or {}
    out = {}
    for name in FIELDS:
        value = saved.get(name)
        if name.endswith(("_enabled", "_acknowledged")):
            out[name] = value is True
        else:
            try:
                out[name] = _profile_uuid(value) if name.endswith("_profile_id") else _ADDRESSES[name](value)
            except TriggerSettingError:
                out[name] = ""
    return {**out, "updated_by": record.get("updated_by") or None,
            "updated_at": record.get("updated_at")}


def merged(repo, given: dict) -> dict:
    """
    저장할 값: 저장한 필드에 관리자의 변경을 적용

    ``stored``는 마지막으로 바꾼 사람도 알려 주지만 그것은 값 안이 아니라 설정 행에 속하므로, 값으로 되돌아가지 않게
    FIELDS만 쓴다.

    Args:
        repo: 저장소
        given: normalize한 변경

    Returns:
        dict: FIELDS 값
    """
    saved = stored(repo)
    return {name: given.get(name, saved[name]) for name in FIELDS}


def queue_binding(repo, kind: str, saved: dict | None = None) -> dict | None:
    """
    ``kind`` 대기열 읽기가 완전히 설정됐을 때의 묶음

    Args:
        repo: 저장소
        kind: 대기열 종류 (예: 'sqs')
        saved: 이미 읽은 stored 결과 (대시보드 화면을 대기열마다가 아니라 설정 한 번 읽어 만들게 한다)

    Returns:
        dict | None: {"profile_id", "queue"}, 켜짐·전용 확인·프로필·주소 중 하나라도 없으면 None
    """
    saved = stored(repo) if saved is None else saved
    if not (saved[f"{kind}_enabled"] and saved[f"{kind}_dedicated_acknowledged"]):
        return None
    profile_id, address = saved[f"{kind}_profile_id"], saved[f"{kind}_{QUEUES[kind]}"]
    if not profile_id or not address:
        return None
    profile = repo.get_scope_profile(_uuid.UUID(profile_id))
    if not queue_profile_allowed(profile):
        return None
    return {"profile_id": profile_id, "queue": address}


def queue_profile_allowed(profile) -> bool:
    """A queue can dispatch only to an approved scope with event scans enabled."""
    return profile is not None and bool(profile.approved_at) and profile.event_mode == "ENABLED"


def event_profiles(repo) -> set[str]:
    """
    대기열이나 확인한 Notion 구독이 이벤트를 보내는 프로필 ID

    Args:
        repo: 저장소

    Returns:
        set[str]: 프로필 ID
    """
    saved = stored(repo)
    from cremore.engine.source.provider_content_engine import notion_webhooks

    public = notion_webhooks().public

    return ({binding["profile_id"] for kind in QUEUES
             if (binding := queue_binding(repo, kind, saved)) is not None}
            | {row["profile_id"] for row in public(repo) if row["state"] == "ACTIVE"})


def _queue_view(repo, saved, kind):
    """대시보드의 대기열 하나 화면 (지금 상태·선택·막힌 이유)"""
    address = QUEUES[kind]
    profile_id, value = saved[f"{kind}_profile_id"], saved[f"{kind}_{address}"]
    acknowledged = saved[f"{kind}_dedicated_acknowledged"]
    profile = repo.get_scope_profile(_uuid.UUID(profile_id)) if profile_id else None
    bindable = queue_profile_allowed(profile)
    switched = saved[f"{kind}_enabled"]
    enabled = bool(switched and acknowledged and value and bindable)
    prefix = kind.upper()
    return {
        "enabled": enabled,
        "switch": switched,
        "profile_id": profile_id,
        "profile_name": profile.name if profile else None,
        "profile_bindable": bindable,
        address: value,
        "dedicated_acknowledged": acknowledged,
        "blocked_by": None if enabled or not switched
        else (f"{prefix}_NOT_ACKNOWLEDGED" if not acknowledged
              else f"{prefix}_PROFILE_NOT_BOUND" if not profile_id
              else f"{prefix}_{address.upper()}_MISSING" if not value
              else f"{prefix}_PROFILE_INACTIVE"),
    }


def config(repo) -> dict:
    """
    대시보드 화면: 고정된 일정·변경 피드 주기와 대기열마다의 상태

    Args:
        repo: 저장소

    Returns:
        dict: schedules·change_feeds(고정값)·대기열별 화면과 updated_by·updated_at
    """
    saved = stored(repo)
    return {
        "schedules": {"full_scan_default_minutes": FULL_SCAN_DEFAULT, "full_scan_start_minute": FULL_SCAN_START},
        "change_feeds": {"minutes": dict(CHANGE_FEED_MINUTES)},
        **{kind: _queue_view(repo, saved, kind) for kind in QUEUES},
        "updated_by": saved["updated_by"],
        "updated_at": saved["updated_at"],
    }
