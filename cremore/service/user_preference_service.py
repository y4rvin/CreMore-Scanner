"""
콘솔 사용자별 화면 설정: 북마크와 최근 본 화면

1. 화면 키, 방문 시각과 읽거나 삭제한 알림의 식별자만 저장한다.
2. 북마크는 30개, 최근 본 화면은 8개까지 저장하고, 모양이 틀린 값은 저장하지 않는다
3. 화면의 변경은 수행자별 잠금 안에서 최신 값에 적용해 다른 탭의 변경을 지우지 않는다
"""

from __future__ import annotations

import datetime as _dt
import re

from cremore.engine.store import user_preference_store
from cremore.engine.store.settings_store import locked_record
from cremore.service.service_error import ServiceError
from cremore.utils.failure import FailureReason

BOOKMARK_LIMIT = 30
RECENT_LIMIT = 8
NOTICE_LIMIT = 512
_NOTICE = re.compile(r"(?:team|new|due|expiring|conn):[A-Za-z0-9_:.+|-]{1,240}")
# 화면 키: 메뉴 화면 ID와, 표가 바뀌는 탭이면 '|탭 ID'
_KEY = re.compile(r"^[a-z][a-z-]{1,19}(\|[a-z_-]{1,30})?$")


def _key(value) -> str:
    """화면 키 하나를 검사"""
    if not isinstance(value, str) or not _KEY.fullmatch(value):
        raise ServiceError(FailureReason.INVALID, "PREFERENCES_INVALID: a screen key is a view id with an optional '|tab'")
    return value


def _when(value) -> str:
    """본 시각을 검사하고 UTC의 ISO 문자열로 정규화한다.

    Args:
        value: 최근 본 화면의 시각.

    Returns:
        str: UTC ISO 시각. 해석하거나 변환할 수 없으면 입력 오류로 거절한다.
    """
    try:
        return _dt.datetime.fromisoformat(str(value)).astimezone(_dt.UTC).isoformat()
    except (ValueError, OverflowError, OSError):
        # UTC 변환이 연도 범위를 넘거나 OS의 지역 시각 변환이 실패해도 입력 오류로 처리한다.
        raise ServiceError(FailureReason.INVALID, "PREFERENCES_INVALID: a visit time is an ISO date-time") from None


def view(ctx, principal) -> dict:
    """
    수행자의 북마크와 최근 본 화면

    Args:
        ctx: AppContext
        principal: 수행자(operator)

    Returns:
        dict: {'bookmarks': [화면 키], 'recent': [{'key', 'at'}]}, 저장한 적이 없으면 빈 목록
    """
    saved = user_preference_store.read(ctx.repo, principal.subject) or {}
    return {"bookmarks": list(saved.get("bookmarks", []))[:BOOKMARK_LIMIT], "recent": list(saved.get("recent", []))[:RECENT_LIMIT],
            "notice_read": saved.get("notice_read", []), "notice_dismissed": saved.get("notice_dismissed", [])}


def save(ctx, principal, bookmarks, recent) -> dict:
    """
    수행자의 북마크와 최근 본 화면을 통째로 저장

    Args:
        ctx: AppContext
        principal: 수행자(operator)
        bookmarks: 화면 키 목록(앞이 먼저 보인다)
        recent: [{'key', 'at'}] 목록(최근이 앞)

    Returns:
        dict: 저장한 값(view와 같은 모양)
    """
    if not isinstance(bookmarks, list) or not isinstance(recent, list) or len(bookmarks) > BOOKMARK_LIMIT or len(recent) > RECENT_LIMIT:
        raise ServiceError(FailureReason.INVALID, f"PREFERENCES_INVALID: up to {BOOKMARK_LIMIT} bookmarks and {RECENT_LIMIT} recent screens")
    marks = list(dict.fromkeys(_key(value) for value in bookmarks))
    seen, visits = set(), []
    for item in recent:
        key = _key(item.get("key") if isinstance(item, dict) else None)
        if key not in seen:
            seen.add(key)
            visits.append({"key": key, "at": _when(item.get("at"))})
    value = {"bookmarks": marks, "recent": visits}
    with locked_record(ctx.repo, f"user-preferences:{principal.subject}") as repo:
        saved = user_preference_store.read(repo, principal.subject) or {}
        value.update(notice_read=saved.get("notice_read", []), notice_dismissed=saved.get("notice_dismissed", []))
        user_preference_store.write(repo, principal.subject, value)
    return value


def mutate(ctx, principal, operation, *, key=None, at=None, keys=None) -> dict:
    """
    본인의 최신 설정에 변경 하나를 원자적으로 적용한다.

    첫 저장도 같은 논리 레코드를 잠근다. 탭이 읽었던 전체 스냅샷을 받지 않으므로 방문 기록을 저장할 때
    다른 탭의 북마크가 사라지지 않으며, 추가·제거 요청을 다시 보내도 상태가 뒤집히지 않는다.

    Args:
        ctx: AppContext.
        principal: 수행자(operator). 요청 본문으로 다른 수행자를 지정하지 않는다.
        operation: 북마크·방문 기록 변경 또는 알림 읽음·삭제.
        keys: 알림 작업에만 쓰는 사건 식별자 목록.
        key: 추가·제거·방문할 화면 키. recent_clear에는 쓰지 않는다.
        at: 방문 시각. visit에만 필요하다.

    Returns:
        dict: 변경을 적용한 북마크와 최근 본 화면.
    """
    notice = operation in ("notice_read", "notice_dismiss")
    if notice and (key is not None or at is not None or not isinstance(keys, list) or not 1 <= len(keys) <= 25
                   or not all(isinstance(item, str) and _NOTICE.fullmatch(item) for item in keys)):
        raise ServiceError(FailureReason.INVALID, "PREFERENCES_INVALID: invalid notification keys")
    if (not notice and (keys is not None or operation not in ("bookmark_add", "bookmark_remove", "visit", "recent_clear"))
            or operation == "recent_clear" and key is not None
            or operation != "visit" and at is not None):
        raise ServiceError(FailureReason.INVALID, "PREFERENCES_INVALID: unsupported preference change")
    if not notice and operation != "recent_clear":
        key = _key(key)
    if operation == "visit":
        at = _when(at)
    with locked_record(ctx.repo, f"user-preferences:{principal.subject}") as repo:
        saved = user_preference_store.read(repo, principal.subject) or {}
        marks = list(saved.get("bookmarks", []))[:BOOKMARK_LIMIT]
        visits = list(saved.get("recent", []))[:RECENT_LIMIT]
        if operation == "bookmark_add" and key not in marks and len(marks) < BOOKMARK_LIMIT:
            marks = [*marks, key]
        elif operation == "bookmark_remove":
            marks = [value for value in marks if value != key]
        elif operation == "visit":
            visits = [{"key": key, "at": at}, *(value for value in visits if value["key"] != key)][:RECENT_LIMIT]
        elif operation == "recent_clear":
            visits = []
        read = saved.get("notice_read", [])
        dismissed = saved.get("notice_dismissed", [])
        if operation == "notice_read":
            read = list(dict.fromkeys([*read, *keys]))[-NOTICE_LIMIT:]
        elif operation == "notice_dismiss":
            dismissed = list(dict.fromkeys([*dismissed, *keys]))[-NOTICE_LIMIT:]
        value = {"bookmarks": marks, "recent": visits, "notice_read": read, "notice_dismissed": dismissed}
        user_preference_store.write(repo, principal.subject, value)
        return value
