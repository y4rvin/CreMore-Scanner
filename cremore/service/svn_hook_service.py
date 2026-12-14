"""
Subversion 커밋 직후 알림: 설치에 받기 주소 하나·토큰 하나(모든 SVN 서버 공용)

1. 관리자: 상태 보기, 토큰 만들기(다시 만들면 옛 토큰은 바로 끊긴다 — 새 토큰과 그 토큰을 넣은 훅 스크립트는 이 응답에만), 끄기.
   저장은 토큰의 SHA-256뿐이다. 토큰으로 할 수 있는 일은 "그 저장소의 새 커밋을 지금 확인"뿐이라 다시 로그인을 받지 않는다
2. SVN 서버의 post-commit 훅이 부르는 받기(로그인 없음): 토큰을 상수 시간으로 견주고, 본문의 저장소 UUID로 그 저장소를 읽는 변경
   피드 루트를 깨운다(작업을 직접 넣지 않는다 — 다음 피드 회차가 svn log로 바뀐 파일을 정한다). 주기 확인은 그대로 안전망이다
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import threading
import time

from cremore.config import CHANGE_HOOK_MAX_PER_MINUTE, hook_origin
from cremore.engine.model.domain_model import FindingEvent
from cremore.engine.store.installation_settings_engine import _SETTING_TARGET
from cremore.engine.store.settings_store import locked_settings
from cremore.service.service_error import ServiceError
from cremore.utils.failure import FailureReason

KEY = "svn:hook"
LOCK = "svn:hook:lock"
ACTOR = "system:svn-hook"
PATH = "/api/v1/hooks/svn"
HEADER = "X-CreMore-Hook-Secret"
MAX_BODY = 4096
REFUSED = "SVN_HOOK_TOKEN_INVALID"
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_DUMMY = hashlib.sha256(secrets.token_bytes(32)).hexdigest()  # 토큰이 없는 설치도 같은 비교를 한다
_WOKEN = _dt.datetime(1970, 1, 1, tzinfo=_dt.UTC)  # change_feed_service.wake와 같은 표시(다음 회차가 먼저 읽는다)
_GUARD = threading.Lock()
_WINDOWS: dict[str, list] = {}  # 출발 주소(IPv6는 /64) → [분의 시작, 받은 수]


def _allowed(key: str, limit: int) -> bool:
    """
    인증하기 전의 방어 한도(DB를 읽기 전): 출발 주소마다 분당 limit번까지.
    한계: api 프로세스마다 따로 센다 — 인증 안 된 호출이 DB에 닿는 것을 막는 용도다. 인증된 알림의 한도(설치 전체)는
    receive가 DB의 창으로 복제본을 합쳐 센다. 창이 4096개를 넘으면 모두 비운다(모두의 셈이 처음부터일 뿐 누구의 몫도 줄지 않는다)
    """
    now = time.monotonic()
    with _GUARD:
        if len(_WINDOWS) > 4096:
            _WINDOWS.clear()
        window = _WINDOWS.setdefault(key, [now, 0])
        if now - window[0] >= 60:
            window[:] = [now, 0]
        window[1] += 1
        return window[1] <= limit


def _origin(source: str | None) -> str:
    """인증하기 전 한도의 열쇠: 출발 IP(앞단이 붙인 값 — controller의 client_ip). IPv6는 /64로 묶는다(한 곳이 주소를 바꿔 가며 피하지
    못하게). 모르면 "?" 하나로 센다"""
    try:
        address = ipaddress.ip_address((source or "").strip())
    except ValueError:
        return "?"
    return str(ipaddress.ip_network(f"{address}/64", strict=False)) if address.version == 6 else str(address)


def _counted(window: dict | None, now, limit: int) -> tuple[dict, bool]:
    """분 단위 창에 하나를 더한 값과 한도 안인지(창이 60초를 넘겼으면 새로 시작한다)"""
    start = None
    try:
        start = _dt.datetime.fromisoformat((window or {}).get("start") or "")
    except ValueError:
        pass
    count = (window or {}).get("count", 0) if start is not None and (now - start).total_seconds() < 60 else 0
    fresh = {"start": (window or {})["start"] if count else now.isoformat(), "count": count + 1}
    return fresh, fresh["count"] <= limit


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _value(repo) -> dict:
    return dict((repo.get_setting(KEY) or {}).get("value") or {})


def receive_url(settings) -> str | None:
    """SVN 서버가 부르는 주소: 알림 받기 주소(HOOK_PUBLIC_HOST)의 받기 경로. 콘솔 주소(PUBLIC_HOST)로 대신하지 않는다 — HTTPS
    앞단의 콘솔 사이트는 받기 경로를 닫는다. 받기 주소가 없거나 잘못된 설치는 None(몇 분마다의 확인만 돈다)"""
    origin = hook_origin(settings)[0]
    return f"{origin}{PATH}" if origin else None


def scripts(url: str, token: str) -> dict:
    """
    훅 스크립트 둘: Linux·svnserve·Apache의 `hooks/post-commit`(sh·curl), VisualSVN Server의 Post-commit hook(cmd·PowerShell).
    알림은 백그라운드로 5초까지만 보내고 실패해도 커밋은 그대로다(post-commit은 커밋 뒤에 돈다)
    """
    body = '{"uuid":"%s","revision":%s}'
    linux = (
        "#!/bin/sh\n"
        "# CreMore: 커밋 직후 알림(실패해도 커밋은 그대로다)\n"
        'REPOS="$1"; REV="$2"\n'
        'UUID=$(svnlook uuid "$REPOS") || exit 0\n'
        f"( curl -fsS -m 5 -X POST -H '{HEADER}: {token}' -H 'Content-Type: application/json' \\\n"
        f"    --data \"{body % ('$UUID', '$REV')}\" '{url}' >/dev/null 2>&1 & )\n"
        "exit 0\n")
    visualsvn = (
        "@echo off\r\n"
        "rem CreMore: 커밋 직후 알림(실패해도 커밋은 그대로다)\r\n"
        # call을 앞에 둔다: for /f가 띄우는 cmd /c는 따옴표로 시작하는 명령의 처음·끝 따옴표를 벗겨 공백 든 경로
        # (C:\Program Files\…)가 깨진다
        "for /f \"delims=\" %%u in ('call \"%VISUALSVN_SERVER%bin\\svnlook.exe\" uuid \"%~1\"') do set \"UUID=%%u\"\r\n"
        "start \"\" /b powershell -NoProfile -NonInteractive -Command \"try { Invoke-RestMethod -Method Post"
        f" -Uri '{url}' -TimeoutSec 5 -ContentType 'application/json' -Headers @{{'{HEADER}'='{token}'}}"
        " -Body ('{\\\"uuid\\\":\\\"%UUID%\\\",\\\"revision\\\":%2}') } catch {}\"\r\n"
        "exit 0\r\n")
    return {"linux": linux, "visualsvn": visualsvn}


def status(repo, settings) -> dict:
    """
    받기 상태(토큰 값은 없다)

    Args:
        repo: 저장소
        settings: Settings (hook_public_host)

    Returns:
        dict: {"enabled", "url": 받기 주소 또는 None, "created_at", "created_by", "received", "last_received_at", "woken"}
    """
    value = _value(repo)
    return {"enabled": bool(value.get("token_sha256")), "url": receive_url(settings), "created_at": value.get("created_at"),
            "created_by": value.get("created_by"), "received": int(value.get("received") or 0),
            "last_received_at": value.get("last_received_at"), "woken": int(value.get("woken") or 0)}


def _audit(repo, actor: str, event: str) -> None:
    repo.record_finding_event(FindingEvent(target_type="installation_setting", target_id=_SETTING_TARGET, actor=actor,
                                           event_type=event, note=KEY))


def create(repo, actor: str, settings) -> dict:
    """
    새 토큰을 만든다(있던 토큰은 바로 끊긴다). 새 토큰과 그것을 넣은 훅 스크립트는 이 응답에만 있다

    Returns:
        dict: 상태 + {"token", "scripts": {"linux", "visualsvn"}}

    Raises:
        ServiceError: 409 SVN_HOOK_ADDRESS_REQUIRED(알림 받기 주소 HOOK_PUBLIC_HOST가 없거나 잘못된 설치 — SVN 서버가 부를 주소가 없다)
    """
    url = receive_url(settings)
    if url is None:
        raise ServiceError(FailureReason.CONFLICT, "SVN_HOOK_ADDRESS_REQUIRED")
    token = "csh_" + secrets.token_urlsafe(32)
    now = _dt.datetime.now(_dt.UTC).isoformat()
    repo.claim_slot(LOCK, 0, ACTOR)  # 잠금 행은 없을 때만 넣는다(받기·끄기는 토큰이 있을 때만 잠그므로 이미 있다)
    with locked_settings(repo, setting_key=LOCK) as bound:
        bound.put_setting(KEY, {"token_sha256": _digest(token), "created_at": now, "created_by": actor}, actor)
        _audit(bound, actor, "SVN_HOOK_CREATED")
    return {**status(repo, settings), "token": token, "scripts": scripts(url, token)}


def disable(repo, actor: str, settings) -> dict:
    """토큰을 지운다(알림은 모두 거절, 주기 확인은 그대로). 이미 꺼져 있으면 그대로"""
    if not _value(repo).get("token_sha256"):
        return status(repo, settings)
    with locked_settings(repo, setting_key=LOCK) as bound:
        if _value(bound).get("token_sha256"):
            bound.put_setting(KEY, {}, actor)
            _audit(bound, actor, "SVN_HOOK_DISABLED")
    return status(repo, settings)


def _repository(raw: bytes) -> str:
    """본문 {"uuid": 저장소 UUID, "revision"?: 판} → 소문자 UUID(모양이 틀리면 400 SVN_HOOK_BODY_INVALID)"""
    try:
        body = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        body = None
    revision = body.get("revision", 1) if isinstance(body, dict) else None
    found = str(body.get("uuid") or "").strip().lower() if isinstance(body, dict) else ""
    if not _UUID.fullmatch(found) or type(revision) is not int or revision < 0:
        raise ServiceError(FailureReason.INVALID, "SVN_HOOK_BODY_INVALID")
    return found


def _wake(repo, repository: str) -> int:
    """그 저장소(UUID)를 읽는 Subversion 연결의 변경 피드 루트를 깨운다(이미 깨운 루트는 다시 쓰지 않는다)"""
    from cremore.engine.scanning.change_cursor_store import CursorStore

    connections = [c.id for c in repo.list_connections() if c.provider == "svn"]
    cursors, woken = CursorStore(repo), 0
    for row in cursors.with_cursor_prefix(connections, repository + ":"):
        checked = row["checked_at"]
        if checked is not None and (checked.replace(tzinfo=_dt.UTC) if checked.tzinfo is None else checked) <= _WOKEN:
            continue
        cursors.put(row["id"], row["profile_id"], row["connection_id"], row["state"], _WOKEN)
        woken += 1
    return woken


def receive(repo, token: str | None, raw: bytes, *, source: str | None = None) -> dict:
    """
    SVN 서버의 커밋 알림 하나: 출발 주소의 방어 한도(DB 전) → 토큰 비교(상수 시간, 토큰이 없거나 꺼진 설치도 같은 403) → 설치 전체 분당
    한도(DB의 창 — 복제본 합계) → 본문의 저장소 UUID로 피드 깨우기

    Returns:
        dict: {"accepted": True, "woken": 깨운 루트 수} — 그 저장소를 읽는 연결이 없으면 0(받은 것으로 센다)

    Raises:
        ServiceError: 403 SVN_HOOK_TOKEN_INVALID, 429 SVN_HOOK_RATE_LIMITED, 400 SVN_HOOK_BODY_INVALID
    """
    if not _allowed(_origin(source), CHANGE_HOOK_MAX_PER_MINUTE):
        raise ServiceError(FailureReason.RATE_LIMITED, "SVN_HOOK_RATE_LIMITED")
    stored = _value(repo).get("token_sha256")
    given = _digest(token or "")
    if not hmac.compare_digest(given, stored or _DUMMY) or not stored or not token:
        raise ServiceError(FailureReason.FORBIDDEN, REFUSED)
    repository = _repository(raw)
    now = _dt.datetime.now(_dt.UTC)
    with locked_settings(repo, setting_key=LOCK) as bound:
        value = _value(bound)
        if value.get("token_sha256") != stored:  # 견준 뒤에 끄거나 다시 만들었다
            raise ServiceError(FailureReason.FORBIDDEN, REFUSED)
        value["minute"], within = _counted(value.get("minute"), now, CHANGE_HOOK_MAX_PER_MINUTE)
        if not within:
            raise ServiceError(FailureReason.RATE_LIMITED, "SVN_HOOK_RATE_LIMITED")
        woken = _wake(bound, repository)
        value.update(received=int(value.get("received") or 0) + 1, last_received_at=now.isoformat(),
                     woken=int(value.get("woken") or 0) + woken)
        bound.put_setting(KEY, value, ACTOR)
    return {"accepted": True, "woken": woken}
