"""사용자 감시 정책·채널 범위와 감시 세대. 수신 자격증명은 서버 설정만 사용한다."""

from __future__ import annotations

from cremore.config import (
    SLACK_CHANNEL_INVENTORY_MAX_PAGES,
    SLACK_DLP_BACKFILL_CHOICES,
    SLACK_DLP_BACKFILL_DAYS,
    SLACK_DLP_BACKFILL_DEFAULT_DAYS,
    SLACK_DLP_HEARTBEAT_FRESH_SECONDS,
    SLACK_DLP_MAX_CHANNELS,
    SLACK_DLP_MAX_INTERVALS,
)
from cremore.engine.governance import contact_setting_store as contact
from cremore.engine.slack import public_protection_engine as protection
from cremore.engine.slack import receiver_setting_engine as receiver
from cremore.engine.slack import slack_connection_engine as connection
from cremore.engine.slack.gap_store import GapStore
from cremore.engine.slack.message_engine import iso_value, utcnow
from cremore.engine.slack.message_store import MessageStore
from cremore.engine.store.installation_settings_engine import (
    locked_installation_settings,
    setting_changed,
)
from cremore.utils.failure import FailureReason

KEY = "slack_dlp"
RUNTIME_KEY = "slack_dlp:runtime"


def runtime_value(repo):
    """
    본문 없이 실행기의 최근 상태를 읽는다.

    Args:
        repo: 설정을 읽을 저장소.

    Returns:
        dict: 실행기가 남긴 최근 상태. 없으면 빈 dict.
    """
    return (repo.get_setting(RUNTIME_KEY) or {}).get("value") or {}


def save_runtime(repo, value):
    """
    원문 없는 처리 상태만 기록한다.

    Args:
        repo: 설정을 쓸 저장소.
        value: 원문 없는 처리 상태 (heartbeat·counts 등).
    """
    repo.put_setting(RUNTIME_KEY, value, "system:slack-dlp")


def config(repo):
    """
    기존 정책을 읽는다. 봇·연동 메시지 검사(scan_bot_messages)는 기본 켬 — 저장된 옛 include_bots(늘 False로 강제로 쓰인 값)는
    보지 않는다. 레거시 비밀은 보존만 하며 인증에는 사용하지 않는다.

    Args:
        repo: 설정을 읽을 저장소.

    Returns:
        dict: 기본값(OFF·경고 ON·봇·연동 메시지도 검사·채널 없음·세대 0)에 저장된 설정을 덮은 감시 설정.
    """
    value = (repo.get_setting(KEY) or {}).get("value") or {}
    return {"enabled": False, "warnings_enabled": True, "scan_bot_messages": True, "channels": {},
            "version": 0, "intervals": [], **{key: item for key, item in value.items()
                                               if key not in ("sealed_app_token",)},
            "include_bots": False}


def current_connection(repo):
    """
    저장된 봇의 워크스페이스·앱 신원을 읽는다.

    Args:
        repo: 설정을 읽을 저장소.

    Returns:
        dict: 저장된 봇 연결 정보 (team_id·bot_id 등). 연결한 적이 없으면 빈 dict.
    """
    slack = contact.saved_setup(repo).get("slack") or {}
    return slack.get("connection") or slack.get("installation") or {}


def receiver_config(repo, settings):
    """수신 시 서버의 인증 앱과 현재 감시 범위만 결합한다. URL 확인 기록은 읽지 않는다."""
    configured = receiver.configuration(settings, repo)
    value = config(repo)
    live = current_connection(repo)
    return {**value, "app_id": configured.app_id, "events_url": configured.events_url,
            "receiver_app_matches": all(not item or item == configured.app_id
                                        for item in (value.get("app_id"), live.get("app_id")))}


def receiver_state(value, runtime):
    """
    설정 세대와 생존 신호로 수신기 상태를 계산한다. 외부 HTTPS 도달 성공을 뜻하지 않는다.

    Args:
        value: 감시 설정 (enabled·version).
        runtime: 실행기가 남긴 최근 상태 (heartbeat_at·config_version·state).

    Returns:
        str: 꺼져 있으면 'off', 생존 신호가 오래됐으면 'not_running', 설정 세대가 다르면 'starting',
            그 밖에는 실행기가 보고한 상태.
    """
    stamp = iso_value(runtime.get("heartbeat_at"))
    fresh = stamp is not None and 0 <= utcnow().timestamp() * 1_000_000 - stamp < SLACK_DLP_HEARTBEAT_FRESH_SECONDS * 1_000_000
    return "off" if not value["enabled"] else (
        "not_running" if not fresh else "starting" if runtime.get("config_version") != value["version"]
        else runtime.get("state", "starting"))


def public(repo, settings=None):
    """
    비밀은 반환하지 않고 설정·URL 검증·수신기 상태를 구분한다.

    Args:
        repo: 설정을 읽을 저장소.

    Returns:
        dict: 공개해도 되는 설정, 수신기 상태, 최근 실행 상태, 경고 건수, 최근 결과.
    """
    value, runtime = config(repo), runtime_value(repo)
    policy_app = value.get("app_id")
    receiver_status = receiver.status(repo, settings)
    try:
        configured = receiver.configuration(settings, repo)
    except contact.ContactError:
        configured = None
    value.update(app_id=configured.app_id if configured else None,
                 events_url=configured.events_url if configured else None,
                 url_verified_at=receiver_status["url_verified_at"])
    live = current_connection(repo)
    if configured and any(item and item != configured.app_id for item in (policy_app, live.get("app_id"))):
        receiver_status = {**receiver_status, "ready": False, "error_code": "SLACK_DLP_APP_MISMATCH"}
    value["team_id"] = live.get("team_id")
    state = receiver_state(value, runtime)
    if value["enabled"] and receiver_status["error_code"]:
        state = "error"
        runtime = {**runtime, "last_error": receiver_status["error_code"]}
    return {key: value.get(key) for key in ("enabled", "warnings_enabled", "scan_bot_messages", "include_bots", "version", "enabled_at",
        "team_id", "app_id", "events_url", "url_verified_at", "updated_at", "intervals")} | {
        "transport": "http", "signing_secret_saved": receiver_status["configured"], "receiver": receiver_status,
        "bot_connected": bool(live.get("team_id") and live.get("bot_id")),
        "bot_id": live.get("bot_id"),
        "channel_limit": SLACK_DLP_MAX_CHANNELS,
        "automatic_setup": protection.public(repo),
        "connected_at": value.get("connected_at") or live.get("connected_at") or live.get("installed_at"),
        "channels": list(value["channels"].values()), "state": state,
        "runtime": {key: runtime.get(key) for key in ("heartbeat_at", "receiver_started_at", "disconnected_at",
            "last_event_at", "last_processed_at", "last_warning_at", "last_error", "counts", "queue_size")}
            | {"gaps": GapStore(repo).recent()},
        "warning_counts": MessageStore(repo).counts(), "results": MessageStore(repo).public_results()}


def commit_settings(repo, before, value, actor, body, *, channel_only):
    """검증한 설정과 취소·감사를 같은 잠금 트랜잭션에 기록한다.

    Args:
        repo: 설치 저장소.
        before: 외부 검증 전에 읽은 설정(CAS 기준).
        value: 검증하고 세대를 계산한 새 설정.
        actor: 변경자 ID.
        body: 기존 요청의 감사 표시용 필드.
        channel_only: 채널 변경이면 제거된 채널만 취소한다.
    """
    # 7. 잠금 아래에서 그사이 바뀌지 않았을 때만 저장
    with locked_installation_settings(repo) as bound:
        if config(bound) != before:
            raise contact.ContactError("SETTING_CHANGED_MEANWHILE", FailureReason.CONFLICT)
        bound.put_setting(KEY, value, actor)
        MessageStore(bound).cancel(set(before["channels"]) - set(value["channels"]) if channel_only else None)
        setting_changed(bound, actor, "slack_dlp", {"enabled": value["enabled"], "channels": list(value["channels"]),
            "warnings": value["warnings_enabled"], "receiver": "server_managed", "include_bots": False,
            "scan_bot_messages": value["scan_bot_messages"]})


def prepare_change(repo, body):
    """요청과 설정 세대를 확인하고 변경 후보를 만든다.

    Args:
        repo: 설정 저장소
        body: 변경 요청

    Returns:
        tuple: 이전·후보 설정, 시각, OFF·채널 전용 표시, 채널 ID, 변경 없음 표시
    """
    # 1. 요청 본문 검증
    allowed = {"expected_version", "enabled", "warnings_enabled", "scan_bot_messages", "include_bots", "channel_ids", "signing_secret",
               "app_id", "events_url", "backfill_days"}
    if not isinstance(body, dict) or set(body) - allowed:
        raise contact.ContactError("SLACK_DLP_SETTINGS_INVALID")
    if any(field in body and type(body[field]) is not bool for field in ("enabled", "warnings_enabled", "scan_bot_messages", "include_bots")):
        raise contact.ContactError("SLACK_DLP_SETTINGS_INVALID")
    if any(field in body for field in ("signing_secret", "app_id", "events_url")):
        raise contact.ContactError("SLACK_DLP_RECEIVER_SERVER_MANAGED")
    if body.get("include_bots") is True:
        raise contact.ContactError("SLACK_DLP_HUMAN_MESSAGES_ONLY")
    # 2. 같은 설정 세대에서 온 요청인지 확인
    before = config(repo)
    if type(body.get("expected_version")) is not int or body["expected_version"] != before["version"]:
        raise contact.ContactError("SETTING_CHANGED_MEANWHILE", FailureReason.CONFLICT)
    now = utcnow().isoformat()
    value = {**before, **{key: body[key] for key in ("enabled", "warnings_enabled", "scan_bot_messages") if key in body},
             "include_bots": False}
    only_off = body.get("enabled") is False and set(body) <= {"enabled", "expected_version"}
    # 채널마다의 지난 기간(backfill_days)도 채널 변경이다 — 바꾸지 않은 채널의 대기 메시지를 무효로 하지 않는다
    channel_only = "channel_ids" in body and set(body) <= {"channel_ids", "expected_version", "backfill_days"}
    ids = body.get("channel_ids", list(before["channels"]))
    # 3. 채널 목록 검사
    if not only_off:
        if (not isinstance(ids, list) or len(ids) > SLACK_DLP_MAX_CHANNELS or
            any(not connection.valid_channel_id(cid) for cid in ids) or len(set(ids)) != len(ids)):
            raise contact.ContactError("SLACK_DLP_CHANNELS_INVALID")
        if channel_only and set(ids) == set(before["channels"]) and not body.get("backfill_days"):
            return before, value, now, only_off, channel_only, ids, True
    return before, value, now, only_off, channel_only, ids, False


def prepare_connection_settings(repo, settings, body, before, value, ids):
    """연결 설정의 형식과 활성화 전제조건을 검증한다.

    Args:
        settings: 설치 설정
        body: 변경 요청
        before: 이전 설정
        value: 채울 변경 후보
        ids: 선택한 채널

    Returns:
        None: 검증 후 value를 채움
    """
    if getattr(settings, "isolated_deployment", False):
        raise contact.ContactError("SLACK_DLP_ISOLATED_NOT_CONFIGURED", FailureReason.CONFLICT)
    saved = current_connection(repo)
    if not saved.get("team_id"):
        raise contact.ContactError("SLACK_DLP_CONNECT_FIRST", FailureReason.CONFLICT)
    try:
        configured = receiver.configuration(settings, repo)
    except contact.ContactError:
        # 사용자 정책은 미리 저장할 수 있다. 실제 수신은 별도 서명·준비 검사에서 계속 차단한다.
        value.update(app_id=saved.get("app_id") or before.get("app_id"), events_url=None)
    else:
        value.update(app_id=configured.app_id, events_url=configured.events_url)
    if value["enabled"] and not ids:
        raise contact.ContactError("SLACK_DLP_CHANNELS_INVALID")


def _channel_inventory(call, ids, scopes, teams=None):
    """
    많은 채널은 목록 페이지로 검증해 채널 수만큼 Web API를 호출하지 않는다. 조직 설치(teams)는 워크스페이스마다 목록을 읽어
    채널마다 그 워크스페이스(team_id)를 남긴다(다시 읽기 구간이 채널의 워크스페이스로 나뉜다).
    """
    if teams is None and len(ids) <= 20:
        return {cid: connection.channel_metadata(call("conversations.info", data={"channel": cid}).get("channel"))
                for cid in ids}
    found = {}
    wanted = set(ids)
    types = [kind for scope, kind in (("channels:read", "public_channel"), ("groups:read", "private_channel"))
             if not scopes or scope in scopes]
    if not types:
        raise contact.ContactError("SLACK_CHANNEL_READ_REQUIRED", FailureReason.CONFLICT)
    for team in teams or [None]:
        seen, cursor = set(), ""
        for _ in range(SLACK_CHANNEL_INVENTORY_MAX_PAGES):
            page = call("conversations.list", data={"types": ",".join(types), "exclude_archived": "true",
                                                    "limit": 200, "cursor": cursor, **({"team_id": team} if team else {})})
            if not isinstance(page.get("channels"), list):
                raise contact.ContactError("SLACK_INVALID_RESPONSE", FailureReason.UPSTREAM)
            for raw in page["channels"]:
                channel = connection.channel_metadata(raw)
                if channel and channel["id"] in wanted and channel["id"] not in found:
                    found[channel["id"]] = {**channel, **({"team_id": team} if team else {})}
            meta = page.get("response_metadata") or {}
            if not isinstance(meta, dict):
                raise contact.ContactError("SLACK_INVALID_RESPONSE", FailureReason.UPSTREAM)
            cursor = meta.get("next_cursor") or ""
            if len(found) == len(ids):
                return found
            if not cursor:
                break
            if not isinstance(cursor, str) or cursor in seen or len(cursor) > 2048:
                raise contact.ContactError("SLACK_CHANNEL_INVENTORY_INCOMPLETE", FailureReason.UPSTREAM)
            seen.add(cursor)
        else:
            raise contact.ContactError("SLACK_CHANNEL_INVENTORY_INCOMPLETE", FailureReason.UPSTREAM)
    return found


def check_channels(repo, settings, before, value, ids, now, http_client_factory=None):
    """Slack 신원·채널·권한을 잠금 밖에서 확인한다.

    Args:
        repo: 설정 저장소
        settings: 설치 설정
        before: 이전 설정
        value: 확인한 신원과 채널을 받을 후보
        ids: 선택한 채널
        now: 변경 기준 시각
        http_client_factory: 합성 검증용 클라이언트 생성기

    Returns:
        None: 확인 후 value를 채움
    """
    app_id = value["app_id"]
    # 5. Slack으로 봇 신원·권한·채널 상태 확인
    with connection.bot_session(repo, settings, None, http_client_factory) as (call, _secret):
        identity = connection.bot_identity(call)
        saved = current_connection(repo)
        if not saved or saved.get("team_id") != identity["team_id"]:
            raise contact.ContactError("SLACK_DLP_CONNECT_FIRST", FailureReason.CONFLICT)
        if app_id and saved.get("app_id") and saved["app_id"] != app_id:
            raise contact.ContactError("SLACK_DLP_APP_MISMATCH", FailureReason.CONFLICT)
        if "users:read" in identity["scopes"]:
            user = call("users.info", data={"user": identity["user_id"]}).get("user") or {}
            detected_app = (user.get("profile") or {}).get("api_app_id")
            if app_id and detected_app and detected_app != app_id:
                raise contact.ContactError("SLACK_DLP_APP_MISMATCH", FailureReason.CONFLICT)
        # 받을 워크스페이스: 조직 설치면 앱을 넣은 워크스페이스 모두(저장할 때마다 새로 읽는다), 아니면 그 하나
        teams = connection.workspaces(call, identity)
        inventory = _channel_inventory(call, ids, identity["scopes"], teams if identity.get("enterprise_id") else None)
        channels = {}
        for cid in ids:
            channel = inventory.get(cid)
            if not channel or channel["id"] != cid or not channel["is_member"] or channel["is_archived"]:
                raise contact.ContactError("SLACK_DLP_CHANNEL_NOT_READY", FailureReason.CONFLICT)
            needed = "groups:history" if channel["is_private"] else "channels:history"
            if value["enabled"] and needed not in identity["scopes"]:
                raise contact.ContactError("SLACK_DLP_HISTORY_SCOPE_REQUIRED", FailureReason.CONFLICT)
            previous = before["channels"].get(cid, {}) if before.get("team_id") == identity["team_id"] else {}
            channels[cid] = {**channel, "watch_started_at": previous.get("watch_started_at") or now}
        if value["enabled"] and value["warnings_enabled"] and "chat:write" not in identity["scopes"]:
            raise contact.ContactError("SLACK_CHAT_WRITE_REQUIRED", FailureReason.CONFLICT)
        # team_id는 묶인 설치(조직 설치면 조직 ID), 이벤트는 team_ids의 워크스페이스(와 조직 설치면 그 조직)만 받는다
        value.update(channels=channels, team_id=identity["team_id"], team_ids=teams,
                     enterprise_id=identity.get("enterprise_id"), bot_id=identity["bot_id"],
                     user_id=identity["user_id"], connected_at=saved.get("connected_at") or saved.get("installed_at") or now)


def channel_backfill(previous, chosen):
    """
    채널 하나의 지난 기간 다시 읽기(일): 고른 값, 없으면 그 채널의 예전 값, 새 채널이면 기본(SLACK_DLP_BACKFILL_DEFAULT_DAYS —
    30일), 예전부터 감시하던 채널에 값이 없으면 0

    Args:
        previous: 그 채널의 예전 설정(새 채널이면 빈 dict)
        chosen: 요청이 고른 값(SLACK_DLP_BACKFILL_CHOICES 가운데 SLACK_DLP_BACKFILL_DAYS 이하), 없으면 None

    Returns:
        int: 일 수

    Raises:
        ContactError: SLACK_DLP_BACKFILL_INVALID
    """
    if chosen is None:
        return previous.get("backfill_days", 0 if previous else SLACK_DLP_BACKFILL_DEFAULT_DAYS)
    if type(chosen) is not int or chosen not in SLACK_DLP_BACKFILL_CHOICES or chosen > SLACK_DLP_BACKFILL_DAYS:
        raise contact.ContactError("SLACK_DLP_BACKFILL_INVALID")
    return chosen


def apply_backfill(before, value, chosen):
    """
    감시할 채널마다 지난 기간 다시 읽기 일 수를 정한다(요청 backfill_days — {채널 ID: 일}, 감시하지 않는 채널은 거절)

    Raises:
        ContactError: SLACK_DLP_BACKFILL_INVALID
    """
    if chosen is not None and (not isinstance(chosen, dict) or set(chosen) - set(value["channels"])):
        raise contact.ContactError("SLACK_DLP_BACKFILL_INVALID")
    for channel_id, channel in value["channels"].items():
        channel["backfill_days"] = channel_backfill(before["channels"].get(channel_id, {}), (chosen or {}).get(channel_id))


def advance_policy(before, value, now, *, channel_only):
    """감시 구간과 연결·채널 세대를 계산한다.

    Args:
        before: 이전 설정
        value: 변경 후보
        now: 변경 기준 시각
        channel_only: 채널만 바뀌었는지

    Returns:
        None: value의 구간과 세대를 갱신
    """
    # 6. ON 구간과 설정 세대 갱신
    if value["enabled"] and not before["enabled"]:
        value["enabled_at"] = now
    if value["enabled"] != before["enabled"]:
        value["intervals"] = [*before["intervals"], {"enabled": value["enabled"], "at": now}][-SLACK_DLP_MAX_INTERVALS:]
    value.update(version=before["version"] + 1, updated_at=now, transport="http")
    # DB의 기존 config_version을 재사용한다. 제거→재선택한 채널의 이전 큐/댓글은
    # 무효화하되, 바꾸지 않은 채널은 연결·정책 세대가 같은 동안 계속 처리한다.
    value["policy_version"] = before.get("policy_version", before["version"]) if channel_only else value["version"]
    previous_versions = before.get("channel_versions", {})
    value["channel_versions"] = {
        cid: previous_versions.get(cid, before["version"]) if channel_only and cid in before["channels"] else value["version"]
        for cid in value["channels"]}
