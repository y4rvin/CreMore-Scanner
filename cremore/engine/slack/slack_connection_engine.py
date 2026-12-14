"""
Slack 알림 연결: 인증 확인 → 채널 메타데이터 조회 → 선택한 목적지 저장

1. verify: 입력하거나 저장된 봇 토큰을 auth.test로 실제 검증한다(설정은 바꾸지 않는다)
2. channels: 접근할 수 있는 공개·비공개 채널 메타데이터를 한 쪽씩 조회한다
3. connect: 토큰과 고른 채널을 다시 검증한 뒤 연락 설정과 알림 목적지를 저장한다
    3-1. 봇 신원·쓰기 권한과 채널(존재·보관·참여 여부)을 확인한다
    3-2. 허용 채널 목록과 봉인한 토큰을 준비한다
    3-3. 설정 잠금 안에서 연락 설정과 알림 목적지를 같은 트랜잭션으로 저장한다

대화 본문·이력·스캔은 읽지 않는다. 입력 토큰은 검증 호출 동안만 쓰고 저장할 때 봉인한다.
"""

from __future__ import annotations

import datetime as dt
import logging
import re
from contextlib import contextmanager

from cremore.config import (
    SLACK_CHANNEL_INVENTORY_MAX_PAGES,
    SLACK_SETUP_CHANNEL_LIMIT,
    SLACK_SETUP_CURSOR_MAX_LENGTH,
    SLACK_SETUP_LABEL_MAX_LENGTH,
)
from cremore.engine.alert import alert_setting_store as alerts
from cremore.engine.governance import contact_delivery_engine as delivery
from cremore.engine.governance import contact_setting_store as contact
from cremore.engine.secretstore.sealing_engine import seal_fields
from cremore.engine.secretstore.sealing_key_engine import sealing_keys
from cremore.engine.slack import app_environment_engine as app_environment
from cremore.engine.store.installation_settings_engine import (
    locked_installation_settings,
    setting_changed,
)
from cremore.utils.failure import FailureReason
from cremore.utils.logger import STACK_ONLY
from cremore.utils.slack import Slack, SlackError
from cremore.utils.text import unsafe_text

logger = logging.getLogger(__name__)

_CHANNEL = re.compile(r"[CG][A-Z0-9]{8,12}\Z")
_TOKEN = re.compile(r"(?:xoxb-|xoxe\.xoxb-)[A-Za-z0-9-]{10,250}\Z")
_WORKSPACE = re.compile(r"T[A-Z0-9]{8,20}\Z")


def valid_channel_id(value):
    """기존 공개·비공개 채널 ID 문법을 판별한다.

    Args:
        value: 채널 ID 후보.

    Returns:
        bool: 기존 정규식 전체와 일치하는 문자열인지.
    """
    return isinstance(value, str) and bool(_CHANNEL.fullmatch(value))


def _label(value, fallback="") -> str:
    """Slack이 준 문자열을 라벨로 씀: 안전한 글자만이면 길이를 자르고, 아니면 fallback"""
    return value[:SLACK_SETUP_LABEL_MAX_LENGTH] if isinstance(value, str) and not unsafe_text(value) else fallback


def view(repo, settings=None) -> dict:
    """
    비밀 없이 마지막 검증 정보와 현재 알림 목적지를 표시한다.

    Args:
        repo: 저장소.

    Returns:
        dict: token_saved·connection·channel·alerts_enabled·transport.
    """
    cfg = contact.saved_setup(repo).get("slack") or {}
    alert = alerts.config(repo)
    # 보내는 방법은 저장하지 않고 정한다(봇이 있고 허용 채널을 골랐으면 봇, alert_setting_store.transport)
    transport = alerts.transport(alert, contact.channels(repo))
    installation = cfg.get("installation") or {}
    public_installation = {key: installation[key] for key in (
        "label", "description", "team_id", "team_name", "bot_id", "bot_name", "app_id", "installed_at"
    ) if key in installation}
    operator_app = getattr(settings, "slack_app_id", "")
    uninstall_available = bool(cfg.get("sealed") and installation.get("app_id")
                               and (not operator_app or installation["app_id"] == operator_app)
                               and getattr(settings, "slack_client_id", "")
                               and getattr(settings, "slack_client_secret", ""))
    return {"token_saved": bool(cfg.get("sealed")), "connection": cfg.get("connection"),
            "uninstall_available": uninstall_available,
            "installation": public_installation or None,
            "channel": alert["channel"] if transport == "bot" else None,
            "alerts_enabled": alert["enabled"], "transport": transport}


@contextmanager
def bot_session(repo, settings, token, http_client_factory=None):
    """입력 또는 봉인한 봇 토큰을 API 호출 동안만 연다.

    Args:
        repo: 기존 연락 설정 저장소.
        settings: 설치의 봉인 설정.
        token: 새 입력. 비어 있으면 기존 봉인 토큰을 사용한다.
        http_client_factory: 합성 시험용 HTTP 클라이언트 생성기.

    Yields:
        tuple: 오류를 기존 ContactError로 매핑한 호출 함수와 종료 시 비울 비밀 사전.
    """
    secret = {}
    if token not in (None, ""):
        if not isinstance(token, str) or not _TOKEN.fullmatch(token.strip()):
            raise contact.ContactError("CONTACT_SLACK_TOKEN_INVALID")
        secret["token"] = token.strip()
    else:
        cfg = contact.saved_setup(repo).get("slack")
        if not cfg or not cfg.get("sealed"):
            raise contact.ContactError("CONTACT_SLACK_TOKEN_REQUIRED", FailureReason.CONFLICT)
        app_environment.saved_app(settings, cfg)
        secret = delivery.opened(settings, cfg)
    try:
        with Slack.client(http_client_factory) as client:
            def call(method, **kwargs):
                try:
                    return Slack.call(client, secret.get("token", ""), method, **kwargs)
                except SlackError as exc:
                    logger.debug("bot_session: handled exception", exc_info=True, extra=STACK_ONLY)
                    raise contact.ContactError(exc.code, exc.reason, exc.retry_after) from None
            yield call, secret
    finally:
        secret.clear()


def bot_identity(call, settings=None) -> dict:
    """인증 응답과 승인된 권한을 기존 공개 신원으로 투영한다.

    Args:
        call: bot_session이 제공한 Web API 호출 함수.

    Returns:
        dict: 기존 auth.test 신원·권한·검증 시각.
    """
    scopes: set[str] = set()
    payload = call("auth.test", granted_scopes=scopes)
    # 조직 전체 설치(is_enterprise_install)의 토큰은 조직이 설치 신원이다(team_id 자리에 조직 ID, enterprise_id 칸으로 표시)
    org = payload.get("is_enterprise_install") is True
    team = payload.get("enterprise_id") if org else payload.get("team_id")
    if not payload.get("bot_id") or not isinstance(team, str):
        raise contact.ContactError("SLACK_BOT_REQUIRED", FailureReason.INVALID)
    value = {"team_id": _label(team), "team_name": _label(payload.get("team"), team),
            "bot_id": _label(payload.get("bot_id")), "bot_name": _label(payload.get("user")),
            "user_id": _label(payload.get("user_id")), "scopes": sorted(scopes),
            "verified_at": dt.datetime.now(dt.UTC).isoformat(), **({"enterprise_id": _label(team)} if org else {})}
    return app_environment.identity(settings, call, value)


def workspaces(call, identity) -> list[str]:
    """
    감시·채널 목록을 읽을 워크스페이스: 조직 설치면 앱을 넣은 워크스페이스 모두(auth.teams.list 쪽 넘김 —
    https://docs.slack.dev/reference/methods/auth.teams.list/), 아니면 그 워크스페이스 하나(부르지 않음)

    Args:
        call: bot_session이 준 호출 함수
        identity: bot_identity의 신원

    Returns:
        list[str]: 워크스페이스 ID(Slack이 준 순서, 겹침 없음)

    Raises:
        ContactError: SLACK_INVALID_RESPONSE·SLACK_CHANNEL_INVENTORY_INCOMPLETE(쪽이 끝나지 않음)
    """
    if not identity.get("enterprise_id"):
        return [identity["team_id"]]
    found, cursor = [], ""
    for _ in range(SLACK_CHANNEL_INVENTORY_MAX_PAGES):
        page = call("auth.teams.list", data={"limit": 1000, **({"cursor": cursor} if cursor else {})})
        if not isinstance(page.get("teams"), list):
            raise contact.ContactError("SLACK_INVALID_RESPONSE", FailureReason.UPSTREAM)
        found += [team["id"] for team in page["teams"]
                  if isinstance(team, dict) and isinstance(team.get("id"), str) and _WORKSPACE.fullmatch(team["id"])]
        cursor = (page.get("response_metadata") or {}).get("next_cursor") or ""
        if not cursor:
            return list(dict.fromkeys(found))
    raise contact.ContactError("SLACK_CHANNEL_INVENTORY_INCOMPLETE", FailureReason.UPSTREAM)


def _team_cursor(call, identity, cursor):
    """
    채널 목록 한 쪽의 (워크스페이스, Slack 커서, 다음 워크스페이스): 조직 설치는 커서가 '<워크스페이스 ID>:<Slack 커서>'라
    워크스페이스를 차례로 걷는다(conversations.list는 조직 토큰이면 team_id가 있어야 한다 —
    https://docs.slack.dev/reference/methods/conversations.list/). 워크스페이스 설치는 (None, 커서, None)
    """
    if not identity.get("enterprise_id"):
        return None, cursor, None
    teams = workspaces(call, identity)
    team, _sep, slack_cursor = cursor.partition(":") if cursor else (teams[0] if teams else "", "", "")
    if cursor and team not in teams:
        raise contact.ContactError("SLACK_CURSOR_INVALID")
    following = teams[teams.index(team) + 1] if team in teams[:-1] else None
    return team or None, slack_cursor, following


def verify(repo, settings, body, *, http_client_factory=None) -> dict:
    """
    새 입력 또는 저장된 봇을 auth.test로 검증. 이 단계에서는 설정을 바꾸지 않는다.

    Args:
        repo: 기존 연락 설정 저장소.
        settings: 설치의 봉인 설정.
        body: {token}, token이 비어 있으면 저장된 봇 토큰을 쓴다.
        http_client_factory: 합성 시험용 HTTP 클라이언트 생성기.

    Returns:
        dict: bot_identity()의 신원·권한·검증 시각, 맞지 않으면 ContactError.
    """
    _body(body, {"token"})
    with bot_session(repo, settings, body.get("token"), http_client_factory) as (call, _secret):
        return bot_identity(call, settings)


def _body(body, allowed):
    """body가 dict이고 allowed 밖의 키가 없는지 검사(아니면 ContactError(SLACK_SETUP_INVALID))"""
    if not isinstance(body, dict) or set(body) - allowed:
        raise contact.ContactError("SLACK_SETUP_INVALID")


def channel_metadata(item) -> dict | None:
    """채널을 기존 허용 필드만 남긴 메타데이터로 바꾼다.

    Args:
        item: Slack conversations 응답의 채널 객체.

    Returns:
        dict | None: 공개·비공개 채널 메타데이터. DM·잘못된 ID는 None.
    """
    if not isinstance(item, dict) or not valid_channel_id(item.get("id")):
        return None
    if item.get("is_im") or item.get("is_mpim"):
        return None
    return {"id": item["id"], "name": _label(item.get("name"), item["id"]),
            "is_private": item.get("is_private") is True, "is_member": item.get("is_member") is True,
            "is_archived": item.get("is_archived") is True,
            "is_ext_shared": bool(item.get("is_ext_shared") or item.get("is_pending_ext_shared"))}


def channels(repo, settings, body, *, http_client_factory=None) -> dict:
    """
    접근 가능한 공개/비공개 채널 메타데이터 한 페이지. 재전송 가능한 커서는 비밀을 포함하지 않는다.

    Args:
        repo: 기존 연락 설정 저장소.
        settings: 설치의 봉인 설정.
        body: {token, cursor}, cursor는 이전 쪽이 돌려준 next_cursor.
        http_client_factory: 합성 시험용 HTTP 클라이언트 생성기.

    Returns:
        dict: channels(채널 메타데이터)·next_cursor·connection(봇 신원)·private_channels_available.
    """
    _body(body, {"token", "cursor"})
    cursor = body.get("cursor") or ""
    if not isinstance(cursor, str) or len(cursor) > SLACK_SETUP_CURSOR_MAX_LENGTH or unsafe_text(cursor):
        raise contact.ContactError("SLACK_CURSOR_INVALID")
    with bot_session(repo, settings, body.get("token"), http_client_factory) as (call, _secret):
        identity = bot_identity(call, settings)
        scopes = identity["scopes"]
        types = [kind for scope, kind in (("channels:read", "public_channel"), ("groups:read", "private_channel"))
                 if not scopes or scope in scopes]
        if not types:
            raise contact.ContactError("SLACK_CHANNEL_READ_REQUIRED", FailureReason.CONFLICT)
        team, cursor, following = _team_cursor(call, identity, cursor)
        if identity.get("enterprise_id") and not team:  # 조직 앱을 넣은 워크스페이스가 아직 없다
            return {"channels": [], "next_cursor": "", "connection": identity,
                    "private_channels_available": not scopes or "groups:read" in scopes}
        payload = call("conversations.list", data={"types": ",".join(types), "exclude_archived": "true",
                                                   "limit": SLACK_SETUP_CHANNEL_LIMIT, "cursor": cursor,
                                                   **({"team_id": team} if team else {})})
        entries = payload.get("channels")
        if not isinstance(entries, list):
            raise contact.ContactError("SLACK_INVALID_RESPONSE", FailureReason.UPSTREAM)
        found = [{**channel, **({"team_id": team} if team else {})}
                 for entry in entries if (channel := channel_metadata(entry)) and not channel["is_archived"]]
        meta = payload.get("response_metadata") or {}
        next_cursor = meta.get("next_cursor", "") if isinstance(meta, dict) else ""
        if not isinstance(next_cursor, str) or len(next_cursor) > SLACK_SETUP_CURSOR_MAX_LENGTH or unsafe_text(next_cursor):
            raise contact.ContactError("SLACK_INVALID_RESPONSE", FailureReason.UPSTREAM)
        if team:  # 조직 설치: 이 워크스페이스의 다음 쪽, 끝났으면 다음 워크스페이스의 첫 쪽
            next_cursor = f"{team}:{next_cursor}" if next_cursor else f"{following}:" if following else ""
        return {"channels": found, "next_cursor": next_cursor, "connection": identity,
                "private_channels_available": not scopes or "groups:read" in scopes}


def connect(repo, settings, body, actor, *, http_client_factory=None) -> dict:
    """
    토큰과 선택 채널을 재검증한 뒤 연락 설정과 알림 목적지를 같은 트랜잭션에 저장한다.

    Args:
        repo: 기존 연락 설정 저장소.
        settings: 설치의 봉인 설정.
        body: {token, channel_id, join_public}, join_public은 봇이 공개 채널에 직접 들어가도 되는지.
        actor: 변경한 관리자.
        http_client_factory: 합성 시험용 HTTP 클라이언트 생성기.

    Returns:
        dict: 저장한 뒤의 view() 화면.
    """
    _body(body, {"token", "channel_id", "join_public"})
    channel_id, join_public = body.get("channel_id"), body.get("join_public", False)
    if not valid_channel_id(channel_id) or type(join_public) is not bool:
        raise contact.ContactError("SLACK_CHANNEL_REQUIRED")
    before, before_alerts = contact.saved_setup(repo), alerts.config(repo)
    # 수동 토큰 교체도 OAuth와 같은 워크스페이스 경계를 적용한다.
    from cremore.engine.slack import monitor_setting_engine as monitor
    from cremore.engine.slack.workspace_switch_engine import reset_workspace

    before_monitor = monitor.config(repo)
    with bot_session(repo, settings, body.get("token"), http_client_factory) as (call, secret):
        # 3-1. 봇 신원·권한과 채널 상태를 확인한다
        identity = bot_identity(call, settings)
        if identity["scopes"] and "chat:write" not in identity["scopes"]:
            raise contact.ContactError("SLACK_CHAT_WRITE_REQUIRED", FailureReason.CONFLICT)
        channel = channel_metadata(call("conversations.info", data={"channel": channel_id}).get("channel"))
        if not channel or channel["id"] != channel_id:
            raise contact.ContactError("SLACK_CHANNEL_NOT_FOUND", FailureReason.CONFLICT)
        if channel["is_archived"]:
            raise contact.ContactError("SLACK_IS_ARCHIVED", FailureReason.CONFLICT)
        if not channel["is_member"]:
            if channel["is_private"] or not join_public:
                raise contact.ContactError("SLACK_NOT_IN_CHANNEL", FailureReason.CONFLICT)
            if identity["scopes"] and "channels:join" not in identity["scopes"]:
                raise contact.ContactError("SLACK_JOIN_SCOPE_REQUIRED", FailureReason.CONFLICT)
            joined = channel_metadata(call("conversations.join", json={"channel": channel_id}).get("channel"))
            if not joined or joined["id"] != channel_id or not joined["is_member"]:
                raise contact.ContactError("SLACK_NOT_IN_CHANNEL", FailureReason.CONFLICT)
            channel = joined
        # 3-2. 같은 워크스페이스의 허용 채널에 이 채널을 더하고 토큰을 봉인한다
        old_slack = before.get("slack") or {}
        previous_identity = old_slack.get("connection") or old_slack.get("installation") or {}
        same_workspace = previous_identity.get("team_id") == identity["team_id"]
        installation = old_slack.get("installation") or {}
        same_installation = (installation.get("team_id") == identity["team_id"]
                             and installation.get("bot_id") == identity["bot_id"])
        allowed = list(old_slack.get("allowed_channels") or []) if same_workspace else []
        if channel_id not in allowed:
            allowed.append(channel_id)
        if len(allowed) > contact.MAX_SLACK_CHANNELS:
            raise contact.ContactError("CONTACT_SLACK_CHANNELS_INVALID")
        try:
            sealed = seal_fields(sealing_keys(settings), {"token": secret["token"]})
        except Exception as exc:  # 봉인 실패 문구에 비밀을 포함하지 않는다.
            logger.warning("connect: sealing the bot token failed: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            raise contact.ContactError("CONTACT_SECRET_UNAVAILABLE", FailureReason.UNAVAILABLE) from None
    first_connected = (old_slack.get("connection") or {}).get("connected_at") if same_workspace else None
    connection = {**identity, "connected_at": first_connected or identity["verified_at"], "channel": channel}
    changed = (bool(body.get("token")) or alerts.transport(before_alerts, contact.channels(repo)) != "bot"
               or before_alerts["channel"] != channel_id)
    # 고른 채널이 허용 목록에 들어가므로 저장 뒤 보내는 방법은 봇이 된다(transport는 저장하지 않는다)
    configured = {**before_alerts, "channel": channel_id}
    if changed:
        configured["enabled"] = False  # 새 목적지를 저장했다고 자동 알림을 켜지는 않는다.
        if before_alerts["enabled"]:
            configured["disabled_at"] = identity["verified_at"]
    # 3-3. 다른 관리자가 먼저 저장했으면 거절하고, 아니면 한 트랜잭션으로 저장한다
    with locked_installation_settings(repo) as bound:
        if (contact.saved_setup(bound) != before or alerts.config(bound) != before_alerts
                or monitor.config(bound) != before_monitor):
            raise contact.ContactError("SETTING_CHANGED_MEANWHILE", FailureReason.CONFLICT)
        slack = {"sealed": sealed, "allowed_channels": sorted(allowed), "connection": connection}
        if same_installation:
            slack["installation"] = installation
        if previous_identity.get("team_id") and not same_workspace:
            reset_workspace(bound, {**identity, "app_id": installation.get("app_id") if same_installation else None},
                            configured, actor)
            configured["channel"] = channel_id  # 새 워크스페이스에서 방금 검증한 목적지만 허용한다.
        bound.put_setting(contact.SETTING_KEY, {**before, "slack": slack}, actor)
        bound.put_setting(alerts.KEY, configured, actor)
        setting_changed(bound, actor, "slack_connection", {"token": "set", "destination": "set", "verified": True})
    return view(repo, settings)
