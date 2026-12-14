"""
콘솔이 내려 주는 Slack 앱 매니페스트: 관리자가 고른 이름과 기능의 bot scope·이벤트만 담는다(비밀은 없다)

https://docs.slack.dev/reference/app-manifest/ — 이름은 35자까지, 이벤트는 settings.event_subscriptions.bot_events, Socket Mode는
settings.socket_mode_enabled. 설치 수명 이벤트(app_uninstalled·tokens_revoked)는 scope 없이 구독되고 CreMore가 설치를 끊는 데 쓴다
(installation_lifecycle_engine) — 늘 넣는다.
"""

from __future__ import annotations

from cremore.config import SLACK_DLP_EVENTS_PATH, SLACK_OAUTH_RETURN_PATH

NAME_MAX = 35
# 기능 → bot scope(SLACK_OAUTH_BOT_SCOPES 안에서)
FEATURE_SCOPES = {
    "alerts": ("chat:write", "channels:read", "groups:read", "channels:join", "im:write"),
    # files:read — 감시 채널에 올린 파일 받기와 file_deleted 이벤트(https://docs.slack.dev/reference/events/file_deleted/)
    "exposure": ("channels:read", "channels:history", "groups:history", "files:read"),
    "people": ("users:read", "users:read.email"),
}
FEATURES = frozenset(FEATURE_SCOPES)
_LIFECYCLE = ("app_uninstalled", "tokens_revoked")
_DLP_EVENTS = ("message.channels", "message.groups", "file_deleted")


class ManifestError(ValueError):
    """매니페스트를 만들 수 없는 입력(고정 코드)"""


def manifest(name: str, features, *, events_origin: str | None, oauth_origin: str | None, socket_mode: bool = False) -> dict:
    """
    고른 기능의 Slack 앱 매니페스트

    Args:
        name: 앱 이름(Slack 화면에 보인다, 1~35자)
        features: 고른 기능(alerts·exposure·people)
        events_origin: 이벤트를 받는 https origin(알림 전용 주소 HOOK_PUBLIC_HOST) — Socket Mode면 쓰지 않는다
        oauth_origin: 설치를 마치고 돌아올 콘솔 https origin
        socket_mode: 공개 주소 없이 Socket Mode로 이벤트를 받을지

    Returns:
        dict: display_information·features·oauth_config·settings

    Raises:
        ManifestError: 이름·기능이 잘못됐거나 받을 주소가 없을 때
    """
    name = (name or "").strip()
    chosen = list(dict.fromkeys(features or ()))
    if not 0 < len(name) <= NAME_MAX:
        raise ManifestError("SLACK_MANIFEST_NAME_INVALID")
    if not chosen or set(chosen) - FEATURES:
        raise ManifestError("SLACK_MANIFEST_FEATURES_INVALID")
    if not oauth_origin or (not socket_mode and not events_origin):
        raise ManifestError("SLACK_MANIFEST_ADDRESS_REQUIRED")
    scopes = list(dict.fromkeys(scope for feature in chosen for scope in FEATURE_SCOPES[feature]))
    events = [*(_DLP_EVENTS if "exposure" in chosen else ()), *_LIFECYCLE]
    subscriptions = {"bot_events": events, **({} if socket_mode else {"request_url": events_origin.rstrip("/") + SLACK_DLP_EVENTS_PATH})}
    return {"display_information": {"name": name, "description": "Detect exposed credentials and send security alerts."},
            "features": {"bot_user": {"display_name": name, "always_online": False}},
            "oauth_config": {"redirect_urls": [oauth_origin.rstrip("/") + SLACK_OAUTH_RETURN_PATH], "scopes": {"bot": scopes}},
            "settings": {"event_subscriptions": subscriptions, "socket_mode_enabled": bool(socket_mode),
                         "token_rotation_enabled": False}}
