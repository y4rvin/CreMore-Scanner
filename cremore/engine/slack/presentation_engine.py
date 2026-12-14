"""Slack의 저장된 좌표·표시 이름·연결 상태를 비밀 없는 공통 화면 모양으로 투영한다.

원본 식별자는 바꾸지 않고 표시 이름만 보완한다. Slack 호출이나 DB 쓰기는 하지 않는다.
"""

import re
from urllib.parse import urlencode

from cremore.config import (
    SLACK_CLIENT_URL,
    SLACK_DLP_AUTHOR_MAX_LENGTH,
    SLACK_SETUP_LABEL_MAX_LENGTH,
)
from cremore.engine.detection.safe_text_checker import safe_fact_text
from cremore.engine.slack.monitor_setting_engine import receiver_state
from cremore.utils.text import unsafe_text

_TEAM = re.compile(r"T[A-Z0-9]{8,20}\Z")
_INSTALLATION = re.compile(r"[TE][A-Z0-9]{8,20}\Z")  # 설치 신원: 워크스페이스, 조직 전체 설치면 조직
_CHANNEL = re.compile(r"[CG][A-Z0-9]{8,20}\Z")
_USER = re.compile(r"[UW][A-Z0-9]{8,20}\Z")
_STAMP = re.compile(r"[0-9]{10,12}\.[0-9]{6}\Z")


def _display_label(value, fallback=None, *, maximum=SLACK_SETUP_LABEL_MAX_LENGTH):
    """
    제어 문자·비밀·초과 길이가 없는 표시 이름. 부적절하면 식별자 등 안전한 대체값을 쓴다.

    Args:
        value: Slack이 준 이름 후보.
        fallback: 쓸 수 없을 때 대신 보일 값 (예: 채널 ID).
        maximum: 허용하는 최대 글자 수.

    Returns:
        str | None: 안전한 표시 이름. 쓸 수 없으면 fallback.
    """
    if not isinstance(value, str) or len(value) > maximum or unsafe_text(value):
        return fallback
    return safe_fact_text(value.strip()) or fallback


def _identifier(value, pattern):
    return value if isinstance(value, str) and pattern.fullmatch(value) else None


def exposure_view(exposure):
    """
    Slack 노출의 허용된 메타데이터만 반환한다. 작성자는 소유자·대응 담당자가 아니다.

    resource_name/location은 기존 중복 제거·제거 추적 키로 남겨 두고 이 투영으로만 표시한다.
    링크는 저장된 정규 좌표로 만들며 SaaS·클라우드가 준 임의 URL은 사용하지 않는다.

    Args:
        exposure: 노출 행 (source_type·resource_name·location·metadata).

    Returns:
        dict | None: team_id·channel_id·channel_name·author_id·author_name·message_ts·thread_ts·message_url.
            Slack 노출이 아니거나 좌표가 서로 맞지 않으면 None.
    """
    if exposure.source_type != "slack":
        return None
    parts = (exposure.resource_name or "").split("/")
    if len(parts) != 2:
        return None
    team, channel = _identifier(parts[0], _TEAM), _identifier(parts[1], _CHANNEL)
    stamp = _identifier(exposure.location, _STAMP)
    if not team or not channel or not stamp:
        return None
    meta = exposure.metadata if isinstance(exposure.metadata, dict) else {}
    if any(meta.get(key) not in (None, value) for key, value in (
            ("slack_team_id", team), ("slack_channel_id", channel), ("slack_message_ts", stamp))):
        return None
    author_id = _identifier(meta.get("slack_user_id"), _USER)
    thread = _identifier(meta.get("slack_thread_ts"), _STAMP)
    query = {"message_ts": stamp}
    if thread and thread != stamp:
        query["thread_ts"] = thread
    return {"team_id": team, "channel_id": channel,
            "channel_name": _display_label(meta.get("slack_channel_name"), channel),
            "author_id": author_id,
            "author_name": _display_label(meta.get("slack_user_name"), author_id,
                                         maximum=SLACK_DLP_AUTHOR_MAX_LENGTH),
            "message_ts": stamp, "thread_ts": thread or stamp,
            "message_url": f"{SLACK_CLIENT_URL}/{team}/{channel}?{urlencode(query)}"}


def connection_view(saved, value, runtime):
    """
    공통 연결 현황: 마지막 봇 인증과 감시·수신 관측을 분리하며 비밀·수신 URL은 반환하지 않는다.

    Args:
        saved: 저장된 봇 설정 (token_saved·connection·channel·alerts_enabled).
        value: 감시 설정 (monitor_setting_engine.config의 결과).
        runtime: 실행기가 남긴 최근 상태.

    Returns:
        dict: connected·token_saved·team_id·team_name·bot_name·verified_at·notification_channel·alerts_enabled·monitoring.
    """
    connection = saved.get("connection") or saved.get("installation") or {}
    installation = saved.get("installation") or {}
    team = _identifier(connection.get("team_id"), _INSTALLATION)
    connected = bool(saved.get("token_saved") and team)
    same_workspace = connected and value.get("team_id") == team
    channels = []
    if same_workspace:
        for item in value.get("channels", {}).values():
            channel = _identifier(item.get("id"), _CHANNEL)
            if channel:
                channels.append({"id": channel, "name": _display_label(item.get("name"), channel)})
    channel_id = _identifier(saved.get("channel"), _CHANNEL)
    destination = connection.get("channel") or {}
    notification = ({"id": channel_id, "name": _display_label(
        destination.get("name") if destination.get("id") == channel_id else None, channel_id)}
        if connected and channel_id else None)
    state = receiver_state(value, runtime)
    if value.get("enabled") and not same_workspace:
        state = "workspace_mismatch" if connected else "not_connected"
    return {"connected": connected, "token_saved": bool(saved.get("token_saved")),
            "label": _display_label(installation.get("label")),
            "installation_method": "oauth" if installation else "manual",
            "team_id": team if connected else None,
            "team_name": _display_label(connection.get("team_name"), team) if connected else None,
            "bot_name": _display_label(connection.get("bot_name")) if connected else None,
            "verified_at": connection.get("verified_at") if connected else None,
            "notification_channel": notification, "alerts_enabled": bool(saved.get("alerts_enabled")),
            "monitoring": {"enabled": bool(value.get("enabled")), "state": state,
                           "channels": channels, "last_event_at": runtime.get("last_event_at") if same_workspace else None,
                           "last_processed_at": runtime.get("last_processed_at") if same_workspace else None}}
