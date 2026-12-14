"""Slack 설치 수명 주기. 제거 시 자격증명·발송·감시를 같은 설정 트랜잭션에서 분리한다."""

from __future__ import annotations

import datetime as dt

from cremore.engine.alert import alert_setting_store as alerts
from cremore.engine.governance import contact_setting_store as contact
from cremore.engine.slack.message_engine import iso_value, utcnow
from cremore.engine.slack.workspace_switch_engine import reset_workspace
from cremore.engine.store.installation_settings_engine import (
    locked_installation_settings,
    setting_changed,
)

KEY = "slack_installation:lifecycle"
INVALID_AUTH = frozenset({"SLACK_INVALID_AUTH", "SLACK_TOKEN_REVOKED", "SLACK_TOKEN_EXPIRED",
                          "SLACK_ACCOUNT_INACTIVE", "SLACK_NOT_AUTHED"})


def identity(value):
    return value.get("installation") or value.get("connection") or {}


def clear_locked(repo, cfg, actor, reason):
    """호출자가 설정 잠금을 보유한다. 탐지 기록·메일·서버 서명 키는 지우지 않는다."""
    current = contact.saved_setup(repo)
    if not cfg or current.get("slack") != cfg:
        return False
    stamp = utcnow().isoformat()
    previous = identity(cfg)
    removed = {"verified_at": stamp, "team_id": None, "bot_id": None, "user_id": None, "app_id": None}
    configured = alerts.config(repo)
    reset_workspace(repo, removed, configured, actor)
    repo.put_setting(alerts.KEY, configured, actor)
    repo.put_setting(contact.SETTING_KEY, {**current, "slack": None}, actor)
    repo.put_setting(KEY, {"state": "disconnected", "reason": reason, "updated_at": stamp,
                           "team_id": previous.get("team_id")}, actor)
    setting_changed(repo, actor, "slack_installation_removed", {
        "alerts_enabled": False, "monitoring_enabled": False, "token": None, "reason": reason}, plain=("reason",))
    return True


def invalidate(repo, cfg, reason):
    """검증 중 연결이 교체됐으면 새 연결을 지우지 않는다."""
    with locked_installation_settings(repo) as bound:
        return clear_locked(bound, cfg, "system:slack-lifecycle", reason)


def apply_event(repo, payload, configured_app):
    """서명 검증 이후에만 호출한다. OFF/URL 재검증 대기 중에도 제거 이벤트를 반영한다."""
    event = payload.get("event")
    if (payload.get("type") != "event_callback" or not isinstance(event, dict)
            or event.get("type") not in ("app_uninstalled", "tokens_revoked")):
        return False
    if payload.get("api_app_id") != configured_app:
        return True
    with locked_installation_settings(repo) as bound:
        cfg = contact.saved_setup(bound).get("slack") or {}
        saved = identity(cfg)
        # 조직 설치는 설치 신원이 조직 ID다(제거 통지의 enterprise_id와 견준다)
        if (not cfg or saved.get("team_id") not in (payload.get("team_id"), payload.get("enterprise_id"))
                or saved.get("app_id") not in (None, configured_app)):
            return True
        # 재전송된 이전 제거 이벤트가 재설치된 연결을 지우지 못하게 한다.
        stamp = payload.get("event_time")
        installed = iso_value(saved.get("installed_at") or saved.get("verified_at"))
        if type(stamp) not in (int, float) or installed is None:
            return True
        try:
            occurred = dt.datetime.fromtimestamp(stamp, dt.UTC)
        except (ValueError, OverflowError, OSError):
            return True
        if stamp * 1_000_000 < installed or occurred > utcnow() + dt.timedelta(seconds=30):
            return True
        if event["type"] == "tokens_revoked":
            tokens = event.get("tokens")
            bots = tokens.get("bot") if isinstance(tokens, dict) else None
            if not isinstance(bots, list) or saved.get("user_id") not in bots:
                return True
        clear_locked(bound, cfg, "system:slack-events", event["type"])
    return True
