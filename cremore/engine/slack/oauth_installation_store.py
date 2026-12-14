"""Slack 설치 세션과 기존 연락 설정 사이의 원자적 저장. 새 테이블이나 기존 API 형식을 바꾸지 않는다."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import secrets
import uuid

from cremore.config import SLACK_OAUTH_TTL
from cremore.engine.alert import alert_setting_store as alerts
from cremore.engine.governance import contact_setting_store as contact
from cremore.engine.slack import monitor_setting_engine as monitor
from cremore.engine.slack.workspace_switch_engine import reset_workspace
from cremore.engine.store.installation_settings_engine import (
    locked_installation_settings,
    setting_changed,
)
from cremore.engine.store.settings_store import locked_settings
from cremore.utils.failure import FailureReason
from cremore.utils.text import unsafe_text

PREFIX = "slack_oauth:"
_KEY = re.compile(r"[A-Za-z0-9_-]{43,128}\Z")


def digest(value: str) -> str:
    """브라우저 키·state·설정의 일방향 비교값."""
    return hashlib.sha256(value.encode()).hexdigest()


def snapshot(repo) -> str:
    """설치 시작 이후 다른 관리자가 연결·알림·감시 설정을 고쳤으면 덮어쓰지 않는다."""
    value = {"contact": contact.saved_setup(repo), "alerts": alerts.config(repo), "monitor": monitor.config(repo)}
    return digest(json.dumps(value, sort_keys=True, separators=(",", ":")))


def current_team(repo) -> str | None:
    """기존 수동 연결과 OAuth 설치를 모두 보고 워크스페이스가 뜻하지 않게 교체되는 것을 막는다."""
    cfg = contact.saved_setup(repo).get("slack") or {}
    return (cfg.get("connection") or cfg.get("installation") or {}).get("team_id")


def metadata(value: dict) -> dict:
    """연동 이름·설명만 받는다. 이전 클라이언트가 생략하면 기존 이름을 보존한다."""
    if not isinstance(value, dict) or set(value) - {"label", "description"}:
        raise contact.ContactError("SLACK_OAUTH_REQUEST_INVALID")
    result = {}
    for key, maximum in (("label", 100), ("description", 500)):
        if key not in value:
            continue
        text = value[key]
        if (not isinstance(text, str) or len(text) > maximum
                or unsafe_text(text, newlines=key == "description")
                or (key == "label" and len(text.strip()) < 2)):
            raise contact.ContactError("SLACK_OAUTH_METADATA_INVALID")
        result[key] = text.strip()
    return result


def start(repo, browser_key, actor: str, config_fingerprint: str, *, metadata=None, replace_workspace=False,
          auto_monitor_public_channels=False, now=None) -> dict:
    """관리자·브라우저·state·기존 설정에 묶인 10분짜리 일회용 세션을 만든다."""
    if not isinstance(browser_key, str) or not _KEY.fullmatch(browser_key):
        raise contact.ContactError("SLACK_OAUTH_BROWSER_INVALID")
    now = now or dt.datetime.now(dt.UTC)
    session_id = str(uuid.uuid4())
    state = session_id + "." + secrets.token_urlsafe(32)
    expires = (now + SLACK_OAUTH_TTL).isoformat()
    repo.delete_settings_before(PREFIX, now - SLACK_OAUTH_TTL)
    repo.put_setting(PREFIX + session_id, {
        "actor": actor, "binding": digest(browser_key), "state": digest(state), "stage": "PENDING",
        "expires_at": expires, "snapshot": snapshot(repo), "team_id": current_team(repo),
        "configuration": config_fingerprint, "metadata": metadata or {}, "replace_workspace": replace_workspace,
        "auto_monitor_public_channels": auto_monitor_public_channels}, actor)
    return {"session_id": session_id, "state": state, "expires_at": expires}


def claim(repo, body, actor, config_fingerprint, *, now=None) -> tuple[str, dict]:
    """code 교환 전에 세션을 한 번만 점유한다. 완료된 같은 요청은 비밀 없는 성공으로 재사용 가능하다."""
    if not isinstance(body, dict) or set(body) - {"session_id", "browser_key", "state", "code", "error"}:
        raise contact.ContactError("SLACK_OAUTH_REQUEST_INVALID")
    try:
        session_id = str(uuid.UUID(str(body.get("session_id"))))
    except ValueError:
        raise contact.ContactError("SLACK_OAUTH_SESSION_INVALID", FailureReason.CONFLICT) from None
    now = now or dt.datetime.now(dt.UTC)
    key = PREFIX + session_id
    with locked_settings(repo, setting_key=key) as bound:
        value = (bound.get_setting(key) or {}).get("value") or {}
        browser_key, state = body.get("browser_key"), body.get("state")
        try:
            expired = dt.datetime.fromisoformat(value["expires_at"]) <= now
        except (KeyError, TypeError, ValueError):
            expired = True
        if (expired or value.get("actor") != actor or not isinstance(browser_key, str)
                or not _KEY.fullmatch(browser_key)
                or not secrets.compare_digest(value.get("binding", ""), digest(browser_key))):
            raise contact.ContactError("SLACK_OAUTH_SESSION_INVALID", FailureReason.CONFLICT)
        if (not isinstance(state, str) or len(state) > 200
                or not secrets.compare_digest(value.get("state", ""), digest(state))):
            raise contact.ContactError("SLACK_OAUTH_STATE_INVALID", FailureReason.FORBIDDEN)
        if value.get("configuration") != config_fingerprint:
            raise contact.ContactError("SLACK_OAUTH_CONFIG_CHANGED", FailureReason.CONFLICT)
        if value.get("stage") == "COMPLETED":
            return session_id, value
        if value.get("stage") != "PENDING":
            raise contact.ContactError("SLACK_OAUTH_ALREADY_USED", FailureReason.CONFLICT)
        if value.get("snapshot") != snapshot(bound):
            raise contact.ContactError("SETTING_CHANGED_MEANWHILE", FailureReason.CONFLICT)
        changed = {**value, "stage": "EXCHANGING"}
        bound.put_setting(key, changed, actor)
        return session_id, changed


def failed(repo, session_id: str, actor: str) -> None:
    """승인 거절/교환 실패 뒤 같은 state로 다시 교환하지 않는다. 코드·SaaS·클라우드 본문은 저장하지 않는다."""
    key = PREFIX + session_id
    with locked_settings(repo, setting_key=key) as bound:
        value = (bound.get_setting(key) or {}).get("value") or {}
        if value.get("stage") == "EXCHANGING":
            bound.put_setting(key, {**value, "stage": "FAILED"}, actor)


def install(repo, session_id: str, flow: dict, identity: dict, sealed: str, actor: str) -> None:
    """토큰·설치 메타데이터·알림 OFF·세션 완료를 한 트랜잭션으로 쓴다. 채널 참여나 메시지 발송은 하지 않는다."""
    key = PREFIX + session_id
    with locked_installation_settings(repo) as bound:
        current = (bound.get_setting(key) or {}).get("value") or {}
        if current.get("stage") != "EXCHANGING" or current.get("binding") != flow["binding"]:
            raise contact.ContactError("SLACK_OAUTH_ALREADY_USED", FailureReason.CONFLICT)
        if snapshot(bound) != flow["snapshot"]:
            raise contact.ContactError("SETTING_CHANGED_MEANWHILE", FailureReason.CONFLICT)
        before = contact.saved_setup(bound)
        cfg = before.get("slack") or {}
        previous = cfg.get("connection") or cfg.get("installation") or {}
        replacing = bool(previous.get("team_id")) and previous["team_id"] != identity["team_id"]
        if replacing and current.get("replace_workspace") is not True:
            raise contact.ContactError("SLACK_OAUTH_WORKSPACE_MISMATCH", FailureReason.CONFLICT)
        same_bot = previous.get("team_id") == identity["team_id"] and previous.get("bot_id") == identity["bot_id"]
        previous_install = (cfg.get("installation") or {}) if same_bot else {}
        details = current.get("metadata") or {}
        installation = {**identity, "installed_at": identity["verified_at"],
                        "label": details.get("label", previous_install.get("label") or identity["team_name"]),
                        "description": details.get("description", previous_install.get("description", ""))}
        # 기존 connection에는 유효한 channel 객체가 항상 있었다. 목적지를 고르기 전에는 None을 유지해 API 형식을 지킨다.
        connection = {**previous, **identity} if same_bot and previous.get("channel") else None
        slack = {"sealed": sealed, "allowed_channels": list(cfg.get("allowed_channels") or []) if same_bot else [],
                 "connection": connection, "installation": installation}
        configured = alerts.config(bound)
        if configured["enabled"]:
            configured["disabled_at"] = identity["verified_at"]
        configured["enabled"] = False
        if not same_bot:
            configured["channel"] = None
        if replacing:
            reset_workspace(bound, identity, configured, actor)
        bound.put_setting(contact.SETTING_KEY, {**before, "slack": slack}, actor)
        bound.put_setting(alerts.KEY, configured, actor)
        bound.put_setting(key, {**current, "stage": "COMPLETED"}, actor)
        if current.get("auto_monitor_public_channels") is True:
            from cremore.engine.slack.public_protection_engine import request_locked

            request_locked(bound, actor)
        setting_changed(bound, actor, "slack_oauth_installation", {
            "token": "set", "installed": True, "alerts_enabled": False, "workspace_replaced": replacing})
