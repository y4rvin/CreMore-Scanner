"""Slack 앱 환경 경계. 운영 앱/URL을 고정하고 개발 환경의 운영 신원 재사용을 거절한다.

Slack Manifest를 수정하거나 네트워크를 호출하지 않는다. 환경별 DB와 봉인 키도 별도로 둔다.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

from cremore.config import SLACK_DLP_EVENTS_PATH, SLACK_OAUTH_RETURN_PATH
from cremore.engine.governance.contact_setting_store import ContactError
from cremore.utils.failure import FailureReason
from cremore.utils.https_url import https_origin

_APP = re.compile(r"A[A-Z0-9]{7,20}\Z")
_TUNNELS = ("trycloudflare.com", "ngrok.io", "ngrok.app", "ngrok-free.app", "ngrok-free.dev", "loca.lt")


def _error(code):
    raise ContactError(code, FailureReason.CONFLICT)


def _value(settings, name):
    value = getattr(settings, name, "")
    return value.strip() if isinstance(value, str) else ""


def environment(settings):
    """기존 무지정 설치는 호환하되, 알 수 없는 환경 이름은 거절한다."""
    value = _value(settings, "slack_app_environment")
    if value not in ("", "development", "production"):
        _error("SLACK_APP_ENVIRONMENT_INVALID")
    return value


def _endpoint(value, path):
    try:
        origin = https_origin(value)
        parsed = urlsplit(value)
        if origin[2] != 443 or parsed.path != path or parsed.query:
            raise ValueError
        try:
            if not ipaddress.ip_address(origin[1]).is_global:
                raise ValueError
        except ValueError:
            if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?", origin[1]) or "." not in origin[1]:
                raise ValueError from None
            # IP literals must not fall through as DNS names.
            if re.fullmatch(r"[0-9.]+", origin[1]):
                raise ValueError from None
        if origin[1] == "localhost" or origin[1].endswith(".localhost"):
            raise ValueError
        return origin
    except ValueError:
        _error("SLACK_APP_ENDPOINT_INVALID")


def endpoints(mode, events_url, production_url, redirect_uri=""):
    """운영 URL은 정확한 고정값, 개발 URL은 운영과 다른 origin이어야 한다."""
    if mode not in ("development", "production"):
        _error("SLACK_APP_ENVIRONMENT_INVALID")
    fixed = _endpoint(production_url, SLACK_DLP_EVENTS_PATH)
    if any(fixed[1] == suffix or fixed[1].endswith("." + suffix) for suffix in _TUNNELS):
        _error("SLACK_PRODUCTION_URL_NOT_FIXED")
    current = _endpoint(events_url, SLACK_DLP_EVENTS_PATH)
    if mode == "production" and events_url != production_url:
        _error("SLACK_PRODUCTION_URL_MISMATCH")
    if mode == "development" and current == fixed:
        _error("SLACK_DEVELOPMENT_USES_PRODUCTION_ENDPOINT")
    if redirect_uri and _endpoint(redirect_uri, SLACK_OAUTH_RETURN_PATH) != current:
        _error("SLACK_OAUTH_ENVIRONMENT_MISMATCH")


def validate(settings):
    """시작 검사와 OAuth/수신 설정 조회에서 같은 경계를 적용한다. 비밀·URL을 오류에 싣지 않는다."""
    mode = environment(settings)
    if not mode:
        return
    app_id = _value(settings, "slack_app_id")
    configured = any(_value(settings, name) for name in (
        "slack_app_id", "slack_signing_secret", "slack_events_url", "slack_client_id", "slack_client_secret"))
    if not configured:  # Slack을 쓰지 않는 설치는 계속 시작할 수 있다.
        return
    protected = _value(settings, "slack_production_app_id")
    if not _APP.fullmatch(app_id) or not _APP.fullmatch(protected):
        _error("SLACK_APP_ENVIRONMENT_CONFIG_REQUIRED")
    if mode == "development" and app_id == protected:
        _error("SLACK_DEVELOPMENT_USES_PRODUCTION_APP")
    if mode == "production" and app_id != protected:
        _error("SLACK_PRODUCTION_APP_MISMATCH")
    endpoints(mode, _value(settings, "slack_events_url"), _value(settings, "slack_production_events_url"),
              _value(settings, "slack_oauth_redirect_uri"))


def saved_app(settings, cfg):
    """다른 환경에서 복사한 DB의 봇 토큰을 열거나 발송하지 않는다. 메일 설정에는 적용하지 않는다."""
    if not environment(settings):
        return
    validate(settings)
    identities = [cfg.get(key) or {} for key in ("installation", "connection")]
    if any(not isinstance(identity, dict) for identity in identities):
        _error("SLACK_BOT_ENVIRONMENT_MISMATCH")
    apps = {identity.get("app_id") for identity in identities if identity.get("app_id")}
    if not apps and environment(settings) == "production":
        # 예전 연락 발송 API는 봇 토큰만 저장했다. 운영의 기존 수동 DM/알림 연결은 유지한다.
        # 개발에서는 이런 출처 미확인 토큰도 반드시 거절한다.
        return
    if apps != {_value(settings, "slack_app_id")}:
        _error("SLACK_BOT_ENVIRONMENT_MISMATCH")


def identity(settings, call, value):
    """새 수동 봇 입력도 users.info의 실제 앱 신원으로 검사한 후에만 저장한다."""
    if not environment(settings):
        return value
    validate(settings)
    user = call("users.info", data={"user": value["user_id"]}).get("user") or {}
    profile = user.get("profile") if isinstance(user, dict) else None
    app_id = profile.get("api_app_id") if isinstance(profile, dict) else None
    if app_id != _value(settings, "slack_app_id"):
        _error("SLACK_BOT_ENVIRONMENT_MISMATCH")
    return {**value, "app_id": app_id}
