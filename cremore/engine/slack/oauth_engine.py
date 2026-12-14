"""Slack 공식 앱 OAuth: 서버 설정·승인 URL·일회용 코드 교환. 토큰과 SaaS·클라우드 오류 본문은 공개하지 않는다."""

from __future__ import annotations

import hashlib
import re
from urllib.parse import urlsplit

import httpx
from slack_sdk.errors import SlackApiError
from slack_sdk.oauth import AuthorizeUrlGenerator

from cremore.config import (
    SLACK_OAUTH_AUTHORIZE_URL,
    SLACK_OAUTH_BOT_SCOPES,
    SLACK_OAUTH_RETURN_PATH,
)
from cremore.engine.governance.contact_setting_store import ContactError
from cremore.engine.slack import app_environment_engine as app_environment
from cremore.utils.failure import FailureReason
from cremore.utils.http_client import HTTPResponseTooLargeError
from cremore.utils.slack import Slack
from cremore.utils.slack_sdk_client import BoundedSlackWebClient, SlackSDKInvalidResponse

_ID = re.compile(r"[A-Z][A-Z0-9]{8,20}\Z")
_CODE = re.compile(r"[A-Za-z0-9._-]{1,2048}\Z")
_ERRORS = {"bad_redirect_uri": "SLACK_OAUTH_REDIRECT_INVALID", "invalid_client_id": "SLACK_OAUTH_CONFIG_INVALID",
           "bad_client_secret": "SLACK_OAUTH_CONFIG_INVALID", "invalid_code": "SLACK_OAUTH_CODE_INVALID",
           "code_already_used": "SLACK_OAUTH_CODE_INVALID", "expired_code": "SLACK_OAUTH_CODE_INVALID",
           "access_denied": "SLACK_OAUTH_DENIED", "invalid_team_for_non_distributed_app": "SLACK_OAUTH_DISTRIBUTION_REQUIRED"}


def configuration(settings, repo=None) -> dict:
    """서버 env, 없으면 콘솔에서 넣은 앱 자격(app_credential_store — env 우선). redirect는 고정 callback 경로의 HTTPS 주소여야 한다."""
    from cremore.engine.slack.app_credential_store import effective

    settings = effective(settings, repo)
    app_environment.validate(settings)
    value = {name: getattr(settings, attr, "").strip() for name, attr in (
        ("client_id", "slack_client_id"), ("client_secret", "slack_client_secret"),
        ("redirect_uri", "slack_oauth_redirect_uri"))}
    if not all(value.values()):
        raise ContactError("SLACK_OAUTH_NOT_CONFIGURED", FailureReason.CONFLICT)
    try:
        target = urlsplit(value["redirect_uri"])
        valid = (re.fullmatch(r"[0-9]{1,32}\.[0-9]{1,32}", value["client_id"])
                 and re.fullmatch(r"[!-~]{16,256}", value["client_secret"])
                 and len(value["redirect_uri"]) <= 512
                 and all(33 <= ord(char) <= 126 for char in value["redirect_uri"])
                 and target.scheme == "https" and target.hostname and target.port in (None, 443)
                 and not target.username and not target.password and not target.query and not target.fragment
                 and target.path == SLACK_OAUTH_RETURN_PATH)
    except ValueError:
        valid = False
    if not valid:
        raise ContactError("SLACK_OAUTH_CONFIG_INVALID", FailureReason.CONFLICT)
    if app_environment.environment(settings):
        value.update(app_id=settings.slack_app_id.strip(), environment=app_environment.environment(settings))
    return value


def fingerprint(value: dict) -> str:
    """흐름을 시작한 뒤 운영자가 다른 앱으로 바꿨는지 확인할 digest. 비밀 원문을 저장하지 않는다."""
    return hashlib.sha256("\0".join(value[key] for key in sorted(value)).encode()).hexdigest()


def authorize_url(value: dict, state: str, team_id: str | None) -> str:
    """서버가 고른 봇 권한만 요청한다. team은 힌트라서 교환 응답에서도 다시 확인한다."""
    return AuthorizeUrlGenerator(
        client_id=value["client_id"], redirect_uri=value["redirect_uri"], scopes=SLACK_OAUTH_BOT_SCOPES,
        user_scopes=[], authorization_url=SLACK_OAUTH_AUTHORIZE_URL,
    ).generate(state=state, team=team_id)


def exchange(value: dict, code, *, http_client_factory=None) -> dict:
    """코드를 한 번 교환한다. Basic 인증·폼 POST·응답 제한을 쓰고 리다이렉트/자동 재시도는 하지 않는다."""
    if not isinstance(code, str) or not _CODE.fullmatch(code):
        raise ContactError("SLACK_OAUTH_CODE_INVALID")
    try:
        with Slack.client(http_client_factory) as client:
            sdk = BoundedSlackWebClient(client)
            try:
                response = sdk.oauth_v2_access(client_id=value["client_id"], client_secret=value["client_secret"],
                                               code=code, redirect_uri=value["redirect_uri"])
            except SlackApiError as exc:
                response = exc.response
    except SlackSDKInvalidResponse:
        raise ContactError("SLACK_OAUTH_RESPONSE_INVALID", FailureReason.UPSTREAM) from None
    except (httpx.HTTPError, HTTPResponseTooLargeError, OSError, ValueError):
        # 예외·HTTP 응답 문구에 코드나 토큰이 들어갈 수 있어 로그에도 옮기지 않는다.
        raise ContactError("SLACK_OAUTH_UNAVAILABLE", FailureReason.UPSTREAM) from None
    if response.status_code == 429:
        raise ContactError("SLACK_RATE_LIMITED", FailureReason.UPSTREAM)
    if response.status_code != 200:
        raise ContactError("SLACK_OAUTH_UNAVAILABLE", FailureReason.UPSTREAM)
    try:
        payload = response.data
    except (ValueError, RecursionError):
        raise ContactError("SLACK_OAUTH_RESPONSE_INVALID", FailureReason.UPSTREAM) from None
    if not isinstance(payload, dict):
        raise ContactError("SLACK_OAUTH_RESPONSE_INVALID", FailureReason.UPSTREAM)
    try:
        if payload.get("ok") is not True:
            error = payload.get("error")
            raise ContactError(_ERRORS.get(error, "SLACK_OAUTH_REFUSED") if isinstance(error, str)
                               else "SLACK_OAUTH_REFUSED", FailureReason.UPSTREAM)
        if payload.get("refresh_token") or payload.get("expires_in") or str(payload.get("access_token", "")).startswith("xoxe."):
            raise ContactError("SLACK_OAUTH_ROTATION_UNSUPPORTED", FailureReason.CONFLICT)
        # Enterprise Grid 조직 전체 설치는 team이 null이고 enterprise가 조직이다: 설치 신원의 team_id 자리에 조직 ID를 둔다
        # (워크스페이스는 auth.teams.list로 찾는다 — https://docs.slack.dev/enterprise/developing-for-enterprise-orgs/)
        org = payload.get("is_enterprise_install") is True
        team = payload.get("enterprise") if org else payload.get("team")
        token, app_id, user_id = (payload.get(key) for key in ("access_token", "app_id", "bot_user_id"))
        if (payload.get("token_type") != "bot" or not isinstance(token, str)
                or not re.fullmatch(r"xoxb-[A-Za-z0-9-]{10,250}", token)
                or not isinstance(team, dict) or not isinstance(team.get("id"), str)
                or not _ID.fullmatch(team["id"]) or not team["id"].startswith("E" if org else "T")
                or not isinstance(app_id, str) or not _ID.fullmatch(app_id) or not app_id.startswith("A")
                or not isinstance(user_id, str) or not _ID.fullmatch(user_id) or user_id[0] not in "UW"):
            raise ContactError("SLACK_OAUTH_RESPONSE_INVALID", FailureReason.UPSTREAM)
        if value.get("app_id") and app_id != value["app_id"]:
            raise ContactError("SLACK_BOT_ENVIRONMENT_MISMATCH", FailureReason.CONFLICT)
        scopes = payload.get("scope")
        if not isinstance(scopes, str) or len(scopes) > 8192:
            raise ContactError("SLACK_OAUTH_RESPONSE_INVALID", FailureReason.UPSTREAM)
        scopes = sorted(set(scopes.split(",")))
        if (any(not re.fullmatch(r"[a-z][a-z0-9_.:-]{0,100}", scope) for scope in scopes)
                or not {"channels:read", "chat:write"} <= set(scopes)):
            raise ContactError("SLACK_OAUTH_SCOPES_REQUIRED", FailureReason.CONFLICT)
        # authed_user의 사용자 토큰은 요청하지도 보관하지도 않는다.
        return {"token": token, "app_id": app_id, "team_id": team["id"], "user_id": user_id, "scopes": scopes,
                **({"enterprise_id": team["id"]} if org else {})}
    finally:
        payload.clear()
