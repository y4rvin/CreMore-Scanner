"""
콘솔에서 넣은 Slack 앱 자격: 공개 값(Client ID·App ID)과 비밀(Client Secret·Signing Secret·Socket Mode의 app-level 토큰)

비밀은 api가 쓰므로(설치 승인 교환·이벤트 서명 확인·Socket Mode 연결) 설치의 봉인 키로 봉인해 설치 설정에 둔다. 응답에는 값을 싣지
않는다. 서버 env(SLACK_CLIENT_ID 등)가 있으면 env가 이긴다(예전 설치와 호환).
"""

from __future__ import annotations

import re

from cremore.engine.governance.contact_setting_store import ContactError
from cremore.utils.failure import FailureReason

KEY = "slack:app"
# 입력 이름 -> Settings 속성(env와 같은 칸)
FIELDS = {"client_id": "slack_client_id", "app_id": "slack_app_id", "client_secret": "slack_client_secret",
          "signing_secret": "slack_signing_secret", "app_token": "slack_app_token"}
SECRETS = ("client_secret", "signing_secret", "app_token")
# 서버 env를 확인하는 곳과 같은 모양(oauth_engine·receiver_setting_engine)
_SHAPES = {"client_id": re.compile(r"[0-9]{1,32}\.[0-9]{1,32}"), "app_id": re.compile(r"A[A-Z0-9]{7,20}"),
           "client_secret": re.compile(r"[!-~]{16,256}"), "signing_secret": re.compile(r"[A-Za-z0-9]{32,256}"),
           "app_token": re.compile(r"xapp-[A-Za-z0-9-]{10,256}")}


def stored(repo, settings) -> dict:
    """
    저장한 값(비밀은 연 값), 저장이 없으면 빈 dict

    Args:
        repo: Repository
        settings: 설정(봉인 키)

    Returns:
        dict: client_id·app_id·client_secret·signing_secret·app_token 가운데 저장된 것
    """
    value = (repo.get_setting(KEY) or {}).get("value") or {}
    out = {name: value[name] for name in ("client_id", "app_id") if isinstance(value.get(name), str) and value[name]}
    if value.get("sealed"):
        from cremore.engine.secretstore.sealing_engine import unseal
        from cremore.engine.secretstore.sealing_key_engine import sealing_keys

        out.update({name: text for name, text in unseal(sealing_keys(settings), value["sealed"]).items() if name in SECRETS})
    return out


def public(repo) -> dict:
    """화면에 보일 모양: 공개 값과 비밀이 있는지만"""
    value = (repo.get_setting(KEY) or {}).get("value") or {}
    return {"client_id": value.get("client_id") or None, "app_id": value.get("app_id") or None,
            **{f"{name}_set": name in (value.get("secret_names") or []) for name in SECRETS}}


def save(repo, settings, body, actor) -> dict:
    """
    공개 값과 비밀을 저장한다(비밀은 봉인, 빈 값은 그대로 둔다 — 비밀을 다시 보지 않고 공개 값만 고칠 수 있다)

    Args:
        repo: Repository
        settings: 설정(봉인 키)
        body: {client_id?, app_id?, client_secret?, signing_secret?, app_token?}
        actor: 바꾼 사람

    Returns:
        dict: public 모양

    Raises:
        ContactError: 모르는 칸·모양이 맞지 않는 값(SLACK_APP_CREDENTIALS_INVALID)
    """
    from cremore.engine.secretstore.sealing_engine import seal_fields
    from cremore.engine.secretstore.sealing_key_engine import sealing_keys
    from cremore.engine.store.installation_settings_engine import (
        locked_installation_settings,
        setting_changed,
    )

    if not isinstance(body, dict) or set(body) - set(FIELDS):
        raise ContactError("SLACK_APP_CREDENTIALS_INVALID")
    given = {name: value.strip() for name, value in body.items() if isinstance(value, str) and value.strip()}
    if any(not _SHAPES[name].fullmatch(value) for name, value in given.items()):
        raise ContactError("SLACK_APP_CREDENTIALS_INVALID", FailureReason.INVALID)
    with locked_installation_settings(repo) as bound:
        current = stored(bound, settings)
        merged = {**current, **given}
        secrets = {name: merged[name] for name in SECRETS if merged.get(name)}
        value = {**{name: merged[name] for name in ("client_id", "app_id") if merged.get(name)},
                 "secret_names": sorted(secrets), **({"sealed": seal_fields(sealing_keys(settings), secrets)} if secrets else {})}
        bound.put_setting(KEY, value, actor)
        setting_changed(bound, actor, KEY, {"fields": sorted(given)})  # 값은 남기지 않는다
    return public(repo)


class _Overlay:
    """env 칸이 비었을 때만 저장한 값을 보이는 설정(env 우선)"""

    def __init__(self, settings, values):
        self._settings, self._values = settings, values

    def __getattr__(self, name):
        own = getattr(self._settings, name, "")
        if name in self._values and not (isinstance(own, str) and own.strip()):
            return self._values[name]
        return own


def effective(settings, repo):
    """
    Slack 앱 설정을 읽을 설정: env에 있으면 env, 없으면 콘솔에서 넣은 값(그 값의 redirect는 콘솔 주소로, 이벤트 주소는 알림 받기 주소 HOOK_PUBLIC_HOST로 — 없으면 두지 않는다)

    Args:
        settings: 설정
        repo: Repository (없으면 env만)

    Returns:
        Settings 또는 그 위의 덮개
    """
    if repo is None:
        return settings
    try:
        values = stored(repo, settings)
    except ValueError:  # 봉인 키가 바뀌는 등 못 열면(SealedSecretError) env만 쓴다(아래 설정 검사가 그 까닭을 알린다)
        return settings
    if not values:
        return settings
    from cremore.config import (
        SLACK_DLP_EVENTS_PATH,
        SLACK_OAUTH_RETURN_PATH,
        hook_origin,
        public_host,
    )

    extra = {FIELDS[name]: text for name, text in values.items()}
    console = f"https://{public_host()}" if public_host() else ""
    if console:
        extra["slack_oauth_redirect_uri"] = console + SLACK_OAUTH_RETURN_PATH
    events = hook_origin(settings)[0]  # 콘솔 사이트는 받기 경로를 닫는다 — 콘솔 주소로 대신하지 않는다
    if events:
        extra["slack_events_url"] = events + SLACK_DLP_EVENTS_PATH
    return _Overlay(settings, extra)
