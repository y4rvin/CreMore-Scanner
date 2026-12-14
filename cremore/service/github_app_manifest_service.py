"""
GitHub.com·GitHub Enterprise Server 조직의 수집 App을 manifest로 만들고 그 키로 바로 연결 설정 세션을 연다

1. start: 고른 기능이 쓰는 수집 App 권한만 담은 manifest와 그 조직의 "새 GitHub App" 페이지 주소. 흐름은 관리자·브라우저 키의
   해시·state의 해시에 묶여 설치 설정 `github_app_manifest:<흐름 ID>`에 10분 남는다
2. convert: GitHub가 돌려준 state가 맞으면 흐름을 한 번 쓴 것으로 막고, 서버만 code를 App으로 바꿔(engine/github/app_manifest_engine)
   그 App ID·개인키로 연결 설정 세션을 만든다(자격증명은 받자마자 봉인 — onboarding_session_service.create). 응답은 세션과 그 조직의
   App 설치 주소다. 키는 응답·흐름 행·로그에 없다. App 설치 뒤 세션의 찾기가 그 조직을 찾는다
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import re
import secrets
import uuid

from cremore.config import GITHUB_APP_MANIFEST_TTL as TTL
from cremore.engine.onboarding import onboarding_model
from cremore.utils.failure import FailureReason

PREFIX = "github_app_manifest:"
_BROWSER = re.compile(r"[A-Za-z0-9_-]{43,128}")
_STATE = re.compile(r"([0-9a-f-]{36})\.([A-Za-z0-9_-]{43})")
# 수집 App에 담는 GitHub App 권한 이름(계약 권한 가운데 App 권한인 것 — 웹훅 같은 안내 줄은 뺀다)
_APP_PERMISSIONS = frozenset({"metadata", "contents", "organization_administration", "organization_personal_access_tokens",
                              "organization_personal_access_token_requests", "administration", "members", "actions"})


def _now():
    return _dt.datetime.now(_dt.UTC)


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _refuse(code, reason=FailureReason.INVALID):
    return onboarding_model.OnboardingError(code, reason)


def _audit(repo, flow_id, actor, event, note=None):
    from cremore.engine.model.domain_model import FindingEvent

    repo.record_finding_event(FindingEvent(target_type="github_app_manifest", target_id=flow_id, actor=actor, event_type=event,
                                           note=note))


def _permissions(edition, features, options) -> list[str]:
    """고른 기능이 꼭 쓰는 수집 App 권한(없어도 도는 권한은 넣지 않는다 — 관리자가 App 설정에서 더한다)"""
    from cremore.engine.onboarding import feature_contract_engine as contracts

    try:
        result = contracts.requirements(contracts.contract("github"), edition, features, options)
    except contracts.ContractError as exc:
        raise _refuse(str(exc)) from None
    slot = next((item for item in result["credentials"] if item["id"] == "collect_app"), None)
    wanted = sorted({p["id"] for p in (slot or {}).get("permissions", []) if not p["partial"] and p["id"] in _APP_PERMISSIONS})
    if not wanted:
        raise _refuse("FEATURE_UNSUPPORTED")
    return wanted


def start(repo, body, actor) -> dict:
    """
    manifest와 브라우저가 그것을 보낼 조직의 새 App 페이지, GitHub가 돌려줄 state

    Args:
        repo: 저장소
        body: browser_key·edition(github_com·enterprise_server)·host·organization·features·feature_options
        actor: 시작한 관리자

    Returns:
        dict: state·expires_at·form_url(state를 붙인 페이지)·manifest

    Raises:
        OnboardingError: ONBOARDING_BROWSER_REQUIRED·GITHUB_APP_MANIFEST_EDITION_UNSUPPORTED·GITHUB_ORGANIZATION_INVALID·
            계약 코드(FEATURE_UNKNOWN 등)
    """
    from cremore.engine.github import app_manifest_engine as manifests
    from cremore.engine.github import onboarding_engine as github
    from cremore.engine.github.app_auth_engine import GitHubAuthError

    body = body if isinstance(body, dict) else {}
    key = body.get("browser_key")
    if not isinstance(key, str) or not _BROWSER.fullmatch(key):
        raise _refuse("ONBOARDING_BROWSER_REQUIRED")
    edition = body.get("edition")
    if edition not in {"github_com", "enterprise_server"}:
        raise _refuse("GITHUB_APP_MANIFEST_EDITION_UNSUPPORTED")
    try:
        target = github.target("github", edition, {"organization": body.get("organization") or "", "host": body.get("host")})
    except github.OnboardingValueError as exc:
        raise _refuse(exc.code) from None
    organization, host = target["organization"], target.get("host", "")
    features, options = body.get("features"), body.get("feature_options")
    try:
        manifest = manifests.manifest(organization, _permissions(edition, features, options))
    except GitHubAuthError as exc:
        raise _refuse(exc.code) from None
    flow_id = uuid.uuid4()
    state = f"{flow_id}.{secrets.token_urlsafe(32)}"
    expires = _now() + TTL
    repo.delete_settings_before(PREFIX, _now() - TTL)  # 끝내지 않은 흐름
    repo.put_setting(PREFIX + str(flow_id), {
        "actor": actor, "binding": _digest(key), "state": _digest(state), "stage": "PENDING", "expires_at": expires.isoformat(),
        "edition": edition, "host": host, "organization": organization, "features": features, "feature_options": options}, actor)
    _audit(repo, flow_id, actor, "GITHUB_APP_MANIFEST_STARTED", organization)
    return {"state": state, "expires_at": expires.isoformat(), "manifest": manifest,
            "form_url": f"{manifests.form_url(host, organization)}?state={state}"}


def _take(repo, body, actor) -> tuple[uuid.UUID, dict]:
    """state가 맞고 이 관리자·브라우저가 시작했고 만료되지 않은 흐름을 한 번 쓴 것으로 막는다(두 번째 요청은 거절)"""
    from cremore.engine.store.settings_store import locked_settings

    match = _STATE.fullmatch(str(body.get("state") or ""))
    key = body.get("browser_key")
    if not match or not isinstance(key, str):
        raise _refuse("GITHUB_APP_STATE_INVALID")
    try:
        flow_id = uuid.UUID(match[1])
    except ValueError:
        raise _refuse("GITHUB_APP_STATE_INVALID") from None
    name = PREFIX + str(flow_id)
    if repo.get_setting(name) is None:
        raise _refuse("GITHUB_APP_MANIFEST_EXPIRED", FailureReason.CONFLICT)
    with locked_settings(repo, setting_key=name) as bound:
        value = (bound.get_setting(name) or {}).get("value") or {}
        if (value.get("actor") != actor or not secrets.compare_digest(value.get("binding", ""), _digest(key))
                or not secrets.compare_digest(value.get("state", ""), _digest(body["state"]))):
            raise _refuse("GITHUB_APP_STATE_INVALID")
        if value.get("stage") != "PENDING" or _dt.datetime.fromisoformat(value["expires_at"]) < _now():
            raise _refuse("GITHUB_APP_MANIFEST_EXPIRED", FailureReason.CONFLICT)
        bound.put_setting(name, {**value, "stage": "USED"}, actor)
    return flow_id, value


def convert(repo, settings, body, actor, http_client) -> dict:
    """
    GitHub의 code를 App으로 바꾸고(서버만) 그 키로 연결 설정 세션을 만든다

    Args:
        repo: 저장소
        settings: 설정
        body: state·code(GitHub가 돌려준 값)·browser_key
        actor: 흐름을 시작한 관리자
        http_client: GitHub에 쓸 HTTP 클라이언트를 만드는 함수

    Returns:
        dict: session(연결 설정 세션의 공개 모양)·install_url·app {id, slug, name}

    Raises:
        OnboardingError: GITHUB_APP_STATE_INVALID·GITHUB_APP_MANIFEST_EXPIRED(409)·GITHUB_MANIFEST_CODE_*·GITHUB_MANIFEST_REFUSED·
            GITHUB_APP_CREATED_ON_ANOTHER_ACCOUNT·GITHUB_APP_UNAVAILABLE(502)
    """
    from cremore.engine.github import app_manifest_engine as manifests
    from cremore.engine.github.app_auth_engine import GitHubAuthError
    from cremore.service import onboarding_session_service as sessions

    body = body if isinstance(body, dict) else {}
    flow_id, value = _take(repo, body, actor)
    client = http_client()
    try:
        app = manifests.convert(client, value.get("host", ""), body.get("code"))
    except GitHubAuthError as exc:
        raise _refuse(exc.code, FailureReason.UPSTREAM if exc.code == "GITHUB_APP_UNAVAILABLE" else FailureReason.INVALID) from None
    finally:
        client.close()
    if (app["owner"].casefold() != value["organization"].casefold()
            or (app["owner_type"] or "organization").casefold() != "organization"):
        # App은 GitHub에 남는다(그 계정에서 지운다) — CreMore에는 키를 두지 않는다
        raise _refuse("GITHUB_APP_CREATED_ON_ANOTHER_ACCOUNT")
    app_id = app["app_id"]
    credential = {"app_id": app_id, "private_key": app.pop("private_key_base64")}
    try:
        context = {"organization": value["organization"], **({"host": "https://" + value["host"]} if value.get("host") else {})}
        view = sessions.create(repo, settings, {"provider": "github", "edition": value["edition"], "context": context,
                                                "features": value["features"], "feature_options": value["feature_options"],
                                                "credential": credential, "browser_key": body["browser_key"]}, actor)
    finally:
        credential.clear()
    _audit(repo, flow_id, actor, "GITHUB_APP_MANIFEST_CREATED", f"{app['slug']} {app_id} {view['id']}")
    return {"session": view, "install_url": manifests.install_url(value.get("host", ""), app["slug"]),
            "app": {"id": app_id, "slug": app["slug"], "name": app["name"]}}
