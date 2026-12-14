"""Slack 설치 유스케이스: 승인·신원 검증·토큰 저장 후 바로 채널 선택으로 연결한다."""

from cremore.config import SLACK_OAUTH_BOT_SCOPES
from cremore.engine.governance import contact_setting_store as contact
from cremore.engine.secretstore.sealing_engine import seal_fields
from cremore.engine.secretstore.sealing_key_engine import sealing_keys
from cremore.engine.slack import oauth_engine as oauth
from cremore.engine.slack import oauth_installation_store as store
from cremore.engine.slack import slack_connection_engine as connection
from cremore.service.service_error import ServiceError
from cremore.utils.failure import FailureReason


def status(repo, settings) -> dict:
    """설치 버튼의 준비 상태만 공개한다. Client Secret과 봇 토큰은 응답에 담지 않는다."""
    try:
        value = oauth.configuration(settings, repo)
    except contact.ContactError as exc:
        return {"configured": False, "error_code": exc.code, "redirect_uri": None,
                "scopes": list(SLACK_OAUTH_BOT_SCOPES)}
    return {"configured": True, "error_code": None, "redirect_uri": value["redirect_uri"],
            "scopes": list(SLACK_OAUTH_BOT_SCOPES)}


def app_credentials(repo) -> dict:
    """콘솔에서 넣은 Slack 앱 자격의 공개 모양(비밀은 있는지만)"""
    from cremore.engine.slack.app_credential_store import public

    return public(repo)


def save_app_credentials(repo, settings, body, actor) -> dict:
    """
    Slack 앱 자격을 콘솔에서 넣는다(비밀은 설치의 봉인 키로 봉인, 서버 env가 있으면 env가 이긴다)

    Args:
        repo: Repository
        settings: 설정
        body: {client_id?, app_id?, client_secret?, signing_secret?, app_token?} (빈 비밀 칸은 그대로 둔다)
        actor: 바꾼 관리자

    Returns:
        dict: 공개 모양
    """
    from cremore.engine.slack.app_credential_store import save

    try:
        return save(repo, settings, body, actor)
    except contact.ContactError as exc:
        raise ServiceError(exc.reason, exc.code) from None


def app_manifest(settings, name, features, socket_mode=False) -> dict:
    """
    고른 이름·기능의 Slack 앱 매니페스트(비밀 없음). 이벤트는 알림 전용 주소(HOOK_PUBLIC_HOST)로만 받는다 — HTTPS 앞단의 콘솔 사이트는 받기 경로를 닫으므로 콘솔 주소로 대신하지 않는다(없으면 Socket Mode만)

    Args:
        settings: 설정
        name: 앱 이름(35자까지)
        features: 고른 기능(alerts·exposure·people)
        socket_mode: 공개 주소 없이 Socket Mode로 받을지

    Returns:
        dict: Slack 앱 매니페스트
    """
    from cremore.config import hook_origin, public_host
    from cremore.engine.slack.manifest_engine import ManifestError, manifest

    console = f"https://{public_host()}" if public_host() else None
    try:
        return manifest(name, features, events_origin=hook_origin(settings)[0], oauth_origin=console,
                        socket_mode=socket_mode)
    except ManifestError as exc:
        raise ServiceError(FailureReason.INVALID, str(exc)) from None


def start(repo, settings, body, actor) -> dict:
    """브라우저가 지정한 redirect/권한은 받지 않고 서버 설정으로만 Slack 승인 주소를 만든다."""
    try:
        if (not isinstance(body, dict) or "browser_key" not in body
                or set(body) - {"browser_key", "label", "description", "replace_workspace", "auto_monitor_public_channels"}
                or any(type(body.get(key, False)) is not bool for key in ("replace_workspace", "auto_monitor_public_channels"))):
            raise contact.ContactError("SLACK_OAUTH_REQUEST_INVALID")
        metadata = store.metadata({key: body[key] for key in ("label", "description") if key in body})
        value = oauth.configuration(settings, repo)
        # 승인 후 코드를 소비하고 나서 봉인 키 오류가 드러나는 일을 먼저 막는다. 결과 봉투는 저장하지 않는다.
        try:
            seal_fields(sealing_keys(settings), {"probe": "slack-oauth"})
        except Exception:  # noqa: BLE001 -- KMS/봉인 제공자의 오류 문구에는 비밀이 포함될 수 있다.
            raise contact.ContactError("CONTACT_SECRET_UNAVAILABLE", FailureReason.UNAVAILABLE) from None
        replace = body.get("replace_workspace", False)
        flow = store.start(repo, body["browser_key"], actor, oauth.fingerprint(value),
                           metadata=metadata, replace_workspace=replace,
                           auto_monitor_public_channels=body.get("auto_monitor_public_channels", False))
        team = None if replace else store.current_team(repo)
        # 승인 화면의 워크스페이스 힌트는 워크스페이스 ID만(조직 설치의 조직 ID는 넣지 않는다 — 교환 응답이 다시 확인한다)
        return {**flow, "authorize_url": oauth.authorize_url(value, flow["state"], team if team and team[0] == "T" else None)}
    except contact.ContactError as exc:
        raise ServiceError(exc.reason, exc.code) from None


def complete(repo, settings, body, actor, *, http_client_factory=None) -> dict:
    """한 번만 code를 교환하고 실제 봇 신원을 확인한다. 비밀은 서버 메모리와 봉인 저장소에만 둔다."""
    session_id, grant = None, {}
    try:
        value = oauth.configuration(settings, repo)
        session_id, flow = store.claim(repo, body, actor, oauth.fingerprint(value))
        if flow["stage"] == "COMPLETED":
            return {"installed": True}
        if body.get("error"):
            raise contact.ContactError("SLACK_OAUTH_DENIED")
        grant = oauth.exchange(value, body.get("code"), http_client_factory=http_client_factory)
        if (flow.get("team_id") and grant["team_id"] != flow["team_id"]
                and flow.get("replace_workspace") is not True):
            raise contact.ContactError("SLACK_OAUTH_WORKSPACE_MISMATCH", FailureReason.CONFLICT)
        with connection.bot_session(repo, settings, grant["token"], http_client_factory) as (call, _secret):
            identity = connection.bot_identity(call)
        if identity["team_id"] != grant["team_id"] or identity["user_id"] != grant["user_id"]:
            raise contact.ContactError("SLACK_OAUTH_IDENTITY_MISMATCH", FailureReason.UPSTREAM)
        identity.update(app_id=grant["app_id"], scopes=grant["scopes"])
        try:
            sealed = seal_fields(sealing_keys(settings), {"token": grant["token"]})
        except Exception:  # noqa: BLE001 -- 봉인 오류 원문을 반환하거나 로깅하지 않는다.
            raise contact.ContactError("CONTACT_SECRET_UNAVAILABLE", FailureReason.UNAVAILABLE) from None
        store.install(repo, session_id, flow, identity, sealed, actor)
        return {"installed": True}
    except contact.ContactError as exc:
        if session_id:
            store.failed(repo, session_id, actor)
        raise ServiceError(exc.reason, exc.code) from None
    finally:
        grant.clear()
