"""저장된 설치의 검증·명시적 제거. 네트워크 호출은 공식 SDK 경계를 사용한다."""

from cremore.engine.governance import contact_setting_store as contact
from cremore.engine.slack import installation_lifecycle_engine as lifecycle
from cremore.engine.slack import slack_connection_engine as connection
from cremore.engine.store.installation_settings_engine import locked_installation_settings
from cremore.utils.failure import FailureReason


def health(repo, settings, body, *, http_client_factory=None):
    connection._body(body, set())
    cfg = contact.saved_setup(repo).get("slack") or {}
    if not cfg.get("sealed"):
        return {"connected": False, "error_code": None, "connection": connection.view(repo, settings)}
    try:
        with connection.bot_session(repo, settings, None, http_client_factory) as (call, _):
            actual = connection.bot_identity(call)
        expected = lifecycle.identity(cfg)
        if any(actual.get(key) != expected.get(key) for key in ("team_id", "bot_id")):
            raise contact.ContactError("SLACK_INSTALLATION_MISMATCH", FailureReason.CONFLICT)
    except contact.ContactError as exc:
        if exc.code in lifecycle.INVALID_AUTH:
            lifecycle.invalidate(repo, cfg, exc.code)
        return {"connected": False, "error_code": exc.code, "connection": connection.view(repo, settings)}
    if (contact.saved_setup(repo).get("slack") or {}) != cfg:
        raise contact.ContactError("SETTING_CHANGED_MEANWHILE", FailureReason.CONFLICT)
    return {"connected": True, "verified_at": actual["verified_at"], "error_code": None,
            "connection": connection.view(repo, settings)}


def uninstall(repo, settings, body, actor, *, http_client_factory=None):
    connection._body(body, {"team_id", "bot_id", "confirmed", "disconnect_only", "installed_at"})
    if body.get("confirmed") is not True or type(body.get("disconnect_only", False)) is not bool:
        raise contact.ContactError("SLACK_REMOVAL_CONFIRMATION_REQUIRED")
    remote = False
    unavailable = False
    with locked_installation_settings(repo) as bound:
        cfg = contact.saved_setup(bound).get("slack") or {}
        saved = lifecycle.identity(cfg)
        if (not cfg or not body.get("team_id") or not body.get("bot_id")
                or any(body.get(key) != saved.get(key) for key in ("team_id", "bot_id"))
                or body.get("installed_at") != (saved.get("installed_at") or saved.get("verified_at"))):
            raise contact.ContactError("SETTING_CHANGED_MEANWHILE", FailureReason.CONFLICT)
        if not body.get("disconnect_only", False):
            if not connection.view(bound, settings)["uninstall_available"]:
                raise contact.ContactError("SLACK_UNINSTALL_NOT_CONFIGURED", FailureReason.CONFLICT)
            try:
                with connection.bot_session(bound, settings, None, http_client_factory) as (call, _):
                    call("apps.uninstall", data={"client_id": settings.slack_client_id,
                                                "client_secret": settings.slack_client_secret})
                remote = True
            except contact.ContactError as exc:
                if exc.code not in lifecycle.INVALID_AUTH:
                    raise
                unavailable = True
        lifecycle.clear_locked(bound, cfg, actor, "uninstalled" if remote else "disconnected")
    return {**connection.view(repo, settings), "removal": {"slack_uninstalled": remote,
             "already_unavailable": unavailable, "disconnected": True}}
