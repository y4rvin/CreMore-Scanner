"""설치 승인에 결합한 공개 채널 자동 참여·감시 작업. 비밀이나 메시지 본문은 저장하지 않는다."""

from cremore.engine.governance import contact_setting_store as contact
from cremore.engine.slack.message_engine import utcnow
from cremore.engine.store.installation_settings_engine import setting_changed

KEY = "slack_public_protection"
RUNNABLE = frozenset({"discovering", "joining", "enabling"})


def installation(repo):
    from cremore.engine.slack.installation_lifecycle_engine import identity

    value = identity(contact.saved_setup(repo).get("slack") or {})
    return {key: value.get(key) for key in ("team_id", "bot_id")} | {
        "installed_at": value.get("installed_at") or value.get("verified_at")}


def saved(repo):
    return (repo.get_setting(KEY) or {}).get("value") or {}


def request_locked(repo, actor):
    """호출자는 설치 잠금을 보유한다. 새 설치와 작업 요청을 같은 트랜잭션에 저장한다."""
    from cremore.engine.slack import monitor_setting_engine as monitor

    current = installation(repo)
    if not all(current.values()):
        raise contact.ContactError("SLACK_DLP_CONNECT_FIRST")
    value = {"state": "discovering", "installation": current, "actor": actor,
             "monitor_version": monitor.config(repo)["version"], "channels": {}, "cursor": "", "cursors": [],
             "joined_ids": [], "failed": {}, "attempts": 0, "retry_at": None, "error_code": None,
             "updated_at": utcnow().isoformat()}
    repo.put_setting(KEY, value, actor)
    setting_changed(repo, actor, "slack_public_protection_requested", {"enabled": True})
    return value


def public(repo):
    value = saved(repo)
    if not value or value.get("installation") != installation(repo):
        return None
    return {key: value.get(key) for key in ("state", "error_code", "retry_at", "updated_at", "remaining_slots", "over_limit")} | {
        "total": len(value.get("channels", {})), "joined": len(value.get("joined_ids", [])),
        "failed": len(value.get("failed", {}))}
