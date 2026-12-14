"""관리자가 명시한 공개 채널 참여. 비공개 채널 초대·과거 메시지 조회는 하지 않는다."""

from cremore.config import SLACK_CHANNEL_JOIN_BATCH_SIZE
from cremore.engine.governance import contact_setting_store as contact
from cremore.engine.slack import slack_connection_engine as connection
from cremore.engine.slack.installation_lifecycle_engine import identity
from cremore.engine.store.installation_settings_engine import (
    locked_installation_settings,
    setting_changed,
)
from cremore.utils.failure import FailureReason


def join(repo, settings, body, actor, *, http_client_factory=None):
    connection._body(body, {"team_id", "bot_id", "channel_ids", "confirmed"})
    ids = body.get("channel_ids")
    if (body.get("confirmed") is not True or not isinstance(ids, list) or not ids
            or len(ids) > SLACK_CHANNEL_JOIN_BATCH_SIZE or any(not connection.valid_channel_id(cid) for cid in ids)
            or len(set(ids)) != len(ids)):
        raise contact.ContactError("SLACK_CHANNEL_JOIN_REQUEST_INVALID")
    result = {"channels": [], "failed": [], "retry_after": None}
    # 동일 잠금으로 교체·제거와 참여 요청을 직렬화한다. 요청당 작고 명시적인 묶음만 허용한다.
    with locked_installation_settings(repo) as bound:
        saved = identity(contact.saved_setup(bound).get("slack") or {})
        if not saved or any(not body.get(key) or body[key] != saved.get(key) for key in ("team_id", "bot_id")):
            raise contact.ContactError("SETTING_CHANGED_MEANWHILE", FailureReason.CONFLICT)
        with connection.bot_session(bound, settings, None, http_client_factory) as (call, _):
            actual = connection.bot_identity(call)
            if any(saved.get(key) != actual.get(key) for key in ("team_id", "bot_id")):
                raise contact.ContactError("SLACK_INSTALLATION_MISMATCH", FailureReason.CONFLICT)
            if actual["scopes"] and "channels:join" not in actual["scopes"]:
                raise contact.ContactError("SLACK_JOIN_SCOPE_REQUIRED", FailureReason.CONFLICT)
            for offset, cid in enumerate(ids):
                try:
                    channel = connection.channel_metadata(call("conversations.info", data={"channel": cid}).get("channel"))
                    if not channel or channel["id"] != cid or channel["is_private"] or channel["is_archived"]:
                        raise contact.ContactError("SLACK_PUBLIC_CHANNEL_REQUIRED")
                    if not channel["is_member"]:
                        channel = connection.channel_metadata(call("conversations.join", json={"channel": cid}).get("channel"))
                    if not channel or channel["id"] != cid or not channel["is_member"] or channel["is_private"]:
                        raise contact.ContactError("SLACK_NOT_IN_CHANNEL")
                    result["channels"].append(channel)
                except contact.ContactError as exc:
                    result["failed"].append({"id": cid, "error_code": exc.code})
                    if exc.code in ("SLACK_RATE_LIMITED", "SLACK_UNAVAILABLE"):
                        result["retry_after"] = exc.retry_after
                        result["failed"].extend({"id": rest, "error_code": "SLACK_JOIN_NOT_ATTEMPTED"}
                                                 for rest in ids[offset + 1:])
                        break
        setting_changed(bound, actor, "slack_public_channels_joined", {
            "joined": len(result["channels"]), "failed": len(result["failed"])})
    return result
