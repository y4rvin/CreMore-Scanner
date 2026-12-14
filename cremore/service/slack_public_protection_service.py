"""OAuth는 즉시 완료하고 수신기의 별도 작업자가 공개 채널 참여와 DLP ON을 이어간다."""

import datetime as dt

from cremore.config import SLACK_CHANNEL_INVENTORY_MAX_PAGES, SLACK_DLP_MAX_CHANNELS
from cremore.engine.governance import contact_setting_store as contact
from cremore.engine.slack import channel_membership_engine as membership
from cremore.engine.slack import monitor_setting_engine as monitor
from cremore.engine.slack import public_protection_engine as task
from cremore.engine.slack import slack_connection_engine as connection
from cremore.engine.slack.message_engine import iso_value, utcnow
from cremore.engine.store.installation_settings_engine import locked_installation_settings
from cremore.service.service_error import ServiceError
from cremore.service.slack_monitor_service import _save_settings
from cremore.utils.failure import FailureReason

TRANSIENT = frozenset({"SLACK_RATE_LIMITED", "SLACK_UNAVAILABLE"})


def start(repo, body, actor):
    """현재 연결에 묶인 명시적 대시보드 요청. 봇 교체·사용자 OFF를 덮어쓰지 않는다."""
    try:
        connection._body(body, {"team_id", "bot_id", "expected_version", "confirmed"})
        if body.get("confirmed") is not True:
            raise contact.ContactError("SLACK_CHANNEL_JOIN_REQUEST_INVALID")
        with locked_installation_settings(repo) as bound:
            current = task.installation(bound)
            if (any(not body.get(key) or body[key] != current.get(key) for key in ("team_id", "bot_id"))
                    or type(body.get("expected_version")) is not int
                    or body["expected_version"] != monitor.config(bound)["version"]):
                raise contact.ContactError("SETTING_CHANGED_MEANWHILE", FailureReason.CONFLICT)
            task.request_locked(bound, actor)
            return task.public(bound)
    except contact.ContactError as exc:
        raise ServiceError(exc.reason, exc.code) from None


class SlackPublicProtectionService:
    """재시작 가능한 작은 단계. 새 메시지만 검사하며 과거 대화·비공개 채널 참여는 하지 않는다."""

    def __init__(self, repo, settings, *, http_client_factory=None):
        self.repo, self.settings, self.factory = repo, settings, http_client_factory

    def step(self):
        if task.saved(self.repo).get("state") not in task.RUNNABLE:
            return None
        with locked_installation_settings(self.repo) as bound:
            value = task.saved(bound)
            if value.get("state") not in task.RUNNABLE:
                return None
            if (value.get("installation") != task.installation(bound)
                    or value.get("monitor_version") != monitor.config(bound)["version"]):
                value.update(state="cancelled", error_code="SETTING_CHANGED_MEANWHILE")
            elif (stamp := iso_value(value.get("retry_at"))) and stamp > utcnow().timestamp() * 1_000_000:
                return None
            else:
                try:
                    self.advance(bound, value)
                    if not value.get("retry_at"):
                        value["attempts"] = 0
                except contact.ContactError as exc:
                    self.failure(value, exc.code, exc.retry_after)
            value["updated_at"] = utcnow().isoformat()
            bound.put_setting(task.KEY, value, value["actor"])
            return task.public(bound)

    @staticmethod
    def failure(value, code, retry_after=None):
        value["attempts"] += 1
        value["error_code"] = code
        if code in TRANSIENT and value["attempts"] < 5:
            delay = min(300, max(1, retry_after or 5))
            value["retry_at"] = (utcnow() + dt.timedelta(seconds=delay)).isoformat()
        else:
            value.update(state="failed", retry_at=None)

    def advance(self, repo, value):
        value.update(retry_at=None, error_code=None)
        if value["state"] == "discovering":
            page = connection.channels(repo, self.settings, {"cursor": value["cursor"]}, http_client_factory=self.factory)
            if any(page["connection"].get(key) != value["installation"][key] for key in ("team_id", "bot_id")):
                raise contact.ContactError("SLACK_INSTALLATION_MISMATCH", FailureReason.CONFLICT)
            for channel in page["channels"]:
                if not channel["is_private"] and not channel["is_archived"]:
                    value["channels"][channel["id"]] = channel
            watched = set(monitor.config(repo)["channels"])
            requested = watched | value["channels"].keys()
            if len(requested) > SLACK_DLP_MAX_CHANNELS:
                value.update(remaining_slots=max(0, SLACK_DLP_MAX_CHANNELS - len(watched)),
                             over_limit=len(requested) - SLACK_DLP_MAX_CHANNELS)
                raise contact.ContactError("SLACK_DLP_CHANNELS_INVALID")
            cursor = page["next_cursor"]
            if cursor and (cursor in value["cursors"] or len(value["cursors"]) >= SLACK_CHANNEL_INVENTORY_MAX_PAGES - 1):
                raise contact.ContactError("SLACK_CHANNEL_INVENTORY_INCOMPLETE")
            if cursor:
                value["cursors"].append(cursor)
            value.update(cursor=cursor, state="discovering" if cursor else "joining")
            return
        if value["state"] == "joining":
            remaining = [cid for cid in value["channels"] if cid not in value["joined_ids"] and cid not in value["failed"]]
            if not remaining:
                value["state"] = "enabling"
                return
            # 요청당 한 채널로 제한해 설치 잠금과 긴급 OFF를 오래 막지 않는다.
            cid = remaining[0]
            result = membership.join(repo, self.settings, {
                **{key: value["installation"][key] for key in ("team_id", "bot_id")},
                "confirmed": True, "channel_ids": [cid]}, value["actor"], http_client_factory=self.factory)
            value["joined_ids"].extend(row["id"] for row in result["channels"])
            for failed in result["failed"]:
                if failed["error_code"] in TRANSIENT:
                    self.failure(value, failed["error_code"], result["retry_after"])
                else:
                    value["failed"][failed["id"]] = failed["error_code"]
            return
        ids = list(dict.fromkeys([*monitor.config(repo)["channels"], *value["joined_ids"]]))
        if not ids:
            raise contact.ContactError("SLACK_DLP_CHANNELS_INVALID")
        result = _save_settings(repo, self.settings, {"channel_ids": ids, "enabled": True, "warnings_enabled": True,
            "expected_version": value["monitor_version"]}, value["actor"], http_client_factory=self.factory)
        value.update(state="partial" if value["failed"] else "completed", monitor_version=result["version"])
