"""워크스페이스 교체 성공 시 이전 목적지·감시 작업을 같은 설정 트랜잭션에서 분리한다."""

from cremore.engine.alert.alert_setting_store import HISTORY_KEY
from cremore.engine.slack import monitor_setting_engine as monitor
from cremore.engine.slack.message_store import MessageStore


def reset_workspace(repo, identity: dict, alerts: dict, actor: str) -> None:
    """과거 탐지 기록은 보존하고 새 워크스페이스의 알림·감시를 OFF로 시작한다.

    API 형식이나 DB 스키마는 바꾸지 않는다. 호출자는 설치 설정 잠금과 트랜잭션을 잡아야 한다.
    이전 알림 웹훅은 새 봇의 대체 발송 경로로 재사용하지 않는다. 대기 알림은 새 목적지에 보내지
    않도록 내부 시각 경계를 두고, 이전 DLP 댓글은 취소한다. 동일 앱의 수신 연결만 재사용한다.
    """
    stamp = identity["verified_at"]
    alerts.update(enabled=False, channel=None, webhook=None, workspace_changed_at=stamp,
                  enabled_at=None, first_enabled_at=None, disabled_at=stamp)
    repo.put_setting(HISTORY_KEY, {}, actor)
    before = monitor.config(repo)
    shared = {key: before[key] for key in ("sealed_signing_secret", "events_url", "url_verified_at")
              if key in before and identity.get("app_id") and before.get("app_id") == identity["app_id"]}
    version = before["version"] + 1
    repo.put_setting(monitor.KEY, {
        **shared, "enabled": False, "warnings_enabled": before["warnings_enabled"], "include_bots": False,
        "app_id": identity.get("app_id"), "team_id": identity["team_id"], "bot_id": identity["bot_id"],
        "user_id": identity["user_id"], "connected_at": None, "enabled_at": None, "channels": {},
        "channel_versions": {}, "intervals": [], "version": version, "policy_version": version,
        "updated_at": stamp, "transport": "http"}, actor)
    MessageStore(repo).cancel()
