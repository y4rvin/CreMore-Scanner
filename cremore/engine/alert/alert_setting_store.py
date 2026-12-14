"""
새 탐지 Slack 알림 설정: 관리자가 콘솔에서 관리하는 ``detection_alerts`` 설정

알림은 연락 설정의 Slack 봇이 있고 거기 등록된 채널을 골랐으면 그 채널로 가고, 아니면 Slack Incoming Webhook(주소는
받자마자 봉인하고 다시 보이지 않는다)으로 간다(cremore/engine/governance/contact_setting_store.py, 알림 링크가 시작하는
콘솔 주소는 설치의 PUBLIC_HOST에서 온다). 메시지는 한국어, 자세한 내용(standard)으로 보낸다. 알림을 켜면 ``enabled_at``(처음 켤 때는 ``first_enabled_at``도), 끄면 ``disabled_at``을 기록한다.
발송(cremore/service/alert_delivery_service.py)은 처음 켜기 전의 이력과 꺼져 있던 동안의 일은 건너뛰지만,
켜져 있던 동안 생겨 아직 보내지 못한 알림은 버리지 않는다.
"""

from __future__ import annotations

import datetime as _dt
import logging
import re
from urllib.parse import urlsplit

from cremore.config import (
    SLACK_WEBHOOK_HOSTS,
)
from cremore.engine.governance import contact_setting_store as contact
from cremore.engine.secretstore.sealing_engine import seal_fields, unseal
from cremore.engine.secretstore.sealing_key_engine import sealing_keys
from cremore.utils.failure import FailureReason
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

KEY = "detection_alerts"
HISTORY_KEY = "detection_alerts:history"
SEVERITIES = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")
EVENTS = ("finding.created", "finding.reappeared", "finding.location_added")
# 관리자가 해야 할 일: 고르는 종류가 아니다 — 알림을 켜 두면 늘 보낸다. 지금은 만드는 곳이 없다
ADMIN_EVENTS = ()
# 메시지 언어와 담는 내용은 고정이다. 저장된 transport·detail·language는 읽지 않는다
LANGUAGE, DETAIL = "ko", "standard"
DEFAULTS = {"enabled": False, "webhook": None, "channel": None, "min_severity": "INFO",
            "events": list(EVENTS),
            "enabled_at": None, "first_enabled_at": None, "disabled_at": None,
            "workspace_changed_at": None}
# workspace_changed_at은 OAuth/수동 교체의 서버 전용 경계이며 설정 API 입력·공개 응답에는 넣지 않는다.
_FIELDS = {"enabled", "webhook_url", "channel", "events", "min_severity"}
_SHOWN = ("enabled", "channel", "min_severity", "events")
_WEBHOOK_HOSTS = SLACK_WEBHOOK_HOSTS
_WEBHOOK_PATH = re.compile(r"/services/[A-Z0-9]{1,64}/[A-Z0-9]{1,64}/[A-Za-z0-9_-]{1,256}\Z")
_CHANGED_MEANWHILE = "SETTING_CHANGED_MEANWHILE: another admin saved this setting first; reload it and save again"


class AlertSetupError(Exception):
    """알림 설정을 받아들일 수 없음: 오류 코드와 응답할 실패 분류"""

    def __init__(self, code: str, reason: FailureReason = FailureReason.INVALID) -> None:
        super().__init__(code)
        self.code, self.reason = code, reason


def config(repo) -> dict:
    """
    저장된 설정을 기본값 위에 얹은 값

    Args:
        repo: 저장소

    Returns:
        dict: DEFAULTS의 키를 모두 가진 설정, webhook은 봉인된 채로 둔다
    """
    saved = (repo.get_setting(KEY) or {}).get("value")
    saved = saved if isinstance(saved, dict) else {}
    return {**DEFAULTS, **{key: saved[key] for key in DEFAULTS if key in saved}}


def transport(value: dict, ready: dict) -> str:
    """
    보내는 방법: 연락 설정의 Slack 봇이 있고 거기 허용한 채널을 골랐으면 'bot', 아니면 'webhook'

    Args:
        value: config()가 돌려준 설정
        ready: contact_setting_store.channels()

    Returns:
        str: 'bot' 또는 'webhook'
    """
    return "bot" if ready["slack"] and value["channel"] in ready["allowed_channels"] else "webhook"


def public(repo) -> dict:
    """
    관리자에게 보이는 설정

    웹훅은 저장 여부만 알리고 주소는 보이지 않는다. 봇으로 고를 수 있는 채널은 연락 설정, 콘솔 주소는 PUBLIC_HOST의 값이다.

    Args:
        repo: 저장소

    Returns:
        dict: 화면용 설정(enabled·transport·webhook_saved·channel·channels·bot_ready·console_url 등)
    """
    value, ready = config(repo), contact.channels(repo)
    return {"enabled": value["enabled"], "transport": transport(value, ready), "webhook_saved": bool(value["webhook"]),
            "channel": value["channel"], "channels": ready["allowed_channels"], "bot_ready": ready["slack"],
            **{key: value[key] for key in ("min_severity", "events", "enabled_at")},
            "console_url": ready["console_url"]}


def webhook_url(value) -> str:
    """
    Incoming Webhook 주소를 검사해 정규화

    SIEM Slack 출력과 같은 기준이다: https, 호스트 hooks.slack.com 또는 hooks.slack-gov.com, 포트 443,
    경로 /services/<team>/<hook>/<token>, 사용자 정보·쿼리·프래그먼트 없음. 어기면 AlertSetupError(ALERTS_WEBHOOK_INVALID).

    Args:
        value: 관리자가 보낸 주소

    Returns:
        str: https://<호스트><경로> 형태로 다시 만든 주소

    Examples:
        "https://hooks.slack.com:443/services/T0/B0/abc" -> "https://hooks.slack.com/services/T0/B0/abc"
    """
    try:
        if (not isinstance(value, str) or not value or len(value) > 512
                or any(not 33 <= ord(c) <= 126 for c in value) or any(c in value for c in "\\?#<>|\"")):
            raise ValueError
        parsed = urlsplit(value)
        if (parsed.scheme != "https" or parsed.hostname not in _WEBHOOK_HOSTS
                or parsed.username is not None or parsed.password is not None
                or parsed.port not in (None, 443) or not _WEBHOOK_PATH.fullmatch(parsed.path)):
            raise ValueError
    except (TypeError, ValueError):
        logger.debug("webhook_url: handled exception", exc_info=True, extra=STACK_ONLY)
        raise AlertSetupError("ALERTS_WEBHOOK_INVALID") from None
    return f"https://{parsed.hostname}{parsed.path}"


def opened_webhook(settings, value: dict) -> str:
    """
    저장된 웹훅 주소를 발송 한 번을 위해 개봉하고 다시 검사

    저장된 웹훅이 없으면 ALERTS_NOT_CONFIGURED(409), 열 수 없으면 ALERTS_SECRET_UNAVAILABLE(503) AlertSetupError.

    Args:
        settings: 설정 (봉인 키)
        value: config()가 돌려준 설정

    Returns:
        str: 검사를 통과한 웹훅 주소
    """
    if not value.get("webhook"):
        raise AlertSetupError("ALERTS_NOT_CONFIGURED", FailureReason.CONFLICT)
    try:
        url = unseal(sealing_keys(settings), value["webhook"]).get("url")
    except Exception as exc:  # 열 수 없는 값이거나 키 저장소(KMS 등)가 응답하지 않음
        logger.warning("opened_webhook: sealed webhook unavailable: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        raise AlertSetupError("ALERTS_SECRET_UNAVAILABLE", FailureReason.UNAVAILABLE) from None
    return webhook_url(url)


def save(repo, settings, body, actor: str, *, now=None) -> None:
    """
    관리자가 보낸 필드만 설정에 반영하고, 저장하는 트랜잭션 안에서 감사 기록을 남김

    빈 웹훅은 저장된 웹훅을 유지한다. 알림을 켜면 ``enabled_at``을 기록한다.
    바뀐 것이 없으면 아무것도 쓰지 않는다.

    Args:
        repo: 저장소
        settings: 설정 (웹훅 봉인 키)
        body: 바꿀 필드(enabled·webhook_url·channel·min_severity·events)
        actor: 변경한 관리자
        now: 켜고 끈 시각으로 기록할 값 (없으면 지금)
    """
    from cremore.engine.store.installation_settings_engine import (
        locked_installation_settings,
        setting_changed,
    )

    if not isinstance(body, dict) or set(body) - _FIELDS:
        raise AlertSetupError("ALERTS_SETTINGS_INVALID")
    before = repo.get_setting(KEY)
    current, ready = config(repo), contact.channels(repo)
    value = dict(current)
    if "min_severity" in body:
        if body["min_severity"] not in SEVERITIES:
            raise AlertSetupError("ALERTS_MIN_SEVERITY_INVALID")
        value["min_severity"] = body["min_severity"]
    if "enabled" in body:
        if not isinstance(body["enabled"], bool):
            raise AlertSetupError("ALERTS_ENABLED_INVALID")
        value["enabled"] = body["enabled"]
    if "events" in body:
        events = body["events"]
        if not isinstance(events, list) or not events or any(item not in EVENTS for item in events):
            raise AlertSetupError("ALERTS_EVENTS_INVALID")
        value["events"] = [item for item in EVENTS if item in events]
    if "channel" in body:
        channel = body["channel"].strip() if isinstance(body["channel"], str) else body["channel"]
        if channel not in (None, "") and channel not in ready["allowed_channels"]:
            raise AlertSetupError("ALERTS_CHANNEL_NOT_ALLOWED")
        value["channel"] = channel or None
    changes = {field: value[field] for field in _SHOWN if value[field] != current[field]}
    if body.get("webhook_url") not in (None, ""):
        url = webhook_url(body["webhook_url"].strip() if isinstance(body["webhook_url"], str) else body["webhook_url"])
        try:
            value["webhook"] = seal_fields(sealing_keys(settings), {"url": url})
        except Exception as exc:  # 키 저장소(KMS 등)가 응답하지 않음: 500이 아니라 나중에 다시 시도하게 한다
            logger.warning("save: key store unavailable: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            raise AlertSetupError("ALERTS_SECRET_UNAVAILABLE", FailureReason.UNAVAILABLE) from None
        changes["webhook_url"] = "replaced"
    if value["enabled"] and transport(value, ready) == "webhook" and not value["webhook"]:
        # 봇이 있으면 채널을, 없으면 웹훅을 고르게 한다
        raise AlertSetupError("ALERTS_CHANNEL_REQUIRED" if ready["slack"] else "ALERTS_WEBHOOK_REQUIRED")
    if value["enabled"]:
        if not current["enabled"]:
            value["enabled_at"] = (now or _dt.datetime.now(_dt.UTC)).isoformat()
            value["first_enabled_at"] = current["first_enabled_at"] or value["enabled_at"]
    elif current["enabled"]:
        value["disabled_at"] = (now or _dt.datetime.now(_dt.UTC)).isoformat()
    if not changes:
        return
    with locked_installation_settings(repo) as bound:
        # 위에서 읽은 값과 비교한다: 다른 관리자가 이 설정이나 이 설정이 기대는 연락 설정(봇·채널)을
        # 먼저 저장했으면 이 저장을 거절한다.
        if (bound.get_setting(KEY) or {}).get("value") != (before or {}).get("value") or contact.channels(bound) != ready:
            raise AlertSetupError(_CHANGED_MEANWHILE, FailureReason.CONFLICT)
        if value != current:
            bound.put_setting(KEY, value, actor)
        setting_changed(bound, actor, KEY, changes, plain=("min_severity",))
