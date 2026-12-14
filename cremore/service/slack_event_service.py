"""
Slack Events API 수신: HTTP 서명·URL 검증과 수신 큐를 조합한다

1. 서명과 시각을 확인해 payload를 꺼낸다
2. url_verification이면 앱 단위 challenge만 응답한다 (워크스페이스 설치 전에도 가능)
3. app_rate_limited면 계수만 올린다
4. 그 밖의 이벤트는 메모리 수신 큐에 넣고 ACK한다

탐지는 ACK 경로에서 실행하지 않는다.
"""

from cremore.engine.governance.contact_setting_store import ContactError
from cremore.engine.slack import installation_lifecycle_engine as lifecycle
from cremore.engine.slack import monitor_setting_engine as setup
from cremore.engine.slack import receiver_setting_engine as receiver
from cremore.engine.slack.bolt_event_engine import BoltEventDispatcher
from cremore.engine.slack.http_event_engine import validate_envelope, verified_payload
from cremore.utils.failure import FailureReason


def receive(runtime, raw, signature, timestamp):
    """검증한 challenge만 응답하고 일반 이벤트는 메모리 수신 뒤 ACK한다.

    Args:
        runtime: SlackMonitorRuntime (저장소·설정·수신 큐).
        raw: 받은 요청 본문 (서명 검증에 쓰는 원문 바이트).
        signature: X-Slack-Signature 헤더.
        timestamp: X-Slack-Request-Timestamp 헤더.

    Returns:
        dict: url_verification이면 {"challenge"}, 그 밖에는 {"ok": True}. 서명·앱이 맞지 않으면 ContactError.
    """
    # 1. 서명과 시각을 확인한다.
    validate_envelope(raw, signature, timestamp)
    configured = receiver.configuration(runtime.settings, runtime.repo)
    secret = configured.secret
    payload = verified_payload(raw, signature, timestamp, secret)
    value = setup.receiver_config(runtime.repo, runtime.settings)
    # 제거 통지는 감시 정책이 아니라 설치 수명 주기다. 서명·앱·팀·설치 시각을 검증한다.
    if lifecycle.apply_event(runtime.repo, payload, configured.app_id):
        return {"ok": True}
    # 이미 서명된 이벤트는 별도 URL 검증 영수증 없이 바로 Bolt에 전달한다.
    if payload.get("type") != "url_verification" and not value["receiver_app_matches"]:
        raise ContactError("SLACK_DLP_APP_MISMATCH", FailureReason.CONFLICT)
    dispatcher = getattr(runtime, "events", None) or BoltEventDispatcher(runtime.settings)
    return dispatcher.dispatch(raw, payload, signature, timestamp, secret, identity=value,
        envelope=lambda body: _envelope(runtime, value, body, configured), receive=lambda body: runtime.receive(body, value))


def _envelope(runtime, value, payload, configured):
    """기존 앱·팀·challenge·지원 이벤트 정책을 Bolt 분기에 연결한다. 탐지는 ACK 경로에서 하지 않는다."""
    # 2. URL 검증 요청이면 challenge만 돌려준다.
    if payload.get("type") == "url_verification":
        challenge = payload.get("challenge")
        if not isinstance(challenge, str) or not 1 <= len(challenge) <= 512 or any(ord(ch) < 32 for ch in challenge):
            raise ContactError("SLACK_EVENTS_CHALLENGE_INVALID", FailureReason.MALFORMED)
        # 앱 수신 URL은 설치 전 한 번 검증한다. 검증 상태는 특정 워크스페이스에 묶지 않는다.
        if payload.get("api_app_id") not in (None, configured.app_id):
            raise ContactError("SLACK_EVENTS_APP_MISMATCH", FailureReason.FORBIDDEN)
        receiver.verified(runtime.repo, runtime.settings, configured)
        return None  # 검증된 challenge 응답은 Bolt의 UrlVerification이 맡는다.
    # 3. 속도 제한 알림은 계수만 올린다.
    if payload.get("type") == "app_rate_limited":
        if payload.get("team_id") in (value.get("team_id"), *(value.get("team_ids") or ())):
            runtime.count("rate_limited")
        return {"ok": True}
    # 4. message는 Bolt 리스너로 넘긴다. 그 밖의 이벤트는 기존 무시 사유 계수를 유지한다.
    event = payload.get("event")
    if payload.get("type") == "event_callback" and isinstance(event, dict) and event.get("type") == "message":
        return None
    runtime.receive(payload, value)
    return {"ok": True}
