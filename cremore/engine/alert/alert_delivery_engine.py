"""Slack 알림 한 건의 전송.

1. 설정된 봇 또는 웹훅으로 한 번 보낸다.
2. 응답 크기와 실패 코드를 제한해 재시도 판단에 필요한 결과만 돌려준다.
"""
import json
import logging

import httpx

from cremore.config import SLACK_ALERT_MAX_RESPONSE_BYTES as MAX_RESPONSE_BYTES
from cremore.config import SLACK_ALERT_TIMEOUT_SECONDS as TIMEOUT
from cremore.engine.alert import alert_setting_store as setup
from cremore.engine.alert import provider_channel_engine as channel_providers
from cremore.engine.governance import contact_delivery_engine as contact_delivery
from cremore.engine.governance import contact_setting_store as contact
from cremore.engine.siem.sink_contract_model import DeliveryError
from cremore.engine.store.installation_settings_engine import locked_installation_settings
from cremore.utils.http_client import HTTPResponseTooLargeError, bounded_request, create_client
from cremore.utils.logger import STACK_ONLY
from cremore.utils.slack import Slack

logger = logging.getLogger(__name__)


def send(repo, settings, value, payload, http_client_factory) -> None:
    """메시지 하나를 Slack에 넘긴다. 안 되면 정해진 코드(와 Slack의 Retry-After)로 DeliveryError

    Args:
        repo: 설정과 발송 이력을 읽는 저장소.
        settings: 봉인 키와 알림 정책을 제공하는 설치 설정.
        value: 선택한 채널과 전송 방식 설정.
        payload: Slack에 보낼 가림 처리된 메시지.
        http_client_factory: 요청용 HTTP 클라이언트 생성 함수.
    """
    # 설정을 읽은 워커가 교체 완료 뒤 새 봇으로 이전 알림을 발송하는 경쟁을 막는다.
    # 발송이 이미 시작됐다면 교체가 그 발송의 끝을 기다린다.
    cfg = None
    try:
        with locked_installation_settings(repo) as bound:
            if setup.config(bound) != value:
                raise DeliveryError("DELIVERY_FAILED")
            if setup.transport(value, contact.channels(bound)) == "bot":
                cfg = contact.saved_setup(bound).get("slack")
            _send_current(bound, settings, value, payload, http_client_factory)
    except DeliveryError as exc:
        lifecycle = channel_providers.slack_installation()

        if cfg and exc.code in lifecycle.INVALID_AUTH:
            lifecycle.invalidate(repo, cfg, exc.code)
        raise


def _send_current(repo, settings, value, payload, http_client_factory) -> None:
    """현재 설정과 같음을 확인한 뒤 같은 잠금 안에서만 발송한다."""
    if setup.transport(value, contact.channels(repo)) == "bot":
        try:
            contact_delivery.post_slack(repo, settings, value["channel"], payload, http_client_factory=http_client_factory)
        except contact.ContactError as exc:
            logger.debug("send: handled exception", exc_info=True, extra=STACK_ONLY)
            raise DeliveryError(exc.code, retry_after_seconds=exc.retry_after) from None
        return
    try:
        url = setup.opened_webhook(settings, value)
    except setup.AlertSetupError as exc:
        logger.debug("send: handled exception", exc_info=True, extra=STACK_ONLY)
        raise DeliveryError(exc.code) from None
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    try:
        with (http_client_factory() if http_client_factory else create_client(follow_redirects=False)) as client:
            response = bounded_request(client, "POST", url, content=body, timeout=TIMEOUT, follow_redirects=False,
                                       headers={"Content-Type": "application/json; charset=utf-8"},
                                       max_response_bytes=MAX_RESPONSE_BYTES)
    except HTTPResponseTooLargeError:
        logger.warning("SLACK_ALERT_RESPONSE_TOO_LARGE", exc_info=True, extra=STACK_ONLY)
        raise DeliveryError("RESPONSE_TOO_LARGE") from None
    except Exception as exc:  # 전송 오류에 웹훅 주소가 실릴 수 있다
        logger.warning("SLACK_ALERT_TRANSPORT_FAILED", exc_info=True, extra=STACK_ONLY)
        raise DeliveryError("DELIVERY_TIMEOUT" if isinstance(exc, httpx.TimeoutException | TimeoutError)
                            else "HTTP_DELIVERY_FAILED") from None
    status_code = response.status_code
    if status_code == 429:
        headers = getattr(response, "headers", None) or {}
        raise DeliveryError("DELIVERY_RATE_LIMITED", retry_after_seconds=Slack.retry_after(headers.get("retry-after")))
    if status_code in (401, 403):
        raise DeliveryError("AUTH_FAILED")
    if status_code in (400, 413, 422):  # 이 메시지의 내용(invalid_blocks, 너무 김) 문제이지 목적지 문제가 아니다
        raise DeliveryError("DELIVERY_REJECTED")
    if status_code >= 500:
        raise DeliveryError("SINK_UNAVAILABLE")
    if status_code != 200:  # 404 no_service, 410 channel_is_archived: 웹훅 자체의 문제
        raise DeliveryError("HTTP_STATUS_REJECTED")
    if bytes(getattr(response, "content", b"") or b"").strip() != b"ok":
        raise DeliveryError("INVALID_RESPONSE")
