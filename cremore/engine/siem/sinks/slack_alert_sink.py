"""
공개 CreMore 출력 계약만 쓰는 제한된 Slack Incoming Webhook 전달 (slack_alerts)

1. 이벤트를 알림 메시지로 바꾼다: 탐지 알림·시험 이벤트만, 내부 ID와 알려진 코드만 담는다
2. 웹훅 호스트로 TLS 연결을 연다: 회사 프록시가 있으면 CONNECT 터널로 간다
3. POST하고 상태 코드로 나눈다: 429는 Retry-After를 반영하고, 401·403은 인증 실패, 200이 아니면 거절이다
4. 응답 본문이 ok인지 확인한다

http.client를 쓰는 것은 HTTP 클라이언트 라이브러리가 요청마다 URL을 로그에 남기는 것을 피하려는 것이다: 웹훅 경로가 곧
비밀이다. 보내기마다 TLS 연결 하나를 쓰며, 재시도와 확인은 outbox만 한다.
"""

from __future__ import annotations

import base64
import http.client
import json
import logging
import math
import re
import ssl
import time
import urllib.request
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from urllib.parse import unquote, urlsplit

from cremore.config import (
    SIEM_RETRY_AFTER_MAX_SECONDS,
    SIEM_SINK_MAX_TIMEOUT_SECONDS,
    SIEM_SINK_TIMEOUT_SECONDS,
    SIEM_SLACK_MAX_RESPONSE_BYTES,
    SIEM_SLACK_USER_AGENT,
    SLACK_WEBHOOK_HOSTS,
    env_value,
)
from cremore.engine.siem.sink_contract_model import DeliveryError, SinkProvider
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

MAX_BODY_BYTES = 16 * 1024
MAX_RESPONSE_BYTES = SIEM_SLACK_MAX_RESPONSE_BYTES
_ENV = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}\Z")
_CODE = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,95}\Z")
_WEBHOOK_PATH = re.compile(r"/services/[A-Z0-9]{1,64}/[A-Z0-9]{1,64}/[A-Za-z0-9_-]{1,256}\Z")
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_ALERTS = {
    "finding.created": "New credential exposure",
    "finding.reappeared": "Credential exposure reappeared",
    "finding.location_added": "Credential found at a new location",
    "finding.forwarded": "Credential exposure shared for review",
    "siem.test": "CreMore Slack delivery test",
}


def _url(value, *, webhook=False):
    """Slack 웹훅 URL(hooks.slack.com·hooks.slack-gov.com의 /services/... 경로) 또는 대시보드 기본 URL 검사"""
    code = "SLACK_WEBHOOK_INVALID" if webhook else "SLACK_DASHBOARD_URL_INVALID"
    try:
        if (not isinstance(value, str) or not value or len(value) > 512
                or any(not 33 <= ord(c) <= 126 for c in value)
                or any(c in value for c in "\\?#<>|\"")):
            raise ValueError
        parsed = urlsplit(value)
        if (parsed.scheme != "https" or not parsed.hostname
                or parsed.username is not None or parsed.password is not None
                or (parsed.port is not None and not 1 <= parsed.port <= 65535)):
            raise ValueError
        if webhook:
            if (parsed.hostname not in SLACK_WEBHOOK_HOSTS
                    or parsed.port not in (None, 443) or not _WEBHOOK_PATH.fullmatch(parsed.path)):
                raise ValueError
            return parsed.hostname, parsed.path
        if (parsed.path not in ("", "/") or len(parsed.hostname) > 253
                or not all(_LABEL.fullmatch(label) for label in parsed.hostname.split("."))):
            raise ValueError
        return f"https://{parsed.netloc.lower()}"
    except (TypeError, ValueError):
        logger.debug("_url: handled exception", exc_info=True, extra=STACK_ONLY)
        raise ValueError(code) from None


def _id(value):
    """UUID 문자열 검사 (아니면 INVALID_EVENT)"""
    try:
        if not isinstance(value, str) or len(value) != 36:
            raise ValueError
        return str(uuid.UUID(value))
    except (TypeError, ValueError, AttributeError):
        logger.debug("_id: handled exception", exc_info=True, extra=STACK_ONLY)
        raise DeliveryError("INVALID_EVENT") from None


def _code(value):
    return value if isinstance(value, str) and _CODE.fullmatch(value) else "UNKNOWN"


def _mapping(value):
    if not isinstance(value, dict):
        raise DeliveryError("INVALID_EVENT")
    return value


def _timestamp(value):
    """tz 있는 ISO-8601 시각을 UTC 'Z' 문자열로 (아니면 INVALID_EVENT_TIME)"""
    try:
        if not isinstance(value, str) or len(value) > 40:
            raise ValueError
        stamp = datetime.fromisoformat(value)
        if stamp.tzinfo is None:
            raise ValueError
        return stamp.astimezone(UTC).isoformat().replace("+00:00", "Z")
    except (TypeError, ValueError, OverflowError):
        logger.debug("_timestamp: handled exception", exc_info=True, extra=STACK_ONLY)
        raise DeliveryError("INVALID_EVENT_TIME") from None


def _plain(text):
    return {"type": "plain_text", "text": text, "emoji": False}


def _payload(event, dashboard):
    """탐지 알림·시험 이벤트의 Slack 메시지 (내부 ID와 알려진 코드만 담는다, 그 밖의 이벤트는 None)"""
    event = _mapping(event)
    if type(event.get("schema_version")) is not int or event["schema_version"] != 1:
        raise DeliveryError("INVALID_EVENT")
    event_type = event.get("event_type")
    if not isinstance(event_type, str):
        raise DeliveryError("INVALID_EVENT")
    if event_type not in _ALERTS:
        return None  # 이 목적지는 탐지 알림과 시험 이벤트만 받는다
    title = _ALERTS[event_type]
    event_id, occurred = _id(event.get("event_id")), _timestamp(event.get("occurred_at"))
    lines = [title, f"Event: {event_type}", f"Observed: {occurred}", f"Event ID: {event_id}"]
    if event.get("installation_id") is not None:
        lines.append(f"Installation: {_id(event['installation_id'])}")
    credential_id = None
    if event_type != "siem.test":
        finding = _mapping(event.get("finding"))
        credential = _mapping(event.get("credential"))
        finding_id = _id(finding.get("id"))
        credential_id = _id(finding.get("credential_id"))
        severity = finding.get("severity")
        severity = severity if severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO") else "UNKNOWN"
        lines += [f"Severity: {severity}", f"Issuer: {_code(credential.get('provider'))}",
                  f"Type: {_code(credential.get('credential_type'))}", f"Finding ID: {finding_id}"]
        if event.get("exposure") is not None:
            exposure = _mapping(event["exposure"])
            lines += [f"Found in: {_code(exposure.get('source_type'))}",
                      f"Exposure ID: {_id(exposure.get('id'))}"]
            if exposure.get("source_connection_id") is not None:
                lines.append(f"Source connection: {_id(exposure['source_connection_id'])}")
            line = exposure.get("line_number")
            if type(line) is int and 0 <= line <= 2**31 - 1:
                lines.append(f"Line: {line}")
        lines.append("Detection is an observation, not proof that the credential is valid.")
    summary = "\n".join(lines)
    blocks = [{"type": "section", "text": _plain(summary)}]
    if credential_id:
        blocks.append({"type": "actions", "elements": [{
            "type": "button", "text": _plain("Open finding in CreMore"),
            "url": f"{dashboard}/?view=exposed&id=credential%3A{credential_id}",
            "action_id": "open_finding",
        }]})
    return {"text": summary, "blocks": blocks, "mrkdwn": False, "parse": "none",
            "link_names": False, "unfurl_links": False, "unfurl_media": False}


def _retry_after(value):
    """수신 쪽 Retry-After 힌트를 0~86400초로 제한 (exporter가 영속 available_at에 적용한다)"""
    if not isinstance(value, str) or len(value) > 128:
        return None
    try:
        seconds = float(value)
    except ValueError:
        logger.debug("_retry_after: handled exception", exc_info=True, extra=STACK_ONLY)
        try:
            stamp = parsedate_to_datetime(value)
            if stamp.tzinfo is None:
                return None
            seconds = (stamp - datetime.now(UTC)).total_seconds()
        except (TypeError, ValueError, OverflowError):
            logger.debug("_retry_after: handled exception", exc_info=True, extra=STACK_ONLY)
            return None
    return min(SIEM_RETRY_AFTER_MAX_SECONDS, max(0, math.ceil(seconds))) if math.isfinite(seconds) else None



def _connection(host: str, timeout: float, tls: ssl.SSLContext) -> http.client.HTTPSConnection:
    """
    웹훅 호스트로 가는 HTTPS 연결: 회사 프록시(표준 HTTPS_PROXY·NO_PROXY)가 있으면 그 프록시의 CONNECT 터널로 간다

    프록시는 CONNECT의 호스트 이름만 보고, 웹훅 경로와 본문은 목적지까지 이어진 TLS 안에 있어 프록시나 라이브러리 로그에
    남지 않는다. http:// 프록시만 쓴다(사용자 정보가 있으면 Proxy-Authorization으로 보낸다).

    Args:
        host: 웹훅 호스트 (hooks.slack.com 등)
        timeout: 초
        tls: 목적지 TLS 설정

    Returns:
        http.client.HTTPSConnection: 아직 연결하지 않은 연결
    """
    proxy = urllib.request.getproxies_environment().get("https")
    if not proxy or urllib.request.proxy_bypass_environment(host):
        return http.client.HTTPSConnection(host, timeout=timeout, context=tls)
    parts = urlsplit(proxy if "://" in proxy else f"http://{proxy}")
    if parts.scheme != "http" or not parts.hostname:
        raise DeliveryError("SLACK_PROXY_UNSUPPORTED")
    connection = http.client.HTTPSConnection(parts.hostname, parts.port or 80, timeout=timeout, context=tls)
    headers = {}
    if parts.username is not None:
        user = f"{unquote(parts.username)}:{unquote(parts.password or '')}".encode()
        headers["Proxy-Authorization"] = "Basic " + base64.b64encode(user).decode("ascii")
    connection.set_tunnel(host, 443, headers=headers)
    return connection

class SlackSink:
    """Slack Incoming Webhook 출력 (웹훅 URL은 환경 변수 이름으로만 받는다)"""

    def __init__(self, options: Mapping[str, object]):
        """
        옵션을 검사하고 웹훅 주소·TLS 설정을 준비

        Args:
            options: webhook_url_env·dashboard_base_url·timeout_seconds

        Raises:
            ValueError: SLACK_OPTIONS_INVALID·SLACK_WEBHOOK_ENV_INVALID·SLACK_WEBHOOK_INVALID·SLACK_DASHBOARD_URL_INVALID·
                SLACK_TIMEOUT_INVALID·SLACK_TLS_CONFIGURATION_INVALID
        """
        if (not isinstance(options, Mapping)
                or set(options) - {"webhook_url_env", "dashboard_base_url", "timeout_seconds"}):
            raise ValueError("SLACK_OPTIONS_INVALID")
        name = options.get("webhook_url_env")
        if not isinstance(name, str) or not _ENV.fullmatch(name):
            raise ValueError("SLACK_WEBHOOK_ENV_INVALID")
        self._host, self._path = _url(env_value(name), webhook=True)
        self._dashboard = _url(options.get("dashboard_base_url"))
        timeout = options.get("timeout_seconds", SIEM_SINK_TIMEOUT_SECONDS)
        if type(timeout) not in (int, float) or not 0 < timeout <= SIEM_SINK_MAX_TIMEOUT_SECONDS:
            raise ValueError("SLACK_TIMEOUT_INVALID")
        self._timeout = float(timeout)
        try:
            self._tls = ssl.create_default_context()
            self._tls.minimum_version = ssl.TLSVersion.TLSv1_2
        except (OSError, ValueError):
            logger.warning("__init__: handled exception", exc_info=True, extra=STACK_ONLY)
            raise ValueError("SLACK_TLS_CONFIGURATION_INVALID") from None

    def send(self, event: dict) -> None:
        """
        알림 이벤트 하나를 보냄 (알림 대상이 아닌 이벤트는 보내지 않고 끝낸다)

        응답 본문이 "ok"여야 받아들여진 것이다. 응답 문구는 밖으로 내보내지 않는다.

        Args:
            event: 가린 이벤트

        Raises:
            DeliveryError: INVALID_EVENT·DELIVERY_RATE_LIMITED(Retry-After 반영)·AUTH_FAILED·HTTP_STATUS_REJECTED·
                RESPONSE_TOO_LARGE·INVALID_RESPONSE·DELIVERY_TIMEOUT·HTTP_DELIVERY_FAILED
        """
        # 1. 알림 메시지 만들기 (알림 대상이 아닌 이벤트는 여기서 끝낸다)
        payload = _payload(event, self._dashboard)
        if payload is None:
            return
        body = json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode("ascii")
        if len(body) > MAX_BODY_BYTES:
            raise DeliveryError("INVALID_EVENT")
        connection = response = None
        try:
            # 2. 웹훅 호스트로 연결 (마감까지 남은 시간을 소켓에 계속 걸어 전체를 timeout 안에 끝낸다)
            deadline = time.monotonic() + self._timeout
            connection = _connection(self._host, self._timeout, self._tls)
            connection.set_debuglevel(0)
            connection.connect()
            # getresponse()가 Connection: close를 처리해도 소켓을 붙잡아 둔다(남은 시간을 계속 걸기 위해)
            sock = connection.sock
            self._remaining(sock, deadline)
            connection.request("POST", self._path, body, {
                "Content-Type": "application/json; charset=utf-8", "User-Agent": SIEM_SLACK_USER_AGENT,
            })
            self._remaining(sock, deadline)
            response = connection.getresponse()
            # 3. 클 수 있는 오류 본문을 읽기 전에 상태부터 가른다. 응답 문구는 밖으로 나가지 않는다
            if response.status == 429:
                raise DeliveryError("DELIVERY_RATE_LIMITED",
                                    retry_after_seconds=_retry_after(response.getheader("Retry-After")))
            if response.status in (401, 403):
                raise DeliveryError("AUTH_FAILED")
            if response.status != 200:
                raise DeliveryError("HTTP_STATUS_REJECTED")
            # 4. 응답 본문은 ok여야 한다 (상한을 넘으면 거절)
            chunks = bytearray()
            while True:
                self._remaining(sock, deadline)
                chunk = response.read1(min(1024, MAX_RESPONSE_BYTES + 1 - len(chunks)))
                if not chunk:
                    break
                chunks.extend(chunk)
                if len(chunks) > MAX_RESPONSE_BYTES:
                    raise DeliveryError("RESPONSE_TOO_LARGE")
            if bytes(chunks).strip() != b"ok":
                raise DeliveryError("INVALID_RESPONSE")
        except DeliveryError:
            raise
        except TimeoutError:
            logger.debug("send: handled exception", exc_info=True, extra=STACK_ONLY)
            raise DeliveryError("DELIVERY_TIMEOUT") from None
        except Exception:
            logger.debug("send: handled exception", exc_info=True, extra=STACK_ONLY)
            raise DeliveryError("HTTP_DELIVERY_FAILED") from None
        finally:
            # Connection: close 뒤에는 HTTPResponse가 소켓의 마지막 참조를 가질 수 있다
            for resource in (response, connection):
                if resource is not None:
                    try:
                        resource.close()
                    except Exception as exc:  # 정리 진단 내용(예외 문구)은 로그에 남기지 않는다
                        # 정리 실패가 받아들여진 보내기나 가린 오류를 덮어쓰면 안 된다
                        logger.debug("SlackSink.send: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)

    @staticmethod
    def _remaining(sock, deadline):
        """마감까지 남은 시간을 소켓 제한 시간으로 (지났으면 TimeoutError)"""
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        if sock is not None:
            sock.settimeout(remaining)

    def close(self) -> None:
        """전송마다 연결을 닫으므로 추가로 정리할 자원이 없다.

        Returns:
            None: 별도 동작 없이 반환한다.
        """
        return  # 보내기마다 자기 연결을 닫는다


PROVIDER = SinkProvider(id="slack_alerts", build=SlackSink)
