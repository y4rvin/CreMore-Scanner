"""
운영자가 설정한 SIEM 엔드포인트로 보내는 제한된 HTTPS 전달 (HTTP 출력들의 공통 바탕)
"""

from __future__ import annotations

import json
import logging
import re
import ssl
from collections.abc import Mapping
from datetime import datetime
from urllib.parse import urlsplit

import httpx

from cremore.config import (
    SIEM_HTTP_MAX_RESPONSE_BYTES,
    SIEM_SINK_MAX_TIMEOUT_SECONDS,
    SIEM_SINK_TIMEOUT_SECONDS,
    env_value,
)
from cremore.engine.siem.sink_contract_model import DeliveryError
from cremore.utils.http_client import HTTPResponseTooLargeError, bounded_request
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

MAX_RESPONSE_BYTES = SIEM_HTTP_MAX_RESPONSE_BYTES
_OPTIONS = {"endpoint", "token_env", "timeout_seconds", "ca_file"}
_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}\Z")


def json_line(value: object) -> str:
    """
    값을 한 줄 ASCII JSON으로

    Args:
        value: 이벤트 등

    Returns:
        str: 한 줄 JSON

    Raises:
        DeliveryError: INVALID_EVENT (NaN이나 직렬화할 수 없는 값)
    """
    try:
        return json.dumps(value, ensure_ascii=True, allow_nan=False, separators=(",", ":"))
    except (TypeError, ValueError, RecursionError):
        logger.debug("json_line: handled exception", exc_info=True, extra=STACK_ONLY)
        raise DeliveryError("INVALID_EVENT") from None


def event_time(event: dict) -> datetime:
    """
    이벤트의 occurred_at을 tz 있는 시각으로

    Args:
        event: 이벤트

    Returns:
        datetime: 발생 시각

    Raises:
        DeliveryError: INVALID_EVENT_TIME (없거나 tz 없는 시각)
    """
    try:
        value = event["occurred_at"]
        if not isinstance(value, str):
            raise TypeError
        parsed = datetime.fromisoformat(value)
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValueError
        return parsed
    except (KeyError, TypeError, ValueError, OverflowError):
        logger.debug("event_time: handled exception", exc_info=True, extra=STACK_ONLY)
        raise DeliveryError("INVALID_EVENT_TIME") from None


def _endpoint(value: object, required_path: str | None) -> str:
    """https 엔드포인트 검사 (계정 정보·쿼리·조각·공백·제어 문자 없음, required_path가 있으면 경로도 같아야 한다)"""
    try:
        if not isinstance(value, str) or any(
            char.isspace() or ord(char) < 32 or 127 <= ord(char) <= 159 for char in value
        ) or any(char in value for char in "\\?#"):
            raise ValueError
        parsed = urlsplit(value)
        if (parsed.scheme != "https" or not parsed.hostname
                or parsed.username is not None or parsed.password is not None
                or (parsed.port is not None and not 1 <= parsed.port <= 65535)
                or (required_path is not None and parsed.path != required_path)):
            raise ValueError
        httpx.URL(value)
        return value
    except (TypeError, ValueError, httpx.InvalidURL):
        logger.debug("_endpoint: handled exception", exc_info=True, extra=STACK_ONLY)
        raise ValueError("SIEM_ENDPOINT_INVALID") from None


class HTTPSink:
    """HTTPS JSON 출력의 공통 바탕 (리디렉션을 따르지 않고, 회사 프록시는 표준 HTTPS_PROXY·NO_PROXY를 따르는 클라이언트)"""

    def __init__(self, options: Mapping[str, object], *, scheme: str = "Bearer",
                 require_token: bool = False, required_path: str | None = None,
                 allow_scheme: bool = False):
        """
        옵션을 검사하고 HTTP 클라이언트를 만듦 (토큰은 환경 변수 이름으로만 받는다)

        Args:
            options: 출력 옵션 (endpoint·token_env·timeout_seconds·ca_file, allow_scheme이면 authorization_scheme)
            scheme: Authorization 방식 (예: 'Bearer', 'Splunk')
            require_token: 토큰이 꼭 있어야 하는지
            required_path: 엔드포인트가 가져야 할 경로
            allow_scheme: authorization_scheme 옵션을 받을지 (Bearer만 허용)

        Raises:
            ValueError: SIEM_OPTIONS_INVALID·SIEM_ENDPOINT_INVALID·SIEM_TIMEOUT_INVALID·SIEM_TOKEN_ENV_INVALID·
                SIEM_TOKEN_UNAVAILABLE·SIEM_CA_INVALID·SIEM_CLIENT_CONFIGURATION_INVALID 등
        """
        allowed = _OPTIONS | ({"authorization_scheme"} if allow_scheme else set())
        if not isinstance(options, Mapping) or set(options) - allowed:
            raise ValueError("SIEM_OPTIONS_INVALID")
        if allow_scheme and options.get("authorization_scheme", "Bearer") != "Bearer":
            raise ValueError("SIEM_AUTHORIZATION_SCHEME_INVALID")
        self._endpoint = _endpoint(options.get("endpoint"), required_path)
        timeout = options.get("timeout_seconds", SIEM_SINK_TIMEOUT_SECONDS)
        if (isinstance(timeout, bool) or not isinstance(timeout, (int, float))
                or not 0 < timeout <= SIEM_SINK_MAX_TIMEOUT_SECONDS):
            raise ValueError("SIEM_TIMEOUT_INVALID")

        headers = {"Content-Type": "application/json"}
        if require_token or "token_env" in options:
            name = options.get("token_env")
            if not isinstance(name, str) or not _ENV_NAME.fullmatch(name):
                raise ValueError("SIEM_TOKEN_ENV_INVALID")
            token = env_value(name)
            if not token or len(token) > 8192 or any(not 33 <= ord(c) <= 126 for c in token):
                raise ValueError("SIEM_TOKEN_UNAVAILABLE")
            headers["Authorization"] = f"{scheme} {token}"

        verify: bool | ssl.SSLContext = True
        if "ca_file" in options:
            ca_file = options["ca_file"]
            if (not isinstance(ca_file, str) or not ca_file
                    or any(ord(c) < 32 or ord(c) == 127 for c in ca_file)):
                raise ValueError("SIEM_CA_INVALID")
            try:
                verify = ssl.create_default_context(cafile=ca_file)
            except (OSError, ValueError):
                logger.warning("__init__: handled exception", exc_info=True, extra=STACK_ONLY)
                raise ValueError("SIEM_CA_INVALID") from None
        try:
            # 프록시는 CONNECT로 지나가 TLS가 목적지까지 이어진다. SSL_CERT_FILE도 따른다(ca_file을 주면 그쪽)
            self._client = httpx.Client(headers=headers, timeout=float(timeout), verify=verify,
                                        follow_redirects=False)
        except Exception:
            logger.debug("__init__: handled exception", exc_info=True, extra=STACK_ONLY)
            raise ValueError("SIEM_CLIENT_CONFIGURATION_INVALID") from None

    def _post(self, payload: object, *, status: int | None = None):
        """payload를 POST (기대 상태가 아니면 401·403은 AUTH_FAILED, 그 밖은 HTTP_STATUS_REJECTED)"""
        body = json_line(payload).encode("ascii")
        try:
            response = bounded_request(self._client, "POST", self._endpoint, content=body,
                                       max_response_bytes=MAX_RESPONSE_BYTES, retry_429=False)
            accepted = response.status_code == status if status is not None else 200 <= response.status_code < 300
            if not accepted:
                # 거절된 자격증명에는 따로 코드를 줘서, 운영자가 수신 쪽을 살피지 않고 토큰을 바꾸면 된다는 것을 알게 한다
                raise DeliveryError("AUTH_FAILED" if response.status_code in (401, 403) else "HTTP_STATUS_REJECTED")
            return response
        except DeliveryError:
            raise
        except HTTPResponseTooLargeError:
            logger.debug("_post: handled exception", exc_info=True, extra=STACK_ONLY)
            raise DeliveryError("RESPONSE_TOO_LARGE") from None
        except Exception:
            logger.debug("_post: handled exception", exc_info=True, extra=STACK_ONLY)
            raise DeliveryError("HTTP_DELIVERY_FAILED") from None

    def close(self) -> None:
        """
        HTTP 클라이언트를 닫음

        Raises:
            DeliveryError: SINK_CLOSE_FAILED
        """
        try:
            self._client.close()
        except Exception:
            logger.debug("close: handled exception", exc_info=True, extra=STACK_ONLY)
            raise DeliveryError("SINK_CLOSE_FAILED") from None
