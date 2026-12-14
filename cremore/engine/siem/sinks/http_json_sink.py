"""
가린 이벤트 하나를 운영자가 설정한 HTTPS 엔드포인트로 POST

1. 엔드포인트에 {event_id}가 있으면 이벤트 ID로 채워, 다시 보낸 이벤트가 같은 문서에 닿게 한다
2. 인증을 붙여 POST한다 (OAuth면 캐시한 액세스 토큰)
3. OAuth 토큰이 401로 거절되면 새로 받아 한 번 더 보낸다
4. 2xx(conflict_is_duplicate면 409도)면 성공, 그 밖은 고정 오류 코드로 실패한다

전용 출력이 없는 SIEM을 위한 일반 HTTPS 경로다. 인증은 다음 중 하나다: ``Bearer``·``ApiKey`` 방식의 토큰(``token_env``),
API 키 헤더(``api_key_header``: Datadog ``DD-API-KEY`` 등), OAuth 2.0 client credentials(``oauth``: RFC 6749 4.4절, 예:
Entra ID를 쓰는 Microsoft Sentinel Logs Ingestion API). ``headers``는 환경 변수에서 읽은 헤더 값을 더한다.
``body: "array"``는 이벤트를 원소 하나짜리 배열로 감싸고(Sentinel), ``query``는 고정 매개변수(``api-version``)를 더하며,
엔드포인트 경로에 ``{event_id}``를 넣으면 다시 보낸 이벤트가 같은 문서에 닿는다(Elasticsearch ``_create/{id}``,
``conflict_is_duplicate``면 409는 첫 시도가 이미 도착했다는 뜻). 비밀은 늘 환경 변수 이름으로만 받는다.
"""

from __future__ import annotations

import logging
import re
import time
from collections.abc import Mapping
from urllib.parse import urlsplit

import httpx

from cremore.config import (
    SIEM_OAUTH_REFRESH_MARGIN_SECONDS,
    SIEM_OAUTH_TIMEOUT_SECONDS,
    env_value,
)
from cremore.engine.siem.sink_contract_model import DeliveryError, SinkProvider
from cremore.engine.siem.sinks.http_delivery_engine import MAX_RESPONSE_BYTES, HTTPSink, json_line
from cremore.utils.http_client import HTTPResponseTooLargeError, bounded_request
from cremore.utils.logger import STACK_ONLY
from cremore.utils.oauth_client import ClientCredentialsGrant

logger = logging.getLogger(__name__)

_ENV = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}\Z")
_HEADER = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}\Z")
_RESERVED = {"host", "content-length", "content-type", "transfer-encoding", "connection", "authorization"}
_QUERY_KEY = re.compile(r"[A-Za-z0-9_.-]{1,64}\Z")
_QUERY_VALUE = re.compile(r"[A-Za-z0-9_.:-]{1,128}\Z")
_PLACEHOLDER = "{event_id}"
_EXTENDED = {"authorization_scheme", "api_key_header", "headers", "oauth", "body", "query", "conflict_is_duplicate"}


def _secret(name: object, code: str) -> str:
    """환경 변수 이름으로 비밀을 읽음 (이름이 틀리면 code, 값이 없거나 형식이 틀리면 SIEM_TOKEN_UNAVAILABLE)"""
    if not isinstance(name, str) or not _ENV.fullmatch(name):
        raise ValueError(code)
    value = env_value(name)
    if not value or len(value) > 8192 or any(not 33 <= ord(c) <= 126 for c in value):
        raise ValueError("SIEM_TOKEN_UNAVAILABLE")
    return value


class OAuthClientCredentials:
    """액세스 토큰을 받아 캐시 (만료 전과 401 뒤에 새로 받는다)"""

    def __init__(self, options: object, *, timeout: float, verify, clock=time.monotonic):
        """
        OAuth 옵션을 검사하고 토큰 요청 클라이언트를 만듦

        Args:
            options: token_url·client_id·client_secret_env·scope·audience·auth_method
            timeout: 요청 제한 시간(초)
            verify: TLS 검증 설정
            clock: 단조 시계 (시험용)

        Raises:
            ValueError: SIEM_OAUTH_INVALID·SIEM_TOKEN_UNAVAILABLE·SIEM_CLIENT_CONFIGURATION_INVALID
        """
        allowed = {"token_url", "client_id", "client_secret_env", "scope", "audience", "auth_method"}
        if not isinstance(options, Mapping) or set(options) - allowed:
            raise ValueError("SIEM_OAUTH_INVALID")
        secret = _secret(options.get("client_secret_env"), "SIEM_OAUTH_INVALID")
        try:
            self._grant = ClientCredentialsGrant(
                token_url=options.get("token_url"), client_id=options.get("client_id"), client_secret=secret,
                scope=options.get("scope"), audience=options.get("audience"),
                auth_method=options.get("auth_method", "client_secret_post"))
        except ValueError:
            logger.debug("__init__: handled exception", exc_info=True, extra=STACK_ONLY)
            raise ValueError("SIEM_OAUTH_INVALID") from None
        self._clock, self._token, self._valid_until = clock, "", 0.0
        try:
            # 회사 프록시는 표준 HTTPS_PROXY·NO_PROXY를 따른다(전송 클라이언트와 같다)
            self._client = httpx.Client(timeout=timeout, verify=verify, follow_redirects=False)
        except Exception:
            logger.debug("__init__: handled exception", exc_info=True, extra=STACK_ONLY)
            raise ValueError("SIEM_CLIENT_CONFIGURATION_INVALID") from None

    def invalidate(self) -> None:
        """캐시한 토큰을 버림 (다음 token()이 새로 받는다)"""
        self._token, self._valid_until = "", 0.0

    def token(self) -> str:
        """
        캐시한 토큰, 만료가 가까우면 새로 받음 (수명의 절반과 60초 중 작은 만큼 일찍)

        Returns:
            str: 액세스 토큰

        Raises:
            DeliveryError: OAUTH_TOKEN_FAILED
        """
        now = self._clock()
        if self._token and now < self._valid_until:
            return self._token
        try:
            token, lifetime = self._grant.fetch(self._client)
        except ValueError:
            logger.debug("token: handled exception", exc_info=True, extra=STACK_ONLY)
            raise DeliveryError("OAUTH_TOKEN_FAILED") from None
        self._token = token
        self._valid_until = now + lifetime - min(SIEM_OAUTH_REFRESH_MARGIN_SECONDS, lifetime / 2)
        return token

    def close(self) -> None:
        """토큰 요청 클라이언트를 닫음 (실패하면 SINK_CLOSE_FAILED)"""
        try:
            self._client.close()
        except Exception:
            logger.debug("close: handled exception", exc_info=True, extra=STACK_ONLY)
            raise DeliveryError("SINK_CLOSE_FAILED") from None


class HttpJsonSink(HTTPSink):
    """일반 HTTPS JSON 출력 (http_json)"""

    def __init__(self, options):
        """
        옵션을 모두 검사한 뒤 클라이언트를 만듦

        Args:
            options: HTTPSink 옵션과 authorization_scheme·api_key_header·headers·oauth·body·query·conflict_is_duplicate

        Raises:
            ValueError: SIEM_OPTIONS_INVALID·SIEM_ENDPOINT_INVALID·SIEM_AUTHENTICATION_AMBIGUOUS·
                SIEM_AUTHORIZATION_SCHEME_INVALID·SIEM_API_KEY_HEADER_INVALID·SIEM_HEADERS_INVALID·SIEM_QUERY_INVALID·
                SIEM_BODY_INVALID·SIEM_CONFLICT_OPTION_INVALID·SIEM_OAUTH_INVALID 등
        """
        if not isinstance(options, Mapping) or not options:
            raise ValueError("SIEM_OPTIONS_INVALID")
        base = {key: value for key, value in options.items() if key not in _EXTENDED}
        endpoint = base.get("endpoint")
        self._templated = isinstance(endpoint, str) and _PLACEHOLDER in endpoint
        if self._templated:
            if endpoint.count(_PLACEHOLDER) != 1 or _PLACEHOLDER not in urlsplit(endpoint).path:
                raise ValueError("SIEM_ENDPOINT_INVALID")
            base["endpoint"] = endpoint.replace(_PLACEHOLDER, "00000000-0000-4000-8000-000000000000")
        auth = [key for key in ("token_env", "api_key_header", "oauth") if key in options]
        if len(auth) > 1:
            raise ValueError("SIEM_AUTHENTICATION_AMBIGUOUS")
        scheme = options.get("authorization_scheme", "Bearer")
        if scheme not in ("Bearer", "ApiKey") or (scheme == "ApiKey" and "token_env" not in options):
            # ApiKey는 Elasticsearch의 "Authorization: ApiKey <base64 id:key>"다
            raise ValueError("SIEM_AUTHORIZATION_SCHEME_INVALID")
        # 클라이언트를 만들기 전에 옵션을 모두 검사하므로 거절된 설정은 연결을 열지 않는다
        headers = {}
        if "api_key_header" in options:
            spec = options["api_key_header"]
            if not isinstance(spec, Mapping) or set(spec) != {"name", "value_env"}:
                raise ValueError("SIEM_API_KEY_HEADER_INVALID")
            headers[self._header_name(spec["name"])] = _secret(spec["value_env"], "SIEM_API_KEY_HEADER_INVALID")
        extra = options.get("headers", {})
        if not isinstance(extra, Mapping) or len(extra) > 8:
            raise ValueError("SIEM_HEADERS_INVALID")
        for name, spec in extra.items():
            if not isinstance(spec, Mapping) or set(spec) != {"value_env"}:
                raise ValueError("SIEM_HEADERS_INVALID")
            key = self._header_name(name)
            if key.lower() in {item.lower() for item in headers}:
                raise ValueError("SIEM_HEADERS_INVALID")
            headers[key] = _secret(spec["value_env"], "SIEM_HEADERS_INVALID")
        query = options.get("query", {})
        if (not isinstance(query, Mapping) or len(query) > 8
                or any(not isinstance(k, str) or not _QUERY_KEY.fullmatch(k) or not isinstance(v, str)
                       or not _QUERY_VALUE.fullmatch(v) for k, v in query.items())):
            raise ValueError("SIEM_QUERY_INVALID")
        body = options.get("body", "object")
        if body not in ("object", "array"):
            raise ValueError("SIEM_BODY_INVALID")
        conflict = options.get("conflict_is_duplicate", False)
        if type(conflict) is not bool or (conflict and not self._templated):
            # 경로가 이벤트를 가리킬 때만 충돌(409)이 "이미 전달됨"이라는 뜻이 된다
            raise ValueError("SIEM_CONFLICT_OPTION_INVALID")
        super().__init__(base, scheme=scheme)
        self._template = endpoint if self._templated else None
        self._client.headers.update(headers)
        self._query, self._array, self._conflict = dict(query), body == "array", conflict
        self._oauth = None
        if "oauth" in options:
            try:
                self._oauth = OAuthClientCredentials(options["oauth"], timeout=self._client.timeout.read or SIEM_OAUTH_TIMEOUT_SECONDS,
                                                     verify=True)
            except ValueError:
                self._client.close()
                raise

    @staticmethod
    def _header_name(name) -> str:
        """헤더 이름 검사 (토큰 문자만, 예약 헤더는 거절)"""
        if not isinstance(name, str) or not _HEADER.fullmatch(name) or name.lower() in _RESERVED:
            raise ValueError("SIEM_HEADERS_INVALID")
        return name

    def send(self, event: dict) -> None:
        """
        이벤트 하나를 보냄 (OAuth 토큰이 401로 거절되면 한 번 새로 받아 다시 보낸다)

        Args:
            event: 가린 이벤트

        Raises:
            DeliveryError: INVALID_EVENT·AUTH_FAILED·HTTP_STATUS_REJECTED·RESPONSE_TOO_LARGE·HTTP_DELIVERY_FAILED·
                OAUTH_TOKEN_FAILED
        """
        # 1. 엔드포인트의 {event_id} 채우기
        url = self._endpoint
        if self._templated:
            identifier = str(event.get("event_id", ""))
            if not re.fullmatch(r"[0-9a-f-]{36}", identifier):
                raise DeliveryError("INVALID_EVENT")
            url = self._template.replace(_PLACEHOLDER, identifier)
        payload = [event] if self._array else event
        # 2. 인증을 붙여 POST (OAuth 토큰이 401로 거절되면 한 번만 새로 받아 다시 보낸다)
        for attempt in (1, 2):
            headers = {"Authorization": "Bearer " + self._oauth.token()} if self._oauth else None
            response = self._send(url, payload, headers)
            if response.status_code == 401 and self._oauth and attempt == 1:
                # 3. 폐기됐거나 바뀐 토큰: 한 번 더 받는다
                self._oauth.invalidate()
                continue
            # 4. 2xx(또는 이미 도착한 409)면 성공, 그 밖은 고정 코드로 실패
            if 200 <= response.status_code < 300 or (self._conflict and response.status_code == 409):
                return
            if response.status_code in (401, 403):
                raise DeliveryError("AUTH_FAILED")
            raise DeliveryError("HTTP_STATUS_REJECTED")

    def _send(self, url, payload, headers):
        """POST 하나 (전송 오류는 고정 코드로만 알린다)"""
        body = json_line(payload).encode("ascii")
        try:
            return bounded_request(self._client, "POST", url, content=body, params=self._query or None,
                                   headers=headers, max_response_bytes=MAX_RESPONSE_BYTES, retry_429=False)
        except HTTPResponseTooLargeError:
            logger.debug("_send: handled exception", exc_info=True, extra=STACK_ONLY)
            raise DeliveryError("RESPONSE_TOO_LARGE") from None
        except Exception:
            logger.debug("_send: handled exception", exc_info=True, extra=STACK_ONLY)
            raise DeliveryError("HTTP_DELIVERY_FAILED") from None

    def close(self) -> None:
        """HTTP·OAuth 클라이언트를 닫음"""
        try:
            super().close()
        finally:
            if self._oauth is not None:
                self._oauth.close()


PROVIDER = SinkProvider(id="http_json", build=HttpJsonSink)
