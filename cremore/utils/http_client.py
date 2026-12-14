"""
SaaS·클라우드 응답을 버퍼에 담거나 해석하기 전에 크기를 제한하는 HTTP 요청

1. 본문을 상한까지만 읽는다.
2. 읽기 전용 호출만 제한된 예산 안에서 다시 시도한다.
3. SaaS·클라우드별 사용량 헤더는 호출자가 지정하고, 본문은 로그에 보관하지 않는다.
"""

from __future__ import annotations

import json
import logging
import math
import os
import ssl
import time
from collections.abc import Callable
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime

import httpx

from cremore.config import (
    HTTP_MAX_RESPONSE_BYTES,
    HTTP_READ_CHUNK_BYTES,
    HTTP_RETRY_ATTEMPTS,
    HTTP_RETRY_BACKOFF_BASE,
    HTTP_RETRY_BUDGET_SECONDS,
)
from cremore.config import HTTP_PACED_ATTEMPTS as PACED_ATTEMPTS
from cremore.config import HTTP_PACED_COOLDOWN_SECONDS as PACED_COOLDOWN

logger = logging.getLogger(__name__)

DEFAULT_MAX_RESPONSE_BYTES = HTTP_MAX_RESPONSE_BYTES
# 잠시 쓸 수 없는 게이트웨이·서비스: 읽기만 다시 보낸다
_SERVER_BUSY = frozenset({502, 503, 504})


def _trusted(options: dict) -> dict:
    """기본 신뢰(verify 생략·True)면 SSL_CERT_FILE 묶음을 쓴다 — trust_env=False 클라이언트도 회사 CA(cremore.utils.extra_ca)를 믿는다"""
    bundle = os.environ.get("SSL_CERT_FILE", "")
    if options.get("verify", True) is True and bundle and os.path.isfile(bundle):
        options["verify"] = ssl.create_default_context(cafile=bundle)
    return options


def create_client(**options):
    """호출자가 정한 제한으로 HTTP 클라이언트를 만든다.

    Args:
        **options: httpx.Client 인자. 생략한 값은 라이브러리 기본값을 유지한다(기본 신뢰는 SSL_CERT_FILE 묶음).

    Returns:
        httpx.Client: 호출자가 닫아야 하는 클라이언트.
    """
    return httpx.Client(**_trusted(options))


class HTTPDestinationBlockedError(ValueError):
    """The URL resolved to an address that this request is not allowed to contact."""


class HTTPDestinationUnresolvedError(ValueError):
    """The URL had no usable DNS address."""


def pinned_request(method: str, url: str, *, allowed_hosts=None, allow_internal=False, headers=None,
                   max_response_bytes=65536, verify=True, client=None, **kwargs):
    """HTTPS 원천의 모든 주소를 검사하고 연결 IP를 고정한다. Host·TLS 이름은 원래 이름을 쓴다."""

    from cremore.utils.https_url import https_origin
    from cremore.utils.network_addresses import addresses_of, allowed

    _, host, port = https_origin(url)
    if allowed_hosts is not None and host not in {h.lower() for h in allowed_hosts}:
        raise ValueError("HOST_NOT_ALLOWED")
    addresses = addresses_of(host)
    if not addresses:
        raise HTTPDestinationUnresolvedError("DESTINATION_UNRESOLVED")
    if allowed(addresses, allow_internal=allow_internal) is None:
        raise HTTPDestinationBlockedError("DESTINATION_ADDRESS_BLOCKED")
    target = httpx.URL(url).copy_with(host=min(addresses))
    authority = ("[" + host + "]" if ":" in host else host) + (":" + str(port) if port != 443 else "")
    # 수신자 확인에 쓸 Host는 호출자가 바꿀 수 없다. 프록시에도 확인한 IP만 전달한다.
    given = {k: v for k, v in (headers or {}).items() if k.lower() != "host"}
    options = {**kwargs, "max_response_bytes": max_response_bytes, "headers": {**given, "Host": authority},
               "extensions": {"sni_hostname": host}, "follow_redirects": False}
    if client is not None:
        return bounded_request(client, method, target, **options)
    with create_client(timeout=5.0, follow_redirects=False, verify=verify) as own:
        return bounded_request(own, method, target, **options)


# 응답이 바이트 한도(max_response_bytes)를 넘음: 본문을 더 읽지 않고 호출한 쪽이 고정 코드로 바꾼다
class HTTPResponseTooLargeError(RuntimeError):
    pass


class _BufferedResponse:
    """
    스트림으로 읽은 응답을 크기 제한 안에서 담은 응답(status_code·headers·text·content)

    Args:
        status_code: HTTP 상태 코드
        headers: 응답 머리글
        body: 한도 안에서 읽은 본문 바이트
        encoding: 본문 문자 집합 (모르는 문자 집합이면 utf-8로 읽는다)
    """

    def __init__(self, status_code: int, headers, body: bytes, encoding: str = "utf-8") -> None:
        self.status_code = status_code
        self.headers = headers
        try:
            self.text = body.decode(encoding or "utf-8", "replace")
        except (LookupError, UnicodeError):  # 모르는 charset, 또는 "replace"를 거절하는 charset(idna)
            self.text = body.decode("utf-8", "replace")
        self.content = body

    def json(self):
        """
        본문을 JSON으로 읽음

        Returns:
            파싱한 JSON 값, 본문이 JSON이 아니면 ValueError
        """
        return json.loads(self.content)


def bounded_request(
    client,
    method: str,
    url: str,
    *,
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    retry_429: bool = False,
    before_attempt: Callable[[], None] | None = None,
    pacer=None,
    quota_headers: tuple[str, str] | None = None,
    **kwargs,
):
    """
    응답 바이트를 제한하고, 명시적으로 읽기 전용인 호출은 다시 시도

    시도는 세 번까지, 재시도 대기는 시도 시간까지 합쳐 10초까지다: 남은 시간보다 긴 대기면 그 응답을 그대로
    돌려준다. 429는 다시 시도하고, GET은 502/503/504와 사용량 제한(Retry-After가 있는 403, 또는
    호출자가 지정한 남은 횟수 0·초기화 시각 헤더)도 다시 시도한다. 응답 본문은 보관하지 않는다. 호출한 쪽의
    요청 예산은 시도마다 먼저 차감한다.

    ``pacer``를 넘긴 호출은 시도마다 차례를 기다린다.
    그 GET이 rate limit에 걸리면 여기서 잠들지 않고 pacer에 요구된 대기를 걸어, 그 자격증명의 모든 리더·프로세스가
    요청 guard를 확인하며 기다리게 하고, 대기 합계가 PACED_COOLDOWN초 안이면 GET을 다시 시도한다. 차례·대기 시간은
    10초에 세지 않는다. 기다리면 안 되는 pacer(``waits`` False, 변경 피드의 NoWaitPacer)를 위해서는 잠들지 않는다:
    다시 시도할 응답은 그 ``defer``로 요청을 끝내며, rate limit이면 모든 스캔에 요구된 대기를(없으면 0) 걸고, 아니면
    바쁜 서버(502/503/504)로 알려 호출한 쪽이 rate limit과 구별하게 한다.

    Args:
        client: HTTP 클라이언트 (stream이 있으면 스트림으로 읽는다)
        method: HTTP 메서드
        url: 주소
        max_response_bytes: 응답 크기 상한 (넘으면 HTTPResponseTooLargeError)
        retry_429: 다시 시도할지
        before_attempt: 시도마다 먼저 부를 함수 (예: 요청 예산 차감)
        pacer: acquire·defer로 요청 차례와 대기를 관리하는 객체
        quota_headers: SaaS·클라우드가 쓰는 (남은 횟수, 초기화 epoch 초) 헤더 이름. 없으면 표준 재시도 헤더만 쓴다.
        **kwargs: 클라이언트 요청 인자

    Returns:
        응답 (스트림으로 읽었으면 _BufferedResponse)
    """

    if max_response_bytes <= 0:
        raise ValueError("max_response_bytes must be positive")

    started, paced, cooled = time.monotonic(), 0.0, 0.0
    attempts = (PACED_ATTEMPTS if pacer is not None else HTTP_RETRY_ATTEMPTS) if retry_429 else 1
    for attempt in range(attempts):
        if pacer is not None:
            began = time.monotonic()
            pacer.acquire()
            paced += time.monotonic() - began
        if before_attempt is not None:
            before_attempt()
        response = _request_once(client, method, url, max_response_bytes, **kwargs)
        if not retry_429 or not _retryable(method, response, quota_headers) or attempt == attempts - 1:
            return response
        delay = _retry_delay(response, attempt, quota_headers)
        limited = pacer is not None and method.upper() == "GET" and _rate_limited(response, quota_headers)
        if not getattr(pacer, "waits", True):
            _close(response)
            pacer.defer(delay if limited and delay <= PACED_COOLDOWN else 0.0, busy=not _rate_limited(response, quota_headers))
            return response
        if limited:
            if cooled + delay > PACED_COOLDOWN:
                return response
            _close(response)
            pacer.defer(delay)
            cooled += delay
            continue
        if delay > HTTP_RETRY_BUDGET_SECONDS - (time.monotonic() - started - paced):
            return response
        _close(response)
        time.sleep(delay)


def _header(headers, name: str):
    """소문자 이름으로 찾은 응답 머리글(httpx 머리글은 대소문자를 무시하지만 일반 dict는 아닐 수 있다)"""
    value = headers.get(name)
    if value is None and isinstance(headers, dict):
        value = next((v for k, v in headers.items() if isinstance(k, str) and k.lower() == name), None)
    return value


def _exhausted(headers, quota_headers) -> bool:
    """호출자가 지정한 사용량을 다 썼는지(남은 횟수 0, 초기화 시각 있음)"""
    if quota_headers is None:
        return False
    remaining = _header(headers, quota_headers[0])
    return str(remaining).strip() == "0" and _header(headers, quota_headers[1]) is not None


def _rate_limited(response, quota_headers) -> bool:
    """rate limit 응답인지(429, 또는 Retry-After·소진 표시가 있는 403)"""
    status = getattr(response, "status_code", 200)
    headers = getattr(response, "headers", None) or {}
    return status == 429 or (status == 403 and (_header(headers, "retry-after") is not None or _exhausted(headers, quota_headers)))


def rate_limit_wait(response, quota_headers: tuple[str, str] | None = None) -> float | None:
    """
    rate limit 응답(429, Retry-After·소진 표시가 있는 403)이면 다시 보낼 때까지 기다릴 초(Retry-After, 지정된 초기화 시각, 없으면 지수
    대기의 첫 값), 아니면 None

    Args:
        response: 응답
        quota_headers: SaaS·클라우드가 쓰는 (남은 횟수, 초기화 epoch 초) 헤더 이름
    """
    return _retry_delay(response, 0, quota_headers) if _rate_limited(response, quota_headers) else None


def _retryable(method: str, response, quota_headers) -> bool:
    """다시 시도할 응답인지"""
    if getattr(response, "status_code", 200) == 429:
        return True
    if method.upper() != "GET":
        return False  # 서버가 이미 적용했을 수 있는 쓰기는 두 번 보내지 않는다
    return getattr(response, "status_code", 200) in _SERVER_BUSY or _rate_limited(response, quota_headers)


def _retry_delay(response, attempt: int, quota_headers) -> float:
    """다음 시도까지 기다릴 초: Retry-After, 지정된 초기화 시각, 없으면 지수 대기"""
    headers = getattr(response, "headers", {}) or {}
    value = _header(headers, "retry-after")
    if value is None and _exhausted(headers, quota_headers):
        # 지정된 epoch 초에 사용량 한도가 다시 찬다.
        value = _header(headers, quota_headers[1])
        try:
            delay = float(value) - time.time()
        except (TypeError, ValueError):
            delay = float(HTTP_RETRY_BACKOFF_BASE ** attempt)
    else:
        try:
            delay = float(value)
        except (TypeError, ValueError):
            try:
                when = parsedate_to_datetime(value)
                if when.tzinfo is None:
                    when = when.replace(tzinfo=UTC)
                delay = (when - datetime.now(UTC)).total_seconds()
            except (TypeError, ValueError, OverflowError):
                delay = float(HTTP_RETRY_BACKOFF_BASE ** attempt)
    # NaN·무한대가 sleep에 닿으면 안 된다. 지나치게 긴 대기는 응답을 그대로 돌려주게 한다
    return max(0.0, delay) if not math.isnan(delay) else float(HTTP_RETRY_BACKOFF_BASE ** attempt)


def _close(response) -> None:
    """응답을 닫음(close가 있을 때)"""
    close = getattr(response, "close", None)
    if callable(close):
        close()


def _request_once(client, method: str, url: str, max_response_bytes: int, **kwargs):
    """요청 한 번: 스트림이면 크기를 세며 읽고, 아니면 Content-Length와 본문 크기를 확인"""

    stream = getattr(client, "stream", None)
    if callable(stream):
        with stream(method, url, **kwargs) as response:
            _check_content_length(response, max_response_bytes)
            body = bytearray()
            for chunk in response.iter_bytes(chunk_size=HTTP_READ_CHUNK_BYTES):
                if len(chunk) > max_response_bytes - len(body):
                    raise HTTPResponseTooLargeError("provider response exceeds byte limit")
                body.extend(chunk)
            return _BufferedResponse(
                response.status_code,
                response.headers,
                bytes(body),
                getattr(response, "encoding", None) or "utf-8",
            )

    call = getattr(client, method.lower(), None)
    response = call(url, **kwargs) if callable(call) else client.request(method, url, **kwargs)
    try:
        _check_content_length(response, max_response_bytes)
        try:
            content = response.content
        except (AttributeError, RuntimeError):
            content = None
        if isinstance(content, (bytes, bytearray)) and len(content) > max_response_bytes:
            raise HTTPResponseTooLargeError("provider response exceeds byte limit")
    except Exception:
        _close(response)
        raise
    return response


def _check_content_length(response, limit: int) -> None:
    """Content-Length가 한도를 넘으면 HTTPResponseTooLargeError"""
    try:
        value = (getattr(response, "headers", {}) or {}).get("content-length")
        if value is not None and int(value) > limit:
            raise HTTPResponseTooLargeError("provider response exceeds byte limit")
    except (TypeError, ValueError) as exc:
        logger.debug("_check_content_length: %s ignored", type(exc).__name__, exc_info=True)
