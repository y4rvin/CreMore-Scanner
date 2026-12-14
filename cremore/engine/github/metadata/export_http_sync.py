"""
비동기 export API와, 자격증명 없이 주소를 고정해 받는 CSV 다운로드

1. create: export 생성 요청을 정확히 한 번 보냄 (호출자가 먼저 그 요청을 영구히 예약한다)
2. poll: 준비될 때까지 상태를 묻고, 302면 일시적인 다운로드 위치를 받음
3. download: DNS를 고정하고 TLS를 검증하며 자격증명을 넘기지 않고, 크기·시간 한도 안에서 조각으로 받음. 회사 송신 프록시(HTTPS_PROXY,
   NO_PROXY에 들지 않은 주소)가 있으면 그 프록시로 CONNECT <이름>:443을 연다 — 이름을 풀 수 있으면 공인 주소인지 먼저 보고, 풀지 못하는
   망이면 그 판정을 프록시에 맡긴다
"""

from __future__ import annotations

import http.client
import ipaddress
import logging
import ssl
import time
from contextlib import contextmanager
from urllib.parse import urljoin, urlsplit

import httpx

from cremore.config import (
    GITHUB_COVERAGE_USER_AGENT,
    GITHUB_DOWNLOAD_REDIRECT_ATTEMPTS,
    GITHUB_EXPORT_MIN_TIMEOUT_SECONDS,
    GITHUB_EXPORT_RETRY_SECONDS,
)
from cremore.config import GITHUB_EXPORT_DOWNLOAD_SECONDS as MAX_DOWNLOAD_SECONDS
from cremore.engine.github.metadata.endpoint_checker import inventory_flags
from cremore.engine.github.metadata.export_csv_engine import (
    MAX_EXPORT_BYTES,
    ExportError,
    export_id,
    timestamp,
)
from cremore.engine.github.metadata.metadata_http_sync import SourceError
from cremore.utils.logger import STACK_ONLY
from cremore.utils.network_addresses import PUBLIC, allowed

logger = logging.getLogger(__name__)

# 문서화된 값: pending·queued·started (준비되면 302, 아니면 오류)
_PENDING = {"queued", "pending", "started", "processing", "in_progress", "generating"}


def _payload(response):
    """응답 본문의 JSON 객체 (아니면 ExportError)"""
    try:
        data = response.json()
    except ValueError:
        logger.debug("_payload: operation could not complete", exc_info=True, extra=STACK_ONLY)
        raise ExportError("github_export_invalid_response") from None
    if not isinstance(data, dict):
        raise ExportError("github_export_invalid_response")
    return data


# 1. export 생성
def create(transport, bearer):
    """
    Enterprise 자격증명 export를 정확히 한 번 만듦

    호출자는 부르기 전에 이 요청을 영구히 예약해야 한다.

    Args:
        transport: 메타데이터 HTTP transport (enterprise·response)
        bearer: 요청 bearer

    Returns:
        dict: export_id·stage(queued)·as_of·warnings
    """
    response, headers = transport.response("POST",
        f"/enterprises/{transport.enterprise}/credentials/exports", bearer, json={}, export=True)
    if response.status_code != 202:
        raise ExportError("github_export_creation_unconfirmed")
    data = _payload(response)
    if data.get("status") not in _PENDING:
        raise ExportError("github_export_creation_unconfirmed")
    warnings, _generated = inventory_flags(headers)
    return {"export_id": export_id(data.get("export_id")), "stage": "queued",
            "as_of": _as_of(data.get("as_of")), "warnings": warnings}


def _as_of(value):
    # 문서상 "string 또는 null"이다. 나중 poll이 알려 줄 수 있다
    return None if value is None else timestamp(value)


# 2. 준비될 때까지 상태 확인
def poll(transport, bearer, state):
    """
    export 상태를 한 번 물음

    as_of가 처음 보이면 state에 남기고, 나중에 바뀌면 스냅샷이 바뀐 것으로 거절한다.

    Args:
        transport: 메타데이터 HTTP transport
        bearer: 요청 bearer
        state: export 상태 (export_id·as_of)

    Returns:
        str | None: 준비됐으면 일시적인 다운로드 위치, 아직이면 None
    """
    response, headers = transport.response("GET",
        f"/enterprises/{transport.enterprise}/credentials/exports/{export_id(state['export_id'])}", bearer, export=True)
    if response.status_code == 302:
        location = headers.get("location")
        if not isinstance(location, str) or not location:
            raise ExportError("github_export_missing_download")
        # 이 일시적인 위치는 download()에만 넘기고 checkpoint·기록·작업 결과·진단·공개 응답에는 넣지 않는다
        return location
    if response.status_code != 200:
        raise ExportError("github_export_invalid_response")
    data = _payload(response)
    if export_id(data.get("export_id")) != state["export_id"]:
        raise ExportError("github_export_identity_changed")
    if data.get("as_of") is not None:
        as_of = timestamp(data["as_of"])
        if state.get("as_of") is None:
            state["as_of"] = as_of
        elif as_of != state["as_of"]:
            raise ExportError("github_export_snapshot_changed")
    if data.get("status") not in _PENDING:
        raise ExportError("github_export_expired" if data.get("status") == "expired" else "github_export_failed")
    return None


def _resolve(host, timeout):
    """호스트 이름을 절대 DNS 이름·명시한 제한 시간으로 A·AAAA 모두 풀어 주소 집합으로 (IP면 그대로)"""
    import dns.exception
    import dns.resolver

    try:
        return {str(ipaddress.ip_address(host))}
    except ValueError as exc:
        logger.debug("_resolve: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
    addresses = set()
    resolver = dns.resolver.Resolver()
    for family in ("A", "AAAA"):
        try:
            addresses.update(str(record) for record in resolver.resolve(host + ".", family, lifetime=timeout / 2))
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN) as exc:
            logger.debug("_resolve: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            continue
        except dns.exception.DNSException:
            logger.warning("_resolve: operation could not complete", exc_info=True, extra=STACK_ONLY)
            raise ExportError("github_export_dns_unavailable") from None
    return addresses


def _proxy_for(hostname):
    """회사 송신 프록시 (host, port) — HTTPS_PROXY가 있고 그 이름이 NO_PROXY에 들지 않을 때만. 한계: 인증·https 프록시는 받지 않는다"""
    from urllib.request import getproxies_environment, proxy_bypass_environment

    value = getproxies_environment().get("https", "")
    if not value or proxy_bypass_environment(hostname):
        return None
    parts = urlsplit(value if "://" in value else f"http://{value}")
    if parts.scheme != "http" or not parts.hostname or parts.username is not None:
        return None
    return parts.hostname, parts.port or 80


def _target(url, api, resolve, timeout, *, proxied=False):
    """다운로드 URL을 확인하고 (검사한 IP로 고정한 URL, 원래 호스트 이름)을 돌려줌. 프록시를 거치고 이름을 풀지 못하면 (원래 URL, 이름)"""
    try:
        if (not isinstance(url, str) or len(url) > 16384 or "\\" in url
                or any(ord(char) < 33 or ord(char) == 127 for char in url)):
            raise ValueError
        parsed = urlsplit(url)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
                or parsed.password is not None or parsed.port not in (None, 443) or parsed.fragment):
            raise ValueError
        hostname = parsed.hostname.encode("idna").decode("ascii").lower()
        if hostname.endswith("."):
            raise ValueError
        validated = httpx.URL(url)
    except (ValueError, UnicodeError, httpx.InvalidURL):
        logger.debug("_target: operation could not complete", exc_info=True, extra=STACK_ONLY)
        raise ExportError("github_export_download_url_refused") from None
    try:
        addresses = resolve(hostname, timeout)
    except ExportError:
        if not proxied:
            raise
        addresses = set()
    if proxied and not addresses:
        return validated, hostname  # 이 망은 바깥 이름을 풀지 못한다: 주소 판정은 회사 송신 프록시(허용 목록)에 맡긴다
    # 명시적으로 설정한 GHES origin은 사설망에 있을 수 있다. 그 밖의 호스트로 가는 리다이렉트는 공인 주소로만 풀려야 한다
    same_origin = hostname == urlsplit(api).hostname
    internal = same_origin and hostname != "api.github.com" and not hostname.endswith(".ghe.com")
    if not addresses or (allowed(addresses, allow_internal=internal) != PUBLIC and not (
            internal and allowed(addresses, allow_internal=True) is not None)):
        raise ExportError("github_export_download_address_refused")
    address = min(addresses, key=lambda item: (":" in item, item))
    url = validated.copy_with(host=address)
    return url, hostname


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """
    HTTPX/httpcore 요청 로그가 없는 표준 라이브러리 TLS 연결

    이미 검사한 IP에만 접속하고, 인증서 검증과 SNI에는 원래 호스트 이름을 쓴다. 프록시·쿠키 저장소·주변 인증 정보는
    쓰지 않는다.
    """

    def __init__(self, address, hostname, *, timeout):
        super().__init__(address, timeout=timeout, context=ssl.create_default_context())
        self.set_debuglevel(0)
        self.hostname = hostname

    def connect(self):
        """검사한 IP로 TCP 연결을 연 뒤 원래 호스트 이름으로 TLS를 씌움"""
        http.client.HTTPConnection.connect(self)
        try:
            self.sock = self._context.wrap_socket(self.sock, server_hostname=self.hostname)
        except BaseException:
            logger.warning("connect: operation could not complete", exc_info=True, extra=STACK_ONLY)
            self.close()
            raise


class _TunneledHTTPSConnection(http.client.HTTPSConnection):
    """회사 송신 프록시를 거치는 TLS: 프록시에 CONNECT <원래 이름>:443(프록시의 이름 허용 목록과 맞는다), 인증서 검증·SNI는 원래 이름"""

    def __init__(self, proxy, hostname, *, timeout):
        super().__init__(proxy[0], proxy[1], timeout=timeout, context=ssl.create_default_context())
        self.set_debuglevel(0)
        self.set_tunnel(hostname, 443)


@contextmanager
def _response(pinned, host, timeout, connection_factory):
    """고정한 연결로 보내는 GET 하나 (요청 헤더에 자격증명이 없다)"""
    connection = connection_factory(pinned.host, host, timeout=timeout)
    try:
        connection.request("GET", pinned.raw_path.decode("ascii"), headers={"Host": host,
            "Accept": "text/csv, application/octet-stream", "Accept-Encoding": "identity",
            "User-Agent": GITHUB_COVERAGE_USER_AGENT})
        with connection.getresponse() as response:
            yield response
    finally:
        connection.close()


# 3. 주소를 고정한 다운로드
def download(transport, location, *, resolve=None, connection_factory=None, clock=time.monotonic):
    """
    export CSV를 크기·시간 한도 안의 조각으로 받음

    DNS를 고정하고 TLS를 검증하며 자격증명을 넘기지 않는다. 요청은 리다이렉트를 포함해 4번까지이며 그때마다 연결을
    새로 연다.

    Args:
        transport: 메타데이터 HTTP transport (check·options·api)
        location: poll이 준 일시적인 다운로드 위치
        resolve: 호스트 이름 해석 함수 (없으면 _resolve)
        connection_factory: 고정 연결을 만드는 함수 (없으면 _PinnedHTTPSConnection)
        clock: 단조 시계

    Returns:
        Iterator[bytes]: 64KiB 이하 조각
    """
    resolve = resolve or _resolve
    deadline = clock() + MAX_DOWNLOAD_SECONDS
    current, total = location, 0
    timeout = transport.options.timeout_seconds
    for _ in range(GITHUB_DOWNLOAD_REDIRECT_ATTEMPTS):
        transport.check()
        if clock() >= deadline:
            raise ExportError("github_export_download_time_limit")
        proxy = _proxy_for((urlsplit(current).hostname or "").lower()) if isinstance(current, str) else None
        pinned, host = _target(current, transport.api, resolve, min(timeout, max(GITHUB_EXPORT_MIN_TIMEOUT_SECONDS, deadline - clock())),
                               proxied=proxy is not None)
        factory = connection_factory or (
            (lambda _address, name, timeout, proxy=proxy: _TunneledHTTPSConnection(proxy, name, timeout=timeout)) if proxy
            else _PinnedHTTPSConnection)
        transport.charge()
        transport.pace()
        # 리다이렉트마다 연결 하나. 서명된 URL은 로그를 남기는 HTTP 클라이언트에 넣지 않는다
        try:
            with _response(pinned, host, min(timeout, max(GITHUB_EXPORT_MIN_TIMEOUT_SECONDS, deadline - clock())), factory) as response:
                if response.status in (301, 302, 303, 307, 308):
                    following = response.getheader("location")
                    if not following:
                        raise ExportError("github_export_missing_download")
                    current = urljoin(current, following)
                    continue
                if response.status in (401, 403, 404):
                    # 같은 export를 다시 poll해 새 서명 URL을 받는다
                    raise SourceError("github_export_download_expired", retry_after=GITHUB_EXPORT_RETRY_SECONDS)
                if response.status != 200:
                    raise SourceError("github_unavailable" if response.status >= 500
                                      else "github_export_download_failed")
                if response.getheader("content-encoding", "identity").lower() != "identity":
                    raise ExportError("github_export_download_encoding_refused")
                length = response.getheader("content-length")
                try:
                    if length is not None and (int(length) < 0 or int(length) > MAX_EXPORT_BYTES):
                        raise ExportError("github_export_size_limit")
                except ValueError:
                    logger.debug("download: operation could not complete", exc_info=True, extra=STACK_ONLY)
                    raise ExportError("github_export_invalid_content_length") from None
                while True:
                    transport.check()
                    if clock() >= deadline:
                        raise ExportError("github_export_download_time_limit")
                    chunk = response.read(64 << 10)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_EXPORT_BYTES:
                        raise ExportError("github_export_size_limit")
                    yield chunk
                if length is not None and total != int(length):
                    raise ExportError("github_export_incomplete_download")
                return
        except (OSError, http.client.HTTPException):
            logger.warning("download: operation could not complete", exc_info=True, extra=STACK_ONLY)
            raise SourceError("github_unavailable") from None
    raise ExportError("github_export_redirect_limit")
