"""
Microsoft Graph 인증과 닫힌 호출 목록: 앱 등록의 인증서로 받은 애플리케이션 토큰으로 정한 읽기 경로만 부름

1. 인증서의 개인 키로 서명한 client assertion으로 토큰을 받는다(client credentials, scope ``https://graph.microsoft.com/.default``)
2. 닫힌 목록(GRAPH_CALLS)의 경로만 보낸다 — 밖의 경로는 보내기 전에 거절한다
3. 다음 쪽은 응답의 ``@odata.nextLink`` 전체 주소다. 같은 Graph 호스트의 같은 경로가 아니면 거절한다
"""

from __future__ import annotations

import logging
import re
import time
from urllib.parse import urlsplit

from cremore.config import (
    ENTRA_CLIENT_ASSERTION_SECONDS,
    ENTRA_GRAPH_ORIGIN,
    ENTRA_LOGIN_ORIGIN,
    ENTRA_TOKEN_MAX_RESPONSE_BYTES,
    IDENTITY_USER_AGENT,
)
from cremore.engine.identity import app_certificate_engine as app_certificate
from cremore.engine.identity.idp_collector_sync import ReadError, status_error
from cremore.utils.http_client import HTTPResponseTooLargeError, bounded_request
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

SCOPE = ENTRA_GRAPH_ORIGIN + "/.default"
GUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
# 보낼 수 있는 호출(메서드, 경로): 앱·서비스 주체의 비밀·인증서 목록, 감사 로그
GRAPH_CALLS = (("GET", "/v1.0/applications"), ("GET", "/v1.0/servicePrincipals"), ("GET", "/v1.0/auditLogs/directoryAudits"))
AUDIT_PATH = "/v1.0/auditLogs/directoryAudits"
# 한계: 무료 테넌트가 감사 로그를 거절할 때의 본문 오류 코드는 공식 문서로 확인하지 못했다. 같은 Graph 보고서 API(로그인
# 기록)의 라이선스 오류 코드를 추정으로 쓴다(시험 테넌트 확인 대기). 정확히 같을 때만 라이선스로 보고, 나머지 403은 권한 거절이다
AUDIT_PREMIUM_ERROR_CODES = frozenset({"Authentication_RequestFromNonPremiumTenantOrB2CTenant"})
_ATTEMPTS = 2  # 토큰 요청 한 번, 거절되면 끝(다시 해도 같은 답이다) — 전송 오류만 한 번 더


def bundle(private_key: str, certificate: str) -> str:
    """봉인할 값 하나(개인 키 PEM + 인증서 PEM) — ``app_certificate_engine.bundle``"""
    return app_certificate.bundle(private_key, certificate)


def signing_material(value):
    """봉인한 값을 서명 재료로 — (개인 키, x5t#S256, x5t), 쓸 수 없으면 ValueError(ENTRA_CERTIFICATE_INVALID)"""
    return app_certificate.signing_material(value, "ENTRA_CERTIFICATE_INVALID")


def make_certificate(days: int, now=None) -> tuple[str, str, dict]:
    """앱 등록에 올릴 키와 자체 서명 인증서(주체 "CreMore directory reader") — ``app_certificate_engine.make_certificate``"""
    return app_certificate.make_certificate(days, "CreMore directory reader", now)


def graph_url(url: str, path: str) -> bool:
    """
    Graph가 준 다음 쪽 주소가 같은 Graph 호스트의 그 경로인가(다른 곳으로 토큰을 보내지 않는다)

    Examples:
        ("https://graph.microsoft.com/v1.0/applications?$skiptoken=x", "/v1.0/applications") -> True
    """
    try:
        parts, base = urlsplit(url or ""), urlsplit(ENTRA_GRAPH_ORIGIN)
        return (parts.scheme == "https" and parts.hostname == base.hostname and parts.port in (None, 443) and parts.path == path
                and not parts.username and not parts.password and not parts.fragment and len(url) <= 4096
                and all(32 < ord(c) < 127 for c in url))
    except (ValueError, TypeError):
        return False


def _error_code(response) -> str | None:
    """Graph 오류 본문의 error.code(크기는 요청 상한으로 이미 묶였다). 본문은 남기지 않는다"""
    try:
        code = response.json()["error"]["code"]
    except (ValueError, KeyError, TypeError, RecursionError):
        return None
    return code if isinstance(code, str) else None


class Reader:
    """
    Graph 리더: 토큰 발급과 닫힌 목록 경로의 쪽 단위 목록

    Args:
        spec: 수집 설정
        secrets: 연결 비밀 (client_id, 개인 키·인증서 PEM을 함께 담은 private_key)
        client: HTTP 클라이언트
        pacer: 공통 수집기의 Pacer
    """

    def __init__(self, spec, secrets, client, pacer):
        self.spec, self.client, self.pacer = spec, client, pacer
        self.token_url = f"{ENTRA_LOGIN_ORIGIN}/{spec.tenant}/oauth2/v2.0/token"
        self.client_id = secrets.get("client_id", "")
        self.key = secrets.get("private_key", "")
        self.token, self.expires = None, 0.0

    @property
    def requests(self):
        """
        이 리더가 쓴 요청 수

        Returns:
            int: Pacer가 센 요청 수
        """
        return self.pacer.requests

    def close(self):
        """토큰과 키를 메모리에서 지움"""
        self.token = self.key = None

    def assertion(self) -> str:
        """
        client assertion(인증서 개인 키 서명, PS256·x5t#S256)

        Returns:
            str: 서명한 JWT. 키·인증서를 쓸 수 없으면 ReadError(ENTRA_CERTIFICATE_INVALID)
        """
        try:
            return app_certificate.client_assertion(self.token_url, self.client_id, self.key, "ENTRA_CERTIFICATE_INVALID",
                                                    ENTRA_CLIENT_ASSERTION_SECONDS)
        except ValueError:
            raise ReadError("ENTRA_CERTIFICATE_INVALID") from None

    def authenticate(self):
        """토큰을 받음(전송 오류는 assertion이 실릴 수 있어 고정 코드로 바꾼다)"""
        if not GUID.fullmatch(self.client_id or ""):
            raise ReadError("ENTRA_CLIENT_ID_INVALID")
        form = {"grant_type": "client_credentials", "client_id": self.client_id, "scope": SCOPE,
                "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                "client_assertion": self.assertion()}
        response = None
        for _attempt in range(_ATTEMPTS):
            self.pacer.before()
            try:
                response = bounded_request(self.client, "POST", self.token_url, data=form, headers={"Accept": "application/json"},
                                           timeout=self.spec.options.timeout_seconds, follow_redirects=False,
                                           max_response_bytes=ENTRA_TOKEN_MAX_RESPONSE_BYTES)
                break
            except Exception as exc:  # 전송 오류에 assertion이 실릴 수 있다
                logger.warning("entra token request failed: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            finally:
                self.pacer.check()
        if response is None:
            raise ReadError("ENTRA_TOKEN_UNAVAILABLE", retryable=True)
        if response.status_code in (429, 408) or response.status_code >= 500:
            raise status_error("ENTRA_TOKEN", response)
        if response.status_code != 200:
            raise ReadError("ENTRA_TOKEN_REFUSED")
        try:
            payload = response.json()
            token, kind, lifetime = payload["access_token"], str(payload.get("token_type", "Bearer")), int(payload.get("expires_in", 3600))
        except (ValueError, KeyError, TypeError, AttributeError):
            logger.debug("entra authenticate: handled exception", exc_info=True, extra=STACK_ONLY)
            raise ReadError("ENTRA_TOKEN_REFUSED") from None
        if not isinstance(token, str) or not token or any(not 33 <= ord(c) <= 126 for c in token) or kind.lower() != "bearer":
            raise ReadError("ENTRA_TOKEN_REFUSED")
        self.token, self.expires = token, time.monotonic() + max(60, lifetime) - 60

    def call(self, method: str, url: str):
        """
        인증된 Graph 요청 한 번(닫힌 목록 밖의 메서드·경로는 보내기 전에 거절)

        Args:
            method: HTTP 메서드
            url: 전체 주소(같은 Graph 호스트)

        Returns:
            httpx.Response: 200 응답, 아니면 ReadError(ENTRA_* — 429는 Retry-After와 함께). 목록 밖이면 ValueError(ENTRA_CALL_NOT_LISTED)
        """
        if not any(method == allowed and graph_url(url, path) for allowed, path in GRAPH_CALLS):
            raise ValueError("ENTRA_CALL_NOT_LISTED")
        if self.token is None or time.monotonic() >= self.expires:
            self.authenticate()
        self.pacer.before()
        try:
            response = bounded_request(self.client, method, url, headers={
                "Accept": "application/json", "User-Agent": IDENTITY_USER_AGENT, "Authorization": "Bearer " + self.token},
                timeout=self.spec.options.timeout_seconds, follow_redirects=False,
                max_response_bytes=self.spec.options.max_response_bytes)
        except HTTPResponseTooLargeError:
            raise ReadError("ENTRA_RESPONSE_LIMIT") from None
        except Exception as exc:  # 전송 오류에 bearer 토큰이 실릴 수 있다
            logger.warning("entra graph request failed: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            raise ReadError("ENTRA_UNAVAILABLE", retryable=True) from None
        finally:
            self.pacer.check()
        if response.status_code == 403 and urlsplit(url).path == AUDIT_PATH and _error_code(response) in AUDIT_PREMIUM_ERROR_CODES:
            raise ReadError("ENTRA_AUDIT_PREMIUM_REQUIRED")
        if response.status_code != 200:
            raise status_error("ENTRA", response)
        return response

    def page(self, url: str, path: str, max_rows: int) -> tuple[list, str]:
        """
        Graph 목록 한 쪽: (행, 다음 쪽 주소 — 없으면 "")

        Returns:
            tuple: (value 목록, ``@odata.nextLink`` 또는 ""). 모양이 틀리면 ReadError(ENTRA_INVALID_RESPONSE), 다음 쪽이
                다른 곳이면 ReadError(ENTRA_INVALID_CURSOR)
        """
        response = self.call("GET", url)
        try:
            body = response.json()
        except (ValueError, RecursionError):
            raise ReadError("ENTRA_INVALID_RESPONSE") from None
        rows = body.get("value") if isinstance(body, dict) else None
        if not isinstance(rows, list) or len(rows) > max_rows:
            raise ReadError("ENTRA_INVALID_RESPONSE")
        link = body.get("@odata.nextLink")
        if link is None:
            link = ""
        if not isinstance(link, str) or (link and not graph_url(link, path)):
            raise ReadError("ENTRA_INVALID_CURSOR")
        return rows, link
