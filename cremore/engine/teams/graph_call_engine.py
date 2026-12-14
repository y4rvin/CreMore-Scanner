"""
Microsoft Graph 읽기(Teams 채널 메시지) — 앱 전용 토큰과 닫힌 읽기 목록

1. 토큰: Entra 앱 등록의 클라이언트 ID와 인증서(개인 키 PEM + 인증서 PEM)로 client assertion(PS256·x5t#S256)을 서명해
   https://login.microsoftonline.com/<테넌트>/oauth2/v2.0/token 에서 client credentials 토큰을 받는다
   (https://learn.microsoft.com/en-us/graph/auth-v2-service). 만료 1분 전에 다시 받는다
2. 닫힌 읽기 목록(CALLS)의 GET만 graph.microsoft.com으로 보내고 리다이렉트는 따르지 않는다. 다음 쪽 주소(@odata.nextLink·
   replies@odata.nextLink)도 같은 호스트·목록의 경로여야 따라간다(다른 곳으로 토큰을 보내지 않는다)
3. 채널 메시지 목록은 쪽마다 50개까지, 답글을 함께 펼친다($expand=replies). 목록은 답글까지 합친 스레드의 마지막 수정 시각 순이다
   (https://learn.microsoft.com/en-us/graph/api/channel-list-messages?view=graph-rest-1.0)
4. 메시지·답글 하나 읽기는 저장된 노출의 메시지가 아직 있는지 볼 때만 쓴다(deletedDateTime·404 — 본문은 쓰지 않는다)
"""

from __future__ import annotations

import logging
import re
import time
from urllib.parse import urlsplit

import httpx

from cremore.engine.collector.collector_base_engine import CollectorError
from cremore.engine.identity import app_certificate_engine as app_certificate
from cremore.utils.http_client import bounded_request

logger = logging.getLogger(__name__)

LOGIN_ORIGIN = "https://login.microsoftonline.com"
GRAPH_ORIGIN = "https://graph.microsoft.com"
SCOPE = GRAPH_ORIGIN + "/.default"
PAGE = 50  # 채널 메시지 한 쪽의 상한
JSON_LIMIT = 16 * 1024 * 1024  # 한 쪽(메시지 50개 + 펼친 답글)
TOKEN_LIMIT = 64 * 1024
ASSERTION_SECONDS = 300
GUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_ID = r"[^/?#\s]{1,256}"
CALLS = (
    ("teams", re.compile(r"/v1\.0/teams")),                                           # 팀 목록(Team.ReadBasic.All이 있을 때)
    ("team", re.compile(rf"/v1\.0/teams/{_ID}")),                                     # 팀 이름(연결 확인)
    ("channels", re.compile(rf"/v1\.0/teams/{_ID}/channels")),                        # 채널 목록
    ("messages", re.compile(rf"/v1\.0/teams/{_ID}/channels/{_ID}/messages")),         # 채널 메시지(답글 펼침)
    ("replies", re.compile(rf"/v1\.0/teams/{_ID}/channels/{_ID}/messages/{_ID}/replies")),  # 답글 다음 쪽
    # 메시지·답글 하나 — 저장된 노출의 메시지가 지워졌는지만 본다(본문은 쓰지 않고 버린다). 권한은 같은 ChannelMessage.Read.Group
    # (https://learn.microsoft.com/en-us/graph/api/chatmessage-get?view=graph-rest-1.0)
    ("message", re.compile(rf"/v1\.0/teams/{_ID}/channels/{_ID}/messages/{_ID}")),
    ("reply", re.compile(rf"/v1\.0/teams/{_ID}/channels/{_ID}/messages/{_ID}/replies/{_ID}")),
)


def bundle(private_key: str, certificate: str) -> str:
    """봉인할 값 하나(개인 키 PEM + 인증서 PEM) — ``app_certificate_engine.bundle``"""
    return app_certificate.bundle(private_key, certificate)


def make_certificate(days: int, now=None) -> tuple[str, str, dict]:
    """앱 등록에 올릴 키와 자체 서명 인증서(주체 "CreMore Teams reader") — ``app_certificate_engine.make_certificate``"""
    return app_certificate.make_certificate(days, "CreMore Teams reader", now)


def signing_material(value):
    """봉인한 값을 서명 재료로 — (개인 키, x5t#S256, x5t), 쓸 수 없으면 ValueError(TEAMS_CERTIFICATE_INVALID)"""
    return app_certificate.signing_material(value, "TEAMS_CERTIFICATE_INVALID")


def allowed(url: str) -> bool:
    """Graph 주소가 닫힌 목록의 경로인지(https·graph.microsoft.com·기본 포트, 사용자 정보·조각 없음)"""
    parts = urlsplit(url or "")
    return (parts.scheme == "https" and parts.hostname == "graph.microsoft.com" and parts.port in (None, 443)
            and not parts.username and not parts.password and not parts.fragment and len(url) <= 8192
            and all(32 < ord(ch) < 127 for ch in url) and any(p.fullmatch(parts.path) for _n, p in CALLS))


class GraphToken:
    """
    앱 전용 Graph 토큰(인증서 서명 client assertion)

    Args:
        client: httpx 호환 클라이언트
        tenant: 테넌트 ID(GUID)
        client_id: 앱 등록의 클라이언트 ID(GUID)
        private_key: 개인 키 PEM + 인증서 PEM
        budget: 실행의 요청 예산(없으면 세지 않음)
    """

    def __init__(self, client, *, tenant, client_id, private_key, budget=None):
        self.client, self.tenant, self.client_id, self.key, self.budget = client, tenant, client_id, private_key, budget
        self.value, self.expires = None, 0.0

    def header(self) -> str:
        """Authorization 머리 값(만료 1분 전이면 새로 받는다)"""
        if self.value is None or time.monotonic() >= self.expires:
            self._fetch()
        return "Bearer " + self.value

    def _fetch(self):
        if not GUID.fullmatch(str(self.tenant or "")) or not GUID.fullmatch(str(self.client_id or "")):
            raise CollectorError("TEAMS_TOKEN_REFUSED", "tenant or client id")
        url = f"{LOGIN_ORIGIN}/{self.tenant}/oauth2/v2.0/token"
        try:
            assertion = app_certificate.client_assertion(url, self.client_id, self.key, "TEAMS_CERTIFICATE_INVALID",
                                                         ASSERTION_SECONDS)
        except ValueError:
            raise CollectorError("TEAMS_CERTIFICATE_INVALID") from None
        form = {"grant_type": "client_credentials", "client_id": self.client_id, "scope": SCOPE,
                "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", "client_assertion": assertion}
        try:
            response = bounded_request(self.client, "POST", url, data=form, headers={"Accept": "application/json"},
                                       max_response_bytes=TOKEN_LIMIT, follow_redirects=False,
                                       before_attempt=self.budget.consume if self.budget is not None else None)
        except (httpx.HTTPError, OSError) as exc:  # 전송 오류 문구에 assertion이 실릴 수 있어 이름만
            raise CollectorError("TEAMS_UNREACHABLE", type(exc).__name__) from None
        try:
            body = response.json() if response.status_code == 200 else {}
            token, lifetime = body.get("access_token"), int(body.get("expires_in", 3600))
        except (ValueError, TypeError, AttributeError):
            token, lifetime = None, 0
        if not isinstance(token, str) or not token or any(not 33 <= ord(ch) <= 126 for ch in token):
            raise CollectorError("TEAMS_TOKEN_REFUSED", f"HTTP {response.status_code}")
        self.value, self.expires = token, time.monotonic() + max(60, lifetime) - 60


def get(client, token: GraphToken, url: str, *, params=None, budget=None):
    """
    닫힌 목록의 Graph GET 하나(429·바쁜 서버는 다시)

    Args:
        client: httpx 호환 클라이언트(리다이렉트를 따르지 않는다)
        token: GraphToken
        url: 전체 주소(Graph가 준 다음 쪽 주소 포함) 또는 GRAPH_ORIGIN 뒤의 경로
        params: 질의
        budget: 실행의 요청 예산

    Raises:
        ValueError: TEAMS_CALL_NOT_ALLOWED(목록에 없는 주소)
        CollectorError: TEAMS_UNREACHABLE(전송 실패)
    """
    full = url if url.startswith("https://") else GRAPH_ORIGIN + url
    if not allowed(full):
        raise ValueError("TEAMS_CALL_NOT_ALLOWED")
    try:
        return bounded_request(client, "GET", full, params=params, max_response_bytes=JSON_LIMIT, retry_429=True,
                               before_attempt=budget.consume if budget is not None else None, follow_redirects=False,
                               headers={"Authorization": token.header(), "Accept": "application/json"})
    except (httpx.HTTPError, OSError) as exc:  # 전송 오류 문구에 주소가 실릴 수 있어 이름만
        raise CollectorError("TEAMS_UNREACHABLE", type(exc).__name__) from None


def pages(client, token, url, *, params=None, budget=None, field="value"):
    """
    쪽마다 항목(@odata.nextLink를 따라간다 — 같은 목록의 Graph 주소만)

    Yields:
        dict: 항목

    Raises:
        CollectorError: TEAMS_ACCESS_DENIED(401·403)·TEAMS_NOT_FOUND(404)·TEAMS_LIST_FAILED(그 밖의 상태·모양·목록 밖 다음 쪽)
    """
    while url:
        response = get(client, token, url, params=params, budget=budget)
        if response.status_code in (401, 403):
            raise CollectorError("TEAMS_ACCESS_DENIED", f"HTTP {response.status_code}")
        if response.status_code == 404:
            raise CollectorError("TEAMS_NOT_FOUND", "HTTP 404")
        if response.status_code != 200:
            raise CollectorError("TEAMS_LIST_FAILED", f"HTTP {response.status_code}")
        try:
            body = response.json()
            items, url = body.get(field), body.get("@odata.nextLink")
        except (ValueError, AttributeError):
            raise CollectorError("TEAMS_LIST_FAILED", "MALFORMED_RESPONSE") from None
        yield from (item for item in items if isinstance(item, dict)) if isinstance(items, list) else ()
        if url is not None and not (isinstance(url, str) and allowed(url)):
            raise CollectorError("TEAMS_LIST_FAILED", "NEXT_LINK_OUTSIDE")
        params = None  # 다음 쪽 주소가 질의를 담고 있다
