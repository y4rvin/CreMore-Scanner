"""
Notion 조직 토큰·내부 연결 토큰으로 연결 설정·발급 목록 쪽 HTTP를 보내는 하나뿐인 함수(send)와 그 호출 전부

1. ORG_CALLS: 조직 토큰(Admin API — https://api.notion.com/admin, Notion-Version 2026-06-01)의 워크스페이스 목록·개인 액세스 토큰
   목록. 조직 토큰은 이 둘에만 쓴다(토큰 폐기·내보내기·권한 그룹 같은 쓰기 API는 목록에 없다)
2. CONNECTION_CALLS: 내부 연결 토큰(https://api.notion.com, 콘텐츠 API 판)의 그 연결 자신(연결의 워크스페이스 찾기). 페이지 읽기는
   콘텐츠 원천(content_engine)의 몫이다

연결 설정(onboarding_engine)·발급 목록 수집(inventory.inventory_sync)이 모두 이 함수로 보낸다. 닫힌
목록 밖의 메서드·경로는 요청을 만들기 전에 거절한다(NotionCallError — 부른 코드의 잘못이다). 리디렉션을 따르지 않고, 토큰마다의 간격
(request_pacing_engine — 429·529는 Retry-After대로 다시) 뒤에서 보낸다. 토큰·응답 본문을 로그에 남기지 않는다.

한계: 이 목록은 CreMore가 그 토큰으로 무엇을 부르는가만 고정한다. 조직 토큰이 Notion에서 가진 scope는 그대로 남으므로 조직 소유자가
고른 기능에 드는 scope만 골라 만든다.
"""

from __future__ import annotations

import re
import urllib.parse

from cremore.config import (
    NOTION_API_URL,
    NOTION_CONTENT_API_VERSION,
    ONBOARDING_PROBE_RESPONSE_MAX_BYTES,
)
from cremore.engine.notion.request_pacing_engine import connection_limiter, paced
from cremore.utils.http_client import bounded_request

ADMIN_VERSION = "2026-06-01"  # Admin API가 받는 하나뿐인 판
ADMIN_BASE = NOTION_API_URL + "/admin"
UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
# 조직 토큰의 호출 전부: (메서드, /admin 뒤 경로의 틀 — 질의 문자열 없이 통째로 맞아야 한다)
ORG_CALLS = tuple((method, re.compile(path)) for method, path in (
    ("GET", r"/v1/spaces"),                                    # 조직의 워크스페이스 목록(workspace:read — 연결 설정의 워크스페이스 찾기)
    ("GET", rf"/v1/spaces/{UUID}/personal_access_tokens"),     # 개인 액세스 토큰 목록, 값 없음(personal-access-token:read — 발급 목록)
))
# 내부 연결 토큰의 이 쪽 호출 전부
CONNECTION_CALLS = tuple((method, re.compile(path)) for method, path in (
    ("GET", r"/v1/users/me"),                                  # 이 연결의 봇과 워크스페이스(연결 설정의 워크스페이스 찾기)
))


class NotionCallError(ValueError):
    """닫힌 목록 밖의 호출 — 부른 코드의 잘못이다(원천 오류가 아니다). 부르는 쪽이 삼키지 않는다"""


def send(client, token: str, path: str, *, org: bool, params: dict | None = None, timeout: float | None = None,
         max_response_bytes: int = ONBOARDING_PROBE_RESPONSE_MAX_BYTES):
    """
    목록 안의 읽기 호출 하나

    Args:
        client: HTTP 클라이언트
        token: 조직 토큰(org 참) 또는 내부 연결 토큰
        path: 기준 주소 뒤의 경로(질의 문자열 없이 — 질의는 params로)
        org: 참이면 조직 토큰의 Admin API(ORG_CALLS), 거짓이면 내부 연결 토큰(CONNECTION_CALLS)
        params: 질의 인자(쪽 — start_cursor·page_size)
        timeout: 요청 시간 제한(초), 없으면 클라이언트 기본
        max_response_bytes: 응답 본문 상한

    Returns:
        응답 그대로(상태 코드의 뜻은 부르는 쪽이 정한다). 전송 예외도 그대로 올린다

    Raises:
        NotionCallError: NOTION_CALL_NOT_LISTED — 목록 밖의 경로(요청을 보내지 않았다)

    Examples:
        send(c, t, "/v1/spaces", org=True) -> 응답
        send(c, t, "/v1/search", org=False) -> NotionCallError
    """
    calls, base, version = ((ORG_CALLS, ADMIN_BASE, ADMIN_VERSION) if org
                            else (CONNECTION_CALLS, NOTION_API_URL, NOTION_CONTENT_API_VERSION))
    if not any(method == "GET" and pattern.fullmatch(path) for method, pattern in calls):
        raise NotionCallError("NOTION_CALL_NOT_LISTED")
    url = base + path + ("?" + urllib.parse.urlencode(params) if params else "")
    headers = {"Authorization": "Bearer " + token, "Notion-Version": version, "Accept": "application/json"}
    extra = {"timeout": timeout} if timeout is not None else {}
    return paced(connection_limiter(token, base), lambda: bounded_request(
        client, "GET", url, headers=headers, follow_redirects=False, max_response_bytes=max_response_bytes, **extra))
