"""
Notion 통합 토큰 확인

토큰을 ``Authorization: Bearer``로 토큰 자신의 봇 사용자(``GET /v1/users/me``)에 한 번 보낸다. 봇 이름·소유(사용자 또는
워크스페이스)·워크스페이스 이름이 나온다. 통합의 권한(capabilities)은 이 응답에 없어, 닿는 범위 확인이 켜져 있으면 검색
(``POST /v1/search``, 한 쪽 최대 100개 — 쓰기 없음)으로 그 통합에 공유된 페이지·데이터 소스 수를 센다.

문서: https://developers.notion.com/reference/get-self, https://developers.notion.com/reference/post-search,
https://developers.notion.com/reference/pagination
"""

from __future__ import annotations

import re

from cremore.config import NOTION_CONTENT_API_VERSION
from cremore.engine.detection.service_check_engine import (
    Probe,
    Reply,
    Request,
    ServiceCheck,
    json_value,
    register_checks,
    result,
)
from cremore.engine.detection.verifier_engine import VerificationState

HOST = "api.notion.com"
_TOKEN = re.compile(r"(?:ntn_|secret_)[A-Za-z0-9]{20,80}")


def _request(secret: str, _context: dict, _config):
    """봇 사용자 요청"""
    if not _TOKEN.fullmatch(secret):
        return result(VerificationState.UNSUPPORTED, "NOTION_TOKEN_FORMAT")
    return Request("GET", f"https://{HOST}/v1/users/me",
                   {"Authorization": "Bearer " + secret, "Notion-Version": NOTION_CONTENT_API_VERSION})


def _read(reply: Reply):
    """200은 유효(봇·소유 종류·워크스페이스), 401은 무효"""
    if reply.status == 200:
        owner = json_value(reply.data, "bot.owner.type")
        return result(VerificationState.VERIFIED, owner_name=json_value(reply.data, "name"),
                      owner_id=json_value(reply.data, "id"),
                      owner_kind=f"notion_bot_{owner}" if owner in ("user", "workspace") else "notion_bot",
                      workspace=json_value(reply.data, "bot.workspace_name"))
    if reply.status == 401:
        return result(VerificationState.REJECTED, "HTTP_401")
    return result(VerificationState.INDETERMINATE, f"HTTP_{reply.status}")


CHECKS = (ServiceCheck("notion", ("gitleaks-notion-api-token-v1",), (HOST,), _request, _read,
                       "https://developers.notion.com/reference/get-self",
                       probes=(Probe("read_shared_content", "/v1/search", "https://developers.notion.com/reference/post-search",
                                     count="results", method="POST", body=b'{"page_size":100}'),)),)


def register_all() -> None:
    """Notion 토큰 탐지기에 검증기를 등록"""
    register_checks(CHECKS)
