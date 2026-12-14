"""
노출된 Notion 페이지에 대해 Notion이 알려 주는 것(cremore.service.ownership_service): 마지막으로 고친 사람

콘텐츠 연결 자신의 통합 토큰으로 페이지(GET /v1/pages/{id})의 ``last_edited_by``·``last_edited_time``을 읽고, 그
사용자(GET /v1/users/{id})의 이름과 사람이면 이메일을 읽는다. 사용자 읽기에는 통합의 사용자 정보 capability가
필요하며, 없으면 작성자는 맨 id가 아니라 FORBIDDEN이다. Notion에는 CODEOWNERS가 없고 API가 페이지를 열 수 있는
사람을 알려 주지 않으므로 둘 다 읽지 않는다. 아무것도 쓰지 않는다.

문서: https://developers.notion.com/reference/page, https://developers.notion.com/reference/get-user
"""

from __future__ import annotations

import re

from cremore.config import (
    NOTION_CONTEXT_MAX_REQUESTS,
)
from cremore.engine.collector.collector_base_engine import RequestBudget
from cremore.engine.notion.page_collector_sync import NotionCollector

_PAGE = re.compile(r"[0-9a-f]{32}")
_USER = re.compile(r"[0-9a-fA-F]{8}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{12}")


def _status(label):
    """Notion 오류 표시 -> 맥락 상태(404는 NOT_FOUND_OR_NOT_VISIBLE, 401·403은 FORBIDDEN, 그 밖은 UNAVAILABLE)"""
    return ("NOT_FOUND_OR_NOT_VISIBLE" if label == "HTTP 404" else "FORBIDDEN" if label in ("HTTP 401", "HTTP 403")
            else "UNAVAILABLE")


def _author(notion, page):
    """페이지의 마지막 편집자와 그 사람의 이름·이메일"""
    body, label = notion.get_json(f"/v1/pages/{page}")
    if body is None or body.get("object") != "page" or str(body.get("id", "")).replace("-", "").lower() != page:
        return {"status": _status(label) if body is None else "UNAVAILABLE"}
    editor = (body.get("last_edited_by") or {}).get("id") if isinstance(body.get("last_edited_by"), dict) else None
    if not isinstance(editor, str) or not _USER.fullmatch(editor):
        return {"status": "UNAVAILABLE"}
    user, label = notion.get_json(f"/v1/users/{editor}")
    if user is None or user.get("object") != "user":
        return {"status": _status(label) if user is None else "UNAVAILABLE"}
    person = user.get("person") if user.get("type") == "person" and isinstance(user.get("person"), dict) else {}
    return {"status": "OBSERVED", "name": user.get("name"), "login": None, "email": person.get("email"),
            "at": body.get("last_edited_time"), "commit": None}


def read(payload, location, *, http_client, members=True) -> dict:
    """
    노출된 페이지 하나의 ``{codeowners, author}``(``members``는 여기서 읽지 않는다)

    Args:
        payload: 작업 payload (token)
        location: 노출 위치 ({page_id, ...})
        http_client: 요청마다 범위를 다시 확인하는 HTTP 클라이언트
        members: 접근 권한 목록 요청 여부 (Notion은 읽지 않는다)

    Returns:
        dict: codeowners는 늘 UNSUPPORTED, author는 편집자 또는 읽지 못한 상태
    """
    page = str(location.get("page_id") or "")
    out = {"codeowners": {"status": "UNSUPPORTED"}}
    if not _PAGE.fullmatch(page) or not payload.get("token"):
        return {**out, "author": {"status": "UNSUPPORTED"}}
    notion = NotionCollector(http_client, token=payload["token"], request_budget=RequestBudget(NOTION_CONTEXT_MAX_REQUESTS))
    return {**out, "author": _author(notion, page)}
