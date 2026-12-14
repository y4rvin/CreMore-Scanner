"""Notion 리소스 목록(메타데이터만): 검색으로 페이지·데이터 소스를 나열하거나 참조 하나를 찾는다"""
from __future__ import annotations

import logging

from cremore.config import CATALOG_MAX_LISTED as MAX_LISTED
from cremore.config import (
    NOTION_API_URL,
    NOTION_CONTENT_API_VERSION,
    NOTION_PAGE_SIZE,
    NOTION_WEB_URL,
)
from cremore.engine.collector.collector_base_engine import (
    CollectorError,
    RequestBudget,
    RequestBudgetExceeded,
)
from cremore.engine.notion.content_engine import page_url, safe_title, visibility
from cremore.engine.notion.request_pacing_engine import connection_limiter, paced
from cremore.engine.scanning.resource_model import resource
from cremore.utils.failure import error_code
from cremore.utils.http_client import bounded_request
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

# 수집기의 2026-03-11 판을 쓰지 않는다: 2025-09-03부터 검색이 데이터베이스 대신 데이터 소스를 나열하고 데이터베이스
# 행의 부모가 데이터 소스가 되어, 기존 범위의 승인된 NOTION_DATA_SOURCE id와 모든 행의 parent_id가 바뀐다.
# https://developers.notion.com/docs/upgrade-guide-2025-09-03
_NOTION_VERSION = NOTION_CONTENT_API_VERSION


def _notion_headers(token: str) -> dict:
    """Notion API 요청 헤더(카탈로그용 고정 판)"""
    return {"Authorization": f"Bearer {token}", "Notion-Version": _NOTION_VERSION, "Content-Type": "application/json"}


def _notion_ok(resp):
    """200 응답이면 (JSON 객체, "OK"), 아니면 (None, 안전한 표시)"""
    status = getattr(resp, "status_code", 200)
    if status != 200:
        return None, f"HTTP {status}"
    try:
        data = resp.json()
    except Exception as exc:  # SaaS·클라우드 실패는 불완전한 가시성과 안전한 표시로 남기고 없음이 확인된 것으로 보지 않는다
        logger.debug("_notion_ok: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return None, error_code(exc)
    return (data if isinstance(data, dict) else None), "OK"


def _notion_resource(kind, cid, obj: dict, now) -> dict | None:
    """검색 결과 객체 하나를 범위 리소스로 바꿈(페이지·데이터베이스·데이터 소스만, 그 밖은 None)"""
    kind_of = obj.get("object")
    oid = obj.get("id")
    if not oid or kind_of not in ("page", "database", "data_source"):
        return None
    parent = obj.get("parent") or {}
    ptype = parent.get("type", "")
    parent_id = parent.get(ptype) if ptype in ("page_id", "database_id", "data_source_id") else None
    return resource(kind, cid, "NOTION_PAGE" if kind_of == "page" else "NOTION_DATA_SOURCE", oid, safe_title(obj),
                    page_url(obj), "notion.so", now=now,
                    parent_id=parent_id, known_root_ids=[parent_id] if parent_id else [],
                    last_edited_at=obj.get("last_edited_time") or None, visibility=visibility(obj).upper(),
                    archived=obj.get("archived") if isinstance(obj.get("archived"), bool) else None)


def list_resources(payload, kind, cid, client, now, budget: RequestBudget) -> tuple[list[dict], str]:
    """Notion 카탈로그를 읽음: ``reference``가 있으면 그 페이지·데이터베이스 하나, 없으면 검색 결과 전체(MAX_LISTED개까지)

    Returns:
        tuple: (리소스 목록, COMPLETE·PARTIAL), 검색이 실패하면 CollectorError(NOTION_SEARCH_FAILED)

    Args:
        payload: Notion 연결 좌표·인증·선택 범위.
        kind: 카탈로그 연결 종류.
        cid: 카탈로그 연결 ID.
        client: 호출자가 관리하는 HTTP 클라이언트.
        now: 카탈로그 관측 기준 시각.
        budget: 전체 목록 요청에 공유하는 요청 예산.
    """
    base = str(payload.get("base_url") or NOTION_API_URL).rstrip("/")
    token = payload.get("token") or ""
    reference = payload.get("reference")
    limiter = connection_limiter(token, base)

    def fetch(method, path, **kwargs):
        def send():
            return bounded_request(client, method, base + path, headers=_notion_headers(token), **kwargs)

        try:
            return _notion_ok(paced(limiter, send, before_attempt=budget.consume))
        except RequestBudgetExceeded:
            raise
        except Exception as exc:  # SaaS·클라우드 실패는 불완전한 가시성과 안전한 표시로 남기고 없음이 확인된 것으로 보지 않는다
            logger.debug("list_resources.fetch: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            return None, error_code(exc)

    if reference:
        from cremore.engine.notion.page_identity_engine import notion_id

        raw = notion_id(reference)
        page_id = f"{raw[:8]}-{raw[8:12]}-{raw[12:16]}-{raw[16:20]}-{raw[20:]}" if len(raw) == 32 else reference
        for path in (f"/v1/pages/{page_id}", f"/v1/databases/{page_id}"):
            data, label = fetch("GET", path)
            item = _notion_resource(kind, cid, data, now) if data else None
            if item:
                return [item], "PARTIAL"
            if label not in ("HTTP 403", "HTTP 404"):
                raise CollectorError("NOTION_REFERENCE_FAILED", label if data is None else "MALFORMED_RESPONSE")
        denied = resource(kind, cid, "NOTION_PAGE", page_id, page_id, f"{NOTION_WEB_URL}/{raw}", "notion.so",
                          now=now, list_visibility="DENIED", reason_code="INSUFFICIENT_PERMISSION")
        return [denied], "PARTIAL"
    out, cursor, seen_cursors = [], None, set()
    while len(out) < MAX_LISTED:
        body: dict = {"page_size": NOTION_PAGE_SIZE}
        if payload.get("query"):
            body["query"] = str(payload["query"])[:256]
        if cursor:
            body["start_cursor"] = cursor
        data, label = fetch("POST", "/v1/search", json=body)
        if data is None:
            raise CollectorError("NOTION_SEARCH_FAILED", label)
        for obj in data.get("results", []):
            item = _notion_resource(kind, cid, obj, now)
            if item:
                out.append(item)
        if not data.get("has_more"):
            return out, "PARTIAL" if payload.get("query") else "COMPLETE"
        if not data.get("next_cursor"):
            return out, "PARTIAL"
        cursor = data["next_cursor"]
        if cursor in seen_cursors:
            return out, "PARTIAL"
        seen_cursors.add(cursor)
    return out[:MAX_LISTED], "PARTIAL"
