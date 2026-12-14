"""
스캔 범위 선택: 카탈로그, 승인한 프로필, 초안, 계획, 실행

콘솔(web/console/views/integrations/targets.tsx, 자격증명 패널의 다시 스캔)은 연결 리소스의 *카탈로그*(메타데이터만 —
나열은 내용을 승인하지 않는다), 관리자가 저장한 정확한 리소스 ID와 리소스별 선택의 *프로필*, 실행이 읽을 것을 미리 보여
주는 고정된 *계획*, 계획 하나를 예산 안에서 실행하는 *실행*으로 일한다. 이 모듈은 순수 로직만 담고 대시보드 route와
worker가 불러 쓴다.
"""

from __future__ import annotations

import copy
import datetime as _dt
import hashlib
import itertools
import json
import logging
import re
import uuid

from cremore.config import (
    SCAN_FULL_MAX_MINUTES,
    SCAN_FULL_MIN_MINUTES,
    SCAN_SCHEDULE_MAX_MINUTES,
    SCAN_SCHEDULE_MIN_MINUTES,
    SCAN_SCOPE_DEFAULT_BYTES,
    SCAN_SCOPE_DEFAULT_PAGE_SIZE,
    SCAN_SCOPE_DEFAULT_REQUESTS,
    SCAN_SCOPE_DEFAULT_SECONDS,
    SCAN_SCOPE_MAX_BYTES,
    SCAN_SCOPE_MAX_PAGE_SIZE,
    SCAN_SCOPE_MAX_REQUESTS,
    SCAN_SCOPE_MAX_ROOTS,
    SCAN_SCOPE_MAX_SECONDS,
)
from cremore.config import SCOPE_PLAN_TTL as PLAN_TTL
from cremore.engine.collector.collector_base_engine import path_under
from cremore.engine.coverage import SUPERSEDED_REASON
from cremore.engine.model.domain_model import ScopeCatalog, ScopePlan, ScopeProfile, SelectionDraft
from cremore.engine.scanning.resource_model import resource_id
from cremore.engine.source import provider_content_engine as content_providers
from cremore.engine.source.source_contract_model import EXACT_FIELDS, S3_LIKE_RESOURCE_TYPES
from cremore.engine.source.source_registry_engine import BY_RESOURCE_TYPE, BY_SOURCE, PROVIDERS
from cremore.utils.failure import FailureReason
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)
notion_id = content_providers.notion_page_identity().notion_id

RESOURCE_TYPES = tuple(EXACT_FIELDS)
SELECTABLE_READINESS = ("READY", "NEEDS_RUNTIME_CHECK", "NOT_PROBED")
PAGE_MODES = ("PAGE_ONLY", "PAGE_WITH_DESCENDANTS", "DATA_SOURCE_SELECTED_PAGES", "DATA_SOURCE_ALL_PAGES")
# 하위 페이지를 목록의 부모(parent_id)를 따라 펼치는 리소스 종류(새로 생기는 하위 페이지·행도 읽기)
NOTION_TYPES = ("NOTION_PAGE", "NOTION_DATA_SOURCE")
# 새 리소스도 읽는 범위가 목록에서 더하는 종류(저장소·프로젝트·버킷 — Notion은 루트의 새 하위 페이지 쪽)
NEW_RESOURCE_TYPES = tuple(t for t in RESOURCE_TYPES if t not in NOTION_TYPES)
# 승인한 루트 일부만 고르는 트리거(실행 루트 집합을 승인 집합과 맞추지 않는다)
NARROW_TRIGGERS = frozenset({"RESCAN", "EVENT", "POLICY_SWEEP", "HISTORY"})
SORTS = ("name_asc", "name_desc", "updated_desc")
# 목록 질의의 고른 ID·선택 초안의 상한(범위 저장·계획·실행에는 상한이 없다 — 큰 범위는 새 리소스도 읽기 + 끈 것)
MAX_ROOTS = SCAN_SCOPE_MAX_ROOTS
MAX_PAGE = SCAN_SCOPE_MAX_PAGE_SIZE
MAX_BUDGET = {"bytes": SCAN_SCOPE_MAX_BYTES, "requests": SCAN_SCOPE_MAX_REQUESTS, "seconds": SCAN_SCOPE_MAX_SECONDS}
DEFAULT_BUDGET = {"bytes": SCAN_SCOPE_DEFAULT_BYTES, "requests": SCAN_SCOPE_DEFAULT_REQUESTS, "seconds": SCAN_SCOPE_DEFAULT_SECONDS}
NOT_RECORDED = "0001-01-01T00:00:00Z"
_COMMON_FILTERS = ["q", "resource_type", "access_status", "last_sync_status", "last_scan_status",
                   "synced_after", "synced_before", "scanned_after", "scanned_before", "selected", "exclude"]
FILTERS = {provider: _COMMON_FILTERS + list(module.FILTERS) for provider, module in PROVIDERS.items()}
DATE_FILTERS = {"edited_after": ("last_edited_at", False), "edited_before": ("last_edited_at", True),
                 "synced_after": ("last_synced_at", False), "synced_before": ("last_synced_at", True),
                 "scanned_after": ("last_scan_at", False), "scanned_before": ("last_scan_at", True)}
EXACT_FILTERS = ("resource_type", "account_id", "region", "organization_id", "visibility", "parent_id", "language")
_STRING_KEYS = ("prefixes", "excluded_prefixes", "paths", "excluded_paths", "descendant_ids")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
# 커밋 SHA (SHA-1·SHA-256)
_COMMIT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")


class ScopeError(ValueError):
    """범위 요청 오류 (code는 고정 오류 코드, reason는 응답 상태)"""

    def __init__(self, code: str, message: str = "", *, reason: FailureReason = FailureReason.INVALID) -> None:
        super().__init__(message or code)
        self.code = code
        self.reason = reason


def _now() -> _dt.datetime:
    return _dt.datetime.now(_dt.UTC)


def _iso(value) -> str | None:
    return value.isoformat() if isinstance(value, _dt.datetime) else None


def parse_stamp(value) -> _dt.datetime | None:
    """
    소수점 자리 수와 상관없이 ISO-8601 시각을 읽음 (대시보드는 9자리를 보낸다)

    Args:
        value: 시각 문자열 (예: '2026-10-17T01:02:03.123456789Z')

    Returns:
        datetime | None: tz 있는 시각(tz가 없으면 UTC로 본다), 읽을 수 없으면 None
    """

    if not isinstance(value, str) or not value:
        return None
    text = re.sub(r"(\.\d{6})\d+", r"\1", value.replace("Z", "+00:00"))
    try:
        parsed = _dt.datetime.fromisoformat(text)
    except ValueError:
        logger.debug("parse_stamp: handled exception", exc_info=True, extra=STACK_ONLY)
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=_dt.UTC)


# --- 리소스 ------------------------------------------------------------------


def root_identity(connection_id, root):
    """
    루트의 영속 checkpoint 신원 (원래 필드와 직렬화를 그대로 지킨다)

    Args:
        connection_id: 연결 ID
        root: 계획 루트

    Returns:
        str: SHA-256 16진수
    """
    fields = (
        "resource_type", "provider_resource_id", "all_current_objects", "prefixes",
        "excluded_prefixes", "paths", "excluded_paths", "ref", "page_mode", "descendant_ids",
    )
    value = [str(connection_id), {key: root.get(key) for key in fields}]
    if "key_after" in root or "key_until" in root:
        # 버킷 전체를 키 구간으로 나눈 조각(나누지 않은 루트의 신원은 예전 값 그대로)
        value.append({"key_after": root.get("key_after"), "key_until": root.get("key_until")})
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest()


def selectable(item: dict) -> bool:
    """
    범위에 고를 수 있는 리소스인지 (보이고, 읽을 준비 상태이고, 지원하는 유형)

    Args:
        item: 카탈로그 리소스

    Returns:
        bool: 고를 수 있으면 True
    """
    return item.get("list_visibility") == "VISIBLE" and item.get("content_readiness") in SELECTABLE_READINESS \
        and item.get("resource_type") in RESOURCE_TYPES


def provider_of(kind: str, target) -> str:
    """
    연결 대상의 SaaS·클라우드 이름

    Args:
        kind: 연결 종류
        target: AWS 계정 또는 콘텐츠 연결

    Returns:
        str: "aws" 또는 소문자 SaaS·클라우드 이름
    """
    return "aws" if kind == "aws" else (target.provider or "").lower()


def auth_revision(kind: str, target) -> str:
    """
    연결의 *권한*이 바뀔 때만(다른 자격증명·역할) 바뀌는 값 (같은 자격증명을 다시 확인할 때는 그대로)

    Args:
        kind: 연결 종류
        target: AWS 계정 또는 콘텐츠 연결

    Returns:
        str: SHA-256 앞 16자
    """

    if kind == "aws":
        parts = ("aws", str(target.id), target.scanner_role_arn or "", target.external_id or "", target.validation_status)
        if getattr(target, "access", "ROLE") != "ROLE":  # 설정했을 때만 붙여 기존 승인이 계속 묶여 있게 한다
            parts += (target.access,)
    else:
        evidence = target.credential_evidence or {}
        parts = ("source", str(target.id), target.secret_ref or "", str(evidence.get("revoked_at") or ""),
                 str(evidence.get("owner") or ""), str(evidence.get("workspace") or ""))
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:16]


def new_snapshot_id() -> str:
    """
    새 카탈로그 스냅숏 ID

    Returns:
        str: uuid4 16진수
    """
    return uuid.uuid4().hex


# --- 카탈로그 조회 -----------------------------------------------------------


def normalize_query(params: dict, *, allow_exclude: bool = True) -> dict:
    """
    대시보드의 ScopeQuery 검사 (쿼리 문자열 또는 검색 본문)

    Args:
        params: 질의 값
        allow_exclude: exclude 하위 질의를 허용할지 (exclude 안에서는 False)

    Returns:
        dict: 정규화한 질의

    Raises:
        ScopeError: SCOPE_QUERY_INVALID
    """

    if not isinstance(params, dict):
        raise ScopeError("SCOPE_QUERY_INVALID", "query must be an object")
    out: dict = {}
    q = params.get("q", "")
    if not isinstance(q, str) or len(q) > 256 or _CONTROL.search(q):
        raise ScopeError("SCOPE_QUERY_INVALID", "q must be a short text")
    out["q"] = q.strip()
    sort = params.get("sort") or "name_asc"
    if sort not in SORTS:
        raise ScopeError("SCOPE_QUERY_INVALID", "sort is not supported")
    out["sort"] = sort
    try:
        size = int(params.get("page_size") or SCAN_SCOPE_DEFAULT_PAGE_SIZE)
    except (TypeError, ValueError):
        logger.debug("normalize_query: handled exception", exc_info=True, extra=STACK_ONLY)
        raise ScopeError("SCOPE_QUERY_INVALID", "page_size must be an integer")
    out["page_size"] = max(1, min(size, MAX_PAGE))
    if params.get("resource_type") and params["resource_type"] not in RESOURCE_TYPES:
        raise ScopeError("SCOPE_QUERY_INVALID", "resource_type is not supported")
    for key in ("resource_type", "account_id", "region", "organization_id", "visibility", "parent_id",
                "known_root_id", "language", "topic", "access_status", "last_scan_status", "last_sync_status", "cursor"):
        value = params.get(key)
        if value in (None, ""):
            continue
        if not isinstance(value, str) or len(value) > 512 or _CONTROL.search(value):
            raise ScopeError("SCOPE_QUERY_INVALID", f"{key} must be a short text")
        out[key] = value
    for key in DATE_FILTERS:
        value = params.get(key)
        if value in (None, ""):
            continue
        stamp = parse_stamp(value)
        if stamp is None:
            raise ScopeError("SCOPE_QUERY_INVALID", f"{key} must be an ISO-8601 timestamp")
        out[key] = stamp.isoformat()
    for key in ("archived", "fork"):
        value = params.get(key)
        if value in (None, ""):
            continue
        if value not in ("true", "false", "unknown"):
            raise ScopeError("SCOPE_QUERY_INVALID", f"{key} must be true, false or unknown")
        out[key] = value
    selected = params.get("selected")
    if selected not in (None, ""):
        if selected not in ("true", "false"):
            raise ScopeError("SCOPE_QUERY_INVALID", "selected must be true or false")
        ids = params.get("selected_ids") or []
        if not isinstance(ids, list) or len(ids) > MAX_ROOTS or not all(isinstance(i, str) and i for i in ids):
            raise ScopeError("SCOPE_QUERY_INVALID", "selected_ids must be a list of ids")
        out["selected"] = selected
        out["selected_ids"] = sorted(set(ids))
    if params.get("exclude"):
        if not allow_exclude or not isinstance(params["exclude"], dict):
            raise ScopeError("SCOPE_QUERY_INVALID", "exclude must be one filter object")
        excluded = normalize_query(params["exclude"], allow_exclude=False)
        excluded = {k: v for k, v in excluded.items() if k not in ("sort", "page_size", "cursor") and v != ""}
        if not excluded:
            raise ScopeError("SCOPE_QUERY_INVALID", "exclude must contain a filter")
        out["exclude"] = excluded
    return out


def _matches(item: dict, query: dict) -> bool:
    """리소스가 질의(제외 조건 포함)에 맞는지"""
    if query.get("exclude") and _matches(item, query["exclude"]):
        return False
    q = query.get("q", "").lower()
    if q and q not in str(item.get("display_name", "")).lower() \
            and q not in str(item.get("provider_resource_id", "")).lower() and q != item.get("id"):
        return False
    for key in EXACT_FILTERS:
        want = query.get(key)
        if not want:
            continue
        have = item.get(key)
        if want == "UNKNOWN":
            if have not in (None, "", "UNKNOWN"):
                return False
        elif have != want:
            return False
    want = query.get("topic")
    if want:
        topics = item.get("topics")
        if want == "UNKNOWN":
            if topics is not None:
                return False
        elif want not in (topics or []):
            return False
    want = query.get("known_root_id")
    if want and want not in (item.get("known_root_ids") or []):
        return False
    want = query.get("access_status")
    if want and item.get("content_readiness", "UNKNOWN") != want:
        return False
    for key in ("last_sync_status", "last_scan_status"):
        want = query.get(key)
        if want and item.get(key, "UNKNOWN") != want:
            return False
    for key in ("archived", "fork"):
        want = query.get(key)
        if not want:
            continue
        have = item.get(key)
        if {"true": True, "false": False, "unknown": None}[want] is not have:
            return False
    for key, (field, is_end) in DATE_FILTERS.items():
        bound = query.get(key)
        if not bound:
            continue
        stamp = parse_stamp(item.get(field))
        if stamp is None:
            return False  # 날짜를 모르면 날짜 조건을 만족하지 않는다
        limit = parse_stamp(bound)
        if (stamp > limit) if is_end else (stamp < limit):
            return False
    selected = query.get("selected")
    if selected:
        chosen = item.get("id") in set(query.get("selected_ids") or [])
        if chosen != (selected == "true"):
            return False
    return True


def filter_items(items: list[dict], query: dict) -> list[dict]:
    """
    질의에 맞는 리소스를 거르고 정렬

    Args:
        items: 카탈로그 리소스
        query: normalize_query 결과

    Returns:
        list[dict]: 맞는 리소스 (이름순·이름 역순 또는 최근 수정순, 같으면 ID순)
    """
    matched = [item for item in items if _matches(item, query)]
    sort = query.get("sort", "name_asc")
    if sort == "updated_desc":
        matched.sort(key=lambda i: (i.get("last_edited_at") or i.get("last_synced_at") or "", i.get("id", "")), reverse=True)
    else:
        matched.sort(key=lambda i: (str(i.get("display_name", "")).lower(), i.get("id", "")), reverse=sort == "name_desc")
    return matched


def catalog_page(catalog: ScopeCatalog | None, kind: str, connection_id, provider: str, auth: str, query: dict, *,
                 reason_code: str | None = None, metadata_search_enabled: bool = False) -> dict:
    """
    질의 하나에 대한 대시보드의 ScopeCatalog 한 페이지

    커서는 스냅숏 ID와 위치로 만들며, 그사이 카탈로그가 바뀌면 SCOPE_CURSOR_EXPIRED(410)다.

    Args:
        catalog: 카탈로그 (없으면 None)
        kind: 연결 종류
        connection_id: 연결 ID
        provider: SaaS·클라우드 이름
        auth: 현재 auth_revision
        query: normalize_query 결과
        reason_code: 보여 줄 사유 코드
        metadata_search_enabled: 메타데이터 검색을 켤지

    Returns:
        dict: 페이지 (items·known_count·has_more·next_cursor 등)

    Raises:
        ScopeError: SCOPE_CURSOR_EXPIRED(410)
    """

    items = filter_items(catalog.items if catalog else [], query)
    snapshot = catalog.snapshot_id if catalog else ""
    offset = 0
    cursor = query.get("cursor")
    if cursor:
        head, _, tail = cursor.partition(":")
        if head != snapshot or not tail.isdigit():
            raise ScopeError("SCOPE_CURSOR_EXPIRED", "the catalog changed since this page was read", reason=FailureReason.EXPIRED)
        offset = int(tail)
    size = query.get("page_size", SCAN_SCOPE_DEFAULT_PAGE_SIZE)
    page = items[offset:offset + size]
    has_more = offset + size < len(items)
    out = {
        "kind": kind, "connection_id": str(connection_id), "catalog_snapshot_id": snapshot,
        "auth_revision": (catalog.auth_revision if catalog and catalog.snapshot_id else auth) or auth,
        "items": page, "catalog_completeness": catalog.completeness if catalog else "UNKNOWN",
        "last_refreshed_at": _iso(catalog.refreshed_at) if catalog and catalog.refreshed_at else NOT_RECORDED,
        "known_count": len(items), "count_accuracy": "EXACT", "has_more": has_more,
        "available_filters": FILTERS.get(provider, _COMMON_FILTERS), "metadata_search_enabled": metadata_search_enabled,
    }
    if has_more:
        out["next_cursor"] = f"{snapshot}:{offset + size}"
    code = reason_code or (catalog.reason_code if catalog else None) or (None if snapshot else "NOT_COLLECTED")
    if code:
        out["reason_code"] = code
    return out


# --- 초안 --------------------------------------------------------------------


def draft_public(draft: SelectionDraft, resources: list[dict]) -> dict:
    """
    선택 초안의 공개 모양 (READY가 아니면 리소스를 비워 둔다)

    Args:
        draft: 선택 초안
        resources: 초안의 리소스

    Returns:
        dict: 초안
    """
    ready = draft.status == "READY"
    ids = list(draft.resource_ids) if ready else []
    n = len(ids)
    return {"kind": draft.kind, "connection_id": str(draft.connection_id), "id": str(draft.id),
            "catalog_snapshot_id": draft.catalog_snapshot_id, "auth_revision": draft.auth_revision,
            "resource_ids": ids, "resources": resources if ready else [], "known_count": n,
            "unknown_remainder": bool(draft.unknown_remainder), "expires_at": _iso(draft.expires_at) or NOT_RECORDED,
            "resolution_status": draft.status, "processed_count": n, "total_count": n}


# --- 프로필 ------------------------------------------------------------------


def _text(value, what: str, limit: int, *, required: bool) -> str:
    """제어 문자 없는 짧은 텍스트 검사 (아니면 SCOPE_PROFILE_INVALID)"""
    if value in (None, ""):
        if required:
            raise ScopeError("SCOPE_PROFILE_INVALID", f"{what} is required")
        return ""
    if not isinstance(value, str) or len(value) > limit or _CONTROL.search(value):
        raise ScopeError("SCOPE_PROFILE_INVALID", f"{what} must be plain text up to {limit} characters")
    if required and not value.strip():
        raise ScopeError("SCOPE_PROFILE_INVALID", f"{what} is required")
    return value


def _strings(value, what: str, limit: int | None = 20_000) -> list[str]:
    """비어 있지 않은 문자열 목록 검사 (순서를 지킨 채 중복 제거, limit None이면 개수 상한 없음)"""
    if value is None:
        return []
    if not isinstance(value, list) or (limit is not None and len(value) > limit) or not all(isinstance(v, str) and v and len(v) <= 4096 for v in value):
        raise ScopeError("SCOPE_PROFILE_INVALID", f"{what} must be a list of non-empty strings")
    return list(dict.fromkeys(value))


def _root(value) -> dict:
    """선택한 루트 하나를 검사·정규화"""
    if not isinstance(value, dict) or not isinstance(value.get("resource_id"), str) or not value["resource_id"]:
        raise ScopeError("SCOPE_PROFILE_INVALID", "each selected root needs a resource_id")
    root = {"resource_id": _text(value["resource_id"], "resource_id", 4096, required=True)}
    for flag in ("all_current_objects", "include_future_descendants"):
        choice = value.get(flag, False)
        if not isinstance(choice, bool):
            raise ScopeError("SCOPE_PROFILE_INVALID", f"{flag} must be a boolean")
        root[flag] = choice
    priority = value.get("priority", 0)
    if not isinstance(priority, int) or isinstance(priority, bool) or not -1000 <= priority <= 1000:
        raise ScopeError("SCOPE_PROFILE_INVALID", "priority must be an integer between -1000 and 1000")
    root["priority"] = priority
    for key in _STRING_KEYS:
        root[key] = _strings(value.get(key), key)
    ref = value.get("ref")
    if ref is not None and ref != "":
        root["ref"] = _text(ref, "ref", 256, required=False)
    mode = value.get("page_mode")
    if mode is not None and mode != "":
        if mode not in PAGE_MODES:
            raise ScopeError("SCOPE_PROFILE_INVALID", "page_mode is not supported")
        root["page_mode"] = mode
    return root


def validate_profile_input(body: dict) -> dict:
    """
    대시보드의 ScopeProfileInput을 검사·정규화

    Args:
        body: 요청 본문

    Returns:
        dict: name·change_reason·selected_roots·excluded_ids·budgets·schedule_minutes·event_mode·catalog_snapshot_id·
        expected_version (보냈으면 full_scan_minutes도)

    Raises:
        ScopeError: SCOPE_PROFILE_INVALID
    """

    if not isinstance(body, dict):
        raise ScopeError("SCOPE_PROFILE_INVALID", "request must be an object")
    roots_in = body.get("selected_roots", [])
    if not isinstance(roots_in, list):  # 개수는 요청 본문 크기 상한이 막는다
        raise ScopeError("SCOPE_PROFILE_INVALID", "selected_roots must be a list")
    roots = [_root(r) for r in roots_in]
    if len({r["resource_id"] for r in roots}) != len(roots):
        raise ScopeError("SCOPE_PROFILE_INVALID", "selected_roots must not repeat a resource")
    budgets_in = body.get("budgets") or {}
    if not isinstance(budgets_in, dict):
        raise ScopeError("SCOPE_PROFILE_INVALID", "budgets must be an object")
    budgets = {}
    for key, cap in MAX_BUDGET.items():
        value = budgets_in.get(key)
        if not isinstance(value, int) or isinstance(value, bool) or value <= 0 or value > cap:
            raise ScopeError("SCOPE_PROFILE_INVALID", f"budgets.{key} must be a positive integer")
        budgets[key] = value
    schedule = body.get("schedule_minutes", 0)
    if not isinstance(schedule, int) or isinstance(schedule, bool) or schedule < 0 or schedule > SCAN_SCHEDULE_MAX_MINUTES or 0 < schedule < SCAN_SCHEDULE_MIN_MINUTES:
        raise ScopeError("SCOPE_PROFILE_INVALID", "schedule_minutes must be 0 or between 5 and 43200")
    full = body.get("full_scan_minutes")
    if full is not None and (type(full) is not int or full != 0 and not SCAN_FULL_MIN_MINUTES <= full <= SCAN_FULL_MAX_MINUTES):
        raise ScopeError("SCOPE_PROFILE_INVALID", "full_scan_minutes must be 0 or between 60 and 1440")
    event_mode = body.get("event_mode", "DISABLED")
    if event_mode not in ("DISABLED", "ENABLED"):
        raise ScopeError("SCOPE_PROFILE_INVALID", "event_mode must be DISABLED or ENABLED")
    expected = body.get("expected_version", 0)
    if not isinstance(expected, int) or isinstance(expected, bool) or expected < 0:
        raise ScopeError("SCOPE_PROFILE_INVALID", "expected_version must be a non-negative integer")
    include_new = body.get("include_new_resources", False)
    if not isinstance(include_new, bool):
        raise ScopeError("SCOPE_PROFILE_INVALID", "include_new_resources must be a boolean")
    return {
        "include_new_resources": include_new,
        "name": _text(body.get("name"), "name", 128, required=True).strip(),
        "change_reason": _text(body.get("change_reason"), "change_reason", 512, required=True).strip(),
        "selected_roots": roots, "excluded_ids": _strings(body.get("excluded_ids"), "excluded_ids", None),
        "budgets": budgets, "schedule_minutes": schedule, "event_mode": event_mode,
        **({"full_scan_minutes": full} if "full_scan_minutes" in body else {}),
        "catalog_snapshot_id": _text(body.get("catalog_snapshot_id"), "catalog_snapshot_id", 128, required=False),
        "expected_version": expected,
    }


def effective_roots(profile: ScopeProfile) -> list[dict]:
    """
    제외한 ID를 뺀 실제 루트 (우선순위 높은 순)

    Args:
        profile: 스캔 프로필

    Returns:
        list[dict]: 루트
    """
    excluded = set(profile.excluded_ids)
    return sorted((r for r in profile.selected_roots if r["resource_id"] not in excluded),
                  key=lambda r: -r.get("priority", 0))


def profile_state(profile: ScopeProfile, *, auth: str, enabled: bool) -> str:
    """
    프로필 상태

    Args:
        profile: 스캔 프로필
        auth: 현재 auth_revision
        enabled: 연결이 켜졌는지

    Returns:
        str: PAUSED·NEEDS_SCOPE_REVIEW·READY·NO_TARGETS_SELECTED
    """
    if not enabled:
        return "PAUSED"
    if profile.auth_revision != auth:
        return "NEEDS_SCOPE_REVIEW"
    return "READY" if effective_roots(profile) or profile.include_new_resources else "NO_TARGETS_SELECTED"


def connection_state(states: list[str], *, enabled: bool) -> str:
    """
    프로필 상태들로 본 연결 상태

    Args:
        states: 프로필 상태 목록
        enabled: 연결이 켜졌는지

    Returns:
        str: PAUSED·NEEDS_SCOPE_REVIEW·READY·NO_TARGETS_SELECTED
    """
    if not enabled:
        return "PAUSED"
    if "NEEDS_SCOPE_REVIEW" in states:
        return "NEEDS_SCOPE_REVIEW"
    return "READY" if "READY" in states else "NO_TARGETS_SELECTED"


def profile_public(p: ScopeProfile, state: str) -> dict:
    """
    프로필의 공개 모양

    Args:
        p: 스캔 프로필
        state: 프로필 상태

    Returns:
        dict: 프로필
    """
    return {"kind": p.kind, "connection_id": str(p.connection_id), "id": str(p.id), "name": p.name, "version": p.version,
            "state": state, "selected_roots": p.selected_roots, "excluded_ids": p.excluded_ids,
            "include_new_resources": p.include_new_resources, "budgets": p.budgets,
            "schedule_minutes": p.schedule_minutes, "full_scan_minutes": p.full_scan_minutes,
            "event_mode": p.event_mode, "change_reason": p.change_reason,
            "catalog_snapshot_id": p.catalog_snapshot_id, "auth_revision": p.auth_revision,
            "approved_by": p.approved_by, "approved_at": _iso(p.approved_at) or ""}


def exact_selection(roots: list[dict], excluded_ids: list[str], budgets: dict, schedule_minutes: int,
                    event_mode: str, catalog_snapshot_id: str, full_scan_minutes: int | None = None,
                    include_new_resources: bool = False) -> dict:
    """
    대시보드가 저장한 범위끼리 비교하는 표준 형식

    Args:
        roots: 선택한 루트
        excluded_ids: 제외한 ID
        budgets: 예산
        schedule_minutes: 증분 주기(분)
        event_mode: 이벤트 모드
        catalog_snapshot_id: 카탈로그 스냅숏 ID
        full_scan_minutes: 전체 스캔 주기(분, None이면 넣지 않는다)

    Returns:
        dict: 정렬한 표준 선택
    """

    return {
        "roots": sorted(({"resource_id": r["resource_id"], "all_current_objects": r["all_current_objects"],
                          "prefixes": sorted(r.get("prefixes", [])), "excluded_prefixes": sorted(r.get("excluded_prefixes", [])),
                          "ref": r.get("ref") or "", "paths": sorted(r.get("paths", [])),
                          "excluded_paths": sorted(r.get("excluded_paths", [])), "page_mode": r.get("page_mode") or "",
                          "descendant_ids": sorted(r.get("descendant_ids", [])),
                          "include_future_descendants": r["include_future_descendants"],
                          **({"priority": r["priority"]} if r.get("priority") else {})} for r in roots),
                        key=lambda r: r["resource_id"]),
        "excluded_ids": sorted(excluded_ids),
        "budgets": {k: budgets.get(k) for k in ("bytes", "requests", "seconds")},
        "schedule_minutes": schedule_minutes, "event_mode": event_mode, "catalog_snapshot_id": catalog_snapshot_id,
        **({"full_scan_minutes": full_scan_minutes} if full_scan_minutes is not None else {}),
        # 켰을 때만 넣는다(끈 범위의 값은 예전 그대로)
        **({"include_new_resources": True} if include_new_resources else {}),
    }


# --- 계획 --------------------------------------------------------------------


def _root_problem(root: dict, item: dict) -> str | None:
    """루트를 실행할 수 없는 이유 코드, 없으면 None"""
    rt = item["resource_type"]
    # 새로 생기는 하위 페이지·행은 Notion 페이지(하위 포함)·데이터 소스만 목록의 부모를 따라 펼친다
    if root.get("include_future_descendants") and (rt not in NOTION_TYPES or root.get("page_mode") == "PAGE_ONLY"):
        return "FUTURE_DESCENDANTS_NOT_SUPPORTED"
    if rt in S3_LIKE_RESOURCE_TYPES and not root.get("all_current_objects") and not root.get("prefixes"):
        return "BUCKET_OBJECT_SELECTION_REQUIRED"
    if rt == "NOTION_DATA_SOURCE" and not root.get("descendant_ids") and not root.get("include_future_descendants"):
        return "DATA_SOURCE_ROWS_REQUIRED"
    if rt == "NOTION_DATA_SOURCE" and root.get("page_mode") == "PAGE_ONLY":
        return "DATA_SOURCE_PAGE_MODE_INVALID"
    # 실행이 실패하기 전에, 루트가 가리킬 수 있는 것에 대한 source 모듈 자체의 규칙(scope_problem 훅이 있는 모듈만)으로 확인한다
    hook = getattr(BY_RESOURCE_TYPE.get(rt), "scope_problem", None)
    return hook(root) if callable(hook) else None


def _plan_root(root: dict, item: dict) -> dict:
    """승인한 루트에 카탈로그 항목의 SaaS·클라우드 좌표를 붙인 계획 루트"""
    return {**root, "resource_type": item["resource_type"], "provider_resource_id": item["provider_resource_id"],
            "canonical_reference": item.get("canonical_reference", ""), "account_id": item.get("account_id", ""),
            "region": item.get("region", ""), "default_branch": item.get("default_branch")}


def wants_descendants(profile: ScopeProfile) -> bool:
    """계획에 Notion 목록의 하위 항목이 필요한지(새로 생기는 하위 페이지·행도 읽는 루트가 있음)"""
    return any(root.get("include_future_descendants") for root in effective_roots(profile))


def listing_types(profile: ScopeProfile) -> tuple[str, ...]:
    """
    계획이 고른 루트 밖으로 목록에서 한 번에 더 읽을 리소스 종류(없으면 빈 튜플 — 고른 루트의 항목만으로 된다)

    새로 생기는 하위 페이지·행을 읽는 Notion 루트가 있으면 Notion 종류. 새 리소스(NEW_RESOURCE_TYPES)는 한 번에 읽지
    않는다: 계획은 있는지만 보고 표시를 달며, 실행기가 목록 행을 쪽으로 읽어 루트로 더한다(new_plan_roots).
    """
    return NOTION_TYPES if wants_descendants(profile) else ()


def _new_resource(item: dict, profile: ScopeProfile, chosen, excluded) -> bool:
    """새 리소스도 읽는 범위가 더하는 목록 항목인지(고른 것·끈 것이 아니고 고를 수 있는 저장소·프로젝트·버킷)"""
    return (profile.include_new_resources and item.get("resource_type") in NEW_RESOURCE_TYPES
            and item.get("id") not in chosen and item.get("id") not in excluded and selectable(item))


def new_root(item: dict) -> dict:
    """끄지 않은 새 리소스의 기본 루트: 경로 제한 없음(버킷은 지금 객체 모두, 코드는 기본 브랜치)"""
    return _root({"resource_id": item["id"], "all_current_objects": item["resource_type"] in S3_LIKE_RESOURCE_TYPES})


def new_plan_roots(items, profile: ScopeProfile):
    """
    목록 항목 가운데 새 리소스도 읽는 범위가 더하는 것의 (계획 루트, 항목) — 실행기·트리거 계획이 같은 규칙으로 쓴다

    고른 것·끈 것이 아니고, 고를 수 있고, 항목 ID가 이 연결의 그 SaaS·클라우드 좌표에 묶이고, 기본 루트 규칙에 걸리지
    않는 저장소·프로젝트·버킷만. 항목은 좌표를 연 것이어야 한다(묶임 검사).

    Args:
        items: 목록 항목(하나씩 읽는 iterable — 쪽으로 읽는 목록 행)
        profile: 스캔 프로필

    Yields:
        tuple[dict, dict]: (기본 루트에 좌표를 붙인 계획 루트, 항목)
    """
    chosen, excluded = {r["resource_id"] for r in profile.selected_roots}, set(profile.excluded_ids)
    for item in items:
        if not _new_resource(item, profile, chosen, excluded) or item["id"] != resource_id(
                profile.kind, profile.connection_id, item["resource_type"], item.get("provider_resource_id", "")):
            continue
        root = new_root(item)
        if not _root_problem(root, item):
            yield _plan_root(root, item), item


def with_new_roots(plan: ScopePlan, profile: ScopeProfile, items) -> ScopePlan:
    """
    새 리소스 표시를 단 계획에 목록의 새 리소스를 루트로 펼쳐 넣은 계획(루트 일부를 고르는 트리거 — 이벤트·정책 다시
    검사·이력·변경 피드). 펼친 항목은 계획 resources에 붙여 실행 검사가 그것으로 다시 확인하고, 표시는 지운다.
    """
    if not plan.include_new_resources:
        return plan
    pairs = list(new_plan_roots(items, profile))
    return plan.model_copy(update={"roots": [*plan.roots, *(root for root, _ in pairs)],
                                   "resources": [*plan.resources, *(item for _, item in pairs)],
                                   "include_new_resources": False})


def narrow(plan: ScopePlan, roots: list[dict]) -> ScopePlan:
    """
    계획을 고른 루트로 좁힌다: 계획 resources도 그 루트의 항목과 Notion 나무 항목만 남긴다(큰 범위의 이벤트·정책 다시
    검사 계획이 펼친 목록 전체를 싣지 않게)
    """
    ids = {root["resource_id"] for root in roots}
    plan.roots = roots
    plan.resources = [i for i in plan.resources if i.get("id") in ids or i.get("resource_type") in NOTION_TYPES]
    return plan


def _page_key(page_id) -> str:
    return str(page_id or "").replace("-", "").lower()


def _children(items) -> dict:
    """부모 SaaS·클라우드 ID(대시 없는 소문자) → 그 아래 Notion 목록 항목"""
    out: dict[str, list[dict]] = {}
    for item in items:
        if item.get("resource_type") in NOTION_TYPES and item.get("parent_id"):
            out.setdefault(_page_key(item["parent_id"]), []).append(item)
    return out


def _future_tree(root: dict, children: dict, excluded) -> tuple[list[str], list[dict]]:
    """
    승인한 Notion 루트 아래(목록의 부모를 따라) 지금 있는 하위 페이지 ID와 그 길의 항목

    데이터 소스는 지나가기만 한다(그 행이 페이지다). 범위에서 끈 항목(excluded — 목록 ID)과 그 아래는 뺀다. 이미 고른
    하위 페이지(descendant_ids)는 페이지 목록에 다시 넣지 않는다.

    Returns:
        tuple: (하위 페이지 ID — 목록 순서, 지나간 목록 항목)
    """
    stored = {_page_key(page) for page in root.get("descendant_ids") or []}
    seen, pages, path = {_page_key(root["provider_resource_id"])}, [], []
    queue = [root["provider_resource_id"]]
    for parent in queue:  # 너비 우선: 찾은 자식을 끝에 붙여 이어 돈다
        for child in children.get(_page_key(parent), []):
            key = _page_key(child.get("provider_resource_id"))
            if not key or key in seen or child.get("id") in excluded:
                continue
            seen.add(key)
            path.append(child)
            queue.append(child["provider_resource_id"])
            if child["resource_type"] == "NOTION_PAGE" and selectable(child) and key not in stored:
                pages.append(child["provider_resource_id"])
    return pages, path


def policy_digest(profile: ScopeProfile, catalog_snapshot_id: str, auth: str, extra: dict | None = None) -> str:
    """
    계획을 묶는 정책 digest (프로필 버전·카탈로그 스냅숏·권한·정확한 선택)

    Args:
        profile: 스캔 프로필
        catalog_snapshot_id: 카탈로그 스냅숏 ID
        auth: auth_revision
        extra: 더할 값 (예: {"event_roots": [...]})

    Returns:
        str: SHA-256 16진수
    """
    content = {"kind": profile.kind, "connection_id": str(profile.connection_id), "profile_id": str(profile.id),
               "version": profile.version, "catalog_snapshot_id": catalog_snapshot_id, "auth_revision": auth,
               "selection": exact_selection(profile.selected_roots, profile.excluded_ids, profile.budgets,
                                            profile.schedule_minutes, profile.event_mode, profile.catalog_snapshot_id,
                                            profile.full_scan_minutes, profile.include_new_resources),
               **(extra or {})}
    return hashlib.sha256(json.dumps(content, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def build_plan(profile: ScopeProfile, catalog: ScopeCatalog | None, *, auth: str, enabled: bool,
               now: _dt.datetime | None = None, configured_triggers: set[str] | None = None,
               listed: list[dict] | None = None, new_rows=None) -> ScopePlan:
    """
    프로필을 지금 카탈로그에 맞춰 풀어 만료가 있는 고정 계획을 만듦

    연결이 멈췄거나, 권한이 바뀌었거나, 풀 수 없는 루트가 있거나, 대상이 없거나, 루트 규칙에 걸리면 실행할 수 없는 계획이
    된다(executable=False). 카탈로그 새로 고침과 일정·이벤트 미설정은 경고만 남긴다. 새로 생기는 하위 페이지·행도 읽는
    Notion 루트는 listed(목록 항목 — listing_types)의 Notion 항목을 부모를 따라 펼쳐 계획 루트의 future_descendant_ids(루트
    신원 밖 칸)에 두고, 지나간 항목을 계획 resources 뒤에 붙인다(실행 검사가 그 나무로 다시 확인한다). 새 리소스도 읽는
    범위는 새 리소스를 계획에 펼치지 않고 표시(include_new_resources)만 단다 — 실행기가 목록 행을 쪽으로 읽어 루트로
    더하므로 계획·작업 크기는 리소스 수와 상관없다. new_rows는 고른 것이 없을 때 새 리소스가 하나라도 있는지만 본다.

    Args:
        profile: 스캔 프로필
        catalog: 카탈로그
        auth: 현재 auth_revision
        enabled: 연결이 켜졌는지
        now: 현재 시각 (만료 = now + PLAN_TTL)
        configured_triggers: 설정된 트리거 ("SCHEDULE"·"EVENT")
        listed: listing_types의 목록 항목(없으면 고른 루트·고른 하위 페이지만 읽는다)
        new_rows: NEW_RESOURCE_TYPES의 목록 항목(앞에서부터 하나를 찾을 때까지만 읽는다)

    Returns:
        ScopePlan: 계획 (trigger는 BASELINE)
    """

    now = now or _now()
    items = {i["id"]: i for i in (catalog.items if catalog else [])}
    children, excluded, passed = _children(listed or []), set(profile.excluded_ids), {}
    warnings: list[str] = []
    blocking = False
    if not enabled:
        warnings.append("CONNECTION_PAUSED")
        blocking = True
    if profile.auth_revision != auth:
        warnings.append("NEEDS_SCOPE_REVIEW")
        blocking = True
    if catalog and catalog.snapshot_id and profile.catalog_snapshot_id != catalog.snapshot_id:
        warnings.append("CATALOG_REFRESHED_SINCE_SAVE")
    known, roots, unresolved = [], [], 0
    for root in effective_roots(profile):
        item = items.get(root["resource_id"])
        if item is None or not selectable(item):
            unresolved += 1
            continue
        problem = _root_problem(root, item)
        if problem:
            warnings.append(problem)
            blocking = True
        known.append(item)
        planned = _plan_root(root, item)
        if root.get("include_future_descendants") and not problem:
            planned["future_descendant_ids"], path = _future_tree(planned, children, excluded)
            passed.update((child["id"], child) for child in path)
        roots.append(planned)
    # 새 리소스는 실행기가 목록에서 더한다: 고른 것이 없으면 끄지 않은 새 리소스가 하나라도 있는지만 본다(묶임 검사는 실행기)
    chosen = {r["resource_id"] for r in profile.selected_roots}
    has_new = not known and profile.include_new_resources and any(
        _new_resource(item, profile, chosen, excluded) and not _root_problem(new_root(item), item)
        for item in new_rows or ())
    if unresolved:
        warnings.append("UNRESOLVED_ROOTS_SKIPPED")
        blocking = True
    if not known and not has_new:
        warnings.append("NO_TARGETS_SELECTED")
        blocking = True
    if (profile.schedule_minutes or profile.full_scan_minutes) and "SCHEDULE" not in (configured_triggers or set()):
        warnings.append("SCHEDULE_NOT_CONFIGURED")
    if profile.event_mode == "ENABLED" and "EVENT" not in (configured_triggers or set()):
        warnings.append("EVENTS_NOT_CONFIGURED")
    return ScopePlan(
        kind=profile.kind, connection_id=profile.connection_id, profile_id=profile.id, profile_version=profile.version,
        catalog_snapshot_id=profile.catalog_snapshot_id, auth_revision=profile.auth_revision,
        policy_digest=policy_digest(profile, catalog.snapshot_id if catalog else "", auth),
        resources=known + [child for rid, child in passed.items() if rid not in items],
        roots=roots, known_count=len(known), unresolved_count=unresolved,
        warnings=list(dict.fromkeys(warnings)), executable=not blocking, trigger="BASELINE", expires_at=now + PLAN_TTL,
        include_new_resources=profile.include_new_resources,
    )


def plan_public(plan: ScopePlan, profile: dict) -> dict:
    """
    계획의 공개 모양

    Args:
        plan: 계획
        profile: 프로필의 공개 모양

    Returns:
        dict: 계획 (다시 스캔이면 rescan_target 포함)
    """
    out = {"kind": plan.kind, "connection_id": str(plan.connection_id), "plan_id": str(plan.id),
           "profile_id": str(plan.profile_id), "profile_version": plan.profile_version,
           "catalog_snapshot_id": plan.catalog_snapshot_id, "auth_revision": plan.auth_revision, "profile": profile,
           "resources": plan.resources, "policy_digest": plan.policy_digest, "known_count": plan.known_count,
           "unresolved_count": plan.unresolved_count, "warnings": plan.warnings,
           "expires_at": _iso(plan.expires_at) or NOT_RECORDED, "executable": bool(plan.executable),
           "include_new_resources": bool(plan.include_new_resources)}
    if plan.rescan_target:
        out["rescan_target"] = plan.rescan_target
    return out


# --- 정확한 위치 하나 다시 스캔 ----------------------------------------------


def path_allowed(module, location: str, root: dict) -> bool:
    """
    승인한 루트의 ``paths``·``excluded_paths``가 위치(다시 스캔·이벤트의 위치)를 받아들이는지

    위치 자체의 슬래시 구분 접두사로 보거나, 전체 URL을 다루는 source 모듈이면 그 모듈의 검사(``scope_allows``)를 쓴다.

    Args:
        module: source 모듈
        location: 위치 (경로)
        root: 승인한 루트

    Returns:
        bool: 받아들이면 True
    """
    paths, excluded = root.get("paths") or [], root.get("excluded_paths") or []
    hook = getattr(module, "scope_allows", None)
    if callable(hook):
        return hook(location, paths, excluded)
    return not path_under(location, excluded) and (not paths or path_under(location, paths))


def history_commit(exposure) -> str:
    """
    예전 커밋에서 본 노출이면 그 커밋 SHA, 아니면 "" (다시 검사가 지금 파일 대신 그 커밋의 경로를 읽는다)

    그 커밋이 승인한 브랜치에서 닿는지 볼 수 있는 소스(소스 모듈의 unreachable_commits — GitHub·GitLab)만이다.
    예전 객체 버전(S3)은 여기에 들지 않는다.

    Args:
        exposure: 노출 (source_type·metadata의 history·commit_sha)

    Returns:
        str: 커밋 SHA 또는 ""
    """
    meta = getattr(exposure, "metadata", None) or {}
    sha = str(meta.get("commit_sha") or "").lower()
    module = BY_SOURCE.get(getattr(exposure, "source_type", ""))
    if meta.get("history") != "commit" or not _COMMIT.fullmatch(sha) or not callable(
            getattr(module, "unreachable_commits", None)):
        return ""
    return sha


def rescan_target(finding, exposure, profile: ScopeProfile, catalog: ScopeCatalog | None) -> tuple[dict, dict]:
    """
    노출 하나를 정확히 다시 스캔할 (계획 루트, rescan_target)

    1. 정확한 위치로 다시 스캔할 수 있는 source인지 확인
    2. 노출의 리소스를 카탈로그에서 찾음
    3. 프로필이 승인한 루트에서 그 리소스를 찾음 (Notion은 다른 루트의 하위 페이지도 인정)
    4. 위치가 승인한 범위(접두사·경로) 안인지 확인하고 루트를 정확한 위치 하나로 좁힘

    Args:
        finding: 탐지 결과
        exposure: 노출 (source_type·location·resource_name·object_version)
        profile: 스캔 프로필
        catalog: 카탈로그

    Returns:
        tuple[dict, dict]: (정확한 위치로 좁힌 계획 루트, rescan_target)

    Raises:
        ScopeError: RESCAN_UNSUPPORTED_SOURCE·RESCAN_RESOURCE_NOT_IN_CATALOG·RESCAN_OUT_OF_SCOPE 또는 루트 규칙 코드
    """

    # 1. 지원하는 source
    source_type = exposure.source_type
    if source_type not in BY_SOURCE:
        raise ScopeError("RESCAN_UNSUPPORTED_SOURCE", f"{source_type} locations cannot be rescanned exactly")
    # 2. 카탈로그의 리소스
    items = catalog.items if catalog else []
    if source_type == "notion":
        wanted = notion_id(exposure.location)
        item = next((i for i in items if i["resource_type"] == "NOTION_PAGE"
                     and i["provider_resource_id"].replace("-", "") == wanted), None)
    else:
        from cremore.engine.source.source_contract_model import (
            RESOURCE_SOURCE,
            exposure_resource_id,
        )
        rt = next(key for key, source in RESOURCE_SOURCE.items() if source == source_type)
        wanted = exposure_resource_id(exposure)
        item = next((i for i in items if i["resource_type"] == rt and i["provider_resource_id"] == wanted), None)
    if item is None:
        raise ScopeError("RESCAN_RESOURCE_NOT_IN_CATALOG", "the exposure's resource is not in the connection catalog")
    # 3. 승인한 루트
    root = next((r for r in effective_roots(profile) if r["resource_id"] == item["id"]), None)
    if root is None and _new_resource(item, profile, {r["resource_id"] for r in profile.selected_roots},
                                      set(profile.excluded_ids)):
        root = new_root(item)  # 새 리소스도 읽는 범위의 끄지 않은 새 리소스
    if source_type == "notion" and root is None:
        # 다른 루트의 하위 페이지나 데이터 소스 행으로 승인된 페이지
        page_id = item["provider_resource_id"]
        root = next((r for r in effective_roots(profile)
                     if r.get("page_mode") != "PAGE_ONLY" and page_id in (r.get("descendant_ids") or [])), None)
    if root is None:
        raise ScopeError("RESCAN_OUT_OF_SCOPE", "this location is not inside the selected profile's approved scope")
    # 4. 위치가 승인한 범위 안인지 확인하고 정확한 위치로 좁힌다
    location = exposure.location
    exact = _plan_root(root, item)
    target = {"finding_id": str(finding.id), "exposure_id": str(exposure.id),
              "evidence_digest": hashlib.sha256(f"{exposure.id}|{finding.id}|{source_type}|{exposure.resource_name}|"
                                                f"{location}|{exposure.object_version}".encode()).hexdigest(),
              "source_type": source_type, "resource_id": item["id"], "resource": exposure.resource_name, "path": location}
    if BY_SOURCE[source_type].SCOPE_KIND == "object":
        if root.get("excluded_prefixes") and any(location.startswith(p) for p in root["excluded_prefixes"]):
            raise ScopeError("RESCAN_OUT_OF_SCOPE", "the object key is under an excluded prefix")
        if not root.get("all_current_objects") and not any(location.startswith(p) for p in root.get("prefixes") or []):
            raise ScopeError("RESCAN_OUT_OF_SCOPE", "the object key is not under an approved prefix")
        exact["exact_keys"] = [location]
    elif BY_SOURCE[source_type].SCOPE_KIND == "path":
        hook = getattr(BY_SOURCE[source_type], "scope_problem", None)
        problem = hook(root) if callable(hook) else None
        if problem:  # 승인한 범위 자체가 읽기를 제한할 수 없다: 위치가 범위 밖이라고 하지 않고 그 사실을 알린다
            raise ScopeError(problem, "the approved scope names a path that is not one")
        if not path_allowed(BY_SOURCE[source_type], location, root):
            raise ScopeError("RESCAN_OUT_OF_SCOPE", "the path is outside the approved paths")
        ref = root.get("ref") or (f"refs/heads/{item['default_branch']}" if item.get("default_branch") else "HEAD")
        exact["ref"] = ref
        exact["exact_paths"] = [location]
        target["ref"] = ref
        if commit := history_commit(exposure):
            # 예전 커밋에서 본 노출: 지금 파일이 아니라 그 커밋의 이 경로를 읽어 그 노출에 맞춘다(승인한 브랜치에서 닿는 커밋만)
            exact["history_commit"] = target["history_commit"] = commit
    else:
        exact["exact_page_ids"] = [item["provider_resource_id"]]
    return exact, target


# --- 실행 --------------------------------------------------------------------


def run_payload(plan: ScopePlan, profile: ScopeProfile, base: dict, source_type: str) -> dict:
    """
    계획을 실행할 작업의 payload

    Args:
        plan: 계획
        profile: 스캔 프로필
        base: 연결의 기본 payload
        source_type: source 이름

    Returns:
        dict: payload (권한·정책 digest·예산·루트 포함)
    """
    return {**base, "source_type": source_type, "connection_kind": plan.kind, "connection_id": str(plan.connection_id),
            "plan_id": str(plan.id), "profile_id": str(profile.id), "profile_version": profile.version,
            "auth_revision": plan.auth_revision, "policy_digest": plan.policy_digest,
            "trigger": plan.trigger, "verify": plan.verify, "budgets": profile.budgets, "roots": plan.roots}


def split_roots(roots):
    """
    승인한 루트를 실행 조각으로 나눔 (검사와 실행이 같은 결과를 쓴다)

    Notion 루트는 페이지마다, 접두사로 고른 S3 버킷은 겹치지 않는 접두사마다, 키 구간 경계(key_ranges)가 붙은 버킷 전체는
    (앞 경계, 뒤 경계] 구간마다 나눈다(첫 조각은 처음부터, 마지막 조각은 끝까지 — 구간의 합이 버킷 전체).

    Args:
        roots: 계획 루트

    Returns:
        list[dict]: 조각 루트
    """
    out = []
    for root in roots:
        rt = root["resource_type"]
        if root.get("key_ranges") and root.get("all_current_objects") and not root.get("exact_keys"):
            whole = {k: v for k, v in root.items() if k != "key_ranges"}
            edges = [None, *sorted(set(root["key_ranges"])), None]
            out.extend({**whole, **({"key_after": a} if a is not None else {}), **({"key_until": b} if b is not None else {})}
                       for a, b in itertools.pairwise(edges))
        elif rt in ("NOTION_PAGE", "NOTION_DATA_SOURCE"):
            if "exact_page_ids" in root:
                ids = root["exact_page_ids"]
            else:
                ids = [root["provider_resource_id"]] if rt == "NOTION_PAGE" else []
                if root.get("page_mode") != "PAGE_ONLY":
                    ids += (root.get("descendant_ids") or []) + (root.get("future_descendant_ids") or [])
            # 조각은 페이지 하나라 펼친 하위 목록을 싣지 않는다
            piece = {k: v for k, v in root.items() if k != "future_descendant_ids"}
            for page_id in sorted(set(ids)):
                out.append({**piece, "resource_type": "NOTION_PAGE", "provider_resource_id": page_id,
                            "page_mode": "PAGE_ONLY", "descendant_ids": [], "exact_page_ids": [page_id]})
        elif rt in S3_LIKE_RESOURCE_TYPES and not root.get("all_current_objects") and not root.get("exact_keys"):
            prefixes = []
            for prefix in sorted(set(root.get("prefixes") or [])):
                if not any(prefix.startswith(p) for p in prefixes):
                    prefixes.append(prefix)
            out.extend({**root, "prefixes": [prefix]} for prefix in prefixes)
        else:
            out.append(copy.deepcopy(root))
    return out


def _execution_identity(root):
    """실행 루트를 비교할 신원 (정규화한 루트 + SaaS·클라우드 좌표·정확한 위치)"""
    return {**_root(root), **{key: root.get(key) for key in (
        "resource_type", "provider_resource_id", "account_id", "region", "default_branch",
        "exact_keys", "exact_paths", "exact_page_ids")}}


def _exact_within(root, approved):
    """루트의 정확한 위치 목록이 승인한 루트 안에 있는지"""
    rt = approved["resource_type"]
    field = EXACT_FIELDS[rt]
    if any(k in root for k in {"exact_keys", "exact_paths", "exact_page_ids"} - {field}):
        return False
    values = root.get(field)
    if values is None:
        return True
    if not isinstance(values, list) or not values or any(not isinstance(v, str) or not v or _CONTROL.search(v) for v in values):
        return False
    for value in values:
        if BY_RESOURCE_TYPE[rt].SCOPE_KIND == "object":
            if (len(value.encode()) > 1024 or any(value.startswith(p) for p in approved.get("excluded_prefixes") or [])
                    or (not approved.get("all_current_objects") and not any(value.startswith(p) for p in approved.get("prefixes") or []))):
                return False
        elif BY_RESOURCE_TYPE[rt].SCOPE_KIND == "path":
            if not path_allowed(BY_RESOURCE_TYPE[rt], value, approved):
                return False
        else:
            pages = [approved["provider_resource_id"]] if rt == "NOTION_PAGE" else []
            if approved.get("page_mode") != "PAGE_ONLY":
                pages += (approved.get("descendant_ids") or []) + (approved.get("future_descendant_ids") or [])
            if value.replace("-", "").lower() not in {p.replace("-", "").lower() for p in pages}:
                return False
    return True


def _future_allowed(plan, expected, excluded, cache) -> list[str]:
    """
    승인한 Notion 루트 아래 실행이 읽어도 되는 새 하위 페이지: 계획 resources의 나무(이 연결의 목록 ID에 묶인 항목만)를
    부모를 따라 다시 펼친 것(범위에서 끈 것과 그 아래는 뺀다)
    """
    if "\0children" not in cache:  # 루트마다 다시 만들지 않는다(조각 신원과 같은 캐시 — 리소스 ID와 겹치지 않는 키)
        cache["\0children"] = _children(
            i for i in plan.resources if i.get("resource_type") in NOTION_TYPES
            and i.get("id") == resource_id(plan.kind, plan.connection_id, i["resource_type"], i.get("provider_resource_id", "")))
    return _future_tree(expected, cache["\0children"], excluded)[0]


def _approved_execution_root(plan, current, observed, items, split_cache, excluded=frozenset()):
    """
    SaaS·클라우드 신원을 카탈로그 ID에 묶은 뒤 범위를 좁히는 것만 허용

    펼친 하위 페이지(future_descendant_ids — 루트 신원 밖 칸)는 승인한 루트가 새로 생기는 하위 페이지도 읽을 때만 받고,
    계획의 나무로 다시 펼친 목록 밖의 ID가 하나라도 있으면 거절한다.
    """
    item = items.get(current["resource_id"])
    if item is None and plan.trigger == "RESCAN" and observed.get("resource_type") == "NOTION_PAGE":
        # 정확한 결과 다시 스캔은 따로 카탈로그에 있는 하위 페이지만 가질 수 있다
        child = str(observed.get("provider_resource_id", "")).replace("-", "").lower()
        children = {p.replace("-", "").lower() for p in current.get("descendant_ids") or []}
        if current.get("page_mode") != "PAGE_ONLY" and child in children:
            item = next((i for i in plan.resources if i.get("resource_type") == "NOTION_PAGE"
                         and str(i.get("provider_resource_id", "")).replace("-", "").lower() == child), None)
    if (item is None or item.get("resource_type") not in RESOURCE_TYPES
            or item.get("id") != resource_id(plan.kind, plan.connection_id, item["resource_type"], item.get("provider_resource_id", ""))):
        return False
    if "history_commit" in observed and (plan.trigger != "RESCAN" or not observed.get("exact_paths")
                                         or not _COMMIT.fullmatch(str(observed["history_commit"]))):
        return False  # 예전 커밋 읽기는 그 노출 하나를 다시 검사할 때만
    expected = _plan_root(current, item)
    claimed = observed.get("future_descendant_ids")
    if current.get("include_future_descendants") and expected["resource_type"] in NOTION_TYPES:
        allowed = _future_allowed(plan, expected, excluded, split_cache)
        if claimed is not None and not (isinstance(claimed, list) and {_page_key(p) for p in claimed} <= {
                _page_key(p) for p in allowed}):
            return False
        expected["future_descendant_ids"] = allowed  # 조각·이벤트 위치는 이 목록 안에서만
    elif claimed is not None:
        return False
    # 이력 검사는 승인한 루트의 같은 범위(경로·접두사)를 예전 커밋·버전에서 읽는다: 정책 스윕처럼 루트 일부만 고른다
    if plan.trigger in ("POLICY_SWEEP", "HISTORY"):
        if _execution_identity(observed) == _execution_identity(expected):
            return True  # 트리거가 먼저 승인한 입력 전체를 검사한다
        rid = current["resource_id"]
        if rid not in split_cache:
            split_cache[rid] = {json.dumps(_execution_identity(r), sort_keys=True) for r in split_roots([expected])}
        return json.dumps(_execution_identity(observed), sort_keys=True) in split_cache[rid]
    # 다시 스캔은 Git 호스트뿐 아니라 모든 경로 source에 대해 rescan_target이 고른 ref를 쓴다
    if plan.trigger == "RESCAN" and BY_RESOURCE_TYPE[expected["resource_type"]].SCOPE_KIND == "path" and not current.get("ref"):
        expected["ref"] = f"refs/heads/{item['default_branch']}" if item.get("default_branch") else "HEAD"
    hints = {k: observed[k] for k in ("exact_keys", "exact_paths", "exact_page_ids") if k in observed}
    if hints:
        if plan.trigger not in {"EVENT", "RESCAN"} or not _exact_within(observed, expected):
            return False
        expected.update(hints)
    elif plan.trigger == "RESCAN":
        return False
    return _execution_identity(observed) == _execution_identity(expected)


def validate_execution(plan: ScopePlan, profile: ScopeProfile, target, *, now=None,
                       require_unexpired: bool = False) -> None:
    """
    대기열의 작업이 실행될 때 승인한 신원과 권한을 다시 확인

    1. 계획이 지금 프로필과 같은 버전·연결의 것인지 확인
    2. 실행할 수 있는 계획인지 확인 (풀지 못한 루트나 경고가 없고 루트가 있어야 한다)
    3. 계획의 루트가 승인한 루트와 같거나 그 범위를 좁힌 것인지 확인
    4. 연결이 켜져 있고 권한 revision이 그대로인지 확인
    5. 요청하면 계획 만료도 확인

    Args:
        plan: 계획
        profile: 지금 프로필
        target: 지금 연결 대상
        now: 현재 시각
        require_unexpired: 계획 만료도 확인할지

    Raises:
        ScopeError: SCOPE_PLAN_STALE·SCOPE_PLAN_NOT_EXECUTABLE·NEEDS_SCOPE_REVIEW(409)·SCOPE_PLAN_EXPIRED(410)
    """
    # 1. 프로필과 연결이 계획을 만들 때와 같은지
    if (plan.profile_id != profile.id or plan.kind != profile.kind
            or plan.connection_id != profile.connection_id or target.id != plan.connection_id
            or plan.profile_version != profile.version):
        raise ScopeError("SCOPE_PLAN_STALE", "the approved profile changed", reason=FailureReason.CONFLICT)
    # 2. 실행할 수 있는 계획인지
    if not plan.executable or plan.unresolved_count:
        raise ScopeError("SCOPE_PLAN_NOT_EXECUTABLE", ", ".join(plan.warnings), reason=FailureReason.CONFLICT)
    approved = {root["resource_id"]: root for root in effective_roots(profile)}
    excluded = set(profile.excluded_ids)
    if profile.include_new_resources:
        chosen = {r["resource_id"] for r in profile.selected_roots}
        for item in plan.resources:
            if _new_resource(item, profile, chosen, excluded) and item["id"] == resource_id(
                    plan.kind, plan.connection_id, item["resource_type"], item.get("provider_resource_id", "")):
                approved.setdefault(item["id"], new_root(item))
    items = {item.get("id"): item for item in plan.resources}
    split_cache = {}
    # 3. 계획의 루트가 승인한 루트의 범위 안인지(새 리소스 표시는 범위가 아직 새 리소스도 읽을 때만 — 실행기가 목록에서 더한다)
    if plan.include_new_resources and not profile.include_new_resources:
        raise ScopeError("SCOPE_PLAN_STALE", "the approved scope no longer reads new resources", reason=FailureReason.CONFLICT)
    if not plan.roots and not plan.include_new_resources:
        raise ScopeError("SCOPE_PLAN_NOT_EXECUTABLE", "no approved roots remain", reason=FailureReason.CONFLICT)
    # 새 리소스도 읽는 범위의 루트 집합 = 고른 루트 + 계획 resources의 끄지 않은 새 리소스(그 기본 루트)
    if plan.trigger not in NARROW_TRIGGERS and {root.get("resource_id") for root in plan.roots} != set(approved):
        raise ScopeError("SCOPE_PLAN_STALE", "the approved root selection changed", reason=FailureReason.CONFLICT)
    for root in plan.roots:
        current = approved.get(root.get("resource_id"))
        if current is None or not _approved_execution_root(plan, current, root, items, split_cache, excluded):
            raise ScopeError("SCOPE_PLAN_STALE", "the approved root policy changed", reason=FailureReason.CONFLICT)
    # 4. 연결이 켜져 있고 권한이 바뀌지 않았는지
    enabled = bool(target.enabled) if plan.kind == "aws" else (
        target.status != "DISABLED" and not (target.credential_evidence or {}).get("revoked_at"))
    auth = auth_revision(plan.kind, target)
    if not enabled or plan.auth_revision != auth or profile.auth_revision != auth:
        raise ScopeError("NEEDS_SCOPE_REVIEW", "the connection authorization changed", reason=FailureReason.CONFLICT)
    # 5. 계획 만료
    if require_unexpired and plan.expires_at:
        expiry = plan.expires_at if plan.expires_at.tzinfo else plan.expires_at.replace(tzinfo=_dt.UTC)
        if expiry <= (now or _now()):
            raise ScopeError("SCOPE_PLAN_EXPIRED", "prepare a new preview", reason=FailureReason.EXPIRED)


_JOB_STATUS = {"QUEUED": "QUEUED", "RUNNING": "RUNNING", "SUCCEEDED": "COMPLETED", "FAILED": "FAILED",
               "CANCELLING": "CANCELLING", "CANCELLED": "CANCELLED"}


def active_scan_public(job) -> dict | None:
    """
    설치의 콘텐츠 스캔 자리를 차지한 스캔 (대시보드에 보여 주는 모양)

    Args:
        job: 스캔 작업 (없으면 None)

    Returns:
        dict | None: id·kind·status·connection_id·mode·created_at·started_at, 작업이 없으면 None
    """
    if job is None:
        return None
    return {"id": str(job.id), "kind": job.kind, "status": job.status,
            "connection_id": str(job.connection_id) if job.connection_id else None,
            "mode": (job.payload or {}).get("mode", "BASELINE"),
            "created_at": _iso(job.created_at), "started_at": _iso(job.started_at)}


# 이 표시로 쓴 coverage는 형식 때문에 건너뛴 것(압축 파일·PDF·이미지)을 `failed`와 따로 센다. 예전 coverage는 지원하지
# 않는 형식을 `failed`에, 이미지를 `skipped_unsupported`에 넣었으므로 기록된 그대로 읽고 다시 나누지 않는다
FAILURE_BASIS = "EXCLUDES_FORMAT_SKIPS"


def rule_basis(coverage: dict, current_digest: str) -> str:
    """
    끝난 실행의 탐지 정책이 지금 정책과 어떤지

    Args:
        coverage: 실행의 coverage
        current_digest: 지금 detection digest

    Returns:
        str: CURRENT·PREVIOUS·UNRECORDED
    """
    recorded = (coverage or {}).get("detection_policy_digest")
    if not recorded:
        return "UNRECORDED"
    return "CURRENT" if recorded == current_digest else "PREVIOUS"


def job_is_partial(job) -> bool:
    """
    실행이 일부만 됐는지 (실패·건너뜀·루트 실패·루트 미완료·중지 사유 중 하나라도 있으면)

    Args:
        job: 스캔 작업

    Returns:
        bool: 일부만 됐으면 True
    """
    cov = job.coverage or {}
    return bool(
        int(cov.get("failed", job.objects_failed or 0) or 0)
        or int(cov.get("skipped", 0) or 0)
        or int(cov.get("skipped_unsupported", 0) or 0)
        or int(cov.get("skipped_media", 0) or 0)
        or int(cov.get("skipped_oversize", 0) or 0)
        or int(cov.get("roots_failed", 0) or 0)
        or cov.get("root_coverage_complete") is False
        or cov.get("stopped_reason")
    )


def job_error_code(job) -> str | None:
    """
    저장한 기계 오류 코드만 드러냄 (예외 문구·본문은 절대 드러내지 않는다)

    Args:
        job: 스캔 작업

    Returns:
        str | None: 오류 코드 (형식이 맞지 않으면 SCAN_FAILED), 오류가 없으면 None
    """
    if not job.error:
        return None
    code = job.error.split(":", 1)[0].strip()
    return code if re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,95}", code) else "SCAN_FAILED"


def job_superseded(job) -> bool:
    """
    연결 설정(판)이 바뀌어 새 수집으로 이어진 이전 판 수집인지 — "대체됨"이고 실패로 세지 않는다.
    판이 같은데 실제 오류로 끝난 수집은 그 오류 코드라 실패 그대로다

    Args:
        job: 스캔 작업

    Returns:
        bool: FAILED이고 오류 코드가 SUPERSEDED_REASON이면 True
    """
    return job.status == "FAILED" and job_error_code(job) == SUPERSEDED_REASON


def run_public(job, kind: str, connection_id) -> dict:
    """
    범위 작업 하나에 대한 대시보드의 ScopeRun

    Args:
        job: 스캔 작업
        kind: 연결 종류
        connection_id: 연결 ID

    Returns:
        dict: 실행 (상태·개수·바이트·요청·엔진·사유 코드 등)
    """

    from cremore.engine.extraction.extraction_contract_engine import public_reasons

    p = job.payload or {}
    cov = job.coverage or {}
    failed = int(cov.get("failed", job.objects_failed or 0) or 0)
    skipped = int(cov.get("skipped", 0) or 0)
    partial = job_is_partial(job)
    status = _JOB_STATUS.get(job.status, job.status)
    if job.status == "SUCCEEDED" and partial:
        status = "PARTIAL"
    out = {"kind": kind, "connection_id": str(connection_id), "id": str(job.id), "profile_id": str(p.get("profile_id", "")),
           "profile_version": int(p.get("profile_version", 0) or 0), "scope_snapshot_id": str(p.get("plan_id", "")),
           "trigger": p.get("trigger", "BASELINE"), "mode": p.get("mode", "BASELINE"), "status": status,
           "attempted": int(cov.get("attempted", job.objects + failed) or 0), "succeeded": int(cov.get("succeeded", job.objects) or 0),
           "failed": failed, "skipped": skipped, "bytes": int(cov.get("bytes", 0) or 0), "requests": int(cov.get("requests", 0) or 0),
           "engine_name": cov.get("engine_name") or NOT_RECORDED,
           "engine_version": cov.get("engine_version") or NOT_RECORDED,
           "created_at": _iso(job.created_at) or NOT_RECORDED}
    out["extraction_reasons"] = public_reasons(cov.get("extraction_reasons"))
    if job.finished_at:
        out["completed_at"] = _iso(job.finished_at)
    if "root_coverage_complete" in cov:
        out["root_coverage_complete"] = bool(cov["root_coverage_complete"])
    if cov.get("coverage_basis"):
        out["coverage_basis"] = cov["coverage_basis"]
    for key in ("count_basis", "timings", "reused", "skipped_archived", "skipped_submodules", "skipped_unchanged",
                "skipped_unsupported", "skipped_media", "skipped_oversize", "failure_basis"):
        if key in cov:
            out[key] = cov[key]
    if job.status == "SUCCEEDED" and not partial:
        out["result_status"] = "SCANNED"
    if job.status == "SUCCEEDED":
        out["count_status"] = "OBSERVED_OBJECTS_ONLY"
        out["content_bytes"] = out["bytes"]
    reason = job_error_code(job) if job.error else (cov.get("stopped_reason") or None)
    if reason:
        out["reason_code"] = reason
    return out
