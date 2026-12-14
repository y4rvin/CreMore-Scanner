"""
범위 카탈로그와 선택 초안

1. 카탈로그 한 쪽: 대상의 리소스 목록 (메타데이터만, 목록에 있다고 콘텐츠 읽기가 승인되지 않는다)
2. 카탈로그 새로 고침: 메타데이터 목록 작업을 넣는다 (기다리는 단순 새로 고침은 겹쳐 넣지 않는다). 새 리소스도 읽는 범위가
   있는 연결은 작업자가 SCOPE_CATALOG_REFRESH_MINUTES마다 넣는다(poll_new_resource_catalogs)
3. 선택 초안: 질의에 맞는 리소스를 정확한 ID로 고정하고, 볼 때 만료·카탈로그 변경을 확인한다
"""

from __future__ import annotations

import datetime as _dt
import fnmatch
import logging
from types import SimpleNamespace

from cremore.config import SCOPE_CATALOG_REFRESH_MINUTES, SCOPE_DRAFT_TTL
from cremore.engine.model.domain_model import ScanJob, ScopeCatalog, SelectionDraft
from cremore.engine.scanning import scope_engine as _scope
from cremore.engine.source.source_lookup_engine import provider_to_source
from cremore.service import scope_service
from cremore.service.service_error import ServiceError
from cremore.utils.failure import FailureReason
from cremore.utils.logger import STACK_ONLY
from cremore.utils.time_format import utc_now

logger = logging.getLogger(__name__)


def _refresh_reason(repo, catalog) -> str | None:
    """카탈로그 새로 고침 작업이 보이는 사유 코드 (대기·실행 중·실패 코드, 그 밖에는 None)"""
    if catalog is None or catalog.refresh_job_id is None:
        return None
    job = repo.get_job(catalog.refresh_job_id)
    if job is None:
        return None
    if job.status == "QUEUED":
        return "REFRESH_QUEUED"
    if job.status == "RUNNING":
        return "REFRESH_RUNNING"
    if job.status == "FAILED":
        return (job.error or "REFRESH_FAILED").split(":", 1)[0].strip()
    return None


def catalog_view(ctx, kind: str, connection_id: str, query: dict) -> dict:
    """
    대상 리소스 카탈로그의 한 쪽

    Args:
        ctx: AppContext
        kind: "source" 또는 "aws"
        connection_id: 대상 ID
        query: 검색·선택 상태·커서 (요청의 쿼리 문자열이나 본문)

    Returns:
        dict: 카탈로그 머리, 이 쪽의 항목, 아는 개수, 다음 커서
    """
    _target, provider, _enabled, auth, cid = scope_service.scope_target(ctx, kind, connection_id)
    try:
        normalized = _scope.normalize_query(query)
        catalog, items, count, cursor = ctx.catalog_store.page(kind, cid, normalized)
        header = catalog.model_copy(update={"items": []}) if catalog else None
        page = _scope.catalog_page(header, kind, cid, provider, auth, {**normalized, "cursor": None},
                                   reason_code=_refresh_reason(ctx.repo, catalog), metadata_search_enabled=provider == "notion")
        page.update(items=items, known_count=count, has_more=cursor is not None)
        if provider == "jenkins":
            # Jenkins 목록은 작업과 폴더가 한 종류다. 화면은 작업만 센다(맞는 수 - 폴더 수)
            page["folder_count"] = ctx.catalog_store.folder_count(kind, cid, normalized)
        if cursor:
            page["next_cursor"] = cursor
        return page
    except _scope.ScopeError as exc:
        raise scope_service.scope_error(exc)


def _refresh_job(ctx, kind: str, connection_id: str, extra: dict | None = None) -> ScanJob:
    """메타데이터만 읽는 목록 작업(catalog-refresh) 하나를 넣는다(꺼진 연결은 409 CONNECTION_PAUSED)"""
    target, provider, enabled, auth, cid = scope_service.scope_target(ctx, kind, connection_id)
    if not enabled:
        raise ServiceError(FailureReason.CONFLICT, "CONNECTION_PAUSED: the connection is disabled or its credential was revoked")
    payload = {**scope_service.base_payload(ctx, kind, target, provider), "connection_kind": kind, "connection_id": str(cid),
               "provider": provider, "source_type": provider_to_source(provider), "auth_revision": auth,
               **(extra or {})}
    return ctx.repo.enqueue_job(ScanJob(kind="catalog-refresh", payload=payload, connection_id=cid))


def _enqueue_refresh(ctx, kind: str, connection_id: str, extra: dict | None = None):
    """메타데이터만 읽는 목록 작업을 넣는다. 기다리거나 도는 단순 새로 고침이 있으면 겹쳐 넣지 않고 그 카탈로그를 돌려준다"""
    repo = ctx.repo
    _target, _provider, enabled, auth, cid = scope_service.scope_target(ctx, kind, connection_id)
    catalog = ctx.catalog_store.header(kind, cid)
    if enabled and not extra and _refresh_reason(repo, catalog) in ("REFRESH_QUEUED", "REFRESH_RUNNING"):
        return catalog
    job = _refresh_job(ctx, kind, connection_id, extra)
    base = catalog or ScopeCatalog(kind=kind, connection_id=cid, auth_revision=auth)
    return ctx.catalog_store.save_header(base.model_copy(update={"refresh_job_id": job.id, "reason_code": None}))


def poll_new_resource_catalogs(repo, settings, *, now=None) -> int:
    """
    새 리소스도 읽는 범위가 있는 연결의 목록을 SCOPE_CATALOG_REFRESH_MINUTES마다 다시 읽게 함(작업자 작업 — API는 SaaS·클라우드에
    나가지 않는다). 새 리소스는 다음 계획에 들어간다

    Args:
        repo: 저장소
        settings: 설정
        now: 지금 시각

    Returns:
        int: 새로 넣은 목록 새로 고침 작업 수
    """
    from cremore.engine.store.catalog_store import CatalogStore

    now = now or utc_now()
    ctx = SimpleNamespace(repo=repo, settings=settings, catalog_store=CatalogStore(repo))
    seen, queued, cursor = set(), 0, None
    while True:
        profiles, cursor = repo.list_scope_profiles_page(cursor=cursor)
        for profile in profiles:
            key = (profile.kind, profile.connection_id)
            if not profile.include_new_resources or key in seen:
                continue
            seen.add(key)
            header, interval = ctx.catalog_store.header(*key), _dt.timedelta(minutes=SCOPE_CATALOG_REFRESH_MINUTES)
            # 마지막 목록이나 마지막으로 넣은 새로 고침(실패했어도)이 간격 안이면 넣지 않는다 — 실패하는 연결에 매번 넣지 않게
            last = repo.get_job(header.refresh_job_id) if header and header.refresh_job_id else None
            if ((header and header.refreshed_at and now - header.refreshed_at < interval)
                    or (last is not None and last.created_at and now - last.created_at < interval)):
                continue
            try:
                after = _enqueue_refresh(ctx, profile.kind, str(profile.connection_id))
            except ServiceError:  # 꺼진 연결·없는 대상은 다음에 다시 본다
                logger.debug("poll_new_resource_catalogs: skipped", exc_info=True, extra=STACK_ONLY)
                continue
            queued += int(after.refresh_job_id != (header.refresh_job_id if header else None))
        if not cursor:
            return queued


def refresh(ctx, kind: str, connection_id: str) -> dict:
    """
    메타데이터 새로 고침(catalog-refresh 작업)을 넣고 카탈로그 첫 쪽을 돌려준다. 콘텐츠는 스캔하지 않는다

    Args:
        ctx: AppContext
        kind: "source" 또는 "aws"
        connection_id: 대상 ID

    Returns:
        dict: 카탈로그 첫 쪽
    """
    _enqueue_refresh(ctx, kind, connection_id)
    return catalog_view(ctx, kind, connection_id, {})


def resolve_reference(ctx, kind: str, connection_id: str, body: dict) -> dict:
    """
    이미 승인된 SaaS·클라우드 참조 하나를 이 연결로 확인하는 새로 고침을 넣는다 (메타데이터만)

    Args:
        ctx: AppContext
        kind: "source" 또는 "aws"
        connection_id: 대상 ID
        body: {"reference": SaaS·클라우드 참조 (2048자 이하)}

    Returns:
        dict: 카탈로그 첫 쪽
    """
    reference = (body or {}).get("reference")
    if not isinstance(reference, str) or not reference.strip() or len(reference) > 2048:
        raise ServiceError(FailureReason.INVALID, "reference is required")
    _enqueue_refresh(ctx, kind, connection_id, {"reference": reference.strip()})
    return catalog_view(ctx, kind, connection_id, {})


def notion_search(ctx, kind: str, connection_id: str, body: dict) -> dict:
    """
    통합이 닿는 범위 안에서 Notion 제목 검색 작업을 넣는다 (메타데이터만)

    Args:
        ctx: AppContext
        kind: "source" 또는 "aws"
        connection_id: 대상 ID
        body: {"query": 검색어 (256자 이하)}

    Returns:
        dict: 넣은 작업 ID와 상태
    """
    _target, provider, _e, _a, _c = scope_service.scope_target(ctx, kind, connection_id)
    if provider != "notion":
        raise ServiceError(FailureReason.INVALID, "metadata search is only available for Notion connections")
    query = (body or {}).get("query")
    if not isinstance(query, str) or not query.strip() or len(query) > 256:
        raise ServiceError(FailureReason.INVALID, "query is required")
    catalog = _enqueue_refresh(ctx, kind, connection_id, {"query": query.strip()})
    return {"job_id": str(catalog.refresh_job_id), "status": "QUEUED", "mode": "METADATA_ONLY"}


_FOLDER_SEGMENT_BAD = frozenset({"", ".", ".."})


def _folder_path(value) -> str:
    """저장소 안 폴더 경로(맨 위는 ""): 앞뒤 슬래시·빈 조각·./..·제어 문자 없이 2048자까지"""
    if not isinstance(value, str) or len(value) > 2048 or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ServiceError(FailureReason.INVALID, "SCOPE_FOLDERS_INVALID: path")
    if value and any(part in _FOLDER_SEGMENT_BAD for part in value.split("/")):
        raise ServiceError(FailureReason.INVALID, "SCOPE_FOLDERS_INVALID: path")
    return value


def folders(ctx, kind: str, connection_id: str, body: dict) -> dict:
    """
    검사 범위 화면의 폴더 나무 한 단계(Subversion 저장소): 그 폴더 바로 아래 폴더를 작업자가 읽는다(메타데이터만, 카탈로그는
    바꾸지 않는다)

    처음 부르면(job_id 없음) 목록 작업(catalog-refresh, payload ``folders``·``path``)을 넣고 WORKING, 그 job_id로 다시 부르면
    작업 상태를 본다. 결과는 작업의 coverage(``paths``·``more``)에 남는다.

    Args:
        ctx: AppContext
        kind: "source"
        connection_id: 소스 연결 ID
        body: {"resource_id": 카탈로그 리소스 ID, "path": 저장소 안 폴더(맨 위는 ""), "job_id"?: 앞서 받은 작업 ID}

    Returns:
        dict: {"state": "WORKING", "job_id"} · {"state": "READY", "job_id", "folders": [저장소 안 경로], "more": bool}
            · {"state": "FAILED", "job_id", "reason": 코드}

    Raises:
        ServiceError: 400 SCOPE_FOLDERS_UNSUPPORTED(Subversion 저장소가 아님)·SCOPE_FOLDERS_INVALID(경로·리소스·작업),
            409 CONNECTION_PAUSED
    """
    import uuid

    _target, provider, _enabled, _auth, cid = scope_service.scope_target(ctx, kind, connection_id)
    body = body if isinstance(body, dict) else {}
    path = _folder_path(body.get("path", ""))
    resource_id = body.get("resource_id")
    catalog = ctx.catalog_store.selected(kind, cid, [resource_id]) if isinstance(resource_id, str) else None
    item = next((i for i in (catalog.items if catalog else []) if i.get("id") == resource_id), None)
    if item is None:
        raise ServiceError(FailureReason.INVALID, "SCOPE_FOLDERS_INVALID: resource_id")
    if provider != "svn" or item.get("resource_type") != "SVN_REPOSITORY":
        raise ServiceError(FailureReason.INVALID, "SCOPE_FOLDERS_UNSUPPORTED: folders are listed for Subversion repositories")
    if body.get("job_id") is None:
        job = _refresh_job(ctx, kind, connection_id, {"folders": True, "path": path})
        return {"state": "WORKING", "job_id": str(job.id)}
    try:
        job = ctx.repo.get_job(uuid.UUID(str(body["job_id"])))
    except ValueError:
        job = None
    opened = ctx.repo.map_coordinates(cid, {"path": job.payload.get("path"), "paths": (job.coverage or {}).get("paths") or []},
                                      opening=True) if job and job.connection_id == cid else {}
    if (job is None or job.kind != "catalog-refresh" or job.connection_id != cid
            or (job.payload or {}).get("folders") is not True or opened.get("path") != path):
        raise ServiceError(FailureReason.INVALID, "SCOPE_FOLDERS_INVALID: job_id")
    if job.status in ("QUEUED", "RUNNING"):
        return {"state": "WORKING", "job_id": str(job.id)}
    if job.status != "SUCCEEDED":
        return {"state": "FAILED", "job_id": str(job.id), "reason": (job.error or job.status).split(":", 1)[0].strip()}
    return {"state": "READY", "job_id": str(job.id), "folders": opened["paths"], "more": bool((job.coverage or {}).get("more"))}


def create_selection_draft(ctx, kind: str, connection_id: str, body: dict) -> dict:
    """
    질의에 맞는 카탈로그 항목을 모두 정확한 리소스 ID로 고정한 선택 초안 (나중에 늘어나는 선택이 아니다)

    1. 수집한 카탈로그가 있는지, 이름·경로 패턴 검사
    2. 질의로 찾고 패턴으로 거른다
    3. 초안 저장 (최대 MAX_ROOTS개, 넘거나 카탈로그가 덜 모였으면 unknown_remainder)

    Args:
        ctx: AppContext
        kind: "source" 또는 "aws"
        connection_id: 대상 ID
        body: 카탈로그 질의와 선택적 patterns (* 와 ? 를 쓰는 이름·경로, 64개 이하)

    Returns:
        dict: 초안의 공개 모양과 고른 리소스
    """
    # 1. 수집한 카탈로그가 있는지, 이름·경로 패턴 검사
    _t, _p, _e, auth, cid = scope_service.scope_target(ctx, kind, connection_id)
    catalog = ctx.catalog_store.header(kind, cid)
    if catalog is None or not catalog.snapshot_id:
        raise ServiceError(FailureReason.CONFLICT, "SCOPE_CATALOG_NOT_COLLECTED: refresh the resource catalog first")
    patterns = (body or {}).get("patterns") or []
    if (not isinstance(patterns, list) or len(patterns) > 64
            or any(not isinstance(p, str) or not p.strip() or len(p) > 256 for p in patterns)):
        raise ServiceError(FailureReason.INVALID, "patterns must be up to 64 names or paths")
    patterns = [p.strip().lower() for p in patterns]
    # 2. 질의로 찾고 패턴으로 거른다
    try:
        query = _scope.normalize_query({k: v for k, v in (body or {}).items() if k != "patterns"})
    except _scope.ScopeError as exc:
        raise scope_service.scope_error(exc)
    query.pop("cursor", None)
    catalog, matches = ctx.catalog_store.matching(kind, cid, query)
    if patterns:
        limited = len(matches) > _scope.MAX_ROOTS
        matches = [item for item in matches if any(
            fnmatch.fnmatchcase(str(item.get(key) or "").lower(), pattern)
            for key in ("display_name", "canonical_reference", "provider_resource_id") for pattern in patterns)]
        query["patterns"] = patterns
    else:
        limited = False
    # 3. 초안 저장
    draft = ctx.repo.create_draft(SelectionDraft(
        kind=kind, connection_id=cid, catalog_snapshot_id=catalog.snapshot_id, auth_revision=catalog.auth_revision or auth,
        query=query, resource_ids=[i["id"] for i in matches[:_scope.MAX_ROOTS]], status="READY",
        unknown_remainder=limited or len(matches) > _scope.MAX_ROOTS or catalog.completeness != "COMPLETE",
        expires_at=utc_now() + SCOPE_DRAFT_TTL))
    return _scope.draft_public(draft, matches[:_scope.MAX_ROOTS])


def _draft_view(ctx, draft) -> dict:
    """초안의 공개 모양: 기한이 지났거나 고정한 리소스가 지금 카탈로그와 다르면 EXPIRED로 바꿔 보인다"""
    repo = ctx.repo
    if (draft.status == "READY" and draft.expires_at
            and _scope.parse_stamp(draft.expires_at.isoformat()) <= utc_now()):
        draft = repo.update_draft(draft.id, status="EXPIRED")
    resources: list = []
    if draft.status == "READY":
        catalog = ctx.catalog_store.selected(draft.kind, draft.connection_id, draft.resource_ids)
        items = {i["id"]: i for i in (catalog.items if catalog else [])}
        if catalog is None or catalog.snapshot_id != draft.catalog_snapshot_id or any(i not in items for i in draft.resource_ids):
            draft = repo.update_draft(draft.id, status="EXPIRED")
        else:
            resources = [items[i] for i in draft.resource_ids]
    return _scope.draft_public(draft, resources)


def _draft_or_404(repo, draft_id):
    draft = repo.get_draft(draft_id)
    if draft is None:
        raise ServiceError(FailureReason.NOT_FOUND, "selection draft not found")
    return draft


def get_selection_draft(ctx, draft_id) -> dict:
    """
    선택 초안 하나. 기한이 지났거나 고정한 리소스가 지금 카탈로그와 다르면 EXPIRED로 바꿔 보인다

    Args:
        ctx: AppContext
        draft_id: 초안 UUID

    Returns:
        dict: 초안의 공개 모양과 (READY면) 고른 리소스, 없으면 404
    """
    return _draft_view(ctx, _draft_or_404(ctx.repo, draft_id))


def cancel_selection_draft(repo, draft_id) -> dict:
    """
    선택 초안 취소 (QUEUED·PREPARING·READY일 때만 바뀐다)

    Args:
        repo: Repository
        draft_id: 초안 UUID

    Returns:
        dict: 초안의 공개 모양, 없으면 404
    """
    draft = _draft_or_404(repo, draft_id)
    if draft.status in ("QUEUED", "PREPARING", "READY"):
        draft = repo.update_draft(draft.id, status="CANCELLED")
    return _scope.draft_public(draft, [])
