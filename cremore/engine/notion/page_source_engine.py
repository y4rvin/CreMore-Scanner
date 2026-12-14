"""Notion 콘텐츠 소스 모듈: 워크스페이스·페이지 범위와 수집기 조립"""

from cremore.engine.notion.page_identity_engine import approved_pages
from cremore.engine.source.source_contract_model import SOURCE_CONTRACTS

_CONTRACT = SOURCE_CONTRACTS["notion"]
from cremore.config import (
    NOTION_FETCH_WORKERS,
    NOTION_INTEGRATIONS_URL,
    NOTION_REQUEST_INTERVAL_SECONDS,
)
from cremore.engine.source.source_option_engine import (
    object_bytes,
    read_concurrency,
    read_options,
    request_interval,
)

PROVIDER = _CONTRACT.provider
SOURCE_TYPE = _CONTRACT.source_type
JOB_KINDS = _CONTRACT.job_kinds
RESOURCE_TYPES = _CONTRACT.resource_types
SCOPE_KIND = _CONTRACT.scope_kind
FILTERS = ("parent_id", "known_root_id", "edited_after", "edited_before")
CAPABILITY_ORDER = 2
TOKEN_AUTH = _CONTRACT.token_auth
CAPABILITY = {"id": "notion", "name": "Notion", "command": "notion", "kind": "BATCH",
    "description": "Pages shared with the connection.",
    "credential_env": ["NOTION_TOKEN"], "external_credential_env": ["NOTION_TOKEN"],
    "profile_runnable": True, "requires_compatibility": False}
REVOCATION_GUIDANCE = (
    ("Stopping use here does not revoke the integration secret at Notion. Revoke or rotate it in "
     "Notion → Settings → Connections / My integrations."),
    NOTION_INTEGRATIONS_URL)


def validate_config(cfg):
    """
    연결 설정 검사: 연결 고급 설정 options의 키·값(모르면 ValueError). 예전 설정의 다른 키는 그대로 둔다

    Args:
        cfg: 연결 설정

    Returns:
        dict: 그대로의 설정
    """
    read_options(cfg.get("options"))
    return cfg


def job_payload(cfg):
    """
    스캔 작업 payload

    Args:
        cfg: 연결 설정

    Returns:
        dict: 연결 고급 설정 options(있을 때만). 페이지 수 상한은 두지 않는다 — 실행의 요청·시간 예산이 멈춘다
    """
    return {"options": cfg["options"]} if cfg.get("options") else {}


def job_kind(cfg):
    """
    스캔 작업 종류

    Args:
        cfg: 연결 설정

    Returns:
        str: "notion"
    """
    return "notion"


def scope_ref(cfg):
    """
    범위 참조 이름

    Args:
        cfg: 연결 설정

    Returns:
        str: "workspace"
    """
    return "workspace"


def build_collector(job, payload, *, s3_client_factory=None, http_client_factory=None,
                    max_object_bytes=None):
    """
    범위 승인이 없는 옛 작업을 거절: 이 릴리스 이전에 대기열에 들어간 작업도 포함한다

    항상 CollectorError(SCOPE_APPROVAL_REQUIRED)를 올린다.

    Args:
        job: 작업
        payload: 작업 payload
        s3_client_factory: 쓰지 않는다
        http_client_factory: 쓰지 않는다
        max_object_bytes: 쓰지 않는다
    """
    from cremore.engine.collector.collector_base_engine import CollectorError

    raise CollectorError("SCOPE_APPROVAL_REQUIRED")


def build_root(job, payload, root, *, s3_client_factory=None, http_client_factory=None,
               max_object_bytes=None, request_budget=None):
    """
    승인된 루트 하나의 Notion 수집기

    Args:
        job: 작업
        payload: 작업 payload (token)
        root: 승인된 루트 (페이지·watermark·실패 키·감시 키·페이지 메타·휴지통에서 본 페이지)
        s3_client_factory: 쓰지 않는다
        http_client_factory: HTTP 클라이언트 생성기 (없으면 ValueError)
        max_object_bytes: 객체 크기 상한
        request_budget: 스캔 전체의 요청 예산

    Returns:
        NotionCollector: 수집기
    """
    from cremore.engine.notion.page_collector_sync import NotionCollector
    from cremore.engine.source.collector_builder_engine import object_limit

    if http_client_factory is None:
        raise ValueError("scope job with a Notion root requires an http client factory")
    options = payload.get("options")
    # 토큰의 limiter가 이미 기본 간격을 지키므로, 그보다 느리게 고른 연결만 간격을 더 건다
    interval = request_interval(NOTION_REQUEST_INTERVAL_SECONDS, options)
    return NotionCollector(
        http_client_factory(), token=payload.get("token", ""), page_ids=approved_pages(root),
        max_object_bytes=object_bytes(object_limit(max_object_bytes), options), request_budget=request_budget,
        read_concurrency=read_concurrency(NOTION_FETCH_WORKERS, options),
        min_interval=interval if interval > NOTION_REQUEST_INTERVAL_SECONDS else None,
        watermark_since=root.get("watermark_since"), failed_page_ids=root.get("failed_keys"),
        watched_keys=root.get("watched_keys"), page_meta=root.get("page_meta"), durable_state=root.get("durable_state"))


def plan_metadata(payload, roots, *, http_client, request_budget):
    """
    실행 계획용으로 루트들의 승인 페이지 머리 정보를 검색에서 얻음(cremore.engine.notion.search_sync)

    Args:
        payload: 작업 payload (token)
        roots: 승인된 루트
        http_client: HTTP 클라이언트 또는 그 생성기
        request_budget: 요청 예산

    Returns:
        dict: 페이지 id -> {url, title, last_edited_time, observed_at}
    """
    from cremore.engine.notion.search_sync import plan_metadata as read

    return read(payload, roots, http_client=http_client, request_budget=request_budget)


def changes_since_batch(payload, roots, states, *, http_client, request_budget):
    """
    변경 피드: 지난번 이후 고친 승인 페이지를 검색 한 바퀴로 찾음

    Args:
        payload: 작업 payload (token)
        roots: 승인된 루트
        states: 루트별 지난 피드 상태 (cursor)
        http_client: HTTP 클라이언트 또는 그 생성기
        request_budget: 요청 예산

    Returns:
        dict: resource_id -> Changes (또는 검색이 실패한 루트는 그 CollectorError)
    """
    from cremore.engine.notion.search_sync import changes_since_batch as read

    return read(payload, roots, states, http_client=http_client, request_budget=request_budget)


def list_resources(payload, kind, cid, *, s3_client=None, http_client=None, now, request_budget):
    """
    카탈로그용 리소스 목록(메타데이터만)

    Args:
        payload: 작업 payload (token·reference·query)
        kind: 범위 종류
        cid: 연결 id
        s3_client: 쓰지 않는다
        http_client: HTTP 클라이언트 생성기 (없으면 CollectorError(NEEDS_CONFIGURATION))
        now: 관측 시각
        request_budget: 요청 예산

    Returns:
        tuple: (리소스 목록, COMPLETE·PARTIAL)
    """
    from cremore.engine.collector.collector_base_engine import CollectorError
    from cremore.engine.notion.page_catalog_engine import list_resources

    if http_client is None:
        raise CollectorError("NEEDS_CONFIGURATION", "no HTTP client")
    return list_resources(payload, kind, cid, http_client(), now, request_budget)


def check_credential(payload, *, http_client_factory=None, s3_client_factory=None, sts_client_factory=None):
    """
    연결 자격증명 확인

    Args:
        payload: 작업 payload (token)
        http_client_factory: HTTP 클라이언트 생성기
        s3_client_factory: 쓰지 않는다
        sts_client_factory: 쓰지 않는다

    Returns:
        CredentialCheck: 확인 결과
    """
    from cremore.engine.notion.credential_checker import check_notion

    return check_notion(http_client_factory(), payload.get("token", "") or "")


def exposure_context(payload, location, *, http_client, members=True):
    """
    노출된 페이지에 대해 Notion이 알려 주는 것: 마지막으로 고친 사람(cremore.service.ownership_service)

    Args:
        payload: 작업 payload (token)
        location: 노출 위치
        http_client: HTTP 클라이언트
        members: 접근 권한 목록 요청 여부 (Notion은 읽지 않는다)

    Returns:
        dict: {codeowners, author}
    """
    from cremore.engine.notion.page_context_engine import read

    return read(payload, location, http_client=http_client, members=members)
