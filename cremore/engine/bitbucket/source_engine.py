"""
Bitbucket 콘텐츠 소스 모듈: Bitbucket Cloud 워크스페이스 하나 또는 Bitbucket Data Center 서버 하나의 저장소를 읽기 토큰으로 검사
(범위 화면 목록·수집기 조립·변경분·자격증명 확인·작성자)

리소스는 저장소 하나(BITBUCKET_REPOSITORY — ID는 Cloud "워크스페이스/저장소", Data Center "프로젝트 키/저장소"), 위치는 서버 주소로
나눈다(Cloud는 https://bitbucket.org). 읽기는 api_engine, 수집 흐름은 공유 source/git_host_collector_sync.
"""

from __future__ import annotations

from urllib.parse import quote

from cremore.config import TRIGGER_HISTORY_INTERVAL
from cremore.engine.source.git_host_collector_sync import REQUEST_INTERVAL, server_url
from cremore.engine.source.source_contract_model import SOURCE_CONTRACTS
from cremore.engine.source.source_option_engine import object_bytes, read_options, request_interval

_CONTRACT = SOURCE_CONTRACTS["bitbucket"]

PROVIDER = _CONTRACT.provider
SOURCE_TYPE = _CONTRACT.source_type
JOB_KINDS = _CONTRACT.job_kinds
RESOURCE_TYPES = _CONTRACT.resource_types
RESOURCE_TYPE = RESOURCE_TYPES[0]
SCOPE_KIND = _CONTRACT.scope_kind
FILTERS = ("visibility", "archived")
CAPABILITY_ORDER = 9
TOKEN_AUTH = _CONTRACT.token_auth
CONFIRMS_REMOVALS = True
HISTORY_INTERVAL = TRIGGER_HISTORY_INTERVAL
CLOUD = "cloud"
DATA_CENTER = "data_center"
CLOUD_INSTANCE = "https://bitbucket.org"
CAPABILITY = {"id": "bitbucket", "name": "Bitbucket", "command": "bitbucket", "kind": "BATCH",
    "description": ("Files of the Bitbucket Cloud or Data Center repositories you choose at the latest commit and in earlier "
                    "commits (repository read token)."),
    "credential_env": [], "external_credential_env": [], "profile_runnable": False, "requires_compatibility": False}
REVOCATION_GUIDANCE = (
    ("Stopping use here does not revoke the token at Bitbucket. Revoke it where it was created (workspace, project or "
     "repository settings › Access tokens, or the user's API tokens / HTTP access tokens)."),
    "https://support.atlassian.com/bitbucket-cloud/docs/using-access-tokens/")


def validate_config(cfg):
    """
    소스 설정 확인: Cloud {edition cloud, workspace}, Data Center {edition data_center, url(정규화), insecure_http(참만)},
    둘 다 options(연결 고급 설정). 틀리면 ValueError

    Returns:
        dict: 그 설정
    """
    from cremore.engine.bitbucket.api_engine import WORKSPACE

    edition = cfg.get("edition")
    if edition == CLOUD:
        if set(cfg) - {"edition", "workspace", "options"} or not WORKSPACE.fullmatch(str(cfg.get("workspace") or "")):
            raise ValueError("bitbucket cloud connection requires a 'workspace'")
    elif edition == DATA_CENTER:
        if (set(cfg) - {"edition", "url", "insecure_http", "options"} or cfg.get("insecure_http", True) is not True
                or server_url(cfg.get("url"), plain=cfg.get("insecure_http") is True) != cfg.get("url")):
            raise ValueError("bitbucket data center connection requires a normalized 'url'")
    else:
        raise ValueError("bitbucket connection requires an 'edition'")
    read_options(cfg.get("options"))
    return cfg


def job_payload(cfg):
    """검사 작업 payload: 판과 워크스페이스 또는 서버 주소(·평문 확인)·연결 고급 설정"""
    keys = ("edition", "workspace", "url", "insecure_http", "options")
    return {key: cfg[key] for key in keys if cfg.get(key)}


def job_kind(cfg):
    """작업 종류(늘 'bitbucket')"""
    return "bitbucket"


def instance_of(cfg) -> str:
    """노출 위치를 나누는 서버 주소(Cloud는 https://bitbucket.org)"""
    return CLOUD_INSTANCE if cfg.get("edition") == CLOUD else str(cfg.get("url") or "")


def scope_ref(cfg):
    """설정의 범위 문자열(Cloud는 bitbucket.org/<워크스페이스>, Data Center는 서버 주소)"""
    return f"bitbucket.org/{cfg.get('workspace')}" if cfg.get("edition") == CLOUD else str(cfg.get("url") or "")


def onboarding_coordinate(cfg):
    """연결 설정이 다시 만들 때 같은 소스로 보는 좌표: 판과 워크스페이스 또는 서버 주소"""
    return {key: cfg.get(key) for key in ("edition", "workspace", "url") if cfg.get(key)}


def web_link(instance: str, repository: str, sha: str, path: str, line: int | None = None) -> str:
    """
    그 커밋의 파일 화면 주소

    Examples:
        web_link("https://bitbucket.org", "acme/app", "<sha>", "a.env", 3) -> "https://bitbucket.org/acme/app/src/<sha>/a.env#lines-3"
        web_link("https://bb.corp", "PRJ/app", "<sha>", "a.env", 3) -> "https://bb.corp/projects/PRJ/repos/app/browse/a.env?at=<sha>#3"
    """
    owner, _, name = repository.partition("/")
    if instance == CLOUD_INSTANCE:
        return f"{instance}/{repository}/src/{sha}/{quote(path)}" + (f"#lines-{line}" if line else "")
    return (f"{instance}/projects/{quote(owner, safe='~')}/repos/{quote(name, safe='')}/browse/{quote(path)}?at={sha}"
            + (f"#{line}" if line else ""))


def api(payload, client, budget=None):
    """payload의 판에 맞는 API 어댑터"""
    from cremore.engine.bitbucket.api_engine import (
        CLOUD_INTERVAL,
        BitbucketCloudApi,
        BitbucketDataCenterApi,
    )

    options = read_options(payload.get("options"))
    if payload.get("edition") == CLOUD:
        return BitbucketCloudApi(client, payload["workspace"], payload.get("token", ""), budget=budget,
                                 interval=request_interval(CLOUD_INTERVAL, options))
    base = server_url(payload.get("url"), plain=payload.get("insecure_http") is True)
    return BitbucketDataCenterApi(client, base, payload.get("token", ""), budget=budget,
                                  interval=request_interval(REQUEST_INTERVAL, options))


def build_collector(job, payload, *, s3_client_factory=None, http_client_factory=None, max_object_bytes=None):
    """범위 없는 옛 작업은 받지 않는다(늘 CollectorError SCOPE_APPROVAL_REQUIRED) — 범위 승인 작업은 build_root가 만든다"""
    from cremore.engine.collector.collector_base_engine import CollectorError

    raise CollectorError("SCOPE_APPROVAL_REQUIRED")


def build_root(job, payload, root, *, s3_client_factory=None, http_client_factory=None,
               max_object_bytes=None, request_budget=None):
    """
    범위 root 하나(저장소와 그 안의 경로 범위)의 수집기

    Args:
        payload: 자격증명이 풀린 작업 payload (edition·workspace 또는 url·token·options)
        root: 범위 root (provider_resource_id = "워크스페이스/저장소" 또는 "프로젝트 키/저장소", ref, paths, excluded_paths, exact_paths)
        http_client_factory: HTTP 클라이언트를 만드는 함수 (필수)

    Returns:
        GitHostCollector | GitHostHistoryCollector: 수집기
    """
    from cremore.engine.source.collector_builder_engine import object_limit
    from cremore.engine.source.git_host_collector_sync import (
        GitHostCollector,
        GitHostHistoryCollector,
    )

    if http_client_factory is None:
        raise ValueError("scope job with a Bitbucket root requires an http client factory")
    adapter = api(payload, http_client_factory(), request_budget)
    common = {"source_type": SOURCE_TYPE, "repository": str(root["provider_resource_id"]), "instance": instance_of(payload),
              "ref": root.get("ref") or "HEAD", "paths": root.get("paths") or [],
              "excluded_paths": root.get("excluded_paths") or [],
              "max_object_bytes": object_bytes(object_limit(max_object_bytes), payload.get("options")),
              "request_budget": request_budget}
    if payload.get("scan_mode") == "HISTORY":
        return GitHostHistoryCollector(adapter, history_state=root.get("history_state"),
                                       seconds=(payload.get("budgets") or {}).get("seconds"), **common)
    return GitHostCollector(adapter, exact_paths=root.get("exact_paths"), lazy=bool(payload.get("_lazy")),
                            use_archive=payload.get("scan_mode", "BASELINE") == "BASELINE", **common)


def changes_since(payload, root, cursor, *, http_client, request_budget):
    """변경 피드: 승인한 저장소의 브랜치 head와 cursor 이후 바뀐 파일(git_host_collector_sync.changes_since)"""
    from cremore.engine.collector.collector_base_engine import NoWaitPacer
    from cremore.engine.source.git_host_collector_sync import changes_since as read

    adapter = api(payload, http_client(), request_budget)
    # 작업자 제어 루프에서 돈다: 이 토큰의 검사 속도는 따르되 한도 대기는 기다리지 않는다(한도면 다음 회차에 다시 묻는다)
    adapter.pacer = NoWaitPacer(adapter.pacer)
    return read(adapter, str(root["provider_resource_id"]), root.get("ref") or "HEAD", cursor)


def list_resources(payload, kind, cid, *, s3_client=None, http_client=None, now, request_budget):
    """
    범위 화면의 저장소 목록(Cloud는 워크스페이스의 저장소, Data Center는 토큰에 보이는 저장소 — 보관 포함)

    Returns:
        tuple: (리소스 목록, 'COMPLETE' 또는 'PARTIAL')
    """
    from cremore.config import CATALOG_MAX_LISTED
    from cremore.engine.collector.collector_base_engine import CollectorError
    from cremore.engine.scanning.resource_model import resource

    if http_client is None:
        raise CollectorError("NEEDS_CONFIGURATION", "no HTTP client")
    rows, complete = api(payload, http_client(), request_budget).repositories(CATALOG_MAX_LISTED)
    where = instance_of(payload)
    out = [resource(kind, cid, RESOURCE_TYPE, row["full_name"], row["full_name"],
                    row.get("html_url") or f"{where}/{row['full_name']}", where, now=now,
                    visibility="PRIVATE" if row.get("private") else "PUBLIC",
                    default_branch=row.get("default_branch") or None, last_edited_at=row.get("updated_at") or None,
                    archived=row.get("archived"))
           for row in rows]
    return out, "COMPLETE" if complete else "PARTIAL"


def check_credential(payload, *, http_client_factory=None, s3_client_factory=None, sts_client_factory=None):
    """
    연결 자격증명 확인: 저장소 목록 한 쪽

    Returns:
        CredentialCheck: ACTIVE(범위 문자열), REJECTED(토큰 거절·권한 없음) 또는 INDETERMINATE
    """
    from cremore.engine.collector.collector_base_engine import CollectorError
    from cremore.engine.collector.credential_result_model import (
        ACTIVE,
        INDETERMINATE,
        REJECTED,
        CredentialCheck,
    )

    client = http_client_factory()
    try:
        api(payload, client).repositories(1)
    except CollectorError as exc:
        rejected = exc.code in ("GIT_HOST_TOKEN_REJECTED", "GIT_HOST_SCOPE_MISSING")
        return CredentialCheck(REJECTED if rejected else INDETERMINATE, error=exc.code)
    finally:
        client.close()
    return CredentialCheck(ACTIVE, owner=scope_ref(payload))


def exposure_context(payload, location, *, http_client=None, members=True):
    """
    발견 맥락: 그 커밋(없으면 기본 브랜치)에서 노출 경로를 마지막으로 바꾼 커밋의 작성자 전자우편·시각

    Returns:
        dict: {"codeowners": {"status": "UNSUPPORTED"}, "author": {"status", "login", "at", "revision"}}
    """
    from cremore.engine.collector.collector_base_engine import CollectorError

    out = {"codeowners": {"status": "UNSUPPORTED"}}
    adapter = api(payload, http_client)
    repository = str(location.get("repository") or "")
    try:
        commit = str(location.get("commit") or "")
        if len(commit) != 40:
            info = adapter.info(repository)
            commit = adapter.head(repository, info.default_branch) if info and not info.empty else ""
        found = adapter.last_change(repository, commit, str(location.get("path") or "")) if commit else None
    except CollectorError as exc:
        return {**out, "author": {"status": "FORBIDDEN" if exc.code == "GIT_HOST_TOKEN_REJECTED" else "UNAVAILABLE"}}
    if not found:
        return {**out, "author": {"status": "NOT_FOUND"}}
    return {**out, "author": {"status": "OBSERVED", **found}}
