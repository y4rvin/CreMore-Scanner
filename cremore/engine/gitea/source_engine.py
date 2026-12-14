"""
Gitea·Forgejo 콘텐츠 소스 모듈: 서버 하나의 저장소를 접근 토큰(read:repository)으로 검사(범위 화면 목록·수집기 조립·변경분·자격증명
확인·작성자)

리소스는 저장소 하나(GITEA_REPOSITORY — ID는 "소유자/저장소"), 위치는 서버 주소로 나눈다. 읽기는 api_engine, 수집 흐름은 공유
source/git_host_collector_sync.
"""

from __future__ import annotations

from cremore.config import TRIGGER_HISTORY_INTERVAL
from cremore.engine.source.git_host_collector_sync import REQUEST_INTERVAL, server_url
from cremore.engine.source.source_contract_model import SOURCE_CONTRACTS
from cremore.engine.source.source_option_engine import object_bytes, read_options, request_interval

_CONTRACT = SOURCE_CONTRACTS["gitea"]

PROVIDER = _CONTRACT.provider
SOURCE_TYPE = _CONTRACT.source_type
JOB_KINDS = _CONTRACT.job_kinds
RESOURCE_TYPES = _CONTRACT.resource_types
RESOURCE_TYPE = RESOURCE_TYPES[0]
SCOPE_KIND = _CONTRACT.scope_kind
FILTERS = ("visibility", "archived")
CAPABILITY_ORDER = 8
TOKEN_AUTH = _CONTRACT.token_auth
# 커밋 하나의 트리 나열이 사라진 경로를 확인한다(지운 파일: 정확 경로 재검사는 없음으로, 끝까지 나열한 전체 읽기는 노출을 거둔다)
CONFIRMS_REMOVALS = True
# 이력(예전 커밋) 검사를 다 따라잡은 뒤 다시 보는 간격(브랜치 head가 그대로면 요청 두 번으로 끝난다)
HISTORY_INTERVAL = TRIGGER_HISTORY_INTERVAL
CAPABILITY = {"id": "gitea", "name": "Gitea·Forgejo", "command": "gitea", "kind": "BATCH",
    "description": ("Files of the Gitea or Forgejo repositories you choose at the latest commit and in earlier commits "
                    "(access token with read:repository)."),
    "credential_env": [], "external_credential_env": [], "profile_runnable": False, "requires_compatibility": False}
REVOCATION_GUIDANCE = (
    ("Stopping use here does not revoke the access token at Gitea or Forgejo. Delete it under the token owner's "
     "Settings › Applications."),
    "https://docs.gitea.com/development/api-usage")
_CONFIG_KEYS = {"url", "insecure_http", "options"}


def _base(cfg) -> str:
    """정규화한 서버 주소(평문 http는 확인한 연결만)"""
    return server_url(cfg.get("url"), plain=cfg.get("insecure_http") is True)


def validate_config(cfg):
    """
    소스 설정 확인(url — 정규화한 서버 주소, http 주소는 insecure_http(참만), options — 연결 고급 설정). 틀리면 ValueError

    Returns:
        dict: 그 설정
    """
    if set(cfg) - _CONFIG_KEYS or cfg.get("insecure_http", True) is not True or _base(cfg) != cfg.get("url"):
        raise ValueError("gitea connection requires a normalized 'url'")
    read_options(cfg.get("options"))
    return cfg


def job_payload(cfg):
    """검사 작업 payload: 서버 주소·평문 확인·연결 고급 설정"""
    return {"url": cfg["url"], **({"insecure_http": True} if cfg.get("insecure_http") is True else {}),
            **({"options": cfg["options"]} if cfg.get("options") else {})}


def job_kind(cfg):
    """작업 종류(늘 'gitea')"""
    return "gitea"


def scope_ref(cfg):
    """설정의 범위 문자열(서버 주소)"""
    return str(cfg.get("url") or "")


def onboarding_coordinate(cfg):
    """연결 설정이 다시 만들 때 같은 소스로 보는 좌표: 서버 주소만(고급 설정을 바꿔도 같은 소스)"""
    return {"url": cfg.get("url")}


def web_link(instance: str, repository: str, sha: str, path: str, line: int | None = None) -> str:
    """
    그 커밋의 파일 화면 주소(줄이 있으면 #L<줄>)

    Examples:
        web_link("https://git.corp", "acme/app", "<sha>", "a b.env", 3) -> "https://git.corp/acme/app/src/commit/<sha>/a%20b.env#L3"
    """
    from urllib.parse import quote

    return f"{instance}/{repository}/src/commit/{sha}/{quote(path)}" + (f"#L{line}" if line else "")


def api(payload, client, budget=None):
    """payload(서버 주소·토큰·고급 설정)의 API 어댑터"""
    from cremore.engine.gitea.api_engine import GiteaApi

    options = read_options(payload.get("options"))
    return GiteaApi(client, _base(payload), payload.get("token", ""), budget=budget,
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
        job: 검사 작업
        payload: 자격증명이 풀린 작업 payload (url·insecure_http·token·options)
        root: 범위 root (provider_resource_id = "소유자/저장소", ref, paths, excluded_paths, exact_paths)
        http_client_factory: HTTP 클라이언트를 만드는 함수 (필수)
        max_object_bytes: 객체 크기 한도
        request_budget: 공통 요청 예산

    Returns:
        GitHostCollector | GitHostHistoryCollector: 수집기
    """
    from cremore.engine.source.collector_builder_engine import object_limit
    from cremore.engine.source.git_host_collector_sync import (
        GitHostCollector,
        GitHostHistoryCollector,
    )

    if http_client_factory is None:
        raise ValueError("scope job with a Gitea root requires an http client factory")
    adapter = api(payload, http_client_factory(), request_budget)
    common = {"source_type": SOURCE_TYPE, "repository": str(root["provider_resource_id"]), "instance": adapter.base,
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
    """
    변경 피드: 승인한 저장소의 브랜치 head와 cursor(지난 head 커밋) 이후 바뀐 파일(git_host_collector_sync.changes_since)

    Returns:
        Changes: 새 head cursor와 바뀐 경로
    """
    from cremore.engine.collector.collector_base_engine import NoWaitPacer
    from cremore.engine.source.git_host_collector_sync import changes_since as read

    adapter = api(payload, http_client(), request_budget)
    # 작업자 제어 루프에서 돈다: 이 토큰의 검사 속도는 따르되 한도 대기는 기다리지 않는다(한도면 다음 회차에 다시 묻는다)
    adapter.pacer = NoWaitPacer(adapter.pacer)
    return read(adapter, str(root["provider_resource_id"]), root.get("ref") or "HEAD", cursor)


def list_resources(payload, kind, cid, *, s3_client=None, http_client=None, now, request_budget):
    """
    범위 화면의 저장소 목록(토큰에 보이는 저장소 — 보관·미러 포함)

    Returns:
        tuple: (리소스 목록, 'COMPLETE' 또는 'PARTIAL')
    """
    from cremore.config import CATALOG_MAX_LISTED
    from cremore.engine.collector.collector_base_engine import CollectorError
    from cremore.engine.gitea.api_engine import visibility
    from cremore.engine.scanning.resource_model import resource

    if http_client is None:
        raise CollectorError("NEEDS_CONFIGURATION", "no HTTP client")
    adapter = api(payload, http_client(), request_budget)
    rows, complete = adapter.repositories(CATALOG_MAX_LISTED)
    out = [resource(kind, cid, RESOURCE_TYPE, row["full_name"], row["full_name"],
                    row.get("html_url") or f"{adapter.base}/{row['full_name']}", adapter.base, now=now,
                    visibility=visibility(row), default_branch=row.get("default_branch") or None,
                    last_edited_at=row.get("updated_at") or None, archived=row.get("archived"))
           for row in rows]
    return out, "COMPLETE" if complete else "PARTIAL"


def check_credential(payload, *, http_client_factory=None, s3_client_factory=None, sts_client_factory=None):
    """
    연결 자격증명 확인: 토큰으로 저장소 목록 한 쪽(limit 1)

    Returns:
        CredentialCheck: ACTIVE(서버 주소), REJECTED(401·403) 또는 INDETERMINATE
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
        status = api(payload, client).get("api/v1/repos/search", {"limit": 1}).status_code
    except CollectorError as exc:
        return CredentialCheck(INDETERMINATE, error=exc.code)
    finally:
        client.close()
    if status == 200:
        return CredentialCheck(ACTIVE, owner=_base(payload))
    if status in (401, 403):
        return CredentialCheck(REJECTED, error=f"HTTP {status}")
    return CredentialCheck(INDETERMINATE, error=f"HTTP {status}")


def exposure_context(payload, location, *, http_client=None, members=True):
    """
    발견 맥락: 그 커밋(없으면 기본 브랜치)에서 노출 경로를 마지막으로 바꾼 커밋의 작성자 전자우편·시각. CODEOWNERS·접근 권한은
    읽지 않는다

    Args:
        payload: 자격증명이 풀린 작업 payload
        location: 노출 위치 (repository = "소유자/저장소", path, version = 이력 노출이면 그 blob)
        http_client: 범위를 요청마다 다시 확인하는 HTTP 클라이언트
        members: 접근 권한도 읽을지(읽지 않는다)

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
        status = "FORBIDDEN" if exc.code == "GIT_HOST_TOKEN_REJECTED" else "UNAVAILABLE"
        return {**out, "author": {"status": status}}
    if not found:
        return {**out, "author": {"status": "NOT_FOUND"}}
    return {**out, "author": {"status": "OBSERVED", **found}}
