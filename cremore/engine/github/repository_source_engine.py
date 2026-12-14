"""GitHub 콘텐츠 소스 모듈: 저장소·조직 범위와 수집기 조립"""

import re

from cremore.config import (
    GITHUB_API_URL,
    GITHUB_COLLECTION_MAX_REPOSITORIES,
    GITHUB_REPOSITORY_READ_CONCURRENCY,
    GITHUB_REQUEST_INTERVAL_SECONDS,
    GITHUB_TOKEN_SETTINGS_URL,
    TRIGGER_HISTORY_INTERVAL,
)
from cremore.engine.source.source_contract_model import SOURCE_CONTRACTS
from cremore.engine.source.source_option_engine import (
    object_bytes,
    read_concurrency,
    read_options,
    request_interval,
)

_CONTRACT = SOURCE_CONTRACTS['github']

PROVIDER = _CONTRACT.provider
SOURCE_TYPE = _CONTRACT.source_type
JOB_KINDS = _CONTRACT.job_kinds
RESOURCE_TYPES = _CONTRACT.resource_types
SCOPE_KIND = _CONTRACT.scope_kind
FILTERS = ("organization_id", "visibility", "language", "topic", "archived", "fork", "edited_after", "edited_before")
CAPABILITY_ORDER = 1
TOKEN_AUTH = _CONTRACT.token_auth
# 트리 나열이 사라진 경로를 확인한다(변경 피드의 지운 파일은 그 경로만 다시 읽고, 끝까지 나열한 전체 읽기는 없어진 파일의 노출을 거둔다)
CONFIRMS_REMOVALS = True
# 이력(예전 커밋) 검사를 다 따라잡은 뒤 다시 보는 간격(새 커밋만 읽어 짧다)
HISTORY_INTERVAL = TRIGGER_HISTORY_INTERVAL
CAPABILITY = {"id": "github", "name": "GitHub", "command": "github", "kind": "BATCH",
    "description": "One repository (owner/repo) or every repository of an organisation (org), via the REST API.",
    "credential_env": ["GITHUB_TOKEN"], "external_credential_env": ["GITHUB_TOKEN"],
    "profile_runnable": True, "requires_compatibility": False}
REVOCATION_GUIDANCE = (
    ("Stopping use here does not revoke the token at GitHub. Delete or regenerate it under "
     "Settings → Developer settings → Personal access tokens (or uninstall the GitHub App)."),
    GITHUB_TOKEN_SETTINGS_URL)
GITHUB_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")


def validate_config(cfg):
    """
    소스 설정 확인 (org, 또는 owner·repo가 있어야 하고, 아니면 ValueError)

    Args:
        cfg: 소스 설정

    Returns:
        dict: 그 설정
    """
    for flag in ("github_secret_scanning_values", "github_actions_logs"):
        if flag in cfg and type(cfg[flag]) is not bool:
            raise ValueError(f"{flag} must be a boolean")
    read_options(cfg.get("options"))
    if cfg.get("org") or cfg.get("owner") and cfg.get("repo"):
        return cfg
    raise ValueError("github connection requires either 'org' or 'owner'+'repo'")


def onboarding_coordinate(cfg):
    """
    온보딩 좌표를 비교할 설정 (같은 조직으로 확인한 App 힌트는 빼고 본다)

    그 힌트는 토큰 선택만 바꾸고, 소스·범위의 정체는 바꾸지 않는다. Actions 읽기 켜고 끄기(github_actions_logs)도 읽는
    곳만 바꾼다.

    Args:
        cfg: 소스 설정

    Returns:
        dict: 같은 조직이면 app_organization을 뺀 설정(github_actions_logs도 뺀다)
    """
    out = dict(cfg)
    out.pop("github_actions_logs", None)
    if (out.get("auth_kind") == "GITHUB_APP" and isinstance(out.get("app_organization"), str)
            and out["app_organization"].lower() == str(out.get("org") or "").lower()):
        out.pop("app_organization")
    return out


def job_payload(cfg):
    """
    검사 작업 payload

    Args:
        cfg: 소스 설정

    Returns:
        dict: org·max_repos 또는 owner·repo·ref와 github_host·base_url(·app_organization·연결 고급 설정 options·
            Actions 읽기를 끈 연결의 actions_logs False)
    """
    from cremore.engine.github.host_engine import api_base, normalize_host

    host = normalize_host(cfg.get("github_host"))
    where = {"github_host": host, "base_url": api_base(host)}
    if cfg.get("app_organization"):
        where["app_organization"] = cfg["app_organization"]
    if cfg.get("options"):
        where["options"] = cfg["options"]
    if cfg.get("github_actions_logs") is False:  # 끈 연결만 싣는다(옛 설정·새 설정은 켬)
        where["actions_logs"] = False
    if cfg.get("org"):
        return {"org": cfg["org"], "max_repos": cfg.get("max_repos", GITHUB_COLLECTION_MAX_REPOSITORIES), **where}
    return {"owner": cfg["owner"], "repo": cfg["repo"], "ref": cfg.get("ref", "HEAD"), **where}


def job_kind(cfg):
    """
    작업 종류 (조직이면 'github-org', 저장소면 'github')

    Args:
        cfg: 소스 설정

    Returns:
        str: 작업 종류 (JOB_KINDS 중 하나)
    """
    return "github-org" if cfg.get("org") else "github"


def scope_ref(cfg):
    """
    설정의 범위 문자열 (org 또는 'owner/repo')

    Args:
        cfg: 소스 설정

    Returns:
        str: 조직 연결이면 org, 저장소 연결이면 'owner/repo'
    """
    return cfg["org"] if cfg.get("org") else f"{cfg.get('owner', '')}/{cfg.get('repo', '')}"


def build_collector(job, payload, *, s3_client_factory=None, http_client_factory=None,
                    max_object_bytes=None):
    """
    범위 없는 옛 작업은 이번 판 이전에 대기열에 쌓인 것까지 모두 거절

    늘 CollectorError(SCOPE_APPROVAL_REQUIRED)를 올린다. 범위 승인을 받은 작업은 build_root가 수집기를 만든다.

    Args:
        job: 검사 작업
        payload: 자격증명이 풀린 작업 payload
        s3_client_factory: 쓰지 않는다
        http_client_factory: 쓰지 않는다
        max_object_bytes: 쓰지 않는다
    """
    from cremore.engine.collector.collector_base_engine import CollectorError

    raise CollectorError("SCOPE_APPROVAL_REQUIRED")


def build_root(job, payload, root, *, s3_client_factory=None, http_client_factory=None,
               max_object_bytes=None, request_budget=None):
    """
    범위 root 하나(저장소와 그 안의 경로 범위)의 수집기

    Args:
        job: 검사 작업
        payload: 자격증명이 풀린 작업 payload
        root: 범위 root (provider_resource_id 'owner/repo', ref, paths, excluded_paths, exact_paths)
        s3_client_factory: 쓰지 않는다
        http_client_factory: HTTP 클라이언트를 만드는 함수 (필수)
        max_object_bytes: 객체 크기 한도
        request_budget: 공통 요청 예산

    Returns:
        GitHubCollector: 수집기(연결 고급 설정의 동시 읽기·속도 상한·파일 크기 상한을 따른다)
    """
    from cremore.engine.github.repository_collector_sync import GitHubCollector
    from cremore.engine.source.collector_builder_engine import object_limit

    if http_client_factory is None:
        raise ValueError("scope job with a GitHub root requires an http client factory")
    owner, _, repo = root["provider_resource_id"].partition("/")
    options = payload.get("options")
    common = {"token": payload.get("token", ""), "base_url": payload.get("base_url") or GITHUB_API_URL,
              "paths": root.get("paths") or [], "excluded_paths": root.get("excluded_paths") or [],
              "max_object_bytes": object_bytes(object_limit(max_object_bytes), options), "request_budget": request_budget,
              "lazy": bool(payload.get("_lazy"))}
    if root.get("history_commit"):
        # 예전 커밋에서 본 노출 하나의 다시 검사: 그 커밋의 정확 경로만 읽는다(승인한 브랜치에서 닿는 커밋만)
        from cremore.engine.github.history_collector_sync import GitHubHistoryPathCollector

        collector = GitHubHistoryPathCollector(
            http_client_factory(), owner=owner, repo=repo, ref=root.get("ref") or "HEAD",
            commit=root["history_commit"], exact_paths=root.get("exact_paths"), **common)
    elif payload.get("scan_mode") == "HISTORY":
        # 이력 검사: 모든 브랜치의 예전 커밋을 루트 상태의 진행에서 잇는다(진행이 없으면 pack을 받아 걷는다)
        from cremore.engine.github.history_clone_sync import GitHubHistoryCloneCollector

        collector = GitHubHistoryCloneCollector(
            http_client_factory(), owner=owner, repo=repo, ref=root.get("ref") or "HEAD",
            history_state=root.get("history_state"), seconds=(payload.get("budgets") or {}).get("seconds"), **common)
    else:
        # 지금 내용 검사는 (끄지 않았으면) 그 저장소의 Actions 실행 로그·산출물도 읽는다 — 진행은 루트 상태에
        collector = GitHubCollector(
            http_client_factory(), owner=owner, repo=repo, ref=root.get("ref") or "HEAD",
            exact_paths=root.get("exact_paths"), use_archive=payload.get("scan_mode", "BASELINE") == "BASELINE",
            actions=payload.get("actions_logs") is not False, provider_state=root.get("provider_state"),
            watched_keys=root.get("watched_keys"), durable_state=root.get("durable_state"), **common)
    collector.read_concurrency = read_concurrency(GITHUB_REPOSITORY_READ_CONCURRENCY, options)
    # 설치 단위 간격(GITHUB_REQUEST_INTERVAL_SECONDS)이 이미 지키는 값보다 느리게 고른 연결만 간격을 더 건다
    interval = request_interval(GITHUB_REQUEST_INTERVAL_SECONDS, options)
    collector.min_interval = interval if interval > GITHUB_REQUEST_INTERVAL_SECONDS else None
    return collector


def changes_since(payload, root, cursor, *, http_client, request_budget):
    """
    변경 피드: 브랜치 head와 cursor 이후 바뀐 파일 (cremore.service.change_feed_service, change_feed_sync)

    Args:
        payload: 자격증명이 풀린 작업 payload (token·base_url)
        root: 범위 root (provider_resource_id 'owner/repo', ref)
        cursor: 지난 확인의 "<sha> <ETag>" (처음이면 빈 값)
        http_client: HTTP 클라이언트를 만드는 함수
        request_budget: 공통 요청 예산

    Returns:
        Changes: 새 head cursor와 바뀐 경로 (change_feed_sync.changes_since의 결과)
    """
    from cremore.engine.github.change_feed_sync import changes_since as read

    return read(payload, root, cursor, http_client=http_client, request_budget=request_budget)


def unreachable_commits(collector, commits):
    """
    다시 검사한 경로의 이력 노출 커밋 가운데 이력 검사가 걷는 브랜치 어디에서도 닿지 않는 것 (history_collector_sync)

    Args:
        collector: 같은 저장소를 읽은 수집기 (클라이언트·토큰·ref·요청 예산)
        commits: 확인할 커밋 SHA

    Returns:
        set[str]: 닿지 않는 커밋 (확실하지 않으면 넣지 않는다)
    """
    from cremore.engine.github.history_collector_sync import unreachable_commits as find

    return find(collector, commits)


def list_resources(payload, kind, cid, *, s3_client=None, http_client=None, now, request_budget):
    """
    범위 화면의 저장소 목록 (repository_catalog_engine)

    Args:
        payload: 자격증명이 풀린 작업 payload (org 또는 owner·repo, token, base_url)
        kind: 리소스 종류
        cid: 연결 ID
        s3_client: 쓰지 않는다
        http_client: HTTP 클라이언트를 만드는 함수 (필수, 없으면 CollectorError NEEDS_CONFIGURATION)
        now: 목록을 만든 시각
        request_budget: 공통 요청 예산

    Returns:
        tuple: (리소스 목록, 'COMPLETE' 또는 'PARTIAL')
    """
    from cremore.engine.collector.collector_base_engine import CollectorError
    from cremore.engine.github.repository_catalog_engine import catalog_resources

    if http_client is None:
        raise CollectorError("NEEDS_CONFIGURATION", "no HTTP client")
    return catalog_resources(payload, kind, cid, http_client(), now, request_budget)


def check_credential(payload, *, http_client_factory=None, s3_client_factory=None, sts_client_factory=None):
    """
    연결 자격증명 확인 (credential_checker.check_github)

    Args:
        payload: 자격증명이 풀린 작업 payload (token·base_url)
        http_client_factory: HTTP 클라이언트를 만드는 함수 (필수)
        s3_client_factory: 쓰지 않는다
        sts_client_factory: 쓰지 않는다

    Returns:
        CredentialCheck: ACTIVE(소유자·권한), REJECTED 또는 INDETERMINATE
    """
    from cremore.engine.github.credential_checker import check_github

    return check_github(http_client_factory(), payload.get("token", "") or "",
                        base_url=str(payload.get("base_url") or GITHUB_API_URL))


# exposure_context가 구성원 목록을 페이지로 나눠 읽을 수 있다(member_page)
CONTEXT_MEMBER_PAGING = True


def exposure_context(payload, location, *, http_client, members=True, member_page=1):
    """
    노출된 파일에 대해 GitHub가 알려 주는 것: CODEOWNERS, 마지막 커밋, 저장소 collaborator (file_context_engine.read)

    Args:
        payload: 자격증명이 풀린 작업 payload (token·base_url)
        location: 노출 위치 (repository 'owner/repo', path, commit)
        http_client: HTTP 클라이언트
        members: 구성원도 읽을지
        member_page: 구성원 시작 페이지 (1보다 크면 구성원만 읽는다)

    Returns:
        dict: codeowners·author(·members)
    """
    from cremore.engine.github.file_context_engine import read

    return read(payload, location, http_client=http_client, members=members, member_page=member_page)


def queue_changes(body, attributes, roots):
    """
    고객 자신의 큐에서 온 알림 (cremore.service.trigger_service, change_feed_sync.queue_changes)

    Args:
        body: webhook 본문
        attributes: 큐 메시지 속성 (쓰지 않는다)
        roots: 범위의 root 목록

    Returns:
        dict | None: push 본문이 아니면 None, 읽을 브랜치가 아니면 빈 dict, 아니면 root 다시 읽기
    """
    from cremore.engine.github.change_feed_sync import queue_changes as read

    return read(body, attributes, roots)
