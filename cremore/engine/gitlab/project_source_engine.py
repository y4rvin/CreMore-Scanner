"""GitLab 콘텐츠 소스 모듈: 최상위 그룹의 프로젝트 저장소를 수집용 토큰으로 검사(범위 화면 목록·수집기 조립·자격증명 확인·작성자)"""

import datetime as dt
import logging
import re
from urllib.parse import quote

from cremore.config import (
    GITLAB_PROJECT_READ_CONCURRENCY,
    GITLAB_SELF_MANAGED_READ_CONCURRENCY,
    TRIGGER_HISTORY_INTERVAL,
)
from cremore.engine.gitlab.address_engine import ADDRESS_RE, origin
from cremore.engine.source.source_contract_model import SOURCE_CONTRACTS
from cremore.engine.source.source_option_engine import (
    object_bytes,
    read_concurrency,
    read_options,
    snippets_and_wikis,
)
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)
_CONTRACT = SOURCE_CONTRACTS["gitlab"]

PROVIDER = _CONTRACT.provider
SOURCE_TYPE = _CONTRACT.source_type
JOB_KINDS = _CONTRACT.job_kinds
RESOURCE_TYPES = _CONTRACT.resource_types
SCOPE_KIND = _CONTRACT.scope_kind
FILTERS = ("visibility", "archived", "edited_after", "edited_before")
CAPABILITY_ORDER = 3
TOKEN_AUTH = _CONTRACT.token_auth
# 커밋 하나의 트리 나열이 사라진 경로를 확인한다(지운 파일: 정확 경로 재검사는 없음으로, 끝까지 나열한 전체 읽기는 노출을 거둔다)
CONFIRMS_REMOVALS = True
# 이력(예전 커밋) 검사를 다 따라잡은 뒤 다시 보는 간격(새 커밋만 읽어 짧다 — GitHub와 같다)
HISTORY_INTERVAL = TRIGGER_HISTORY_INTERVAL
CAPABILITY = {"id": "gitlab", "name": "GitLab", "command": "gitlab", "kind": "BATCH",
    "description": "Repository files of the projects in one top-level GitLab group, via the REST API v4 (collection token).",
    "credential_env": [], "external_credential_env": [], "profile_runnable": False, "requires_compatibility": False}
REVOCATION_GUIDANCE = (
    ("Stopping use here does not revoke the token at GitLab. Revoke it under the group or project › Settings › "
     "Access tokens (or the user's Access tokens page)."),
    "https://docs.gitlab.com/user/profile/personal_access_tokens/#revoke-or-rotate-a-personal-access-token")
_HOST = ADDRESS_RE  # 회사 GitLab 주소(포트·하위 경로·IP 가능 — address_engine)
_GROUP = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,254}")
_DAY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")


def validate_config(cfg):
    """
    소스 설정 확인 (host·group — 연결 마법사의 GitLab 대상과 같은 모양, insecure_http — 관리자가 확인한 평문 http(참만),
    options — 연결 고급 설정, 아니면 ValueError)

    Returns:
        dict: 그 설정
    """
    if set(cfg) - {"host", "group", "insecure_http", "options"} or not _HOST.fullmatch(str(cfg.get("host") or "")) \
            or not _GROUP.fullmatch(str(cfg.get("group") or "")) or cfg.get("insecure_http", True) is not True:
        raise ValueError("gitlab connection requires 'host' and a top-level 'group'")
    read_options(cfg.get("options"))
    return cfg


def job_payload(cfg):
    """검사 작업 payload: host·group·base_url(평문 http 연결이면 http://, 와 연결 고급 설정 options)"""
    return {"host": cfg["host"], "group": cfg["group"], "base_url": origin(cfg) + "/api/v4",
            **({"options": cfg["options"]} if cfg.get("options") else {})}


def job_kind(cfg):
    """작업 종류(늘 'gitlab')"""
    return "gitlab"


def scope_ref(cfg):
    """설정의 범위 문자열 '<호스트>/<그룹>'"""
    return f"{cfg.get('host', '')}/{cfg.get('group', '')}"


def build_collector(job, payload, *, s3_client_factory=None, http_client_factory=None, max_object_bytes=None):
    """범위 없는 옛 작업은 받지 않는다(늘 CollectorError SCOPE_APPROVAL_REQUIRED) — 범위 승인 작업은 build_root가 만든다"""
    from cremore.engine.collector.collector_base_engine import CollectorError

    raise CollectorError("SCOPE_APPROVAL_REQUIRED")


def build_root(job, payload, root, *, s3_client_factory=None, http_client_factory=None,
               max_object_bytes=None, request_budget=None):
    """
    범위 root 하나(프로젝트와 그 안의 경로 범위)의 수집기

    Args:
        job: 검사 작업
        payload: 자격증명이 풀린 작업 payload (token — 연결의 수집용 토큰, base_url, host)
        root: 범위 root (provider_resource_id = 프로젝트 숫자 ID, ref, paths, excluded_paths, exact_paths)
        http_client_factory: HTTP 클라이언트를 만드는 함수 (필수)
        max_object_bytes: 객체 크기 한도
        request_budget: 공통 요청 예산

    Returns:
        GitLabCollector: 수집기
    """
    from cremore.engine.collector.collector_base_engine import CollectorError
    from cremore.engine.gitlab.project_collector_sync import GitLabCollector
    from cremore.engine.source.collector_builder_engine import object_limit

    if http_client_factory is None:
        raise ValueError("scope job with a GitLab root requires an http client factory")
    project = str(root["provider_resource_id"])
    if not project.isdecimal():
        raise CollectorError("OUT_OF_CONNECTION_SCOPE", "project")
    options = payload.get("options")
    common = {"base_url": payload["base_url"], "project_id": project, "host": payload["host"],
              "ref": root.get("ref") or "HEAD", "token": payload.get("token", ""), "paths": root.get("paths") or [],
              "excluded_paths": root.get("excluded_paths") or [],
              "max_object_bytes": object_bytes(object_limit(max_object_bytes), options),
              "request_budget": request_budget, "options": options}
    if root.get("history_commit"):
        # 예전 커밋에서 본 노출 하나의 다시 검사: 그 커밋의 정확 경로만 읽는다(승인한 브랜치에 담긴 커밋만)
        from cremore.engine.gitlab.history_collector_sync import GitLabHistoryPathCollector

        return GitLabHistoryPathCollector(http_client_factory(), commit=root["history_commit"],
                                          exact_paths=root.get("exact_paths"), lazy=bool(payload.get("_lazy")), **common)
    if payload.get("scan_mode") == "HISTORY":
        # 이력 검사: 브랜치의 예전 커밋을 루트 상태의 진행에서 잇는다(진행이 없으면 pack을 받아 걷는다, 내용은 늘 지연 읽기)
        from cremore.engine.gitlab.history_pack_sync import GitLabHistoryPackCollector

        return GitLabHistoryPackCollector(http_client_factory(), history_state=root.get("history_state"),
                                          head_cache=root.get("history_heads"),
                                          seconds=(payload.get("budgets") or {}).get("seconds"), **common)
    # 한계: 예전 커밋 수집기는 지연 읽기를 하나씩 한다(진행 상태를 읽기 순서로 남긴다) — 지금 내용만 동시에 읽는다
    concurrency = GITLAB_PROJECT_READ_CONCURRENCY if payload["host"] == "gitlab.com" else GITLAB_SELF_MANAGED_READ_CONCURRENCY
    return GitLabCollector(http_client_factory(), exact_paths=root.get("exact_paths"), lazy=bool(payload.get("_lazy")),
                           read_concurrency=read_concurrency(concurrency, options),
                           use_archive=payload.get("scan_mode", "BASELINE") == "BASELINE",
                           snippets_wikis=snippets_and_wikis(options), **common)


def changes_since(payload, root, cursor, *, http_client, request_budget):
    """
    변경 피드: 브랜치 head와 cursor(지난 head 커밋) 이후 바뀐 파일 (cremore.service.change_feed_service,
    project_collector_sync.changes_since)

    Returns:
        Changes: 새 head cursor와 바뀐 경로
    """
    from cremore.engine.gitlab.project_collector_sync import changes_since as read

    return read(payload, root, cursor, http_client=http_client, request_budget=request_budget)


def exposure_context(payload, location, *, http_client=None, members=True):
    """
    발견 맥락: 그 커밋(없으면 기본 브랜치)에서 노출 경로를 마지막으로 바꾼 커밋의 작성자 이름·전자우편·시각·커밋(GitHub과 같은 칸).
    예전 커밋(이력)의 노출도 같다 — 그 커밋은 그 blob을 넣은 커밋이라 답이 그 커밋의 작성자다. 위치 하나에 호출 하나(수집용 토큰,
    목록 GET /projects/:id/repository/commits — path·ref_name·per_page=1). 스니펫·위키는 커밋이 없어 UNSUPPORTED, CODEOWNERS·
    접근 권한은 읽지 않는다. 문서: https://docs.gitlab.com/api/commits/#list-repository-commits

    Args:
        payload: 자격증명이 풀린 작업 payload (token — 수집용 토큰, base_url)
        location: 노출 위치 (resource_id = 프로젝트 번호, path, commit)
        http_client: 범위를 요청마다 다시 확인하는 HTTP 클라이언트
        members: 접근 권한도 읽을지(읽지 않는다)

    Returns:
        dict: {"codeowners": {"status": "UNSUPPORTED"}, "author": {"status", "name", "email", "at", "commit"}}
    """
    from cremore.engine.gitlab import collect_call_engine as collect_call
    from cremore.engine.gitlab.project_collector_sync import EXTRA_PREFIX, _json, gitlab_pacer

    out = {"codeowners": {"status": "UNSUPPORTED"}}
    project, path = str(location.get("resource_id") or ""), str(location.get("path") or "")
    if not project.isdecimal() or not path or path.startswith(EXTRA_PREFIX):
        return {**out, "author": {"status": "UNSUPPORTED"}}
    base, token, commit = payload["base_url"], payload.get("token", ""), str(location.get("commit") or "")
    response = collect_call.send(http_client, "GET", base, token, f"/projects/{project}/repository/commits",
                                 params={"path": path, "per_page": 1, **({"ref_name": commit} if commit else {})},
                                 pacer=gitlab_pacer(base, token, payload.get("options")))
    if response.status_code != 200:
        return {**out, "author": {"status": "FORBIDDEN" if response.status_code in (401, 403)
                                  else "NOT_FOUND" if response.status_code == 404 else "UNAVAILABLE"}}
    rows = _json(response)
    if not isinstance(rows, list) or not rows or not isinstance(rows[0], dict):
        return {**out, "author": {"status": "NOT_FOUND" if rows == [] else "UNAVAILABLE"}}
    row = rows[0]
    return {**out, "author": {"status": "OBSERVED", "name": row.get("author_name"), "email": row.get("author_email"),
                              "at": row.get("authored_date"), "commit": row.get("id")}}


def unreachable_commits(collector, commits):
    """
    다시 검사한 경로의 이력 노출 커밋 가운데 이력 검사가 걷는 브랜치 어디에도 담기지 않은 것 (history_collector_sync)

    Returns:
        set[str]: 사라진 커밋 (확실하지 않으면 넣지 않는다)
    """
    from cremore.engine.gitlab.history_collector_sync import unreachable_commits as find

    return find(collector, commits)


# 연결 마법사의 프로젝트 목록을 작업 구간마다 나눠 이어 읽을 수 있다(list_resources의 progress·deadline)
RESUMABLE_LISTING = True


def list_resources(payload, kind, cid, *, s3_client=None, http_client=None, now, request_budget, progress=None, deadline=None):
    """
    범위 화면의 프로젝트 목록(그룹과 하위 그룹). progress·deadline을 주면 나눠 이어 읽는다(project_collector_sync.catalog_resources)

    Returns:
        tuple: (리소스 목록, 'COMPLETE'·'PARTIAL', 나눠 읽는 중이면 'PENDING')
    """
    from cremore.engine.collector.collector_base_engine import CollectorError
    from cremore.engine.gitlab.project_collector_sync import catalog_resources

    if http_client is None:
        raise CollectorError("NEEDS_CONFIGURATION", "no HTTP client")
    return catalog_resources(payload, kind, cid, http_client(), now, request_budget, progress=progress, deadline=deadline)


def _token_expiry(client, base: str, token) -> str | None:
    """
    수집 토큰 자신의 만료 시각: GET /personal_access_tokens/self의 expires_at(날짜 YYYY-MM-DD — GitLab은 그날 0시 UTC에 만료한다,
    https://docs.gitlab.com/user/profile/personal_access_tokens/). OAuth 접근 토큰(부르면 값이 나오는 객체)은 묻지 않는다.
    만료가 없거나(null) 읽지 못하면 None — 인증 확인을 막지 않는다

    Returns:
        str | None: 만료 시각 ISO 8601(UTC)
    """
    from cremore.engine.gitlab import collect_call_engine as collect_call

    if not isinstance(token, str) or not token:
        return None
    try:
        response = collect_call.send(client, "GET", base, token, "/personal_access_tokens/self")
        body = response.json() if response.status_code == 200 else None
    except Exception:  # 만료를 모르는 것뿐이다(전송 오류 문구에 주소가 실릴 수 있어 남기지 않는다)
        logger.debug("_token_expiry: handled with a fallback", exc_info=True, extra=STACK_ONLY)
        return None
    day = body.get("expires_at") if isinstance(body, dict) else None
    if not isinstance(day, str) or not _DAY.fullmatch(day):
        return None
    try:
        return dt.datetime.fromisoformat(day).replace(tzinfo=dt.UTC).isoformat()
    except ValueError:
        return None


def check_credential(payload, *, http_client_factory=None, s3_client_factory=None, sts_client_factory=None):
    """
    연결 자격증명 확인: 수집용 토큰으로 그룹 하나를 읽고, 읽히면 그 토큰 자신의 만료일도 읽는다(운영 상태·연동 줄의 만료 경고)

    Returns:
        CredentialCheck: ACTIVE(그룹 경로, 만료를 알면 detail expires_at), REJECTED(401·403) 또는 INDETERMINATE
    """
    from cremore.engine.collector.credential_result_model import (
        ACTIVE,
        INDETERMINATE,
        REJECTED,
        CredentialCheck,
    )
    from cremore.engine.gitlab import collect_call_engine as collect_call

    client = http_client_factory()
    token = payload.get("token", "") or ""
    expires_at = None
    try:
        response = collect_call.send(client, "GET", payload["base_url"], token,
                                     "/groups/" + quote(payload["group"], safe=""))
        if response.status_code == 200:
            expires_at = _token_expiry(client, payload["base_url"], token)
    except collect_call.read_call.ReadCallError:
        raise
    except Exception as exc:  # noqa: BLE001 -- 전송 오류 문구에 주소가 실릴 수 있어 종류만 남긴다
        # OAuth 연결의 갱신 토큰이 거절됐으면(GITLAB_OAUTH_REFRESH_FAILED) 그 자격은 더 쓰이지 않는다 — 다시 연결해야 한다
        from cremore.engine.gitlab.oauth_engine import OAuthError

        if isinstance(exc, OAuthError):
            return CredentialCheck(REJECTED if exc.code == "GITLAB_OAUTH_REFRESH_FAILED" else INDETERMINATE, error=exc.code)
        return CredentialCheck(INDETERMINATE, error=type(exc).__name__)
    finally:
        client.close()
    if response.status_code == 200:
        return CredentialCheck(ACTIVE, owner=f"{payload['host']}/{payload['group']}",
                               detail={"expires_at": expires_at} if expires_at else {})
    if response.status_code in (401, 403):
        return CredentialCheck(REJECTED, error=f"HTTP {response.status_code}")
    return CredentialCheck(INDETERMINATE, error=f"HTTP {response.status_code}")
