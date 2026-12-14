"""GitHub 저장소 목록 (메타데이터만 읽고 내용은 읽지 않는다)"""
from __future__ import annotations

from cremore.config import CATALOG_MAX_LISTED as MAX_LISTED
from cremore.config import (
    GITHUB_API_URL,
    GITHUB_API_VERSION,
    GITHUB_PUBLIC_WEB_HOST,
    GITHUB_REPOSITORY_PAGE_SIZE,
)
from cremore.engine.collector.collector_base_engine import CollectorError, RequestBudget
from cremore.engine.github.app_auth_engine import GitHubToken, resolve_github_token
from cremore.engine.github.host_engine import host_from_api_base, web_base
from cremore.engine.github.metadata.option_contract_engine import github_allowlists
from cremore.engine.github.repository_collector_sync import account_repos_path, fetch_json
from cremore.engine.scanning.resource_model import resource

_GH_HEADERS = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": GITHUB_API_VERSION}


def _gh_get(client, url: str, token: GitHubToken, budget: RequestBudget):
    """토큰을 붙인 크기 제한 GET 하나 (요청 예산을 쓴다)"""
    headers = dict(_GH_HEADERS)
    resolved = resolve_github_token(token)
    if resolved:
        headers["Authorization"] = f"Bearer {resolved}"
    return fetch_json(client, url, headers, before_attempt=budget.consume, credential=token)


def _valid_name(value, *, repository=False):
    if not isinstance(value, str):
        return False
    try:
        github_allowlists([value], "github_repositories" if repository else "github_users")
    except ValueError:
        return False
    return True


def _matches(info, owner, repo=None):
    """요청 범위와 GitHub가 보고한 소유자, 이름, 전체 이름이 모두 일치해야 한다."""
    if not isinstance(info, dict) or not isinstance(info.get("owner"), dict):
        return False
    login, name, full = info["owner"].get("login"), info.get("name"), info.get("full_name")
    return (_valid_name(full, repository=True) and isinstance(login, str) and isinstance(name, str)
            and login.casefold() == owner.casefold() and full.casefold() == f"{login}/{name}".casefold()
            and (repo is None or name.casefold() == repo.casefold()))


def _repo_resource(kind, cid, info: dict, now, github_host: str = "") -> dict:
    """저장소 응답을 범위 화면의 리소스 행으로"""
    full = info["full_name"]
    visibility = str(info.get("visibility") or ("private" if info.get("private") else "public")).upper()
    return resource(kind, cid, "GITHUB_REPOSITORY", full, full, f"{web_base(github_host)}/{full}",
                    github_host or GITHUB_PUBLIC_WEB_HOST, now=now, organization_id=(info.get("owner") or {}).get("login"),
                    visibility=visibility,
                    archived=info.get("archived"), fork=info.get("fork"), language=info.get("language") or None,
                    topics=info.get("topics") if isinstance(info.get("topics"), list) else None,
                    default_branch=info.get("default_branch") or None, last_edited_at=info.get("pushed_at") or None,
                    **({"github_host": github_host} if github_host else {}))


def catalog_resources(payload, kind, cid, client, now, budget: RequestBudget) -> tuple[list[dict], str]:
    """연결 범위의 저장소를 리소스로 나열

    reference를 주면 그 저장소 하나만(범위 밖이면 CollectorError OUT_OF_CONNECTION_SCOPE), 저장소 연결이면 그 저장소,
    조직 연결이면 조직(아니면 개인 계정)의 저장소를 MAX_LISTED까지 읽는다.

    Args:
        payload: 연결 또는 원본의 인증·범위 정보와 선택적 reference.
        kind: 목록이 속할 연결 종류(예: source).
        cid: 목록이 속할 연결 식별자.
        client: 목록 요청에 사용할 읽기 클라이언트.
        now: 리소스 관측에 기록할 현재 시각.
        budget: SaaS·클라우드 호출마다 차감할 요청 예산.

    Returns:
        tuple: (리소스 목록, 'COMPLETE' 또는 'PARTIAL')
    """
    base = str(payload.get("base_url") or GITHUB_API_URL).rstrip("/")
    ghost = host_from_api_base(base)
    token = payload.get("token", "")
    org = payload.get("org") or None
    reference = payload.get("reference")
    owner, name = payload.get("owner"), payload.get("repo")
    slug = f"{owner}/{name}"
    if org is not None and not _valid_name(org):
        raise CollectorError("OUT_OF_CONNECTION_SCOPE", "invalid organization")
    if org is None and (not isinstance(owner, str) or not isinstance(name, str) or not _valid_name(slug, repository=True)):
        raise CollectorError("OUT_OF_CONNECTION_SCOPE", "invalid repository")
    if reference is not None:
        if not _valid_name(reference, repository=True):
            raise CollectorError("OUT_OF_CONNECTION_SCOPE", "invalid repository reference")
        owner, name = reference.split("/")
        if (org and owner.casefold() != org.casefold()) or (not org and slug.casefold() != reference.casefold()):
            raise CollectorError("OUT_OF_CONNECTION_SCOPE", "repository outside configured scope")
        info, label = _gh_get(client, f"{base}/repos/{owner}/{name}", token, budget)
        if not isinstance(info, dict):
            denied = resource(kind, cid, "GITHUB_REPOSITORY", reference, reference, f"{web_base(ghost)}/{reference}",
                              ghost or GITHUB_PUBLIC_WEB_HOST, now=now, list_visibility="DENIED",
                              reason_code="INSUFFICIENT_PERMISSION", **({"github_host": ghost} if ghost else {}))
            return [denied], "PARTIAL"
        if not _matches(info, owner, name):
            raise CollectorError("OUT_OF_CONNECTION_SCOPE", "repository response mismatch")
        return [_repo_resource(kind, cid, info, now, ghost)], "PARTIAL"
    if not org:
        info, label = _gh_get(client, f"{base}/repos/{slug}", token, budget)
        if not isinstance(info, dict):
            raise CollectorError("GITHUB_REPOSITORY_UNAVAILABLE", label)
        if not _matches(info, owner, name):
            raise CollectorError("OUT_OF_CONNECTION_SCOPE", "repository response mismatch")
        return [_repo_resource(kind, cid, info, now, ghost)], "COMPLETE"
    out, page, complete = [], 1, True
    path = f"/orgs/{org}/repos?per_page={GITHUB_REPOSITORY_PAGE_SIZE}&page={{page}}"

    def get(url):
        return _gh_get(client, url, token, budget)

    while len(out) < MAX_LISTED:
        repos, label = get(base + path.format(page=page))
        if label == "HTTP 404" and path.startswith("/orgs/"):
            # 조직이 아니다: 개인 계정
            path, complete = account_repos_path(get, base, org)
            continue
        if not isinstance(repos, list):
            raise CollectorError("GITHUB_ORG_LIST_FAILED", label)
        before = len(out)
        for entry in repos:
            if _matches(entry, org):
                out.append(_repo_resource(kind, cid, entry, now, ghost))
            else:
                complete = False
        if len(out) == before and repos:
            return out, "PARTIAL"
        if len(repos) < GITHUB_REPOSITORY_PAGE_SIZE:
            return out, "COMPLETE" if complete else "PARTIAL"
        page += 1
    return out[:MAX_LISTED], "PARTIAL"
