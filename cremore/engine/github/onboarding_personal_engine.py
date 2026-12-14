"""대상 하나의 개인 계정 온보딩: 명시한 계정·저장소·공개키 사용자 허용 목록"""
from __future__ import annotations

import logging
from types import SimpleNamespace

from cremore.config import (
    GITHUB_COLLECTION_DEFAULT_MINUTES,
    GITHUB_ONBOARDING_BURST,
    GITHUB_ONBOARDING_REQUESTS_PER_SECOND,
    GITHUB_ONBOARDING_TIMEOUT_SECONDS,
    GITHUB_SETUP_RESPONSE_MAX_BYTES,
    ONBOARDING_JOB_MAX_REQUESTS,
)
from cremore.engine.github.app_auth_engine import app_assertion, app_identity
from cremore.engine.github.metadata.metadata_http_sync import SourceError, Transport
from cremore.engine.github.metadata.personal_scope_engine import KEY_SOURCES, validate_user
from cremore.engine.github.metadata.projection_engine import (
    REPO_NAME,
    user_login,
)
from cremore.engine.github.onboarding_contract_model import (
    OnboardingValueError,
    organization_target,
    origin,
)
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)


def _error(code):
    """공통 온보딩 오류 코드로 입력을 거절한다"""
    raise OnboardingValueError(code)


def extend_descriptor(descriptor):
    """
    GitHub descriptor에 개인 계정 범위·허용 목록·권한·계획을 더함

    Args:
        descriptor: GitHub 마법사 descriptor (제자리에서 바꾼다)
    """
    descriptor["target"].insert(0, {"name": "scope", "kind": "choice", "default": "organization", "label": "Account scope", "label_ko": "계정 범위",
        "options": [{"id": "organization", "label": "Organization", "label_ko": "조직"},
                    {"id": "personal", "label": "Personal account (explicit approval)", "label_ko": "개인 계정(명시 승인)"}]})
    for field in descriptor["target"]:
        if field["name"] in {"organization", "enterprise"}:
            field["when"] = {"scope": ["organization", ""]}
    descriptor["target"].extend([
        {"name": "account", "kind": "name", "label": "Personal account", "label_ko": "개인 계정", "required": True, "when": {"scope": ["personal"]}},
        {"name": "repositories", "kind": "list", "default": [], "label": "Approved owner/repository names", "label_ko": "승인한 소유자/저장소 목록", "when": {"scope": ["personal"]},
         "description": "Only repositories owned by the named personal account; no discovery expands this list.",
         "description_ko": "지정 개인 계정이 소유한 저장소만 허용하며 발견 결과로 목록을 늘리지 않습니다."},
        {"name": "users", "kind": "list", "default": [], "label": "Approved public-key user logins", "label_ko": "공개키 수집 승인 사용자 목록", "when": {"scope": ["personal"]},
         "description": "Read public keys for these named users only; public availability does not imply company ownership.",
         "description_ko": "명시한 사용자의 공개키만 읽으며 공개 여부를 회사 소유권으로 해석하지 않습니다."}])
    inventory = descriptor["purposes"]["inventory"]
    for permission in inventory["permissions"]:
        allowed = ["organization", "", "personal"] if permission["id"] == "token_check_app" else ["organization", ""]
        permission["when"] = {**permission.get("when", {}), "scope": allowed}
    for option in inventory["plan"]:
        if option["name"] != "schedule_minutes":
            allowed = ["organization", ""]
            option["when"] = {**option.get("when", {}), "scope": allowed}
    options = [("personal_account", "Approve personal account collection", "개인 계정 수집 승인")]
    for name, label, label_ko in options:
        inventory["plan"].append({"name": name, "kind": "bool", "default": False, "label": label, "label_ko": label_ko,
            "description": "Only explicitly named personal resources; no company ownership is inferred. Repository keys need Administration: read.",
            "description_ko": "명시 지정한 개인 리소스만 수집하며 회사 소유권을 추론하지 않습니다. 배포 키는 Administration 읽기가 필요합니다.", "when": {"scope": ["personal"]}})
    inventory["permissions"].extend([
        {"id": "personal_account", "label": "Verified personal account or User App installation", "label_ko": "검증된 개인 계정 또는 User App 설치", "when": {"scope": ["personal"]}},
        {"id": "personal_repositories", "label": "Administration: read for named repositories (deploy-key exposure links)", "label_ko": "지정 저장소 Administration 읽기(노출 배포 키 연결)", "when": {"scope": ["personal"]}}])


def target(provider, edition, values):
    """
    개인 범위 대상 정리

    계정 로그인, 그 계정이 소유한 저장소, 공개키를 읽을 사용자를 합쳐 50개까지 받는다. 형식이 아니면
    OnboardingValueError를 올린다.

    Args:
        provider: SaaS·클라우드 ('github')
        edition: 에디션
        values: 입력 (account·repositories·users·host)

    Returns:
        dict: host(있으면)·scope('personal')·account·repositories·users (소문자, 정렬)
    """
    if values.get("enterprise"):
        _error("GITHUB_PERSONAL_OPTIONS_INVALID")
    try:
        owner = user_login(values.get("account")).lower()
        repos, users = values.get("repositories", []), values.get("users", [])
        if not isinstance(repos, list) or not isinstance(users, list) or len(repos) + len(users) > 50:
            raise ValueError
        for repo in repos:
            parts = repo.split("/")
            if len(parts) != 2 or parts[0].casefold() != owner or not REPO_NAME.fullmatch(parts[1]) or parts[1] in {".", ".."}:
                raise ValueError
        users = [user_login(login).lower() for login in users]
    except (ValueError, TypeError, AttributeError):
        logger.debug("target: operation could not complete", exc_info=True, extra=STACK_ONLY)
        _error("GITHUB_PERSONAL_ALLOWLIST_INVALID")
    base = organization_target(provider, edition, {"organization": "personal", "host": values.get("host")})
    base.pop("organization")
    return {**base, "scope": "personal", "account": owner, "repositories": sorted({repo.lower() for repo in repos}), "users": sorted(set(users))}


def ready(repo, settings, connection):
    """
    개인 범위는 inventory 용도·App·봉인된 역할만 받음 (아니면 OnboardingValueError)

    Args:
        repo: 저장소
        settings: 설정
        connection: SaaS·클라우드 연결 레코드
    """
    if (set(connection["purposes"]) != {"inventory"} or connection["auth_method"] != "github_app"
            or set(connection["secret_refs"]) - {"credential", "token_check"}
            or any(not ref.startswith("sealed:") for ref in connection["secret_refs"].values())):
        _error("GITHUB_PERSONAL_INVENTORY_ONLY")


def permission_plan(connection, purpose, plan):
    """
    개인 계정 수집 승인(personal_account)을 켠 inventory 계획만 받음

    Args:
        connection: SaaS·클라우드 연결 레코드
        purpose: 용도
        plan: 마법사 계획

    Returns:
        dict: 그 계획
    """
    if purpose != "inventory" or not plan.get("personal_account"):
        _error("GITHUB_PERSONAL_APPROVAL_REQUIRED")
    return plan


def children(connection, purpose, plan):
    """
    개인 계정 수집 하나

    Args:
        connection: SaaS·클라우드 연결 레코드
        purpose: 용도 ('inventory')
        plan: 마법사 계획

    Returns:
        list[dict]: metadata 하위 항목 하나 (mode 'personal')
    """
    permission_plan(connection, purpose, plan)
    target = connection["target"]
    sources = ["personal_repositories", *KEY_SOURCES]
    token_check = "token_check" in connection["secret_refs"]
    return [{"kind": "metadata", "purpose": "inventory", "spec": {
        "schema_version": 2, "provider": "github", "origin": origin(connection), "edition": connection["edition"],
        "tenant": "user:" + target["account"], "scopes": [{"kind": "user", "id": target["account"]}],
        "name": "GitHub personal · " + target["account"], "auth_type": "github_app",
        "schedule_minutes": plan.get("schedule_minutes", GITHUB_COLLECTION_DEFAULT_MINUTES),
        "capabilities": ["inventory", "relations", "public_keys"],
        "options": {"mode": "personal", "github_personal_account": True, "github_repositories": target.get("repositories", []),
            "github_users": target.get("users", []), "sources": sources,
            "github_token_check": token_check}},
        "secret_slots": {"app_id": "credential", "private_key": "credential", "installation_id": "credential",
                         **({"client_id": "token_check", "client_secret": "token_check"} if token_check else {})}}]


def check(connection, purpose, secrets, context):
    """
    개인 계정 범위 점검 (그 계정의 App 설치를 실제로 읽어 본다)

    Args:
        connection: SaaS·클라우드 연결 레코드
        purpose: 용도 ('inventory')
        secrets: 풀린 자격증명
        context: 점검 맥락 (before_request·http_client)

    Returns:
        list[dict]: personal_account·personal_repositories(·token_check_app) 권한 항목
    """
    plan = connection.get("checks", {}).get("requested_plans", {}).get(purpose, connection.get("plans", {}).get(purpose, {}))
    permission_plan(connection, purpose, plan)
    approved = target("github", connection["edition"], connection["target"])
    guard = getattr(context, "before_request", None)
    if not callable(guard):
        _error("GITHUB_PERSONAL_APPROVAL_REQUIRED")
    guard()
    owner, envelope = connection["target"]["account"], secrets["credential"]
    client = context.http_client()
    transport = Transport(client, origin=origin(connection), options=SimpleNamespace(requests_per_second=GITHUB_ONBOARDING_REQUESTS_PER_SECOND, burst=GITHUB_ONBOARDING_BURST, timeout_seconds=GITHUB_ONBOARDING_TIMEOUT_SECONDS, max_response_bytes=GITHUB_SETUP_RESPONSE_MAX_BYTES), max_requests=ONBOARDING_JOB_MAX_REQUESTS,
                          check=guard)
    try:
        def assertion():
            return app_assertion(envelope["GITHUB_APP_ID"], envelope["GITHUB_APP_PRIVATE_KEY_BASE64"])
        body, _headers = transport.request("GET", "/app", assertion)
        app = app_identity(body, envelope["GITHUB_APP_ID"])
        body, _headers = transport.request("GET", f"/users/{owner}/installation", assertion)
        validate_user(body.get("account"), owner)
        if (body.get("target_type") != "User" or body.get("app_id") != app["id"] or body.get("suspended_at") is not None
                or envelope.get("GITHUB_APP_INSTALLATION_ID")
                and str(body.get("id")) != str(envelope["GITHUB_APP_INSTALLATION_ID"])):
            _error("GITHUB_PERSONAL_ACCOUNT_MISMATCH")
        result = [{"permission": "personal_account", "status": "GRANTED"}]
        result.append({"permission": "personal_repositories", "status": "GRANTED" if body.get("permissions", {}).get("administration") in {"read", "write", "admin"} or not approved["repositories"] else "MISSING"})
        if "token_check" in connection["secret_refs"]:
            result.append({"permission": "token_check_app", "status": "NOT_REPORTED", "detail": "CONFIRMED_WHEN_USED"})
        return result
    except SourceError as exc:
        logger.debug("check: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return [{"permission": "personal_account", "status": "MISSING", "detail": exc.code.upper()}]
    finally:
        client.close()
