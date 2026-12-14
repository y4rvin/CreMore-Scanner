"""
조직 수집기들이 쓰는 순수 메타데이터 투영

요청을 보내지 않고 필드 목록·범위 확인·모양 거절만 맡는다. 없는 필드와 명시적 null은 구별해 두며, 저장소 권한
플래그를 토큰 scope로 올리지 않는다.
"""

from __future__ import annotations

import re

from cremore.engine.detection.public_key_engine import ssh_public_key_evidence

SLUG = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?")
# 조직이 아닌 사용자 로그인: 관리형 사용자는 "IDP-USERNAME_SHORT-CODE"(예: "mona-cat_octo")이며, 밑줄과 짧은 코드를
# 포함해 최대 39자다(GitHub: username considerations for external authentication)
USER_LOGIN = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}(?:_[A-Za-z0-9]{1,38})?")
REPO_NAME = re.compile(r"[A-Za-z0-9_.-]{1,100}")

# -- SSO 자격증명 승인 (classic PAT, OAuth, App 사용자 토큰, SSH) --
SSO_FIELDS = (
    "login", "credential_id", "credential_type", "authorized_credential_id",
    "authorized_credential_title", "authorized_credential_note", "scopes",
    "credential_authorized_at", "credential_accessed_at",
    "authorized_credential_expires_at", "token_last_eight",
)
SSH_FIELDS = (
    "login", "credential_id", "credential_type", "authorized_credential_id",
    "authorized_credential_title", "fingerprint", "credential_authorized_at",
    "credential_accessed_at", "authorized_credential_expires_at",
)
SSO_TYPES = {
    "personal access token": ("classic_pat", "classic_pats", SSO_FIELDS),
    "OAuth app token": ("oauth_app_token", "oauth_app_tokens", SSO_FIELDS),
    "GitHub app token": ("github_app_user_token", "github_app_user_tokens", SSO_FIELDS),
    "SSH key": ("user_ssh_key", "user_ssh_keys", SSH_FIELDS),
}

# -- fine-grained PAT과 그 승인 --
PAT_FIELDS = (
    "id", "token_id", "token_name", "repository_selection", "repositories_url",
    "permissions", "access_granted_at", "token_expired", "token_expires_at",
    "token_last_used_at",
)
REQUEST_FIELDS = tuple(k for k in PAT_FIELDS if k != "access_granted_at") + ("created_at", "reason")
OWNER_FIELDS = ("login", "id", "node_id", "type", "html_url", "avatar_url", "site_admin")
FULL_REPO_FIELDS = (
    "id", "node_id", "name", "full_name", "private", "visibility", "html_url",
    "archived", "disabled", "default_branch", "created_at", "updated_at", "pushed_at",
)

# -- App 설치 --
ACCOUNT_FIELDS = ("login", "id", "node_id", "type", "html_url", "avatar_url", "site_admin")
INSTALLATION_FIELDS = (
    "id", "app_id", "app_slug", "target_id", "target_type", "repository_selection",
    "created_at", "updated_at", "suspended_at", "html_url", "access_tokens_url",
    "repositories_url", "single_file_name", "has_multiple_single_files", "single_file_paths",
)
ENTERPRISE_INSTALLATION_FIELDS = ("id", "client_id", "app_slug", "repository_selection",
                                  "permissions", "events", "created_at", "updated_at")

# -- 배포 키(deploy key) --
KEY_FIELDS = ("id", "title", "url", "verified", "created_at", "read_only", "added_by",
              "last_used", "enabled")
SHORT_REPO_FIELDS = ("id", "name", "full_name", "private", "visibility", "html_url",
                     "archived", "disabled")

# -- Actions 정책과 실행 맥락 --
ACTOR_FIELDS = ("id", "login", "type", "html_url")
RUN_FIELDS = (
    "id", "name", "path", "workflow_id", "run_number", "run_attempt", "event",
    "status", "conclusion", "head_branch", "head_sha", "created_at", "updated_at",
    "run_started_at", "html_url",
)
JOB_FIELDS = (
    "id", "run_id", "run_attempt", "name", "workflow_name", "status", "conclusion",
    "head_branch", "head_sha", "started_at", "completed_at", "html_url",
    "labels", "runner_id", "runner_name", "runner_group_id", "runner_group_name",
)
WORKFLOW_POLICY = {"default_workflow_permissions": str, "can_approve_pull_request_reviews": bool}
ACTIONS_POLICY = {"enabled": bool, "allowed_actions": str, "sha_pinning_required": bool}
FORK_POLICY = {
    "run_workflows_from_fork_pull_requests": bool,
    "send_write_tokens_to_workflows": bool,
    "send_secrets_and_variables": bool,
    "require_approval_for_fork_pr_workflows": bool,
}


def slug(value):
    """
    조직 slug 확인 (아니면 ValueError)

    Args:
        value: 조직 이름 (예: 'acme')

    Returns:
        str: 그 값
    """
    if not isinstance(value, str) or not SLUG.fullmatch(value):
        raise ValueError("invalid_organization_slug")
    return value


def user_login(value):
    """
    사용자 로그인 확인 (관리형 사용자 포함 39자 이하, 아니면 ValueError)

    Args:
        value: 로그인 (예: 'octocat', 'mona-cat_octo')

    Returns:
        str: 그 값
    """
    if not isinstance(value, str) or len(value) > 39 or not USER_LOGIN.fullmatch(value):
        raise ValueError("invalid_user_login")
    return value


def positive_id(value):
    """
    양의 정수 ID인지 (bool은 아니다)

    Args:
        value: 검사할 값 (예: 42)

    Returns:
        bool: int이고 0보다 크면 True
    """
    return type(value) is int and value > 0


def require_id(value):
    """
    양의 정수 ID 확인 (아니면 ValueError)

    Args:
        value: 검사할 ID

    Returns:
        int: 그 ID
    """
    if not positive_id(value):
        raise ValueError("invalid_record_id")
    return value


def pick(row, fields):
    """
    fields 중 행에 있는 키만 고름 (없는 필드는 빠지고 null은 남는다)

    Args:
        row: 원본 행
        fields: 고를 필드 이름

    Returns:
        dict: 고른 필드 (fields의 순서)
    """
    return {key: row[key] for key in fields if key in row}


def project_pat(row, fields):
    """
    fine-grained PAT·요청 행에서 메타데이터 필드를 고름 (없는 필드와 null을 구별한다)

    Args:
        row: PAT 또는 PAT 요청 행
        fields: 고를 필드 (PAT_FIELDS 또는 REQUEST_FIELDS)

    Returns:
        dict: 고른 필드 (owner는 OWNER_FIELDS만)
    """
    result = pick(row, fields)
    if "owner" in row:
        owner = row["owner"]
        if owner is not None and not isinstance(owner, dict):
            raise ValueError("unexpected_owner_shape")
        result["owner"] = None if owner is None else pick(owner, OWNER_FIELDS)
    return result


def repository_metadata(row, org, *, fields=FULL_REPO_FIELDS, shallow=False):
    """
    저장소 행을 조직 범위로 확인하고 필드를 고름 (범위가 다르면 ValueError)

    Args:
        row: 저장소 행
        org: 조직 이름 (full_name·owner가 맞아야 한다)
        fields: 고를 필드
        shallow: owner 확인을 건너뛸지 (짧은 저장소 행)

    Returns:
        dict: 고른 필드
    """
    if not isinstance(row, dict):
        raise ValueError("unexpected_repository_shape")  # noqa: TRY004 - 호출자 인자 형식이 아니라 SaaS·클라우드 응답 모양이다
    name = row.get("name")
    if not isinstance(name, str) or name in (".", "..") or not REPO_NAME.fullmatch(name):
        raise ValueError("invalid_repository_name")
    if not positive_id(row.get("id")):
        raise ValueError("invalid_repository_id")
    if (not isinstance(row.get("full_name"), str)
            or row["full_name"].casefold() != f"{org}/{name}".casefold()):
        raise ValueError("repository_scope_mismatch")
    if not shallow:
        owner = row.get("owner")
        if (not isinstance(owner, dict) or not isinstance(owner.get("login"), str)
                or owner["login"].casefold() != org.casefold()):
            raise ValueError("repository_scope_mismatch")
    return pick(row, fields)


def _account_metadata(account):
    """
    계정 필드를 고름 (None이면 None)

    Args:
        account: 계정 객체 (설치의 account·suspended_by·저장소의 owner)

    Returns:
        dict | None: ACCOUNT_FIELDS만 남긴 계정, account가 None이면 None
    """
    if account is None:
        return None
    if not isinstance(account, dict):
        raise ValueError("unexpected_account_shape")  # noqa: TRY004 - 호출자 인자 형식이 아니라 SaaS·클라우드 응답 모양이다
    return pick(account, ACCOUNT_FIELDS)


def project_installation(row, kind, org):
    """
    조직 범위를 확인한 뒤 설치(또는 저장소) 메타데이터를 명시적 null까지 고름

    Args:
        row: 설치 또는 저장소 행
        kind: 'installations'면 설치, 아니면 저장소
        org: 조직 이름

    Returns:
        dict: 고른 필드
    """
    owner_key = "account" if kind == "installations" else "owner"
    owner = row.get(owner_key)
    if (not isinstance(owner, dict) or not isinstance(owner.get("login"), str)
            or owner["login"].casefold() != org.casefold()):
        raise ValueError("installation_scope_mismatch" if kind == "installations"
                         else "repository_scope_mismatch")
    result = pick(row, INSTALLATION_FIELDS if kind == "installations" else FULL_REPO_FIELDS)
    result[owner_key] = _account_metadata(owner)
    if kind != "installations":
        return result
    if "permissions" in row:
        permissions = row["permissions"]
        if permissions is not None and (not isinstance(permissions, dict) or not all(
            isinstance(key, str) and isinstance(value, str)
            and value in {"read", "write", "admin", "none"}
            for key, value in permissions.items()
        )):
            raise ValueError("unexpected_permissions_shape")
        result["permissions"] = permissions
    if "events" in row:
        events = row["events"]
        if events is not None and (not isinstance(events, list)
                                   or not all(isinstance(event, str) for event in events)):
            raise ValueError("unexpected_events_shape")
        result["events"] = events
    if "suspended_by" in row:
        result["suspended_by"] = _account_metadata(row["suspended_by"])
    # token·temp_clone_token·repository.permissions 같은 원본 응답 필드는 일부러 뺀다.
    # 저장소 권한 플래그는 토큰 scope가 아니다.
    return result


def public_key_metadata(key):
    """
    출력 가능한 키 문자열이 아니라 디코드한 SSH wire-format 공개키를 해시

    Args:
        key: SSH 공개키 문자열

    Returns:
        dict: key_algorithm·fingerprint('SHA256:…')·key_metadata_error(None), 읽지 못하면 key_metadata_error만
    """
    if key is None:
        return {"key_metadata_error": "public_key_unavailable"}
    evidence = ssh_public_key_evidence(key)
    if evidence:
        return {"key_algorithm": evidence["key_algorithm"],
                "fingerprint": "SHA256:" + evidence["ssh_sha256"], "key_metadata_error": None}
    return {"key_metadata_error": "invalid_ssh_public_key_format"}


def deploy_key_metadata(row, repository):
    """
    deploy key 행을 메타데이터로 (공개키 지문 포함)

    Args:
        row: deploy key 행
        repository: 그 키의 저장소 메타데이터

    Returns:
        dict: KEY_FIELDS·credential_type('Deploy key')·repository·공개키 메타데이터
    """
    if not positive_id(row.get("id")):
        raise ValueError("invalid_deploy_key_id")
    for name in ("verified", "read_only", "enabled"):
        if name in row and row[name] is not None and type(row[name]) is not bool:
            raise ValueError("unexpected_key_flag_type")
    result = pick(row, KEY_FIELDS)
    result["credential_type"] = "Deploy key"
    result["repository"] = dict(repository)
    result.update(public_key_metadata(row.get("key")))
    return result


def signing_key_metadata(row, login):
    """
    멤버의 SSH 서명 키 (인증 키와 따로 등록된 키다)

    Args:
        row: GET /users/{login}/ssh_signing_keys의 행
        login: 키 주인의 로그인

    Returns:
        dict: id·login·credential_type('SSH signing key')·title·created_at·공개키 메타데이터
    """
    return {"id": require_id(row.get("id")), "login": login, "credential_type": "SSH signing key",
            **pick(row, ("title", "created_at")), **public_key_metadata(row.get("key"))}


# GHES 사이트 관리자 목록(GET /admin/tokens, /admin/keys). 토큰 값은 고르지 않는다
ADMIN_TOKEN_FIELDS = ("id", "scopes", "token_last_eight", "created_at", "updated_at", "expires_at")
ADMIN_KEY_FIELDS = ("id", "user_id", "repository_id", "title", "read_only", "verified", "created_at",
                    "added_by", "last_used", "enabled")


def admin_token_metadata(row):
    """
    인스턴스 토큰 목록의 Authorization 하나와, 지문화용으로 따로 둔 hashed_token

    Args:
        row: GET /admin/tokens의 행

    Returns:
        tuple: (메타데이터 dict, hashed_token 또는 None)
    """
    require_id(row.get("id"))
    scopes = row.get("scopes")
    if scopes is not None and (not isinstance(scopes, list) or not all(isinstance(s, str) for s in scopes)):
        raise ValueError("unexpected_scopes_shape")
    result = {**pick(row, ADMIN_TOKEN_FIELDS), "credential_type": "personal access token"}
    if isinstance(row.get("note"), str):
        result["token_name"] = row["note"]
    if "expires_at" in row and row["expires_at"] is None:
        result["never_expires"] = True
    app, user = row.get("app"), row.get("user")
    if isinstance(app, dict):
        result.update({name: app[key] for name, key in (("client_id", "client_id"), ("application_name", "name"))
                       if isinstance(app.get(key), str)})
    if user is not None and not isinstance(user, dict):
        raise ValueError("unexpected_owner_shape")
    if isinstance(user, dict) and isinstance(user.get("login"), str) and user["login"]:
        result["login"] = user["login"]
        if positive_id(user.get("id")):
            result["user_id"] = user["id"]
    return result, row.get("hashed_token")


def admin_key_metadata(row):
    """
    인스턴스 공개키 목록의 행 하나 (repository_id가 있으면 deploy key, 아니면 SSH 키)

    Args:
        row: GET /admin/keys의 행

    Returns:
        dict: ADMIN_KEY_FIELDS·credential_type·공개키 메타데이터
    """
    require_id(row.get("id"))
    for name in ("verified", "read_only", "enabled"):
        if name in row and row[name] is not None and type(row[name]) is not bool:
            raise ValueError("unexpected_key_flag_type")
    for name in ("user_id", "repository_id"):
        if row.get(name) is not None and not positive_id(row[name]):
            raise ValueError("invalid_record_id")
    return {**pick(row, ADMIN_KEY_FIELDS),
            "credential_type": "Deploy key" if row.get("repository_id") else "SSH key",
            **public_key_metadata(row.get("key"))}


def policy_metadata(row, schema):
    """
    정책 응답에서 스키마의 필드를 형식 확인 뒤 고름

    Args:
        row: 정책 응답
        schema: 필드 -> 형식 (WORKFLOW_POLICY·ACTIONS_POLICY·FORK_POLICY)

    Returns:
        dict: 고른 필드
    """
    if not isinstance(row, dict) or not any(key in row for key in schema):
        raise ValueError("unexpected_policy_response")
    for key, expected in schema.items():
        if key in row and row[key] is not None and type(row[key]) is not expected:
            raise ValueError("unexpected_policy_field_type")
    # 없는 값과 명시적 null을 구별한다. 기본값을 지어내지 않는다
    return pick(row, schema)


def run_metadata(row, repository):
    """
    Actions 실행 행을 저장소 범위로 확인하고 필드를 고름

    Args:
        row: workflow run 행
        repository: 그 실행의 저장소 메타데이터

    Returns:
        dict: RUN_FIELDS와 actor·triggering_actor·head_repository
    """
    if not positive_id(row.get("id")) or not positive_id(row.get("run_attempt")):
        raise ValueError("invalid_run_id_or_attempt")
    linked = row.get("repository")
    if (not isinstance(linked, dict) or linked.get("id") != repository["id"]
            or not positive_id(linked.get("id"))
            or not isinstance(linked.get("full_name"), str)
            or linked["full_name"].casefold() != repository["full_name"].casefold()):
        raise ValueError("run_repository_scope_mismatch")
    result = pick(row, RUN_FIELDS)
    for name in ("actor", "triggering_actor"):
        if name in row:
            if row[name] is not None and not isinstance(row[name], dict):
                raise ValueError("unexpected_actor_shape")
            result[name] = None if row[name] is None else pick(row[name], ACTOR_FIELDS)
    if "head_repository" in row:
        head = row["head_repository"]
        if head is not None and not isinstance(head, dict):
            raise ValueError("unexpected_head_repository_shape")
        result["head_repository"] = None if head is None else pick(
            head, ("id", "full_name", "fork", "private", "visibility"))
    return result


def job_metadata(row, run):
    """
    Actions job 행을 실행 범위로 확인하고 필드를 고름

    Args:
        row: job 행
        run: 그 job의 실행 메타데이터

    Returns:
        dict: JOB_FIELDS
    """
    if not positive_id(row.get("id")):
        raise ValueError("invalid_job_id")
    if (type(row.get("run_id")) is not int or row["run_id"] != run["id"]
            or ("run_attempt" in row and (type(row["run_attempt"]) is not int
                                          or row["run_attempt"] != run["run_attempt"]))):
        raise ValueError("job_run_scope_mismatch")
    if "labels" in row and row["labels"] is not None and (
        not isinstance(row["labels"], list) or not all(isinstance(v, str) for v in row["labels"])
    ):
        raise ValueError("unexpected_runner_labels")
    return pick(row, JOB_FIELDS)


def installation_info(item):
    """
    토큰을 요청하기 전에 하는 설치 확인

    Args:
        item: 설치 응답 (GET /orgs/{org}/installation 등)

    Returns:
        dict: id·target_type·account_login·account_id·app_id·suspended_at·repository_selection·permissions
    """
    if not isinstance(item, dict) or not positive_id(item.get("id")):
        raise ValueError("invalid_installation_response")
    account = item.get("account")
    if not isinstance(account, dict):
        raise ValueError("invalid_installation_response")  # noqa: TRY004 - 호출자 인자 형식이 아니라 SaaS·클라우드 응답 모양이다
    login = account.get("login") or account.get("slug")
    slug(login)
    target = item.get("target_type") or account.get("type") or (
        "Enterprise" if account.get("slug") else "Unknown")
    if not isinstance(item.get("permissions"), dict):
        raise ValueError("invalid_installation_permissions")  # noqa: TRY004 - 호출자 인자 형식이 아니라 SaaS·클라우드 응답 모양이다
    selection = item.get("repository_selection")
    return {"id": item["id"], "target_type": target, "account_login": login,
            "account_id": account.get("id") if positive_id(account.get("id")) else None,
            "app_id": item.get("app_id"), "suspended_at": item.get("suspended_at"),
            "repository_selection": selection if selection in ("all", "selected") else None,
            "permissions": {name: level for name, level in sorted(item["permissions"].items())
                            if isinstance(name, str) and isinstance(level, str)
                            and 0 < len(name) <= 100 and 0 < len(level) <= 32}}


# -- Enterprise 발급 목록·감사 로그 허용 목록 --
# 이 집합 밖의 필드는 저장소에 닿지 않고, 비밀처럼 생긴 키는 어떤 경우에도 닿지 않는다
INVENTORY_FIELDS = frozenset({
    "inventory_id", "credential_id", "fingerprint", "item_type", "credential_type",
    "display_name", "owner", "owner_id", "owner_type", "application", "application_id", "credential_state", "basis",
    "authorization_state", "effective_access_state", "state_reason", "created_at",
    "updated_at", "last_used_at", "expires_at", "next_expires_at",
    "credential_instance_count", "enterprise_authorized", "authorization_count",
    "authorized_organizations", "age_days", "never_expires", "past_expiration_policy",
    "past_expiration_policy_basis", "expiry_unknown", "expiry_status", "scopes",
    "permissions", "repository_selection", "repositories", "source_endpoint",
    "source_scope", "org", "repository", "installation_id", "app_id", "client_id",
    "app_slug", "account", "suspended_at", "read_only", "key_algorithm", "added_by",
    "enabled", "access_granted_at", "authorization_id", "credential_accessed_at",
    "credential_authorized_at", "token_expired", "policy", "title", "name",
    "html_url", "target_id", "target_type", "single_file_name", "has_multiple_single_files",
    "single_file_paths", "events", "checks", "public_key_last_used", "account_type",
})
AUDIT_FIELDS = frozenset({
    "source_endpoint", "source_scope", "@timestamp", "_document_id", "action", "actor",
    "actor_id", "actor_is_bot", "actor_is_agent", "actor_location", "actor_ip", "business",
    "business_id", "org", "org_id", "repo", "repo_id", "repository", "repository_id", "user",
    "user_id", "user_agent", "created_at", "operation_type", "request_id",
    "programmatic_access_type", "token_id", "token_scopes", "user_programmatic_access_id",
    "user_programmatic_access_name", "user_programmatic_access_request_id", "repositories",
    "repository_selection", "fingerprint", "managed_token_id", "managed_token_scopes",
    "managed_oauth_access_id", "managed_oauth_scopes", "application_id", "application_name",
    "application_type", "application_client_id", "oauth_application_id", "oauth_application",
    "oauth_credential_type", "owner", "owner_id", "owner_type", "title", "name", "read_only",
    "public_repo", "explanation", "integration", "integration_id", "permissions",
    "old_permissions", "scopes", "old_scopes", "token_expiration", "old_token_expiration",
    "exempt_administrators", "reason", "state", "previous_state", "new_state", "access",
    "old_access", "visibility",
})
SECRET_KEYS = re.compile(
    r"(?i)(?:^authorization$|(?:^|_)(?:secret|password|private_key|access_token"
    r"|refresh_token|hashed_token|pem)(?:$|_))"
)
CREDENTIAL_ACTION = re.compile(
    r"^(?:personal_access_token|org_credential_authorization|public_key|oauth_access|"
    r"oauth_authorization|oauth_application|integration_installation|integration|"
    r"github_app|fine_grained_personal_access_token|credential|business_credential_authorization|"
    r"auto_approve_personal_access_token_requests)\.|"
    r"^business\.(?:enable|disable)_app_delegated_credential_authorizations$|^org\.create_actions_secret$")


def allowlisted(row, fields):
    """
    허용한 이름만 남기고, 이름이 비밀처럼 읽히는 키는 남기지 않음

    Args:
        row: 원본 행
        fields: 허용한 필드 이름

    Returns:
        dict: 남긴 필드

    Examples:
        ({'title': 't', 'private_key': 'k'}, {'title', 'private_key'}) -> {'title': 't'}
    """
    return {key: value for key, value in row.items()
            if key in fields and not SECRET_KEYS.search(key)}
