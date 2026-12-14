"""SaaS·클라우드가 소유한 온보딩 메타데이터 (import만으로는 수집하지 않는다)"""

from cremore.config import GITHUB_WEB_URL

# 읽기(작업 종류)마다 필요한 조직 설치 권한. Enterprise 읽기는 Enterprise 설치를, 그 감사 로그는 classic PAT를,
# Server의 사이트 관리자 목록(ghes_admin_*)은 사이트 관리자의 classic PAT를 쓰므로 여기 없다
SOURCE_PERMISSIONS = {
    "org_sso": {"organization_administration": "read"},
    "org_member_ssh_keys": {"members": "read"},
    "org_member_signing_keys": {"members": "read"},
    "org_fgpat": {"organization_personal_access_tokens": "read"},
    "org_fgpat_repositories": {"organization_personal_access_tokens": "read"},
    "org_pat_requests": {"organization_personal_access_token_requests": "read"},
    "org_pat_request_repositories": {"organization_personal_access_token_requests": "read"},
    "org_installations": {"organization_administration": "read"},
    "org_repositories": {"metadata": "read"},
    "org_workflow_policy": {"organization_administration": "read"},
    "repo_deploy_keys": {"administration": "read"},
    "repo_workflow_policy": {"administration": "read"},
    "repo_actions_policy": {"administration": "read"},
    "repo_fork_policy": {"administration": "read"},
    "repo_actions_runs": {"actions": "read"},
    "run_jobs": {"actions": "read"},
}

DESCRIPTOR = {
    "provider": "github",
    # export 안의 행 위치는 관측일 뿐, 고유한 발급 목록 신원이 아니다
    "snapshot_identity_prefixes": ["inventory:export:"],
    "label": "GitHub",
    "purpose": ["issuer_inventory", "usage"],
    "editions": ["enterprise_cloud", "enterprise_server", "dedicated", "github_com"],
    "origins": [GITHUB_WEB_URL],
    "origin_hint": "https://ghes.example.com",
    "auth_types": ["github_app"],
    "auth_secret_roles": {"github_app": ["app_id", "private_key", "installation_id", "audit_token", "admin_token",
                                         "client_id", "client_secret"]},
    # 실행이 없어도 되는 역할. Enterprise 감사 로그 읽기만 쓰는 classic PAT는 풀지 못하면 그 읽기만 실패하고
    # (GITHUB_ENTERPRISE_AUDIT_TOKEN_UNAVAILABLE) 실행 전체는 실패하지 않는다. Server 사이트 관리자의 PAT도 같다.
    # installation_id가 없으면 수집이 조직마다 설치를 찾는다. client_id·client_secret은 작업자의 토큰 확인
    # (cremore.service.issuer_lookup_service)만 열고 수집은 열지 않는다.
    "optional_secret_roles": ["installation_id", "audit_token", "admin_token", "client_id", "client_secret"],
    "scope_kinds": ["organization", "enterprise", "user", "account"],
    "capabilities": ["inventory", "audit", "relations", "policy", "public_keys", "issuer_digest"],
    "modes": ["organization", "enterprise", "personal", "inventory"],
    "options": ["sources", "include_actions", "include_audit_events",
                "audit_created_after", "audit_lookback_days", "max_targets", "include_provider_hashes",
                "actions_run_days", "audit_scope", "enterprise_only", "github_inventory", "run_time_limit_minutes",
                "github_token_check", "github_personal_account",
                "github_repositories", "github_users",
                 "github_app_key_fingerprints", "github_inventory_types"],
    "defaults": {"options": {"mode": "organization"}},
    "source_options": [
        {"value": "org_sso", "label": "SSO credential authorizations", "label_ko": "SSO 자격증명 승인"},
        {"value": "org_member_ssh_keys", "requires_capability": "public_keys", "label": "User SSH keys (member public keys)", "label_ko": "User SSH keys (구성원 공개키)"},
        {"value": "org_member_signing_keys", "requires_capability": "public_keys", "label": "SSH signing keys (members)", "label_ko": "SSH signing keys (구성원)"},
        {"value": "ghes_admin_tokens", "label": "GitHub Enterprise Server User PATs (site administrator list)", "label_ko": "GitHub Enterprise Server User PATs (사이트 관리자 목록)"},
        {"value": "ghes_admin_keys", "requires_capability": "public_keys", "label": "GitHub Enterprise Server Public Keys (site administrator list)", "label_ko": "GitHub Enterprise Server Public Keys (사이트 관리자 목록)"},
        {"value": "org_fgpat", "label": "Fine-grained PAT grants", "label_ko": "Fine-grained PAT 승인"},
        {"value": "org_pat_requests", "label": "PAT requests", "label_ko": "PAT 승인 요청"},
        {"value": "org_installations", "label": "App installations", "label_ko": "앱 설치"},
        {"value": "org_repositories", "label": "Repositories and policies", "label_ko": "저장소·정책"},
        {"value": "org_workflow_policy", "label": "Organization workflow policy", "label_ko": "조직 워크플로 정책"},
        {"value": "enterprise_org_installations", "label": "Enterprise App installations", "label_ko": "기업 앱 설치"},
        {"value": "enterprise_org_repositories", "label": "Enterprise repositories", "label_ko": "기업 저장소"},
        {"value": "repo_actions_runs", "label": "Actions run context", "label_ko": "Actions 실행 정보"},
        {"value": "personal_repositories", "label": "Approved personal repositories and deploy keys", "label_ko": "승인한 개인 저장소·배포 키"},
        {"value": "personal_user_ssh_keys", "requires_capability": "public_keys", "label": "Approved users' SSH keys", "label_ko": "승인한 사용자 SSH 키"},
        {"value": "personal_user_signing_keys", "requires_capability": "public_keys", "label": "Approved users' SSH signing keys", "label_ko": "승인한 사용자 SSH 서명 키"},
    ],
    # 읽기마다 필요한 조직 설치 권한 (온보딩 표)
    "source_permissions": SOURCE_PERMISSIONS,
    # 다시 수집은 설치 확인뿐이다. plan_recollection이 다른 재시도는 모두 거절한다
    "native_export": True, "compare": False, "recollect": True,
    "limitations": [
        "SSO_AUTHORIZATIONS_ARE_NOT_EVERY_TOKEN_A_MEMBER_HOLDS",
        "MEMBER_PUBLIC_SSH_KEYS_DO_NOT_PROVE_ORGANIZATION_ACCESS_OR_REPORT_LAST_USE",
        "ENTERPRISE_CREDENTIALS_RESPONSES_CARRY_NO_TOTAL_COUNT",
        "AN_ENTERPRISE_INSTALLATION_TOKEN_HAS_NO_REPOSITORY_ACCESS",
        "ENTERPRISE_AUDIT_LOG_ACCEPTS_ONLY_A_CLASSIC_PAT_WITH_READ_AUDIT_LOG",
        "PROVIDER_DIGEST_REQUIRES_ENTERPRISE_MODE_AND_EXPLICIT_OPT_IN",
        "PROVIDER_DIGEST_IS_NOT_THE_CREDENTIAL_HMAC_SCHEME",
        "SERVER_SITE_ADMIN_LISTS_NEED_A_SITE_ADMINISTRATOR_CLASSIC_PAT",
    ],
}
