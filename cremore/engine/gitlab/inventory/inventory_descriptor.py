"""GitLab 발급 목록 수집의 온보딩 계약 (import만으로는 수집하지 않는다 — GitLab 연결의 수집 토큰이 하위 수집으로 만든다)"""

DESCRIPTOR = {
    "provider": "gitlab",
    "label": "GitLab issued tokens",
    "purpose": ["issuer_inventory"],
    "editions": ["cloud", "self_managed", "dedicated"],
    "origins": ["https://gitlab.com"],
    "origin_hint": "https://gitlab.example.com",
    "tenant": "none",
    "auth_types": ["bearer"],
    "auth_secret_roles": {"bearer": ["token"]},
    "scope_kinds": ["group"],
    "capabilities": ["inventory"],
    "modes": ["inventory"],
    "options": ["page_size"],
    "defaults": {"options": {"page_size": 100}},
    "required_permissions": [("collection token with read_api and the Owner role on the top-level group (a service account or "
                             "another account; an administrator is not required)")],
    "native_export": False,
    "compare": False,
    "recollect": False,
    "limitations": [
        "ONLY_ENTERPRISE_USERS_PERSONAL_TOKENS_ARE_LISTED",
        "CI_VARIABLES_ARE_NOT_READ",
        "LISTING_IS_NOT_PROOF_OF_VALIDITY",
        "DEPLOY_TOKENS_HAVE_NO_CREATION_OR_LAST_USE_TIME",
    ],
}
