"""Notion 발급 목록 수집의 온보딩 계약 (import만으로는 수집하지 않는다 — Notion Enterprise 연결의 조직 토큰이 하위 수집으로 만든다)"""

DESCRIPTOR = {
    "provider": "notion",
    "label": "Notion personal access tokens",
    "purpose": ["issuer_inventory"],
    "editions": ["cloud"],
    "origins": ["https://api.notion.com"],
    "tenant": "none",
    "auth_types": ["bearer"],
    "auth_secret_roles": {"bearer": ["token"]},
    "scope_kinds": ["workspace"],
    "capabilities": ["inventory"],
    "modes": ["inventory"],
    "options": ["page_size"],
    "defaults": {"options": {"page_size": 100}},
    "required_permissions": ["organization token (Admin API, Notion Enterprise) with personal-access-token:read"],
    "native_export": False,
    "compare": False,
    "recollect": False,
    "limitations": [
        "ONLY_PERSONAL_ACCESS_TOKENS_ARE_LISTED",
        "TOKEN_VALUES_ARE_NEVER_RETURNED",
        "LAST_USE_IS_UPDATED_AT_MOST_HOURLY",
        "LISTING_IS_NOT_PROOF_OF_VALIDITY",
    ],
}
