"""Slack 발급 목록 수집의 온보딩 계약 (import만으로는 수집하지 않는다 — Slack Enterprise 연결의 조직 앱 사용자 토큰이 하위 수집으로 만든다)"""

DESCRIPTOR = {
    "provider": "slack",
    "label": "Slack app installations",
    "purpose": ["issuer_inventory"],
    "editions": ["cloud"],
    "origins": ["https://slack.com"],
    "tenant": "none",
    "auth_types": ["bearer"],
    "auth_secret_roles": {"bearer": ["token"]},
    "scope_kinds": ["workspace"],
    "capabilities": ["inventory"],
    "modes": ["inventory"],
    "options": ["page_size"],
    "defaults": {"options": {"page_size": 100}},
    "required_permissions": ["organization app user token (Slack Enterprise) with admin.apps:read and auditlogs:read"],
    "native_export": False,
    "compare": False,
    "recollect": False,
    "limitations": [
        "ONLY_APP_INSTALLATIONS_ARE_LISTED",
        "TOKEN_VALUES_ARE_NEVER_RETURNED",
        "THE_INSTALLER_IS_THE_CREATOR_NOT_THE_OWNER",
        "LISTING_IS_NOT_PROOF_OF_VALIDITY",
    ],
}
