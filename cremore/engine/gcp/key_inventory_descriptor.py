"""GCP 서비스 계정·키 목록 수집(gcp)의 온보딩 계약: 등록 표(provider_registry_engine)가 수집기를 불러오기 전에 읽는다"""

DESCRIPTOR = {
    "provider": "gcp",
    "label": "Google Cloud service account keys",
    "purpose": ["issuer_inventory"],
    "editions": ["cloud"],
    "origins": ["https://googleapis.com"],
    "tenant": "none",
    "auth_types": ["gcp_x509", "gcp_service_account"],
    "auth_secret_roles": {"gcp_x509": [], "gcp_service_account": ["private_key"]},
    "scope_kinds": ["organization", "project"],
    "capabilities": ["inventory", "relations", "public_keys"],
    "modes": ["inventory"],
    "options": ["sources"],
    "defaults": {},
    "required_permissions": ["iam.serviceAccounts.list", "iam.serviceAccountKeys.list", "iam.serviceAccountKeys.get"],
    "native_export": False,
    "compare": False,
    "recollect": False,
    "limitations": [
        "ONLY_APPROVED_ORGANIZATIONS_OR_PROJECTS_ARE_COLLECTED",
        "SERVICE_ACCOUNTS_ARE_NOT_PEOPLE",
        "PRIVATE_KEYS_AND_SHORT_LIVED_TOKENS_ARE_NOT_LISTED",
        "A_DENIED_READ_IS_NOT_PROOF_OF_DELETION",
    ],
}
