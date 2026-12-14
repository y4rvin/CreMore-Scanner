"""Google Cloud 키 목록 연결의 Workload Identity Federation 권한."""

CONTRACTS = [{
    "provider": "gcp",
    "editions": [{"id": "cloud", "label": "Google Cloud", "label_ko": "Google Cloud"}],
    "credentials": [{"id": "collect_account", "use": "read", "method": "x509", "fields": [],
                     "label": "Collection service account (X.509 federation)", "label_ko": "수집 서비스 계정(X.509 연합)"}],
    "features": [{
        "id": "inventory", "label": "Collect service account key records", "label_ko": "서비스 계정 키 목록 가져오기",
        "options": [{"name": "creator", "label": "Creator audit evidence", "label_ko": "감사 로그에서 키 생성자 조회", "default": False}],
        "permissions": [
            {"id": "cloudasset.assets.listResource", "label": "roles/cloudasset.viewer", "label_ko": "roles/cloudasset.viewer",
             "credential": "collect_account", "conditional": True},
            {"id": "iam.serviceAccounts.list", "label": "roles/iam.serviceAccountViewer", "label_ko": "roles/iam.serviceAccountViewer",
             "credential": "collect_account"},
            {"id": "serviceusage.services.use", "label": "roles/serviceusage.serviceUsageConsumer",
             "label_ko": "roles/serviceusage.serviceUsageConsumer", "credential": "collect_account", "conditional": True},
            {"id": "logging.logEntries.list", "label": "roles/logging.viewer", "label_ko": "roles/logging.viewer",
             "credential": "collect_account", "option": "creator", "partial": True},
            # 찾은 Google API 키의 허용 API·제한 전체 읽기(없으면 키만으로 확인한다 — 막지 않는다)
            {"id": "apikeys.keys.lookup", "label": "roles/serviceusage.apiKeysViewer",
             "label_ko": "roles/serviceusage.apiKeysViewer", "credential": "collect_account", "partial": True},
        ],
    }],
    "key_owner": ["owner_tag", "creator_audit", "name"],
}]
