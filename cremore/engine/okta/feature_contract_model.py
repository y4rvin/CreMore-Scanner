"""
Okta 연동 계약: 기능 → 자격 칸 → 권한 (회사 전체 하나, 판 cloud)

1. CONTRACTS: [연동] 서비스 앱(service_app — CreMore가 만든 키 쌍의 공개 JWK를 등록한 private_key_jwt 서비스 앱, 그 앱에 읽기 전용 관리자
   역할). 인증 방식은 이것 하나다(관리자가 개인 키를 붙여 넣는 옛 방식은 새 연결에 쓰지 않는다)
2. 기능: 키 목록(keys — API 토큰 목록), 감사(audit — System Log의 API 토큰 만들기·지우기)

권한 ID는 Okta OAuth scope 이름이다(역할은 CreMore 이름). scope와 역할이 겹치는 만큼만 된다 — 역할은 모든 읽기 기능의 바탕이다.
"""

from __future__ import annotations


def _permission(pid, label, label_ko, **more):
    return {"id": pid, "label": label, "label_ko": label_ko, "credential": "service_app", **more}


# 모든 토큰 기능의 바탕: 서비스 앱에 붙인 읽기 전용 관리자 역할(scope만으로는 읽히지 않는다)
_ROLE = _permission("read_only_admin", "Read-only administrator role assigned to the service app (READ_ONLY_ADMIN)",
                    "서비스 앱에 붙인 읽기 전용 관리자 역할(READ_ONLY_ADMIN)")

CONTRACTS = [{
    "provider": "okta",
    "editions": [{"id": "cloud", "label": "Okta", "label_ko": "Okta"}],
    "credentials": [
        {"id": "service_app", "use": "read", "method": "made_key",
         "label": "Service app with a key CreMore makes (private_key_jwt)", "label_ko": "서비스 앱(CreMore가 만든 키)",
         "fields": [{"name": "client_id", "label": "Client ID", "label_ko": "클라이언트 ID", "kind": "text", "public": True}]},
    ],
    "features": [
        {"id": "keys", "label": "Key list (API tokens)", "label_ko": "키 목록(API 토큰)", "permissions": [
            _ROLE,
            _permission("okta.apiTokens.read", "okta.apiTokens.read (API tokens, no values)", "okta.apiTokens.read(API 토큰, 값은 없음)")]},
        {"id": "audit", "needs": ["keys"], "label": "Audit (API tokens created and revoked in the System Log)",
         "label_ko": "감사(System Log의 API 토큰 만들기·지우기)", "permissions": [
            _ROLE,
            _permission("okta.logs.read", "okta.logs.read (System Log)", "okta.logs.read(시스템 로그)")]},
    ],
    "key_owner": [],
}]
