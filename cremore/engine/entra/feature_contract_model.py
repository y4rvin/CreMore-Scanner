"""
Microsoft Entra ID 연동 계약: 기능 → 자격 칸 → 권한 (테넌트 하나, 판 cloud)

1. CONTRACTS: [연동] 앱 등록(directory_app — CreMore가 만든 인증서를 올린 앱 등록, 회사 정책이면 사내 인증 기관 인증서와 그 개인 키,
   Microsoft Graph 애플리케이션 권한과 테넌트 관리자 동의)
2. 기능: 키 목록(keys — 앱·서비스 주체의 비밀·인증서, Application.Read.All), 감사(audit — 감사 로그의 비밀·인증서 더하기·지우기,
   AuditLog.Read.All)

권한 ID는 CreMore 이름이다(권한 ID 모양이 소문자로 시작해야 한다 — 화면 이름에 Microsoft Graph 권한 이름을 그대로 적는다).
"""

from __future__ import annotations

from cremore.engine.onboarding.connection_catalog_engine import PEM_CERT_FILE, PEM_KEY_FILE


def _permission(pid, label, label_ko, **more):
    return {"id": pid, "label": label, "label_ko": label_ko, "credential": "directory_app", **more}


_CONSENT = _permission("admin_consent", "Admin consent granted for the tenant", "테넌트 관리자 동의")

CONTRACTS = [{
    "provider": "entra",
    "editions": [{"id": "cloud", "label": "Microsoft Entra ID", "label_ko": "Microsoft Entra ID"}],
    "credentials": [
        {"id": "directory_app", "use": "read", "method": "made_certificate",
         "label": "App registration with a certificate CreMore makes", "label_ko": "앱 등록(CreMore가 만든 인증서)",
         # 회사 인증서를 넣으면 그 인증서로 로그인한다(비우면 CreMore가 인증서를 만든다)
         "alternates": {"certificate": ["certificate", "private_key"]},
         "fields": [{"name": "client_id", "label": "Application (client) ID", "label_ko": "애플리케이션(클라이언트) ID", "kind": "text",
                     "public": True},
                    {"name": "certificate", "label": "Company CA certificate (PEM, optional)", "label_ko": "사내 인증 기관 인증서(PEM, 선택)",
                     "kind": "multiline", "optional": True, "file": PEM_CERT_FILE,
                     "description": "Upload it only if company policy requires a certificate from your own certificate authority.",
                     "description_ko": "회사 정책상 사내 인증 기관 인증서를 써야 하면 올리세요."},
                    {"name": "private_key", "label": "Private key of that certificate (PEM, no passphrase)",
                     "label_ko": "그 인증서의 개인 키(PEM, 암호 없음)", "kind": "multiline", "optional": True, "secret": True,
                     "file": PEM_KEY_FILE}]},
    ],
    "features": [
        {"id": "keys", "label": "Key list (app and service principal secrets and certificates)",
         "label_ko": "키 목록(앱·서비스 주체의 비밀·인증서)", "permissions": [
            _permission("application_read_all", "Application.Read.All, application permission (secret and certificate metadata, no values)",
                        "Application.Read.All 애플리케이션 권한(비밀·인증서 메타데이터, 값은 없음)"),
            _CONSENT]},
        {"id": "audit", "needs": ["keys"], "label": "Audit (secrets and certificates added or removed in the audit log)",
         "label_ko": "감사(감사 로그의 비밀·인증서 더하기·지우기)", "permissions": [
            _permission("auditlog_read_all", "AuditLog.Read.All, application permission (audit log)",
                        "AuditLog.Read.All 애플리케이션 권한(감사 로그)"),
            _CONSENT]},
    ],
    "key_owner": [],
}]
