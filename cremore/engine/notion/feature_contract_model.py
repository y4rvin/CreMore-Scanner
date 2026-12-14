"""
Notion 연동 계약: 기능 → 자격 칸 → 권한 (요금제 free·plus·business·enterprise 모두 받는다)

1. CONTRACTS: [연동] 내부 연결(internal_connection — 워크스페이스마다, 모든 요금제: 노출 탐지)과
   조직 토큰(org_token — Enterprise만, Admin API: 개인 액세스 토큰 목록)
2. 두 [연동] 칸은 연결 설정 인증 방식 하나(integration)의 필드 둘이다 — 고른 기능이 쓰는 칸의 필드만 묻는다(Enterprise에서 노출
   탐지를 고르지 않으면 내부 연결을 묻지 않는다)
3. 발급 목록 수집은 Enterprise에만 있다(조직 토큰이 Enterprise에만 있다) — 그 밖의 요금제에서는 "지원 안 함"

권한 ID는 Admin API scope 이름(조직 토큰)과 내부 연결 기능(capability)의 이름이다.
"""

from __future__ import annotations

ENTERPRISE = ["enterprise"]


def _permission(pid, label, label_ko, credential, **more):
    return {"id": pid, "label": label, "label_ko": label_ko, "credential": credential, **more}


# 조직 토큰의 바탕: 조직의 워크스페이스 찾기
_WORKSPACES = _permission("workspace:read", "workspace:read (finds the organization's workspaces)",
                          "workspace:read(조직의 워크스페이스 찾기)", "org_token")

CONTRACTS = [{
    "provider": "notion",
    "editions": [
        {"id": "free", "label": "Notion Free", "label_ko": "Notion Free"},
        {"id": "plus", "label": "Notion Plus", "label_ko": "Notion Plus"},
        {"id": "business", "label": "Notion Business", "label_ko": "Notion Business"},
        {"id": "enterprise", "label": "Notion Enterprise", "label_ko": "Notion Enterprise"},
    ],
    "credentials": [
        {"id": "internal_connection", "use": "read", "method": "integration",
         "label": "Internal connection (one per workspace)", "label_ko": "내부 연결(워크스페이스마다)",
         "fields": [{"name": "token", "label": "Internal connection token", "label_ko": "내부 연결 토큰", "kind": "secret",
                     "secret": True, "optional": True}]},
        {"id": "org_token", "use": "read", "method": "integration", "editions": ENTERPRISE,
         "label": "Organization token (Admin API, made by an organization owner in the organization console)",
         "label_ko": "조직 토큰(Admin API — 조직 소유자가 조직 콘솔에서 만든다)",
         "fields": [{"name": "org_token", "label": "Organization token", "label_ko": "조직 토큰", "kind": "secret", "secret": True,
                     "optional": True}]},
    ],
    "features": [
        {"id": "exposure", "include_if_supported": ["inventory"], "label": "Find exposed credentials on shared pages", "label_ko": "공유된 페이지에서 노출된 키·토큰 찾기", "permissions": [
            _permission("read_content", "Read content capability", "콘텐츠 읽기 기능", "internal_connection"),
            _permission("pages_shared", "Pages shared with the connection (••• → Add connections)",
                        "연결에 공유된 페이지(••• → 연결 추가)", "internal_connection"),
            # 켜면 페이지 댓글도 검사한다 — 없어도 노출 탐지는 돈다
            _permission("read_comments", "Read comments capability (comments are scanned too)", "댓글 읽기 기능(댓글도 검사)",
                        "internal_connection", conditional=True)]},
        {"id": "inventory", "label": "Collect personal access token records", "label_ko": "개인 액세스 토큰 목록 가져오기", "editions": ENTERPRISE, "permissions": [
            _WORKSPACES,
            _permission("personal-access-token:read", "personal-access-token:read (personal access tokens, without their values)",
                        "personal-access-token:read(개인 액세스 토큰 목록 — 값 없음)", "org_token")]},
    ],
    "key_owner": [],
}]
