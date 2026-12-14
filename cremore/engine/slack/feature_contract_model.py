"""
Slack 연동 계약: 기능 → 자격 칸 → 권한 (요금제 free·pro·business_plus·enterprise 모두 받는다)

1. CONTRACTS: [연동] 연동 앱(app — Pro·Business+는 워크스페이스마다 설치한 앱의 봇 토큰, Enterprise는 Org Owner가 한 번 설치한 조직
   앱의 사용자·봇 토큰)
2. 알림·대응 채널(alerts)과 노출 탐지(exposure — 가입한 공개 채널의 메시지)는 기존 Slack 설정(OAuth 설치·봇 토큰)이 그대로 맡는다 — 계약은
   그 봇 권한만 적는다. 연결 설정 세션이 받는 것은 발급 목록 수집의 토큰 하나다(Enterprise 조직 앱의 사용자 토큰 — 연결 설정 인증 방식
   app의 token을 채운다)
3. 발급 목록 수집(승인된 앱·감사 로그의 앱 설치)은 Enterprise에만 있다 — 그 밖의 요금제에서는 "지원 안 함"

권한 ID는 Slack OAuth scope 이름이다.
"""

from __future__ import annotations

ENTERPRISE = ["enterprise"]


def _permission(pid, label, label_ko, credential="app", **more):
    return {"id": pid, "label": label, "label_ko": label_ko, "credential": credential, **more}


_CHANNELS = _permission("channels:read", "channels:read (public channels the bot can see)", "channels:read(봇이 보는 공개 채널)")

CONTRACTS = [{
    "provider": "slack",
    "editions": [
        {"id": "free", "label": "Slack Free", "label_ko": "Slack Free"},
        {"id": "pro", "label": "Slack Pro", "label_ko": "Slack Pro"},
        {"id": "business_plus", "label": "Slack Business+", "label_ko": "Slack Business+"},
        {"id": "enterprise", "label": "Slack Enterprise", "label_ko": "Slack Enterprise"},
    ],
    "credentials": [
        {"id": "app", "use": "read", "method": "app",
         "label": "Connection app (Pro·Business+: installed on each workspace; Enterprise: one organization app installed by the Org Owner)",
         "label_ko": "연동 앱(Pro·Business+는 워크스페이스마다 설치, Enterprise는 Org Owner가 조직 앱을 한 번 설치)",
         "fields": [
             {"name": "user_token", "label": "Organization app user token (xoxp-)", "label_ko": "조직 앱 사용자 토큰(xoxp-)",
              "kind": "secret", "secret": True, "optional": True, "editions": ENTERPRISE,
              "fills": [{"field": "token", "features": ["inventory"]}]}]},
    ],
    "features": [
        {"id": "alerts", "permissions": [
            _permission("chat:write", "chat:write (alerts and response messages)", "chat:write(알림·대응 메시지)"),
            _CHANNELS,
            _permission("groups:read", "groups:read (private alert channels)", "groups:read(비공개 알림 채널)", partial=True),
            _permission("channels:join", "channels:join (joins the chosen public channel)", "channels:join(고른 공개 채널에 들어가기)",
                        partial=True),
            _permission("im:write", "im:write (direct messages to owners)", "im:write(담당자에게 DM)", partial=True)]},
        {"id": "exposure", "include_if_supported": ["inventory"], "label": "Find exposed credentials in public channel messages", "label_ko": "공개 채널 메시지에서 노출된 키·토큰 찾기", "permissions": [
            _CHANNELS,
            _permission("channels:history", "channels:history (messages in the public channels the bot joined)",
                        "channels:history(봇이 들어간 공개 채널의 메시지)"),
            _permission("files:read", "files:read (files posted in those channels — without it only the message text is checked)",
                        "files:read(그 채널에 올린 파일 — 없으면 메시지 글만 검사)", partial=True)]},
        {"id": "inventory", "label": "Collect approved app records", "label_ko": "워크스페이스 승인 앱 목록 가져오기", "editions": ENTERPRISE, "permissions": [
            _permission("admin.apps:read", "admin.apps:read (apps approved on each workspace)", "admin.apps:read(워크스페이스에 승인된 앱)"),
            _permission("auditlogs:read", "auditlogs:read (who installed which app — Enterprise audit logs)",
                        "auditlogs:read(누가 어느 앱을 설치했는지 — Enterprise 감사 로그)", partial=True)]},
    ],
    # 앱을 설치한 사람(감사 로그)은 주인이 아니라 만든 사람이다 — 추정으로만
    "key_owner": ["creator_audit"],
}]
