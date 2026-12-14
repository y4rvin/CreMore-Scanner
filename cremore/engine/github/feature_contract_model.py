"""
GitHub 연동 계약: 기능 → 자격 칸 → 권한 (엔터프라이즈 판 셋과 GitHub.com 조직 판)

CONTRACTS: 연결 App(collect_app — Enterprise는 엔터프라이즈 소유 App, Server·GitHub.com은 조직 소유 App)·관리자 classic PAT(admin_pat)
칸과 기능별 권한.

권한 ID는 GitHub App 권한 이름(수집 App) 또는 classic PAT scope(관리자 PAT)다. 관리자 PAT 하나가 감사 기록(read:audit_log)·Server
사이트 관리자 목록을 함께 맡으므로 그 필드 하나가 연결 설정의 역할 둘을 채운다(``fills``).
"""

from __future__ import annotations

from cremore.engine.onboarding.connection_catalog_engine import PEM_KEY_FILE

CLOUD = ["enterprise_cloud", "dedicated"]
SERVER = ["enterprise_server"]
# 엔터프라이즈가 있는 판. GitHub.com 조직 판(github_com — Free·Team)에는 SAML SSO·엔터프라이즈 감사 로그가 없다
ENTERPRISE = [*CLOUD, *SERVER]


def _permission(pid, label, label_ko, credential="collect_app", **more):
    return {"id": pid, "label": label, "label_ko": label_ko, "credential": credential, **more}


# 모든 읽기 기능의 바탕: 저장소 목록과 엔터프라이즈의 조직 찾기(엔터프라이즈 설치)
_BASE = [_permission("metadata", "Metadata: read", "메타데이터: 읽기"),
         _permission("enterprise_organization_installations", "Enterprise organization installations: read (finds the organizations)",
                     "Enterprise organization installations: 읽기(조직 찾기)", editions=CLOUD)]

CONTRACTS = [{
    "provider": "github",
    "editions": [
        {"id": "enterprise_cloud", "label": "GitHub Enterprise Cloud", "label_ko": "GitHub Enterprise Cloud"},
        {"id": "dedicated", "label": "GitHub Enterprise Cloud with data residency (GHE.com)",
         "label_ko": "GitHub Enterprise Cloud 데이터 상주(GHE.com)"},
        {"id": "enterprise_server", "label": "GitHub Enterprise Server", "label_ko": "GitHub Enterprise Server"},
        {"id": "github_com", "label": "GitHub.com organization (Free, Team)", "label_ko": "GitHub.com 조직(Free·Team)"},
    ],
    "credentials": [
        {"id": "collect_app", "use": "read", "method": "github_app",
         "alternates": {"fine_grained_pat": ["token"]},
         # 이름 = 저장된 연결 창의 칸 제목, 괄호 = 그 아래 한 줄. 제품별로 만들고 설치하는 곳(Server는 조직 소유 App — 연결 단계
         # github-row.ts)은 화면이 현재 제품 줄과 접힌 줄로 잇는다(providers.ts credentialRows)
         "label": "App needed to connect (The GitHub App CreMore uses to read GitHub. Where you create and install it depends on the edition.)",
         "label_ko": "연결 시 필요한 App(CreMore가 GitHub를 읽을 때 쓰는 GitHub App입니다. 제품에 따라 만들고 설치하는 곳이 다릅니다.)",
         "fields": [
             {"name": "app_id", "label": "GitHub App ID", "label_ko": "GitHub App ID", "kind": "text"},
             {"name": "private_key", "label": "GitHub App private key file (.pem)", "label_ko": "GitHub App 개인 키 파일(.pem)", "kind": "multiline", "secret": True,
              "file": PEM_KEY_FILE},
             {"name": "token", "label": "Fine-grained PAT (exposure scan only · Contents and Metadata read, plus Actions read to scan Actions · stops when its owner leaves)",
              "label_ko": "세분 PAT(노출 탐지만 · Contents·Metadata 읽기, Actions 검사 땐 Actions 읽기 · 만든 사람이 떠나면 끊김)",
              "kind": "secret", "secret": True, "optional": True,
              "fills": [{"field": "token", "features": ["exposure"]}]}]},
        {"id": "admin_pat", "use": "read", "method": "github_app", "editions": ENTERPRISE,
         "label": "Administrator classic PAT (The token used to read token and key audit records. The administrator you need depends on the edition.)",
         "label_ko": "관리자 classic PAT(토큰·키 감사 기록을 읽을 때 쓰는 토큰입니다. 제품에 따라 필요한 관리자가 다릅니다.)",
         "fields": [{"name": "admin_token", "label": "Classic PAT", "label_ko": "classic PAT", "kind": "secret", "secret": True,
                     "optional": True,
                     "fills": [{"field": "audit_token", "features": ["audit"]},
                               {"field": "site_admin_token", "features": ["inventory"], "editions": SERVER}]}]},
    ],
    "features": [
        # 카드 아래 한 줄·상세·선택 설명은 실제 읽는 것(onboarding_engine INVENTORY_TYPES — SSO 승인 목록은 Enterprise Cloud만, 구성원
        # 공개키는 member_keys)에 맞춘다. 감사를 켜면 잠겨 켜져, 화면이 설명 앞에 "…에 필요."를 붙인다
        {"id": "inventory", "label": "Collect issued tokens and keys", "label_ko": "발급된 토큰·등록된 키 목록 가져오기",
         "summary": "Covers fine-grained PATs, GitHub App installations, deploy keys, and SSO-authorized tokens and SSH keys.",
         "summary_ko": "Fine-grained PAT, GitHub App 설치, 배포 키, SSO 승인 토큰과 SSH 키를 대상으로 합니다.",
         "description": "Gets the organization's fine-grained PATs and their requests, GitHub App installations, and repository deploy keys.\n"
                        "SSO-authorized classic PATs, OAuth app tokens, and SSH keys are collected on Enterprise Cloud only, and information "
                        "about exposed GitHub tokens and private keys is mapped to this list.",
         "description_ko": "조직의 Fine-grained PAT와 승인 요청, GitHub App 설치, 저장소 배포 키 목록을 가져옵니다.\n"
                           "SSO 승인 Classic PAT, OAuth 앱 토큰, SSH 키는 Enterprise Cloud에서만 가져오며, 노출된 GitHub 토큰과 개인 키에 대한 "
                           "정보를 매핑합니다.",
         "options": [{"name": "member_keys", "label": "Members' SSH keys and signing keys", "label_ko": "구성원 SSH 키와 서명 키",
                      "default": False,
                      "description": "Gets the SSH keys and signing keys (public keys) members registered on GitHub to find whose exposed private "
                                     "key it is.\n(Needs Members: read on the App; collection is partial until an organization owner approves it.)",
                      "description_ko": "조직 구성원이 GitHub에 등록한 SSH 키와 서명 키(공개 키)를 가져와, 노출된 개인 키가 누구의 것인지 "
                                        "찾습니다.\n(App에 구성원 읽기 권한이 필요하며, 조직 소유자가 승인하기 전까지는 일부만 수집됩니다.)"}],
         "permissions": [
             *_BASE,
             _permission("enterprise_credentials", "Enterprise credentials: read (credential inventory export)",
                         "Enterprise credentials: 읽기(자격증명 목록 export)", editions=CLOUD),
             _permission("organization_administration", "Organization administration: read (SSO authorizations, audit log)",
                         "조직 관리: 읽기(SSO 승인·감사 로그)"),
             _permission("organization_personal_access_tokens", "Personal access tokens: read", "개인 액세스 토큰: 읽기"),
             _permission("organization_personal_access_token_requests", "Personal access token requests: read",
                         "개인 액세스 토큰 요청: 읽기"),
             _permission("administration", "Repository administration: read (deploy keys)", "저장소 관리: 읽기(배포 키)"),
             _permission("members", "Members: read (members' SSH and signing keys)", "구성원: 읽기(구성원 SSH·서명 키)",
                         option="member_keys"),
             _permission("site_admin", "Site administrator classic PAT (every token and SSH key)",
                         "사이트 관리자 classic PAT(전체 토큰·SSH 키)", "admin_pat", editions=SERVER, partial=True)]},
        # Actions 읽기는 고른 선택(기본 켬)이 요청한다 — App 만들기 버튼의 권한에 들고, 없어도 저장소 파일 검사는 돈다(연결 설정의
        # 노출 탐지 권한이 partial이라 막지 않는다)
        # 검사 범위: 현재 파일·브랜치 이력(GITHUB_HISTORY_MAX_BRANCHES 100)·Actions(경로를 좁힌 범위는 안 읽음 —
        # repository_collector_sync.py). 이슈·PR·위키·Gist는 읽지 않는다
        {"id": "exposure", "include_if_supported": ["inventory"], "label": "Find exposed credentials in repositories", "label_ko": "저장소에서 노출된 키·토큰 찾기",
         "summary": "Covers current files, past commits, and Actions run logs and artifacts.",
         "summary_ko": "현재 파일, 예전 커밋, Actions 실행 로그와 산출물을 대상으로 합니다.",
         "description": "Finds plaintext keys and tokens in the current files of repositories in scope, past commits on each branch (up to 100 "
                        "branches), and GitHub Actions run logs and artifacts.\n(Actions are not read in a scope narrowed to paths; issues, "
                        "PRs, wikis, and Gists are out of scope.)",
         "description_ko": "검사 범위 저장소의 현재 파일, 브랜치별 예전 커밋(브랜치 최대 100개), GitHub Actions 실행 로그와 산출물에서 평문 "
                           "키·토큰을 찾습니다.\n(경로를 좁힌 범위에서는 Actions를 읽지 않으며, 이슈, PR, 위키, Gist는 범위에서 제외됩니다.)",
         "options": [{"name": "actions_logs", "label": "GitHub Actions run logs and artifacts",
                      "label_ko": "GitHub Actions 실행 로그와 산출물", "default": True,
                      "description": "Reads the log and artifact files of finished workflow runs in the same repositories.\n(Without Actions: "
                                     "read on the App, only this part is skipped and repository files are still scanned.)",
                      "description_ko": "같은 저장소에서 끝난 워크플로 실행의 로그와 산출물 파일을 읽습니다.\n(App에 Actions 읽기 권한이 없으면 "
                                        "이 부분만 건너뛰고 저장소 파일은 계속 검사합니다.)"}],
         "permissions": [
            *_BASE,
            _permission("contents", "Contents: read", "콘텐츠: 읽기"),
            _permission("actions", "Actions: read (workflow run logs and artifacts)", "Actions: 읽기(워크플로 실행 로그·산출물)",
                        option="actions_logs"),
            _permission("secret_scanning_alerts", "Secret scanning alerts: read", "Secret scanning 경보: 읽기", partial=True)]},
        # 엔터프라이즈 감사 로그 가운데 자격증명 action만 남긴다(metadata/projection_engine.py CREDENTIAL_ACTION — 토큰·키·App·SSO 승인).
        # 기간은 실행마다 audit_days(기본 30일, config GITHUB_ONBOARDING_AUDIT_DAYS)
        {"id": "audit", "editions": ENTERPRISE, "include_if_supported": ["inventory"],
         "label": "Get token and key audit records", "label_ko": "토큰·키 감사 기록 가져오기",
         "summary": "Token- and key-related audit events (requires GitHub Enterprise.)",
         "summary_ko": "토큰·키 관련 감사 이벤트 (GitHub Enterprise를 사용해야 적용 가능합니다.)",
         "description": "Requires GitHub Enterprise (Cloud, Server).\nReads token- and key-related records (creation, deletion, SSO "
                        "authorization and so on) from the enterprise audit log for the most recent 30 days on each run. It needs the "
                        "administrator classic PAT below, and turning it on also turns on the issued list.",
         "description_ko": "GitHub Enterprise(Cloud, Server)를 사용해야 적용 가능합니다.\n엔터프라이즈 감사 로그 가운데 토큰·키 관련 "
                           "기록(생성·삭제·SSO 승인 등)을 최근 30일씩 읽습니다. 아래 관리자 classic PAT가 필요하고, 켜면 발급 목록도 함께 "
                           "켜집니다.",
         "permissions": [
            _permission("read:audit_log", "read:audit_log (enterprise audit log)", "read:audit_log(엔터프라이즈 감사 로그)", "admin_pat")]},
    ],
    # 이름 후보(사람 디렉터리와 잇지 않는다 — 서비스 쪽 로그인)
    "key_owner": ["name"],
}]
