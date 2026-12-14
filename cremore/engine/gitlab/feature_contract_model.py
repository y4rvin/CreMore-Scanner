"""
GitLab 연동 계약: 기능 → 자격 칸 → 권한 (모든 요금제 — Free·CE 포함)

1. CONTRACTS: 연결 토큰 하나(collect_token — 최상위 그룹마다 역할을 받은 계정(내 계정·서비스 계정 등)의 PAT. 자체 운영·Dedicated도
   관리자가 아니어도 된다).
   기능을 더하면 그 토큰의 역할만 오른다(노출 탐지 Reporter, 발급 목록 수집 Owner)
2. 여러 최상위 그룹은 연결 하나에 둔다(같은 서비스 계정을 그룹마다 초대 — 확인은 그룹마다)
3. 요금제: Premium 미만(Free)도 받는다. Premium 이상에만 있는 것은 권한 확인이 그 항목에서 PREMIUM_FEATURE로 보인다 —
   GitLab.com의 회사 계정 목록·그룹·프로젝트 액세스 토큰(GitLab.com Free에는 없다. 자체 운영은 어느 요금제에나 있다)
4. 감사 로그 수집(audit): 발급 목록과 따로 켜고 끈다(감사만 켠 연결도 된다 — 발급 목록 용도의 계획 audit·audit_only). 감사 이벤트
   API는 Premium 이상(https://docs.gitlab.com/api/audit_events/ — "Tier: Premium, Ultimate"): Premium 미만이면 그 기능만 빠진다
   (GITLAB_AUDIT_EVENTS_UNAVAILABLE). 그룹 전체 이벤트는 그룹 Owner(Developer·Maintainer는 자기 활동만), 프로젝트 전체는 Maintainer 이상

권한 ID는 GitLab 역할·토큰 scope 이름이다. Secret 대조(CI/CD 변수)는 넣지 않는다 — 그 API가 masked 값까지 돌려준다.
"""

from __future__ import annotations

CLOUD = ["cloud"]
SELF_MANAGED = ["self_managed"]
# Premium 미만 요금제(옛 이름 포함): 받되 Premium 이상에만 있는 기능은 그 요금제에 없다
BELOW_PREMIUM = frozenset({"free", "default", "bronze", "starter"})
PREMIUM_FEATURE = "GITLAB_PLAN_PREMIUM_FEATURE"  # 그 요금제에 없는 토큰 종류·감사(부를 대상이 없다 — 막지 않는다)


def _permission(pid, label, label_ko, credential="collect_token", **more):
    return {"id": pid, "label": label, "label_ko": label_ko, "credential": credential, **more}


# 모든 읽기 기능의 바탕: 토큰 scope read_api(자체 운영에서 Admin Mode를 켰으면 admin_mode도)
_BASE = [_permission("read_api", "Scope read_api", "범위 read_api"),
         _permission("admin_mode", "Scope admin_mode (administrator PAT with Admin Mode on)", "범위 admin_mode(관리자 PAT이고 Admin Mode를 켰을 때)",
                     editions=SELF_MANAGED, conditional=True)]
_OWNER = "Owner role on each top-level group"
_OWNER_KO = "각 최상위 그룹의 Owner 역할"

CONTRACTS = [{
    "provider": "gitlab",
    "editions": [
        {"id": "cloud", "label": "GitLab.com", "label_ko": "GitLab.com"},
        {"id": "self_managed", "label": "GitLab Self-Managed or Dedicated (including Free and CE)",
         "label_ko": "자체 운영 GitLab·Dedicated(Free·CE 포함)"},
    ],
    "credentials": [
        # 같은 칸을 OAuth 앱(application_id·secret)으로도 채운다: 그 두 필드를 넣으면 인증 방식 oauth_user(승인한 사람의 권한으로 읽는다)
        {"id": "collect_token", "use": "read", "alternates": {"oauth_user": ["application_id", "secret"]},
         # 이름 = 저장된 연결 창의 칸 제목, 괄호 = 그 아래 한 줄. 판·기능별로 필요한 토큰(GitLab.com·자체 운영·노출 탐지만)은
         # 화면이 표로 잇는다(providers.ts credentialRows)
         "label": "Token needed to connect (The token CreMore uses to read GitLab. The token you need depends on the edition "
                  "and the features you choose.)",
         "label_ko": "연결 시 필요한 토큰(CreMore가 GitLab을 읽을 때 쓰는 토큰입니다. 제품과 고른 기능에 따라 필요한 토큰이 "
                     "다릅니다.)",
         "fields": [{"name": "token", "label": "Token", "label_ko": "토큰", "kind": "secret", "secret": True},
                    {"name": "application_id", "label": "Application ID", "label_ko": "애플리케이션 ID", "kind": "text",
                     "optional": True},
                    {"name": "secret", "label": "Secret", "label_ko": "시크릿", "kind": "secret", "secret": True,
                     "optional": True}]},
    ],
    "features": [
        # summary = 기능 카드 이름 아래 한 줄(무엇을 대상으로 하는지), description = 카드 풍선·선택한 기능 상세(줄바꿈 \n 그대로).
        # 문장은 코드로 확인한 동작에 맞춘다 — 노출 탐지 project_source_engine·history_collector_sync
        # (브랜치 최대 100개, 파이프라인·Job 로그는 읽지 않음), 발급 목록 inventory_sync·token_link_engine(배포 토큰은 잇지 않음),
        # 감사 inventory_sync(이름에 token이 든 이벤트, 기본 7일)
        {"id": "exposure", "include_if_supported": ["inventory"], "label": "Find exposed keys and tokens in projects",
         "label_ko": "프로젝트에서 노출된 키·토큰 찾기",
         "summary": "Covers current files, earlier commits, snippets and wikis.",
         "summary_ko": "현재 파일, 예전 커밋, 스니펫, 위키를 대상으로 합니다.",
         "description": "Finds plaintext keys and tokens in the current files, earlier commits on each branch (up to 100 branches), "
                        "project snippets and wikis of the projects in the scan scope. (Pipeline and job logs are out of scope.)",
         "description_ko": "검사 범위 프로젝트의 현재 파일, 브랜치별 예전 커밋(브랜치 최대 100개), 프로젝트 스니펫(코드 조각), 위키에서 "
                           "평문 키·토큰을 찾습니다. (파이프라인과 Job 로그는 범위에서 제외됩니다.)",
         "permissions": [*_BASE, _permission("reporter", "Reporter role on each top-level group", "각 최상위 그룹의 Reporter 역할")]},
        {"id": "inventory", "label": "Get the list of issued tokens and keys", "label_ko": "발급된 토큰·키 목록 가져오기",
         "summary": "Covers access tokens, deploy tokens, enterprise user tokens and SSH keys.",
         "summary_ko": "액세스 토큰, 배포 토큰, 회사 계정 토큰, SSH 키를 대상으로 합니다.",
         "description": "Gets the lists of group and project access tokens and deploy tokens.\n"
                        "Enterprise users' personal tokens and SSH keys are fetched on GitLab.com only, and exposed GitLab tokens "
                        "are mapped to these records. (Deploy tokens are not mapped.)",
         "description_ko": "그룹과 프로젝트의 액세스 토큰과 배포 토큰 목록을 가져옵니다.\n"
                           "회사 계정의 개인 토큰, SSH 키는 GitLab.com에서만 가져오며, 노출된 GitLab 토큰에 대한 정보를 매핑합니다. "
                           "(배포 토큰은 매핑되지 않습니다.)",
         "permissions": [
            *_BASE,
            _permission("owner", _OWNER, _OWNER_KO),
            _permission("enterprise_credentials", "Enterprise users' personal access tokens and SSH keys",
                        "회사 계정의 개인 액세스 토큰·SSH 키", editions=CLOUD, partial=True)]},
        # 묶음은 화면의 계정·감사. 요금제는 판으로 가를 수 없어 설명 첫 줄로 알린다
        {"id": "audit", "label": "Get token audit records", "label_ko": "토큰 감사 기록 가져오기",
         "summary": "Token-related audit events (requires a GitLab Premium or Ultimate plan.)",
         "summary_ko": "토큰 관련 감사 이벤트 (GitLab Premium, Ultimate 요금제를 사용해야 적용 가능합니다.)",
         "description": "Requires a GitLab Premium or Ultimate plan.\n"
                        "Reads token-related records (creation, deletion and so on) from group and project audit events for the "
                        "most recent 7 days on each run. A group Owner sees every member's records; other roles see only their own activity.",
         "description_ko": "GitLab Premium, Ultimate 요금제를 사용해야 적용 가능합니다.\n"
                           "그룹·프로젝트 감사 이벤트 가운데 토큰 관련 기록(생성·삭제 등)을 최근 7일씩 읽습니다. "
                           "그룹 Owner면 모든 구성원의 기록을, 이외 역할은 본인 활동만 확인 가능합니다.",
         "permissions": [*_BASE, _permission("owner", _OWNER, _OWNER_KO)]},
    ],
    "key_owner": [],
}]
