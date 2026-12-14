"""
연결 마법사(cremore.engine.onboarding)의 GitHub 모듈: descriptor·자격증명·점검·수집 레코드

GitHub App 하나가 저장소 검사와 조직 자격증명 발급 목록을 맡는다. 설치 토큰이 가진 권한을 알려 주므로 점검은 그것을
용도마다 읽는 권한과 비교한다. GitHub는 classic 토큰의 scope를 X-OAuth-Scopes로 알려 준다.

마법사가 부르는 모듈 함수 (개인 계정 범위는 onboarding_personal_engine이 맡는다):
1. target·auth_context·credential·supplement: 입력 정리
2. ready: 저장 전 거절
3. authenticate·discover: 먼저 로그인한 뒤 조직 찾기
4. check: 작업자의 권한 점검
5. permission_plan·collection_identity_purpose·children: 계획을 수집 연결로
"""

from __future__ import annotations

import base64
import logging
import re

from cremore.config import (
    GITHUB_API_VERSION,
    GITHUB_AUDIT_MAX_LOOKBACK_DAYS,
    GITHUB_AUDIT_SCHEDULE_MINUTES,
    GITHUB_COLLECTION_DEFAULT_MINUTES,
    GITHUB_COLLECTION_MAX_MINUTES,
    GITHUB_COLLECTION_MIN_MINUTES,
    GITHUB_ONBOARDING_AUDIT_DAYS,
    GITHUB_ONBOARDING_MAX_PAGES,
    GITHUB_ONBOARDING_PAGE_SIZE,
)
from cremore.engine.github import feature_contract_model, fine_grained_pat_engine
from cremore.engine.github import onboarding_personal_engine as onboarding_personal
from cremore.engine.github.host_engine import api_base
from cremore.engine.github.metadata.option_contract_engine import GITHUB_EXPORT_TYPES
from cremore.engine.github.onboarding_contract_model import (
    OnboardingValueError,
    organization_target,
    origin,
)
from cremore.engine.onboarding.connection_catalog_engine import PEM_KEY_FILE as PEM_FILE
from cremore.engine.source import source_option_engine as source_option
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

# 토큰 확인용 앱 칸의 설명 [ko, en]
_TOKEN_CHECK_HELP = ("찾은 토큰이 우리 회사 앱이 발급한 것인지 GitHub에 물어볼 때만 씁니다(자사 OAuth 앱·GitHub App).",
                     "Only to ask GitHub whether a found token was issued by your own OAuth app or GitHub App.")

_ORG = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?")
_LEVELS = {"read": 1, "write": 2, "admin": 3}
# Enterprise Server 받는 판 하한(주·부): 수집 App은 엔터프라이즈 소유 App이고 그 App 만들기 문서는 3.17 판부터 있다
# (https://docs.github.com/en/enterprise-server@3.17/admin/managing-your-enterprise-account/creating-github-apps-for-your-enterprise —
# 3.16 판에는 없음). 실제 서버로 확인하지 못한 값이다(추정)
GITHUB_SERVER_MIN_VERSION = (3, 17)
_SCHEDULE = {"name": "schedule_minutes", "kind": "number", "label": "Collect every (minutes, 0 = on demand)",
             "label_ko": "수집 주기(분, 0이면 요청할 때만)", "default": GITHUB_COLLECTION_DEFAULT_MINUTES, "min": 0, "max": GITHUB_COLLECTION_MAX_MINUTES}

# 용도마다 읽기에 필요한 App 권한(read), GitHub가 부르는 이름 그대로
APP_PERMISSIONS = {
    "exposure": ("metadata", "contents"),
    "inventory": ("organization_administration", "organization_personal_access_tokens",
                  "organization_personal_access_token_requests", "administration", "members"),
}
# 새 App은 기본 저장소 검사에 필요한 권한만 요청한다. 경보값 대조를 선택할 때는 별도 권한 승인이 필요하다.
# 발급 목록이 나열하는 것과 종류마다 담는 주요 메타데이터(support 순서: id, name, created, expires, scopes, creator,
# owner, last_used, state). 조직 API는 승인·SSO 승인 시각을 주고, Enterprise 자격증명 목록은 생성 시각을 준다
_GRANTED = ["이 목록은 조직 접근이 승인된 시각만 줍니다. 생성일은 같은 토큰의 엔터프라이즈 인벤토리 행에 표시됩니다",
            "This list gives only the time access to the organization was granted; creation is on the same token's Enterprise inventory row"]
_AUTHORIZED = ["이 목록은 SSO 승인 시각만 줍니다. 생성일은 같은 토큰의 엔터프라이즈 인벤토리 행에 표시됩니다",
               "This list gives only the SSO authorization time; creation is on the same token's Enterprise inventory row"]
_LISTED = ["승인된 동안 목록에 있고, 폐기되면 목록에서 빠집니다", "Listed while authorized; a revoked one leaves the list"]
_CREATOR = ["목록의 소유자·승인자를 생성자로 추정하지 않습니다. 별도 생성 근거는 현재 미지원입니다",
            "The owner or authorizer is not assumed to be the creator; separate creation evidence is not implemented"]
_SSO = {"prefix": "sso:", "fact": "credential_type"}
# SSO 승인 종류 네 가지는 조직의 SAML SSO 자격증명 승인이나 Enterprise 자격증명 export(그 inventory: 행)에서 온다.
# Enterprise Server에는 둘 다 없으므로(/orgs/{org}/credential-authorizations가 없고 onboarding_export_checker도 거기서는
# export를 내지 않는다) Server는 이 종류를 나열하지 않는다
_SSO_EDITIONS = ["enterprise_cloud", "dedicated"]
_INVENTORY = {"prefix": "inventory:", "fact": "credential_type"}
_EXPORT_FIELDS = {name: ["Enterprise 자격증명 목록이 제공한 값만 표시하며 빈 값은 미확인입니다",
                        "Shown only when reported by the Enterprise credential inventory; blank values are unknown"]
                  for name in ("name", "created", "expires", "scopes", "owner", "last_used", "state")}
INVENTORY_TYPES = [
    {"id": "fine_grained_pat", "label": "Fine-grained PAT", "label_ko": "Fine-grained PAT",
     "description": "Expiry, repositories and permissions of fine-grained tokens approved for the organization.",
     "description_ko": "조직 저장소 접근이 승인된 Fine-grained PAT의 만료일·저장소·권한을 가져옵니다.",
     "permission": "organization_personal_access_tokens", "credential_type": "GITHUB_FINE_GRAINED_PAT",
     "match": [{"prefix": "fgpat:"}, {**_INVENTORY, "in": ["fine_grained_pat"]}],
     "support": "YYPYYNYYY", "reasons": {"created": _GRANTED, "creator": _CREATOR}},
    {"id": "classic_pat", "label": "PAT (classic, SSO-authorized)", "label_ko": "PAT (classic, SSO 승인)",
     "description": "Classic tokens authorized for the SAML SSO organization; a token never authorized for it is not listed.",
     "description_ko": "SAML SSO 조직에 승인된 Classic 토큰입니다. 조직에 승인하지 않은 토큰은 목록에 없습니다.",
     "permission": "organization_administration", "credential_type": "GITHUB_CLASSIC_PAT", "editions": _SSO_EDITIONS,
     "match": [{**_SSO, "in": ["personal access token"]}, {**_INVENTORY, "in": ["classic_pat"]}],
     "support": "YYPYYNYYP", "reasons": {"created": _AUTHORIZED, "state": _LISTED, "creator": _CREATOR}},
    {"id": "oauth_app_token", "label": "OAuth app access token (SSO-authorized)", "label_ko": "OAuth app access token (SSO 승인)",
     "description": "Tokens members granted to OAuth apps and authorized for the organization.",
     "description_ko": "구성원이 OAuth 앱에 허용하고 조직에 승인한 토큰입니다.",
     "permission": "organization_administration", "credential_type": "GITHUB_OAUTH_TOKEN", "editions": _SSO_EDITIONS,
     "match": [{**_SSO, "in": ["OAuth app token"]}, {**_INVENTORY, "in": ["oauth_app_user_token"]}],
     "support": "YYPPYNYYP", "reasons": {"created": _AUTHORIZED, "state": _LISTED, "creator": _CREATOR,
                                         "expires": ["만료형 토큰을 켠 OAuth 앱의 토큰만 만료일이 있습니다(액세스 8시간, 갱신 토큰 6개월). 켜기 전 토큰은 계속 유효합니다",
                                                     "Only apps with expiring tokens give an expiry (8-hour access, 6-month refresh token); tokens issued before stay long-lived"]}},
    {"id": "github_app_user_token", "label": "GitHub App user access token (SSO-authorized)",
     "label_ko": "GitHub App user access token (SSO 승인)",
     "description": "Tokens GitHub Apps act with on behalf of members, authorized for the organization.",
     "description_ko": "GitHub App이 구성원 대신 쓰는 토큰으로, 조직에 승인된 것입니다.",
     "permission": "organization_administration", "credential_type": "GITHUB_APP_USER_TOKEN", "editions": _SSO_EDITIONS,
     "match": [{**_SSO, "in": ["GitHub app token"]}, {**_INVENTORY, "in": ["github_app_user_token"]}],
     "support": "YYPPYNYYP", "reasons": {"created": _AUTHORIZED, "state": _LISTED, "creator": _CREATOR,
                                         "expires": ["토큰 만료를 켠 앱의 토큰만 만료일이 있습니다",
                                                     "Only apps with token expiration give an expiry"]}},
    {"id": "ssh_key", "role": "public", "label": "User SSH key (SSO-authorized)", "label_ko": "User SSH key (SSO 승인)",
     "description": "Fingerprints and dates of members' SSH keys authorized for the organization.",
     "description_ko": "조직에 승인된 구성원 SSH 키의 지문과 날짜입니다.",
     "permission": "organization_administration", "credential_type": "GITHUB_SSH_KEY", "editions": _SSO_EDITIONS,
     "match": [{**_SSO, "in": ["SSH key"]}, {**_INVENTORY, "in": ["ssh_key", "SSH key"]}],
     "support": "YYPNNNYYP", "reasons": {"created": _AUTHORIZED, "state": _LISTED, "creator": _CREATOR,
                                         "expires": ["SSH 키에는 만료일이 없습니다", "SSH keys do not expire"],
                                         "scopes": ["SSH 키는 사용자의 권한을 그대로 씁니다", "An SSH key acts with its user's access"]}},
    {"id": "deploy_key", "role": "public", "label": "Deploy key", "label_ko": "Deploy key",
     "description": "Deploy keys on each repository and whether they allow writes.",
     "description_ko": "저장소마다 등록된 배포 키와 쓰기 허용 여부입니다.",
     "permission": "administration", "credential_type": "GITHUB_DEPLOY_KEY",
     "match": [{"prefix": "deployKey:"}, {**_INVENTORY, "in": ["deploy_key", "Deploy key"]}],
     "support": "YYYNYPNYY", "reasons": {
         "expires": ["배포 키에는 만료일이 없습니다", "Deploy keys do not expire"],
         "creator": ["추가한 사람을 기록한 키만 줍니다", "Given only for keys whose adder GitHub recorded"],
         "owner": ["사람이 아니라 저장소에 묶입니다", "Bound to a repository, not a person"]}},
    {"id": "app_installation", "role": "context", "label": "GitHub App installation", "label_ko": "GitHub App installation",
     "description": "Apps installed in the organization and the permissions they hold.",
     "description_ko": "조직에 설치된 앱과 앱이 가진 권한입니다.",
     "permission": "organization_administration", "credential_type": "GITHUB_APP_INSTALLATION",
     "match": [{"prefix": "installation:"}],
     "support": "YYYNYNNNY", "reasons": {
         "expires": ["앱 설치에는 만료일이 없습니다", "App installations do not expire"],
         "creator": ["설치한 사람을 API가 주지 않습니다", "The API does not say who installed it"],
         "owner": ["사람이 아니라 조직에 설치됩니다", "Installed on the organization, not a person"],
         "last_used": ["앱을 마지막으로 쓴 시각을 주지 않습니다", "The API does not give the app's last use"]}},
    {"id": "app_issuer", "role": "context", "label": "GitHub App Installation Records (Enterprise inventory)", "label_ko": "GitHub App Installation Records (Enterprise 목록)",
     "description": "Issuing principals reported by the Enterprise credential inventory, not individual installation tokens. Rows have no stable credential ID.",
     "description_ko": "Enterprise 자격증명 목록에 보고된 발급 주체입니다. 개별 설치 토큰이 아니며 고정 자격증명 ID가 없어 스냅샷 관측으로 표시합니다.",
     "editions": ["enterprise_cloud", "dedicated"], "permission": "enterprise_credentials_read",
     "snapshot_only": True, "export_type": "github_app_installation",
     "match": [{**_INVENTORY, "in": ["github_app_installation"]}], "support": "NPPPPNPPP",
     "reasons": {**_EXPORT_FIELDS, "id": ["안정적인 개별 식별자가 없어 고유 자격증명 수에 포함하지 않습니다", "No stable individual identifier; excluded from unique credential counts"],
                 "name": ["설치 항목의 별도 이름은 없을 수 있습니다. 제공된 App 이름과 App ID를 표시합니다", "An installation may have no separate name; the App name and ID are shown when provided"],
                 "created": ["Enterprise 목록의 생성 시각입니다. 조직별 설치 API의 생성 시각과 자동으로 같은 설치라고 단정하지 않습니다", "Creation time from the Enterprise inventory; it is not automatically equated with an organization installation API record"],
                 "expires": ["설치 항목의 만료 상태를 표시합니다. 여기서 발급되는 단기 설치 액세스 토큰의 만료 시각은 아닙니다", "Shows the installation's expiry status, not the expiry of a short-lived access token issued by it"],
                 "scopes": ["App에 보고된 권한과 저장소 선택 범위이며 개별 설치 토큰의 실제 권한은 아닙니다", "Reported App permissions and repository selection, not an individual installation token's effective permissions"],
                 "owner": ["목록의 소유자는 GitHub App이며 설치한 사람을 뜻하지 않습니다", "The inventory owner is the GitHub App, not the person who installed it"],
                 "last_used": ["설치 항목의 마지막 사용이 비어 있으면 개별 발급 토큰이 사용되지 않았다는 뜻이 아닙니다", "A blank last-use value for an installation does not mean its issued tokens were unused"],
                 "state": ["App 설치 항목의 보고 상태입니다. 개별 발급 토큰의 현재 상태가 아닙니다", "Provider-reported state of the App installation, not of individual issued tokens"],
                 "creator": _CREATOR}},
    {"id": "federated_jti", "role": "context", "label": "GitHub-Reported Federated Credential Records (Enterprise inventory)", "label_ko": "Federated Credentials (Enterprise 인증 기록)",
     "description": "Records of type federated_jti, only when GitHub includes them in the Enterprise inventory. No token value is collected, and the export has no stable per-row ID for matching across snapshots. The specific issuance flow is not established by this inventory.",
     "description_ko": "GitHub Enterprise에서 제공하는 연합 인증 기록입니다. 토큰 원문은 수집하지 않으며, 수집 시점별 기록만 보관합니다.",
     "editions": ["enterprise_cloud", "dedicated"], "permission": "enterprise_credentials_read",
     "snapshot_only": True, "export_type": "federated_jti",
     "match": [{**_INVENTORY, "in": ["federated_jti"]}], "support": "NPPPPNPPP",
     "reasons": {**_EXPORT_FIELDS, "id": ["고정 ID가 없어 스냅샷별 관측 행으로만 집계합니다", "No stable ID; counted only as rows in a snapshot"],
                 "creator": _CREATOR}},
    {"id": "member_ssh_key", "role": "public", "label": "User SSH key (member public key)", "label_ko": "User SSH key (구성원 공개키)",
     "description": "Verified public keys of approved organizations' members, used to link exposed private keys; not proof of SSO authorization.",
     "description_ko": "승인된 조직 구성원의 공개키로 노출 개인키를 연결합니다. SSO 승인 근거는 아닙니다.",
     "permission": "members", "credential_type": "GITHUB_SSH_KEY", "match": [{"prefix": "userKey:"}],
     "support": "YNNNNNYNN", "reasons": {
         "name": ["공개키 ID로 표시합니다", "Identified by the public key ID"],
         "created": ["현재 공개키 목록에서 수집하지 않습니다", "Not collected from the public key listing"],
         "expires": ["SSH 키에는 만료일이 없습니다", "SSH keys do not expire"],
         "scopes": ["조직 접근·SSO 승인을 입증하지 않습니다", "Does not prove organization access or SSO authorization"],
         "creator": _CREATOR,
         "last_used": ["현재 공개키 목록에서 수집하지 않습니다", "Not collected from the public key listing"],
         "state": ["공개키 목록에 있음을 확인할 뿐 유효성을 검사하지 않습니다", "Listed public key, not a validity check"]}},
    {"id": "member_signing_key", "role": "public", "label": "SSH signing key (member)", "label_ko": "SSH signing key (구성원)",
     "description": "Members' SSH signing keys used to link exposed private keys (separate from SSH authentication keys).",
     "description_ko": "구성원의 SSH 서명 키로 노출 개인키를 연결합니다(SSH 인증 키와 별도 등록).",
     "permission": "members", "credential_type": "GITHUB_SSH_SIGNING_KEY", "match": [{"prefix": "userSigningKey:"}],
     "support": "YYYNNNYNN", "reasons": {
         "expires": ["SSH 서명 키에는 만료일이 없습니다", "SSH signing keys do not expire"],
         "scopes": ["커밋 서명용이며 저장소 접근을 주지 않습니다", "Signs commits; grants no repository access"],
         "creator": _CREATOR,
         "last_used": ["API가 마지막 사용을 주지 않습니다", "The API does not give its last use"],
         "state": ["목록에 있음을 확인할 뿐 유효성을 검사하지 않습니다", "Listed key, not a validity check"]}},
    {"id": "ghes_personal_access_token", "label": "GitHub Enterprise Server User PATs (site administrator list)",
     "label_ko": "GitHub Enterprise Server User PATs (사이트 관리자 목록)",
     "description": "Every user's personal access tokens as GET /admin/tokens lists them; needs a site administrator's classic PAT.",
     "description_ko": "GET /admin/tokens가 나열하는 모든 사용자의 PAT입니다. 사이트 관리자의 클래식 PAT가 필요합니다.",
     "editions": ["enterprise_server"], "permission": "site_admin_classic_pat", "credential_type": "GITHUB_CLASSIC_PAT",
     "match": [{"prefix": "adminToken:"}],
     "support": "YYYYYNYNP", "reasons": {
         "creator": _CREATOR,
         "last_used": ["이 목록은 마지막 사용을 주지 않습니다", "This list does not give the last use"],
         "state": ["목록에 있으면 유효, 만료일이 지나면 만료로 봅니다", "Listed is active; past its expiry it is expired"]}},
    {"id": "ghes_ssh_key", "role": "public", "label": "GitHub Enterprise Server User SSH Keys (site administrator list)", "label_ko": "GitHub Enterprise Server User SSH Keys (사이트 관리자 목록)",
     "description": "Every user's SSH authentication key as GET /admin/keys lists it.",
     "description_ko": "GET /admin/keys가 나열하는 모든 사용자의 SSH 인증 키입니다.",
     "editions": ["enterprise_server"], "permission": "site_admin_classic_pat", "credential_type": "GITHUB_SSH_KEY",
     "match": [{"prefix": "adminKey:", "fact": "credential_type", "in": ["SSH key"]}],
     "support": "YYYNNPPYP", "reasons": {
         "expires": ["SSH 키에는 만료일이 없습니다", "SSH keys do not expire"],
         "scopes": ["SSH 키는 사용자의 권한을 그대로 씁니다", "An SSH key acts with its user's access"],
         "creator": ["추가한 사람을 기록한 키만 줍니다", "Given only for keys whose adder GitHub recorded"],
         "owner": ["사용자 ID로만 줍니다", "Given as a user ID only"],
         "state": ["사용 가능(enabled) 표시만 줍니다", "Only the enabled flag is given"]}},
    {"id": "ghes_deploy_key", "role": "public", "label": "GitHub Enterprise Server Deploy Keys (site administrator list)", "label_ko": "GitHub Enterprise Server Deploy Keys (사이트 관리자 목록)",
     "description": "Every repository's deploy key as GET /admin/keys lists it.",
     "description_ko": "GET /admin/keys가 나열하는 모든 저장소의 배포 키입니다.",
     "editions": ["enterprise_server"], "permission": "site_admin_classic_pat", "credential_type": "GITHUB_DEPLOY_KEY",
     "match": [{"prefix": "adminKey:", "fact": "credential_type", "in": ["Deploy key"]}],
     "support": "YYYNYPNYP", "reasons": {
         "expires": ["배포 키에는 만료일이 없습니다", "Deploy keys do not expire"],
         "creator": ["추가한 사람을 기록한 키만 줍니다", "Given only for keys whose adder GitHub recorded"],
         "owner": ["사람이 아니라 저장소에 묶입니다", "Bound to a repository, not a person"],
         "state": ["사용 가능(enabled) 표시만 줍니다", "Only the enabled flag is given"]}},
]
_SELECTABLE_INVENTORY_TYPES = (
    "fine_grained_pat", "classic_pat", "oauth_app_token", "github_app_user_token", "ssh_key",
    "deploy_key", "app_installation", "app_issuer", "federated_jti", "member_ssh_key",
    "member_signing_key",
)
# Enterprise Export가 주는 유형 (CreMore 이름). Export는 늘 전부 받고, 고른 유형은 행을 기록할 때 거른다
# (GitHub의 token_types 값은 문서에 없고 Export는 하루 몇 번으로 제한된다)
_EXPORT_PROVIDED = tuple(GITHUB_EXPORT_TYPES.values())
# 지운 계획 항목(이름 → 옮길 이름, 없으면 None): 저장된 계획에 남아 있어도 확인·재적용을 막지 않고 버린다
# (target_engine.normalize_plan)
RETIRED_PLAN_FIELDS = {"exposure": {"found_token_check": None},
                       "inventory": {"app_key_fingerprints": None, "enterprise_schedule_minutes": None}}
for _inventory_type in INVENTORY_TYPES:
    if _inventory_type["id"] in _SELECTABLE_INVENTORY_TYPES:
        _inventory_type["plan"] = [{"field": "inventory_types", "option": _inventory_type["id"]}]
    if _inventory_type["id"] in {"app_issuer", "federated_jti"}:
        _inventory_type["when"] = {"enterprise": ["*"]}
    if _inventory_type["id"] in {"deploy_key", "app_installation", "member_ssh_key", "member_signing_key"}:
        _inventory_type["when"] = {"organization": ["*"]}


def _selected_inventory_types(plan):
    """새 계획은 명시적 선택을 사용하고, 예전 계획은 기존 전체 수집 동작을 유지한다."""
    chosen = plan.get("inventory_types")
    return set(chosen if chosen is not None else _SELECTABLE_INVENTORY_TYPES)


def _inventory_target_key(target):
    """Enterprise Export와 Organization API의 선택을 안정적인 GitHub slug로 구분한다."""
    if organization := target.get("organization"):
        return "organization:" + organization.lower()
    if enterprise := target.get("enterprise"):
        return "enterprise:" + enterprise.lower()
    return None


def inventory_types_for_target(target, edition):
    """
    이 GitHub 수집 범위의 API가 제공하는 선택 가능한 유형.

    엔터프라이즈 판은 Enterprise Cloud가 주는 유형을 그대로 고른다(Server의 수집은 SSO 승인 목록을 읽지 않는다 —
    seed_org_tasks). GitHub.com 조직 판에는 SSO 승인 목록·Enterprise 목록이 없어 그 유형이 빠진다.

    Args:
        target: 수집 대상 (organization 또는 enterprise)
        edition: 연결의 판

    Returns:
        list[str]: 고를 수 있는 발급 목록 유형 ID (예: ['fine_grained_pat', 'classic_pat'])
    """
    from cremore.engine.onboarding import connection_catalog_engine as catalog

    basis = edition if edition == "github_com" else "enterprise_cloud"
    scope = ({"organization": target["organization"]} if target.get("organization")
             else {"enterprise": target.get("enterprise")})
    return [item["id"] for item in INVENTORY_TYPES if item["id"] in _SELECTABLE_INVENTORY_TYPES
            and catalog.applies(item, scope)
            and (not item.get("editions") or basis in item["editions"])]


def audit_token_role(connection, plan) -> str | None:
    """
    엔터프라이즈 감사 로그를 읽을 classic PAT의 자격 역할: 감사용으로 넣은 PAT, 없으면(감사 로그를 고른 연결) 저장된 엔터프라이즈 관리자 PAT

    Args:
        connection: SaaS·클라우드 연결
        plan: 발급 목록 계획

    Returns:
        str | None: 'audit_token' 또는 'owner_token', 쓸 PAT가 없으면 None
    """
    refs = connection.get("secret_refs", {})
    if "audit_token" in refs:
        return "audit_token"
    return "owner_token" if plan.get("audit_with_owner_token") is True and "owner_token" in refs else None


def feature_plan(purpose, plan, options):
    """구성원 키를 고른 경우에만 조직의 공개키 유형을 수집한다.
    노출 탐지는 고른 선택대로 Actions 실행 로그·산출물을 읽는다(기본 켬)."""
    if purpose == "exposure" and isinstance(plan, dict) and "exposure" in options:
        return {**plan, "actions_logs": (options.get("exposure") or {}).get("actions_logs", True) is not False}
    if purpose != "inventory" or (plan is not None and not isinstance(plan, dict)):
        return plan
    plan = dict(plan or {})
    if "audit" in options and "audit_schedule_minutes" in plan:
        # 엔터프라이즈 관리자 classic PAT가 감사 로그를 맡는다: 감사용 칸에 다시 붙여 넣지 않았으면 저장된 관리자 PAT로
        # 확인·수집한다(classic PAT 값은 GitHub에서 다시 볼 수 없다). 그 PAT에 read:audit_log가 없으면 감사 로그 확인이 MISSING이다
        plan["audit_with_owner_token"] = True
    member_keys = ("member_ssh_key", "member_signing_key")
    selected = (options.get("inventory") or {}).get("member_keys") is True
    values = plan.get("inventory_types", list(_SELECTABLE_INVENTORY_TYPES))
    if isinstance(values, list):
        plan["inventory_types"] = [v for v in values if v not in member_keys]
        if selected:
            plan["inventory_types"].extend(member_keys)
    per_target = plan.get("inventory_types_by_target")
    if isinstance(per_target, dict):
        plan["inventory_types_by_target"] = {
            key: [v for v in values if v not in member_keys]
            + (list(member_keys) if selected and key.startswith("organization:") else [])
            if isinstance(key, str) and isinstance(values, list) else values
            for key, values in per_target.items()
        }
    return plan


def normalize_target_plan(roots, purpose, given):
    """
    선택한 각 Enterprise/Organization의 Credential 유형과 수집 주기를 검증해 보존한다.

    대상마다 따로 고른 값이 없으면 계획을 그대로 돌려주고, 잘못된 선택이면 OnboardingError를 올린다.

    Args:
        roots: 선택한 수집 대상 목록 (edition·target)
        purpose: 용도 (inventory만 대상별 선택을 받는다)
        given: 마법사가 보낸 계획

    Returns:
        tuple: (대상별 선택을 뺀 계획, 대상별 선택 {inventory_types_by_target·inventory_schedule_by_target}),
        선택한 유형은 계획의 inventory_types에 합집합으로 담긴다
    """
    from cremore.engine.onboarding.onboarding_model import OnboardingError

    type_map = "inventory_types_by_target" in given
    schedule_map = "inventory_schedule_by_target" in given
    if not type_map and not schedule_map:
        return given, {}
    if purpose != "inventory" or any(root["edition"] != "enterprise_cloud" for root in roots):
        raise OnboardingError("PLAN_FIELD_UNKNOWN:inventory_target_options")
    expected = {_inventory_target_key(root["target"]) for root in roots}
    if None in expected or len(expected) != len(roots):
        raise OnboardingError("FIELD_INVALID:inventory_types_by_target")
    extras = {}
    if type_map:
        selections = given["inventory_types_by_target"]
        if not isinstance(selections, dict) or set(selections) != expected:
            raise OnboardingError("FIELD_INVALID:inventory_types_by_target")
        selected = {}
        for root in roots:
            key = _inventory_target_key(root["target"])
            values = selections[key]
            allowed = set(inventory_types_for_target(root["target"], root["edition"]))
            if (not isinstance(values, list) or not values
                    or any(not isinstance(value, str) or value not in allowed for value in values)
                    or len(values) != len(set(values))):
                raise OnboardingError("FIELD_INVALID:inventory_types_by_target")
            selected[key] = [value for value in _SELECTABLE_INVENTORY_TYPES if value in values]
        union = [value for value in _SELECTABLE_INVENTORY_TYPES if any(value in values for values in selected.values())]
        extras["inventory_types_by_target"] = selected
        given = {**given, "inventory_types": union}
    if schedule_map:
        schedules = given["inventory_schedule_by_target"]
        if (not isinstance(schedules, dict) or set(schedules) != expected
                or any(isinstance(value, bool) or not isinstance(value, int) or value != 0 and not GITHUB_COLLECTION_MIN_MINUTES <= value <= GITHUB_COLLECTION_MAX_MINUTES
                       for value in schedules.values())):
            raise OnboardingError("FIELD_INVALID:inventory_schedule_by_target")
        extras["inventory_schedule_by_target"] = dict(schedules)
    return {name: value for name, value in given.items()
            if name not in {"inventory_types_by_target", "inventory_schedule_by_target"}}, extras


def target_plan(record, purpose, given):
    """
    수집 작업과 권한 확인에는 이 대상의 선택값만 전달한다.

    Args:
        record: SaaS·클라우드 연결 레코드 (target)
        purpose: 용도
        given: 대상별 선택을 담은 계획

    Returns:
        dict: 이 대상의 inventory_types·schedule_minutes만 담은 계획, 대상별 선택이 없으면 given 그대로
    """
    if purpose != "inventory" or not ({"inventory_types_by_target", "inventory_schedule_by_target"} & given.keys()):
        return given
    from cremore.engine.onboarding.onboarding_model import OnboardingError

    key = _inventory_target_key(record["target"])
    result = {name: value for name, value in given.items()
              if name not in {"inventory_types_by_target", "inventory_schedule_by_target"}}
    if choices := given.get("inventory_types_by_target"):
        if key not in choices:
            raise OnboardingError("FIELD_INVALID:inventory_types_by_target")
        result["inventory_types"] = choices[key]
    if schedules := given.get("inventory_schedule_by_target"):
        if key not in schedules:
            raise OnboardingError("FIELD_INVALID:inventory_schedule_by_target")
        # Enterprise Export도 Organization과 같은 수집 주기 칸을 쓴다(enterprise_schedule_minutes는 RETIRED_PLAN_FIELDS)
        result["schedule_minutes"] = schedules[key]
    return result


def _export_types(plan):
    """고른 유형 중 Enterprise Export가 주는 것 (CreMore 이름)"""
    chosen = _selected_inventory_types(plan)
    return sorted(name for name in _EXPORT_PROVIDED if name in chosen)

# 이 유형을 고를 때만 필요한 권한. 조직·저장소 관리 읽기는 Actions 정책을 늘 읽으므로 유형과 상관없이 필요하다
_INVENTORY_PERMISSION_TYPES = {
    "organization_personal_access_tokens": ["fine_grained_pat"],
    "organization_personal_access_token_requests": ["fine_grained_pat"],
    "members": ["member_ssh_key", "member_signing_key"],
}

_LABELS = {
    "metadata": ("Metadata: read", "메타데이터: 읽기"),
    "contents": ("Contents: read", "콘텐츠: 읽기"),
    "organization_administration": ("Organization administration: read", "조직 관리: 읽기"),
    "organization_personal_access_tokens": ("Personal access tokens: read", "개인 액세스 토큰: 읽기"),
    "organization_personal_access_token_requests": ("Personal access token requests: read", "개인 액세스 토큰 요청: 읽기"),
    "administration": ("Repository administration: read (deploy keys, Actions policies)", "저장소 관리: 읽기(배포 키·Actions 정책)"),
    "members": ("Members: read (public-key links to exposed private keys)",
                "구성원: 읽기(공개키로 노출 개인키 연결)"),
    "installation": ("Installed on the organization", "조직에 설치됨"),
}
CONTRACTS = feature_contract_model.CONTRACTS


def _permissions(*names, methods=None):
    """권한 ID들을 descriptor 권한 항목으로 (methods를 주면 그 인증 방식에만)"""
    return [{"id": name, "label": _LABELS[name][0], "label_ko": _LABELS[name][1],
             **({"methods": list(methods)} if methods else {})} for name in names]


_INSTALLED = _permissions("installation", methods=["github_app"])
# 기능별 준비 상태(permission_requirement_engine.readiness)가 읽는 표지: 이 권한이 없으면 기본 인증부터 확인되지 않은 것이다
BASE_PERMISSIONS = frozenset({"installation"})


DESCRIPTORS = [{
    "provider": "github",
    "label": "GitHub", "label_ko": "GitHub",
    "category": "code",
    "editions": [
        {"id": "enterprise_cloud", "label": "GitHub Enterprise Cloud", "label_ko": "GitHub Enterprise Cloud"},
        {"id": "dedicated", "label": "GitHub Enterprise Cloud with data residency (GHE.com)",
         "label_ko": "GitHub Enterprise Cloud 데이터 상주(GHE.com)", "origin": True},
        {"id": "enterprise_server", "label": "GitHub Enterprise Server", "label_ko": "GitHub Enterprise Server",
         "origin": True},
        # 엔터프라이즈 없는 GitHub.com 조직: 조직 소유 App 하나로 노출 탐지·조직 단위 발급 목록
        {"id": "github_com", "label": "GitHub.com organization (Free, Team)", "label_ko": "GitHub.com 조직(Free·Team)"},
    ],
    "target": [
        {"name": "host", "label": "Server address", "label_ko": "서버 주소", "kind": "url", "required": True,
         "editions": ["dedicated", "enterprise_server"], "hint": "https://github.example.com"},
        {"name": "organization", "label": "Organization", "label_ko": "조직", "kind": "name",
         "hint": "acme"},
        {"name": "enterprise", "label": "Enterprise name",
         "label_ko": "엔터프라이즈 이름", "kind": "name",
         "editions": ["enterprise_cloud", "dedicated", "enterprise_server"]},
    ],
    "purposes": {
        "exposure": {"scans": [{"id": "repository_files", "label": "Repository files", "label_ko": "저장소 파일",
                               "description": "Files within the approved repository scope; reads the default branch unless specified.",
                           "description_ko": "검사 범위에 넣은 저장소의 파일입니다. 범위에서 따로 정하지 않으면 기본 브랜치를 읽습니다."},
                              {"id": "actions_logs", "label": "GitHub Actions run logs and artifacts",
                               "label_ko": "GitHub Actions 실행 로그·산출물",
                               "description": "Logs and artifacts of finished workflow runs in the same repositories; only new runs after the first scan. Runs deleted after the retention period are out of scope.",
                               "description_ko": "같은 저장소에서 끝난 워크플로 실행의 로그와 산출물입니다. 처음 검사 뒤에는 새 실행만 읽습니다. 보관 기간이 지나 지워진 실행은 범위 밖입니다."}],
                     "plan": [{"name": "value_match", "kind": "bool", "default": False,
                               "label": "Compare GitHub secret-scanning alert values",
                               "label_ko": "GitHub Secret scanning 경보값 대조",
                               "description": "Optional. Requires Secret scanning alerts: read on the App. Reads alert values in memory and retains only keyed fingerprints. A match is an alert candidate, not proof of issuance. GitHub Actions secret values are not read.",
                               "description_ko": "선택 기능입니다. App에 Secret scanning 경보 읽기 권한을 별도로 승인해야 합니다. 경보값은 메모리에서 읽고 keyed 지문만 남깁니다. 일치는 경보 후보이지 발급 근거가 아닙니다. GitHub Actions secret 값은 읽지 않습니다."},
                              {"name": "actions_logs", "kind": "bool", "default": True,
                               "label": "Scan GitHub Actions run logs and artifacts",
                               "label_ko": "GitHub Actions 실행 로그·산출물도 검사",
                               "description": "Needs Actions: read on the App. Without it, repository files are still scanned.",
                               "description_ko": "App에 Actions 읽기 권한이 있어야 합니다. 없으면 저장소 파일만 검사합니다."},
                              # 연결 고급 설정(동시 읽기·속도 상한·파일 크기 상한) — 기본과 다른 칸만 콘텐츠 소스 options에
                              *source_option.plan_fields()],
                     "permissions": _INSTALLED + _permissions(*APP_PERMISSIONS["exposure"]) + [
                         # 없어도 저장소 파일 검사는 돈다: 기능은 PARTIAL이고 할 일은 조직이 App의 Actions 읽기를 승인하는 것
                         {"id": "actions", "option": "actions_logs", "partial": True,
                          "label": "Actions: read (workflow run logs and artifacts — approve it for this App under Organization settings › GitHub Apps)",
                          "label_ko": "Actions: 읽기(워크플로 실행 로그·산출물 — 조직 설정 › GitHub Apps › 이 App에서 Actions 읽기를 승인하세요)"},
                         {"id": "secret_scanning_alerts", "option": "value_match",
                          "label": "Secret scanning alerts: read (organization security manager or repository administrator)",
                          "label_ko": "Secret scanning 경보: 읽기(조직 보안 관리자 또는 저장소 관리자)"}]},
        "inventory": {"permissions": [{**permission, "when": {"organization": ["*"]}} for permission in _INSTALLED] + [
                          {**permission, "when": {"organization": ["*"]}, "required": False,
                           "selected_types": _INVENTORY_PERMISSION_TYPES["members"],
                          "description": "Links exposed private keys to members' registered SSH and signing keys. Until an organization owner approves Members: read, collection is PARTIAL; activation and plan updates are not blocked.",
                          "description_ko": "노출 개인키를 구성원의 등록 SSH·서명 키에 연결합니다. 조직 소유자가 Members 읽기를 승인하기 전에는 수집이 PARTIAL이며 활성화·계획 변경은 막지 않습니다."}
                          if permission["id"] == "members" else {
                              **permission, "when": {"organization": ["*"]},
                              **({"selected_types": _INVENTORY_PERMISSION_TYPES[permission["id"]]}
                                 if permission["id"] in _INVENTORY_PERMISSION_TYPES else {})}
                         for permission in _permissions(*APP_PERMISSIONS["inventory"])] + [
                         {"id": "site_admin_classic_pat", "editions": ["enterprise_server"],
                          "label": "Site administrator's classic PAT (GET /admin/tokens, GET /admin/keys)",
                          "label_ko": "사이트 관리자의 클래식 PAT(GET /admin/tokens, GET /admin/keys)",
                          "required": False, "when": {"enterprise": ["*"], "organization": ["*"]}},
                         {"id": "token_check_app", "label": "Client ID and secret of your own OAuth app or GitHub App (Check a token)",
                          "label_ko": "자사 OAuth 앱·GitHub App의 클라이언트 ID·시크릿(Check a token)",
                          "required": False, "when": {"organization": ["*"]}},
                         {"id": "enterprise_credentials_read", "label": "Enterprise credentials: read (issuer, owner and usage links)",
                          "label_ko": "Enterprise credentials: 읽기(발급·소유자·사용 근거 연결)", "required": False,
                          "description": "Optional Enterprise installation: add Enterprise credentials: read, install the enterprise-owned App on the enterprise. Missing setup leaves collection PARTIAL, not activation blocked.",
                          "description_ko": "선택적 엔터프라이즈 설치: Enterprise credentials 읽기 추가 후 엔터프라이즈 소유 App을 설치하세요. ",
                          "when": {"enterprise": ["*"], "organization": ["*"]}},
                         {"id": "enterprise_credentials_read", "label": "Enterprise credentials: read",
                          "label_ko": "Enterprise credentials: 읽기", "required": True,
                          "when": {"enterprise": ["*"], "organization": [""]}},
                         # 켤 수 있는 것은 실제로 읽어 본 조직 감사 로그가 답할 때뿐이다(Enterprise Cloud 조직만 이 API가 있다)
                         {"id": "organization_audit_log",
                          "label": "Organization audit log: read (GitHub Enterprise Cloud organization, Organization administration: read)",
                          "label_ko": "조직 감사 로그 읽기(GitHub Enterprise Cloud 조직, 조직 관리: 읽기)", "option": "organization_audit",
                          "editions": ["enterprise_cloud", "dedicated"], "when": {"organization": ["*"]}},
                         {"id": "enterprise_audit_read", "label": "Read Enterprise audit log (token digest and usage links when audit token is stored)",
                          "label_ko": "엔터프라이즈 감사 로그 읽기(감사 토큰이 있으면 토큰 지문·사용 근거 연결)",
                          "feature": "audit", "option": "audit_with_owner_token",
                          "when": {"enterprise": ["*"], "organization": ["", "*"]}}],
                      "types": INVENTORY_TYPES,
                       "plan": [_SCHEDULE,
                           # 조직 감사 로그 API는 GitHub Enterprise Cloud 조직에만 있다: 권한 확인이 그 API를 실제로 읽어야
                           # 켜진다(organization_audit_log)
                           {"name": "organization_audit", "kind": "bool", "default": False,
                            "editions": ["enterprise_cloud", "dedicated"],
                            "when": {"organization": ["*"]},
                            "label": "Link found tokens through the organization audit log",
                            "label_ko": "조직 감사 로그로 찾은 토큰 잇기",
                            "description": "GitHub Enterprise Cloud organizations only. Turns on after the access check reads the organization audit log with the installed App (Organization administration: read). Raw tokens are not kept.",
                            "description_ko": "GitHub Enterprise Cloud 조직만 씁니다. 권한 확인이 설치한 App(조직 관리 읽기)으로 조직 감사 로그를 실제로 읽은 뒤에 켜집니다. 토큰 원문은 남기지 않습니다."},
                           {"name": "organization_audit_days", "kind": "number", "default": 1, "min": 1, "max": 7,
                            "editions": ["enterprise_cloud", "dedicated"],
                            "when": {"organization": ["*"]},
                            "label": "Organization audit lookback (days)", "label_ko": "조직 감사 로그 조회 기간(일)"},
                           {"name": "inventory_types", "kind": "choices", "reject_empty": True,
                            "default": list(_SELECTABLE_INVENTORY_TYPES),
                            "options": [{"id": item["id"], "label": item["label"],
                                         "label_ko": item["label_ko"]} for item in INVENTORY_TYPES
                                        if item["id"] in _SELECTABLE_INVENTORY_TYPES],
                            "label": "Credential types to collect", "label_ko": "가져올 Credential 유형"},
                          {**{key: value for key, value in _SCHEDULE.items() if key != "default"},
                           "name": "sso_schedule_minutes", "schedule": True,
                           "editions": ["enterprise_cloud", "dedicated"],
                           "when": {"organization": ["*"]},
                           "label": "Separate SSO authorization interval (minutes, 0 = on demand)",
                           "label_ko": "SSO 승인 목록 별도 주기(분, 0이면 수동)",
                           "description": "Optional: collect only this organization's SSO authorizations every 15–30 minutes. Unset keeps the organization inventory interval. This ordinary API is unrelated to the 24-hour Enterprise inventory generation limit; authorization removal is not token revocation.",
                           "description_ko": "선택 사항: 조직 SSO 승인 목록만 15~30분마다 따로 수집합니다. 미설정이면 조직 인벤토리 주기를 유지합니다. 일반 API로 Enterprise 자격증명 목록의 24시간 생성 제한과 무관하며, 승인 해제는 토큰 폐기를 뜻하지 않습니다."},
                          {**_SCHEDULE, "name": "audit_schedule_minutes", "schedule": True, "default": GITHUB_AUDIT_SCHEDULE_MINUTES,
                           "when": {"enterprise": ["*"]},
                           "label": "Audit collection interval (minutes, 0 = on demand)",
                           "label_ko": "감사 로그 수집 주기(분, 0이면 수동)",
                           "description": "5 or 15 minutes is supported. GitHub Enterprise audit API allows 1,750 queries/hour per user + IP: 5 minutes = 12 runs/hour, 15 = 4; multiply by pages per run and shared connections, including retries. This is separate from Enterprise inventory generation limits.",
                           "description_ko": "5분·15분을 지원합니다. GitHub Enterprise 감사 API는 사용자+IP당 시간당 1,750회입니다. 5분은 시간당 12회, 15분은 4회 실행하며 실행당 페이지 수·공유 연결 수·재시도를 합산합니다. Enterprise 자격증명 목록 생성 제한과 별개입니다."},
                          {"name": "audit_days", "kind": "number", "default": GITHUB_ONBOARDING_AUDIT_DAYS, "min": 1, "max": GITHUB_AUDIT_MAX_LOOKBACK_DAYS,
                           "when": {"enterprise": ["*"]},
                           "label": "Audit lookback (days)", "label_ko": "감사 로그 조회 기간(일)",
                           "description": "Only used when an enterprise audit log classic PAT is stored. Sets how many past days of audit events each run requests; it does not limit the credential inventory.",
                           "description_ko": "엔터프라이즈 감사 로그 클래식 PAT를 등록한 경우에만 사용합니다. 실행마다 과거 며칠의 감사 이벤트를 조회할지 정하며 자격증명 목록의 기간은 바꾸지 않습니다."},
                          {"name": "audit_with_owner_token", "kind": "bool", "default": False, "hidden": True,
                           "when": {"enterprise": ["*"]},
                           "label": "Read the audit log with the stored enterprise admin PAT",
                           "label_ko": "저장된 엔터프라이즈 관리자 PAT로 감사 로그 읽기"}]},
    },
    "auth_methods": [
        {"id": "github_app", "label": "GitHub App", "label_ko": "GitHub App", "renewal": "AUTOMATIC",
         "auth_first": {"context": ["host", "enterprise", "organization"]},
         "purposes": ["exposure", "inventory"],
         "fields": [
             {"name": "app_id", "label": "GitHub App ID", "label_ko": "GitHub App ID", "kind": "text"},
             {"name": "private_key", "label": "GitHub App private key file (.pem)", "label_ko": "GitHub App 개인 키 파일(.pem)", "kind": "multiline",
              "secret": True, "file": PEM_FILE},
             # 엔터프라이즈가 있는 제품에만 보이는 감사 로그 토큰 하나(엔터프라이즈 감사 로그에만 쓴다). 예전 연결의 관리자 토큰
             # 역할(owner_token)은 이 칸이 비어 있을 때 그대로 읽는다(audit_token_role)
             {"name": "audit_token", "label": "Enterprise audit log token", "label_ko": "엔터프라이즈 감사 로그 토큰",
              "kind": "secret", "secret": True, "optional": True, "role": "audit_token",
              "editions": ["enterprise_cloud", "dedicated", "enterprise_server"],
              "description": "Classic PAT of an enterprise admin with read:audit_log. Used only to read the enterprise audit log.",
              "description_ko": "엔터프라이즈 관리자의 클래식 PAT(read:audit_log). 엔터프라이즈 감사 로그를 읽을 때만 씁니다."},
             {"name": "site_admin_token", "label": "Server site administrator token", "label_ko": "Server 사이트 관리자 토큰",
              "kind": "secret", "secret": True, "optional": True, "role": "site_admin_token", "editions": ["enterprise_server"],
              "description": "Classic PAT of a site administrator. Used only to list every token and SSH key on GitHub Enterprise Server.",
              "description_ko": "사이트 관리자의 클래식 PAT. GitHub Enterprise Server의 모든 토큰·SSH 키 목록을 읽을 때만 씁니다."},
             {"name": "token_check_client_id", "label": "Token check app: Client ID", "label_ko": "토큰 확인용 앱 Client ID",
              "kind": "text", "optional": True, "advanced": True, "role": "token_check", "description": _TOKEN_CHECK_HELP[1],
              "description_ko": _TOKEN_CHECK_HELP[0]},
             {"name": "token_check_client_secret", "label": "Token check app: client secret", "label_ko": "토큰 확인용 앱 클라이언트 시크릿",
              "kind": "secret", "secret": True, "optional": True, "advanced": True, "role": "token_check", "description": _TOKEN_CHECK_HELP[1],
              "description_ko": _TOKEN_CHECK_HELP[0]},
         ]},
        # 저장소를 읽을 수 있는 사람이 자기 계정으로 만든 세분 PAT: 그 토큰이 볼 수 있는 조직 저장소의 노출 탐지만(모든 판)
        {"id": "fine_grained_pat", "label": "Fine-grained PAT (exposure only)", "label_ko": "세분 PAT(노출 전용)",
         "editions": list(fine_grained_pat_engine.EDITIONS), "purposes": ["exposure"], "renewal": "EXPIRES",
         "auth_first": {"context": ["host", "organization"]},
         "fields": [{"name": "token", "label": "Fine-grained PAT", "label_ko": "세분 PAT", "kind": "secret", "secret": True}]},
    ],
}]


onboarding_personal.extend_descriptor(DESCRIPTORS[0])


def ready(repo, settings, connection):
    """
    연결을 저장하기 전에 받을 수 없는 조합을 거절

    감사 로그 토큰과 엔터프라이즈 관리자 토큰은 Enterprise의 감사 로그에만 쓰이므로 대상에 엔터프라이즈가 있어야 한다.
    맞지 않으면 OnboardingValueError를 올린다.

    Args:
        repo: 저장소
        settings: 설정
        connection: SaaS·클라우드 연결 레코드
    """
    if connection["auth_method"] == "fine_grained_pat":
        fine_grained_pat_engine.target(connection)
        if any(plan.get("value_match") for plan in connection.get("plans", {}).values()):
            raise OnboardingValueError("GITHUB_PAT_EXPOSURE_ONLY")
        return
    if connection["target"].get("scope") == "personal":
        return onboarding_personal.ready(repo, settings, connection)
    if not connection["target"].get("organization") and (
            connection["edition"] != "enterprise_cloud" or connection["auth_method"] != "github_app"
            or (set(connection["purposes"]) != {"inventory"}
                and not (not connection["purposes"] and (connection.get("checks") or {}).get("authentication_only")))
            or not connection["target"].get("enterprise")):
        raise OnboardingValueError("GITHUB_ENTERPRISE_INVENTORY_TARGET_REQUIRED")
    if "audit_token" in connection["secret_refs"] and not connection["target"].get("enterprise"):
        raise OnboardingValueError("GITHUB_AUDIT_TOKEN_NEEDS_AN_ENTERPRISE")
    if "owner_token" in connection["secret_refs"] and not connection["target"].get("enterprise"):
        raise OnboardingValueError("GITHUB_OWNER_TOKEN_NEEDS_AN_ENTERPRISE")
    if "site_admin_token" in connection["secret_refs"] and connection["edition"] != "enterprise_server":
        # GET /admin/tokens·/admin/keys는 Server에만 있다
        raise OnboardingValueError("GITHUB_SITE_ADMIN_TOKEN_NEEDS_ENTERPRISE_SERVER")


def root_purposes(target, purposes):
    """
    대상 하나가 맡을 수 있는 기능

    조직 없이 엔터프라이즈만 가리키는 대상과 개인 계정 범위는 발급 목록만 맡는다(ready와 같은 규칙). 연결에 다른 기능을
    더하면 그 기능은 조직 대상에만 간다.

    Args:
        target: 대상 하나(인증 문맥과 합친 것)
        purposes: 연결에 둘 기능 목록

    Returns:
        list[str]: 그 대상이 맡을 기능(순서는 purposes 그대로)
    """
    if target.get("scope") != "personal" and target.get("organization"):
        return list(purposes)
    return [purpose for purpose in purposes if purpose == "inventory"]


def _optional_roles(method, fields):
    """App·토큰의 선택 필드가 채우는 역할 (각각 그것이 필요한 수집만 읽는다)"""
    out = {}
    if method == "github_app":
        from cremore.engine.github.metadata.metadata_adapter_engine import AUDIT_TOKEN

        audit = fields.get("audit_token", "").strip()
        if audit:
            if not AUDIT_TOKEN.fullmatch(audit):
                raise OnboardingValueError("GITHUB_AUDIT_TOKEN_MUST_BE_A_CLASSIC_PAT")
            out["audit_token"] = {"token": audit}  # Enterprise 감사 로그에만 쓴다
        admin = fields.get("site_admin_token", "").strip()
        if admin:
            # GitHub 문서: "These endpoints only support authentication using a personal access token (classic)."
            if not AUDIT_TOKEN.fullmatch(admin):
                raise OnboardingValueError("GITHUB_SITE_ADMIN_TOKEN_MUST_BE_A_CLASSIC_PAT")
            out["site_admin_token"] = {"token": admin}  # GET /admin/tokens·/admin/keys에만 쓴다
    client_id = fields.get("token_check_client_id", "").strip()
    client_secret = fields.get("token_check_client_secret", "").strip()
    if client_id or client_secret:
        if (not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}", client_id)
                or not re.fullmatch(r"[\x21-\x7e]{8,255}", client_secret)):
            raise OnboardingValueError("GITHUB_TOKEN_CHECK_CLIENT_INVALID")
        # 작업자의 Check a token(cremore.service.issuer_lookup_service)만 연다
        out["token_check"] = {"client_id": client_id, "client_secret": client_secret}
    return out


def credential(provider, method, fields, target=None):
    """
    자격증명 필드를 봉인할 envelope로 바꿈

    App의 PEM을 Base64로 감싸 github_app_fields로 확인한다. 선택 필드의 역할(감사 로그·
    엔터프라이즈 관리자·사이트 관리자 토큰, Check a token client)도 함께 낸다. 형식이 아니면 OnboardingValueError를 올린다.

    Args:
        provider: SaaS·클라우드 ('github')
        method: 인증 방식 ('github_app')
        fields: 입력 필드

    Returns:
        dict: 역할 -> envelope ("credential"은 모든 용도가 함께 쓴다)
    """
    from cremore.engine.github.app_auth_engine import GitHubAuthError, github_app_fields

    if method == "fine_grained_pat":
        return fine_grained_pat_engine.credential(fields, target or {})
    key = fields.get("private_key", "").strip()
    if key.startswith("-----BEGIN"):
        key = base64.b64encode(key.encode()).decode()
    try:
        envelope = github_app_fields({"GITHUB_APP_ID": fields.get("app_id"),
                                      "GITHUB_APP_PRIVATE_KEY_BASE64": key})
    except GitHubAuthError as exc:
        logger.debug("credential: operation could not complete", exc_info=True, extra=STACK_ONLY)
        raise OnboardingValueError(getattr(exc, "code", None) or "GITHUB_APP_FIELDS_INVALID") from None
    return {"credential": envelope, **_optional_roles(method, fields)}


def supplement(provider, method, fields):
    """
    저장된 App을 그대로 두는 연결에 선택 역할만 더함 (예: 나중에 넣은 감사 로그 토큰)

    Args:
        provider: SaaS·클라우드 ('github')
        method: 인증 방식
        fields: 입력 필드

    Returns:
        dict | None: 역할 -> envelope, github_app이 아니면 None
    """
    return _optional_roles(method, fields) if method == "github_app" else None


def _api(connection):
    """연결 호스트의 REST API 기준 주소"""
    return api_base(connection["target"].get("host"))


def auth_context(provider, edition, values, method=None):
    """
    인증 맥락을 정리한다. 조직 App·세분 PAT는 예상 조직에 묶고 엔터프라이즈 App은 엔터프라이즈 이름을 요구한다.

    Args:
        provider: SaaS·클라우드 ('github')
        edition: 에디션
        values: 입력
        method: 인증 방식 ID (세분 PAT는 모든 판에서 조직 하나)

    Returns:
        dict: host·enterprise·organization 중 인증에 필요한 것
    """
    organization = values.get("organization")
    organization_app = edition == "github_com" or (edition == "enterprise_server" and organization and not values.get("enterprise"))
    if method == "fine_grained_pat":
        return target(provider, edition, values, method=method)
    if not organization_app and not values.get("enterprise"):
        from cremore.engine.onboarding.onboarding_model import OnboardingError

        raise OnboardingError("TARGET_FIELD_REQUIRED:enterprise")
    checked = target(provider, edition, {**values, "organization": organization if organization_app and organization else "authentication-context"})
    return {key: value for key, value in checked.items()
            if key in {"host", "enterprise"} or key == "organization" and organization_app and organization}


def _authentication_headers(connection, secrets):
    """로그인 확인 요청 헤더 (App JWT)"""
    from cremore.engine.github.app_auth_engine import app_assertion

    envelope = secrets["credential"]
    return _headers(app_assertion(envelope["GITHUB_APP_ID"], envelope["GITHUB_APP_PRIVATE_KEY_BASE64"]))


def authenticate(connection, secrets, context):
    """
    먼저 로그인하는 흐름에서 App이 인증되는지 확인 (GET /app)

    설정한 App ID와 엔터프라이즈 소유자를 확인한다. 설치 목록을 읽으면 변경 알림의 설치 ID와 계정도 기록한다.

    Args:
        connection: 초안 연결 (target.auth에 힌트를 남긴다)
        secrets: 풀린 자격증명
        context: 점검 맥락 (http_client)

    Returns:
        dict: status·subject(GitHub ID)·detail (조직 목록을 막을 사유는 경고 detail로)
    """
    if connection["auth_method"] == "fine_grained_pat":
        return fine_grained_pat_engine.authenticate(connection, secrets, context)
    from cremore.engine.onboarding.permission_probe_checker import json_body, probe

    client = context.http_client()
    try:
        result = probe(client, "GET", _api(connection) + "/app", headers=_authentication_headers(connection, secrets))
        if result[0] != "GRANTED":
            return {"status": result[0], "detail": result[1]}
        body = json_body(result[2])
        from cremore.engine.github.app_auth_engine import GitHubAuthError, app_identity
        from cremore.engine.github.enterprise_install_engine import installations

        server = connection["edition"] == "enterprise_server"
        version = _server_version(client, connection, secrets, result[2]) if server else None
        if version is not None and version < GITHUB_SERVER_MIN_VERSION:
            return {"status": "MISSING", "detail": "GITHUB_SERVER_VERSION_UNSUPPORTED"}
        app, envelope = app_identity(body, secrets["credential"]["GITHUB_APP_ID"]), secrets["credential"]
        enterprise = connection["target"].get("enterprise")
        organization = connection["target"].get("organization")
        organization_app = connection["edition"] == "github_com" or (server and organization and not enterprise)
        if organization_app:
            # 엔터프라이즈가 없는 조직은 그 조직이 소유한 App으로만 읽는다(찾기는 소유 조직의 설치만 — discover)
            if ((app["owner_type"] or "").casefold() != "organization" or not app["owner"]
                    or organization and app["owner"].casefold() != organization.casefold()):
                return {"status": "MISSING", "detail": "GITHUB_ORGANIZATION_OWNER_MISMATCH"}
        elif not enterprise or (app["owner_type"] or "").casefold() != "enterprise" or (app["owner"] or "").casefold() != enterprise.casefold():
            return {"status": "MISSING", "detail": "GITHUB_ENTERPRISE_OWNER_MISMATCH"}
        auth = connection["target"].setdefault("auth", {})
        auth["github_organization_binding"] = True
        if organization_app:
            auth["github_app_owner"] = app["owner"].lower()
        # 알림이 가리키는 설치와 비교할 ID·계정 목록을 저장한다.
        try:
            listed = installations(client, connection["target"].get("host"),
                                   envelope["GITHUB_APP_ID"], envelope["GITHUB_APP_PRIVATE_KEY_BASE64"])
        except GitHubAuthError:
            # 이 목록은 선택적 힌트다. 일부만 받았거나 받지 못한 목록은 엔터프라이즈가 없다는 증거가 아니며,
            # 위에서 확인한 App 신원을 거절하게 두면 안 된다. 설치 ID 목록은 모르는 것으로 남긴다(칸을 두지 않는다).
            logger.debug("authenticate: operation could not complete", exc_info=True, extra=STACK_ONLY)
            listed = None
        if not isinstance(body, dict) or type(body.get("id")) is not int:
            return {"status": "ERROR", "detail": "GITHUB_IDENTITY_INVALID"}
        auth["github_app"] = _github_app(app, listed)
        # 판을 읽지 못한 Server는 막지 않는다(지금 도는 연결의 다시 확인을 깨지 않게) — 경고만 남긴다
        return {"status": "GRANTED", "subject": str(body["id"]),
                **({"detail": "GITHUB_SERVER_VERSION_UNREADABLE"} if server and version is None else {})}
    finally:
        client.close()


_VERSION = re.compile(r"(\d{1,3})\.(\d{1,3})(?:\.|$)")


def _server_version(client, connection, secrets, app_response) -> tuple[int, int] | None:
    """
    Enterprise Server의 판: GET /meta의 installed_version(https://docs.github.com/en/enterprise-server@latest/rest/meta/meta), 없으면 응답
    머리 X-GitHub-Enterprise-Version(그 응답 또는 GET /app 응답)

    Returns:
        tuple[int, int] | None: (주, 부) 판, 읽지 못하면 None — 막지 않는다
    """
    from cremore.engine.onboarding.permission_probe_checker import json_body, probe

    meta = probe(client, "GET", _api(connection) + "/meta", headers=_authentication_headers(connection, secrets))
    body = json_body(meta[2]) if meta[0] == "GRANTED" else None
    values = [body.get("installed_version") if isinstance(body, dict) else None,
              *(response.headers.get("X-GitHub-Enterprise-Version") for response in (meta[2], app_response) if response is not None)]
    for value in values:
        found = _VERSION.match(value) if isinstance(value, str) else None
        if found:
            return int(found[1]), int(found[2])
    return None


def _github_app(app, listed) -> dict:
    """
    어느 App이고 어디에 설치됐는가(비밀 아님 — 연결의 target.auth.github_app). 설치마다 그 계정(installation_accounts —
    organization:<login>·enterprise:<slug>, 소문자)도 둔다. 설치 목록을 읽지 못했으면 두 칸 모두 없다(빈 목록과 다르다).
    한계: 설치 목록은 이 확인을 한 때의 것이다 — 그 뒤의 새 설치는 연결 권한을 다시 확인하면(app_binding) 반영된다
    """
    # client_id: 엔터프라이즈의 모든 조직에 이 App을 넣는 조직 설치 자동화가 쓴다(공개 값)
    out = {"id": str(app["id"]), "slug": app["slug"], "owner_type": app["owner_type"],
           **({"client_id": app["client_id"]} if app.get("client_id") else {})}
    if listed is not None:
        accounts = {**{iid: "organization:" + login for login, iid in listed["organizations"].items()},
                    **{iid: "enterprise:" + slug for slug, iid in listed["enterprises"].items()}}
        out.update(installations=sorted(accounts), installation_accounts=dict(sorted(accounts.items())))
    return out


def app_binding(connection, secrets, context) -> dict | None:
    """
    저장한 App 연결의 권한 다시 확인이 함께 읽는 App 정보(GET /app, GET /app/installations) — 연결 설정을 처음부터 다시 하지 않고 App ID와
    설치·설치 계정을 새로 적게 한다. 비밀은 쓰지 않고 남기지 않는다

    Args:
        connection: 저장한 SaaS·클라우드 연결 (App 연결)
        secrets: 풀린 자격증명
        context: 점검 맥락 (http_client, before_request)

    Returns:
        dict | None: target.auth.github_app과 같은 모양, App을 확인하지 못했으면 None(설치 목록만 읽지 못했으면 설치 칸이 없다)
    """
    from cremore.engine.github.app_auth_engine import GitHubAuthError, app_identity
    from cremore.engine.github.enterprise_install_engine import installations
    from cremore.engine.onboarding.permission_probe_checker import json_body, probe

    if connection.get("auth_method") != "github_app" or connection["target"].get("scope") == "personal":
        return None
    before = getattr(context, "before_request", None)
    client = context.http_client()
    try:
        if callable(before):
            before()
        result = probe(client, "GET", _api(connection) + "/app", headers=_authentication_headers(connection, secrets))
        body = json_body(result[2]) if result[0] == "GRANTED" else None
        if not isinstance(body, dict) or type(body.get("id")) is not int:
            return None
        envelope = secrets["credential"]
        app = app_identity(body, envelope["GITHUB_APP_ID"])
        try:
            if callable(before):
                before()  # 한계: 설치 목록의 쪽마다가 아니라 한 번 센다
            listed = installations(client, connection["target"].get("host"), envelope["GITHUB_APP_ID"],
                                   envelope["GITHUB_APP_PRIVATE_KEY_BASE64"])
        except GitHubAuthError:
            logger.debug("app_binding: installations could not be read", exc_info=True, extra=STACK_ONLY)
            listed = None
        return _github_app(app, listed)
    except GitHubAuthError:
        logger.debug("app_binding: the App could not be confirmed", exc_info=True, extra=STACK_ONLY)
        return None
    finally:
        client.close()


def discover(connection, secrets, context):
    """
    로그인한 App이 설치된 조직을 한 페이지씩 찾음 (GET /app/installations)

    Args:
        connection: 초안 연결 (discovery_cursor는 다음 페이지 번호)
        secrets: 풀린 자격증명
        context: 점검 맥락

    Returns:
        tuple: (대상 목록, 'COMPLETE' 또는 'PARTIAL', 다음 페이지 번호 또는 None)
    """
    if connection["auth_method"] == "fine_grained_pat":
        return fine_grained_pat_engine.discover(connection)
    from cremore.engine.onboarding.permission_probe_checker import json_body, probe

    page = connection.get("discovery_cursor") or 1
    if type(page) is not int or not 1 <= page <= GITHUB_ONBOARDING_MAX_PAGES:
        raise OnboardingValueError("GITHUB_ORGANIZATIONS_INVALID")
    client = context.http_client()
    try:
        result = probe(client, "GET", _api(connection) + "/app/installations", headers=_authentication_headers(connection, secrets),
                       params={"per_page": GITHUB_ONBOARDING_PAGE_SIZE, "page": page})
        if result[0] != "GRANTED":
            raise OnboardingValueError("GITHUB_ORGANIZATIONS_" + (result[1] or "UNAVAILABLE"))
        body = json_body(result[2])
        rows = body
        if not isinstance(rows, list) or len(rows) > GITHUB_ONBOARDING_PAGE_SIZE:
            raise OnboardingValueError("GITHUB_ORGANIZATIONS_INVALID")
        roots = []
        for row in rows:
            if not isinstance(row, dict) or type(row.get("id")) is not int or row["id"] < 1:
                raise OnboardingValueError("GITHUB_ORGANIZATIONS_INVALID")
            if row.get("suspended_at") is not None:
                continue
            account = row.get("account")
            if not isinstance(account, dict):
                raise OnboardingValueError("GITHUB_ORGANIZATIONS_INVALID")
            # 엔터프라이즈 설치 자체는 엔터프라이즈 발급 목록에만 쓴다.
            kind = row.get("target_type") or account.get("type")
            enterprise = connection["target"].get("enterprise")
            if (kind == "Enterprise" and connection["edition"] == "enterprise_cloud" and enterprise
                    and "inventory" in connection["purposes"]
                    and str(account.get("slug") or account.get("login") or "").casefold() == enterprise.casefold()):
                roots.append({"label": enterprise, "target": {"enterprise": enterprise}, "purposes": ["inventory"]})
            if kind != "Organization":
                continue
            row = account
            if not isinstance(row, dict) or not _ORG.fullmatch(str(row.get("login", ""))):
                raise OnboardingValueError("GITHUB_ORGANIZATIONS_INVALID")
            owner = connection["target"].get("auth", {}).get("github_app_owner")
            organization_app = connection["edition"] == "github_com" or (
                connection["edition"] == "enterprise_server" and connection["target"].get("organization") and not enterprise)
            if organization_app and row["login"].lower() != owner:
                continue  # 조직 소유 App이 다른 조직에도 설치됐으면 그 설치는 이 연결의 대상이 아니다
            # 초안은 정규화한 호스트를 지닌다. 대상은 원래 들어온 URL 필드를 거쳐 다시 읽힌다
            roots.append({"label": row["login"], "target": {"organization": row["login"],
                **{k: "https://" + v if k == "host" else v for k, v in connection["target"].items()
                   if k in {"host", "enterprise"}}}})
        # 우리 숫자 페이지만 따라간다. 응답의 Link URL이 호스트를 고르지 않는다
        more = len(rows) == GITHUB_ONBOARDING_PAGE_SIZE
        if page >= GITHUB_ONBOARDING_MAX_PAGES and more:
            raise OnboardingValueError("GITHUB_ORGANIZATIONS_LIMIT")
        return roots, "PARTIAL" if more else "COMPLETE", page + 1 if more else None
    finally:
        client.close()


def _headers(token):
    return {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": GITHUB_API_VERSION,
            "Authorization": "Bearer " + token}


def _app_check(connection, purpose, envelope, context):
    """GitHub App 연결의 용도 하나 점검"""
    from cremore.engine.github.app_auth_engine import GitHubAppTokenSource, GitHubAuthError

    organization = connection["target"]["organization"]
    # 점검은 쓰기가 될 수 있는 토큰을 발급하지 않는다. 읽기 전용 토큰으로 키와 설치가 되는지 입증하고, 먼저 읽은 설치가
    # 계정·App·가진 권한을 알려 준다. 점검마다 하나를 모든 용도가 함께 쓴다.
    key = ("github_app", _api(connection), organization.lower())
    memo = context.memo.setdefault(key, {})
    source = memo.get("source")
    if source is None:
        source = memo["source"] = GitHubAppTokenSource(
            context.http_client, envelope.get("GITHUB_APP_ID"), envelope.get("GITHUB_APP_INSTALLATION_ID"),
            envelope.get("GITHUB_APP_PRIVATE_KEY_BASE64"), base_url=_api(connection), read_only=True,
            organization=organization if (connection.get("target_id")
                or connection["target"].get("auth", {}).get("github_organization_binding")
                or not envelope.get("GITHUB_APP_INSTALLATION_ID")) else None)
    refused = memo.get("refused")
    if refused is None and not memo.get("bare"):
        try:
            source()
        except GitHubAuthError as exc:
            logger.debug("_app_check: operation could not complete", exc_info=True, extra=STACK_ONLY)
            if exc.code == "GITHUB_APP_REJECTED" and source.holds_no_read:
                # 설치는 됐지만 아직 read 권한이 없다(계정 카드의 App). 기능마다 빠진 것을 아래에 나열하고 토큰은
                # 요청하지 않는다. 빈 요청은 모든 권한을 받게 되기 때문이다.
                memo["bare"] = True
            else:
                refused = memo["refused"] = exc.code  # 다른 용도는 다시 묻지 않는다
    if refused:
        return [{"permission": "installation", "status": "MISSING" if refused == "GITHUB_APP_REJECTED" else "ERROR",
                 "detail": refused}]
    granted = dict(scope.split(":", 1) for scope in source.scopes() if ":" in scope)
    body = source.installation if isinstance(source.installation, dict) else {}
    installed_on = (body.get("account") or {}).get("login") if isinstance(body.get("account"), dict) else None
    items = []
    if not isinstance(installed_on, str):
        items.append({"permission": "installation", "status": "NOT_REPORTED", "detail": "INSTALLATION_UNREADABLE"})
    elif installed_on.lower() != organization.lower():
        items.append({"permission": "installation", "status": "MISSING", "detail": "INSTALLED_ON_ANOTHER_ACCOUNT",
                      "subject": installed_on[:256]})
    else:
        items.append({"permission": "installation", "status": "GRANTED", "subject": organization})
    for name in APP_PERMISSIONS[purpose]:
        level = _LEVELS.get(granted.get(name, ""), 0)
        items.append({"permission": name, "status": "GRANTED" if level >= 1 else "MISSING"})
    plan = connection.get("checks", {}).get("requested_plans", {}).get(purpose, connection.get("plans", {}).get(purpose, {}))
    if purpose == "exposure" and plan.get("value_match", False):
        items.append({"permission": "secret_scanning_alerts",
                      "status": "GRANTED" if _LEVELS.get(granted.get("secret_scanning_alerts", ""), 0) >= 1 else "MISSING"})
    if purpose == "exposure" and plan.get("actions_logs", True) is not False:
        # 저장된 옛 계획(칸 없음)도 켬이다: 다시 승인하기 전의 기존 연결은 여기서 MISSING(기능은 PARTIAL)
        items.append({"permission": "actions",
                      "status": "GRANTED" if _LEVELS.get(granted.get("actions", ""), 0) >= 1 else "MISSING"})
    if purpose == "inventory" and plan.get("organization_audit") is True:
        ready = items[0]["status"] == "GRANTED" and _LEVELS.get(granted.get("organization_administration", ""), 0) >= 1
        items.append(_organization_audit(connection, source, context) if ready else
                     {"permission": "organization_audit_log", "status": "NOT_REPORTED", "detail": "NOT_CHECKED"})
    return items


def _organization_audit(connection, source, context):
    """
    조직 감사 로그를 한 쪽 읽어 본 점검 항목 (GitHub는 Enterprise Cloud 조직에만 이 API를 준다)

    요금제를 호스트로 짐작하지 않는다(github.com에는 Enterprise Cloud 조직과 아닌 조직이 함께 있다). 200만 있음이다.
    거절·없음(403·404)은 Enterprise Cloud가 아니거나 App에 조직 관리 읽기가 없다는 뜻이라 둘을 함께 알린다. 그 밖의
    답은 확인하지 못한 것으로 둔다. 응답 본문은 읽지 않는다(감사 이벤트는 수집이 읽는다). 있음은 감사 로그를 읽을 수
    있다는 것일 뿐 토큰마다 잇는 근거가 아니다(그 토큰이 쓰인 이벤트가 있어야 잇는다).
    """
    from cremore.engine.github.app_auth_engine import GitHubAuthError
    from cremore.engine.onboarding.permission_probe_checker import probe

    url = f"{_api(connection)}/orgs/{connection['target']['organization']}/audit-log?include=git&per_page=1"
    client = context.http_client()
    try:
        status, detail, _response = probe(client, "GET", url, headers=_headers(source()), missing=(401, 403, 404))
    except GitHubAuthError as exc:
        logger.debug("_organization_audit: token unavailable", exc_info=True, extra=STACK_ONLY)
        status, detail = "ERROR", exc.code
    finally:
        client.close()
    if status == "MISSING" and detail in ("HTTP_403", "HTTP_404"):
        detail = "GITHUB_ORG_AUDIT_LOG_UNAVAILABLE"
    return {"permission": "organization_audit_log", "status": status, **({"detail": detail} if detail else {})}


def check(connection, purpose, secrets, context):
    """
    작업자의 권한 점검

    App의 읽기 전용 설치 토큰이 가진 권한을 용도의 권한과 비교한다. Enterprise 발급 목록·감사 로그·사이트 관리자
    목록은 onboarding_export_checker가 따로 확인한다.

    Args:
        connection: SaaS·클라우드 연결 레코드
        purpose: 용도 ('exposure'·'inventory')
        secrets: 풀린 자격증명 (credential과 선택 역할)
        context: 점검 맥락 (http_client·memo)

    Returns:
        list[dict]: 권한 항목 {permission, status, detail?}
    """
    if connection["auth_method"] == "fine_grained_pat":
        return fine_grained_pat_engine.check(connection, purpose, secrets, context)
    if connection["auth_method"] != "github_app":
        # 지운 로그인 방식(PAT·GHES 관리 계정)으로 저장된 연결
        raise OnboardingValueError("GITHUB_APP_AUTHENTICATION_REQUIRED")
    if connection["target"].get("scope") == "personal":
        return onboarding_personal.check(connection, purpose, secrets, context)
    envelope = secrets.get("credential") or {}
    plan = connection.get("checks", {}).get("requested_plans", {}).get(purpose, connection.get("plans", {}).get(purpose, {}))
    if not connection["target"].get("organization"):
        if purpose != "inventory" or connection["edition"] != "enterprise_cloud":
            raise OnboardingValueError("GITHUB_ENTERPRISE_INVENTORY_ONLY")
        from cremore.engine.github.onboarding_export_checker import audit_access, inventory_access
        items = [inventory_access(connection, envelope, context)]
        if permission_plan(connection, purpose, plan)["enterprise_audit"]:
            items.append(audit_access(connection, secrets, context))
        return items
    items = _app_check(connection, purpose, envelope, context)
    if purpose == "inventory" and connection["target"].get("enterprise"):
        from cremore.engine.github.onboarding_export_checker import (
            audit_access,
            inventory_access,
            site_admin_access,
        )

        effective = permission_plan(connection, purpose, plan)
        if effective["enterprise_inventory"]:
            items.append(inventory_access(connection, envelope, context))
        if effective["enterprise_audit"]:
            items.append(audit_access(connection, secrets, context))
        if effective["ghes_site_admin_inventory"]:
            items.append(site_admin_access(connection, secrets, context))
    if purpose == "inventory" and "token_check" in connection.get("secret_refs", {}):
        # 이 값을 점검하려고 보내는 것은 없다. 발견한 토큰만이 시험이므로 점검이 그렇게 알린다
        items.append({"permission": "token_check_app", **({"status": "NOT_REPORTED", "detail": "CONFIRMED_WHEN_USED"}
                      if (secrets.get("token_check") or {}).get("client_secret")
                      else {"status": "MISSING", "detail": "GITHUB_TOKEN_CHECK_CLIENT_REQUIRED"})})
    return items


def permission_plan(connection, purpose, plan):
    """
    계획에 연결 대상·역할에서 나오는 권한 선택을 더함

    Args:
        connection: SaaS·클라우드 연결 레코드
        purpose: 용도
        plan: 마법사 계획

    Returns:
        dict: inventory면 enterprise_inventory·enterprise_audit·token_digests·ghes_site_admin_inventory를 더한 계획,
        다른 용도는 그대로
    """
    if connection["target"].get("scope") == "personal":
        return onboarding_personal.permission_plan(connection, purpose, plan)
    if purpose != "inventory":
        return plan
    enterprise = bool(connection["target"].get("enterprise"))
    refs = connection.get("secret_refs", {})
    audit = enterprise and ("audit_token" in refs or plan.get("audit_with_owner_token") is True)
    return {**plan, "enterprise_inventory": enterprise and connection["edition"] in {"enterprise_cloud", "dedicated"},
            "enterprise_audit": audit, "audit_with_owner_token": audit,
            "token_digests": audit and connection["edition"] in {"enterprise_cloud", "dedicated"},
            "ghes_site_admin_inventory": enterprise and connection["edition"] == "enterprise_server"
            and "site_admin_token" in refs}


def collection_identity_purpose(spec, purpose):
    """
    수집의 영속 식별에 쓸 용도 이름

    전용 작업(조직 SSO·감사 로그만)은 같은 자격증명 소유자를 지키고, 기존 발급 목록 이력은 자기 식별을 지킨다.

    Args:
        spec: 수집 spec
        purpose: 용도

    Returns:
        str: 용도 이름 (예: 'inventory', 'inventory:sso', 'inventory:audit')
    """
    options = spec.get("options", {})
    if options.get("sources") == ["org_sso"]:
        return purpose + ":sso"
    return purpose + ":audit" if options.get("github_inventory") is False else purpose




def children(connection, purpose, plan):
    """
    계획을 수집 연결(하위 항목)로 만듦

    Args:
        connection: SaaS·클라우드 연결 레코드
        purpose: 용도
        plan: 마법사 계획

    Returns:
        list[dict]: exposure는 콘텐츠 소스 하나, inventory는 조직 발급 목록(과 SSO 전용·사이트 관리자·Enterprise·
        감사 로그 수집)
    """
    if connection["target"].get("scope") == "personal":
        return onboarding_personal.children(connection, purpose, plan)
    if not connection["target"].get("organization"):
        if purpose != "inventory" or connection["edition"] != "enterprise_cloud":
            raise OnboardingValueError("GITHUB_ENTERPRISE_INVENTORY_ONLY")
        export_types = _export_types(plan)
        if not export_types:
            raise OnboardingValueError("GITHUB_INVENTORY_TYPE_REQUIRED")
        enterprise = connection["target"]["enterprise"]
        audit = permission_plan(connection, purpose, plan)["enterprise_audit"]
        # 별도 감사 주기를 지정하면 Export와 감사 로그를 독립적으로 실행한다.
        original = connection.get("activating", {}).get(purpose, plan)
        split = audit and "audit_schedule_minutes" in original
        export = {"kind": "metadata", "purpose": purpose, "spec": {
            "schema_version": 2, "provider": "github", "origin": origin(connection),
            "edition": connection["edition"], "tenant": enterprise,
            **({"tenant_confirmed": True} if audit and not split else {}),
            "name": f"GitHub Enterprise · {enterprise}", "auth_type": "github_app",
            "scopes": [{"kind": "enterprise", "id": enterprise}],
            "schedule_minutes": plan.get("schedule_minutes", GITHUB_COLLECTION_DEFAULT_MINUTES),
            "capabilities": ["inventory", "relations", "policy", "public_keys"]
            + (["audit", "issuer_digest"] if audit and not split else []),
            "options": {"mode": "enterprise", "enterprise_only": True,
                        "github_inventory_types": export_types,
                        **({"include_audit_events": True, "audit_scope": "enterprise",
                            "audit_lookback_days": plan.get("audit_days", GITHUB_ONBOARDING_AUDIT_DAYS),
                            "include_provider_hashes": True} if audit and not split else {})}},
            "secret_slots": {"app_id": "credential", "private_key": "credential",
                             **({"audit_token": audit_token_role(connection, plan)} if audit and not split else {})}}
        if not split:
            return [export]
        audit_child = {"kind": "metadata", "purpose": purpose, "spec": {
            "schema_version": 2, "provider": "github", "origin": origin(connection),
            "edition": connection["edition"], "tenant": enterprise,
            "tenant_confirmed": True,
            "name": f"GitHub · {enterprise} · audit", "auth_type": "github_app",
            "scopes": [{"kind": "enterprise", "id": enterprise}],
            "schedule_minutes": plan["audit_schedule_minutes"],
            "capabilities": ["inventory", "audit", "issuer_digest"],
            "options": {"mode": "enterprise", "enterprise_only": True,
                        "github_inventory": False, "include_audit_events": True,
                        "audit_scope": "enterprise", "audit_lookback_days": plan.get("audit_days", GITHUB_ONBOARDING_AUDIT_DAYS),
                        "include_provider_hashes": True}},
            "secret_slots": {"app_id": "credential", "private_key": "credential",
                             "audit_token": audit_token_role(connection, plan)}}
        return [export, audit_child]
    organization = connection["target"]["organization"]
    host = connection["target"].get("host")
    name = f"GitHub · {organization}"
    if purpose == "exposure":
        config = {"org": organization, **({"github_host": host} if host else {})}
        if plan.get("value_match", False):
            config["github_secret_scanning_values"] = True
        if plan.get("actions_logs", True) is False:
            config["github_actions_logs"] = False  # 끈 연결만(켬이 기본 — 옛 소스 설정과 같다)
        if options := source_option.options_from_plan(plan):
            config["options"] = options
        # 소스 목록에 저장된 토큰이 아니라 한 시간 안에 만료되는 자격증명으로 보이게 한다
        if connection["auth_method"] == "github_app":
            config["auth_kind"] = "GITHUB_APP"
            config["app_organization"] = organization
        else:
            fine_grained_pat_engine.target(connection)
            if plan.get("value_match"):
                raise OnboardingValueError("GITHUB_PAT_EXPOSURE_ONLY")
        return [{"kind": "content", "purpose": purpose, "source_type": "github", "name": name, "config": config,
                 "secret_slots": {"secret_ref": "credential"}}]
    base = {"schema_version": 2, "provider": "github", "origin": origin(connection),
            "edition": connection["edition"], "tenant": organization,
            "scopes": [{"kind": "organization", "id": organization}],
            "schedule_minutes": plan.get("schedule_minutes", GITHUB_COLLECTION_DEFAULT_MINUTES)}
    app_slots = {"app_id": "credential", "private_key": "credential"}
    if purpose == "inventory":
        # 별도 주기가 생기기 전에 저장된 계획은 고칠 때까지 섞인 작업을 유지한다. _plan_for는 수정의 옛 쪽을 설명할
        # 때도 descriptor 기본값을 채우므로, 펼치지 않은 activating 계획을 본다.
        original = connection.get("activating", {}).get(purpose, plan)
        split = "audit_schedule_minutes" in original
        effective = permission_plan(connection, purpose, original)
        from cremore.engine.github.metadata.page_engine import seed_org_tasks

        selected = _selected_inventory_types(plan)
        if connection["edition"] == "github_com":
            # SSO 승인 목록·Enterprise 목록은 Enterprise Cloud에만 있다(저장된 계획의 기본값은 모든 유형)
            selected &= set(inventory_types_for_target(connection["target"], "github_com"))
        # Actions 토큰 정책(조직·저장소)은 유형 선택과 상관없이 늘 읽는다. 저장소 정책은 저장소 목록에서 나온다
        org_sources = {"org_workflow_policy", "org_repositories"}
        if "fine_grained_pat" in selected:
            org_sources.update(("org_fgpat", "org_pat_requests"))
        if selected & {"classic_pat", "oauth_app_token", "github_app_user_token", "ssh_key"}:
            org_sources.add("org_sso")
        if "app_installation" in selected:
            org_sources.add("org_installations")
        if "member_ssh_key" in selected:
            org_sources.add("org_member_ssh_keys")
        if "member_signing_key" in selected:
            org_sources.add("org_member_signing_keys")
        sources = {"sources": [item["kind"] for item in seed_org_tasks(
            "", organization, server=connection["edition"] == "enterprise_server")
            if item["kind"] in org_sources]
            + [kind for kind in ("org_member_ssh_keys", "org_member_signing_keys") if kind in org_sources]}
        separate_sso = "sso_schedule_minutes" in original and "org_sso" in sources["sources"]
        if separate_sso:
            sources["sources"].remove("org_sso")
        # 자사 App 조회는 전용 client 자격증명이 필요하며, 발견한 토큰의 인증을 쓰지 않는다
        token_check = "token_check" in connection["secret_refs"]
        spec = {**base, "name": name + " · inventory", "auth_type": "github_app",
                "capabilities": ["inventory", "relations", "public_keys", "policy"],
                 "options": {"mode": "organization", **sources,
                             "github_inventory_types": sorted(selected),
                            **({"github_token_check": True} if token_check else {})}}
        if plan.get("organization_audit") is True:
            spec["tenant_confirmed"] = True
            spec["capabilities"] += ["audit", "issuer_digest"]
            spec["options"].update(include_audit_events=True, include_provider_hashes=True,
                                   audit_scope="organization",
                                   audit_lookback_days=plan.get("organization_audit_days", 1))
        out = [{"kind": "metadata", "purpose": purpose, "spec": spec, "secret_slots": {
            **app_slots, **({"client_id": "token_check", "client_secret": "token_check"} if token_check else {})}}]
        if separate_sso:
            out.append({"kind": "metadata", "purpose": purpose, "spec": {
                **base, "name": name + " · SSO authorizations", "auth_type": "github_app",
                "schedule_minutes": plan["sso_schedule_minutes"],
                "capabilities": ["inventory", "relations", "public_keys"],
                 "options": {"mode": "organization", "sources": ["org_sso"],
                             "github_inventory_types": sorted(selected)}},
                "secret_slots": app_slots})
        enterprise = connection["target"].get("enterprise")
        if effective["ghes_site_admin_inventory"]:
            # 따로 둔 수집: 사이트 관리자의 PAT는 이 두 목록에만 연다
            out.append({"kind": "metadata", "purpose": purpose, "spec": {
                **base, "name": f"GitHub Enterprise Server · {enterprise} · site admin", "auth_type": "github_app",
                "tenant": enterprise, "scopes": [{"kind": "enterprise", "id": enterprise}],
                "capabilities": ["inventory", "relations", "public_keys", "issuer_digest"],
                "options": {"mode": "enterprise", "enterprise_only": True,
                            "sources": ["ghes_admin_tokens", "ghes_admin_keys"], "include_provider_hashes": True}},
                "secret_slots": {"app_id": "credential", "private_key": "credential", "admin_token": "site_admin_token"}})
        # Enterprise 루트가 함께 있으면 그 루트가 감사 이벤트를 한 번만 수집한다.
        audit = effective["enterprise_audit"] and not connection["target"].get("auth", {}).get("github_enterprise_root")
        digests = effective["token_digests"]
        confirmed_enterprise = digests and connection["edition"] in ("enterprise_cloud", "dedicated")
        # Enterprise 전용 루트가 이미 Export를 수집하면 추가한 조직 루트에서 같은
        # Enterprise Export를 다시 만들지 않는다. 조직 자체의 수집은 위 spec에 남는다.
        export_types = _export_types(plan)
        if effective["enterprise_inventory"] and export_types and not connection["target"].get("auth", {}).get("github_enterprise_root"):
            out.append({"kind": "metadata", "purpose": purpose, "spec": {
                **base, "name": f"GitHub Enterprise · {enterprise}", "auth_type": "github_app",
                "edition": connection["edition"], "tenant": enterprise,
                **({"tenant_confirmed": True} if confirmed_enterprise else {}),
                "scopes": [{"kind": "enterprise", "id": enterprise}],
                "capabilities": ["inventory", "relations", "policy", "public_keys"] + (["audit"] if audit and not split else [])
                + (["issuer_digest"] if digests else []),
                 # split이 아니면 이 수집이 Enterprise의 조직마다도 읽으므로 조직 유형까지 같은 이름으로 넘긴다
                 "options": {"mode": "enterprise", "github_inventory_types": sorted(selected),
                             **({"enterprise_only": True} if split else {}),
                            **({"include_audit_events": True,
                    "audit_lookback_days": plan.get("audit_days", GITHUB_ONBOARDING_AUDIT_DAYS),
                    "audit_scope": "enterprise"} if audit and not split else {}),
                            **({"include_provider_hashes": True} if digests else {})}},
                "secret_slots": {"app_id": "credential", "private_key": "credential",
                                 **({"audit_token": audit_token_role(connection, plan)} if audit and not split else {})}})
        if audit and (split or not effective["enterprise_inventory"]):
            scope = {"kind": "enterprise", "id": enterprise}
            out.append({"kind": "metadata", "purpose": purpose, "spec": {
                **base, "name": f"GitHub · {enterprise} · audit", "auth_type": "github_app",
                "tenant": enterprise, "scopes": [scope],
                **({"tenant_confirmed": True} if confirmed_enterprise else {}),
                "schedule_minutes": plan.get("audit_schedule_minutes", GITHUB_AUDIT_SCHEDULE_MINUTES),
                "capabilities": ["inventory", "audit"] + (["issuer_digest"] if digests else []),
                "options": {"mode": "enterprise",
                    "github_inventory": False, "include_audit_events": True,
                    "audit_scope": "enterprise", "enterprise_only": True,
                    "audit_lookback_days": plan.get("audit_days", GITHUB_ONBOARDING_AUDIT_DAYS),
                    **({"include_provider_hashes": True} if digests else {})}},
                "secret_slots": {"app_id": "credential", "private_key": "credential",
                                 "audit_token": audit_token_role(connection, plan)}})
        return out
    raise OnboardingValueError("GITHUB_PURPOSE_INVALID")


def target(provider, edition, values, method=None):
    """선택한 범위의 대상 검증을 실행한다.

    Args:
        provider: SaaS·클라우드 이름.
        edition: GitHub 에디션.
        values: 마법사의 대상 입력.
        method: 인증 방식 ID (없으면 App 규칙).

    Returns:
        dict: 검증하고 정리한 대상.
    """
    if values.get("scope") == "personal":
        return onboarding_personal.target(provider, edition, values)
    # 엔터프라이즈 소유 App만 엔터프라이즈 이름이 있어야 한다. 세분 PAT는 조직 하나다(엔터프라이즈를 받지 않는다 — fine_grained_pat_engine)
    if edition in {"enterprise_cloud", "dedicated"} and not values.get("enterprise") and method != "fine_grained_pat":
        raise OnboardingValueError("TARGET_FIELD_REQUIRED:enterprise")
    return organization_target(provider, edition, values)
