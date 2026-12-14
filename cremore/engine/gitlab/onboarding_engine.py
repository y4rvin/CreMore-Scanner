"""
연결 설정의 GitLab(cremore.engine.onboarding): 회사 GitLab을 읽기만 하는 연결 — 수집 토큰 하나, 모든 요금제(Free·CE 포함)

SaaS·클라우드 gitlab 하나에 [연동] 자격은 수집 토큰 하나다(봉인 역할 credential, 칸 token — 계약 feature_contract_model의 collect_token):
- GitLab.com: 최상위 그룹에 초대한 서비스 계정의 PAT(scope read_api). 여러 최상위 그룹은 같은 서비스 계정을 그룹마다 초대한다(SSO를
  강제하는 그룹은 그 그룹에서 만든 계정). 기능을 더하면 그 계정의 역할만 오른다: 노출 탐지 Reporter, 발급 목록 수집 Owner.
- 자체 운영·Dedicated: 같다(관리자가 아니어도 된다). 관리자 PAT면 찾기가 모든 최상위 그룹을 보고 요금제를 /license로 읽으며,
  Admin Mode를 켰으면 admin_mode가 든다. 인스턴스 관리자 API는 부르지 않는다(collect_call_engine).
연결 설정은 인증 뒤 토큰이 보는 최상위 그룹을 찾고(discover — 고른 그룹마다 대상 하나), 권한 확인은 그룹마다 한다(check). 호출은
목록 둘로 닫힌다: 연결 설정은 read_call_engine, 발급 목록·저장소 노출 검사는 collect_call_engine(같은 토큰).
- 요금제: Free·CE도 받는다. 권한 확인이 요금제(GitLab.com은 최상위 그룹의 namespace plan, 자체 운영은 license plan)를 읽어 plan
  항목의 subject로 남기고, Premium 미만이면 Premium 이상에만 있는 것만 그 항목에서 가린다: 감사 이벤트·회사 계정의 토큰 목록·GitLab.com의
  그룹·프로젝트 액세스 토큰 목록(NOT_APPLICABLE GITLAB_PLAN_PREMIUM_FEATURE — 그 요금제에는 그런 토큰이 없어 막지 않는다). 요금제를 읽지 못하면(값이 없거나 거절 — CE는 license
  API가 없다) 막지 않고 확인하지 못한 것으로 둔다(NOT_APPLICABLE GITLAB_PLAN_UNREADABLE — NO_TARGET_DETAILS).
- 감사 로그 수집(기능 audit — 발급 목록 용도의 계획 audit)은 발급 목록과 따로 켜고 끈다. 감사만 켜면(audit_only) 토큰 목록을 읽지
  않는다. 감사 이벤트 API는 Premium 이상이다(https://docs.gitlab.com/api/audit_events/): Premium 미만이면 부르지 않고
  NOT_APPLICABLE GITLAB_AUDIT_EVENTS_UNAVAILABLE. 발급 목록과 함께면 감사의 거절·없음은 감사만 PARTIAL이고 발급 목록은 그대로(partial
  권한), 감사만이면 그 답이 기능을 막는다.
넓은 토큰(read_api·read_repository·admin_mode 밖의 scope)은 받되 권한 확인 결과의 detail로 경고한다. 교체는 사람이 한다.
수집은 API(/api/v4)로만 읽어 read_api면 되고, read_repository는 이미 만든 토큰을 막지 않으려고 경고 없이 받기만 한다.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import socket
import ssl
import urllib.parse

from cremore.config import (
    COLLECTOR_MAX_OBJECT_BYTES,
    GITLAB_PROJECT_READ_CONCURRENCY,
    GITLAB_REQUEST_INTERVAL_SECONDS,
)
from cremore.engine.gitlab import address_engine as address
from cremore.engine.gitlab import collect_call_engine as collect_call
from cremore.engine.gitlab import feature_contract_model
from cremore.engine.gitlab import read_call_engine as read_call
from cremore.engine.onboarding.permission_probe_checker import REFUSED, item, json_body
from cremore.engine.source import source_option_engine as source_option
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

CONTRACTS = feature_contract_model.CONTRACTS
NEEDED_SCOPES = frozenset({"read_api", "read_repository", "admin_mode"})  # 이 밖의 scope가 하나라도 있으면 받되 경고한다
ENOUGH_SCOPES = frozenset({"read_api", "api"})  # 토큰 scope에 이 가운데 하나도 없으면 역할과 상관없이 통과시키지 않는다
PREMIUM_FEATURE = feature_contract_model.PREMIUM_FEATURE
# 부를 대상이 없거나 값을 읽지 못해 확인하지 못한 권한의 detail(NOT_APPLICABLE과 함께 — 기능을 막지 않지만 확인했다고 하지 않는다).
# 그 요금제에 없는 토큰 종류(PREMIUM_FEATURE)도 부를 대상이 없는 것이다. 고른 감사 로그가 그 요금제에 없는 것(AUDIT_UNAVAILABLE)은
# 여기 없다 — 감사를 고른 연결에 보여야 한다(발급 목록과 함께면 일부 충족, 감사만이면 지원 안 됨)
NO_TARGET_DETAILS = frozenset({"GITLAB_GROUP_HAS_NO_PROJECTS", "GITLAB_GROUP_REPOSITORIES_EMPTY", "GITLAB_PLAN_UNREADABLE",
                               PREMIUM_FEATURE})
AUDIT_UNAVAILABLE = "GITLAB_AUDIT_EVENTS_UNAVAILABLE"
EXPOSURE_PROBE_PROJECTS = 20  # 노출 탐지 권한 확인이 빈 저장소를 건너뛰며 보는 프로젝트 수(한 쪽)
# 준비 상태(permission_requirement_engine.readiness)가 읽는 표지: 그룹을 읽지 못하면 기본 인증부터 확인되지 않은 것이다.
# GITLAB_PLAN_NOT_SUPPORTED는 Free를 거절하던 예전 판이 저장한 답이다(다시 확인하면 사라진다). 감사만 켠 연결의 Premium 미만은 권한을
# 더 주어도 풀리지 않는다
BASE_PERMISSIONS = frozenset({"group_read"})
UNSUPPORTED_DETAILS = frozenset({"GITLAB_PLAN_NOT_SUPPORTED", AUDIT_UNAVAILABLE})
# Premium 미만 요금제(옛 이름 포함)와 Premium 이상(Premium·Ultimate와 그 체험·옛 이름)
BELOW_PREMIUM = feature_contract_model.BELOW_PREMIUM
_PAID = re.compile(r"premium|ultimate|silver|gold|opensource")
SAAS_HOST = "gitlab.com"
# 받는 판 하한(공식 CE 이미지로 정함 — PROVIDERS의 GitLab 받는 판)과 토큰 자신 읽기(/personal_access_tokens/self)가 생긴 판
GITLAB_MIN_VERSION = (14, 10)  # 실제 CE로 정함(14.0은 그룹 액세스 토큰 목록 API가 없어 발급 목록이 서지 않는다, 14.10은 모두 됨)
SELF_TOKEN_VERSION = (15, 5)
DISCOVERY_PAGE = 100
DISCOVERY_PAGES_MAX = 10  # 최상위 그룹 1,000개까지(연결 대상 상한은 연결 설정 공통)
_GROUP = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,254}")  # 최상위 그룹 경로(슬래시 없음)
_TOKEN = re.compile(r"[\x21-\x7e]{20,512}")
OAUTH_METHOD = "oauth_user"
SCOPE = "read_api"
OAUTH_RETURN_PATH = "/gitlab/oauth"  # 콘솔의 돌아오는 페이지(redirect_uri = 콘솔 주소 + 이 경로)
_APPLICATION_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")
_APP_SECRET = re.compile(r"[\x21-\x7e]{1,256}")
# 수집 주기·감사 조회 기간은 CreMore 제품 정책이다(GitLab의 보존 기간이나 API 한 번의 상한이 아니다)
COLLECTION_DEFAULT_MINUTES = 1440  # 발급 목록 수집 주기 기본(하루에 한 번)
COLLECTION_MAX_MINUTES = 10080
AUDIT_DEFAULT_DAYS = 7  # 감사 이벤트 조회 기간 기본·상한(일)
AUDIT_MAX_DAYS = 90
# audit 칸이 없는 발급 목록 계획의 감사 로그 수집: 켬. 이 칸이 생기기 전에 저장된 연결의 하위 수집은 감사를 늘 함께 읽어, 화면이 그
# 실제 동작(켜짐)을 보이고 관리자가 끄면 그때 멈춘다. 새 연결은 기능 고르기가 값을 적어(feature_plan) 기본 꺼짐이다
AUDIT_BY_DEFAULT = True
_TOKEN_FIELD = {"name": "token", "label": "Token", "label_ko": "토큰", "kind": "secret", "secret": True}
_ACCESS_SUPPORT = "YYYPYNPYY"  # INVENTORY_FIELDS 순: id name created expires scopes creator owner last_used state
_DEPLOY_SUPPORT = "YYNPYNNNY"
_PERSONAL_SUPPORT = "YYYPYNYPY"
_SSH_SUPPORT = "YYYPNNYPP"
_REASONS = {
    "expires": ["만료일 없이 만든 예전 토큰은 비어 있습니다", "Older tokens created without an expiry have none"],
    "creator": ["GitLab 목록이 만든 사람을 알려 주지 않습니다", "GitLab's list does not report who created it"],
}
_ACCESS_REASONS = {**_REASONS, "owner": ["토큰의 봇 사용자 ID만 알려 줍니다(사람이 아닙니다)", "Only the token's bot user ID is reported, not a person"]}
_DEPLOY_REASONS = {**_REASONS,
                   "created": ["GitLab 목록이 만든 시각을 알려 주지 않습니다", "GitLab's list does not report when it was created"],
                   "owner": ["배포 토큰은 사용자에 속하지 않습니다", "Deploy tokens do not belong to a user"],
                   "last_used": ["GitLab 목록이 마지막 사용 시각을 알려 주지 않습니다", "GitLab's list does not report the last use"]}
_UNUSED = ["한 번도 쓰지 않았으면 비어 있습니다", "Empty when never used"]
_PERSONAL_REASONS = {**_REASONS, "last_used": _UNUSED}
_SSH_REASONS = {"expires": ["만료일 없이 넣은 키는 비어 있습니다", "Keys added without an expiry have none"],
                "scopes": ["SSH 키에는 범위가 없습니다", "SSH keys have no scopes"], "creator": _REASONS["creator"],
                "last_used": _UNUSED, "state": ["목록에 있으면 쓰는 키이고, 만료일이 지났으면 만료입니다",
                                                "A listed key is in use unless its expiry has passed"]}


def _type(kind, label, label_ko, permission, support, reasons, **more):
    """발급 목록 유형 하나(수집이 사실 token_type에 같은 이름을 싣는다)"""
    return {"id": kind, "label": label, "label_ko": label_ko, "permission": permission,
            "credential_type": "GITLAB_" + kind.upper(), "support": support, "reasons": reasons,
            "match": [{"provider": "gitlab", "fact": "token_type", "in": [kind]}], **more}


# 모든 용도의 바탕: 그룹 읽기(기본 인증)와 요금제 읽기(Premium 이상에만 있는 기능을 가린다)
_BASE = [{"id": "group_read", "label": "Read the top-level group and its projects",
          "label_ko": "최상위 그룹·프로젝트 조회"},
         {"id": "plan", "label": "Check available GitLab features", "label_ko": "GitLab 기능 확인"}]


def _exposure_plan_fields():
    """GitLab 노출 검사 설정에 실제 기본값과 단위를 함께 표시한다."""
    fields = source_option.plan_fields()
    by_name = {field["name"]: field for field in fields}
    by_name["parallel"].update(label="Projects scanned at the same time", label_ko="동시 검사 프로젝트 수")
    by_name["parallel"]["options"][0].update(
        label=f"Default ({GITLAB_PROJECT_READ_CONCURRENCY})",
        label_ko=f"기본값({GITLAB_PROJECT_READ_CONCURRENCY}개)")
    by_name["requests_per_second"].update(
        label="GitLab API request rate", label_ko="GitLab API 요청 속도",
        description="Lower values reduce load on GitLab.",
        description_ko="값이 낮을수록 GitLab 서버 부하가 줄어듭니다.")
    default_rps = round(1 / GITLAB_REQUEST_INTERVAL_SECONDS)
    by_name["requests_per_second"]["options"][0].update(
        label=f"Default (up to {default_rps} requests/second)",
        label_ko=f"기본값(초당 최대 {default_rps}개)")
    by_name["max_file_mib"].update(label="Largest file to scan", label_ko="최대 검사 파일 크기")
    default_file_mib = COLLECTOR_MAX_OBJECT_BYTES >> 20
    by_name["max_file_mib"]["options"][0].update(
        label=f"Administrator setting (default {default_file_mib} MiB)",
        label_ko=f"관리자 설정값(기본 {default_file_mib} MiB)")
    for option in by_name["max_file_mib"]["options"][1:]:
        size = option["id"]
        option.update(label=f"{size} MiB (larger files are excluded)", label_ko=f"{size} MiB(초과 파일 제외)")
    snippets = {**source_option.SNIPPETS_WIKIS_FIELD,
                "label": "Scan snippets and wikis", "label_ko": "Snippet·Wiki 검사",
                "options": [dict(option) for option in source_option.SNIPPETS_WIKIS_FIELD["options"]]}
    snippets["options"][0].update(label="Include snippets and wikis", label_ko="Snippet·Wiki 포함")
    snippets["options"][1].update(label="Repository files only", label_ko="저장소 파일만 검사")
    return [*fields, snippets]
DESCRIPTORS = [{
    "provider": "gitlab", "label": "GitLab", "label_ko": "GitLab", "category": "code",
    "editions": [{"id": "cloud", "label": "GitLab.com", "label_ko": "GitLab.com"},
                 {"id": "self_managed", "label": "GitLab Self-Managed or Dedicated", "label_ko": "자체 운영 GitLab·Dedicated"}],
    "target": [{"name": "host", "label": "GitLab host", "label_ko": "GitLab 호스트", "kind": "text", "required": True,
                "editions": ["self_managed"], "hint": "gitlab.example.com"},
               # 평문 http 서버: 관리자가 체크해야 http://로 읽는다(GITLAB_PLAIN_HTTP_UNCONFIRMED)
               {"name": "insecure_http", "label": "Read over an unencrypted connection (http://)",
                "label_ko": "암호화되지 않은 연결(http://)로 읽기", "kind": "bool", "editions": ["self_managed"],
                "description": "Only for a GitLab server without HTTPS. The token and files travel unencrypted.",
                "description_ko": "HTTPS가 없는 GitLab 서버에만 씁니다. 토큰과 파일이 암호화되지 않은 채 오갑니다."},
               {"name": "group", "label": "Top-level group path", "label_ko": "최상위 그룹 경로", "kind": "text",
                "required": True, "hint": "acme"}],
    "purposes": {
        # 평문 노출 검사(콘텐츠 검사 위치 연결 — 핵심 기능이 아니다): 같은 수집 토큰으로 프로젝트 저장소의 지금 커밋 파일과 예전 커밋을 읽는다
        "exposure": {"permissions": [
            *_BASE, {"id": "repository_read", "label": "Read repository files to detect exposed credentials",
                     "label_ko": "저장소 자격증명 노출 검사"}],
            "scans": [{"id": "repository_files", "label": "Repository files (current commit, and branch history a little per run)",
                       "label_ko": "저장소 파일·과거 커밋"},
                      {"id": "snippets_wikis", "label": "Credentials in project snippets and wikis",
                       "label_ko": "프로젝트 Snippet·Wiki"}],
            # 연결 고급 설정(기본은 지금 동작 — 기본과 다른 칸만 소스 설정 options로)
            "plan": _exposure_plan_fields()},
        # 발급 목록과 감사 로그 수집(기능 audit)이 이 용도로 돈다: 토큰 목록은 감사만 켠 계획(audit_only)이면 읽지 않고, 감사 이벤트는
        # 감사를 고른 계획(audit)만 읽는다
        "inventory": {"permissions": [
            *_BASE,
            {"id": "group_tokens_read", "label": "Collect group access token metadata", "label_ko": "그룹 액세스 토큰 현황",
             "unless": "audit_only"},
            {"id": "project_tokens_read", "label": "Collect project access token metadata", "label_ko": "프로젝트 액세스 토큰 현황",
             "unless": "audit_only"},
            {"id": "deploy_tokens_read", "label": "Collect deploy token metadata", "label_ko": "배포 토큰 현황", "unless": "audit_only"},
            # 일부만 막는다(partial): 회사 계정 목록은 GitLab.com 최상위 그룹 Owner만
            {"id": "enterprise_tokens_read", "label": "Collect enterprise users' PAT metadata and registered SSH public keys",
             "label_ko": "회사 계정 PAT·SSH 공개키 현황", "editions": ["cloud"], "when": {"host": [SAAS_HOST]},
             "partial": True, "unless": "audit_only"},
            # 감사 이벤트 읽기는 감사 기능의 것(기능별 확인 결과가 그 줄에 둔다). 같은 권한이 두 줄인 것은 막는 정도가 다르기 때문이다:
            # 발급 목록과 함께면 거절·없음이 감사만 빼고(partial), 감사만 켠 계획이면 그 기능을 막는다
            {"id": "audit_events_read", "label": "Collect token creation and revocation audit events", "label_ko": "토큰 생성·폐기 기록",
             "feature": "audit", "option": "audit", "unless": "audit_only", "partial": True},
            {"id": "audit_events_read", "label": "Collect token creation and revocation audit events", "label_ko": "토큰 생성·폐기 기록",
             "feature": "audit", "option": "audit_only"}],
            "plan": [{"name": "schedule_minutes", "kind": "number", "label": "Collect every (minutes, 0 = on demand)",
                      "label_ko": "수집 주기(분, 0이면 요청할 때만)", "default": COLLECTION_DEFAULT_MINUTES, "min": 0,
                      "max": COLLECTION_MAX_MINUTES},
                     {"name": "audit_days", "kind": "number", "default": AUDIT_DEFAULT_DAYS, "min": 1, "max": AUDIT_MAX_DAYS,
                      "label": "Audit lookback (days)", "label_ko": "감사 이벤트 조회 기간(일)",
                      "description": "Used when token audit records are on. CreMore's own default (7) and limit (90), not "
                                     "GitLab's retention.",
                      "description_ko": "토큰 감사 기록 가져오기를 켰을 때 씁니다. CreMore가 정한 기본값(7일)·상한(90일)입니다. GitLab의 "
                                        "보존 기간이 아닙니다."},
                     # 기능 고르기가 채운다(feature_plan — 새 연결은 감사를 고르지 않으면 꺼짐): 감사 로그 수집, 발급 목록 없이 감사만.
                     # audit 칸이 없는 저장된 계획은 감사 켬(AUDIT_BY_DEFAULT — 그 연결의 하위 수집이 지금 감사를 읽고 있다)·발급 목록 켬
                     {"name": "audit", "kind": "bool", "default": AUDIT_BY_DEFAULT, "hidden": True,
                      "label": "Get token audit records", "label_ko": "토큰 감사 기록 가져오기"},
                     {"name": "audit_only", "kind": "bool", "default": False, "hidden": True,
                      "label": "Audit logs only (no token lists)", "label_ko": "감사 로그만(토큰 목록 없이)"},
                     # 토큰 값 읽기(기본 꺼짐 — 연결마다 관리자가 켜야만): 값이 든 응답을 읽어 설치 키 지문만 남긴다
                     {"name": "value_read", "kind": "bool", "default": False, "label": "Read token values",
                      "label_ko": "토큰 값 읽기",
                      "description": "Reads pipeline trigger tokens you created, runner registration tokens (Owner only) and "
                                     "error tracking client keys, keeps only a keyed fingerprint (HMAC) — never the value — "
                                     "and compares it with found keys to show active or inactive.",
                      "description_ko": "직접 만든 파이프라인 트리거 토큰, 러너 등록 토큰(Owner만), 오류 추적 클라이언트 키를 읽어 "
                                        "설치 키 지문(HMAC)만 저장하고 값은 저장하지 않습니다. 찾은 키와 같은 값인지 견줘 활성·비활성을 "
                                        "판정합니다."}],
            "types": [
                _type("group_access_token", "Group access tokens", "그룹 액세스 토큰", "group_tokens_read", _ACCESS_SUPPORT,
                      _ACCESS_REASONS),
                _type("project_access_token", "Project access tokens", "프로젝트 액세스 토큰", "project_tokens_read",
                      _ACCESS_SUPPORT, _ACCESS_REASONS),
                _type("group_deploy_token", "Group deploy tokens", "그룹 배포 토큰", "deploy_tokens_read", _DEPLOY_SUPPORT,
                      _DEPLOY_REASONS),
                _type("project_deploy_token", "Project deploy tokens", "프로젝트 배포 토큰", "deploy_tokens_read",
                      _DEPLOY_SUPPORT, _DEPLOY_REASONS),
                _type("enterprise_personal_access_token", "Enterprise users' personal access token metadata", "회사 계정 PAT 현황",
                      "enterprise_tokens_read", _PERSONAL_SUPPORT, _PERSONAL_REASONS, editions=["cloud"]),
                _type("enterprise_ssh_key", "Enterprise users' registered SSH public keys", "회사 계정 SSH 공개키 현황", "enterprise_tokens_read",
                      _SSH_SUPPORT, _SSH_REASONS, editions=["cloud"], role="public")]}},
    "auth_methods": [
        {"id": "collect_token",
         "label": "GitLab collection PAT", "label_ko": "GitLab 수집 PAT", "renewal": "EXPIRES",
         "purposes": ["inventory", "exposure"], "fields": [_TOKEN_FIELD],
         "auth_first": {"context": ["host", "insecure_http"]}},
        # OAuth 앱(승인한 사람의 권한으로 읽는다): 앱 Secret은 봉인 역할 secret, 교환·갱신한 접근·갱신 토큰 한 쌍은 역할 credential.
        # 앱 ID는 비밀이 아니라 대상의 auth에 둔다. 승인·교환은 연결 설정 세션의 oauth-start·oauth-complete와 작업자(oauth_engine)
        {"id": OAUTH_METHOD, "label": "OAuth application (reads with the approving user's access)",
         "label_ko": "OAuth 앱(승인한 사람의 권한으로 읽는다)", "renewal": "AUTOMATIC",
         "purposes": ["inventory", "exposure"],
         "fields": [{"name": "application_id", "label": "Application ID", "label_ko": "애플리케이션 ID", "kind": "text",
                     "public": True},
                    {"name": "secret", "label": "Secret", "label_ko": "시크릿", "kind": "secret", "secret": True}],
         "auth_first": {"context": ["host", "insecure_http"]},
         "oauth": {"scopes": [SCOPE], "redirect_path": OAUTH_RETURN_PATH}}],
}]


class OnboardingValueError(ValueError):
    """온보딩 입력을 받아들일 수 없음(오류 코드)"""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _address(edition, values) -> dict:
    """
    판의 GitLab 주소: GitLab.com은 고정, 자체 운영은 입력한 주소(포트·하위 경로·IP 가능 — address_engine.parse). 평문 http는
    insecure_http 체크가 있어야 하고(http:// 주소, 또는 scheme 없이 적은 주소에 체크) 대상에 insecure_http 참으로 남는다

    Returns:
        dict: {"host": 주소} (평문이면 "insecure_http": True도), 틀리면 OnboardingValueError(GITLAB_HOST_INVALID·
            GITLAB_PLAIN_HTTP_UNCONFIRMED)
    """
    if edition == "cloud":
        return {"host": SAAS_HOST}
    given, confirmed = str(values.get("host", "")).strip(), values.get("insecure_http") is True
    try:
        # scheme 없이 적고 체크했으면 http 주소다(찾은 그룹의 대상도 이 꼴로 다시 검사된다 — 기본 포트도 http의 80)
        host, plain = address.parse(given if "://" in given or not confirmed else "http://" + given)
    except ValueError:
        raise OnboardingValueError("GITLAB_HOST_INVALID") from None
    if plain and not confirmed:
        raise OnboardingValueError("GITLAB_PLAIN_HTTP_UNCONFIRMED")
    return {"host": host, **({"insecure_http": True} if plain else {})}


def target(provider, edition, values):
    """
    GitLab 호스트와 최상위 그룹 경로를 검사해 연결 대상으로 만듦

    Args:
        provider: SaaS·클라우드
        edition: 판 (cloud는 gitlab.com, self_managed는 입력한 호스트)
        values: 입력 값 (host·group)

    Returns:
        dict: {"host": 주소, "group": 그룹 경로}(평문 http면 "insecure_http": True도), 틀리면 OnboardingValueError(
            GITLAB_GROUP_INVALID·GITLAB_HOST_INVALID·GITLAB_PLAIN_HTTP_UNCONFIRMED)

    Examples:
        ("gitlab", "cloud", {"group": "/acme/"}) -> {"host": "gitlab.com", "group": "acme"}
    """
    group = values.get("group", "").strip().strip("/")
    if not _GROUP.fullmatch(group):
        raise OnboardingValueError("GITLAB_GROUP_INVALID")
    return {**_address(edition, values), "group": group}


def auth_context(provider, edition, values):
    """
    인증 전 맥락: 주소 하나(최상위 그룹은 인증 뒤에 찾는다 — discover)

    Returns:
        dict: {"host": 주소}(평문 http면 "insecure_http": True도)
    """
    return _address(edition, values)


def credential(provider, method, fields):
    """
    입력한 수집 토큰의 모양을 검사해 연결 자격증명으로 만듦

    Args:
        provider: SaaS·클라우드
        method: 인증 방식 (collect_token, oauth_user)
        fields: 입력 필드 (token, 또는 application_id·secret)

    Returns:
        dict: {"credential": {"token"}}, OAuth 앱이면 {"secret": {"secret"}}(토큰은 승인 뒤 작업자가 교환해 credential에 봉인한다).
            모양이 틀리면 OnboardingValueError(GITLAB_TOKEN_INVALID·GITLAB_OAUTH_APP_INVALID)
    """
    if method == OAUTH_METHOD:
        secret = fields.get("secret", "")
        if not _APPLICATION_ID.fullmatch(fields.get("application_id", "").strip()) or not _APP_SECRET.fullmatch(secret):
            raise OnboardingValueError("GITLAB_OAUTH_APP_INVALID")
        return {"secret": {"secret": secret}}
    token = fields.get("token", "").strip()
    if not _TOKEN.fullmatch(token):
        raise OnboardingValueError("GITLAB_TOKEN_INVALID")
    return {"credential": {"token": token}}


def _get(client, connection, secrets, path, params=None, *, collect=False) -> tuple:
    """
    읽기 호출 하나의 (상태, 상세 코드, 응답): 200은 GRANTED, 401·403은 MISSING, 그 밖은 NOT_REPORTED, 전송 실패는 ERROR(코드만).
    토큰은 연결의 수집 토큰(역할 credential) 하나다. collect가 참이면 발급 목록·노출 검사 쪽 목록(collect_call_engine), 아니면
    연결 설정 쪽 목록(read_call_engine)

    Raises:
        ReadCallError: 목록 밖의 호출(코드의 잘못이라 삼키지 않는다)
    """
    sender = collect_call.send if collect else read_call.send
    try:
        response = sender(client, "GET", address.origin(connection["target"]) + "/api/v4", _token(secrets), path,
                          params=params)
    except read_call.ReadCallError:
        raise
    except Exception as exc:  # 전송 실패는 오류 문구가 아니라 코드로만 남긴다(문구에 주소가 실릴 수 있다)
        logger.debug("_get: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return "ERROR", getattr(exc, "code", None) or _transport_code(exc, connection["target"]["host"]), None
    code = response.status_code
    if code == 200:
        return "GRANTED", None, response
    if 300 <= code < 400:  # 다른 주소로 넘김(로그인 앞단·http→https 등) — 따라가지 않는다(토큰을 다른 출처로 보내지 않는다)
        return "NOT_REPORTED", "GITLAB_REDIRECTED", response
    if code in REFUSED:
        return "MISSING", f"HTTP_{code}", response
    return "NOT_REPORTED", f"HTTP_{code}", response


def _transport_code(exc, host: str = "") -> str:
    """
    전송 실패의 코드: 서버 인증서를 믿지 못함(GITLAB_TLS_UNTRUSTED — 회사 CA를 넣을 일), 이름을 찾지 못함(GITLAB_HOST_NAME_UNRESOLVED —
    사내 DNS·컨테이너 DNS를 볼 일), 주소가 CreMore 자신(GITLAB_HOST_LOOPBACK — 127.0.0.1·localhost는 컨테이너 자신이다), 닿지 않음
    (GIT_HOST_UNREACHABLE — 연결 거절·연결 시간 초과), 응답이 늦음(GITLAB_TIMEOUT — 연결은 됐는데 답이 제때 오지 않았다: 서버
    부하·프록시), 그 밖(REQUEST_FAILED). 실제 GitLab에서 모두 "요청이 실패했습니다. 잠시 뒤 다시"였다(응답이 10~20초로 늦은 서버도)

    Args:
        exc: 전송 예외
        host: 연결 대상의 주소(address_engine 꼴)
    """
    seen = exc
    for _ in range(8):
        if seen is None:
            break
        if isinstance(seen, ssl.SSLCertVerificationError):
            return "GITLAB_TLS_UNTRUSTED"
        if isinstance(seen, socket.gaierror):
            return "GITLAB_HOST_NAME_UNRESOLVED"
        seen = seen.__cause__ or seen.__context__
    name = type(exc).__name__
    if name in ("ConnectError", "ConnectTimeout"):
        return "GITLAB_HOST_LOOPBACK" if host and _loopback(address.hostname(host)[0]) else "GIT_HOST_UNREACHABLE"
    return "GITLAB_TIMEOUT" if name in ("ReadTimeout", "WriteTimeout") else "REQUEST_FAILED"


def _loopback(name: str) -> bool:
    """이 컨테이너 자신을 가리키는 이름(localhost)·주소(127.0.0.0/8·::1)인가"""
    if name == "localhost" or name.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(name).is_loopback
    except ValueError:
        return False


def _token(secrets):
    """
    연결의 토큰: 수집 토큰(역할 credential의 token), OAuth 앱이면 작업자가 열 때 바꿔 둔 접근 토큰(oauth_engine.AccessToken —
    역할 credential, 고치는 세션처럼 credential이 없으면 역할 secret 쪽 — gitlab_oauth_service.TokenResolver)
    """
    opened = secrets.get("credential") or secrets.get("secret") or {}
    return opened.get("token") or ""


def _oauth(connection) -> bool:
    return connection.get("auth_method") == OAUTH_METHOD


def _group_path(connection) -> str:
    return "/groups/" + urllib.parse.quote(connection["target"]["group"], safe="")


def _body(result) -> dict | None:
    """GRANTED 응답의 JSON 객체(아니면 None)"""
    body = json_body(result[2]) if result[0] == "GRANTED" else None
    return body if isinstance(body, dict) else None


def _id(value) -> bool:
    """GitLab 숫자 ID(bool 아님, 1 이상)"""
    return type(value) is int and value > 0


def _version(client, connection, secrets) -> tuple[int, int] | None:
    """GitLab 판(GET /version의 주·부 번호). 읽지 못하면 None — 막지 않는다(권한·응답 모양)"""
    found = re.match(r"(\d{1,4})\.(\d{1,4})\.", str((_body(_get(client, connection, secrets, "/version")) or {}).get("version")))
    return (int(found[1]), int(found[2])) if found else None


def authenticate(connection, secrets, context):
    """
    판을 읽고(GET /version) 수집 토큰 자신을 읽어 봄 — GET /personal_access_tokens/self, 그 API가 없는 15.5 미만은 GET /user(그룹은 인증
    뒤에 찾는다). 판이 GITLAB_MIN_VERSION 미만이면 MISSING GITLAB_VERSION_UNSUPPORTED, 판을 읽지 못하면 막지 않는다. 토큰 읽기가
    404면 그 주소에 GitLab API가 없다(GITLAB_API_NOT_FOUND — 하위 경로를 빠뜨린 주소 등)

    Args:
        connection: SaaS·클라우드 연결 (target.host)
        secrets: 연결 비밀 (credential.token)
        context: 온보딩 맥락 (http_client)

    Returns:
        dict: {"status": "GRANTED", "subject": "<호스트>"}, 아니면 그 상태와 detail(본문이 토큰이 아니면 MALFORMED_RESPONSE)
    """
    client = context.http_client()
    try:
        version = _version(client, connection, secrets)
        if version is not None and version < GITLAB_MIN_VERSION:
            return {"permission": "authentication", "status": "MISSING", "detail": "GITLAB_VERSION_UNSUPPORTED"}
        # OAuth 접근 토큰은 개인 액세스 토큰이 아니라 토큰 자신 읽기가 맞지 않는다 — 승인한 사용자(GET /user)를 읽는다
        old = version is not None and version < SELF_TOKEN_VERSION or _oauth(connection)
        result = _get(client, connection, secrets, "/user" if old else "/personal_access_tokens/self")
        if result[1] == "HTTP_404":  # 그 주소에 GitLab API가 없다 — 하위 경로(relative URL root)를 빠뜨림 등
            result = ("NOT_REPORTED", "GITLAB_API_NOT_FOUND", result[2])
        answer = item("authentication", result)
        if result[0] == "GRANTED" and not _id((_body(result) or {}).get("id")):
            return {"status": "ERROR", "detail": "MALFORMED_RESPONSE"}
        if result[0] == "GRANTED":
            answer["subject"] = connection["target"]["host"]
        return answer
    finally:
        client.close()


def discover(connection, secrets, context):
    """
    수집 토큰이 보는 최상위 그룹을 한 쪽씩 찾음 (GET /groups?top_level_only — GitLab.com은 그 계정이 초대된 그룹, 자체 운영 관리자는
    모든 최상위 그룹). 고른 그룹마다 연결 대상 하나다

    Args:
        connection: 초안 연결 (target.host, discovery_cursor는 다음 쪽 번호)
        secrets: 풀린 자격증명
        context: 점검 맥락

    Returns:
        tuple: (대상 목록, 'COMPLETE' 또는 'PARTIAL', 다음 쪽 번호 또는 None)

    Raises:
        OnboardingValueError: GITLAB_GROUPS_UNAVAILABLE(목록을 읽지 못함)·GITLAB_GROUPS_INVALID·GITLAB_GROUPS_LIMIT·
            GITLAB_NO_TOP_LEVEL_GROUPS(첫 쪽이 비었다 — 서비스 계정을 최상위 그룹에 초대하지 않았다)
    """
    page = connection.get("discovery_cursor") or 1
    if type(page) is not int or not 1 <= page <= DISCOVERY_PAGES_MAX:
        raise OnboardingValueError("GITLAB_GROUPS_INVALID")
    client = context.http_client()
    try:
        result = _get(client, connection, secrets, "/groups",
                      {"top_level_only": "true", "order_by": "path", "sort": "asc", "per_page": DISCOVERY_PAGE, "page": page})
        if result[0] != "GRANTED":
            raise OnboardingValueError("GITLAB_GROUPS_UNAVAILABLE")
        rows = json_body(result[2])
        if not isinstance(rows, list) or len(rows) > DISCOVERY_PAGE or any(not isinstance(row, dict) for row in rows):
            raise OnboardingValueError("GITLAB_GROUPS_INVALID")
        host = {} if connection["edition"] == "cloud" else {
            k: v for k, v in connection["target"].items() if k in ("host", "insecure_http")}
        roots = [{"label": row["full_path"], "target": {"group": row["full_path"], **host}} for row in rows
                 if isinstance(row.get("full_path"), str) and _GROUP.fullmatch(row["full_path"])]
        more = len(rows) == DISCOVERY_PAGE
        if more and page >= DISCOVERY_PAGES_MAX:
            raise OnboardingValueError("GITLAB_GROUPS_LIMIT")
        if page == 1 and not rows:
            raise OnboardingValueError("GITLAB_NO_TOP_LEVEL_GROUPS")
        return roots, "PARTIAL" if more else "COMPLETE", page + 1 if more else None
    finally:
        client.close()


_INVENTORY = ("group_tokens_read", "project_tokens_read", "deploy_tokens_read")


def feature_plan(purpose, plan, options):
    """
    기능 고르기를 발급 목록 계획에 적용한다: 감사 로그 수집을 골랐으면 audit, 발급 목록 없이 감사만이면 audit_only

    Args:
        purpose: 용도
        plan: 그 용도의 계획
        options: {켜진 기능 ID: 선택}

    Returns:
        dict: 발급 목록 용도면 audit·audit_only를 정한 계획, 다른 용도는 그대로

    Examples:
        feature_plan("inventory", {}, {"audit": {}}) -> {"audit": True, "audit_only": True}
    """
    if purpose != "inventory" or (plan is not None and not isinstance(plan, dict)):
        return plan
    return {**(plan or {}), "audit": "audit" in options, "audit_only": "inventory" not in options}


def reads(plan) -> tuple[bool, bool]:
    """
    발급 목록 계획이 읽는 것: (토큰 목록, 감사 이벤트). 감사만(audit_only)은 감사를 켠 것이다. audit 칸이 없는 저장된 계획은 감사도
    읽는다(AUDIT_BY_DEFAULT — 발급 목록 수집의 하위 수집이 감사를 함께 읽는다. 기능 고르기는
    늘 적는다 — feature_plan)

    Examples:
        reads({}) -> (True, True); reads({"audit": False}) -> (True, False); reads({"audit_only": True}) -> (False, True)
    """
    only = (plan or {}).get("audit_only") is True
    return not only, only or (plan or {}).get("audit", AUDIT_BY_DEFAULT) is True


def _plan_of(connection, purpose) -> dict:
    """권한 확인이 볼 계획: 이번 확인이 요청한 것, 없으면 저장된 것"""
    checks, plans = connection.get("checks") or {}, connection.get("plans") or {}
    return (checks.get("requested_plans") or {}).get(purpose, plans.get(purpose)) or {}


def _items(connection, purpose) -> tuple:
    """그룹 읽기·요금제 뒤에 그 용도가 내는 권한 항목 이름(발급 목록 용도는 계획이 읽는 것만)"""
    if purpose == "exposure":
        return ("repository_read",)
    lists, audit = reads(_plan_of(connection, purpose))
    return (*(_INVENTORY if lists else ()), *(("enterprise_tokens_read",) if lists and connection["edition"] == "cloud" else ()),
            *(("audit_events_read",) if audit else ()))


def check(connection, purpose, secrets, context):
    """
    최상위 그룹 하나의 권한 확인: 그룹 읽기(group_read), 요금제(plan), 그리고 용도의 항목 — exposure는 저장소 읽기(repository_read),
    inventory는 계획이 읽는 것(reads): 토큰 목록 셋·회사 계정 목록(GitLab.com), 감사 로그를 골랐으면 감사 이벤트

    토큰 scope를 읽었고 read_api·api가 없으면 목록이 읽혀도 용도의 항목 모두 MISSING GITLAB_COLLECT_SCOPE_INSUFFICIENT(역할이 scope를
    넘지 못한다), NEEDED_SCOPES 밖의 것이 있으면 group_read에 경고 detail을 붙인다(상태는 GRANTED 그대로 — 넓은 토큰은 받되 경고한다).
    scope를 읽지 못하면 경고를 붙이지 않는다(경고가 없다는 것이 토큰이 좁다는 뜻은 아니다). 그룹이 거절되면 나머지는 확인하지 못함

    Args:
        connection: SaaS·클라우드 연결 (target.host·group, edition)
        purpose: 용도 (inventory·exposure)
        secrets: 연결 비밀 (credential)
        context: 온보딩 맥락

    Returns:
        list[dict]: 권한 확인 항목
    """
    if purpose not in ("inventory", "exposure"):
        raise OnboardingValueError("GITLAB_PURPOSE_INVALID")
    after = _items(connection, purpose)
    client = context.http_client()
    try:
        group = _get(client, connection, secrets, _group_path(connection))
        head = item("group_read", group)
        if group[0] != "GRANTED":
            return [head, *({"permission": name, "status": "NOT_REPORTED", "detail": group[1]} for name in ("plan", *after))]
        gid = (_body(group) or {}).get("id")
        if not _id(gid):
            raise OnboardingValueError("MALFORMED_RESPONSE")  # 모든 항목이 확인 실패가 된다
        plan = _plan(client, connection, secrets, gid)
        out = [head, plan]
        # OAuth 앱은 승인 주소가 범위를 read_api로 고정했다(토큰 자신 읽기가 없다 — scope 검사·경고를 하지 않는다)
        scopes = None if _oauth(connection) else (
            _body(_get(client, connection, secrets, "/personal_access_tokens/self")) or {}).get("scopes")
        named = {s for s in scopes if isinstance(s, str)} if isinstance(scopes, list) else None
        if named is not None and not named & ENOUGH_SCOPES:
            return [*out, *({"permission": name, "status": "MISSING", "detail": "GITLAB_COLLECT_SCOPE_INSUFFICIENT"} for name in after)]
        if named and named - NEEDED_SCOPES:
            head["detail"] = "GITLAB_SCOPE_BROADER_THAN_NEEDED"
        free = plan.get("subject") in BELOW_PREMIUM
        if purpose == "exposure":
            return [*out, _exposure_check(client, connection, secrets, gid)]
        return [*out, *_inventory_check(client, connection, secrets, gid, free, *reads(_plan_of(connection, purpose)))]
    finally:
        client.close()


def _plan(client, connection, secrets, gid) -> dict:
    """
    요금제 항목: GitLab.com은 최상위 그룹의 namespace plan, 자체 운영은 license plan(관리자·EE만), 그것을 읽지 못하면 판 응답
    (GET /version — 19.6부터 plan, CE는 enterprise false라 free). 알아본 요금제(Premium 미만 Free 포함)면 GRANTED
    (subject = 요금제 — 그 요금제에 없는 기능은 각 항목이 가린다), 값이 없거나 읽지 못하면 NOT_APPLICABLE GITLAB_PLAN_UNREADABLE(막지
    않는다 — 요금제가 Owner·관리자에게만 보일 수 있다)
    """
    result = _get(client, connection, secrets, f"/namespaces/{gid}" if connection["edition"] == "cloud" else "/license")
    plan = (_body(result) or {}).get("plan")
    if not isinstance(plan, str) and connection["edition"] != "cloud":
        version = _body(_get(client, connection, secrets, "/version")) or {}
        plan = version.get("plan") if isinstance(version.get("plan"), str) else "free" if version.get("enterprise") is False else None
    plan = plan.strip().lower() if isinstance(plan, str) else None
    if plan in BELOW_PREMIUM or plan and _PAID.search(plan):
        return {"permission": "plan", "status": "GRANTED", "subject": plan[:40]}
    return {"permission": "plan", "status": "NOT_APPLICABLE", "detail": "GITLAB_PLAN_UNREADABLE"}


def _first_project(client, connection, secrets, gid, *, with_files=False):
    """
    그룹(하위 그룹 포함)의 첫 프로젝트 ID, 또는 (상태, detail) — 프로젝트가 없으면 NOT_APPLICABLE GITLAB_GROUP_HAS_NO_PROJECTS.
    with_files면 저장소가 빈 프로젝트(empty_repo — 트리가 404라 권한과 상관없이 거절로 보인다)를 건너뛰고 첫 쪽(EXPOSURE_PROBE_PROJECTS개)이
    모두 비었으면 NOT_APPLICABLE GITLAB_GROUP_REPOSITORIES_EMPTY
    """
    params = ({"per_page": EXPOSURE_PROBE_PROJECTS, "include_subgroups": "true"} if with_files
              else {"per_page": 1, "include_subgroups": "true", "simple": "true"})
    projects = _get(client, connection, secrets, f"/groups/{gid}/projects", params, collect=True)
    first = json_body(projects[2]) if projects[0] == "GRANTED" else None
    if not isinstance(first, list):
        return (projects[0], projects[1]) if projects[0] != "GRANTED" else ("ERROR", "MALFORMED_RESPONSE")
    if not first:
        # 부를 프로젝트가 없다: 막지 않지만 그 프로젝트 권한을 확인했다고 하지 않는다
        return "NOT_APPLICABLE", "GITLAB_GROUP_HAS_NO_PROJECTS"
    if with_files:
        first = [row for row in first if not (isinstance(row, dict) and row.get("empty_repo") is True)]
        if not first:
            return "NOT_APPLICABLE", "GITLAB_GROUP_REPOSITORIES_EMPTY"
    if not isinstance(first[0], dict) or not _id(first[0].get("id")):
        return "ERROR", "MALFORMED_RESPONSE"
    return first[0]["id"]


def _inventory_check(client, connection, secrets, gid, free=False, lists=True, audit=False):
    """
    발급 목록 용도의 권한 확인. 토큰 목록(lists): 그룹 액세스 토큰 목록, 프로젝트 액세스 토큰 목록(그룹의 첫 프로젝트 하나로), 그룹 배포
    토큰 목록(각각 한 쪽 한 행), GitLab.com은 회사 계정의 개인 액세스 토큰 목록(enterprise_tokens_read — 일부만 막는다). 감사 로그(audit):
    그룹 감사 이벤트 한 쪽(_audit_check — 그룹 액세스 토큰 목록이 Owner의 근거라 감사만이어도 그 목록은 읽되 항목으로 내지 않는다).
    Premium 미만(free)이면 그 요금제에 없는 것은 부르지 않는다: GitLab.com의 회사 계정 목록과 그룹·프로젝트 액세스 토큰 목록은
    NOT_APPLICABLE PREMIUM_FEATURE(배포 토큰은 어느 요금제에나 있어 그대로 확인한다), 고른 감사 로그는 NOT_APPLICABLE AUDIT_UNAVAILABLE

    Returns:
        list[dict]: (group_tokens_read·project_tokens_read·deploy_tokens_read·(enterprise_tokens_read))·(audit_events_read) 항목
    """
    one, cloud = {"per_page": 1}, connection["edition"] == "cloud"

    def absent(name):
        return {"permission": name, "status": "NOT_APPLICABLE", "detail": PREMIUM_FEATURE}

    out = []
    if free and cloud:  # GitLab.com Free에는 그룹·프로젝트 액세스 토큰이 없다
        head = absent("group_tokens_read")
    elif lists or (audit and not free):
        head = item("group_tokens_read", _get(client, connection, secrets, f"/groups/{gid}/access_tokens", one, collect=True))
        # 그룹을 읽은 토큰(인증은 된다)에 GitLab은 역할이 모자란 토큰 목록을 401로 답한다(CE 19.6 실측 — Reporter의 access_tokens) —
        # "인증 만료"가 아니라 역할 부족이다
        if head["status"] == "MISSING" and head.get("detail") == "HTTP_401":
            head["detail"] = "GITLAB_ROLE_INSUFFICIENT"
    if lists:
        if free and cloud:
            project = absent("project_tokens_read")
        else:
            first = _first_project(client, connection, secrets, gid)
            project = (item("project_tokens_read", _get(client, connection, secrets, f"/projects/{first}/access_tokens", one,
                                                        collect=True))
                       if type(first) is int else {"permission": "project_tokens_read", "status": first[0], "detail": first[1]})
            if project["status"] == "MISSING" and project.get("detail") == "HTTP_401":
                project["detail"] = "GITLAB_ROLE_INSUFFICIENT"
        out += [head, project,
                item("deploy_tokens_read", _get(client, connection, secrets, f"/groups/{gid}/deploy_tokens", one, collect=True))]
        if cloud:
            out.append(absent("enterprise_tokens_read") if free else item(
                "enterprise_tokens_read", _get(client, connection, secrets, f"/groups/{gid}/manage/personal_access_tokens", one,
                                               collect=True)))
    if audit:
        out.append({"permission": "audit_events_read", "status": "NOT_APPLICABLE", "detail": AUDIT_UNAVAILABLE} if free
                   else _audit_check(client, connection, secrets, gid, head))
    return out


def _audit_check(client, connection, secrets, gid, head) -> dict:
    """
    감사 이벤트 한 쪽을 실제로 읽어 본 audit_events_read 항목(일부만 막는 권한 — 발급 목록은 막지 않는다)

    거절·없음의 까닭은 발급 목록 수집기와 같은 분류(collect_call_engine.audit_refusal)로 나눈다 — 이 확인에서 알 수 있는 응답·연결
    정보로만(상태 코드 하나로 요금제나 역할을 단정하지 않는다):
    - 인증 실패(MISSING GITLAB_AUDIT_EVENTS_AUTH_FAILED): 401 — 그 API의 인증이 거절됐다(연결 전체의 기능을 거두지 않는다)
    - 권한·정책 거절(MISSING GITLAB_AUDIT_EVENTS_ACCESS_DENIED): 그룹 토큰 목록도 거절된(Owner가 아니라는 근거가 같은 확인 안에 있는)
      토큰의 403
    - 원인 미확인(NOT_REPORTED GITLAB_AUDIT_EVENTS_UNCONFIRMED): 그 밖의 403(Owner로 확인됐거나 그룹 토큰 목록을 읽지 못해 모름)과 404.
      429·5xx는 확인하지 못한 답(NOT_REPORTED HTTP_<상태>) — 권한 부족으로 알리지 않는다
    200이어도 그룹 토큰 목록이 읽히지 않은 토큰(Owner로 확인되지 않음)이면 자기 활동만 보이는 응답일 수 있어 그룹 전체 범위로 보지
    않는다(NOT_REPORTED GITLAB_AUDIT_GROUP_SCOPE_UNCONFIRMED). 어느 쪽이든 감사 기능의 준비 상태에만 남고 발급 목록은 그대로다
    """
    audit = _get(client, connection, secrets, f"/groups/{gid}/audit_events", {"per_page": 1}, collect=True)
    owner = True if head["status"] == "GRANTED" else False if head["status"] == "MISSING" else None
    if audit[0] == "GRANTED" and owner is not True:
        return {"permission": "audit_events_read", "status": "NOT_REPORTED", "detail": "GITLAB_AUDIT_GROUP_SCOPE_UNCONFIRMED"}
    code = int(audit[1][5:]) if isinstance(audit[1], str) and audit[1].startswith("HTTP_") and audit[1][5:].isdecimal() else None
    refused = collect_call.audit_refusal(code, owner) if code is not None else None
    if refused:
        status = "NOT_REPORTED" if refused == collect_call.AUDIT_UNCONFIRMED else "MISSING"
        return {"permission": "audit_events_read", "status": status, "detail": refused}
    return item("audit_events_read", audit)


def _exposure_check(client, connection, secrets, gid) -> dict:
    """
    노출 검사의 권한 확인 한 항목: 그룹의 첫 프로젝트 하나의 저장소 트리 한 쪽. 프로젝트가 없으면 부를 대상이 없어 확인하지 못한 것
    (NOT_APPLICABLE GITLAB_GROUP_HAS_NO_PROJECTS)

    Returns:
        dict: repository_read 항목
    """
    first = _first_project(client, connection, secrets, gid, with_files=True)
    if type(first) is not int:
        return {"permission": "repository_read", "status": first[0], "detail": first[1]}
    tree = item("repository_read", _get(client, connection, secrets, f"/projects/{first}/repository/tree", {"per_page": 1},
                                        collect=True))
    # 그룹과 프로젝트는 보이는데 저장소가 403이면 그 그룹에서 토큰 주인의 역할이 모자란 것이다: Guest는 비공개 프로젝트의 코드를
    # 읽지 못한다(Reporter 이상 — https://docs.gitlab.com/user/permissions/ "View project code")
    if tree["status"] == "MISSING" and tree.get("detail") == "HTTP_403":
        return {**tree, "detail": "GITLAB_REPOSITORY_ROLE_INSUFFICIENT"}
    return tree


def inventory_spec(connection, plan):
    """
    발급 목록 용도의 수집 설정(하위 수집 하나): 계획이 읽는 것(reads)만 — 토큰 목록(그룹·프로젝트 액세스 토큰, 배포 토큰, 회사 계정의
    토큰·SSH 키 — GitLab.com)과 감사 로그를 골랐으면 토큰 감사 이벤트. 능력(capabilities)은 그 둘을 그대로 따르고, 감사를 끈 설정도
    include_audit_events를 거짓으로 적는다(켰던 수집이 바뀐 것만 받는다 — 빠진 칸은 저장된 값이 남는다). 주기는 둘이 같다

    Args:
        connection: SaaS·클라우드 연결 (target.host·group, edition)
        plan: 계획 (schedule_minutes·audit_days·audit·audit_only·value_read — 토큰 값 읽기 승인, 토큰 목록과 함께만)

    Returns:
        dict: schema 2 수집 설정
    """
    host, group = connection["target"]["host"], connection["target"]["group"]
    lists, audit = reads(plan)
    values = lists and (plan or {}).get("value_read") is True
    return {"schema_version": 2, "provider": "gitlab", "name": f"GitLab · {host}/{group} · {'tokens' if lists else 'audit'}",
            "origin": address.origin(connection["target"]), "edition": connection["edition"],
            "scopes": [{"kind": "group", "id": group}],
            "capabilities": [*(["inventory"] if lists else []), *(["audit"] if audit else []),
                             *(["issuer_value"] if values else [])],
            "auth_type": "bearer",
            # 토큰 값 읽기를 켠 연결만 칸을 싣는다(끈 연결의 저장된 수집 설정은 그대로)
            "options": {"mode": "inventory", "include_audit_events": audit, **({"include_values": True} if values else {}),
                        **({"audit_lookback_days": plan.get("audit_days", AUDIT_DEFAULT_DAYS)} if audit else {})},
            "schedule_minutes": plan.get("schedule_minutes", COLLECTION_DEFAULT_MINUTES)}


def children(connection, purpose, plan):
    """
    SaaS·클라우드 연결이 만들 하위 수집(그룹마다 — 토큰은 모두 수집 토큰, 역할 credential): inventory는 발급 목록 수집 하나,
    exposure는 콘텐츠 검사 원천 하나

    OAuth 앱 연결은 하위 수집이 앱 Secret 역할(secret)을 가리킨다: 토큰 쌍(credential)은 쓸 때 갱신돼 바뀌지만 이 봉투는 그대로라
    하위 수집의 참조가 연결과 늘 같다. 접근 토큰은 작업자가 이 봉투를 열 때 소유 연결에서 꺼낸다(gitlab_oauth_service.TokenResolver)

    Returns:
        list[dict]: 메타데이터 하위 수집 정의
    """
    role = "secret" if _oauth(connection) else "credential"
    if purpose == "exposure":
        host, group = connection["target"]["host"], connection["target"]["group"]
        options = source_option.options_from_plan(plan)
        plain = {"insecure_http": True} if connection["target"].get("insecure_http") is True else {}
        return [{"kind": "content", "purpose": purpose, "source_type": "gitlab", "name": f"GitLab · {host}/{group}",
                 "config": {"host": host, "group": group, **plain, **({"options": options} if options else {})},
                 "secret_slots": {"secret_ref": role}}]
    if purpose == "inventory":
        return [{"kind": "metadata", "purpose": purpose, "spec": inventory_spec(connection, plan),
                 "secret_slots": {"token": role}}]
    raise OnboardingValueError("GITLAB_PURPOSE_INVALID")
