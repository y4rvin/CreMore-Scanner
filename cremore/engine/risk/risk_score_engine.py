"""
조건 규칙과 점수로 정하는 설명 가능한 위험 모델

1. 사실을 네 요소의 하위 범주로 판정하고 판정마다 근거를 남긴다: 유효성(활성·인증 실패·비활성·확인 실패), 노출 위치,
   권한 범위, 자격증명 유형
2. 총점: 요소마다 가중치 × 그 하위 범주의 반영 비율(%) ÷ 100을 더한다(0~100점, 소수 첫째 자리). 등급 기준 점수로 등급
3. 회사가 고른 판정 방식 하나로 등급을 정한다: 점수로(총점의 등급) 또는 조건 규칙으로(위에서부터 처음 맞는 규칙 하나 —
   방화벽처럼 낮추는 규칙도 된다, 맞는 규칙이 없으면 기본 등급)
4. 빠진 근거와 신뢰도를 따로 보고한다

모르는 정보는 그 요소의 "확인 실패"로 판정한다(측정된 위험처럼 읽히는 값도, 안전처럼 읽히는 값도 아니다).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field, fields

POLICY_VERSION = "cremore-explainable-risk-v14"
SCHEMA_VERSION = 1

# 검증 상태
VALID = "valid"
INVALID = "invalid"
# 서비스가 꺼짐·폐기·삭제를 명시했다(인증 실패와 따로 — 비활성)
REVOKED = "revoked"
EXPIRED = "expired"
HISTORICAL_VALID = "historical_valid"
HISTORICAL_RESTRICTED = "historical_restricted"
RESTRICTED = "restricted"
UNKNOWN = "unknown"
NOT_ATTEMPTED = "not_attempted"

# 노출 수준(소스 무관)
EXPOSURE_PUBLIC = "public"
EXPOSURE_PUBLIC_INHERITED = "public_inherited"
EXPOSURE_INTERNAL = "internal"
EXPOSURE_UNKNOWN = "unknown"
# 수집기가 남긴 노출 메타데이터 visibility 가운데 조직에 로그인한 누구나 보는 곳(GitLab internal 프로젝트 등)
ORGANIZATION_VISIBILITY = frozenset({"org", "organization", "workspace"})

# 등급과 신뢰도. 규칙·기본 등급은 LEVELS 넷 가운데서 고른다(INFO는 노출 없는 발급 목록 항목의 등급이다)
CRITICAL, HIGH, MEDIUM, LOW, INFO = "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"
LEVELS = (CRITICAL, HIGH, MEDIUM, LOW)
CONF_HIGH, CONF_MEDIUM, CONF_LOW = "high", "medium", "low"

# 요소와 하위 범주(화면 순서). 규칙은 요소마다 고른 하위 범주 묶음이고, 비면 조건 없음(무엇이든 맞음)이다
CONDITIONS = {
    "validity": ("active", "auth_failed", "inactive", "unverified"),
    "exposure": ("public", "organization", "private", "unknown"),
    "privilege": ("admin", "write", "read", "unknown"),
    "credential_kind": ("cloud", "source", "private_key", "database", "payment", "custom", "saas", "other",
                        "identifier_only"),
}
MAX_RULES = 50
# 판정 방식(둘 중 하나): 점수로, 조건 규칙으로
SCORE, RULES = "score", "rules"
MODES = (SCORE, RULES)
# 판정 방식이 넷이던 판의 저장 값: 조건 규칙 먼저·둘 중 높은 등급은 조건 규칙으로 읽는다(기본 규칙의 마지막 줄
# "조건 없음 → 보통"이 받쳐 조건 규칙 먼저와 같은 등급)
OLD_MODES = {"rules_then_score": RULES, "higher": RULES}
# 등급 기준 점수의 칸(그 점수 이상이면 그 등급, 보통 기준 밑은 낮음)
THRESHOLDS = ("critical", "high", "medium")
# 등급이 어떻게 정해졌는지(Result.basis): 처음 맞는 조건 규칙, 점수, 조건 규칙으로인데 맞는 규칙이 없어 기본 등급
BASIS_RULE, BASIS_SCORE, BASIS_DEFAULT = "RULE", "SCORE", "DEFAULT"

# 유효성: 발급 서비스가 쓸 수 있다고 답한 상태(제한이 붙은 것, 결론 없는 뒤 시도 앞의 마지막 확정 포함)는 활성, 인증만
# 거절한 것은 인증 실패, 꺼짐·폐기·만료를 명시한 것은 비활성, 나머지는 확인 실패
_VALIDITY = {VALID: "active", RESTRICTED: "active", HISTORICAL_VALID: "active", HISTORICAL_RESTRICTED: "active",
             INVALID: "auth_failed", REVOKED: "inactive", EXPIRED: "inactive"}
_VALIDITY_EXPLAIN = {
    VALID: "the provider confirmed the credential was usable at check time",
    RESTRICTED: "the provider accepted the request but policy or SSO restricts its use",
    UNKNOWN: "a transient or ambiguous response left current usability undetermined",
    NOT_ATTEMPTED: "verification was not performed, so current usability is unknown",
    INVALID: "the provider rejected the credential at check time",
    REVOKED: "the provider reported the credential disabled, revoked or deleted",
    EXPIRED: "the expiration returned by the provider has elapsed",
    HISTORICAL_VALID: "last confirmed active; the latest inconclusive attempt does not erase that evidence",
    HISTORICAL_RESTRICTED: "last confirmed restricted; the latest inconclusive attempt does not erase that evidence",
}

# 자격증명 종류: 종류(credential_type) 표가 먼저, 그다음 발급 서비스(provider) 표, 둘 다에 없으면 other
_KINDS_BY_TYPE = {
    # 비밀값 없이 식별자만 드러난 것(키 ID 하나 — 짝인 비밀값과 함께 찾으면 종류가 따로라 여기 들지 않는다)
    "identifier_only": ("AWS_ACCESS_KEY_ID", "NCP_IAM_ACCESS_KEY_ID"),
    "private_key": ("PRIVATE_KEY", "PUTTY_PRIVATE_KEY", "AGE_SECRET_KEY", "KEYSTORE_CONTENT_CANDIDATE",
                    "KEYSTORE_FILE_CANDIDATE"),
    "database": ("DATABASE_PASSWORD", "DB_CONNECTION_STRING", "PLANETSCALE_PASSWORD", "AWS_RDS_AUTH_TOKEN",
                 "AWS_KEYSPACES_PASSWORD"),
    # 클라우드 안의 쓰는 만큼 청구되는 AI·API 키
    "payment": ("GCP_API_KEY", "AZURE_AI_SERVICES_KEY", "AWS_BEDROCK_API_KEY", "AWS_BEDROCK_SHORT_TERM_API_KEY",
                "AWS_AMAZON_BEDROCK_API_KEY_LONG_LIVED", "AWS_AMAZON_BEDROCK_API_KEY_SHORT_LIVED",
                "AWS_CLAUDE_PLATFORM_API_KEY", "AWS_CLAUDE_PLATFORM_SHORT_TERM_API_KEY"),
}
_KINDS_BY_PROVIDER = {
    "cloud": ("aws", "gcp", "azure", "alibaba", "tencent_cloud", "naver_cloud", "nhn_cloud", "yandex", "digitalocean",
              "cloudflare", "heroku", "fastly", "flyio", "netlify", "scalingo", "openshift", "kubernetes", "vault",
              "hashicorp", "pulumi", "doppler", "databricks", "confluent"),
    "source": ("github", "gitlab", "bitbucket", "gitea", "forgejo", "jenkins", "npm", "pypi", "rubygems", "nuget",
               "clojars", "artifactory", "jfrog", "codecov", "droneci", "travisci", "harness", "octopus", "sonar",
               "snyk", "sourcegraph"),
    "database": ("database", "planetscale", "clickhouse"),
    # 회사가 사용자 정의 탐지 규칙으로 등록한 사내 키(규칙마다 다른 유형으로 바꿀 수 있다 — Facts.credential_kind)
    "custom": ("custom",),
    "payment": ("stripe", "tosspayments", "portone", "square", "plaid", "finicity", "gocardless", "flutterwave",
                "coinbase", "kraken", "kucoin", "bittrex", "openai", "anthropic", "google", "cohere", "mistral",
                "groq", "deepseek", "xai", "perplexity", "replicate", "stability", "elevenlabs", "assemblyai",
                "deepgram", "deepl", "baidu", "huggingface"),
    "saas": ("slack", "notion", "okta", "atlassian", "linear", "asana", "airtable", "discord", "microsoft",
             "mattermost", "gitter", "telegram", "intercom", "zendesk", "hubspot", "mailchimp", "sendgrid",
             "sendinblue", "mailgun", "twilio", "messagebird", "solapi", "sendbird", "channel_talk", "braze",
             "onesignal", "dropbox", "typeform", "contentful", "datadog", "grafana", "newrelic", "dynatrace",
             "sentry", "sumologic", "launchdarkly", "postman", "kakao", "naver", "facebook", "twitter", "x"),
}
_KIND_OF_TYPE = {name: kind for kind, names in _KINDS_BY_TYPE.items() for name in names}
_KIND_OF_PROVIDER = {name: kind for kind, names in _KINDS_BY_PROVIDER.items() for name in names}

# 권한 범위: 근거 코드마다 선택지(관리자·전체 / 쓰기 / 읽기·제한적 / 확인 실패)
PRIVILEGE_BY_REASON = {
    "aws_root_principal": "admin",
    "cloud_root_account": "admin",
    "scanner_self_token": "admin",
    "aws_iam_privilege_escalation_allowed": "admin",
    "aws_iam_high_impact_actions_allowed": "admin",  # 삭제·비밀 읽기·코드 변경: 계정 장악과 같은 피해
    "aws_iam_write_actions_allowed": "write",
    "aws_iam_read_only_actions_allowed": "read",
    "aws_iam_no_high_impact_actions_allowed": "read",
    "unrestricted_key_billable_ai_api": "admin",
    "unrestricted_key_any_caller": "write",
    "github_broad_or_admin_scope": "admin",
    "github_write_scope": "write",
    "github_sensitive_scope": "read",
    "github_limited_scope": "read",
    "github_scope_semantics_incomplete": "unknown",
    "provider_admin_or_full_scope": "admin",
    "provider_write_scope": "write",
    "provider_read_scope": "read",
    "provider_scope_semantics_not_implemented": "unknown",
    "privilege_scope_unknown": "unknown",
}

# GitHub scope 등급(플랫폼 자체 scope 표에서)
_GH_BROAD = {"repo", "admin:org", "admin:enterprise", "admin:repo_hook", "site_admin",
             "admin:gpg_key", "admin:public_key", "admin:org_hook", "delete_repo",
             "admin:ssh_signing_key", "workflow"}
_GH_WRITE = {"write:org", "write:packages", "write:discussion", "write:gpg_key",
             "write:public_key", "write:repo_hook"}
_GH_SENSITIVE = {"gist", "notifications", "user", "user:email", "read:org"}
_GH_LIMITED = {"read:user", "read:packages", "read:discussion", "read:gpg_key",
               "read:public_key", "read:repo_hook", "public_repo", "repo:status"}

# GitHub 밖 서비스의 전체 권한 이름(GitLab api·sudo, Fastly global)
_FULL_SCOPES = frozenset({"api", "sudo", "global"})
# 서비스가 알려 준 권한 이름 → 하위 범주(그 서비스 공식 문서의 권한 표). 표에 없는 이름은 낱말로 본다(_word_choice)
_SCOPE_TABLES = {
    # docs.gitlab.com/user/profile/personal_access_tokens/#personal-access-token-scopes
    "gitlab": {"api": "admin", "sudo": "admin", "admin_mode": "admin", "k8s_proxy": "write"},
    # docs.slack.dev/reference/scopes — 옛 client는 사용자 전체 권한, post·incoming-webhook·commands는 글을 올린다
    "slack": {"client": "admin", "post": "write", "incoming-webhook": "write", "commands": "write", "identify": "read",
              "read": "read"},
    # developers.google.com/identity/protocols/oauth2/scopes
    "gcp": {"https://www.googleapis.com/auth/cloud-platform": "admin", "https://mail.google.com/": "admin",
            "https://www.googleapis.com/auth/drive": "admin", "openid": "read", "email": "read", "profile": "read",
            "https://www.googleapis.com/auth/userinfo.email": "read", "https://www.googleapis.com/auth/userinfo.profile": "read"},
    # docs.stripe.com/keys — sk_ 키는 전체 권한
    "stripe": {"full_access": "admin"},
    # learn.microsoft.com/en-us/graph/permissions-reference — 디렉터리·역할·앱 권한을 바꾸면 스스로 권한을 올린다
    "azure": {"Directory.ReadWrite.All": "admin", "RoleManagement.ReadWrite.Directory": "admin",
              "AppRoleAssignment.ReadWrite.All": "admin", "Application.ReadWrite.All": "admin"},
    # developer.hashicorp.com/vault/docs/concepts/policies — root는 모든 권한, default는 자기 토큰만
    "vault": {"root": "admin", "default": "read"},
    # docs.mattermost.com/administration-guide/onboard/delegated-granular-administration.html
    "mattermost": {"system_admin": "admin", "system_manager": "admin", "system_user_manager": "admin",
                   "system_read_only_admin": "read", "system_custom_group_admin": "write",
                   "system_shared_channel_manager": "write", "system_user": "write", "system_guest": "write",
                   "system_post_all": "write", "system_post_all_public": "write", "system_user_access_token": "write"},
}
# 이름이 회사가 붙인 이름표라 낱말로 볼 수 없는 서비스(표에 없으면 확인 실패)
_TABLE_ONLY = frozenset({"vault", "mattermost"})
_ADMIN_WORDS = ("admin", "owner", "full")
_WRITE_WORDS = ("write", "manage", "delete", "create", "edit", "update", "send", "purge", "push")
_READ_WORDS = ("read", "view", "list", "search", "browse", "history")
_RANK = {"unknown": 0, "read": 1, "write": 2, "admin": 3}
# 루트 계정으로 인증된 확인(주인 종류 사실) — Alibaba STS GetCallerIdentity의 IdentityType Account
ROOT_OWNER_KINDS = frozenset({"alibaba_account"})
# 제한 없는 키가 이 API까지 부를 수 있으면 관리자·전체로 본다(Google Gemini — 쓰는 만큼 청구된다)
_BILLED_AI_SCOPE = "generativelanguage.googleapis.com"


@dataclass(frozen=True)
class Rule:
    """조건 규칙 하나: 요소마다 고른 하위 범주(CONDITIONS 순서의 묶음 넷, 빈 묶음은 조건 없음)와 등급"""

    when: tuple
    level: str


# 제품 기본 가중치(점, 합 100)·반영 비율(%)·등급 기준 점수 — 추천값이고 회사가 모두 바꿀 수 있다
DEFAULT_WEIGHTS = {"validity": 40, "exposure": 30, "privilege": 20, "credential_kind": 10}
DEFAULT_RATIOS = {
    "validity": {"active": 100, "auth_failed": 50, "inactive": 0, "unverified": 70},
    "exposure": {"public": 100, "organization": 60, "private": 30, "unknown": 60},
    "privilege": {"admin": 100, "write": 70, "read": 40, "unknown": 60},
    "credential_kind": {"cloud": 100, "source": 90, "private_key": 90, "database": 90, "payment": 90, "custom": 80,
                        "saas": 60, "other": 50, "identifier_only": 0},
}
DEFAULT_THRESHOLDS = {"critical": 80, "high": 60, "medium": 35}


@dataclass(frozen=True)
class Criteria:
    """
    회사의 위험도 기준: 판정 방식, 위에서부터 보는 조건 규칙과 맞는 규칙이 없을 때의 등급(조건 규칙으로일 때),
    요소 가중치(CONDITIONS 순서)·하위 범주 반영 비율(요소마다 CONDITIONS 순서)·등급 기준 점수(THRESHOLDS 순서)
    """

    rules: tuple = ()
    default_level: str = MEDIUM
    mode: str = RULES
    weights: tuple = tuple(DEFAULT_WEIGHTS[name] for name in CONDITIONS)
    ratios: tuple = tuple(tuple(DEFAULT_RATIOS[name][choice] for choice in choices) for name, choices in CONDITIONS.items())
    thresholds: tuple = tuple(DEFAULT_THRESHOLDS[name] for name in THRESHOLDS)


# 제품 기본 기준: 조건 규칙으로. 기본 규칙(위에서부터 처음 맞는 것)의 마지막 줄 "조건 없음 → 보통"이 나머지를 모두
# 받아 판 12(조건 규칙만, 맞는 규칙이 없으면 보통)와 같은 등급을 낸다. 점수 칸(가중치·반영 비율·기준 점수)은 점수로를
# 고를 때 쓴다
DEFAULT_VALUE = {
    "mode": RULES,
    "weights": DEFAULT_WEIGHTS,
    "ratios": DEFAULT_RATIOS,
    "thresholds": DEFAULT_THRESHOLDS,
    "rules": [
        {"when": {"validity": ["active"], "exposure": ["public"]}, "level": CRITICAL},
        {"when": {"validity": ["active"], "privilege": ["admin"]}, "level": CRITICAL},
        {"when": {"validity": ["active"]}, "level": HIGH},
        {"when": {"validity": ["auth_failed", "inactive"]}, "level": MEDIUM},
        {"when": {"validity": ["unverified"], "credential_kind": ["identifier_only"]}, "level": LOW},
        {"when": {"validity": ["unverified"], "exposure": ["public"]}, "level": HIGH},
        {"when": {"validity": ["unverified"], "credential_kind": ["cloud", "private_key", "payment", "database"]},
         "level": MEDIUM},
        {"when": {}, "level": MEDIUM},
    ],
    "default_level": MEDIUM,
}


def _rule(item) -> Rule:
    """저장·요청 값의 규칙 하나(틀리면 ValueError — criteria_from의 코드)"""
    if not isinstance(item, dict) or set(item) != {"when", "level"} or not isinstance(item["when"], dict):
        raise ValueError("RISK_CRITERIA_SHAPE")
    if set(item["when"]) - set(CONDITIONS):
        raise ValueError("RISK_RULE_CHOICE")
    when = []
    for name, choices in CONDITIONS.items():
        picked = item["when"].get(name, [])
        if not isinstance(picked, list) or not all(isinstance(choice, str) for choice in picked) \
                or len(set(picked)) != len(picked):
            raise ValueError("RISK_CRITERIA_SHAPE")
        if set(picked) - set(choices):
            raise ValueError("RISK_RULE_CHOICE")
        when.append(tuple(choice for choice in choices if choice in picked))
    if item["level"] not in LEVELS:
        raise ValueError("RISK_RULE_LEVEL")
    return Rule(tuple(when), item["level"])


def _whole(value, code: str) -> int:
    """0~100 정수(틀리면 ValueError(code)) — 참·거짓과 소수는 받지 않는다"""
    if type(value) is not int or not 0 <= value <= 100:
        raise ValueError(code)
    return value


def _named(value, names) -> dict:
    """이름이 꼭 names인 dict(틀리면 RISK_CRITERIA_SHAPE)"""
    if not isinstance(value, dict) or set(value) != set(names):
        raise ValueError("RISK_CRITERIA_SHAPE")
    return value


def _from_v12(value: dict) -> dict:
    """
    판 12(조건 규칙만)의 저장 값을 같은 등급이 나오는 지금 모양으로: 판정 방식 조건 규칙만, 유효성 비활성화/인증 실패 →
    인증 실패·비활성, 노출 비공개 → 조직 내부·비공개(둘을 나누기 전의 낱말)
    """
    split = {("validity", "inactive"): ("auth_failed", "inactive"), ("exposure", "private"): ("organization", "private")}
    rules = []
    for item in value["rules"]:
        when = item.get("when") if isinstance(item, dict) else None
        if isinstance(when, dict):
            when = {name: [new for choice in picked for new in split.get((name, choice), (choice,))]
                    if isinstance(picked, list) else picked for name, picked in when.items()}
            item = {**item, "when": when}
        rules.append(item)
    return {**DEFAULT_VALUE, "mode": RULES, "rules": rules, "default_level": value["default_level"]}


def criteria_from(value: dict | None) -> Criteria:
    """
    저장·요청 값을 기준으로 읽음(없으면 기본)

    Args:
        value: {"mode", "weights": {요소: 점}, "ratios": {요소: {하위 범주: %}}, "thresholds": {"critical", "high",
            "medium"}, "rules": [{"when": {요소: [하위 범주, …]}, "level": 등급}, …], "default_level": 등급} 또는 None.
            when에 없는 요소와 빈 목록은 조건 없음(무엇이든 맞음)이다. 판 12 모양({"rules", "default_level"}만)은 같은 등급이 나오게 읽는다

    Returns:
        Criteria: 기준. 모양이 틀리면 ValueError(RISK_CRITERIA_SHAPE), 모르는 판정 방식이면 RISK_MODE, 가중치가 0~100
            정수가 아니면 RISK_WEIGHT_RANGE, 합이 100이 아니면 RISK_WEIGHTS_SUM, 반영 비율이 0~100 정수가 아니면
            RISK_RATIO_RANGE, 등급 기준 점수가 0~100 안에서 심각 > 높음 > 보통이 아니면 RISK_THRESHOLDS_ORDER, 모르는
            요소·하위 범주면 RISK_RULE_CHOICE, 등급이 비었거나 모르면(INFO 포함) RISK_RULE_LEVEL, 규칙이 MAX_RULES개를
            넘으면 RISK_RULES_LIMIT

    Examples:
        criteria_from({**DEFAULT_VALUE, "mode": "score"}).mode -> "score"
    """
    if value is None:
        return DEFAULT_CRITERIA
    if isinstance(value, dict) and set(value) == {"rules", "default_level"} and isinstance(value["rules"], list):
        value = _from_v12(value)
    if not isinstance(value, dict) or set(value) != set(DEFAULT_VALUE) or not isinstance(value["rules"], list):
        raise ValueError("RISK_CRITERIA_SHAPE")
    if value["mode"] not in MODES:
        raise ValueError("RISK_MODE")
    weights = _named(value["weights"], CONDITIONS)
    weights = tuple(_whole(weights[name], "RISK_WEIGHT_RANGE") for name in CONDITIONS)
    if sum(weights) != 100:
        raise ValueError("RISK_WEIGHTS_SUM")
    ratios = _named(value["ratios"], CONDITIONS)
    ratios = tuple(tuple(_whole(_named(ratios[name], choices)[choice], "RISK_RATIO_RANGE") for choice in choices)
                   for name, choices in CONDITIONS.items())
    thresholds = _named(value["thresholds"], THRESHOLDS)
    thresholds = tuple(_whole(thresholds[name], "RISK_THRESHOLDS_ORDER") for name in THRESHOLDS)
    if not thresholds[0] > thresholds[1] > thresholds[2]:
        raise ValueError("RISK_THRESHOLDS_ORDER")
    if len(value["rules"]) > MAX_RULES:
        raise ValueError("RISK_RULES_LIMIT")
    rules = tuple(_rule(item) for item in value["rules"])
    if value["default_level"] not in LEVELS:
        raise ValueError("RISK_RULE_LEVEL")
    return Criteria(rules, value["default_level"], value["mode"], weights, ratios, thresholds)


def criteria_value(criteria: Criteria) -> dict:
    """기준의 저장·응답 모양(요소 넷을 모두 싣고 하위 범주는 화면 순서 — 같은 기준이면 같은 값)"""
    return {"mode": criteria.mode,
            "weights": dict(zip(CONDITIONS, criteria.weights, strict=True)),
            "ratios": {name: dict(zip(choices, ratios, strict=True))
                       for (name, choices), ratios in zip(CONDITIONS.items(), criteria.ratios, strict=True)},
            "thresholds": dict(zip(THRESHOLDS, criteria.thresholds, strict=True)),
            "rules": [{"when": {name: list(picked) for name, picked in zip(CONDITIONS, rule.when, strict=True)},
                       "level": rule.level} for rule in criteria.rules],
            "default_level": criteria.default_level}


DEFAULT_CRITERIA = criteria_from(DEFAULT_VALUE)


def match(criteria: Criteria, choices: dict) -> tuple[int, str]:
    """
    처음 맞는 조건 규칙

    Args:
        criteria: 기준
        choices: 요소마다 판정한 하위 범주

    Returns:
        tuple: (규칙 번호(1부터, 맞는 규칙이 없으면 0), 등급 — 맞는 규칙이 없으면 기본 등급)

    Examples:
        match(DEFAULT_CRITERIA, {"validity": "active", "credential_kind": "other", "privilege": "read", "exposure": "public"}) -> (1, "CRITICAL")
    """
    for number, rule in enumerate(criteria.rules, 1):
        if all(not picked or choices[name] in picked for name, picked in zip(CONDITIONS, rule.when, strict=True)):
            return number, rule.level
    return 0, criteria.default_level


def score(criteria: Criteria, choices: dict) -> tuple[float, dict]:
    """
    총점과 요소 점수: 요소마다 가중치 × 그 하위 범주의 반영 비율 ÷ 100, 소수 첫째 자리(반올림)

    Args:
        criteria: 기준
        choices: 요소마다 판정한 하위 범주

    Returns:
        tuple: (총점 0~100, {요소: 점수})

    Examples:
        score(DEFAULT_CRITERIA, {"validity": "active", "exposure": "private", "privilege": "read", "credential_kind": "source"}) -> (66.0, {"validity": 40.0, "exposure": 9.0, "privilege": 8.0, "credential_kind": 9.0})
    """
    hundredths = {name: weight * ratios[CONDITIONS[name].index(choices[name])]
                  for name, weight, ratios in zip(CONDITIONS, criteria.weights, criteria.ratios, strict=True)}
    tenth = lambda value: (value + 5) // 10 / 10
    return tenth(sum(hundredths.values())), {name: tenth(value) for name, value in hundredths.items()}


def level_of(total: float, criteria: Criteria) -> str:
    """
    총점의 등급(등급 기준 점수 이상이면 그 등급, 보통 기준 밑은 낮음)

    Examples:
        level_of(66.0, DEFAULT_CRITERIA) -> "HIGH"
    """
    for level, floor in zip((CRITICAL, HIGH, MEDIUM), criteria.thresholds, strict=True):
        if total >= floor:
            return level
    return LOW


def decide(criteria: Criteria, choices: dict) -> tuple[str, int, str]:
    """
    판정 방식대로 등급을 정함

    Args:
        criteria: 기준
        choices: 요소마다 판정한 하위 범주

    Returns:
        tuple: (등급, 쓴 조건 규칙 번호(점수로 정했거나 맞는 규칙이 없으면 0), 어떻게 정해졌는지 BASIS_*)
    """
    if criteria.mode == SCORE:
        return level_of(score(criteria, choices)[0], criteria), 0, BASIS_SCORE
    number, by_rule = match(criteria, choices)
    return by_rule, number, BASIS_RULE if number else BASIS_DEFAULT


def credential_kind(provider: str | None, credential_type: str) -> str:
    """
    자격증명 종류의 선택지

    Examples:
        credential_kind("aws", "AWS_ACCESS_KEY") -> "cloud"
    """
    return _KIND_OF_TYPE.get(credential_type) or _KIND_OF_PROVIDER.get(provider or "", "other")


@dataclass
class AWSPrivilegeSignal:
    """완료된, 고른 동작에 대한 IAM SimulatePrincipalPolicy 평가 요약"""

    evaluated: bool = False
    allowed_risks: frozenset[str] = frozenset()
    allowed_count: int = 0
    actions_evaluated: int = 0
    # 시뮬레이션을 돌린 계정, 이 값을 기록하기 전의 평가는 ""
    account_id: str = ""
    # 실행 정책이 평가를 막은 경우에도 미관측 사유를 보존한다.
    blocked_reason: str = ""


@dataclass
class Verification:
    """위험 모델이 쓰는 검증 사실: 상태·소유자 종류·scope·권한 신호"""

    status: str = NOT_ATTEMPTED
    owner_kind: str = ""
    owner_evidence_source: str = ""
    scopes: tuple[str, ...] = ()
    repository_count: int | None = None
    self_token: bool = False
    aws_privilege: AWSPrivilegeSignal | None = None
    # 서비스가 알려 준 사용 제한(verifier_engine.RESTRICTIONS). 이 칸이 생기기 전에 저장한 사실에는 없다
    restriction: str = ""


# 저장한 사실에 없어도 되는 칸(뒤에 더한 칸)
_LATER_FIELDS = frozenset({"restriction", "organization", "credential_kind"})


@dataclass
class ExposureFacts:
    """노출 사실: 수준과 발견 횟수"""

    level: str = EXPOSURE_UNKNOWN
    occurrences: int = 1
    # 비공개(internal) 위치 가운데 조직에 로그인한 누구나 보는 곳(노출 메타데이터 visibility — ORGANIZATION_VISIBILITY)
    organization: bool = False


@dataclass
class DetectionFacts:
    """탐지 사실: 위치 매핑 여부·오래됨·낮은 신뢰도 탐지기"""

    location_mapped: bool = True
    stale: bool = False
    low_confidence_detector: bool = False


@dataclass
class Facts:
    """위험 모델의 입력 사실 전체"""

    provider: str = ""
    credential_type: str = ""
    verification: Verification = field(default_factory=Verification)
    # 사용자 정의 탐지 규칙이 정한 자격증명 유형(CONDITIONS["credential_kind"] — 비면 종류·서비스 표로 정한다)
    credential_kind: str = ""
    exposure: ExposureFacts = field(default_factory=ExposureFacts)
    detection: DetectionFacts = field(default_factory=DetectionFacts)


def facts_from_snapshot(snapshot):
    """
    저장한 완전한 모델 입력을 읽음(빠진 과거 사실을 짐작하지 않는다)

    Args:
        snapshot: 저장된 사실 dict

    Returns:
        Facts: 입력 사실, 필드가 빠졌으면 ValueError
    """
    for key, model in ((None, Facts), ("verification", Verification),
                       ("exposure", ExposureFacts), ("detection", DetectionFacts)):
        value = snapshot if key is None else snapshot[key]
        if not isinstance(value, dict) or any(f.name not in value and f.name not in _LATER_FIELDS for f in fields(model)):
            raise ValueError("incomplete stored risk facts")
    verification = dict(snapshot["verification"])
    verification["scopes"] = tuple(verification.get("scopes", ()))
    if verification.get("aws_privilege") is not None:
        signal = dict(verification["aws_privilege"])
        signal["allowed_risks"] = frozenset(signal.get("allowed_risks", ()))
        verification["aws_privilege"] = AWSPrivilegeSignal(**signal)
    return Facts(provider=snapshot["provider"], credential_type=snapshot["credential_type"],
        verification=Verification(**verification), exposure=ExposureFacts(**snapshot["exposure"]),
        detection=DetectionFacts(**snapshot["detection"]), credential_kind=snapshot.get("credential_kind") or "")


@dataclass
class Evidence:
    """조건 하나의 판정(선택지)과 그 근거"""

    condition: str
    choice: str
    reason_code: str
    explanation: str
    confirmed: bool = False
    # 권한 범위를 정한 권한 이름(GitHub·서비스 권한 목록으로 정했을 때만 — 상세의 근거 한 줄)
    scopes: tuple[str, ...] = ()


@dataclass
class Result:
    """위험 평가 결과: 등급·적용된 규칙·점수·어떻게 정해졌는지·신뢰도·요소별 판정·빠진 근거"""

    level: str
    # 적용된 조건 규칙 번호(1부터), 점수나 기본 등급으로 정했으면 0
    rule: int
    confidence: str
    confidence_reasons: list[str]
    evidence: list[Evidence]
    missing_evidence: list[str]
    policy_version: str = POLICY_VERSION
    schema_version: int = SCHEMA_VERSION
    risk_id: str = ""
    # 쓴 회사 기준과, 기본 기준이었다면의 등급(기준이 기본이면 level과 같다) — 회사 설정이 결과를 바꿨는지 보인다
    criteria: Criteria = DEFAULT_CRITERIA
    default_level: str = ""
    # 총점(0~100)·요소 점수·총점의 등급, 맞은 조건 규칙의 등급(없으면 ""), 어떻게 정해졌는지(BASIS_*)
    score: float = 0.0
    scores: dict = field(default_factory=dict)
    score_level: str = ""
    rule_level: str = ""
    basis: str = ""


def _validity(v: Verification) -> Evidence:
    """유효성 판정: 검증 상태로(제한·마지막 확정 같은 세부는 근거 코드에 남는다)"""
    status = v.status if v.status in _VALIDITY_EXPLAIN else NOT_ATTEMPTED
    return Evidence("validity", _VALIDITY.get(status, "unverified"), "verification_" + status, _VALIDITY_EXPLAIN[status],
                    confirmed=status in (VALID, INVALID, REVOKED, RESTRICTED, EXPIRED))


def _kind(facts: Facts) -> Evidence:
    """자격증명 유형 판정: 사용자 정의 규칙이 정한 유형, 없으면 종류·발급 서비스 표로"""
    if facts.credential_kind in CONDITIONS["credential_kind"]:
        return Evidence("credential_kind", facts.credential_kind, "custom_rule_kind",
                        "the detection rule written by the company sets the kind", confirmed=True)
    kind = credential_kind(facts.provider, facts.credential_type)
    return Evidence("credential_kind", kind, "credential_type_" + facts.credential_type.lower(),
                    "the credential type and its issuer decide the kind", confirmed=kind != "other")


def _github_scope(scopes: tuple[str, ...]) -> tuple[str, str, bool]:
    """
    GitHub scope의 권한 근거(가장 넓은 scope 기준)와 해석을 마쳤는지

    해석 규칙이 없는 scope가 있으면 해석을 마치지 못한 것이다. 그때도 알려진 가장 넓은 것이 쓰기 이상이면 그 근거를 쓰고
    (모르는 scope가 있어도 그보다 좁아지지 않는다), 아니면 github_scope_semantics_incomplete(확인 실패)
    """
    rank, reason, explanation = 0, "github_limited_scope", "reviewed limited or read scopes"
    uninterpreted = False
    for scope in scopes:
        s = scope.strip().lower()
        if s in _GH_BROAD:
            found = 3, "github_broad_or_admin_scope", "a broad or administrative GitHub scope is present"
        elif s in _GH_WRITE:
            found = 2, "github_write_scope", "a reviewed GitHub write scope is present"
        elif s in _GH_SENSITIVE:
            found = 1, "github_sensitive_scope", "a sensitive GitHub feature scope is present"
        else:
            uninterpreted = uninterpreted or s not in _GH_LIMITED
            continue
        if found[0] > rank:
            rank, reason, explanation = found
    if uninterpreted and rank < 2:
        return "github_scope_semantics_incomplete", "one or more scopes have no reviewed interpretation", False
    return reason, explanation, not uninterpreted


def _word_choice(provider: str, name: str) -> tuple[str, bool]:
    """
    권한 이름 하나의 하위 범주와 그 서비스 표에서 왔는지

    Examples:
        _word_choice("gitlab", "read_api") -> ("read", False)
    """
    table = _SCOPE_TABLES.get(provider, {})
    if name in table:
        return table[name], True
    if provider in _TABLE_ONLY:
        return "unknown", False
    lowered = name.lower()
    if lowered in _FULL_SCOPES or any(word in lowered for word in _ADMIN_WORDS):
        return "admin", False
    if any(word in lowered for word in _WRITE_WORDS):
        return "write", False
    if any(word in lowered for word in _READ_WORDS):
        return "read", False
    return "unknown", False


def scope_choice(provider: str, scopes) -> tuple[str, bool]:
    """
    GitHub 밖 서비스가 알려 준 권한 목록의 하위 범주(가장 넓은 이름)와 해석을 마쳤는지

    서비스 표(_SCOPE_TABLES)의 이름은 해석을 마친 것, 표에 없는 이름은 낱말(관리·전체 → 관리자, 쓰기·관리·만들기·지우기 →
    쓰기, 읽기·보기·목록 → 읽기)로 본다 — 한계: 낱말은 어림이라 해석을 마친 것으로 치지 않는다. 뜻을 모르는 이름이 있으면 쓰기
    이상이 보일 때만 그 범주이고(모르는 이름이 있어도 그보다 좁아지지 않는다), 아니면 확인 실패다(GitHub와 같다)

    Args:
        provider: 발급 서비스
        scopes: 권한 이름들

    Returns:
        tuple[str, bool]: (admin·write·read·unknown, 모두 서비스 표로 해석했는지)

    Examples:
        scope_choice("gitlab", ("read_api", "read_user")) -> ("read", False)
    """
    found = [_word_choice(provider, name) for name in dict.fromkeys(s.strip() for s in scopes if s.strip())]
    if not found:
        return "unknown", False
    best = max((choice for choice, _ in found), key=_RANK.__getitem__)
    if best != "admin" and best != "write" and any(choice == "unknown" for choice, _ in found):
        best = "unknown"
    return best, all(reviewed for _, reviewed in found)


_SCOPE_REASON = {
    "admin": ("provider_admin_or_full_scope", "an administrative or full-access permission was reported"),
    "write": ("provider_write_scope", "a write or management permission was reported"),
    "read": ("provider_read_scope", "only read permissions were reported"),
    "unknown": ("provider_scope_semantics_not_implemented", "scopes were observed but no rule reads this provider's permissions yet"),
}


def _aws_privilege(sig: AWSPrivilegeSignal) -> tuple[str, str]:
    """AWS 권한 시뮬레이션 결과의 권한 근거(허용된 가장 위험한 동작 기준)"""
    r = sig.allowed_risks
    if "PRIVILEGE_ESCALATION" in r:
        return "aws_iam_privilege_escalation_allowed", "the principal is allowed a privilege-escalation action"
    if r & {"DESTRUCTIVE", "SECRET_ACCESS", "CODE_MODIFICATION"}:
        return "aws_iam_high_impact_actions_allowed", "the principal is allowed a destructive, secret-reading or code-changing action"
    if r & {"WRITE", "RESOURCE_CREATION", "EXECUTION"}:
        return "aws_iam_write_actions_allowed", "the principal is allowed a write, resource-creation or execution action"
    if "READ" in r:
        return "aws_iam_read_only_actions_allowed", "the principal is allowed only read actions among the curated set"
    return "aws_iam_no_high_impact_actions_allowed", "no curated high-impact action was allowed; not proof of no access"


def _privilege(provider: str, v: Verification) -> tuple[Evidence, list[str]]:
    """권한 범위 판정(근거 코드 → 선택지는 PRIVILEGE_BY_REASON)과 빠진 근거"""
    missing: list[str] = []
    confirmed = True
    if provider == "aws" and v.owner_kind == "root":
        reason, explanation = "aws_root_principal", "the credential authenticates as the AWS account root principal"
    elif v.owner_kind == "root":
        reason, explanation = "cloud_root_account", "the credential authenticates as the cloud account's root identity"
    elif v.self_token:
        reason, explanation = "scanner_self_token", "the credential is the scanner's own token for its source"
    elif provider == "aws" and v.aws_privilege and v.aws_privilege.evaluated:
        reason, explanation = _aws_privilege(v.aws_privilege)
    elif v.restriction == "none_observed":
        # 공개용으로 만든 키(Firebase 설정·지도 공개 토큰)여도 낮추지 않는다: 제한이 없으면 누구나 청구와 한도를 쓴다
        # "*"는 회사 GCP 연결이 읽은 "모든 API 허용"이다(그 안에 Gemini도 든다)
        billed = bool({_BILLED_AI_SCOPE, "*"} & {s.strip().lower() for s in v.scopes})
        reason = "unrestricted_key_billable_ai_api" if billed else "unrestricted_key_any_caller"
        explanation = ("the provider accepted the key from a server with no app, website or IP restriction; anyone holding "
                       "it can spend its quota and billing" + (", including a billed AI API" if billed else ""))
    elif v.scopes:
        if provider == "github":
            reason, explanation, confirmed = _github_scope(v.scopes)
        else:
            choice, confirmed = scope_choice(provider, v.scopes)
            reason, explanation = _SCOPE_REASON[choice]
        missing = [] if confirmed else ["provider_permission_interpreter_implementation_required"]
    else:
        reason, explanation, confirmed = "privilege_scope_unknown", "permissions were not observed", False
        missing = ["provider_permission_interpretation_structure_insufficient",
                   *([v.aws_privilege.blocked_reason]
                     if provider == "aws" and v.aws_privilege and v.aws_privilege.blocked_reason else [])]
    named = v.scopes if reason.startswith(("github_", "provider_")) and reason != "privilege_scope_unknown" else ()
    return Evidence("privilege", PRIVILEGE_BY_REASON[reason], reason, explanation, confirmed=confirmed, scopes=tuple(named)), missing


def scopes_privilege(provider: str, scopes) -> str:
    """
    권한 이름 목록만으로 본 권한 범위 하위 범주 — 위험도와 같은 해석(GitHub 표·서비스 표·낱말)이다. 두 근거(확인 응답·발급
    목록)의 권한 가운데 넓은 쪽을 고를 때 쓴다

    Args:
        provider: 발급 서비스
        scopes: 권한 이름들

    Returns:
        str: admin·write·read·unknown

    Examples:
        scopes_privilege("github", ("repo",)) -> "admin"
    """
    return _privilege(provider, Verification(scopes=tuple(scopes)))[0].choice


def _exposure(e: ExposureFacts) -> tuple[Evidence, list[str]]:
    """노출 위치 판정과 빠진 근거"""
    level = e.level or EXPOSURE_UNKNOWN
    if level in (EXPOSURE_PUBLIC, EXPOSURE_PUBLIC_INHERITED):
        ev = Evidence("exposure", "public", "direct_public_exposure" if level == EXPOSURE_PUBLIC else "inherited_public_exposure",
                      "the location is publicly reachable", confirmed=True)
    elif level == EXPOSURE_INTERNAL and e.organization:
        ev = Evidence("exposure", "organization", "organization_wide_exposure",
                      "anyone signed in to the organization can see the location", confirmed=True)
    elif level == EXPOSURE_INTERNAL:
        ev = Evidence("exposure", "private", "internal_plaintext_exposure",
                      "the credential is stored in plaintext in an internal location", confirmed=True)
    else:
        ev = Evidence("exposure", "unknown", "exposure_unknown", "the reachability could not be determined")
    return ev, [] if ev.confirmed else ["exposure_not_observed"]


def _lower(current: str, floor: str) -> str:
    """신뢰도를 floor 이하로 낮춤"""
    order = {CONF_HIGH: 3, CONF_MEDIUM: 2, CONF_LOW: 1}
    return current if order[current] <= order[floor] else floor


def _confidence(f: Facts, privilege_known: bool) -> tuple[str, list[str]]:
    """평가 신뢰도와 그 이유"""
    confidence = CONF_HIGH
    reasons: list[str] = []
    if f.detection.low_confidence_detector:
        confidence = _lower(confidence, CONF_MEDIUM)
        reasons.append("detection_confidence_not_high")
    if not f.detection.location_mapped:
        confidence = _lower(confidence, CONF_MEDIUM)
        reasons.append("location_not_fully_mapped")
    if f.verification.status in (NOT_ATTEMPTED, UNKNOWN, HISTORICAL_VALID, HISTORICAL_RESTRICTED):
        confidence = CONF_LOW
        reasons.append("verification_not_conclusive")
    if not privilege_known:
        confidence = _lower(confidence, CONF_MEDIUM)
        reasons.append("permission_scope_unknown")
    if f.exposure.level in (EXPOSURE_UNKNOWN, ""):
        confidence = CONF_LOW
        reasons.append("exposure_unknown")
    if f.detection.stale:
        confidence = CONF_LOW
        reasons.append("stale_detection")
    return confidence, sorted(set(reasons))


def _risk_id(fingerprint: str) -> str:
    """지문의 고정 위험 id(risk:<SHA-256 앞 32자>)"""
    digest = hashlib.sha256(("cremore-risk-v1\x00" + fingerprint).encode()).hexdigest()
    return "risk:" + digest[:32]


def assess(facts: Facts, fingerprint: str, criteria: Criteria) -> Result:
    """
    노출 하나의 위험 등급을 정함

    IAM 정책 연결은 누가 붙였는지나 어느 키가 노출됐는지 알려 주지 않으므로, 관측한 노출과 검증 사실만 판정에 넣는다.

    Args:
        facts: 입력 사실
        fingerprint: 자격증명 지문 (빈 글이 아니면 risk_id를 만든다)
        criteria: 회사의 위험도 기준(판정 방식·조건 규칙·점수 — 기본값을 두지 않아 부르는 쪽이 빠뜨리지 못한다)

    Returns:
        Result: 평가 결과. 기준이 기본과 다르면 default_level에 기본 기준이었다면의 등급, 점수(score·scores·
            score_level)는 판정 방식과 상관없이 늘 싣는다
    """

    # 1. 네 요소의 판정(CONDITIONS 순서)
    privilege, privilege_missing = _privilege(facts.provider, facts.verification)
    exposure, exposure_missing = _exposure(facts.exposure)
    evidence = [_validity(facts.verification), exposure, privilege, _kind(facts)]
    choices = {e.condition: e.choice for e in evidence}

    # 2. 점수와 처음 맞는 조건 규칙, 판정 방식대로 등급
    total, parts = score(criteria, choices)
    level, rule, basis = decide(criteria, choices)

    # 3. 빠진 근거와 신뢰도
    missing = list(privilege_missing) + list(exposure_missing)
    if facts.credential_type == "AWS_ACCESS_KEY_ID":
        missing.append("aws_secret_component_not_observed")
    elif facts.credential_type == "AWS_SECRET_ACCESS_KEY":
        missing.append("aws_identifier_not_observed")
    if facts.verification.status in (NOT_ATTEMPTED, UNKNOWN, HISTORICAL_VALID, HISTORICAL_RESTRICTED):
        missing.append("provider_validity_not_confirmed")
    missing = sorted(set(missing))

    confidence, reasons = _confidence(facts, len(privilege_missing) == 0)

    return Result(
        level=level,
        rule=rule,
        confidence=confidence,
        confidence_reasons=reasons,
        evidence=evidence,
        missing_evidence=missing,
        risk_id=_risk_id(fingerprint) if fingerprint else "",
        criteria=criteria,
        default_level=level if criteria == DEFAULT_CRITERIA else decide(DEFAULT_CRITERIA, choices)[0],
        score=total,
        scores=parts,
        score_level=level_of(total, criteria),
        rule_level=criteria.rules[rule - 1].level if rule else "",
        basis=basis,
    )
