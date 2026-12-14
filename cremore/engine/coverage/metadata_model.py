"""
schema 2 SaaS·클라우드 메타데이터 계약(크기 제한, 임의 SaaS·클라우드 응답은 담지 않는다)

schema 1은 coverage_model에 있다. SaaS·클라우드 상태는 관측일 뿐 자격증명 검증 결과가 아니다. 없음·null·잘못된 필드는
거절된 값을 저장하지 않고 모양만 남긴다. checkpoint는 worker 비공개 상태다.
"""

from __future__ import annotations

import json
import logging
import re
import uuid
from datetime import UTC, datetime
from typing import Annotated, Literal
from urllib.parse import urlsplit

from pydantic import (
    ConfigDict,
    Field,
    StrictBool,
    StrictFloat,
    StrictInt,
    StrictStr,
    TypeAdapter,
    field_validator,
    model_validator,
)

from cremore.config import (
    APP_VERSION,
    COLLECTOR_MAX_REQUESTS,
    COVERAGE_FRESHNESS_HOURS,
    COVERAGE_MAX_RECORDS,
    METADATA_HTTP_TIMEOUT_SECONDS,
    METADATA_MAX_CONSECUTIVE_RATE_LIMITS,
    METADATA_MAX_PAGES,
    METADATA_MAX_RESPONSE_BYTES,
    METADATA_MAX_RETRIES,
    METADATA_MAX_TARGETS,
    METADATA_PAGE_SIZE,
    METADATA_REQUEST_BURST,
    METADATA_REQUESTS_PER_SECOND,
    METADATA_RETRY_AFTER_SECONDS,
    METADATA_RETRY_MIN_SECONDS,
)
from cremore.engine.coverage import provider_correlation_engine as provider_modules
from cremore.engine.coverage.coverage_model import (
    MAX_BATCH,
    SCHEME,
    Code,
    Digest,
    StrictModel,
    digest,
)
from cremore.engine.model.task_state_engine import safe_task_state
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)
github_options = provider_modules.github_option_contract()

Provider = Literal["github", "okta", "entra", "gitlab", "gcp", "notion", "slack"]
Purpose = Literal["issuer_inventory", "usage"]
Capability = Literal["inventory", "audit", "relations", "issuer_value", "issuer_digest", "policy", "public_keys"]
FingerprintScheme = Literal["cremore-credential-fingerprint-v1/hmac-sha256", "github-token-sha256/hmac-sha256-v1"]
ObjectKind = Literal["credential", "principal", "installation", "policy", "request", "context", "public_key", "trust", "runner", "resource", "unknown"]
# 비밀을 프로세스 안에서 넘기는 경우(권한 점검, 고객 쪽 CLI)의 slot 자리표시자: spec 검사는 통과하지만 풀리지 않는다
# (cremore.engine.secretstore.secret_resolver_engine은 봉인 envelope만 연다).
PLACEHOLDER_REF = "placeholder:in-process"
# GitHub Enterprise Export의 credential_type → 수집 옵션 github_inventory_types가 쓰는 CreMore 유형 이름
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_SECRET = re.compile(r"(?:gh[pousr]_|github_pat_|gl(?:pat|dt|agent|ptt|rt|ft|oas)-|glet_|ABSKQmVkcm9ja0FQSUtleS|hv[sbr]\.|ntn_|nrt_[A-Za-z0-9_-]{10,}|ATATT[A-Za-z0-9_=-]{20,}|(?<![A-Za-z0-9_])(?:adm_|secret_)[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{20,}|xox[baprsceod]-|xapp-|xwfp-|xoxe[-.]|hooks\.slack(?:-gov)?\.com/(?:services|triggers|workflows|commands)/|-----BEGIN [^-]*PRIVATE KEY|(?i:bearer )[A-Za-z0-9])")


def metadata_text(value: str) -> str:
    """
    메타데이터 문자열 검사

    2048자를 넘거나 제어 문자·비밀 표지(토큰 접두사, Slack webhook 경로, PEM 개인키, Bearer 등)가 있으면
    ValueError('UNSAFE_METADATA')로 거절한다.

    Args:
        value: 이름·ID·경로 같은 메타데이터

    Returns:
        str: 검사한 값 그대로

    Examples:
        'my-org' -> 'my-org'
        'Bearer abc' -> ValueError('UNSAFE_METADATA')
    """
    if len(value) > 2048 or _CONTROL.search(value) or _SECRET.search(value):
        raise ValueError("UNSAFE_METADATA")
    return value


def canonical_origin(value: str, *, server_path: bool = False) -> str:
    """
    SaaS·클라우드 origin을 정규 HTTPS origin으로 바꿈

    HTTPS가 아니거나 계정 정보·경로·쿼리·fragment가 있으면 ValueError로 거절한다. host는 IDNA 소문자로 바꾸고
    443 포트는 뗀다. server_path가 참이면(회사가 운영하는 서버 — 연결 설정이 주소를 확인한 것) 하위 경로(대소문자 그대로, 끝 / 뗌)와
    평문 http(기본 포트 80을 뗌)도 받는다.

    Args:
        value: origin (예: 'https://GitHub.com/')
        server_path: 하위 경로·평문 http를 받을지

    Returns:
        str: 'https://<host>[:port]'(server_path면 'http(s)://<host>[:port][/경로]')

    Examples:
        'https://GitHub.com/' -> 'https://github.com'
        'https://ghe.example.com:8443' -> 'https://ghe.example.com:8443'
        ('http://Corp.Example:80/GitLab/', server_path=True) -> 'http://corp.example/GitLab'
    """
    # 순수 검사 함수만 가져온다(source registry를 import하면 모든 콘텐츠 모듈을 불러온다).
    from cremore.engine.source.source_config_checker import https_base

    plain = server_path and isinstance(value, str) and value.startswith("http://")
    https_base("https://" + value[7:] if plain else value)
    metadata_text(value)
    parsed = urlsplit(value)
    try:
        port = parsed.port
    except ValueError:
        logger.debug("canonical_origin: handled exception", exc_info=True, extra=STACK_ONLY)
        raise ValueError("INVALID_PROVIDER_ORIGIN") from None
    if (parsed.scheme != ("http" if plain else "https") or not parsed.hostname or parsed.username or parsed.password
            or "%" in parsed.netloc or parsed.path not in ("", "/") and not server_path or parsed.query or parsed.fragment):
        raise ValueError("HTTPS_ORIGIN_REQUIRED")
    host = parsed.hostname.encode("idna").decode("ascii").lower()
    if ":" in host:
        host = "[" + host + "]"
    path = parsed.path.rstrip("/") if server_path else ""
    return f"{parsed.scheme}://" + host + (f":{port}" if port and port != (80 if plain else 443) else "") + path


def _metadata_origin(value, info):
    """SaaS·클라우드 origin은 HTTPS 검사를 지난다(회사 GitLab만 하위 경로·확인한 평문 http를 받는다)"""
    if info.data.get("provider") == "gitlab":
        # 회사 GitLab은 하위 경로 설치·관리자가 확인한 평문 http일 수 있다(연결 대상의 주소 그대로)
        return canonical_origin(value, server_path=True)
    return canonical_origin(value)


def timestamp(value: str | None) -> str | None:
    """
    시간대 있는 ISO 시각을 UTC ISO 문자열로(시간대가 없으면 TIMEZONE_REQUIRED)

    Args:
        value: ISO 시각 또는 None

    Returns:
        str | None: UTC ISO 문자열, None이면 None

    Examples:
        '2026-01-01T09:00:00+09:00' -> '2026-01-01T00:00:00+00:00'
    """
    if value is None:
        return None
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError("TIMEZONE_REQUIRED")
    try:
        return parsed.astimezone(UTC).isoformat()
    except OverflowError:
        logger.debug("timestamp: handled exception", exc_info=True, extra=STACK_ONLY)
        raise ValueError("TIMESTAMP_OUT_OF_RANGE") from None


class MetadataModel(StrictModel):
    """schema 2 모델의 기본(모르는 필드 거절, 엄격 타입, 인스턴스도 다시 검사)"""

    model_config = ConfigDict(extra="forbid", strict=True, revalidate_instances="always")


class MetadataScope(MetadataModel):
    """수집 범위 하나(종류와 ID, 예: organization/my-org)"""

    kind: Literal["organization", "enterprise", "group", "project", "folder", "workspace", "subscription", "vault", "account", "repository", "user", "installation", "namespace", "realm"]
    id: str = Field(min_length=1, max_length=512)

    _id = field_validator("id")(metadata_text)


class MetadataOptions(MetadataModel):
    """연결의 수집 옵션(소스 선택, 감사 기간, GitHub 전용 선택, 요청 속도·재시도·크기 예산)"""

    mode: Literal["inventory", "organization", "enterprise", "personal"] = "inventory"
    sources: list[str] = Field(default_factory=list, max_length=100)
    api_path: str = Field(default="", max_length=512, pattern=r"^(?:/[A-Za-z0-9_-]+)*$")
    include_provider_hashes: bool = False
    # 한계: 사람 프로필을 남기는 수집이 없어 늘 거짓이다 — 저장하는 수집 설정의 모양(설정 digest)을 바꾸지 않으려고 칸만 남긴다
    keep_profiles: bool = False
    include_audit_events: bool = False
    audit_created_after: str | None = None
    audit_lookback_days: int | None = Field(default=None, ge=1, le=36500)
    locations: list[str] = Field(default_factory=list, max_length=100)
    include_deleted: bool = False
    include_values: bool = False
    include_actions: bool = False
    # GitHub 전용: Actions 실행을 읽을 자체 기간(None이면 감사 기간을 따름), 읽을 감사 로그, 조직 없이 Enterprise만
    # 읽기, 실행 하나의 실제 시간 상한(대기 포함)
    actions_run_days: int | None = Field(default=None, ge=1, le=365)
    audit_scope: Literal["both", "enterprise", "organization"] = "both"
    enterprise_only: bool = False
    github_inventory: bool = True
    # GitHub 전용: worker가 발견한 gho_/ghu_ 토큰을 이 연결 자신의 OAuth/GitHub App 클라이언트 자격증명으로
    # POST /applications/{client_id}/token에 보낼 수 있다(cremore.service.issuer_lookup_service).
    github_token_check: bool = False
    github_personal_account: bool = False
    github_repositories: list[str] = Field(default_factory=list, max_length=500)
    github_users: list[str] = Field(default_factory=list, max_length=500)
    # 지운 기능(GHES 관리 SSH 키·App 키 지문 수동 입력): 저장된 수집 spec과 실행 계약은 기본값까지 모든 옵션을
    # 담으므로(model_dump), 그것이 그대로 읽히도록 받기만 하고 쓰지 않는다
    github_management_ssh_keys: bool = False
    github_app_key_fingerprints: list[str] = Field(default_factory=list, max_length=25)
    # 비어 있으면 이전에 저장된 연결의 전체 수집 동작을 유지한다.
    github_inventory_types: list[str] = Field(default_factory=list, max_length=16)
    # 최대 5시간: 실행은 저장소의 실행 수명 6시간 안에 끝나야 한다.
    run_time_limit_minutes: int | None = Field(default=None, ge=1, le=300)
    max_targets: int = Field(default=METADATA_MAX_TARGETS, ge=1, le=500)
    page_size: int = Field(default=METADATA_PAGE_SIZE, ge=1, le=1000)
    requests_per_second: float = Field(default=METADATA_REQUESTS_PER_SECOND, gt=0, le=100)
    burst: int = Field(default=METADATA_REQUEST_BURST, ge=1, le=100)
    timeout_seconds: float = Field(default=METADATA_HTTP_TIMEOUT_SECONDS, gt=0, le=120)
    max_retries: int = Field(default=METADATA_MAX_RETRIES, ge=0, le=10)
    max_consecutive_rate_limits: int = Field(default=METADATA_MAX_CONSECUTIVE_RATE_LIMITS, ge=1, le=100)
    retry_min_seconds: float = Field(default=METADATA_RETRY_MIN_SECONDS, gt=0, le=60)
    max_response_bytes: int = Field(default=METADATA_MAX_RESPONSE_BYTES, ge=1024, le=20971520)

    _audit_time = field_validator("audit_created_after")(timestamp)

    @field_validator("github_repositories", "github_users")
    @classmethod
    def github_allowlists(cls, values, info):
        """
        GitHub 저장소(owner/name)·사용자 허용 목록의 형식과 중복(대소문자 무시) 검사

        Args:
            values: 허용 목록
            info: 검증 정보 (어느 칸의 검사인지 알려 준다)

        Returns:
            list[str]: 검사한 목록 그대로
        """
        return github_options.github_allowlists(values, info.field_name)

    @field_validator("github_app_key_fingerprints")
    @classmethod
    def github_key_fingerprints(cls, values):
        """
        GitHub App 키 지문(SHA-256 base64) 형식 검사, 중복 제거

        Args:
            values: 키 지문 목록

        Returns:
            list[str]: 중복을 뺀 지문
        """
        return github_options.github_key_fingerprints(values)

    @field_validator("github_inventory_types")
    @classmethod
    def selected_github_inventory_types(cls, values):
        """
        고른 GitHub 유형 (CreMore 이름). 처음 저장된 수집이 쓴 Export 이름은 CreMore 이름으로 읽는다

        Args:
            values: 고른 유형 이름

        Returns:
            list[str]: CreMore 이름으로 바꾸고 중복을 뺀 목록
        """
        return github_options.selected_github_inventory_types(values)

    @field_validator("sources", "locations")
    @classmethod
    def names(cls, values):
        """
        소스·위치 이름 형식 검사, 중복 제거

        Args:
            values: 이름 목록

        Returns:
            list[str]: 중복을 뺀 이름
        """
        if any(not re.fullmatch(r"[A-Za-z0-9_.:/-]{1,128}", value) for value in values):
            raise ValueError("INVALID_METADATA_OPTION")
        return list(dict.fromkeys(values))

class MetadataConnectionSpec(MetadataModel):
    """schema 2 metadata 연결 spec(SaaS·클라우드·origin·tenant·범위·capability·인증 참조·옵션·예산)"""

    schema_version: Literal[2] = 2
    name: str = Field(min_length=1, max_length=120)
    provider: Provider
    origin: str = Field(max_length=2048)
    edition: Literal["cloud", "self_managed", "data_center", "enterprise_cloud", "enterprise_server", "dedicated",
                     "github_com"] = "cloud"
    tenant: str = Field(default="", max_length=512)
    tenant_confirmed: bool = False
    scopes: list[MetadataScope] = Field(min_length=1, max_length=1000)
    capabilities: list[Capability] = Field(min_length=1, max_length=8)
    # oauth_client: client secret을 쓰는 client credentials, private_key_jwt: 키로 서명(RFC 7523),
    # gcp_service_account: 서비스 계정 JSON 키로 서명한 JWT를 Google 토큰 주소에서 접근 토큰으로 바꿈
    auth_type: Literal["bearer", "token", "basic", "github_app", "oauth_client", "private_key_jwt",
                       "gcp_service_account", "gcp_x509", "aws_role"] = "bearer"
    secret_refs: dict[Literal["token", "username", "password", "app_id", "installation_id", "private_key", "client_id", "client_secret", "tenant_id", "bot_token", "app_token", "admin_token", "audit_token", "refresh_token", "configuration_token"], str] = Field(default_factory=dict, max_length=15)
    principal_pin: str | None = Field(default=None, min_length=1, max_length=512)
    options: MetadataOptions = Field(default_factory=MetadataOptions)
    max_records: int = Field(default=COVERAGE_MAX_RECORDS, ge=1, le=250000)
    max_requests: int = Field(default=COLLECTOR_MAX_REQUESTS, ge=1, le=100000)
    max_pages: int = Field(default=METADATA_MAX_PAGES, ge=1, le=100000)
    freshness_hours: int = Field(default=COVERAGE_FRESHNESS_HOURS, ge=1, le=168)
    schedule_minutes: int = Field(default=0, ge=0, le=10080)

    _origin = field_validator("origin")(_metadata_origin)
    _labels = field_validator("name", "tenant")(metadata_text)

    @field_validator("principal_pin")
    @classmethod
    def principal(cls, value):
        """
        수집기 주체 고정값을 metadata_text로 검사

        Args:
            value: 주체 고정값 (없으면 None)

        Returns:
            str | None: 검사한 값, 값이 없으면 None
        """
        return metadata_text(value) if value is not None else None

    @field_validator("secret_refs")
    @classmethod
    def references(cls, values):
        """
        비밀 참조는 봉인 envelope(sealed:v1·v2·v3)나 in-process 자리표시자만 받음

        Args:
            values: {역할: 비밀 참조}

        Returns:
            dict: 검사한 값 그대로
        """
        for ref in values.values():
            # envelope 문법은 데이터 계약이다. SaaS·클라우드와 무관한 이 모델에 비밀 reader(와 그 source registry)를 import하지 않는다.
            if not isinstance(ref, str) or not 1 <= len(ref) <= (196608 if ref.startswith("sealed:v3:") else 32768):
                raise ValueError("INVALID_SECRET_REFERENCE")
            if ref.startswith("sealed:"):
                # v1에는 키 ID가 없고, v2는 봉인한 키를 밝힌다.
                if not re.fullmatch(r"sealed:v1:[A-Za-z0-9_=-]{40,32758}"
                                    r"|sealed:v2:[0-9a-f]{16}:[A-Za-z0-9_=-]{40,32730}"
                                    r"|sealed:v3:[A-Za-z0-9_=-]+\.[A-Za-z0-9_=-]+\.[A-Za-z0-9_=-]+", ref):
                    raise ValueError("INVALID_SECRET_REFERENCE")
            elif ref != PLACEHOLDER_REF:
                raise ValueError("SECRET_REFERENCE_REQUIRED")
        return values

    @model_validator(mode="after")
    def bounds(self):
        """
        이름·확정 tenant, 범위·capability 중복, 값 읽기·digest·감사 capability와 GitHub 전용 옵션 조합 검사

        Returns:
            MetadataConnectionSpec: 검사를 통과한 모델 자신
        """
        if not self.name.strip() or self.tenant_confirmed and not self.tenant:
            raise ValueError("NAME_OR_CONFIRMED_TENANT_REQUIRED")
        if len({(s.kind, s.id) for s in self.scopes}) != len(self.scopes) or len(set(self.capabilities)) != len(self.capabilities):
            raise ValueError("DUPLICATE_METADATA_SCOPE_OR_CAPABILITY")
        if self.options.include_values and "issuer_value" not in self.capabilities:
            raise ValueError("VALUE_CAPABILITY_REQUIRED")
        # 값 읽기: Okta, 그리고 관리자가 연결에서 '토큰 값 읽기'를 승인한 GitLab(설치 키 지문만 남는다)
        if "issuer_value" in self.capabilities and self.provider not in ("okta", "gitlab"):
            raise ValueError("ISSUER_VALUE_CAPABILITY_NOT_SUPPORTED")
        if "issuer_digest" in self.capabilities and (self.provider != "github" or "inventory" not in self.capabilities):
            raise ValueError("ISSUER_DIGEST_CAPABILITY_NOT_SUPPORTED")
        if self.options.include_provider_hashes and "issuer_digest" not in self.capabilities:
            raise ValueError("ISSUER_DIGEST_CAPABILITY_REQUIRED")
        github_options.validate_provider_options(self.provider, self.options)
        if self.options.include_audit_events and "audit" not in self.capabilities:
            raise ValueError("AUDIT_CAPABILITY_REQUIRED")
        return self


# 중첩 메타데이터까지 모든 노드 이름을 명시한다. 컨테이너를 허용해도 그 아래 임의 키를 저장해도 된다는 뜻이 아니다.
# 모르는 원천 필드는 원본 JSON 덩어리가 아니라 adapter에서 MetadataOmission 항목이 된다.
FACT_NAME_WORDS = """
extended_status
id type kind entry length value values name display_name displayName label status state description username email
nativeApp anonymous
token_id credential_types user_id owner_id owner_status owner_profile_status issuer_id issuer_status issuer_profile_status
created_at_from_audit created_at updated_at expires_at last_used_at last_used_ips active revoked expired can_access_project
resource_type resource_id agent_id service_account_id access_level granular scopes granular_scopes observed_scopes
first_seen_at last_seen_at metadata_selection_policy metadata_merge_policy query_status unqueried_scopes
audit_event_id event_id action actor_id actor_name outcome event_types target_type target_id inventory_match_status
inventory_match_reason candidate_inventory_ids source_id excluded_metadata_fields excluded_credential_fields
owner creator actor issuer profile granular_scope permission permissions metadata summary observations identity_scope
audit interpretation context spec handler endpoint params source_ids request_url excluded_credentials excluded_metadata
matching_events matching_creation_events event_refs candidate_inventory_id names_at_event candidate_ids author_id
author_name author_class details custom_message author_email ip_address user_agent entity_type entity_id reason
received retained filtered_out pages_completed records_seen completed_at config_hash collection_contract_version
started_at provider_retention_assumed requested_start effective_start lookback_days
creation_evidence evaluation_scope token_created_at_known token_created_at_status token_created_at
token_creation_time_covered oldest_window_searched newest_window_searched stop_reason stop_reasons
scope_coverage completed_ranges planned_ranges incomplete_windows start end
createdAt expiresAt lastActiveAt systemAccountId resource orgId keyType user createdBy serviceAccount clientId clientName
ssh_sha256
updatedAt clientRevokerId clientRevocationTime disabled tokenEndpointAuthMethod record_contract principal_kind
parent_states conflict_fields warnings atlassianId account_id account products lastAccess expiry disabledStatus
validServiceAccountIds invalidServiceAccountIds credentialsCount total fields derived source query coverage_basis
accepted_records invalid_records duplicate_observations observed_at provider_generated_at
added_on approved audience author avatar branch_match_kind branch_type clone comment commits committer cordoned
created_by created_on current date default_merge_strategy downloads expires_on fingerprint fork_policy forking_mode
forks full_name full_slug groups has_issues has_publicly_visible_repos has_wiki hash hooks hostname href html
is_personal is_privacy_enforced is_private key_id key_type labels language last_used links mainbranch markup
md5_fingerprint members merge_strategies message next oauth_client owners page pagelen parent parent_fingerprint
parents participants participated_on pattern pipelines_source_branches previous project projects public_key pullrequests
repositories repository role scm self sha256_fingerprint size slug snippets subkeys target token_endpoint updated_on
users uuid version watchers workspace jwks_uri authorization_endpoint scopes_supported response_types_supported
subject_types_supported id_token_signing_alg_values_supported claims_supported keys kty kid use alg n e x y crv x5c
x5t x5t#S256 apiToken.read profile.read profile.write lifecycle.enable lifecycle.disable lifecycle.delete
key restrictions api_targets browser_key_restrictions server_key_restrictions android_key_restrictions ios_key_restrictions
service methods allowed_referrers allowed_ips allowed_bundle_ids allowed_applications sha1_fingerprint package_name
gemini_key_policy
locked
project_id project_number location secret_id version_id service_account_email key_algorithm key_origin key_type
valid_after_time valid_before_time disabled_reason deleted rotation_period next_rotation_time labels tags enabled
created updated not_before expires managed content_type recoverable_days recovery_level uri key_ops vault_uri
installation_id app_id app_slug organization enterprise login repository_id repository_name repository_selection
single_file_name single_file_paths permissions_result permission_name actor_type event_type action_type visibility
token_type expires_in issued_at last_accessed_at authorized_user authorized_user_id creator_id scopes_requested
allow repository_ids integration_id audit_category audit_action client_id team_id enterprise_id bot_id is_bot
channel_id channel_name configuration_revision schema_version report_type collection_mode requested_account_ids
window_start window_end source_status source_reasons http_status reason_code retry_at contract_version code_commit
code_digest secret_version payload_crc32c resource_name secret_name annotations count result code identity subject
origin origin_id identities extern_uid saml_provider_id
target_kind relationship confidence match_basis observation_time effective_at state_basis missing_fields invalid_fields
sources source_name method path digest algorithm material_kind key_id scheme generated_at normalization_version
inventory_id identity instance namespace native_id family families first_seen last_seen first_seen_at_this_run
last_seen_at_this_run observation next_url cursor pages error at task_id stage code_location diagnostics
graphql_errors query_definition line column typeName fieldName metadata_policy canAccessProject expiresAt
lastUsed createdByUser webUrl
scope query_scope event_details_file evidence profile_status with_shared include_subgroups per_page pagination
order_by sort created_after created_before code_provenance execution_history created_by_user_id full_path parent_id
path_with_namespace web_url access group_id
operation mode stage attempt page_number row_index container_name completed data items field_types coverage run_status
requests received_records saved_records last_http_status page_count record_quality assessed_records identified_records
unique_identities duplicate_records unidentified_records identity_not_configured_records redactions secret_fields_omitted
sensitive_values_omitted truncated_nodes normalized_utc expired_at_observation provider environment queried_org_id
connection_profile finished_at inventory_complete requested_sources limits max_pages max_records max_requests max_seconds
timeout retries max_retry_wait max_targets max_targets_per_kind page_size pageSize org_api_tokens_page_size target_discovery
service_account_ids user_ids oauth_client_ids invalid_identifiers targets targets_omitted_by_limit key_details_omitted_by_limit
runner_details_omitted_by_limit count_ids_exceeding_contract_limit not_requested_no_observed_targets not_requested_by_configuration
not_requested_operations not_requested_by_mode public_listing_contract_unverified count_comparisons listing count_operation
listed_unique_ids reported_count equal_at_observation proves_completeness identity_link_candidates provider_id kinds basis
comparison_scope requested_account_count
counts unambiguous_credentials conflicted_identities identities warning_counts
appType userStatus allowed access_tokens container serviceAccountId namespaces issuer_name audit_event_counts
event_name target_details locations consecutive_429 retry_after_seconds
feature replacement collection_scope collector_version access_billable account_status account_type apiToken.delete
characteristics createdById department email.set extended_profile job_title last_active lifecycle.enablement locale
meta nickname not_mentionable picture prev product_access url zoneinfo manager
uid deleted_at destroyed_at lifecycle_state value_read_status error_code error_counts
objects_seen pages_read accounts_checked accounts_seen locations_seen locations_checked
keys_checked series_seen points_seen selection api_states relation evidence_source evidence_id
evidence_class coverage_path log_name insert_id method_name request_count caller_identity
policy_resource condition_present effective_access
inherited_policies deny_policies principal_access_boundaries membership_resolution condition_evaluation
@timestamp _document_id access_granted_at access_tokens_url actor_ip actor_is_agent actor_is_bot
actor_location added_by age_days allowed_actions application application_client_id application_id
application_name application_type archived authorization_count authorization_id organization_id
authorization_state authorized_credential_expires_at authorized_credential_id
authorized_credential_note authorized_credential_title authorized_organizations avatar_url
business business_id can_approve_pull_request_reviews checks conclusion credential_accessed_at
credential_authorized_at credential_id credential_instance_count credential_state credential_type
default_branch default_workflow_permissions effective_access_state enterprise_authorized event
events exempt_administrators expiry_status expiry_unknown explanation has_multiple_single_files
head_branch head_repository head_sha html_url installation integration item_type jobs
key_metadata_error managed_oauth_access_id managed_oauth_scopes managed_token_id
managed_token_scopes never_expires new_state next_expires_at node_id oauth_application
oauth_application_id oauth_credential_type old_access old_permissions old_scopes
old_token_expiration operation_type org org_id owner_type past_expiration_policy
past_expiration_policy_basis policy previous_state private programmatic_access_type
public_key_last_used public_repo pushed_at read_only repo repo_id repositories_url request_id
requested_repositories require_approval_for_fork_pr_workflows run run_attempt run_id run_number
run_started_at run_workflows_from_fork_pull_requests runner_group_id runner_group_name runner_id
runner_name send_secrets_and_variables send_write_tokens_to_workflows sha_pinning_required
site_admin source_endpoint source_scope state_reason suspended_at suspended_by title
token_expiration token_expired token_expires_at token_last_eight token_last_used_at token_name
token_scopes triggering_actor user_programmatic_access_id user_programmatic_access_name
user_programmatic_access_request_id verified workflow_id workflow_name workflow_runs
revoked_at revoked_by client workspaces is_enterprise_managed idp_issuer last_active_at
environment_scope variable_type protected masked hidden variable_raw usage_type can_push is_admin
developer_type is_internal approved_at approved_by last_change last_change_at
spki_sha256 allowed_scopes allowed_grant_types allowed_redirect_uris expire_time client_type code_id
key_size hsm_protected exportable principal_id tenant_id
issuer_url certificate_expires_at client_uuid certificate_attribute timestamp expiration remaining_count
impersonation fingerprints
evidence_kind collection_source
storage_product insecure_ssl
group_name group_type is_secret is_read_only scheme subscription_id vault
secret_type key_vault_url secret_version api_version
functions_backend functions_key_role functions_key_path functions_backend_reference credential_format
scope_id protocol
device_id module_id generation_id registration_id id_scope enrollment_group_id host
audit_bridge_scope audit_token_bindings edition occurred_at
tenant
kubernetes_resource_kind kubernetes_namespace kubernetes_service_account kubernetes_service_account_uid
kubernetes_uid kubernetes_issued_credential_id kubernetes_audit_id kubernetes_origin kubernetes_signer_name
kubernetes_ca_sha256 kubernetes_certificate_sha256 approved_certificate_sha256 client_certificate_sha256
account_sid region flags
app_name secret_hint thumbprint owner_tenant principal_type target_object_id usage
"""
FACT_NAMES = frozenset(FACT_NAME_WORDS.split())
# 경로 구간 이름이 이 중 하나면(대소문자 무시) 사실로 저장하지 않는다.
_FORBIDDEN_FACTS = {"secret", "secret_key", "secret_access_key", "access_token", "refresh_token", "session_token", "client_secret", "private_key", "authorization", "raw", "raw_content", "raw_secret", "password"}
FactScalar = StrictStr | StrictInt | StrictFloat | StrictBool


class MetadataFact(MetadataModel):
    """승인 이름의 사실 하나(스칼라 값, 또는 객체·배열 자식)"""

    name: str = Field(min_length=1, max_length=512)
    state: Literal["PRESENT", "NULL", "MISSING", "INVALID"] = "PRESENT"
    value: FactScalar | list[FactScalar] | None = None
    container: Literal["object", "array"] | None = None
    children: list[MetadataFact] = Field(default_factory=list, max_length=512)
    reason: Code | None = None

    @field_validator("name")
    @classmethod
    def field_name(cls, value):
        """
        이름(또는 JSON pointer)의 구간마다 승인 이름인지 검사

        Args:
            value: 사실 이름 또는 JSON pointer

        Returns:
            str: 검사한 값 그대로
        """
        # JSON pointer로 adapter의 정확한 필드 경로를 남길 수 있지만, 숫자가 아닌 구간은 모두 승인 이름과 대조한다.
        parts = value.strip("/").split("/")
        if any((part not in FACT_NAMES and not part.isdecimal()) or part.lower() in _FORBIDDEN_FACTS for part in parts):
            raise ValueError("UNAPPROVED_METADATA_FIELD")
        return value

    @model_validator(mode="after")
    def shape(self):
        """
        값·자식·컨테이너 조합과 값의 안전성 검사

        공개키 블록(public_key·key·entry 이름)만 긴 PEM 공개키를 허용하고, 그 밖의 문자열은 metadata_text로 검사한다.
        직렬화된 JSON 객체·배열 문자열은 SERIALIZED_PAYLOAD_NOT_ALLOWED로 거절한다.

        Returns:
            MetadataFact: 검사를 통과한 모델 자신
        """
        if self.state != "PRESENT" and (self.value is not None or self.children or self.container is not None):
            raise ValueError("ABSENT_OR_INVALID_FACT_HAS_VALUE")
        if self.value is not None and self.children:
            raise ValueError("FACT_SCALAR_AND_CHILDREN")
        if self.container is not None and self.value is not None:
            raise ValueError("FACT_CONTAINER_AND_VALUE")
        if self.container != "array" and len({c.name for c in self.children}) != len(self.children):
            raise ValueError("DUPLICATE_METADATA_FIELD")
        if self.state == "INVALID" and self.reason is None:
            raise ValueError("INVALID_FACT_REASON_REQUIRED")
        values = self.value if isinstance(self.value, list) else [self.value]
        if len(values) > 1000:
            raise ValueError("FACT_VALUE_LIMIT")
        for value in values:
            if isinstance(value, str):
                public_block = (self.name.strip("/").split("/")[-1] in ("public_key", "key", "entry")
                                and value.startswith(("-----BEGIN PUBLIC KEY-----", "-----BEGIN PGP PUBLIC KEY BLOCK-----")))
                if public_block:
                    if len(value) > 65536 or _SECRET.search(value) or re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", value):
                        raise ValueError("UNSAFE_PUBLIC_KEY_METADATA")
                else:
                    metadata_text(value)
                if value.lstrip().startswith(("{", "[")):
                    try:
                        decoded = json.loads(value)
                    except (ValueError, RecursionError):
                        decoded = None
                    if isinstance(decoded, (dict, list)):
                        raise ValueError("SERIALIZED_PAYLOAD_NOT_ALLOWED")
            if isinstance(value, float) and not (-1e100 < value < 1e100):
                raise ValueError("INVALID_FACT_NUMBER")
        return self


class MetadataOmission(MetadataModel):
    """저장하지 않은 필드의 경로와 이유"""

    path: str = Field(min_length=1, max_length=512)
    reason: Code

    _path = field_validator("path")(metadata_text)


class MetadataPermission(MetadataModel):
    """SaaS·클라우드가 알려 준 권한·scope·역할·제한 하나"""

    kind: Literal["scope", "permission", "role", "repository_grant", "restriction"] = "permission"
    name: str = Field(min_length=1, max_length=256)
    resource_kind: str = Field(default="", max_length=64)
    resource_id: str = Field(default="", max_length=512)
    effect: Literal["ALLOW", "DENY", "UNKNOWN"] = "UNKNOWN"
    actions: list[str] = Field(default_factory=list, max_length=250)
    conditions: list[MetadataFact] = Field(default_factory=list, max_length=100)

    _labels = field_validator("resource_kind", "resource_id")(metadata_text)

    @field_validator("name")
    @classmethod
    def safe_name(cls, value):
        """공개된 GitHub 권한 이름 그대로만 비밀 모양 검사에서 뺀다(다른 칸은 그대로 검사)"""
        if value in {"secret_scanning_bypass_requests", "repository.secret_scanning_bypass_requests"}:
            return value
        return metadata_text(value)

    @field_validator("actions")
    @classmethod
    def safe_actions(cls, values):
        """
        action마다 metadata_text로 검사

        Args:
            values: action 목록

        Returns:
            list[str]: 검사한 action
        """
        return [metadata_text(value) for value in values]


class EntityIdentity(MetadataModel):
    """SaaS·클라우드 객체 하나의 신원(SaaS·클라우드·origin·tenant·종류·객체 ID)"""

    provider: Provider
    origin: str
    tenant: str = Field(default="", max_length=512)
    tenant_confirmed: bool = False
    kind: ObjectKind
    object_id: str = Field(min_length=1, max_length=2048)

    _origin = field_validator("origin")(_metadata_origin)
    _labels = field_validator("tenant", "object_id")(metadata_text)

    def key(self, connection_id) -> str:
        """
        entity 키 digest

        tenant가 확정되지 않았으면 연결 ID로 범위를 나눈다(다른 연결의 같은 객체 ID와 섞이지 않게).

        Args:
            connection_id: 관측한 연결 ID

        Returns:
            str: 64자 16진수 digest
        """
        tenancy = self.tenant if self.tenant_confirmed else "connection:" + str(connection_id)
        return digest([2, self.provider, self.origin, tenancy, self.kind, self.object_id])


class MetadataProvenance(MetadataModel):
    """레코드의 출처(작업 이름·관측 시각·리소스 ID·SaaS·클라우드 생성 시각)"""

    operation: str = Field(min_length=1, max_length=128)
    observed_at: str = Field(max_length=40)
    resource_id: str = Field(default="", max_length=2048)
    provider_generated_at: str | None = Field(default=None, max_length=40)
    source_commit: str | None = Field(default=None, pattern=r"^[0-9a-f]{40}$")
    contract_version: str = Field(default="1", max_length=64)

    _labels = field_validator("operation", "resource_id", "contract_version")(metadata_text)
    _times = field_validator("observed_at", "provider_generated_at")(timestamp)


# '토큰 값 읽기'를 승인한 GitLab 연결이 값 지문을 싣는 작업(cremore.engine.gitlab.inventory.inventory_sync.VALUE_LISTS와 같다)
GITLAB_VALUE_OPERATIONS = frozenset({"gitlab.pipeline_triggers", "gitlab.project_runner_registration",
                                     "gitlab.group_runner_registration", "gitlab.error_tracking_client_keys"})


class MetadataValueMatch(MetadataModel):
    """값 비교 근거(값 지문·SaaS·클라우드 digest·식별자·미해결)와 그 비교 계약"""

    evidence: Literal["VALUE", "PROVIDER_DIGEST", "IDENTIFIER", "UNRESOLVED"]
    reference: str = Field(min_length=1, max_length=2048)
    version: str = Field(default="", max_length=256)
    version_state: Literal["CURRENT", "PREVIOUS", "DELETED", "DESTROYED", "UNKNOWN"] = "UNKNOWN"
    credential_type: Code = "UNKNOWN"
    fingerprint: Digest | None = None
    provider_digest: Digest | None = None
    session_fingerprint: Digest | None = None
    identifier: str = Field(default="", max_length=512)
    scheme: FingerprintScheme = SCHEME
    key_id: Digest
    material_kind: Literal["credential", "component"] = "credential"
    engine_digest: Digest
    policy_digest: Digest
    read_at: str = Field(max_length=40)
    reason: Code | None = None

    _labels = field_validator("reference", "version", "identifier")(metadata_text)
    _time = field_validator("read_at")(timestamp)

    @model_validator(mode="after")
    def evidence_fields(self):
        """
        evidence 종류와 칸 조합 검사(값 근거만 지문, SaaS·클라우드 digest는 GitHub 방식, 미해결은 이유 필수 등)

        Returns:
            MetadataValueMatch: 검사를 통과한 모델 자신
        """
        if self.session_fingerprint is not None and (self.evidence != "VALUE" or self.credential_type != "AWS_ACCESS_KEY"
                                                    or not re.fullmatch(r"ASIA[A-Z0-9]{16}", self.identifier)):
            raise ValueError("SESSION_VALUE_EVIDENCE_REQUIRED")
        if self.provider_digest is not None and (self.evidence != "VALUE" or self.credential_type != "GITHUB_TOKEN"):
            raise ValueError("GITHUB_VALUE_DIGEST_REQUIRED")
        if (self.evidence in {"VALUE", "PROVIDER_DIGEST"}) != (self.fingerprint is not None):
            raise ValueError("VALUE_FINGERPRINT_REQUIRED")
        if (self.evidence == "PROVIDER_DIGEST") != (self.scheme == "github-token-sha256/hmac-sha256-v1"):
            raise ValueError("PROVIDER_DIGEST_SCHEME_REQUIRED")
        if self.evidence == "IDENTIFIER" and not self.identifier:
            raise ValueError("IDENTIFIER_REQUIRED")
        if self.evidence == "UNRESOLVED" and self.reason is None:
            raise ValueError("VALUE_FAILURE_REASON_REQUIRED")
        return self


class MetadataValueContract(MetadataModel):
    """값 비교 계약(지문 방식·설치 키 ID·재료 종류·엔진·정책 digest)"""

    scheme: FingerprintScheme = SCHEME
    key_id: Digest
    material_kind: Literal["credential", "component"] = "credential"
    engine_digest: Digest
    policy_digest: Digest


class MetadataRecordBase(MetadataModel):
    """레코드 공통 칸(범위·용도·출처·사실·생략)"""

    scope: MetadataScope
    purpose: Purpose = "issuer_inventory"
    provenance: MetadataProvenance
    facts: list[MetadataFact] = Field(default_factory=list, max_length=512)
    omissions: list[MetadataOmission] = Field(default_factory=list, max_length=512)

    @model_validator(mode="after")
    def bounded_facts(self):
        """
        사실 이름 중복과 전체 사실 트리 한도(깊이 6, 노드 2,048개, 권한 조건 포함) 검사

        Returns:
            MetadataRecordBase: 검사를 통과한 모델 자신
        """
        if len({f.name for f in self.facts}) != len(self.facts):
            raise ValueError("DUPLICATE_METADATA_FIELD")
        pending = [(f, 1) for f in self.facts]
        if hasattr(self, "permissions"):
            pending.extend((f, 1) for p in self.permissions for f in p.conditions)
        count = 0
        while pending:
            fact, depth = pending.pop()
            count += 1
            if depth > 6 or count > 2048:
                raise ValueError("METADATA_FACT_LIMIT")
            pending.extend((child, depth + 1) for child in fact.children)
        return self


class EntityObservation(MetadataRecordBase):
    """SaaS·클라우드 객체 하나의 관측(신원·권한·상태·값 근거)"""

    record_type: Literal["entity_observation"] = "entity_observation"
    identity: EntityIdentity
    permissions: list[MetadataPermission] = Field(default_factory=list, max_length=250)
    provider_state: str = Field(default="UNKNOWN", max_length=64)
    normalized_state: Literal["ACTIVE", "INACTIVE", "EXPIRED", "REVOKED", "DELETED", "DISABLED", "PENDING", "UNKNOWN"] = "UNKNOWN"
    state_basis: Literal["PROVIDER_REPORTED", "OBSERVED", "UNKNOWN"] = "UNKNOWN"
    effective_at: str | None = Field(default=None, max_length=40)
    value_match: MetadataValueMatch | None = None

    _state = field_validator("provider_state")(metadata_text)
    _effective = field_validator("effective_at")(timestamp)


class MetadataRelation(MetadataRecordBase):
    """두 객체 사이의 관계(소유·생성·접근 등)와 그 근거·확신도"""

    record_type: Literal["relation"] = "relation"
    subject: EntityIdentity
    target: EntityIdentity
    relation: Literal["owns", "created_by", "used", "can_access", "grants", "member_of", "contains", "installed_on", "authorized_by", "provider_reference", "candidate_match", "stored_in", "revoked_by"]
    match_basis: Literal["PROVIDER_ID", "PROVIDER_EXPLICIT", "AUDIT_REFERENCE", "IDENTIFIER", "CANDIDATE", "POLICY"]
    confidence: Literal["EXACT", "IDENTIFIER", "CANDIDATE", "UNKNOWN"] = "UNKNOWN"
    window_start: str | None = None
    window_end: str | None = None

    _times = field_validator("window_start", "window_end")(timestamp)

    @model_validator(mode="after")
    def evidence_confidence(self):
        """
        후보·식별자·정책 근거로는 EXACT 확신도를 줄 수 없음

        Returns:
            MetadataRelation: 검사를 통과한 모델 자신
        """
        if self.confidence == "EXACT" and self.match_basis in ("CANDIDATE", "IDENTIFIER", "POLICY"):
            raise ValueError("RELATION_CONFIDENCE_CONFLICT")
        return self


class ProviderEvent(MetadataRecordBase):
    """SaaS·클라우드 이벤트 하나(감사 로그 항목 등)와 그 대상·근거"""

    record_type: Literal["provider_event"] = "provider_event"
    event_id: str = Field(min_length=1, max_length=512)
    event_type: str = Field(min_length=1, max_length=128)
    occurred_at: str = Field(max_length=40)
    subject: EntityIdentity | None = None
    target: EntityIdentity | None = None
    match_basis: Literal["PROVIDER_ID", "PROVIDER_EXPLICIT", "AUDIT_REFERENCE", "IDENTIFIER", "CANDIDATE", "UNKNOWN"] = "UNKNOWN"
    confidence: Literal["EXACT", "IDENTIFIER", "CANDIDATE", "UNKNOWN"] = "UNKNOWN"
    value_match: MetadataValueMatch | None = None

    _labels = field_validator("event_id", "event_type")(metadata_text)
    _time = field_validator("occurred_at")(timestamp)

    @model_validator(mode="after")
    def evidence_confidence(self):
        """
        후보·식별자·모름 근거로는 EXACT 확신도를 줄 수 없음

        Returns:
            ProviderEvent: 검사를 통과한 모델 자신
        """
        if self.confidence == "EXACT" and self.match_basis in ("CANDIDATE", "IDENTIFIER", "UNKNOWN"):
            raise ValueError("EVENT_CONFIDENCE_CONFLICT")
        return self


class RecordQuality(MetadataModel):
    """작업 보고의 레코드 품질 집계(식별·중복·누락·잘못된 레코드 수)"""

    records: int = Field(default=0, ge=0)
    identified: int = Field(default=0, ge=0)
    missing_id: int = Field(default=0, ge=0)
    invalid_id: int = Field(default=0, ge=0)
    duplicates: int = Field(default=0, ge=0)
    conflicting: int = Field(default=0, ge=0)
    invalid_records: int = Field(default=0, ge=0)
    assessed_records: int = Field(default=0, ge=0)
    identified_records: int = Field(default=0, ge=0)
    unique_identities: int = Field(default=0, ge=0)
    duplicate_records: int = Field(default=0, ge=0)
    unidentified_records: int = Field(default=0, ge=0)
    identity_not_configured_records: int = Field(default=0, ge=0)


class FieldCatalogEntry(MetadataModel):
    """응답 필드 경로 하나와 관측한 타입"""

    path: str = Field(min_length=1, max_length=512)
    types: list[Literal["null", "string", "number", "boolean", "object", "array", "integer", "missing", "invalid"]] = Field(min_length=1, max_length=9)

    _path = field_validator("path")(metadata_text)


class OperationReport(MetadataRecordBase):
    """수집 작업 하나의 보고(상태·이유·페이지·레코드 수·완전성 주장·값 읽기 상태)"""

    record_type: Literal["operation_report"] = "operation_report"
    status: Literal["COMPLETE", "PARTIAL", "FAILED", "UNSUPPORTED", "UNKNOWN", "NOT_REQUESTED"]
    reasons: list[Code] = Field(default_factory=list, max_length=100)
    pages: int = Field(default=0, ge=0, le=100000)
    received_records: int = Field(default=0, ge=0, le=10000000)
    saved_records: int = Field(default=0, ge=0, le=10000000)
    expected_records: int | None = Field(default=None, ge=0, le=10000000)
    proves_completeness: bool = False
    record_quality: RecordQuality = Field(default_factory=RecordQuality)
    field_catalog: list[FieldCatalogEntry] = Field(default_factory=list, max_length=512)
    shape: Literal["object", "array", "scalar", "empty", "unknown"] = "unknown"
    native_schema_version: str = Field(default="", max_length=64)
    report_type: str = Field(default="", max_length=128)
    collection_mode: str = Field(default="", max_length=64)
    window_start: str | None = None
    window_end: str | None = None
    value_access: Literal["NOT_REQUESTED", "COMPLETE", "PARTIAL", "FAILED"] = "NOT_REQUESTED"
    value_contract: MetadataValueContract | None = None

    _labels = field_validator("native_schema_version", "report_type", "collection_mode")(metadata_text)
    _times = field_validator("window_start", "window_end")(timestamp)


# record_type으로 구분하는 레코드 합 타입과 그 검사기
MetadataRecord = Annotated[EntityObservation | MetadataRelation | ProviderEvent | OperationReport, Field(discriminator="record_type")]
RECORD_ADAPTER = TypeAdapter(MetadataRecord)


class MetadataContract(MetadataModel):
    """schema 2 실행 계약(범위 digest, 수집기 주체, 비밀 참조를 뺀 spec 사본)"""

    schema_version: Literal[2] = 2
    tool_version: Literal["0.1.0"] = APP_VERSION
    normalization_version: Literal["cremore-provider-metadata-v1"] = "cremore-provider-metadata-v1"
    scope_digest: Digest
    principal_id: str | None = Field(default=None, max_length=512)
    principal_verified: bool = False
    spec_snapshot: MetadataConnectionSpec | None = None

    @field_validator("principal_id")
    @classmethod
    def principal(cls, value):
        """
        수집기 주체 ID를 metadata_text로 검사

        Args:
            value: 주체 ID (없으면 None)

        Returns:
            str | None: 검사한 값, 값이 없으면 None
        """
        return metadata_text(value) if value is not None else None

    @model_validator(mode="after")
    def identity_proof(self):
        """
        확인된 주체에는 ID가 있어야 하고, spec 사본에는 비밀 참조가 없어야 함

        Returns:
            MetadataContract: 검사를 통과한 모델 자신
        """
        if self.principal_verified and not self.principal_id:
            raise ValueError("VERIFIED_PRINCIPAL_REQUIRED")
        if self.spec_snapshot is not None and self.spec_snapshot.secret_refs:
            raise ValueError("CONTRACT_SECRET_REFERENCES_FORBIDDEN")
        return self


def metadata_contract(spec, *, principal_id=None, principal_verified=False):
    """
    연결 spec으로 실행 계약을 만듦(spec 사본에서 비밀 참조는 비운다)

    Args:
        spec: MetadataConnectionSpec
        principal_id: 수집기가 확인한 주체 ID
        principal_verified: 주체를 SaaS·클라우드에서 확인했는지

    Returns:
        MetadataContract: 범위 digest·주체·spec 사본
    """
    return MetadataContract(scope_digest=digest(spec.model_dump()), principal_id=principal_id,
                            principal_verified=principal_verified,
                            spec_snapshot=MetadataConnectionSpec.model_validate({**spec.model_dump(), "secret_refs": {}}))


# 범위 digest는 기본값을 포함한 모델의 모든 옵션을 덮는다. 그래서 옵션만 추가한 릴리스도 저장된 모든 연결·실행의
# digest를 바꾼다. 아래 두 함수의 호출자는 같은 revision도 요구하며, 같은 revision 안에서는 저장된 spec이 바뀔 수 없다.
# digest를 다르게 만드는 것은 코드뿐이고, 두 함수는 그 차이만 봐준다.
def same_contract(a, b):
    """
    저장된 두 실행 계약이 지금 모델로 읽었을 때 같은 범위·주체를 묶는지

    Args:
        a: 실행 계약 dict
        b: 실행 계약 dict

    Returns:
        bool: spec 사본이 있으면 범위 digest를 뺀 나머지가 같을 때 True, 없으면 계약 전체가 같을 때 True
    """
    left, right = MetadataContract.model_validate(a), MetadataContract.model_validate(b)
    if left.spec_snapshot is None or right.spec_snapshot is None:
        return left == right
    return left.model_dump(exclude={"scope_digest"}) == right.model_dump(exclude={"scope_digest"})


def scope_matches(contract, spec):
    """
    저장된 실행 계약이 이 연결 spec을 묶는지

    Args:
        contract: 실행 계약 dict
        spec: 연결 spec (저장된 dict 또는 모델)

    Returns:
        bool: spec 사본이 같으면 True, 사본이 없는 기존 계약은 범위 digest가 같으면 True
    """
    current = spec if isinstance(spec, MetadataConnectionSpec) else MetadataConnectionSpec.model_validate(spec)
    stored = MetadataContract.model_validate(contract)
    if stored.spec_snapshot is None:
        return stored.scope_digest in {digest(current.model_dump()), digest(spec) if isinstance(spec, dict) else ""}
    return stored.spec_snapshot == metadata_contract(current).spec_snapshot


class MetadataStart(MetadataModel):
    """수집 실행 시작 요청(연결 revision·요청 ID·계약)"""

    revision: int = Field(ge=1)
    request_id: str = Field(pattern=r"^[0-9a-fA-F-]{36}$")
    contract: MetadataContract


class MetadataBatch(MetadataModel):
    """번호 붙은 레코드 배치(최대 MAX_BATCH개, JSON 2,000,000바이트 이하)"""

    schema_version: Literal[2] = 2
    index: int = Field(ge=0, le=100000)
    items: list[MetadataRecord] = Field(min_length=1, max_length=MAX_BATCH)

    @model_validator(mode="after")
    def byte_limit(self):
        """
        JSON이 2,000,000바이트를 넘으면 METADATA_BATCH_LIMIT

        Returns:
            MetadataBatch: 검사를 통과한 모델 자신
        """
        if len(self.model_dump_json().encode()) > 2000000:
            raise ValueError("METADATA_BATCH_LIMIT")
        return self


class MetadataFinish(MetadataModel):
    """수집 실행 종료 요청(배치·항목 수, 상태, 이유 코드)"""

    schema_version: Literal[2] = 2
    batch_count: int = Field(ge=0, le=100000)
    item_count: int = Field(ge=0, le=250000)
    status: Literal["COMPLETE", "PARTIAL", "FAILED"]
    reasons: list[Code] = Field(default_factory=list, max_length=100)


class MetadataPage(MetadataModel):
    """adapter가 내는 페이지 하나(레코드·checkpoint·수집기 주체·상태·재시도 대기)"""

    records: list[MetadataRecord] = Field(default_factory=list, max_length=5000)
    checkpoint: dict = Field(default_factory=dict)
    principal_id: str | None = Field(default=None, max_length=512)
    principal_verified: bool = False
    status: Literal["COMPLETE", "PARTIAL", "FAILED", "WAITING"] | None = None
    reasons: list[Code] = Field(default_factory=list, max_length=100)
    retry_after_seconds: int = Field(default=METADATA_RETRY_AFTER_SECONDS, ge=1, le=3600)

    @field_validator("checkpoint")
    @classmethod
    def safe_checkpoint(cls, value):
        """
        checkpoint_json으로 검사

        Args:
            value: adapter checkpoint

        Returns:
            dict: 검사한 checkpoint
        """
        return checkpoint_json(value)


def checkpoint_json(value):
    """
    checkpoint를 작업 상태로 저장해도 되는지 검사

    작업 상태 규칙(safe_task_state)에 더해 깊이 24·노드 100,000개 한도를 지키고, 비밀 표지나 제어 문자가 든
    문자열은 UNSAFE_METADATA_CHECKPOINT로 거절한다.

    Args:
        value: adapter checkpoint

    Returns:
        dict: 검사한 checkpoint
    """
    value = safe_task_state(value)
    pending = [(value, 0)]
    count = 0
    while pending:
        node, depth = pending.pop()
        count += 1
        if depth > 24 or count > 100000:
            raise ValueError("METADATA_CHECKPOINT_LIMIT")
        if isinstance(node, dict):
            pending.extend((v, depth + 1) for v in node.values())
        elif isinstance(node, list):
            pending.extend((v, depth + 1) for v in node)
        elif isinstance(node, str) and (_SECRET.search(node) or _CONTROL.search(node)):
            raise ValueError("UNSAFE_METADATA_CHECKPOINT")
    return value


def entity_id(identity: EntityIdentity, connection_id) -> uuid.UUID:
    """
    신원의 entity ID(같은 신원이면 언제나 같은 uuid5)

    Args:
        identity: EntityIdentity
        connection_id: 관측한 연결 ID (tenant가 확정되지 않았을 때 범위를 나눔)

    Returns:
        uuid.UUID: entity ID
    """
    return uuid.uuid5(uuid.NAMESPACE_URL, "cremore:coverage-entity:" + identity.key(connection_id))


def in_metadata_scope(spec: MetadataConnectionSpec, item: MetadataRecord) -> bool:
    """
    레코드가 연결의 승인 범위 안인지 검사

    범위·신원(SaaS·클라우드·origin·tenant)·레코드 종류에 맞는 capability를 보고, 값 근거가 있는 레코드는 GitHub의
    keyed SaaS·클라우드 digest를 켠 Enterprise 범위에서만 받는다.

    Args:
        spec: MetadataConnectionSpec
        item: 레코드

    Returns:
        bool: 범위 안이면 True
    """
    if item.scope not in spec.scopes:
        return False
    identities = ([item.identity] if isinstance(item, EntityObservation) else
                  [i for i in (getattr(item, "subject", None), getattr(item, "target", None)) if i])
    if any((i.provider, i.origin, i.tenant, i.tenant_confirmed) !=
           (spec.provider, spec.origin, spec.tenant, spec.tenant_confirmed) for i in identities):
        return False
    capability = ("relations" if isinstance(item, MetadataRelation) else "audit" if isinstance(item, ProviderEvent)
                  else "inventory")
    # Okta·Entra·GitLab 감사 단독 수집: 보고서와 감사가 밝힌 생성·폐기 관계도 감사 능력으로 받는다
    if (spec.provider in ("okta", "entra", "gitlab") and set(spec.capabilities) == {"audit"} and item.purpose == "usage"
            and spec.options.include_audit_events
            and (isinstance(item, OperationReport) or (isinstance(item, MetadataRelation)
                and item.relation in {"created_by", "revoked_by"} and item.match_basis == "AUDIT_REFERENCE"
                and item.confidence == "EXACT"))):
        capability = "audit"
    if capability not in spec.capabilities:
        return False
    if isinstance(item, ProviderEvent) and item.value_match is not None:
        # 활동 요약 뒤의 토큰, 또는 SSO 승인 항목이 가리키는 관리 토큰에 대한 GitHub 감사 해시를 설치 키로 다시 묶은 값.
        # 그 이벤트 하나만 가리킨다.
        match = item.value_match
        audit_scope = item.scope.kind == "enterprise" or (
            item.scope.kind == "organization" and spec.tenant_confirmed
            and spec.options.mode == "organization" and spec.options.include_audit_events
            and item.provenance.operation in {"github.org_audit", "github.org_git_audit"})
        return (spec.provider == "github" and item.purpose == "usage"
                and (item.event_type == "token_activity" or item.event_type.startswith("org_credential_authorization."))
                and audit_scope and spec.options.include_provider_hashes
                and "issuer_digest" in spec.capabilities and match.evidence == "PROVIDER_DIGEST"
                and match.credential_type == "GITHUB_TOKEN" and match.material_kind == "credential"
                and match.reference == item.event_id and not match.version and match.version_state == "UNKNOWN")
    if isinstance(item, EntityObservation) and item.value_match is not None:
        # 발급 토큰에 대한 GitHub keyed digest, 그리고 '토큰 값 읽기'를 승인한 GitLab 연결이 읽은 값의 설치 키 지문
        # (파이프라인 트리거·러너 등록 토큰·오류 추적 클라이언트 키 — 그 목록의 작업 이름으로만)
        match = item.value_match
        if spec.provider == "gitlab":
            return (match.evidence == "VALUE" and item.purpose == "issuer_inventory" and item.identity.kind == "credential"
                    and spec.options.include_values and "issuer_value" in spec.capabilities
                    and match.material_kind == "credential" and match.reference == item.identity.object_id
                    and item.provenance.operation in GITLAB_VALUE_OPERATIONS)
        return (match.evidence == "PROVIDER_DIGEST" and spec.provider == "github"
                and item.purpose == "issuer_inventory"
                and item.identity.kind == "credential" and item.scope.kind == "enterprise"
                and spec.options.include_provider_hashes and "issuer_digest" in spec.capabilities
                and match.material_kind == "credential" and match.reference == item.identity.object_id
                and not match.version and match.version_state == "UNKNOWN")
    if isinstance(item, OperationReport) and (item.value_access != "NOT_REQUESTED" or item.value_contract is not None):
        return (item.value_contract is not None and item.value_contract.scheme == "github-token-sha256/hmac-sha256-v1"
                and spec.provider == "github" and item.purpose == "issuer_inventory"
                and item.scope.kind == "enterprise" and spec.options.include_provider_hashes
                and "issuer_digest" in spec.capabilities and item.value_contract.material_kind == "credential")
    return True
