"""
coverage 수집·제출의 schema 1 계약(크기 제한, 비밀값 없음)

연결 spec(ConnectionSpec), 관측(Observation), 실행 시작·배치·종료 모델과 관측이 연결 범위 안인지 보는
in_scope를 둔다. 비밀 원문은 어떤 모델에도 들어가지 않고 설치 키 HMAC 지문만 담는다.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, field_validator, model_validator

from cremore.config import (
    APP_VERSION,
    COLLECTOR_MAX_REQUESTS,
    COVERAGE_FRESHNESS_HOURS,
    COVERAGE_MAX_RECORDS,
    COVERAGE_MAX_VALUE_BYTES,
    COVERAGE_WINDOW_DAYS,
)

MAX_BATCH = 250
VERSION = 1
SCHEME = "cremore-credential-fingerprint-v1/hmac-sha256"
# schema 1 SaaS·클라우드별 용도: 발급 목록(issuer_inventory), 사용 근거(usage)
V1_PURPOSE = {"aws_iam": "issuer_inventory", "aws_cloudtrail": "usage"}
# credential_owner(issued)로 발급 키의 소유자(서비스 쪽 이름)를 알려 주는 schema 1 발급자.
# schema 2 SaaS·클라우드는 adapter 등록(cremore.engine.coverage.provider_registry_engine)에 둔다.
V1_OWNERS = {"aws_iam": "cremore.engine.aws.iam_owner_engine"}
Code = Annotated[str, Field(pattern=r"^[A-Z][A-Z0-9_]{0,95}$")]
Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_SECRET_MARKER = re.compile(r"(?:gh[pousr]_|github_pat_|ntn_|gl(?:pat|dt|agent|ptt|rt|ft|oas)-|glet_|ABSKQmVkcm9ja0FQSUtleS|hvs\.|hvo_secret_|-----BEGIN .*PRIVATE KEY)")


def safe_label(value: str) -> str:
    """
    메타데이터 문자열에 제어 문자나 비밀 표지가 없는지 검사

    토큰 접두사(ghp_ 등)·PEM 개인키 머리처럼 비밀값으로 보이는 표지가 있으면 저장하지 않도록
    ValueError('UNSAFE_METADATA')로 거절한다.

    Args:
        value: 이름·경로·ARN 같은 메타데이터

    Returns:
        str: 검사한 값 그대로

    Examples:
        'app/db' -> 'app/db'
        'ghp_...' -> ValueError('UNSAFE_METADATA')
    """
    if _CONTROL.search(value) or _SECRET_MARKER.search(value):
        raise ValueError("UNSAFE_METADATA")
    return value


def scope_path(value: str) -> str:
    """
    범위 경로를 검사하고 앞뒤 '/'를 뗌

    safe_label 검사에 더해 역슬래시와 '.'·'..' 구간을 INVALID_SCOPE_PATH로 거절한다.

    Args:
        value: KV 경로·접두사·namespace (예: '/app/db/')

    Returns:
        str: 앞뒤 '/'를 뗀 경로

    Examples:
        '/app/db/' -> 'app/db'
        'app/../db' -> ValueError('INVALID_SCOPE_PATH')
    """
    safe_label(value)
    if "\\" in value or any(part in (".", "..") for part in value.split("/")):
        raise ValueError("INVALID_SCOPE_PATH")
    return value.strip("/")


def digest(value) -> str:
    """
    값의 정규 JSON(키 정렬·공백 없음·ASCII)을 SHA-256 16진수로

    Args:
        value: JSON으로 직렬화할 수 있는 값

    Returns:
        str: 64자 16진수 digest

    Examples:
        {'b': 1, 'a': 2} -> sha256('{"a":2,"b":1}')
    """
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                     ensure_ascii=True).encode()).hexdigest()


class StrictModel(BaseModel):
    """모르는 필드를 거절하고 타입 변환 없이 검사하는 기본 모델"""

    model_config = ConfigDict(extra="forbid", strict=True)


def _timestamp(value: str) -> str:
    """시간대 없는 ISO 시각을 TIMEZONE_REQUIRED로 거절"""
    if value and datetime.fromisoformat(value.replace("Z", "+00:00")).tzinfo is None:  # noqa: FURB162
        raise ValueError("TIMEZONE_REQUIRED")
    return value


Timestamp = Annotated[str, Field(max_length=40), AfterValidator(_timestamp)]
ReportFieldState = Literal["AVAILABLE", "NOT_APPLICABLE", "NO_INFORMATION", "NOT_SUPPORTED", "NOT_RETURNED", "INVALID"]


class IAMReportKeySlot(StrictModel):
    """IAM 자격증명 보고서의 액세스 키 칸(1·2) 하나. field_status는 칸마다 값을 받았는지 알린다"""

    slot: Literal[1, 2]
    active: bool | None = None
    last_rotated_at: Timestamp = ""
    last_used_at: Timestamp = ""
    last_used_region: str = Field(default="", pattern=r"^[a-z0-9-]{0,64}$")
    last_used_service: str = Field(default="", pattern=r"^[A-Za-z0-9.-]{0,128}$")
    field_status: dict[Literal["active", "last_rotated_at", "last_used_at", "last_used_region", "last_used_service"], ReportFieldState] = Field(default_factory=dict)


class IAMReportCertificateSlot(StrictModel):
    """IAM 자격증명 보고서의 서명 인증서 칸(1·2) 하나"""

    slot: Literal[1, 2]
    active: bool | None = None
    last_rotated_at: Timestamp = ""
    field_status: dict[Literal["active", "last_rotated_at"], ReportFieldState] = Field(default_factory=dict)


class IAMCredentialReport(StrictModel):
    """IAM 자격증명 보고서(credential report)의 사용자 한 행(생성 시각·비밀번호·액세스 키·인증서 칸)"""

    generated_at: Timestamp
    user_created_at: Timestamp = ""
    password_last_used_at: Timestamp = ""
    password_last_changed_at: Timestamp = ""
    password_next_rotation_at: Timestamp = ""
    field_status: dict[Literal["user_created_at", "password_enabled", "mfa_active", "password_last_used_at", "password_last_changed_at", "password_next_rotation_at"], ReportFieldState] = Field(default_factory=dict)
    access_keys: list[IAMReportKeySlot] = Field(default_factory=list, max_length=2)
    certificates: list[IAMReportCertificateSlot] = Field(default_factory=list, max_length=2)


class IAMLastUsed(StrictModel):
    """액세스 키 마지막 사용 조회(GetAccessKeyLastUsed)의 상태와 서비스·리전"""

    status: Literal["AVAILABLE", "NO_INFORMATION", "DENIED", "FAILED", "NOT_REQUESTED"]
    checked_at: Timestamp
    service: str = Field(default="", pattern=r"^[A-Za-z0-9.-]{0,128}$")
    region: str = Field(default="", pattern=r"^[a-z0-9-]{0,64}$")
    reason: Code | None = None


# IAM 사용자 키 밖의 AWS 인벤토리. IAM 연결에서 하나씩 명시적으로 고른다(기본은 없음).
AWS_RESOURCE_INVENTORIES = ("roles_anywhere", "ec2_key_pairs", "iam_server_certificates",
                            "cloudfront_public_keys", "iot_certificates", "acm_certificates",
                            "log_queries")
# 서비스가 발급했거나 고객이 저장한 값을 읽는 선택. 값은 설치 키 HMAC으로만 남긴다.
AWS_SERVICE_KEY_VALUES = ("api_gateway", "appsync", "cognito_client_secrets", "location",
                          "rds_managed_passwords", "redshift_managed_passwords", "lightsail_passwords",
                          "amplify_values", "ivs_stream_keys", "appsync_events")
# 대상 리소스 ARN(service_resource_arns)을 지정해야 하는 선택과 그 ARN에 허용하는 서비스
AWS_NAMED_SERVICES = {
    "rds_managed_passwords": {"rds"}, "redshift_managed_passwords": {"redshift", "redshift-serverless"},
    "lightsail_passwords": {"lightsail"}, "amplify_values": {"amplify"}, "ivs_stream_keys": {"ivs"},
    "log_queries": {"cloudtrail", "logs", "athena"},
}
AWS_NAMED_INVENTORIES = frozenset(AWS_NAMED_SERVICES)
# 리전이 없는(전역) 인벤토리: 리전 선택이 필요 없다
AWS_GLOBAL_INVENTORIES = frozenset({"iam_server_certificates", "cloudfront_public_keys"})
# IAM 사용자 키 밖의 인벤토리 유형별로 그 항목을 가리키는 ARN의 서비스와, 그 ARN에 리전이 있는지
AWS_RESOURCE_TYPES = {
    "AWS_ROLES_ANYWHERE_TRUST_ANCHOR": ("rolesanywhere", True), "AWS_ROLES_ANYWHERE_CERTIFICATE": ("rolesanywhere", True),
    "AWS_ROLES_ANYWHERE_PROFILE": ("rolesanywhere", True), "AWS_ROLES_ANYWHERE_CRL": ("rolesanywhere", True),
    "AWS_EC2_KEY_PAIR": ("ec2", True),
    "AWS_IAM_SERVER_CERTIFICATE": ("iam", False), "AWS_CLOUDFRONT_PUBLIC_KEY": ("cloudfront", False),
    "AWS_IOT_CERTIFICATE": ("iot", True), "AWS_ACM_CERTIFICATE": ("acm", True),
    "AWS_API_GATEWAY_API_KEY": ("apigateway", True),
    "AWS_APPSYNC_API_KEY": ("appsync", True), "AWS_COGNITO_CLIENT_SECRET": ("cognito-idp", True),
    "AWS_LOCATION_API_KEY": ("geo", True),
    "AWS_RDS_MANAGED_SECRET": ("rds", True), "AWS_REDSHIFT_MANAGED_SECRET": ("redshift", True),
    "AWS_LIGHTSAIL_DB_PASSWORD": ("lightsail", True), "AWS_LIGHTSAIL_DATABASE": ("lightsail", True),
    "AWS_AMPLIFY_BASIC_AUTH": ("amplify", True), "AWS_AMPLIFY_ENVIRONMENT_VALUE": ("amplify", True),
    "AWS_AMPLIFY_WEBHOOK": ("amplify", True), "AWS_AMPLIFY_APP": ("amplify", True),
    "AWS_AMPLIFY_BRANCH": ("amplify", True), "AWS_AMPLIFY_WEBHOOK_CONTEXT": ("amplify", True),
    "AWS_IVS_STREAM_KEY": ("ivs", True),
}
# 맥락으로만 보여 주는 설정. 자격증명 행이 되지 않는다.
AWS_CONTEXT_TYPES = frozenset({"AWS_ROLES_ANYWHERE_PROFILE", "AWS_ROLES_ANYWHERE_CRL",
    "AWS_RDS_MANAGED_SECRET", "AWS_REDSHIFT_MANAGED_SECRET", "AWS_LIGHTSAIL_DATABASE",
    "AWS_AMPLIFY_APP", "AWS_AMPLIFY_BRANCH", "AWS_AMPLIFY_WEBHOOK_CONTEXT"})
# 노출된 개인키와 맞춰 볼 수 있는 공개키 digest를 가진 발급 행
AWS_PUBLIC_KEY_TYPES = frozenset({"AWS_SSH_PUBLIC_KEY", "AWS_SIGNING_CERTIFICATE", "AWS_ROLES_ANYWHERE_TRUST_ANCHOR",
                                  "AWS_ROLES_ANYWHERE_CERTIFICATE", "AWS_EC2_KEY_PAIR", "AWS_IAM_SERVER_CERTIFICATE",
                                  "AWS_CLOUDFRONT_PUBLIC_KEY", "AWS_IOT_CERTIFICATE", "AWS_ACM_CERTIFICATE"})
# SaaS·클라우드가 돌려준 값의 keyed HMAC을 가진 발급 행
AWS_VALUE_TYPES = frozenset({"AWS_API_GATEWAY_API_KEY", "AWS_APPSYNC_API_KEY", "AWS_COGNITO_CLIENT_SECRET",
                             "AWS_LOCATION_API_KEY", "AWS_LIGHTSAIL_DB_PASSWORD", "AWS_IVS_STREAM_KEY"})
# 고객이 서비스에 저장한 값. 발급이 아니므로 VALUE 관측으로만 남는다.
AWS_STORED_VALUE_TYPES = frozenset({"AWS_AMPLIFY_BASIC_AUTH", "AWS_AMPLIFY_ENVIRONMENT_VALUE",
                                    "AWS_AMPLIFY_WEBHOOK"})


class AWSResource(StrictModel):
    """IAM 사용자 키 밖 AWS 인벤토리 항목의 허용 목록 공개 메타데이터(값은 담지 않는다)"""

    name: str = Field(default="", max_length=256)
    enabled: bool | None = None
    not_before: Timestamp = ""
    source_type: Literal["", "AWS_ACM_PCA", "CERTIFICATE_BUNDLE", "SELF_SIGNED_REPOSITORY"] = ""
    # 항목이 속한 리소스: CRL의 trust anchor, 키의 API, 클라이언트의 user pool, 토큰의 서비스 계정
    parent_arn: str = Field(default="", max_length=2048)
    role_arns: list[Annotated[str, Field(max_length=2048)]] = Field(default_factory=list, max_length=250)
    # SaaS·클라우드가 알려 준 stage·허용 action·OAuth 클라이언트 범위·연결된 관리형 정책. 실제 유효 권한이 아니다.
    scopes: list[Annotated[str, Field(max_length=512)]] = Field(default_factory=list, max_length=100)
    key_type: str = Field(default="", pattern=r"^[A-Za-z0-9_.-]{0,64}$")
    subject: str = Field(default="", max_length=512)
    issuer: str = Field(default="", max_length=512)
    status: str = Field(default="", pattern=r"^[A-Za-z_]{0,40}$")
    exported: bool | None = None
    resource_arn: str = Field(default="", max_length=2048)
    secret_arn: str = Field(default="", max_length=2048)
    version_stage: Literal["", "AWSCURRENT", "CURRENT", "PREVIOUS", "PENDING"] = ""
    value_status: Literal["", "AVAILABLE", "ABSENT", "REDACTED", "INVALID", "NOT_REQUESTED", "NOT_READ",
                          "METADATA_ONLY", "PUBLIC_CLIENT_CONFIGURATION"] = ""
    window_start: Timestamp = ""
    window_end: Timestamp = ""
    evidence_source: Literal["", "CLOUDTRAIL_LAKE", "CLOUDWATCH_LOGS", "ATHENA"] = ""

    @field_validator("name", "parent_arn", "subject", "issuer", "resource_arn", "secret_arn")
    @classmethod
    def safe_text(cls, value):
        """
        이름·ARN 칸을 safe_label로 검사

        Args:
            value: 칸 값

        Returns:
            str: 검사한 값 그대로
        """
        return safe_label(value)

    @field_validator("role_arns", "scopes")
    @classmethod
    def safe_items(cls, values):
        """
        목록 칸의 항목마다 safe_label로 검사

        Args:
            values: 항목 목록

        Returns:
            list[str]: 검사한 항목
        """
        return [safe_label(value) for value in values]



class KeyOwnerLookupResult(StrictModel):
    """노출 키 하나의 주인 조회 결과 (키의 유효·폐기나 이 계정의 주인을 뜻하지 않는다)"""

    identifier: str = Field(pattern=r"^AKIA[A-Z0-9]{16}$")
    outcome: Literal["OWNER_OBSERVED", "OTHER_ACCOUNT", "UNRESOLVED"]
    reason: Literal["KEY_OWNER_IDENTIFIER_REJECTED", "KEY_OWNER_ACCOUNT_UNUSABLE"] | None = None

    @model_validator(mode="after")
    def unresolved_reason(self):
        if (self.outcome == "UNRESOLVED") != (self.reason is not None):
            raise ValueError("KEY_OWNER_LOOKUP_REASON_REQUIRED")
        return self


class CollectionOperation(StrictModel):
    """수집 작업 하나의 보고: 상태·요청 수·레코드 수·이유"""

    name: Literal["LIST_USERS", "LIST_ACCESS_KEYS", "LIST_SERVICE_CREDENTIALS", "LIST_SSH_PUBLIC_KEYS", "LIST_SIGNING_CERTIFICATES", "CREDENTIAL_REPORT", "GET_ACCESS_KEY_LAST_USED", "IAM_IDENTITY_POLICIES", "LOOKUP_EVENTS", "READ_TRAIL_LOGS",
                  "LIST_ROLES_ANYWHERE", "DESCRIBE_EC2_KEY_PAIRS",
                  "LIST_SERVER_CERTIFICATES", "LIST_CLOUDFRONT_PUBLIC_KEYS", "LIST_IOT_CERTIFICATES", "LIST_ACM_CERTIFICATES",
                  "GET_API_GATEWAY_KEYS", "LIST_APPSYNC_API_KEYS",
                  "LIST_COGNITO_CLIENT_SECRETS", "LIST_LOCATION_KEYS", "LOOKUP_ACCESS_KEY_OWNERS",
                  "ASSUME_ROOT", "ROOT_LIST_ACCESS_KEYS",
                  "ROOT_LIST_SIGNING_CERTIFICATES",
                  "LIST_RDS_MANAGED_PASSWORDS", "LIST_REDSHIFT_MANAGED_PASSWORDS", "LIST_LIGHTSAIL_PASSWORDS",
                  "READ_AMPLIFY_VALUES",
                  "LIST_IVS_STREAM_KEYS", "COLLECT_LOG_QUERIES",
                  "LIST_APPSYNC_EVENT_API_KEYS"]
    status: Literal["COMPLETE", "PARTIAL", "FAILED", "NOT_REQUESTED"]
    requests: int = Field(ge=0, le=100000)
    records: int = Field(ge=0, le=250000)
    reason: Code | None = None
    lookup_results: list[KeyOwnerLookupResult] = Field(default_factory=list, max_length=100)

    @model_validator(mode="after")
    def owner_lookup_only(self):
        if self.lookup_results and self.name != "LOOKUP_ACCESS_KEY_OWNERS":
            raise ValueError("KEY_OWNER_LOOKUP_OPERATION_REQUIRED")
        return self


class AWSSession(StrictModel):
    """CloudTrail 이벤트의 공개 신원·시각 사실(자격증명은 담지 않는다)"""

    issuer_account_id: str = Field(default="", pattern=r"^(?:[0-9]{12})?$")
    recipient_account_id: str = Field(default="", pattern=r"^(?:[0-9]{12})?$")
    issuer_arn: str = Field(default="", max_length=2048)
    session_arn: str = Field(default="", max_length=2048)
    caller_arn: str = Field(default="", max_length=2048)
    caller_access_key_id: str = Field(default="", pattern=r"^(?:(?:AKIA|ASIA)[A-Z0-9]{16})?$")
    source_identity: str = Field(default="", max_length=64)
    session_name: str = Field(default="", max_length=64)
    issued_at: Timestamp = ""
    expires_at: Timestamp = ""
    first_used_at: Timestamp = ""
    last_used_at: Timestamp = ""
    event_id: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9-]+$")
    # 결제 이벤트 이름: Instruments_Get, 옛 AWSPaymentPortalService.GetAccountPreferences
    event_name: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_.]+$")
    event_source: str = Field(default="", pattern=r"^[A-Za-z0-9.-]{0,128}$")
    event_category: Literal["Management", "Data", "NetworkActivity", "Unknown"] = "Unknown"
    evidence_source: Literal["EVENT_HISTORY", "TRAIL_S3", "CLOUDTRAIL_LAKE", "CLOUDWATCH_LOGS", "ATHENA"] = "EVENT_HISTORY"
    source_arn: str = Field(default="", max_length=2048)
    query_id: str = Field(default="", max_length=128, pattern=r"^[A-Za-z0-9-]{0,128}$")
    outcome: Literal["SUCCEEDED", "DENIED", "UNKNOWN"] = "UNKNOWN"

    @field_validator("issuer_arn", "session_arn", "caller_arn", "source_identity", "session_name", "source_arn", "event_name")
    @classmethod
    def safe_metadata(cls, value):
        """
        ARN·세션 이름 칸을 safe_label로 검사

        Args:
            value: 칸 값

        Returns:
            str: 검사한 값 그대로
        """
        return safe_label(value)


def worker_collected(spec) -> bool:
    """
    CreMore worker가 수집하는 연결인지

    Args:
        spec: ConnectionSpec

    Returns:
        bool: AWS 인벤토리(aws_iam·aws_cloudtrail)이면 True
    """
    return spec.provider in ("aws_iam", "aws_cloudtrail")


class LogQuerySource(StrictModel):
    """이미 있는 이름 지정 로그 리소스(Athena는 이미 끝난 쿼리 결과만 읽는다)"""

    kind: Literal["CLOUDTRAIL_LAKE", "CLOUDWATCH_LOGS", "ATHENA"]
    resource_arn: str = Field(min_length=1, max_length=2048)
    query_id: str = Field(default="", max_length=128, pattern=r"^[A-Za-z0-9-]{0,128}$")
    output_uri: str = Field(default="", max_length=2048)
    database: str = Field(default="", pattern=r"^[A-Za-z0-9_]{0,128}$")
    table: str = Field(default="", pattern=r"^[A-Za-z0-9_]{0,128}$")

    @model_validator(mode="after")
    def read_only_source(self):
        """
        종류별 ARN 서비스와 Athena 완료 쿼리 필드(query_id·database·table·S3 출력 위치)를 검사

        Returns:
            LogQuerySource: 검사를 통과한 모델 자신
        """
        service = {"CLOUDTRAIL_LAKE": "cloudtrail", "CLOUDWATCH_LOGS": "logs", "ATHENA": "athena"}[self.kind]
        if not re.fullmatch(r"arn:(?:aws|aws-us-gov|aws-cn|aws-eusc):" + service
                            + r":[a-z0-9-]+:[0-9]{12}:.{1,1024}", self.resource_arn):
            raise ValueError("LOG_SOURCE_ARN_INVALID")
        if self.kind == "ATHENA":
            if not self.query_id or not self.database or not self.table or not re.fullmatch(
                    r"s3://[a-z0-9.-]{3,63}/[A-Za-z0-9_./=-]{1,1024}", self.output_uri):
                raise ValueError("ATHENA_COMPLETED_QUERY_REQUIRED")
        elif self.query_id or self.output_uri or self.database or self.table:
            raise ValueError("LOG_SOURCE_FIELDS_NOT_APPLICABLE")
        return self


class ConnectionSpec(StrictModel):
    """
    schema 1 coverage 연결 spec(AWS IAM·CloudTrail)

    범위(계정·리전·경로·ARN), 선택 수집, 일정, 예산을 담는다. SaaS·클라우드에 맞지 않는 조합은 complete_scope가 거절한다.
    """

    name: str = Field(min_length=1, max_length=120)
    provider: Literal["aws_iam", "aws_cloudtrail"]
    account_id: str = Field(default="", pattern=r"^(?:[0-9]{12})?$")
    regions: list[str] = Field(default_factory=list, max_length=50)
    iam_owner_tags: bool = Field(default=False, exclude_if=lambda value: not value)
    iam_service_credentials: bool = Field(default=False, exclude_if=lambda value: not value)
    public_credentials: bool = False
    credential_report: bool = False
    last_used: bool = False
    # 기존 연결의 승인 범위를 넓히지 않는다. 정책 조회는 연결에서 명시적으로 켠 뒤 수행한다.
    iam_policy_metadata: bool = False
    # IAM 연결 전용, 모두 기본 꺼짐: IAM 사용자 키 밖의 인벤토리(리전 인벤토리는 regions를 읽는다), 메모리에서 값을 읽어
    # keyed HMAC만 남기는 서비스 키, 어느 인벤토리에도 없는 노출 AKIA ID의 키 ID만으로 하는 소유자 조회
    # (sts:GetAccessKeyInfo, iam:GetAccessKeyLastUsed)
    resource_inventories: list[Literal[AWS_RESOURCE_INVENTORIES]] = Field(default_factory=list, max_length=len(AWS_RESOURCE_INVENTORIES))
    service_key_values: list[Literal[AWS_SERVICE_KEY_VALUES]] = Field(default_factory=list, max_length=len(AWS_SERVICE_KEY_VALUES))
    service_resource_arns: list[Annotated[str, Field(max_length=2048)]] = Field(default_factory=list, max_length=1000)
    log_query_sources: list[LogQuerySource] = Field(default_factory=list, max_length=20)
    access_key_owner_lookup: bool = False
    root_credential_audit: bool = False
    root_audit_account_id: str = Field(default="", pattern=r"^(?:[0-9]{12})?$")
    root_audit_region: str = Field(default="", pattern=r"^(?:[a-z]{2,4}(?:-[a-z]+)+-[0-9]+)?$")
    cloudtrail_session_token_fingerprints: bool = False
    appsync_event_apis: list[str] = Field(default_factory=list, max_length=100)
    schedule_minutes: int = Field(default=0, ge=0, le=10080)
    # 기존 AWS 연결은 설치 스위치를 따른다. 새 온보딩은 이 연결이 소유한 일정을 명시적으로 고른다.
    schedule_source: Literal["installation", "connection"] = "installation"
    cloudtrail_source: Literal["event_history", "s3", "s3_history"] = "event_history"
    cloudtrail_event_name: Literal["", "CreateAccessKey"] = ""
    trail_bucket: str = Field(default="", max_length=63, pattern=r"^(?:[a-z0-9][a-z0-9.-]{1,61}[a-z0-9])?$")
    trail_prefixes: list[str] = Field(default_factory=list, max_length=100)
    max_records: int = Field(default=COVERAGE_MAX_RECORDS, ge=1, le=250000)
    max_requests: int = Field(default=COLLECTOR_MAX_REQUESTS, ge=1, le=100000)
    max_value_bytes: int = Field(default=COVERAGE_MAX_VALUE_BYTES, ge=1024, le=16777216)
    freshness_hours: int = Field(default=COVERAGE_FRESHNESS_HOURS, ge=1, le=168)
    window_days: int = Field(default=COVERAGE_WINDOW_DAYS, ge=1, le=3650)

    @field_validator("name")
    @classmethod
    def valid_name(cls, value):
        """
        앞뒤 공백을 뗀 이름을 safe_label로 검사(비면 NAME_REQUIRED)

        Args:
            value: 연결 이름

        Returns:
            str: 공백을 뗀 이름
        """
        result = safe_label(value.strip())
        if not result:
            raise ValueError("NAME_REQUIRED")
        return result

    @field_validator("regions")
    @classmethod
    def valid_regions(cls, values):
        """
        리전 이름 형식을 검사하고 중복을 뺌

        Args:
            values: 리전 목록 (예: ['ap-northeast-2'])

        Returns:
            list[str]: 중복을 뺀 리전
        """
        if any(not re.fullmatch(r"[a-z][a-z0-9-]{1,63}", value) for value in values):
            raise ValueError("INVALID_REGION")
        return list(dict.fromkeys(values))

    @field_validator("trail_prefixes")
    @classmethod
    def valid_paths(cls, values):
        """
        경로를 scope_path로 검사하고 중복을 뺌(2048자 초과는 SCOPE_TOO_LONG)

        Args:
            values: 경로 목록

        Returns:
            list[str]: 중복을 뺀 경로
        """
        if any(len(value) > 2048 for value in values):
            raise ValueError("SCOPE_TOO_LONG")
        return list(dict.fromkeys(scope_path(value) for value in values))

    @field_validator("appsync_event_apis")
    @classmethod
    def valid_appsync_apis(cls, values):
        """
        AppSync Events API ID 형식을 검사하고 중복을 뺌

        Args:
            values: API ID 목록

        Returns:
            list[str]: 중복을 뺀 API ID
        """
        if any(not re.fullmatch(r"[a-z0-9]{1,64}", v) for v in values):
            raise ValueError("INVALID_APPSYNC_API_SCOPE")
        return list(dict.fromkeys(values))

    @model_validator(mode="after")
    def complete_scope(self):
        """
        SaaS·클라우드별 필드 조합 검사

        범위(계정·리전·ARN·경로), 선택 수집, 일정, CloudTrail 로그 위치가 SaaS·클라우드와 맞는지 본다.
        어긋나면 해당 오류 코드(예: REGIONS_REQUIRED)로 거절한다.

        Returns:
            ConnectionSpec: 선택 목록의 중복을 뺀 모델 자신
        """
        if self.provider != "aws_iam" and (
                self.root_credential_audit or self.root_audit_account_id or self.root_audit_region):
            raise ValueError("AWS_APPROVED_READ_REQUIRES_IAM")
        if self.root_credential_audit and (
                not self.root_audit_account_id or self.root_audit_account_id == self.account_id or not self.root_audit_region):
            raise ValueError("ROOT_AUDIT_REQUIRES_ADMIN_AND_REGIONAL_STS")
        if self.cloudtrail_session_token_fingerprints and (self.provider != "aws_cloudtrail" or self.cloudtrail_event_name):
            raise ValueError("SESSION_EVIDENCE_REQUIRES_CLOUDTRAIL")
        if self.cloudtrail_event_name and self.provider != "aws_cloudtrail":
            raise ValueError("EVENT_FILTER_REQUIRES_CLOUDTRAIL")
        if self.provider.startswith("aws_") and not self.account_id:
            raise ValueError("ACCOUNT_REQUIRED")
        if self.provider == "aws_cloudtrail" and not self.regions:
            raise ValueError("REGIONS_REQUIRED")
        if self.provider != "aws_iam" and (self.public_credentials or self.credential_report
                                           or self.last_used or self.iam_policy_metadata or self.resource_inventories or self.service_key_values
                                           or self.access_key_owner_lookup or self.appsync_event_apis):
            raise ValueError("ISSUER_OPTIONS_REQUIRE_IAM")
        regional = set(self.resource_inventories) - AWS_GLOBAL_INVENTORIES | set(self.service_key_values)
        if self.provider == "aws_iam" and regional and not self.regions:
            raise ValueError("REGIONS_REQUIRED")
        self.resource_inventories = list(dict.fromkeys(self.resource_inventories))
        self.service_key_values = list(dict.fromkeys(self.service_key_values))
        named = set(self.resource_inventories + self.service_key_values) & AWS_NAMED_INVENTORIES
        if (self.service_resource_arns or self.log_query_sources) and (
                self.provider != "aws_iam" or not named):
            raise ValueError("NAMED_INVENTORY_SCOPE_REQUIRED")
        if named and not self.service_resource_arns:
            raise ValueError("APPROVED_SERVICE_RESOURCES_REQUIRED")
        for arn in self.service_resource_arns:
            parts = arn.split(":", 5)
            if (len(parts) != 6 or parts[0] != "arn" or parts[1] not in {"aws", "aws-cn", "aws-us-gov", "aws-eusc"}
                    or parts[3] not in self.regions or parts[4] != self.account_id or not parts[5]
                    or len(parts[5]) > 1024 or "*" in arn or safe_label(arn) != arn):
                raise ValueError("SERVICE_RESOURCE_SCOPE_INVALID")
        if any(not any(arn.split(":", 5)[2] in AWS_NAMED_SERVICES[choice] for arn in self.service_resource_arns)
               for choice in named):
            raise ValueError("SELECTED_SERVICE_RESOURCE_REQUIRED")
        if ("log_queries" in named) != bool(self.log_query_sources):
            raise ValueError("LOG_QUERY_SOURCES_REQUIRED")
        if any(source.resource_arn not in self.service_resource_arns for source in self.log_query_sources):
            raise ValueError("LOG_QUERY_RESOURCE_NOT_APPROVED")
        if self.schedule_minutes and (self.schedule_minutes < 5 or not worker_collected(self)):
            raise ValueError("INVALID_AWS_INVENTORY_SCHEDULE")
        if self.schedule_source == "connection" and not (self.provider.startswith("aws_") and worker_collected(self)):
            raise ValueError("INVALID_AWS_INVENTORY_SCHEDULE")
        if self.cloudtrail_source == "s3_history" and (self.max_requests < 2 or self.window_days > 90 or len(self.trail_prefixes) != 1
                    or not re.fullmatch(r"(?:[A-Za-z0-9_+=.@-]+/)*AWSLogs(?:/o-[a-z0-9]{10,32})?", self.trail_prefixes[0])):
            raise ValueError("CLOUDTRAIL_LOG_PREFIX_REQUIRED")
        if self.cloudtrail_source in ("s3", "s3_history"):
            if self.provider != "aws_cloudtrail" or not self.trail_bucket or not self.trail_prefixes:
                raise ValueError("CLOUDTRAIL_LOG_SCOPE_REQUIRED")
            if any(not prefix for prefix in self.trail_prefixes):
                raise ValueError("CLOUDTRAIL_LOG_PREFIX_REQUIRED")
        elif self.trail_bucket or self.trail_prefixes or self.window_days > 90:
            raise ValueError("CLOUDTRAIL_LOG_SOURCE_REQUIRED")
        return self


class IAMPolicySummary(StrictModel):
    """신원 정책 statement 요약(유효 권한이나 토큰 범위가 아니다)"""

    status: Literal["COMPLETE", "PARTIAL", "DENIED", "FAILED"]
    checked_at: Timestamp
    policy_names: list[Annotated[str, Field(max_length=128), AfterValidator(safe_label)]] = Field(default_factory=list, max_length=100)
    allow_actions: list[Annotated[str, Field(max_length=256, pattern=r"^(?:\*|[A-Za-z0-9*?-]+:[A-Za-z0-9*?]+)$")]] = Field(default_factory=list, max_length=200)
    deny_statements: int = Field(default=0, ge=0)
    conditional_statements: int = Field(default=0, ge=0)
    permissions_boundary: bool = False
    truncated: bool = False
    reason: Code | None = None


class Observation(StrictModel):
    """
    schema 1 관측 하나(발급 행·값 지문·사용 근거·작업 보고 등)

    evidence 종류마다 채울 수 있는 칸이 정해져 있고 consistent_evidence가 조합을 검사한다.
    """

    reference: str = Field(min_length=1, max_length=2048)
    account_id: str = Field(default="", pattern=r"^(?:[0-9]{12})?$")
    region: str = Field(default="", max_length=64)
    version: str = Field(default="", max_length=256)
    version_state: Literal["CURRENT", "PREVIOUS", "DELETED", "DESTROYED", "UNKNOWN"] = "CURRENT"
    evidence: Literal["VALUE", "IDENTIFIER", "UNRESOLVED", "ISSUED", "ROOT_STATUS", "USER_STATUS", "OPERATION", "SESSION_ISSUED", "KEY_CREATED", "USAGE",
                      "RESOURCE", "KEY_OWNER"]
    credential_type: Code = "UNKNOWN"
    fingerprint: Digest | None = None
    # 비공개 HMAC 비교 근거. SaaS·클라우드의 원래 SHA256 digest를 그대로 담지 않는다.
    provider_digest: Digest | None = None
    identifier: str = Field(default="", pattern=r"^[A-Za-z0-9_+=,.@-]{0,128}$")
    principal_arn: str = Field(default="", max_length=2048)
    state: str = Field(default="UNKNOWN", pattern=r"^[A-Za-z_]{1,32}$")
    created_at: str = Field(default="", max_length=40)
    last_used_at: str = Field(default="", max_length=40)
    # SaaS·클라우드가 알려 준 자격증명·인증서의 만료 시각
    expires_at: str = Field(default="", max_length=40)
    service: str = Field(default="", pattern=r"^[a-zA-Z0-9.-]{0,128}$")
    # IAM 서비스 전용 자격(ListServiceSpecificCredentials)의 서비스 사용자 이름(CodeCommit·Keyspaces)과 별칭(CloudWatch
    # Logs·Bedrock 장기 키 — 키 값 안에 든 이름). 둘 다 IAM 공개 메타데이터다
    service_user_name: str = Field(default="", pattern=r"^[A-Za-z0-9_+=,.@-]{0,200}$")
    service_credential_alias: str = Field(default="", pattern=r"^[A-Za-z0-9_+=,.@-]{0,200}$")
    public_key_spki_sha256: str = Field(default="", pattern=r"^(?:[a-f0-9]{64})?$")
    public_key_ssh_sha256: str = Field(default="", pattern=r"^(?:[A-Za-z0-9+/]{43})?$")
    # 비공개 비교 근거: 발급자가 돌려준 값의 설치 키 HMAC(값 자체는 담지 않는다)
    issuer_value_fingerprint: Digest | None = None
    issuer_value_key_id: Digest | None = None
    session_token_fingerprint: Digest | None = None
    session_token_key_id: Digest | None = None
    aws_resource: AWSResource | None = None
    password_enabled: bool | None = None
    mfa_active: bool | None = None
    access_key_1_active: bool | None = None
    access_key_2_active: bool | None = None
    cert_1_active: bool | None = None
    cert_2_active: bool | None = None
    iam_report: IAMCredentialReport | None = None
    iam_last_used: IAMLastUsed | None = None
    iam_policies: IAMPolicySummary | None = None
    iam_owner_hint: Digest | None = Field(default=None, exclude_if=lambda value: value is None)
    iam_owner_hint_key_id: Digest | None = Field(default=None, exclude_if=lambda value: value is None)
    operation: CollectionOperation | None = None
    session: AWSSession | None = None
    session_fingerprint: Digest | None = None
    reason: Code | None = None

    @field_validator("created_at", "last_used_at", "expires_at")
    @classmethod
    def timestamp(cls, value):
        """
        시각 칸은 시간대가 있어야 함(없으면 TIMEZONE_REQUIRED)

        Args:
            value: ISO 시각 문자열 (빈 값은 통과)

        Returns:
            str: 검사한 값 그대로
        """
        if value and datetime.fromisoformat(value.replace("Z", "+00:00")).tzinfo is None:  # noqa: FURB162 -- 기존 시각 계약대로 잘못 놓인 Z 표기도 계속 거절한다.
            raise ValueError("TIMEZONE_REQUIRED")
        return value

    @field_validator("reference", "version", "principal_arn", "identifier")
    @classmethod
    def safe_metadata(cls, value):
        """
        위치·식별자 칸을 safe_label로 검사

        Args:
            value: 칸 값

        Returns:
            str: 검사한 값 그대로
        """
        return safe_label(value)

    @model_validator(mode="after")
    def consistent_evidence(self):
        """
        evidence 종류와 채운 칸의 조합 검사

        예: VALUE만 fingerprint를 갖고, 세션 토큰 지문은 ASIA 세션 발급(SESSION_ISSUED)에만,
        공개키 digest·발급자 값 지문은 해당 발급 유형에만 둔다. 어긋나면 해당 오류 코드로 거절한다.

        Returns:
            Observation: 검사를 통과한 모델 자신
        """
        if bool(self.session_token_fingerprint) != bool(self.session_token_key_id):
            raise ValueError("SESSION_TOKEN_FINGERPRINT_KEY_REQUIRED")
        if self.session_token_fingerprint and (self.evidence != "SESSION_ISSUED"
                or self.credential_type != "AWS_ACCESS_KEY" or not re.fullmatch(r"ASIA[A-Z0-9]{16}", self.identifier)):
            raise ValueError("SESSION_TOKEN_COMPONENT_REQUIRES_ISSUANCE")
        if (self.public_key_spki_sha256 or self.public_key_ssh_sha256) and (
                self.evidence != "ISSUED" or self.credential_type not in AWS_PUBLIC_KEY_TYPES):
            raise ValueError("PUBLIC_KEY_REQUIRES_ISSUED_IAM_KEY")
        if (self.issuer_value_fingerprint is None) != (self.issuer_value_key_id is None):
            raise ValueError("ISSUER_VALUE_FINGERPRINT_KEY_REQUIRED")
        if self.issuer_value_fingerprint is not None and (
                self.evidence != "ISSUED" or self.credential_type not in AWS_VALUE_TYPES):
            raise ValueError("ISSUER_VALUE_REQUIRES_ISSUED_SERVICE_KEY")
        if self.credential_type in AWS_STORED_VALUE_TYPES and self.evidence != "VALUE":
            raise ValueError("AWS_STORED_VALUE_IS_NOT_ISSUANCE")
        if self.aws_resource is not None and (self.evidence not in ("ISSUED", "RESOURCE", "VALUE") or (
                self.credential_type not in AWS_RESOURCE_TYPES and self.credential_type != "AWS_SIGNING_CERTIFICATE")):
            raise ValueError("AWS_RESOURCE_REQUIRES_RESOURCE_TYPE")
        if (self.evidence == "RESOURCE") != (self.credential_type in AWS_CONTEXT_TYPES):
            raise ValueError("AWS_CONTEXT_EVIDENCE_REQUIRED")
        if self.expires_at and self.evidence != "ISSUED":
            raise ValueError("EXPIRY_REQUIRES_ISSUED")
        if self.evidence == "KEY_OWNER" and (not re.fullmatch(r"AKIA[A-Z0-9]{16}", self.identifier)
                                             or self.credential_type != "AWS_ACCESS_KEY" or self.session is not None):
            raise ValueError("KEY_OWNER_REQUIRES_ACCESS_KEY_ID")
        if self.provider_digest is not None and (self.evidence != "VALUE" or self.credential_type != "GITHUB_TOKEN"):
            raise ValueError("PROVIDER_DIGEST_REQUIRES_GITHUB_VALUE")
        if (self.evidence == "VALUE") != (self.fingerprint is not None):
            raise ValueError("VALUE_FINGERPRINT_REQUIRED")
        if self.evidence in ("IDENTIFIER", "ISSUED", "SESSION_ISSUED", "KEY_CREATED", "USAGE", "RESOURCE") and not self.identifier:
            raise ValueError("IDENTIFIER_REQUIRED")
        if self.evidence == "UNRESOLVED" and not self.reason:
            raise ValueError("UNRESOLVED_REASON_REQUIRED")
        if (self.evidence == "OPERATION") != (self.operation is not None):
            raise ValueError("OPERATION_EVIDENCE_REQUIRED")
        if self.iam_report is not None and self.evidence not in ("USER_STATUS", "ROOT_STATUS"):
            raise ValueError("IAM_REPORT_EVIDENCE_REQUIRED")
        if self.iam_last_used is not None and self.evidence != "ISSUED":
            raise ValueError("IAM_LAST_USED_EVIDENCE_REQUIRED")
        if self.iam_policies is not None and (self.evidence != "ISSUED" or self.credential_type != "AWS_ACCESS_KEY"):
            raise ValueError("IAM_POLICIES_REQUIRE_ISSUED_ACCESS_KEY")
        if self.evidence == "SESSION_ISSUED" and (self.session is None or not self.identifier.startswith("ASIA")):
            raise ValueError("TEMPORARY_SESSION_REQUIRED")
        if self.evidence == "KEY_CREATED" and (self.session is None
                or not re.fullmatch(r"AKIA[A-Z0-9]{16}", self.identifier)
                or self.credential_type != "AWS_ACCESS_KEY" or self.state != "OBSERVED"
                or self.last_used_at or not self.created_at
                or self.session.event_source != "iam.amazonaws.com" or self.session.event_name != "CreateAccessKey"
                or self.session.outcome != "SUCCEEDED" or not self.session.caller_arn
                or self.session.recipient_account_id != self.account_id
                or not re.fullmatch(r"arn:aws(?:-us-gov|-cn|-eusc)?:(?:iam|sts)::[0-9]{12}:[A-Za-z0-9/+=,.@_-]+", self.session.caller_arn)
                or self.session.issued_at != self.created_at or self.session.expires_at
                or self.session.first_used_at or self.session.last_used_at):
            raise ValueError("KEY_CREATION_EVENT_REQUIRED")
        if self.session is not None and self.evidence not in ("SESSION_ISSUED", "KEY_CREATED", "USAGE"):
            raise ValueError("SESSION_EVIDENCE_REQUIRED")
        if self.session_fingerprint is not None and (self.evidence != "VALUE" or self.credential_type != "AWS_ACCESS_KEY"
                                                    or not re.fullmatch(r"ASIA[A-Z0-9]{16}", self.identifier)):
            raise ValueError("SESSION_VALUE_EVIDENCE_REQUIRED")
        return self


class Contract(StrictModel):
    """실행 계약: schema·도구 버전·지문 방식과 탐지 엔진·정책 digest"""

    schema_version: Literal[1] = VERSION
    tool_version: Literal["0.1.0"] = APP_VERSION
    scheme: Literal["cremore-credential-fingerprint-v1/hmac-sha256"] = SCHEME
    engine_digest: Digest
    policy_digest: Digest | None = None

    @model_validator(mode="after")
    def default_policy(self):
        """
        policy_digest가 없으면 엔진 digest와 빈 정책의 digest로 채움

        Returns:
            Contract: policy_digest를 채운 모델 자신
        """
        if self.policy_digest is None:
            self.policy_digest = digest([self.engine_digest, {}])
        return self


class Start(StrictModel):
    """수집 실행 시작 요청(연결 revision·요청 ID·계약)"""

    revision: int = Field(ge=1)
    request_id: str = Field(pattern=r"^[0-9a-fA-F-]{36}$")
    contract: Contract


class Batch(StrictModel):
    """번호 붙은 관측 배치(최대 MAX_BATCH개)"""

    index: int = Field(ge=0, le=100000)
    items: list[Observation] = Field(min_length=1, max_length=MAX_BATCH)


class Finish(StrictModel):
    """수집 실행 종료 요청(배치·항목 수, 상태, 이유 코드)"""

    batch_count: int = Field(ge=0, le=100000)
    item_count: int = Field(ge=0, le=250000)
    status: Literal["COMPLETE", "PARTIAL", "FAILED"]
    reasons: list[Code] = Field(default_factory=list, max_length=100)


def in_scope(spec: ConnectionSpec, item: Observation) -> bool:
    """
    관측이 연결의 승인 범위 안인지 검사

    SaaS·클라우드별로 계정·리전·ARN·경로와 그 SaaS·클라우드가 낼 수 있는 evidence 종류를 본다. 범위 밖 관측은 저장하지 않는다.

    Args:
        spec: 연결 spec
        item: 관측

    Returns:
        bool: 범위 안이면 True
    """
    if spec.provider == "aws_cloudtrail":
        if item.evidence == "OPERATION":
            return (item.account_id == spec.account_id and item.operation is not None and
                    ((item.operation.name == "LOOKUP_EVENTS" and spec.cloudtrail_source in ("event_history", "s3_history")
                      and item.region in spec.regions and item.reference == "region/" + item.region)
                     or (item.operation.name == "READ_TRAIL_LOGS" and spec.cloudtrail_source in ("s3", "s3_history")
                         and not item.region and item.reference == "account/" + spec.account_id)))
        from_history = spec.cloudtrail_source == "event_history" or (
            spec.cloudtrail_source == "s3_history" and item.session and item.session.evidence_source == "EVENT_HISTORY")
        prefix = "event-history" if from_history else "trail-s3"
        if spec.cloudtrail_event_name and (item.session is None or item.session.event_name != spec.cloudtrail_event_name):
            return False
        if item.session is not None:
            source = "EVENT_HISTORY" if from_history else "TRAIL_S3"
            # 기존 사용 근거 행에는 session 객체가 없어도 된다. 이 사실을 함께 보내면 출처가 승인 범위와 맞아야 한다.
            if ((item.session.recipient_account_id and item.session.recipient_account_id != spec.account_id)
                    or item.session.evidence_source != source or item.reference != prefix + "/" + item.session.event_id):
                return False
        if item.session_token_fingerprint and not spec.cloudtrail_session_token_fingerprints:
            return False
        return (item.account_id == spec.account_id and item.region in spec.regions and item.evidence in ("USAGE", "SESSION_ISSUED", "KEY_CREATED")
                and bool(re.fullmatch(prefix + r"/[A-Za-z0-9-]{1,128}", item.reference))
                and bool(re.fullmatch(r"(?:AKIA|ASIA)[A-Z0-9]{16}", item.identifier)))
    if spec.provider == "aws_iam":
        if item.evidence == "OPERATION":
            return (item.account_id == spec.account_id and item.reference == "account/" + spec.account_id
                    and not item.principal_arn and item.operation is not None
                    and item.operation.name not in ("LOOKUP_EVENTS", "READ_TRAIL_LOGS"))
        if item.session is not None and item.evidence in {"USAGE", "SESSION_ISSUED", "KEY_CREATED"}:
            session = item.session
            prefix = session.evidence_source.lower()
            return ("log_queries" in spec.resource_inventories and item.account_id == spec.account_id
                    and item.region in spec.regions and session.recipient_account_id == spec.account_id
                    and item.reference == prefix + "/" + session.event_id
                    and bool(re.fullmatch(r"(?:AKIA|ASIA)[A-Z0-9]{16}", item.identifier))
                    and any(source.kind == session.evidence_source and source.resource_arn == session.source_arn
                            and source.resource_arn.split(":", 5)[3] == item.region
                            and (source.kind != "ATHENA" or source.query_id == session.query_id)
                            for source in spec.log_query_sources))
        if item.credential_type in AWS_RESOURCE_TYPES:
            return _aws_resource_in_scope(spec, item)
        return (item.account_id == spec.account_id and item.evidence in ("ISSUED", "ROOT_STATUS", "USER_STATUS", "UNRESOLVED", "KEY_OWNER")
                and bool(re.fullmatch(r"arn:(aws|aws-us-gov|aws-cn|aws-eusc):iam::" + spec.account_id + r":(?:user/[A-Za-z0-9/+=,.@_-]+|root)", item.reference))
                and (not item.principal_arn or item.principal_arn == item.reference))
    return False


def _aws_resource_in_scope(spec: ConnectionSpec, item: Observation) -> bool:
    """자기 서비스의 ARN으로 이름 붙은 항목이 이 계정과 승인된 리전 하나(전역 항목은 리전 없음)에 있는지"""
    service, regional = AWS_RESOURCE_TYPES[item.credential_type]
    match = re.fullmatch(r"arn:(?:aws|aws-us-gov|aws-cn|aws-eusc):([a-z0-9-]{1,64}):([a-z0-9-]{0,64}):([0-9]{12})?:(.{1,1024})",
                         item.reference)
    valid_services = ({service, "redshift-serverless"} if item.credential_type == "AWS_REDSHIFT_MANAGED_SECRET"
                      else {service})
    if (not match or match[1] not in valid_services or item.account_id != spec.account_id or item.principal_arn
            or item.evidence != ("RESOURCE" if item.credential_type in AWS_CONTEXT_TYPES else
                                 "VALUE" if item.credential_type in AWS_STORED_VALUE_TYPES else "ISSUED")):
        return False
    # API Gateway ARN에는 계정이 없다. 계정은 이 연결의 세션이 읽은 계정이다.
    if (match[3] or "") != (spec.account_id if service != "apigateway" else ""):
        return False
    if item.credential_type in AWS_STORED_VALUE_TYPES and not item.aws_resource:
        return False
    if item.credential_type in AWS_RESOURCE_TYPES and item.credential_type not in {
            "AWS_ROLES_ANYWHERE_TRUST_ANCHOR", "AWS_ROLES_ANYWHERE_CERTIFICATE",
            "AWS_ROLES_ANYWHERE_PROFILE", "AWS_ROLES_ANYWHERE_CRL", "AWS_EC2_KEY_PAIR",
            "AWS_IAM_SERVER_CERTIFICATE", "AWS_CLOUDFRONT_PUBLIC_KEY",
            "AWS_IOT_CERTIFICATE", "AWS_ACM_CERTIFICATE",
            "AWS_API_GATEWAY_API_KEY", "AWS_APPSYNC_API_KEY", "AWS_COGNITO_CLIENT_SECRET", "AWS_LOCATION_API_KEY"}:
        resource = item.aws_resource
        choice = next((name for name, services in AWS_NAMED_SERVICES.items() if service in services), None)
        if choice not in spec.resource_inventories + spec.service_key_values:
            return False
        if not resource or not any(arn in spec.service_resource_arns for arn in
                                   (item.reference, resource.parent_arn, resource.resource_arn)):
            return False
    if regional:
        return bool(match[2]) and match[2] == item.region and item.region in spec.regions
    return not match[2] and not item.region
