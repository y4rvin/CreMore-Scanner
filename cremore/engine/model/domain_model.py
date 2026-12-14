"""
핵심 엔터티의 도메인 모델

업무·API 표현이다. 저장은 ``cremore/engine/store/schema.py``의 테이블에 일대일로 맞춘다(필드 이름이 컬럼 이름과 같다).
"""

from __future__ import annotations

import enum
import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, field_validator


class Severity(str, enum.Enum):
    """심각도"""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"
    NONE = "NONE"
    UNKNOWN = "UNKNOWN"


class ExposureStatus(str, enum.Enum):
    """노출 위치 상태"""

    OPEN = "OPEN"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    MITIGATING = "MITIGATING"
    REMOVED = "REMOVED"
    RESOLVED = "RESOLVED"
    IGNORED = "IGNORED"
    FALSE_POSITIVE = "FALSE_POSITIVE"


class WorkflowStatus(str, enum.Enum):
    """finding 처리 상태"""

    OPEN = "OPEN"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    RESOLVED = "RESOLVED"
    FALSE_POSITIVE = "FALSE_POSITIVE"  # 분석가가 자격증명이 아니라고 판단함
    IGNORED = "IGNORED"  # 결정에 따라 수용하거나 범위 밖으로 둠


class CredentialStatus(str, enum.Enum):
    """자격증명 검증 상태"""

    UNKNOWN = "UNKNOWN"
    ACTIVE = "Active"
    INACTIVE = "Inactive"
    REVOKED = "Revoked"
    EXPIRED = "Expired"


class ConnectionStatus(str, enum.Enum):
    """연결 상태"""

    PENDING = "PENDING"    # 등록됨, 아직 확인 전
    ACTIVE = "ACTIVE"      # 확인됨, 쓸 수 있음
    DISABLED = "DISABLED"  # 운영자가 끔
    ERROR = "ERROR"        # 마지막 확인 실패


class _Model(BaseModel):
    """도메인 모델 공통 설정: enum은 값으로 두고 속성 객체에서도 만든다"""

    model_config = ConfigDict(use_enum_values=True, from_attributes=True)


class Credential(_Model):
    """서로 다른 자격증명 신원 하나(지문 + 유형으로 중복을 없앤다)"""

    id: uuid.UUID | None = None
    fingerprint: str
    credential_type: str
    identifier: str | None = None
    identifier_hint: str | None = None
    provider: str | None = None
    aws_account_id: uuid.UUID | None = None
    principal_name: str | None = None
    principal_arn: str | None = None
    # principal_arn을 알게 된 방법: ACTIVE_VERIFICATION | IAM_OWNER_LOOKUP | IAM_INVENTORY
    principal_arn_source: str | None = None
    business_owner: str | None = None
    team: str | None = None
    service_name: str | None = None
    credential_status: str = CredentialStatus.UNKNOWN.value
    owner_status: str = "UNKNOWN"
    last_used_at: datetime | None = None
    last_used_service: str | None = None
    last_used_region: str | None = None
    credential_created_at: datetime | None = None
    # 마지막 사용 조회 결과(CloudTrail 이벤트 기록 + IAM 마지막 사용), 대시보드의 CredentialUsage 모양.
    # 키 값은 담지 않는다.
    usage_snapshot: dict | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None


class Exposure(_Model):
    """
    자격증명이 발견된 위치 하나

    AWS 스캔 범위와 소스 스캔 범위는 서로 배타적이라(DB가 강제한다) 스캔 범위 필드는 모두 선택이다.
    """

    id: uuid.UUID | None = None
    _original_coordinates: dict = PrivateAttr(default_factory=dict)
    identity_key: str | None = None
    resource_key: str | None = None
    container_key: str | None = None
    credential_id: uuid.UUID
    source_type: str
    resource_name: str
    location: str
    object_version: str = ""
    line_number: int | None = None
    severity: str = Severity.UNKNOWN.value
    status: str = ExposureStatus.OPEN.value
    resource_arn: str | None = None
    redacted_line: str | None = None
    # AWS 스캔 범위
    aws_account_id: uuid.UUID | None = None
    first_scan_id: uuid.UUID | None = None
    last_scan_id: uuid.UUID | None = None
    # 소스 스캔 범위(SaaS·클라우드 무관)
    source_connection_id: uuid.UUID | None = None
    first_source_scan_id: uuid.UUID | None = None
    last_source_scan_id: uuid.UUID | None = None
    first_seen_at: datetime | None = None
    last_seen_at: datetime | None = None
    removed_at: datetime | None = None
    metadata: dict = Field(default_factory=dict)


class Finding(_Model):
    """분석가가 다루는 자격증명 단위 묶음(자격증명마다 하나)"""

    id: uuid.UUID | None = None
    credential_id: uuid.UUID
    primary_exposure_id: uuid.UUID
    severity: str
    # None은 예전 행이거나 관측 전. True는 위치가 모두 제거됐다는 뜻이지 키가 폐기됐다는 뜻이 아니다
    all_locations_removed: bool | None = None
    workflow_status: str = WorkflowStatus.OPEN.value
    acknowledged_at: datetime | None = None
    resolved_at: datetime | None = None
    resolution: str | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None


class Connection(_Model):
    """
    스캔 범위가 대상으로 하는 등록된 SaaS·클라우드 연동

    연결은 자격증명 자체를 저장하지 않는다: ``config``는 비밀이 아닌 범위(버킷, owner/repo, 리전, 계정 id)만 담고
    ``secret_ref``는 작업자가 실행할 때 해석하는 비밀 저장소 참조다. 비밀처럼 보이는 키가 있는 ``config``는
    cremore/engine/source/connection_checker.py가 거절한다.
    """

    id: uuid.UUID | None = None
    provider: str  # aws | github | notion
    name: str
    status: str = ConnectionStatus.PENDING.value
    config: dict = Field(default_factory=dict)
    secret_ref: str | None = None
    last_error: str | None = None
    last_verified_at: datetime | None = None
    # 마지막 자격증명 확인 결과(상태, 소유자·신원, scope, 확인 시각, 오류 코드). 자격증명 자체는 담지 않는다.
    credential_evidence: dict | None = None
    # SaaS·클라우드 자체 비밀 스캔 경보(GitHub)를 마지막으로 읽은 결과. 경보 메타데이터와 개수만 담고 경보 대상 비밀은
    # 담지 않는다.
    secret_scanning: dict | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None


class AwsAccount(_Model):
    """플랫폼이 스캔하고 인벤토리를 수집하는 연결된 AWS 계정"""

    id: uuid.UUID | None = None
    account_id: str
    name: str
    environment: str = ""
    scanner_role_arn: str | None = None
    enabled: bool = True
    validation_status: str = "PENDING"  # PENDING | VALID | INVALID
    # 구성원 역할의 신뢰 정책이 STS ExternalId로 요구하는 계정별 고유 값(confused deputy 방지). 비밀이 아니라 식별자다.
    external_id: str | None = None
    # 대시보드가 기록한 관리자의 비밀 아닌 선언(제품·인증·환경). 관측 근거가 아니다.
    declaration: dict | None = None
    # 작업자가 마지막으로 확인한 안전한 사유 코드와 시각. 스캔할 때 실제로 역할을 맡는 프로세스가 작업자다.
    validation_detail: str | None = None
    validated_at: datetime | None = None
    # CreMore가 계정에 닿는 방법: ROLE(구성원 스캐너 역할), RUNTIME_IDENTITY(승인된 신원 자신의 계정을 직접 사용),
    # SSO_PERMISSION_SET(IAM Identity Center가 운영자 자신의 할당으로 이 계정의 자격증명을 발급, 배포 없이 스캔만).
    access: str = "ROLE"
    # SSO_PERMISSION_SET 전용: 이 계정에 할당된 권한 집합 이름. sso:GetRoleCredentials에 넘기고 맡은 역할 이름을
    # 대조하는 값이며 ARN이 아니다.
    sso_role_name: str | None = None
    # 목적별로, 그 목적의 역할 ARN·ExternalId·접근 방식이 바뀌면 올린다. 확인 결과는 "<revision>:<approval_revision>"과
    # 함께 저장하고 둘 다 맞는 동안만 유효하다(cremore/engine/aws/account_access_checker.py).
    access_revision: int = 1
    validation_key: str | None = None
    # MANUAL, 조직 동기화가 등록했으면 ORGANIZATION, Identity Center 권한 세트로 등록했으면 SSO. 아래 사실은 그쪽의
    # 마지막 완전한 동기화에서 오고 차단은 이것으로 계산한다. org_present는 "아직 목록에 있음"을
    # 뜻한다(cremore/engine/aws/account_access_checker.py).
    source: str = "MANUAL"
    org_state: str | None = None
    org_present: bool | None = None
    in_deployment_scope: bool | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None

    @field_validator("access", "access_revision", "source", mode="before")
    @classmethod
    def _column_default(cls, value, info):
        # 이 nullable 컬럼이 생기기 전에 쓴 행은 NULL로 읽힌다
        return cls.model_fields[info.field_name].default if value is None else value


class FindingEvent(_Model):
    """
    설치의 감사 기록 한 줄(누가 언제 무엇을 했는지)

    대부분의 이벤트는 finding의 기록이지만, 연결을 멈춘 일도 같은 종류의 사실이다: 운영자가
    행동했고 나중에 읽는 사람이 볼 수 있어야 한다. ``target_type``·``target_id``는 행동의 대상을 가리키고,
    ``finding_id``는 대상이 finding일 때만 채워 finding 단위 조회가 좁게 남는다.
    """

    id: uuid.UUID | None = None
    finding_id: uuid.UUID | None = None
    target_type: str = "finding"
    target_id: uuid.UUID | None = None
    actor: str = ""  # 운영자의 subject id
    event_type: str = ""  # ACKNOWLEDGED | RESOLVED | REOPENED
    from_status: str | None = None
    to_status: str | None = None
    note: str | None = None
    created_at: datetime | None = None
    # 표시 프로필과 SIEM 출처를 구분할 때 DB의 서명 종류를 보존한다. 공개 응답에는 MAC을 추가하지 않는다.
    entry_mac: str | None = Field(default=None, exclude=True)


class CustomRule(_Model):
    """
    운영자가 만든 정규식 탐지 규칙

    일치는 운영자의 심각도로 가상 ``custom`` SaaS·클라우드 아래 보고되며, SaaS·클라우드가 검증한 자격증명으로 보이지 않는다.
    패턴은 RE2에서 안전하고 너무 단순하지 않은지 검사한다.
    """

    id: uuid.UUID | None = None
    name: str
    # 규칙 ID별로 따로 저장한다. 예전 별칭은 기존 자격증명·finding ID를 그대로 유지한다.
    credential_type: str | None = Field(default=None, exclude=True)
    description: str = ""
    enabled: bool = True
    rule_type: str = "regex"
    purpose: Literal["secret", "public_id"] = "secret"
    keywords: list[str] = Field(default_factory=list)
    pattern: str
    severity: str = "HIGH"  # CRITICAL | HIGH | MEDIUM | LOW | INFO, AUTO(회사의 위험도 기준으로 정함)
    # 위험도 요소의 자격증명 유형(custom_rule_engine.RULE_KINDS, 없으면 자체 서비스 — severity가 AUTO일 때 쓴다)
    credential_kind: str | None = None
    # 회사 서버로 보내는 유효성 확인 요청(custom_rule_verifier_engine.validate의 저장 모양, 없으면 확인하지 않음 — 미지원)
    verification: dict | None = None
    revision: int = 1
    scope_sources: list[str] = Field(default_factory=list)  # s3 | github | notion | inline
    include_globs: list[str] = Field(default_factory=list)  # 위치에 fnmatch
    exclude_globs: list[str] = Field(default_factory=list)
    exclude_words: list[str] = Field(default_factory=list)  # 일치한 줄에 있으면 건너뜀
    provider_candidates: list[str] = Field(default_factory=list)
    content_kinds: list[str] = Field(default_factory=list)
    category: str | None = None  # 값의 종류: token | apikey | secret | ... (규칙 목록의 유형)
    responsible_team_candidate: str = ""
    fixture_tests: list[dict] = Field(default_factory=list)  # [{id, expected}]
    exception_reason: str = ""
    review_due_at: str | None = None
    updated_by: str | None = None  # 규칙을 만들거나 바꾼 행위자로 서버가 채운다
    created_at: datetime | None = None
    updated_at: datetime | None = None


class ConnectionCheckEvent(_Model):
    """
    연결 자격증명 확인 기록부의 추가 전용 항목 하나

    작업 상태 변화(요청, 가져감, 끝남)와 함께 기록하고 HTTP 전송 자체는 남기지 않는다. ``outcome``은 마지막
    단계에서만 확인 결과다.
    """

    id: uuid.UUID | None = None
    connection_id: uuid.UUID
    job_id: uuid.UUID
    source_type: str = ""
    stage: str = "REQUESTED"  # REQUESTED | CLAIMED_FOR_CHECK | TERMINAL
    job_status: str = "QUEUED"  # QUEUED | RUNNING | COMPLETED | FAILED | CANCELLED
    outcome: str = "NOT_APPLICABLE"  # NOT_APPLICABLE | ACTIVE | RESTRICTED | REJECTED | INDETERMINATE | UNCERTAIN | NOT_DISPATCHED
    reason_code: str = "NONE"  # NONE | CHECK_RESULT | JOB_FAILED | JOB_CANCELLED
    provenance: str = "JOB_LIFECYCLE"
    requested_by: uuid.UUID | None = None
    requested_at: datetime | None = None
    recorded_at: datetime | None = None


class JobStatus(str, enum.Enum):
    """작업 상태"""

    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    CANCELLING = "CANCELLING"  # 실행 중 멈춤 요청: 새 작업도 늦은 결과도 받지 않는다
    CANCELLED = "CANCELLED"  # 대기 중 철회, 또는 CANCELLING 뒤 멈춤


# SaaS·클라우드 콘텐츠를 읽는 작업이 활성으로 보이는 상태. 실행 중(RUNNING·CANCELLING)인 콘텐츠 실행은 연결·lane마다
# 하나다(cremore/engine/store/schema.py의 ONE_ACTIVE_CONTENT_SCAN). 확인·카탈로그 새로 고침·역할 확인은 제한하지 않는다.
# 자리는 heartbeat가 아니라 작업을 따른다: AWS 로그인을 기다리며 세워 둔 task는 QUEUED로 돌아가지만 그 작업은
# RUNNING으로 남아 자리를 지킨다.
ACTIVE_JOB_STATUSES = ("QUEUED", "RUNNING", "CANCELLING")


class ScanBusyError(RuntimeError):
    """다른 콘텐츠 스캔이 자리를 차지한 동안 스캔을 요청함(ALREADY_SCANNING)"""

    def __init__(self, active: ScanJob | None):
        super().__init__("ALREADY_SCANNING")
        self.active = active


class ScanJob(_Model):
    """작업자가 실행할 대기 중 스캔"""

    id: uuid.UUID | None = None
    kind: str  # inline | s3 | github | notion
    status: str = JobStatus.QUEUED.value
    payload: dict = Field(default_factory=dict)
    connection_id: uuid.UUID | None = None
    objects: int = 0
    findings: int = 0
    # 목록에는 있지만 읽지 못한 객체 수. 0보다 크면 SUCCEEDED 실행을 부분 수집으로 표시한다
    objects_failed: int | None = 0
    # 범위 실행의 관측 coverage 카운터(attempted·succeeded·failed·skipped·bytes·requests, 예산 멈춤 이유).
    # 나중에 더한 nullable 컬럼이다.
    coverage: dict | None = None
    error: str | None = None
    created_at: datetime | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None


class ScopeCatalog(_Model):
    """
    연결 하나의 스캔 가능한 리소스 메타데이터 카탈로그

    (kind, connection_id)마다 한 행이다. ``items``는 마지막 메타데이터 새로 고침이 관측한 대시보드의 ScopeResource
    dict다. 여기 리소스가 나온다고 그 내용 스캔을 승인한 것은 아니다.
    """

    id: uuid.UUID | None = None
    kind: str  # aws | source
    connection_id: uuid.UUID
    snapshot_id: str = ""  # 첫 새로 고침이 끝나기 전에는 ""
    auth_revision: str = ""
    items: list[dict] = Field(default_factory=list)
    completeness: str = "UNKNOWN"  # COMPLETE | PARTIAL | UNKNOWN
    reason_code: str | None = None
    refresh_job_id: uuid.UUID | None = None
    refreshed_at: datetime | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None


class ScopeProfile(_Model):
    """관리자가 승인한, 판이 있는 정확한 스캔 리소스 선택"""

    id: uuid.UUID | None = None
    kind: str
    connection_id: uuid.UUID
    name: str
    version: int = 1
    state: str = "NO_TARGETS_SELECTED"  # NO_TARGETS_SELECTED | READY | NEEDS_SCOPE_REVIEW | PAUSED
    selected_roots: list[dict] = Field(default_factory=list)
    excluded_ids: list[str] = Field(default_factory=list)
    # 고른 리소스에 더해 목록의 끄지 않은 새 저장소·프로젝트·버킷도 읽는다(켠 범위만)
    include_new_resources: bool = False
    budgets: dict = Field(default_factory=dict)
    schedule_minutes: int = 0
    full_scan_minutes: int | None = None  # None은 하루 한 번 맞춤, 0은 끈다
    event_mode: str = "DISABLED"
    change_reason: str = ""
    catalog_snapshot_id: str = ""
    auth_revision: str = ""
    approved_by: str = ""
    approved_at: datetime | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None


class SelectionDraft(_Model):
    """카탈로그 조회를 정확한 리소스 id로 고정해 푼 결과"""

    id: uuid.UUID | None = None
    kind: str
    connection_id: uuid.UUID
    catalog_snapshot_id: str = ""
    auth_revision: str = ""
    query: dict = Field(default_factory=dict)
    resource_ids: list[str] = Field(default_factory=list)
    status: str = "READY"  # QUEUED | PREPARING | READY | CANCELLED | FAILED | EXPIRED
    unknown_remainder: bool = False
    expires_at: datetime | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None


class ScopePlan(_Model):
    """실행이 정확히 무엇을 읽을지 고정한, 만료되는 미리보기"""

    id: uuid.UUID | None = None
    kind: str
    connection_id: uuid.UUID
    profile_id: uuid.UUID
    profile_version: int
    catalog_snapshot_id: str = ""
    auth_revision: str = ""
    policy_digest: str = ""
    resources: list[dict] = Field(default_factory=list)
    roots: list[dict] = Field(default_factory=list)  # 리소스별 실제 선택
    known_count: int = 0
    unresolved_count: int = 0
    warnings: list[str] = Field(default_factory=list)
    executable: bool = False
    trigger: str = "BASELINE"  # BASELINE | RESCAN
    rescan_target: dict | None = None
    verify: bool | None = None
    include_new_resources: bool = False  # 참이면 실행기가 목록의 끄지 않은 새 리소스를 루트로 더한다(계획에는 표시만)
    job_id: uuid.UUID | None = None  # 실행이 이 계획을 쓰면 채운다
    expires_at: datetime | None = None
    created_at: datetime | None = None
