"""
SQLAlchemy Core table 정의(플랫폼의 기준 schema)

PostgreSQL 전용이다. cremore.engine.store.schema_startup_engine.create_all이 새 DB에 여기 정의한 table·index·제약을
모두 만든다. CloudTrail 조회 투영 외의 예전 schema를 이관하는 경로는 없다. 역할별 table 권한은 cremore.engine.store.db_privilege_engine의
TABLE_ACCESS가 정한다.
"""

from __future__ import annotations

import datetime as _dt

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    CheckConstraint,
    Column,
    Computed,
    Date,
    DateTime,
    Float,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    MetaData,
    String,
    Table,
    Text,
    UniqueConstraint,
    Uuid,
    and_,
    cast,
    func,
    literal,
    literal_column,
)

from cremore.engine.source.source_contract_model import INDEXED_SCAN_KINDS

metadata = MetaData()


def _now() -> _dt.datetime:
    return _dt.datetime.now(_dt.UTC)


# 트리거 영수증: 일정·이벤트 트리거 한 번(receipt_key)이 만든 스캔 작업과 계획(같은 트리거로 작업을 두 번 만들지 않는다)
trigger_receipts = Table(
    "scan_trigger_receipts", metadata,
    Column("receipt_key", Text, primary_key=True),
    Column("job_id", Uuid, nullable=False),
    Column("plan_id", Uuid, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False, default=_now, index=True),
)


# 자격증명: 지문 + 유형으로 중복을 없앤 자격증명 신원 하나(비밀 원문은 저장하지 않는다)
credentials = Table(
    "credentials",
    metadata,
    Column("id", Uuid, primary_key=True),
    Column("fingerprint", Text, nullable=False),
    Column("credential_type", Text, nullable=False),
    Column("identifier", Text),
    Column("identifier_hint", Text),
    Column("provider", Text),
    Column("aws_account_id", Uuid),
    Column("principal_name", Text),
    Column("principal_arn", Text),
    Column("principal_arn_source", Text),  # principal_arn의 출처: ACTIVE_VERIFICATION | IAM_OWNER_LOOKUP | IAM_INVENTORY
    Column("business_owner", Text),
    Column("team", Text),
    Column("service_name", Text),
    Column("credential_status", Text, nullable=False, default="UNKNOWN"),
    Column("owner_status", Text, nullable=False, default="UNKNOWN"),
    Column("last_used_at", DateTime(timezone=True)),
    Column("last_used_service", Text),
    Column("last_used_region", Text),
    Column("credential_created_at", DateTime(timezone=True)),
    Column("usage_snapshot", JSON),  # 마지막 사용 근거 조회 결과
    Column("created_at", DateTime(timezone=True), nullable=False, default=_now),
    Column("updated_at", DateTime(timezone=True), nullable=False, default=_now),
    UniqueConstraint("fingerprint", "credential_type", name="credentials_fingerprint_credential_type_key"),
)
# AWS 구성요소 쌍 결합(find_component_pairs)이 시작하는 SaaS·클라우드·유형 필터
Index("credentials_provider_type", credentials.c.provider, credentials.c.credential_type)

# 공개 API에는 표시값만 전달한다. 봉인된 원본은 같은 연결에서 정확한 읽기를 수행할 때 조회한다.
source_coordinates = Table("source_coordinates", metadata,
    Column("scope", Text, primary_key=True), Column("label", Text, primary_key=True), Column("envelope", Text, nullable=False))

# 노출: 자격증명이 발견된 위치 하나(원천 연결마다 한 행, redacted_line은 가린 줄, metadata는 허용 목록 근거만)
exposures = Table(
    "exposures",
    metadata,
    Column("id", Uuid, primary_key=True),
    Column("identity_key", Text, nullable=True),
    Column("resource_key", Text, nullable=True),
    Column("container_key", Text, nullable=True),
    Column("credential_id", Uuid, ForeignKey("credentials.id", ondelete="CASCADE"), nullable=False),
    Column("source_type", Text, nullable=False),
    Column("resource_arn", Text),
    Column("resource_name", Text, nullable=False),
    Column("location", Text, nullable=False),
    Column("object_version", Text, nullable=False, default=""),
    Column("line_number", Integer),
    Column("severity", Text, nullable=False),
    Column("status", Text, nullable=False, default="OPEN"),
    Column("redacted_line", Text),
    Column("redaction_version", Integer),
    Column("aws_account_id", Uuid),
    Column("first_scan_id", Uuid),
    Column("last_scan_id", Uuid),
    Column("source_connection_id", Uuid),
    Column("first_source_scan_id", Uuid),
    Column("last_source_scan_id", Uuid),
    Column("first_seen_at", DateTime(timezone=True), nullable=False, default=_now),
    Column("last_seen_at", DateTime(timezone=True), nullable=False, default=_now),
    Column("removed_at", DateTime(timezone=True)),
    Column("metadata", JSON, nullable=False, default=dict),
)
Index("exposures_identity_key_unique", exposures.c.identity_key, unique=True)
Index("exposures_credential_id_id", exposures.c.credential_id, exposures.c.id, unique=True)
Index("exposures_credential_status", exposures.c.credential_id, exposures.c.status)
Index("exposures_connection", exposures.c.source_connection_id)
Index("exposures_resource_lookup", exposures.c.resource_key)
Index("exposures_container_lookup", exposures.c.container_key)

# 실시간 Slack DLP: 본문 없이 이벤트 중복 영수증과 정제된 메시지별 결과/경고 발송 상태만 저장한다.
slack_dlp_receipts = Table(
    "slack_dlp_receipts", metadata,
    Column("id", Text, primary_key=True),
    Column("created_at", DateTime(timezone=True), nullable=False, default=_now, index=True),
)
slack_dlp_messages = Table(
    "slack_dlp_messages", metadata,
    Column("id", Text, primary_key=True),
    Column("team_id", Text, nullable=False),
    Column("channel_id", Text, nullable=False),
    Column("channel_name", Text, nullable=False),
    Column("message_ts", Text, nullable=False),
    Column("thread_ts", Text, nullable=False),
    Column("revision", BigInteger, nullable=False),
    Column("author_id", Text, nullable=False),
    Column("author_name", Text, nullable=False),
    Column("config_version", Integer, nullable=False),
    Column("detections", JSON, nullable=False, default=list),
    Column("exposure_ids", JSON, nullable=False, default=list),
    Column("finding_ids", JSON, nullable=False, default=list),
    Column("signature", Text, nullable=False, default=""),
    Column("warning_signature", Text, nullable=False, default=""),
    Column("warning_ts", Text),
    Column("warning_state", Text, nullable=False, default="none"),
    Column("warning_attempts", Integer, nullable=False, default=0),
    Column("warning_error", Text),
    Column("warning_due_at", DateTime(timezone=True), nullable=False, default=_now, index=True),
    Column("state", Text, nullable=False, default="detected"),
    Column("updated_at", DateTime(timezone=True), nullable=False, default=_now, index=True),
    # 메시지의 어느 부분인지: "" = 본문, "file:<파일 ID>" = 올린 파일(행 ID가 본문과 달라 메시지를 고쳐도 파일 노출이 남는다)
    Column("part", Text, nullable=False, default="", server_default=""),
)

# 실시간 Slack 감시의 끊긴 구간(본문 없음): 수신기 재시작·큐 가득 참·늦은 이벤트·처리 실패·채널을 넣을 때의 지난 기간.
# 다시 읽기 스레드가 conversations.history로 읽고 끝나면 done(영수증 보존 기간 뒤 지운다)
slack_dlp_gaps = Table(
    "slack_dlp_gaps", metadata,
    Column("id", Uuid, primary_key=True),
    Column("team_id", Text, nullable=False),
    Column("channel_id", Text, nullable=False, default=""),  # 빈 값 = 감시하는 채널 모두
    Column("from_ts", Text, nullable=False),
    Column("to_ts", Text, nullable=False),
    Column("reason", Text, nullable=False),  # restart|queue_full|late_event|processing_failed|backfill
    Column("state", Text, nullable=False, default="open"),  # open|reading|done|failed
    Column("cursor", Text, nullable=False, default=""),
    Column("read_count", Integer, nullable=False, default=0),
    Column("attempts", Integer, nullable=False, default=0),
    Column("created_at", DateTime(timezone=True), nullable=False, default=_now),
    Column("updated_at", DateTime(timezone=True), nullable=False, default=_now),
)
Index("ix_slack_dlp_gaps_state_created_at", slack_dlp_gaps.c.state, slack_dlp_gaps.c.created_at)

# 작업: worker가 실행하는 스캔·수집·확인 작업 대기열
scan_jobs = Table(
    "scan_jobs",
    metadata,
    Column("id", Uuid, primary_key=True),
    # 작업 종류: 콘텐츠 스캔(s3·github·github-org·notion·scope·inline)과 수집·확인 작업(예: provider-metadata-inventory)
    Column("kind", Text, nullable=False),
    Column("status", Text, nullable=False, default="QUEUED"),  # QUEUED|RUNNING|CANCELLING|SUCCEEDED|FAILED|CANCELLED
    Column("payload", JSON, nullable=False, default=dict),
    Column("connection_id", Uuid),
    Column("objects", Integer, nullable=False, default=0),
    Column("findings", Integer, nullable=False, default=0),
    Column("objects_failed", Integer),  # 나열했지만 읽지 못한 객체 수(NULL 가능)
    Column("coverage", JSON),  # 범위 실행의 coverage 집계(NULL 가능)
    Column("error", Text),
    Column("created_at", DateTime(timezone=True), nullable=False, default=_now),
    Column("started_at", DateTime(timezone=True)),
    Column("finished_at", DateTime(timezone=True)),
    # 'event'·'sweep'·이력 검사 'history:<번호>'(cremore.engine.store.job_store.job_lane), 넣을 때마다 정한다. 이 열이 생기기 전의 NULL 행은
    # sweep으로 본다.
    Column("lane", Text),
)
Index("scan_jobs_created_id", scan_jobs.c.created_at, scan_jobs.c.id)
# 작업자 조회도 같은 고정 상태를 써야 일반 실행 계획에서 부분 색인을 사용할 수 있다.
QUEUED_JOB_STATUS = literal("QUEUED", literal_execute=True)
RUNNING_JOB_STATUS = literal("RUNNING", literal_execute=True)
CANCELLING_JOB_STATUS = literal("CANCELLING", literal_execute=True)
ACTIVE_QUEUE_STATUSES = (QUEUED_JOB_STATUS, RUNNING_JOB_STATUS, CANCELLING_JOB_STATUS)
ACTIVE_QUEUE_INDEX = Index("scan_jobs_active_queue", scan_jobs.c.status, scan_jobs.c.created_at, scan_jobs.c.id,
                           postgresql_where=scan_jobs.c.status.in_(ACTIVE_QUEUE_STATUSES))
# 연결 점검 원장 복구(수집기가 트리거 폴링마다)는 아직 시작하지 않은 점검 작업(대기·시작 전 취소)만 본다. 작업은 QUEUED로
# 돌아가지 않으므로 시작 시각이 없는 행이 그것이다. 조회도 같은 고정 종류를 써야 일반 실행 계획에서 이 색인을 쓴다.
CREDENTIAL_CHECK_JOB_KIND = literal("credential-check", literal_execute=True)
UNSTARTED_CHECK_JOBS = and_(scan_jobs.c.kind == CREDENTIAL_CHECK_JOB_KIND, scan_jobs.c.started_at.is_(None))
UNSTARTED_CHECK_INDEX = Index("scan_jobs_unstarted_check", scan_jobs.c.created_at, scan_jobs.c.id,
                              postgresql_where=UNSTARTED_CHECK_JOBS)
# 연결·lane마다 실행 중인 콘텐츠 실행은 하나다. 그래서 변경 이벤트 실행은 같은 연결의 긴 sweep을 기다리지 않는다.
# 자리가 차 있어도 접수는 사라지지 않는다. 저장소의 claim은 범위 없는 예전 실행도 모든 범위 실행과 직렬화하며,
# 이 unique index는 같은 자리의 마지막 방어다.
_active_content_scan = and_(scan_jobs.c.status.in_(("RUNNING", "CANCELLING")), scan_jobs.c.kind.in_(INDEXED_SCAN_KINDS))
ONE_ACTIVE_CONTENT_SCAN = Index("scan_jobs_one_running_connection", func.coalesce(cast(scan_jobs.c.connection_id, String), "unscoped"),
                                func.coalesce(scan_jobs.c.lane, "sweep"), unique=True,
                                postgresql_where=_active_content_scan)

# 콘텐츠 연결: 스캔 범위가 대상으로 하는 SaaS·클라우드 연동
connections = Table(
    "connections",
    metadata,
    Column("id", Uuid, primary_key=True),
    Column("provider", Text, nullable=False),  # aws | github | notion
    Column("name", Text, nullable=False),
    Column("status", Text, nullable=False, default="PENDING"),  # PENDING|ACTIVE|DISABLED|ERROR
    Column("config", JSON, nullable=False, default=dict),  # 비밀이 아닌 범위 설정만
    Column("secret_ref", Text),  # 비밀 저장소를 가리키는 참조(비밀 자체는 아님)
    Column("last_error", Text),
    Column("last_verified_at", DateTime(timezone=True)),
    Column("credential_evidence", JSON),  # 마지막 연결 자격증명 확인 결과
    # GitHub 자체 secret scanning 경보를 마지막으로 읽은 결과. 경보 메타데이터만 담는다(API는 원문 비밀을 돌려주지만
    # 여기에는 절대 넣지 않는다).
    Column("secret_scanning", JSON),
    Column("created_at", DateTime(timezone=True), nullable=False, default=_now),
    Column("updated_at", DateTime(timezone=True), nullable=False, default=_now),
    UniqueConstraint("provider", "name", name="connections_provider_name_key"),
)

# finding: 자격증명마다 하나인 분석 단위(처리 상태·담당·해결)
findings = Table(
    "findings",
    metadata,
    Column("id", Uuid, primary_key=True),
    Column("credential_id", Uuid, ForeignKey("credentials.id", ondelete="CASCADE"), nullable=False, unique=True),
    Column("primary_exposure_id", Uuid, nullable=False),
    ForeignKeyConstraint(["credential_id", "primary_exposure_id"], ["exposures.credential_id", "exposures.id"],
                         name="findings_primary_same_credential"),
    Column("severity", Text, nullable=False),
    Column("all_locations_removed", Boolean),
    Column("workflow_status", Text, nullable=False, default="OPEN"),
    Column("acknowledged_at", DateTime(timezone=True)),
    Column("resolved_at", DateTime(timezone=True)),
    Column("resolution", Text),
    Column("created_at", DateTime(timezone=True), nullable=False, default=_now),
    Column("updated_at", DateTime(timezone=True), nullable=False, default=_now),
)

# SIEM 이벤트: 바뀌지 않는 관측이며 나중에 finding이 지워지거나 목적지가 바뀌어도 남는다.
# finding_id는 finding.created에만 있고 운영 이벤트에는 없다.
siem_events = Table(
    "siem_events", metadata,
    Column("event_id", Uuid, primary_key=True),
    Column("finding_id", Uuid, nullable=True, unique=True),
    Column("occurred_at", DateTime(timezone=True), nullable=False),
    Column("payload", JSON, nullable=False),
)
Index("siem_events_order", siem_events.c.occurred_at, siem_events.c.event_id)

# SIEM 발송: 목적지·이벤트마다 시도 횟수, lease(token·lease_until), 다음 시도 시각, 결과
siem_deliveries = Table(
    "siem_deliveries", metadata,
    Column("destination", String(128), primary_key=True),
    Column("event_id", Uuid, ForeignKey("siem_events.event_id"), primary_key=True),
    Column("attempts", Integer, nullable=False, default=0),
    Column("token", Uuid),
    Column("lease_until", DateTime(timezone=True)),
    Column("available_at", DateTime(timezone=True), nullable=False),
    Column("delivered_at", DateTime(timezone=True)),
    Column("error_code", String(64)),
    # 내보내기가 재시도를 멈췄을 때(max_attempts) 정한다. 관리자가 풀어 준다.
    Column("held_at", DateTime(timezone=True)),
)
Index("siem_deliveries_event", siem_deliveries.c.event_id)
# SiemOutbox.claim_owed가 경보 처리마다 읽는 것: 목적지의 아직 받지 않은 행, 가장 이른 예정부터
SIEM_OWED_INDEX = Index("siem_deliveries_owed", siem_deliveries.c.destination, siem_deliveries.c.available_at,
                        postgresql_where=siem_deliveries.c.delivered_at.is_(None))

# SIEM 목적지 상태: 내보내기가 목적지마다 마지막으로 본 것. 코드와 시각만 담고 옵션·endpoint는 담지 않는다.
siem_destination_status = Table(
    "siem_destination_status", metadata,
    Column("destination", String(128), primary_key=True),
    Column("last_seen_at", DateTime(timezone=True), nullable=False),
    Column("last_success_at", DateTime(timezone=True)),
    Column("last_failure_at", DateTime(timezone=True)),
    Column("last_error_code", String(64)),
    Column("consecutive_failures", Integer, nullable=False, default=0),
)

# AWS 계정: 스캔·인벤토리 대상 계정과 scanner 접근·확인 상태
aws_accounts = Table(
    "aws_accounts",
    metadata,
    Column("id", Uuid, primary_key=True),
    Column("account_id", Text, nullable=False),
    Column("name", Text, nullable=False),
    Column("environment", Text, nullable=False, default=""),
    Column("scanner_role_arn", Text),
    Column("enabled", Integer, nullable=False, default=1),
    Column("validation_status", Text, nullable=False, default="PENDING"),
    Column("external_id", Text),  # member 역할의 STS ExternalId(비밀 아님)
    Column("declaration", JSON),  # 관리자 선언(관측한 근거가 아니다)
    Column("validation_detail", Text),  # 마지막 worker 쪽 확인의 안전한 이유 코드
    Column("validated_at", DateTime(timezone=True)),
    Column("access", Text),  # ROLE | RUNTIME_IDENTITY | SSO_PERMISSION_SET (NULL이면 ROLE)
    Column("sso_role_name", Text),  # SSO_PERMISSION_SET 전용: 할당된 permission set 이름
    Column("access_revision", Integer),  # scanner 용도의 접근 revision, NULL이면 1
    Column("validation_key", Text),  # 저장된 scanner 결과의 "<access_revision>:<approval_revision>"
    Column("source", Text),  # MANUAL | ORGANIZATION | SSO
    Column("org_state", Text),  # 마지막 완전한 조직 동기화의 사실
    Column("org_present", Boolean),
    Column("in_deployment_scope", Boolean),
    Column("created_at", DateTime(timezone=True), nullable=False, default=_now),
    Column("updated_at", DateTime(timezone=True), nullable=False, default=_now),
    UniqueConstraint("account_id", name="aws_accounts_account_id_key"),
)

# 사용자 정의 탐지 규칙: 운영자가 만든 정규식 규칙과 적용 범위·시험 데이터
custom_rules = Table(
    "custom_rules",
    metadata,
    Column("id", Uuid, primary_key=True),
    Column("name", Text, nullable=False),
    Column("description", Text, nullable=False, default=""),
    Column("enabled", Integer, nullable=False, default=1),
    Column("rule_type", Text, nullable=False, default="regex"),
    Column("purpose", Text, nullable=False, default="secret", server_default="secret"),
    Column("keywords", JSON, nullable=False, default=list),
    Column("pattern", Text, nullable=False),
    Column("severity", Text, nullable=False, default="HIGH"),
    # 위험도 요소의 자격증명 유형(비면 자체 서비스). 기존 DB에는 기동이 더한다(ADDED_COLUMNS)
    Column("credential_kind", Text),
    # 회사 서버로 보내는 유효성 확인 요청(주소·요청 방법·키를 넣는 곳·판정 상태 코드 — 키 값은 없다)
    Column("verification", JSON),
    Column("revision", Integer, nullable=False, default=1),
    Column("scope_sources", JSON, nullable=False, default=list),
    Column("include_globs", JSON, nullable=False, default=list),
    Column("exclude_globs", JSON, nullable=False, default=list),
    Column("exclude_words", JSON, nullable=False, default=list),
    Column("provider_candidates", JSON, nullable=False, default=list),
    Column("content_kinds", JSON, nullable=False, default=list),
    Column("category", Text),
    Column("responsible_team_candidate", Text, nullable=False, default=""),
    Column("fixture_tests", JSON, nullable=False, default=list),
    Column("exception_reason", Text, nullable=False, default=""),
    Column("review_due_at", Text),
    Column("updated_by", Text),
    Column("created_at", DateTime(timezone=True), nullable=False, default=_now),
    Column("updated_at", DateTime(timezone=True), nullable=False, default=_now),
    UniqueConstraint("name", name="custom_rules_name_key"),
)

# 연결 자격증명 확인 기록부: 추가 전용, 작업·단계마다 한 행
connection_check_events = Table(
    "connection_check_events",
    metadata,
    Column("id", Uuid, primary_key=True),
    Column("connection_id", Uuid, nullable=False),
    Column("job_id", Uuid, nullable=False),
    Column("source_type", Text, nullable=False, default=""),
    Column("stage", Text, nullable=False, default="REQUESTED"),
    Column("job_status", Text, nullable=False, default="QUEUED"),
    Column("outcome", Text, nullable=False, default="NOT_APPLICABLE"),
    Column("reason_code", Text, nullable=False, default="NONE"),
    Column("provenance", Text, nullable=False, default="JOB_LIFECYCLE"),
    Column("requested_by", Uuid),
    Column("requested_at", DateTime(timezone=True)),
    Column("recorded_at", DateTime(timezone=True), nullable=False, default=_now),
)
Index("connection_check_job_stage_unique", connection_check_events.c.job_id, connection_check_events.c.stage,
      unique=True)

# scope 카탈로그 헤더: 연결의 스캔 가능 리소스 snapshot 정보(items는 명시적 롤백·backfill용 예전 JSON 사본)
scope_catalogs = Table(
    "scope_catalogs",
    metadata,
    Column("id", Uuid, primary_key=True),
    Column("kind", Text, nullable=False),
    Column("connection_id", Uuid, nullable=False),
    Column("snapshot_id", Text, nullable=False, default=""),
    Column("auth_revision", Text, nullable=False, default=""),
    Column("items", JSON, nullable=False, default=list),
    Column("completeness", Text, nullable=False, default="UNKNOWN"),
    Column("reason_code", Text),
    Column("refresh_job_id", Uuid),
    Column("refreshed_at", DateTime(timezone=True)),
    Column("created_at", DateTime(timezone=True), nullable=False, default=_now),
    Column("updated_at", DateTime(timezone=True), nullable=False, default=_now),
    UniqueConstraint("kind", "connection_id", name="scope_catalogs_connection_key"),
)

# 카탈로그 정규화 행: 루트 리소스마다 한 행(이름·갱신 시각 정렬 키, 마지막으로 본 snapshot)
catalog_resources = Table(
    "catalog_resources", metadata,
    Column("kind", Text, primary_key=True),
    Column("connection_id", Uuid, primary_key=True),
    Column("resource_id", Text, primary_key=True),
    Column("observed_snapshot", Text, nullable=False),
    Column("name_key", Text, nullable=False),
    Column("updated_key", Text, nullable=False),
    Column("resource_type", Text, nullable=False),
    Column("account_id", Text),
    Column("region", Text),
    Column("item", JSON, nullable=False),
)
Index("catalog_resources_name", catalog_resources.c.kind, catalog_resources.c.connection_id,
      catalog_resources.c.name_key, catalog_resources.c.resource_id)
Index("catalog_resources_updated", catalog_resources.c.kind, catalog_resources.c.connection_id,
      catalog_resources.c.updated_key, catalog_resources.c.resource_id)
Index("catalog_resources_type_region", catalog_resources.c.kind, catalog_resources.c.connection_id,
      catalog_resources.c.resource_type, catalog_resources.c.region)

# 카탈로그 색인: 종류·연결마다 정규화 행으로 색인된 snapshot
catalog_indexes = Table(
    "catalog_indexes", metadata,
    Column("kind", Text, primary_key=True),
    Column("connection_id", Uuid, primary_key=True),
    Column("snapshot_id", Text, nullable=False),
)

# scope 프로필: 관리자가 승인한, 판(version)이 있는 정확한 스캔 리소스 선택과 일정·예산·이벤트 모드
scope_profiles = Table(
    "scope_profiles",
    metadata,
    Column("id", Uuid, primary_key=True),
    Column("kind", Text, nullable=False),
    Column("connection_id", Uuid, nullable=False),
    Column("name", Text, nullable=False),
    Column("version", Integer, nullable=False, default=1),
    Column("state", Text, nullable=False, default="NO_TARGETS_SELECTED"),
    Column("selected_roots", JSON, nullable=False, default=list),
    Column("excluded_ids", JSON, nullable=False, default=list),
    Column("budgets", JSON, nullable=False, default=dict),
    Column("schedule_minutes", Integer, nullable=False, default=0),
    Column("full_scan_minutes", Integer),
    Column("event_mode", Text, nullable=False, default="DISABLED"),
    Column("change_reason", Text, nullable=False, default=""),
    Column("catalog_snapshot_id", Text, nullable=False, default=""),
    Column("auth_revision", Text, nullable=False, default=""),
    Column("approved_by", Text, nullable=False, default=""),
    Column("approved_at", DateTime(timezone=True)),
    Column("created_at", DateTime(timezone=True), nullable=False, default=_now),
    Column("updated_at", DateTime(timezone=True), nullable=False, default=_now),
    # 고른 리소스 + 끄지 않은 새 리소스(켠 범위만 — 옛 범위는 거짓). 기존 DB에는 기동이 더한다(ADDED_COLUMNS)
    Column("include_new_resources", Boolean, nullable=False, default=False, server_default=literal_column("FALSE")),
)

# 선택 초안: 카탈로그 조회를 정확한 리소스 ID로 고정해 푼 결과(expires_at 뒤 만료)
selection_drafts = Table(
    "selection_drafts",
    metadata,
    Column("id", Uuid, primary_key=True),
    Column("kind", Text, nullable=False),
    Column("connection_id", Uuid, nullable=False),
    Column("catalog_snapshot_id", Text, nullable=False, default=""),
    Column("auth_revision", Text, nullable=False, default=""),
    Column("query", JSON, nullable=False, default=dict),
    Column("resource_ids", JSON, nullable=False, default=list),
    Column("status", Text, nullable=False, default="READY"),
    Column("unknown_remainder", Integer, nullable=False, default=0),
    Column("expires_at", DateTime(timezone=True)),
    Column("created_at", DateTime(timezone=True), nullable=False, default=_now),
    Column("updated_at", DateTime(timezone=True), nullable=False, default=_now),
)

# scope 계획: 실행이 정확히 무엇을 읽을지 고정한, 만료되는 미리보기
scope_plans = Table(
    "scope_plans",
    metadata,
    Column("id", Uuid, primary_key=True),
    Column("kind", Text, nullable=False),
    Column("connection_id", Uuid, nullable=False),
    Column("profile_id", Uuid, nullable=False),
    Column("profile_version", Integer, nullable=False),
    Column("catalog_snapshot_id", Text, nullable=False, default=""),
    Column("auth_revision", Text, nullable=False, default=""),
    Column("policy_digest", Text, nullable=False, default=""),
    Column("resources", JSON, nullable=False, default=list),
    Column("roots", JSON, nullable=False, default=list),
    Column("known_count", Integer, nullable=False, default=0),
    Column("unresolved_count", Integer, nullable=False, default=0),
    Column("warnings", JSON, nullable=False, default=list),
    Column("executable", Integer, nullable=False, default=0),
    Column("trigger", Text, nullable=False, default="BASELINE"),
    Column("rescan_target", JSON),
    Column("verify", Integer),
    Column("job_id", Uuid),
    Column("expires_at", DateTime(timezone=True)),
    Column("created_at", DateTime(timezone=True), nullable=False, default=_now),
    # 참이면 실행기가 목록의 끄지 않은 새 리소스를 루트로 더한다(roots에는 고른 루트만). 기존 DB는 기동이 열을 끝에 더한다
    Column("include_new_resources", Boolean, nullable=False, default=False, server_default=literal_column("FALSE")),
)

# 설치 설정: 관리자가 대시보드에서 바꾸는 설치 전체 스위치(예: SaaS·클라우드 검증)와 내부 상태·잠금 행.
# 키마다 한 행이며 마지막으로 쓴 사람을 남긴다.
installation_settings = Table(
    "installation_settings",
    metadata,
    Column("key", Text, primary_key=True),
    Column("value", JSON, nullable=False),
    Column("updated_by", Text, nullable=False, default=""),
    Column("updated_at", DateTime(timezone=True), nullable=False, default=_now),
)

# 콘솔 화면 설정(북마크 · 최근 본 화면): 수행자(subject, 늘 operator)마다 한 행. 값은 화면 키 목록뿐이고 업무 데이터는 담지 않는다
user_preferences = Table(
    "user_preferences",
    metadata,
    Column("subject", Text, primary_key=True),
    Column("value", JSON, nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False, default=_now),
)

AUDIT_POSITION_CHECK = "finding_events_chain_seq_positive"

# 발견의 부모가 삭제돼도 이력과 봉인 순번을 보존한다.
finding_events = Table(
    "finding_events",
    metadata,
    Column("id", Uuid, primary_key=True),
    Column("finding_id", Uuid, ForeignKey("findings.id", ondelete="RESTRICT")),
    Column("target_type", Text, nullable=False, default="finding"),
    Column("target_id", Uuid),
    Column("actor", Text, nullable=False, default=""),
    # 이벤트 종류(예: ACKNOWLEDGED·RESOLVED·REOPENED·CONNECTION_STOPPED·INSTALLATION_SETTING_CHANGED)
    Column("event_type", Text, nullable=False),
    Column("from_status", Text),
    Column("to_status", Text),
    Column("note", Text),
    Column("created_at", DateTime(timezone=True), nullable=False, default=_now),
    # entry_mac: API·control의 전역 HMAC 또는 수집기 전용 collector:v1: HMAC. 이어지는 열은 제어 봉인기의 순번·MAC.
    Column("entry_mac", Text),
    Column("chain_seq", BigInteger, CheckConstraint("chain_seq IS NULL OR chain_seq >= 1", name=AUDIT_POSITION_CHECK)),
    Column("chain_mac", Text),
)
Index("finding_events_order", finding_events.c.created_at, finding_events.c.id)
AUDIT_CHAIN_INDEX = Index("finding_events_chain_seq", finding_events.c.chain_seq, unique=True)
Index("finding_events_finding_created", finding_events.c.finding_id, finding_events.c.created_at,
      postgresql_where=finding_events.c.finding_id.is_not(None))
# 봉인기가 tick마다 읽는 것: 아직 체인에 없는 행, 오래된 것부터
AUDIT_UNSEALED_INDEX = Index("finding_events_unsealed", finding_events.c.created_at, finding_events.c.id,
                             postgresql_where=finding_events.c.chain_seq.is_(None))


# 스캔 상태(요청 간격·루트 진행·탐지 캐시, cremore.engine.store.scan_store)
# scan_request_pacing: SaaS·클라우드·토큰 digest마다 다음 요청 가능 시각(DB 시계 기준 epoch 초)
scan_request_pacing = Table(
    "scan_request_pacing", metadata,
    Column("id", String(64), primary_key=True),
    Column("next_at", Float, nullable=False),
)
# scan_root_states: 루트마다 진행 checkpoint(실패한 키는 들어갈 수 있지만 내려받은 바이트·토큰은 없다)
scan_root_states = Table(
    "scan_root_states", metadata,
    Column("id", String(64), primary_key=True),
    Column("connection_id", Uuid, nullable=False, index=True),
    Column("state", JSON, nullable=False),
    Column("updated_at", DateTime(timezone=True)),
)
# scan_detection_cache: 객체·탐지 digest마다 최신 revision의 가린 탐지 결과(빗나가면 다시 읽는다)
scan_detection_cache = Table(
    "scan_detection_cache", metadata,
    Column("id", String(64), primary_key=True),
    Column("connection_id", Uuid, nullable=False, index=True),
    Column("root_id", String(64), nullable=False, index=True),
    Column("subject", String(2048), nullable=False),
    Column("revision", String(256), nullable=False),
    Column("digest", String(64), nullable=False),
    Column("detections", JSON, nullable=False),
    Column("updated_at", DateTime(timezone=True), index=True),
)

# 스캔 작업 단위(worker가 lease로 잡아 실행, token·lease_until로 fencing)
scan_tasks = Table("scan_tasks", metadata,
    Column("id", Uuid, primary_key=True), Column("run_id", Uuid, nullable=False),
    Column("root_id", String(128), nullable=False), Column("lock_key", String(256), nullable=False),
    Column("connection_lock", String(128)), Column("exclusive_connection", Boolean, nullable=False, default=False),
    Column("start_key", String(2048), nullable=False), Column("kind", String(32), nullable=False),
    Column("payload", JSON, nullable=False), Column("priority", Integer, nullable=False),
    Column("status", String(32), nullable=False), Column("token", Uuid),
    Column("lease_until", DateTime(timezone=True)), Column("attempts", Integer, nullable=False, default=0),
    Column("checkpoint", JSON, nullable=False, default=dict), Column("result", JSON), Column("error", String(256)),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("available_at", DateTime(timezone=True), nullable=False), Column("finished_at", DateTime(timezone=True)),
    UniqueConstraint("run_id", "root_id", "start_key", name="scan_tasks_enumerator_key"))
# 같은 lock_key로 RUNNING인 task는 하나, 루트마다 대기 중인 EVENT task는 하나
Index("scan_tasks_running_root_unique", scan_tasks.c.lock_key, unique=True,
      postgresql_where=scan_tasks.c.status == "RUNNING")
_SCAN_TASKS_PENDING_EVENT = and_(scan_tasks.c.status == "QUEUED", scan_tasks.c.kind == "EVENT")
Index("scan_tasks_pending_event_root_unique", scan_tasks.c.root_id, unique=True,
      postgresql_where=_SCAN_TASKS_PENDING_EVENT)
Index("scan_tasks_claim", scan_tasks.c.status, scan_tasks.c.priority, scan_tasks.c.available_at)
Index("scan_tasks_connection_claim", scan_tasks.c.connection_lock, scan_tasks.c.status)
# scan_task_memberships: 실행·루트·시작 키가 어느 task에 속하는지
scan_task_memberships = Table("scan_task_memberships", metadata,
    Column("run_id", Uuid, primary_key=True), Column("root_id", String(128), primary_key=True),
    Column("start_key", String(2048), primary_key=True), Column("task_id", Uuid, nullable=False, index=True))

# 재평가 진행 지점(한 행, 평가 digest와 cursor, cremore.engine.store.rescore_store)
scan_rescore_state = Table("scan_rescore_state", metadata,
    Column("id", Integer, primary_key=True),
    Column("digest", String(64), nullable=False),
    Column("checkpoint", JSON, nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False))

# 발급 목록 수집 연결과 실행(cremore.engine.coverage.coverage_store)
# coverage_connections: 연결 spec·revision·실행 sequence, 수집기 토큰은 해시(token_hash)만
coverage_connections = Table("coverage_connections", metadata,
    Column("id", Uuid, primary_key=True), Column("spec", JSON, nullable=False),
    Column("revision", Integer, nullable=False), Column("sequence", Integer, nullable=False),
    Column("enabled", Boolean, nullable=False), Column("token_hash", Text, nullable=False),
    Column("created_by", Text, nullable=False), Column("updated_by", Text, nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False))
# coverage_runs: 수집 실행(연결 revision에 묶이고 서버가 시작한 순서로 sequence를 받는다)
coverage_runs = Table("coverage_runs", metadata,
    Column("id", Uuid, primary_key=True),
    Column("connection_id", Uuid, ForeignKey("coverage_connections.id"), nullable=False),
    Column("revision", Integer, nullable=False), Column("sequence", Integer, nullable=False),
    Column("request_id", Text, nullable=False), Column("contract", JSON, nullable=False),
    Column("status", Text, nullable=False), Column("reasons", JSON, nullable=False),
    Column("item_count", Integer, nullable=False), Column("started_at", DateTime(timezone=True), nullable=False),
    Column("finished_at", DateTime(timezone=True)),
    # COMPLETE 실행이 범위 전체를 봤다고 아는 근거(API_LISTING·OPERATOR_DECLARED, 그 밖은 NULL)
    Column("completeness", Text))
# 같은 연결에서 request_id 재전송은 같은 실행, sequence는 겹치지 않는다
Index("coverage_runs_request", coverage_runs.c.connection_id, coverage_runs.c.request_id, unique=True)
Index("coverage_runs_latest", coverage_runs.c.connection_id, coverage_runs.c.sequence, unique=True)
Index("coverage_runs_id_connection_revision", coverage_runs.c.id, coverage_runs.c.connection_id,
      coverage_runs.c.revision, unique=True)
# coverage_batches: 실행의 번호 붙은 관측 배치(바뀌지 않는다, digest로 재전송 확인)
coverage_batches = Table("coverage_batches", metadata,
    Column("run_id", Uuid, ForeignKey("coverage_runs.id"), primary_key=True),
    Column("index", Integer, primary_key=True), Column("digest", Text, nullable=False),
    Column("items", JSON, nullable=False))

# CloudTrail: 승인 범위별 진행 상태와 이벤트 색인을 분리해 회차마다 전체 이력을 복사하지 않는다.
cloudtrail_states = Table("cloudtrail_states", metadata,
    Column("connection_id", Uuid, ForeignKey("coverage_connections.id"), primary_key=True),
    Column("epoch", Text, nullable=False), Column("revision", Integer, nullable=False),
    Column("access_pin", Text, nullable=False), Column("contract", JSON, nullable=False),
    Column("version", Integer, nullable=False), Column("state", JSON, nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False),
    CheckConstraint("version >= 0", name="cloudtrail_states_version_nonnegative"))
cloudtrail_observations = Table("cloudtrail_observations", metadata,
    Column("connection_id", Uuid, ForeignKey("coverage_connections.id"), primary_key=True),
    Column("epoch", Text, primary_key=True), Column("event_key", Text, primary_key=True),
    Column("event_time", DateTime(timezone=True), nullable=False), Column("digest", Text, nullable=False),
    Column("item", JSON, nullable=False), Column("first_seen_at", DateTime(timezone=True), nullable=False),
    # 구버전 수집기도 item만 쓰면 DB가 투영을 갱신한다. 조회 때마다 큰 JSON을 해석하지 않는다.
    Column("region", Text, Computed("item ->> 'region'", persisted=True)),
    Column("evidence", Text, Computed("item ->> 'evidence'", persisted=True)),
    # 사용 이벤트를 키·리전마다 묶을 때 JSON을 해석하지 않고 색인만 읽는다
    Column("identifier", Text, Computed("item ->> 'identifier'", persisted=True)))
Index("cloudtrail_observations_scope_time", cloudtrail_observations.c.connection_id,
      cloudtrail_observations.c.epoch, cloudtrail_observations.c.event_time.desc(), cloudtrail_observations.c.event_key)
Index("cloudtrail_observations_time", cloudtrail_observations.c.event_time)
CLOUDTRAIL_COUNT_INDEX = Index("cloudtrail_observations_scope_counts", cloudtrail_observations.c.connection_id,
    cloudtrail_observations.c.epoch, cloudtrail_observations.c.event_time, postgresql_include=["region"])
CLOUDTRAIL_ISSUANCE_INDEX = Index("cloudtrail_observations_issuance_time", cloudtrail_observations.c.connection_id,
    cloudtrail_observations.c.epoch, cloudtrail_observations.c.event_time.desc(), cloudtrail_observations.c.event_key,
    postgresql_where=cloudtrail_observations.c.evidence != literal_column("'USAGE'"))
# 사용 이벤트 묶음. 키·리전 순서 안에서 최근 이벤트가 먼저 오므로 묶음마다 대표 이벤트를 정렬 없이 고른다
CLOUDTRAIL_USAGE_INDEX = Index("cloudtrail_observations_usage_groups", cloudtrail_observations.c.connection_id,
    cloudtrail_observations.c.epoch, cloudtrail_observations.c.identifier, cloudtrail_observations.c.region,
    cloudtrail_observations.c.event_time.desc(), cloudtrail_observations.c.event_key,
    postgresql_where=cloudtrail_observations.c.evidence == literal_column("'USAGE'"))

# schema 2 메타데이터 수집 결과(cremore.engine.coverage.metadata_store)
# coverage_entities: SaaS·클라우드 객체 하나의 현재·마지막 성공 관측 요약(배치에서 투영)
coverage_entities = Table("coverage_entities", metadata,
    Column("id", Uuid, primary_key=True), Column("canonical_key", Text, nullable=False, unique=True),
    Column("provider", Text, nullable=False), Column("origin", Text, nullable=False),
    Column("tenant", Text, nullable=False), Column("tenant_confirmed", Boolean, nullable=False),
    Column("object_kind", Text, nullable=False), Column("object_id", Text, nullable=False),
    Column("purpose", Text, nullable=False), Column("summary", JSON(none_as_null=True)),
    Column("current_record_id", Uuid), Column("last_success_record_id", Uuid),
    Column("latest_run_id", Uuid), Column("observed_at", DateTime(timezone=True)),
    Column("first_observed_at", DateTime(timezone=True), nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False))
Index("coverage_entities_provider_kind", coverage_entities.c.provider, coverage_entities.c.object_kind, coverage_entities.c.observed_at)
# coverage_records: 배치 항목마다 한 행으로 투영한 레코드(entity·주체·대상 참조와 원래 body)
coverage_records = Table("coverage_records", metadata,
    Column("id", Uuid, primary_key=True),
    Column("run_id", Uuid, ForeignKey("coverage_runs.id"), nullable=False),
    Column("connection_id", Uuid, ForeignKey("coverage_connections.id"), nullable=False),
    Column("revision", Integer, nullable=False), Column("batch_index", Integer, nullable=False),
    Column("item_index", Integer, nullable=False), Column("record_type", Text, nullable=False),
    Column("entity_id", Uuid, ForeignKey("coverage_entities.id")),
    Column("subject_id", Uuid, ForeignKey("coverage_entities.id")),
    Column("target_id", Uuid, ForeignKey("coverage_entities.id")),
    Column("provider", Text, nullable=False), Column("scope_key", Text, nullable=False),
    Column("purpose", Text, nullable=False), Column("operation", Text, nullable=False),
    Column("observed_at", DateTime(timezone=True), nullable=False), Column("effective_at", DateTime(timezone=True), nullable=False),
    Column("event_key", Text), Column("body", JSON, nullable=False),
    ForeignKeyConstraint(["run_id", "connection_id", "revision"],
                         ["coverage_runs.id", "coverage_runs.connection_id", "coverage_runs.revision"],
                         name="coverage_records_run_source"))
Index("coverage_records_position", coverage_records.c.run_id, coverage_records.c.batch_index, coverage_records.c.item_index, unique=True)
Index("coverage_records_event", coverage_records.c.run_id, coverage_records.c.event_key, unique=True)
Index("coverage_records_entity_time", coverage_records.c.entity_id, coverage_records.c.effective_at)
Index("coverage_records_subject", coverage_records.c.subject_id, coverage_records.c.observed_at)
Index("coverage_records_target", coverage_records.c.target_id, coverage_records.c.observed_at)
Index("coverage_records_connection_scope", coverage_records.c.connection_id, coverage_records.c.scope_key, coverage_records.c.observed_at)

# 변경 피드 커서(루트마다 SaaS·클라우드 변경 피드를 어디까지 읽었는지)
scan_change_cursors = Table("scan_change_cursors", metadata,
             Column("id", String(64), primary_key=True),  # 루트 신원
             Column("profile_id", Uuid, nullable=False), Column("connection_id", Uuid, nullable=False),
             Column("state", JSON, nullable=False),
             Column("checked_at", DateTime(timezone=True), nullable=False))

# SaaS·클라우드 연결(자격증명을 소유하고 용도별 자식 연결을 만든다)
provider_connections = Table(
    "provider_connections", metadata,
    Column("id", Uuid, primary_key=True),
    Column("provider", String(64), nullable=False), Column("edition", String(32), nullable=False),
    Column("name", String(120), nullable=False), Column("target", JSON, nullable=False),
    Column("auth_method", String(64), nullable=False),
    # 역할 → 봉인 envelope. API는 이 값을 돌려주지 않는다.
    Column("secret_refs", JSON, nullable=False),
    Column("purposes", JSON, nullable=False), Column("checks", JSON, nullable=False),
    # 용도 → 그 용도를 켤 때 고른 4단계 선택(AWS는 편입한 계정에 적용한다)
    Column("plans", JSON, nullable=False),
    # 이전 writer와의 호환을 위해 nullable이며 NULL이면 개별 중지가 없다.
    Column("disabled_purposes", JSON, nullable=True),
    Column("status", String(16), nullable=False), Column("revision", Integer, nullable=False),
    Column("created_by", Text, nullable=False), Column("updated_by", Text, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False))
# provider_connection_children: SaaS·클라우드 연결이 용도별로 만든 자식(콘텐츠 연결·AWS 계정·수집 연결)
provider_connection_children = Table(
    "provider_connection_children", metadata,
    Column("kind", String(16), primary_key=True), Column("child_id", String(64), primary_key=True),
    Column("provider_connection_id", Uuid, nullable=False, index=True),
    Column("purpose", String(16), nullable=False),
    # 자식 자격증명 slot → SaaS·클라우드 연결 역할(새 자격증명이 자식에게도 닿도록)
    Column("secret_slots", JSON, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False))

# SaaS·클라우드 연결 마법사 세션(만든 사람·binding_hash에 묶이고 expires_at 뒤 만료)
provider_onboarding_sessions = Table("provider_onboarding_sessions", metadata,
    Column("id", Uuid, primary_key=True), Column("actor", Text, nullable=False),
    Column("binding_hash", String(64), nullable=False), Column("revision", Integer, nullable=False),
    Column("expires_at", DateTime(timezone=True), nullable=False, index=True),
    Column("data", JSON, nullable=False))

# 발급 목록 자격증명의 예외 처리(cremore.engine.store.inventory_exception_store): 노출이 없는 발급 목록 행을
# 운영자가 사유와 함께 일부러 둔다고 정한 기록. 키는 자격증명 목록의 행 ID(issued:...)다. 그 ID는 같은 토큰의 관측이
# 바뀌어도 유지되고(GitHub·GitLab·Slack은 발급 항목, AWS는 키 ID), label은 정할 때의 이름이다. 비밀은 두지 않는다
inventory_exceptions = Table(
    "inventory_exceptions", metadata,
    Column("record_id", Text, primary_key=True),
    Column("label", Text, nullable=False),
    Column("reason", Text, nullable=False),
    Column("created_by", Text, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False))

# 발견 주석(태그·단계·연락, cremore.engine.store.annotation_store, revision으로 보호)
finding_annotations = Table(
    "finding_annotations", metadata,
    Column("finding_id", Uuid, primary_key=True),
    Column("tags", JSON, nullable=False),
    Column("stage", String(16), nullable=True),
    # 단계 ID → {status, comment, updated_by, updated_at}
    Column("steps", JSON, nullable=False),
    # 마지막 소유자 연락: {channel, template, recipients, due_at, at, by}(메시지 본문은 저장하지 않는다)
    Column("contact", JSON(none_as_null=True), nullable=True),
    Column("revision", Integer, nullable=False),
    Column("updated_by", Text, nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False))

# 발견 맥락
finding_contexts = Table(
    "finding_contexts", metadata,
    Column("finding_id", Uuid, primary_key=True),
    # COMPLETE / PARTIAL: 읽음, UNSUPPORTED: 알려 줄 수 있는 host에 노출이 없음, FAILED: 아무것도 못 읽음
    Column("status", Text, nullable=False),
    Column("body", JSON, nullable=False),
    # 자격증명 행에 보이는 요약(summary()). 목록이 body를 읽지 않도록 body와 함께 둔다.
    Column("summary", JSON, nullable=False),
    Column("collected_at", DateTime(timezone=True), nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False))

# 노출 현황 8주 추이의 날짜별 기록(cremore.service.exposure_trend_service): 그날(UTC) 마지막으로 잰 발급 서비스별 조치 필요
# 노출 수. 기록이 있는 날은 추이에 이 값을 그대로 쓰고, 없는 날만 지금 남은 기록으로 다시 센다
exposure_trend_days = Table(
    "exposure_trend_days", metadata,
    Column("day", Date, primary_key=True),
    # 발급 서비스 → 조치 필요 노출 수(0인 서비스는 빠진다)
    Column("open_by_provider", JSON, nullable=False),
    Column("measured_at", DateTime(timezone=True), nullable=False))

# 제어면 table. 같은 metadata에 정의한다
from cremore.engine.store import control_schema  # noqa: F401
