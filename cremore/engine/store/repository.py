"""
SQLAlchemy Core 도메인 저장소들 위의 안정된 영속화 파사드

1. 자격증명·노출·finding: 신원과 집계 SQL은 이 파일에 함께 둔다 (upsert, 대표 노출, 집계 보정, 검색)
2. 작업·범위·규칙·설정·연결 기록: 각자의 저장소(JobStore, ScopeRecordStore, RuleStore, ConfigurationStore,
   ConnectionRecordStore)에 두고 이 파사드가 같은 이름으로 위임한다
3. 모든 저장소는 이 engine을 받으며, 빌린 트랜잭션도 포함한다 (transaction.bind_repository)

만료된 lease의 쓰기를 거절하는 일은 계속 TaskStore.fenced의 몫이다. SaaS·클라우드별 계정 메서드는 기존 구현을 그대로 둔다.
"""

from __future__ import annotations

import datetime as _dt
import uuid
from collections.abc import Callable
from types import SimpleNamespace

from sqlalchemy import (
    Engine,
    String,
    and_,
    bindparam,
    case,
    cast,
    func,
    insert,
    or_,
    select,
    text,
    update,
)
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import IntegrityError

from cremore.config import (
    AUDIT_OUTSIDE_CHAIN_LIMIT,
    AUDIT_RECENT_LIMIT,
    AUDIT_SEAL_BATCH,
    AUDIT_UNSEALED_LIMIT,
    AUDIT_VERIFY_PAGE,
    JOB_LIST_LIMIT,
    JOB_RUN_PAGE_SIZE,
    JOB_SCOPE_RUN_LIMIT,
    SCAN_STORE_LOOKUP_BATCH_SIZE,
    SCOPE_PROFILE_PAGE_SIZE,
    TRIGGER_RECEIPT_PRUNE_LIMIT,
)
from cremore.engine.detection import coordinate_engine as coordinate
from cremore.engine.model.domain_model import (
    AwsAccount,
    Connection,
    ConnectionCheckEvent,
    Credential,
    CustomRule,
    Exposure,
    Finding,
    FindingEvent,
    ScanJob,
    ScopeCatalog,
    ScopePlan,
    ScopeProfile,
    SelectionDraft,
)
from cremore.engine.siem.event_engine import (
    finding_created,
    finding_exposure,
    finding_updated,
    stamped,
)
from cremore.engine.store.audit_store import AuditStore
from cremore.engine.store.configuration_store import ConfigurationStore
from cremore.engine.store.connection_record_store import ConnectionRecordStore
from cremore.engine.store.event_outbox_store import EventOutboxStore
from cremore.engine.store.job_store import JobStore, job_lane  # noqa: F401 -- compatibility export
from cremore.engine.store.record_store import REDACTION_VERSION, RecordStore, to_model, utc_now
from cremore.engine.store.rule_store import RuleStore
from cremore.engine.store.scan_state_engine import (
    SEVERITY_RANK,
    exposure_container_key,
    exposure_identity,
    exposure_resource_key,
    observation_metadata,
    rollup_changes,
)
from cremore.engine.store.schema import (
    aws_accounts,
    catalog_indexes,
    catalog_resources,
    connections,
    credentials,
    exposures,
    findings,
    provider_connection_children,
    provider_connections,
    scope_catalogs,
    siem_events,
)
from cremore.engine.store.scope_record_store import (  # noqa: F401 -- compatibility export
    ScopeRecordStore,
    receipt_reopens,
)
from cremore.engine.store.source_coordinate_store import Coordinates, transform
from cremore.engine.store.transaction import bind_repository
from cremore.utils.database import Database

# 자격증명
LOCK_CREDENTIAL_QUERY = select(credentials.c.id).where(credentials.c.id == bindparam("credential_id")).with_for_update()
LOCK_CREDENTIAL_STATUS_QUERY = select(credentials.c.id, credentials.c.credential_status).where(
    credentials.c.fingerprint == bindparam("fingerprint"),
    credentials.c.credential_type == bindparam("credential_type")).with_for_update()
SELECT_FINDING_BY_CREDENTIAL_QUERY = select(findings).where(findings.c.credential_id == bindparam("credential_id"))
SELECT_CREDENTIAL_QUERY = select(credentials).where(credentials.c.id == bindparam("credential_id"))
SELECT_CREDENTIAL_BY_FINGERPRINT_QUERY = select(credentials).where(
    credentials.c.fingerprint == bindparam("fingerprint"), credentials.c.credential_type == bindparam("credential_type"))
LOCK_CREDENTIAL_ROW_QUERY = SELECT_CREDENTIAL_QUERY.with_for_update()
# 같은 값(지문)의 자격증명 저장을 줄 세우는 트랜잭션 잠금과 그 값의 행들(먼저 생긴 순)
LOCK_SAME_VALUE_QUERY = text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))")
SELECT_SAME_VALUE_QUERY = select(credentials.c.id, credentials.c.credential_type, credentials.c.provider).where(
    credentials.c.fingerprint == bindparam("fingerprint")).order_by(credentials.c.created_at, credentials.c.id)

# 노출
SELECT_EXPOSURE_BY_IDENTITY_QUERY = select(exposures).where(exposures.c.identity_key == bindparam("identity_key"))
SELECT_EXPOSURE_ID_BY_IDENTITY_QUERY = select(exposures.c.id).where(exposures.c.identity_key == bindparam("identity_key"))
BEST_EXPOSURE_QUERY = select(exposures.c.severity, exposures.c.id).where(
    exposures.c.credential_id == bindparam("credential_id"), exposures.c.status != "REMOVED",
).order_by(case(SEVERITY_RANK, value=exposures.c.severity, else_=-1).desc(),
           case((exposures.c.id == bindparam("preferred_id"), 0), else_=1), exposures.c.id).limit(1)
SELECT_EXPOSURES_BY_CREDENTIAL_QUERY = select(exposures).where(exposures.c.credential_id == bindparam("credential_id"))
SELECT_EXPOSURES_BY_CONNECTION_QUERY = select(exposures).where(
    exposures.c.source_connection_id == bindparam("connection_id"))
# 프로젝트 번호를 메타데이터에 남긴 GitLab 노출 행의 이름(같은 연결·같은 번호면 container_key가 같다), 가장 최근 관측부터
SELECT_GITLAB_PROJECT_NAMES_QUERY = select(exposures.c.container_key, exposures.c.resource_name, exposures.c.metadata).where(
    exposures.c.container_key.in_(bindparam("keys", expanding=True)), exposures.c.source_type == "gitlab",
    exposures.c.metadata["project_id"].as_string().is_not(None)).order_by(exposures.c.last_seen_at.desc())
SELECT_FINDINGS_BY_IDS_QUERY = select(findings).where(findings.c.id.in_(bindparam("ids", expanding=True)))
SELECT_CREDENTIALS_BY_IDS_QUERY = select(credentials).where(credentials.c.id.in_(bindparam("ids", expanding=True)))
SELECT_EXPOSURE_CREDENTIAL_QUERY = select(exposures.c.credential_id).where(exposures.c.id == bindparam("exposure_id"))
MARK_EXPOSURE_REMOVED_QUERY = update(exposures).where(
    exposures.c.id == bindparam("exposure_id"), exposures.c.status != "REMOVED",
).values(status="REMOVED", removed_at=bindparam("removed_at"))
MARK_EXPOSURE_SEEN_QUERY = update(exposures).where(
    exposures.c.id == bindparam("exposure_id"), exposures.c.status != "REMOVED",
).values(last_seen_at=bindparam("last_seen_at"))
SELECT_EXPOSURE_QUERY = select(exposures).where(exposures.c.id == bindparam("exposure_id"))

# finding
SELECT_CREDENTIAL_CODES_QUERY = select(credentials.c.provider, credentials.c.credential_type,
    credentials.c.credential_status).where(credentials.c.id == bindparam("credential_id"))
SELECT_PRIMARY_EXPOSURE_CODES_QUERY = select(exposures.c.source_type, exposures.c.source_connection_id,
    exposures.c.aws_account_id, exposures.c.line_number).where(
        exposures.c.id == bindparam("exposure_id"), exposures.c.credential_id == bindparam("credential_id"))
INSERT_FINDING_CREATED_EVENT_QUERY = insert(siem_events).values(event_id=bindparam("event_id"),
    finding_id=bindparam("finding_id"), occurred_at=bindparam("occurred_at"), payload=bindparam("payload"))
_UPSERT_FINDING = pg_insert(findings)
UPSERT_FINDING_QUERY = _UPSERT_FINDING.on_conflict_do_update(
    index_elements=[findings.c.credential_id],
    set_={name: _UPSERT_FINDING.excluded[name] for name in ("severity", "primary_exposure_id", "updated_at")},
).returning(findings)
LOCK_FINDING_BY_CREDENTIAL_QUERY = SELECT_FINDING_BY_CREDENTIAL_QUERY.with_for_update()
INSERT_FINDING_QUERY = insert(findings).values(id=bindparam("id"), credential_id=bindparam("credential_id"),
    primary_exposure_id=bindparam("primary_exposure_id"), severity=bindparam("severity"), workflow_status="OPEN",
    created_at=bindparam("created_at"), updated_at=bindparam("updated_at")).returning(findings)
SELECT_UNKNOWN_SEVERITY_EXPOSURE_QUERY = select(exposures.c.id).where(
    exposures.c.credential_id == bindparam("credential_id"), exposures.c.status != "REMOVED",
    exposures.c.severity.not_in(SEVERITY_RANK)).limit(1)
COUNT_OPEN_FINDINGS_QUERY = select(func.count()).select_from(findings).where(
    findings.c.all_locations_removed.is_not(True),
    findings.c.workflow_status.not_in(("FALSE_POSITIVE", "IGNORED", "RESOLVED")))
COUNT_FINDINGS_BY_SEVERITY_QUERY = select(findings.c.severity, func.count()).group_by(findings.c.severity)
COUNT_FINDINGS_BY_WORKFLOW_STATUS_QUERY = select(findings.c.workflow_status, func.count()).group_by(
    findings.c.workflow_status)
_FINDING_PROVIDER = func.coalesce(func.nullif(credentials.c.provider, ""), "unknown")
COUNT_FINDINGS_BY_PROVIDER_QUERY = select(_FINDING_PROVIDER, func.count()).select_from(
    findings.outerjoin(credentials, findings.c.credential_id == credentials.c.id)).group_by(_FINDING_PROVIDER)
# 검색이 읽는 대상
_CURRENT_CONNECTIONS = select(connections).where(
    func.coalesce(connections.c.credential_evidence["revoked_at"].as_string(), "") == ""
).subquery()
_CURRENT_CATALOG_ASSETS = catalog_resources.join(catalog_indexes, and_(
    catalog_resources.c.kind == catalog_indexes.c.kind,
    catalog_resources.c.connection_id == catalog_indexes.c.connection_id,
    catalog_resources.c.observed_snapshot == catalog_indexes.c.snapshot_id))
_FINDING_CREDENTIALS = findings.join(credentials, findings.c.credential_id == credentials.c.id)
SELECT_FINDING_HINTS_QUERY = select(
    findings.c.id, credentials.c.credential_type, credentials.c.identifier_hint,
).select_from(_FINDING_CREDENTIALS).where(findings.c.id.in_(bindparam("ids", expanding=True)))
COUNT_INCOMPLETE_CATALOGS_QUERY = select(func.count()).select_from(scope_catalogs).where(
    scope_catalogs.c.completeness != "COMPLETE")
SELECT_FINDING_QUERY = select(findings).where(findings.c.id == bindparam("finding_id"))
SELECT_FINDING_STATUS_QUERY = select(findings.c.workflow_status).where(findings.c.id == bindparam("finding_id"))
# AWS 계정
LOCK_AWS_ACCOUNT_QUERY = select(aws_accounts).where(aws_accounts.c.id == bindparam("aws_account_id")).with_for_update()
SELECT_AWS_ACCOUNT_QUERY = select(aws_accounts).where(aws_accounts.c.id == bindparam("aws_account_id"))


def _upsert_credential_query(values, updates):
    """자격증명을 넣거나, 같은 신원이면 updates가 가리키는 필드(보고된 것만)를 갱신하는 조회문"""
    return pg_insert(credentials).values(**values).on_conflict_do_update(
        index_elements=[credentials.c.fingerprint, credentials.c.credential_type], set_=updates).returning(credentials)


def _component_pairs_query(field, fingerprint, limit):
    """같은 AWS 구성요소 지문(field)을 가진 AWS 액세스 키 노출 조회문(오탐 제외, 최신 순)"""
    return select(exposures).join(credentials, credentials.c.id == exposures.c.credential_id).join(
        findings, findings.c.credential_id == credentials.c.id).where(
            credentials.c.provider == "aws", credentials.c.credential_type == "AWS_ACCESS_KEY",
            findings.c.workflow_status != "FALSE_POSITIVE", exposures.c.status != "FALSE_POSITIVE",
            exposures.c.metadata[field].as_string() == fingerprint,
        ).order_by(exposures.c.last_seen_at.desc(), exposures.c.id.desc()).limit(limit)


def _update_credential_query(credential_id, changes, updated_at):
    return update(credentials).where(credentials.c.id == credential_id).values(**changes, updated_at=updated_at)


def _upsert_exposure_query(exposure, values, row, now):
    """values를 넣거나, 같은 신원으로 저장된 노출 row(아직 없으면 None)를 새 관측으로 갱신하는 조회문(제거된 노출은 다시 연다)"""
    updates = {
        "last_seen_at": now,
        "resource_key": values["resource_key"],
        "severity": exposures.c.severity if exposure.severity == "UNKNOWN" else exposure.severity,
        "redacted_line": exposure.redacted_line or case(
            (exposures.c.redaction_version == REDACTION_VERSION, exposures.c.redacted_line), else_=None),
        "redaction_version": REDACTION_VERSION,
        "line_number": exposure.line_number if exposure.line_number is not None else exposures.c.line_number,
        "last_scan_id": exposure.last_scan_id or exposures.c.last_scan_id,
        "last_source_scan_id": exposure.last_source_scan_id or exposures.c.last_source_scan_id,
        "metadata": observation_metadata(dict(row["metadata"]) if row else {}, exposure.metadata),
        "status": case((exposures.c.status == "REMOVED", "OPEN"), else_=exposures.c.status),
        "removed_at": case((exposures.c.status == "REMOVED", None), else_=exposures.c.removed_at),
    }
    updates["container_key"] = (exposure_container_key({**values, "metadata": updates["metadata"]}) if exposure.source_type == "notion"
                                else values["container_key"])
    if exposure.source_type in coordinate.SOURCES:
        updates.update({field: values[field] for field in coordinate.EXPOSURE_FIELDS})
    return pg_insert(exposures).values(**values).on_conflict_do_update(
        index_elements=[exposures.c.identity_key], set_=updates).returning(exposures)


def _credential_exposures_query(owners, exposure_limit):
    """자격증명들의 노출 조회문(exposure_limit이 있으면 ID 순으로 그만큼)"""
    query = select(exposures).where(exposures.c.credential_id.in_(owners))
    if exposure_limit is not None:
        query = query.order_by(exposures.c.id).limit(max(0, exposure_limit))
    return query


def _resource_exposures_query(connection_id, source_type, resource_name, location, page_id, epoch):
    """연결 안 리소스 위치 하나의 노출 조회문(page_id·collector epoch로 더 거름)"""
    key = exposure_resource_key({"source_connection_id": connection_id, "source_type": source_type,
                                 "resource_name": resource_name, "location": location})
    query = select(exposures).where(exposures.c.resource_key == key, exposures.c.source_connection_id == connection_id,
        exposures.c.source_type == source_type, exposures.c.resource_name == (coordinate.display(resource_name) if source_type in coordinate.SOURCES else resource_name),
        exposures.c.location == (coordinate.display(location) if source_type in coordinate.SOURCES else location))
    if page_id is not None:
        query = query.where(exposures.c.metadata["page_id"].as_string() == page_id)
    if epoch is not None:
        query = query.where(cast(exposures.c.metadata["collector_epoch"].as_string(), String) == str(epoch))
    return query


# 리소스 위치 여러 개의 노출(위치마다 _resource_exposures_query의 행 — 이름·위치 대조는 호출한 쪽이 한다)
SELECT_EXPOSURES_BY_RESOURCE_KEYS_QUERY = select(exposures).where(
    exposures.c.resource_key.in_(bindparam("keys", expanding=True)),
    exposures.c.source_connection_id == bindparam("connection_id"),
    exposures.c.source_type == bindparam("source_type"))


def _root_exposures_query(connection_id, source_type, resource_name, page_id):
    """연결의 루트 하나(버킷·저장소·Notion 페이지)에 속한 노출 조회문"""
    query = select(exposures).where(exposures.c.source_connection_id == connection_id,
                                    exposures.c.source_type == source_type)
    if source_type == "notion" and not page_id:
        # 페이지 ID가 없는 예전 관측을 위한 호환 조회
        query = query.where(exposures.c.resource_name == resource_name)
    else:
        key = exposure_container_key({"source_connection_id": connection_id, "source_type": source_type,
            "resource_name": resource_name, "metadata": {"page_id": page_id}})
        query = query.where(exposures.c.container_key == key)
        if source_type == "notion":
            query = query.where(func.lower(func.replace(exposures.c.metadata["page_id"].as_string(), "-", ""))
                                == str(page_id).replace("-", "").lower())
        elif source_type != "gitlab":  # GitLab 루트는 프로젝트 번호다(행의 이름은 경로 — container_key가 번호로 맞춘다)
            query = query.where(exposures.c.resource_name == (coordinate.display(resource_name) if source_type in coordinate.SOURCES else resource_name))
    return query


def _update_exposure_query(exposure_id, changes):
    return update(exposures).where(exposures.c.id == exposure_id).values(**changes)


def _update_finding_query(finding_id, changes):
    return update(findings).where(findings.c.id == finding_id).values(**changes)


def _findings_query(limit, after):
    """finding 조회문(after 다음부터 ID 순, limit이 있으면 그만큼)"""
    query = select(findings)
    if after is not None:
        query = query.where(findings.c.id > after)
    if limit is not None or after is not None:
        query = query.order_by(findings.c.id)
    if limit is not None:
        query = query.limit(limit)
    return query


def _search_queries(joined, columns, order, limit, where):
    """joined 위 검색의 (수, 페이지) 조회문(where가 None이면 모든 행)"""
    counted = select(func.count()).select_from(joined)
    listed = select(*columns).select_from(joined).order_by(*order).limit(max(1, int(limit)))
    if where is not None:
        counted, listed = counted.where(where), listed.where(where)
    return counted, listed


def _update_finding_status_query(finding_id, values, expected_updated_at, expected_status, expected_resolution):
    """finding 상태 변경 조회문(읽은 updated_at·상태·해결이 그대로일 때만)"""
    query = update(findings).where(findings.c.id == finding_id)
    if expected_updated_at is not None:
        query = query.where(findings.c.updated_at == expected_updated_at)
    if expected_status is not None:
        query = query.where(findings.c.workflow_status == expected_status, findings.c.resolution == expected_resolution)
    return query.values(**values)


def _update_account_if_revision_query(account_id, revision_field, revision, changes):
    """revision 필드(NULL은 1)가 그대로일 때만 AWS 계정을 바꾸는 조회문"""
    return update(aws_accounts).where(
        aws_accounts.c.id == account_id,
        func.coalesce(aws_accounts.c[revision_field], 1) == revision).values(**changes)


def _stamp_marker(value) -> str:
    """finding.updated event_id를 만드는 변경 시각 문자열(없으면 '')"""
    return value.isoformat() if value is not None else ""


class Repository:
    """
    플랫폼 저장소(자격증명·노출·finding·작업·범위·설정·감사 기록)

    감사 기록(finding_events)은 record_finding_event(같은 트랜잭션에서는 _record_event)로만 추가하며 행을 바꾸거나
    지우지 않는다.
    """

    # API·control은 전역 감사 키, collector는 별도 HKDF 도메인의 일반 entry 키를 쓴다.
    # 비격리 혼합 프로세스만 전역 키의 FINGERPRINT_KEY fallback을 유지한다.
    audit_key: bytes | None = None
    audit_role: str = "control"
    audit_collector_key: bytes | None = None

    def __init__(self, engine: Engine, *, settings=None) -> None:
        self.engine = engine
        self.coordinate_settings = settings

    def with_engine(self, engine) -> Repository:
        """캐시를 새로 만들고 감사 키만 공유하는 저장소를 만든다.

        Args:
            engine: 같은 DB 또는 이미 열린 트랜잭션의 엔진.

        Returns:
            Repository: 주어진 엔진에 묶인 새 저장소.
        """
        bound = Repository(engine, settings=self.coordinate_settings)
        bound.audit_key = self.audit_key
        bound.audit_role = self.audit_role
        bound.audit_collector_key = self.audit_collector_key
        return bound

    @property
    def records(self) -> RecordStore:
        """
        공통 CRUD 기본 동작 저장소

        Returns:
            RecordStore: 이 저장소의 engine(빌린 트랜잭션 포함)을 쓰는 저장소
        """
        return RecordStore(self.engine)

    @property
    def jobs(self) -> JobStore:
        """
        작업 대기열 저장소

        Returns:
            JobStore: 이 저장소의 engine을 쓰는 저장소
        """
        return JobStore(self.engine, self.coordinate_settings)

    @property
    def configuration(self) -> ConfigurationStore:
        """
        설치 설정 저장소

        Returns:
            ConfigurationStore: 이 저장소의 engine을 쓰는 저장소
        """
        return ConfigurationStore(self.engine)

    @property
    def rules(self) -> RuleStore:
        """
        사용자 정의 규칙·오탐 학습 저장소

        Returns:
            RuleStore: 이 저장소의 engine을 쓰는 저장소
        """
        return RuleStore(self.engine)

    @property
    def scopes(self) -> ScopeRecordStore:
        """
        스캔 범위(카탈로그·프로필·계획·트리거 영수증) 저장소

        Returns:
            ScopeRecordStore: 이 저장소의 engine을 쓰는 저장소
        """
        return ScopeRecordStore(self.engine, self.coordinate_settings)

    @property
    def connections(self) -> ConnectionRecordStore:
        """
        콘텐츠 연결·자격증명 확인 기록 저장소

        Returns:
            ConnectionRecordStore: 이 저장소의 engine을 쓰는 저장소
        """
        return ConnectionRecordStore(self.engine)

    @property
    def outbox(self) -> EventOutboxStore:
        """
        SIEM 발신 대기열 저장소

        Returns:
            EventOutboxStore: 감사 기록을 이 저장소의 트랜잭션에 합류시키는 저장소
        """
        return EventOutboxStore(self.engine, record_event=self._record_event)


    @staticmethod
    def _lock_credential(conn, credential_id) -> None:
        """자격증명 행을 잠금(자격증명 단위 쓰기의 공통 잠금 순서 시작점)"""
        Database.execute(conn, LOCK_CREDENTIAL_QUERY, {"credential_id": credential_id}).first()

    # --- 자격증명 --------------------------------------------------------

    def upsert_credential(self, credential: Credential) -> Credential:
        """
        자격증명을 넣거나 같은 신원(지문 + 유형)의 보고된 필드를 갱신

        검증 결과로 상태가 바뀌면 같은 트랜잭션에서 finding.updated SIEM 이벤트를 남긴다.

        Args:
            credential: Credential (비밀 원문은 없다)

        Returns:
            Credential: 저장된 자격증명
        """
        with self.engine.begin() as conn:
            return self._upsert_credential(conn, credential)

    def _upsert_credential(self, conn, credential: Credential) -> Credential:
        """upsert_credential을 호출한 쪽의 트랜잭션에서"""
        reported = credential.credential_status if credential.credential_status not in (None, "", "UNKNOWN") else None
        before = None
        if reported:
            # 상태는 검증 결과만 바꿀 수 있다. 먼저 읽어 두어 변경이 이 트랜잭션의 finding.updated가 되게 한다.
            before = Database.first(conn, LOCK_CREDENTIAL_STATUS_QUERY, {
                "fingerprint": credential.fingerprint, "credential_type": credential.credential_type})
        now = utc_now()
        values = _insertable(credential)
        values.update(id=uuid.uuid4(), created_at=now, updated_at=now)
        updates = {field: getattr(credential, field) for field in (
            "provider", "identifier", "identifier_hint", "principal_arn", "principal_name",
            "business_owner", "team", "service_name") if getattr(credential, field)}
        if credential.credential_status and credential.credential_status != "UNKNOWN":
            updates["credential_status"] = credential.credential_status
        updates["updated_at"] = now
        row = Database.execute(conn, _upsert_credential_query(values, updates)).mappings().one()
        saved = to_model(Credential, row)
        if before is not None and before["credential_status"] != saved.credential_status:
            self._record_verification_change(conn, saved, before["credential_status"])
        return saved

    def gather_credential(self, credential: Credential, place: Exposure, kind: Callable[[str, str | None], str]) -> Credential:
        """
        탐지의 자격증명을 넣거나 갱신하되, 같은 값(지문)의 일반 종류와 서비스 종류는 한 행에 모음

        kind(종류, SaaS·클라우드)가 'generic'(일반 종류)·'service'(서비스 종류)인 행끼리만 모은다. 그 밖의 종류는
        upsert_credential과 같다. 같은 값의 저장은 트랜잭션 잠금으로 줄 세워, 두 작업자가 같은 값을 동시에 넣어도 한 행이 된다.

        1. 일반 종류: 같은 지문의 행이 이 자리(노출 신원)의 노출을 이미 가졌으면 그 행(제 종류 행, 서비스 종류 행, 다른 일반
           종류 행 순)에 잇고, 아니면 서비스 종류 행(종류 이름 순 첫째), 그것도 없으면 제 종류 행. 다른 종류 행에 붙일 때는 그
           행의 필드를 바꾸지 않는다(그 행을 만든 탐지의 값이 남는다)
        2. 서비스 종류: 제 종류 행이 없고 같은 지문의 일반 종류 행이 있으면 그 행(이 자리의 노출을 가진 행, 없으면 먼저 생긴 행)의
           종류·SaaS·클라우드를 바꿔 쓴다. 같은 행이라 노출·발견(처리 상태·담당·처리 기록)이 이어진다. 서비스 종류끼리는 모으지 않는다

        한계: 이미 따로 있는 두 행(서비스 종류와 일반 종류, 일반 종류 둘)은 한 행으로 합치지 않는다. 발견의 감사 행은 발견 ID에
        서명이 묶여 옮기거나 지울 수 없고, 검사 작업자의 DB 역할은 자격증명·발견을 지우지 못한다. 그 둘은 각자 이어 가고 새 자리만
        서비스 종류 행으로 간다.

        Args:
            credential: 탐지의 자격증명(비밀 원문은 없다)
            place: 탐지의 노출(자리 신원만 쓰고 credential_id는 쓰지 않는다)
            kind: 종류와 SaaS·클라우드의 갈래('generic'·'service'·'')

        Returns:
            Credential: 이 탐지의 노출을 붙일 자격증명
        """
        mine = kind(credential.credential_type, credential.provider)
        with self.engine.begin() as conn:
            if not mine:
                return self._upsert_credential(conn, credential)
            Database.execute(conn, LOCK_SAME_VALUE_QUERY, {"key": "credential:" + credential.fingerprint})
            rows = self._same_value(conn, credential.fingerprint)
            own = [row for row in rows if row["credential_type"] == credential.credential_type]
            others = [row for row in rows if row["credential_type"] != credential.credential_type
                      and kind(row["credential_type"], row["provider"])]
            if not others or (mine == "service" and own):
                return self._upsert_credential(conn, credential)
            original = place.model_copy(update=place._original_coordinates)

            def holds(row):
                return Database.first(conn, SELECT_EXPOSURE_ID_BY_IDENTITY_QUERY, {"identity_key": exposure_identity(
                    original.model_copy(update={"credential_id": row["id"]}))}) is not None

            services = sorted((row for row in others if kind(row["credential_type"], row["provider"]) == "service"),
                              key=lambda row: row["credential_type"])
            generics = [row for row in others if kind(row["credential_type"], row["provider"]) == "generic"]
            if mine == "generic":
                if own and holds(own[0]):
                    return self._upsert_credential(conn, credential)
                target = next((row for row in services + generics if holds(row)), services[0] if services else None)
                if target is None:
                    return self._upsert_credential(conn, credential)
                return to_model(Credential, Database.execute(
                    conn, SELECT_CREDENTIAL_QUERY, {"credential_id": target["id"]}).mappings().one())
            if generics:
                target = next((row for row in generics if holds(row)), generics[0])
                try:
                    # 잠금 밖의 저장(upsert_credential)이 그사이 새 종류 행을 넣었으면 고유 제약에 걸린다: 바꾸지 않고 그 행을 쓴다
                    with conn.begin_nested():
                        Database.execute(conn, update(credentials).where(credentials.c.id == target["id"]).values(
                            credential_type=credential.credential_type, provider=credential.provider, updated_at=utc_now()))
                except IntegrityError:
                    pass
            return self._upsert_credential(conn, credential)

    @staticmethod
    def _same_value(conn, fingerprint) -> list[dict]:
        """같은 지문의 자격증명 행(id·종류·SaaS·클라우드, 먼저 생긴 순)"""
        return Database.rows(conn, SELECT_SAME_VALUE_QUERY, {"fingerprint": fingerprint})

    def _record_verification_change(self, conn, credential, previous_status):
        """검증으로 상태가 바뀐 자격증명의 finding.updated SIEM 이벤트를 같은 트랜잭션에 남김"""
        row = Database.first(conn, SELECT_FINDING_BY_CREDENTIAL_QUERY, {"credential_id": credential.id})
        if row is not None:
            finding = to_model(Finding, row)
            self._queue_siem(conn, finding_updated(finding, credential, change="VERIFICATION",
                previous_credential_status=previous_status, marker=f"{_stamp_marker(credential.updated_at)}:{previous_status}>{credential.credential_status}"))

    def _installation_id(self, conn) -> str:
        return self.configuration.ensure_installation_id(conn)

    def installation_id(self) -> str:
        """
        이 설치의 임의 ID(SIEM 이벤트에 찍는다)

        Returns:
            str: UUID 문자열
        """
        return self.configuration.installation_id()

    def _queue_siem(self, conn, event) -> bool:
        return self.outbox.enqueue(conn, event)

    def get_credential(self, credential_id: uuid.UUID) -> Credential | None:
        """
        자격증명 하나

        Args:
            credential_id: 자격증명 ID

        Returns:
            Credential | None: 자격증명, 없으면 None
        """
        with self.engine.connect() as conn:
            row = Database.first(conn, SELECT_CREDENTIAL_QUERY, {"credential_id": credential_id})
            return to_model(Credential, dict(row)) if row else None

    def get_credential_by_fingerprint(self, fingerprint: str, credential_type: str) -> Credential | None:
        """
        지문 + 유형으로 자격증명 찾기

        Args:
            fingerprint: 설치 키 HMAC 지문
            credential_type: 자격증명 유형 (예: 'GITHUB_TOKEN')

        Returns:
            Credential | None: 자격증명, 없으면 None
        """
        with self.engine.connect() as conn:
            row = Database.first(conn, SELECT_CREDENTIAL_BY_FINGERPRINT_QUERY, {
                "fingerprint": fingerprint, "credential_type": credential_type})
            return to_model(Credential, dict(row)) if row else None

    def find_component_pairs(self, credential_type: str, fingerprint: str, limit: int) -> list[Exposure]:
        """
        같은 AWS 구성요소(키 ID 또는 비밀 키) 지문을 가진 AWS 액세스 키 노출(쌍 결합 후보)

        Args:
            credential_type: 'AWS_ACCESS_KEY_ID' 또는 'AWS_SECRET_ACCESS_KEY'
            fingerprint: 구성요소 지문
            limit: 최대 노출 수

        Returns:
            list[Exposure]: 오탐이 아닌 노출(최신 순)
        """
        field = {"AWS_ACCESS_KEY_ID": "aws_id_component_fingerprint",
                 "AWS_SECRET_ACCESS_KEY": "aws_secret_component_fingerprint"}[credential_type]
        statement = _component_pairs_query(field, fingerprint, limit)
        with self.engine.connect() as conn:
            return [to_model(Exposure, dict(row)) for row in Database.execute(conn, statement).mappings()]

    def update_credential(self, credential_id: uuid.UUID, **changes) -> Credential | None:
        """
        자격증명 필드 변경(상태가 바뀌면 같은 트랜잭션에서 finding.updated SIEM 이벤트)

        Args:
            credential_id: 자격증명 ID
            **changes: 바꿀 필드

        Returns:
            Credential | None: 바뀐 자격증명, 없으면 None
        """
        if "credential_status" not in changes:
            return self._crud_update(credentials, Credential, credential_id, changes)
        with self.engine.begin() as conn:
            before = Database.first(conn, LOCK_CREDENTIAL_ROW_QUERY, {"credential_id": credential_id})
            if before is None:
                return None
            Database.execute(conn, _update_credential_query(credential_id, changes, utc_now()))
            saved = to_model(Credential, Database.execute(
                conn, SELECT_CREDENTIAL_QUERY, {"credential_id": credential_id}).mappings().one())
            if before["credential_status"] != saved.credential_status:
                self._record_verification_change(conn, saved, before["credential_status"])
            return saved

    # --- 노출 ----------------------------------------------------------

    def upsert_exposure(self, exposure: Exposure) -> Exposure:
        """
        노출을 넣거나 같은 신원의 노출을 새 관측으로 갱신(자격증명 잠금 아래)

        처음 보이거나 제거됐다가 다시 보이면 finding이 있을 때 노출 SIEM 이벤트를 같은 트랜잭션에 남긴다.

        Args:
            exposure: Exposure (가린 줄과 허용 목록 메타데이터만)

        Returns:
            Exposure: 저장된 노출
        """
        with self.engine.begin() as conn:
            self._lock_credential(conn, exposure.credential_id)
            original = (self._open_exposure(conn, exposure) if exposure.id and not exposure._original_coordinates
                        else exposure.model_copy(update=exposure._original_coordinates))
            key = exposure_identity(original)
            if original.source_type in coordinate.SOURCES:
                box = Coordinates(conn, exposure.source_connection_id, self.coordinate_settings)
                exposure = original.model_copy(update=coordinate.exposure_fields(vars(original), box.seal))
            row = Database.first(conn, SELECT_EXPOSURE_BY_IDENTITY_QUERY, {"identity_key": key})
            now = utc_now()
            values = _insertable(exposure)
            values.update(
                id=uuid.uuid4(), identity_key=key, resource_key=exposure_resource_key(original),
                container_key=exposure_container_key(original),
                first_seen_at=now,
                last_seen_at=now,
                redaction_version=REDACTION_VERSION,
            )
            saved = to_model(Exposure, Database.execute(
                conn, _upsert_exposure_query(exposure, values, row, now)).mappings().one())
            if row is None or row["status"] == "REMOVED":
                finding_row = Database.first(conn, SELECT_FINDING_BY_CREDENTIAL_QUERY, {"credential_id": saved.credential_id})
                if finding_row is not None:
                    credential_row = Database.execute(
                        conn, SELECT_CREDENTIAL_QUERY, {"credential_id": saved.credential_id}).mappings().one()
                    self._queue_siem(conn, finding_exposure(to_model(Finding, finding_row), to_model(Credential, credential_row), saved,
                        reappeared=row is not None, removed_at=row["removed_at"] if row else None))
            return saved

    def original_coordinates(self, exposure):
        """승인 범위 평가와 SaaS·클라우드 조회에 사용할 좌표를 메모리 안에서만 복원한다."""
        with self.engine.connect() as conn:
            return self._open_exposure(conn, exposure)

    def _open_exposure(self, conn, exposure):
        if exposure.source_type not in coordinate.SOURCES:
            return exposure
        box = Coordinates(conn, exposure.source_connection_id, self.coordinate_settings)
        return exposure.model_copy(update=coordinate.exposure_fields(vars(exposure), box.open))

    def map_coordinates(self, scope, value, *, opening=False):
        """계획과 실행에 쓰이는 동일 연결의 좌표 슬롯을 읽거나 보호한다."""
        with self.engine.begin() as conn:
            return transform(conn, scope, value, self.coordinate_settings, opening=opening)

    @staticmethod
    def _best_exposure(conn, credential_id, preferred_id=None) -> tuple:
        """제거되지 않은 노출 중 심각도가 가장 높은 것(같으면 preferred_id 우선), 없으면 ('UNKNOWN', None)"""
        row = Database.execute(conn, BEST_EXPOSURE_QUERY, {
            "credential_id": credential_id, "preferred_id": preferred_id}).first()
        return tuple(row) if row else ("UNKNOWN", None)

    def best_exposure_for_credential(self, credential_id: uuid.UUID,
                                     preferred_id: uuid.UUID | None = None) -> tuple[str, uuid.UUID | None]:
        """
        자격증명의 대표 노출(제거되지 않은 것 중 심각도가 가장 높은 것)

        Args:
            credential_id: 자격증명 ID
            preferred_id: 심각도가 같을 때 우선할 노출 ID

        Returns:
            tuple: (심각도, 노출 ID), 없으면 ('UNKNOWN', None)
        """
        with self.engine.connect() as conn:
            return self._best_exposure(conn, credential_id, preferred_id)

    def exposures_for_credential(self, credential_id: uuid.UUID) -> list[Exposure]:
        """
        자격증명의 모든 노출(제거·오탐 포함)

        Args:
            credential_id: 자격증명 ID

        Returns:
            list[Exposure]: 노출 목록
        """
        with self.engine.connect() as conn:
            rows = Database.rows(conn, SELECT_EXPOSURES_BY_CREDENTIAL_QUERY, {"credential_id": credential_id})
            return [to_model(Exposure, dict(r)) for r in rows]

    def exposures_for_connection(self, connection_id: uuid.UUID) -> list[Exposure]:
        """
        원천 연결이 관측한 모든 노출

        Args:
            connection_id: 콘텐츠 연결 ID

        Returns:
            list[Exposure]: 노출 목록
        """
        with self.engine.connect() as conn:
            rows = Database.rows(conn, SELECT_EXPOSURES_BY_CONNECTION_QUERY, {"connection_id": connection_id})
            return [to_model(Exposure, dict(r)) for r in rows]

    def gitlab_project_names(self, projects) -> dict:
        """
        GitLab 프로젝트 번호마다 그 번호를 남긴 노출 행의 리소스 이름('<그룹>/<프로젝트>')과 서버 주소(가장 최근 관측)

        Args:
            projects: (원천 연결 ID, 프로젝트 번호) 목록

        Returns:
            dict: {(연결 ID, 번호): (이름, 서버 주소 또는 None)}, 번호를 남긴 행이 없으면 빠진다
        """
        keys = {exposure_container_key({"source_connection_id": cid, "source_type": "gitlab", "resource_name": project}): (cid, project)
                for cid, project in projects}
        out = {}
        if keys:
            with self.engine.connect() as conn:
                for row in Database.execute(conn, SELECT_GITLAB_PROJECT_NAMES_QUERY, {"keys": list(keys)}).mappings():
                    if not coordinate.protected(row["resource_name"]):
                        out.setdefault(keys[row["container_key"]], (row["resource_name"], (row["metadata"] or {}).get("server_url")))
        return out

    def findings_with_exposures(self, finding_ids, *, exposure_limit=None):
        """
        Return existing findings with their credentials and exposures in input order.

        Batch the three lookups across all IDs. Exposure order within a credential
        is unspecified. The limit applies to the entire exposure query, so a
        truncated result can omit exposures even for a credential in the result.

        Args:
            finding_ids: Finding IDs to look up.
            exposure_limit: Maximum total exposures, or None for no limit.

        Returns:
            list[tuple]: (Finding, Credential | None, list[Exposure])
        """
        ids = list(dict.fromkeys(finding_ids))
        if not ids:
            return []
        with self.engine.connect() as conn:
            found = {r["id"]: to_model(Finding, dict(r)) for r in Database.execute(
                conn, SELECT_FINDINGS_BY_IDS_QUERY, {"ids": ids}).mappings()}
            owners = {f.credential_id for f in found.values()}
            creds = {r["id"]: to_model(Credential, dict(r)) for r in Database.execute(
                conn, SELECT_CREDENTIALS_BY_IDS_QUERY, {"ids": list(owners)}).mappings()} if owners else {}
            grouped = {}
            if owners:
                public_coordinate = coordinate.batch_public()
                for r in Database.execute(conn, _credential_exposures_query(owners, exposure_limit)).mappings():
                    exposure = to_model(Exposure, r, public_coordinate=public_coordinate)
                    grouped.setdefault(r["credential_id"], []).append(exposure)
        return [(found[i], creds.get(found[i].credential_id), grouped.get(found[i].credential_id, []))
                for i in ids if i in found]

    def finding_credential_hints(self, finding_ids) -> dict:
        """
        존재하는 finding마다 자격증명 유형과 가린 힌트만 읽음

        Args:
            finding_ids: finding ID 목록

        Returns:
            dict: {finding ID: {id, credential_type, identifier_hint}}, 없는 finding은 빠진다
        """
        return {row["id"]: dict(row) for row in self._read_many(SELECT_FINDING_HINTS_QUERY, finding_ids)}

    def exposures_for_resource(self, connection_id: uuid.UUID, source_type: str, resource_name: str,
                               location: str, *, page_id: str | None = None, epoch: str | int | None = None) -> list[Exposure]:
        """
        연결 안 리소스 위치 하나의 노출

        Args:
            connection_id: 콘텐츠 연결 ID
            source_type: 소스 종류 (예: 's3')
            resource_name: 리소스 이름 (예: 버킷·저장소)
            location: 리소스 안 위치 (예: 객체 키·파일 경로)
            page_id: Notion 페이지 ID로 더 거르기
            epoch: collector epoch로 더 거르기

        Returns:
            list[Exposure]: 노출 목록
        """
        query = _resource_exposures_query(connection_id, source_type, resource_name, location, page_id, epoch)
        with self.engine.connect() as conn:
            return [self._open_exposure(conn, to_model(Exposure, row)) for row in Database.execute(conn, query).mappings()]

    def exposures_for_resources(self, connection_id: uuid.UUID, source_type: str,
                                places: list[tuple[str, str]]) -> dict[tuple[str, str], list[Exposure]]:
        """
        연결 안 리소스 위치 여러 개의 노출을 묶어 읽음(위치마다 exposures_for_resource(page_id·epoch 없이)와 같은 행)

        Args:
            connection_id: 콘텐츠 연결 ID
            source_type: 소스 종류
            places: (리소스 이름, 위치) 목록

        Returns:
            dict: {(리소스 이름, 위치): 노출 목록} — 노출이 없는 위치도 빈 목록으로 들어 있다
        """
        wanted = {exposure_resource_key({"source_connection_id": connection_id, "source_type": source_type,
                                         "resource_name": name, "location": location}): (name, location)
                  for name, location in places}
        found: dict[tuple[str, str], list[Exposure]] = {place: [] for place in wanted.values()}
        keys = list(wanted)
        with self.engine.connect() as conn:
            for offset in range(0, len(keys), SCAN_STORE_LOOKUP_BATCH_SIZE):
                rows = Database.execute(conn, SELECT_EXPOSURES_BY_RESOURCE_KEYS_QUERY, {
                    "keys": keys[offset:offset + SCAN_STORE_LOOKUP_BATCH_SIZE], "connection_id": connection_id,
                    "source_type": source_type}).mappings()
                for row in rows:
                    place = wanted.get(row["resource_key"])
                    compared = tuple(coordinate.display(part) for part in place) if place and source_type in coordinate.SOURCES else place
                    if compared == (row["resource_name"], row["location"]):
                        found[place].append(self._open_exposure(conn, to_model(Exposure, row)))
        return found

    def exposures_for_root(self, connection_id: uuid.UUID, source_type: str, resource_name: str,
                           *, page_id: str | None = None) -> list[Exposure]:
        """
        연결의 루트 하나(버킷·저장소·Notion 페이지)에 속한 노출

        Args:
            connection_id: 콘텐츠 연결 ID
            source_type: 소스 종류
            resource_name: 루트 리소스 이름
            page_id: Notion 페이지 ID (없으면 예전 관측 호환으로 이름으로 찾음)

        Returns:
            list[Exposure]: 노출 목록
        """
        query = _root_exposures_query(connection_id, source_type, resource_name, page_id)
        with self.engine.connect() as conn:
            return [self._open_exposure(conn, to_model(Exposure, row)) for row in Database.execute(conn, query).mappings()]

    def mark_exposure_removed(self, exposure_id: uuid.UUID) -> None:
        """
        노출을 REMOVED로 표시(자격증명 잠금 아래, 이미 제거됐으면 그대로)

        Args:
            exposure_id: 노출 ID
        """
        with self.engine.begin() as conn:
            credential_id = Database.execute(
                conn, SELECT_EXPOSURE_CREDENTIAL_QUERY, {"exposure_id": exposure_id}).scalar_one_or_none()
            if credential_id is not None:
                self._lock_credential(conn, credential_id)
            Database.execute(conn, MARK_EXPOSURE_REMOVED_QUERY, {"exposure_id": exposure_id, "removed_at": utc_now()})

    def mark_exposure_seen(self, exposure_id: uuid.UUID) -> None:
        """
        제거되지 않은 노출의 last_seen_at을 지금으로(자격증명 잠금 아래)

        Args:
            exposure_id: 노출 ID
        """
        with self.engine.begin() as conn:
            credential_id = Database.execute(
                conn, SELECT_EXPOSURE_CREDENTIAL_QUERY, {"exposure_id": exposure_id}).scalar_one_or_none()
            if credential_id is not None:
                self._lock_credential(conn, credential_id)
            Database.execute(conn, MARK_EXPOSURE_SEEN_QUERY, {"exposure_id": exposure_id, "last_seen_at": utc_now()})

    def set_exposure_severity(self, exposure_id: uuid.UUID, severity: str, *, metadata: dict | None = None) -> None:
        """
        노출 심각도를 바꾸고, 주면 관측 메타데이터를 허용 목록 규칙으로 병합(자격증명 잠금 아래)

        Args:
            exposure_id: 노출 ID
            severity: 새 심각도
            metadata: 병합할 관측 메타데이터 (observation_metadata 규칙)
        """
        with self.engine.begin() as conn:
            credential_id = Database.execute(
                conn, SELECT_EXPOSURE_CREDENTIAL_QUERY, {"exposure_id": exposure_id}).scalar_one_or_none()
            if credential_id is not None:
                self._lock_credential(conn, credential_id)
            changes = {"severity": severity}
            if metadata is not None:
                previous = Database.first(conn, SELECT_EXPOSURE_QUERY, {"exposure_id": exposure_id})
                changes["metadata"] = observation_metadata(previous["metadata"] if previous else {}, metadata)
                if previous:
                    changes["container_key"] = exposure_container_key({**previous, "metadata": changes["metadata"]})
            Database.execute(conn, _update_exposure_query(exposure_id, changes))

    # --- finding -----------------------------------------------------------

    def _record_siem_finding_created(self, conn, finding):
        """finding.created SIEM 이벤트를 같은 트랜잭션에 남김(finding_id가 유일하므로 finding마다 하나)"""
        credential = Database.first(conn, SELECT_CREDENTIAL_CODES_QUERY, {"credential_id": finding.credential_id})
        exposure = Database.first(conn, SELECT_PRIMARY_EXPOSURE_CODES_QUERY, {
            "exposure_id": finding.primary_exposure_id, "credential_id": finding.credential_id})
        event = finding_created(finding, SimpleNamespace(**credential) if credential else None,
                                SimpleNamespace(**exposure) if exposure else None)
        event = stamped(event, self._installation_id(conn))
        Database.execute(conn, INSERT_FINDING_CREATED_EVENT_QUERY, {"event_id": uuid.UUID(event["event_id"]),
            "finding_id": finding.id, "occurred_at": finding.created_at, "payload": event})

    def upsert_finding(self, credential_id: uuid.UUID, primary_exposure_id: uuid.UUID, severity: str) -> Finding:
        """
        자격증명의 finding을 만들거나 심각도·대표 노출을 갱신(새로 만들면 finding.created SIEM 이벤트)

        Args:
            credential_id: 자격증명 ID
            primary_exposure_id: 대표 노출 ID
            severity: 심각도

        Returns:
            Finding: 저장된 finding
        """
        with self.engine.begin() as conn:
            self._lock_credential(conn, credential_id)
            now = utc_now()
            values = {"id": uuid.uuid4(), "credential_id": credential_id, "primary_exposure_id": primary_exposure_id,
                      "severity": severity, "workflow_status": "OPEN", "created_at": now, "updated_at": now}
            finding = to_model(Finding, Database.execute(conn, UPSERT_FINDING_QUERY, values).mappings().one())
            if finding.id == values["id"]:
                self._record_siem_finding_created(conn, finding)
            return finding

    def get_finding_for_credential(self, credential_id: uuid.UUID) -> Finding | None:
        """
        자격증명의 finding

        Args:
            credential_id: 자격증명 ID

        Returns:
            Finding | None: finding, 없으면 None
        """
        with self.engine.connect() as conn:
            row = Database.first(conn, SELECT_FINDING_BY_CREDENTIAL_QUERY, {"credential_id": credential_id})
            return to_model(Finding, row) if row else None

    def repair_finding_rollup(self, credential_id: uuid.UUID, *, change: str = "ROLLUP",
                              actor: str = "scanner") -> Finding | None:
        """
        노출 상태로 finding 집계(대표 노출·심각도·모든 위치 제거 여부)를 다시 맞춤

        finding이 없고 남은 노출이 있으면 만든다. 바뀌면 ROLLUP_UPDATED 감사 행을 같은 트랜잭션에 남긴다. 위치가 모두
        제거돼도 키 폐기는 확인되지 않은 것으로 남긴다.

        Args:
            credential_id: 자격증명 ID
            change: 상태·심각도가 바뀌면 SIEM finding.updated에 실을 까닭(ROLLUP 관측, RESCORE 저장된 근거로 다시 매김 —
                알림은 ROLLUP의 심각도 상승만 보낸다)
            actor: ROLLUP_UPDATED 감사 행의 행위자(다시 평가는 system:rescore)

        Returns:
            Finding | None: 집계한 finding, finding도 노출도 없으면 None
        """
        with self.engine.begin() as conn:
            self._lock_credential(conn, credential_id)
            row = Database.first(conn, LOCK_FINDING_BY_CREDENTIAL_QUERY, {"credential_id": credential_id})
            best = self._best_exposure(conn, credential_id, row["primary_exposure_id"] if row else None)
            if row is None:
                if best[1] is None:
                    return None
                now = utc_now()
                row = Database.execute(conn, INSERT_FINDING_QUERY, {"id": uuid.uuid4(), "credential_id": credential_id,
                    "primary_exposure_id": best[1], "severity": best[0],
                    "created_at": now, "updated_at": now}).mappings().one()
                self._record_siem_finding_created(conn, to_model(Finding, row))
            finding = to_model(Finding, row)
            unknown = Database.execute(conn, SELECT_UNKNOWN_SEVERITY_EXPOSURE_QUERY, {
                "credential_id": credential_id}).first() is not None
            changes = rollup_changes(finding, best, active=best[1] is not None, unknown=unknown)
            if not changes:
                return finding
            changes["updated_at"] = utc_now()
            Database.execute(conn, _update_finding_query(finding.id, changes))
            self._record_event(conn, FindingEvent(finding_id=finding.id,
                actor=actor, event_type="ROLLUP_UPDATED", from_status=finding.workflow_status,
                to_status=changes.get("workflow_status", finding.workflow_status),
                note="LOCATIONS_REMOVED_KEY_RETIREMENT_UNCONFIRMED" if changes.get("all_locations_removed", finding.all_locations_removed)
                     else "EXPOSURE_ROLLUP_REPAIRED"))
            updated = to_model(Finding, {**dict(row), **changes})
            if (updated.workflow_status, updated.severity) != (finding.workflow_status, finding.severity):
                credential = Database.first(conn, SELECT_CREDENTIAL_QUERY, {"credential_id": credential_id})
                self._queue_siem(conn, finding_updated(updated, to_model(Credential, credential) if credential else None,
                    change=change, previous_workflow_status=finding.workflow_status,
                    previous_severity=finding.severity, marker=f"{_stamp_marker(updated.updated_at)}:{finding.workflow_status}>{updated.workflow_status}:"
                           f"{finding.severity}>{updated.severity}"))
            return updated

    def list_findings(self, *, limit: int | None = None, after: uuid.UUID | None = None) -> list[Finding]:
        """
        finding 목록(페이지를 주면 ID 순 keyset)

        Args:
            limit: 최대 수 (없으면 전부)
            after: 이 finding ID 다음부터

        Returns:
            list[Finding]: finding 목록
        """
        query = _findings_query(limit, after)
        with self.engine.connect() as conn:
            rows = Database.rows(conn, query)
            return [to_model(Finding, dict(r)) for r in rows]

    def finding_stats(self) -> dict:
        """
        finding 집계

        Returns:
            dict: by_severity·by_workflow_status·by_provider별 수(SaaS·클라우드가 없으면 'unknown')
        """
        result = {}
        with self.engine.connect() as conn:
            result["open"] = Database.scalar(conn, COUNT_OPEN_FINDINGS_QUERY)
            for group, query in (("by_severity", COUNT_FINDINGS_BY_SEVERITY_QUERY),
                                 ("by_workflow_status", COUNT_FINDINGS_BY_WORKFLOW_STATUS_QUERY)):
                result[group] = dict(Database.execute(conn, query).all())
            result["by_provider"] = dict(Database.execute(conn, COUNT_FINDINGS_BY_PROVIDER_QUERY).all())
        return result

    @staticmethod
    def _like(needle: str, columns):
        """대소문자를 무시한 리터럴 부분 문자열 조건(검색어가 없으면 모두 맞는다는 뜻으로 None)"""
        if not needle:
            return None
        return or_(*[func.lower(cast(column, String)).contains(needle.lower(), autoescape=True) for column in columns])

    def _search(self, joined, columns, searchable, order, needle: str, limit: int, build, offset=0):
        """SQL에서 거르고 정렬하고 자르고 세는 공통 검색((행 목록, 전체 수))"""
        with self.engine.connect() as conn:
            where = self._like(needle, searchable)
            counted, listed = _search_queries(joined, columns, order, limit, where)
            total = int(Database.scalar(conn, counted) or 0)
            return [build(row) for row in Database.execute(conn, listed.offset(offset)).mappings()], total

    def search_provider_connections(self, needle: str, limit: int, providers, offset=0) -> tuple[list[dict], int]:
        """연동 화면에서 열 수 있는 부모 연결을 이름·서비스·공개 대상 식별자로 찾는다."""
        current = select(provider_connections.c.id, provider_connections.c.name, provider_connections.c.provider,
                         provider_connections.c.target).where(provider_connections.c.provider.in_(providers)).subquery()
        c = current.c
        targets = [c.target[key].as_string() for key in ("organization", "enterprise", "host", "group", "account_id",
                                                         "organization_id", "project_id", "workspace_id", "namespace")]
        # 연결 목록이 보여 주는 자식 이름·계정 ID만 좁혀 검색한다. 봉인·역할 참조와 설정값은 읽지 않는다.
        from cremore.engine.store.schema import coverage_connections

        links = provider_connection_children
        children = links.outerjoin(coverage_connections, and_(links.c.kind.in_(("coverage", "metadata")),
                                   links.c.child_id == cast(coverage_connections.c.id, String)))
        children = children.outerjoin(aws_accounts, and_(links.c.kind == "aws_account",
                                      links.c.child_id == cast(aws_accounts.c.id, String)))
        child_text = select(func.string_agg(func.concat_ws(" ", coverage_connections.c.spec["name"].as_string(),
                                                           aws_accounts.c.name, aws_accounts.c.account_id), " ")).select_from(
            children).where(links.c.provider_connection_id == c.id).correlate(current).scalar_subquery()
        columns = [c.id, c.name, c.provider, func.coalesce(*targets).label("context")]
        return self._search(current, columns, [c.name, c.provider, c.id, *targets, c.target["roots"], c.target["organizations"], c.target["domain"], c.target["accounts"], child_text],
                            [c.name, c.id], needle, limit,
                            lambda row: {"kind": "provider_connection", "id": str(row["id"]), "label": row["name"],
                                         "provider": row["provider"], "context": row["context"] or ""}, offset)

    def search_connections(self, needle: str, limit: int, offset=0) -> tuple[list[dict], int]:
        """
        폐기되지 않은 콘텐츠 연결 검색(메모리가 아니라 SQL에서 거르고 정렬하고 세다)

        Args:
            needle: 검색어
            limit: 최대 행 수

        Returns:
            tuple: (검색 결과 행, 전체 수)
        """
        def build(row):
            hit = _connection_search_row(SimpleNamespace(
                id=row["id"], name=row["name"], provider=row["provider"],
                status=row["status"], config=row["config"] or {}))
            hit.pop("_haystack", None)
            return hit

        current = _CURRENT_CONNECTIONS
        searchable = [current.c.name, current.c.provider, current.c.status,
                      current.c.config, current.c.id]
        return self._search(current, list(current.c), searchable,
                            [current.c.name, current.c.id], needle, limit, build, offset)

    def search_aws_accounts(self, needle: str, limit: int, offset=0) -> tuple[list[dict], int]:
        """
        AWS 계정 검색(이름·계정 ID·환경·ID)

        Args:
            needle: 검색어 ('aws'·'aw'·'a'만이면 모든 계정)
            limit: 최대 행 수

        Returns:
            tuple: (검색 결과 행, 전체 수)
        """
        def build(row):
            hit = _aws_account_search_row(SimpleNamespace(
                id=row["id"], name=row["name"], account_id=row["account_id"],
                environment=row["environment"]))
            hit.pop("_haystack", None)
            return hit

        # 'aws'는 열이 아니므로 'aws'만 검색해도 모든 계정이 맞아야 한다: 이 리터럴은 걸러 내지 않고 전부 맞음으로 본다.
        if needle and "aws".startswith(needle.lower()[:3]) and needle.lower() in "aws":
            needle = ""
        searchable = [aws_accounts.c.name, aws_accounts.c.account_id,
                      aws_accounts.c.environment, aws_accounts.c.id]
        return self._search(aws_accounts, list(aws_accounts.c), searchable,
                            [aws_accounts.c.name, aws_accounts.c.id], needle, limit, build, offset)

    def search_assets(self, needle: str, limit: int, offset=0) -> tuple[list[dict], int, bool]:
        """
        연결들의 카탈로그 자산 검색(각 연결의 현재 snapshot 행만, 오래된 행이 살아 있는 자산으로 보이지 않게)

        Args:
            needle: 검색어
            limit: 최대 행 수

        Returns:
            tuple: (검색 결과 행, 전체 수, 완전하지 않은 카탈로그가 있는지)
        """
        def build(row):
            return _asset_search_row(row["kind"], row["connection_id"], row["resource_id"],
                                     row["name_key"], row["resource_type"],
                                     row["account_id"], row["region"])

        joined = _CURRENT_CATALOG_ASSETS
        searchable = [catalog_resources.c.name_key, catalog_resources.c.resource_id,
                      catalog_resources.c.resource_type, catalog_resources.c.account_id,
                      catalog_resources.c.region]
        columns = [catalog_resources.c.kind, catalog_resources.c.connection_id,
                   catalog_resources.c.resource_id, catalog_resources.c.name_key,
                   catalog_resources.c.resource_type, catalog_resources.c.account_id,
                   catalog_resources.c.region]
        rows, total = self._search(joined, columns, searchable,
                                   [catalog_resources.c.name_key, catalog_resources.c.resource_id, catalog_resources.c.kind, catalog_resources.c.connection_id],
                                   needle, limit, build, offset)
        with self.engine.connect() as conn:
            incomplete = Database.scalar(conn, COUNT_INCOMPLETE_CATALOGS_QUERY)
        return rows, total, bool(incomplete)

    def search_findings(self, needle: str, limit: int, offset=0) -> tuple[list[dict], int]:
        """
        자격증명과 join한 finding 검색(SQL에서 거르고 자름)

        검색할 글자는 자격증명에 있으므로, 모든 finding을 읽고 하나씩 찾지 않고 join 한 번으로 한다.

        Args:
            needle: 검색어
            limit: 최대 행 수

        Returns:
            tuple: (검색 결과 행, 전체 수)
        """
        def build(row):
            finding = SimpleNamespace(id=row["id"], severity=row["severity"],
                                      workflow_status=row["workflow_status"])
            credential = SimpleNamespace(
                credential_type=row["credential_type"], provider=row["provider"],
                identifier_hint=row["identifier_hint"], principal_name=row["principal_name"],
                principal_arn=row["principal_arn"], service_name=row["service_name"],
                team=row["team"], business_owner=row["business_owner"])
            hit = _finding_search_row(finding, credential)
            hit["credential_id"] = str(row["credential_id"])
            hit.pop("_haystack", None)
            return hit

        joined = _FINDING_CREDENTIALS
        searchable = [credentials.c.credential_type, credentials.c.provider,
                      credentials.c.identifier_hint, credentials.c.principal_name,
                      credentials.c.principal_arn, credentials.c.service_name,
                      credentials.c.team, credentials.c.business_owner,
                      findings.c.severity, findings.c.workflow_status]
        return self._search(joined, [findings.c.id, findings.c.credential_id, *searchable], searchable,
                            [credentials.c.credential_type, findings.c.id], needle, limit, build, offset)

    def get_finding(self, finding_id: uuid.UUID) -> Finding | None:
        """
        finding 하나

        Args:
            finding_id: finding ID

        Returns:
            Finding | None: finding, 없으면 None
        """
        with self.engine.connect() as conn:
            row = Database.first(conn, SELECT_FINDING_QUERY, {"finding_id": finding_id})
            return to_model(Finding, dict(row)) if row else None

    def update_finding_status(self, finding_id: uuid.UUID, workflow_status: str,
                              resolution: str | None = None, *, expected_updated_at=None,
                              expected_status=None, expected_resolution=None, actor: str = "system") -> Finding | None:
        """
        finding 처리 상태 변경(상태가 바뀌면 같은 트랜잭션에서 finding.updated SIEM 이벤트)

        expected_*를 주면 읽은 값이 그대로일 때만 바꾼다(동시 변경 방지).

        Args:
            finding_id: finding ID
            workflow_status: 새 상태 (OPEN·ACKNOWLEDGED·RESOLVED·FALSE_POSITIVE·IGNORED)
            resolution: 해결 이유 (RESOLVED·FALSE_POSITIVE·IGNORED일 때)
            expected_updated_at: 호출자가 읽은 updated_at
            expected_status: 호출자가 읽은 상태
            expected_resolution: 호출자가 읽은 해결 이유

        Returns:
            Finding | None: 바뀐 finding, 없거나 조건이 어긋나면 None
        """
        with self.engine.begin() as conn:
            previous = Database.execute(conn, SELECT_FINDING_STATUS_QUERY.with_for_update(), {"finding_id": finding_id}).scalar_one_or_none()
            now = utc_now()
            values: dict = {"workflow_status": workflow_status, "updated_at": now}
            if workflow_status == "ACKNOWLEDGED":
                values["acknowledged_at"] = now
                values["resolved_at"] = None
                values["resolution"] = None
            elif workflow_status in ("RESOLVED", "FALSE_POSITIVE", "IGNORED"):
                values["resolved_at"] = now
                values["resolution"] = resolution
            elif workflow_status == "OPEN":
                values["resolved_at"] = None
                values["resolution"] = None
            result = Database.execute(conn, _update_finding_status_query(
                finding_id, values, expected_updated_at, expected_status, expected_resolution))
            if result.rowcount == 0:
                return None
            row = Database.first(conn, SELECT_FINDING_QUERY, {"finding_id": finding_id})
            saved = to_model(Finding, dict(row))
            if previous != saved.workflow_status:
                from cremore.engine.store.annotation_store import AnnotationStore

                AnnotationStore(bind_repository(self, conn)).clear_stage(finding_id, actor)
                credential = Database.first(conn, SELECT_CREDENTIAL_QUERY, {"credential_id": saved.credential_id})
                self._queue_siem(conn, finding_updated(saved, to_model(Credential, credential) if credential else None,
                    change="WORKFLOW", previous_workflow_status=previous, marker=f"{_stamp_marker(saved.updated_at)}:{previous}>{saved.workflow_status}"))
            return saved

    def audit_store(self) -> AuditStore:
        """감사 저장을 이 저장소의 connection과 지금 감사 키에 묶음

        Returns:
            AuditStore: 이 저장소 연결·감사 키·SIEM 큐 콜백에 묶인 감사 저장소.
        """
        return AuditStore(self.engine, audit_key=self.audit_key, audit_role=self.audit_role,
                          collector_key=self.audit_collector_key, enqueue=self._queue_siem,
                          enqueue_verified=self.outbox.enqueue_audit)

    def record_finding_event(self, event: FindingEvent) -> FindingEvent:
        """
        감사 이벤트와 SIEM 내보내기를 원자적으로 추가

        Args:
            event: 기록할 감사 이벤트

        Returns:
            FindingEvent: 저장된 이벤트
        """
        return self.audit_store().record(event)

    def _record_event(self, conn, event: FindingEvent, secret: bytes | None = None) -> FindingEvent:
        """업무 변경의 트랜잭션에 합류해 감사 이벤트를 기록"""
        return self.audit_store().append(conn, event, secret)

    def seal_audit(self, secret: bytes, limit: int = AUDIT_SEAL_BATCH, expected: tuple[int, str] | None = None) -> dict:
        """
        봉인 대기 이벤트를 봉인(기존 체인과 기억해 둔 머리를 지킨다, AuditStore.seal 위임)

        Args:
            secret: 감사 MAC 키
            limit: 한 번에 봉인할 최대 행 수
            expected: 봉인기가 기억하는 직전 머리 (순번, chain_mac), 없으면 None

        Returns:
            dict: {sealed, head, reset, rewound} (AuditStore.seal 참고)
        """
        return self.audit_store().seal(secret, limit, expected)

    def audit_chain_page(self, after_seq: int = 0, limit: int = AUDIT_VERIFY_PAGE) -> list[dict]:
        """
        봉인된 감사 행을 체인 순서로 읽음 (AuditStore.page 위임)

        Args:
            after_seq: 이 순번보다 큰 행부터
            limit: 최대 행 수

        Returns:
            list[dict]: chain_seq 순 행
        """
        return self.audit_store().page(after_seq, limit)

    def unsealed_audit(self, limit: int = AUDIT_UNSEALED_LIMIT) -> list[dict]:
        """
        아직 봉인을 기다리는 가장 오래된 감사 행을 읽음 (AuditStore.unsealed 위임)

        Args:
            limit: 최대 행 수

        Returns:
            list[dict]: created_at 순 행
        """
        return self.audit_store().unsealed(limit)

    def count_unsealed_audit(self) -> int:
        """아직 봉인되지 않은 감사 행의 전체 수를 센다."""
        return self.audit_store().count_unsealed()

    def audit_rows_outside_chain(self, limit: int = AUDIT_OUTSIDE_CHAIN_LIMIT) -> list[dict]:
        """
        체인 페이지 읽기로 닿지 않는 잘못된 순번의 감사 행을 읽음 (AuditStore.outside_chain 위임)

        Args:
            limit: 최대 행 수

        Returns:
            list[dict]: 잘못된 위치의 행
        """
        return self.audit_store().outside_chain(limit)

    def audit_chain_rows(self) -> list[dict]:
        """
        체인 시작·앵커·되감기 행을 봉인 전 것까지 읽음 (AuditStore.chain_events 위임)

        Returns:
            list[dict]: chain_seq 순 행
        """
        return self.audit_store().chain_events()

    def audit_macs_at(self, seqs: list[int]) -> dict[int, str | None]:
        """
        주장된 순번들의 chain_mac을 읽음 (AuditStore.macs_at 위임)

        Args:
            seqs: 확인할 chain_seq 목록

        Returns:
            dict[int, str | None]: {순번: chain_mac}
        """
        return self.audit_store().macs_at(seqs)

    def list_finding_events(self, finding_id: uuid.UUID) -> list[FindingEvent]:
        """
        finding 하나의 감사 이력을 시간 순으로 읽음 (AuditStore.for_finding 위임)

        Args:
            finding_id: finding ID

        Returns:
            list[FindingEvent]: created_at 순 이벤트
        """
        return self.audit_store().for_finding(finding_id)

    def list_events(self, limit: int = AUDIT_RECENT_LIMIT) -> list[FindingEvent]:
        """
        최근 감사 이벤트를 최신 순으로 읽음 (AuditStore.recent 위임)

        Args:
            limit: 최대 이벤트 수

        Returns:
            list[FindingEvent]: 최신 이벤트부터
        """
        return self.audit_store().recent(limit)

    # --- 작업 ---------------------------------------------------------------

    def enqueue_job(self, job: ScanJob) -> ScanJob:
        """
        작업을 QUEUED로 넣음 (JobStore.enqueue_job 위임)

        Args:
            job: ScanJob (kind·payload·connection_id)

        Returns:
            ScanJob: 새 ID를 받은 작업
        """
        return self.jobs.enqueue_job(job)

    @staticmethod
    def _active_content_job(conn) -> ScanJob | None:
        return JobStore._active_content_job(conn)

    def active_content_job(self) -> ScanJob | None:
        """
        가장 오래된 활성(QUEUED·RUNNING·CANCELLING) 콘텐츠 작업

        Returns:
            ScanJob | None: 작업, 없으면 None
        """
        return self.jobs.active_content_job()


    def request_job_cancel(self, job_id: uuid.UUID) -> ScanJob | None:
        """
        작업 멈춤: 대기 중이면 철회(CANCELLED), 실행 중이면 CANCELLING (JobStore.request_job_cancel 위임)

        Args:
            job_id: 작업 ID

        Returns:
            ScanJob | None: 바뀐 작업, 없으면 None
        """
        return self.jobs.request_job_cancel(job_id)

    def finish_cancelled_job(self, job_id: uuid.UUID, coverage: dict | None = None) -> None:
        """
        CANCELLING 작업을 CANCELLED로 마무리 (JobStore.finish_cancelled_job 위임)

        Args:
            job_id: 작업 ID
            coverage: 멈추기 전까지의 집계
        """
        return self.jobs.finish_cancelled_job(job_id, coverage)

    def claim_next_job(self, *, execution_role="mixed", collection_only=False, check_only=False) -> ScanJob | None:
        """
        실행 역할이 맡을 다음 작업을 잡아 RUNNING으로 바꿈 (JobStore.claim_next_job 위임)

        Args:
            execution_role: 실행 역할 ('mixed'·'collector'·'control')
            collection_only: True면 발급 목록·메타데이터 수집과 알림이 가리킨 사람 다시 읽기만 접수한다.
            check_only: True면 연동 권한·AWS 역할 확인과 탐지 저장만 맡는다.

        Returns:
            ScanJob | None: 잡은 작업, 없거나 다른 worker가 먼저 잡았으면 None
        """
        return self.jobs.claim_next_job(execution_role=execution_role, collection_only=collection_only, check_only=check_only)

    def complete_job(
        self,
        job_id: uuid.UUID,
        objects: int,
        findings: int,
        objects_failed: int = 0,
        coverage: dict | None = None,
    ) -> None:
        """
        작업을 SUCCEEDED로 끝냄 (JobStore.complete_job 위임, 멈춤 요청을 받은 작업은 바꾸지 않는다)

        Args:
            job_id: 작업 ID
            objects: 읽은 객체 수
            findings: 찾은 finding 수
            objects_failed: 읽지 못한 객체 수
            coverage: 실행 집계
        """
        return self.jobs.complete_job(job_id, objects, findings, objects_failed, coverage)

    def fail_job(self, job_id: uuid.UUID, error: str) -> None:
        """
        작업을 FAILED로 끝냄 (JobStore.fail_job 위임, 멈춤 요청을 받은 작업은 바꾸지 않는다)

        Args:
            job_id: 작업 ID
            error: 오류 코드
        """
        return self.jobs.fail_job(job_id, error)

    def get_job(self, job_id: uuid.UUID) -> ScanJob | None:
        """
        작업 하나

        Args:
            job_id: 작업 ID

        Returns:
            ScanJob | None: 작업, 없으면 None
        """
        return self.jobs.get_job(job_id)

    def list_jobs(self, limit: int = JOB_LIST_LIMIT) -> list[ScanJob]:
        """
        최근 작업(최신 순)

        Args:
            limit: 최대 수

        Returns:
            list[ScanJob]: 작업 목록
        """
        return self.jobs.list_jobs(limit)

    def scope_runs_for_connection(self, kind, connection_id, *, limit=JOB_SCOPE_RUN_LIMIT) -> list[ScanJob]:
        """
        연결 하나의 scope 실행 작업(최신 순)

        Args:
            kind: 연결 종류
            connection_id: 연결 ID
            limit: 최대 수

        Returns:
            list[ScanJob]: scope 작업 목록
        """
        return self.jobs.scope_runs_for_connection(kind, connection_id, limit=limit)

    def connection_scan_summary(self, connection_id) -> dict:
        """
        연결의 콘텐츠 스캔 작업 수와 끝난 시각의 처음·마지막

        Args:
            connection_id: 연결 ID

        Returns:
            dict: {scan_count, first_scan_at, last_scan_at}
        """
        return self.jobs.connection_scan_summary(connection_id)

    def customer_run(self, run_id):
        """고객 환경 CLI 실행 상세를 조회한다."""
        return self.jobs.customer_run(run_id)

    def scan_run_page(self, *, limit=JOB_RUN_PAGE_SIZE, offset=0, active_only=False, connection_ids=None,
                      recent_scans_only=False, findings_only=False, run_group=None, recent_failures_only=False, recent_only=False, q="", search_kinds=(), search_codes=(), states=(), services=()) -> dict:
        """
        실행 이력을 한 페이지씩 읽음 (JobStore.scan_run_page 위임)

        Args:
            limit: 한 페이지 크기
            offset: 시작 위치
            active_only: True면 활성 작업만
            connection_ids: 이 연결의 작업만 (없으면 전체)
            recent_scans_only: 최근 7일 동안 생성된 콘텐츠 검사만 목록에 표시
            recent_failures_only: 최근 7일 실패·일부 완료만 목록에 표시
            recent_only: 작업 종류나 상태와 관계없이 최근 7일 이력만 표시

        Returns:
            dict: {items, next_offset, active_count, recent_scan_findings, recent_failures, last_completed_at}
        """
        return self.jobs.scan_run_page(
            limit=limit, offset=offset, active_only=active_only, connection_ids=connection_ids,
            recent_scans_only=recent_scans_only, findings_only=findings_only, run_group=run_group, recent_failures_only=recent_failures_only, recent_only=recent_only, q=q, search_kinds=search_kinds, search_codes=search_codes, states=states, services=services,
        )

    def job_queue_summary(self) -> dict:
        """
        잡히기를 기다리는 작업 수와 가장 오래 기다린 작업의 접수 시각

        Returns:
            dict: {queued, running, oldest_queued_at}
        """
        return self.jobs.job_queue_summary()

    def active_finding_job(self, kind: str, finding_id) -> ScanJob | None:
        """
        정체성(종류·finding)으로 활성 작업을 찾음

        Args:
            kind: 작업 종류
            finding_id: finding ID

        Returns:
            ScanJob | None: 가장 오래된 활성 작업, 없으면 None
        """
        return self.jobs.active_finding_job(kind, finding_id)

    def cancel_connection_jobs(self, connection_id) -> list[ScanJob]:
        """
        연결의 아직 대기 중인 작업을 모두 원자적으로 취소

        Args:
            connection_id: 연결 ID

        Returns:
            list[ScanJob]: 취소된 작업
        """
        return self.jobs.cancel_connection_jobs(connection_id)

    def latest_connection_jobs(
        self, kinds: tuple[str, ...], status: str
    ) -> dict[uuid.UUID, ScanJob]:
        """
        연결마다 이 종류·상태로 가장 최근에 끝난 작업

        Args:
            kinds: 작업 종류 목록
            status: 작업 상태 (예: 'SUCCEEDED')

        Returns:
            dict[uuid.UUID, ScanJob]: {연결 ID: 작업}
        """
        return self.jobs.latest_connection_jobs(kinds, status)

    def cancel_job(self, job_id: uuid.UUID) -> ScanJob | None:
        """
        아직 대기 중인 작업만 철회(CANCELLED)

        Args:
            job_id: 작업 ID

        Returns:
            ScanJob | None: 작업(그사이 RUNNING이 됐으면 그대로), 없으면 None
        """
        return self.jobs.cancel_job(job_id)

    # --- 기업 기능 entity(table 위 공통 CRUD) --------------------

    def _crud_create(self, table, cls, model, *, connection=None):
        return self.records.create(table, cls, model, connection=connection)

    def _read_many(self, query, values):
        return self.records.read_many(query, values)

    def _crud_list(self, table, cls, *, limit=None, after=None, filters=None):
        return self.records.list(table, cls, limit=limit, after=after, filters=filters)

    def _crud_get(self, table, cls, entity_id):
        return self.records.get(table, cls, entity_id)

    def _crud_update(
        self, table, cls, entity_id, changes: dict, *, expected: dict | None = None, connection=None
    ):
        return self.records.update(
            table, cls, entity_id, changes, expected=expected, connection=connection
        )


    # --- 운영자 규칙 -----------------------------------------------------

    def create_rule(self, rule: CustomRule) -> CustomRule:
        """
        사용자 정의 규칙 만들기(같은 이름이 있으면 ValueError)

        Args:
            rule: CustomRule

        Returns:
            CustomRule: 저장된 규칙
        """
        return self.rules.create_rule(rule)

    def list_rules(self) -> list[CustomRule]:
        """
        모든 사용자 정의 규칙(만든 순서)

        Returns:
            list[CustomRule]: 규칙 목록
        """
        return self.rules.list_rules()

    @staticmethod
    def _rule_identity(rule, aliases):
        return RuleStore._rule_identity(rule, aliases)

    def get_rule(self, rule_id: uuid.UUID) -> CustomRule | None:
        """
        사용자 정의 규칙 하나

        Args:
            rule_id: 규칙 ID

        Returns:
            CustomRule | None: 규칙, 없으면 None
        """
        return self.rules.get_rule(rule_id)

    def update_rule(self, rule_id: uuid.UUID, **changes) -> CustomRule | None:
        """
        사용자 정의 규칙 필드 변경

        Args:
            rule_id: 규칙 ID
            **changes: 바꿀 필드

        Returns:
            CustomRule | None: 바뀐 규칙, 없으면 None
        """
        return self.rules.update_rule(rule_id, **changes)

    def delete_rule(self, rule_id: uuid.UUID) -> bool:
        """
        사용자 정의 규칙 삭제

        Args:
            rule_id: 규칙 ID

        Returns:
            bool: 지웠으면 True
        """
        return self.rules.delete_rule(rule_id)

    # --- 스캔 범위 ------------------------------------------------------------


    def get_catalog(self, kind: str, connection_id: uuid.UUID) -> ScopeCatalog | None:
        """
        카탈로그 헤더와 예전 items JSON

        Args:
            kind: 카탈로그 종류
            connection_id: 연결 ID

        Returns:
            ScopeCatalog | None: 카탈로그, 없으면 None
        """
        return self.scopes.get_catalog(kind, connection_id)

    def create_scope_profile(self, profile: ScopeProfile) -> ScopeProfile:
        """
        scope 프로필 만들기

        Args:
            profile: ScopeProfile

        Returns:
            ScopeProfile: 저장된 프로필
        """
        return self.scopes.create_scope_profile(profile)

    def list_scope_profiles(self, kind: str, connection_id: uuid.UUID) -> list[ScopeProfile]:
        """
        연결의 scope 프로필(만든 순서)

        Args:
            kind: 카탈로그 종류
            connection_id: 연결 ID

        Returns:
            list[ScopeProfile]: 프로필 목록
        """
        return self.scopes.list_scope_profiles(kind, connection_id)

    def get_scope_profile(self, profile_id: uuid.UUID) -> ScopeProfile | None:
        """
        scope 프로필 하나

        Args:
            profile_id: 프로필 ID

        Returns:
            ScopeProfile | None: 프로필, 없으면 None
        """
        return self.scopes.get_scope_profile(profile_id)

    def update_scope_profile(
        self, profile_id: uuid.UUID, *, expected_version: int | None = None, **changes
    ) -> ScopeProfile | None:
        """
        scope 프로필 변경(expected_version을 주면 그 판일 때만)

        Args:
            profile_id: 프로필 ID
            expected_version: 호출자가 읽은 판
            **changes: 바꿀 필드

        Returns:
            ScopeProfile | None: 바뀐 프로필, 없거나 판이 다르면 None
        """
        return self.scopes.update_scope_profile(
            profile_id, expected_version=expected_version, **changes
        )

    def create_draft(self, draft: SelectionDraft) -> SelectionDraft:
        """
        선택 초안 만들기

        Args:
            draft: SelectionDraft

        Returns:
            SelectionDraft: 저장된 초안
        """
        return self.scopes.create_draft(draft)

    def get_draft(self, draft_id: uuid.UUID) -> SelectionDraft | None:
        """
        선택 초안 하나

        Args:
            draft_id: 초안 ID

        Returns:
            SelectionDraft | None: 초안, 없으면 None
        """
        return self.scopes.get_draft(draft_id)

    def update_draft(self, draft_id: uuid.UUID, **changes) -> SelectionDraft | None:
        """
        선택 초안 변경

        Args:
            draft_id: 초안 ID
            **changes: 바꿀 필드

        Returns:
            SelectionDraft | None: 바뀐 초안, 없으면 None
        """
        return self.scopes.update_draft(draft_id, **changes)

    def create_plan(self, plan: ScopePlan) -> ScopePlan:
        """
        scope 계획 만들기

        Args:
            plan: ScopePlan

        Returns:
            ScopePlan: 저장된 계획
        """
        return self.scopes.create_plan(plan)

    def get_plan(self, plan_id: uuid.UUID) -> ScopePlan | None:
        """
        scope 계획 하나

        Args:
            plan_id: 계획 ID

        Returns:
            ScopePlan | None: 계획, 없으면 None
        """
        return self.scopes.get_plan(plan_id)

    def update_plan(self, plan_id: uuid.UUID, **changes) -> ScopePlan | None:
        """
        scope 계획 변경

        Args:
            plan_id: 계획 ID
            **changes: 바꿀 필드

        Returns:
            ScopePlan | None: 바뀐 계획, 없으면 None
        """
        return self.scopes.update_plan(plan_id, **changes)

    def list_scheduled_profiles(self, full_scan_default: int = 0) -> list[ScopeProfile]:
        """
        일정이 돌리는 프로필: 자기 주기가 있거나, 설치에 전체 검사 기본 주기가 있을 때 주기를 정하지 않은 것

        Args:
            full_scan_default: 설치의 전체 검사 기본 주기(분), 0이면 없음

        Returns:
            list[ScopeProfile]: 프로필 목록
        """
        return self.scopes.list_scheduled_profiles(full_scan_default)

    def list_scope_profiles_page(
        self, cursor: str | None = None, limit: int = SCOPE_PROFILE_PAGE_SIZE, *, bindable_only: bool = False
    ) -> tuple[list[ScopeProfile], str | None]:
        """
        scope 프로필 keyset 페이지(ID 순)

        Args:
            cursor: 이전 페이지의 다음 cursor (없으면 처음부터)
            limit: 페이지 크기 (1~1000)

        Returns:
            tuple: (프로필 목록, 다음 cursor 또는 None)
        """
        return self.scopes.list_scope_profiles_page(cursor, limit, bindable_only=bindable_only)

    def _slot_receipt_row(self, key: str):
        return self.scopes._slot_receipt_row(key)

    def slot_receipt_state(self, key: str, begins: _dt.datetime) -> tuple[bool, uuid.UUID | None]:
        """
        일정 칸이 이미 답을 받았는지

        Args:
            key: 칸 영수증 키
            begins: 칸 시작 시각

        Returns:
            tuple: (답했으면 True, 다시 열린 칸이면 바꿀 끝난 실행 ID)
        """
        return self.scopes.slot_receipt_state(key, begins)


    @staticmethod
    def _swap_receipt(conn, receipt_key: str, replaces: uuid.UUID | None) -> None:
        return ScopeRecordStore._swap_receipt(conn, receipt_key, replaces)

    def prune_trigger_receipts(self, before: _dt.datetime, limit: int = TRIGGER_RECEIPT_PRUNE_LIMIT) -> int:
        """
        before 전에 만든, 끝난 작업의 트리거 영수증 정리(POLICY_SWEEP 작업의 영수증은 남김)

        Args:
            before: 이 시각 전 영수증 (시간대 필수)
            limit: 한 번에 지울 최대 수 (1~10000)

        Returns:
            int: 지운 수
        """
        return self.scopes.prune_trigger_receipts(before, limit)

    def _scope_job(self, conn, job, plan_id, *, job_id=None):
        return self.scopes._scope_job(conn, job, plan_id, job_id=job_id)

    def consume_scope_plan(
        self, plan_id: uuid.UUID, expected_version: int, job: ScanJob
    ) -> tuple[ScanJob, bool]:
        """
        scope 계획으로 작업을 한 번만 만듦(이미 만들었으면 그 작업)

        Args:
            plan_id: 계획 ID
            expected_version: 호출자가 읽은 프로필 판
            job: 만들 scope 작업 (같은 연결)

        Returns:
            tuple: (작업, 새로 만들었으면 True)
        """
        return self.scopes.consume_scope_plan(plan_id, expected_version, job)

    def enqueue_triggered_scope(
        self, plan: ScopePlan, job: ScanJob, receipt_key: str, replaces: uuid.UUID | None = None
    ) -> tuple[ScanJob, bool]:
        """
        트리거(일정·이벤트) 한 번에 계획과 scope 작업을 영수증과 함께 한 번만 만듦

        Args:
            plan: 저장할 ScopePlan
            job: 만들 scope 작업 (같은 연결)
            receipt_key: 64자 소문자 16진수 영수증 키
            replaces: 바꿀 끝난 실행 ID

        Returns:
            tuple: (작업, 새로 만들었으면 True)
        """
        return self.scopes.enqueue_triggered_scope(plan, job, receipt_key, replaces)

    def coalesce_scheduled_scope(
        self,
        receipt_key: str,
        profile: ScopeProfile,
        auth_revision: str,
        modes: tuple[str, ...],
        since: _dt.datetime,
        replaces: uuid.UUID | None = None,
    ) -> ScanJob | None:
        """
        일정 칸을 이 승인(profile 판·auth_revision)의 기존 전체 범위 실행으로 답함

        Args:
            receipt_key: 64자 소문자 16진수 영수증 키
            profile: ScopeProfile
            auth_revision: 인증 revision
            modes: 받아들일 실행 모드 (예: ('BASELINE',))
            since: 칸 시작 시각
            replaces: 바꿀 끝난 실행 ID

        Returns:
            ScanJob | None: 답으로 쓴 작업, 없으면 None
        """
        return self.scopes.coalesce_scheduled_scope(
            receipt_key, profile, auth_revision, modes, since, replaces
        )

    def active_scope_runs(
        self, connection_id: uuid.UUID, profile_id: str, profile_version: int,
        triggers: tuple[str, ...] = ("BASELINE", "SCHEDULE"),
    ) -> list[ScanJob]:
        """
        연결에서 이 프로필 판의 대기·실행 중인 실행(기본은 전체 범위 실행, 최신 순)

        Args:
            connection_id: 연결 ID
            profile_id: 프로필 ID 문자열
            profile_version: 프로필 판
            triggers: 찾을 실행 트리거

        Returns:
            list[ScanJob]: 작업 목록
        """
        return self.scopes.active_scope_runs(connection_id, profile_id, profile_version, triggers)

    # --- 연결 확인 기록부 --------------------------------------------

    def _record_check_event(self, conn, event: ConnectionCheckEvent) -> ConnectionCheckEvent:
        return self.connections._record_check_event(conn, event)

    def record_check_event(self, event: ConnectionCheckEvent) -> ConnectionCheckEvent:
        """
        연결 자격증명 확인 기록부에 항목 하나를 추가(같은 작업·단계는 기존 항목)

        Args:
            event: ConnectionCheckEvent

        Returns:
            ConnectionCheckEvent: 저장된(또는 이미 있던) 항목
        """
        return self.connections.record_check_event(event)

    def record_check_request(self, job: ScanJob) -> ConnectionCheckEvent:
        """수집기가 접수한 연결 점검 요청을 원장에 멱등 기록한다."""
        return self.connections.record_check_request(job)

    def reconcile_check_events(self, limit: int = 100) -> int:
        """수집기가 대기·미실행 취소의 누락 원장을 제한된 묶음으로 기록한다."""
        return self.connections.reconcile_check_events(limit)

    def fail_credential_check(self, job: ScanJob, error: str) -> ScanJob:
        """점검 실행 실패와 마지막 원장 행을 같은 트랜잭션에 저장한다."""
        return self.connections.fail_credential_check(job, error)

    def finish_credential_check(
        self,
        job: ScanJob,
        connection_changes: dict,
        event: ConnectionCheckEvent,
        error: str | None = None,
    ) -> ScanJob:
        """
        연결 자격증명 확인 작업을 마지막 기록부 항목과 함께 한 트랜잭션에서 끝냄

        Args:
            job: credential-check 작업
            connection_changes: 연결에 쓸 근거(credential_evidence·last_error·last_verified_at·status만)
            event: TERMINAL 단계 기록부 항목
            error: 실패 코드 (FAILED일 때만)

        Returns:
            ScanJob: 끝난 작업
        """
        return self.connections.finish_credential_check(job, connection_changes, event, error)

    def list_check_events(self, connection_id: uuid.UUID) -> list[ConnectionCheckEvent]:
        """
        연결의 확인 기록부(최신 순)

        Args:
            connection_id: 연결 ID

        Returns:
            list[ConnectionCheckEvent]: 기록부 항목
        """
        return self.connections.list_check_events(connection_id)

    def create_aws_account(self, account: AwsAccount) -> AwsAccount:
        """
        AWS 계정 등록

        Args:
            account: AwsAccount

        Returns:
            AwsAccount: 저장된 계정
        """
        return self._crud_create(aws_accounts, AwsAccount, account)

    def list_aws_accounts(self) -> list[AwsAccount]:
        """
        모든 AWS 계정(등록 최신 순)

        Returns:
            list[AwsAccount]: 계정 목록
        """
        return self._crud_list(aws_accounts, AwsAccount)

    def get_aws_account(self, account_id: uuid.UUID, *, for_update: bool = False) -> AwsAccount | None:
        """
        AWS 계정 하나(for_update면 행 잠금, 묶인 트랜잭션에서만)

        Args:
            account_id: 계정 행 ID
            for_update: 행 잠금 여부

        Returns:
            AwsAccount | None: 계정, 없으면 None
        """
        if not for_update:
            return self._crud_get(aws_accounts, AwsAccount, account_id)
        if not getattr(self.engine, "_task_bound", False):
            raise ValueError("account row locks require a bound transaction")
        with self.engine.connect() as conn:
            row = Database.first(conn, LOCK_AWS_ACCOUNT_QUERY, {"aws_account_id": account_id})
            return to_model(AwsAccount, dict(row)) if row else None

    def update_aws_account(self, account_id: uuid.UUID, **changes) -> AwsAccount | None:
        """
        AWS 계정 필드 변경

        Args:
            account_id: 계정 행 ID
            **changes: 바꿀 필드

        Returns:
            AwsAccount | None: 바뀐 계정, 없으면 None
        """
        return self._crud_update(aws_accounts, AwsAccount, account_id, changes)

    def update_aws_account_if_revision(self, account_id: uuid.UUID, revision_field: str, revision: int, **changes) -> AwsAccount | None:
        """
        compare-and-set: 용도의 접근 revision이 그대로일 때만 씀

        Args:
            account_id: 계정 행 ID
            revision_field: 'access_revision'만
            revision: 호출자가 읽은 revision (NULL은 1로 봄)
            **changes: 바꿀 필드

        Returns:
            AwsAccount | None: 바뀐 계정, revision이 바뀌었으면 None
        """
        if revision_field != "access_revision":
            raise ValueError("unknown revision field")
        changes = {**changes, "updated_at": utc_now()}
        with self.engine.begin() as conn:
            result = Database.execute(conn, _update_account_if_revision_query(account_id, revision_field, revision, changes))
            if result.rowcount == 0:
                return None
            row = Database.first(conn, SELECT_AWS_ACCOUNT_QUERY, {"aws_account_id": account_id})
            return to_model(AwsAccount, dict(row))


    # --- 설치 설정 ---------------------------------------------

    def get_setting(self, key: str) -> dict | None:
        """
        설정 행 하나

        Args:
            key: 설정 키

        Returns:
            dict | None: {key, value, updated_by, updated_at}, 없으면 None
        """
        return self.configuration.get_setting(key)

    def get_settings(self, keys) -> dict[str, dict]:
        """
        요청한 설정만 읽음

        Args:
            keys: 설정 키 목록

        Returns:
            dict[str, dict]: {키: 설정 행}, 저장된 적 없는 키는 빠진다
        """
        return self.configuration.get_settings(keys)

    def list_settings(self, prefix: str) -> list[dict]:
        """
        키가 prefix로 시작하는 설정 행(키 순)

        Args:
            prefix: 키 접두사 (예: 'github-export:')

        Returns:
            list[dict]: 설정 행
        """
        return self.configuration.list_settings(prefix)

    def delete_settings_before(self, prefix: str, cutoff: _dt.datetime) -> int:
        """
        prefix 아래에서 cutoff 전에 마지막으로 쓴 설정 행을 지움

        Args:
            prefix: 키 접두사
            cutoff: 이 시각 전에 갱신된 행

        Returns:
            int: 지운 수
        """
        return self.configuration.delete_settings_before(prefix, cutoff)

    def delete_setting_if_unchanged(self, observed: dict) -> int:
        """읽었던 설정의 키·갱신 시각·값이 그대로일 때만 지운다.

        Args:
            observed: list_settings 또는 get_setting으로 읽었던 행.

        Returns:
            int: 지웠으면 1, 바뀌었거나 없으면 0.
        """
        return self.configuration.delete_setting_if_unchanged(observed)

    def claim_slot(self, key: str, slot: int, updated_by: str) -> bool:
        """
        이름 붙은 칸을 slot으로 올림(복제본 전체에서 값마다 정확히 한 호출자만 이긴다)

        Args:
            key: 설정 키
            slot: 새 칸 번호 (저장된 값보다 커야 이김)
            updated_by: 쓴 쪽

        Returns:
            bool: 이 호출이 올렸으면 True
        """
        return self.configuration.claim_slot(key, slot, updated_by)

    def record_siem_event(self, event: dict, audit: FindingEvent | None = None) -> bool:
        """
        운영 SIEM 이벤트 하나를 한 번만 대기열에 넣음(audit를 주면 함께 커밋)

        Args:
            event: SIEM 이벤트 dict
            audit: 함께 남길 감사 행

        Returns:
            bool: 새로 넣었으면 True
        """
        return self.outbox.record_siem_event(event, audit)

    def record_audit_anchor(self, event: dict) -> bool:
        """전역 감사 anchor를 예약 ID 선점에 막히지 않게 저장한다.

        Args:
            event: 전역 검증기가 만든 audit.chain_anchor 이벤트.

        Returns:
            bool: 새 anchor를 저장했으면 True, 이미 같은 ID의 anchor가 있으면 False.
        """
        return self.outbox.record_audit_anchor(event)

    def put_setting(self, key: str, value: dict, updated_by: str) -> dict:
        """
        설정 하나 저장(upsert)

        Args:
            key: 설정 키
            value: 값 dict
            updated_by: 쓴 쪽

        Returns:
            dict: 저장한 행
        """
        return self.configuration.put_setting(key, value, updated_by)

    def put_settings(self, values: dict[str, dict], updated_by: str) -> dict[str, dict]:
        """
        설정 여러 개를 함께 커밋(키 순서로 씀)

        Args:
            values: {키: 값}
            updated_by: 쓴 쪽

        Returns:
            dict[str, dict]: {키: 저장한 행}
        """
        return self.configuration.put_settings(values, updated_by)

    def put_revisioned_setting(self, key: str, value: dict, updated_by: str) -> dict:
        """
        revision을 하나 올려 설정을 저장(첫 쓰기도 잠그고, revision·값·쓴 쪽을 함께 커밋)

        Args:
            key: 설정 키
            value: 새 값 (revision은 여기서 정함)
            updated_by: 쓴 쪽

        Returns:
            dict: 저장한 행
        """
        return self.configuration.put_revisioned_setting(key, value, updated_by)


    # --- 연결 --------------------------------------------------------

    def create_connection(self, connection: Connection) -> Connection:
        """
        콘텐츠 연결 만들기(같은 SaaS·클라우드·이름이 있으면 ValueError)

        Args:
            connection: Connection (비밀은 secret_ref 참조로만)

        Returns:
            Connection: 저장된 연결
        """
        return self.connections.create_connection(connection)

    def get_connection(
        self, connection_id: uuid.UUID, *, for_update: bool = False
    ) -> Connection | None:
        """
        콘텐츠 연결 하나(for_update면 공유 잠금)

        Args:
            connection_id: 연결 ID
            for_update: True면 FOR SHARE 잠금

        Returns:
            Connection | None: 연결, 없으면 None
        """
        return self.connections.get_connection(connection_id, for_update=for_update)

    def list_connections(self) -> list[Connection]:
        """
        모든 콘텐츠 연결(만든 최신 순)

        Returns:
            list[Connection]: 연결 목록
        """
        return self.connections.list_connections()

    def update_connection(
        self, connection_id: uuid.UUID, *, expected_status: str | None = None, **changes
    ) -> Connection | None:
        """
        콘텐츠 연결 변경(expected_status를 주면 그 상태일 때만)

        Args:
            connection_id: 연결 ID
            expected_status: 호출자가 읽은 상태
            **changes: 바꿀 필드

        Returns:
            Connection | None: 바뀐 연결, 없거나 상태가 다르면 None
        """
        return self.connections.update_connection(
            connection_id, expected_status=expected_status, **changes
        )


def _insertable(model) -> dict:
    """열에 대응하는 모델 필드(서버가 정하는 id·시각은 뺀다)"""

    data = model.model_dump(exclude={"id", "created_at", "updated_at", "first_seen_at", "last_seen_at"})
    return data


def _connection_search_row(conn) -> dict:
    """연결 하나를 검색 결과로(실제로 덮는 범위: 버킷·조직·owner/repo)"""
    config = conn.config or {}
    scope = (config.get("bucket") or config.get("org")
             or "/".join(v for v in (config.get("owner"), config.get("repo")) if v) or "")
    provider = (conn.provider or "").lower()
    haystack = " ".join(str(v) for v in (conn.name, provider, scope, conn.id,
                                         *config.values())).lower()
    return {"kind": "connection", "id": str(conn.id), "label": conn.name or str(conn.id),
            "provider": provider, "context": scope, "detail": conn.status,
            "_haystack": haystack}


def _aws_account_search_row(account) -> dict:
    """AWS 계정 하나를 검색 결과로('aws'도 검색 대상에 넣는다: 자기 번호로 이름 붙은 계정도 AWS 객체다)"""
    haystack = " ".join(str(v) for v in ("aws", account.name, account.account_id,
                                         account.environment, account.id)).lower()
    return {"kind": "aws_account", "id": str(account.id),
            "label": account.name or account.account_id, "provider": "aws",
            "context": account.account_id, "detail": account.environment or "",
            "_haystack": haystack}


def _asset_search_row(kind: str, connection_id, resource_id: str, name: str,
                      resource_type: str, account_id: str | None, region: str | None) -> dict:
    """카탈로그 자산 하나를 그 자산을 가진 연결에 묶은 검색 결과로"""
    from cremore.engine.source.source_contract_model import RESOURCE_SOURCE
    source = RESOURCE_SOURCE.get(resource_type, "notion")
    where = " \u00b7 ".join(v for v in (account_id or "", region or "") if v)
    return {"kind": "asset", "id": f"{kind}:{connection_id}:{resource_id}",
            "label": name or resource_id,
            "provider": "aws" if source == "s3" else source,
            "context": where or str(connection_id), "detail": resource_type,
            "connection_id": str(connection_id), "connection_kind": kind,
            "resource_id": resource_id}


def _finding_search_row(finding, credential) -> dict:
    """finding 하나를 검색 결과로(무엇인지, 누구 것인지, 얼마나 심각한지)"""
    context = credential.principal_arn or credential.principal_name or credential.service_name or ""
    haystack = " ".join(str(v) for v in (
        credential.credential_type, credential.provider, credential.identifier_hint,
        credential.principal_name, credential.principal_arn, credential.service_name,
        credential.team, credential.business_owner, finding.severity, finding.workflow_status,
    )).lower()
    return {"kind": "finding", "id": str(finding.id), "label": credential.credential_type,
            "provider": (credential.provider or "").lower(), "context": context,
            "detail": f"{finding.severity} \u00b7 {finding.workflow_status}", "_haystack": haystack}
