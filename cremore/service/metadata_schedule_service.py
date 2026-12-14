"""
저장된 메타데이터(schema 2) 수집 일정

1. 켜져 있고 주기(schedule_minutes)가 있는 schema 2 연결만 고른다
2. 연결 행을 잠그고(작업자 복제본 사이의 순서를 이 행이 정한다) 진행 중인 작업,
   Enterprise 내보내기 대기, 다음 수집 시각을 확인한다
3. 때가 됐으면 작업을 넣고 일정 영수증과 감사 행을 같은 트랜잭션에 남긴다
"""

from __future__ import annotations

from datetime import UTC, datetime

from cremore.engine.coverage import METADATA_JOB_KIND
from cremore.engine.coverage.collection_schedule_engine import (
    connection_job,
    next_collection_at,
)
from cremore.engine.coverage.metadata_model import MetadataConnectionSpec
from cremore.engine.coverage.metadata_store import MetadataStore
from cremore.engine.coverage.provider_registry_engine import ADAPTERS, validate_spec
from cremore.engine.model.domain_model import FindingEvent, ScanJob
from cremore.engine.store.transaction import bind_repository
from cremore.utils.time_format import utc


def poll_metadata_schedules(repo, settings, *, now=None):
    """
    때가 된 schema 2 수집을 대기열에 넣는다 (모듈 설명의 1~3단계)

    Args:
        repo: Repository
        settings: cremore.config.Settings
        now: 지금 시각 (없으면 지금)

    Returns:
        dict: {"enqueued": 넣은 수, "skipped": 건너뛴 수}
    """
    result = {"enqueued": 0, "skipped": 0}
    now = utc(now or datetime.now(UTC))
    from cremore.service.github_audit_transition_service import reconcile

    reconcile(repo, settings, now=now)
    store = MetadataStore(repo)
    # 1. 메타데이터 수집은 자기 주기가 따로 있다(0이면 요청할 때만)
    for candidate in store.list_connections():
        if (not candidate["enabled"] or candidate["spec"].get("schema_version") != 2
                or not candidate["spec"].get("schedule_minutes")):
            continue
        if candidate["spec"].get("provider") not in ADAPTERS:
            result["skipped"] += 1
            continue
        # 2. 연결 행을 잠그고 확인
        with store.transaction() as conn:
            bound = bind_repository(repo, conn)
            current = MetadataStore(bound)
            row = current.get_row(conn, "connections", candidate["id"], lock=True)
            if not row or not row["enabled"]:
                continue
            spec = MetadataConnectionSpec.model_validate(row["spec"])
            if not spec.schedule_minutes:
                continue
            validate_spec(spec)
            if connection_job(bound, row["id"], active=True):
                result["skipped"] += 1
                continue
            from cremore.engine.coverage.github_export_store import next_create_at
            export_due = next_create_at(bound, spec)
            if export_due is not None and now < export_due:
                result["skipped"] += 1
                continue
            receipt_key = "metadata-schedule:" + str(row["id"])
            latest = connection_job(bound, row["id"])
            if now < next_collection_at(bound, receipt_key, latest, spec.schedule_minutes, revision=row["revision"], now=now):
                result["skipped"] += 1
                continue
            # 3. 작업·일정 영수증·감사 행
            job = bound.enqueue_job(ScanJob(kind=METADATA_JOB_KIND, payload={
                "provider": spec.provider, "coverage_connection_id": str(row["id"]),
                "coverage_revision": row["revision"], "trigger": "SCHEDULE"}))
            bound.put_setting(receipt_key, {"queued_at": now.isoformat(),
                "revision": row["revision"], "job_id": str(job.id)}, "metadata-schedule")
            bound.record_finding_event(FindingEvent(target_type="coverage_connection",
                target_id=row["id"], actor="metadata-schedule",
                event_type="METADATA_COLLECTION_SCHEDULED", note=str(job.id)))
            result["enqueued"] += 1
    return result
