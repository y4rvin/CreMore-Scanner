"""작업의 예약 실행 상태를 작업자와 같은 시계로 읽기만 함.

1. scope 작업은 승인 프로필의 전체·변경분 주기와 슬롯 상태를 읽는다.
2. 수집 작업은 연결의 주기·기능 승인·마지막 실행으로 다음 시각을 계산한다.
3. 대상이 없거나 수집 계약이 아니면 예약 정보 없이 반환한다.
"""

import uuid
from datetime import UTC, datetime

from cremore.engine.coverage import JOB_KIND, METADATA_JOB_KIND
from cremore.engine.coverage import collection_schedule_engine as scheduling
from cremore.engine.coverage import inventory_schedule_store as inventory_scheduling
from cremore.engine.coverage.aws_inventory_policy_engine import scheduled_refusal
from cremore.engine.coverage.coverage_model import ConnectionSpec, worker_collected
from cremore.engine.coverage.coverage_store import CoverageStore
from cremore.engine.model.domain_model import ACTIVE_JOB_STATUSES
from cremore.engine.scanning import scope_engine as scope
from cremore.engine.scanning import trigger_plan_engine as triggers
from cremore.engine.scanning import trigger_setting_store as trigger_settings
from cremore.utils.time_format import utc


def for_job(repo, settings, job, *, now=None):
    """
    작업 하나의 예약 상태: 주기(분), 예약이 켜졌는지, 다음 예정 시각

    범위 스캔은 자기 주기와 전체 스캔 주기(없으면 설치 기본값) 중 짧은 쪽을, 수집 연결은 연결의 주기를 쓴다.
    수집 작업이 진행 중이면 종료 시각을 모르므로 다음 시각은 비워 둔다. 예약 활성 여부와 주기는 그대로다.

    Args:
        repo: 저장소
        settings: 설정
        job: 작업
        now: 기준 시각 (없으면 지금)

    Returns:
        dict | None: {minutes, enabled, next_due_at}, 예약과 무관한 작업이거나 대상이 없으면 None
    """
    now = utc(now or datetime.now(UTC))
    enabled, minutes, due = False, 0, None
    if job.kind == "scope" and job.payload.get("profile_id"):
        profile = repo.get_scope_profile(uuid.UUID(job.payload["profile_id"]))
        if profile is None:
            return None
        # 자기 전체 스캔 주기가 없는 범위는 설치 기본값을 따르며 그 시작 시각부터 슬롯을 센다
        default, start = trigger_settings.FULL_SCAN_DEFAULT, trigger_settings.FULL_SCAN_START
        intervals = [value for value in (profile.schedule_minutes, triggers.full_scan_cadence(profile, default)) if value]
        minutes = min(intervals) if intervals else 0
        enabled = bool(minutes)
        if enabled:
            try:
                triggers.prepare_trigger_plan(repo, settings, profile.id, "SCHEDULE", now=now)
            except scope.ScopeError:
                enabled = False
        if enabled:
            # 전체 스캔 슬롯은 다음 슬롯이 올 때(시작 + 범위의 분산) 끝나며 그 시각을 보여 준다
            due = min(slot.ends if slot.answered else now
                      for slot in triggers.slot_states(repo, profile, now, (default, start)))
    elif job.kind in (JOB_KIND, METADATA_JOB_KIND) and job.payload.get("coverage_connection_id"):
        cid = uuid.UUID(job.payload["coverage_connection_id"])
        row = CoverageStore(repo).get(cid)
        if row is None:
            return None
        spec = row["spec"]
        minutes = spec.get("schedule_minutes", 0)
        revision = row["revision"]
        enabled = bool(row["enabled"])
        if spec.get("schema_version") == 2:
            prefix, latest = "metadata-schedule:", scheduling.connection_job(repo, cid)
        else:
            typed = ConnectionSpec.model_validate(spec)
            if not worker_collected(typed):
                return None
            latest = inventory_scheduling.connection_job(repo, cid)
            prefix = "aws-inventory-schedule:"
            enabled = enabled and not scheduled_refusal(repo, typed)
        enabled = bool(enabled and minutes)
        if enabled and (latest is None or latest.status not in ACTIVE_JOB_STATUSES):
            due = scheduling.next_collection_at(repo, prefix + str(cid), latest, minutes, revision=revision, now=now)
            if spec.get("schema_version") == 2:
                from cremore.engine.coverage.github_export_store import next_create_at
                export_due = next_create_at(repo, spec)
                if export_due is not None:
                    due = max(due, export_due)
    else:
        return None
    return {"minutes": minutes, "enabled": enabled, "next_due_at": due.isoformat() if due else None}
