"""
스캔 작업과 스캔 실행 조회·시작·중지

1. 스캔 작업(호환 응답): 최근 목록과 작업 하나
2. 스캔 실행(대시보드): 진행 중인 콘텐츠 실행 요약, 실행 목록과 실행 하나
3. 범위 실행: 준비한 계획으로 시작, 관측한 범위 카운터, 중지 요청
"""

from __future__ import annotations

import logging

from cremore.config import (
    SCAN_JOB_HISTORY_LIMIT,
)
from cremore.engine.model.actor_model import actor_uuid
from cremore.engine.scanning import scope_engine as _scope
from cremore.service import scope_service, trigger_service
from cremore.service.service_error import ServiceError
from cremore.service.source_view_service import present_scan_run, scan_job_public
from cremore.utils.failure import FailureReason
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)


def list_jobs(repo, limit: int) -> list[dict]:
    """
    최근 스캔 작업

    Args:
        repo: Repository
        limit: 요청한 개수 (1~500으로 자른다)

    Returns:
        list[dict]: 작업의 공개 모양 (payload와 SaaS·클라우드 예외 문장은 없다)
    """
    limit = max(1, min(limit, 500))
    return [scan_job_public(job) for job in repo.list_jobs(limit)]


def get_job(repo, job_id) -> dict:
    """
    스캔 작업 하나

    Args:
        repo: Repository
        job_id: 작업 UUID

    Returns:
        dict: 작업의 공개 모양, 없으면 404
    """
    job = repo.get_job(job_id)
    if job is None:
        raise ServiceError(FailureReason.NOT_FOUND, "job not found")
    return scan_job_public(job)


def list_scan_runs(ctx) -> list[dict]:
    """
    최근 스캔 작업을 스캔 실행 모양으로

    Args:
        ctx: AppContext

    Returns:
        list[dict]: 최근 200개 실행 (범위 카운터, 진행 중이면 진행 상황)
    """
    digest = scope_service.current_detection_digest(ctx)
    return [present_scan_run(job, digest, task_states=ctx.task_states) for job in ctx.repo.list_jobs(SCAN_JOB_HISTORY_LIMIT)]


def scan_run_page(ctx, *, limit=100, offset=0, active_only=False, connection_ids=None, recent_scans_only=False, findings_only=False, run_group=None, recent_failures_only=False, recent_only=False, q="", search_kinds=(), search_codes=(), states=(), services=()) -> dict:
    """
    스캔 실행 한 쪽 (진행 중인 것만 보거나 연결로 거를 수 있다)

    Args:
        ctx: AppContext
        limit: 쪽 크기 (기본 100)
        offset: 쪽 위치 (기본 0)
        active_only: True면 진행 중인 실행만
        connection_ids: 이 연결들의 실행만 (없으면 모두)
        recent_scans_only: 최근 7일 동안 생성된 콘텐츠 검사만 목록에 표시
        recent_failures_only: 최근 7일 실패·일부 완료만 목록에 표시
        recent_only: 작업 종류나 상태와 관계없이 최근 7일 이력만 표시

    Returns:
        dict: 저장소가 준 쪽 정보에 items(실행의 공개 모양)를 덧씌운 것
    """
    page = ctx.repo.scan_run_page(limit=limit, offset=offset, active_only=active_only, connection_ids=connection_ids,
                                  recent_scans_only=recent_scans_only, findings_only=findings_only, run_group=run_group, recent_failures_only=recent_failures_only, recent_only=recent_only, q=q, search_kinds=search_kinds, search_codes=search_codes, states=states, services=services)
    digest = scope_service.current_detection_digest(ctx)
    return {**page, "items": [present_scan_run(job, digest, task_states=ctx.task_states) for job in page["items"]]}


def get_scan_run(ctx, job_id) -> dict:
    """
    스캔 실행 하나와 그 수집 일정, GitHub Enterprise 내보내기 상태

    Args:
        ctx: AppContext
        job_id: 작업 UUID

    Returns:
        dict: 실행의 공개 모양 + schedule + enterprise_export, 없으면 404(SCAN_RUN_NOT_FOUND)
    """
    from cremore.engine.coverage.github_export_store import job_state
    from cremore.engine.operations.job_schedule_engine import for_job

    repo = ctx.repo
    job = repo.get_job(job_id)
    if job is None:
        upload = repo.customer_run(job_id)
        if upload is None:
            raise ServiceError(FailureReason.NOT_FOUND, "SCAN_RUN_NOT_FOUND")
        return present_scan_run(upload)
    return {**present_scan_run(job, scope_service.current_detection_digest(ctx), task_states=ctx.task_states),
            "schedule": for_job(repo, ctx.settings, job), "enterprise_export": job_state(repo, job)}


def create_scan_run(ctx, body: dict, actor: str) -> dict:
    """
    실행할 수 있고 만료되지 않은 계획으로 실행 하나 시작 (같은 계획이면 처음 만든 실행)

    그 범위의 이력 검사(다른 브랜치·태그·예전 버전)도 정기 차례를 기다리지 않는다: 이 실행이 끝나면 작업자가 바로 넣는다
    (task_finalization_service). 진행 중인 다른 실행(일정 실행)이 이 요청에 답했으면 그 실행은 끝나도 이력을 넣지 않으므로
    여기서 넣는다.

    Args:
        ctx: AppContext
        body: 화면이 보낸 {"plan_id", "profile_version", "mode"}
        actor: 시작한 사람

    Returns:
        dict: 실행의 공개 모양
    """
    plan = scope_service.scope_plan_or_404(ctx, (body or {}).get("plan_id"))
    if plan.trigger != "BASELINE":
        raise ServiceError(FailureReason.INVALID, "this plan is a finding rescan; start it through the finding")
    run = scope_service.start_run(ctx, plan, (body or {}).get("profile_version"), actor,
                                  (body or {}).get("mode", "BASELINE"))
    # Let the baseline finalizer queue history for other branches, tags and
    # older object versions so both scans do not compete for the same workers.
    if run.get("trigger") == "BASELINE":
        return run
    try:
        digest = scope_service.current_detection_digest(ctx)
        if digest:
            trigger_service.queue_history_now(ctx.repo, ctx.settings, digest, plan.profile_id,
                                              requested_by=str(actor_uuid(actor)))
    except Exception as exc:  # 못 넣어도 시작한 검사는 그대로 둔다(정기 이력이 잇는다)
        logger.warning("history scan with the manual run failed: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
    return run


def _scope_run_or_404(repo, run_id):
    job = repo.get_job(run_id)
    if job is None or job.kind != "scope":
        raise ServiceError(FailureReason.NOT_FOUND, "scan run not found")
    return job


def scan_run_coverage(repo, run_id) -> dict:
    """
    범위 실행이 관측한 카운터 (객체·바이트·요청·예산 중단)

    Args:
        repo: Repository
        run_id: 범위 실행(작업) UUID

    Returns:
        dict: 실행의 공개 모양, 범위 실행이 아니거나 없으면 404
    """
    job = _scope_run_or_404(repo, run_id)
    p = job.payload or {}
    return _scope.run_public(job, p.get("connection_kind", "source"), p.get("connection_id") or job.connection_id)


def cancel_scan_run(repo, run_id) -> dict:
    """
    범위 실행 중지 요청

    Args:
        repo: Repository
        run_id: 범위 실행(작업) UUID

    Returns:
        dict: 중지를 요청한 뒤 실행의 공개 모양, 범위 실행이 아니거나 없으면 404
    """
    job = _scope_run_or_404(repo, run_id)
    job = repo.request_job_cancel(job.id) or job
    p = job.payload or {}
    return _scope.run_public(job, p.get("connection_kind", "source"), p.get("connection_id") or job.connection_id)
