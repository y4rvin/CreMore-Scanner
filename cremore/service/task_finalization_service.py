"""완료한 task 결과를 합쳐 부모 실행을 닫는다.

1. 저장소가 한 배치의 후보를 잠그고 같은 트랜잭션을 제공한다.
2. 취소·실패·성공별 메타데이터·CloudTrail 실행과 부모 상태를 함께 마무리한다.
3. 요청 청구, 검사 공백, 원천 보고를 기존 순서대로 합친다.
"""
from __future__ import annotations

import logging
import re
import uuid

from cremore.config import TASK_FINALIZE_LIMIT
from cremore.engine.coverage import JOB_KIND as COVERAGE_JOB_KIND
from cremore.engine.coverage import METADATA_JOB_KIND
from cremore.engine.extraction.extraction_contract_engine import public_reasons
from cremore.engine.scanning.scope_engine import FAILURE_BASIS
from cremore.engine.source.source_contract_model import CONTENT_SCAN_KINDS
from cremore.engine.store.task_store import TaskStore
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

TERMINAL = ("SUCCEEDED", "FAILED", "CANCELLED")


def finalize_runs(repo, limit=TASK_FINALIZE_LIMIT, *, execution_role="mixed", settings=None, orchestrator=None):
    """완료 후보 배치를 원래 잠금·트랜잭션 범위 안에서 마무리한다.

    Args:
        repo: 저장소
        limit: 최대 부모 작업 수
        execution_role: 실행 역할
        settings: 작업자 설정(사람이 시작한 검사가 끝난 뒤 이력 검사를 넣을 때)
        orchestrator: 지금 탐지 정책 다이제스트를 주는 스캔 orchestrator(없으면 이력 검사를 넣지 않는다)

    Returns:
        int: 마무리한 부모 작업 수
    """
    with TaskStore(repo).finalization_batch(limit, execution_role=execution_role) as (bound, jobs):
        # 점검 실패는 연결도 잠근다. 여러 부모가 들어 있는 배치도 원장 복구와 같은 연결 순서를 지킨다.
        jobs = sorted(jobs, key=lambda job: (job.kind == "credential-check",
                      str(job.connection_id) if job.kind == "credential-check" else "", job.created_at, str(job.id)))
        done = [job for job in jobs if _finalize_job(bound, job)]
    _queue_contexts(repo, done)
    if orchestrator is not None:
        _queue_history(repo, settings, orchestrator, done)
    return len(done)


def _queue_history(repo, settings, orchestrator, jobs):
    """
    Queue history after a manual baseline succeeds or fails, skipping cancellations.

    Deferring history keeps it from competing with the baseline for workers.
    This runs outside the finalization transaction so a queue failure leaves
    the completed job intact. Scheduled history scans can pick up the work.
    """
    from cremore.service.trigger_service import queue_history_now

    for job in jobs:
        payload = job.payload or {}
        if job.kind != "scope" or payload.get("trigger") != "BASELINE" or not payload.get("profile_id"):
            continue
        current = repo.get_job(job.id)
        if current is None or current.status not in ("SUCCEEDED", "FAILED"):
            continue
        try:
            orchestrator.refresh_rules()
            queue_history_now(repo, settings, orchestrator.detection_policy_digest, payload["profile_id"],
                              requested_by=payload.get("requested_by"))
        except Exception as exc:  # 이력 넣기 실패는 검사 결과와 무관하다(종류만 남긴다)
            logger.warning("finalize_runs: history scan after the manual run not queued: %s", type(exc).__name__,
                           exc_info=True, extra=STACK_ONLY)


def _queue_contexts(repo, jobs):
    """
    사람이 시작한 범위 검사(지금 수집 — trigger BASELINE, 그것이 함께 넣은 이력 검사 — trigger HISTORY에 requested_by가
    사람)가 성공으로 끝났으면 그 연결 발견의 맥락(작성자 등)을 바로 넣는다. 정기 이력(requested_by "history")은 정리 차례에
    맡긴다(배치 트랜잭션 밖 — 실패해도 실행 마무리는 그대로다, 다음 정리 차례가 다시 넣는다)
    """
    from cremore.service import ownership_service

    for job in jobs:
        payload = job.payload or {}
        manual = payload.get("trigger") == "BASELINE" or (
            payload.get("trigger") == "HISTORY" and payload.get("requested_by") not in (None, "history"))
        if job.kind != "scope" or not manual or job.connection_id is None:
            continue
        current = repo.get_job(job.id)
        if current is None or current.status != "SUCCEEDED":
            continue
        try:
            ownership_service.queue_connection(repo, job.connection_id)
        except Exception as exc:  # 맥락 넣기 실패는 검사 결과와 무관하다(종류만 남긴다)
            logger.warning("finalize_runs: finding context not queued: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)


def _finalize_job(bound, job):
    """소속 task가 모두 끝난 작업을 상태별 흐름으로 보낸다.

    Args:
        bound: 배치 트랜잭션과 잠금을 공유하는 저장소.
        job: 종료 여부를 판정할 부모 실행.

    Returns:
        bool: 모든 task가 끝나 부모 상태를 확정했으면 True.
    """
    tasks = TaskStore(bound).list_for_run(job.id)
    if any(task["status"] not in TERMINAL for task in tasks):
        return False
    if job.status == "CANCELLING":
        _finish_cancelled(bound, job, tasks)
        return True
    if not tasks:
        return False
    if any(task["status"] != "SUCCEEDED" for task in tasks):
        _finish_failed(bound, job, tasks)
    else:
        _finish_succeeded(bound, job, tasks)
    return True


def _charged(task):
    """task에 청구된 요청 수: 결과의 수, 끝나지 못했으면 checkpoint가 예약한 수

    예: 검색 도중 멈춘 Notion 계획

    Args:
        task: 요청 청구 결과와 checkpoint를 가진 task 행.

    Returns:
        int: 결과 또는 checkpoint에서 확정한 요청 청구 수.
    """
    return int((task["result"] or {}).get("requests", (task["checkpoint"] or {}).get("requests", 0)))


def _finish_cancelled(bound, job, tasks):
    """부모와 소속 메타데이터·CloudTrail 실행의 상태를 같은 트랜잭션에서 확정한다.

    Args:
        bound: 배치 트랜잭션과 잠금을 공유하는 저장소.
        job: 종료 여부를 판정할 부모 실행.
        tasks: 부모 실행에 속한 task 행 목록.

    Returns:
        None: 수집 중단과 부모 취소 집계를 현재 트랜잭션에 저장한다.
    """
    closed = []
    if job.kind in (METADATA_JOB_KIND, COVERAGE_JOB_KIND):
        from cremore.engine.coverage.coverage_store import CoverageStore
        from cremore.engine.coverage.metadata_store import MetadataStore

        # 멈춘 수집의 열린 실행은 이 트랜잭션에서 함께 닫는다. 커밋된 것은 읽을 수 있지만 현재 근거는 아니다.
        # CloudTrail은 이미 커밋한 관측을 보존하고 실행 보고만 중단 상태로 닫는다.
        metadata = job.kind == METADATA_JOB_KIND
        store = MetadataStore(bound) if metadata else CoverageStore(bound)
        checkpoint_key = "metadata_run_id" if metadata else "cloudtrail_run_id"
        for task in tasks:
            rid = (task.get("checkpoint") or {}).get(checkpoint_key)
            if rid:
                store.abort(uuid.UUID(job.payload["coverage_connection_id"]), uuid.UUID(rid),
                            "METADATA_COLLECTION_STOPPED" if metadata else "CANCELLED")
                closed.append(rid)
    # 모든 task가 멈췄다: 자리는 이제야 푼다.
    results = [t["result"] or {} for t in tasks if t["kind"] != "PLAN" and t["status"] == "SUCCEEDED"]
    bound.finish_cancelled_job(job.id, {
        "objects": sum(int(r.get("objects", 0)) for r in results),
        "findings": sum(int(r.get("findings", 0)) for r in results),
        "tasks": len([t for t in tasks if t["kind"] != "PLAN"]),
        "requests": sum(_charged(t) for t in tasks),
        "stopped_reason": "CANCELLED", "source": "DURABLE_ROOT_TASKS",
        **({"coverage_run_ids": sorted(set(closed))} if closed else {})})


def _finish_failed(bound, job, tasks):
    """부모와 소속 메타데이터·CloudTrail 실행의 상태를 같은 트랜잭션에서 확정한다.

    Args:
        bound: 배치 트랜잭션과 잠금을 공유하는 저장소.
        job: 종료 여부를 판정할 부모 실행.
        tasks: 부모 실행에 속한 task 행 목록.

    Returns:
        None: 수집 중단 후 부모 실패 상태를 현재 트랜잭션에 저장한다.
    """
    closed = []
    reason = ("SOURCE_COORDINATE_UNAVAILABLE" if any(t.get("error") == "SOURCE_COORDINATE_UNAVAILABLE" for t in tasks)
              else "CHILD_TASK_FAILED")
    if job.kind == METADATA_JOB_KIND or (job.kind == COVERAGE_JOB_KIND and any(
            (task.get("checkpoint") or {}).get("cloudtrail_run_id") for task in tasks)):
        from cremore.engine.coverage.coverage_store import CoverageStore
        from cremore.engine.coverage.metadata_store import MetadataStore

        metadata = job.kind == METADATA_JOB_KIND
        store = MetadataStore(bound) if metadata else CoverageStore(bound)
        checkpoint_key = "metadata_run_id" if metadata else "cloudtrail_run_id"
        reason = next((t["error"] for t in tasks if t["status"] == "FAILED" and t["error"]),
                      "METADATA_COLLECTION_FAILED" if metadata else "AWS_INVENTORY_FAILED")
        # 죽은 worker는 수집의 예외 처리를 실행할 수 없다. checkpoint에 남은 그 실행만 끝난
        # 부모와 같은 트랜잭션에서 닫는다(abort는 여러 번 해도 같다).
        for task in tasks:
            rid = (task.get("checkpoint") or {}).get(checkpoint_key)
            if rid:
                store.abort(uuid.UUID(job.payload["coverage_connection_id"]), uuid.UUID(rid), reason)
                closed.append(rid)
    if closed:
        # 실패한 작업은 자기 coverage가 없다. 그것이 가리키는 닫힌 실행이 읽은 전부다.
        bound.complete_job(job.id, 0, 0, coverage={"coverage_run_ids": sorted(set(closed)),
                                                   "source": "DURABLE_ROOT_TASKS"})
    elif job.kind in CONTENT_SCAN_KINDS:
        # 루트 하나가 실패해도 끝난 루트가 읽고 찾은 것은 실행의 합계다(큰 실행의 요약이 "읽은 곳 0 · 찾은 노출 0"이었다)
        done = [t["result"] or {} for t in tasks if t["kind"] != "PLAN" and t["status"] == "SUCCEEDED"]
        failed_roots = sum(t["kind"] != "PLAN" and t["status"] == "FAILED" for t in tasks)
        counts = {k: sum(int(r.get(k, 0)) for r in done) for k in ("objects", "findings")}
        objects_failed = sum(int(r.get("failed", r.get("objects_failed", 0))) for r in done)
        bound.complete_job(job.id, counts["objects"], counts["findings"], objects_failed=objects_failed, coverage={
            **counts, "failed": objects_failed, "tasks": len(done) + failed_roots, "source": "DURABLE_ROOT_TASKS",
            "roots_failed": failed_roots + sum(int(r.get("roots_failed", 0)) for r in done),
            "requests": sum(_charged(t) for t in tasks)})
    if job.kind == "credential-check":
        bound.fail_credential_check(job, reason)
    else:
        bound.fail_job(job.id, reason)


def _finish_succeeded(bound, job, tasks):
    """부모와 소속 metadata 실행의 상태를 같은 트랜잭션에서 확정한다.

    Args:
        bound: 배치 트랜잭션과 잠금을 공유하는 저장소.
        job: 종료 여부를 판정할 부모 실행.
        tasks: 부모 실행에 속한 task 행 목록.

    Returns:
        None: task 집계를 저장하고 수집 자체 실패가 있으면 부모도 실패로 확정한다.
    """
    results = [t["result"] or {} for t in tasks if t["kind"] != "PLAN" or job.kind == COVERAGE_JOB_KIND]
    coverage = {k: sum(int(r.get(k, 0)) for r in results) for k in
                ("objects", "findings", "failed", "skipped", "skipped_archived", "skipped_submodules", "skipped_unchanged", "skipped_unsupported", "skipped_media", "skipped_oversize", "roots_failed", "requests", "bytes", "reused",
                 "partially_inspected", "inspection_gaps")}
    # 계획 자신의 요청(Notion 실행의 검색)도 실행의 요청이다.
    coverage["requests"] += sum(_charged(t) for t in tasks if t["kind"] == "PLAN")
    if any(r.get("inspection_gaps_overflow") for r in results):
        coverage["inspection_gaps_overflow"] = True  # 빈틈이 센 수보다 많다
    coverage["failed"] = sum(int(r.get("failed", r.get("objects_failed", 0))) for r in results)
    # 예전 방식으로 센 루트가 하나라도 있으면 합계 전체가 예전 방식이다.
    if results and all(r.get("failure_basis") == FAILURE_BASIS for r in results):
        coverage["failure_basis"] = FAILURE_BASIS
    # 모든 루트가 같은 정책으로 검사했을 때만 실행에 그 정책을 남긴다.
    for key in ("detection_policy_digest", "engine_name", "engine_version"):
        values = {r.get(key) for r in results}
        if len(values) == 1 and None not in values:
            coverage[key] = values.pop()
    timing_keys = {k for r in results for k in r.get("timings", {})}
    coverage["timings"] = {k: sum(float(r.get("timings", {}).get(k, 0)) for r in results) for k in timing_keys}
    extraction_keys = {k for r in results for k in r.get("extraction_reasons", {})}
    coverage["extraction_reasons"] = {
        k: sum(int(r.get("extraction_reasons", {}).get(k, 0)) for r in results)
        for k in extraction_keys
    }
    # 권한·기능이 없어 건너뛴 것(실패가 아니다): 루트마다의 사유별 수를 합친다
    unread_keys = {k for r in results for k in r.get("unread_reasons") or {}}
    if unread_keys:
        coverage["unread_reasons"] = {k: sum(int((r.get("unread_reasons") or {}).get(k, 0)) for r in results)
                                      for k in sorted(unread_keys)}
    # Notion 첨부의 차단 사유와 안전한 호스트 이름을 루트 task에서 부모 실행까지 보존한다.
    failure_reasons: dict[str, int] = {}
    blocked_hosts: set[str] = set()
    for result in results:
        for code, count in public_reasons(result.get("failure_reasons")).items():
            if code in failure_reasons or len(failure_reasons) < 64:
                failure_reasons[code] = min(2**53 - 1, failure_reasons.get(code, 0) + count)
        hosts = result.get("blocked_attachment_hosts")
        if isinstance(hosts, list):
            blocked_hosts.update(host for host in hosts[:8] if isinstance(host, str) and
                                 re.fullmatch(r"[a-z0-9.-]{1,253}", host))
    if failure_reasons:
        coverage["failure_reasons"] = dict(sorted(failure_reasons.items()))
    if blocked_hosts:
        coverage["blocked_attachment_hosts"] = sorted(blocked_hosts)[:8]
    reasons = sorted({str(r["stopped_reason"]) for r in results if r.get("stopped_reason")})
    coverage.update(tasks=len(results), source="DURABLE_ROOT_TASKS", count_basis="COMMITTED_OBJECT_ATTEMPTS",
                    stopped_reason=",".join(reasons) if reasons else None)
    if any(r.get("root_coverage_complete") is False for r in results):
        coverage["root_coverage_complete"] = False
    if any(r.get("history_commit_gone") for r in results):
        coverage["history_commit_gone"] = True  # 다시 읽으려던 예전 커밋이 브랜치에서 사라졌다
    scopes = [r["history_scope"] for r in results if isinstance(r.get("history_scope"), dict)]
    if scopes:  # 이력 검사가 걸은 범위: 루트마다의 브랜치·태그 수를 더하고, 하나라도 상한을 넘어 뺀 ref가 있거나 승인한 브랜치·커밋
        # 하나만 걸었으면 그렇다고 남긴다(모든 브랜치와 태그라고 하지 않게)
        coverage["history_scope"] = {"branches": sum(int(s.get("branches") or 0) for s in scopes),
                                     "tags": sum(int(s.get("tags") or 0) for s in scopes),
                                     "refs_over_limit": any(bool(s.get("refs_over_limit")) for s in scopes),
                                     "selected": any(bool(s.get("selected")) for s in scopes)}
    bases = sorted({r["coverage_basis"] for r in results if r.get("coverage_basis")})
    if bases:
        coverage["coverage_basis"] = bases[0] if len(bases) == 1 else "MIXED"
    if any("metadata_items" in r for r in results):
        coverage.update(metadata_items=sum(int(r.get("metadata_items", 0)) for r in results),
                        coverage_run_ids=sorted({r["coverage_run_id"] for r in results if r.get("coverage_run_id")}),
                        source_reports=[report for r in results for report in r.get("source_reports", [])],
                        source_reports_total=sum(r.get("source_reports_total", 0) for r in results),
                        source_reports_truncated=any(r.get("source_reports_truncated", False) for r in results),
                        coverage_status=("FAILED" if any(r.get("coverage_status") == "FAILED" for r in results) else
                                         "COMPLETE" if all(r.get("coverage_status") == "COMPLETE" for r in results) else "PARTIAL"),
                        coverage_reasons=sorted({str(x) for r in results for x in r.get("coverage_reasons") or []}),
                        count_basis="COMMITTED_METADATA_RECORDS")
    bound.complete_job(job.id, coverage["objects"], coverage["findings"],
                       objects_failed=coverage["failed"], coverage=coverage)
    if coverage.get("coverage_status") == "FAILED":
        bound.fail_job(job.id, "METADATA_COLLECTION_FAILED")
