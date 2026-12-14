"""CloudTrail 최근·과거 수집을 승인과 작업 임대 안에서 이어 간다.

1. 연결 판·접근 승인·계약에 맞는 영속 진행 상태를 복원한다.
2. 요청 예약, 안전한 관측, 다음 페이지와 작업 진척을 같은 임대 트랜잭션에 저장한다.
3. 회차마다 실행기를 양보하고, 과거 수집 중에도 주기에 맞춰 최근 기록을 갱신한다.
4. 실행이 끝나면 원본 관측 복사 없이 수집 보고만 마감한다.
"""

from __future__ import annotations

import hashlib
import logging
from datetime import UTC, datetime, timedelta
from time import monotonic

from cremore.config import (
    AWS_CLOUDTRAIL_DEFER_SECONDS,
    AWS_CLOUDTRAIL_TURN_SECONDS,
    AWS_LOOKUP_EVENTS_INTERVAL_SECONDS,
    COVERAGE_RUN_LIFETIME,
)
from cremore.engine.aws import cloudtrail_trail_sync
from cremore.engine.aws.cloudtrail_history_sync import (
    collect_history_slice,
    initial_state,
    prepare_queries,
    read_ranges,
)
from cremore.engine.aws.scanner_identity_engine import is_login_required
from cremore.engine.coverage.cloudtrail_store import CloudTrailStore
from cremore.engine.coverage.coverage_model import Finish
from cremore.engine.coverage.coverage_store import CoverageStore
from cremore.engine.store.scan_store import ScanStore
from cremore.engine.store.task_store import LeaseLostError, TaskStore
from cremore.utils.logger import STACK_ONLY
from cremore.utils.time_format import utc

logger = logging.getLogger(__name__)


def _progress(state):
    """내부 cursor·신원 판을 제외하고 공개 진행 상태만 만든다."""
    completed = sum(bool(row["backfill"]["done"] and not row["backfill"]["failed"])
                    for row in state["regions"].values())
    read, unread = read_ranges(state)
    return {"provider": "aws_cloudtrail", "phase": "COLLECTING", "mode": state["mode"],
            "region": "", "regions_completed": completed, "regions_total": len(state["regions"]),
            "events_read": state["events_read"], "observations": state["observations"],
            "requests": state["requests"], "recent_ready": state["recent_ready"],
            "read_ranges": read, "unread_ranges": unread,
            "updated_at": datetime.now(UTC).isoformat()}


def run(spec, snapshot, task, context, *, tasks, client_factory, checkpoint, recheck, fingerprint_key, access_pin, s3_factory=None):
    """페이지를 즉시 반영하고 미완료 과거 이력은 같은 연결 상태에서 이어 읽는다.

    Args:
        spec: 승인된 연결의 Event History 명세.
        snapshot: 현재 부모 작업에 멱등하게 연결된 coverage 실행.
        task: 임대 토큰과 마지막 작업 checkpoint.
        context: 취소·임대 상실 뒤 쓰기를 막는 트랜잭션 생성기.
        tasks: 회차를 양보하는 작업 저장소.
        client_factory: 승인된 AWS 세션의 리전별 읽기 전용 클라이언트 생성 함수.
        checkpoint: 요청 전후의 임대·계정 승인·연결 판 검사.
        recheck: 저장 트랜잭션 안에서 계정 승인을 다시 확인하는 함수.
        fingerprint_key: 선택한 세션 토큰 대조용 설치 지문 키.
        access_pin: 현재 승인 신원을 고정한 문자열.

    Returns:
        None: 작업을 마감하거나 마지막 페이지를 저장하고 대기열로 돌려보낸다.
    """
    cid, rid = snapshot["connection_id"], snapshot["id"]
    try:
        checkpoint()
        with context() as repo:
            recheck(repo)
            store = CloudTrailStore(repo)
            saved = store.load(cid, snapshot["revision"], snapshot["contract"], access_pin)
            if saved is None:
                initial = initial_state(spec, utc(snapshot["started_at"]))
                initial.update(run_id=str(rid), run_sequence=snapshot["sequence"], request_id=str(snapshot["request_id"]))
                saved = store.initialize(cid, snapshot["revision"], snapshot["contract"], access_pin, initial)
        state = saved["state"]
        new_job = state.get("run_id") != str(rid)
        initial_requests = state["requests"]
        previous_charge = int((task.get("checkpoint") or {}).get("requests", 0))
        hybrid = spec.cloudtrail_source == "s3_history"
        prepare = cloudtrail_trail_sync.prepare if hybrid else prepare_queries
        prepare(state, spec, datetime.now(UTC), new_job=new_job)
        state.update(run_id=str(rid), run_sequence=snapshot["sequence"], request_id=str(snapshot["request_id"]))
        version, epoch = saved["version"], saved["epoch"]

        def save(items, current):
            """페이지와 cursor가 어긋나지 않게 저장하고 기존 PLAN 요청 집계를 유지한다."""
            nonlocal version
            with context() as repo:
                recheck(repo)
                committed = CloudTrailStore(repo).commit_page(cid, epoch, version, current, items)
                updated = committed["state"]
                TaskStore(repo).amend_checkpoint(task["id"], task["token"], {
                    "cloudtrail_run_id": str(rid), "cloudtrail_epoch": epoch,
                    "requests": previous_charge + updated["requests"] - initial_requests,
                    "collection_progress": _progress(updated)})
            version = committed["version"]
            current.clear()
            current.update(updated)

        save([], state)
        pacing = ScanStore(tasks.repo)

        def request_delay(region):
            """연결·프로세스가 달라도 같은 AWS 계정·리전은 하나의 호출 한도를 공유한다."""
            key = hashlib.sha256(f"cloudtrail:LookupEvents:{spec.account_id}:{region}".encode()).hexdigest()
            return pacing.request_delay(key, AWS_LOOKUP_EVENTS_INTERVAL_SECONDS)

        # 실행 유효 기간은 한 작업의 경계다. 연결 cursor는 다음 작업에도 남아 처음부터 읽지 않는다.
        expiring = (utc(snapshot["started_at"]) + COVERAGE_RUN_LIFETIME
                    <= datetime.now(UTC) + timedelta(seconds=AWS_CLOUDTRAIL_TURN_SECONDS))
        result = None
        if expiring:
            result = {"done": True, "status": "PARTIAL", "reasons": sorted(set(state["reasons"]) | {"BACKFILL_PENDING"})}
        elif hybrid:
            deadline = monotonic() + AWS_CLOUDTRAIL_TURN_SECONDS
            start_requests = state["requests"]
            while monotonic() < deadline and spec.max_requests - (state["requests"] - start_requests) >= 2:
                result = cloudtrail_trail_sync.collect_trail_page(spec, state, s3_factory, checkpoint=checkpoint,
                    save=save, fingerprint_key=fingerprint_key, request_budget=spec.max_requests - (state["requests"] - start_requests))
                if result is None:
                    break
            if result is None and (state["requests"] != start_requests
                                   or not all(row["trail_finished"] for row in state["regions"].values())):
                # 이번 차례에 S3를 읽었으면 Event History는 다음 차례의 요청·시간 예산으로 시작한다.
                result = {"done": False, "status": state["status"], "reasons": state["reasons"]}
        if result is None:
            result = collect_history_slice(spec, client_factory, state, checkpoint=checkpoint, save=save,
                                          fingerprint_key=fingerprint_key, request_delay=request_delay)
        if not result["done"]:
            tasks.defer(task["id"], task["token"], "CLOUDTRAIL_PAGINATION_PENDING",
                        delay_seconds=AWS_CLOUDTRAIL_DEFER_SECONDS)
            return
        checkpoint()
        with context() as repo:
            recheck(repo)
            # 관측은 색인에 이미 원자적으로 저장했다. 과거 전체를 실행별 배치에 다시 복사하지 않는다.
            outcome = CoverageStore(repo).finish(cid, rid, Finish(batch_count=0, item_count=0,
                status=result["status"], reasons=result["reasons"]), indexed_epoch=epoch)
            TaskStore(repo).finish(task["id"], task["token"], {
                "metadata_items": outcome["item_count"], "coverage_status": outcome["status"],
                "coverage_run_id": str(rid), "coverage_reasons": outcome["reasons"]})
    except Exception as exc:
        # 로그인 대기는 동일 작업을 재개한다. 확정한 페이지는 취소·실패 뒤에도 당시의 관측으로 남는다.
        # 도중에 연결 판이 바뀌었거나 연결이 꺼졌으면 대체됨(시작 확인과 같은 코드)
        from cremore.service.aws_inventory_service import superseded

        replaced = superseded(exc)
        if not is_login_required(exc):
            try:
                with context() as repo:
                    CoverageStore(repo).abort(cid, rid, replaced.code if replaced else "INVENTORY_INTERRUPTED")
            except LeaseLostError as error:
                logger.debug("CloudTrail 중단 시 작업 임대가 끝났습니다: %s", type(error).__name__,
                             exc_info=True, extra=STACK_ONLY)
        if replaced:
            raise replaced from None
        raise
