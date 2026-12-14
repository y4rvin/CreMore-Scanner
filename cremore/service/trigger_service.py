"""
관리자가 승인한 기존 범위의 현재 상태 트리거 (작업자가 폴링한다)

1. 이어 읽기(poll_resumable): 예산으로 멈춘 S3·Subversion 범위를 저장된 커서에서 잇는다
2. 일정(poll_schedules): 전체·변경분 주기의 열린 슬롯마다 실행을 넣는다(다른 전체 범위 실행이 답하면 합친다)
3. 정책 스윕(poll_policy_sweeps): 탐지 규칙이 바뀌면 이미 스캔했고 아직 승인된 루트만 다시 읽는다
4. 이력(poll_history): 지금 내용을 스캔한 저장소의 예전 커밋·버킷의 예전 객체 버전을 루트마다 조금씩 읽는다
   사람이 시작한 검사가 끝나면 그 범위의 이력도 차례를 기다리지 않고 바로 넣는다(queue_history_now)
5. 대기열(poll_sqs·poll_queue): 관리자가 연결한 전용 대기열의 메시지를 이벤트 실행으로 넣는다
6. 오래된 수령 기록 정리(cleanup_trigger_receipts)

일정과 변경 피드는 관리자가 끄기 전까지, 대기열은 켜고 연결했을 때 돈다. 스위치와 연결은 시작할 때 잡지 않고
회차마다 읽으므로(cremore/engine/scanning/trigger_setting_store.py) 바꾸면 도는 작업자에 바로 닿는다.

이벤트는 범위를 주거나 인프라를 만들거나 객체 삭제를 증명하지 않는다. 저장소가 수령 기록·바뀌지 않는 계획·부모
작업을 원자적으로 저장한다. 명시적으로 확인한 전용 대기열(SQS)만 읽고, 메시지는 그것이 만든 작업이 모두 저장된 뒤에
확인한다. 다른 실행이 스캔 중이어도 실행은 모두 대기열에 넣는다: 서로 다른 연결의 실행은 나란히 돌고, 한 연결의 변경
이벤트 실행은 스윕 옆에서 돈다(cremore.engine.store.repository.job_lane).
"""

from __future__ import annotations

import copy
import json
import logging
import uuid
from datetime import datetime, timedelta
from urllib.parse import unquote_plus

from cremore.config import (
    TRIGGER_HISTORY_BATCH_SIZE,
    TRIGGER_HISTORY_CONTINUE_AFTER,
    TRIGGER_HISTORY_INTERVAL,
    TRIGGER_HISTORY_ROOTS_PER_RUN,
    TRIGGER_POLICY_SWEEP_BATCH_SIZE,
    TRIGGER_QUEUE_BATCH_SIZE,
    TRIGGER_RECEIPT_PRUNE_BATCH_SIZE,
    TRIGGER_RECEIPT_RETENTION,
    TRIGGER_RESUMABLE_BATCH_SIZE,
)
from cremore.config import TRIGGER_REFUSAL_SECONDS as REFUSAL_SECONDS
from cremore.engine.model.domain_model import ScanJob
from cremore.engine.scanning import key_range_store as key_ranges
from cremore.engine.scanning import scope_engine as scope
from cremore.engine.scanning import trigger_setting_store as trigger_settings
from cremore.engine.scanning.root_state_engine import resumable_type
from cremore.engine.scanning.sqs_trigger_engine import SqsTriggerEngine
from cremore.engine.scanning.trigger_plan_engine import (
    MAX_EVENT_RECORDS,
    as_utc,
    prepare_trigger_plan,
    receipt_digest,
    slot_states,
)
from cremore.engine.source.source_contract_model import S3_LIKE_RESOURCE_TYPES
from cremore.engine.source.source_registry_engine import BY_RESOURCE_TYPE
from cremore.engine.store.repository import job_lane
from cremore.service.trigger_event_service import enqueue_event
from cremore.utils.failure import FailureReason
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

# 대기열 메시지 본문의 크기 상한
MAX_EVENT_BYTES = 128 << 10
# 슬롯에 답하는 전체 범위 실행의 모드: 전체 읽기(BASELINE·RECONCILE)는 DELTA도 덮는다
_COVERING = {"DELTA": ("DELTA", "RECONCILE", "BASELINE"), "RECONCILE": ("RECONCILE", "BASELINE")}
# 계획이 거절된 범위 -> 다시 계획하지 않을 시각 (프로세스 메모리에만 둔다, TRIGGER_REFUSAL_SECONDS)
_refused: dict[tuple, datetime] = {}
# 변경으로 보는 S3 쓰기 API (CloudTrail 이벤트)
# 이력 검사를 하는 리소스 종류 -> 다 따라잡은 뒤 다시 보는 간격 (콘텐츠 소스 모듈의 HISTORY_INTERVAL)
HISTORY_RESOURCE_TYPES = {kind: module.HISTORY_INTERVAL for kind, module in BY_RESOURCE_TYPE.items()
                          if getattr(module, "HISTORY_INTERVAL", None)}
# 이력이 밀려 있을 때 다음 실행까지 쉬는 간격(소스 모듈의 HISTORY_CONTINUE_AFTER, 없으면 설치 상수)
HISTORY_CONTINUE = {kind: getattr(BY_RESOURCE_TYPE[kind], "HISTORY_CONTINUE_AFTER", TRIGGER_HISTORY_CONTINUE_AFTER)
                    for kind in HISTORY_RESOURCE_TYPES}
_S3_WRITES = {"PutObject", "CopyObject", "CompleteMultipartUpload", "DeleteObject", "DeleteObjects",
              "RestoreObject", "PutObjectTagging", "DeleteObjectTagging", "PutObjectAcl"}


def _has_resumable_progress(repo, job):
    """자동 이어 읽기는 커밋되고 나아간 커서(이어 읽기를 지원하는 소스 — S3·Subversion)가 있을 때만 된다 (나머지 루트는
    깨끗이 끝났어야 한다)"""
    from cremore.engine.store.scan_store import ScanStore
    from cremore.engine.store.task_store import TaskStore

    payload = job.payload or {}
    if (payload.get("trigger") in {"EVENT", "RESCAN", "POLICY_SWEEP"}
            or payload.get("mode", "BASELINE") not in {"BASELINE", "DELTA", "RECONCILE"}):
        return False
    # 실행 계획이 나눈 것과 같게(키 구간 경계는 작업자가 그 실행의 계획 단계에서 정해 둔다)
    roots = scope.split_roots(key_ranges.attach(repo, job.connection_id, payload.get("roots") or []))
    if not roots or any(not resumable_type(r["resource_type"]) or "exact_keys" in r or "exact_paths" in r
                        for r in roots):
        return False
    expected = {scope.root_identity(job.connection_id, root) for root in roots}
    tasks = [task for task in TaskStore(repo).list_for_run(job.id) if task["kind"] != "PLAN"]
    if {task["root_id"] for task in tasks} != expected:
        return False
    stopped = False
    store = ScanStore(repo)
    for task in tasks:
        result = task.get("result") or {}
        if task["status"] != "SUCCEEDED":
            return False
        if not str(result.get("stopped_reason") or "").startswith("BUDGET_"):
            if (result.get("stopped_reason") or result.get("failed") or result.get("skipped")
                    or result.get("root_coverage_complete") is False):
                return False
            continue
        stopped = True
        checkpoint = task.get("checkpoint") or {}
        reached, start = checkpoint.get("last_key"), checkpoint.get("resume_start")
        digest = checkpoint.get("detection_digest")
        state = store.root(task["root_id"])
        if (not isinstance(reached, str) or not isinstance(start, str) or reached <= start
                or not digest or state.get("resume_after") != reached
                or state.get("resume_detection_digest") != digest
                or checkpoint.get("retry_overflow") or state.get("retry_overflow")):
            return False
    return stopped


def poll_resumable(repo, settings, *, now=None, limit=TRIGGER_RESUMABLE_BATCH_SIZE):
    """
    예산으로 멈춘 승인된 S3·Subversion 범위를 저장된 진행에서 잇는다

    이벤트·정확한 다시 스캔·인벤토리와 다른 SaaS·클라우드에는 지원하는 순회 체크포인트가 없다. 그 부분 결과는 운영자가 보고
    알맞은 범위·예산으로 새 스캔을 시작하도록 남긴다. 커서가 없거나 나아가지 않으면 똑같은 실행이 끝없이 이어지면 안 된다.

    멈춘 실행 하나에 이어 읽기 하나다: 수령 기록이 그 실행의 ID라, 동시에 폴링하는 복제본이나 두 번 도는 같은 폴링도
    한 번만 넣는다. 이어 읽기가 다시 멈추면 다음 것을 넣고, 예산으로 멈추지 않고 끝난 실행이 사슬을 끝낸다.

    Args:
        repo: Repository
        settings: 설정
        now: 지금 시각
        limit: 살펴볼 최근 작업 수

    Returns:
        dict: {"enqueued": 넣은 수, "skipped": 건너뛴 수}
    """

    now = as_utc(now)
    result = {"enqueued": 0, "skipped": 0}
    seen: set[str] = set()
    for job in repo.list_jobs(limit):
        payload = job.payload or {}
        # 변경 이벤트 실행은 스윕 옆에서 바뀐 것만 읽고 범위의 나머지는 읽지 않으므로 스윕의 이어 읽기를 대신하지 않는다.
        # 이력 검사도 지금 내용을 읽지 않는다
        if job.kind != "scope" or job_lane(job.kind, payload) == "event" or payload.get("mode") == "HISTORY":
            continue
        profile_id = str(payload.get("profile_id") or "")
        # list_jobs는 최신순이라 프로필마다 처음 보는 스윕이 가장 최근 것이다. 그 결과가 무엇이든 그것으로 정한다: 최근
        # 스윕이 깨끗이 끝났거나 실패했거나 아직 도는 프로필은 이을 것이 없고, 그보다 뒤를 읽으면 더 새 실행이 이미
        # 대신한 실행을 잇게 된다
        if not profile_id or profile_id in seen:
            continue
        seen.add(profile_id)
        if job.status != "SUCCEEDED":
            continue
        coverage = job.coverage or {}
        if not str(coverage.get("stopped_reason") or "").startswith("BUDGET_"):
            continue
        if not _has_resumable_progress(repo, job):
            result["skipped"] += 1
            continue
        try:
            profile, plan, target, base, source = prepare_trigger_plan(
                repo, settings, profile_id, "RESUME", now=now)
            try:
                previous_id = uuid.UUID(str(payload.get("plan_id") or ""))
            except ValueError:
                raise scope.ScopeError("SCOPE_PLAN_STALE", reason=FailureReason.CONFLICT) from None
            previous = repo.get_plan(previous_id)
            if previous is None:
                raise scope.ScopeError("SCOPE_PLAN_STALE", reason=FailureReason.CONFLICT)
            # 새 승인이나 바뀐 자격증명은 루트 ID가 같아도 대신된 실행의 진행을 다시 쓸 허락이 아니다
            scope.validate_execution(previous, profile, target, now=now)
            # 이어 읽기는 그 실행을 잇는 것이지 다른 종류의 스캔이 되지 않는다. prepare_trigger_plan은 설치의 확인 설정을
            # 따르게 하지만, 사람이 확인을 끄고 요청한 실행의 나머지가 조용히 확인하게 되면 안 된다. 모드도 같은 이유로
            # 이어받는다. 반쯤 읽은 BASELINE을 DELTA로 이으면 읽은 적 없는 객체를 "바뀌지 않음"으로 건너뛴다
            plan.verify = payload.get("verify")
            run = scope.run_payload(plan, profile, base, source)
            run.update(mode=payload.get("mode") or "BASELINE", requested_by="resume")
            if "reconcile_if_older_than_seconds" in payload:
                run["reconcile_if_older_than_seconds"] = payload["reconcile_if_older_than_seconds"]
            _job, created = repo.enqueue_triggered_scope(
                plan, ScanJob(kind="scope", connection_id=profile.connection_id, payload=run),
                receipt_digest("resume", str(job.id)),
            )
            result["enqueued" if created else "skipped"] += 1
        except scope.ScopeError:
            logger.debug("poll_resumable: handled with a fallback", exc_info=True, extra=STACK_ONLY)
            result["skipped"] += 1
    return result


def poll_schedules(repo, settings, *, now=None):
    """
    상한이 있는 일정 폴링 한 회차 (DB의 슬롯 수령 기록이 복제본 사이에서 멱등하게 한다)

    전체 주기와 변경분 주기는 따로다. 자기 전체 스캔 주기가 없는 범위는 설치 기본값(관리자가 바꾸지 않았으면 매일)을
    따른다. 멈춰 있던 동안의 지난 슬롯은 되풀이하지 않는다: 지금의 전체 스캔이 고른 범위를 지금 본다. 변경분 슬롯의 전체
    스캔은 그 변경분 요청을 덮는다. 슬롯은 그것을 덮으면서 아직 대기 중이거나 슬롯 뒤에 시작한 이 승인의 전체 범위
    실행(예약 실행이나 관리자가 범위를 저장하며 시작한 첫 스캔)이 답한다(수령 기록이 그 실행을 가리킨다). 그 실행이
    취소되거나 실패하면 슬롯이 다시 열린다(slot_states). 전체 스캔 슬롯은 시작 시각에 범위의 분산(full_scan_offset)을
    더한 때가 기한이고, 그 전에는 아니다.

    Args:
        repo: Repository
        settings: 설정
        now: 지금 시각

    Returns:
        dict: {"enqueued", "skipped", "coalesced"(다른 실행이 답한 슬롯 수)}
    """
    result = {"enqueued": 0, "skipped": 0, "coalesced": 0}
    now = as_utc(now)
    cadence = trigger_settings.FULL_SCAN_DEFAULT, trigger_settings.FULL_SCAN_START
    for key in [key for key, until in _refused.items() if until <= now]:
        _refused.pop(key, None)
    for candidate in repo.list_scheduled_profiles(cadence[0]):
        if candidate.state != "READY" or not candidate.approved_at or not candidate.approved_by:
            result["skipped"] += 1  # prepare_trigger_plan이 거절할 것이다. 승인되기 전에는 기한이 오지 않는다
            continue
        refusal = None
        try:
            # 목록 행으로 열린 슬롯이 있는지 본다. 열린 슬롯만 계획 비용을 낸다
            # 한계: 폴링마다 슬롯 하나에 수령 기록 조회 하나. 범위가 수천 개가 되면 IN 쿼리 하나로 묶는다
            slots = slot_states(repo, candidate, now, cadence)
            # 승인 시각도 넣는다: 벽시계 한 눈금 안의 재승인은 updated_at을 그대로 둔다
            refusal = (str(candidate.id), candidate.version, candidate.auth_revision, str(candidate.updated_at),
                       str(candidate.approved_at), tuple(slot.receipt for slot in slots if not slot.answered))
            if not refusal[-1] or refusal in _refused:
                result["skipped"] += len(slots)
                continue
            try:
                profile, plan, _target, base, source = prepare_trigger_plan(
                    repo, settings, candidate.id, "SCHEDULE", now=now)
            except scope.ScopeError as error:
                # 운영자에게는 운영 상태·연동 줄이 알린다(인증이 바뀌어 다시 승인할 범위 — health_service.scope_review). 로그는
                # 거절을 기억하는 동안(REFUSAL_SECONDS) 범위마다 한 줄
                logger.info("poll_schedules: scope %s not run: %s", candidate.id, error.code)
                _refused[refusal] = now + timedelta(seconds=REFUSAL_SECONDS)
                result["skipped"] += 1
                continue
            for slot in slot_states(repo, profile, now, cadence):
                if slot.answered:
                    result["skipped"] += 1
                elif repo.coalesce_scheduled_scope(slot.receipt, profile, plan.auth_revision, _COVERING[slot.mode],
                                                   slot.begins, slot.replaces) is not None:
                    result["coalesced"] += 1
                else:
                    run_plan = plan.model_copy(update={"id": uuid.uuid4()})
                    payload = scope.run_payload(run_plan, profile, base, source)
                    # slot_receipt는 이 실행이 이 슬롯의 것임을 표시한다: 어떻게 끝나든 슬롯을 쓴다
                    payload.update(mode=slot.mode, requested_by="schedule", schedule_kind=slot.kind,
                                   slot_receipt=slot.receipt)
                    _job, created = repo.enqueue_triggered_scope(
                        run_plan, ScanJob(kind="scope", connection_id=profile.connection_id, payload=payload),
                        slot.receipt, slot.replaces)
                    result["enqueued" if created else "skipped"] += 1
        except Exception as exc:  # 망가진 범위 하나(잘못된 카탈로그 항목)가 나머지를 멈추지 않는다
            logger.warning("scheduled scan of scope %s failed: %s", candidate.id, type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            if refusal is not None:  # 5초마다 다시 하지 않는다: 열린 슬롯은 거절된 계획처럼 기다리고 쓰지 않는다
                _refused[refusal] = now + timedelta(seconds=REFUSAL_SECONDS)
            result["skipped"] += 1
    return result


def poll_policy_sweeps(repo, settings, orchestrator, *, cursor=None, limit=TRIGGER_POLICY_SWEEP_BATCH_SIZE, now=None):
    """
    규칙이 바뀐 뒤 이미 스캔했고 아직 승인된 루트만 다시 스윕한다

    호출자가 상한이 있는 폴링 회차 사이에 next_cursor를 넘긴다. 운영자가 탐지기를 바꿨다는 이유만으로 새 루트가 첫
    기준 스캔을 받지는 않는다.

    Args:
        repo: Repository
        settings: 설정
        orchestrator: 스캔 orchestrator (지금 탐지 정책 다이제스트)
        cursor: 이전 회차의 next_cursor
        limit: 한 회차의 범위 프로필 수 (1~100)
        now: 지금 시각

    Returns:
        dict: {"enqueued", "skipped", "next_cursor"}
    """
    from cremore.engine.store.scan_store import ScanStore

    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= TRIGGER_POLICY_SWEEP_BATCH_SIZE:
        raise ValueError("POLICY_SWEEP_PAGE_LIMIT")
    profiles, next_cursor = repo.list_scope_profiles_page(cursor=cursor, limit=limit)
    now, digest = as_utc(now), orchestrator.detection_policy_digest
    store = ScanStore(repo)
    result = {"enqueued": 0, "skipped": 0, "next_cursor": next_cursor}
    for candidate in profiles:
        try:
            profile, plan, _target, base, source = prepare_trigger_plan(
                repo, settings, candidate.id, "POLICY_SWEEP", now=now)
            # 키 구간으로 나눈 버킷 전체는 조각마다 진행 상태가 있다(루트 수 상한 없음 — 진행 상태는 묶어 읽는다)
            roots = scope.split_roots(key_ranges.attach(repo, profile.connection_id, plan.roots))
            identities = [scope.root_identity(profile.connection_id, root) for root in roots]
            states = store.roots(identities)
            changed = [root for root, identity in zip(roots, identities)
                       if states.get(identity, {}).get("watermark")
                       and states[identity].get("detection_digest")
                       and states[identity]["detection_digest"] != digest]
            if not changed:
                result["skipped"] += 1
                continue
            scope.narrow(plan, changed)
            selected = {root["resource_id"] for root in changed}
            plan.known_count = len(selected)
            plan.policy_digest = scope.policy_digest(profile, plan.catalog_snapshot_id, plan.auth_revision,
                                                      {"sweep_roots": changed, "detection_digest": digest})
            payload = scope.run_payload(plan, profile, base, source)
            payload.update(mode="POLICY_SWEEP", requested_by="policy-sweep")
            _job, created = repo.enqueue_triggered_scope(
                plan, ScanJob(kind="scope", connection_id=profile.connection_id, payload=payload),
                receipt_digest("policy", str(profile.id), profile.version, digest),
            )
            result["enqueued" if created else "skipped"] += 1
        except scope.ScopeError:
            logger.debug("poll_policy_sweeps: handled with a fallback", exc_info=True, extra=STACK_ONLY)
            result["skipped"] += 1
    return result


def _history_due(state, digest, now, interval=TRIGGER_HISTORY_INTERVAL, continue_after=TRIGGER_HISTORY_CONTINUE_AFTER):
    """
    루트의 이력 검사 차례인지 (지금 내용을 한 번 이상 끝까지 읽은 루트만)

    진행을 남기지 못한 시도 뒤에는 한 주기를 기다리고, 따라잡지 못했으면 continue_after 뒤에 잇고(Subversion은 쉬지 않는다),
    따라잡았으면 한 주기마다 새 이력을 본다(interval: GitHub는 새 커밋만 읽어 짧고, S3는 처음부터 다시 나열해 길다).
    """
    if not state.get("watermark"):
        return False
    saved = state.get("history") or {}
    finished = scope.parse_stamp(saved.get("finished_at")) if saved.get("detection_digest") == digest else None
    attempted = scope.parse_stamp(state.get("history_attempted_at"))
    if attempted and (finished is None or attempted > finished):
        return now - attempted >= TRIGGER_HISTORY_INTERVAL
    if finished is None:
        return True
    return now - finished >= (interval if saved.get("caught_up") else continue_after)


def poll_history(repo, settings, orchestrator, *, cursor=None, limit=TRIGGER_HISTORY_BATCH_SIZE, now=None):
    """
    지금 내용을 스캔한 승인 루트의 이력(예전 커밋·예전 객체 버전)을 조금씩 읽는 실행을 넣는다

    지운 파일·예전 판에만 남은 자격증명도 노출이다. 이력은 크므로 루트마다 자기 진행(루트 상태의 history)에서 실행마다
    정해진 양만 읽고, 새 승인 없이 승인된 루트만 읽는다(정책 스윕과 같은 부분 집합 실행).

    Args:
        repo: Repository
        settings: 설정
        orchestrator: 스캔 orchestrator (지금 탐지 정책 다이제스트)
        cursor: 이전 회차의 next_cursor
        limit: 한 회차의 범위 프로필 수
        now: 지금 시각

    Returns:
        dict: {"enqueued", "skipped", "next_cursor"}
    """
    profiles, next_cursor = repo.list_scope_profiles_page(cursor=cursor, limit=limit)
    now, digest = as_utc(now), orchestrator.detection_policy_digest
    result = {"enqueued": 0, "skipped": 0, "next_cursor": next_cursor}
    for candidate in profiles:
        try:
            # 이력 실행은 자기 자리(lane history:<번호>)에서 작업자 검사 실행기 수만큼 나란히 돈다: 큰 저장소가 든 실행 하나가 끝나길
            # 기다리지 않고, 도는 실행들이 쥔 루트를 빼고 빈 자리마다 다음 묶음을 넣는다(한 회차에 빈 자리 수만큼 — 작은 저장소 묶음은
            # 몇 초에 끝나 회차마다 하나만 넣으면 실행기가 거의 논다). 자리가 다 찼으면 더 넣지 않는다(밀린 연결에 쌓이지 않게)
            # 전체 범위 검사(첫 검사·다시 수집)가 도는 동안은 이력을 넣지 않는다: 이력이 같은 실행기·SaaS 요청 간격을 나눠 써
            # 검사가 늦어진다. 검사가 끝나면 마무리가 이력을 바로 넣는다(finalize_runs → _queue_history)
            if repo.active_scope_runs(candidate.connection_id, str(candidate.id), candidate.version):
                result["skipped"] += 1
                continue
            active = list(repo.active_scope_runs(candidate.connection_id, str(candidate.id), candidate.version, ("HISTORY",)) or [])
            slots = _history_slots(settings)
            lanes = {str((job.payload or {}).get("history_lane") or "history:0") for job in active}
            free = [f"history:{k}" for k in range(slots) if f"history:{k}" not in lanes]
            if not free:
                result["skipped"] += 1
                continue
            prepared, roots = _history_roots(repo, settings, candidate.id, now)
            connection = prepared[0].connection_id
            busy = {scope.root_identity(connection, root) for job in active for root in (job.payload or {}).get("roots") or []}
            due = sorted(((state, root) for state, root in roots
                          if scope.root_identity(connection, root) not in busy
                          and _history_due(state, digest, now, HISTORY_RESOURCE_TYPES[root["resource_type"]],
                                           HISTORY_CONTINUE[root["resource_type"]])),
                         key=_oldest_attempt)[:TRIGGER_HISTORY_ROOTS_PER_RUN * len(free)]
            if not due:
                result["skipped"] += 1
                continue
            # 진행 없이 끝난 실행은 한 주기 뒤 다시 넣는다
            slot = int(now.timestamp()) // int(TRIGGER_HISTORY_INTERVAL.total_seconds())
            for k, lane in enumerate(free):
                batch = due[k * TRIGGER_HISTORY_ROOTS_PER_RUN:(k + 1) * TRIGGER_HISTORY_ROOTS_PER_RUN]
                if not batch:
                    break
                created = _enqueue_history(repo, _batch_plan(prepared, k), batch, digest, "history", slot, lane=lane)
                result["enqueued" if created else "skipped"] += 1
        except scope.ScopeError:
            logger.debug("poll_history: handled with a fallback", exc_info=True, extra=STACK_ONLY)
            result["skipped"] += 1
        except Exception as exc:  # 망가진 범위 하나가 나머지의 이력 검사를 멈추지 않는다
            logger.warning("history scan of scope %s failed: %s", candidate.id, type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            result["skipped"] += 1
    return result


def queue_history_now(repo, settings, digest, profile_id, *, requested_by, now=None):
    """
    사람이 시작한 검사(콘솔의 지금 수집·다시 실행)가 끝나면 그 범위의 이력 검사를 차례를 기다리지 않고 넣는다
    (task_finalization_service — 함께 넣으면 지금 파일 검사와 실행기를 나눠 써 둘 다 늦어진다)

    지금 파일 검사는 승인한 ref(기본은 기본 브랜치)만 읽어, 다른 브랜치·태그에 새로 올라온 커밋은 정기 이력 차례(따라잡은
    루트는 한 시간마다)까지 보이지 않았다. 이력은 루트마다 자기 진행에서 이어 읽으므로 이미 걸은 커밋·버전은 다시 읽지 않는다.
    기다리거나 도는 이력 실행이 있으면 넣지 않고, 지금 내용을 한 번도 끝까지 읽지 않은 루트는 정기 차례에 맡긴다. 루트가
    많으면 실행 하나의 루트 수 상한으로 나눠 넣는다(같은 연결의 실행이라 차례로 돈다).

    Args:
        repo: Repository
        settings: 설정
        digest: 지금 탐지 정책 다이제스트
        profile_id: 범위 프로필 ID
        requested_by: 검사를 시작한 사람(정기 이력의 "history"와 갈라, 끝나면 그 연결 발견의 맥락을 바로 채운다)
        now: 지금 시각

    Returns:
        int: 넣은 이력 실행 수
    """
    now = as_utc(now)
    prepared, roots = _history_roots(repo, settings, profile_id, now)
    profile, plan = prepared[:2]
    if repo.active_scope_runs(profile.connection_id, str(profile.id), profile.version, ("HISTORY",)):
        return 0
    due = sorted(((state, root) for state, root in roots if state.get("watermark")), key=_oldest_attempt)
    # 같은 사람이 곧바로 두 번 눌러도 하나만 넣는다(1분 칸)
    slot = int(now.timestamp()) // 60
    queued = 0
    # 묶음을 작업자 검사 실행기 수만큼의 자리에 나눠 둔다(같은 자리의 묶음은 차례로, 다른 자리끼리는 나란히 돈다)
    slots = _history_slots(settings)
    for n, start in enumerate(range(0, len(due), TRIGGER_HISTORY_ROOTS_PER_RUN)):
        chunk = plan.model_copy(deep=True, update={"id": uuid.uuid4()})
        queued += _enqueue_history(repo, (profile, chunk, *prepared[2:]), due[start:start + TRIGGER_HISTORY_ROOTS_PER_RUN],
                                   digest, "history-now", slot, requested_by, lane=f"history:{n % slots}")
    return queued


def _oldest_attempt(pair):
    """이력을 가장 오래 시도하지 않은 루트부터"""
    return str(pair[0].get("history_attempted_at") or "")


def _history_roots(repo, settings, profile_id, now):
    """
    범위의 이력 실행 계획과, 이력을 읽는 루트마다 (루트 상태, 루트)

    Returns:
        tuple: (prepare_trigger_plan의 (프로필, 계획, 연결 대상, 기본 payload, source), [(상태, 루트)])
    """
    from cremore.engine.store.scan_store import ScanStore

    prepared = prepare_trigger_plan(repo, settings, profile_id, "HISTORY", now=now)
    profile, plan = prepared[:2]
    roots = [root for root in scope.split_roots(plan.roots) if root["resource_type"] in HISTORY_RESOURCE_TYPES]
    identities = [scope.root_identity(profile.connection_id, root) for root in roots]
    states = ScanStore(repo).roots(identities)
    return prepared, [(states.get(i) or {}, root) for root, i in zip(roots, identities)]


def _history_slots(settings) -> int:
    """이력 실행 자리 수: 작업자 검사 실행기 수(CPU·메모리 자동 값)"""
    return max(1, int(getattr(settings, "effective_worker_concurrency", 1) or 1)) if settings is not None else 1


def _batch_plan(prepared, k):
    """한 회차의 k번째 묶음 계획: narrow는 계획의 루트·항목 목록을 새 목록으로 바꿔 끼우므로 얕은 사본이면 된다. 첫 묶음도
    사본이다(원래 계획을 그 자리에서 좁히면 다음 묶음의 사본에 자기 루트의 항목이 없어 실행 때 거절된다). 계획 ID는 묶음마다
    새로(아직 저장 전인 새 ID — 같은 ID면 두 번째 묶음 저장이 키 충돌로 거절된다)"""
    plan = copy.copy(prepared[1])
    if k:
        plan.id = uuid.uuid4()
    return (prepared[0], plan, *prepared[2:])


def _enqueue_history(repo, prepared, due, digest, label, slot, requested_by="history", *, lane="history:0"):
    """
    고른 루트(due: (상태, 루트))로 좁힌 이력 실행 하나를 영수증과 함께 넣는다

    복제본이 같은 칸에 넣어도 하나만 남는다. 영수증에 루트 신원도 넣는다: 아직 이력을 읽지 않은 다른 묶음은 진행 표지가
    모두 같아, 빼면 다음 묶음이 같은 칸에 막힌다.

    Returns:
        bool: 새로 넣었으면 True
    """
    profile, plan, _target, base, source = prepared
    scope.narrow(plan, [root for _state, root in due])
    plan.known_count = len(plan.roots)
    plan.policy_digest = scope.policy_digest(profile, plan.catalog_snapshot_id, plan.auth_revision,
                                              {"history_roots": plan.roots, "detection_digest": digest})
    payload = scope.run_payload(plan, profile, base, source)
    payload.update(mode="HISTORY", requested_by=requested_by, history_lane=lane)
    markers = [[scope.root_identity(profile.connection_id, root), state.get("history_attempted_at"),
                (state.get("history") or {}).get("finished_at")] for state, root in due]
    _job, created = repo.enqueue_triggered_scope(
        plan, ScanJob(kind="scope", connection_id=profile.connection_id, payload=payload),
        receipt_digest(label, str(profile.id), profile.version, digest, json.dumps(markers), slot),
    )
    return created


def cleanup_trigger_receipts(repo, *, now=None, limit=TRIGGER_RECEIPT_PRUNE_BATCH_SIZE):
    """
    15일 지난 수령 기록 메타데이터만 버린다 (진행 중·정책 작업의 기록은 저장소가 지킨다)

    Args:
        repo: Repository
        now: 지금 시각
        limit: 한 번에 지울 최대 수 (1~10,000)

    Returns:
        int: 지운 수
    """
    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= TRIGGER_RECEIPT_PRUNE_BATCH_SIZE:
        raise ValueError("TRIGGER_CLEANUP_LIMIT")
    return repo.prune_trigger_receipts(as_utc(now) - TRIGGER_RECEIPT_RETENTION, limit=limit)


def _native_events(body, roots):
    """S3 변경 알림과 일반 이벤트를 정규화한다. 읽기 이벤트로 스스로 트리거하면 안 된다.
    둘 다 아니면 None"""
    by_bucket = {r["provider_resource_id"]: r["resource_id"] for r in roots if r["resource_type"] in S3_LIKE_RESOURCE_TYPES}
    changes = {}

    def changed(bucket, key=None):
        """
        버킷의 변경 하나를 changes에 모은다 (key가 없으면 그 버킷 전체가 바뀐 것으로 본다)

        Args:
            bucket: 버킷 이름 (승인된 범위의 버킷이 아니면 EVENT_OUT_OF_SCOPE)
            key: 바뀐 객체 키 (없으면 None)
        """
        if bucket not in by_bucket:
            raise scope.ScopeError("EVENT_OUT_OF_SCOPE", reason=FailureReason.FORBIDDEN)
        values = changes.setdefault(by_bucket[bucket], [])
        if key is None:
            changes[by_bucket[bucket]] = None
        elif values is not None:
            values.append(key)

    if isinstance(body, dict) and "Records" in body:
        records = body["Records"]
        if not isinstance(records, list) or not records or len(records) > MAX_EVENT_RECORDS:
            raise scope.ScopeError("EVENT_INVALID_PAYLOAD")
        for record in records:
            if (record.get("eventSource") != "aws:s3" or not str(record.get("eventName", "")).startswith(
                    ("ObjectCreated:", "ObjectRemoved:", "ObjectRestore:Completed", "ObjectTagging:", "ObjectAcl:"))):
                raise scope.ScopeError("EVENT_UNSUPPORTED_NOTIFICATION")
            changed(record["s3"]["bucket"]["name"], unquote_plus(record["s3"]["object"]["key"], errors="strict"))
    elif isinstance(body, dict) and body.get("source") == "aws.s3":
        detail = body.get("detail") or {}
        if body.get("detail-type") == "AWS API Call via CloudTrail":
            if detail.get("eventSource") != "s3.amazonaws.com" or detail.get("eventName") not in _S3_WRITES:
                raise scope.ScopeError("EVENT_UNSUPPORTED_NOTIFICATION")
            parameters = detail.get("requestParameters") or {}
            changed(parameters.get("bucketName"), parameters.get("key"))
        elif str(body.get("detail-type", "")).startswith("Object "):
            changed(detail["bucket"]["name"], detail.get("object", {}).get("key"))
        else:
            raise scope.ScopeError("EVENT_UNSUPPORTED_NOTIFICATION")
    elif isinstance(body, dict) and "resource_id" in body:
        return [{key: value for key, value in body.items() if key != "event_id"}]
    else:
        return None  # 소스 모듈 자신의 알림이거나 아무것도 아니다(_source_notices)
    return [{"resource_id": resource_id, "keys": keys or []} for resource_id, keys in changes.items()]




def poll_sqs(repo, settings, client_factory, *, now=None):
    """
    명시적으로 정한 전용 SQS 대기열에서 한 묶음을 읽는다 (대기열을 찾아내지 않는다)

    ``client_factory``는 연결이 있을 때만 부르므로, 대기열을 읽지 않는 작업자는 SQS 클라이언트를 만들지 않는다(그러려면
    없을 수도 있는 리전이 필요하다).

    Args:
        repo: Repository
        settings: 설정
        client_factory: SQS 클라이언트 생성기
        now: 지금 시각

    Returns:
        dict: {"acknowledged", "failed"}
    """
    return poll_queue(repo, settings, "sqs", lambda url: SqsTriggerEngine(client_factory(), url), now=now)


def _source_notices(body, attributes, roots):
    """소스 모듈 자신의 알림(``queue_changes``) 해석. 알아보는 모듈이 없으면 None"""
    from cremore.engine.collector.collector_base_engine import CollectorError

    modules = {}
    for root in roots:
        modules.setdefault(BY_RESOURCE_TYPE[root["resource_type"]], []).append(root)
    for module, group in modules.items():
        read = getattr(module, "queue_changes", None)
        if not callable(read):
            continue
        try:
            answer = read(body, attributes, group)
        except CollectorError as exc:
            raise scope.ScopeError(exc.code, reason=FailureReason.FORBIDDEN if exc.code == 'EVENT_OUT_OF_SCOPE' else FailureReason.MALFORMED) from None
        if answer is not None:
            return answer
    return None


def _message_events(repo, profile, roots, body, attributes):
    """대기열 메시지 하나가 담은 이벤트들 (각각 ``{"resource_id", <정확한 칸>?, "mode"?}``)"""
    from cremore.engine.scanning.change_feed_engine import work_for
    from cremore.engine.source.source_contract_model import EXACT_FIELDS
    from cremore.service import change_feed_service as changes

    events = _native_events(body, roots) if body is not None else None
    if events is not None:
        if not events:
            raise scope.ScopeError("EVENT_INVALID_PAYLOAD")
        return events
    answers = _source_notices(body, attributes, roots)
    if answers is None:
        raise scope.ScopeError("EVENT_UNSUPPORTED_NOTIFICATION")
    out = []
    for root in roots:
        change = answers.get(root["resource_id"])
        if change is None:
            continue
        # 피드에 이미 커서가 있는 저장소에 push가 왔다: 피드가 같은 회차에 읽고, 그 비교가 파일을 알려 준다(강제 push도
        # 본다)
        if changes.wake(repo, profile, root):
            continue
        mode, values = work_for(root, change)
        if mode is None:
            continue
        event = {"resource_id": root["resource_id"]}
        if values:
            event[EXACT_FIELDS[root["resource_type"]].removeprefix("exact_")] = values
        if mode == "BASELINE":
            event["mode"] = mode
        out.append(event)
    return out


def poll_queue(repo, settings, kind, open_queue, *, now=None):
    """
    관리자가 연결한 전용 대기열에서 한 묶음을 읽는다 (대기열을 찾아내지 않는다)

    연결은 회차마다 읽으므로, 관리자가 대시보드에서 대기열을 다시 연결하거나 읽기를 끄면 다음 배포가 아니라 다음 폴링이
    따른다. 덜 된 연결은 꺼진 것으로 읽는다. ``open_queue(address)``는 연결이 있을 때만 부른다. 메시지는 그것이 요청한
    작업이 모두 저장된 뒤에만 확인하고, 검사나 넣기에 실패한 메시지는 재전달 정책을 위해 대기열에 남긴다.

    Args:
        repo: Repository
        settings: 설정
        kind: 대기열 종류 (``trigger_settings.QUEUES`` 중 하나, 예: 'sqs')
        open_queue: 주소로 대기열을 여는 함수
        now: 지금 시각

    Returns:
        dict: {"acknowledged": 확인한 메시지 수, "failed": 실패한 메시지 수}
    """
    binding = trigger_settings.queue_binding(repo, kind)
    if binding is None:
        return {"acknowledged": 0, "failed": 0}
    profile_id, address = binding["profile_id"], binding["queue"]
    now = as_utc(now)
    queue = open_queue(address)
    profile, plan, _target, _base, _source = prepare_trigger_plan(repo, settings, profile_id, "EVENT", now=now)
    result = {"acknowledged": 0, "failed": 0}
    for message in queue.receive()[:TRIGGER_QUEUE_BATCH_SIZE]:
        try:
            raw, message_id = message.get("body"), message.get("id")
            if (not isinstance(message_id, str) or not message_id or len(message_id) > 256
                    or (raw is not None and (not isinstance(raw, str) or len(raw.encode()) > MAX_EVENT_BYTES))):
                raise scope.ScopeError("EVENT_INVALID_PAYLOAD")
            attributes = message.get("attributes") or {}
            if not isinstance(attributes, dict):
                raise scope.ScopeError("EVENT_INVALID_PAYLOAD")
            body = json.loads(raw) if raw else None
            # 이미 넣은 이벤트는 수령 기록이 있어, 중간에 실패한 뒤 다시 오면 그것은 그대로 돌려주고 나머지만 더한다
            for event in _message_events(repo, profile, plan.roots, body, attributes):
                event["event_id"] = message_id
                mode = event.pop("mode", None)
                enqueue_event(repo, settings, profile_id, event, origin=kind, now=now, mode=mode,
                              receipt_id=receipt_digest(kind, address, message_id, event.get("resource_id")))
            queue.ack(message)
            result["acknowledged"] += 1
        except Exception as exc:  # 검사·저장·확인 중 어느 것이 실패해도 메시지는 확인하지 않은 채로 둔다
            logger.debug("poll_queue: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            result["failed"] += 1
    return result
