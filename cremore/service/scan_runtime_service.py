"""
기존 DB 대기열 위에서 임대(lease)를 잡고 범위 루트를 실행한다 (작업자의 scope 작업)

1. 계획(plan): 승인된 루트를 나누고 실행 예산을 루트마다 고정 몫으로 나눠 루트 태스크를 넣는다(한 트랜잭션)
    1-1. Notion 실행은 먼저 승인된 페이지의 머리 정보를 검색 한 번으로 읽는다(_page_metadata)
2. 루트 실행(run_root): 탐지 정책·커서·실패 목록·검사 공백을 맞춰 읽기 방식을 정하고 수집한다
    2-1. 요청은 fenced 묶음으로 미리 예약하고, 객체는 임대 안에서 목록 순서대로 커밋한다
    2-2. 재개 가능한 스윕은 기다리는 변경 스캔에 양보할 수 있다
3. 마무리: 목록이 증명한 제거와 바뀌지 않은 노출을 반영하고 루트 상태(워터마크·실패·공백·재개 커서)를 저장한다
4. 예산 중단(finish_budget_stop): 커밋한 일과 그 정책을 지키고 멈춘다

SaaS·클라우드 읽기는 트랜잭션 밖에서 한다. 커밋하는 것은 임대로 막은 짧은 결과·감사·캐시·체크포인트 쓰기뿐이다. 대기열
payload에는 참조와 승인된 경로만 있고, 푼 토큰이나 내려받은 내용은 없다.
"""

from __future__ import annotations

import json
import logging
import math
import threading
import time
import uuid
from contextlib import contextmanager

from cremore.config import AWS_S3_KEY_RANGE_MAX_REQUESTS as KEY_RANGE_MAX_REQUESTS
from cremore.config import (
    COLLECTOR_MAX_REQUESTS,
    RUNTIME_LEASE_RENEWAL_DIVISOR,
    RUNTIME_LEASE_THREAD_JOIN_SECONDS,
    SCAN_REQUEST_RESERVATION_DIVISOR,
)
from cremore.config import RUNTIME_CHECK_SECONDS as CHECK_SECONDS
from cremore.config import RUNTIME_LEASE_SECONDS as LEASE_SECONDS
from cremore.config import RUNTIME_WALK_SAVE_SECONDS as WALK_SAVE_SECONDS
from cremore.engine.collector.collector_base_engine import (
    CollectorError,
    RequestBudget,
    RequestBudgetExceeded,
    guard_requests,
)
from cremore.engine.scanning import scope_engine as scope
from cremore.engine.scanning.root_state_engine import (
    RESERVE_REQUESTS,
    STOP_COUNTS,
    failure_state,
    gap_list,
    gaps_seen,
    resumable,
)
from cremore.engine.scanning.scope_engine import root_identity, split_roots
from cremore.engine.source.source_contract_model import EXACT_FIELDS
from cremore.engine.source.source_registry_engine import BY_RESOURCE_TYPE
from cremore.engine.store.scan_store import ScanStore, stable_digest
from cremore.service.scan_root_service import RootScanExecution
from cremore.utils.logger import STACK_ONLY

# Notion 페이지 루트의 검색 항목: 이 글 칸만, 이 크기까지(cremore.engine.notion.search_sync가 url·title을 훨씬 작게
# 묶는다)
PAGE_META_FIELDS = frozenset({"url", "title", "last_edited_time", "observed_at"})
PAGE_META_BYTES = 8192
logger = logging.getLogger(__name__)


class ScanRuntimeService:
    """
    범위 실행의 계획과 루트 태스크 실행 (작업자가 scope 작업에 쓴다)

    모든 쓰기는 태스크 임대로 막은 짧은 트랜잭션에서 하고, 그때마다 연결·승인·계획이 지금도 유효한지 다시 확인한다.
    """

    def __init__(self, worker):
        """
        작업자의 저장소와 태스크 저장소를 묶는다

        Args:
            worker: 작업자 (repo·orchestrator·settings 등을 가진다)
        """
        from cremore.engine.store.task_store import TaskStore

        self.worker, self.repo = worker, worker.repo
        self.tasks = TaskStore(self.repo)

    def validate(self, job, repo=None):
        """
        작업이 지금도 실행해도 되는지 확인한다

        연결이 멈췄거나 자격증명이 바뀌었거나 계획·범위 승인이 낡았으면 CollectorError(CONNECTION_PAUSED·
        CONNECTION_CREDENTIAL_CHANGED·SCOPE_PLAN_STALE 등)를 낸다.

        Args:
            job: 작업
            repo: 임대 안의 저장소 (있으면 연결 행을 잠그고 읽는다)

        Returns:
            tuple | None: 범위 작업이면 확인한 (계획, 프로필) — 좌표를 연 것, 아니면 None
        """
        if job.kind in ("notion", "github", "github-org", "gitlab", "svn", "s3_compatible", "gitea", "bitbucket"):
            raise CollectorError("SCOPE_APPROVAL_REQUIRED")
        if getattr(self.worker, "aws_content_sessions", None) is not None:
            self.worker.aws_content_sessions.require_current(job, repo)
        locked = repo is not None
        repo = repo or self.repo
        from cremore.engine.onboarding.connection_store import child_feature_enabled

        kind = job.payload.get("connection_kind", "source") if job.kind == "scope" else "aws" if job.kind == "s3" else "source"
        if job.connection_id and not child_feature_enabled(repo, kind, job.connection_id, "exposure"):
            raise CollectorError("CONNECTION_PAUSED")
        if job.kind != "scope":
            if job.connection_id:
                conn = repo.get_connection(job.connection_id, for_update=locked)
                if conn is not None and (
                    conn.status == "DISABLED" or (conn.credential_evidence or {}).get("revoked_at")
                ):
                    raise CollectorError("CONNECTION_PAUSED")
                if conn is not None and conn.secret_ref != (job.payload or {}).get("secret_ref"):
                    raise CollectorError("CONNECTION_CREDENTIAL_CHANGED")
            return
        p = job.payload
        plan = repo.get_plan(uuid.UUID(p["plan_id"]))
        profile = repo.get_scope_profile(uuid.UUID(p["profile_id"]))
        target = (
            repo.get_aws_account(job.connection_id)
            if p["connection_kind"] == "aws"
            else repo.get_connection(job.connection_id, for_update=locked)
        )
        if plan is None or profile is None or target is None:
            raise CollectorError("SCOPE_PLAN_STALE")
        from cremore.engine.detection.coordinate_engine import opened_model

        plan = opened_model(repo, plan, ("roots", "resources", "rescan_target"))
        profile = opened_model(repo, profile, ("selected_roots",))
        scope.validate_execution(plan, profile, target)
        if p.get("auth_revision", plan.auth_revision) != plan.auth_revision:
            raise CollectorError("SCOPE_PLAN_STALE")
        return plan, profile

    def _new_roots(self, plan, profile):
        """
        새 리소스 표시를 단 계획이면 목록의 끄지 않은 새 리소스를 기본 루트로(목록 행을 쪽으로 읽음 — 계획·작업에는
        루트를 싣지 않는다). 루트 일부만 고르는 트리거의 계획은 루트를 이미 펼쳐 실었으므로 더하지 않는다.

        한계: 예산을 루트 수로 나누므로 펼친 루트는 이 계획 태스크 안에서 한꺼번에 메모리에 둔다(10만 개 측정 뒤 필요하면
        쪽마다 태스크를 넣게 바꾼다).
        """
        from cremore.engine.store.catalog_store import CatalogStore

        if not plan.include_new_resources or plan.trigger in scope.NARROW_TRIGGERS:
            return []
        rows = CatalogStore(self.repo).walk(profile.kind, profile.connection_id, scope.NEW_RESOURCE_TYPES, opened=True)
        return [root for root, _item in scope.new_plan_roots(rows, profile)]

    def plan(self, job, task):
        """
        범위 실행을 루트 태스크로 나눈다

        루트 등록과 계획 태스크 완료가 한 트랜잭션이라 멈춰도 조각을 잃지 않는다. 예산은 루트마다 고정 몫으로 나눠
        여러 작업자가 동시에 맡아도 승인된 실행 합계를 넘지 않는다.

        Args:
            job: scope 작업 (payload의 roots·budgets·mode·trigger)
            task: 계획 태스크 (id·token·checkpoint)
        """
        from cremore.engine.store.task_store import TaskStore

        # 1. 승인된 루트(새 리소스도 읽는 범위는 목록의 새 리소스까지)를 나누고 실행 예산을 루트마다 고정 몫으로 나눈다
        plan, profile = self.validate(job)
        budgets = dict(job.payload.get("budgets") or {"requests": COLLECTOR_MAX_REQUESTS})
        roots = [*(job.payload.get("roots") or []), *self._new_roots(plan, profile)]
        roots = split_roots(self._with_key_ranges(job, roots, budgets))
        if not roots:
            raise CollectorError("NO_TARGETS_SELECTED")
        # 1-1. Notion 실행은 먼저 페이지 머리 정보를 검색 한 번으로 읽고 그 비용을 실행의 요청·시간에서 낸다: 루트 몫은 남은
        # 것에서 나눈다
        meta, spent, took = self._page_metadata(job, task, roots, budgets)
        if spent and "requests" in budgets:
            budgets["requests"] = max(0, int(budgets["requests"]) - spent)
        if took and "seconds" in budgets:
            # 검색이 루트마다 요청 하나를 남기듯 루트마다 1초 밑으로 줄이지 않는다(승인된 합계를 넘지도 않는다)
            total = int(budgets["seconds"])
            budgets["seconds"] = max(min(total, len(roots)), total - math.ceil(took))
        # 루트의 화면 이름(GitLab 프로젝트 경로 등): 실패 상세가 루트 해시 대신 보인다
        names = {item.get("id"): item.get("display_name") for item in plan.resources if isinstance(item.get("display_name"), str)}
        # 시간 예산은 실행이 시작된 뒤 실제로 흐른 시간이다: 루트마다 나누지 않고 모든 루트가 같은 마감(벽시계)을 본다.
        # 나누면 실행기 수만큼 빨리 바닥나고(16개면 6시간 예산이 약 22분), 큰 연결의 루트 대부분이 형제 몫을 기다리다 멈췄다
        deadline = time.time() + int(budgets["seconds"]) if "seconds" in budgets else None
        with self.tasks.fenced(task["id"], task["token"]) as repo:
            self.validate(job, repo)
            tasks = TaskStore(repo)
            for index, root in enumerate(roots):
                # 고정 몫은 여러 작업자가 동시에 루트를 맡아도 승인된 실행 합계보다 많이 예약하지 않는다
                share = {
                    k: int(v) // len(roots) + (index < int(v) % len(roots))
                    for k, v in budgets.items()
                }
                if deadline is not None:
                    share["seconds"] = int(budgets["seconds"])
                base = {k: v for k, v in job.payload.items() if k not in ("roots", "budgets")}
                mode = str(base.get("mode", "BASELINE")).upper()
                if mode == "EVENT" and not root.get(EXACT_FIELDS[root["resource_type"]]):
                    # 예전 RESUME 작업은 이벤트 대상을 잃었다. 정확한 대상이 없는 것을 빈 성공 검사로 바꾸지 않는다
                    raise CollectorError("EVENT_EXACT_TARGET_REQUIRED")
                scoped, page = root, str(root["provider_resource_id"]).replace("-", "").lower()
                if page in meta:
                    # 그 루트 페이지의 항목만 싣는다: 수집기는 그 페이지의 머리 읽기를 건너뛴다
                    scoped = {**root, "page_meta": {page: meta[page]}}
                payload = {
                    "mode": mode,
                    "scope": scoped,
                    "job_payload": base,
                    "budgets": share,
                    "connection_lock": str(job.connection_id),
                    "lock_key": stable_digest(
                        [
                            str(job.connection_id),
                            root["resource_type"],
                            root["provider_resource_id"],
                        ]
                    ),
                }
                if names.get(root.get("resource_id")):
                    payload["display_name"] = names[root["resource_id"]]
                if deadline is not None:
                    payload["deadline_at"] = deadline
                root_id = root_identity(job.connection_id, root)
                # 이력이 다시 쓰인 것을 본 변경 피드는 루트를 처음부터 읽게 한다(BASELINE이면 이벤트 방식으로 바꾸지 않는다)
                if base.get("trigger") == "EVENT" and mode != "BASELINE":
                    payload["mode"] = "EVENT"
                    payload["keys"] = (
                        root.get("exact_keys")
                        or root.get("exact_paths")
                        or root.get("exact_page_ids")
                        or []
                    )
                    payload["full_delta"] = mode == "DELTA"
                    payload["scope"] = {
                        k: v
                        for k, v in root.items()
                        if k not in ("exact_keys", "exact_paths", "exact_page_ids")
                    }
                    payload["not_before"] = base.get("not_before")
                    payload["job_payload"] = {
                        k: v
                        for k, v in base.items()
                        if k
                        not in ("plan_id", "policy_digest", "not_before", "requested_by", "mode")
                    }
                    # 프로필별 예산·승인 신원은 다른 관리자가 따로 승인한 범위와 합치지 않는다
                    root_id = stable_digest([root_id, base.get("event_coalesce_key"), share])
                state = ScanStore(repo).root(root_identity(job.connection_id, root))
                priority = int(root.get("priority", 0))
                if base.get("trigger") == "EVENT":
                    priority += 200
                if (
                    state
                    and state.get("detection_digest")
                    != self.worker.orchestrator.detection_policy_digest
                ):
                    priority = -1000
                tasks.enqueue(job.id, root_id, payload, priority=priority, start_key="")
            result = {"planned_roots": len(roots), **({"requests": spent} if spent else {})}
            tasks.finish(task["id"], task["token"], result)

    def _with_key_ranges(self, job, roots, budgets):
        """
        나열로 읽는 실행이면 버킷 전체 루트에 정해 둔 키 구간 경계를 붙인다(split_roots가 조각으로 나눈다)

        처음 검사하는 버킷 전체 루트는 전체 실행(BASELINE)에서 먼저 경계를 정한다: 작업자의 key_range_reader가 버킷의 인벤토리
        보고서에서 고르고(cremore.engine.aws.s3_key_range_engine), 쓴 요청은 실행 요청 예산에서 낸다. 보고서가 없으면 빈
        경계를 남겨 다시 찾지 않는다. 구간의 합이 버킷 전체라 읽는 객체는 나누지 않을 때와 같다.
        """
        from cremore.engine.collector.collector_base_engine import RequestBudget
        from cremore.engine.scanning import key_range_store as ranges

        p = job.payload or {}
        mode = str(p.get("mode", "BASELINE")).upper()
        if mode not in ranges.RANGE_MODES or p.get("trigger") in ("EVENT", "RESCAN", "HISTORY"):
            return roots
        read = getattr(self.worker, "key_range_reader", None)
        # 처음 검사하는 루트(진행 상태 없음)의 전체 읽기 — 연결을 만들면 바로 도는 예약 실행(RECONCILE)도 같다
        if read is not None and mode in ("BASELINE", "RECONCILE"):
            for root in ranges.unscanned(self.repo, job.connection_id, roots):
                budget = RequestBudget(limit=KEY_RANGE_MAX_REQUESTS)
                found = read(job, root["provider_resource_id"], budget)
                ranges.save(self.repo, job.connection_id, root, found)
                if "requests" in budgets:
                    budgets["requests"] = max(len(roots), int(budgets["requests"]) - budget.used)
        return ranges.attach(self.repo, job.connection_id, roots)

    def _page_metadata(self, job, task, roots, budgets):
        """
        계획 전에 Notion 실행의 승인된 페이지를 검색 한 번으로 읽어 ``(페이지 ID별 머리 정보, 쓴 요청 수, 걸린 초)``를
        돌려준다 (cremore.engine.notion.page_source_engine.plan_metadata)

        전체·증분 실행만 읽고 변경 스캔은 읽지 않으며, 실행의 요청 예산이 루트마다 요청 하나를 남길 때만 읽는다. 예산이
        다하면 찾은 것까지로 끝낸다. 요청은 보내기 전에 계획 태스크의 체크포인트에 예약하고, 걸린 시간은 예약할 때마다,
        그리고 마지막 저장 뒤 WALK_SAVE_SECONDS가 지나면 요청 전에 저장한다. 그래서 멈춘 뒤 다시 도는 계획은 쓴 것보다
        적은 요청을 매기지 않고, 그 간격과 요청 하나 몫을 빼고는 걸린 것보다 적은 시간을 매기지 않으며, 첫 검색을 두 번
        매기지 않는다. 자격증명·네트워크 실패면 페이지마다 자기 머리를 읽게 두고, 실행 자체의 멈춤(취소·일시 정지·임대
        잃음)은 그대로 올린다.
        """
        from cremore.engine.store.task_store import LeaseLostError, TaskStore

        p = job.payload or {}
        mode = str(p.get("mode", "BASELINE")).upper()
        pages = [root for root in roots if root["resource_type"] in ("NOTION_PAGE", "NOTION_DATA_SOURCE")]
        read = getattr(self.worker, "plan_reader", None)
        hook = getattr(BY_RESOURCE_TYPE.get("NOTION_PAGE"), "plan_metadata", None)
        saved = task.get("checkpoint") or {}
        prior, prior_seconds = int(saved.get("requests", 0)), float(saved.get("seconds", 0))
        limit = int(budgets.get("requests", 0)) - len(roots) - prior
        # 검색은 루트마다 요청 하나를 남기듯 1초도 남긴다
        seconds_left = int(budgets["seconds"]) - len(roots) if "seconds" in budgets else None
        if (mode not in ("BASELINE", "RECONCILE", "DELTA") or (p.get("trigger") == "EVENT" and mode != "BASELINE")
                or not pages or read is None or hook is None or limit <= 0
                or (seconds_left is not None and prior_seconds >= seconds_left)):
            return {}, prior, prior_seconds
        runtime, checked, refused, started = self, [None], [], time.monotonic()

        def check():
            """
            검색 중 요청마다 부른다: 시간 예산을 보고, 1초에 많아야 한 번 취소·승인·임대를 다시 확인한다

            Raises:
                RequestBudgetExceeded: 시간 예산이 다했을 때 (찾은 것까지로 검색을 끝낸다)
            """
            if seconds_left is not None and prior_seconds + time.monotonic() - started >= seconds_left:
                raise RequestBudgetExceeded()  # 요청 예산이 다했을 때처럼 찾은 것까지로 검색을 끝낸다
            # 루트 읽기처럼 취소·승인·임대를 1초에 많아야 한 번 다시 읽는다
            if checked[0] is None or time.monotonic() - checked[0] >= CHECK_SECONDS:
                try:
                    with runtime.tasks.fenced(task["id"], task["token"]) as repo:
                        runtime.validate(job, repo)
                except Exception as exc:
                    refused.append(exc)
                    raise
                checked[0] = time.monotonic()

        class Reserved(RequestBudget):
            """요청 예산: 몫을 계획 태스크의 체크포인트에 먼저 예약하고, 걸린 시간도 함께 저장한다"""

            reserved, saved_at = 0, started

            def consume(self):
                """요청 한 번의 몫을 쓰고, 필요하면 예약 몫과 걸린 시간을 체크포인트에 저장한다"""
                super().consume()
                now = time.monotonic()
                if self.used > self.reserved or now - self.saved_at >= WALK_SAVE_SECONDS:
                    if self.used > self.reserved:
                        grant = min(RESERVE_REQUESTS, max(1, (self.limit - self.used) // SCAN_REQUEST_RESERVATION_DIVISOR))
                        self.reserved = min(self.limit, self.used + grant)
                    with runtime.tasks.fenced(task["id"], task["token"]) as repo:
                        TaskStore(repo).checkpoint(task["id"], task["token"], {
                            "requests": prior + self.reserved, "seconds": prior_seconds + now - started})
                    self.saved_at = now

        budget = Reserved(limit)
        try:
            with guard_requests(check, pacing=ScanStore(self.repo)):
                found = read(job, hook, pages, budget)
        except LeaseLostError:
            raise
        except Exception as exc:  # 머리 정보는 머리 읽기를 아낄 뿐이다: 없으면 페이지마다 자기 것을 읽는다
            if refused:
                raise  # 실행 자체의 거절(일시 정지, 낡은 승인)은 fenced 확인이 그랬을 것처럼 계획을 멈춘다
            code = exc.code if isinstance(exc, CollectorError) else type(exc).__name__
            logger.warning("run %s plans without page metadata: %s", job.id, code, exc_info=True, extra=STACK_ONLY)
            found = {}
        # 페이지 루트가 실을 수 있는 칸만, 검색이 준 값 그대로 둔다. 그 밖의 것은 자기 머리를 읽는다
        meta = {page: entry for page, entry in (found.items() if isinstance(found, dict) else ())
                if isinstance(page, str) and isinstance(entry, dict) and entry.keys() <= PAGE_META_FIELDS
                and all(isinstance(value, str) for value in entry.values())
                and len(json.dumps(entry)) <= PAGE_META_BYTES}
        return meta, prior + budget.used, prior_seconds + time.monotonic() - started

    @contextmanager
    def keep_lease(self, task):
        """
        블록이 도는 동안 태스크 임대와 작업자 생존 신호를 갱신한다 (LEASE_SECONDS/3마다)

        Args:
            task: 맡은 태스크 (id·token)

        Yields:
            None: 블록 안에서 임대가 유지된다
        """
        stop = threading.Event()

        def renew():
            """블록이 끝날 때까지 임대 시간의 3분의 1마다 임대와 생존 신호를 갱신한다 (실패하면 갱신을 멈춘다)"""
            while not stop.wait(LEASE_SECONDS / RUNTIME_LEASE_RENEWAL_DIVISOR):
                try:
                    self.tasks.heartbeat(task["id"], task["token"], lease_seconds=LEASE_SECONDS)
                    self.worker.beat(getattr(self.worker.settings, "worker_heartbeat_file", None))
                except Exception as exc:  # 갱신을 멈춘다. 늦은 쓰기는 트랜잭션 fence가 모두 거절한다
                    logger.debug("ScanRuntimeService.keep_lease.renew: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
                    return  # 마지막 fenced 쓰기도 낡은 소유를 거절한다

        thread = threading.Thread(target=renew, daemon=True)
        thread.start()
        try:
            yield
        finally:
            stop.set()
            thread.join(timeout=RUNTIME_LEASE_THREAD_JOIN_SECONDS)

    def run_root(self, job, task):
        """
        승인된 루트 하나를 준비·진행·완료까지 따로 떼어 실행한다 (자세한 단계는 RootScanExecution)

        Args:
            job: scope 작업
            task: 루트 태스크 (id·token·payload·checkpoint)
        """
        RootScanExecution(self, job, task).run()

    def finish_budget_stop(self, job, task, repo, code):
        """
        예산이 루트를 멈추면 커밋한 일과 그 정책을 지키고 태스크를 끝낸다

        Args:
            job: scope 작업
            task: 루트 태스크
            repo: 임대 안의 저장소
            code: 멈춘 사유 코드 (예: 'BUDGET_ROOT_SHARE')
        """
        from cremore.engine.store.task_store import TaskStore

        self.validate(job, repo)
        tasks = TaskStore(repo)
        # 맡은 태스크 값은 객체 커밋보다 앞선 것이다. fenced 체크포인트를 다시 읽는다
        current = next(t for t in tasks.list_for_run(job.id) if t["id"] == task["id"])
        checkpoint = current.get("checkpoint") or {}
        payload = current["payload"]
        state_id = root_identity(job.connection_id, payload["scope"])
        store = ScanStore(repo)
        state = dict(store.root(state_id))
        saved = dict(state)
        if resumable(payload) and checkpoint.get("last_key"):
            state.update(failure_state(
                set(state.get("failed_keys") or []) | set(checkpoint.get("failed_keys") or []),
                overflow=state.get("retry_overflow") or checkpoint.get("retry_overflow"),
            ))
            state.update(resume_after=checkpoint["last_key"],
                         resume_detection_digest=checkpoint.get("detection_digest"))
        if ("carried_gaps" in checkpoint and payload.get("mode") != "HISTORY"
                and not payload["scope"].get("history_commit")):
            # 멈춘 실행은 찾은 공백을 닿지 못한 예전 공백에 더하고, 시작한 뒤 같은 루트의 다른 실행이 기록한 공백도 지킨다
            # (이력 검사·예전 커밋 다시 검사의 공백은 지금 내용의 공백 목록에 넣지 않는다)
            later = "gaps_seen" in checkpoint and checkpoint["gaps_seen"] != gaps_seen(saved)
            gaps, over = gap_list({**dict(checkpoint["carried_gaps"]),
                                   **(dict(saved.get("inspection_gaps") or []) if later else {}),
                                   **dict(checkpoint.get("inspection_gaps") or [])})
            state.update(inspection_gaps=gaps, inspection_gaps_overflow=bool(
                over or checkpoint.get("gaps_overflow") or checkpoint.get("carried_overflow")
                or (later and saved.get("inspection_gaps_overflow"))))
        if state != saved:
            store.save_root(state_id, job.connection_id, state)
        coverage = {k: checkpoint[k] for k in STOP_COUNTS if k in checkpoint}
        if state.get("inspection_gaps") or state.get("inspection_gaps_overflow"):
            coverage["inspection_gaps"] = len(state.get("inspection_gaps") or [])
        coverage.update(skipped=1, stopped_reason=code, failure_basis=scope.FAILURE_BASIS)
        tasks.finish(task["id"], task["token"], coverage)
