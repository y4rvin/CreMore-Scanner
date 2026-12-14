"""
루트 한 번 시도의 예산·양보·체크포인트 쓰기

1. 시작(start): 요청·바이트·시간 예산과 양보 창을 준비한다
2. 수집(collect): 트랜잭션 밖에서 SaaS·클라우드를 읽고, 객체 묶음마다 아래를 거친다
    2-1. 점검(check): 승인을 다시 확인하고, 이벤트 스캔이 기다리면 이 루트를 양보한다
    2-2. 반영(commit_objects): 예산에 맞는 앞쪽 객체만 받아들여(admitted) 메모리 체크포인트에 더하고(apply)
         호출한 트랜잭션 안에서 저장한다(save_checkpoint)

저장은 모두 런타임의 임대 펜스를 거친다. SaaS·클라우드 읽기는 트랜잭션 밖에서 하고, 미리 읽기 콜백은 스캔을 소유한 스레드에서 돈다.
"""

from __future__ import annotations

import datetime as dt
import logging
import time

from cremore.config import (
    COLLECTOR_MAX_REQUESTS,
    SCAN_REQUEST_RESERVATION_DIVISOR,
    SCAN_WRAP_UP_SECONDS,
    SCAN_YIELD_DEFER_SECONDS,
)
from cremore.config import RUNTIME_CHECK_SECONDS as CHECK_SECONDS
from cremore.config import RUNTIME_YIELD_RECONCILE_SECONDS as YIELD_RECONCILE_SECONDS
from cremore.config import RUNTIME_YIELD_SECONDS as YIELD_SECONDS
from cremore.engine.collector.collector_base_engine import (
    CollectorError,
    RequestBudget,
    RequestBudgetExceeded,
    guard_requests,
    run_on_owner,
)
from cremore.engine.scanning import scope_engine as scope
from cremore.engine.scanning.root_state_engine import (
    FAILURE_KEY_LIMIT,
    RESERVE_REQUESTS,
    failure_state,
    gap_list,
    gaps_seen,
    resumable_source,
)
from cremore.engine.store.scan_store import ScanStore
from cremore.engine.store.task_store import TaskStore
from cremore.service.scan_service import ScanService

YIELD_CODE = "YIELDED_TO_EVENT"
logger = logging.getLogger(__name__)


class DurableRequestBudget(RequestBudget):
    """
    요청 예산: 요청을 보내기 전에 몫을 먼저 내구 저장한다
    (도중에 끊겨도 실제보다 많이 세기만 하고 적게 세지는 않는다)
    """

    def __init__(self, progress):
        super().__init__(
            progress.request_limit, int(progress.checkpoint.get("requests", 0))
        )
        self.progress = progress
        self.reserved = 0

    def consume(self):
        """
        요청 한 번의 몫을 쓴다 (스캔을 소유한 스레드에서 실행한다)

        Raises:
            RequestBudgetExceeded: 요청 한도를 다 썼을 때
        """
        run_on_owner(self._consume)

    def _consume(self):
        """다음 요청을 보내기 전에 한도 안에서 다음 몫을 체크포인트에 먼저 저장한다"""
        self.progress.check()
        if self.used >= self.limit:
            raise RequestBudgetExceeded()
        if self.used >= self.reserved:
            grant = min(RESERVE_REQUESTS, max(1, (self.limit - self.used) // SCAN_REQUEST_RESERVATION_DIVISOR))
            with self.progress.runtime.tasks.fenced(
                self.progress.task["id"], self.progress.task["token"]
            ) as repo:
                self.progress.runtime.validate(self.progress.job, repo)
                self.progress.checkpoint["requests"] = self.used + grant
                self.progress.checkpoint["seconds"] = self.progress.elapsed()
                TaskStore(repo).checkpoint(
                    self.progress.task["id"],
                    self.progress.task["token"],
                    self.progress.checkpoint,
                )
            self.reserved = self.used + grant
        self.used += 1


class RootScanProgress:
    """
    실행 한 번의 바뀌는 진행 상태 (아직 커밋하지 않은 카운터 포함)

    1. start로 예산을 준비한다
    2. collect가 읽으며 check로 승인·시간·양보를 확인한다
    3. commit_objects가 예산에 맞는 객체만 체크포인트에 반영하고 저장한다
    """

    def __init__(self, execution):
        """
        이전 시도에서 이어받은 빈틈을 가져오고, 그사이 다른 실행이 남긴 루트 관측을 지킨다

        Args:
            execution: RootScanExecution (runtime·job·task·root·checkpoint·state·payload)
        """
        self.runtime = execution.runtime
        self.job = execution.job
        self.task = execution.task
        self.root = execution.root
        self.checkpoint = execution.checkpoint
        self.state = execution.state
        self.payload = execution.payload
        # 이력 검사는 지금 내용의 공백을 이어받지 않는다(그 공백은 지금 내용의 검사가 맞춘다)
        gaps = {} if execution.mode == "HISTORY" else self.state
        self.checkpoint.setdefault("carried_gaps", list(gaps.get("inspection_gaps") or []))
        self.checkpoint.setdefault(
            "carried_overflow", bool(gaps.get("inspection_gaps_overflow"))
        )
        self.gaps_left = dict(self.checkpoint["carried_gaps"])
        self.gaps_run = dict(self.checkpoint.get("inspection_gaps") or [])
        self.gaps_cut = bool(self.checkpoint.get("gaps_overflow"))
        self.gaps_dirty = False
        seen = gaps_seen(gaps)
        if self.checkpoint.setdefault("gaps_seen", seen) != seen:
            self.gaps_left.update(gaps.get("inspection_gaps") or [])
            self.checkpoint["carried_gaps"], carried_cut = gap_list(self.gaps_left)
            self.checkpoint.update(
                gaps_seen=seen,
                carried_overflow=bool(
                    self.checkpoint["carried_overflow"]
                    or gaps.get("inspection_gaps_overflow")
                    or carried_cut
                ),
            )
            self.gaps_dirty = True

    def start(self, execution):
        """
        예산을 붙이고 양보 창을 시작한다

        Args:
            execution: RootScanExecution (limits·remaining·resumable·mode·collector 등을 채운 뒤)
        """
        self.limits = execution.limits
        self.remaining = execution.remaining
        self.resumable = execution.resumable
        self.retried = execution.retried
        self.mode = execution.mode
        self.exposed = execution.exposed
        self.collector_payload = execution.collector_payload
        self.verify = execution.verify
        self.collector = execution.collector
        self.parts = getattr(self.collector, "parts", [self.collector])
        if self.retried:
            for part in self.parts:
                part.retry_before_start = False
        self.started = time.monotonic()
        self.seconds_before = float(self.checkpoint.get("seconds", 0))
        self.request_limit = int(self.limits.get("requests", COLLECTOR_MAX_REQUESTS))
        self.checked_at = None
        self.lock_key = self.task.get("lock_key") or self.payload.get("lock_key")
        reconciled_at = scope.parse_stamp(self.state.get("last_reconcile"))
        self.may_yield = bool(
            self.resumable
            and self.lock_key
            and reconciled_at
            and (
                dt.datetime.now(dt.UTC) - reconciled_at
                < dt.timedelta(seconds=YIELD_RECONCILE_SECONDS)
            )
        )
        self.looked_at, self.yielding, self.begun, self.moved = (
            self.started,
            None,
            self.root.get("start_after") or "",
            False,
        )
        self.settling = False
        self.budget = DurableRequestBudget(self)
        if hasattr(self.collector, "extend_seconds"):
            self.collector.extend_seconds = self.take_spare_seconds
        for part in self.parts:
            part.request_budget = self.budget
            if self.limits.get("bytes") and hasattr(part, "max_object_bytes"):
                part.max_object_bytes = min(part.max_object_bytes, self.remaining["bytes"])

    def take_spare_seconds(self) -> int:
        """
        시간 몫(실행 예산 ÷ 루트 수)을 넘긴 이 루트가 빨리 끝난 형제 루트의 남은 시간을 받는다(TaskStore.top_up_budget — 모아 둔
        시간을 넘겨받고 실행 전체 상한은 그대로). 받은 만큼 이 루트의 몫(limits)을 늘린다

        Returns:
            int: 받은 초(형제가 모두 끝났는데 받을 것이 없으면 0 — 그때 멈춘다)

        Raises:
            CollectorError: 받을 것이 없는데 아직 도는 형제가 있을 때(BUDGET_SECONDS) — 작업자가 이 루트를 그 형제 뒤로 미뤄
                남길 시간을 받게 한다(지금 멈추면 남은 시간을 오래 도는 형제가 쥐고 있을 때 0개를 읽고 끝난다)
        """
        if self.task.get("kind") == "PLAN" or (self.task.get("payload") or {}).get("deadline_at") is not None:
            return 0  # 마감(벽시계)이 있는 실행: 형제에게 받을 시간이 없다
        granted, pending = self.runtime.tasks.top_up_budget(self.task["id"], self.task["token"], ["seconds"])
        if not granted and pending is not None:
            raise CollectorError("BUDGET_SECONDS")
        if granted:
            self.limits["seconds"] = int(self.limits.get("seconds") or 0) + int(granted)
            logger.info("root task %s received spare seconds from finished siblings", self.task["id"])
        return int(granted or 0)

    def elapsed(self):
        """
        이전 시도에서 쓴 시간을 합친 경과 시간

        Returns:
            float: 초
        """
        return time.monotonic() - self.started + self.seconds_before

    def wrap_up(self):
        """
        배포물 읽기를 멈추고 찾은 것·이어 읽을 자리를 저장할 시각: 시간 한도보다 SCAN_WRAP_UP_SECONDS 앞

        Returns:
            float | None: time.monotonic 기준 시각, 시간 한도가 없으면 None
        """
        seconds = (getattr(self, "limits", None) or {}).get("seconds")
        return None if not seconds else self.started + float(seconds) - self.seconds_before - SCAN_WRAP_UP_SECONDS

    def check(self):
        """
        승인을 다시 확인하고, 내구 진행이 있은 뒤에만 기다리는 이벤트 스캔에 양보한다

        Raises:
            CollectorError: 시간 예산을 넘었을 때(BUDGET_SECONDS), 양보해야 할 때(YIELDED_TO_EVENT)
        """
        if self.limits.get("seconds") and self.elapsed() >= self.limits["seconds"]:
            extra = self.take_spare_seconds()
            if not extra:
                raise CollectorError("BUDGET_SECONDS")
            if getattr(self.collector, "budget_seconds", None) is not None:
                self.collector.budget_seconds += extra
        if self.yielding:
            raise CollectorError(YIELD_CODE)
        if self.checked_at is not None and time.monotonic() - self.checked_at < CHECK_SECONDS:
            return
        waiting = None
        with self.runtime.tasks.fenced(self.task["id"], self.task["token"]) as repo:
            self.runtime.validate(self.job, repo)
            if (
                self.may_yield
                and (not self.settling)
                and (self.checkpoint.get("last_key", "") > self.begun)
            ):
                if not self.moved:
                    self.moved, self.looked_at = (True, time.monotonic())
                elif time.monotonic() - self.looked_at >= YIELD_SECONDS:
                    self.looked_at = time.monotonic()
                    waiting = TaskStore(repo).waiting_event(
                        self.lock_key, skip=self.checkpoint.get("yielded_to")
                    )
        self.checked_at = time.monotonic()
        if waiting is not None:
            self.yielding = waiting
            raise CollectorError(YIELD_CODE)

    def charged(self, outcome):
        """
        내려받은 바이트 (읽지 못한 객체와 캐시 적중은 센 것으로 치지 않는다)

        Args:
            outcome: 객체 하나를 살핀 결과

        Returns:
            int: 바이트 예산에서 뺄 크기
        """
        return (
            0 if outcome.reused or outcome.skip == "UNREADABLE" else int(outcome.resource.size or 0)
        )

    def bytes_left(self):
        """
        스캐너에 알려 줄 남은 바이트 예산

        Returns:
            int | None: 남은 바이트, 바이트 한도가 없으면 None
        """
        return (
            max(0, self.limits["bytes"] - int(self.checkpoint.get("bytes", 0)))
            if self.limits.get("bytes")
            else None
        )

    def admitted(self, outcomes):
        """
        바이트·시간 예산에 들어가는 앞쪽 묶음의 개수

        Args:
            outcomes: 나열 순서대로의 객체 결과

        Returns:
            int: 받아들일 앞쪽 개수, 첫 객체부터 넘으면 CollectorError(BUDGET_BYTES·BUDGET_SECONDS)
        """
        spent = int(self.checkpoint.get("bytes", 0))
        for count, outcome in enumerate(outcomes):
            if outcome.skip == "UNREADABLE":
                continue
            code = None
            if self.limits.get("bytes") and spent + self.charged(outcome) > self.limits["bytes"]:
                code = "BUDGET_BYTES"
            elif (
                self.limits.get("seconds")
                and outcome.inspected_at - self.started + self.seconds_before
                > self.limits["seconds"]
            ):
                code = "BUDGET_SECONDS"
            if code and count == 0:
                raise CollectorError(code)
            if code:
                return count
            spent += self.charged(outcome)
        return len(outcomes)

    def note_gap(self, key, outcome):
        """
        위치 하나의 빈틈 근거를 바꾼다 (실제로 살핀 위치만)

        Args:
            key: 위치 키 (노션은 page_id, 그 밖은 location)
            outcome: 그 위치를 살핀 결과
        """
        if key in self.gaps_left or key in self.gaps_run or outcome.gap:
            self.gaps_dirty = True
        self.gaps_left.pop(key, None)
        if not outcome.gap:
            self.gaps_run.pop(key, None)
        elif key in self.gaps_run or len(self.gaps_run) < FAILURE_KEY_LIMIT:
            self.gaps_run[key] = outcome.gap
        else:
            self.gaps_cut = True

    def apply(self, outcome):
        """
        살핀 결과 하나를 메모리의 체크포인트에 반영한다

        Args:
            outcome: 객체 하나를 살핀 결과 (읽지 못했거나 건너뛴 것도 포함)
        """
        resource = outcome.resource
        key = (
            resource.metadata.get("page_id")
            if resource.source_type == "notion"
            else resource.location
        )
        self.record_extraction(resource)
        if outcome.skip == "UNREADABLE":
            failures = set(self.checkpoint.get("failed_keys") or [])
            if any(key in getattr(part, "confirmed_missing_keys", ()) for part in self.parts):
                failures.discard(key)
            else:
                failures.add(key)
            self.checkpoint.update(
                failure_state(failures, overflow=self.checkpoint.get("retry_overflow"))
            )
            if (
                resumable_source(resource.source_type)
                and (not self.root.get("exact_keys"))
                and (not self.root.get("exact_paths"))
                and (self.mode != "INVENTORY")
            ):
                self.checkpoint["last_key"] = max(
                    self.checkpoint.get("last_key", ""), resource.location
                )
            return
        self.checkpoint["bytes"] = int(self.checkpoint.get("bytes", 0)) + self.charged(outcome)
        self.checkpoint["seconds"] = self.elapsed()
        # 여러 실행에 걸쳐 읽는 배포물은 실패가 아니다(덜 읽은 것은 빈틈으로 남고, 이어 읽어 끝내면 빈틈이 지워진다).
        # 덜 읽은 것은 이어 읽기 커서를 그 앞까지만 옮긴다 — 다음 실행이 그 객체부터 다시 나열해 남긴 자리에서 잇는다
        resuming = getattr(outcome, "resuming", False)
        settled = outcome.complete or resuming or getattr(outcome, "resumed", False)
        if settled:
            self.note_gap(key, outcome)
        if outcome.skip:
            failures = set(self.checkpoint.get("failed_keys") or [])
            failures.discard(key)
            for part in self.parts:
                for attribute in ("failed_keys", "failed_page_ids"):
                    if hasattr(part, attribute):
                        getattr(part, attribute).discard(key)
            counter = (
                "skipped_unsupported" if outcome.skip == "UNSUPPORTED_FORMAT" else "skipped_media"
            )
            self.checkpoint[counter] = int(self.checkpoint.get(counter, 0)) + 1
            if (
                resumable_source(resource.source_type)
                and (not self.root.get("exact_keys"))
                and (not self.root.get("exact_paths"))
                and (self.mode != "INVENTORY")
            ):
                self.checkpoint["last_key"] = max(
                    self.checkpoint.get("last_key", ""), resource.location
                )
            self.checkpoint.update(
                failure_state(failures, overflow=self.checkpoint.get("retry_overflow"))
            )
            return
        if settled:
            for part in self.parts:
                if hasattr(part, "failed_keys"):
                    part.failed_keys.discard(resource.location)
        self.checkpoint["objects"] = int(self.checkpoint.get("objects", 0)) + 1
        self.checkpoint["findings"] = int(self.checkpoint.get("findings", 0)) + len(
            outcome.result.findings
        )
        if outcome.gap:
            self.checkpoint["partially_inspected"] = (
                int(self.checkpoint.get("partially_inspected", 0)) + 1
            )
        if (
            resumable_source(resource.source_type)
            and (not self.root.get("exact_keys"))
            and (not self.root.get("exact_paths"))
            and (self.mode != "INVENTORY")
        ):
            if not resuming:
                self.checkpoint["last_key"] = max(
                    self.checkpoint.get("last_key", ""), resource.location
                )
            failures = set(self.checkpoint.get("failed_keys") or []) | set(
                getattr(self.parts[0], "failed_keys", set())
            )
            failures.discard(resource.location) if settled else failures.add(resource.location)
            self.checkpoint.update(
                failure_state(failures, overflow=self.checkpoint.get("retry_overflow"))
            )
        elif resource.source_type == "notion":
            self.checkpoint["objects"] = 1
            failures = set(self.checkpoint.get("failed_keys") or [])
            page_id = resource.metadata.get("page_id")
            failures.discard(page_id) if settled else failures.add(page_id)
            self.checkpoint["failed_keys"] = sorted(failures)
        else:
            failures = set(self.checkpoint.get("failed_keys") or [])
            failures.discard(resource.location) if settled else failures.add(resource.location)
            self.checkpoint.update(
                failure_state(failures, overflow=self.checkpoint.get("retry_overflow"))
            )

    def save_checkpoint(self, repo):
        """
        한도 안의 재시도·빈틈 상태를 호출한 트랜잭션 안에서 저장한다

        Args:
            repo: 임대 펜스에 묶인 저장소
        """
        if self.gaps_dirty:
            self.checkpoint["inspection_gaps"], run_cut = gap_list(self.gaps_run)
            self.checkpoint["carried_gaps"], left_cut = gap_list(self.gaps_left)
            self.gaps_cut = self.gaps_cut or run_cut
            self.checkpoint["gaps_overflow"] = self.gaps_cut
            self.checkpoint["carried_overflow"] = bool(
                self.checkpoint.get("carried_overflow") or left_cut
            )
            self.gaps_dirty = False
        if self.resumable:
            self.checkpoint.update(
                failure_state(
                    set(self.checkpoint.get("failed_keys") or []).union(
                        *(getattr(part, "failed_keys", ()) for part in self.parts)
                    ),
                    overflow=self.checkpoint.get("retry_overflow"),
                )
            )
            if self.checkpoint.get("last_key", "") > self.begun:
                self.checkpoint["retried"] = True
            archived = (
                set(self.checkpoint.get("archived_keys") or [])
                .difference(*(getattr(part, "unarchived", ()) for part in self.parts))
                .union(*(getattr(part, "archived_keys", ()) for part in self.parts))
            )
            if archived or self.checkpoint.get("archived_keys"):
                self.checkpoint["archived_keys"] = sorted(
                    archived.intersection(self.checkpoint.get("failed_keys") or [])
                )
        TaskStore(repo).checkpoint(self.task["id"], self.task["token"], self.checkpoint)

    def commit_objects(self, repo, outcomes):
        """
        승인을 한 번 확인하고, 받아들인 결과를 나열 순서대로 반영해 저장한다

        Args:
            repo: 임대 펜스에 묶인 저장소
            outcomes: 나열 순서대로의 객체 결과

        Returns:
            int: 반영한 개수
        """
        self.runtime.validate(self.job, repo)
        count = self.admitted(outcomes)
        for outcome in outcomes[:count]:
            self.apply(outcome)
        self.save_checkpoint(repo)
        return count

    def batchable(self, resource):
        """
        묶어서 커밋해도 되는 객체인지 (알려진 노출 위치와 노션 페이지는 하나씩 커밋한다)

        Args:
            resource: 읽은 리소스

        Returns:
            bool: 묶어도 되면 True
        """
        return resource.source_type != "notion" and resource.location not in self.exposed

    def record_extraction(self, resource):
        """
        문서 추출이 정해진 한도에 걸린 이유를 체크포인트에 센다

        Args:
            resource: 읽은 리소스 (metadata의 document_extraction_status)
        """
        reason = resource.metadata.get("document_extraction_status")
        if reason and reason != "COMPLETE":
            reasons = self.checkpoint.setdefault("extraction_reasons", {})
            reasons[reason] = int(reasons.get(reason, 0)) + 1

    def collect(self):
        """
        트랜잭션 밖에서 읽고, 양보나 예산 소진을 처리한다

        Returns:
            ScanSummary | None: 스캔 요약, 이벤트 스캔에 양보해 작업을 미뤘으면 None
        """
        verify = self.verify
        try:
            with guard_requests(self.check, pacing=ScanStore(self.runtime.repo)):
                scan = ScanService(self.runtime.worker.orchestrator)
                scan.artifact_processes = getattr(getattr(self.runtime.worker, "service", None), "artifact_processes", 1)
                scan.artifact_limits = getattr(getattr(self.runtime.worker, "service", None), "artifact_limits",
                                               scan.artifact_limits)
                summary = scan.run(
                    self.collector,
                    source_connection_id=self.job.connection_id,
                    scan_id=self.job.id,
                    verify=verify,
                    verify_config=self.runtime.worker.verify_config(
                        check=self.check,
                        spend_request=self.budget.consume,
                        source_connection_id=self.job.connection_id,
                    ),
                    reconcile_objects=True,
                    write_context=lambda: self.runtime.tasks.fenced(
                        self.task["id"], self.task["token"]
                    ),
                    commit_objects=self.commit_objects,
                    batchable=self.batchable,
                    bytes_left=self.bytes_left,
                    deadline=self.wrap_up(),
                )
                self.settling = True
                for part in self.parts:
                    if hasattr(part, "confirm_before_start"):
                        part.confirm_before_start(str(self.job.id))
        except CollectorError as exc:
            if exc.code == YIELD_CODE and self.yielding:
                self.runtime.tasks.defer(
                    self.task["id"],
                    self.task["token"],
                    YIELD_CODE,
                    delay_seconds=SCAN_YIELD_DEFER_SECONDS,
                    checkpoint={
                        "requests": self.budget.used,
                        "seconds": self.elapsed(),
                        "yielded_to": self.yielding,
                    },
                )
                logger.info(
                    "root task %s yields to change scan %s of its root",
                    self.task["id"],
                    self.yielding,
                )
                return
            if (
                exc.code.startswith("BUDGET_")
                and int(self.checkpoint.get("requests", 0)) != self.budget.used
            ):
                self.runtime.tasks.amend_checkpoint(
                    self.task["id"],
                    self.task["token"],
                    {"requests": self.budget.used, "seconds": self.elapsed()},
                )
            raise
        finally:
            # 작업자 디스크에 받아 둔 것(이력 pack)을 쓰는 루트는 검사가 끝난 뒤에 놓는다(지연 읽기가 다 끝난 뒤)
            for part in self.parts:
                if callable(getattr(part, "close", None)):
                    part.close()
        return summary
