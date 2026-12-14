"""
루트 스캔 한 번: 준비 -> 수집 -> 원자적 완료

1. 준비: 저장된 상태와 체크포인트를 읽고(_load_state), 탐지 정책이 바뀌었으면 낡은 커서를 무효로 하며(_align_policy),
   이미 현재 정책으로 훑은 정책 훑기면 바로 끝낸다(_finish_current_policy)
2. 읽기 방식 고르기: 승인된 방식(BASELINE·DELTA·RECONCILE·EVENT·INVENTORY)을 정한다(_select_mode)
    2-1. 예전 커밋에서 본 노출 하나의 다시 검사(루트의 history_commit)는 그 커밋의 정확 경로만 이력 방식으로 읽어 그 이력 노출에
         맞추고, 루트 상태는 바꾸지 않는다(_save_history_rescan)
3. 수집 준비: 알려진 노출과 지켜볼 키를 읽고(_load_observations), 이어 읽을 커서와 남은 몫을 정한다(_prepare_cursor,
   _prepare_collection). 몫이 바닥났으면 나누어 쓰거나 멈춘다(_stop_exhausted)
4. 수집: 수집기를 만들고 RootScanProgress가 읽는다
5. 완료: 커밋한 개수와 빈틈을 합쳐(_coverage), 한 트랜잭션에서 수집기가 증명한 제거를 반영하고
   (_reconcile_observations) 루트 근거를 저장하며 작업을 끝낸다(_save_root)
    5-1. 다시 검사한 저장소 경로(소스 모듈에 unreachable_commits가 있는 소스)는 그 경로의 이력 노출을 남긴 커밋이
         브랜치에서 사라졌는지 트랜잭션 밖에서 확인하고(_history_gone), 사라졌으면 같은 트랜잭션에서 거두며 이력 진행을
         지운다(_remove_history)

수집기는 작업자의 팩토리 뒤에 둔다. 시도마다의 예산과 체크포인트 콜백은 RootScanProgress가 맡고,
이 모듈은 읽기 방식 고르기와 마지막 상태를 맡는다.
"""

from __future__ import annotations

import copy
import datetime as dt
import time
from dataclasses import dataclass

from cremore.config import HISTORY_STATE_BYTES
from cremore.config import RUNTIME_DELTA_OVERLAP as OVERLAP
from cremore.engine.collector.collector_base_engine import CollectorError, guard_requests
from cremore.engine.scanning import scope_engine as scope
from cremore.engine.scanning.root_state_engine import (
    FAILURE_KEY_LIMIT,
    STOP_COUNTS,
    bounded_state,
    failure_state,
    gap_list,
    inside,
    resumable,
)
from cremore.engine.scanning.scope_engine import root_identity
from cremore.engine.source.source_contract_model import (
    EXACT_FIELDS,
    RESOURCE_SOURCE,
    S3_LIKE_RESOURCE_TYPES,
)
from cremore.engine.source.source_registry_engine import BY_RESOURCE_TYPE
from cremore.engine.store.scan_store import ScanStore, stable_digest
from cremore.engine.store.task_store import TaskStore
from cremore.service.scan_root_progress_service import RootScanProgress


@dataclass
class RootCompletion:
    """
    최종 트랜잭션이 쓰는 근거 (불완전한 수집 범위 포함)

    coverage는 저장할 범위 카운터, failures는 읽지 못한 키, complete는 실패·건너뜀 없이 끝났는지,
    whole은 루트 전체를 읽은 실행인지, gaps는 살피지 못한 위치, gaps_over는 빈틈 목록이 넘쳤는지다.
    """

    coverage: dict
    failures: set
    complete: bool
    whole: bool
    gaps: list
    gaps_over: bool


class RootScanExecution:
    """루트 한 번 시도 (바뀌는 상태는 작업끼리 나누지 않는다)"""

    def __init__(self, runtime, job, task):
        """
        시도 하나를 만든다

        Args:
            runtime: 스캔 런타임 (작업자·저장소·임대 펜스)
            job: 범위 실행 작업
            task: 맡은 루트 태스크 (id·token·payload·checkpoint)
        """
        self.runtime, self.job, self.task = runtime, job, task

    def run(self):
        """
        루트 스캔 한 번을 끝까지 돌린다 (모듈 설명의 1~5단계)

        이벤트 스캔에 양보했거나 몫을 나누어 쓰기로 했으면 작업을 미룬 채 돌아온다.
        """
        # 1. 준비: 상태와 체크포인트를 읽고 정책에 맞춘다
        self.runtime.validate(self.job)
        self._load_state()
        self._align_policy()
        if self._finish_current_policy():
            return
        # 2. 읽기 방식 고르기
        self._select_mode()
        # 3. 수집 준비: 노출·커서·남은 몫
        self._load_observations()
        self.progress = RootScanProgress(self)
        self._prepare_cursor()
        self._prepare_collection()
        if self._stop_exhausted():
            return
        # 4. 수집
        self.collector = self.runtime.worker.collector_factory(
            self.job.model_copy(update={"payload": self.collector_payload})
        )
        self.progress.start(self)
        if not self.partial_target and self.requested not in ("EVENT", "INVENTORY"):
            for part in self.progress.parts:
                if hasattr(part, "record_attempt"):
                    part.record_attempt = self._record_attempt
        summary = self.progress.collect()
        if summary is None:
            return
        # 5. 완료: 한 트랜잭션에서 제거를 반영하고 루트 근거를 저장한다 (다시 검사한 경로의 이력은 트랜잭션 밖에서 확인)
        gone = self._history_gone()
        completion = self._coverage(summary)
        with self.runtime.tasks.fenced(self.task["id"], self.task["token"]) as repo:
            self.runtime.validate(self.job, repo)
            self._reconcile_observations(repo, completion)
            self._remove_history(repo, gone)
            self._save_root(repo, completion)

    def _record_attempt(self, attempt: dict) -> None:
        """
        수집기가 서버에 보낸 시도를 결과와 상관없이 바로 루트 상태에 따로 남김(durable_state에 합침 — 뒤에 수집이 실패해도
        다음 증분 실행이 곧바로 다시 보내지 않는다. 끝까지 가면 _save_root가 수집기의 durable_state로 덮는다). 태스크 임대
        안(fenced)에서만 쓴다: 임대를 잃은 작업자가 다른 작업자의 기록을 덮지 않는다

        Args:
            attempt: {last_attempt, attempt_failures}

        Raises:
            LeaseLostError: 임대를 잃었거나 실행이 멈췄을 때(아무것도 쓰지 않는다)
        """
        with self.runtime.tasks.fenced(self.task["id"], self.task["token"]) as repo:
            store = ScanStore(repo)
            saved = dict(store.root(self.state_id))
            saved["durable_state"] = {**(saved.get("durable_state") or {}), **attempt}
            store.save_root(self.state_id, self.job.connection_id, saved)
        self.state["durable_state"] = {**(self.state.get("durable_state") or {}), **attempt}

    def _load_state(self):
        """이번 시도의 영속 루트 상태와 체크포인트를 읽는다"""
        self.payload = self.task["payload"]
        self.root = copy.deepcopy(self.payload["scope"])
        self.state_id = root_identity(self.job.connection_id, self.root)
        self.state = dict(ScanStore(self.runtime.repo).root(self.state_id))
        self.checkpoint = dict(self.task.get("checkpoint") or {})
        self.start = self.checkpoint.get("scan_start") or dt.datetime.now(dt.UTC).isoformat()
        self.checkpoint["scan_start"] = self.start
        self.evidence = self.runtime.worker.orchestrator.detection_evidence
        self.digest = self.evidence["detection_policy_digest"]
        self.requested = self.payload.get("mode", "BASELINE")
        # 이 시도의 확인 여부: 작업이 요청한 값과 작업자(설치 상한·활성 여부 확인 스위치)를 함께 본다. 읽기(RootScanProgress)와
        # 이력 진행(_load_observations·_save_history)이 같은 값을 쓴다
        requested = self.payload["job_payload"].get("verify")
        worker = self.runtime.worker.verify
        self.verify = worker if requested is None else bool(requested) and bool(worker)

    def _align_policy(self):
        """탐지 정책이 바뀐 커서는 무효로 하되 이미 쓴 예산과 재시도 근거는 지킨다"""
        if self.state.get("resume_detection_digest") != self.digest or self.state.get(
            "retry_overflow"
        ):
            self.state.pop("resume_after", None)
            self.state.pop("resume_detection_digest", None)
        if self.checkpoint.get("detection_digest") != self.digest:
            self.checkpoint.pop("last_key", None)
            self.checkpoint.pop("resume_start", None)
            self.checkpoint.pop("retried", None)
        self.checkpoint["detection_digest"] = self.digest
        self.checkpoint.update(self.evidence)
        failures_seen = stable_digest(self.state.get("failed_keys") or [])
        if (
            not self.checkpoint.get("retried")
            or self.checkpoint.get("failures_seen") != failures_seen
        ):
            self.checkpoint.update(
                failure_state(
                    set(self.state.get("failed_keys") or [])
                    | set(self.checkpoint.get("failed_keys") or []),
                    overflow=self.checkpoint.get("retry_overflow"),
                )
            )
        self.checkpoint["failures_seen"] = failures_seen

    def _finish_current_policy(self):
        """이미 현재 정책으로 훑은 정책 훑기는 기존 범위 근거로 바로 끝낸다 (끝냈으면 True)"""
        if (
            self.requested == "POLICY_SWEEP"
            and self.state.get("watermark")
            and (self.state.get("detection_digest") == self.digest)
            and (not self.state.get("retry_overflow"))
            and (not self.state.get("failed_keys"))
        ):
            result = {
                "objects": 0,
                **{k: self.checkpoint[k] for k in STOP_COUNTS if k in self.checkpoint},
                "policy_current": 1,
                "failure_basis": scope.FAILURE_BASIS,
            }
            if self.state.get("inspection_gaps") or self.state.get("inspection_gaps_overflow"):
                result.update(
                    inspection_gaps=len(self.state.get("inspection_gaps") or []),
                    root_coverage_complete=False,
                )
                if self.state.get("inspection_gaps_overflow"):
                    result["inspection_gaps_overflow"] = True
            with self.runtime.tasks.fenced(self.task["id"], self.task["token"]) as repo:
                self.runtime.validate(self.job, repo)
                TaskStore(repo).finish(self.task["id"], self.task["token"], result)
            return True
        return False

    def _select_mode(self):
        """SaaS·클라우드 동작을 바꾸지 않고 승인된 읽기 방식을 고른다"""
        if self.root.get("history_commit"):
            # 예전 커밋에서 본 노출 하나의 다시 검사: 그 커밋의 정확 경로만 읽어 그 이력 노출에 맞춘다(지금 내용·이력 진행과 따로)
            self.partial_target, self.mode = True, "HISTORY"
            return
        if self.requested == "HISTORY":
            # 이력(예전 커밋·버전) 검사는 지금 내용의 워터마크·커서와 상관없이 자기 진행(state의 history)에서 잇는다
            self.partial_target, self.mode = False, "HISTORY"
            return
        self.partial_target = (
            self.payload["job_payload"].get("trigger") == "RESCAN"
            or "exact_keys" in self.root
            or "exact_paths" in self.root
        )
        self.mode = self.requested
        stale = self.state.get("detection_digest") != self.digest
        if not self.state.get("watermark") or stale or self.state.get("retry_overflow"):
            self.mode = "BASELINE"
        reconcile_age = self.payload["job_payload"].get("reconcile_if_older_than_seconds")
        reconciled_at = scope.parse_stamp(self.state.get("last_reconcile"))
        if (
            self.requested == "DELTA"
            and reconcile_age
            and (
                reconciled_at is None
                or (dt.datetime.now(dt.UTC) - reconciled_at).total_seconds() >= reconcile_age
            )
        ):
            self.mode = "RECONCILE"
        if self.requested == "EVENT":
            self.mode = "DELTA" if self.payload.get("full_delta") else "EVENT"
            if self.mode == "DELTA" and (self.state.get("retry_overflow") or stale):
                self.mode = "BASELINE"
            if self.mode == "EVENT":
                if not self.payload.get("keys"):
                    raise CollectorError("EVENT_EXACT_TARGET_REQUIRED")
                field = EXACT_FIELDS[self.root["resource_type"]]
                self.root[field] = self.payload["keys"]
        if self.requested == "INVENTORY":
            if self.root["resource_type"] != "S3_BUCKET" or self.root.get("exact_keys"):
                raise CollectorError("INVENTORY_REQUIRES_S3_ROOT")
            from cremore.engine.scanning import inventory_manifest_store as inventory_manifests

            bindings = inventory_manifests.bindings(self.runtime.worker.settings, self.runtime.repo)
            pointer = bindings.get(f"{self.job.connection_id}/{self.root['provider_resource_id']}")
            if not pointer:
                raise CollectorError("INVENTORY_NOT_CONFIGURED")
            self.root["inventory"] = dict(pointer)
            old = self.state.get("inventory") or {}
            if (
                old.get("digest") == self.digest
                and old.get("manifest_bucket") == pointer["manifest_bucket"]
                and (old.get("manifest_key") != pointer["manifest_key"])
            ):
                self.root["inventory"]["prior_manifest_key"] = old.get("manifest_key")
            self.mode = "INVENTORY"

    def _load_observations(self):
        """수집을 시작하기 전에 알려진 노출과 지켜볼 키를 읽는다"""
        stamp = scope.parse_stamp(self.state.get("watermark"))
        if self.mode == "DELTA" and stamp is not None:
            self.root["watermark_since"] = (stamp - OVERLAP).isoformat()
        self.root["failed_keys"] = list(self.state.get("failed_keys") or [])
        # 수집기가 '다 읽은 곳'으로 남긴 상태(Jenkins 빌드 번호·Teams 스레드 시각·배포물 안 이어 읽을 자리)도 탐지 정책이 바뀌면
        # 버린다 — 이력처럼 예전 빌드 로그·메시지도 새 규칙으로 다시 읽는다(남기면 규칙이 바뀌어도 그 내용은 옛 결과 그대로다).
        # 시간 한도로 멈춘 실행이 남긴 상태는 그때의 정책을 함께 적는다(멈춘 실행은 detection_digest를 바꾸지 않는다)
        same_policy = self.state.get("provider_state_digest", self.state.get("detection_digest")) == self.digest
        self.root["provider_state"] = dict(self.state.get("provider_state") or {}) if same_policy else {}
        # 실행이 완전하지 않아도 남는 수집기 상태(EC2 서버 검사의 마지막 서버 검사 시각·한 번 보이지 않은 위치)
        self.root["durable_state"] = dict(self.state.get("durable_state") or {})
        source_type = RESOURCE_SOURCE[self.root["resource_type"]]
        # 이력 검사는 이력에서 본 노출만, 지금 내용의 검사는 그 밖의 노출만 맞춘다
        history = self.mode == "HISTORY"
        self.known = [
            e
            for e in self.runtime.repo.exposures_for_root(
                self.job.connection_id,
                source_type,
                self.root["provider_resource_id"],
                page_id=self.root["provider_resource_id"] if source_type == "notion" else None,
            )
            if inside(self.root, e) and bool(e.metadata.get("history")) == history
        ]
        if history and not self.root.get("history_commit"):
            saved = dict(self.state.get("history") or {})
            # 탐지 정책이 바뀌면 이력도 새 규칙으로 처음부터 다시 읽는다(캐시도 그 정책으로 다시 쓴다). 확인하지 않고 걸은 이력도
            # 확인하는 지금은 처음부터 다시 읽는다 — 이미 걸은 커밋·버전은 다시 오지 않아 그때 찾은 키가 확인 전으로 남는다
            current = saved.get("detection_digest") == self.digest and (saved.get("verified") or not self.verify)
            self.root["history_state"] = saved.get("progress") if current else None
            # 커밋별 파일 머리 결과(정확한 커밋 SHA·경로 → blob ID)는 탐지 정책과 상관없는 사실이라 정책이 바뀌어도 그대로 쓴다
            self.root["history_heads"] = self.state.get("history_heads")
        self.root["watched_keys"] = sorted(
            {
                e.location
                for e in self.known
                if e.status != "REMOVED"
            }
            | set(self.root["failed_keys"])
        )
        self.exposed = {e.location for e in self.known}

    def _prepare_cursor(self):
        """현재 정책을 아직 증명하는 커서에서만 이어 읽는다"""
        self.resumable = resumable(self.payload)
        cursor = self.state.get("resume_after") or ""
        if self.resumable:
            self.checkpoint.setdefault("resume_start", cursor)
        carried = self.checkpoint.get("last_key") or (cursor if self.resumable else "")
        self.retried = bool(self.checkpoint.get("retried")) and bool(carried) and self.resumable
        if carried and self.resumable:
            self.root["start_after"] = carried
            self.root["failed_keys"] = (
                list(self.checkpoint.get("failed_keys") or [])
                if self.retried
                else sorted(
                    set(self.root["failed_keys"]) | set(self.checkpoint.get("failed_keys") or [])
                )
            )
        self.before = (
            {key for key in self.root["failed_keys"] if key <= carried} if self.retried else set()
        )

    def _prepare_collection(self):
        """남은 몫과 수집기에 줄 입력을 계산한다"""
        self.remaining = {
            k: max(0, int(v) - int(self.checkpoint.get(k, 0)))
            for k, v in self.payload["budgets"].items()
        }
        self.limits = dict(self.payload["budgets"])
        if "seconds" in self.remaining and self.payload.get("deadline_at") is not None:
            # 실행의 마감(벽시계)까지 남은 시간: 이 루트가 앞 시도에서 쓴 시간은 한도에 더해 경과 시간 비교가 그대로 맞는다
            left = max(0, int(float(self.payload["deadline_at"]) - time.time()))
            self.remaining["seconds"] = left
            self.limits["seconds"] = int(self.checkpoint.get("seconds", 0)) + left
        self.collector_payload = {
            **self.payload["job_payload"],
            "roots": [self.root],
            "budgets": {k: v for k, v in self.remaining.items() if k != "bytes"},
            "scan_mode": self.mode,
            # 요청한 방식(증분 실행이 상태 때문에 전체 읽기로 바뀌어도 원래 요청을 안다 — EC2 서버 검사는 증분 요청에 돌지 않는다)
            "requested_mode": self.requested,
            "_lazy": True,
        }

    def _stop_exhausted(self):
        """바닥난 몫은 다른 루트와 나누어 쓰고, 나눌 수 없으면 멈춘 루트를 내구 저장하며 끝낸다 (몫이 바닥났으면 True)"""
        if any(int(v) <= 0 for v in self.remaining.values()):
            exhausted = [k for k, v in self.remaining.items() if int(v) <= 0]
            # 마감(벽시계)이 지난 실행은 형제에게 받을 시간이 없다
            wall = "seconds" in exhausted and self.payload.get("deadline_at") is not None
            if not wall and self.runtime.worker.share_budget(self.task, exhausted, "BUDGET_ROOT_SHARE"):
                return True
            with self.runtime.tasks.fenced(self.task["id"], self.task["token"]) as repo:
                self.runtime.finish_budget_stop(self.job, self.task, repo, "BUDGET_ROOT_SHARE")
            return True
        return False

    def _coverage(self, summary):
        """커밋한 개수와 빈틈을 합친다 (일부만 읽은 것을 없음으로 보지 않는다)"""
        self.before.difference_update(
            *(getattr(part, "confirmed_missing_keys", ()) for part in self.progress.parts)
        )
        archived_before = len(self.before.intersection(self.checkpoint.get("archived_keys") or []))
        coverage = dict(getattr(self.collector, "coverage", None) or {})
        failures = set(self.checkpoint.get("failed_keys") or [])
        for part in self.progress.parts:
            failures.update(getattr(part, "failed_keys", set()))
            failures.update(getattr(part, "failed_page_ids", set()))
        self.checkpoint.update(
            failure_state(
                failures,
                overflow=self.checkpoint.get("retry_overflow")
                or any(getattr(part, "retry_overflow", False) for part in self.progress.parts),
            )
        )
        coverage.update(
            objects=int(self.checkpoint.get("objects", summary.objects)),
            findings=int(self.checkpoint.get("findings", summary.findings)),
            failed=summary.objects_failed + len(self.before) - archived_before,
            timings=summary.timings,
            reused=summary.reused,
            extraction_reasons=dict(self.checkpoint.get("extraction_reasons") or {}),
            skipped_unsupported=int(
                self.checkpoint.get("skipped_unsupported", summary.skipped_unsupported)
            ),
            # 수집기가 이름만 보고 받지 않은 미디어(객체가 없어 검사 요약에 없다)도 더한다.
            # 한계: 이어 도는 실행은 이번 구간에서 건너뛴 수만 더한다
            skipped_media=int(self.checkpoint.get("skipped_media", summary.skipped_media))
            + sum(int(getattr(part, "skipped_media", 0) or 0) for part in self.progress.parts),
            # 크기가 객체 상한을 넘어 수집기가 받지 않았거나 조각 검사로도 보지 않은 파일(글이 아님·1 GiB 넘음 — 읽기 실패가 아니다)
            skipped_oversize=sum(int(getattr(part, "skipped_oversize", 0) or 0) for part in self.progress.parts),
            partially_inspected=int(
                self.checkpoint.get("partially_inspected", summary.partially_inspected)
            ),
            failure_basis=scope.FAILURE_BASIS,
            **self.evidence,
            requests=self.progress.budget.used,
            bytes=self.checkpoint.get("bytes", 0),
            count_basis="COMMITTED_OBJECT_ATTEMPTS",
        )
        if archived_before:
            coverage.update(
                skipped=int(coverage.get("skipped", 0)) + archived_before,
                skipped_archived=int(coverage.get("skipped_archived", 0)) + archived_before,
            )
        # 마무리 시각에 걸린 배포물에서 멈춘 실행(검사 service가 멈춤): 수집기가 멈춘 것처럼 남은 것을 건너뛴 것으로 센다
        if getattr(summary, "stopped_reason", None) and not coverage.get("stopped_reason"):
            coverage.update(stopped_reason=summary.stopped_reason, skipped=int(coverage.get("skipped", 0)) + 1)
        self.left_listed = int(getattr(summary, "left_listed", 0) or 0)
        if self.checkpoint.get("retry_overflow"):
            coverage.update(root_coverage_complete=False, stopped_reason="RETRY_STATE_OVERFLOW")
        complete = not (
            coverage["failed"]
            or coverage.get("skipped")
            or coverage.get("stopped_reason")
            or (coverage.get("root_coverage_complete") is False)
        )
        whole = (
            not self.partial_target
            and self.requested not in ("EVENT", "INVENTORY")
            and (not self.root.get("start_after"))
        )
        full = whole and complete and (self.mode in ("BASELINE", "RECONCILE"))
        gaps, gaps_over = gap_list(
            self.progress.gaps_run
            if full
            else {**self.progress.gaps_left, **self.progress.gaps_run}
        )
        gaps_over = (
            gaps_over
            or self.progress.gaps_cut
            or (not full and bool(self.checkpoint.get("carried_overflow")))
        )
        coverage["inspection_gaps"] = len(gaps)
        if gaps_over:
            coverage["inspection_gaps_overflow"] = True
        if (
            gaps
            or gaps_over
            or coverage["skipped_unsupported"]
            or coverage["skipped_media"]
            or coverage["skipped_oversize"]
            or coverage["partially_inspected"]
        ):
            coverage["root_coverage_complete"] = False
        return RootCompletion(coverage, failures, complete, whole, gaps, gaps_over)

    def _reconcile_observations(self, repo, completion):
        """수집기가 증명한 제거와 바뀌지 않은 판만 반영한다"""
        if self.mode == "HISTORY":
            # 이력 검사는 읽지 않았거나 커밋이 사라졌다는 이유로 이력 노출을 거두지 않는다 (같은 blob을 지금 규칙으로 다시
            # 읽어 맞지 않으면 reconcile_resource가, 그 경로를 다시 검사해 커밋이 브랜치에서 사라졌으면 _remove_history가 거둔다)
            return
        for part in self.progress.parts:
            confirmed = set(getattr(part, "confirmed_missing_keys", set()))
            missing = set(confirmed)
            if (
                getattr(part, "listing_complete", False)
                and (not self.partial_target)
                and (self.requested != "EVENT")
            ):
                if self.root["resource_type"] in S3_LIKE_RESOURCE_TYPES:
                    missing.update(getattr(part, "missing_keys", set()))
                elif getattr(BY_RESOURCE_TYPE.get(self.root["resource_type"]), "CONFIRMS_REMOVALS", False):
                    # 트리를 끝까지 나열한 전체 읽기: 나열에 없는 경로의 노출은 그 파일이 지워진 것이다
                    missing.update(
                        e.location for e in self.known if e.location not in part.listed_paths
                    )
            if not self.partial_target and self.requested != "EVENT":
                missing.update(getattr(part, "missing_after_start", ()))
            completion.failures.difference_update(missing)
            affected = set()
            unchanged = set(getattr(part, "unchanged_locations", ())) - missing
            revisions = getattr(part, "unchanged_revisions", {})
            for exposure in self.known:
                # Notion은 수집기가 확인한 지워짐(휴지통)만 거둔다: 검색에 없거나 404인 페이지는 색인이 늦었거나 공유를 끊은 것과
                # 가를 수 없다
                if exposure.location in (confirmed if exposure.source_type == "notion" else missing):
                    repo.mark_exposure_removed(exposure.id)
                    affected.add(exposure.credential_id)
                elif (
                    exposure.location in unchanged
                    and exposure.metadata.get("revision")
                    and (revisions.get(exposure.location) == exposure.metadata["revision"])
                ):
                    repo.mark_exposure_seen(exposure.id)
            for cid in affected:
                repo.repair_finding_rollup(cid)

    def _history_gone(self):
        """
        다시 검사한 저장소 경로의 열린 이력 노출 중 그 커밋이 걸을 브랜치 어디에서도 닿지 않는 것 (SaaS·클라우드를 읽으므로
        트랜잭션 밖에서 부른다 — 판단은 소스 모듈의 unreachable_commits)

        이력을 다시 써(강제 push) 커밋이 브랜치에서 사라졌으면 그 경로의 이력 노출도 거둔다. 확인하지 못한 것(읽기 실패·
        한도·예산·커밋 표지 없음)은 거두지 않는다.

        Returns:
            list[Exposure]: 거둘 이력 노출
        """
        paths = set(self.root.get("exact_paths") or [])
        # 이력 커밋이 닿는지 볼 수 있는 소스만(source 모듈의 unreachable_commits)
        find = getattr(BY_RESOURCE_TYPE.get(self.root["resource_type"]), "unreachable_commits", None)
        if (self.payload["job_payload"].get("trigger") != "RESCAN" or not callable(find)
                or not paths or len(self.progress.parts) != 1):
            return []
        rows = [e for e in self.runtime.repo.exposures_for_root(
                    self.job.connection_id, RESOURCE_SOURCE[self.root["resource_type"]], self.root["provider_resource_id"])
                if e.metadata.get("history") and e.status != "REMOVED" and e.location in paths]
        if not rows:
            return []
        with guard_requests(self.progress.check, pacing=ScanStore(self.runtime.repo)):
            gone = find(self.progress.parts[0], [e.metadata.get("commit_sha") for e in rows])
        return [e for e in rows if e.metadata.get("commit_sha") in gone]

    def _remove_history(self, repo, gone):
        """
        커밋이 브랜치에서 사라진 이력 노출을 거두고 이 저장소 루트의 이력 진행을 지운다

        다음 이력 검사는 닿는 이력 전체를 처음부터 다시 읽어, 다른 커밋에 같은 값이 남았으면 같은 노출 행을 다시 연다.

        Args:
            repo: 임대 펜스에 묶인 저장소
            gone: _history_gone이 고른 이력 노출
        """
        if not gone:
            return
        affected = set()
        for exposure in gone:
            repo.mark_exposure_removed(exposure.id)
            affected.add(exposure.credential_id)
        # 이력 검사의 루트는 승인한 루트 그대로다: 브랜치를 고르지 않은 루트면 다시 검사가 기본 브랜치를 붙였으므로 둘 다 본다
        store = ScanStore(repo)
        for state_id in {self.state_id, root_identity(self.job.connection_id, {**self.root, "ref": None})}:
            if state_id == self.state_id:
                if self.state.pop("history", None) is not None:  # 이 상태는 _save_root가 저장한다
                    self.history_cleared = True
                continue
            state = dict(store.root(state_id))
            if state.pop("history", None) is not None:
                store.save_root(state_id, self.job.connection_id, state)
        for cid in affected:
            repo.repair_finding_rollup(cid)

    def _save_history(self, repo, completion):
        """
        이력 검사의 진행만 저장한다 (지금 내용의 워터마크·커서·재시도 목록은 건드리지 않는다)

        멈추지 않고 끝난 실행의 진행만 저장한다: 예산으로 멈춘 실행은 어디까지 커밋됐는지 확정하지 못하므로 다음 실행이
        같은 곳부터 다시 읽는다(캐시가 이미 읽은 내용을 다시 받지 않게 한다). 한도가 모자라 아무것도 읽지 않은 실행은
        진행·따라잡음을 그대로 두고 시도 시각만 남긴다(한 주기 뒤 다시 본다).
        """
        new_state = dict(self.state)
        part = self.progress.parts[0] if len(self.progress.parts) == 1 else None
        progress = getattr(part, "history_progress", None)
        progress = bounded_state(progress() if callable(progress) else None, HISTORY_STATE_BYTES)
        heads = getattr(part, "history_heads", None)
        if callable(heads):  # 파일 머리 결과는 진행과 따로 남긴다(예산으로 멈춘 실행이 읽은 것도 다음 실행이 다시 묻지 않게)
            new_state["history_heads"] = heads()
        if getattr(part, "history_clone_code", None):
            completion.coverage["history_clone_code"] = part.history_clone_code
        if isinstance(getattr(part, "history_scope", None), dict):
            completion.coverage["history_scope"] = part.history_scope  # 걸은 범위(저장소 전체 이력이 아니다)
        if getattr(part, "history_deferred", False):
            completion.coverage["history_deferred"] = "GITHUB_QUOTA"
        elif progress is not None and not completion.coverage.get("stopped_reason"):
            caught_up = bool(getattr(part, "history_caught_up", False))
            new_state["history"] = {
                "progress": progress, "detection_digest": self.digest, "finished_at": self.start,
                "caught_up": caught_up, "verified": bool(self.verify),
            }
            completion.coverage["history_caught_up"] = caught_up
        else:
            completion.coverage["root_coverage_complete"] = False
        new_state["history_attempted_at"] = self.start
        new_state["last_history_coverage"] = completion.coverage
        ScanStore(repo).save_root(self.state_id, self.job.connection_id, new_state)
        self.checkpoint["requests"] = self.progress.budget.used
        self.progress.save_checkpoint(repo)
        TaskStore(repo).finish(self.task["id"], self.task["token"], completion.coverage)

    def _save_history_rescan(self, repo, completion):
        """
        예전 커밋 하나를 다시 읽은 실행은 작업만 끝낸다

        그 커밋 하나를 읽은 것은 지금 내용의 근거(워터마크·재시도·빈틈)도 이력 진행도 아니다. 커밋이 브랜치에서 사라져
        이력 진행을 지웠을 때만 그 상태를 저장하고, 결과에 커밋이 사라졌음을 남긴다.
        """
        if getattr(self, "history_cleared", False):
            ScanStore(repo).save_root(self.state_id, self.job.connection_id, self.state)
        part = self.progress.parts[0] if len(self.progress.parts) == 1 else None
        if getattr(part, "history_reach", None) is False:
            completion.coverage["history_commit_gone"] = True
        self.checkpoint["requests"] = self.progress.budget.used
        self.progress.save_checkpoint(repo)
        TaskStore(repo).finish(self.task["id"], self.task["token"], completion.coverage)

    def _save_root(self, repo, completion):
        """루트 근거를 저장하고 쓰지 않은 예약을 돌려주며 한 트랜잭션에서 작업을 끝낸다"""
        if self.root.get("history_commit"):
            self._save_history_rescan(repo, completion)
            return
        if self.mode == "HISTORY":
            self._save_history(repo, completion)
            return
        new_state = dict(self.state)
        if (
            self.requested not in ("EVENT", "INVENTORY")
            and (not self.partial_target)
            and (not self.checkpoint.get("retry_overflow"))
            and (
                not self.state.get("retry_overflow")
                or (
                    completion.complete
                    and (not completion.failures)
                    and (not self.root.get("start_after"))
                )
            )
            and (not completion.coverage.get("stopped_reason"))
            and (
                completion.complete
                or (self.state.get("watermark") and len(completion.failures) <= FAILURE_KEY_LIMIT)
            )
        ):
            new_state["watermark"] = self.start
            new_state["detection_digest"] = self.digest
            if (
                self.mode in ("BASELINE", "RECONCILE")
                and completion.complete
                and (not self.root.get("start_after"))
            ):
                new_state["last_reconcile"] = self.start
        new_state.update(
            inspection_gaps=completion.gaps, inspection_gaps_overflow=completion.gaps_over
        )
        provider_state = (
            bounded_state(getattr(self.progress.parts[0], "provider_state", None))
            if len(self.progress.parts) == 1
            else None
        )
        # 수집기 상태는 실패 없이 끝났거나 예산으로 멈춘 실행에서 저장한다: 멈춤(수집기·검사 service가 객체 사이에서 멈춘 것 —
        # 끊긴 실행은 여기 오지 않는다)도 그때까지 검사한 것은 모두 저장했으니, 다 읽은 곳·배포물 안 자리를 남겨야 다음 실행이
        # 처음부터 다시 읽지 않는다. 목록에서 읽고 검사하지 않은 객체가 남았으면 수집기 상태가 그만큼 앞서 있어 남기지 않는다
        budget_stop = str(completion.coverage.get("stopped_reason") or "").startswith("BUDGET_")
        if (
            provider_state is not None
            and (not self.partial_target)
            and (self.requested not in ("EVENT", "INVENTORY"))
            and (not completion.coverage.get("failed"))
            and (completion.complete or (budget_stop and not getattr(self, "left_listed", 0)))
        ):
            new_state["provider_state"] = provider_state
            new_state["provider_state_digest"] = self.digest
        # 다 읽은 지금 내용 검사가 본 브랜치 커밋: 변경 피드의 첫 확인이 이 커밋부터 비교해, 검사와 첫 확인 사이에 올라온 커밋도
        # 읽는다(없으면 첫 확인은 그때의 머리를 기록만 해 그 사이 커밋을 다음 전체 검사까지 아무도 읽지 않았다)
        head = getattr(self.progress.parts[0], "commit_sha", None) if len(self.progress.parts) == 1 else None
        if (isinstance(head, str) and head and completion.complete and not self.partial_target
                and self.requested not in ("EVENT", "INVENTORY")):
            new_state["scanned_head"] = head
        # 수집기가 완전성과 상관없이 남기는 상태(durable_state): 일부 서버가 실패·건너뛰어도 서버 검사 시각과 노출 닫기의
        # '한 번 보이지 않음' 표시는 남아야 한다. 범위를 좁힌 실행·이벤트 실행은 남기지 않는다
        durable = getattr(self.progress.parts[0], "durable_state", None) if len(self.progress.parts) == 1 else None
        if isinstance(durable, dict) and not self.partial_target and self.requested not in ("EVENT", "INVENTORY"):
            kept = bounded_state(durable)
            if kept is not None:
                new_state["durable_state"] = kept
        if self.mode == "INVENTORY":
            completion.coverage["coverage_basis"] = "INVENTORY_REPORT_ONLY"
            completion.coverage["root_coverage_complete"] = False
            if completion.complete and self.progress.parts[0].inventory_complete:
                new_state["inventory"] = {
                    **self.root["inventory"],
                    "digest": self.digest,
                    "timestamp": self.progress.parts[0].manifest_timestamp,
                }
        cleared_overflow = (
            completion.complete
            and (not completion.failures)
            and (not self.partial_target)
            and (self.requested not in ("EVENT", "INVENTORY"))
            and (not self.root.get("start_after"))
        )
        new_state.update(
            failure_state(
                completion.failures,
                overflow=self.checkpoint.get("retry_overflow")
                or (self.state.get("retry_overflow") and (not cleared_overflow)),
            )
        )
        reached = self.checkpoint.get("last_key") or ""
        if budget_stop and reached and self.resumable and (not self.partial_target):
            new_state["resume_after"] = reached
            new_state["resume_detection_digest"] = self.digest
        elif completion.complete:
            new_state.pop("resume_after", None)
            new_state.pop("resume_detection_digest", None)
        new_state["last_coverage"] = completion.coverage
        ScanStore(repo).save_root(self.state_id, self.job.connection_id, new_state)
        self.checkpoint["requests"] = self.progress.budget.used
        self.progress.save_checkpoint(repo)
        TaskStore(repo).finish(self.task["id"], self.task["token"], completion.coverage)
