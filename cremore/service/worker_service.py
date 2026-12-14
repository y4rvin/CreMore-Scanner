"""
스캔 작업자: 대기열의 작업을 가져가 실행한다

1. 트리거 폴링: 일정·변경 피드·대기열 이벤트·다시 평가, 1분마다 유지 보수(AWS 신원·건강·감사 체인·정리 등)
2. 태스크 하나 가져가기: 이 실행 역할에 맞는 태스크를 리스와 함께 잡는다 (제어 역할은 가져가지 않는다)
3. 작업 종류별 실행: 범위 스캔, 메타데이터·인벤토리 수집, 자격증명 확인, 카탈로그 새로 고침, 권한 확인 등.
   AWS 로그인이 끝났거나 승인되지 않은 신원으로 바뀌었으면 기다린다
4. 결과 기록: 실패한 작업 하나가 작업자를 멈추지 않는다. 예외 문구 없이 안전한 오류 코드로 FAILED를 남기고 계속 돈다

연결 전체를 끝까지 읽은 스캔만 더는 보지 못한 노출을 거둔다.
"""

from __future__ import annotations

import datetime as _dt
import logging
import signal
import threading
import time
import uuid
from collections.abc import Callable
from contextlib import contextmanager, nullcontext
from typing import TYPE_CHECKING

from cremore.config import (
    AWS_ORG_DISCOVERY_INTERVAL_MINUTES,
    AWS_ORG_EVENT_RETRY_SECONDS,
    WORKER_CREDENTIAL_USAGE_MAX_SECONDS,
    WORKER_GRANTED_RETRY_SECONDS,
    WORKER_HTTP_TIMEOUT_SECONDS,
    WORKER_IDENTITY_RETRY_SECONDS,
    WORKER_IDLE_SECONDS,
    WORKER_MAINTENANCE_SECONDS,
    WORKER_PERMISSION_RETRY_SECONDS,
    WORKER_TRIGGER_POLL_SECONDS,
)
from cremore.config import WORKER_ALERT_GRACE_SECONDS as ALERT_GRACE_SECONDS
from cremore.config import WORKER_ALERT_SECONDS as ALERT_SECONDS
from cremore.config import WORKER_IDENTITY_TTL_SECONDS as _IDENTITY_TTL
from cremore.engine.aws.scanner_identity_engine import (
    APPROVED_IDENTITY_KEY,
    REFRESH_REQUEST_KEY,
    ROLE_CHECK_JOB,
    WORKER_IDENTITY_KEY,
)
from cremore.engine.collector.collector_base_engine import Collector, CollectorError, guard_requests
from cremore.engine.coverage import JOB_KIND as COVERAGE_JOB
from cremore.engine.coverage import METADATA_JOB_KIND
from cremore.engine.detection.coordinate_engine import for_scan
from cremore.engine.model.domain_model import ConnectionCheckEvent, ConnectionStatus, ScanJob
from cremore.engine.scanning.scope_engine import FAILURE_BASIS
from cremore.engine.store.scan_store import ScanStore
from cremore.service import detection_save_service as detection_save
from cremore.service.collector_factory_service import build_collector
from cremore.service.scan_orchestration_service import ScanOrchestrationService
from cremore.service.scan_service import ScanService
from cremore.service.task_finalization_service import finalize_runs
from cremore.utils.http_client import create_client
from cremore.utils.logger import STACK_ONLY, request_scope
from cremore.utils.private_file import touch

if TYPE_CHECKING:
    from cremore.engine.store.repository import Repository

logger = logging.getLogger(__name__)

CollectorFactory = Callable[[ScanJob], Collector]
CredentialChecker = Callable[
    [ScanJob], object
]  # -> cremore.service.credential_check_service.CredentialCheck
CatalogLister = Callable[[ScanJob], tuple[list[dict], str]]  # -> (리소스, 완전성)
CREDENTIAL_CHECK = "credential-check"
# 연결 마법사의 권한 확인 (cremore.service.onboarding_check_service)
PROVIDER_CHECK = "provider-check"
FINDING_CONTEXT = "finding-context"  # cremore.service.ownership_service.JOB_KIND


def _default_http_client(**kwargs):
    """기본 HTTP 클라이언트 (30초, 리다이렉트를 따르지 않는다)"""

    return create_client(timeout=WORKER_HTTP_TIMEOUT_SECONDS, follow_redirects=False, **kwargs)
SECRET_SCANNING = "github-secret-scanning"
CATALOG_REFRESH = "catalog-refresh"
SCOPE = "scope"
AWS_ROLE_CHECK = ROLE_CHECK_JOB
AWS_WORKER_IDENTITY = WORKER_IDENTITY_KEY
AWS_IDENTITY_REFRESH = REFRESH_REQUEST_KEY
AWS_APPROVED_IDENTITY = APPROVED_IDENTITY_KEY
# Slack 알림(cremore.service.alert_delivery_service)을 약 1초마다 자기 스레드에서 보내는 역할: 혼합 작업자의 제어 루프와
# 분리 배포의 제어 프로세스. 제어 프로세스만 웹훅·봇 토큰을 여는 제어 봉인 키와 전달 행 권한
# (cremore.engine.store.db_privilege_engine)을 가진다. 수집기 프로세스는 보내지 않는다
ALERT_ROLES = ("mixed", "control")


def _needs_aws(job: ScanJob) -> bool:
    """이 작업이 AWS 신원을 쓰는지 (S3·역할 확인·스캐너 역할·AWS 연결)"""
    p = job.payload or {}
    return bool(job.kind in ("s3", AWS_ROLE_CHECK) or p.get("scanner_role_arn") or p.get("source_type") == "s3"
                or "aws" in (p.get("connection_kind"), p.get("kind"), p.get("provider")))


class WorkerService:
    """스캔 작업자 하나 (작업 종류마다 주입한 수집기·확인기·클라이언트 생성기로 실행한다)"""

    def __init__(
        self,
        repo: Repository,
        orchestrator: ScanOrchestrationService | None = None,
        collector_factory: CollectorFactory | None = None,
        *,
        verify: bool | None = None,
        credential_checker: CredentialChecker | None = None,
        secret_scanning_reader: Callable[[ScanJob], dict] | None = None,
        catalog_lister: CatalogLister | None = None,
        settings=None,
        collection_only: bool = False,
        check_only: bool = False,
        sqs_client_factory=None,
        aws_identity_probe: Callable[[], dict] | None = None,
        aws_role_checker: Callable[[object], object] | None = None,
        org_client_factory: Callable[[], object] | None = None,
        control_tower_client_factory: Callable[[str, str], object] | None = None,
        lifecycle_sqs_client_factory: Callable[[str], object] | None = None,
        # 스윕 한 번의 (sso 클라이언트, 접근 토큰)을 돌려준다. 호출마다 만들므로 새 `aws sso login`으로 갱신한 토큰을
        # 재시작 없이 쓴다
        aws_sessions=None,
        aws_content_sessions=None,
        metadata_secret_resolver=None,
        # (payload, 루트, 상태, 요청 예산) -> {resource_id: Changes | 오류}. 연결 자격증명은 스캔과 같은 방식으로 연다
        change_reader: Callable[..., object] | None = None,
        # SaaS·클라우드 권한 확인(cremore.service.onboarding_check_service)에 쓰는 보통 HTTP 클라이언트
        http_client_factory: Callable[[], object] | None = None,
        # (작업, read, 루트, 요청 예산) -> 실행 계획에 대해 ``read(payload, roots, http_client=, request_budget=)``가 돌려주는 것
        # (Notion 실행의 페이지 머리, cremore.service.scan_runtime_service.ScanRuntimeService.plan). 작업 연결의 자격증명은
        # 스캔과 같은 방식으로 연다
        plan_reader: Callable[..., dict] | None = None,
        # (작업, 버킷, 요청 예산) -> 버킷 전체 나열을 나눌 키 구간 경계(cremore.engine.aws.s3_key_range_engine.boundaries)
        key_range_reader: Callable[..., list] | None = None,
    ) -> None:
        """
        작업자 만들기

        Args:
            repo: 저장소
            orchestrator: 스캔 조율 (없으면 기본 설정으로 만든다)
            collector_factory: 작업 -> 수집기 (없으면 build_collector)
            verify: 설치의 검증 상한 (작업마다 대시보드 스위치와 함께 본다)
            credential_checker: 연결 자격증명 확인기
            secret_scanning_reader: GitHub secret scanning 경고 읽기
            catalog_lister: 작업 -> (리소스, 완전성)
            settings: 설정
            collection_only: 추가 실행기는 발급 목록·메타데이터 수집만 맡는다.
            check_only: True면 연동 권한·AWS 역할 확인과 탐지 저장만 맡는다.
            sqs_client_factory: 이벤트 대기열(SQS) 클라이언트 생성기
            aws_identity_probe: 이 프로세스의 AWS 신원 조회
            aws_role_checker: 계정의 스캐너 역할 확인기
            org_client_factory: Organizations 클라이언트 생성기 (조직 계정 탐색을 켤 때)
            control_tower_client_factory: (관리 계정, 리전) -> Control Tower 클라이언트
            lifecycle_sqs_client_factory: Control Tower 수명 주기 이벤트 대기열 클라이언트 생성기
            aws_sessions: AWS 계정 세션
            aws_content_sessions: 콘텐츠 스캔용 AWS 세션
            metadata_secret_resolver: 메타데이터 수집용 비밀 해석기
            change_reader: 변경 피드 읽기
            http_client_factory: HTTP 클라이언트 생성기 (없으면 기본 30초 클라이언트)
            plan_reader: 실행 계획 읽기
            key_range_reader: 버킷 전체 나열을 나눌 키 구간 경계 찾기
        """
        self.repo = repo
        from cremore.engine.operations.process_role_checker import execution_role
        self.execution_role = execution_role(settings)
        self.collection_only = collection_only
        self.check_only = check_only
        from cremore.service import audit_integrity_service as audit_integrity

        audit_integrity.attach(repo, settings)  # 이 작업자가 쓰는 감사 행에 쓰는 순간의 MAC을 단다
        self.orchestrator = orchestrator or ScanOrchestrationService(repo)
        from cremore.engine.extraction.artifact_engine import limits_for
        self.service = ScanService(self.orchestrator,
                                   artifact_processes=getattr(settings, "artifact_scan_processes", 1),
                                   artifact_limits=limits_for(settings))
        self.collector_factory = collector_factory or build_collector
        self._verify = verify
        self.credential_checker = credential_checker
        self.secret_scanning_reader = secret_scanning_reader
        self.catalog_lister = catalog_lister
        self.settings = settings
        self.sqs_client_factory = sqs_client_factory
        # 둘 다 이 프로세스에서 돌아 스캔이 실제로 쓰는 자격증명을 본다
        self.aws_identity_probe = aws_identity_probe
        self.aws_role_checker = aws_role_checker
        # 선택: 조직의 계정을 읽기 전용으로 나열해 새 계정을 손으로 더하지 않아도 등록한다. 탐색이 꺼져 있으면 None
        self.org_client_factory = org_client_factory
        self.control_tower_client_factory = control_tower_client_factory
        self.lifecycle_sqs_client_factory = lifecycle_sqs_client_factory
        self.aws_sessions = aws_sessions
        self.aws_content_sessions = aws_content_sessions
        self.metadata_secret_resolver = metadata_secret_resolver
        self.change_reader = change_reader
        self.http_client_factory = http_client_factory or _default_http_client
        self.plan_reader = plan_reader
        self.key_range_reader = key_range_reader
        self._identity: tuple[float, dict] | None = None
        # aws_identity가 본 것을 대시보드용으로 기록할지. 감독받는 태스크 실행기는 제어 루프에 맡기므로 실행기가 몇 개든
        # 작업자의 보고는 하나다
        self.reports_identity = True
        # 마지막으로 따른 콘솔의 'AWS 신원 다시 확인' 요청 표지(보고에 실어 API가 기다림을 끝낸다)
        self._identity_request: str | None = None
        self._last_trigger_poll = 0.0
        # 작업자가 멈추는 중인지(감독자·run_forever가 바꾼다). 트리거 조회 안의 긴 실행이 묶음 사이에 본다
        self.stopping = lambda: False
        self._last_maintenance = 0.0
        self._audit_thread: threading.Thread | None = None
        # DB 생존 기록(operations.heartbeat)에서 이 프로세스를 가리키는 이름
        self.worker_id = str(uuid.uuid4())
        self.started_at = _dt.datetime.now(_dt.UTC)
        self._last_org_discovery = 0.0
        self._last_org_event_attempt = (None, 0.0)
        self._policy_cursor = None
        self._history_cursor = None
        from cremore.service.scan_runtime_service import ScanRuntimeService

        self.runtime = ScanRuntimeService(self)

    @property
    def verify(self) -> bool | None:
        """
        설치의 상한과 대시보드 스위치를 함께 본 검증 여부 (작업마다 읽는다)

        Returns:
            bool | None: 검증할지 (설치 상한이 꺼져 있거나 정해지지 않았으면 그 값 그대로)
        """
        if not self._verify:
            return self._verify
        from cremore.engine.scanning import verification_switch_store as verification_switch

        return verification_switch.switch(self.repo)["enabled"]

    def verify_config(self, check=None, spend_request=None, *, source_connection_id=None):
        """
        지금의 권한 탐색·다른 호스트 검증 스위치를 적용한 엔진 검증 설정

        Args:
            check: 요청마다 부를 확인 함수 (spend_request와 함께 주면 발급처 조회를 붙인다)
            spend_request: 요청 예산을 쓰는 함수
            source_connection_id: 발급처 조회에 쓸 소스 연결 ID

        Returns:
            VerifierConfig: 이 스캔의 검증 설정
        """
        base = self.orchestrator.config.verify
        if check is not None and spend_request is not None:
            from dataclasses import replace

            from cremore.service.issuer_lookup_service import for_worker

            base = replace(base, issuer_lookup=for_worker(self, check, spend_request,
                           source_connection_id=source_connection_id, timeout=base.timeout),
                           spend_request=spend_request)
        if self.settings is None:
            return base
        from cremore.engine.github import scan_switch_store as scan_switches
        return scan_switches.verify_config_for(base, self.settings, self.repo)

    def aws_identity(self, *, refresh: bool = False, state: dict | None = None) -> dict | None:
        """
        이 작업자 프로세스의 AWS 신원 (API가 비교하도록 보고한다)

        Args:
            refresh: 캐시(WORKER_IDENTITY_TTL_SECONDS)를 무시하고 다시 조회할지
            state: 조회 대신 쓸 상태 (예: 실행 중 로그인 만료)

        Returns:
            dict | None: 신원 상태, 조회기가 없으면 None
        """
        if self.aws_identity_probe is None:
            return None
        now = time.monotonic()
        if state is None and not refresh and self._identity and now - self._identity[0] < _IDENTITY_TTL:
            return self._identity[1]
        if state is None:
            try:
                state = self.aws_identity_probe()
            except Exception as exc:  # SDK나 설정이 없는 것도 보고할 상태다
                logger.debug("WorkerService.aws_identity: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
                from cremore.utils.failure import error_code

                state = {"state": "ERROR", "error_code": error_code(exc)}
        self._identity = (now, state)
        from cremore.engine.aws.roles_anywhere_engine import diagnostic

        renewal = diagnostic(state)
        if renewal:
            state["renewal_health"] = renewal
        if not self.reports_identity:
            return state
        report = {k: state.get(k) for k in ("state", "kind", "account_id", "match_key", "principal_arn",
                                            "permission_set", "sso_region", "sso_start_url", "requires",
                                            "caller_arn", "trust", "partition", "error_code", "credential_source", "renewal_health")}
        report["checked_at"] = _dt.datetime.now(_dt.UTC).isoformat()
        report["refresh_request"] = self._identity_request
        try:
            self.repo.put_setting(AWS_WORKER_IDENTITY, report, "worker")
        except Exception as exc:  # 보고 실패가 스캔을 멈추지 않는다
            logger.warning("could not record worker AWS identity: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return state

    def _identity_refresh_requested(self) -> None:
        """
        콘솔 'AWS 신원 다시 확인'이 남긴 요청(설정 REFRESH_REQUEST_KEY)이 새것이면 곧바로 다시 확인해 그 표지와 함께 보고한다
        (트리거 조회마다 — 1분 유지 보수를 기다리지 않는다). 읽기 실패는 다음 조회가 다시 본다
        """
        if not self.reports_identity or self.aws_identity_probe is None:
            return
        try:
            token = ((self.repo.get_setting(AWS_IDENTITY_REFRESH) or {}).get("value") or {}).get("request")
        except Exception as exc:  # 요청을 읽지 못해도 트리거 조회는 계속한다
            logger.warning("could not read the AWS identity refresh request: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            return
        if isinstance(token, str) and token != self._identity_request:
            self._identity_request = token
            self.aws_identity(refresh=True)
    def aws_hold(self, job: ScanJob) -> str | None:
        """
        이 작업의 AWS 일이 기다려야 하는 이유: 만료된 로그인이나 승인되지 않은 신원 변경

        Args:
            job: 작업

        Returns:
            str | None: 기다릴 이유 코드, 기다릴 필요가 없으면 None
        """
        if self.aws_identity_probe is None or not _needs_aws(job):
            return None
        approved = (self.repo.get_setting(AWS_APPROVED_IDENTITY) or {}).get("value")
        uses_role = bool(approved or (job.payload or {}).get("scanner_role_arn") or job.kind == AWS_ROLE_CHECK)
        current = self.aws_identity() or {}
        renewal = current.get("renewal_health") or {}
        if uses_role and renewal.get("state") == "ERROR":
            return renewal.get("error_code") or "AWS_ROLES_ANYWHERE_RENEWAL_FAILED"
        if current.get("state") in ("LOGIN_REQUIRED", "NO_CREDENTIALS") and uses_role:
            return "AWS_LOGIN_REQUIRED"
        if approved and current.get("state") == "READY" and current.get("match_key") != approved.get("match_key"):
            return "AWS_SCANNER_IDENTITY_CHANGED"
        return None

    def share_budget(self, task, keys, code: str) -> bool:
        """
        예산이 떨어진 루트를 형제 루트의 남은 몫으로 채우거나 그 몫을 기다린다

        Args:
            task: 태스크 (계획 태스크면 하지 않는다)
            keys: 떨어진 예산 (requests·bytes·seconds)
            code: 미룰 때 남길 코드

        Returns:
            bool: 미뤘으면 True
        """
        from cremore.engine.store.task_store import LeaseLostError

        if task.get("kind") == "PLAN":
            return False
        try:
            granted, pending = self.runtime.tasks.top_up_budget(task["id"], task["token"], keys)
            if not granted and pending is None:
                return False
            # 기다리는 루트는 끝나지 않은 형제보다 우선순위를 낮춰, (흔히 같은 버킷 잠금을 쓰는) 형제가 먼저 돌고 남은
            # 몫을 내놓게 한다. ``budget_wait``는 형제 하나가 끝날 때까지 이 루트에 쓸 예산이 없다고 알린다
            # 한계: 이 루트가 포기한 뒤에 끝난 형제는 이 루트를 다시 열지 않는다
            self.runtime.tasks.defer(task["id"], task["token"], code, delay_seconds=WORKER_GRANTED_RETRY_SECONDS if granted else WORKER_PERMISSION_RETRY_SECONDS,
                                     priority=None if granted else pending - 1,
                                     checkpoint={"budget_wait": not granted})
        except LeaseLostError:
            logger.debug("share_budget: handled with a fallback", exc_info=True, extra=STACK_ONLY)
            return False
        logger.info("root task %s %s budget", task["id"], "received sibling" if granted else "waits for sibling")
        return True

    def shared_pacing(self):
        """
        스캔 밖의 Notion 호출(카탈로그·자격증명·권한 확인·발견 맥락)이 그 연결의 스캔과 같은 DB 속도 조절을 쓰게 한다

        작업자 프로세스들이 함께 그 속도를 지킨다. 스캔은 자기 것을 정한다.

        Returns:
            context manager: 요청 가드
        """
        return guard_requests(None, pacing=ScanStore(self.repo))

    def _defer(self, task, code: str) -> None:
        """AWS 태스크를 60초 미룬다"""
        # fencing 문맥 안이 아니다: 그 문맥은 끝날 때 더는 RUNNING이 아닌 태스크를 거절한다
        self.runtime.tasks.defer(task["id"], task["token"], code, delay_seconds=WORKER_IDENTITY_RETRY_SECONDS)
        logger.warning("[!] AWS task %s waiting: %s", task["id"], code)

    def process_next(self, poll: bool = True) -> bool:
        """
        작업 하나를 가져가 실행한다

        ``poll=False``는 감독받는 태스크 실행기(cremore.service.process_supervisor_service)가 쓴다. 그 제어 루프가 트리거를
        폴링하므로 이 프로세스가 스캔하는 동안에도 트리거가 계속 돈다.

        Args:
            poll: 먼저 트리거를 폴링할지

        Returns:
            bool: 무엇이든 했으면 True, 대기열이 비었으면 False
        """

        # 1. 트리거 폴링
        if poll:
            self.poll_triggers()
        tasks = self.runtime.tasks
        if self.execution_role == "control":
            return False
        # 2. 태스크 하나 가져가기
        seeded = tasks.seed_next_job(execution_role=self.execution_role, collection_only=self.collection_only, check_only=self.check_only)
        task = tasks.claim(execution_role=self.execution_role, collection_only=self.collection_only, check_only=self.check_only)
        if task is None:
            return bool(finalize_runs(tasks.repo, execution_role=self.execution_role, settings=self.settings,
                                      orchestrator=self.orchestrator) or seeded)
        job = self.repo.get_job(task["run_id"])
        # 작업 하나(실행)의 모든 태스크 로그에 같은 요청 ID(작업 ID)를 붙인다
        with request_scope(str(task["run_id"])):
            return self._process_task(tasks, task, job)

    def work_waiting(self) -> bool:
        """
        이 작업자의 실행기가 대기열을 볼 이유가 있는지 (감독자가 쉬는 실행기를 깨울 때 쓰는 조회 하나)

        Returns:
            bool: 잡거나 회수하거나 취소할 것이 있을 수 있으면 True
        """
        return self.runtime.tasks.work_waiting(execution_role=self.execution_role)

    def _process_task(self, tasks, task, job) -> bool:
        """맡은 태스크 하나를 실행하고 결과·실패를 기록한다 (process_next가 요청 ID 범위 안에서 부른다)"""
        context = lambda: tasks.fenced(task["id"], task["token"])
        try:
            # 3. 작업 종류별 실행 (AWS 일은 로그인·신원이 맞을 때만)
            from cremore.engine.operations.process_role_checker import accepts
            if not accepts(self.repo, job, self.execution_role, collection_only=self.collection_only, check_only=self.check_only):
                raise CollectorError("WORKER_AUTHORITY_MISMATCH")
            from cremore.engine.detection.coordinate_engine import opened_model, opened_task

            try:
                if job.kind in {"catalog-refresh", "scope", "s3", "github", "gitlab", "svn"}:
                    job = opened_model(self.repo, job, ("payload",))
                task = opened_task(self.repo, task, job.connection_id)
            except ValueError:
                raise CollectorError("SOURCE_COORDINATE_UNAVAILABLE") from None
            self.orchestrator.refresh_rules()
            hold = self.aws_hold(job)
            if hold:
                self._defer(task, hold)
                return True
            with self.runtime.keep_lease(task), self.shared_pacing():
                if job.kind == COVERAGE_JOB:
                    from cremore.service.aws_inventory_service import run as run_coverage
                    run_coverage(self, job, task, context)
                elif job.kind == METADATA_JOB_KIND:
                    from cremore.service.metadata_collection_service import run as run_metadata
                    run_metadata(self, job, task, context)
                elif job.kind == "credential-usage":
                    from cremore.service.credential_usage_service import run as run_usage

                    run_usage(self, job, task, context)
                elif job.kind == AWS_ROLE_CHECK:
                    self._run_aws_role_check(job, write_context=context)
                    with context() as repo:
                        from cremore.engine.store.task_store import TaskStore

                        TaskStore(repo).finish(task["id"], task["token"], {})
                elif job.kind == SCOPE:
                    if task["kind"] == "PLAN":
                        self.runtime.plan(job, task)
                    else:
                        self.runtime.run_root(job, task)
                elif job.kind == CREDENTIAL_CHECK:
                    self._run_credential_check(job, write_context=context)
                    with context() as repo:
                        from cremore.engine.store.task_store import TaskStore

                        TaskStore(repo).finish(task["id"], task["token"], {})
                elif job.kind == SECRET_SCANNING:
                    self._run_secret_scanning(job, write_context=context)
                    with context() as repo:
                        from cremore.engine.store.task_store import TaskStore

                        TaskStore(repo).finish(task["id"], task["token"], {})
                elif job.kind == CATALOG_REFRESH:
                    self._run_catalog_refresh(job, write_context=context)
                    with context() as repo:
                        from cremore.engine.store.task_store import TaskStore

                        TaskStore(repo).finish(task["id"], task["token"], {})
                elif job.kind == "aws-api-read":
                    from cremore.service import aws_request_service as aws_requests
                    aws_requests.run(self, job, task, context)
                elif job.kind == PROVIDER_CHECK:
                    from cremore.service.onboarding_check_service import run as run_provider_check
                    from cremore.service.onboarding_session_service import run as run_session_check

                    check = run_session_check if (job.payload or {}).get("onboarding_session_id") else run_provider_check
                    pending = check(self, job, write_context=context, task=task)
                    if not pending:
                        with context() as repo:
                            from cremore.engine.store.task_store import TaskStore

                            TaskStore(repo).finish(task["id"], task["token"], {})
                elif job.kind == FINDING_CONTEXT:
                    from cremore.service.ownership_service import run as run_finding_context

                    run_finding_context(self, job, task, write_context=context)
                elif job.kind == detection_save.JOB_KIND:
                    detection_save.run(self, job, task, context)
                else:
                    started = time.monotonic()

                    def before_request():
                        """
                        SaaS·클라우드 요청마다 부른다: 실행 시간(1시간)·승인·취소·임대를 확인한다

                        Raises:
                            CollectorError: 시간을 넘었거나(BUDGET_SECONDS) 실행이 취소됐을 때(RUN_CANCELLED)
                        """
                        from cremore.engine.store.task_store import LeaseLostError

                        if time.monotonic() - started >= WORKER_CREDENTIAL_USAGE_MAX_SECONDS:
                            raise CollectorError("BUDGET_SECONDS")
                        self.runtime.validate(job)
                        try:
                            with context():
                                pass  # SaaS·클라우드 I/O 전에 취소와 리스를 확인한다
                        except LeaseLostError as exc:
                            if str(exc) == "RUN_CANCELLED":
                                raise CollectorError("RUN_CANCELLED") from None
                            raise

                    with guard_requests(before_request, pacing=ScanStore(self.repo)):
                        self.runtime.validate(job)
                        self._run_legacy_scan(job, task, context)
        except Exception as exc:  # 4. 실패 기록: 예외 문구는 드러내지 않는다
            from cremore.engine.store.task_store import LeaseLostError

            if isinstance(exc, LeaseLostError) or getattr(exc, "code", None) == "RUN_CANCELLED":
                if str(exc) == "RUN_CANCELLED":
                    # 중지 요청: 리스가 끝나길 기다리지 않고 실행을 CANCELLED로 마무리하게 이 태스크를 지금 끝낸다
                    tasks.release_cancelled(task["id"], task["token"])
                    finalize_runs(tasks.repo, execution_role=self.execution_role, settings=self.settings,
                                  orchestrator=self.orchestrator)
                    logger.info("job %s stopped on request", job.id)
                    return True
                logger.warning("job %s lost execution lease; result discarded", job.id, exc_info=True, extra=STACK_ONLY)
                return True
            from cremore.engine.aws.scanner_identity_engine import is_login_required

            if is_login_required(exc) and _needs_aws(job):
                # 실행 중에 로그인이 만료됐다: 멈추고(체크포인트는 둔다) 알린 뒤 로그인하면 이어 간다
                self.aws_identity(state={"state": "LOGIN_REQUIRED", "error_code": "AWS_LOGIN_REQUIRED"})
                try:
                    self._defer(task, "AWS_LOGIN_REQUIRED")
                except LeaseLostError:
                    logger.warning("job %s lost lease before AWS wait was recorded", job.id, exc_info=True, extra=STACK_ONLY)
                return True
            code = getattr(exc, "code", "TASK_EXECUTION_FAILED")
            if job.kind == METADATA_JOB_KIND:
                from cremore.engine.coverage.metadata_stream_engine import safe_error_code
                code = safe_error_code(exc)
            budget_key = {"BUDGET_REQUESTS": "requests", "BUDGET_BYTES": "bytes", "BUDGET_SECONDS": "seconds"}.get(code)
            # 마감(벽시계)이 지난 루트는 형제 몫을 기다리지 않고 멈춘다
            wall = budget_key == "seconds" and (task.get("payload") or {}).get("deadline_at") is not None
            if budget_key and job.kind == SCOPE and not wall and self.share_budget(task, [budget_key], code):
                return True
            try:
                with context() as repo:
                    from cremore.engine.store.task_store import TaskStore

                    if budget_key and job.kind == SCOPE:
                        self.runtime.finish_budget_stop(job, task, repo, code)
                        logger.info("root task %s stopped on %s", task["id"], code)
                        return True
                    TaskStore(repo).fail(task["id"], task["token"], code)
                    # 메타데이터 마무리는 저장된 실행과 부모를 함께 닫는다(수집이 이어지기 전의 실패도 포함).
                    # 다른 작업의 예전 공개 오류 계약은 그대로 둔다
                    durable_cloudtrail = job.kind == COVERAGE_JOB and (task.get("checkpoint") or {}).get("cloudtrail_run_id")
                    if job.kind == CREDENTIAL_CHECK:
                        try:
                            repo.fail_credential_check(job, str(exc) if isinstance(exc, CollectorError) else type(exc).__name__)
                        except ValueError:
                            # 이미 끝났거나 취소된 점검(상태 불일치)은 원장 마무리 경로가 닫는다. 작업 실패 기록은 그대로 남긴다
                            logger.warning("job %s credential check was already closed", job.id, exc_info=True, extra=STACK_ONLY)
                    elif job.kind not in (SCOPE, METADATA_JOB_KIND) and not durable_cloudtrail:
                        repo.fail_job(
                            job.id,
                            str(exc) if isinstance(exc, CollectorError) else type(exc).__name__,
                        )
            except LeaseLostError:
                logger.warning("job %s lost lease before failure was recorded", job.id, exc_info=True, extra=STACK_ONLY)
                return True
            logger.warning("job %s failed: %s", job.id, type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        finally:
            if self.aws_content_sessions is not None:
                self.aws_content_sessions.release(job)
        finalize_runs(tasks.repo, execution_role=self.execution_role, settings=self.settings,
                      orchestrator=self.orchestrator)
        return True

    def poll_triggers(self):
        """
        5초마다 트리거를 폴링하고 1분마다 유지 보수를 돌린다

        트리거: 일정, 메타데이터 일정, 이어 하기, SQS·변경 피드(주입했을 때), 다시 평가 묶음. 유지 보수: AWS 신원
        재확인과 재검증, 건강 판정·수집 기록 정리, 발견 맥락, GitHub 엔터프라이즈 조직 연결, 온보딩
        세션 만료, 생존 신호, 보존 정리, 감사 체인, 정책 훑기와 캐시 정리. 그다음 Organizations 계정 탐색, 연결
        편입, AWS 인벤토리 일정. 선택 기능의 실패는 대기열의 스캔을 멈추지 않는다. 제어 역할은 전용 유지 보수만 한다.
        """
        if self.settings is None or time.monotonic() - self._last_trigger_poll < WORKER_TRIGGER_POLL_SECONDS:
            return
        self._last_trigger_poll = time.monotonic()
        if self.execution_role == "control":
            self._poll_dedicated()
            return
        self._identity_refresh_requested()
        from cremore.engine.aws.inventory_schedule_store import poll_aws_inventory_schedules
        from cremore.service.change_feed_service import poll_change_feeds
        from cremore.service.metadata_schedule_service import poll_metadata_schedules
        from cremore.service.rescore_service import RescoreService
        from cremore.service.trigger_service import poll_resumable, poll_schedules, poll_sqs

        for poll in (
            lambda: self.repo.reconcile_check_events(),
            lambda: poll_schedules(self.repo, self.settings),
            lambda: poll_metadata_schedules(self.repo, self.settings),
            lambda: poll_resumable(self.repo, self.settings),
            lambda: (
                poll_sqs(self.repo, self.settings, self.sqs_client_factory)
                if self.sqs_client_factory is not None
                else None
            ),
            lambda: (
                poll_change_feeds(self.repo, self.settings, self.change_reader)
                if self.change_reader is not None
                else None
            ),
            lambda: RescoreService(self.orchestrator).run(stop=self.stopping),
        ):
            try:
                poll()
            except Exception as exc:  # 선택 트리거가 대기열의 스캔을 멈추면 안 된다
                logger.warning("scan trigger poll failed: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        if time.monotonic() - self._last_maintenance >= WORKER_MAINTENANCE_SECONDS:
            self._last_maintenance = time.monotonic()
            self.aws_identity(refresh=True)
            try:
                self.queue_stale_validations()
            except Exception as exc:  # 다음 유지 보수 회차에 다시 시도한다
                logger.warning("could not queue AWS revalidation: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            try:
                from cremore.service.health_event_service import publish

                publish(self.repo, self.settings)
            except Exception as exc:  # 건강 이벤트는 다음 회차에 다시 만든다
                logger.warning("connection health evaluation failed: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            try:
                from cremore.service import retention_service as retention

                # 지운 연결의 수집 기록과 보존 기간이 지난 수집 기록(한 시간에 복제본 하나)
                retention.prune_metadata(self.repo, self.settings)
            except Exception as exc:  # 다음 시간 칸에 다시 한다
                logger.warning("collection record retention failed: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            try:
                from cremore.service import ownership_service as ownership

                ownership.sweep(self.repo)
            except Exception as exc:  # 다음 칸에 다시 넣는다
                logger.warning("finding context sweep failed: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            try:
                from cremore.service import github_enterprise_service as github_enterprise

                # 엔터프라이즈의 다른 조직 연결: App이 이미 설치된 조직만 회차마다 몇 곳씩 연결한다(설치는 하지 않는다)
                github_enterprise.sweep(self.repo, self.settings, self.http_client_factory)
            except Exception as exc:  # 조직은 다음 회차를 위해 대기열에 남는다
                logger.warning("GitHub enterprise installation sweep failed: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            try:
                from cremore.service import onboarding_session_service as sessions

                sessions.expire(self.repo, _dt.datetime.now(_dt.UTC))
            except Exception as exc:  # 만료 세션 정리는 다음 회차에 다시 한다
                logger.warning("onboarding session expiry failed: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            try:
                from cremore.service import heartbeat_service as heartbeat

                heartbeat.beat(self.repo, self.worker_id, self.started_at, role=self.execution_role)
                heartbeat.publish(self.repo, self.settings)
            except Exception as exc:  # 다음 유지 보수 회차에 다시 생존 신호를 쓴다
                logger.warning("worker heartbeat failed: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            if self.execution_role == "mixed":
                self._maintain_audit_outbox()
            try:
                from cremore.service.trigger_service import (
                    cleanup_trigger_receipts,
                    poll_policy_sweeps,
                )

                self.orchestrator.refresh_rules()
                polled = poll_policy_sweeps(
                    self.repo, self.settings, self.orchestrator, cursor=self._policy_cursor
                )
                self._policy_cursor = polled["next_cursor"]
                cleanup_trigger_receipts(self.repo)
                ScanStore(self.repo).prune_cache()
            except Exception as exc:  # 제한된 유지 보수는 다음 폴링에 다시 한다
                logger.warning("scan maintenance failed: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            try:  # 정책 스윕이 실패해도 이력 검사는 따로 돈다
                from cremore.service.trigger_service import poll_history

                polled = poll_history(
                    self.repo, self.settings, self.orchestrator, cursor=self._history_cursor
                )
                self._history_cursor = polled["next_cursor"]
            except Exception as exc:
                logger.warning("history scan polling failed: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            try:  # 새 리소스도 읽는 범위의 목록을 주기마다 다시 읽는다(새 저장소·버킷이 다음 계획에 들어간다)
                from cremore.service.scope_catalog_service import poll_new_resource_catalogs

                poll_new_resource_catalogs(self.repo, self.settings)
            except Exception as exc:
                logger.warning("new resource catalog refresh failed: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        self._maybe_discover_org_accounts()
        try:
            # 스윕이 막 등록한 계정을 그 계정을 받는 연결에 붙인다
            from cremore.service.onboarding_adoption_service import adopt

            adopt(self.repo, self.settings)
        except Exception as exc:  # 편입은 다음 폴링에 다시 한다
            logger.warning("provider connection adoption failed: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        try:
            poll_aws_inventory_schedules(self.repo, self.settings, self.aws_sessions)
        except Exception as exc:  # 선택 인벤토리 폴링 하나가 작업자를 멈추면 안 된다
            logger.warning("AWS inventory schedule failed: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)

    def _maybe_discover_org_accounts(self):
        """켜져 있으면 Organizations 계정 탐색(Control Tower 이벤트·맥락 포함)을 주기마다, 또는 재탐색 이벤트가 오면 돌린다"""
        s = self.settings
        if s is None or self.org_client_factory is None:
            return
        from cremore.engine.aws import control_tower_sync as aws_controltower
        from cremore.engine.aws import organization_setting_store as aws_org_settings

        # 관리자가 켜고 ExternalId가 있어야 한다. 폴링마다 다시 읽어 대시보드가 다음 스윕을 멈출 수 있다
        if not aws_org_settings.effective(s, self.repo):
            return
        if self.lifecycle_sqs_client_factory is not None:
            try:
                aws_controltower.poll_lifecycle_events(self.repo, s, self.lifecycle_sqs_client_factory)
            except Exception as exc:  # 이벤트를 쓸 수 없어도 주기 탐색은 돈다
                logger.warning("Control Tower event poll failed: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        pending = aws_controltower.rediscovery_pending(self.repo)
        interval = AWS_ORG_DISCOVERY_INTERVAL_MINUTES * 60
        now = time.monotonic()
        event_due = bool(pending and (pending["id"] != self._last_org_event_attempt[0]
                                    or now - self._last_org_event_attempt[1] >= AWS_ORG_EVENT_RETRY_SECONDS))
        if self._last_org_discovery and now - self._last_org_discovery < interval and not event_due:
            return
        self._last_org_discovery = now
        if pending:
            self._last_org_event_attempt = (pending["id"], now)
        try:
            from cremore.engine.aws.organization_discovery_sync import reconcile_org_accounts

            config = aws_org_settings.config(s, self.repo)
            validator = self._discovery_validator()
            org_client = self.org_client_factory()
            reconcile_org_accounts(self.repo, org_client, config, queue_validation=validator)
            if config["control_tower_enabled"] and self.control_tower_client_factory is not None:
                from cremore.engine.aws.organization_context_store import SUMMARY_KEY
                organization = (self.repo.get_setting(SUMMARY_KEY) or {}).get("value") or {}
                try:
                    ct_client = self.control_tower_client_factory(organization.get("management_account_id"),
                                                                 config["control_tower_region"])
                    aws_controltower.collect_context(self.repo, org_client, ct_client)
                except Exception as exc:  # 관리 맥락은 선택이며 IAM 일은 계속한다
                    logger.debug("WorkerService._maybe_discover_org_accounts: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
                    aws_controltower.unavailable_context(self.repo, exc)
            if pending:
                aws_controltower.complete_rediscovery(self.repo, pending["id"])
        except Exception as exc:  # 계정 탐색은 선택 기능이다
            logger.warning("org account discovery failed: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)

    def _discovery_validator(self):
        """
        새로 발견한 계정의 스캐너 확인을 바로 넣는 함수 (유지 보수 스윕을 기다리지 않고 READY가 되게 한다)
        두 탐색 원본이 함께 쓰며 AWS 신원이 승인되기 전에는 None이다.
        """
        from cremore.engine.aws import account_access_checker as aws_access

        approved = aws_access.approval(self.repo, aws_access.SCANNER)
        if approved is None:
            return None

        def queue(account):
            """
            새로 발견한 계정의 스캐너 확인 작업을 바로 넣는다

            Args:
                account: 방금 발견한 AWS 계정
            """
            aws_access.queue_validation(self.repo, account, aws_access.SCANNER, approved["revision"])

        return queue

    def _run_legacy_scan(self, job, task, context):
        """예전 방식(범위 실행이 아닌) 스캔 작업 하나를 돌리고, 연결 전체를 끝까지 읽었으면 보지 못한 노출을 거둔다"""
        from cremore.engine.store.task_store import TaskStore

        self.runtime.validate(job)

        @contextmanager
        def authorized_write():
            """
            쓰기 트랜잭션을 열고 쓰기 직전에 작업이 지금도 유효한지 다시 확인한다

            Yields:
                저장소: 임대 펜스에 묶인 저장소
            """
            with context() as repo:
                self.runtime.validate(job, repo)
                yield repo

        collector = self.collector_factory(
            job.model_copy(update={"payload": {**(job.payload or {}), "_lazy": True}})
        )
        # 범위 실행은 SaaS·클라우드 검증을 요청할 수 있지만 배포가 처음부터 검증을 켠 곳에서만 일어난다
        requested = (job.payload or {}).get("verify")
        verify = self.verify if requested is None else (bool(requested) and bool(self.verify))
        # 이 실행이 실제로 쓰는 정책을 기록해, 나중에 규칙이 바뀌면 연결 전체를 다시 스캔해야 한다고 보일 수 있게 한다
        evidence = self.orchestrator.detection_evidence
        summary = self.service.run(
            collector,
            source_connection_id=job.connection_id,
            scan_id=job.id,
            verify=verify,
            verify_config=self.verify_config(check=lambda: self.runtime.validate(job)),
            reconcile_objects=True,
            write_context=authorized_write,
            progress=lambda: self.runtime.validate(job),
            watched_locations={
                (e.source_type, e.resource_name, e.location)
                for saved_exposure in self.repo.exposures_for_connection(job.connection_id)
                for e in [for_scan(self.repo, saved_exposure)]
            }
            if job.connection_id
            else (),
        )
        # 연결의 전체 범위를 끝까지 돈 실행(나열하고 스캔할 수 있는 객체를 모두 읽음)만 더는 보지 못한 노출을 거둘 수
        # 있다. 부분 실행이나 범위 일부는 없음을 증명하지 않는다. 형식 때문에 건너뛴 것은 실패가 아니며 그 나열된 위치는
        # 본 것으로 둔다
        coverage = getattr(collector, "coverage", None) or {}
        authoritative = bool(getattr(collector, "authoritative_listing", False))
        with context() as repo:
            self.runtime.validate(job, repo)
            if (
                job.connection_id is not None
                and summary.objects_failed == 0
                and not coverage.get("skipped")
                and not coverage.get("stopped_reason")
                and authoritative
            ):
                self.orchestrator.using(repo).reconcile_connection(
                    job.connection_id,
                    summary.exposure_ids,
                    seen_locations=summary.existing_locations_seen,
                    scan_id=job.id, scan_started_at=job.started_at or job.created_at,
                )
            repo.complete_job(
                job.id,
                summary.objects,
                summary.findings,
                objects_failed=summary.objects_failed,
                coverage={
                    **coverage,
                    "timings": summary.timings,
                    "skipped_unsupported": summary.skipped_unsupported,
                    "skipped_media": summary.skipped_media,
                    "extraction_reasons": summary.extraction_reasons,
                    "failure_basis": FAILURE_BASIS,
                    **evidence,
                    "authoritative_listing": authoritative,
                },
            )
            TaskStore(repo).finish(task["id"], task["token"], {})
        logger.info(
            "job %s done: %d objects (%d unreadable), %d findings",
            job.id,
            summary.objects,
            summary.objects_failed,
            summary.findings,
        )


    @staticmethod
    def _check_event(job, conn, **fields):
        """자격증명 확인 기록 행 (요청자·요청 시각·원천 이름은 접수 때의 작업 스냅샷, 단계별 필드)"""
        requester = (job.payload or {}).get("requested_by")
        return ConnectionCheckEvent(
            connection_id=conn.id,
            job_id=job.id,
            source_type=(job.payload or {}).get("source_type", ""),
            requested_by=uuid.UUID(str(requester)) if requester else None,
            requested_at=job.created_at,
            **fields,
        )

    def _run_aws_role_check(self, job: ScanJob, *, write_context=None) -> None:
        """
        스캔하는 프로세스에서 이 계정을 스캔에 쓸 수 있는지 증명한다

        결과는 작업을 넣을 때의 판 그대로일 때만 저장한다. 기다리거나 도는 동안 낡은 확인은 버린다.
        """

        from cremore.engine.aws import account_access_checker as aws_access
        from cremore.engine.aws.scanner_identity_engine import AwsLoginRequiredError

        payload = job.payload or {}
        account = self.repo.get_aws_account(uuid.UUID(str(payload.get("aws_account_id"))))
        if account is None:
            raise ValueError("aws role check has no account")
        purpose = "scanner"
        approved = aws_access.approval(self.repo, purpose)
        current = (aws_access.access_revision(account, purpose), (approved or {}).get("revision"))
        wanted = (payload.get("access_revision"), payload.get("approval_revision"))
        stored = False
        # 작업자는 이 프로세스에 맡긴 신원 목적만 확인한다
        if (payload.get("purpose", aws_access.SCANNER) == purpose and wanted == current
                and aws_access.validation_refusal(account, purpose, approved) is None):
            if self.aws_role_checker is None:
                status, code = "INVALID", "WORKER_AWS_NOT_CONFIGURED"
            else:
                result = self.aws_role_checker(account)
                status = result.status
                code = result.code or ("SCANNER_ROLE_ASSUMED" if result.status == "VALID" else "ASSUME_ROLE_DENIED")
                if code == "AWS_LOGIN_REQUIRED":
                    # 계정에 대한 사실이 아니다: 기록하지 않고 로그인을 기다린다
                    self.aws_identity(state={"state": "LOGIN_REQUIRED", "error_code": code})
                    raise AwsLoginRequiredError()
            with write_context() if write_context else nullcontext(self.repo) as repo:
                latest = aws_access.approval(repo, purpose)
                stored = aws_access.record_validation(
                    repo, account, purpose, access_revision=wanted[0], approval_revision=wanted[1],
                    current_approval_revision=(latest or {}).get("revision"), status=status, detail=code)
                repo.complete_job(job.id, objects=0, findings=0)
        else:
            with write_context() if write_context else nullcontext(self.repo) as repo:
                repo.complete_job(job.id, objects=0, findings=0)
        if not stored:
            logger.info("aws role check %s discarded: revisions changed", job.id)

    def queue_stale_validations(self) -> int:
        """
        스캐너 결과가 지금 판보다 오래된 계정을 다시 확인하도록 넣는다 (예: 업그레이드 뒤)

        Returns:
            int: 넣은 계정 수 (신원이 승인되지 않았거나 조회기가 없으면 0)
        """

        from cremore.engine.aws import account_access_checker as aws_access

        purpose = "scanner"
        approved = aws_access.approval(self.repo, purpose)
        if approved is None or self.aws_identity_probe is None:
            return 0
        queued, pending = 0, aws_access.pending_validations(self.repo)
        for account in self.repo.list_aws_accounts():
            if (account.enabled and aws_access.validation_refusal(account, purpose, approved) is None
                    and account.validation_key != aws_access.validation_key(account, purpose, approved["revision"])):
                aws_access.queue_validation(self.repo, account, purpose, approved["revision"], pending)
                queued += 1
        return queued

    def _run_catalog_refresh(self, job: ScanJob, *, write_context=None) -> None:
        """연결의 리소스 카탈로그에 메타데이터만 나열해 넣는다 (참조·검색으로 좁힌 새로 고침은 기존 항목을 바꾸지 않는다)"""

        from cremore.engine.model.domain_model import ScopeCatalog
        from cremore.engine.scanning.scope_engine import new_snapshot_id
        from cremore.engine.store.catalog_store import CatalogStore

        if self.catalog_lister is None:
            raise ValueError("catalog refresh requires a catalog lister")
        p = job.payload or {}
        kind, cid = p["connection_kind"], uuid.UUID(str(p["connection_id"]))
        if self.aws_content_sessions is not None:
            self.aws_content_sessions.require_current(job)
        listed, completeness = self.catalog_lister(job)
        if p.get("folders") is True:
            # 검사 범위 화면의 폴더 나무 한 단계(Subversion): 카탈로그는 그대로 두고 그 폴더 바로 아래 폴더를 작업 결과로만 남긴다
            with write_context() if write_context else nullcontext(self.repo) as repo:
                repo.complete_job(job.id, objects=len(listed), findings=0,
                                  coverage={"paths": [item["path"] for item in listed], "more": completeness != "COMPLETE"})
            return
        existing = CatalogStore(self.repo).header(kind, cid)
        narrow = bool(p.get("reference") or p.get("query"))
        if narrow and existing and existing.completeness == "COMPLETE" and existing.snapshot_id:
            completeness = "COMPLETE"
        with write_context() if write_context else nullcontext(self.repo) as repo:
            if self.aws_content_sessions is not None:
                self.aws_content_sessions.require_current(job, repo)
            CatalogStore(repo).refresh(
                ScopeCatalog(
                    kind=kind,
                    connection_id=cid,
                    snapshot_id=new_snapshot_id(),
                    auth_revision=str(p.get("auth_revision", "")),
                    completeness=completeness,
                    reason_code=None,
                    refresh_job_id=job.id,
                    refreshed_at=_dt.datetime.now(_dt.UTC),
                ),
                listed,
                replace=not narrow,
            )
            repo.complete_job(job.id, objects=len(listed), findings=0)
        logger.info(
            "catalog refresh for %s/%s: %d listed (%s)", kind, cid, len(listed), completeness
        )

    def _run_credential_check(self, job: ScanJob, *, write_context=None) -> None:
        """연결 자신의 자격증명 확인을 돌리고 결과와 확인 기록을 원자적으로 남긴다 (실패는 UNCERTAIN)"""
        if self.credential_checker is None:
            raise ValueError("credential check requires a credential checker")
        conn = self.repo.get_connection(job.connection_id) if job.connection_id else None
        if conn is None:
            raise ValueError("credential check job has no connection")
        context = write_context or (lambda: nullcontext(self.repo))
        with context() as repo:
            conn = repo.get_connection(job.connection_id, for_update=True)
            if conn is None:
                raise ValueError("credential check connection missing")
            if (conn.status == ConnectionStatus.DISABLED.value
                    or (conn.credential_evidence or {}).get("revoked_at")
                    or conn.secret_ref != (job.payload or {}).get("secret_ref")):
                repo.finish_credential_check(job, {}, self._check_event(
                    job, conn, stage="TERMINAL", job_status="FAILED", outcome="NOT_DISPATCHED",
                    reason_code="SOURCE_AUTHORIZATION_CHANGED"), error="SOURCE_AUTHORIZATION_CHANGED")
                return
            repo.record_check_event(
                self._check_event(job, conn, stage="CLAIMED_FOR_CHECK", job_status="RUNNING")
            )
        try:
            if self.aws_content_sessions is not None:
                self.aws_content_sessions.require_current(job)
            result = self.credential_checker(job)
        except Exception as exc:  # 자격증명 확인의 마지막 실패를 원자적으로 저장한다
            logger.debug("WorkerService._run_credential_check: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            with context() as repo:
                repo.finish_credential_check(
                    job,
                    {},
                    self._check_event(
                        job,
                        conn,
                        stage="TERMINAL",
                        job_status="FAILED",
                        outcome="UNCERTAIN",
                        reason_code="JOB_FAILED",
                    ),
                    error=type(exc).__name__,
                )
            return
        now = _dt.datetime.now(_dt.UTC)
        evidence = result.as_evidence(now.isoformat())
        if result.status == "INDETERMINATE":
            # 확인하지 못한 답(시간 초과·5xx)은 주체를 지우지 않는다: 승인한 검사 범위의 권한 판(scope_engine.auth_revision)이
            # 지난 확인의 owner·workspace에 묶여 있어, 지우면 한 번의 시간 초과로 범위를 다시 승인해야 했다
            known = conn.credential_evidence or {}
            evidence.update({key: known[key] for key in ("owner", "workspace") if known.get(key)})
        changes: dict = {
            "credential_evidence": evidence,
            "last_error": None if result.status == "ACTIVE" else (result.error or result.status),
        }
        if result.status == "ACTIVE":
            changes["last_verified_at"] = now
            if conn.status in (ConnectionStatus.PENDING.value, ConnectionStatus.ERROR.value):
                changes["status"] = ConnectionStatus.ACTIVE.value
        elif result.status == "REJECTED" and conn.status != ConnectionStatus.DISABLED.value:
            changes["status"] = ConnectionStatus.ERROR.value
        with context() as repo:
            if self.aws_content_sessions is not None:
                self.aws_content_sessions.require_current(job, repo)
            repo.finish_credential_check(
                job,
                changes,
                self._check_event(
                    job,
                    conn,
                    stage="TERMINAL",
                    job_status="COMPLETED",
                    outcome=result.status
                    if result.status in ("ACTIVE", "REJECTED", "INDETERMINATE")
                    else "UNCERTAIN",
                    reason_code="CHECK_RESULT",
                ),
            )
        logger.info("credential check for %s: %s", conn.id, result.status)

    def _run_secret_scanning(self, job: ScanJob, *, write_context=None) -> None:
        """
        이 설치가 가진 연결의 SaaS·클라우드 자체 경고를 저장한다

        거절은 그 이유와 함께 기록한다. 빈 경고 목록으로 저장하면 안 된다: secret scanning은 비공개 저장소에서 Advanced
        Security가 필요하고 꺼질 수도 있는데, 둘 다 정말 경고가 없는 저장소와 같은 답을 한다.
        """

        if self.secret_scanning_reader is None:
            raise ValueError("secret-scanning read requires a reader")
        conn = self.repo.get_connection(job.connection_id) if job.connection_id else None
        if conn is None:
            raise ValueError("secret-scanning job has no connection")
        context = write_context or (lambda: nullcontext(self.repo))
        self.runtime.validate(job)
        from cremore.engine.collector.collector_base_engine import CollectorError
        from cremore.service.github_alert_service import approval

        pin = approval(self.repo, conn.id)[1]

        def check():
            """SaaS·클라우드 요청 전에 쓰기 트랜잭션을 열어 작업이 지금도 유효한지 확인한다"""
            with context() as current_repo:
                self.runtime.validate(job, current_repo)
        try:
            with guard_requests(check, pacing=ScanStore(self.repo)):
                result = self.secret_scanning_reader(job)
        except Exception as exc:  # 실패는 SaaS·클라우드 문구가 아니라 안전한 코드로 기록한다
            logger.debug("WorkerService._run_secret_scanning: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            result = {"collection_status": "FAILED", "reason_code": type(exc).__name__[:64],
                      "alerts": [], "counts": {"alerts": 0}, "truncated": False,
                      "collected_at": _dt.datetime.now(_dt.UTC).isoformat()}
        with context() as repo:
            self.runtime.validate(job, repo)
            if approval(repo, conn.id)[1] != pin:
                raise CollectorError("GITHUB_ALERT_APPROVAL_CHANGED")
            repo.update_connection(conn.id, secret_scanning=result)
        logger.info("secret-scanning read completed; consult the connection report for status")
        # 경보의 유효성이 바뀌었을 수 있다: 그 판정을 빌린 발견의 저장 심각도를 목록·상세와 맞춘다
        from cremore.service.rescore_service import after_collection

        after_collection(self, "github_secret_scanning")

    def _poll_dedicated(self):
        """전용 프로세스의 유지 보수: 생존 신호, 제어 역할이면 감사 내보내기 (수집 일정도, 상관없는 비밀도 없다)"""
        if time.monotonic() - self._last_maintenance < WORKER_MAINTENANCE_SECONDS:
            return
        self._last_maintenance = time.monotonic()
        from cremore.service import heartbeat_service as heartbeat
        calls = [lambda: heartbeat.beat(self.repo, self.worker_id, self.started_at, role=self.execution_role)]
        if self.execution_role == "control":
            calls.append(self._maintain_audit_outbox)
        for call in calls:
            try:
                call()
            except Exception as exc:  # 제한된 유지 보수는 다음 회차에 다시 한다
                logger.warning("dedicated worker maintenance failed: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)

    def _maintain_audit_outbox(self) -> None:
        """제어 역할이 SIEM 보존 정리와 감사 봉인 작업을 시작한다.

        Returns:
            None: 이미 진행 중인 감사 스레드는 그대로 둔다.
        """
        from cremore.service import retention_service as retention

        try:
            retention.prune(self.repo, self.settings)
        except Exception as exc:  # 정리는 뒤의 시간에 이어 한다
            logger.warning("SIEM/CloudTrail retention failed: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        # 첫 봉인과 전체 검증 중에도 주 루프가 생존 신호를 계속 쓴다.
        if self._audit_thread is None or not self._audit_thread.is_alive():
            self._audit_thread = threading.Thread(target=self._audit_tick, name="audit-chain", daemon=True)
            self._audit_thread.start()

    def _audit_tick(self) -> None:
        """감사 체인 봉인과 머리(anchor) 게시"""
        from cremore.service import audit_integrity_service as audit_integrity

        try:
            audit_integrity.seal(self.repo, self.settings)
            audit_integrity.publish(self.repo, self.settings)
        except Exception as exc:  # 봉인하지 못한 행은 다음 회차를, 머리는 다음 시간을 기다린다
            logger.warning("audit chain sealing failed: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)

    @staticmethod
    def beat(path: str | None) -> None:
        """
        생존 확인이 루프가 살아 있음을 볼 수 있게 생존 신호 파일을 건드린다

        Args:
            path: 생존 신호 파일 경로 (없으면 아무것도 하지 않는다)
        """

        if not path:
            return
        try:
            touch(path)
        except OSError:  # 없거나 읽기 전용인 경로가 작업자를 죽이면 안 된다
            logger.warning("heartbeat file %s not writable", path, exc_info=True, extra=STACK_ONLY)

    def deliver_alerts(self, stop=None) -> None:
        """
        Slack 알림 실행 한 번 (cremore.service.alert_delivery_service, 이 역할이 보내는 곳에서 약 1초마다)

        Args:
            stop: 프로세스가 멈추는 중이면 참을 돌려주는 함수 (손에 든 메시지 뒤에 실행을 끝낸다)
        """
        from cremore.service.alert_delivery_service import deliver_pending

        deliver_pending(self.repo, self.settings, stop=stop)

    def run_forever(self, poll_interval: float = WORKER_IDLE_SECONDS, heartbeat_path: str | None = None) -> None:
        """
        전용 역할의 단일 루프 (cremore.service.worker_process_service.serve)

        제어 프로세스는 자기 스레드에서 Slack 알림을 보낸다(ALERT_ROLES). 거기서는 SIGTERM·SIGINT가 루프를 끝내고, 손에 든
        실행은 새 메시지를 보내지 않고 보내던 것만 마친다. 그래서 Slack이 받은 메시지는 다시 보내지 않고 확인하며, 가져간
        것은 바로 다음 프로세스에 돌아간다.

        Args:
            poll_interval: 대기열이 비었을 때 기다릴 초
            heartbeat_path: 생존 신호 파일 경로
        """
        logger.info("worker ready")
        stopping, previous, alerts = [], {}, None
        self.stopping = lambda: bool(stopping)
        if self.execution_role in ALERT_ROLES:
            from cremore.service.process_supervisor_service import Repeater

            # 신호의 표시도 본다: 루프는 finally가 이것을 멈추기 전에 긴 실행 안에 있을 수 있다
            alerts = Repeater("slack-alerts", ALERT_SECONDS,
                              lambda: self.deliver_alerts(stop=lambda: bool(stopping) or alerts.stopped.is_set()),
                              grace=ALERT_GRACE_SECONDS)
            if threading.current_thread() is threading.main_thread():
                # Event가 아니라 표시를 쓴다: 끊긴 루프가 쥐고 있을 수 있는 잠금을 처리기가 잡으면 교착될 수 있다
                for signum in (signal.SIGTERM, signal.SIGINT):
                    previous[signum] = signal.signal(signum, lambda *_: stopping.append(True))
            alerts.start()
        try:
            while not stopping:
                self.beat(heartbeat_path)
                if not self.process_next():
                    time.sleep(poll_interval)
        finally:
            if alerts is not None:
                alerts.stop()
            for signum, handler in previous.items():
                signal.signal(signum, signal.SIG_DFL if handler is None else handler)
