"""
작업자의 schema 1 인벤토리 수집 실행 (AWS IAM·CloudTrail)

이미 있는 계정 접근 승인과 작업 임대(lease) 안에서만 돈다.
1. 작업이 가리키는 수집 연결이 지금도 같은 판이고 켜져 있는지 확인
2. 관리자 기능 스위치·일정 거절과 계정 스캐너 세션 확인(승인 판이 작업의 access_pin과 같아야 한다)
    2-1. root 자격증명 감사 원본 계정의 승인
3. 임대 안에서 현재 접근을 다시 확인하고 수집 실행(snapshot)을 시작
4. 수집: 요청 사이마다 checkpoint가 임대·승인·연결 판·기능 스위치를 다시 확인한다
5. 저장(_publish): 임대 안에서 승인을 다시 확인하고 배치를 저장한 뒤 실행과 태스크를 끝낸다

비밀 값은 메모리에서 읽고 지문만 남긴다. 실패하면 수집한 관측을 하나도 내지 않고 실행을 중단으로 남긴다.
"""

import logging
import uuid
from datetime import UTC, datetime

from cremore.config import (
    AWS_SESSION_CACHE_MARGIN,
)
from cremore.engine.aws import account_access_checker as aws_access
from cremore.engine.aws.account_access_checker import require_current_access
from cremore.engine.aws.inventory_sync import collect_iam, collect_usage
from cremore.engine.coverage import SUPERSEDED_REASON
from cremore.engine.coverage.collection_budget_engine import CollectionLimitError
from cremore.engine.coverage.coverage_model import (
    MAX_BATCH,
    Batch,
    ConnectionSpec,
    Contract,
    Finish,
    worker_collected,
)
from cremore.engine.coverage.coverage_store import CoverageError, CoverageStore
from cremore.engine.store.task_store import TaskStore
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)
SCOPE_CHANGED = "COLLECTION_SCOPE_CHANGED"  # checkpoint: 수집 도중 연결 판이 바뀌었거나 연결이 꺼졌다


def superseded(exc):
    """
    수집을 멈춘 예외가 수집 도중 연결 판이 바뀌었거나 연결이 꺼진 것(checkpoint의 SCOPE_CHANGED)이면 시작 확인과 같은 대체됨 오류

    수집기 안에서는 다른 한도처럼 CollectionLimitError로 멈추고(그 처리 흐름은 그대로), 실행·작업은 대체됨 코드로 끝나 화면과
    집계가 실패로 세지 않는다

    Args:
        exc: 수집을 멈춘 예외

    Returns:
        CollectorError | None: CollectorError(SUPERSEDED_REASON), 다른 예외면 None
    """
    from cremore.engine.collector.collector_base_engine import CollectorError

    return CollectorError(SUPERSEDED_REASON) if isinstance(exc, CollectionLimitError) and str(exc) == SCOPE_CHANGED else None


def run(worker, job, task, context):
    """
    schema 1 수집 작업 하나 실행 (작업자가 coverage 작업 종류에 부른다)

    승인·연결 판·기능 스위치가 바뀌었거나 접근이 막히면 AccessBlockedError·CoverageError·CollectionLimit로 끝난다.

    Args:
        worker: 작업자 (repo·aws_sessions·orchestrator)
        job: 작업 (payload의 coverage_connection_id·coverage_revision·access_pin)
        task: 맡은 태스크 (id·token)
        context: 임대를 확인하는 트랜잭션을 여는 함수 (태스크 저장소의 fenced)
    """
    # 1. 수집 연결 확인
    cid = uuid.UUID(job.payload["coverage_connection_id"])
    store = CoverageStore(worker.repo)
    connection = store.get(cid)
    if not connection or connection["revision"] != job.payload["coverage_revision"] or not connection["enabled"]:
        # 작업을 넣은 뒤 연결 설정이 바뀌었거나 꺼졌다. CloudTrail처럼 회차로 나눠 도는 수집은 회차마다 여기를 지난다.
        # 실행 기록에 그 까닭이 남게 코드를 가진 오류로 끝낸다. 바뀐 판은 일정이
        # 곧바로 다시 넣는다(collection_schedule_engine.next_collection_at)
        from cremore.engine.collector.collector_base_engine import CollectorError

        raise CollectorError("CONNECTION_REVISION_CONFLICT")
    spec = ConnectionSpec.model_validate(connection["spec"])
    if not worker_collected(spec):
        raise CoverageError("INVALID_INVENTORY_PROVIDER")
    # 2. 기능 스위치·일정 거절과 스캐너 세션
    if worker.aws_sessions is None:
        raise aws_access.AccessBlockedError("AWS_SESSION_UNAVAILABLE")
    from cremore.engine.coverage.aws_inventory_policy_engine import (
        feature_refusal,
        scheduled_refusal,
    )
    settings = getattr(worker.aws_sessions, "settings", None) or getattr(worker, "settings", None)
    scheduled_spec = spec if job.payload.get("aws_inventory_scheduled") else None
    if code := feature_refusal(worker.repo, spec):
        raise aws_access.AccessBlockedError(code)
    if job.payload.get("aws_inventory_scheduled") and (code := scheduled_refusal(worker.repo, spec)):
        raise aws_access.AccessBlockedError(code)
    session = worker.aws_sessions.open(spec.account_id, aws_access.SCANNER)
    if session.pin != job.payload["access_pin"]:
        raise aws_access.AccessBlockedError("AWS_ACCESS_REVISION_CHANGED")
    scanner = _ScannerSession(worker.aws_sessions, spec.account_id, session)
    # 2-1. root 자격증명 감사 원본 계정의 승인
    root_pin = None
    if spec.root_credential_audit:
        approved = aws_access.approval(worker.repo, aws_access.SCANNER)
        source = next((a for a in worker.repo.list_aws_accounts()
                       if a.account_id == spec.root_audit_account_id), None)
        if not source or not approved or aws_access.use_refusal(source, aws_access.SCANNER, approved):
            raise aws_access.AccessBlockedError("ROOT_AUDIT_SOURCE_NOT_APPROVED")
        root_pin = aws_access.validation_key(source, aws_access.SCANNER, approved["revision"])
    # 3. 임대 안에서 현재 접근을 다시 확인하고 수집 실행 시작
    with context() as repo:
        require_current_access(repo, spec.account_id, session.pin, settings, scheduled_spec=scheduled_spec, feature_spec=spec)
        if root_pin is not None:
            require_current_access(repo, spec.root_audit_account_id, root_pin, settings)
        snapshot = CoverageStore(repo).start(cid, connection["revision"], str(job.id),
            Contract(engine_digest=worker.orchestrator.engine.detection_digest, policy_digest=worker.orchestrator.coverage_policy_digest).model_dump())
        if spec.provider == "aws_cloudtrail" and spec.cloudtrail_source in ("event_history", "s3_history"):
            # 첫 페이지 전 중단돼도 종료 처리가 미완료 실행을 찾을 수 있어야 한다.
            TaskStore(repo).amend_checkpoint(task["id"], task["token"], {"cloudtrail_run_id": str(snapshot["id"])})
    if spec.provider == "aws_cloudtrail" and spec.cloudtrail_source in ("event_history", "s3_history"):
        # 현재 회차의 예외 처리도 방금 커밋한 영속 실행임을 알아야 한다.
        task["checkpoint"] = {**(task.get("checkpoint") or {}), "cloudtrail_run_id": str(snapshot["id"])}

    # 4. 수집: 요청 사이마다 임대·승인·연결 판·기능 스위치를 다시 확인한다
    def checkpoint():
        """요청 사이마다 부른다: 임대·계정 승인 판·연결 판·기능 스위치가 시작 때와 같은지 다시 확인한다"""
        # 빈 fenced 트랜잭션으로 임대를 아직 가졌는지 확인한다
        with context():
            pass
        code, account, approval = worker.aws_sessions.refusal(spec.account_id, aws_access.SCANNER)
        if code or aws_access.validation_key(account, aws_access.SCANNER, approval["revision"]) != session.pin:
            raise CollectionLimitError("AWS_ACCESS_REVISION_CHANGED")
        current = store.get(cid)
        if not current or not current["enabled"] or current["revision"] != connection["revision"]:
            raise CollectionLimitError(SCOPE_CHANGED)
        if code := feature_refusal(worker.repo, spec):
            raise CollectionLimitError(code)
        if job.payload.get("aws_inventory_scheduled") and (code := scheduled_refusal(worker.repo, spec)):
            raise CollectionLimitError(code)
        if root_pin is not None:
            require_current_access(worker.repo, spec.root_audit_account_id, root_pin, settings)

    def root_admin():
        """root 자격증명 감사 원본 계정의 관리 세션: 승인 판이 그대로고 root 신원이 아닐 때만 연다"""
        checkpoint()
        admin = worker.aws_sessions.open(spec.root_audit_account_id, aws_access.SCANNER)
        if admin.pin != root_pin:
            raise CollectionLimitError("ROOT_AUDIT_SOURCE_APPROVAL_CHANGED")
        if admin.via == "RUNTIME_IDENTITY":
            identity = worker.aws_sessions.identity(aws_access.SCANNER, False)
            if str(identity.get("principal_arn", "")).endswith(":root"):
                raise CollectionLimitError("ROOT_AUDIT_ROOT_SOURCE_DENIED")
        checkpoint()
        return admin

    def collect():
        """연결의 SaaS·클라우드(aws_iam·aws_cloudtrail)에 맞는 수집기를 돌려 결과를 돌려준다"""
        if spec.provider == "aws_iam":
            from cremore.engine.aws.inventory_view_store import exposed_unlisted_key_ids
            from cremore.engine.aws.readonly_operation_checker import INVENTORY_OPERATIONS

            def client_for(service, region):
                """리전별 AWS 클라이언트: 인벤토리 읽기 작업만 허용한 스캐너 세션으로 만든다"""
                # 값 읽기는 연결이 고른 곳에서만 한다(resource_inventory_sync도 그 선택을 확인한다)
                return scanner.client(service, region, operations=INVENTORY_OPERATIONS)

            return collect_iam(spec, scanner.client("iam"), checkpoint=checkpoint,
                fingerprint_key=worker.orchestrator.engine.config.fingerprint_key,
                client_for=client_for,
                owner_candidates=exposed_unlisted_key_ids(worker.repo) if spec.access_key_owner_lookup else None,
                root_admin=root_admin if root_pin is not None else None)
        if spec.provider == "aws_cloudtrail":
            progress_state = {}

            def report_progress(payload):
                """
                원문 없이 만든 진척만 임대 안에서 저장한다. 관측은 최종 트랜잭션까지 공개하지 않는다.

                Args:
                    payload: 수집기가 만든 리전·단계·누적 카운터·갱신 시각

                Returns:
                    None: 저장이 성공하면 최종 게시 단계에 사용할 진척 사본도 갱신함
                """
                with context() as repo:
                    TaskStore(repo).amend_checkpoint(task["id"], task["token"], {"collection_progress": payload})
                progress_state.update(payload)

            result = collect_usage(spec, lambda region: scanner.client("cloudtrail", region), checkpoint=checkpoint,
                                 s3_client=scanner.client("s3", spec.regions[0]) if spec.cloudtrail_source == "s3" else None,
                                 fingerprint_key=worker.orchestrator.engine.config.fingerprint_key,
                                 progress=report_progress)
            report_progress({**progress_state, "phase": "PUBLISHING", "updated_at": datetime.now(UTC).isoformat()})
            return result
        raise CoverageError("INVALID_INVENTORY_PROVIDER")

    def approved_publish(repo):
        """저장 직전 임대 안에서 스캐너·root 감사 원본 계정의 승인이 그대로인지 다시 확인한다"""
        require_current_access(repo, spec.account_id, session.pin, settings,
                               scheduled_spec=scheduled_spec, feature_spec=spec)
        if root_pin is not None:
            require_current_access(repo, spec.root_audit_account_id, root_pin, settings)

    # 5. 저장: 임대 안에서 승인을 다시 확인하고 배치를 저장한다
    if spec.provider == "aws_cloudtrail" and spec.cloudtrail_source in ("event_history", "s3_history"):
        from cremore.service import cloudtrail_collection_service

        return cloudtrail_collection_service.run(spec, snapshot, task, context,
            tasks=worker.runtime.tasks,
            # 한 회차는 30초다. 조정자가 만료 여유 5분을 검사하고 만든 SDK client만 I/O 스레드에 넘긴다.
            client_factory=lambda region: scanner.current().client("cloudtrail", region),
            s3_factory=lambda region: scanner.current().client("s3", region), checkpoint=checkpoint,
            recheck=approved_publish, fingerprint_key=worker.orchestrator.engine.config.fingerprint_key,
            access_pin=session.pin)
    _publish(context, cid, snapshot, task, collect, checkpoint, approved_publish)
    # 목록 판정이 바뀌었을 수 있다: 이 목록이 판정하는 발견의 저장 심각도를 목록·상세와 맞춘다
    from cremore.service.rescore_service import after_collection

    after_collection(worker, spec.provider)


class _ScannerSession:
    """
    실행의 스캐너 세션

    자격증명 만료가 5분 안으로 다가오면 ``open``의 검사를 모두 거쳐 다시 연다. 구성원 역할 세션은 15분이라
    그러지 않으면 긴 IAM·CloudTrail 실행이 만료된 자격증명으로 읽게 된다. 실행 신원의 자격증명(여기서는 만료가
    없다)은 SDK가 스스로 갱신한다.
    """

    def __init__(self, sessions, account_id, session):
        self.sessions, self.account_id, self.session, self.pin = sessions, account_id, session, session.pin

    def current(self):
        """
        지금 쓸 스캐너 세션 (만료가 가까우면 다시 연다)

        Returns:
            AccountSession: 승인 판(pin)이 실행 시작 때와 같은 세션, 거절·판 변경이면 CollectionLimitError
        """
        from cremore.engine.aws.scanner_identity_engine import AwsLoginRequiredError

        expiry = (getattr(self.session, "credentials", None) or {}).get("Expiration")
        if expiry is not None and expiry - AWS_SESSION_CACHE_MARGIN <= self.sessions.now():
            try:
                session = self.sessions.open(self.account_id, aws_access.SCANNER)
            except aws_access.AccessBlockedError as exc:
                raise CollectionLimitError(exc.code) from None
            except AwsLoginRequiredError:
                raise CollectionLimitError("AWS_LOGIN_REQUIRED") from None
            if session.pin != self.pin:
                raise CollectionLimitError("AWS_ACCESS_REVISION_CHANGED")
            self.session = session
        return self.session

    def client(self, *args, **kwargs):
        """
        호출마다 지금 세션을 쓰는 AWS 클라이언트

        Args:
            *args: session.client와 같은 위치 인자 (예: "iam", "ap-northeast-2")
            **kwargs: session.client와 같은 키워드 인자 (예: operations=허용할 읽기 작업)

        Returns:
            _ValueClient: 호출할 때마다 세션 만료와 승인 판을 확인하는 클라이언트
        """
        return _ValueClient(self, *args, **kwargs)


class _ValueClient:
    """호출마다 지금 세션을 확인하고, 세션이 바뀌면 클라이언트를 새로 만든다"""

    def __init__(self, reads, *args, **kwargs):
        self.reads, self.args, self.kwargs = reads, args, kwargs
        self.client = self.session = None

    def __getattr__(self, operation):
        def call(**kwargs):
            session = self.reads.current()
            if session is not self.session:
                self.client = session.client(*self.args, **self.kwargs)
                self.session = session
            return getattr(self.client, operation)(**kwargs)
        return call


def _publish(context, cid, snapshot, task, collect, checkpoint, recheck):
    """수집한 뒤 임대 안에서 recheck를 거쳐 배치를 저장하고 실행·태스크를 끝낸다. 실패하면 실행을 중단으로 남긴다"""
    try:
        result = collect()
        checkpoint()
        with context() as repo:
            recheck(repo)
            bound = CoverageStore(repo)
            batches = [result.items[i:i + MAX_BATCH] for i in range(0, len(result.items), MAX_BATCH)]
            for index, items in enumerate(batches):
                bound.append(cid, snapshot["id"], Batch(index=index, items=items))
            run = bound.finish(cid, snapshot["id"], Finish(batch_count=len(batches), item_count=len(result.items),
                                                          status=result.status, reasons=sorted(result.reasons)))
            # 저장된 실행 상태를 본다: finish가 수집기의 COMPLETE를 PARTIAL로 낮췄을 수 있다
            if run["status"] == "FAILED":
                TaskStore(repo).fail(task["id"], task["token"], "AWS_INVENTORY_FAILED")
            else:
                # 이유는 고정 코드뿐이다(예: CREDENTIAL_REPORT_PENDING). 실행 기록 화면이 일부 완료의 이유로 보인다
                TaskStore(repo).finish(task["id"], task["token"], {"metadata_items": len(result.items),
                    "coverage_status": run["status"], "coverage_run_id": str(snapshot["id"]),
                    "coverage_reasons": list(run.get("reasons") or [])})
    except Exception as exc:
        # 철회된 범위가 6시간짜리 RUNNING 잠금을 남기면 안 된다. 실패만 기록하고 수집한 관측은 하나도 내지 않는다
        from cremore.engine.collector.collector_base_engine import CollectorError
        from cremore.engine.store.task_store import LeaseLostError
        # CollectorError 코드는 고정값이고 비밀이 없다(예: 거절된 로그인). 그 코드를 실행에 남긴다. 도중에 판이 바뀐 수집은 대체됨
        replaced = superseded(exc)
        stopped = replaced or exc
        reason = stopped.code if isinstance(stopped, CollectorError) else "INVENTORY_INTERRUPTED"
        try:
            with context() as repo:
                CoverageStore(repo).abort(cid, snapshot["id"], reason)
        except LeaseLostError as error:
            # 이 실행은 이제 새로 받은 임대의 것이다
            logger.debug("_publish: %s ignored", type(error).__name__, exc_info=True, extra=STACK_ONLY)
        if replaced:
            raise replaced from None
        raise
