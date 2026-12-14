"""
작업자의 schema 2 메타데이터 수집 실행: 페이지 단위 I/O는 잠금 밖에서, 저장은 작업 임대 안에서 원자적으로

1. 연결·판·체크포인트 확인과 운영자 일시 정지 처리(hold)
2. 요청 예산 확인과 연결 자격증명 풀기(이번 시도에 한 번, 끝나면 정리)
3. 수집 맥락 준비: 값 대조 맥락, 다시 수집 계획, 신원 다이제스트, 내보내기·감사 로그 상태
4. 페이지마다 인증 값이 메타데이터에 실렸는지 검사하고, 임대 안에서 배치·체크포인트를 저장한다. 끝 페이지면 실행을 닫는다
5. 실패: 일시 정지는 다시 기다리고, 일시적 오류는 미루고, 그 밖에는 실행을 중단으로 남긴다
"""

from __future__ import annotations

import hashlib
import logging
import uuid
from datetime import UTC, datetime

from cremore.config import (
    METADATA_COLLECTION_RETRY_SECONDS,
)
from cremore.config import METADATA_PAUSE_EXPIRY_MARGIN as PAUSE_EXPIRY_MARGIN
from cremore.config import METADATA_PAUSE_RECHECK_SECONDS as PAUSE_RECHECK_SECONDS
from cremore.engine.coverage import metadata_stream_engine as _stream
from cremore.engine.coverage.collector_runtime_engine import CollectionContext
from cremore.engine.coverage.coverage_store import RUN_LIFETIME, CoverageError
from cremore.engine.coverage.metadata_auth_engine import resolved_slots
from cremore.engine.coverage.metadata_model import (
    MetadataConnectionSpec,
    MetadataFinish,
    MetadataPage,
    checkpoint_json,
    metadata_contract,
    same_contract,
)
from cremore.engine.coverage.metadata_store import MetadataStore
from cremore.engine.coverage.provider_registry_engine import collector_for
from cremore.engine.store.task_store import LeaseLostError, TaskStore
from cremore.utils.logger import STACK_ONLY
from cremore.utils.time_format import utc

logger = logging.getLogger(__name__)

# 운영자의 일시 정지는 도는 수집을 지금 요청 뒤에 붙잡는다: 태스크는 체크포인트와 함께 미루고 실행은 열어 두므로
# 다시 시작하면 같은 실행을 잇는다. 정지는 받은 작업을 가리키며, 오래된 정지는 효과가 없다
PAUSED = "METADATA_COLLECTION_PAUSED"
# 일시 정지한 실행은 저장소의 실행 수명이 거절하기 전에 커밋한 것까지로 닫는다. 나중에 다시 시작하면 새 실행이다.
# 실행을 열기 전에 정지한 수집도 같은 시간이 지나면 끝내 연결의 작업 자리를 붙잡지 않는다
PAUSE_EXPIRED = "METADATA_COLLECTION_PAUSE_EXPIRED"


def pause_key(connection_id):
    """
    수집 연결 하나의 일시 정지 설정 키

    Args:
        connection_id: 수집 연결 ID

    Returns:
        str: 설정 키 (예: 'metadata_collection_pause:<UUID>')
    """
    return f"metadata_collection_pause:{connection_id}"


def _pause_since(repo, connection_id, job_id):
    """
    이 작업을 가리키는 일시 정지를 요청한 시각

    Args:
        repo: Repository
        connection_id: 수집 연결 ID
        job_id: 작업 ID

    Returns:
        datetime | None: 요청 시각(기록에 없으면 지금), 이 작업이 정지되지 않았으면 None
    """
    record = repo.get_setting(pause_key(connection_id))
    if not record or (record.get("value") or {}).get("job_id") != str(job_id):
        return None
    return record.get("updated_at") or datetime.now(UTC)


def paused(repo, connection_id, job_id):
    """
    이 작업이 일시 정지됐는지

    Args:
        repo: Repository
        connection_id: 수집 연결 ID
        job_id: 작업 ID

    Returns:
        bool: 이 작업을 가리키는 정지가 있으면 True
    """
    return _pause_since(repo, connection_id, job_id) is not None


# 엔진 도우미를 이 모듈 이름으로 쓴다: run이 묶음 나누기·출처 요약·안전한 오류 코드에 부른다
batches_for = _stream.batches_for
source_summary = _stream.source_summary
_safe_code = _stream.safe_error_code


def run(worker, job, task, context):
    """
    schema 2 메타데이터 수집 작업 하나 실행 (작업자가 metadata 작업 종류에 부른다)

    Args:
        worker: 작업자 (repo·orchestrator·metadata_secret_resolver)
        job: 작업 (payload의 coverage_connection_id·coverage_revision, 다시 수집이면 retry_from_run 등)
        task: 맡은 태스크 (id·token·checkpoint)
        context: 임대를 확인하는 트랜잭션을 여는 함수
    """
    # 1. 연결·판·체크포인트 확인
    cid = uuid.UUID(job.payload["coverage_connection_id"])
    revision = job.payload["coverage_revision"]
    store = MetadataStore(worker.repo)
    owner = store.require_connection(cid)
    spec = MetadataConnectionSpec.model_validate(owner["spec"])
    collector = collector_for(spec.provider)
    collector.validate_spec(spec)
    state = dict(task.get("checkpoint") or {})
    rid = uuid.UUID(state["metadata_run_id"]) if state.get("metadata_run_id") else None
    snapshot = store.run_detail(rid, limit=1)["run"] if rid else None
    if snapshot and snapshot["status"] != "RUNNING":
        raise CoverageError("METADATA_RUN_ALREADY_CLOSED")
    batch_index, item_count = int(state.get("next_batch", 0)), int(state.get("item_count", 0))
    terminal = None
    paused_at = None

    def check():
        """
        수집을 계속해도 되는지 확인 (어댑터가 다음 I/O를 하기 전에 부른다)

        취소·생존 신호 소유·판·운영자 일시 정지를 한 트랜잭션에서 확인하고, 그 트랜잭션은 I/O 전에 닫는다.

        Raises:
            CoverageError: 연결이 꺼졌거나 판이 바뀌었으면 CONNECTION_REVISION_CONFLICT, 일시 정지면 PAUSED
        """
        nonlocal paused_at
        with context() as repo:
            current = MetadataStore(repo).require_connection(cid)
            if not current["enabled"] or current["revision"] != revision:
                raise CoverageError("CONNECTION_REVISION_CONFLICT")
            paused_at = _pause_since(repo, cid, job.id)
        if paused_at is not None:
            raise CoverageError(PAUSED)

    def hold():
        """일시 정지한 태스크를 미룬다. 정지가 실행 수명을 넘기게 되면(실행이 없으면 그만큼 지났으면) 먼저 끝낸다"""
        now = datetime.now(UTC)
        if rid is None or snapshot is None:
            if paused_at is not None and now >= utc(paused_at) + RUN_LIFETIME - PAUSE_EXPIRY_MARGIN:
                # 커밋한 것이 없다: 사유와 함께 작업을 실패로 끝내 연결을 풀어 준다
                TaskStore(worker.repo).fail(task["id"], task["token"], PAUSE_EXPIRED)
                return
        elif now >= utc(snapshot["started_at"]) + RUN_LIFETIME - PAUSE_EXPIRY_MARGIN:
            with context() as repo:
                bound = MetadataStore(repo)
                closed = bound.finish(cid, rid, MetadataFinish(batch_count=batch_index, item_count=item_count,
                                                               status="PARTIAL", reasons=[PAUSE_EXPIRED]))
                TaskStore(repo).finish(task["id"], task["token"], {
                    "metadata_items": item_count, "coverage_status": closed["status"],
                    "coverage_run_id": str(rid), **source_summary(bound, rid)})
            return
        TaskStore(worker.repo).defer(task["id"], task["token"], PAUSED, delay_seconds=PAUSE_RECHECK_SECONDS)

    try:
        check()
    except CoverageError as exc:
        if str(exc) != PAUSED:
            raise
        hold()
        return

    def read_records():
        """
        이 실행이 저장해 둔 레코드를 차례로 읽는다

        Returns:
            Iterator: 레코드 반복자, 실행이 아직 없으면 빈 반복자
        """
        return store.iter_records(rid) if rid else iter(())

    # 2. 요청 예산과 자격증명
    if spec.provider == "okta":
        requests = (state.get("provider") or {}).get("requests", 0)
        if type(requests) is int and requests >= spec.max_requests:
            raise CoverageError("REQUEST_BUDGET_EXCEEDED")
    github_new_read = spec.provider == "github" and spec.options.github_personal_account
    if github_new_read:
        checkpoint = state.get("provider") or {}
        for counter, maximum in (("requests", spec.max_requests), ("pages", spec.max_pages),
                                 ("records", spec.max_records)):
            spent = checkpoint.get(counter, 0)
            if type(spent) is not int or not 0 <= spent < maximum:
                raise CoverageError(counter.upper().rstrip("S") + "_BUDGET_EXCEEDED")
    # 시도마다 한 번 푼다. 계획과 생성기 만들기도 반복과 같은 정리 경계 안에 있다(지원하지 않는 다시 수집 포함)
    from cremore.engine.onboarding.credential_access_checker import resolver_for_child

    collection_spec = spec
    resolver = (resolver_for_child(worker.repo, "metadata", cid, getattr(worker, "metadata_secret_resolver", None),
                                  spec=spec, settings=getattr(worker, "settings", None))
                if collection_spec.secret_refs else None)
    with resolved_slots(collection_spec, resolver,
                        collector.optional_secret_roles, lazy=github_new_read, check=check) as secrets:
        # 3. 수집 맥락 준비
        value_context = None
        if collector.uses_value_context and (spec.options.include_values or spec.options.include_provider_hashes):
            key = worker.orchestrator.config.fingerprint_key
            value_context = {"engine": worker.orchestrator.engine,
                             "key_id": hashlib.sha256(key).hexdigest() if key else None,
                             "engine_digest": worker.orchestrator.engine.detection_digest,
                             "policy_digest": worker.orchestrator.coverage_policy_digest}
        recollection_plan = None
        if job.payload.get("retry_from_run"):
            if not collector.supports_recollection:
                raise CoverageError("METADATA_RECOLLECTION_UNSUPPORTED")
            previous = store.run_detail(uuid.UUID(job.payload["retry_from_run"]), limit=1)["run"]
            if previous["connection_id"] != cid or previous["revision"] != revision or previous["status"] == "RUNNING":
                raise CoverageError("INCOMPATIBLE_RECOLLECTION_RUN")
            recollection_plan = collector.plan_recollection(store.iter_records(previous["id"]),
                scope_id=job.payload.get("retry_scope_id"), operations=job.payload.get("retry_operations") or None,
                include_unverified=job.payload.get("include_unverified", False))
        export_control = None
        if collector.uses_export_control:
            from cremore.engine.coverage.github_export_store import ExportControl, applicable
            if applicable(spec) and recollection_plan is None:
                export_control = ExportControl(worker.repo, spec, job.id, context=context)
        audit_control = None
        from cremore.engine.coverage.github_audit_store import AuditState
        from cremore.engine.coverage.github_audit_store import applicable as audit_applicable
        if audit_applicable(spec) and recollection_plan is None:
            audit_control = AuditState(worker.repo, cid, spec, expected=state.get("github_audit_base"))
        token_source = None
        if spec.provider == "gcp" and spec.auth_type == "gcp_x509":
            from cremore.engine.gcp.x509_federation_engine import from_settings

            token_source = from_settings(worker.settings)
        collection = CollectionContext(secrets=secrets, checkpoint=state.get("provider", {}),
            check=check, read_records=read_records, value_context=value_context,
            recollection_plan=recollection_plan, export_control=export_control,
            audit_state=audit_control.original if audit_control is not None else None,
            token_source=token_source)
        # 4. 페이지마다 검사하고 임대 안에서 저장
        try:
            for returned in collector.collect(spec, collection):
                if terminal is not None:
                    raise CoverageError("METADATA_PAGE_AFTER_TERMINAL")
                page = MetadataPage.model_validate(returned)
                encoded = page.model_dump_json()
                opened = secrets.resolved_items() if github_new_read else secrets.items()
                # GitLab OAuth 접근 토큰은 마지막으로 내준 값을 본다(검사가 갱신 호출을 부르지 않는다 — 내준 적 없으면 새어 나갈 값도 없다)
                shown = ((slot, getattr(value, "last", None) if callable(value) else value) for slot, value in opened)
                if any(value in encoded for slot, value in shown
                       if slot not in ("username", "app_id", "installation_id", "client_id", "tenant_id")
                       and isinstance(value, str) and len(value) >= 8):
                    raise CoverageError("PROVIDER_AUTH_VALUE_IN_METADATA")
                check()
                if snapshot is None and page.status == "WAITING" and not page.principal_verified and page.principal_id is None and not page.records:
                    # 속도 제한에 걸린 자기 확인 요청은 아직 바뀌지 않는 주체 계약을 세우지 못했다. 대기만 저장한다
                    with context() as repo:
                        TaskStore(repo).checkpoint(task["id"], task["token"], checkpoint_json({
                            "next_batch": batch_index, "item_count": item_count, "provider": page.checkpoint}))
                    TaskStore(worker.repo).defer(task["id"], task["token"],
                        page.reasons[0] if page.reasons else "METADATA_RETRY_LATER", delay_seconds=page.retry_after_seconds)
                    return
                contract = metadata_contract(spec, principal_id=page.principal_id, principal_verified=page.principal_verified).model_dump()
                if snapshot is not None and not same_contract(snapshot["contract"], contract):
                    raise CoverageError("COLLECTOR_PRINCIPAL_MISMATCH")
                batches = list(batches_for(page.records, batch_index))
                with context() as repo:
                    bound = MetadataStore(repo)
                    current = bound.require_connection(cid)
                    if current["revision"] != revision or not current["enabled"]:
                        raise CoverageError("CONNECTION_REVISION_CONFLICT")
                    if snapshot is None:
                        snapshot = bound.start(cid, revision, str(job.id), contract)
                        rid = snapshot["id"]
                    for batch in batches:
                        bound.append(cid, rid, batch, trusted_discovery=True)
                        item_count += len(batch.items)
                        batch_index += 1
                    next_state = checkpoint_json({"metadata_run_id": str(rid), "next_batch": batch_index,
                                                  "item_count": item_count, "provider": page.checkpoint})
                    if audit_control is not None:
                        next_state["github_audit_base"] = audit_control.expected
                    TaskStore(repo).checkpoint(task["id"], task["token"], next_state)
                    if page.status not in (None, "WAITING"):
                        terminal = bound.finish(cid, rid, MetadataFinish(batch_count=batch_index, item_count=item_count,
                                                                         status=page.status, reasons=page.reasons))
                        if audit_control is not None and page.status in ("COMPLETE", "PARTIAL"):
                            audit_control.save(repo, page.checkpoint.get("audit_state") or {})
                        TaskStore(repo).finish(task["id"], task["token"], {"metadata_items": item_count,
                            "coverage_status": terminal["status"], "coverage_run_id": str(rid),
                            **source_summary(bound, rid)})
                if page.status == "WAITING":
                    TaskStore(worker.repo).defer(task["id"], task["token"],
                        page.reasons[0] if page.reasons else "METADATA_RETRY_LATER", delay_seconds=page.retry_after_seconds)
                    return
                if terminal is not None:
                    # 끝 페이지 뒤로는 어댑터를 돌리지 않는다: next()가 I/O를 할 수 있다
                    break
            if terminal is None:
                raise CoverageError("METADATA_TERMINAL_REPORT_REQUIRED")
        except Exception as exc:
            # 5. 실패 처리
            code = _safe_code(exc)
            if code == PAUSED:
                # 실행과 마지막으로 커밋한 체크포인트가 다시 시작을 기다린다(실행 수명 안에서)
                hold()
                return
            if code in {"RETRY_LATER", "RATE_LIMIT_CIRCUIT_OPEN", "RATE_LIMITED", "METADATA_RETRY_LATER", "METADATA_TEMPORARY_FAILURE"}:
                TaskStore(worker.repo).defer(task["id"], task["token"], code, delay_seconds=METADATA_COLLECTION_RETRY_SECONDS)
                return
            if rid is not None:
                try:
                    with context() as repo:
                        MetadataStore(repo).abort(cid, rid, code)
                except LeaseLostError as error:
                    logger.debug("run: %s ignored", type(error).__name__, exc_info=True, extra=STACK_ONLY)
            raise
    if terminal is not None and terminal["status"] in ("COMPLETE", "PARTIAL"):
        # 목록 판정이 바뀌었을 수 있다: 이 목록이 판정하는 발견의 저장 심각도를 목록·상세와 맞춘다
        from cremore.service.rescore_service import after_collection

        after_collection(worker, spec.provider)
