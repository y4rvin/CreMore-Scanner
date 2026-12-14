"""
격리 배포에서 대시보드의 AWS 읽기를 수집기(작업자)에게 맡기는 요청 (aws-api-read 작업)

1. 요청 넣기(enqueue): 이름 붙은 읽기(OPERATIONS)만 받고, 대상과 승인 판을 확인해 요청한 사람의 작업으로 넣는다
2. 수집기 실행(run): 요청마다 예산·대상·임대·스캐너 신원을 다시 확인하며 읽는다
    2-1. 계정 발견(discoverable·discover)은 _discover가 Identity Center·Organizations에서 읽는다
    2-2. 소스 연결이 쓰는 Secrets Manager 비밀 하나의 메타데이터(secret-metadata)는 계정 스캐너 세션으로 읽는다
    2-3. 결과 크기를 확인하고, 임대 안에서 대상을 다시 확인한 뒤 태스크 결과로 저장한다
3. 결과 읽기(result·request_result): 요청한 사람만 결과를 본다

작업에는 식별자와 승인 판만, 결과에는 기존 공개 메타데이터 모양만 담는다.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import time
import uuid
from types import SimpleNamespace

from cremore.config import (
    AWS_REQUEST_ACCOUNT_LIMIT,
    AWS_REQUEST_ACTIVE_JOB_LOOKUP_LIMIT,
    AWS_REQUEST_MAX_ACTIVE_JOBS,
    AWS_REQUEST_MAX_REQUESTS,
    AWS_REQUEST_MAX_RESULT_BYTES,
    AWS_REQUEST_MAX_SECONDS,
)
from cremore.engine.aws import account_access_checker as aws_access
from cremore.engine.aws import organization_setting_store as aws_org_settings
from cremore.engine.aws.account_session_engine import account_of_arn
from cremore.engine.collector.collector_base_engine import CollectorError
from cremore.engine.model.domain_model import ScanJob
from cremore.engine.store.task_store import TaskStore
from cremore.engine.store.transaction import fenced_repository
from cremore.service.service_error import ServiceError
from cremore.utils.failure import FailureReason

JOB_KIND = "aws-api-read"
OPERATIONS = {"discoverable", "discover", "secret-metadata"}
MAX_RESULT_BYTES = AWS_REQUEST_MAX_RESULT_BYTES


def _declared_session(repo, account_id):
    """
    DB의 승인만으로 만드는 계정 세션 선언 (클라이언트를 만들거나 자격증명을 들 수 없다)

    Args:
        repo: Repository
        account_id: AWS 계정 ID (None이면 실행 신원(RUNTIME_IDENTITY) 계정)

    Returns:
        SimpleNamespace: account_id와 승인 판(pin), 승인이 없거나 쓸 수 없으면 CollectorError
    """
    accounts = repo.list_aws_accounts()
    if account_id is None:
        own = next((a for a in accounts if a.access == aws_access.RUNTIME_IDENTITY), None)
        account_id = own.account_id if own else None
    account = next((a for a in accounts if a.account_id == account_id), None)
    approved = aws_access.approval(repo, aws_access.SCANNER)
    if account is None or approved is None:
        raise CollectorError("AWS_ACCOUNT_APPROVAL_REQUIRED")
    if refusal := aws_access.use_refusal(account, aws_access.SCANNER, approved):
        raise CollectorError(refusal)
    return SimpleNamespace(account_id=account_id,
                           pin=aws_access.validation_key(account, aws_access.SCANNER, approved["revision"]))


class DeclaredSessions:
    """격리 배포의 계정 세션 자리: 승인 선언만 열고 AWS를 부르지 않는다"""

    def __init__(self, repo, settings):
        self.repo, self.settings = repo, settings

    def open(self, account_id, purpose):
        """
        계정의 승인 선언을 연다

        Args:
            account_id: AWS 계정 ID (None이면 실행 신원 계정)
            purpose: 접근 목적 (스캐너만 받고, 다른 목적은 격리 작업자에게 맡겨야 한다)

        Returns:
            SimpleNamespace: account_id와 승인 판(pin), 거절이면 AccessBlockedError
        """
        if purpose != aws_access.SCANNER:
            raise aws_access.AccessBlockedError("ACTION_REQUIRES_ISOLATED_WORKER")
        try:
            return _declared_session(self.repo, account_id)
        except CollectorError as exc:
            raise aws_access.AccessBlockedError(exc.code) from None


def _target(repo, settings, operation, params):
    """요청을 검사해 읽을 대상과 지금의 승인 판을 정한다 (작업 payload의 target_digest는 이 값의 지문)"""
    if operation not in OPERATIONS or not isinstance(params, dict):
        raise CollectorError("AWS_REQUEST_OPERATION_INVALID")
    if operation in ("discover", "discoverable"):
        if set(params) != {"source"} or params["source"] != "org":
            raise CollectorError("AWS_REQUEST_TARGET_INVALID")
        source = params["source"]
        approved = aws_access.approval(repo, aws_access.SCANNER)
        if operation == "discover" and approved is None:
            raise CollectorError("IDENTITY_NOT_APPROVED")
        org = aws_org_settings.config(settings, repo)
        if operation == "discover" and not org["external_id"]:
            raise CollectorError("EXTERNAL_ID_NOT_SET")
        return {"source": source, "approval": approved, "org": org}
    if operation == "secret-metadata":
        if set(params) != {"kind", "id"} or params["kind"] != "connection":
            raise CollectorError("AWS_REQUEST_TARGET_INVALID")
        record = repo.get_connection(uuid.UUID(params["id"]))
        arn = record.secret_ref if record and record.status != "DISABLED" else None
        revision = None
        if not arn or ":secretsmanager:" not in arn:
            raise CollectorError("SECRET_METADATA_REFERENCE_UNAVAILABLE")
        account_id = account_of_arn(arn)
        target = {**params, "arn": arn, "revision": revision}
    session = _declared_session(repo, account_id)
    return {**target, "account_id": session.account_id, "access_pin": session.pin}


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest()


def enqueue(repo, settings, operation, actor, params):
    """
    AWS 읽기 요청 하나를 수집기 작업으로 넣는다

    대기 중인 같은 요청은 그 작업을 다시 쓰고, 요청한 사람마다 대기 중인 요청은 10개까지다.

    Args:
        repo: Repository
        settings: 설정
        operation: 읽기 이름 (discoverable·discover·secret-metadata)
        actor: 요청한 사람의 ID
        params: 읽기 대상 (예: {"source": "sso"}, {"kind": "connection", "id": UUID 문자열})

    Returns:
        ScanJob: 넣은(또는 이미 있던) 작업, 거절이면 CollectorError
    """
    if not actor:
        raise CollectorError("AWS_REQUEST_ACTOR_REQUIRED")
    target = _target(repo, settings, operation, params)
    # 대기 중인 같은 요청은 그 작업을 다시 쓴다. 다른 콘솔 사용자는 결과 경로로 payload도 결과도 읽지 못한다
    key = _digest([operation, params, target])
    from cremore.engine.onboarding.connection_store import atomic
    with atomic(repo) as bound:
        active = [job for job in bound.list_jobs(AWS_REQUEST_ACTIVE_JOB_LOOKUP_LIMIT) if job.kind == JOB_KIND
                  and job.status in ("QUEUED", "RUNNING") and job.payload.get("actor") == actor]
        old = next((job for job in active if job.payload.get("request_digest") == key), None)
        if old:
            return old
        if len(active) >= AWS_REQUEST_MAX_ACTIVE_JOBS:
            raise CollectorError("AWS_REQUEST_LIMIT")
        return bound.enqueue_job(ScanJob(kind=JOB_KIND, payload={"operation": operation, "actor": actor,
            "params": params, "target_digest": _digest(target), "request_digest": key}))


def result(repo, request_id, actor):
    """
    맡긴 사람이 보는 요청의 상태와 결과

    Args:
        repo: Repository
        request_id: 요청(작업) ID
        actor: 묻는 사람의 ID (맡긴 사람이 아니면 CollectorError AWS_REQUEST_NOT_FOUND)

    Returns:
        tuple: (상태, 값). 성공이면 결과, 실패·취소면 {"error_code": 코드}, 아직이면 None
    """
    job = repo.get_job(uuid.UUID(str(request_id)))
    if job is None or job.kind != JOB_KIND or job.payload.get("actor") != actor:
        raise CollectorError("AWS_REQUEST_NOT_FOUND")
    tasks = TaskStore(repo).list_for_run(job.id)
    values = [task["result"]["aws_response"] for task in tasks
              if task["status"] == "SUCCEEDED" and (task.get("result") or {}).get("aws_response") is not None]
    if values and job.status == "SUCCEEDED":
        return "SUCCEEDED", values[0]
    code = next((t.get("error") for t in tasks if t.get("error")), None)
    return job.status, {"error_code": code or "AWS_REQUEST_FAILED"} if job.status in ("FAILED", "CANCELLED") else None


def request_result(repo, ident, subject: str) -> tuple[bool, dict]:
    """
    작업자에게 맡긴 AWS 읽기 하나의 결과 (맡긴 수행자만 볼 수 있다)

    Args:
        repo: Repository
        ident: 요청 ID (uuid.UUID)
        subject: 묻는 수행자

    Returns:
        tuple[bool, dict]: (끝났는지, 본문). 끝났으면 결과, 아직이면 상태·요청 ID·확인 주소(202로 답한다)
    """
    job = repo.get_job(ident)
    if (job is None or job.kind != JOB_KIND or job.payload.get("actor") != subject):
        raise ServiceError(FailureReason.NOT_FOUND, "AWS_REQUEST_NOT_FOUND")
    try:
        status, value = result(repo, ident, subject)
    except CollectorError:
        raise ServiceError(FailureReason.NOT_FOUND, "AWS_REQUEST_NOT_FOUND") from None
    if status == "SUCCEEDED":
        return True, value
    if status in ("FAILED", "CANCELLED"):
        raise ServiceError(FailureReason.CONFLICT, value["error_code"])
    return False, {"status": status, "request_id": str(ident), "poll_url": f"/api/v1/aws/requests/{ident}"}


class _Client:
    """호출마다(페이지마다) check를 먼저 부르는 AWS 클라이언트 감싸기"""

    def __init__(self, client, check):
        self.client, self.check = client, check

    def __getattr__(self, name):
        method = getattr(self.client, name)
        if not callable(method):
            return method
        def call(*args, **kwargs):
            self.check()
            return method(*args, **kwargs)
        return call

    def get_paginator(self, operation):
        """
        페이지를 읽기 전마다 check를 부르는 paginator

        Args:
            operation: AWS 읽기 작업 이름 (예: 'list_secrets')

        Returns:
            Paginator: paginate가 페이지마다 check를 먼저 부르는 객체
        """
        paginator = self.client.get_paginator(operation)
        check = self.check
        class Paginator:
            def paginate(self, **kwargs):
                """원래 paginator의 페이지를 하나씩 내보내되, 읽기 전에 매번 check로 예산·범위·임대를 확인한다"""
                pages = iter(paginator.paginate(**kwargs))
                while True:
                    check()
                    try:
                        yield next(pages)
                    except StopIteration:
                        return
        return Paginator()




def _discoverable_view(repo, settings, source, probed):
    """
    발견 원본이 지금 등록할 수 있는 계정을 연결 창 모양으로

    Args:
        repo: Repository
        settings: 설정
        source: 발견 원본 (org)
        probed: 조회 결과 (available·reason·accounts·region·external_id_configured)

    Returns:
        dict: 원본·가능 여부·계정 앞 500개(등록 여부·고를 수 있는지)·전체 수
    """
    listed = probed.get("accounts") or []
    known = {a.account_id: a for a in repo.list_aws_accounts()}
    accounts = []
    for entry in listed[:AWS_REQUEST_ACCOUNT_LIMIT]:
        account_id = str(entry.get("account_id") or entry.get("id") or "")
        roles = [str(r) for r in entry.get("roles") or []]
        record = known.get(account_id)
        selectable = not record and entry.get("state") == "ACTIVE"
        accounts.append({"account_id": account_id, "name": str(entry.get("name") or account_id), "roles": roles,
                         "state": entry.get("state"), "registered": record is not None,
                         "registered_access": record.access if record else None, "selectable": bool(selectable)})
    return {"source": source, "available": bool(probed.get("available")), "reason": probed.get("reason"),
            "region": probed.get("region"),
            "external_id_configured": probed.get("external_id_configured"), "total": len(listed),
            "truncated": len(listed) > AWS_REQUEST_ACCOUNT_LIMIT, "accounts": accounts}


def run(worker, job, task, context):
    """
    aws-api-read 작업 하나 실행 (collector·mixed 실행 역할의 작업자만)

    요청마다 check가 시간(300초)·요청 수(1,000) 예산, 대상과 승인 판의 지문, 임대, 스캐너 신원을 다시 확인한다.
    결과가 MAX_RESULT_BYTES를 넘으면 저장하지 않고 AWS_REQUEST_RESULT_LIMIT로 끝낸다.

    Args:
        worker: 작업자
        job: 작업 (payload의 operation·params·actor·target_digest)
        task: 맡은 태스크 (id·token)
        context: 임대를 확인하는 트랜잭션을 여는 함수
    """
    from cremore.engine.operations.process_role_checker import execution_role
    if execution_role(worker.settings) not in ("collector", "mixed"):
        raise CollectorError("WORKER_AUTHORITY_MISMATCH")
    repo, settings, payload = worker.repo, worker.settings, job.payload
    operation, params = payload.get("operation"), payload.get("params")
    started, requests = time.monotonic(), 0

    def check(bound=None):
        """요청 하나 전의 확인: 예산, 대상·승인 판 지문, 임대(bound가 없을 때), 스캐너 신원. 어긋나면 CollectorError"""
        nonlocal requests
        if time.monotonic() - started > AWS_REQUEST_MAX_SECONDS or requests >= AWS_REQUEST_MAX_REQUESTS:
            raise CollectorError("AWS_REQUEST_BUDGET_EXCEEDED")
        target = _target(bound or repo, settings, operation, params)
        if _digest(target) != payload.get("target_digest"):
            raise CollectorError("AWS_REQUEST_SCOPE_CHANGED")
        if bound is None:
            # 빈 fenced 트랜잭션으로 임대를 아직 가졌는지 확인한다
            with context():
                pass
            requests += 1
            if operation in ("discover", "discoverable") and target.get("approval") and worker.aws_identity_probe:
                current = worker.aws_identity() or {}
                if current.get("state") != "READY" or current.get("match_key") != target["approval"].get("match_key"):
                    raise CollectorError("AWS_SCANNER_IDENTITY_CHANGED")
                if (current.get("renewal_health") or {}).get("state") == "ERROR":
                    raise CollectorError("AWS_ROLES_ANYWHERE_RENEWAL_FAILED")
        return target

    target = check()
    # 2-1. 계정 발견
    if operation in ("discoverable", "discover"):
        output = _discover(worker, operation, target, context, check, payload["actor"])
    else:
        # 2-2. 소스 연결의 Secrets Manager 비밀 메타데이터
        session = worker.aws_sessions.open(target["account_id"], aws_access.SCANNER)
        if session.pin != target["access_pin"]:
            raise CollectorError("AWS_REQUEST_SCOPE_CHANGED")
        from cremore.engine.aws.investigation.secret_metadata_sync import SecretMetadataService
        arn = target["arn"]
        client = _Client(session.client("secretsmanager", arn.split(":")[3]), check)
        metadata = SecretMetadataService(client).describe(arn)
        output = {"connection_id": params["id"], "secret_value_returned": False,
                  "last_access_semantics": "SECRET_STORAGE_ACCESS_NOT_CREDENTIAL_USE",
                  "observed_at": dt.datetime.now(dt.UTC).isoformat(), "metadata": metadata, **session.evidence()}
    # 2-3. 결과 크기 상한, 임대 안에서 대상을 다시 확인하고 저장
    if len(json.dumps(output).encode()) > MAX_RESULT_BYTES:
        raise CollectorError("AWS_REQUEST_RESULT_LIMIT")
    with context() as bound:
        check(bound)
        TaskStore(bound).finish(task["id"], task["token"], {"aws_response": output})


def _discover(worker, operation, target, context, check, actor):
    """Organizations에서 등록할 수 있는 계정을 읽거나(discoverable), 등록하고 받아들인다(discover)"""
    from cremore.engine.aws.organization_discovery_sync import (
        list_org_accounts,
        reconcile_org_accounts,
    )
    repo, settings, source = worker.repo, worker.settings, target["source"]
    if worker.org_client_factory is None:
        raise CollectorError("AWS_DISCOVERY_NOT_CONFIGURED")
    client = _Client(worker.org_client_factory(), check)
    if operation == "discoverable":
        return _discoverable_view(repo, settings, source, {"available": True, "accounts": list_org_accounts(client),
                                                           "region": settings.aws_region})
    fenced = fenced_repository(repo, context, check)
    def queue(account):
        with context() as bound:
            check(bound)
            aws_access.queue_validation(bound, account, aws_access.SCANNER, target["approval"]["revision"])
    summary = reconcile_org_accounts(fenced, client, target["org"], queue_validation=queue)
    from cremore.service.onboarding_adoption_service import adopt
    with context() as bound:
        check(bound)
        adopted = adopt(bound, settings, actor)
    return {"source": source, **{k: summary.get(k) for k in ("registered", "changed", "skipped", "error")},
            "adopted": len(adopted)}
