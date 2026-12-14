"""
계정 승인을 받은 CloudTrail 사용 조사를 기존 작업자 대기열에서 끝까지 돌린다 (credential-usage 작업)

1. 넣기(enqueue): 계정 잠금 아래에서 지금 접근 승인을 확인하고, 자격증명마다 진행 중 작업을 하나만 둔다
2. 첫 회차: 리전 목록·키 메타데이터·IAM 정책·(켜져 있으면) 잠재 접근·마지막 사용을 읽어 스냅샷을 만든다
3. 쪽 읽기: 리전마다 CloudTrail 이벤트를 회차마다 PAGES_PER_TURN쪽까지 읽고, 쓰기마다 대상·스위치·접근 판을 다시
   확인한다
4. 끝: 모든 리전을 읽었으면 태스크를 끝내고, 남았으면 태스크를 미뤄 다음 회차에 이어 읽는다

쓰기는 모두 태스크의 fenced 트랜잭션(context) 안에서 한다. 요청 예산은 I/O 전에 깎아 체크포인트에 남기므로 중단·재시도가
예산을 되돌리지 못한다.
"""

import copy
import datetime as dt
import hashlib
import time
import uuid

from cremore.config import (
    AWS_LOOKUP_EVENTS_INTERVAL_SECONDS,
    AWS_USAGE_MAX_REQUESTS,
    AWS_USAGE_WINDOW_DAYS,
    CREDENTIAL_USAGE_PAGE_DEFER_SECONDS,
    CREDENTIAL_USAGE_REGION_LIMIT,
)
from cremore.config import CREDENTIAL_USAGE_MAX_ELAPSED as MAX_ELAPSED
from cremore.config import CREDENTIAL_USAGE_PAGES_PER_TURN as PAGES_PER_TURN
from cremore.engine.aws import account_access_checker as aws_access
from cremore.engine.aws import scanner_identity_engine as aws_identity
from cremore.engine.aws.account_access_checker import require_current_access
from cremore.engine.aws.account_session_engine import account_of_arn
from cremore.engine.aws.investigation import usage_page_engine as pages
from cremore.engine.aws.investigation.key_usage_engine import CredentialUsageService, empty_usage
from cremore.engine.collector.collector_base_engine import CollectorError
from cremore.engine.model.domain_model import ACTIVE_JOB_STATUSES, ScanJob
from cremore.engine.store.settings_store import locked_settings
from cremore.engine.store.task_store import TaskStore

JOB_KIND = "credential-usage"


def job_for(repo, cred):
    """
    자격증명의 사용 수집 작업 (스냅샷의 refresh_job_id가 가리키는 이 자격증명의 credential-usage 작업만)

    Args:
        repo: Repository
        cred: 자격증명

    Returns:
        ScanJob | None: 작업, 없으면 None
    """
    value = (cred.usage_snapshot or {}).get("refresh_job_id")
    job = repo.get_job(uuid.UUID(value)) if value else None
    return job if job and job.kind == JOB_KIND and job.payload.get("credential_id") == str(cred.id) else None


def public_job(repo, cred):
    """
    화면에 보일 사용 수집 작업 상태

    Args:
        repo: Repository
        cred: 자격증명

    Returns:
        dict | None: {"id", "status", "error_code"(보류 코드나 첫 실패 코드)}, 작업이 없으면 None
    """
    job = job_for(repo, cred)
    if not job:
        return None
    states = TaskStore(repo).run_states(job.id)
    return {"id": str(job.id), "status": job.status,
            "error_code": states["hold_code"] or (states["failures"][0]["code"] if states["failures"] else None)}


def enqueue(repo, settings, cred, session, owner_arn, owner_user="", *, owner_evidence=None):
    """
    사용 수집 작업을 넣는다 (계정 잠금 아래에서 지금 접근 승인을 확인한다)

    이미 진행 중인 작업이 있으면 그것을 돌려준다. 자격증명에 소유자 ARN이 없으면 찾은 소유자를 그 출처와 함께 적는다.

    Args:
        repo: Repository
        settings: cremore.config.Settings
        cred: 자격증명
        session: 소유 계정의 스캐너 세션 (account_id·pin)
        owner_arn: 키 소유자 ARN
        owner_user: 소유 IAM 사용자 이름 (없으면 "")
        owner_evidence: 현재 IAM 인벤토리에서 찾은 소유자 근거 (없으면 None)

    Returns:
        ScanJob: 넣은(또는 이미 진행 중인) 작업
    """
    with locked_settings(repo, account_id=session.account_id) as bound:
        require_current_access(bound, session.account_id, session.pin, settings)
        current = bound.get_credential(cred.id)
        job = job_for(bound, current)
        if job and job.status in ACTIVE_JOB_STATUSES:
            return job
        job = bound.enqueue_job(ScanJob(kind=JOB_KIND, payload={
            "provider": "aws", "credential_id": str(cred.id), "account_id": session.account_id,
            "access_pin": session.pin, "principal_arn": owner_arn}))
        changes = {"usage_snapshot": {**(current.usage_snapshot or empty_usage(cred.identifier)),
                                       "refresh_job_id": str(job.id)}}
        if owner_evidence:
            changes["usage_snapshot"]["owner_lookup"] = owner_evidence
        if not current.principal_arn:
            changes.update(principal_arn=owner_arn, principal_arn_source=(owner_evidence or {}).get("source", "IAM_OWNER_LOOKUP"),
                           **({"principal_name": owner_user} if owner_user else {}))
        bound.update_credential(cred.id, **changes)
        return job


def _metadata(session, cred, usage, settings, repo, check):
    """첫 회차에 읽는 키 메타데이터·IAM 정책·잠재 접근·마지막 사용과, 자격증명에 반영할 값"""
    from cremore.engine.aws.investigation.identity_policy_sync import collect_identity_policies
    from cremore.engine.aws.investigation.key_usage_engine import (
        access_key_metadata,
        potential_access_view,
        require_usage_session,
    )
    from cremore.engine.aws.investigation.potential_access_engine import service_for

    check()
    extra = {"access_key": access_key_metadata(session, cred)}
    check()
    extra["identity_policies"] = collect_identity_policies(session.client("iam"), cred.principal_arn)
    check()
    # 시뮬레이션은 ``*``에 더해 방금 읽은 정책이 이름 붙인 리소스도 확인한다
    extra["potential_access"] = potential_access_view(service_for(session).collect(
        cred.principal_arn, identity_policies=extra["identity_policies"]))
    require_usage_session(extra)
    check()
    last = usage.last_used(cred.identifier)
    extra["last_used"] = last.snapshot()
    changes = {}
    key = extra["access_key"]
    if key.get("status") in ("Active", "Inactive"):
        changes["credential_status"] = key["status"]
    if key.get("created_at"):
        changes["credential_created_at"] = dt.datetime.fromisoformat(key["created_at"])
    if last.status == "AVAILABLE" and last.at is not None:
        changes.update(last_used_at=last.at, last_used_service=last.service or None, last_used_region=last.region or None)
    return extra, changes


def run(worker, job, task, context):
    """
    credential-usage 태스크 한 회차 (모듈 설명의 2~4단계)

    Args:
        worker: 작업자 (repo·settings·aws_sessions·runtime)
        job: credential-usage 작업
        task: 맡은 태스크 (id·token·checkpoint)
        context: 태스크의 fenced 쓰기 트랜잭션을 여는 함수
    """
    repo, settings = worker.repo, worker.settings
    if worker.aws_sessions is None:
        raise CollectorError("AWS_SESSION_UNAVAILABLE")
    cid = uuid.UUID(job.payload["credential_id"])
    account, pin = job.payload["account_id"], job.payload["access_pin"]
    session = worker.aws_sessions.open(account, aws_access.SCANNER)
    if session.pin != pin:
        raise CollectorError("AWS_ACCESS_REVISION_CHANGED")

    def check(bound=None):
        """대상(자격증명·소유자·작업)이 그대로이고 계정 접근 판이 같은지 (bound면 그 트랜잭션 안에서)"""
        target = bound or repo
        cred = target.get_credential(cid)
        if (cred is None or account_of_arn(cred.principal_arn) != account
                or cred.principal_arn != job.payload["principal_arn"]
                or (cred.usage_snapshot or {}).get("refresh_job_id") != str(job.id)):
            raise CollectorError("USAGE_TARGET_CHANGED")
        if bound is not None:
            require_current_access(bound, account, pin, settings)
        else:
            with context():
                pass
            code, current, approved = worker.aws_sessions.refusal(account, aws_access.SCANNER)
            if code:
                if aws_identity.is_login_required(code):
                    raise aws_identity.AwsLoginRequiredError()
                raise CollectorError(code)
            if aws_access.validation_key(current, aws_access.SCANNER, approved["revision"]) != pin:
                raise CollectorError("AWS_ACCESS_REVISION_CHANGED")
        return cred

    state = copy.deepcopy(task.get("checkpoint") or {})
    usage = CredentialUsageService(lambda region: session.client("cloudtrail", region),
                                   session.client("ec2", settings.aws_region), session.client("iam"), region_limit=CREDENTIAL_USAGE_REGION_LIMIT)
    cred = check()
    # 2. 첫 회차: 스냅샷
    if not state:
        end = dt.datetime.now(dt.UTC)
        start = end - dt.timedelta(days=AWS_USAGE_WINDOW_DAYS)
        regions, discovery, error = usage.regions()
        if aws_identity.is_login_required(error):
            raise aws_identity.AwsLoginRequiredError()
        extra, changes = _metadata(session, cred, usage, settings, repo, check)
        snapshot = {**pages.start_snapshot(cred.identifier, regions, discovery, error, start.isoformat(), end.isoformat()),
                    **session.evidence(), **extra, "refresh_job_id": str(job.id)}
        if owner_evidence := (cred.usage_snapshot or {}).get("owner_lookup"):
            snapshot["owner_lookup"] = owner_evidence
        state = {"index": 0, "cursor": None, "seen": [], "requests": 0}
        with context() as bound:
            check(bound)
            bound.update_credential(cid, usage_snapshot=snapshot, **changes)
            TaskStore(bound).checkpoint(task["id"], task["token"], state)
    snapshot = copy.deepcopy(repo.get_credential(cid).usage_snapshot)
    clients = {}
    # 3. 쪽 읽기
    for _ in range(PAGES_PER_TURN):
        if state["index"] >= len(snapshot["coverage"]):
            break
        expired = dt.datetime.now(dt.UTC) - dt.datetime.fromisoformat(snapshot["window_end"]) > MAX_ELAPSED
        if state["requests"] >= AWS_USAGE_MAX_REQUESTS or expired:
            for row in snapshot["coverage"][state["index"]:]:
                row.update(status="CAPPED", error_code="TIME_LIMIT_REACHED" if expired else "REQUEST_LIMIT_REACHED")
            state["index"] = len(snapshot["coverage"])
            break
        cred = check()
        index = state["index"]
        row = snapshot["coverage"][index]
        # I/O 전에 깎는다: 중단·재시도가 요청 예산을 되돌리지 못한다
        state["requests"] += 1
        with context() as bound:
            check(bound)
            TaskStore(bound).checkpoint(task["id"], task["token"], state)
        try:
            if row["region"] not in clients:
                clients[row["region"]] = session.client("cloudtrail", row["region"])
            events, following = pages.read_page(clients[row["region"]], cred.identifier,
                row["region"], snapshot["window_start"], snapshot["window_end"], state["cursor"], state["seen"])
        except Exception as exc:
            if aws_identity.is_login_required(exc):
                raise aws_identity.AwsLoginRequiredError() from exc
            row.update(status="FAILED", error_code=aws_identity.collection_error_code(exc))
            following = None
        else:
            pages.add_page(snapshot, index, events, following)
        snapshot["requests_used"] = state["requests"]
        if following:
            state["cursor"] = following
            state["seen"].append(hashlib.sha256(following.encode()).hexdigest())
        else:
            state.update(index=index + 1, cursor=None, seen=[])
        with context() as bound:
            check(bound)
            bound.update_credential(cid, usage_snapshot=pages.finish_view(snapshot))
            TaskStore(bound).checkpoint(task["id"], task["token"], state)
        # 계정의 태스크는 대기열이 하나씩 돌린다. 요청 간격은 defer로 나눈 회차 사이에도 이어진다
        time.sleep(AWS_LOOKUP_EVENTS_INTERVAL_SECONDS)
    # 4. 끝 또는 다음 회차로 미루기
    if state["index"] >= len(snapshot["coverage"]):
        with context() as bound:
            check(bound)
            bound.update_credential(cid, usage_snapshot=pages.finish_view(snapshot))
            TaskStore(bound).finish(task["id"], task["token"], {
                "objects": snapshot["summary"]["events"], "requests": state["requests"],
                "root_coverage_complete": snapshot["collection_status"] == "COMPLETE"})
    else:
        worker.runtime.tasks.defer(task["id"], task["token"], "USAGE_PAGINATION_PENDING", delay_seconds=CREDENTIAL_USAGE_PAGE_DEFER_SECONDS)
