"""
연결 마법사 3단계(권한 확인)를 작업자에서 실행: 자격증명이 목적마다 필요한 것을 가졌는지

1. 확인을 요청했을 때와 연결이 같은지(다이제스트) 보고, 다르면 새 자격증명을 열지 않는다
2. 요청 전마다 연결·작업 상태와 요청 수(ONBOARDING_JOB_MAX_REQUESTS, SaaS·클라우드가 답한 만큼 더)를 다시 확인하고, 자격증명은 이 작업자에서만 연다
3. SaaS·클라우드 모듈이 권한마다 답한다(evaluate): GRANTED, MISSING, SaaS·클라우드가 말하지 않으면 NOT_REPORTED, 계획이 쓰지
   않으면 NOT_APPLICABLE, 질문이 실패하면 ERROR. 선택적 subject(계정·조직)와 고정 detail 코드가 붙는다
4. 연결이 아직 확인한 그대로일 때만(같은 방식·자격증명 참조·목적·대상) 결과를 저장한다. 아니면 더 새 확인이 답을 가진다
5. SaaS·클라우드 모듈이 app_binding을 두면(GitHub App) 같은 자격으로 App 정보(App ID·설치·설치 계정)도 다시 읽어 결과 곁(checks.github_app)에
   둔다 — 변경 알림 주소의 주인과 설치를 연결 설정을 처음부터 다시 하지 않고 새로 적는 길이다(대상·자격 칸은 바꾸지 않는다)

저장하는 것은 그 답뿐이다: 비밀, 응답 본문, 예외 문구는 남기지 않는다.
"""

from __future__ import annotations

import logging
from contextlib import nullcontext
from copy import deepcopy

from cremore.config import (
    ONBOARDING_CHECK_YIELD_SECONDS,
    ONBOARDING_JOB_MAX_REQUESTS,
)
from cremore.engine.onboarding.connection_store import ProviderConnectionStore
from cremore.engine.onboarding.permission_check_engine import (
    CheckContext,
    CheckPending,
    CredentialUnavailableError,
    error_code,
    evaluate,
    extra_budget,
    open_secrets,
)
from cremore.engine.store.task_store import LeaseLostError
from cremore.service.onboarding_service import checked_record
from cremore.service.onboarding_service import store_check_results as _store_results
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)


def run(worker, job, *, write_context=None, task=None):
    """
    권한 확인 작업 하나 실행 (연결 마법사 세션의 확인이면 onboarding_session_service.run에 넘긴다)

    Args:
        worker: 작업자
        job: 작업 (payload의 provider_connection_id·digest, 세션이면 onboarding_session_id)
        write_context: 임대를 확인하는 쓰기 트랜잭션을 여는 함수 (없으면 저장소를 그대로 쓴다)
        task: 구간을 이어서 실행할 작업 임대. 진행 중이면 True를 반환한다.
    """
    payload = job.payload or {}
    # 1. 확인을 요청했을 때와 같은 연결인지
    store = ProviderConnectionStore(worker.repo)
    # 낡은 확인을 위해 더 새 자격증명을 열지 않는다. 자격 교체 후보의 확인이면 그 후보를 입힌 연결을 본다(checked_record)
    record = checked_record(store.get(payload.get("provider_connection_id")), job.id, payload)
    write = write_context or (lambda: nullcontext(worker.repo))
    results, error, facts = {}, None, None
    if record is not None:
        context = CheckContext(repo=worker.repo, settings=worker.settings,
                               http_client=getattr(worker, "http_client_factory", None),
                               aws_role_checker=getattr(worker, "aws_role_checker", None),
                               aws_sessions=getattr(worker, "aws_sessions", None),
                               children=store.children(record["id"]),
                               write=write)
        # 2. 요청 전마다 연결·작업 상태와 요청 수를 다시 확인하고 자격증명을 연다(리전이 많으면 그만큼 더)
        remaining = ONBOARDING_JOB_MAX_REQUESTS + extra_budget(record)

        def current_record(repo):
            current = checked_record(ProviderConnectionStore(repo).get(record["id"]), job.id, payload)
            current_job = repo.get_job(job.id)
            if current is None or (current_job and current_job.status in {"CANCELLED", "CANCELLING"}):
                raise CredentialUnavailableError("ONBOARDING_CONNECTION_CHANGED")
            return current

        def before_request():
            nonlocal remaining
            with write() as repo:
                current_record(repo)
            remaining -= 1
            if remaining < 0:
                raise CredentialUnavailableError("ONBOARDING_REQUEST_LIMIT")

        context.before_request = before_request
        if task is not None:
            from cremore.engine.store.task_store import TaskStore

            binding = {"version": 1, "job_id": str(job.id), "connection_id": str(record["id"]),
                       "digest": payload.get("digest")}
            state = deepcopy((task.get("checkpoint") or {}).get("onboarding_check") or {})
            if state.get("binding") != binding:
                state = {"binding": binding}
            context.continuation = state

            def save_checkpoint():
                with write() as repo:
                    current_record(repo)
                    TaskStore(repo).amend_checkpoint(task["id"], task["token"], {"onboarding_check": state})

            context.save_checkpoint = save_checkpoint
        secrets = None
        pending = False
        try:
            try:
                before_request()
                try:
                    secrets = open_secrets(worker, record)
                finally:
                    if record["provider"] == "github" and record["target"].get("scope") == "personal":
                        before_request()
            except ValueError as exc:
                logger.debug("run: handled with a fallback", exc_info=True, extra=STACK_ONLY)
                for envelope in (secrets or {}).values():
                    envelope.clear()
                secrets, error = None, error_code(exc)
            # 3. SaaS·클라우드 모듈이 권한마다 답한다. 구간 경계에서는 결과를 게시하지 않는다.
            results = evaluate(record, secrets, context, error=error)
            facts = _app_facts(record, secrets, context)
        except CheckPending:
            if task is None:
                raise
            context.save_checkpoint()
            pending = True
        finally:
            for envelope in (secrets or {}).values():
                envelope.clear()
        if pending:
            TaskStore(worker.repo).defer(task["id"], task["token"], CheckPending.code,
                                        delay_seconds=ONBOARDING_CHECK_YIELD_SECONDS)
            return True
    # 4. 연결이 아직 확인한 그대로일 때만 저장
    with write() as repo:
        if record is not None:
            # 비활성화·삭제도 부모 연결→AWS 계정 순으로 잠근다. 게시 검증 전에 같은 순서를 지킨다.
            current = checked_record(ProviderConnectionStore(repo).get(record["id"], lock=callable(context.before_publish)),
                                     job.id, payload)
            current_job = repo.get_job(job.id)
            if current is None or (current_job and current_job.status in {"CANCELLED", "CANCELLING"}):
                repo.complete_job(job.id, objects=0, findings=0)
                return
            if callable(context.before_publish):
                try:
                    context.before_publish(repo)
                except LeaseLostError:
                    raise
                except Exception as exc:
                    logger.debug("run: publication approval changed", exc_info=True, extra=STACK_ONLY)
                    error = error_code(exc)
                    results = evaluate(record, None, None, error=error)
            stored = _store_results(repo, record, payload.get("digest"), results, error, job_id=job.id, facts=facts,
                                    candidate=payload.get("candidate"))
            if stored and (record.get("checks") or {}).get("reapply_plans"):
                from cremore.service.onboarding_service import reapply_migrated_plans

                reapply_migrated_plans(repo, worker.settings, record["id"])
            if stored and (record.get("checks") or {}).get("held_purposes"):
                from cremore.service.onboarding_service import resume_held

                resume_held(repo, worker.settings, record["id"])
        repo.complete_job(job.id, objects=0, findings=0)


def _app_facts(record, secrets, context) -> dict | None:
    """
    5. 결과 곁에 둘 App 정보(SaaS·클라우드 모듈의 app_binding — 없으면 None). 자격을 열지 못했거나 읽지 못하면 {"github_app": None}(앞의 값을 그대로
    두지 않는다 — 이 확인의 근거가 아니다)

    Returns:
        dict | None: {"github_app": App 정보 또는 None}, 그 모듈이 App 정보를 읽지 않으면 None
    """
    from cremore.engine.onboarding import connection_catalog_engine as catalog

    binding = getattr(catalog.module(record["provider"]), "app_binding", None)
    if not callable(binding) or record.get("auth_method") != "github_app":
        return None
    if not secrets:
        return {"github_app": None}
    try:
        return {"github_app": binding(record, secrets, context)}
    except Exception:  # 전송 예외·요청 수를 다 씀·연결이 바뀜(문구에 주소가 실릴 수 있어 남기지 않는다) — App 정보만 모른다(권한 답은 그대로)
        logger.debug("_app_facts: handled with a fallback", exc_info=True, extra=STACK_ONLY)
        return {"github_app": None}