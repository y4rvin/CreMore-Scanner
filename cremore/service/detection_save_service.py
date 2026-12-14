"""
api가 검사한 배포물의 탐지 저장을 작업자에게 맡기고 기다린다 (작업 종류 detection-save)

격리 설치의 api는 자격증명·노출을 쓰지 않는다(DB 권한). 그래서 api는 받은 글을 탐지 엔진으로 검사만 하고(쓰기 없음), 비밀
재료를 뺀 탐지(SanitizedDetection)를 작업 payload로 넘긴다. 원문은 DB에 두지 않는다. 저장 권한이 있는 작업자가
자격증명·노출·발견을 저장하고, api는 정한 시간 동안 그 결과를 기다린다. 일반 설치도 같은 길이다.

1. 확인 재료 봉인(seal): 찾은 키의 확인(SaaS·클라우드에 지금 인증되는지 묻기)은 api가 하지 않는다. 엔진이 미룬 확인
   재료(비밀·식별자·문맥)를 작업자만 열 수 있게 봉인한다(격리 설치는 collector 수신자 키, 일반 설치는 봉인 키)
2. 맡기기·기다리기(save): 탐지와 봉투를 작업 상태 규칙(내용·비밀 키 거절, 크기 상한)으로 검사해 넣고 끝나기를 기다린다.
   시간 안에 끝나면 저장 결과를, 넘으면 탐지 수와 작업 ID를 담은 대기 응답을 돌려준다
3. 결과 읽기(result): 기다리는 동안 맡긴 사람의 그 작업 결과·대기 상태를 읽는다
4. 작업자 실행(run): 봉투를 열어 확인하고(일반 검사와 같은 검증기·결과 칸) 탐지를 저장한 뒤, 결과(탐지 수·완전성·발견 ID)를
   태스크 결과에 남긴다. payload의 탐지·봉투는 작업이 끝날 때(성공·실패·취소) JobStore가 비운다(SPENT_INPUTS)
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
import time
import uuid

from cremore.config import SCAN_SAVE_POLL_SECONDS, SCAN_SAVE_WAIT_SECONDS
from cremore.engine.detection.detection_engine import DetectionResults
from cremore.engine.detection.detection_model import ResourceRef, SanitizedDetection
from cremore.engine.model.domain_model import ScanJob
from cremore.engine.model.task_state_engine import safe_task_state
from cremore.engine.operations.process_role_checker import DETECTION_SAVE_JOB_KIND as JOB_KIND
from cremore.engine.secretstore.isolation_key_engine import FOUND_CREDENTIAL_BINDING
from cremore.engine.secretstore.sealing_engine import seal_fields, unseal
from cremore.engine.secretstore.sealing_key_engine import credential_sealing_keys
from cremore.engine.store.task_store import TaskStore
from cremore.service.finding_view_service import finding_summary
from cremore.service.service_error import ServiceError
from cremore.utils.failure import FailureReason

# 봉투 하나에 담는 확인 재료 JSON의 길이(봉인 값 한 칸의 상한 32768자 안)
_SEALED_CHUNK = 30000


def seal(settings, detections, deferred: dict) -> list[str]:
    """
    저장할 탐지의 미룬 확인 재료를 작업자만 열 수 있게 봉인한다

    Args:
        settings: 설정 (봉인 키 — 격리 설치는 수신자 공개키만)
        detections: 저장할 탐지 (ScanOrchestrationService.kept_detections를 거친 것)
        deferred: 엔진이 미룬 확인 재료 (VerifierConfig.deferred)

    Returns:
        list[str]: 봉투 목록 (확인할 것이 없으면 [])
    """
    wanted = {(det.extra_safe_data.get("catalog_id"), det.fingerprint) for det in detections}
    items = [json.dumps([rule, fp, *material]) for (rule, fp), material in deferred.items() if (rule, fp) in wanted]
    if not items:
        return []
    chunks, size = [[]], 0
    for item in items:
        if chunks[-1] and size + len(item) + 1 > _SEALED_CHUNK:
            chunks.append([])
            size = 0
        chunks[-1].append(item)
        size += len(item) + 1
    keys = credential_sealing_keys(settings)
    return [seal_fields(keys, {"items": "[" + ",".join(chunk) + "]"}, binding=FOUND_CREDENTIAL_BINDING) for chunk in chunks]


async def save(repo, resource: ResourceRef, detections, *, complete: bool, actor: str, sealed=(),
               wait_seconds: float | None = None) -> dict:
    """
    가린 탐지의 저장을 작업자에게 맡기고 wait_seconds까지 기다린다 (올린 배포물 검사)

    기다리는 동안 스레드를 쥐지 않는다: DB 일(작업 넣기·결과 읽기)만 잠깐 스레드에서 하고 사이는 이벤트 루프에서 쉰다.
    그래서 배포물 검사가 여럿 기다려도 다른 API의 스레드풀이 비지 않는다

    Args:
        repo: 저장소 (api 역할이면 작업 넣기·읽기만 한다)
        resource: 탐지가 나온 위치
        detections: 저장할 가린 탐지 (ScanOrchestrationService.kept_detections를 거친 것)
        complete: 엔진이 끝까지 읽었는지
        actor: 맡긴 사람 (결과는 이 사람만 본다)
        sealed: 확인 재료 봉투 (seal의 결과, 작업자만 연다)
        wait_seconds: 기다릴 시간(초, 없으면 SCAN_SAVE_WAIT_SECONDS)

    Returns:
        dict: 끝났으면 {detections, findings, complete, reason}, 시간을 넘기면 같은 칸에 reason SCAN_SAVE_PENDING과
            status·request_id를 더한 대기 응답. 탐지가 너무 많으면 413 SCAN_RESULT_TOO_LARGE, 작업이 실패하면 409
    """
    job = await asyncio.to_thread(_enqueue, repo, resource, detections, complete, actor, sealed)
    deadline = time.monotonic() + (SCAN_SAVE_WAIT_SECONDS if wait_seconds is None else wait_seconds)
    while True:
        done, body = await asyncio.to_thread(result, repo, job.id, actor)
        left = deadline - time.monotonic()
        if done or left <= 0:
            return body
        await asyncio.sleep(min(SCAN_SAVE_POLL_SECONDS, left))


def _enqueue(repo, resource, detections, complete, actor, sealed):
    """작업 상태 규칙(원문·비밀을 담는 키 거절, 2 MB까지 — 가린 탐지 하나가 1 KB쯤)으로 검사해 작업 하나를 넣는다"""
    try:
        payload = safe_task_state({"actor": actor, "resource": dataclasses.asdict(resource), "complete": bool(complete),
                                   "detections": [dataclasses.asdict(det) for det in detections],
                                   "sealed_verification": list(sealed)})
    except ValueError as exc:
        if str(exc) == "TASK_STATE_LIMIT":
            raise ServiceError(FailureReason.TOO_LARGE, "SCAN_RESULT_TOO_LARGE") from None
        raise
    return repo.enqueue_job(ScanJob(kind=JOB_KIND, payload=payload))


def result(repo, job_id, actor: str) -> tuple[bool, dict]:
    """
    맡긴 탐지 저장 하나의 결과 (맡긴 사람만 본다)

    Args:
        repo: 저장소
        job_id: 작업 ID (save의 대기 응답 request_id)
        actor: 묻는 사람

    Returns:
        tuple[bool, dict]: (끝났는지, 본문). 끝났으면 save와 같은 결과, 아직이면 대기 응답. 없거나 다른 사람의 작업이면
            404 SCAN_NOT_FOUND, 실패·취소면 409(태스크의 오류 코드)
    """
    job = repo.get_job(uuid.UUID(str(job_id)))
    if job is None or job.kind != JOB_KIND or (job.payload or {}).get("actor") != actor:
        raise ServiceError(FailureReason.NOT_FOUND, "SCAN_NOT_FOUND")
    if job.status in ("QUEUED", "RUNNING"):
        return False, {"detections": len(job.payload.get("detections") or []), "findings": [], "complete": False,
                       "reason": "SCAN_SAVE_PENDING", "status": job.status, "request_id": str(job.id)}
    tasks = TaskStore(repo).list_for_run(job.id)
    saved = next((task["result"] for task in tasks if task["status"] == "SUCCEEDED"
                  and isinstance((task.get("result") or {}).get("finding_ids"), list)), None)
    if job.status != "SUCCEEDED" or saved is None:
        raise ServiceError(FailureReason.CONFLICT, next((t["error"] for t in tasks if t.get("error")), "SCAN_SAVE_FAILED"))
    findings = [finding for finding in (repo.get_finding(uuid.UUID(ident)) for ident in saved["finding_ids"]) if finding]
    return True, {"detections": saved["detections"],
                  "findings": [finding_summary(f, repo.get_credential(f.credential_id)) for f in findings],
                  "complete": saved["complete"], "reason": None if saved["complete"] else "SCAN_INCOMPLETE"}


def run(worker, job, task, context) -> None:
    """
    작업자 작업 JOB_KIND: 봉투의 확인 재료로 찾은 키를 확인하고 payload의 가린 탐지를 자격증명·노출·발견으로 저장한다

    확인은 일반 검사와 같은 검증기·결과 칸이다(DetectionEngine.finish_verification, 이 작업자의 검증 설정). SaaS·클라우드
    I/O는 저장 트랜잭션 밖에서 임대를 늘리며 한다. 저장은 api가 직접 저장하던 것과 같은 scan_resource다(검사 작업 ID
    없음 — 연결의 검사 범위에 들지 않는다, 임대 안의 트랜잭션 하나). 저장 결과는 태스크 결과에 남긴다.

    Args:
        worker: 작업자 (orchestrator·settings·runtime)
        job: 작업 (payload의 resource·detections·complete·sealed_verification)
        task: 맡은 태스크 (id·token)
        context: 임대를 확인하는 트랜잭션을 여는 함수
    """
    payload = job.payload or {}
    detections = [SanitizedDetection(**item) for item in payload.get("detections") or []]
    if payload.get("sealed_verification"):
        keys = credential_sealing_keys(worker.settings)
        deferred = {(rule, fp): (secret, identifier, context_) for ref in payload["sealed_verification"]
                    for rule, fp, secret, identifier, context_ in json.loads(
                        unseal(keys, ref, binding=FOUND_CREDENTIAL_BINDING)["items"])}
        with worker.runtime.keep_lease(task):
            detections = worker.orchestrator.engine.finish_verification(detections, deferred, worker.verify_config())
    detections = DetectionResults(detections, complete=bool(payload.get("complete", True)))
    resource = ResourceRef(**payload["resource"])
    with context() as repo:
        saved = worker.orchestrator.using(repo).scan_resource(b"", resource, detections=detections)
        # 다 쓴 payload의 탐지·봉투는 작업을 끝내는 쪽(JobStore — 실패·취소도)이 비운다
        repo.complete_job(job.id, objects=1, findings=len(saved.findings))
        TaskStore(repo).finish(task["id"], task["token"], {"detections": saved.detections, "complete": saved.complete,
                                                           "finding_ids": [str(f.id) for f in saved.findings]})
