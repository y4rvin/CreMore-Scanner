"""
발견의 노출 파일에 대해 그 호스트가 말하는 것: CODEOWNERS가 지목한 소유자, 파일·페이지마다 마지막으로 바꾼 사람,
SaaS·클라우드가 알려 주는 협업자·구성원

1. 수집(collect·run): 작업자 작업(``finding-context``)이 소스 모듈에 ``exposure_context``가 있는 호스트에서 발견의
   현재 노출을 MAX_LOCATIONS곳까지 읽는다. 그 소스 연결 자신의 자격증명이나 승인된 계정 스캐너를 쓰고, 발견마다
   맥락 하나를 둔다
2. 대기열(enqueue·sweep): 작업자 유지 보수가 맥락이 없거나 오래된 열린 발견을 SWEEP_SECONDS마다 SWEEP_BATCH개씩
   넣는다. 맥락을 읽은 뒤에 맥락을 읽게 된 소스의 위치가 비어 있는 맥락도 같은 차례에 넣는다. Analyst는 바로 하나를 요청할 수 있다

코드 호스트에는 아무것도 쓰지 않는다. 남기는 것은 파일마다 CODEOWNERS가 지목한 소유자(파일 자체는 아니다), 파일마다
작성자 한 명(이름·이메일·로그인·시각·커밋), 저장소마다 나열된 사람(로그인·이름·역할)과 종류가 정해진 제한된
허용·제한 메타데이터다 (최대 MAX_PEOPLE명).
"""

from __future__ import annotations

import copy
import datetime as _dt
import uuid

from cremore.config import (
    OWNERSHIP_COLLECTION_MAX_ELAPSED,
    OWNERSHIP_PAGE_DEFER_SECONDS,
    OWNERSHIP_SWEEP_LOOKAHEAD_FACTOR,
)
from cremore.config import OWNERSHIP_CONTEXT_MAX_AGE as MAX_AGE
from cremore.config import OWNERSHIP_MAX_CONTEXT_REQUESTS as MAX_CONTEXT_REQUESTS
from cremore.config import OWNERSHIP_SWEEP_BATCH as SWEEP_BATCH
from cremore.config import OWNERSHIP_SWEEP_SECONDS as SWEEP_SECONDS
from cremore.engine.governance.ownership_context_engine import (
    GONE_STATUSES,
    access_pin,
    finding_places,
    out_of_scope_reason,
    read,
    same_location,
)
from cremore.engine.governance.ownership_store import ContextStore
from cremore.utils.time_format import isoformat, utc_now

JOB_KIND = "finding-context"
SWEEP_KEY = "governance:finding-context"
_OPEN = ("OPEN", "ACKNOWLEDGED")


# --- 읽기 ------------------------------------------------------------------------------------------


def collect(repo, finding_id, *, secret_resolver=None, http_client_factory=None, aws_sessions=None, now=None):
    """
    발견 하나의 맥락을 읽어 저장

    Args:
        repo: 저장소
        finding_id: 발견 ID
        secret_resolver: 연결 자격증명을 여는 비밀 해석기
        http_client_factory: HTTP 클라이언트 생성기
        aws_sessions: AWS 계정 세션
        now: 저장 시각 (없으면 지금)

    Returns:
        dict | None: 저장한 행, 발견이 없어졌으면 None
    """
    found = read(repo, finding_id, secret_resolver=secret_resolver, http_client_factory=http_client_factory, aws_sessions=aws_sessions)
    return None if found is None else ContextStore(repo).save(finding_id, *found, now)


def run(worker, job, task, write_context):
    """
    작업자 리스 아래에서 제한된 조각 하나와 그 커서를 함께 커밋한다

    1. 이전 조각이 저장한 맥락이 그대로인지 확인한다 (바뀌었으면 CONTEXT_COLLECTION_CHANGED)
    2. 요청마다 예산(MAX_CONTEXT_REQUESTS, 1시간)을 확인하고 체크포인트를 쓰며 읽는다
    3. 마지막 쓰기 안에서 소스와 승인된 위치를 다시 확인한 뒤 맥락과 체크포인트를 저장한다
    4. 다음 쪽이 없으면 끝내고, 남았으면 작업을 미룬다

    Args:
        worker: 작업자 (repo·비밀 해석기·HTTP 클라이언트·AWS 세션·runtime)
        job: finding-context 작업
        task: 작업 단위 (id·token·checkpoint)
        write_context: 리스를 확인한 쓰기 트랜잭션을 여는 함수
    """
    from cremore.engine.collector.collector_base_engine import CollectorError
    from cremore.engine.source.source_registry_engine import BY_SOURCE
    from cremore.engine.store.task_store import TaskStore

    finding_id = (job.payload or {}).get("finding_id")
    state = copy.deepcopy(task.get("checkpoint") or {})
    state.setdefault("started_at", utc_now().isoformat())
    # 1. 이전 조각이 저장한 맥락 확인
    previous = None
    if state.get("saved_at"):
        saved = ContextStore(worker.repo).get(finding_id)
        if saved is None or isoformat(saved["collected_at"]) != state["saved_at"]:
            raise CollectorError("CONTEXT_COLLECTION_CHANGED")
        previous = saved["body"]

    # 2. 요청마다 예산 확인과 체크포인트
    def before_request():
        """
        요청 한 번 전에 예산(요청 수·1시간)을 확인하고 체크포인트를 쓴다

        Raises:
            CollectorError: 예산을 다 썼으면 CONTEXT_BUDGET_REACHED
        """
        if (state.get("requests", 0) >= MAX_CONTEXT_REQUESTS
                or utc_now() - _dt.datetime.fromisoformat(state["started_at"]) > OWNERSHIP_COLLECTION_MAX_ELAPSED):
            state["limit_reached"] = True
            raise CollectorError("CONTEXT_BUDGET_REACHED")
        state["requests"] = state.get("requests", 0) + 1
        with write_context() as bound:
            TaskStore(bound).checkpoint(task["id"], task["token"], state)

    found = read(worker.repo, finding_id, secret_resolver=worker.metadata_secret_resolver,
                 http_client_factory=worker.http_client_factory, aws_sessions=getattr(worker, "aws_sessions", None),
                 previous=previous, pins=state.setdefault("pins", {}), before_request=before_request)
    # 3. 마지막 쓰기
    pending = False
    with write_context() as repo:
        if found is not None:
            status, body = found
            # 마지막 쓰기 안에서 소스와 승인된 위치를 다시 확인한다. 마지막 HTTP 응답 뒤의 권한 변경도 포함한다
            batches = list(repo.findings_with_exposures([uuid.UUID(str(finding_id))]))
            if not batches:
                raise CollectorError("CONTEXT_FINDING_GONE")
            finding, _, exposures = batches[0]
            by_id = {str(exposure.id): exposure for exposure in exposures if exposure.status not in GONE_STATUSES}
            places = {place["exposure_id"]: place for place in finding_places(exposures)}
            access = {item["access_key"]: item for item in body["repositories"]}
            for location in body["locations"]:
                if (location["context_status"] != "OBSERVED"
                        and not access.get(location["access_key"], {}).get("people")):
                    continue
                exposure = by_id.get(location["exposure_id"])
                module = BY_SOURCE.get(location["source_type"])
                connection = repo.get_connection(exposure.source_connection_id) if exposure else None
                if (not connection or not module or not same_location(location, places.get(location["exposure_id"], {}))
                        or out_of_scope_reason(repo, finding, exposure, module)
                        or access_pin(connection) != state["pins"].get(location["access_key"])):
                    raise CollectorError("SOURCE_AUTHORIZATION_CHANGED")
            if state.get("limit_reached"):
                status = "PARTIAL"
                body["reasons"] = sorted(set(body["reasons"]) | {"CONTEXT_BUDGET_REACHED"})
                for access in body["repositories"]:
                    access.pop("next_page", None)
            pending = any(access.get("next_page") for access in body["repositories"])
            saved = ContextStore(repo).save(finding_id, status, body)
            state["saved_at"] = isoformat(saved["collected_at"])
            TaskStore(repo).checkpoint(task["id"], task["token"], state)
        # 4. 다음 쪽이 없으면 끝내고, 남았으면 아래에서 미룬다
        if not pending:
            TaskStore(repo).finish(task["id"], task["token"], {"requests": state.get("requests", 0)})
    if pending:
        worker.runtime.tasks.defer(task["id"], task["token"], "CONTEXT_PAGINATION_PENDING", delay_seconds=OWNERSHIP_PAGE_DEFER_SECONDS)


def active_job(repo, finding_id):
    """
    대기열 전체에서 이 발견의 진행 중인 맥락 읽기 작업을 찾는다

    Args:
        repo: 발견별 활성 작업을 조회할 저장소.
        finding_id: 맥락 읽기 작업을 찾을 발견 ID.

    Returns:
        ScanJob | None: 이 발견의 대기 중이거나 실행 중인 맥락 읽기 작업. 없으면 None.
    """
    return repo.active_finding_job(JOB_KIND, finding_id)


def enqueue(repo, finding_id):
    """
    이 발견의 맥락 읽기 작업을 넣는다 (이미 기다리거나 도는 작업이 있으면 그것을 돌려준다)

    Args:
        repo: 저장소
        finding_id: 발견 ID

    Returns:
        ScanJob: 넣은(또는 있던) 작업
    """
    return _enqueue(repo, finding_id)[0]


def _enqueue(repo, finding_id):
    """맥락 읽기 작업을 넣는다 -> (작업, 새로 넣었는지). 발견 하나에 진행 중인 작업은 하나만 둔다"""
    from cremore.engine.model.domain_model import ScanJob
    from cremore.engine.store.settings_store import locked_record

    with locked_record(repo, f"{JOB_KIND}:{finding_id}") as bound:
        active = active_job(bound, finding_id)
        if active:
            return active, False
        return bound.enqueue_job(ScanJob(kind=JOB_KIND, payload={"finding_id": str(finding_id)})), True


def _supported() -> set:
    """맥락을 읽는(exposure_context가 있는) 소스 종류"""
    from cremore.engine.source.source_registry_engine import BY_SOURCE

    return {source for source, module in BY_SOURCE.items() if callable(getattr(module, "exposure_context", None))}


def queue_connection(repo, connection_id) -> int:
    """
    사람이 시작한 검사(지금 수집)가 끝난 연결의 열린 발견 가운데 맥락이 없거나, 읽을 때 몰랐던 소스의 위치가 빈 것의 맥락 읽기를
    바로 넣는다 — 정리 차례(SWEEP_SECONDS)와 차례마다 상한(SWEEP_BATCH)을 기다리지 않는다. SaaS·클라우드 속도 제한은 읽기마다
    그 소스의 조절기가 지킨다. 맥락이 신선하고 빈 곳이 없는 발견은 넣지 않는다

    Args:
        repo: 저장소
        connection_id: 검사가 끝난 콘텐츠 연결 ID

    Returns:
        int: 새로 넣은 작업 수
    """
    supported = _supported()
    credentials = {exposure.credential_id for exposure in repo.exposures_for_connection(connection_id)
                   if exposure.status not in GONE_STATUSES and exposure.source_type in supported}
    found = [finding.id for finding in repo.list_findings()
             if finding.workflow_status in _OPEN and finding.credential_id in credentials]
    store = ContextStore(repo)
    known = store.ages()
    due = {ref for ref in found if ref not in known} | store.unread_sources([ref for ref in found if ref in known], supported)
    return sum(_enqueue(repo, ref)[1] for ref in sorted(due, key=str))


def sweep(repo, *, now=None) -> int:
    """
    코드 호스트에 있는 열린 발견 중 맥락이 없거나 오래됐거나 이제 읽는 소스의 위치가 빈 것의 읽기 작업을 넣는다 (시간 칸마다 복제본 하나만)

    Args:
        repo: 저장소
        now: 지금 시각 (없으면 현재 UTC)

    Returns:
        int: 넣은 작업 수 (다른 복제본이 이 칸을 맡았으면 0)
    """
    from cremore.engine.source.source_registry_engine import BY_SOURCE

    now = now or utc_now()
    if not repo.claim_slot(SWEEP_KEY, int(now.timestamp()) // SWEEP_SECONDS, "worker"):
        return 0
    store = ContextStore(repo)
    known = store.ages()
    opened = [finding.id for finding in repo.list_findings() if finding.workflow_status in _OPEN]
    due = [ref for ref in opened if known.get(ref) is None or known[ref] < now - MAX_AGE]
    # 맥락을 읽은 뒤에 맥락을 읽게 된 소스(예: GitLab)의 위치가 비어 있는 맥락도 같은 차례에 넣는다(7일을 기다리지 않는다)
    waiting = set(due)
    due += list(store.unread_sources([ref for ref in opened if ref not in waiting], _supported()))
    cursor_key = SWEEP_KEY + ":cursor"
    cursor = (repo.get_setting(cursor_key) or {}).get("value", {}).get("after", "")
    due.sort(key=lambda ref: (str(ref) <= cursor, str(ref)))
    queued = 0
    last = None
    for offset in range(0, len(due), SWEEP_BATCH * OWNERSHIP_SWEEP_LOOKAHEAD_FACTOR):
        page = due[offset:offset + SWEEP_BATCH * OWNERSHIP_SWEEP_LOOKAHEAD_FACTOR]
        records = {finding.id: (finding, exposures)
                   for finding, _, exposures in repo.findings_with_exposures(page)}
        for ref in page:
            last = ref
            if ref not in records:
                continue
            finding, exposures = records[ref]
            if any(callable(getattr(BY_SOURCE.get(exposure.source_type), "exposure_context", None))
                   and exposure.status not in GONE_STATUSES for exposure in exposures):
                _, created = _enqueue(repo, finding.id)
                queued += int(created)
            if queued >= SWEEP_BATCH:
                break
        if queued >= SWEEP_BATCH:
            break
    if last is not None:
        repo.put_setting(cursor_key, {"after": str(last)}, "worker")
    return queued
