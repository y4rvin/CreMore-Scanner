"""
변경 피드 읽기: 소스 모듈에 바뀐 것을 묻고, 그 답을 스캔할 일로 바꾼다
"""

from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from cremore.config import SCAN_READ_AHEAD_PUMP_SECONDS
from cremore.engine.collector.collector_base_engine import (
    CollectorError,
    RequestBudget,
    RequestBudgetExceeded,
    owner_context,
)
from cremore.engine.collector.prefetch_engine import OwnerCalls


@dataclass
class PassBudget(RequestBudget):
    """
    피드 한 번의 요청 예산 (시간이 다 됐는지도 알려 준다)

    시간이 다 되면 ``read_changes``는 루트를 더 시작하지 않고, 시작하지 못한 루트는 답이 없어 커서가 그대로 남는다.
    진행 중인 순회(Notion 배치가 검색 하나를 페이지로 넘기는 중)는 요청이 바닥난 것처럼 다음 요청을 거절당한다.
    """

    stop: Callable[[], bool] = lambda: False

    def consume(self) -> None:
        """요청 하나를 씀 (시간이 다 됐으면 RequestBudgetExceeded)"""
        if self.stop():
            raise RequestBudgetExceeded()
        super().consume()


def _module(resource_type):
    """리소스 유형의 source 모듈"""
    from cremore.engine.source.source_registry_engine import BY_RESOURCE_TYPE

    return BY_RESOURCE_TYPE.get(resource_type)


def has_feed(module) -> bool:
    """
    source 모듈이 변경 피드를 지원하는지

    Args:
        module: source 모듈 (None 가능)

    Returns:
        bool: changes_since 또는 changes_since_batch가 있으면 True
    """
    return callable(getattr(module, "changes_since", None)) or callable(getattr(module, "changes_since_batch", None))


def supports(resource_type) -> bool:
    """
    리소스 유형이 변경 피드를 지원하는지

    Args:
        resource_type: 리소스 유형 (예: 'GITHUB_REPOSITORY')

    Returns:
        bool: 지원하면 True
    """
    return has_feed(_module(resource_type))


def read_changes(payload, roots, states, *, http_client, request_budget, concurrency=1):
    """
    루트마다 source 모듈에 바뀐 것을 물음

    루트 하나의 실패는 그 루트의 답일 뿐 다른 루트의 답이 되지 않는다. 시간이 다 된 ``PassBudget``은 루트·배치를 더
    시작하지 않으며, 그 루트들은 답이 없다.

    1. 루트를 source 모듈이 지원하는 방식(루트 하나씩 / 유형별 배치)으로 나눔
    2. 루트 하나씩 묻는 모듈을 ``concurrency``개까지 동시에 읽음(요청 guard·공유 간격은 부른 스레드가 처리한다)
    3. 유형별 배치로 묻는 모듈을 읽음

    Args:
        payload: 피드 작업 payload
        roots: 승인한 루트 목록 (resource_type·resource_id 등)
        states: 루트 ID -> 지난번에 본 {"cursor", "checked_at"}
        http_client: HTTP 클라이언트
        request_budget: 요청 예산 (PassBudget이면 시간 한도도 본다)
        concurrency: 루트 하나씩 묻는 모듈을 동시에 읽을 수 (기본 1, 차례로)

    Returns:
        dict: {resource_id: Changes | CollectorError}
    """
    stop = getattr(request_budget, "stop", None) or (lambda: False)
    out, singles, batches = {}, [], {}
    # 1. 루트를 읽는 방식별로 나눈다
    for root in roots:
        module = _module(root["resource_type"])
        if callable(getattr(module, "changes_since_batch", None)):
            batches.setdefault(root["resource_type"], []).append(root)
        elif callable(getattr(module, "changes_since", None)):
            singles.append((module.changes_since, root))
    # 2. 루트 하나씩: 시간이 다 되면 남은 루트는 답 없이 둔다
    def ask(function, root):
        if stop():
            return None
        try:
            return function(payload, root, (states.get(root["resource_id"]) or {}).get("cursor"),
                            http_client=http_client, request_budget=request_budget)
        except CollectorError as exc:
            return exc

    if concurrency > 1 and len(singles) > 1:
        answers = _concurrently(ask, singles, concurrency)
    else:
        answers = [ask(function, root) for function, root in singles]
    for (_function, root), answer in zip(singles, answers, strict=True):
        if answer is not None:
            out[root["resource_id"]] = answer
    # 3. 유형별 배치: 실패하면 그 배치의 루트 모두가 같은 오류를 답으로 받는다
    for resource_type, group in batches.items():
        if stop():
            return out
        try:
            answers = _module(resource_type).changes_since_batch(payload, group, states, http_client=http_client,
                                                                 request_budget=request_budget)
        except CollectorError as exc:
            answers = dict.fromkeys((root["resource_id"] for root in group), exc)
        out.update(answers)
    return out


def _concurrently(ask, singles, concurrency):
    """
    ``ask(function, root)``를 작은 스레드 풀에서 부르고 답을 ``singles`` 순서대로 돌려줌

    읽기 스레드의 요청 guard·공유 간격(DB 쓰기)은 부른 스레드에 넘기고, 부른 스레드는 기다리는 동안 그것을 실행한다
    (cremore.engine.collector.prefetch_engine). 답은 루트별이라 순서·내용은 차례로 읽을 때와 같다.

    한계: 동시 수는 작업자 실행기 수(WORKER_CONCURRENCY로 낮춘다)이고 SaaS·클라우드의 한도는 자격증명별 요청 간격과
    429·Retry-After 기다림만 지킨다 — 자체 운영 GitLab 같은 회사 서버는 연결 고급 설정의 속도 상한으로 더 낮춘다

    Args:
        ask: 루트 하나에 묻는 함수
        singles: (source 함수, 루트) 목록
        concurrency: 스레드 수

    Returns:
        list: 루트마다의 답 (Changes | CollectorError | None)
    """
    calls = OwnerCalls()
    pool = ThreadPoolExecutor(max_workers=min(concurrency, len(singles)), thread_name_prefix="feed-read")
    try:
        futures = []
        for function, root in singles:
            future = pool.submit(owner_context(calls.call).run, ask, function, root)
            future.add_done_callback(calls.wake)
            futures.append(future)
        for future in futures:
            while not future.done():
                calls.pump(SCAN_READ_AHEAD_PUMP_SECONDS)
        return [future.result() for future in futures]
    finally:
        calls.stopped.set()
        pool.shutdown(wait=True, cancel_futures=True)


def _in_scope(root, value):
    """승인한 루트의 포함·제외 규칙 (trigger_plan_engine.enqueue_event가 확인하는 그대로)"""
    if getattr(_module(root["resource_type"]), "SCOPE_KIND", "path") == "object":
        included = root.get("all_current_objects") or any(value.startswith(p) for p in root.get("prefixes") or [])
        return (bool(included) and len(value.encode()) <= 1024
                and not any(value.startswith(p) for p in root.get("excluded_prefixes") or []))
    from cremore.engine.scanning.scope_engine import path_allowed

    # 경로 소스는 다시 스캔·이벤트와 같은 검사(소스 모듈의 scope_allows가 있으면 그것 — Subversion의 NFC·NFD)
    return path_allowed(_module(root["resource_type"]), value, root)


def _confirms_removals(root):
    """사라진 정확한 경로를 수집기가 확인해 주는 소스인지(source 모듈의 CONFIRMS_REMOVALS). 다른 수집기는 건너뛰기만 한다"""
    return bool(getattr(_module(root.get("resource_type")), "CONFIRMS_REMOVALS", False))


def work_for(root, changes):
    """
    변경이 요구하는 (모드, 경로)

    Args:
        root: 승인한 루트
        changes: 변경 피드의 답 (rewritten·paths·removals)

    Returns:
        tuple: (BASELINE, None)은 기준선부터 다시, (DELTA, None)은 루트 전체, (EVENT, 경로들)은 그 경로만,
        (None, None)은 승인한 경로 밖의 변경
    """
    from cremore.engine.scanning.trigger_contract_model import MAX_EVENT_KEYS

    if changes.rewritten:
        return "BASELINE", None
    if changes.paths is None or (changes.removals and not _confirms_removals(root)):
        return "DELTA", None
    paths = [value for value in dict.fromkeys(changes.paths) if _in_scope(root, value)]
    if not paths:
        return None, None  # 승인한 경로 밖의 변경
    if len(paths) > MAX_EVENT_KEYS:
        return "DELTA", None
    return "EVENT", paths
