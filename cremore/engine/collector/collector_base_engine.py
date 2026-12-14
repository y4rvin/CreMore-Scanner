"""
콘텐츠 수집기 프로토콜과 공통 한도

수집기가 함께 쓰는 것: 스캔 객체(CollectedObject)와 오류(CollectorError), 요청 guard(취소·승인·시간 예산)와
스캔 전체의 요청 예산(RequestBudget), SaaS·클라우드 origin·자격증명별 요청 간격(RequestPacer), 페이지 커서의 반복·개수
한도(CursorHistory). guard·지속 예산·공유 간격은 DB 트랜잭션을 열므로 미리 읽기 스레드에서도 스캔 소유 스레드로
넘겨 실행한다(run_on_owner).
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar, copy_context
from dataclasses import dataclass, field
from threading import Lock
from typing import Protocol

from cremore.config import (
    COLLECTOR_MAX_COOLDOWN_SECONDS,
    COLLECTOR_PACER_CACHE_SIZE,
    COLLECTOR_PACER_SLEEP_SECONDS,
    HISTORY_REFS_BYTES,
    HISTORY_SEEN_COMMITS,
)
from cremore.config import COLLECTOR_MAX_REQUESTS as DEFAULT_MAX_REQUESTS
from cremore.engine.detection.detection_model import ResourceRef
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

MAX_CURSOR_BYTES = 8 * 1024
MAX_CURSOR_HISTORY = 10_000
# 기다리면 안 되는 요청이 SaaS·클라우드 rate limit 대기(cooldown)에 걸렸을 때 올리는 코드
RATE_LIMITED = "SOURCE_RATE_LIMITED"
# 재시도를 기다리면 안 되는 요청에 SaaS·클라우드가 502/503/504로 답했을 때 대신 올리는 코드
UNAVAILABLE = "SOURCE_UNAVAILABLE"
_request_guard = ContextVar("collector_request_guard", default=None)
_request_pacing = ContextVar("collector_request_pacing", default=None)
# 미리 읽기 스레드의 context에만 둔다(cremore.engine.collector.prefetch_engine): 콜백을 스캔의 DB 작업을 가진
# 스레드에 넘기고 그 결과를 돌려받는다.
_owner_call = ContextVar("collector_owner_call", default=None)


def run_on_owner(callback):
    """
    ``callback``을 스캔 소유 스레드에서 실행(이미 그 스레드면 바로 실행)

    요청 guard·지속 예산·공유 간격은 DB 트랜잭션을 여는데, 미리 읽기 스레드는 직접 열지 않는다.

    Args:
        callback: 인자 없는 함수

    Returns:
        Any: callback의 반환값
    """
    call = _owner_call.get()
    return callback() if call is None else call(callback)


def owner_context(call):
    """
    guard·예산·간격 작업을 ``call``로 넘기는 현재 context의 사본

    Args:
        call: 콜백을 소유 스레드에서 실행하고 결과를 돌려주는 함수

    Returns:
        Context: 미리 읽기 스레드가 run()에 쓸 context
    """
    context = copy_context()
    context.run(_owner_call.set, call)
    return context


class _OwnerPacing:
    """공유 간격 저장소 호출을 소유 스레드로 넘기는 감싸개"""

    def __init__(self, pacing):
        self.pacing = pacing

    def request_delay(self, *args, **kwargs):
        """
        공유 간격 저장소의 request_delay를 소유 스레드에서 부름

        Args:
            *args: request_delay에 그대로 넘길 위치 인자 (키, 간격)
            **kwargs: request_delay에 그대로 넘길 이름 인자 (예: cooldown)

        Returns:
            float: 이 호출자가 더 기다려야 할 시간(초), 0 이하면 바로 요청해도 된다
        """
        return run_on_owner(lambda: self.pacing.request_delay(*args, **kwargs))


def request_pacing():
    """
    작업자가 가진 공유 간격 저장소

    대화형·오프라인 클라이언트에는 없어서 프로세스 안 간격을 쓴다.

    Returns:
        공유 간격 저장소, 없으면 None. 미리 읽기 스레드에서는 소유 스레드로 넘기는 감싸개
    """
    pacing = _request_pacing.get()
    # 공유 간격 행은 DB 쓰기다: 미리 읽기 스레드는 소유 스레드에 맡긴다
    return pacing if pacing is None or _owner_call.get() is None else _OwnerPacing(pacing)


def check_request_guard() -> None:
    """기다리는 동안 요청을 쓰지 않고 취소·승인을 다시 확인"""
    if check := _request_guard.get():
        run_on_owner(check)


@contextmanager
def guard_requests(check, *, pacing=None):
    """
    블록 안의 모든 공유 예산(루트 탐색 중에 만든 예산 포함)에 요청 guard와 공유 간격을 건다

    Args:
        check: 요청마다 부를 확인 함수(취소·승인·시간 예산)
        pacing: 공유 간격 저장소 (없으면 프로세스 안 간격)
    """
    token = _request_guard.set(check)
    pacing_token = _request_pacing.set(pacing)
    try:
        yield
    finally:
        _request_guard.reset(token)
        _request_pacing.reset(pacing_token)


class RequestPacer:
    """
    ``key``(digest, 자격증명은 넣지 않는다)마다 ``interval``초에 요청 하나까지 허용

    스캔이 공유 간격 저장소를 두었으면(``request_pacing``) 작업자의 모든 프로세스가 간격을 나눠 쓰고, 아니면 이
    프로세스만 간격을 지킨다. ``defer(seconds)``는 SaaS·클라우드 rate limit 대기 요청대로 그 키의 모든 호출자를 멈춘다.
    기다리는 동안 요청 guard(취소·승인·시간 예산)를 다시 확인한다.
    """

    def __init__(self, key: str, interval: float, *, clock=time.monotonic, sleep=time.sleep) -> None:
        self.key, self.interval, self.clock, self.sleep = key, interval, clock, sleep
        self._lock = Lock()
        self._next = 0.0

    def acquire(self, *, wait_cooldown: bool = True) -> None:
        """
        이 호출자의 차례를 기다림

        ``wait_cooldown=False``면 대기(cooldown)를 기다리지 않고 CollectorError(RATE_LIMITED)를 올린다. 차례는 한
        간격보다 멀리 있지 않으므로 그보다 긴 기다림(시계 반올림을 감안해 1.5배 초과)은 대기로 본다.

        Args:
            wait_cooldown: rate limit 대기를 기다릴지
        """
        while True:
            check_request_guard()
            shared = request_pacing()
            if shared is not None:
                delay = shared.request_delay(self.key, self.interval)
            else:
                with self._lock:
                    now = self.clock()
                    delay = self._next - now
                    if delay <= 0:
                        self._next = now + self.interval
            if delay <= 0:
                return
            if not wait_cooldown and delay > 1.5 * self.interval:
                raise CollectorError(RATE_LIMITED)
            # 간격 차례는 1초 미만이고, 대기는 1초씩 나눠 기다린다(그때마다 guard를 다시 확인한다)
            self.sleep(min(delay, COLLECTOR_PACER_SLEEP_SECONDS))

    def defer(self, seconds: float) -> None:
        """
        이 키의 모든 호출자를 ``seconds``초 동안 멈춤(SaaS·클라우드 rate limit 대기)

        공유 저장소에는 최대 3600초까지만 건다.

        Args:
            seconds: 기다릴 시간(초)
        """
        shared = request_pacing()
        if shared is not None:
            shared.request_delay(self.key, self.interval, cooldown=min(seconds, COLLECTOR_MAX_COOLDOWN_SECONDS))
            return
        with self._lock:
            self._next = max(self._next, self.clock() + seconds)


class NoWaitPacer:
    """
    절대 기다리면 안 되는 호출자의 간격(작업자 제어 루프에서 조회하는 변경 피드)

    ``RequestPacer``가 있으면 보통 차례는 기다리지만, 그 키를 이미 막고 있는 대기는 곧바로
    CollectorError(RATE_LIMITED)를 올린다. ``waits``가 False라 bounded_request는 이것 때문에 잠들지 않는다.
    rate limit은 ``defer(seconds)``로 요청을 끝내며, 모든 스캔에 요구된 대기를 남기고(``seconds`` > 0이고
    ``RequestPacer``가 있을 때) RATE_LIMITED를 올린다. 바쁜 서버는 ``defer(0, busy=True)``로 끝내고 UNAVAILABLE을
    올린다. 감쌀 pacer가 없으면 기다릴 차례도 남길 공유 대기도 없다.
    """

    waits = False

    def __init__(self, pacer: RequestPacer | None = None) -> None:
        self.pacer = pacer

    def acquire(self) -> None:
        """pacer가 있으면 차례만 기다리고, 대기 중이면 CollectorError(RATE_LIMITED)"""
        if self.pacer is not None:
            self.pacer.acquire(wait_cooldown=False)

    def defer(self, seconds: float, *, busy: bool = False) -> None:
        """
        rate limit이나 바쁜 서버 응답으로 요청을 끝냄

        Args:
            seconds: SaaS·클라우드가 요구한 대기(초), 0보다 크면 공유 대기로 남긴다
            busy: 서버가 502/503/504로 답했는지 (True면 UNAVAILABLE, 아니면 RATE_LIMITED를 올린다)
        """
        if self.pacer is not None and seconds > 0:
            self.pacer.defer(seconds)
        raise CollectorError(UNAVAILABLE if busy else RATE_LIMITED)


_pacers: dict[tuple[str, float], RequestPacer] = {}
_pacers_lock = Lock()


def request_pacer(origin: str, credential: str, interval: float) -> RequestPacer:
    """
    이 프로세스에서 SaaS·클라우드 origin·자격증명 하나에 쓰는 pacer(둘의 digest를 키로 쓴다)

    Args:
        origin: SaaS·클라우드 origin (예: 'https://api.github.com')
        credential: 자격증명 (키 계산에만 쓰고 보관하지 않는다)
        interval: 요청 간격(초)

    Returns:
        RequestPacer: 같은 키·간격이면 같은 pacer
    """
    key = hashlib.sha256(f"{origin}\0{credential}".encode()).hexdigest()
    with _pacers_lock:
        pacer = _pacers.get((key, interval))
        if pacer is None:
            if len(_pacers) >= COLLECTOR_PACER_CACHE_SIZE:
                _pacers.clear()  # 한계: 가득 차면 처음부터 다시 쌓는다, pacer 하나는 시각 하나만 가진다
            pacer = _pacers[(key, interval)] = RequestPacer(key, interval)
        return pacer


def path_under(path: str, roots: list[str]) -> bool:
    """
    경로가 루트와 같거나 슬래시로 구분한 그 하위 경로인지(정규화하지 않는다)

    Args:
        path: 확인할 경로
        roots: 루트 경로 목록

    Returns:
        bool: 어느 루트와 같거나 그 아래면 True

    Examples:
        path_under("a/b/c", ["a/b"]) -> True
        path_under("a/bc", ["a/b"]) -> False
    """
    return any(path == root or path.startswith(root.rstrip("/") + "/") for root in roots)


def retry_list(items: list[list], attempts: int, limit: int, max_bytes: int) -> list[list]:
    """
    다음 실행에서 다시 읽을 항목을 횟수·개수·인코딩 크기 상한 안에서 고른다 (이력 검사가 진행 상태에 남긴다)

    Args:
        items: 다시 읽을 항목 (마지막 칸이 이미 읽어 본 횟수)
        attempts: 읽어 볼 횟수 상한 (넘은 항목은 읽지 못한 것으로 이미 셌다)
        limit: 항목 수 상한
        max_bytes: JSON 인코딩 크기 상한

    Returns:
        list[list]: 남길 항목 (순서 유지)
    """
    kept, size = [], 0
    for item in items:
        cost = len(json.dumps(item)) + 1
        if item[-1] >= attempts or len(kept) >= limit or size + cost > max_bytes:
            continue
        kept.append(item)
        size += cost
    return kept


# 이력이 걷는 태그의 키 앞말(브랜치 키는 브랜치 이름으로 만든다 — 이름이 이 앞말로 시작하는 브랜치와 겹치면 브랜치만 둔다)
TAG_REF = "refs/tags/"


def history_refs(branches: dict[str, str], tags: dict[str, str], default: str, key: Callable[[str], str]) -> tuple[dict, dict]:
    """
    이력이 걸을 ref head: 기본 브랜치, 나머지 브랜치, 태그를 이름 차례로 진행 상태 크기 상한(HISTORY_REFS_BYTES)까지

    Args:
        branches: {브랜치 이름: head 커밋 SHA}
        tags: {태그 이름: 태그가 가리키는 커밋 SHA}
        default: 기본 브랜치 이름
        key: 이름 → 진행 상태의 키(브랜치는 이름, 태그는 TAG_REF + 이름을 넘긴다)

    Returns:
        tuple: ({키: SHA} 걸을 차례, 범위 {"branches": 수, "tags": 수, "refs_over_limit": 상한을 넘어 뺀 ref가 있는지})
    """
    order = [(name, branches[name], "branches") for name in sorted(branches, key=lambda name: (name != default, name))]
    order += [(TAG_REF + name, tags[name], "tags") for name in sorted(tags)]
    heads, scope, size = {}, {"branches": 0, "tags": 0, "refs_over_limit": False}, 0
    for name, sha, kind in order:
        ref_key = key(name)
        if ref_key in heads:
            continue
        size += len(ref_key) + len(sha) + 8  # JSON의 "키": "SHA", 한 칸
        if size > HISTORY_REFS_BYTES:
            scope["refs_over_limit"] = True
            break
        heads[ref_key] = sha
        scope[kind] += 1
    return heads, scope


def seen_commits(text) -> dict[str, None]:
    """진행 상태의 읽은 커밋 표지(SHA 앞 12자를 이은 글)를 차례 있는 집합으로(모양이 다르면 빈 것)"""
    if not isinstance(text, str) or len(text) % 12 or not re.fullmatch(r"[0-9a-f]*", text):
        return {}
    return dict.fromkeys(text[at:at + 12] for at in range(0, len(text), 12))


def seen_text(seen: dict[str, None]) -> str:
    """읽은 커밋 표지를 진행 상태로: 최근 HISTORY_SEEN_COMMITS개(오래된 것부터 잊는다)"""
    return "".join(list(seen)[-HISTORY_SEEN_COMMITS:])


@dataclass
class CollectedObject:
    """스캔할 내용 한 단위와 그 출처"""

    resource: ResourceRef
    data: bytes | None
    complete: bool = True
    loader: Callable[[], bytes | None] | None = None
    # 수집기가 이 부분 반환 객체의 실패를 이미 세었을 수 있다
    failure_counted: bool = False
    # 배포물: 내용 대신 seek 가능한 바이너리 파일 객체를 여는 함수(크기와 상관없이 흘려 읽는다, 닫는 것은 스캔 쪽)
    open_stream: Callable[[], object] | None = None
    # 배포물 안 이어 읽을 자리(앞 실행이 시간 한도에 걸린 곳)와 그 자리를 남길 함수(수집기의 진행 상태에)
    artifact_cursor: tuple[int, int] = (0, 0)
    remember_cursor: Callable[[tuple[int, int]], None] | None = None
    # 크기 상한을 넘은 큰 객체: 내용 대신 범위 요청 길(head()·chunks()·too_large()) — 스캔이 글이면 탐지 엔진의 조각 검사로 끝까지 본다
    ranges: object | None = None

    def read(self) -> bytes | None:
        """
        내용을 한 번만 불러옴

        Returns:
            bytes | None: 내용, 읽을 수 없으면 None(빈 바이트열은 정상 값)
        """
        if self.data is None and self.loader is not None:
            loader, self.loader = self.loader, None
            self.data = loader()
        return self.data


def saved_artifact_cursor(entry, revision) -> tuple[int, int]:
    """
    앞 실행이 남긴 배포물 안 이어 읽을 자리(판이 같을 때만 — 내용이 바뀌었으면 처음부터)

    배포물 공통 입구를 쓰는 수집기의 공용 상태 모양: ``provider_state["artifact_cursor"]``는 {위치의 SHA-256 앞 12자:
    [수집기 칸…, 판, 항목 번호, 항목 안 오프셋]}이다(키를 해시로 둬 위치 이름이 저장 금지 키가 되지 않는다). 앞 칸은 수집기
    몫이다 — 예: Jenkins는 작업 키·빌드 번호(자리가 있는 빌드를 '다 읽음'으로 넘기지 않는다). ``remember_cursor``가 그 줄을
    쓰고(다 읽으면 지운다), 루트 실행이 수집기 상태와 함께 저장한다

    Args:
        entry: 그 위치의 줄 (없으면 None)
        revision: 지금 판

    Returns:
        tuple[int, int]: (항목 번호, 항목 안 오프셋), 없거나 판이 다르면 (0, 0)
    """
    if (isinstance(entry, list) and len(entry) >= 3 and entry[-3] == revision
            and all(type(value) is int and value >= 0 for value in entry[-2:])):
        return entry[-2], entry[-1]
    return 0, 0


class CollectorError(RuntimeError):
    """
    스캔 범위 목록을 만들 수 없음(버킷, 저장소 트리, 조직, 워크스페이스 검색)

    아무것도 내주지 않고 조용히 끝내는 대신 올린다. 그래서 범위를 보지 못한 스캔은 깨끗한 빈 COMPLETED가 아니라
    FAILED로 기록된다. ``code``는 고정 식별자이고 ``detail``은 짧은 안전한 표시(HTTP 상태나 예외·AWS 오류 *이름*)다.
    SaaS·클라우드 메시지는 넣지 않는다.
    """

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def run_stop(exc) -> bool:
    """
    실행을 끝내는 오류인지: 다 쓴 예산, 취소된 실행, 기다리는 변경 스캔에 양보하는 전체 스캔
    (cremore.service.scan_runtime_service)

    이런 오류는 읽을 수 없는 객체 하나로 세지도, 다른 방식으로 읽을 이유로 삼지도 않는다.

    Args:
        exc: 잡은 예외

    Returns:
        bool: BUDGET_*·RUN_CANCELLED·YIELDED_TO_EVENT 코드의 CollectorError면 True
    """
    return isinstance(exc, CollectorError) and (
        exc.code.startswith("BUDGET_") or exc.code in ("RUN_CANCELLED", "YIELDED_TO_EVENT"))


class CursorHistory:
    """
    불투명한 페이지 커서의 반복·개수를 제한하되 원래 커서 이력은 보관하지 않는다(SHA-256만 기억)

    fork는 반복 감지를 따로 하고, 같은 수집기 안의 중첩·연속 목록을 포함해 받아들인 개수는 하나로 함께 센다.
    """

    def __init__(self):
        self._seen: set[bytes] = set()
        self._admitted = [0]

    def fork(self):
        """
        반복 감지는 따로, 받아들인 개수는 함께 세는 사본

        Returns:
            CursorHistory: 새 이력
        """
        history = CursorHistory()
        history._admitted = self._admitted
        return history

    def add(self, cursor):
        """
        다음 페이지 커서를 받아들임

        빈 값·문자열 아님은 SOURCE_CURSOR_INVALID, 너무 길거나 개수를 넘으면 SOURCE_CURSOR_LIMIT, 이미 본 커서는
        SOURCE_PAGINATION_LOOP CollectorError.

        Args:
            cursor: SaaS·클라우드가 준 커서
        """
        if not isinstance(cursor, str) or not cursor:
            raise CollectorError("SOURCE_CURSOR_INVALID")
        if len(cursor) > MAX_CURSOR_BYTES:
            raise CollectorError("SOURCE_CURSOR_LIMIT")
        try:
            raw = cursor.encode("utf-8")
        except UnicodeEncodeError:
            logger.debug("add: handled exception", exc_info=True, extra=STACK_ONLY)
            raise CollectorError("SOURCE_CURSOR_INVALID") from None
        if len(raw) > MAX_CURSOR_BYTES:
            raise CollectorError("SOURCE_CURSOR_LIMIT")
        digest = hashlib.sha256(raw).digest()
        if digest in self._seen:
            raise CollectorError("SOURCE_PAGINATION_LOOP")
        if self._admitted[0] >= MAX_CURSOR_HISTORY:
            raise CollectorError("SOURCE_CURSOR_LIMIT")
        self._admitted[0] += 1
        self._seen.add(digest)


class RequestBudgetExceeded(CollectorError):
    """스캔의 요청 예산을 다 씀(BUDGET_REQUESTS)"""

    def __init__(self) -> None:
        super().__init__("BUDGET_REQUESTS")


@dataclass
class RequestBudget:
    """스캔의 모든 SaaS·클라우드·루트가 함께 쓰는 요청 카운터 하나"""

    limit: int = DEFAULT_MAX_REQUESTS
    used: int = 0
    _lock: Lock = field(default_factory=Lock, init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if self.limit <= 0:
            raise ValueError("request budget must be positive")

    def consume(self) -> None:
        """요청 하나를 씀. 요청 guard를 먼저 확인하고, 다 썼으면 RequestBudgetExceeded"""
        check_request_guard()
        with self._lock:
            if self.used >= self.limit:
                raise RequestBudgetExceeded()
            self.used += 1


class Collector(Protocol):
    """
    스캔 범위의 객체를 내주는 수집기 프로토콜

    범위 목록은 성공하거나 :class:`CollectorError`를 올려야 한다. 목록에는 있지만 읽을 수 없는 객체 하나는 건너뛰고
    ``failed_objects``에 세어, 실행이 완료가 아니라 부분 수집으로 보고되게 한다.

    선택: ``read_concurrency``(기본 1)는 스캔 service가 지연 읽기를 그만큼 동시에 돌리게 하며
    ``counts_read_failures``가 필요하다(None을 돌려준 지연 읽기는 스레드 안전한 카운터로 이미 세었다는 뜻).
    작업자의 루트 실행은 루트에 저장된 ``provider_state`` dict를 ``root["provider_state"]``로 넘기고, 실행이 실패 없이
    끝났거나 예산으로 객체 사이에서 멈췄으면 수집기의 ``provider_state``를 보관한다(멈춘 실행도 — 그래서 상태는 내준 객체까지만
    '다 읽음'으로 적는다).

    ``collect()``는 스캔 범위의 객체(``CollectedObject``)를 하나씩 내주는 반복자를 돌려준다. 프로토콜 메서드를
    한 줄로 적어 두었으므로 함수 문서 주석 대신 여기에 적는다.
    """

    failed_objects: int
    authoritative_listing: bool

    def collect(self) -> Iterator[CollectedObject]:
        """승인된 범위의 객체를 순서대로 수집하는 SaaS·클라우드 계약이다.

        Returns:
            Iterator[CollectedObject]: 호출자가 검사할 객체 반복자.
        """
        ...
