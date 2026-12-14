"""
Notion 요청 간격: 작업자 공유 간격(없으면 프로세스 안 간격)과 소유 스레드 승인 확인

연결(토큰 digest)마다 초당 2.5건을 넘지 않게 몰아 보내지 않고, 429/529는 Retry-After대로 연결의 모든 호출자를 멈춘다.
"""

from __future__ import annotations

import hashlib
import logging
import math
import threading
import time
import weakref
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from queue import Empty, Full, Queue

from cremore.config import (
    NOTION_DISPATCH_POLL_SECONDS,
    NOTION_DISPATCH_PUMP_SECONDS,
    NOTION_REQUEST_ATTEMPTS,
    NOTION_RETRY_WAIT_SECONDS,
)
from cremore.config import NOTION_REQUEST_INTERVAL_SECONDS as INTERVAL
from cremore.engine.collector.collector_base_engine import (
    CollectorError,
    check_request_guard,
    request_pacing,
)
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)


class NotionRateLimiter:
    """
    이 프로세스에서 연결 하나가 함께 쓰는, 몰아 보내기 없는 초당 2.5건 상한

    Args:
        clock: 단조 시계
        sleep: 잠드는 함수
        key: 연결 digest (작업자 공유 간격 저장소의 키)
    """

    def __init__(self, *, clock=time.monotonic, sleep=time.sleep, key=None):
        self.clock, self.sleep = clock, sleep
        self._lock = threading.Lock()
        self._next = 0.0
        self.key = key

    def acquire(self, check=check_request_guard, *, patient=True):
        """
        연결의 다음 차례를 기다림

        ``patient``가 아니면 보통 차례는 기다리되, 429/529 뒤 연결이 대기 중이면 곧바로 NOTION_RATE_LIMITED로
        실패한다. 대기는 두 차례보다 긴 기다림이다(차례 자체의 기다림은 시계 반올림으로 하나보다 조금 길게 읽힌다).

        Args:
            check: 기다리는 동안 부를 요청 guard 확인
            patient: 대기(cooldown)도 기다릴지
        """
        while True:
            check()
            shared = request_pacing()
            if shared is not None and self.key:
                delay = shared.request_delay(self.key, INTERVAL)
                if delay <= 0:
                    return
            else:
                with self._lock:
                    now = self.clock()
                    delay = self._next - now
                    if delay <= 0:
                        self._next = now + INTERVAL
                        return
            if not patient and delay > 2 * INTERVAL:
                raise CollectorError("NOTION_RATE_LIMITED", "cooling down")
            self.sleep(min(delay, 0.1))

    def defer(self, delay):
        """
        연결의 모든 호출자를 ``delay``초 동안 멈춤(429/529의 Retry-After)

        Args:
            delay: 대기(초)
        """
        shared = request_pacing()
        if shared is not None and self.key:
            shared.request_delay(self.key, INTERVAL, cooldown=delay)
            return
        with self._lock:
            self._next = max(self._next, self.clock() + delay)
        if self.key:
            # 마지막 요청·수집기가 limiter를 놓은 뒤에도 대기(cooldown)가 이어지게 붙들어 둔다.
            with _limiters_lock:
                expiry = max(time.monotonic() + delay, _cooldowns.get(self.key, (None, 0))[1])
                _cooldowns[self.key] = (self, expiry)


class SlotsOnly:
    """
    작업자 제어 루프에서 조회하는 변경 피드용 연결 limiter

    보통 차례는 기다리지만 대기(cooldown)는 기다리지 않고 곧바로 NOTION_RATE_LIMITED로 실패하므로, 피드는 커서를
    지키고 다음 조회에서 다시 본다. 만난 429/529는 여전히 연결의 모든 호출자를 멈춘다.

    Args:
        limiter: 감쌀 NotionRateLimiter
    """

    def __init__(self, limiter):
        self.limiter = limiter

    def acquire(self):
        """보통 차례만 기다리고 대기 중이면 NOTION_RATE_LIMITED"""
        self.limiter.acquire(patient=False)

    def defer(self, delay):
        """
        연결의 모든 호출자를 ``delay``초 동안 멈춤

        Args:
            delay: 대기(초)
        """
        self.limiter.defer(delay)


_limiters = weakref.WeakValueDictionary()
_limiters_lock = threading.Lock()
_cooldowns = {}


def connection_limiter(token, origin):
    """
    이 프로세스에서 토큰·origin 하나에 쓰는 limiter

    Args:
        token: 통합 토큰 (키 계산에만 쓰고 보관하지 않는다)
        origin: Notion API 주소

    Returns:
        NotionRateLimiter: 같은 키면 살아 있는 동안 같은 limiter
    """
    # 목록의 키에는 자격증명도 페이지 내용도 남기지 않는다
    key = hashlib.sha256((origin + "\0" + token).encode()).hexdigest()
    with _limiters_lock:
        expired = [key for key, (_, expiry) in _cooldowns.items() if expiry <= time.monotonic()]
        for expired_key in expired:
            del _cooldowns[expired_key]
        limiter = _limiters.get(key)
        if limiter is None:
            limiter = _limiters[key] = NotionRateLimiter(key=key)
        return limiter


def retry_delay(response, attempt):
    """
    429/529 응답의 대기 시간: Retry-After(초 또는 HTTP 날짜), 없으면 2**attempt초

    Args:
        response: HTTP 응답
        attempt: 0부터 센 시도 번호

    Returns:
        float: 0 이상의 대기(초), 유한하지 않으면 inf

    Examples:
        Retry-After "3" -> 3.0
    """
    headers = getattr(response, "headers", {}) or {}
    value = headers.get("Retry-After", headers.get("retry-after", ""))
    try:
        delay = float(value)
    except (TypeError, ValueError):
        try:
            stamp = parsedate_to_datetime(value)
            stamp = stamp.replace(tzinfo=UTC) if stamp.tzinfo is None else stamp
            delay = (stamp - datetime.now(UTC)).total_seconds()
        except (TypeError, ValueError, OverflowError):
            delay = float(2 ** attempt)
    return max(0.0, delay) if math.isfinite(delay) else float("inf")


def paced(limiter, send, *, before_attempt=None):
    """
    ``send()``(HTTP 시도 한 번, 응답 또는 전송 실패면 None)를 ``limiter`` 뒤에서 부르고 429/529는 Retry-After대로
    다시 시도

    시도는 세 번까지, Retry-After 대기는 합쳐 10초까지다. 보통 차례를 기다린 시간은 세지 않는다(바쁜 연결은 포기할
    이유가 아니다). 대기는 limiter의 것이라 연결의 모든 호출자가 기다리고, 기다리는 동안 취소를 확인한다. 더 긴
    Retry-After는 한도를 넘겨 잠들지 않고 429/529를 그대로 돌려준다.

    Args:
        limiter: acquire()·defer(seconds)를 가진 limiter
        send: 시도 한 번
        before_attempt: 시도마다 먼저 부를 함수 (예: 요청 예산 차감)

    Returns:
        응답, 전송 실패면 None
    """
    cooled = 0.0
    for attempt in range(NOTION_REQUEST_ATTEMPTS):
        limiter.acquire()
        if before_attempt is not None:
            before_attempt()
        response = send()
        status = getattr(response, "status_code", None)
        if status not in (429, 529):
            return response
        delay = retry_delay(response, attempt)
        # 잘못된 헤더가 끝없는 공유 대기를 만들면 안 된다.
        if not math.isfinite(delay):
            delay = float(2 ** attempt)
        # 연결의 대기는 이 요청의 재시도가 끝난 뒤에도 남는다.
        limiter.defer(delay)
        if attempt == NOTION_REQUEST_ATTEMPTS - 1 or cooled + delay > NOTION_RETRY_WAIT_SECONDS:
            return response
        cooled += delay
    raise AssertionError("bounded retry exhausted")


class RequestDispatcher:
    """읽기 스레드가 소유 스레드에 guard 확인을 맡기는 통로(읽기 스레드에서는 DB 맥락을 돌리지 않는다)"""

    def __init__(self):
        self.owner = threading.get_ident()
        # 승인 요청 세 개와 완료 알림 세 개까지
        self.queue = Queue(maxsize=6)
        self.stopped = threading.Event()

    def call(self, callback):
        """
        콜백을 소유 스레드에서 실행(이미 소유 스레드면 바로 실행)

        수집이 멈추면 CollectorError(NOTION_FETCH_STOPPED), 콜백이 올린 오류는 여기서 다시 올린다.

        Args:
            callback: 인자 없는 함수

        Returns:
            콜백의 반환값 (소유 스레드에서 바로 실행했을 때만, 다른 스레드가 맡긴 콜백은 None)
        """
        if threading.get_ident() == self.owner:
            return callback()
        done = threading.Event()
        result = []
        while not self.stopped.is_set():
            try:
                self.queue.put((callback, done, result), timeout=NOTION_DISPATCH_POLL_SECONDS)
                break
            except Full as exc:
                logger.debug("RequestDispatcher.call: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
                continue
        else:
            raise CollectorError("NOTION_FETCH_STOPPED")
        while not done.wait(NOTION_DISPATCH_POLL_SECONDS):
            if self.stopped.is_set():
                raise CollectorError("NOTION_FETCH_STOPPED")
        if result:
            raise result[0]

    def completed(self, _future):
        """
        요청한 페이지 읽기가 끝나면 소유 스레드를 바로 깨움(Future 완료 콜백)

        Args:
            _future: 끝난 Future (쓰지 않는다)
        """
        # 큐가 가득 차 있으면 소유 스레드는 이미 깨어나므로 읽기 스레드가 알림 때문에 막히지 않게 한다
        try:
            self.queue.put_nowait(None)
        except Full as exc:
            logger.debug("RequestDispatcher.completed: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)

    def pump(self, timeout=NOTION_DISPATCH_PUMP_SECONDS):
        """
        소유 스레드에서 guard를 확인하고 기다리는 콜백 하나를 실행

        Args:
            timeout: 콜백을 기다릴 시간(초)
        """
        check_request_guard()
        try:
            item = self.queue.get(timeout=timeout)
        except Empty:
            logger.debug("pump: handled exception", exc_info=True, extra=STACK_ONLY)
            return
        if item is None:
            return
        callback, done, result = item
        try:
            callback()
        except BaseException as exc:
            result.append(exc)
            raise
        finally:
            done.set()
