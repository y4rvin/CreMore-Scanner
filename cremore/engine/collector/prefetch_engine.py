"""
지연 수집 객체를 작은 스레드 풀에서 미리 읽기

스캔 소유 스레드를 떠나는 것은 다운로드뿐이다. 읽기 스레드의 요청 guard·지속 예산 차감·공유 간격 호출은 소유
스레드에 넘기고, 소유 스레드는 기다리는 동안 그것을 실행한다. 추출·탐지와 모든 스캔 쓰기(결과, 캐시 행, checkpoint,
예산 예약, 간격)는 목록 순서대로 소유 스레드에 남는다(cremore.service.scan_service).

읽기 스레드에서 DB에 닿는 예외가 하나 있다: 작업자의 계정 고정 클라이언트(cremore.engine.aws.worker_session_engine)를
통한 S3 읽기는 GET마다, 그리고 본문 읽기 앞뒤로 계정과 그 승인을 다시 확인하고(읽기 전용 조회), 약 45초마다 작업자
신원을 다시 증명하며 설정 하나를 쓴다. 요청마다의 철회 확인은 보안 계약이라 이 확인은 읽기 스레드에 남는다. 각
확인은 스캔의 fencing 트랜잭션이 아니라 자기의 짧은 저장소 트랜잭션을 쓰므로, 작업 실행기는 풀 연결을 약
``read_concurrency + 2``개(읽기 스레드들, 소유 스레드, 그 lease heartbeat) 쓴다.
"""

from __future__ import annotations

import logging
import queue
import threading
from concurrent.futures import ThreadPoolExecutor

from cremore.config import SCAN_READ_AHEAD_POLL_SECONDS, SCAN_READ_AHEAD_PUMP_SECONDS
from cremore.engine.collector.collector_base_engine import owner_context
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)


class ReadAheadStoppedError(BaseException):
    """스캔이 끝난 읽기 스레드를 풀어 줌. Exception이 아니라서 어느 수집기도 삼키지 못한다"""


class OwnerCalls:
    """읽기 스레드가 콜백을 소유 스레드에 넘기고 그 결과를 기다리는 통로"""

    def __init__(self):
        self.owner = threading.get_ident()
        self.queue = queue.SimpleQueue()
        self.stopped = threading.Event()

    def call(self, callback):
        """
        콜백을 소유 스레드에서 실행하고 결과를 돌려받음(이미 소유 스레드면 바로 실행)

        스캔이 멈추면 ReadAheadStopped로 기다림을 끝낸다. 콜백이 올린 오류는 여기서 다시 올린다.

        Args:
            callback: 인자 없는 함수

        Returns:
            Any: callback의 반환값
        """
        if threading.get_ident() == self.owner:
            return callback()
        done, box = threading.Event(), []
        self.queue.put((callback, done, box))
        while not done.wait(SCAN_READ_AHEAD_POLL_SECONDS):
            if self.stopped.is_set():
                raise ReadAheadStoppedError()
        ok, value = box[0]
        if not ok:
            raise value
        return value

    def wake(self, _future=None):
        """
        소유 스레드의 pump 기다림을 깨움(읽기 완료 콜백)

        Args:
            _future: 끝난 읽기의 Future (add_done_callback이 넘기지만 쓰지 않는다)
        """
        self.queue.put(None)

    def pump(self, timeout=0.0):
        """
        읽기 스레드가 기다리는 콜백을 실행

        오류는 요청한 읽기 스레드로 돌려보내 목록 순서대로 그 객체에서 드러나게 한다. 인터럽트(Exception이 아닌
        오류)는 소유 스레드도 멈춘다.

        Args:
            timeout: 첫 콜백을 기다릴 시간(초), 0이면 기다리지 않는다
        """
        try:
            item = self.queue.get(timeout=timeout) if timeout else self.queue.get_nowait()
        except queue.Empty:
            logger.debug("pump: handled exception", exc_info=True, extra=STACK_ONLY)
            return
        while True:
            if item is not None:
                callback, done, box = item
                try:
                    box.append((True, callback()))
                except BaseException as exc:
                    box.append((False, exc))
                    if not isinstance(exc, Exception):
                        raise
                finally:
                    done.set()
            try:
                item = self.queue.get_nowait()
            except queue.Empty:
                logger.debug("pump: handled exception", exc_info=True, extra=STACK_ONLY)
                return


class ReadAhead:
    """
    제출했지만 아직 가져가지 않은 읽기

    스캔 service가 이 수를 SCAN_PREFETCH_WINDOW 안에, 목록이 직접 내려받은 것과 합친 바이트를
    SCAN_PREFETCH_MAX_BYTES 안에 둔다.

    Args:
        concurrency: 읽기 스레드 수
    """

    def __init__(self, concurrency):
        self.calls = OwnerCalls()
        self.pool = ThreadPoolExecutor(max_workers=concurrency, thread_name_prefix="scan-read")
        self.reads = {}  # future -> (객체, 읽기 전에 차지할 수 있는 바이트)

    def held(self):
        """
        읽기들이 지금 차지한 바이트

        끝난 읽기는 내려받은 크기, 진행 중인 읽기는 내려받을 수 있는 크기로 센다.

        Returns:
            int: 바이트 수
        """
        return sum(len(obj.data) if future.done() and obj.data is not None else estimate
                   for future, (obj, estimate) in self.reads.items())

    def submit(self, obj, size):
        """
        객체 하나의 지연 읽기를 제출

        Args:
            obj: 지연 읽기 객체
            size: 목록에 나온 크기(바이트)

        Returns:
            Future: 읽기 결과
        """
        # 읽기마다 새 context: guard·예산·간격 호출이 소유 스레드로 간다
        future = self.pool.submit(owner_context(self.calls.call).run, obj.read)
        self.reads[future] = (obj, max(0, int(size)))
        future.add_done_callback(self.calls.wake)
        return future

    def result(self, future, idle=None):
        """
        읽기 하나를 기다리며 그동안 읽기 스레드의 콜백(과 ``idle``)을 처리

        Args:
            future: submit이 돌려준 Future
            idle: 기다리는 동안 반복해 부를 함수 (없으면 None)

        Returns:
            bytes | None: 읽은 내용
        """
        try:
            while not future.done():
                self.calls.pump(SCAN_READ_AHEAD_PUMP_SECONDS)
                if idle is not None:
                    idle()
            return future.result()
        finally:
            self.reads.pop(future, None)

    def close(self):
        """남은 읽기를 취소하고 풀을 닫음(콜백을 기다리던 읽기 스레드는 ReadAheadStopped로 풀린다)"""
        self.calls.stopped.set()
        for future in self.reads:
            future.cancel()
        self.pool.shutdown(wait=True, cancel_futures=True)
        self.reads.clear()
