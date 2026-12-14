"""
스캔 작업자 감독 서비스: 제어 루프 하나와 작업 실행 프로세스 N개

1. 시작: 작업 실행기 N개를 spawn하고 옆 스레드(Repeater)를 시작한다
2. 제어 루프 한 패스(tick): heartbeat 파일, 트리거 조회
3. 실행기 상태: 죽은 실행기는 늘어나는 간격 뒤에 다시 띄우고, 30분 동안 살아 있다는 신호가 없으면 바꾼다
4. 종료: 멈춤 표시를 세우고 실행기가 하던 작업을 마치기를 기다린 뒤 남은 것은 끝낸다

작업 사이에만 트리거를 조회하면 스캔이 도는 동안 예약·변경 피드·큐가 멈추고 서로 다른 연결의 스캔이 한 작업자에서
나란히 돌지 못한다. 그래서 제어 루프는 트리거를 조회하고(5초마다, 유지보수는 60초마다, WorkerService가 그 간격을
지킨다) heartbeat 파일을 갱신할 뿐 작업을 가져가지 않는다. 어떤 제어 루프 패스도 늦추면 안 되는
일(Slack 알림, 실행기 깨우기)은 그 옆의 자기 스레드에서 돈다(``alongside``). 작업 실행기는 spawn한 프로세스로, 저마다
자기 설정·DB 엔진·WorkerService를 가지고 ``process_next(poll=False)``로 작업을 하나씩 돌린다. 대기열이 빈 실행기는
DB를 읽지 않고 쉬고, 감독자가 0.5초마다 조회 하나로 볼 것이 있는지 보고 깨운다. 실행기 수만큼 빈 대기열을 도는
조회(실행기마다 2초에 일곱 문장)가 놀 때 DB를 계속 쓰지 않게 한다. control 역할은 루프 하나만 쓴다.

멈춤 표시와 실행기마다의 생존 값은 잠금 없는 공유 값이다: 실행기는 언제든 끝날 수 있고, 잠금을 쥔 채(또는
multiprocessing Event의 condition을 기다리다) 죽은 실행기는 감독자가 다음에 그것을 쓸 때 멈추게 한다.
"""

from __future__ import annotations

import logging
import multiprocessing
import signal
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

from cremore.config import WORKER_BACKOFF_CAP_SECONDS as BACKOFF_CAP_SECONDS
from cremore.config import (
    WORKER_EXIT_FAILURES,
    WORKER_FINAL_STOP_SECONDS,
    WORKER_REPEAT_BACKOFF_FACTOR,
    WORKER_RUNNER_BACKOFF_BASE,
    WORKER_STALE_STOP_SECONDS,
    WORKER_UNHEALTHY_FAILURES,
)
from cremore.config import WORKER_GRACE_SECONDS as GRACE_SECONDS
from cremore.config import WORKER_IDLE_MAX_SECONDS as IDLE_MAX_SECONDS
from cremore.config import WORKER_IDLE_SECONDS as IDLE_SECONDS
from cremore.config import WORKER_STALE_SECONDS as STALE_SECONDS
from cremore.config import WORKER_TICK_SECONDS as TICK_SECONDS
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

# 모든 실행기가 1분도 버티지 못하고 UNHEALTHY_FAILURES번 연달아 죽으면 아무것도 스캔하지 않으므로 heartbeat를 멈춰
# liveness probe가 알게 한다. EXIT_FAILURES번이면 작업자가 0이 아닌 코드로 끝나 오케스트레이터가 다시 띄우고 알린다.
UNHEALTHY_FAILURES = WORKER_UNHEALTHY_FAILURES
EXIT_FAILURES = WORKER_EXIT_FAILURES

# target(멈춤 표시, 깨우기 값, 생존 값, slot, *target_args): spawn한 프로세스가 import할 수 있는 최상위 함수.
# 실행기가 끝나야 하면 ``stop.value``가 참이 되고, 감독자는 볼 것이 있을 때마다 ``wake.value``를 바꾸며, 실행기는
# 살아 있다는 신호마다 ``liveness.value``를 바꾼다.
Target = Callable[..., None]


def run_task_loop(worker, stop, wake, liveness, *, idle: float = IDLE_SECONDS, longest: float = IDLE_MAX_SECONDS,
                  step: float = TICK_SECONDS) -> None:
    """
    작업 실행기: 감독자가 멈추거나 사라질 때까지 작업을 하나씩 돌림

    트리거·heartbeat 파일·AWS 신원 보고는 제어 루프의 일이다. 긴 작업의 lease 갱신은 ``worker.beat``를 부르는데,
    여기서는 heartbeat 파일 대신 실행기가 살아 있다고 표시한다. 대기열이 비면 ``idle``초 쉰 뒤, 감독자가 볼 것이
    있다고 깨우거나(``wake``가 바뀐다) ``longest``초가 지날 때까지 DB를 읽지 않고 기다린다.

    Args:
        worker: 이 프로세스의 WorkerService
        stop: 멈춤 표시(공유 값)
        wake: 깨우기 값(공유 값, 감독자가 볼 것이 있을 때마다 바꾼다)
        liveness: 생존 값(공유 값)
        idle: 할 일이 없을 때 쉬는 가장 짧은 시간(초)
        longest: 깨우지 않아도 대기열을 다시 보는 시간(초)
        step: 깨우기·멈춤을 확인하는 간격(초)
    """

    def mark(_path=None) -> None:
        """실행기가 살아 있다고 표시한다 (heartbeat 파일 대신 worker.beat로 쓰인다)"""
        liveness.value = time.monotonic()

    worker.beat = mark
    worker.reports_identity = False  # 보고는 하지 않지만 자기 신원 확인으로 자기 보류는 여전히 정한다
    parent = multiprocessing.parent_process()

    def running() -> bool:
        return not stop.value and (parent is None or parent.is_alive())

    while running():
        mark()
        if worker.process_next(poll=False):
            continue
        seen, since = wake.value, time.monotonic()
        time.sleep(idle)
        while wake.value == seen and time.monotonic() - since < longest and running():
            time.sleep(step)


class Repeater:
    """
    ``hook``을 자기 daemon 스레드에서 약 ``seconds``초마다 불러 어떤 제어 루프 패스도 그것을 늦추지 않게 함

    실패는 예외 종류만 로그로 남기고 다음 호출은 직전 간격의 두 배를 기다린다(BACKOFF_CAP_SECONDS까지): 계속 실패하는
    DB나 목적지를 두들기지도, 스레드를 끝내지도 않으며, 성공하면 간격이 ``seconds``로 돌아온다. ``stop``은
    ``stopped``를 세우고(hook이 이것을 읽어 호출을 일찍 끝낼 수 있다) 진행 중인 호출을 ``grace``초까지 기다린다.

    Args:
        name: 스레드 이름
        seconds: 호출 간격(초)
        hook: 부를 함수
        grace: 멈출 때 진행 중인 호출을 기다릴 시간(초)
    """

    def __init__(self, name: str, seconds: float, hook: Callable[[], object], *, grace: float = GRACE_SECONDS) -> None:
        self.name, self.seconds, self.hook, self.grace = name, float(seconds), hook, float(grace)
        self.stopped = threading.Event()
        self.thread: threading.Thread | None = None

    def start(self) -> None:
        """daemon 스레드를 시작"""
        self.thread = threading.Thread(target=self._loop, name=self.name, daemon=True)
        self.thread.start()

    def stop(self) -> None:
        """``stopped``를 세우고 진행 중인 호출을 ``grace``초까지 기다림"""
        self.stopped.set()
        if self.thread is not None:
            self.thread.join(self.grace)

    def _loop(self) -> None:
        """멈출 때까지 hook을 부르고, 실패하면 간격을 두 배로 늘림"""
        pause = self.seconds
        while not self.stopped.is_set():
            try:
                self.hook()
                pause = self.seconds
            except Exception as exc:  # 예외 종류만 남기고 쉰 뒤 hook을 다시 부른다
                pause = min(BACKOFF_CAP_SECONDS, pause * WORKER_REPEAT_BACKOFF_FACTOR)
                logger.warning("%s failed: %s; trying again in %.0f s", self.name, type(exc).__name__, pause, exc_info=True,
                               extra=STACK_ONLY)
            self.stopped.wait(pause)


@dataclass
class _Runner:
    """감독자가 보는 실행기 하나의 상태"""

    liveness: object  # 실행기가 살아 있다는 신호마다 바꾸는 공유 double
    process: multiprocessing.process.BaseProcess | None = None
    started_at: float = 0.0
    seen: float = 0.0  # 마지막으로 읽은 생존 값
    seen_at: float = 0.0  # 그 값이 마지막으로 바뀐 때(감독자 시계)
    failures: int = 0
    restart_at: float = 0.0


def _end(processes, wait: float) -> None:
    """SIGTERM(Windows는 TerminateProcess)을 보내고 ``wait``초 뒤에도 도는 것은 SIGKILL"""
    for process in processes:
        process.terminate()
    deadline = time.monotonic() + wait
    for process in processes:
        process.join(max(0.0, deadline - time.monotonic()))
    for process in processes:
        if process.is_alive():
            process.kill()
            process.join(wait)


class ProcessSupervisor:
    """
    작업 실행 프로세스들을 감독하는 제어 루프

    Args:
        worker: 제어 루프의 WorkerService (조회만 하고 작업을 가져가지 않는다)
        concurrency: 작업 실행기 수 (1 이상)
        target: 실행기 프로세스가 돌릴 최상위 함수
        target_args: target에 더 넘길 인자
        heartbeat_path: heartbeat 파일 경로
        clock: 단조 시계
    """

    def __init__(self, worker, concurrency: int, *, target: Target, target_args: tuple = (),
                 heartbeat_path: str | None = None, clock: Callable[[], float] = time.monotonic) -> None:
        if concurrency < 1:
            raise ValueError("WORKER_CONCURRENCY_INVALID")
        self.worker = worker  # 제어 루프의 WorkerService: 조회만 하고 작업을 가져가지 않는다
        self.concurrency = concurrency
        self.target = target
        self.target_args = target_args
        self.heartbeat_path = heartbeat_path
        self.clock = clock
        # 모든 플랫폼에서 spawn: 실행기는 이 프로세스의 DB 연결이나 스레드를 물려받지 않는다
        self.context = multiprocessing.get_context("spawn")
        self.stop = self.context.RawValue("b", 0)
        self.wake = self.context.RawValue("L", 0)
        self.repeaters: list[Repeater] = []
        self.runners: list[_Runner] = []
        self._signalled = False
        self._unhealthy = False
        # 실행기마다 빈 대기열을 도는 대신 여기서 조회 하나로 보고 깨운다. 유지 보수 패스가 늦추지 않게 자기 스레드다
        self.alongside("task-wake", TICK_SECONDS, self.wake_runners)

    def wake_runners(self) -> None:
        """실행기가 볼 것이 있을 수 있으면 깨우기 값을 바꿈 (조회가 실패해도 깨워 실행기가 스스로 대기열을 보게 한다)"""
        try:
            waiting = self.worker.work_waiting()
        except Exception:  # DB가 잠시 안 될 때마다 경고하지 않는다: 실행기 자신의 조회가 실패를 남긴다
            logger.debug("work probe failed; waking task runners", exc_info=True, extra=STACK_ONLY)
            waiting = True
        if waiting:
            self.wake.value = (self.wake.value + 1) & 0xFFFFFFFF

    def alongside(self, name: str, seconds: float, hook: Callable[[], object], *, grace: float = GRACE_SECONDS) -> Repeater:
        """
        ``start``부터 ``shutdown``까지 자기 스레드에서 ``hook``을 약 ``seconds``초마다 부름

        트리거 조회나 유지보수 패스가 늦추면 안 되는 일(Slack 알림)에 쓴다. 작업자마다 한 번이며 작업 실행기에서는 쓰지
        않는다. ``shutdown``이 시작되면 곧바로 ``stopped``가 서고, 진행 중인 호출은 ``grace``초까지 기다린다.

        Args:
            name: 스레드 이름
            seconds: 간격(초)
            hook: 부를 함수
            grace: 멈출 때 진행 중인 호출을 기다릴 시간(초)

        Returns:
            Repeater: 만든 반복기
        """
        repeater = Repeater(name, seconds, hook, grace=grace)
        self.repeaters.append(repeater)
        return repeater

    def request_stop(self) -> None:
        """어느 스레드에서든 ``run``을 끝냄: SIGTERM이 프로세스에 닿지 않는 곳(Windows)에서 멈추는 방법"""
        self.stop.value = 1

    def stopping(self) -> bool:
        """
        신호나 ``request_stop`` 이후로 True

        루프 옆 스레드가 이것을 읽어, 진행 중인 tick이 끝나고 ``shutdown``이 닿기 전에 자기 호출을 끝낸다.

        Returns:
            bool: 멈추는 중이면 True
        """
        return self._signalled or bool(self.stop.value)

    def run(self) -> None:
        """
        실행기를 시작하고 SIGTERM·SIGINT·``request_stop``까지 루프를 돎(돌아오기 전에 실행기를 멈춘다)

        모든 실행기가 계속 죽으면 SystemExit(1)을 올려 오케스트레이터가 작업자를 다시 띄우고 알리게 한다.
        """
        previous = {}
        if threading.current_thread() is threading.main_thread():
            for signum in (signal.SIGTERM, signal.SIGINT):
                previous[signum] = signal.signal(signum, self._on_signal)
        crashed = False
        try:
            # 1. 시작
            self.start()
            logger.info("worker ready: %d task runners", self.concurrency)
            while not self._signalled and not self.stop.value:
                # 2. 제어 루프 한 패스(3. 실행기 상태 포함)
                self.tick()
                if self._crashing(EXIT_FAILURES):
                    logger.error("every task runner crashed %d times in a row; exiting for a restart", EXIT_FAILURES)
                    crashed = True
                    break
                time.sleep(TICK_SECONDS)
        finally:
            # 4. 종료
            self.shutdown()
            for signum, handler in previous.items():
                signal.signal(signum, signal.SIG_DFL if handler is None else handler)
        if crashed:
            raise SystemExit(1)

    def _on_signal(self, _signum, _frame) -> None:
        self._signalled = True

    def start(self) -> None:
        """실행기 N개를 띄우고 옆 스레드를 시작"""
        now = self.clock()
        self.runners = [_Runner(self.context.RawValue("d", 0.0)) for _ in range(self.concurrency)]
        for slot in range(self.concurrency):
            self._spawn(slot, now)
        for repeater in self.repeaters:
            repeater.start()

    def tick(self) -> None:
        """
        제어 루프 한 패스: heartbeat 파일, 트리거 조회, 실행기 상태

        heartbeat 파일은 이 루프가 돈다는 것만이 아니라 작업자가 스캔한다는 뜻이다: 모든 실행기가 충돌 반복에 빠진
        동안은 건드리지 않아, 아무것도 하지 않는 작업자에서 liveness probe가 정상으로 남지 않고 실패하게 한다.
        """
        if self._crashing(UNHEALTHY_FAILURES):
            if not self._unhealthy:
                logger.error("every task runner crashed %d times in a row without lasting a minute; "
                             "the heartbeat file is no longer touched", UNHEALTHY_FAILURES)
            self._unhealthy = True
        else:
            if self._unhealthy:
                logger.info("a task runner lasted a minute again; the heartbeat file is touched again")
            self._unhealthy = False
            self.worker.beat(self.heartbeat_path)
        try:
            self.worker.poll_triggers()
        except Exception as exc:  # 실행기 감독은 계속하고 다음 tick에 다시 조회한다
            logger.warning("trigger polling failed: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        # 3. 실행기 상태
        self.check(self.clock())

    def check(self, now: float) -> None:
        """
        죽은 실행기를 다시 띄우고 멈춘 실행기를 바꿈

        죽은 실행기는 늘어나는 간격(1초에서 두 배씩 60초까지) 뒤에 다시 띄우고, 30분 동안 살아 있다는 신호(루프 한
        바퀴 완료나 진행 중 작업의 lease 갱신)가 없는 실행기는 끝내고 바꾼다.

        Args:
            now: 감독자 시계의 현재 시각
        """
        for slot, runner in enumerate(self.runners):
            process = runner.process
            if process is None:
                if now >= runner.restart_at:
                    self._spawn(slot, now)
                continue
            if process.is_alive():
                if runner.failures and now - runner.started_at >= BACKOFF_CAP_SECONDS:
                    runner.failures = 0  # 1분을 버텼다: 그 전의 충돌은 반복이 아니었다
                value = runner.liveness.value
                if value != runner.seen:
                    runner.seen, runner.seen_at = value, now
                    continue
                if now - runner.seen_at < STALE_SECONDS:
                    continue
                logger.warning("task runner %d showed no sign of life for %d minutes; replacing it",
                               slot, STALE_SECONDS // 60)
                _end([process], WORKER_STALE_STOP_SECONDS)
            self._restart_later(slot, now, f"exited with code {process.exitcode}")

    def _spawn(self, slot: int, now: float) -> None:
        """slot의 실행기 프로세스를 띄움(띄우지 못하면 곧바로 죽은 실행기처럼 기다린다)"""
        runner = self.runners[slot]
        runner.started_at = now
        # daemon: 감독자가 끝나면 실행기를 남기지 않는다. 실행기는 하위 프로세스(문서 파서)는 띄울 수 있지만
        # multiprocessing 자식은 띄우지 않는다.
        process = self.context.Process(target=self.target,
                                       args=(self.stop, self.wake, runner.liveness, slot, *self.target_args),
                                       name=f"cremore-task-runner-{slot}", daemon=True)
        try:
            process.start()
        except OSError as exc:  # 프로세스·메모리 부족: 곧바로 죽은 실행기처럼 기다린다
            self._restart_later(slot, now, f"could not start ({type(exc).__name__})")
            return
        runner.process = process
        runner.seen, runner.seen_at = runner.liveness.value, now

    def _crashing(self, failures: int) -> bool:
        """모든 실행기가 failures번 이상 연달아 죽었는지"""
        return bool(self.runners) and all(runner.failures >= failures for runner in self.runners)

    def _restart_later(self, slot: int, now: float, reason: str) -> None:
        """실행기를 늘어나는 간격 뒤에 다시 띄우도록 예약"""
        runner = self.runners[slot]
        if now - runner.started_at >= BACKOFF_CAP_SECONDS:
            runner.failures = 0  # 한동안 돌았다: 충돌 반복이 아니라 새 실패다
        delay = min(BACKOFF_CAP_SECONDS, WORKER_RUNNER_BACKOFF_BASE ** runner.failures)
        runner.failures += 1
        runner.process, runner.restart_at = None, now + delay
        logger.warning("task runner %d %s; restarting in %.0f s", slot, reason, delay)

    def shutdown(self, grace: float = GRACE_SECONDS) -> None:
        """
        실행기를 멈춤

        실행기는 하던 작업을 마치고 끝나며, ``grace``초 뒤에도 바쁜 실행기는 끝낸다. 그 작업의 lease는 그 뒤 만료되어
        다른 실행기가 이어받는다. 루프 옆 스레드는 곧바로 멈추라는 신호를 받고, 그동안 진행 중인 호출을 마친 뒤 자기
        grace만큼 기다려진다.

        Args:
            grace: 실행기가 하던 작업을 마치기를 기다릴 시간(초)
        """
        self.request_stop()
        for repeater in self.repeaters:
            repeater.stopped.set()
        processes = [runner.process for runner in self.runners if runner.process is not None]
        deadline = time.monotonic() + grace
        for process in processes:
            process.join(max(0.0, deadline - time.monotonic()))
        _end([process for process in processes if process.is_alive()], WORKER_FINAL_STOP_SECONDS)
        for repeater in self.repeaters:
            repeater.stop()
