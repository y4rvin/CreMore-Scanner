"""
범위 실행: 리소스별 수집기 여러 개를 예산 하나로 묶음

각 부분은 승인된 루트 하나다(접두사가 있는 버킷, 고정한 ref의 저장소, Notion 페이지 묶음). 목록을 만들 수 없는
루트가 하나 있으면 실행은 부분 수집이 되고, 어느 루트도 목록을 만들지 못하면 오류를 올려 깨끗한 빈 결과가 아니라
실패로 기록한다. 바이트·시간 예산은 범위를 조용히 줄이지 않고 실행을 멈추며, 멈춘 이유는 ``coverage``에 남는다.

지연 객체는 목록에 나올 때가 아니라 읽을 때 차감한다: 스캔의 탐지 캐시가 바뀌지 않은 객체를 내려받지 않고 답하면
바이트를 쓰지 않는다. 남은 예산에 맞지 않게 된 객체는 내려받기 전에 멈춘다.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Iterator

from cremore.engine.collector.collector_base_engine import (
    CollectedObject,
    Collector,
    CollectorError,
    RequestBudgetExceeded,
)
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)


class ScopedCollector:
    """
    승인된 루트들의 수집기를 차례로 돌리고 바이트·시간·요청 예산으로 멈추는 수집기

    Args:
        parts: 루트별 수집기
        budget_bytes: 바이트 예산 (없으면 제한 없음)
        budget_seconds: 시간 예산(초) (없으면 제한 없음)
        clock: 단조 시계
    """

    # 서로 다른 승인 루트를 모은 것이라 연결 전체의 목록이 아니다
    authoritative_listing = False

    def __init__(self, parts: list[Collector], *, budget_bytes: int | None = None,
                 budget_seconds: float | None = None, clock=time.monotonic) -> None:
        self.parts = list(parts)
        self.budget_bytes = budget_bytes
        self.budget_seconds = budget_seconds
        self.clock = clock
        self.objects = 0
        self.skipped = 0
        self.bytes = 0
        self.roots_failed = 0
        self.stopped: str | None = None
        # 시간 몫을 넘겼을 때 더 받을 시간(초)을 돌려주는 함수(작업자가 붙인다 — 빨리 끝난 형제 루트가 남긴 시간). 0이면 멈춘다
        self.extend_seconds = None
        # 지연 읽기는 스캔의 미리 읽기 스레드에서 돌며 거기서 ``bytes``를 차감한다
        self._lock = threading.Lock()

    @property
    def failed_objects(self) -> int:
        """
        목록을 만들지 못한 루트 수와 부분들의 객체 실패 수의 합

        Returns:
            int: 실패한 루트와 객체의 수
        """
        return self.roots_failed + sum(int(getattr(p, "failed_objects", 0) or 0) for p in self.parts)

    @property
    def requests(self) -> int:
        """
        부분들이 쓴 요청 수의 합

        Returns:
            int: 요청 수
        """
        return sum(int(getattr(p, "requests", 0) or 0) for p in self.parts)

    @property
    def skipped_archived(self) -> int:
        """
        부분들이 보관(archived) 상태라 건너뛴 객체 수의 합

        Returns:
            int: 건너뛴 객체 수
        """
        return sum(int(getattr(p, "skipped_archived", 0) or 0) for p in self.parts)

    @property
    def skipped_unchanged(self) -> int:
        """
        부분들이 바뀌지 않아 건너뛴 객체 수의 합

        Returns:
            int: 건너뛴 객체 수
        """
        return sum(int(getattr(p, "skipped_unchanged", 0) or 0) for p in self.parts)

    @property
    def skipped_submodules(self) -> int:
        """
        부분들이 건너뛴 서브모듈 수의 합

        Returns:
            int: 건너뛴 서브모듈 수
        """
        return sum(int(getattr(p, "skipped_submodules", 0) or 0) for p in self.parts)

    @property
    def skipped_objects(self) -> int:
        """
        예산으로 멈춰 건너뛴 객체와 부분들이 건너뛴 객체 수의 합

        Returns:
            int: 건너뛴 객체 수
        """
        return self.skipped + sum(int(getattr(p, "skipped_objects", 0) or 0) for p in self.parts)

    def collect(self) -> Iterator[CollectedObject]:
        """
        루트별 수집기를 차례로 돌려 예산 안의 객체를 내줌

        시간·바이트·요청 예산을 넘으면 멈추고 이유를 남긴다. 지연 객체는 읽을 때 차감하도록 loader를 감싼다.
        루트 목록 실패는 세고 다음 루트로 넘어가며, 모든 루트가 실패하면 첫 오류를 올린다.

        Returns:
            Iterator[CollectedObject]: 예산 안의 객체
        """
        start = self.clock()
        errors: list[CollectorError] = []
        for part in self.parts:
            if self.stopped:
                break
            try:
                for obj in part.collect():
                    if self.budget_seconds is not None and self.clock() - start > self.budget_seconds:
                        extra = self.extend_seconds() if callable(self.extend_seconds) else 0
                        if extra > 0:  # 형제가 남긴 시간을 받아 계속 읽는다(모아 둔 시간까지 다 써야 멈춘다)
                            self.budget_seconds += extra
                        else:
                            self._stop("BUDGET_SECONDS")
                            break
                    size = len(obj.data) if obj.data is not None else int(obj.resource.size or 0)
                    with self._lock:
                        fits = self.budget_bytes is None or self.bytes + size <= self.budget_bytes
                        if fits:
                            self.objects += 1
                            if obj.data is not None:
                                self.bytes += size
                    if not fits:
                        self._stop("BUDGET_BYTES")
                        break
                    if obj.data is None and obj.loader is not None:
                        obj.loader = self._charged(obj.loader, size)
                    yield obj
            except RequestBudgetExceeded:
                logger.debug("collect: handled exception", exc_info=True, extra=STACK_ONLY)
                self._stop("BUDGET_REQUESTS")
                break
            except CollectorError as exc:
                self.roots_failed += 1
                errors.append(exc)
        if self.parts and len(errors) == len(self.parts):
            raise errors[0]

    def _stop(self, reason):
        """첫 멈춤이 실행의 멈춤이다. 어느 스레드가 만나든 한 번만 센다"""
        with self._lock:
            self._stop_locked(reason)

    def _stop_locked(self, reason):
        if self.stopped is None:
            self.stopped, self.skipped = reason, self.skipped + 1

    def _charged(self, loader, size):
        """목록 크기를 먼저 예약하고 실제로 읽은 크기로 고쳐 두는 지연 읽기"""

        def read():
            with self._lock:
                # 미리 읽기가 이 객체가 목록에 나올 때 있던 여유를 이미 썼을 수 있다
                if self.budget_bytes is not None and self.bytes + size > self.budget_bytes:
                    self._stop_locked("BUDGET_BYTES")
                    raise CollectorError("BUDGET_BYTES")
                self.bytes += size
            data = None
            try:
                data = loader()
                return data
            finally:
                with self._lock:
                    self.bytes += (len(data) if data is not None else 0) - size

        return read

    @property
    def coverage(self) -> dict:
        """
        실행 범위 기록

        Returns:
            dict: attempted·succeeded·failed·skipped(종류별 포함)·bytes·requests·roots_failed·stopped_reason, 부분이 읽지 못한
            것을 사유별로 세었으면 unread_reasons(사유 코드 -> 수 — 실패가 아니라 그 권한·기능이 없어 건너뛴 것)
        """
        failed = self.failed_objects
        skipped = self.skipped_objects
        unread: dict[str, int] = {}
        failures: dict[str, int] = {}
        blocked_hosts: set[str] = set()
        for part in self.parts:
            for reason, count in (getattr(part, "unread_reasons", None) or {}).items():
                unread[reason] = unread.get(reason, 0) + int(count)
            for reason, count in (getattr(part, "failure_reasons", None) or {}).items():
                failures[reason] = failures.get(reason, 0) + int(count)
            blocked_hosts.update(getattr(part, "blocked_attachment_hosts", ()) or ())
        return {"attempted": self.objects + failed + skipped, "succeeded": self.objects, "failed": failed,
                "skipped": skipped, "skipped_archived": self.skipped_archived,
                "skipped_submodules": self.skipped_submodules,
                "skipped_unchanged": self.skipped_unchanged,
                "bytes": self.bytes, "requests": self.requests,
                "roots_failed": self.roots_failed, "stopped_reason": self.stopped,
                **({"unread_reasons": unread} if any(unread.values()) else {}),
                **({"failure_reasons": failures} if any(failures.values()) else {}),
                **({"blocked_attachment_hosts": sorted(blocked_hosts)[:8]} if blocked_hosts else {})}
