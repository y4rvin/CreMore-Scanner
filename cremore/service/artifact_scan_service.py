"""
배포물 하나를 끝까지 검사: 흘려 읽은 묶음마다 기존 탐지 엔진, 결과를 항목 안 자리로 되돌림

1. 배경 스레드가 배포물을 읽고 풀고 글을 꺼내 묶음을 만든다(대기열 상한이 있어 메모리가 일정하다)
2. 그동안 묶음마다 탐지 엔진을 부른다(workers > 1이면 여러 묶음을 동시에 — Rust 엔진은 바이트 일 동안 GIL을 푼다)
3. 결과에 항목 안 오프셋(member_offset)을 붙이고 줄 번호를 항목 기준으로 고친다. 겹쳐 읽은 곳에서 같은 자리를 두 번
   찾은 것은 하나만 남긴다
4. 시간 한도·실행 멈춤에 걸리면 마지막으로 다 검사한 묶음의 커서를 남긴다(다음 실행이 이어 읽는다)
"""

from __future__ import annotations

import gzip
import lzma
import multiprocessing
import queue
import tarfile
import threading
import time
import weakref
import zipfile
import zlib
from collections import deque
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from dataclasses import dataclass, field

from cremore.config import SCAN_READ_AHEAD_POLL_SECONDS
from cremore.engine.collector.collector_base_engine import owner_context
from cremore.engine.collector.prefetch_engine import OwnerCalls, ReadAheadStoppedError
from cremore.engine.detection.detection_model import DetectorInput
from cremore.engine.extraction.artifact_engine import DEFAULT_LIMITS, read_artifact
from cremore.engine.extraction.extraction_contract_engine import RETRYABLE_REASONS

# 망가진 배포물: 거기까지 찾은 것은 남기고 불완전(MALFORMED_DOCUMENT)으로
_MALFORMED_TYPES = (zipfile.BadZipFile, tarfile.TarError, EOFError, lzma.LZMAError, zlib.error, gzip.BadGzipFile)
# 시간이 모자라 생긴 빈틈: 같은 바이트를 다시 읽으면 더 찾을 수 있다
_TIMED_REASONS = RETRYABLE_REASONS | {"DECODE_TIME_LIMIT", "ARTIFACT_TIME_LIMIT"}


def rust_engine(engine):
    """
    배포물 검사용 엔진: 설치 설정과 상관없이 Rust 엔진(모듈이 없으면 엔진이 Python으로 내려간다), 탐지 정의는 그대로

    Args:
        engine: 지금 쓰는 DetectionEngine

    Returns:
        DetectionEngine: 이미 Rust 엔진이면 그대로, 아니면 같은 설정·정의로 만든 Rust 엔진
    """
    if engine.config.scan_engine == "rust":
        return engine
    from dataclasses import replace

    from cremore.engine.detection.detection_engine import DetectionEngine

    return DetectionEngine(replace(engine.config, scan_engine="rust"), engine.definitions)


@dataclass
class ArtifactScan:
    """배포물 검사 결과: 다 읽었으면 done, 탐지가 모두 완전하면 complete"""

    detections: list = field(default_factory=list)
    complete: bool = True
    done: bool = False
    reasons: set = field(default_factory=set)
    cursor: tuple[int, int] = (0, 0)
    timings: dict = field(default_factory=lambda: {"read_extract_seconds": 0.0, "engine_seconds": 0.0, "bytes": 0})


def reusable(scanned: ArtifactScan, *, verifying: bool) -> bool:
    """
    같은 판을 다음에 다시 읽지 않고 이 결과를 써도 되는지

    끝까지 읽었고, 시간이 모자라 생긴 빈틈이 없고, 실시간 검증한 탐지를 담지 않을 때만(남은 사유는 이 바이트에서 고정이다)

    Args:
        scanned: 처음부터 읽은 배포물 검사 결과
        verifying: 이번 검사가 실시간 검증을 했는지

    Returns:
        bool: 검사 캐시에 남겨도 되면 True
    """
    return scanned.done and not scanned.reasons & _TIMED_REASONS and not (verifying and scanned.detections)


# 이보다 작은 배포물은 프로세스를 띄우지 않는다(띄우는 데 프로세스마다 1~2초 — 탐지 엔진을 다시 만든다)
PROCESS_MIN_BYTES = 256 << 20


def scan_artifact(engine, stream, resource, *, verify=False, verify_config=None, cursor=(0, 0), deadline=None,
                  progress=None, limits=DEFAULT_LIMITS, temp_dir=None, workers=1, processes=1) -> ArtifactScan:
    """
    배포물 하나를 검사

    Args:
        engine: DetectionEngine
        stream: seek 가능한 바이너리 파일 객체
        resource: 배포물의 ResourceRef (location이 항목 경로의 첫 마디)
        verify: 검증할지
        verify_config: 검증 설정
        cursor: 이어 읽을 자리 (처음이면 (0, 0))
        deadline: time.monotonic() 기준 끝낼 시각 (None이면 없음)
        progress: 묶음 사이에 부를 함수(취소·진행 확인, 실행을 멈추는 예외를 올릴 수 있다)
        limits: ArtifactLimits
        temp_dir: 임시 폴더
        workers: 프로세스를 쓰지 않을 때 동시에 탐지할 묶음 수(스레드)
        processes: 나눠 꺼내고 탐지할 프로세스 수(1이면 이 프로세스만, PROCESS_MIN_BYTES보다 작은 배포물도 이 프로세스만).
            결과(탐지·순서·자리·커서)는 프로세스 수와 상관없이 같다

    Returns:
        ArtifactScan: 결과. 시간 한도면 done=False와 다음 커서(ARTIFACT_TIME_LIMIT), 망가진 배포물은 MALFORMED_DOCUMENT.
            progress가 올린 예외는 result.cursor를 채운 뒤 예외 속성 artifact_scan으로 붙여 다시 올린다
    """
    result = ArtifactScan(cursor=tuple(cursor))
    seen = set()
    verifying = bool((verify_config or engine.config.verify).enabled and verify is not False)
    executor = _processes(engine, stream, processes, verifying)
    spec = executor[1] if executor else None
    batches = _prefetch(read_artifact(stream, resource.location, limits=limits, cursor=cursor, temp_dir=temp_dir,
                                      pool=(executor[0], processes) if executor else None, deadline=deadline), result)

    def detect(batch):
        started = time.monotonic()
        found = engine.scan_all(DetectorInput(batch.data, resource, verify=verify, verify_config=verify_config,
                                              segments=batch.segments))
        return found, time.monotonic() - started

    if executor and spec is not None:
        pool, width = executor[0], processes
        submit = lambda batch: pool.submit(_child_detect, batch.data, batch.segments, resource)
    else:
        pool, width = (ThreadPoolExecutor(max_workers=workers) if workers > 1 else None), workers
        submit = lambda batch: pool.submit(detect, batch) if pool else _Done(detect(batch))
    pending = deque()
    try:
        for batch in batches:
            pending.append((batch, submit(batch)))
            while pending and (len(pending) > width or pool is None):
                done, future = pending.popleft()
                _merge(result, seen, done, *future.result())
                if progress is not None:
                    progress()
                if deadline is not None and time.monotonic() > deadline:
                    result.reasons.add("ARTIFACT_TIME_LIMIT")
                    result.complete = False
                    return result
        while pending:
            done, future = pending.popleft()
            _merge(result, seen, done, *future.result())
        result.done = not result.reasons & {"MALFORMED_DOCUMENT", "ARTIFACT_TIME_LIMIT"}
        if "ARTIFACT_TIME_LIMIT" in result.reasons:
            result.complete = False
        return result
    except BaseException as exc:
        exc.artifact_scan = result
        raise
    finally:
        batches.close()
        if pool is not None and pool is not (executor[0] if executor else None):
            pool.shutdown(wait=True, cancel_futures=True)
        if executor:
            executor[0].shutdown(wait=True, cancel_futures=True)


def _processes(engine, stream, processes, verifying):
    """
    큰 배포물이면 (프로세스 실행기, 자식이 탐지 엔진을 다시 만들 정보 또는 None)

    자식은 새로 띄운 프로세스(spawn)라 탐지 정의를 넘길 수 없다(검사 함수가 클로저다): 정의가 모두 내장 규칙이고 그 id로
    다시 만든 엔진의 digest가 같을 때만 자식이 탐지하고, 아니면(직접 만든 규칙이 있음·실시간 검증) 이 프로세스가 탐지한다.
    한계: 자식마다 엔진을 다시 만들어 메모리를 그만큼 더 쓴다(SCALE "배포물 검사")
    """
    if processes <= 1:
        return None
    try:
        size = stream.seek(0, 2)
        stream.seek(0)
    except (OSError, ValueError):
        return None
    if size < PROCESS_MIN_BYTES:
        return None
    spec = None if verifying else _child_spec(engine)
    executor = ProcessPoolExecutor(max_workers=processes, mp_context=multiprocessing.get_context("spawn"),
                                   initializer=_child_init, initargs=(spec,))
    return executor, spec


_SPECS = weakref.WeakKeyDictionary()


def _child_spec(engine):
    """자식이 같은 엔진을 다시 만들 정보(설정, 내장 규칙 id들), 다시 만든 digest가 다르면 None"""
    if engine in _SPECS:
        return _SPECS[engine]
    from dataclasses import replace

    from cremore.engine.detection.detection_engine import DetectionEngine
    from cremore.engine.detection.rule_catalog_engine import builtin_definitions

    builtins = {definition.catalog.id: definition for definition in builtin_definitions()}
    ids = [definition.catalog.id for definition in engine.definitions]
    spec = None
    if all(rule in builtins for rule in ids):
        config = replace(engine.config, http_client=None)
        rebuilt = DetectionEngine(config, [builtins[rule] for rule in ids])
        if (rebuilt.detection_digest, rebuilt.scan_digest) == (engine.detection_digest, engine.scan_digest):
            spec = (config, ids)
    _SPECS[engine] = spec
    return spec


_CHILD = {}


def _child_init(spec):
    _CHILD["spec"] = spec


def _child_detect(data, segments, resource):
    """자식 프로세스의 묶음 탐지(검증 없음): (결과, 걸린 초). 엔진은 처음 부를 때 만든다"""
    started = time.monotonic()
    if "engine" not in _CHILD:
        from cremore.engine.detection.detection_engine import DetectionEngine
        from cremore.engine.detection.rule_catalog_engine import builtin_definitions

        config, ids = _CHILD["spec"]
        builtins = {definition.catalog.id: definition for definition in builtin_definitions()}
        _CHILD["engine"] = DetectionEngine(config, [builtins[rule] for rule in ids])
    found = _CHILD["engine"].scan_all(DetectorInput(data, resource, verify=False, segments=segments))
    return found, time.monotonic() - started


class _Done:
    def __init__(self, value):
        self.value = value

    def result(self):
        return self.value


def _merge(result, seen, batch, found, seconds):
    """묶음 하나의 결과를 모음: 항목 안 자리를 붙이고 겹친 곳의 같은 자리는 하나만"""
    result.timings["engine_seconds"] += seconds
    result.complete = result.complete and found.complete
    result.reasons.update(found.reasons)
    result.reasons.update(batch.reasons)
    if batch.reasons - {"ARTIFACT_TIME_LIMIT"}:
        result.complete = False
    for hit in found:
        place = batch.locate(hit.start_byte) if hit.start_byte is not None else None
        if place is not None:
            _, offset, line = place
            hit.extra_safe_data["member_offset"] = offset
            if line is None:
                hit.line_number = None  # 바이너리에서 꺼낸 글의 줄은 원래 파일의 줄이 아니다
            elif hit.line_number is not None:
                hit.line_number += line - 1
        key = (hit.source_member, hit.extra_safe_data.get("member_offset"), hit.fingerprint,
               hit.extra_safe_data.get("catalog_id"), hit.decoder_type)
        if place is not None and key in seen:
            continue
        seen.add(key)
        result.detections.append(hit)
    result.cursor = batch.cursor


def _prefetch(batches, result, depth: int = 2):
    """배경 스레드가 묶음을 앞당겨 만든다(대기열 depth개). 읽기 오류는 소비하는 쪽에서 다시 올린다.
    소비하는 쪽은 소유 스레드 콜백 통로 하나로 기다린다: 읽기 스레드가 묶음을 넣거나 콜백을 넘기면 바로 깨운다"""
    box = queue.Queue(maxsize=depth)
    stop = threading.Event()
    end = object()

    def produce(calls):
        def offer(item):
            box.put(item)
            calls.wake()

        try:
            for batch in batches:
                started = time.monotonic()
                while not stop.is_set():
                    try:
                        box.put(batch, timeout=0.2)
                        calls.wake()
                        break
                    except queue.Full:
                        continue
                result.timings["read_extract_seconds"] -= time.monotonic() - started  # 대기열을 기다린 시간은 뺀다
                if stop.is_set():
                    return
            offer(end)
        except ReadAheadStoppedError:
            return
        except Exception as exc:  # noqa: BLE001 -- 읽는 스레드의 오류는 소비하는 쪽에서 다시 올린다
            offer(exc)

    def consume():
        started = time.monotonic()
        calls = OwnerCalls()
        context = owner_context(calls.call)
        thread = threading.Thread(target=context.run, args=(produce, calls), name="artifact-read", daemon=True)
        thread.start()
        try:
            while True:
                calls.pump()  # 묶음이 쌓여 있어도 읽기 스레드가 콜백을 기다리지 않게
                try:
                    item = box.get_nowait()
                except queue.Empty:
                    # 묶음이 올 때까지 읽기 스레드의 콜백을 처리한다(넣을 때 wake가 깨운다 — 시간은 놓친 깨움의 안전망)
                    calls.pump(SCAN_READ_AHEAD_POLL_SECONDS)
                    continue
                if item is end:
                    return
                if isinstance(item, _MALFORMED_TYPES):
                    result.reasons.add("MALFORMED_DOCUMENT")
                    result.complete = False
                    return
                if isinstance(item, BaseException):
                    raise item
                yield item
        finally:
            stop.set()
            calls.stopped.set()
            while thread.is_alive():
                try:
                    box.get(timeout=0.2)
                except queue.Empty:
                    continue
            thread.join()
            result.timings["read_extract_seconds"] += time.monotonic() - started

    return consume()
