"""
스캔 service: 수집기의 객체를 스캔한다

1. 목록 읽기: 검사보다 조금 앞서 읽어 캐시 조회를 묶는다(같은 루트의 이웃 객체만, 판이 내용을 가리키는 소스)
2. 미리 읽기: 허락하는 수집기는 내려받기를 겹친다(cremore.engine.collector.prefetch_engine), 바이트·요청 예산 안에서
3. 검사: 캐시가 답하거나, 읽고 → 추출 → 탐지 → SaaS·클라우드 맥락으로 다듬는다
4. 쓰기: 깨끗한 객체는 묶어서, 나머지는 하나씩 호출한 쪽의 fenced 쓰기 트랜잭션에서 목록 순서대로 저장한다
5. 마무리 시각(deadline)에 걸린 배포물은 찾은 것과 이어 읽을 자리(수집기의 remember_cursor)를 저장한 뒤 실행을 멈춘다

어떤 :class:`Collector`든 :class:`ScanOrchestrationService`에 잇는다. 읽을 수 없는 객체 하나가 실행을 실패시키지는 않는다
(수집기가 건너뛰고 센다). 그래서 요약은 실제로 스캔한 것과 *그리고* 스캔하지 못한 것을 함께 보여 준다. 목록을 읽을 수
없는 범위는 ``run``에서 :class:`~cremore.engine.collector.collector_base_engine.CollectorError`를 낸다.
추출·탐지·모든 쓰기는 부른 스레드에서 목록 순서대로 한다.
"""

from __future__ import annotations

import hashlib
import logging
import time
import uuid
from collections import deque
from contextlib import nullcontext, suppress
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from cremore.config import SCAN_BATCH_OBJECTS as BATCH_OBJECTS
from cremore.config import SCAN_BATCH_SECONDS as BATCH_SECONDS
from cremore.config import (
    SCAN_OBJECT_LOOKAHEAD,
    SCAN_PREFETCH_MAX_BYTES,
    SCAN_PREFETCH_WINDOW,
)
from cremore.engine.collector.collector_base_engine import (
    Collector,
    CollectorError,
    check_request_guard,
    run_stop,
)
from cremore.engine.collector.prefetch_engine import ReadAhead
from cremore.engine.detection.detection_model import DetectorInput, ResourceRef, SanitizedDetection
from cremore.engine.detection.literal_context_engine import FORMAT_MISMATCH
from cremore.engine.extraction import DEFAULT_LIMITS, cache_digest, extract
from cremore.engine.extraction.artifact_engine import DEFAULT_LIMITS as DEFAULT_ARTIFACT_LIMITS
from cremore.engine.extraction.artifact_engine import (
    ArtifactDiskSpaceError,
    ArtifactSizeLimitError,
    artifact_policy_digest,
)
from cremore.engine.extraction.extraction_contract_engine import RETRYABLE_REASONS
from cremore.engine.extraction.extraction_contract_engine import kind as content_kind
from cremore.engine.source.source_contract_model import CACHED_SOURCES, CONTENT_ADDRESSED_SOURCES
from cremore.engine.store.scan_store import ScanStore, stable_digest
from cremore.service.artifact_scan_service import reusable, rust_engine, scan_artifact
from cremore.service.scan_orchestration_service import (
    ScanOrchestrationService,
    ScanResourceResult,
    scan_start,
)
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

# 다시 시도하면 바뀔 수 있는 추출 결과(PARSE_TIMEOUT, PARSER_UNAVAILABLE).
# 다른 사유는 같은 바이트와 추출 정책(캐시 다이제스트)이면 고정이라 다시 읽을 가치가 없다
RETRYABLE_EXTRACTION_REASONS = RETRYABLE_REASONS
# 글이 없는 불완전 추출 중 형식 건너뛰기가 아니라 한도·파서 결과인 사유
_LIMIT_REASONS = frozenset({
    "INPUT_LIMIT", "TEXT_LIMIT", "EXPANSION_LIMIT", "MEMBER_SIZE_LIMIT", "MEMBER_LIMIT", "PAGE_LIMIT",
    "DEPTH_LIMIT", "PARSE_TIMEOUT", "PARSER_RESOURCE_LIMIT", "PARSER_FAILURE", "PARSER_UNAVAILABLE",
})
# 죽은 파서는 반복해서 다시 시도하지 않지만 그 결과를 캐시하지도 않는다: 형식 자체의 한도와 달리 다음 전체 스캔이
# 객체를 다시 읽는다
_PARSER_CRASHES = frozenset({"PARSER_RESOURCE_LIMIT", "PARSER_FAILURE"})
# 검사보다 앞서 목록에서 읽고 캐시에서 함께 찾는 객체 수
LOOKAHEAD = SCAN_OBJECT_LOOKAHEAD


@dataclass
class ScanSummary:
    """스캔 실행 하나의 요약: 스캔한 것과 스캔하지 못한 것의 수, 단계별 시간"""

    objects: int = 0
    detections: int = 0
    findings: int = 0
    # 목록에 있었지만 읽을 수 없었거나 끝까지 스캔하지 못한 객체(예: 탐지 상한에 닿음). 형식 건너뛰기는 여기가 아니라
    # 아래에서 센다
    objects_failed: int = 0
    # 이 실행이 본 모든 노출. 완전한 실행은 연결의 나머지 노출을 끝낸다
    exposure_ids: set = field(default_factory=set)
    timings: dict = field(
        default_factory=lambda: {
            "listing_seconds": 0.0,
            "download_seconds": 0.0,
            "extraction_seconds": 0.0,
            "engine_seconds": 0.0,
            "persistence_seconds": 0.0,
        }
    )
    reused: int = 0
    existing_locations_seen: set = field(default_factory=set)
    skipped_unsupported: int = 0  # 모르거나 암호화됐거나 망가진 문서
    skipped_media: int = 0  # 래스터 이미지
    extraction_reasons: dict[str, int] = field(default_factory=dict)
    # 스캔했지만 고정된 추출 한도 때문에 객체 일부를 검사하지 못했다
    partially_inspected: int = 0
    # 마무리 시각(deadline)에 걸린 배포물에서 실행을 멈춘 이유(BUDGET_SECONDS)와 그때 목록에서 읽었지만 검사하지 않은 객체 수
    # (수집기 상태가 그만큼 앞서 있을 수 있다)
    stopped_reason: str | None = None
    left_listed: int = 0


@dataclass(eq=False)
class Outcome:
    """
    검사한 객체 하나, 목록 순서대로 저장한다

    ``complete``가 False면 다시 시도할 후보다. ``skip``은 UNREADABLE(아무것도 읽지 못함)이거나 형식 건너뛰기
    (MEDIA_FORMAT, UNSUPPORTED_FORMAT)이고, 어느 쪽이든 ``result``는 없다. ``gap``은 끝까지 검사하지 못한 고정 사유,
    ``reused``는 캐시가 답해 내려받지 않았다는 뜻, ``inspected_at``(단조 시계)은 검사가 끝난 때다.
    """

    resource: ResourceRef
    result: ScanResourceResult | None = None
    complete: bool = True
    skip: str | None = None
    gap: str | None = None
    reused: bool = False
    inspected_at: float = field(default_factory=time.monotonic)
    # 쓰기 트랜잭션이 저장할 것 (service 안에서만 쓴다). 추출한 글은 남기지 않는다: 탐지는 저장 전에 계산한다
    detections: list | None = None
    row: dict | None = None
    counted: bool = False
    # 배포물을 여러 실행에 걸쳐 읽는 중: resuming은 마무리 시각에 걸려 이어 읽을 자리를 남김(이어 읽기 커서는 이 객체 앞까지),
    # resumed는 앞 실행이 남긴 자리부터 끝까지 읽음. 둘 다 실패가 아니다(complete는 거짓 — 앞뒤 한쪽만 담아 사라진 노출의
    # 근거가 아니다)
    resuming: bool = False
    resumed: bool = False


@dataclass(eq=False)
class _Listed:
    """목록에서 읽은 객체 하나와 그 캐시 키·캐시 답·미리 읽기"""

    obj: object
    key: tuple | None = None  # 캐시가 답할 수 있으면 (루트 ID, 대상, 판)
    hit: dict | None = None
    future: object = None


def _cache_subject(resource):
    """
    캐시 행의 대상: git blob id는 어디 있든 내용을 가리키고, 다른 판은 위치마다다

    예전 버전 읽기(history)는 같은 키의 지금 버전 행을 덮지 않게 그 판(history_ref)까지 대상에 넣는다.

    Args:
        resource: 읽은 리소스

    Returns:
        str: 캐시 대상
    """
    if resource.source_type in CONTENT_ADDRESSED_SOURCES:
        from cremore.engine.detection.literal_context_engine import interpretation_key

        # Imported path allowlists depend on directories and full filenames, not just syntax.
        path_digest = hashlib.sha256(resource.location.replace('\\', '/').encode()).hexdigest()
        return f"{resource.revision}\x1f{interpretation_key(resource.location)}\x1f{path_digest}"
    if resource.metadata.get("history_ref"):
        # 판 ID(S3 버전 ID)에는 구분자(\x1f)가 없어 마지막 구분자로 위치와 판이 하나로 정해진다(DB text는 NUL을 받지 않는다)
        return f"{resource.location}\x1f{resource.metadata['history_ref']}"
    return resource.location


def _describe(resource, fmt, reason):
    """글이 아니거나 추출이 불완전하면 문서 형식과 추출 상태를 리소스 메타데이터에 적는다"""
    if fmt != "text" or reason:
        resource.metadata["document_format"] = fmt
        resource.metadata["document_extraction_status"] = reason or "COMPLETE"


class ScanService:
    """수집기의 객체를 탐지 엔진에 돌리고 저장하는 스캔 service (모듈 설명의 1~4단계)"""

    def __init__(self, orchestrator: ScanOrchestrationService, *, extraction_limits=DEFAULT_LIMITS,
                 artifact_processes: int = 1, artifact_limits=DEFAULT_ARTIFACT_LIMITS) -> None:
        """
        스캔 service 만들기

        Args:
            orchestrator: 탐지·점수·저장을 잇는 스캔 조율
            extraction_limits: 문서 추출 한도 (기본 DEFAULT_LIMITS)
            artifact_processes: 큰 배포물을 나눠 꺼내고 탐지할 프로세스 수 (1이면 나누지 않는다)
        """
        self.orchestrator = orchestrator
        self.extraction_limits = extraction_limits
        self.artifact_processes = artifact_processes
        self.artifact_limits = artifact_limits

    def run(
        self,
        collector: Collector,
        *,
        source_connection_id: uuid.UUID | None = None,
        scan_id: uuid.UUID | None = None,
        verify: bool | None = None,
        verify_config=None,
        reconcile_objects: bool = False,
        before_write=None,
        write_context=None,
        object_committed=None,
        progress=None,
        watched_locations=(),
        object_skipped=None,
        commit_objects=None,
        batchable=None,
        bytes_left=None,
        deadline=None,
    ) -> ScanSummary:
        """
        목록의 모든 객체를 스캔한다 (객체마다의 쓰기는 호출한 쪽의 ``write_context``를 함께 쓴다)

        ``commit_objects(repo, outcomes)``는 ``object_committed``·``object_skipped``를 대신한다: 쓰기 트랜잭션 안에서
        객체 자신의 효과를 순서대로 적용하고 호출한 쪽의 예산이 받아들이는 개수를 돌려준다(나머지는 하나씩 저장하므로
        그중 첫 객체가 하나씩 저장할 때처럼 멈춘다). ``batchable(resource)``가 있으면 그냥 깨끗한 객체는 트랜잭션 하나를
        함께 쓴다. ``bytes_left()``(None이면 제한 없음)는 미리 읽기와 기다리는 묶음을 바이트 예산 안에 두므로, 예산의
        마지막 객체들은 예전처럼 순서대로 읽힌다.

        Args:
            collector: 수집기 (parts가 있으면 그 부분들)
            source_connection_id: 소스 연결 ID (있으면 캐시를 쓴다)
            scan_id: 스캔 ID
            verify: 검증할지 (None이면 엔진 설정)
            verify_config: 검증 설정 (없으면 엔진의 것)
            reconcile_objects: 객체마다 사라진 노출을 정리할지
            before_write: 스캔한 객체를 쓰기 전에 부를 함수
            write_context: fenced 쓰기 트랜잭션을 여는 함수 (없으면 저장소 그대로)
            object_committed: 객체 하나를 저장한 뒤 부를 함수
            progress: 진행 확인 함수 (취소·리스 확인, 기본 check_request_guard)
            watched_locations: 이번 실행에서 보였는지 확인할 기존 위치
            object_skipped: 건너뛴 객체를 저장할 때 부를 함수
            commit_objects: 묶음을 한 트랜잭션에서 적용할 함수
            batchable: 묶어 저장해도 되는 리소스인지 판단하는 함수
            bytes_left: 남은 바이트 예산을 돌려주는 함수
            deadline: 마무리 시각(time.monotonic 기준, None이면 없음). 배포물은 이 시각을 넘으면 읽던 묶음까지 검사하고
                이어 읽을 자리를 남기며, 그 배포물을 저장한 뒤 실행을 멈춘다(summary.stopped_reason = BUDGET_SECONDS)

        Returns:
            ScanSummary: 실행 요약
        """
        progress = progress or check_request_guard
        started_at = scan_start(self.orchestrator.repo, scan_id)
        summary = ScanSummary()
        finding_ids: set = set()
        store = ScanStore(self.orchestrator.repo) if source_connection_id is not None else None
        watched_locations = set(watched_locations)
        engine = self.orchestrator.engine
        engine_digest = getattr(engine, "scan_digest", getattr(engine, "detection_digest", ""))
        digest = cache_digest(engine_digest, limits=self.extraction_limits) if engine_digest else ""
        artifact_digest = artifact_policy_digest(digest, self.artifact_limits) if digest else ""
        # 실시간 검증은 탐지가 있는 것만 다시 읽는다. 깨끗한 행은 확인할 것이 없다
        verifying = bool((verify_config or engine.config.verify).enabled and verify is not False)
        parts = getattr(collector, "parts", None) or [collector]
        # 동시 읽기는 읽기 실패를 스스로 세는 수집기에서만 한다: 읽기 앞뒤로 공유 카운터를 비교하는 방법은 한 번에
        # 읽기 하나일 때만 맞다
        counted = all(getattr(part, "counts_read_failures", False) for part in parts)
        concurrency = min(int(getattr(part, "read_concurrency", 1) or 1) for part in parts) if counted else 1
        budget = getattr(parts[0], "request_budget", None)
        iterator = iter(collector.collect())
        reader = ReadAhead(concurrency) if concurrency > 1 else None
        # 미리 읽기가 없으면 수집기를 예전과 똑같이 객체 하나씩 소비한다
        lookahead = LOOKAHEAD if reader is not None else 1
        listed: deque[_Listed] = deque()
        batch: list[Outcome] = []
        incomplete = 0
        previous_root, root_id = None, ""
        listed_all, listing_error = False, None
        batch_started = 0.0

        def list_ahead():
            """1. 목록 읽기: 검사보다 앞서 목록을 읽고 캐시에서 함께 찾는다"""
            # 수집기는 한 루트의 이웃 객체를 차례로 낸다. 그 루트의 신원만 둔다: 메모리는 일정하고, 실행·연결을 넘어
            # 다시 쓰지 않는다
            nonlocal listed_all, listing_error, previous_root, root_id
            fresh = []
            room = capacity() - held_bytes()
            # 목록을 읽으며 내려받는 수집기(정확한 키, 재시도)는 공유 한도에서 멈춘다. 기다리는 것이 없으면 항목 하나는
            # 늘 읽는다
            while len(listed) + len(fresh) < lookahead and (room > 0 or not (listed or fresh)):
                progress()
                started = time.monotonic()
                try:
                    obj = next(iterator)
                except StopIteration:
                    listed_all = True
                    break
                except Exception as exc:  # 그 앞에 목록에서 읽은 객체를 다 처리한 뒤에 다시 낸다
                    logger.debug("ScanService.run.list_ahead: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
                    listed_all, listing_error = True, exc
                    break
                finally:
                    summary.timings["listing_seconds"] += time.monotonic() - started
                resource = obj.resource
                location_key = (resource.source_type, resource.resource or resource.location, resource.location)
                if location_key in watched_locations:
                    summary.existing_locations_seen.add(location_key)
                entry = _Listed(obj)
                revision = resource.revision
                # 판이 객체의 내용을 가리키는 소스(git blob id, S3 ETag)는 캐시한다: 바뀌지 않은 객체는 다시 읽지도
                # 스캔하지도 않는다
                if store and revision and digest and resource.source_type in CACHED_SOURCES:
                    root = (resource.source_type, resource.metadata.get("page_id") or resource.resource)
                    if root != previous_root:
                        root_id = stable_digest([str(source_connection_id), *root])
                        previous_root = root
                    entry.key = (root_id, _cache_subject(resource), revision)
                if getattr(obj, "data", None) is not None:
                    room -= len(obj.data)
                fresh.append(entry)
            keys = [entry.key for entry in fresh if entry.key is not None and
                    getattr(entry.obj, "open_stream", None) is None]
            artifact_keys = [entry.key for entry in fresh if entry.key is not None and
                             getattr(entry.obj, "open_stream", None) is not None]
            rows = store.cached_many(source_connection_id, keys, digest) if keys else {}
            if artifact_keys:
                rows.update(store.cached_many(source_connection_id, artifact_keys, artifact_digest))
            for entry in fresh:
                hit = rows.get(entry.key) if entry.key is not None else None
                if hit is not None and not (verifying and (hit["detections"] or hit["skip"])):
                    entry.hit = hit
            listed.extend(fresh)

        def cost(entry):
            """
            객체가 쓰는 바이트 (캐시가 내려받기 전에 답했거나 미리 읽기가 이미 실패했으면 0)

            Args:
                entry: 목록에서 읽은 객체 (_Listed)

            Returns:
                int: 바이트 예산에서 뺄 크기
            """
            # 읽을 수 없는 객체는 아무것도 쓰지 않는다
            obj = entry.obj
            if getattr(obj, "data", None) is None and (
                    entry.hit is not None or (entry.future is not None and entry.future.done())):
                return 0
            return max(0, int(obj.resource.size or 0))

        def pending_bytes():
            """
            기다리는 묶음이 쓴 바이트 (캐시가 답한 것은 빼고)

            Returns:
                int: 바이트
            """
            return sum(0 if o.reused else int(o.resource.size or 0) for o in batch)

        def held_bytes():
            """
            읽었지만 아직 검사하지 않은 모든 바이트

            Returns:
                int: 목록이 내려받은 바이트와 미리 읽기가 든 바이트의 합
            """
            # 목록이 내려받은 것과 미리 읽기(끝난 것은 그 바이트, 진행 중인 것은 어림값)를 한 한도로 묶는다
            listing = sum(len(e.obj.data) for e in listed
                          if e.future is None and getattr(e.obj, "data", None) is not None)
            return listing + (reader.held() if reader is not None else 0)

        def capacity():
            """
            모두 합쳐 들고 있을 수 있는 바이트: 바이트 예산이 남긴 만큼 안의 미리 읽기 한도

            Returns:
                int: 바이트
            """
            left = bytes_left() if bytes_left is not None else None
            return SCAN_PREFETCH_MAX_BYTES if left is None else min(SCAN_PREFETCH_MAX_BYTES, left - pending_bytes())

        def start_reads():
            """2. 미리 읽기: 창(SCAN_PREFETCH_WINDOW)과 요청·바이트 예산 안에서 내려받기를 시작한다"""
            room = capacity() - held_bytes()
            limit = int(getattr(parts[0], "max_object_bytes", 0) or 0)
            for entry in listed:
                obj = entry.obj
                if (entry.future is not None or entry.hit is not None
                        or getattr(obj, "data", None) is not None or getattr(obj, "loader", None) is None):
                    continue
                known = max(0, int(obj.resource.size or 0))
                # 목록이 크기를 주지 않았으면 객체 한도만큼 크다고 잡는다
                size = known or limit
                # 예산 끝에서는 순차 스캔처럼 주인이 순서대로 읽는다: 남은 요청·바이트가 덮는 것만 미리 읽는다
                # (크기를 모르는 것은 혼자일 때만)
                if (len(reader.reads) >= SCAN_PREFETCH_WINDOW
                        or (budget is not None and budget.limit - budget.used <= len(reader.reads))
                        or (size > room and (known or held_bytes() > 0))):
                    return
                entry.future = reader.submit(obj, size)
                room -= size

        def row_key(entry):
            """
            캐시 행의 키

            Args:
                entry: 목록에서 읽은 객체 (_Listed)

            Returns:
                tuple | None: (루트 ID, 대상, 판), 캐시할 수 없으면 None
            """
            resource = entry.obj.resource
            # S3 GET은 앞의 LIST보다 새 판을 볼 수 있다: 행은 실제로 읽은 판을 적는다
            if entry.key is None or not resource.revision:
                return None
            return (entry.key[0], _cache_subject(resource), resource.revision)

        def count_skip(skip):
            """
            형식 건너뛰기를 요약에 센다

            Args:
                skip: MEDIA_FORMAT(래스터 이미지) 또는 UNSUPPORTED_FORMAT
            """
            if skip == "MEDIA_FORMAT":
                summary.skipped_media += 1
            else:
                summary.skipped_unsupported += 1

        def note_reason(reason):
            """
            추출이 불완전했던 사유를 요약에 센다

            Args:
                reason: 추출 사유 코드 (비어 있으면 세지 않는다)
            """
            if reason:
                summary.extraction_reasons[reason] = summary.extraction_reasons.get(reason, 0) + 1

        artifact_engine = None

        def inspect_ranges(entry):
            """
            3''. 크기 상한을 넘은 큰 객체: 앞부분이 글이면 범위 요청 조각을 받는 대로 탐지 엔진의 조각 검사(chunk_scan)에 넘겨 끝까지
            본다(통째로 메모리에 두지 않는다). 글이 아니면(압축·UTF-16·바이너리 — 통째로 받는 추출 길의 한도를 넘는다) 받지 않고
            크기 초과로 센다

            Args:
                entry: 목록에서 읽은 객체 (ranges가 있다)

            Returns:
                Outcome: 검사 결과(글이 아니면 덜 검사 INPUT_LIMIT, 실패로 세지 않는다)
            """
            obj = entry.obj
            resource, ranges = obj.resource, obj.ranges
            started = time.monotonic()
            head = ranges.head()
            summary.timings["download_seconds"] += time.monotonic() - started
            if (content_kind(head, PurePosixPath(resource.location).suffix.lower()) != "text"
                    or head.startswith((b"\xff\xfe", b"\xfe\xff")) or b"\x00" in head):
                ranges.too_large()
                note_reason("INPUT_LIMIT")
                return Outcome(resource, complete=False, gap="INPUT_LIMIT", counted=True)
            started = time.monotonic()
            scan = engine.chunk_scan(resource, verify=verify, verify_config=verify_config)
            for data in ranges.chunks():
                scan.feed(data)
                if not scan.remaining:
                    break
            detections = scan.finish(total=ranges.size)
            summary.timings["engine_seconds"] += time.monotonic() - started
            complete = getattr(detections, "complete", True)
            for reason in sorted(getattr(detections, "reasons", ())):
                note_reason(reason)
            key = row_key(entry)
            row = ({"key": key, "detections": detections, "reasons": {}, "fmt": "text"}
                   if complete and key and not (verifying and detections) else None)
            return Outcome(resource, complete=complete, gap=None if complete else "INPUT_LIMIT", detections=detections,
                           row=row, counted=not complete)

        def inspect_artifact(entry):
            """
            3'. 배포물: 흘려 읽어 묶음마다 탐지(배포물은 늘 Rust 엔진 — 모듈이 없으면 Python으로 내려간다)

            Args:
                entry: 목록에서 읽은 배포물 객체 (open_stream이 있다)

            Returns:
                Outcome: 검사 결과. 임시 디스크가 모자라거나 받지 못하면 skip=UNREADABLE(다음 실행에서 다시), 마무리 시각에
                    걸려 자리를 남겼으면 resuming, 앞 실행의 자리부터 끝까지 읽었으면 resumed
            """
            nonlocal incomplete, artifact_engine
            obj = entry.obj
            resource = obj.resource
            if artifact_engine is None:
                artifact_engine = rust_engine(engine)
            # 배포한 앱은 받은 누구나 꺼낼 수 있다: 배포물은 공개 노출로 본다. 단 수집기가 공개 범위를 적은 것(GitHub Actions
            # 산출물 — 그 저장소 권한이 있어야 받는다)은 그대로 둔다: 비공개 저장소의 산출물이 '공개'로 보였다
            resource.metadata.setdefault("exposure", "public")
            cursor = tuple(getattr(obj, "artifact_cursor", (0, 0)))
            remember = getattr(obj, "remember_cursor", None)
            try:
                with obj.open_stream() as stream:
                    scanned = scan_artifact(artifact_engine, stream, resource, verify=verify,
                                            verify_config=verify_config, cursor=cursor, deadline=deadline,
                                            progress=step, processes=self.artifact_processes, limits=self.artifact_limits)
            except ArtifactSizeLimitError:
                note_reason("ARTIFACT_SIZE_LIMIT")
                incomplete += 1
                return Outcome(resource, complete=False, skip="UNREADABLE")
            except ArtifactDiskSpaceError:
                logger.warning("inspect_artifact: ARTIFACT_DISK_SPACE", exc_info=True, extra=STACK_ONLY)
                note_reason("ARTIFACT_DISK_SPACE")
                incomplete += 1
                return Outcome(resource, complete=False, skip="UNREADABLE")
            except Exception as exc:
                # 여기서 찾은 것은 저장하지 못하므로 자리도 남기지 않는다(다음 실행이 앞 자리부터 다시 읽어 빠지는 것이 없다)
                if run_stop(exc):
                    raise
                logger.warning("inspect_artifact: handled exception", exc_info=True, extra=STACK_ONLY)
                note_reason(exc.code if isinstance(exc, CollectorError) else "ARTIFACT_READ_FAILED")
                incomplete += 1
                return Outcome(resource, complete=False, skip="UNREADABLE")
            summary.timings["extraction_seconds"] += scanned.timings["read_extract_seconds"]
            summary.timings["engine_seconds"] += scanned.timings["engine_seconds"]
            # 자리는 마무리 시각에 걸렸을 때만 남긴다(망가진 배포물은 같은 바이트에서 또 망가지니 자리를 남기지 않는다)
            timed = not scanned.done and "ARTIFACT_TIME_LIMIT" in scanned.reasons
            if remember is not None and (timed or cursor != (0, 0)):
                remember(scanned.cursor if timed else (0, 0))
            for reason in sorted(scanned.reasons):
                note_reason(reason)
            # 앞 실행에서 이어 읽은 결과는 앞부분의 탐지를 담지 않는다: 사라진 노출의 근거가 아니다
            whole = scanned.done and cursor == (0, 0)
            resumed = scanned.done and cursor != (0, 0)
            resuming = timed and remember is not None
            gap = ("ARTIFACT_TIME_LIMIT" if timed else None if (whole or resumed) and not scanned.reasons
                   else min(scanned.reasons) if scanned.reasons else "ARTIFACT_TIME_LIMIT")
            _describe(resource, "artifact", gap or "")
            key = row_key(entry)
            # 끝까지 읽은 배포물은 같은 판이면 다시 읽지 않는다. 남은 사유는 이 바이트에서 고정이라 함께 남긴다
            row = ({"key": key, "detections": scanned.detections, "reasons": {r: 1 for r in scanned.reasons},
                    "fmt": "artifact", "digest": artifact_digest}
                   if whole and key and reusable(scanned, verifying=verifying) else None)
            return Outcome(resource, complete=whole and getattr(obj, "complete", True), gap=gap,
                           detections=scanned.detections, row=row, counted=getattr(obj, "failure_counted", False),
                           resuming=resuming, resumed=resumed)

        def inspect(entry):
            """
            3. 검사: 캐시가 답하거나, 읽고 → 추출 → 탐지 → 다듬기

            Args:
                entry: 목록에서 읽은 객체 (_Listed)

            Returns:
                Outcome: 검사한 객체 하나 (읽지 못했으면 skip=UNREADABLE, 형식을 건너뛰었으면 그 사유)
            """
            nonlocal incomplete
            obj, hit = entry.obj, entry.hit
            resource = obj.resource
            if hit is not None:
                summary.reused += 1
                reason = next(iter(hit["reasons"]), "")
                _describe(resource, hit["format"], reason)
                note_reason(reason)
                # 목록이 이미 내려받은 바이트(정확한 키, 재시도)는 그래도 쓴 것이다
                reused = getattr(obj, "data", None) is None
                if hit["skip"]:
                    count_skip(hit["skip"])
                    return Outcome(resource, skip=hit["skip"], gap=reason or hit["skip"], reused=reused)
                return Outcome(resource, complete=getattr(obj, "complete", True), gap=reason or None, reused=reused,
                               detections=[SanitizedDetection(**item) for item in hit["detections"]],
                               counted=getattr(obj, "failure_counted", False))
            if getattr(obj, "open_stream", None) is not None:
                return inspect_artifact(entry)
            if getattr(obj, "ranges", None) is not None:
                return inspect_ranges(entry)
            started = time.monotonic()
            read = getattr(obj, "read", None)
            changed = False
            if entry.future is not None:
                data = reader.result(entry.future, idle=flush_due)
            elif counted or read is None:
                data = read() if read is not None else obj.data
            else:
                skipped_before = int(getattr(collector, "skipped_objects", 0) or 0)
                failed_before = int(getattr(collector, "failed_objects", 0) or 0)
                data = read()
                changed = (int(getattr(collector, "skipped_objects", 0) or 0) != skipped_before
                           or int(getattr(collector, "failed_objects", 0) or 0) != failed_before)
            summary.timings["download_seconds"] += time.monotonic() - started
            if data is None and getattr(obj, "ranges", None) is not None:
                # 목록이 크기를 주지 않아 받다가 크기 상한을 넘은 것을 안 수집기(GitLab 트리 등): 조각 검사로
                return inspect_ranges(entry)
            if data is None:
                if not (counted or changed or getattr(obj, "failure_counted", False)):
                    incomplete += 1
                return Outcome(resource, complete=False, skip="UNREADABLE")
            started = time.monotonic()
            extracted = extract(data, filename=resource.location, limits=self.extraction_limits, progress=step)
            summary.timings["extraction_seconds"] += time.monotonic() - started
            if extracted.format != "text" or not extracted.complete:
                resource.metadata["document_format"] = extracted.format
                resource.metadata["document_extraction_status"] = extracted.reason or "COMPLETE"
            note_reason(extracted.reason)
            # 캐시 행이 남기는 사유는 언제나 빈틈이다: 불완전하고, 이 바이트에서는 고정이다
            reasons = {extracted.reason: 1} if extracted.reason and not extracted.complete else {}
            if not extracted.data and not extracted.complete and extracted.reason not in _LIMIT_REASONS:
                # Preserve filename-only evidence without pretending that binary
                # keystore contents were inspected or an actual credential verified.
                path_evidence = engine.scan(DetectorInput(b"", resource, verify=False))
                if path_evidence:
                    return Outcome(resource, complete=False,
                        gap=extracted.reason or "UNSUPPORTED_FORMAT", detections=path_evidence)
                # 명시적 건너뛰기는 앞선 노출을 그대로 두고 없음을 증명하지 않는다. 같은 바이트는 같게 건너뛰므로
                # 건너뛰기 자체를 다시 쓴다
                skip = "MEDIA_FORMAT" if extracted.format == "image" else "UNSUPPORTED_FORMAT"
                count_skip(skip)
                key = row_key(entry)
                # 실시간 검증 실행은 깨끗한 행만 쓰고 건너뛰기는 쓰지 않는다
                row = ({"key": key, "detections": [], "reasons": reasons, "fmt": extracted.format}
                       if key and not verifying else None)
                return Outcome(resource, skip=skip, gap=extracted.reason or skip, row=row)
            started = time.monotonic()
            detections = engine.scan_all(DetectorInput(extracted.data, resource, verify=verify,
                verify_config=verify_config, segments=extracted.segments))
            summary.timings["engine_seconds"] += time.monotonic() - started
            # 탐지가 덜 끝난 사유도 실행에 남긴다(남기지 않으면 실패 수만 보이고 사유가 없다)
            if not getattr(detections, "complete", True):
                for reason in sorted(getattr(detections, "reasons", ())):
                    note_reason(reason)
            elif FORMAT_MISMATCH in getattr(detections, "reasons", ()):
                # 한 문서로 읽히지 않는 JSON: 덜 검사가 아니라(완료로 캐시) 알리기만 한다
                note_reason(FORMAT_MISMATCH)
            # SaaS·클라우드 맥락 읽기는 fenced 쓰기 밖에 둔다. 저장 전에 완전성과 판을 무효로 만들 수 있다
            if refiner := getattr(obj, "refine_detections", None):
                started = time.monotonic()
                detections = refiner(detections)
                summary.timings["download_seconds"] += time.monotonic() - started
            retry = not extracted.complete and extracted.reason in RETRYABLE_EXTRACTION_REASONS
            gap = extracted.reason if not extracted.complete and not retry else None
            complete = getattr(obj, "complete", True) and getattr(detections, "complete", True) and not retry
            if not extracted.data and any(d.material_kind == 'FILE_CANDIDATE' for d in detections):
                complete = False
                gap = gap or 'UNSUPPORTED_FORMAT'
            key = row_key(entry)
            row = None
            if (complete and key and not (verifying and detections)
                    and extracted.reason not in _PARSER_CRASHES):
                row = {"key": key, "detections": detections, "reasons": reasons, "fmt": extracted.format}
            # 다듬은 뒤에 읽는다: 자기의 부분 다듬기를 센 SaaS·클라우드는 여기서 알린다
            return Outcome(resource, complete=complete, gap=gap, detections=detections,
                           row=row, counted=getattr(obj, "failure_counted", False))

        def account(outcome):
            """
            저장한 객체 하나를 요약에 센다

            Args:
                outcome: 저장을 마친 검사 결과 (건너뛴 것은 세지 않는다)
            """
            nonlocal incomplete
            if outcome.skip is not None:
                return
            result = outcome.result
            summary.objects += 1
            summary.timings["persistence_seconds"] += result.timings["persistence_seconds"]
            if not outcome.complete and not outcome.counted and not (outcome.resuming or outcome.resumed):
                incomplete += 1
            if outcome.gap:
                summary.partially_inspected += 1
            summary.detections += result.detections
            summary.exposure_ids.update(result.exposure_ids)
            finding_ids.update(finding.id for finding in result.findings)

        def write_together(repo, orchestrator, outcomes):
            """
            4-1. 묶음(fenced 트랜잭션 하나) 쓰기: 캐시 쓰기는 문장 하나로, 노출 맞추기는 위치들을 한 번에 읽고 목록
            순서대로 맞춘다. 객체마다 DB 왕복을 두 번씩 하지 않을 뿐 남는 행은 하나씩 쓸 때와 같다(트랜잭션 하나라
            실패하면 묶음 전체가 남지 않는 것도 같다). 객체 자신의 효과는 commit_objects가 이미 적용했다

            Args:
                repo: 묶음 트랜잭션에 묶인 저장소
                orchestrator: 그 저장소를 쓰는 스캔 조율
                outcomes: 호출한 쪽이 받아들인 검사 결과(목록 순서)
            """
            for policy_digest in (digest, artifact_digest):
                entries = [(*o.row["key"], o.row["detections"], o.skip, o.row["reasons"], o.row["fmt"])
                           for o in outcomes if o.row is not None and o.row.get("digest", digest) == policy_digest]
                if entries:
                    ScanStore(repo).cache_many(source_connection_id, entries, policy_digest)
            if reconcile_objects:
                # 일부만 검사한 객체는 일치가 사라졌다는 증거가 절대 아니다
                orchestrator.reconcile_resources(
                    source_connection_id,
                    [(o.resource, o.result.exposure_ids, o.complete and o.gap is None)
                     for o in outcomes if o.skip is None],
                    scan_id=scan_id, scan_started_at=started_at)

        def commit(outcomes):
            """
            4. 쓰기: 검사 결과를 목록 순서대로 하나의 fenced 쓰기 트랜잭션에 저장한다

            Args:
                outcomes: 목록 순서대로의 검사 결과 (호출한 쪽 예산이 받아들이지 않은 나머지는 하나씩 다시 저장한다)
            """
            # 리스 행을 쥔 동안에는 SaaS·클라우드 I/O나 탐지 작업을 하지 않는다. 딸린 쓰기와 진행 상황은 모두 그 fenced
            # 트랜잭션을 함께 쓴다
            scanned = [o for o in outcomes if o.skip is None]
            if not (commit_objects or scanned or object_skipped or any(o.row for o in outcomes)):
                return
            if scanned and before_write is not None:
                before_write()
            count = len(outcomes)
            with write_context() if write_context else nullcontext(self.orchestrator.repo) as repo:
                orchestrator = self.orchestrator.using(repo)
                for o in scanned:
                    if o.result is None:
                        o.result = orchestrator.scan_resource(
                            b"", o.resource, source_connection_id=source_connection_id, scan_id=scan_id,
                            verify=verify, verify_config=verify_config, detections=o.detections,
                            scan_started_at=started_at)
                if commit_objects is not None:
                    count = commit_objects(repo, outcomes)
                bound = store if repo is self.orchestrator.repo else None
                if bound is None and commit_objects is not None and count > 1:
                    write_together(repo, orchestrator, outcomes[:count])
                else:
                    for o in outcomes[:count]:
                        if o.row is not None:
                            bound = bound or ScanStore(repo)
                            bound.cache(source_connection_id, *o.row["key"], o.row.get("digest", digest), o.row["detections"],
                                        skip=o.skip, reasons=o.row["reasons"], fmt=o.row["fmt"])
                        if o.skip is None:
                            if reconcile_objects:
                                # 일부만 검사한 객체는 일치가 사라졌다는 증거가 절대 아니다
                                orchestrator.reconcile_resource(
                                    source_connection_id, o.resource, o.result.exposure_ids,
                                    complete=o.complete and o.gap is None, scan_id=scan_id,
                                    scan_started_at=started_at,
                                )
                            if commit_objects is None and object_committed is not None:
                                object_committed(repo, o.resource, o.result, o.complete)
                        elif commit_objects is None and object_skipped is not None:
                            object_skipped(repo, o.resource, o.skip)
            for o in outcomes[:count]:
                account(o)
            for o in outcomes[count:]:
                commit([o])

        def flush_batch():
            """기다리는 깨끗한 객체 묶음을 지금 저장한다"""
            nonlocal batch
            pending, batch = batch, []
            if pending:
                commit(pending)

        def flush_due():
            """묶음이 SCAN_BATCH_SECONDS보다 오래 기다렸으면 저장한다"""
            if batch and time.monotonic() - batch_started >= BATCH_SECONDS:
                flush_batch()

        def step():
            """추출의 진행 확인"""
            # 느린 객체를 파싱하는 동안 오래된 묶음은 지금 저장하고, 주인을 기다리는 읽기 스레드에 답한다
            flush_due()
            if reader is not None:
                reader.calls.pump()
            progress()

        try:
            while True:
                if not listed_all and len(listed) <= lookahead // 2:
                    list_ahead()
                if reader is not None:
                    start_reads()
                if not listed:
                    break
                entry = listed.popleft()
                flush_due()
                left = bytes_left() if bytes_left is not None else None
                if left is not None and pending_bytes() + cost(entry) > left:
                    # 들어가는 것을 먼저 저장한다. 남은 바이트 예산이 받을 수 없는 객체는 읽기 전에 실행을 멈추고, 다음
                    # 실행이 거기서 이어 간다
                    flush_batch()
                    if cost(entry) > bytes_left():
                        raise CollectorError("BUDGET_BYTES")
                outcome = inspect(entry)
                # 묶어도 낡은 깨끗한 읽기가 다른 실행이 방금 기록한 노출을 끝내지 못한다: 한 루트의 태스크는 동시에 돌지
                # 않으므로(루트마다의 잠금 키) 묶은 읽기와 그 저장 사이에 이 루트를 쓰는 이벤트 실행이 없다
                if (batchable is not None and commit_objects is not None and outcome.complete
                        and outcome.skip != "UNREADABLE" and not outcome.detections
                        and batchable(outcome.resource)):
                    if not batch:
                        batch_started = time.monotonic()
                    batch.append(outcome)
                    if len(batch) >= BATCH_OBJECTS:
                        flush_batch()
                else:
                    flush_batch()
                    commit([outcome])
                if outcome.resuming:
                    # 마무리 시각에 걸린 배포물: 찾은 것과 이어 읽을 자리를 저장했으니 여기서 멈춘다(남은 것은 다음 실행이 잇는다)
                    summary.stopped_reason, summary.left_listed = "BUDGET_SECONDS", len(listed)
                    break
                if reader is not None:
                    reader.calls.pump()
            flush_batch()
            if listing_error is not None:
                raise listing_error
        except BaseException:
            # 멈추기 전에 검사한 객체는 하나씩 저장할 때처럼 먼저 저장한다. 잃은 리스나 취소는 이 쓰기도 거절한다.
            # 그 저장이 무엇을 만나든 호출한 쪽은 실행을 끝낸 멈춤을 본다
            with suppress(Exception):
                flush_batch()
            raise
        finally:
            if reader is not None:
                reader.close()
            if close := getattr(iterator, "close", None):
                close()
        summary.findings = len(finding_ids)
        summary.objects_failed = incomplete + int(getattr(collector, "failed_objects", 0) or 0)
        return summary
