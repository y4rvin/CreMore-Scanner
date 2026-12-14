"""
배포물(앱 빌드 산출물) 흘려 읽기: 크기와 상관없이 끝까지, 메모리는 일정하게

1. 배포물을 seek 가능한 파일 객체로 받는다(로컬 파일·Range 읽개·임시 파일)
2. ZIP 꼴(APK·AAB·IPA·zip)·tar·gzip·bzip2·xz는 항목을 하나씩 흘려 풀고, 안의 압축은 깊이 상한까지 같은 방식으로 다시 읽는다
3. 끝 항목은 창(4 MiB, 앞 창 끝 16 KiB 겹침)으로 읽는다. 글자 파일은 그대로, 그 밖은 출력 가능한 ASCII·UTF-16LE 구간(8자 이상).
   구조를 확실히 읽은 미디어(artifact_media_engine)는 본문 자리만 넘기고 나머지를 같은 규칙으로 읽는다
4. 꺼낸 글은 구간(바이너리는 256 KiB 이하, 구간 경계는 문자열 사이)으로 나눠 묶음(8 MiB)으로 내준다.
   구간마다 항목 경로, 원래 오프셋 표(글 위치 → 항목 안 오프셋), 줄 번호 시작이 있다
5. 묶음마다 다음 실행이 이어 읽을 커서(끝 항목 번호, 항목 안 오프셋)가 있다

탐지 규칙·엔진은 여기서 부르지 않는다(호출한 쪽이 묶음마다 기존 엔진을 부른다).
"""

from __future__ import annotations

import bz2
import gzip
import hashlib
import io
import json
import lzma
import os
import shutil
import tarfile
import tempfile
import time
import zipfile
import zlib
from array import array
from bisect import bisect_right
from collections import deque
from dataclasses import asdict, dataclass, field, replace
from functools import cache

from cremore.engine.extraction import artifact_media_engine as artifact_media
from cremore.engine.extraction.extraction_contract_engine import _BYTE_CLASSES

try:  # 문자열 꺼내기의 Rust 판(없으면 같은 결과의 Python 판)
    from cremore_scan import printable_runs as _native_runs
except ImportError:  # 모듈이 없거나 그 함수가 없는 옛 판
    _native_runs = None
try:  # 바이너리 창 하나를 구간 묶음까지 Rust에서(Python 잠금을 풀고 돈다)
    from cremore_scan import window_segments as _native_window
except ImportError:
    _native_window = None
try:  # LZ4·zstd 풀기는 Rust 모듈만(없으면 지금처럼 풀지 않고 바이너리 규칙으로 읽어 불완전으로 둔다)
    from cremore_scan import Unpacker as _NativeUnpacker
    from cremore_scan import lz4_block as _native_lz4_block
except ImportError:
    _NativeUnpacker = _native_lz4_block = None

GIB = 1 << 30
_ZIP = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
_IL2CPP = b"\xaf\x1b\xb1\xfa"
_PAK = b"\xe1\x12\x6f\x5a"
# 풀지 않는 압축(7z·RAR·zstd·LZ4 프레임)과 Unity 번들: 바이너리 규칙으로만 읽고 불완전으로 둔다
_PACKED = (b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07", b"\x28\xb5\x2f\xfd", b"\x04\x22\x4d\x18", b"UnityFS\x00")
_ENCRYPTED = (b"Salted__", b"\x00GITCRYPT\x00")
_MIN_RUN = 8


@dataclass(frozen=True)
class ArtifactLimits:
    """배포물 하나의 입력·압축 해제·ZIP 목록·임시 파일 예산."""

    window_bytes: int = 4 << 20
    overlap_bytes: int = 16 << 10
    segment_bytes: int = 256 << 10
    batch_bytes: int = 8 << 20
    depth: int = 8
    ratio: int = 1000
    ratio_floor: int = GIB
    memory_member_bytes: int = 64 << 20
    max_bytes: int | None = 64 * GIB
    max_input_bytes: int = 64 * GIB
    max_spool_bytes: int = 16 * GIB
    max_zip_entries: int = 250_000
    max_zip_directory_bytes: int = 32 << 20
    disk_reserve_bytes: int = GIB

    def __post_init__(self):
        if (not 0 < self.overlap_bytes < self.window_bytes or
            min(self.segment_bytes, self.batch_bytes, self.depth, self.max_input_bytes,
                self.max_spool_bytes, self.max_zip_entries, self.max_zip_directory_bytes) <= 0):
            raise ValueError("invalid artifact limits")


DEFAULT_LIMITS = ArtifactLimits()


def artifact_policy_digest(base_digest: str, limits: ArtifactLimits) -> str:
    """배포물 전용 한도가 바뀌면 그 결과만 다시 읽고, 일반 문서 캐시는 유지한다."""
    policy = json.dumps(asdict(limits), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256((base_digest + policy).encode("ascii")).hexdigest()


def limits_for(settings) -> ArtifactLimits:
    """설치별 예산. 일반 배포물은 같은 경로와 창 크기로 읽고, 비정상적으로 큰 입력만 멈춘다."""
    maximum = settings.artifact_max_input_bytes
    return replace(DEFAULT_LIMITS, max_bytes=maximum, max_input_bytes=maximum,
                   max_spool_bytes=settings.artifact_max_spool_bytes,
                   max_zip_entries=settings.artifact_max_zip_entries,
                   max_zip_directory_bytes=settings.artifact_max_zip_directory_bytes)


@cache
def download_limits() -> tuple[int, int]:
    """Range를 지원하지 않는 HTTP 다운로드는 ScanService에 오기 전에 임시 파일을 쓴다."""
    from cremore.config import Settings

    settings = Settings()
    return settings.artifact_max_input_bytes, settings.artifact_max_spool_bytes


class ArtifactDiskSpaceError(RuntimeError):
    """임시 디스크 여유가 모자람: 건너뛰지 않고 비운 뒤 다시 시도한다(needed는 더 필요한 바이트)"""

    def __init__(self, needed: int, directory: str):
        super().__init__("ARTIFACT_DISK_SPACE")
        self.needed, self.directory = needed, directory


class ArtifactSizeLimitError(RuntimeError):
    """원본 또는 임시 압축 파일이 설치의 바이트 예산을 넘음."""

    def __init__(self):
        super().__init__("ARTIFACT_SIZE_LIMIT")


@dataclass
class Batch:
    """탐지 엔진에 한 번에 넘길 꺼낸 글"""

    data: bytes
    segments: tuple[tuple[int, int, str], ...]
    # 구간마다 (항목 안 시작 오프셋, 첫 줄 번호 또는 None, 문자열 표(글 위치·원래 위치·걸음) 또는 None)
    maps: tuple[tuple[int, int | None, tuple | None], ...]
    cursor: tuple[int, int]
    reasons: frozenset[str] = frozenset()

    def locate(self, start: int):
        """
        묶음 글 위치를 항목 안 자리로 되돌림

        Args:
            start: 묶음 글 안 위치 (탐지 결과의 start_byte)

        Returns:
            tuple | None: (항목 경로, 항목 안 오프셋, 구간 첫 줄 번호 — 바이너리 구간이면 None), 구간 밖이면 None
        """
        index = bisect_right([s for s, _, _ in self.segments], start) - 1
        if index < 0 or start >= self.segments[index][1]:
            return None
        begin, _, member = self.segments[index]
        base, line, table = self.maps[index]
        relative = start - begin
        if table is None:
            return member, base + relative, line
        texts, raws, steps = table
        at = max(0, bisect_right(texts, relative) - 1)
        return member, raws[at] + (relative - texts[at]) * steps[at], None


@dataclass
class _State:
    limits: ArtifactLimits
    cursor: tuple[int, int]
    temp_dir: str | None
    seq: int = -1
    read: int = 0
    reasons: set = field(default_factory=set)
    parts: list = field(default_factory=list)
    segments: list = field(default_factory=list)
    maps: list = field(default_factory=list)
    size: int = 0
    position: tuple[int, int] = (0, 0)
    root: object = None
    root_path: str | None = None
    pool: tuple | None = None
    deadline: float | None = None
    spool_bytes: int = 0


class _SizeLimit(Exception):
    """배포물의 바이트 상한에 닿음"""


class _TimeLimit(Exception):
    """압축 목록·임시 파일 단계에서도 적용하는 실행 마감 시각."""


def _check_time(state):
    if state.deadline is not None and time.monotonic() > state.deadline:
        raise _TimeLimit


def read_artifact(stream, name: str, *, limits: ArtifactLimits = DEFAULT_LIMITS, cursor=(0, 0), temp_dir=None,
                  pool=None, deadline=None):
    """
    배포물 하나를 끝까지 흘려 읽어 탐지할 글 묶음을 차례로 내줌

    Args:
        stream: seek 가능한 바이너리 파일 객체 (닫는 것은 호출한 쪽)
        name: 배포물 이름 (항목 경로의 첫 마디)
        limits: 한도
        cursor: 이어 읽을 자리 (앞 실행의 마지막 Batch.cursor, 처음이면 (0, 0))
        temp_dir: 큰 안쪽 압축을 받아 둘 임시 폴더 (None이면 설치 기본)
        pool: (submit가 있는 실행기, 동시에 돌 수) — 있으면 큰 바이너리 항목의 창을 나눠 꺼낸다(결과는 같다)

    Returns:
        Iterator[Batch]: 묶음. 크기 상한·깊이·폭탄·풀 수 없는 내용은 묶음의 reasons에 남는다.
            임시 디스크가 모자라면 ArtifactDiskSpaceError
    """
    state = _State(limits, (int(cursor[0]), int(cursor[1])), temp_dir, root=stream, pool=pool, deadline=deadline)
    name_on_disk = getattr(stream, "name", None)
    if pool is not None and isinstance(name_on_disk, str) and os.path.isfile(name_on_disk):
        state.root_path = name_on_disk  # 나눠 받는 쪽이 같은 파일을 스스로 열어 자리로 바로 읽는다
    try:
        yield from _node(state, stream, _safe(name) or "artifact", 0, seekable=True)
    except (_SizeLimit, ArtifactSizeLimitError):
        state.reasons.add("ARTIFACT_SIZE_LIMIT")
    except _TimeLimit:
        state.reasons.add("ARTIFACT_TIME_LIMIT")
    else:
        state.position = (state.seq + 1, 0)
    yield _flush(state)


def _safe(path: str) -> str:
    """제어 문자를 바꾸고 512바이트로 줄인 항목 경로"""
    path = "".join("_" if ord(c) < 32 or c == "\x7f" else c for c in path.replace("\\", "/"))
    raw = path.encode("utf-8")
    return path if len(raw) <= 512 else raw[-512:].decode("utf-8", "ignore")


def _read_full(stream, size: int) -> bytes:
    """size 바이트를 다 읽거나 끝까지(한 번에 덜 주는 스트림도 있다)"""
    data = stream.read(size)
    if not data or len(data) >= size:
        return data or b""
    parts, total = [data], len(data)
    while total < size and (more := stream.read(size - total)):
        parts.append(more)
        total += len(more)
    return b"".join(parts)


def _node(state, stream, path, depth, *, seekable, size=None):
    """항목 하나: 안의 압축이면 펼쳐 다시, 아니면 끝 항목으로"""
    _check_time(state)
    if depth == 0 and seekable:
        position = stream.tell()
        total = stream.seek(0, 2)
        stream.seek(position)
        if total > state.limits.max_input_bytes:
            raise _SizeLimit
    if seekable:
        stream.seek(0)
        head = stream.read(8192)
        stream.seek(0)
    else:
        head = stream.peek(8192)[:8192]
    frame = _FRAMES.get(head[:4]) if _NativeUnpacker is not None else None
    compressed = head.startswith((b"\x1f\x8b", b"BZh", b"\xfd7zXZ\x00")) or frame is not None
    if depth >= state.limits.depth:
        if head.startswith(_ZIP) or compressed:
            state.reasons.add("ARTIFACT_DEPTH_LIMIT")
        yield from _leaf(state, stream, path, head, seekable, size)
        return
    if head.startswith(_ZIP):
        source, spooled = _seekable(state, stream, seekable, size)
        try:
            yield from _zip(state, source, path, depth)
        finally:
            if source is not stream:
                if spooled:
                    state.spool_bytes -= source.seek(0, 2)
                source.close()
    elif compressed:
        counted = _Count(stream)
        if frame is not None:
            opened = _Unpacked(frame, counted, state)
            if opened.unpacker is None and seekable:  # 머리부터 풀지 못함: 지금처럼 바이너리 규칙으로 끝까지(불완전)
                stream.seek(0)
                yield from _leaf(state, stream, path, head, seekable, size)
                return
        else:
            opener = gzip.GzipFile if head.startswith(b"\x1f\x8b") else bz2.BZ2File if head.startswith(b"BZh") else lzma.LZMAFile
            opened = opener(fileobj=counted)
        inner = io.BufferedReader(_Bounded(opened, counted, state), 1 << 20)
        yield from _node(state, inner, path + "!/" + _inner_name(path), depth + 1, seekable=False)
    elif head.startswith(b"UnityFS\x00") and _native_lz4_block is not None:
        fallback = yield from _unity(state, stream, path, depth, seekable, size)
        if fallback is not None:  # 번들 구조를 읽지 못함: 지금처럼 바이너리 규칙으로 끝까지(불완전)
            yield from _leaf(state, fallback[0], path, head, fallback[1], size)
    elif len(head) > 262 and head[257:262] == b"ustar":
        yield from _tar(state, stream, path, depth)
    elif seekable and head.startswith(b"MZ") and _appended_zip(stream):
        # 자체 압축 풀림 설치 파일: 실행 파일 부분은 바이너리로, 붙은 ZIP은 항목으로
        yield from _leaf(state, stream, path, head, True)
        stream.seek(0)
        yield from _zip(state, stream, path, depth)
    else:
        yield from _leaf(state, stream, path, head, seekable, size)


def _appended_zip(stream) -> bool:
    """실행 파일 끝에 ZIP 목록이 붙었는지(zipfile.is_zipfile은 자리를 옮기므로 처음으로 되돌린다)"""
    try:
        return zipfile.is_zipfile(stream)
    finally:
        stream.seek(0)


def _inner_name(path):
    name = path.rsplit("/", 1)[-1]
    for suffix in (".tgz", ".gz", ".bz2", ".xz", ".zst", ".lz4"):
        if name.lower().endswith(suffix):
            return name[: -len(suffix)] + (".tar" if suffix == ".tgz" else "")
    return name + ".data"


def _seekable(state, stream, seekable, size):
    """안쪽 ZIP은 끝의 목록을 먼저 읽어야 한다: 작으면 메모리, 크면 임시 파일"""
    if seekable:
        return stream, False
    if size is not None and size <= state.limits.memory_member_bytes:
        return io.BytesIO(_read_full(stream, size + 1)), False
    remaining = state.limits.max_spool_bytes - state.spool_bytes
    if remaining <= 0:
        raise ArtifactSizeLimitError
    source = spool(stream, size, state.limits.disk_reserve_bytes, state.temp_dir,
                   max_bytes=remaining, deadline=state.deadline)
    state.spool_bytes += source.seek(0, 2)
    source.seek(0)
    return source, True


def spool(stream, size, reserve: int = GIB, directory=None, *, max_bytes: int = 16 * GIB, deadline=None):
    """
    seek할 수 없는 내용을 임시 파일에 받음(닫으면 지워진다)

    Args:
        stream: 읽을 스트림
        size: 크기(모르면 None — 1 GiB마다 여유를 다시 본다)
        reserve: 받은 뒤에도 남길 여유
        directory: 임시 폴더 (None이면 설치 기본)

    Returns:
        BinaryIO: 처음으로 되감은 임시 파일. 여유가 모자라면 ArtifactDiskSpaceError
    """
    directory = directory or tempfile.gettempdir()
    if size is not None and size > max_bytes:
        raise ArtifactSizeLimitError
    free = shutil.disk_usage(directory).free
    if size is not None and free < size + reserve:
        raise ArtifactDiskSpaceError(size + reserve - free, directory)
    handle = tempfile.TemporaryFile(dir=directory)  # noqa: SIM115 — 받은 파일을 호출한 쪽에 넘기고 그쪽이 닫는다
    try:
        written, checked = 0, 0
        while chunk := stream.read(8 << 20):
            if deadline is not None and time.monotonic() > deadline:
                raise _TimeLimit
            if len(chunk) > max_bytes - written:
                raise ArtifactSizeLimitError
            handle.write(chunk)
            written += len(chunk)
            if size is None and written - checked >= GIB:
                checked = written
                free = shutil.disk_usage(directory).free
                if free < reserve:
                    raise ArtifactDiskSpaceError(reserve - free, directory)
        handle.seek(0)
        return handle
    except BaseException:
        handle.close()
        raise


class _Count(io.RawIOBase):
    """압축된 쪽에서 읽은 바이트 수를 센다(압축 폭탄 배율)"""

    def __init__(self, inner):
        self.inner, self.count = inner, 0

    def readable(self):
        return True

    def readinto(self, buffer):
        data = self.inner.read(len(buffer))
        buffer[:len(data)] = data
        self.count += len(data)
        return len(data)


class _Bounded(io.RawIOBase):
    """푼 스트림: 1 GiB를 넘고 압축된 쪽의 배율을 넘으면 멈춘다(ARTIFACT_EXPANSION_RATIO)"""

    def __init__(self, inner, counted, state):
        self.inner, self.counted, self.state, self.out = inner, counted, state, 0

    def readable(self):
        return True

    def readinto(self, buffer):
        count = self.inner.readinto(buffer)
        self.out += count
        limits = self.state.limits
        if self.out > limits.ratio_floor and self.out > max(1, self.counted.count) * limits.ratio:
            self.state.reasons.add("ARTIFACT_EXPANSION_RATIO")
            return 0
        return count


_FRAMES = {b"\x28\xb5\x2f\xfd": "zstd", b"\x04\x22\x4d\x18": "lz4"}


class _Unpacked(io.RawIOBase):
    """LZ4 프레임·zstd를 흘려 푼 스트림(Rust). 풀지 못하면 거기서 끝내고 불완전(ARTIFACT_PACKED_CONTENT)"""

    def __init__(self, kind, source, state):
        self.state, self.pending = state, b""
        try:  # 첫 덩어리를 미리 풀어 본다: 머리부터 풀지 못하면 호출한 쪽이 바이너리 규칙으로 읽는다
            self.unpacker = _NativeUnpacker(kind, source.read)
            self.pending = self.unpacker.read(128 << 10)
        except (ValueError, RuntimeError):  # 고정 코드 오류(패닉도 RuntimeError로 온다)
            state.reasons.add("ARTIFACT_PACKED_CONTENT")
            self.unpacker = None

    def readable(self):
        return True

    def readinto(self, buffer):
        if self.pending:
            count = min(len(buffer), len(self.pending))
            buffer[:count] = self.pending[:count]
            self.pending = self.pending[count:]
            return count
        if self.unpacker is None:
            return 0
        try:
            # 128 KiB(zstd 블록 최대)씩: 망가진 곳 앞 블록까지 받아 읽게(큰 요청은 뒤 블록을 풀다 실패해 앞 것도 잃는다)
            data = self.unpacker.read(min(len(buffer), 128 << 10))
        except (ValueError, RuntimeError):
            # 한계: 망가진 압축은 거기까지 푼 것만 읽는다(남은 압축 바이트는 바이너리 규칙으로 읽지 않는다)
            self.state.reasons.add("ARTIFACT_PACKED_CONTENT")
            self.unpacker = None
            return 0
        buffer[:len(data)] = data
        return len(data)


def _unity(state, stream, path, depth, seekable, size):
    """
    Unity 번들(UnityFS): 칸(LZ4·LZ4HC·압축 없음)을 차례로 풀어 안의 파일마다 항목으로 다시 읽음

    형식은 Unity 공식 문서가 없어 추정이다(명세의 형식별 꺼내기 표). 구조가 어긋나거나 LZMA 칸이 있으면 아무것도 읽지 않고 처음부터 읽을
    스트림을 돌려준다(호출한 쪽이 지금처럼 바이너리 규칙으로 끝까지 읽는다). 64 MiB가 넘는 압축된 번들 항목도 그렇다.

    Returns:
        tuple | None: 읽지 못했으면 (스트림, seek 가능한지), 읽었으면 None
    """
    source = _media_source(state, stream, seekable, size)
    if source is None:
        return stream, seekable  # 아직 아무것도 읽지 않았다
    layout = _unity_layout(source, state.limits)
    source.stream.seek(0)
    if layout is None:
        return source.stream, True
    blocks, nodes, data_at = layout
    data = _UnityData(source.stream, data_at, blocks, state)
    position = 0
    for offset, length, name in nodes:
        if offset < position:
            state.reasons.add("ARTIFACT_PACKED_CONTENT")  # 겹친 파일: 앞으로만 푸는 스트림이라 다시 읽지 못한다
            continue
        _drain(data, offset - position)
        limited = _Limit(data, length)
        yield from _node(state, io.BufferedReader(limited, 1 << 20), _safe(path + "!/" + name), depth + 1,
                         seekable=False, size=length)
        _drain(limited, limited.left)
        position = offset + length
    return None


def _unity_layout(source, limits):
    """UnityFS 머리와 칸 정보: ([(펼친 크기, 압축 크기, 방식)], [(자리, 크기, 이름)] 자리 순, 데이터 시작), 어긋나면 None"""
    head = source.at(0, 4096)
    version, position = int.from_bytes(head[8:12], "big"), 12
    for _ in range(2):  # Unity 판·리비전 글
        end = head.find(b"\x00", position)
        if end < 0:
            return None
        position = end + 1
    if len(head) < position + 20:
        return None
    total, packed, plain, flags = (int.from_bytes(head[at:at + size], "big")
                                   for at, size in ((position, 8), (position + 8, 4), (position + 12, 4), (position + 16, 4)))
    position += 20
    if version >= 7:
        position = (position + 15) & ~15
    info_at, data_at = (source.size - packed, position) if flags & 0x80 else (position, position + packed)
    if flags & 0x200:
        data_at = (data_at + 15) & ~15
    if total > source.size or not 0 <= info_at <= source.size - packed or max(packed, plain) > limits.memory_member_bytes:
        return None
    raw = source.at(info_at, packed)
    info = _unity_block(raw, plain, flags & 0x3F)
    if info is None or len(info) < 24:
        return None
    count = int.from_bytes(info[16:20], "big", signed=True)
    at = 20
    if count < 0 or at + count * 10 + 4 > len(info):
        return None
    blocks = []
    for _ in range(count):
        blocks.append((int.from_bytes(info[at:at + 4], "big"), int.from_bytes(info[at + 4:at + 8], "big"),
                       int.from_bytes(info[at + 8:at + 10], "big") & 0x3F))
        at += 10
    if any(method not in (0, 2, 3) or plain_size > limits.memory_member_bytes for plain_size, _, method in blocks):
        return None  # LZMA 칸·모르는 방식
    if data_at + sum(size for _, size, _ in blocks) > source.size:
        return None
    count = int.from_bytes(info[at:at + 4], "big", signed=True)
    at += 4
    nodes, data_size = [], sum(size for size, _, _ in blocks)
    for _ in range(max(0, count)):
        end = info.find(b"\x00", at + 20)
        if end < 0:
            return None
        offset, length = int.from_bytes(info[at:at + 8], "big", signed=True), int.from_bytes(info[at + 8:at + 16], "big",
                                                                                              signed=True)
        if offset < 0 or length < 0 or offset + length > data_size:
            return None
        nodes.append((offset, length, info[at + 20:end].decode("utf-8", "replace")))
        at = end + 1
    return blocks, sorted(nodes), data_at


def _unity_block(raw, size, method):
    """칸 하나를 풀기: 0 그대로, 2·3 LZ4(LZ4HC도 같은 블록 형식), 그 밖·실패는 None"""
    if method == 0:
        return raw if len(raw) == size else None
    if method in (2, 3):
        try:
            return _native_lz4_block(raw, size)
        except (ValueError, RuntimeError):
            return None
    return None


class _UnityData(io.RawIOBase):
    """번들의 데이터 칸들을 차례로 푼 스트림(압축 폭탄 규칙은 다른 압축과 같다)"""

    def __init__(self, stream, start, blocks, state):
        self.stream, self.blocks, self.state = stream, iter(blocks), state
        self.buffer, self.used, self.made = memoryview(b""), 0, 0
        stream.seek(start)

    def readable(self):
        return True

    def readinto(self, buffer):
        limits = self.state.limits
        while not self.buffer:
            block = next(self.blocks, None)
            if block is None:
                return 0
            size, packed, method = block
            raw = _read_full(self.stream, packed)
            if len(raw) < packed:
                raise EOFError("UnityFS")
            data = _unity_block(raw, size, method)
            if data is None:
                self.state.reasons.add("ARTIFACT_PACKED_CONTENT")
                self.blocks = iter(())
                return 0
            self.used, self.made = self.used + packed, self.made + size
            if self.made > limits.ratio_floor and self.made > max(1, self.used) * limits.ratio:
                self.state.reasons.add("ARTIFACT_EXPANSION_RATIO")
                self.blocks = iter(())
                return 0
            self.buffer = memoryview(data)
        count = min(len(buffer), len(self.buffer))
        buffer[:count] = self.buffer[:count]
        self.buffer = self.buffer[count:]
        return count


class _Limit(io.RawIOBase):
    """앞으로만 읽는 스트림에서 정해진 바이트 수까지만"""

    def __init__(self, inner, size):
        self.inner, self.left = inner, size

    def readable(self):
        return True

    def readinto(self, buffer):
        if self.left <= 0:
            return 0
        count = self.inner.readinto(memoryview(buffer)[:min(len(buffer), self.left)])
        self.left -= count
        return count


def _drain(stream, count):
    """앞으로만 읽는 스트림에서 count 바이트를 읽어 버림"""
    while count > 0 and (data := stream.read(min(count, 1 << 20))):
        count -= len(data)


class _Raw(io.RawIOBase):
    """읽기만 하는 스트림(ZipExtFile·tar 항목)을 peek 가능한 버퍼 아래에 두는 감싸개"""

    def __init__(self, inner):
        self.inner = inner

    def readable(self):
        return True

    def readinto(self, buffer):
        data = self.inner.read(len(buffer))
        buffer[:len(data)] = data
        return len(data)


class _View(io.RawIOBase):
    """원본 파일 안 [start, start+size) 구간의 seek 가능한 보기(저장만 된 ZIP 항목), origin은 맨 바깥 파일 안 시작"""

    def __init__(self, base, start, size, origin=None):
        self.base, self.start, self.size, self.pos, self.origin = base, start, size, 0, origin

    def readable(self):
        return True

    def seekable(self):
        return True

    def seek(self, offset, whence=0):
        target = offset if whence == 0 else self.pos + offset if whence == 1 else self.size + offset
        self.pos = max(0, min(self.size, target))
        return self.pos

    def tell(self):
        return self.pos

    def readinto(self, buffer):
        count = min(len(buffer), self.size - self.pos)
        if count <= 0:
            return 0
        self.base.seek(self.start + self.pos)
        data = self.base.read(count)
        buffer[:len(data)] = data
        self.pos += len(data)
        return len(data)


def _zip_index_allowed(state, stream):
    """zipfile이 목록 전체를 할당하기 전에 중앙 디렉터리 크기와 항목 수를 검사한다."""
    position = stream.tell()
    try:
        endrec = zipfile._EndRecData(stream)
        if endrec is None:
            raise zipfile.BadZipFile("Missing ZIP central directory")
        directory_bytes = endrec[zipfile._ECD_SIZE]
        start = endrec[zipfile._ECD_LOCATION] - directory_bytes
        if directory_bytes < 0 or start < 0:
            raise zipfile.BadZipFile("Invalid ZIP central directory")
        if directory_bytes > state.limits.max_zip_directory_bytes:
            return False
        if endrec[zipfile._ECD_ENTRIES_TOTAL] > state.limits.max_zip_entries:
            return False
        # 중앙 디렉터리 항목 하나는 최소 46바이트다. 작은 디렉터리는 수를 더 셀 필요가 없다.
        if directory_bytes <= state.limits.max_zip_entries * 46:
            return True
        stream.seek(start)
        remaining, entries = directory_bytes, 0
        while remaining:
            _check_time(state)
            header = stream.read(46)
            if len(header) != 46 or header[:4] != b"PK\x01\x02":
                raise zipfile.BadZipFile("Invalid ZIP central directory member")
            extra = sum(int.from_bytes(header[offset:offset + 2], "little") for offset in (28, 30, 32))
            if extra > remaining - 46:
                raise zipfile.BadZipFile("Invalid ZIP central directory member length")
            stream.seek(extra, 1)
            remaining -= 46 + extra
            entries += 1
            if entries > state.limits.max_zip_entries:
                return False
        return True
    finally:
        stream.seek(position)


def _zip(state, stream, path, depth):
    if not _zip_index_allowed(state, stream):
        state.reasons.add("ARTIFACT_ZIP_INDEX_LIMIT")
        return
    with zipfile.ZipFile(stream) as archive:
        for info in sorted(archive.infolist(), key=lambda row: row.header_offset):
            _check_time(state)
            if info.is_dir():
                continue
            member = _safe(path + "!/" + info.filename)
            if info.flag_bits & 1:
                state.reasons.add("ENCRYPTED_DOCUMENT")
                continue
            if info.file_size > state.limits.ratio_floor and info.file_size > max(1, info.compress_size) * state.limits.ratio:
                state.reasons.add("ARTIFACT_EXPANSION_RATIO")
                continue
            view = _stored_view(stream, info, _origin(state, stream)) if info.compress_type == zipfile.ZIP_STORED else None
            if view is not None:
                # 저장만 된 항목(APK 안 .so·.arsc, 안쪽 APK)은 원본의 구간 보기로 seek할 수 있다
                yield from _node(state, view, member, depth + 1, seekable=True, size=info.file_size)
                continue
            with archive.open(info) as inner:
                yield from _node(state, io.BufferedReader(_Raw(inner), 1 << 20), member, depth + 1,
                                 seekable=False, size=info.file_size)


def _origin(state, stream):
    """스트림이 맨 바깥 파일의 어느 자리부터인지(맨 바깥이면 0, 저장만 된 항목의 보기면 그 시작), 모르면 None"""
    return 0 if stream is state.root else getattr(stream, "origin", None) if isinstance(stream, _View) else None


def _stored_view(stream, info, origin=None):
    """저장만 된 ZIP 항목의 원본 구간(지역 머리 다음부터), 머리가 맞지 않으면 None"""
    # 앞에 다른 내용이 붙은 ZIP(자체 압축 풀림)도 zipfile이 header_offset을 파일 안 위치로 맞춰 둔다
    offset = info.header_offset
    stream.seek(offset)
    header = stream.read(30)
    if len(header) != 30 or header[:4] != b"PK\x03\x04":
        return None
    start = offset + 30 + int.from_bytes(header[26:28], "little") + int.from_bytes(header[28:30], "little")
    return _View(stream, start, info.file_size, None if origin is None else origin + start)


def _tar(state, stream, path, depth):
    with tarfile.open(fileobj=stream, mode="r|") as archive:
        for entry in archive:
            _check_time(state)
            if not entry.isfile():
                continue
            inner = archive.extractfile(entry)
            if inner is not None:
                yield from _node(state, io.BufferedReader(_Raw(inner), 1 << 20), _safe(path + "!/" + entry.name),
                                 depth + 1, seekable=False, size=entry.size)


def _leaf(state, stream, path, head, seekable, size=None):
    """끝 항목 하나를 창으로 읽어 글로 꺼냄(미디어는 본문 자리를 넘긴다)"""
    state.seq += 1
    seq = state.seq
    if seq < state.cursor[0]:
        return  # 앞 실행이 다 읽은 항목
    skip = state.cursor[1] if seq == state.cursor[0] else 0
    if head.startswith(_PACKED):
        state.reasons.add("ARTIFACT_PACKED_CONTENT")
    text = b"\0" not in head and _utf8_prefix(head)
    media = None if text else artifact_media.kind(head)
    if media is not None and (source := _media_source(state, stream, seekable, size)) is not None:
        found = artifact_media.body_ranges(media, source)
        source.stream.seek(0)
        if found is not None:
            yield from _media(state, source.stream, path, seq, skip, found, source.size)
            return
        stream, seekable = source.stream, True  # 구조를 확실히 읽지 못한 미디어: 처음부터 끝까지 바이너리 규칙
    if head.startswith(_IL2CPP):
        stream = _il2cpp(state, stream, path)
    elif state.pool is not None and seekable and not text:
        total = stream.seek(0, 2)
        stream.seek(0)
        if total >= state.limits.window_bytes:
            yield from _parallel(state, stream, path, seq, skip, total)
            stream = None
    if stream is not None:
        yield from _windows(state, stream, path, seq, skip, text)
    state.position = (seq + 1, 0)
    if state.size >= state.limits.batch_bytes:
        yield _flush(state)


def _windows(state, stream, path, seq, skip, text=False, begin=None, length=None):
    """
    창(앞 창 끝을 겹쳐)으로 읽어 글을 꺼냄

    begin이 없으면 지금 자리부터 끝까지(이어 읽기는 창 시작이 커서 뒤인 창부터), 있으면 [begin, begin+length) 구간만
    (커서 뒤 바이트가 하나라도 든 창부터 — 미디어의 읽는 구간)
    """
    limits = state.limits
    offset, line, carry, left = begin or 0, 1, b"", length
    while True:
        _check_time(state)
        want = limits.window_bytes - len(carry)
        chunk = _read_full(stream, want if left is None else min(want, left))
        window = carry + chunk
        if not chunk and not carry:
            break
        state.read += len(chunk)
        if limits.max_bytes is not None and state.read > limits.max_bytes:
            raise _SizeLimit
        if left is not None:
            left -= len(chunk)
        last = len(window) < limits.window_bytes or left == 0
        if (offset >= skip or last) if begin is None else offset + len(window) > skip:
            if last and begin is None and _PAK in window[-256:]:
                state.reasons.add("ARTIFACT_PACKED_CONTENT")  # Unreal pak: 압축·암호화 항목은 글자로 보이지 않는다
            if text:
                if any(marker in window for marker in _ENCRYPTED):
                    state.reasons.add("ENCRYPTED_DOCUMENT")
                _add(state, window, path, offset, line, None)
            else:
                _binary(state, window, path, offset)
        if last:
            break
        keep = limits.overlap_bytes
        if text:
            line += window.count(b"\n", 0, len(window) - keep)
        offset += len(window) - keep
        carry = window[-keep:]
        state.position = (seq, offset)
        if state.size >= limits.batch_bytes:
            yield _flush(state)


_GROUP = 4  # 나눠 꺼낼 때 한 일감의 창 수(일감마다 드는 프로세스 사이 주고받기를 줄인다)


def _parallel(state, stream, path, seq, skip, size):
    """
    `_windows`(처음부터 끝까지, 바이너리)와 같은 창·같은 결과를 실행기에 나눠 꺼냄

    창 k의 자리는 k × (창 - 겹침), 길이는 min(창, 크기 - 자리), 창보다 짧은 창이 마지막이다(크기가 딱 맞으면 겹친 끝만
    남은 창 하나가 더 있다 — 차례로 읽을 때와 같다). 맨 바깥 파일 안 자리를 알면 받는 쪽이 파일을 스스로 열어 읽고,
    모르면 여기서 읽어 바이트를 넘긴다. 결과는 창 순서대로 묶음에 넣는다(묶음·커서가 차례로 읽을 때와 같다)
    """
    limits = state.limits
    executor, width = state.pool
    origin = _origin(state, stream)
    step = limits.window_bytes - limits.overlap_bytes
    plan, offset = [], 0
    while True:
        length = min(limits.window_bytes, size - offset)
        last = length < limits.window_bytes
        plan.append((offset, length, last, offset >= skip or last))
        if last:
            break
        offset += step
    wanted = [row for row in plan if row[3]]
    tasks = deque()

    def submit(rows):
        windows = [(start, length, last) for start, length, last, _ in rows]
        if origin is not None and state.root_path is not None:
            source = (state.root_path, origin)
        else:
            source = []
            for start, length, _ in windows:
                stream.seek(start)
                source.append(_read_full(stream, length))
        tasks.append(executor.submit(extract_windows, source, windows, limits.segment_bytes))

    groups = [wanted[at:at + _GROUP] for at in range(0, len(wanted), _GROUP)]
    queued, results = 0, deque()
    for index, (offset, length, last, process) in enumerate(plan):
        while queued < len(groups) and len(tasks) < 2 * width:
            submit(groups[queued])
            queued += 1
        state.read += length if index == 0 else length - limits.overlap_bytes
        if limits.max_bytes is not None and state.read > limits.max_bytes:
            raise _SizeLimit
        if process:
            if not results:
                results.extend(tasks.popleft().result())
            marked, pak, segments = results.popleft()
            if marked:
                state.reasons.add("ENCRYPTED_DOCUMENT")
            if pak:
                state.reasons.add("ARTIFACT_PACKED_CONTENT")  # Unreal pak: 압축·암호화 항목은 글자로 보이지 않는다
            for text, table in segments:
                _add(state, text, path, 0, None, table)
        if last:
            break
        state.position = (seq, offset + step)
        if state.size >= limits.batch_bytes:
            yield _flush(state)


def extract_windows(source, windows, limit):
    """
    나눠 꺼내는 일감 하나(다른 프로세스에서 돈다): 창마다 (암호화 표시, 마지막 창의 pak 표시, 구간 묶음)

    Args:
        source: (맨 바깥 파일 경로, 항목 시작) 또는 창 바이트들
        windows: [(항목 안 자리, 길이, 마지막 창인지)]
        limit: 구간 하나의 최대 바이트

    Returns:
        list: 창 순서대로 (bool, bool, [(글, 표)])
    """
    out = []
    handle = open(source[0], "rb") if isinstance(source, tuple) else None  # noqa: SIM115 — 아래 finally에서 닫는다
    try:
        for index, (start, length, last) in enumerate(windows):
            if handle is not None:
                handle.seek(source[1] + start)
                window = _read_full(handle, length)
            else:
                window = source[index]
            marked, segments = window_segments(window, start, limit)
            out.append((marked, last and _PAK in window[-256:], segments))
    finally:
        if handle is not None:
            handle.close()
    return out


def _media_source(state, stream, seekable, size):
    """본문 자리를 찾을 읽개: seek 가능하면 그대로, 아니면 작은 항목만 메모리로(큰 압축 항목은 처음부터 끝까지 읽는다)"""
    if seekable:
        total = stream.seek(0, 2)
        stream.seek(0)
        return artifact_media.Source(stream, total)
    if size is None or size > state.limits.memory_member_bytes:
        return None
    data = _read_full(stream, size + 1)
    return artifact_media.Source(io.BytesIO(data), len(data))


def _media(state, stream, path, seq, skip, found, size):
    """미디어: 압축된 글 칸을 풀어 읽고, 본문 자리를 뺀 나머지 구간을 바이너리 규칙으로"""
    bodies, texts = found
    if not skip:  # 이어 읽는 항목이면 앞 실행이 처음에 이미 읽었다
        for start, end in texts:
            _inflated(state, stream, path, start, end)
    at = 0
    for start, end in [*bodies, (size, size)]:
        if start > at:
            stream.seek(at)
            yield from _windows(state, stream, path, seq, skip, begin=at, length=start - at)
            state.position = (seq, start)
            if state.size >= state.limits.batch_bytes:
                yield _flush(state)
        at = end


def _inflated(state, stream, path, start, end):
    """압축된 글 칸(zlib)을 풀어 글 그대로 구간으로(자리는 칸의 압축 글 시작). 압축 폭탄 규칙은 항목과 같다"""
    limits = state.limits
    table = (array("q", [0]), array("q", [start]), array("b", [0]))
    inflater, used, made, tail = zlib.decompressobj(), 0, 0, b""
    stream.seek(start)
    try:
        while used < end - start and not inflater.eof:
            data = _read_full(stream, min(1 << 20, end - start - used))
            if not data:
                break
            used += len(data)
            while data and not inflater.eof:
                piece = inflater.decompress(data, limits.segment_bytes - limits.overlap_bytes)
                data = inflater.unconsumed_tail
                made += len(piece)
                if made > limits.ratio_floor and made > used * limits.ratio:
                    state.reasons.add("ARTIFACT_EXPANSION_RATIO")
                    return
                if piece:
                    window = tail + piece
                    _add(state, window, path, 0, None, table)
                    tail = window[-limits.overlap_bytes:]
    except zlib.error:
        return  # 망가진 압축 글: 칸의 바이트는 읽는 구간에서 바이너리 규칙으로 읽었다


def _utf8_prefix(data):
    """앞부분이 UTF-8로 풀리는지(끝에서 잘린 글자 하나는 봐준다)"""
    for cut in range(4):
        try:
            data[:len(data) - cut].decode("utf-8")
            return True
        except UnicodeDecodeError:
            continue
    return False


def runs(window: bytes):
    """
    출력 가능한 구간 (시작, 끝, 걸음): ASCII(탭 포함 8자 이상, 걸음 1) 다음 UTF-16LE(걸음 2)

    기존 `extraction_contract_engine.strings`와 같은 구간이다. Rust 모듈에 같은 함수가 있으면 그것을 쓴다.

    Args:
        window: 바이트

    Returns:
        list[tuple[int, int, int]]: 원래 바이트 안 구간 (UTF-16LE는 끝이 마지막 글자의 0 바이트 다음)

    Examples:
        runs(b"\\x00password1\\x00") -> [(1, 10, 1)]
    """
    if _native_runs is not None:
        return _native_runs(window)
    return python_runs(window)


def python_runs(window: bytes):
    """`runs`의 Python 판(bytes.translate·find, C 속도): Rust 판과 견주는 기준"""
    classes = window.translate(_BYTE_CLASSES)
    found = []
    for first, step in ((b"\x01" * _MIN_RUN, 1), (b"\x01\x02" * _MIN_RUN, 2)):
        unit = first[:step]
        position = 0
        while (start := classes.find(first, position)) >= 0:
            end = start + len(first)
            while classes.startswith(unit, end):
                end += step
            found.append((start, end, step))
            position = end
    return found


def _binary(state, window, path, offset):
    """바이너리 창의 구간을 구간(≤ segment_bytes, 문자열 사이에서 자름)으로 나눠 넣음, 암호화 표시가 보이면 사유"""
    marked, segments = window_segments(window, offset, state.limits.segment_bytes)
    if marked:
        state.reasons.add("ENCRYPTED_DOCUMENT")
    for text, table in segments:
        _add(state, text, path, 0, None, table)


def window_segments(window: bytes, offset: int, limit: int):
    """
    바이너리 창 하나의 구간 묶음(Rust 판이 있으면 그것 — 결과는 python_window_segments와 같다)

    Args:
        window: 창 바이트
        offset: 창의 항목 안 시작 오프셋
        limit: 구간 하나의 최대 바이트

    Returns:
        tuple: (암호화 표시가 보이는지, [(글, (글 안 위치 array("q"), 원래 오프셋 array("q"), 걸음 array("b")))])
    """
    if _native_window is None:
        return python_window_segments(window, offset, limit, runs)
    marked, rows = _native_window(window, offset, limit)
    return marked, [(text, (_numbers("q", texts), _numbers("q", raws), _numbers("b", steps)))
                    for text, texts, raws, steps in rows]


def _numbers(code, raw):
    values = array(code)
    values.frombytes(raw)
    return values


def python_window_segments(window: bytes, offset: int, limit: int, finder=python_runs):
    """`window_segments`의 Python 판(구간 찾기는 finder): Rust 판과 견주는 기준"""
    marked = any(marker in window for marker in _ENCRYPTED)
    return marked, _segments(((offset + start, window[start:end:step], step) for start, end, step in finder(window)),
                             limit)


def _segments(pieces, limit):
    """(원래 오프셋, 글, 걸음)들을 줄마다 하나씩 구간(≤ limit)으로 묶음"""
    out = []
    parts, texts, raws, steps, size = [], array("q"), array("q"), array("b"), 0
    for raw, piece, step in pieces:
        if size and size + len(piece) + 1 > limit:
            out.append((b"\n".join(parts), (texts, raws, steps)))
            parts, texts, raws, steps, size = [], array("q"), array("q"), array("b"), 0
        texts.append(size)
        raws.append(raw)
        steps.append(step)
        parts.append(piece)
        size += len(piece) + 1
    if parts:
        out.append((b"\n".join(parts), (texts, raws, steps)))
    return out


def _pieces(state, pieces, path):
    """(원래 오프셋, 글, 걸음)들을 구간으로 묶어 지금 묶음에 넣음"""
    for text, table in _segments(pieces, state.limits.segment_bytes):
        _add(state, text, path, 0, None, table)


def _add(state, text, path, base, line, table):
    """구간 하나를 지금 묶음에 더함(구간 사이는 줄바꿈으로 가른다)"""
    if not text:
        return
    start = state.size
    state.parts.append(text)
    state.parts.append(b"\n")
    state.size += len(text) + 1
    state.segments.append((start, start + len(text), path))
    state.maps.append((base, line, table))


def _flush(state):
    batch = Batch(b"".join(state.parts), tuple(state.segments), tuple(state.maps), state.position,
                  frozenset(state.reasons))
    state.parts, state.segments, state.maps, state.size = [], [], [], 0
    return batch


def _il2cpp(state, stream, path):
    """
    IL2CPP 메타데이터: 문자열 리터럴 표가 맞으면 리터럴마다 한 줄로 더 넣는다(붙어 저장돼 경계가 사라지는 것을 막음)

    형식은 공식 문서가 없어 추정이다: 머리 8·12·16·20바이트에 리터럴 표 오프셋·크기, 리터럴 글 오프셋·크기, 표 칸은
    (길이 u32, 글 안 위치 i32). 표가 맞지 않으면 아무것도 더하지 않는다. 어느 쪽이든 호출한 쪽이 바이너리 규칙으로 끝까지 읽는다.

    Returns:
        BinaryIO: 읽은 앞부분을 되돌려 놓은 스트림(바이너리 규칙이 처음부터 읽는다)
    """
    data = _read_full(stream, state.limits.memory_member_bytes + 1)
    if len(data) <= state.limits.memory_member_bytes and len(data) >= 24:
        table_at, table_size, data_at, data_size = (int.from_bytes(data[i:i + 4], "little") for i in (8, 12, 16, 20))
        if table_size % 8 == 0 and table_at + table_size <= len(data) and data_at + data_size <= len(data):
            literals = []
            for at in range(table_at, table_at + table_size, 8):
                length = int.from_bytes(data[at:at + 4], "little")
                index = int.from_bytes(data[at + 4:at + 8], "little", signed=True)
                if index < 0 or index + length > data_size:
                    literals = []
                    break
                if length >= _MIN_RUN:
                    literals.append((data_at + index, data[data_at + index:data_at + index + length], 1))
            if literals:
                _pieces(state, literals, path)
                # 리터럴 글 구역은 위에서 읽었다: 바이너리 규칙에는 같은 길이의 0으로 넘겨 오프셋은 그대로 둔다
                data = data[:data_at] + bytes(data_size) + data[data_at + data_size:]
    return io.BufferedReader(_Chain(data, stream), 1 << 20)


class _Chain(io.RawIOBase):
    """이미 읽은 앞부분 다음에 나머지 스트림"""

    def __init__(self, head, rest):
        self.head, self.rest = memoryview(head), rest

    def readable(self):
        return True

    def readinto(self, buffer):
        if self.head:
            count = min(len(buffer), len(self.head))
            buffer[:count] = self.head[:count]
            self.head = self.head[count:]
            return count
        data = self.rest.read(len(buffer))
        buffer[:len(data)] = data
        return len(data)
