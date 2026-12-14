"""
HTTP로 받는 배포물을 seek 가능한 파일 객체로: Range 요청으로 필요한 곳만, 안 되면 임시 디스크

1. 처음에 `Range: bytes=0-0`으로 크기와 Range 지원을 본다(206과 Content-Range의 전체 크기, RFC 9110 Range Requests)
2. 읽기는 8 MiB 덩어리로, 다음 덩어리는 배경에서 미리 받는다(ZIP은 끝의 목록을 읽은 뒤 항목을 파일 순서로 읽는다)
3. 임시 주소가 만료되면(401·403·410) 수집기가 넘긴 refresh로 새 주소를 받아 같은 자리부터 다시 받는다
4. Range를 받지 않는 곳(200 전체 응답)은 임시 파일로 받는다: 여유 공간을 먼저 보고, 다 쓰면 닫자마자 지워진다

HTTP 클라이언트는 호출한 쪽이 넘긴다(httpx.Client 꼴: get·stream).

StreamRanges — 크기 상한을 넘은 저장소 파일 하나를 GET 한 번으로 흘려 받아 스캔의 조각 검사에 넘기는 길(head()·chunks()·too_large())
"""

from __future__ import annotations

import io
import logging
import re
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack

from cremore.config import HTTP_READ_CHUNK_BYTES
from cremore.engine.collector.collector_base_engine import CollectorError, run_stop
from cremore.engine.detection.detection_engine import STREAM_LIMIT_BYTES
from cremore.engine.extraction.artifact_engine import (
    GIB,
    ArtifactSizeLimitError,
    download_limits,
    spool,
)
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

_CONTENT_RANGE = re.compile(r"bytes (\d+)-(\d+)/(\d+)")
# 글인지 볼 때 먼저 받는 앞부분(S3 큰 객체와 같은 크기)
HEAD_BYTES = 64 << 10
_EXPIRED = (401, 403, 410)


class RangeUnsupportedError(Exception):
    """이 주소는 Range를 받지 않는다(임시 디스크로 받는다). 처음 묻기의 200을 받아 둔 읽개가 있으면 args[0]"""


class _PrefetchExpiredError(Exception):
    """미리 읽던 주소가 만료됨: 갱신은 덩어리를 소비하는 스레드에서 한다."""


class RangeStream(io.RawIOBase):
    """
    Range 요청으로 읽는 seek 가능한 바이너리 읽개

    Args:
        client: HTTP 클라이언트(stream)
        url: 받을 주소
        headers: 함께 보낼 머리글(인증 등)
        refresh: 임시 주소가 만료됐을 때 새 주소를 돌려주는 함수 (없으면 만료는 오류)
        block: 한 번에 받을 바이트
        full: 처음 묻기에 Range를 무시한 200이 오면 그 응답을 받아 읽개로 돌려주는 함수(임시 디스크). 그 읽개를
            RangeUnsupportedError에 실어 올린다 — 같은 주소를 다시 받지 않는다 (없으면 본문을 읽지 않고 올린다)
    """

    def __init__(self, client, url, *, headers=None, refresh=None, block: int = 8 << 20, full=None,
                 max_input_bytes: int | None = None):
        self.client, self.url, self.headers, self.refresh, self.block = client, url, dict(headers or {}), refresh, block
        self.max_input_bytes = max_input_bytes
        self.pos = 0
        self._cached = (0, b"")
        self._ahead = None
        self._pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="artifact-range")
        self._total = 0
        self._full, self._probing = full, True
        try:
            self._fetch(0, 0)
        except BaseException:
            self._pool.shutdown(wait=False, cancel_futures=True)
            raise
        self._probing = False  # 덩어리를 읽는 도중의 200은 읽기 실패다(처음 묻기에서만 Range 없는 서버로 본다)
        self.size = self._total

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=0):
        target = offset if whence == 0 else self.pos + offset if whence == 1 else self.size + offset
        self.pos = max(0, target)
        return self.pos

    def readinto(self, buffer):
        if self.pos >= self.size:
            return 0
        start, data = self._cached
        if not start <= self.pos < start + len(data):
            data = self._block(self.pos - self.pos % self.block)
            start = self.pos - self.pos % self.block
            self._cached = (start, data)
        piece = memoryview(data)[self.pos - start:self.pos - start + len(buffer)]
        buffer[:len(piece)] = piece
        self.pos += len(piece)
        return len(piece)

    def close(self):
        self._pool.shutdown(wait=False, cancel_futures=True)
        super().close()

    def _block(self, start):
        """start에서 시작하는 덩어리(미리 받아 둔 것이 있으면 그것), 다음 덩어리는 배경에서"""
        ahead, self._ahead = self._ahead, None
        try:
            data = ahead[1].result() if ahead is not None and ahead[0] == start else self._fetch(start, self._end(start))
        except _PrefetchExpiredError:
            # 갱신 콜백은 내구 예산·DB에 닿을 수 있다. 원래 읽기 스레드에서만 다시 요청하고 갱신한다.
            data = self._fetch(start, self._end(start))
        following = start + self.block
        if following < self.size:
            self._ahead = (following, self._pool.submit(self._fetch, following, self._end(following), can_refresh=False))
        return data

    def _end(self, start):
        return min(self.size, start + self.block) - 1

    def _fetch(self, start, end, *, can_refresh=True):
        """[start, end] 바이트를 받음(만료 주소는 한 번 새로 받는다)"""
        headers = {name: value for name, value in self.headers.items() if name.lower() != "accept-encoding"}
        headers.update({"Accept-Encoding": "identity", "Range": f"bytes={start}-{end}"})
        for attempt in range(2):
            with self.client.stream("GET", self.url, headers=headers) as response:
                status = response.status_code
                if status in _EXPIRED and self.refresh is not None and attempt == 0:
                    pass  # 같은 클라이언트로 갱신하기 전에 이 응답부터 닫는다.
                elif status == 200 and not self._probing:  # Range를 받던 서버가 도중에 전체 응답: 읽기 실패
                    raise CollectorError("ARTIFACT_RANGE_MISMATCH")
                elif status == 200:
                    raise RangeUnsupportedError(*([self._full(response)] if self._full is not None else []))
                elif status == 416 and start == 0:  # 빈 파일: Content-Range "bytes */0"
                    self._total = 0
                    return b""
                elif status != 206:
                    raise CollectorError("ARTIFACT_DOWNLOAD_FAILED", f"HTTP {status}")
                else:
                    return self._read_range(response, start, end)
            if not can_refresh:
                raise _PrefetchExpiredError()
            self.url = self.refresh()
        raise CollectorError("ARTIFACT_DOWNLOAD_FAILED", "expired")

    def _read_range(self, response, start, end):
        """범위 머리글을 먼저 확인하고 요청 길이까지만 버퍼에 담는다."""
        if response.headers.get("content-encoding", "").strip().lower() not in ("", "identity"):
            raise CollectorError("ARTIFACT_RANGE_MISMATCH")
        match = _CONTENT_RANGE.fullmatch(response.headers.get("content-range", "").strip())
        expected = end - start + 1
        if match is None or int(match[1]) != start or int(match[2]) != end or int(match[3]) <= end:
            raise CollectorError("ARTIFACT_RANGE_MISMATCH")
        if self.max_input_bytes is not None and int(match[3]) > self.max_input_bytes:
            raise ArtifactSizeLimitError
        try:
            length = int(response.headers.get("content-length", ""))
        except (TypeError, ValueError):
            length = None
        if length is not None and length > expected:
            raise CollectorError("ARTIFACT_RANGE_MISMATCH")
        data = bytearray()
        for chunk in response.iter_bytes(HTTP_READ_CHUNK_BYTES):
            if len(chunk) > expected - len(data):
                raise CollectorError("ARTIFACT_RANGE_MISMATCH")
            data.extend(chunk)
        if len(data) != expected:
            raise CollectorError("ARTIFACT_RANGE_MISMATCH")
        self._total = int(match[3])
        return bytes(data)


def open_http_artifact(client, url, *, headers=None, refresh=None, temp_dir=None, reserve: int = GIB):
    """
    HTTP 배포물을 seek 가능한 파일 객체로 엶: Range를 받으면 디스크 없이, 아니면 임시 파일로

    Args:
        client: HTTP 클라이언트(get·stream)
        url: 받을 주소
        headers: 함께 보낼 머리글
        refresh: 만료된 임시 주소를 새로 받는 함수
        temp_dir: 임시 폴더 (None이면 설치 기본)
        reserve: 임시 파일을 받은 뒤에도 남길 여유

    Returns:
        BinaryIO: 닫으면 임시 파일도 지워지는 읽개. 여유가 모자라면 ArtifactDiskSpaceError(건너뛰지 않고 다시 시도)
    """
    max_input_bytes, max_spool_bytes = download_limits()

    def to_disk(response):
        # 처음 묻기(Range 0-0)를 무시한 200은 전체 본문이다: 그 응답을 그대로 임시 파일로 받는다(같은 주소를 다시 받지 않는다).
        # identity로 물었는데도 압축해 주면 Content-Length는 압축된 크기다: 사전 확인에 쓰지 않고 받는 동안 여유를 다시 본다
        size = response.headers.get("content-length")
        if response.headers.get("content-encoding", "").strip().lower() not in ("", "identity"):
            size = None
        return spool(_Iter(response.iter_bytes(8 << 20)), int(size) if size and size.isdigit() else None,
                     reserve, temp_dir, max_bytes=min(max_input_bytes, max_spool_bytes))

    try:
        return io.BufferedReader(RangeStream(client, url, headers=headers, refresh=refresh, full=to_disk,
                                             max_input_bytes=max_input_bytes), 1 << 20)
    except RangeUnsupportedError as unsupported:
        return unsupported.args[0]


class _Iter:
    """바이트 덩어리 반복자를 read(n) 꼴로"""

    def __init__(self, chunks):
        self.chunks, self.rest = iter(chunks), b""

    def read(self, size=-1):
        while len(self.rest) < size or size < 0:
            chunk = next(self.chunks, None)
            if chunk is None:
                break
            self.rest += chunk
        data, self.rest = (self.rest, b"") if size < 0 else (self.rest[:size], self.rest[size:])
        return data


class StreamRanges:
    """
    크기 상한을 넘은 파일 하나를 GET 한 번으로 흘려 받는 길 — 스캔 service의 inspect_ranges가 head()로 글인지 보고, 글이면 chunks()를
    탐지 엔진의 조각 검사에 넘기고, 아니면 too_large()를 부른다(통째로 메모리에 두지 않는다)

    1 GiB(STREAM_LIMIT_BYTES)를 넘는 파일(목록의 크기나 응답의 Content-Length)은 본문을 받지 않고 글이 아닌 것처럼 알려 크기
    초과로 센다. 받지 못하면(응답이 200이 아님·끊김) 읽기 실패로 센다 — 크기 초과로 세지 않고, 끝까지 받지 못한 결과는 덜 검사다

    Args:
        open_body: 본문 응답을 여는 함수(httpx.Client.stream 꼴의 컨텍스트 관리자를 돌려준다 — 예산·차례는 이 함수가 쓴다)
        oversize: 크기 초과 하나를 세는 함수(읽기 실패가 아니다)
        failed: 읽기 실패 하나를 세는 함수
        size: 목록이 알려 준 크기(모르면 None — 응답의 Content-Length로 안다)

    한계: 목록도 Content-Length도 크기를 알려 주지 않으면 받은 만큼으로 센다(1 GiB에서 멈추면 덜 검사 INPUT_LIMIT)
    """

    def __init__(self, open_body, oversize, failed, size: int | None = None):
        self._open_body, self._oversize, self._failed = open_body, oversize, failed
        self.size = size
        self._stack = ExitStack()
        self._pieces = iter(())
        self._head = b""
        self._broken = False

    def head(self) -> bytes:
        """앞부분(HEAD_BYTES 남짓). 1 GiB를 넘거나 받지 못하면 NUL 한 바이트(스캔이 글이 아닌 것으로 본다)"""
        if self.size is not None and self.size > STREAM_LIMIT_BYTES:
            return b"\x00"
        try:
            response = self._stack.enter_context(self._open_body())
            if response.status_code != 200:
                raise CollectorError("STREAM_READ_FAILED", f"HTTP {response.status_code}")
            length = response.headers.get("content-length", "")
            if self.size is None and length.isdigit():
                self.size = int(length)
            if self.size is not None and self.size > STREAM_LIMIT_BYTES:
                self._stack.close()
                return b"\x00"
            self._pieces = response.iter_bytes(HTTP_READ_CHUNK_BYTES)
            head = bytearray()
            for piece in self._pieces:
                head += piece
                if len(head) >= HEAD_BYTES:
                    break
            self._head = bytes(head)
            return self._head
        except Exception as exc:
            self._stack.close()
            if run_stop(exc):
                raise
            logger.debug("StreamRanges.head: %s counted as unread", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            self._broken = True
            self._failed()
            return b"\x00"

    def chunks(self):
        """앞부분부터 끝까지 받은 바이트 조각들(겹침 없이 차례로 — 조각 경계는 탐지 엔진이 맞춘다)"""
        received = 0
        try:
            if self._head:
                received += len(self._head)
                yield self._head
            for piece in self._pieces:
                received += len(piece)
                yield piece
            if self.size is None:
                self.size = received
        except GeneratorExit:
            if self.size is None:
                self.size = received + 1  # 검사가 1 GiB에서 멈췄고 뒤가 남았는지 모른다: 덜 검사로
            raise
        except Exception as exc:
            if run_stop(exc):
                raise
            logger.debug("StreamRanges.chunks: %s counted as unread", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            self._failed()
            self.size = max(self.size or 0, received + 1)  # 끝까지 받지 못했다: 덜 검사로
        finally:
            self._stack.close()

    def too_large(self) -> None:
        """글이 아니어서(또는 1 GiB를 넘어) 더 받지 않는다: 크기 초과로 센다(받지 못한 것은 이미 실패로 셌다)"""
        self._stack.close()
        if not self._broken:
            self._oversize()
