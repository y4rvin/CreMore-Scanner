"""
고정한 커밋의 저장소 압축 파일(gzip tar)을 풀어 놓거나 보관하지 않고 스트림으로 읽음 — GitHub tarball·GitLab·Gitea archive가 함께 쓴다

1. 받는 쪽이 정한 origin(scheme·호스트·포트) 안에서만 리다이렉트를 따라감 (origin이 바뀌면 자격증명을 뗀다)
2. 압축·전개 크기, 압축률, 멤버 수, 네트워크 대기·전체 시간 한도 안에서 gzip tar를 스트림으로 읽음
3. 트리의 경로·(있으면) 크기·Git blob SHA가 모두 맞는 일반 파일만 내보냄

한도를 넘거나 읽지 못하면 ArchiveUnavailableError를 올리고, 호출자는 같은 커밋에 고정한 blob API로 읽는다.
"""

from __future__ import annotations

import gzip
import hashlib
import logging
import tarfile
import time
from collections.abc import Callable, Iterator
from contextlib import closing
from urllib.parse import urljoin, urlsplit

from cremore.config import (
    GITHUB_ARCHIVE_COMPRESSED_MAX_BYTES,
    GITHUB_ARCHIVE_EXPANDED_MAX_BYTES,
    GITHUB_ARCHIVE_MAX_MEMBERS,
    GITHUB_DOWNLOAD_REDIRECT_ATTEMPTS,
)
from cremore.config import GITHUB_ARCHIVE_READ_SECONDS as MAX_SECONDS
from cremore.config import GITHUB_ARCHIVE_TOTAL_SECONDS as MAX_TOTAL_SECONDS
from cremore.engine.collector.collector_base_engine import run_stop
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

MAX_COMPRESSED_BYTES = GITHUB_ARCHIVE_COMPRESSED_MAX_BYTES
MAX_EXPANDED_BYTES = GITHUB_ARCHIVE_EXPANDED_MAX_BYTES
MAX_MEMBERS = GITHUB_ARCHIVE_MAX_MEMBERS
MAX_COMPRESSION_RATIO = 1000
_PORTS = {"https": 443, "http": 80}


class ArchiveUnavailableError(RuntimeError):
    """선택적 압축 파일 경로를 마치지 못함. 개별 blob으로 읽는다"""

    code = "ArchiveUnavailable"


def origin_of(url: str) -> tuple[str, str, int]:
    """URL의 (scheme, 소문자 호스트, 포트) — 포트가 없으면 scheme의 기본 포트"""
    parsed = urlsplit(url)
    return parsed.scheme, (parsed.hostname or "").lower(), parsed.port or _PORTS.get(parsed.scheme, 0)


def _origin(url: str, origins) -> tuple[str, str, int]:
    """URL이 받는 origin 가운데 하나인지 확인하고 (scheme, host, port)를 돌려줌"""
    parsed = urlsplit(url)
    found = origin_of(url)
    if parsed.username or parsed.password or found not in origins:
        raise ArchiveUnavailableError("UNTRUSTED_ARCHIVE_REDIRECT")
    return found


class _Clock:
    """네트워크 대기는 MAX_SECONDS, 읽기 전체는 MAX_TOTAL_SECONDS에 맞춰 재는 시계"""

    def __init__(self) -> None:
        self.started = time.monotonic()
        self.waited = 0.0

    def check(self) -> None:
        """시간 한도를 넘었으면 ArchiveUnavailableError(ARCHIVE_TIME_LIMIT)을 올림"""
        if self.waited > MAX_SECONDS or time.monotonic() - self.started > MAX_TOTAL_SECONDS:
            raise ArchiveUnavailableError("ARCHIVE_TIME_LIMIT")

    def wait(self, call, *args, **kwargs):
        """네트워크 대기 한 번 (응답 또는 다음 본문 조각)

        Args:
            call: 응답 또는 본문 조각을 기다리는 호출 함수.
            *args: 호출 함수에 전달할 위치 인자.
            **kwargs: 호출 함수에 전달할 이름 있는 인자.

        Returns:
            object: 호출 함수의 응답 또는 다음 본문 조각. 실제 대기 시간은 누적 예산에 포함한다.
        """
        self.check()
        began = time.monotonic()
        try:
            return call(*args, **kwargs)
        finally:
            self.waited += time.monotonic() - began


class _Chunks:
    """응답 본문 조각을 파일처럼 읽게 하며 압축 크기 한도를 셈"""

    def __init__(self, chunks, clock: _Clock) -> None:
        self.chunks = iter(chunks)
        self.buffer = b""
        self.total = 0
        self.clock = clock

    def read(self, size: int = -1) -> bytes:
        """size 바이트까지 읽음 (크기 없는 읽기는 거절)

        Args:
            size: 최대 읽을 바이트 수. 음수이면 한도 없는 읽기로 거절한다.

        Returns:
            bytes: 최대 size 바이트. 스트림이 끝났으면 남은 바이트 또는 빈 바이트열.
        """
        if size < 0:
            raise ArchiveUnavailableError("UNBOUNDED_ARCHIVE_READ")
        out = bytearray()
        while len(out) < size:
            if not self.buffer:
                chunk = self.clock.wait(next, self.chunks, None)
                if chunk is None:
                    break
                self.buffer = chunk
                self.total += len(self.buffer)
                if self.total > MAX_COMPRESSED_BYTES:
                    raise ArchiveUnavailableError("ARCHIVE_COMPRESSED_LIMIT")
            take = min(size - len(out), len(self.buffer))
            out.extend(self.buffer[:take])
            self.buffer = self.buffer[take:]
        return bytes(out)


class _Expanded:
    """gzip을 푼 스트림의 전개 크기·압축률 한도를 셈"""

    def __init__(self, reader, compressed: _Chunks) -> None:
        self.reader, self.compressed = reader, compressed
        self.total = 0

    def read(self, size: int = -1) -> bytes:
        """한 번에 64KiB 이하로만 읽음

        Args:
            size: 읽을 바이트 수. 0~65536 범위만 허용한다.

        Returns:
            bytes: 압축을 푼 스트림에서 읽은 바이트. 전개 크기·압축률·시간 한도를 넘으면 ArchiveUnavailableError.
        """
        if size < 0 or size > (64 << 10):
            raise ArchiveUnavailableError("UNBOUNDED_ARCHIVE_READ")
        self.compressed.clock.check()
        data = self.reader.read(size)
        self.total += len(data)
        if (self.total > MAX_EXPANDED_BYTES
                or self.total > max(1 << 20, self.compressed.total * MAX_COMPRESSION_RATIO)):
            raise ArchiveUnavailableError("ARCHIVE_EXPANDED_LIMIT")
        return data


def archive_blobs(
    client, url: str, headers: dict, entries: dict[str, dict], max_object_bytes: int,
    request: Callable[[], None], *, origins, sized: bool = True,
) -> Iterator[tuple[str, bytes]]:
    """
    고정한 트리의 Git blob SHA와 맞는 일반 파일 멤버만 내보냄

    없는 파일과 내용이 바뀐 파일은 일부러 내보내지 않으며, 호출자가 blob API로 읽는다. 요청과 리다이렉트는 origins에만 머문다.
    리다이렉트의 자격증명은 origin 경계를 넘지 않으며, 원래 origin으로 돌아오는 리다이렉트에도 다시 붙이지 않는다.

    Args:
        client: build_request·send를 가진 HTTP 클라이언트
        url: 커밋 SHA로 고정한 압축 파일 URL
        headers: 요청 헤더 (자격증명 포함)
        entries: 경로별 트리 항목 (sha, sized면 size)
        max_object_bytes: 객체 하나의 최대 크기
        request: 요청마다 먼저 부르는 함수 (속도 조절·예산)
        origins: 요청·리다이렉트를 허용하는 (scheme, 호스트, 포트) 집합
        sized: 트리 항목의 크기와도 견줄지(GitLab 트리는 크기를 주지 않는다 — blob SHA가 길이까지 정한다)

    Returns:
        Iterator[tuple[str, bytes]]: (경로, 내용)
    """
    try:
        yield from _read(client, url, headers, entries, max_object_bytes, request, origins, sized)
    except ArchiveUnavailableError:
        raise
    except Exception as exc:  # 선택적 경로의 전송·파서 실패는 고정한 blob API로 돌아간다
        logger.warning("archive_blobs: operation could not complete", exc_info=True, extra=STACK_ONLY)
        if run_stop(exc):
            raise  # 예산 소진·취소·양보는 실행을 끝낸다. blob API로 돌아가지 않는다
        # SaaS·클라우드 URL·토큰이 실린 리다이렉트·응답 본문은 남기지 않는다(예외 종류 이름만 쓴다)
        raise ArchiveUnavailableError(type(exc).__name__) from None


def _read(client, url, headers, entries, max_object_bytes, request, origins, sized) -> Iterator[tuple[str, bytes]]:
    clock = _Clock()
    current, current_headers = url, dict(headers)
    strip_credentials = False
    # 1. 받는 origin 안에서만 리다이렉트를 따라감
    origin = _origin(current, origins)
    for _ in range(GITHUB_DOWNLOAD_REDIRECT_ATTEMPTS):
        clock.check()
        request()
        outgoing = client.build_request("GET", current, headers=current_headers)
        if strip_credentials:
            # 클라이언트 기본 헤더와 쿠키 저장소가 합쳐진 뒤에 뗀다
            for name in ("authorization", "cookie", "proxy-authorization", "private-token"):
                outgoing.headers.pop(name, None)
        sent = clock.wait(client.send, outgoing, stream=True, auth=None, follow_redirects=False)
        with closing(sent) as response:
            if response.status_code in (301, 302, 303, 307, 308):
                location = response.headers.get("location", "")
                if not location:
                    raise ArchiveUnavailableError("ARCHIVE_REDIRECT_WITHOUT_LOCATION")
                target = urljoin(current, location)
                target_origin = _origin(target, origins)
                if target_origin != origin:
                    strip_credentials = True
                    current_headers = {
                        key: value for key, value in current_headers.items()
                        if key.lower() not in ("authorization", "cookie", "proxy-authorization", "private-token")
                    }
                current, origin = target, target_origin
                continue
            if response.status_code != 200:
                raise ArchiveUnavailableError("ARCHIVE_HTTP_ERROR")
            # 2. 크기·시간 한도 안에서 gzip tar 스트림 읽기
            length = response.headers.get("content-length")
            if length is not None and int(length) > MAX_COMPRESSED_BYTES:
                raise ArchiveUnavailableError("ARCHIVE_COMPRESSED_LIMIT")
            compressed = _Chunks(response.iter_bytes(chunk_size=64 << 10), clock)
            with gzip.GzipFile(fileobj=compressed, mode="rb") as decoded:
                expanded = _Expanded(decoded, compressed)
                with tarfile.open(fileobj=expanded, mode="r|") as archive:
                    # 3. 경로·크기·Git blob SHA가 트리와 맞는 일반 파일만
                    seen: set[str] = set()
                    for count, member in enumerate(archive, 1):
                        if count > MAX_MEMBERS:
                            raise ArchiveUnavailableError("ARCHIVE_MEMBER_LIMIT")
                        # 첫 경로 구성요소는 서비스가 만든 최상위 디렉터리다
                        components = member.name.split("/")
                        if (len(components) < 2 or any(p in ("", ".", "..") for p in components)
                                or "\\" in member.name or not member.isfile()):
                            continue
                        path = "/".join(components[1:])
                        entry = entries.get(path)
                        if entry is None or path in seen or member.size > max_object_bytes:
                            continue
                        if sized and member.size != int(entry.get("size", 0) or 0):
                            continue
                        stream = archive.extractfile(member)
                        if stream is None:
                            continue
                        # 멤버 크기는 상한 안이다. 상한 전체를 잡지 않고 그 크기만 읽는다
                        data = stream.read(member.size)
                        stream.close()
                        if len(data) != member.size:
                            continue
                        digest = hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()
                        # 나열이 blob SHA를 주지 않는 서비스(Bitbucket)는 항목의 sha가 None이다: 경로·크기만 맞춘다
                        if entry.get("sha") is not None and digest != entry["sha"]:
                            continue
                        seen.add(path)
                        yield path, data
            return
    raise ArchiveUnavailableError("ARCHIVE_REDIRECT_LIMIT")
