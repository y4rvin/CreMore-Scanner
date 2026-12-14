"""
git pack 받기(git smart HTTP 프로토콜 v2의 최소 부분 — 능력 알림, ls-refs, fetch): 이력 전체 검사가 함께 쓴다(GitHub·GitLab·Gitea·Forgejo·Bitbucket)

1. 리다이렉트는 따르지 않고, 송신 프록시·시간 제한은 주입받은 클라이언트가 정한다
2. 인증은 GitAuth가 정한 머리 값 하나로만 보낸다. URL·로그·오류에는 넣지 않는다. 401·403이면 GitAuth.renew가 있을 때 한 번 더
3. 요청마다 속도 조절기의 차례(취소·시간 예산 확인 포함)와 호출자의 요청 예산을 먼저 쓴다
4. 능력 알림(info/refs)으로 v2인지, fetch가 filter를 아는지 본다
5. fetch는 처음 받기만 한다(want만, have 없음). thin-pack은 청하지 않고(바탕이 pack 밖이면 읽을 수 없다) ofs-delta는
   받는다. 서버가 filter를 알면 blob:limit=<객체 상한>, 모르면 필터 없이 받는다(큰 blob은 pack 읽기가 머리 크기로 거른다)
6. side-band의 pack 바이트를 디스크에 바로 쓴다(메모리에 통째로 두지 않는다). 받은 바이트 상한은 조각마다,
   남길 빈 공간·취소는 CHECK_BYTES마다와 끝에 본다
7. download: 자리 잡기 → 받기 → Rust 검증·인덱스 → pack.part를 pack으로. 실패하면 폴더를 바로 지운다

실패는 고정 코드의 CloneUnavailableError다(코드 값은 GitHub 이력 검사가 먼저 쓴 GITHUB_HISTORY_CLONE_* 그대로 — 다른 서비스의
수집기는 서비스 이름 없는 코드로 바꿔 남긴다). 실행을 끝내는 오류(예산·취소)는 그대로 올린다.

문서: https://git-scm.com/docs/gitprotocol-http, https://git-scm.com/docs/protocol-v2
"""

from __future__ import annotations

import logging
import os
import re
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from cremore.config import (
    COLLECTOR_MAX_OBJECT_BYTES,
    HTTP_MAX_RESPONSE_BYTES,
    HTTP_READ_CHUNK_BYTES,
)
from cremore.engine.collector.clone_disk_engine import (
    CHECK_BYTES,
    DISK_FULL,
    CloneDisk,
    CloneUnavailableError,
    Workspace,
)
from cremore.engine.collector.collector_base_engine import (
    RATE_LIMITED,
    CollectorError,
    check_request_guard,
)
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

FETCH_FAILED = "GITHUB_HISTORY_CLONE_FETCH_FAILED"
PACK_INVALID = "GITHUB_HISTORY_CLONE_PACK_INVALID"
PACK_LIMIT = "GITHUB_HISTORY_CLONE_PACK_LIMIT"
ENGINE_MISSING = "GITHUB_HISTORY_CLONE_ENGINE_MISSING"

_ADVERTISEMENT = "application/x-git-upload-pack-advertisement"
_REQUEST = "application/x-git-upload-pack-request"
_RESULT = "application/x-git-upload-pack-result"
_PKT_HEAD = re.compile(rb"[0-9a-f]{4}\Z")
SHA = re.compile(r"[0-9a-f]{40}\Z")
_MAX_PKT = 65520
# 받는 중 취소·시간 예산을 다시 보는 간격(초 — 바이트 간격 CHECK_BYTES와 함께, 느리게 흘리는 서버도 멈춘다)
CHECK_SECONDS = 15.0
_BINARY = getattr(os, "O_BINARY", 0)


@dataclass(frozen=True)
class GitAuth:
    """
    git 요청 하나의 인증과 속도

    Attributes:
        header: Authorization 머리 값을 돌려주는 함수(없으면 None — 보내지 않는다). 요청마다 부른다(새로 받은 토큰을 쓰게)
        pacer: 요청 속도 조절기(acquire)
        renew: 401·403 뒤 토큰을 새로 받게 하는 함수(한 번만 다시 보낸다, 없으면 다시 보내지 않는다)
        agent: User-Agent 머리 값(없으면 클라이언트 기본 — 서버 접근 로그에서 CreMore의 요청을 알아보게 하는 서비스만 준다)
    """

    header: Callable[[], str | None]
    pacer: object
    renew: Callable[[], None] | None = None
    agent: str | None = None


def _pkt(line: bytes) -> bytes:
    return b"%04x" % (len(line) + 4) + line


class _Packets:
    """바이트 조각을 pkt-line으로 끊음: (길이 머리, 내용). 길이 0 flush, 1 delim, 2 response-end"""

    def __init__(self, chunks: Iterable[bytes]) -> None:
        self._chunks = iter(chunks)
        self._buffer = bytearray()

    def _take(self, size: int) -> bytes:
        while len(self._buffer) < size:
            chunk = next(self._chunks, None)
            if chunk is None:  # flush 전에 끝남(중간 끊김)
                raise CloneUnavailableError(FETCH_FAILED, "TRUNCATED")
            self._buffer += chunk
        out = bytes(self._buffer[:size])
        del self._buffer[:size]
        return out

    def next(self) -> tuple[int, bytes]:
        head = self._take(4)
        size = int(head, 16) if _PKT_HEAD.fullmatch(head) else -1
        if size in (-1, 3) or size > _MAX_PKT:
            raise CloneUnavailableError(FETCH_FAILED, "PROTOCOL")
        if size < 4:
            return size, b""
        line = self._take(size - 4)
        if line.startswith(b"ERR "):  # 서버 문구는 남기지 않는다
            raise CloneUnavailableError(FETCH_FAILED, "REMOTE_ERROR")
        return size, line


def _open(client, method: str, url: str, auth: GitAuth, before_attempt, expected: str, body: bytes | None = None):
    """요청 하나를 스트림으로 연다(401·403이면 새 토큰으로 한 번 더). 200·기대한 형식이 아니면 고정 코드"""
    renew = auth.renew
    while True:
        auth.pacer.acquire()
        if before_attempt is not None:
            before_attempt()
        headers = {"Git-Protocol": "version=2", **({"User-Agent": auth.agent} if auth.agent else {})}
        if value := auth.header():
            headers["Authorization"] = value
        if body is not None:
            headers |= {"Content-Type": _REQUEST, "Accept": _RESULT}
        request = client.build_request(method, url, headers=headers, content=body)
        response = client.send(request, stream=True, auth=None, follow_redirects=False)
        status = response.status_code
        if status in (401, 403) and renew is not None:
            response.close()
            renew()
            renew = None
            continue
        if status == 200 and response.headers.get("content-type", "").split(";")[0].strip().lower() == expected:
            return response
        response.close()
        if status in (429, 503):
            raise CloneUnavailableError(RATE_LIMITED, f"HTTP {status}")
        raise CloneUnavailableError(FETCH_FAILED, f"HTTP {status}" if status != 200 else "CONTENT_TYPE")


def _read_small(response) -> bytes:
    data = bytearray()
    try:
        for chunk in response.iter_bytes(HTTP_READ_CHUNK_BYTES):
            data += chunk
            if len(data) > HTTP_MAX_RESPONSE_BYTES:
                raise CloneUnavailableError(FETCH_FAILED, "RESPONSE_LIMIT")
    finally:
        response.close()
    return bytes(data)


def _capabilities(client, url: str, auth: GitAuth, before_attempt) -> dict[str, str]:
    packets = _Packets([_read_small(_open(client, "GET", url + "/info/refs?service=git-upload-pack", auth,
                                          before_attempt, _ADVERTISEMENT))])
    _size, line = packets.next()
    if line.startswith(b"# service="):  # v0 모양의 머리(와 flush)를 붙이는 서버
        packets.next()
        _size, line = packets.next()
    if line.rstrip(b"\n") != b"version 2":
        raise CloneUnavailableError(FETCH_FAILED, "PROTOCOL_VERSION")
    capabilities = {}
    while True:
        size, line = packets.next()
        if size == 0:
            break
        if size < 4:
            raise CloneUnavailableError(FETCH_FAILED, "PROTOCOL")
        name, _, value = line.rstrip(b"\n").decode("ascii", "replace").partition("=")
        capabilities[name] = value
    if capabilities.get("object-format", "sha1") != "sha1":
        raise CloneUnavailableError(FETCH_FAILED, "OBJECT_FORMAT")
    return capabilities


def _command(name: bytes, arguments: list[bytes], capabilities: dict[str, str]) -> bytes:
    head = _pkt(b"command=" + name + b"\n") + (_pkt(b"object-format=sha1\n") if "object-format" in capabilities else b"")
    return head + b"0001" + b"".join(_pkt(argument + b"\n") for argument in arguments) + b"0000"


def _fixed(exc: Exception) -> Exception:
    """받기 중 예외를 고정 코드로(이미 고정 코드인 것·실행을 끝내는 오류는 그대로). 서버 문구·주소는 남기지 않는다"""
    return exc if isinstance(exc, CollectorError) else CloneUnavailableError(FETCH_FAILED, type(exc).__name__)


def writable(client, url: str, auth: GitAuth, *, before_attempt: Callable[[], None] | None = None) -> bool | None:
    """
    이 토큰이 저장소에 쓰기(push)도 되는지: 쓰기 능력 알림(GET info/refs?service=git-receive-pack — 아무것도 바꾸지 않는다)이
    200이면 참, 거절(401·403·404)이면 거짓, 그 밖은 None(모름)

    Args:
        client: HTTP 클라이언트(build_request·send)
        url: 저장소 git 주소
        auth: 인증·속도
        before_attempt: 요청마다 먼저 부를 함수

    Returns:
        bool | None: 쓰기도 되는지
    """
    try:
        _read_small(_open(client, "GET", url + "/info/refs?service=git-receive-pack", auth, before_attempt,
                          "application/x-git-receive-pack-advertisement"))
    except CloneUnavailableError as exc:
        if exc.code == FETCH_FAILED and exc.detail in ("HTTP 401", "HTTP 403", "HTTP 404"):
            return False
        return None
    except Exception:  # noqa: BLE001 -- 주입된 클라이언트마다 전송 예외 종류가 다르다: 모름
        return None
    return True


def ls_refs(client, url: str, auth: GitAuth, *, before_attempt: Callable[[], None] | None = None,
            log: logging.Logger = logger, tags: bool = False) -> dict[str, str]:
    """
    브랜치 head 목록(ls-refs, ref-prefix refs/heads/), tags면 태그도(ref-prefix refs/tags/, peel — 주석 달린 태그는 가리키는 객체)

    Args:
        client: HTTP 클라이언트(httpx.Client — build_request·send)
        url: 저장소 git 주소(…/<저장소>.git, 자격증명 없음)
        auth: 인증·속도
        before_attempt: 요청마다 먼저 부를 함수(요청 예산)

    Returns:
        dict[str, str]: {'refs/heads/<이름>': 커밋 SHA, 'refs/tags/<이름>': 객체 SHA(커밋이 아닐 수 있다 — commit_heads)}
    """
    try:
        capabilities = _capabilities(client, url, auth, before_attempt)
        if "ls-refs" not in capabilities:
            raise CloneUnavailableError(FETCH_FAILED, "PROTOCOL")
        arguments = [b"peel", b"ref-prefix refs/heads/", b"ref-prefix refs/tags/"] if tags else [b"ref-prefix refs/heads/"]
        packets = _Packets([_read_small(_open(client, "POST", url + "/git-upload-pack", auth, before_attempt, _RESULT,
                                              _command(b"ls-refs", arguments, capabilities)))])
        refs = {}
        while True:
            size, line = packets.next()
            if size == 0:
                return refs
            sha, _, rest = line.rstrip(b"\n").decode("utf-8", "replace").partition(" ")
            if size < 4 or not SHA.fullmatch(sha) or not rest:
                raise CloneUnavailableError(FETCH_FAILED, "PROTOCOL")
            name, *attributes = rest.split(" ")
            peeled = next((a.removeprefix("peeled:") for a in attributes if a.startswith("peeled:")), "")
            refs[name] = peeled if SHA.fullmatch(peeled) else sha
    except Exception as exc:  # 주입된 클라이언트마다 전송 예외 종류가 다르다
        log.warning("history pack ls-refs failed", exc_info=True, extra=STACK_ONLY)
        raise _fixed(exc) from None


def commit_heads(pack, heads: dict[str, str]) -> dict[str, str]:
    """
    걸을 head 가운데 받은 pack에 커밋으로 있는 것만(차례 그대로). 태그가 커밋이 아닌 트리·blob을 가리키면 걷지 않는다 — 걷기는
    커밋에서만 시작하고, 커밋이 아닌 head 하나가 pack 전체를 망가진 것으로 만들지 않게 한다

    Args:
        pack: 연 cremore_scan.GitPack(blob_at이 없는 옛 판이면 거르지 않는다)
        heads: {ref 키: SHA}
    """
    if not hasattr(pack, "blob_at"):
        return dict(heads)
    kept = {}
    for key, sha in heads.items():
        try:
            pack.blob_at(sha, "")  # 커밋을 풀어 본다(빈 경로라 뿌리 트리만 본다): 커밋이 아니거나 없으면 오류
        except (ValueError, OSError):
            continue
        kept[key] = sha
    return kept


def _write_pack(packets: _Packets, workspace: Workspace) -> int:
    """packfile 절의 side-band를 풀어 1번 띠(pack 바이트)만 workspace.part에 쓴다. 받은 바이트 수"""
    written = checked = 0
    checked_at = time.monotonic()
    try:
        fd = os.open(workspace.part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _BINARY, 0o600)
        with os.fdopen(fd, "wb") as out:
            while True:
                size, line = packets.next()
                if time.monotonic() - checked_at >= CHECK_SECONDS:  # 띠 종류와 상관없이(진행 문구만 흘리는 서버도)
                    check_request_guard()
                    checked_at = time.monotonic()
                if size == 0:
                    break
                if size < 5:
                    raise CloneUnavailableError(FETCH_FAILED, "PROTOCOL")
                band = line[0]
                if band == 1:
                    written += len(line) - 1
                    if written > workspace.limit:
                        raise CloneUnavailableError(DISK_FULL, "BYTE_LIMIT")
                    out.write(memoryview(line)[1:])
                    if written - checked >= CHECK_BYTES:
                        checked = written
                        check_request_guard()
                        if not workspace.room():
                            raise CloneUnavailableError(DISK_FULL)
                elif band == 3:
                    raise CloneUnavailableError(FETCH_FAILED, "REMOTE_ERROR")
                elif band != 2:  # 2번 띠(진행 문구)는 버린다
                    raise CloneUnavailableError(FETCH_FAILED, "PROTOCOL")
            out.flush()
            os.fsync(out.fileno())
    except OSError as exc:  # ENOSPC·EDQUOT 등 디스크 쓰기 실패
        raise CloneUnavailableError(DISK_FULL, type(exc).__name__) from None
    if not workspace.room():
        raise CloneUnavailableError(DISK_FULL)
    return written


def fetch_pack(client, url: str, auth: GitAuth, wants: Iterable[str], workspace: Workspace, *,
               filter_bytes: int = COLLECTOR_MAX_OBJECT_BYTES,
               before_attempt: Callable[[], None] | None = None, log: logging.Logger = logger) -> int:
    """
    want만 보내(have 없음) pack 하나를 workspace.part에 받음

    Args:
        client: HTTP 클라이언트(httpx.Client — build_request·send)
        url: 저장소 git 주소
        auth: 인증·속도
        wants: 받을 커밋 SHA(브랜치 head들)
        workspace: CloneDisk.reserve가 준 폴더(받는 중 상한·빈 공간)
        filter_bytes: 서버가 filter를 알 때 이보다 큰 blob은 받지 않는다
        before_attempt: 요청마다 먼저 부를 함수(요청 예산)

    Returns:
        int: 받은 pack 바이트 수
    """
    try:
        heads = sorted(set(wants))
        if not heads or not all(SHA.fullmatch(head) for head in heads):
            raise CloneUnavailableError(FETCH_FAILED, "WANTS")
        capabilities = _capabilities(client, url, auth, before_attempt)
        arguments = [b"ofs-delta", b"no-progress"]
        if "filter" in capabilities.get("fetch", "").split():
            arguments.append(b"filter blob:limit=%d" % filter_bytes)
        arguments += [b"want " + head.encode() for head in heads] + [b"done"]
        response = _open(client, "POST", url + "/git-upload-pack", auth, before_attempt, _RESULT,
                         _command(b"fetch", arguments, capabilities))
        try:
            packets = _Packets(response.iter_bytes(HTTP_READ_CHUNK_BYTES))
            # have 없이 done을 보냈으니 응답은 곧바로 packfile 절이다
            if packets.next()[1] != b"packfile\n":
                raise CloneUnavailableError(FETCH_FAILED, "PROTOCOL")
            return _write_pack(packets, workspace)
        finally:
            response.close()
    except Exception as exc:  # 주입된 클라이언트마다 전송 예외 종류가 다르다
        log.warning("history pack fetch failed", exc_info=True, extra=STACK_ONLY)
        raise _fixed(exc) from None


def index_pack_function():
    """wheel의 pack 검증·인덱스 함수(없으면 None)"""
    try:
        import cremore_scan
    except ImportError:
        return None
    return getattr(cremore_scan, "git_index_pack", None)


def git_pack_class():
    """wheel의 GitPack(없으면 None)"""
    try:
        from cremore_scan import GitPack
    except ImportError:
        return None
    return GitPack


def download(client, url: str, auth: GitAuth, wants: Iterable[str], disk: CloneDisk, need: int, *,
             index_pack, filter_bytes: int = COLLECTOR_MAX_OBJECT_BYTES,
             before_attempt: Callable[[], None] | None = None, log: logging.Logger = logger) -> Workspace:
    """
    자리를 잡고 pack을 받아 검증·인덱스까지 마친 폴더

    Args:
        client: HTTP 클라이언트
        url: 저장소 git 주소
        auth: 인증·속도
        wants: 받을 커밋 SHA
        disk: 작업자 볼륨(prepare를 마친 것)
        need: 어림 필요량(need_bytes)
        index_pack: pack 검증·인덱스 함수(index_pack_function, 없으면 ENGINE_MISSING)
        filter_bytes: 받지 않을 blob 크기(서버가 filter를 알 때)
        before_attempt: 요청마다 먼저 부를 함수(요청 예산)

    Returns:
        Workspace: 잠금을 쥔 폴더(pack·pack.idx). 다 걸으면 remove, 도중에 멈추면 close

    Raises:
        CloneUnavailableError: 고정 코드(실패하면 폴더는 이미 지웠다)
    """
    if index_pack is None:
        raise CloneUnavailableError(ENGINE_MISSING)
    workspace = disk.reserve(need)
    try:
        written = fetch_pack(client, url, auth, wants, workspace, filter_bytes=filter_bytes,
                             before_attempt=before_attempt, log=log)
        try:
            objects = index_pack(str(workspace.part), str(workspace.index))
            workspace.index.chmod(0o600)  # 인덱스는 Rust가 기본 권한으로 만든다
            os.replace(workspace.part, workspace.pack)
        except ValueError as exc:
            raise CloneUnavailableError(PACK_LIMIT if str(exc) == "GIT_PACK_LIMIT" else PACK_INVALID) from None
        except OSError as exc:
            raise CloneUnavailableError(DISK_FULL, type(exc).__name__) from None
    except BaseException as exc:
        workspace.remove()
        log.warning("history pack download stopped: %s", getattr(exc, "code", type(exc).__name__))
        raise
    workspace.fetched()
    log.info("history pack downloaded: %d bytes, %d objects", written, objects)
    return workspace
