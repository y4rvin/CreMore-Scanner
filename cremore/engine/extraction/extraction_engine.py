"""
탐지기 입력용 문서 추출(크기·시간 제한), 스캔 파이프라인 전용

1. 일반 텍스트·바이너리·HWP 3은 빠른 경로로 이 프로세스에서 읽는다(파서를 띄우지 않는다)
2. 그 밖의 문서는 파서 프로세스로 넘긴다: 익명 파이프로 바이트를 보내고 다른 파이프로 크기가 제한된 UTF-8을 받는다(임시 파일 없음)
    2-1. POSIX: 상주 파서 서버 하나(parser_server_engine.py)가 문서마다 새 자식을 fork한다
    2-2. 그 밖(Windows): 문서마다 자기 프로세스(parser_worker_engine.py)를 띄운다
3. 두 경로 모두 자식의 종료 상태와 응답 틀을 같은 방식으로 해석하고 고정 어휘(형식 이름·사유 코드)만 받아들인다(_result)
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import selectors
import signal
import subprocess
import sys
import threading
import time
from dataclasses import asdict
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path, PurePosixPath

from cremore.config import (
    EXTRACTION_POLL_SECONDS,
    EXTRACTION_RECYCLE_DOCUMENTS,
    EXTRACTION_SERVER_MARGIN_SECONDS,
    EXTRACTION_SHUTDOWN_SECONDS,
)
from cremore.engine.extraction.extraction_contract_engine import (
    DEFAULT_LIMITS,
    EXTRACTOR_EPOCH,
    PLAIN_KINDS,
    ExtractionLimits,
    ExtractionResult,
    kind,
    plain_content,
)
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

__all__ = ["DEFAULT_LIMITS", "ExtractionLimits", "ExtractionResult", "cache_digest", "extract"]

# 설정이 아닌 내부 스위치: os.fork가 없는 곳(Windows)은 문서마다 프로세스를 띄우는 경로만 쓴다
_FORK_SERVER = hasattr(os, "fork")
_SERVER_SCRIPT = Path(__file__).with_name("parser_server_engine.py")
# glibc의 적응형 mmap 임계값은 큰 응답이 서버 힙을 키우게 해서, 자식의 메모리 한도가 앞선 문서에 따라 달라진다.
# 고정 임계값이면 큰 블록을 해제할 때 시스템에 돌려준다. 이 프로세스의 환경변수는 이것 말고 넘기지 않는다.
_SERVER_ENV = {"MALLOC_MMAP_THRESHOLD_": "131072"}
_FORMAT = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
_REASON = re.compile(r"|[A-Z][A-Z_]{0,63}")


def _parser_versions():
    """설치된 파서 라이브러리 판(없으면 "missing"), 추출 캐시 digest에 들어간다"""
    result = {}
    for name in ("pypdf", "olefile", "defusedxml", "striprtf"):
        try:
            result[name] = version(name)
        except PackageNotFoundError:
            result[name] = "missing"
    return result


_PARSER_VERSIONS = _parser_versions()


def cache_digest(engine_digest: str, *, limits: ExtractionLimits = DEFAULT_LIMITS) -> str:
    """
    추출 캐시 digest

    탐지 엔진 digest·추출기 epoch·한도·파서 라이브러리 판 중 하나라도 바뀌면 캐시한 추출 결과를 다시 쓰지 않는다.

    Args:
        engine_digest: 탐지 엔진 digest
        limits: 추출 한도

    Returns:
        str: SHA-256 16진수
    """
    policy = [engine_digest, EXTRACTOR_EPOCH, asdict(limits), _PARSER_VERSIONS]
    return hashlib.sha256(json.dumps(policy, sort_keys=True).encode("ascii")).hexdigest()


def extract(data: bytes, *, filename: str = "", limits: ExtractionLimits = DEFAULT_LIMITS,
            progress=None) -> ExtractionResult:
    """
    바이트를 탐지기 입력 텍스트로 추출

    Args:
        data: 객체 바이트
        filename: 객체 이름 (확장자는 해석을 바꾸지 않고 파서 요청에만 실린다)
        limits: 추출 한도
        progress: 파서를 기다리는 동안 약 0.2초마다 부를 함수(취소·진행 확인, 없으면 None)

    Returns:
        ExtractionResult: 추출한 UTF-8과 형식·완전성·사유. 입력이 한도를 넘으면 INPUT_LIMIT,
            미디어면 MEDIA_FORMAT, 읽지 않는 컨테이너면 UNSUPPORTED_FORMAT
    """
    if len(data) > limits.input_bytes:
        return ExtractionResult(reason="INPUT_LIMIT")
    suffix = PurePosixPath(filename.split("?", 1)[0].replace("\\", "/")).suffix.lower()
    file_kind = kind(data, suffix)
    if file_kind == "image":
        return ExtractionResult(format="image", reason="MEDIA_FORMAT")
    if file_kind == "unsupported":
        return ExtractionResult(reason="UNSUPPORTED_FORMAT")
    # 1. 일반 텍스트·바이너리 빠른 경로
    if file_kind in PLAIN_KINDS:
        # 일반 텍스트는 입력 한도까지 통째로 낸다 — 탐지 엔진이 겹치는 조각으로 나눠 끝까지 본다. 문서 파서의 출력 한도
        # text_bytes는 이 길에 쓰지 않는다
        result = plain_content(data, file_kind, limits.input_bytes)
        if len(result.data) > limits.input_bytes:
            return ExtractionResult(result.data[:limits.input_bytes], result.format, False,
                                    result.reason or "TEXT_LIMIT")
        return result
    # 2. 파서 프로세스
    if progress is not None:
        progress()
    # 확장자는 해석을 바꾸지 않는다(바이트가 정한다). 길이를 잘라 두 파서 경로 모두 요청 헤더가 짧은 한 줄로 남게 한다
    request = {"limits": asdict(limits), "suffix": suffix[:32]}
    # 2-1. POSIX는 상주 파서 서버, 2-2. 그 밖은 문서마다 새 프로세스
    if _FORK_SERVER:
        return _SERVER.extract(request, data, limits, file_kind, progress)
    return _spawn(request, data, limits, file_kind, progress)


def _result(returncode, output, limits, file_kind):
    """두 파서 경로가 자식의 종료 상태와 응답 틀을 같은 방식으로 해석"""
    from cremore.engine.extraction.extraction_contract_engine import FRAME_HEADER_BYTES
    if returncode or len(output) > limits.text_bytes + FRAME_HEADER_BYTES:
        return ExtractionResult(format=file_kind, reason="PARSER_RESOURCE_LIMIT")
    try:
        header, text = output.split(b"\n", 1)
        fields = json.loads(header)
        if len(header) > FRAME_HEADER_BYTES or fields["size"] != len(text) or len(text) > limits.text_bytes:
            raise ValueError
        segments = fields.get('segments', [])
        if not isinstance(segments, list) or len(segments) > limits.members + 1:
            raise ValueError
        end = 0
        for row in segments:
            if not isinstance(row, list) or len(row) != 3:
                raise ValueError
            left, right, member = row
            if (type(left) is not int or type(right) is not int
                    or not end <= left <= right <= len(text)
                    or not isinstance(member, str) or len(member.encode('utf-8')) > 512
                    or any(ord(c) < 32 for c in member)):
                raise ValueError
            end = right
        result = ExtractionResult(text, fields["format"], fields["complete"], fields["reason"],
                                  tuple(tuple(row) for row in segments))
        # 파서에서 나오는 것은 고정 어휘뿐이다: 형식 이름과, 완전성 표시와 맞는 사유 코드
        if (type(result.complete) is not bool or not isinstance(result.format, str)
                or not isinstance(result.reason, str) or not _FORMAT.fullmatch(result.format)
                or not _REASON.fullmatch(result.reason) or result.complete == bool(result.reason)):
            raise ValueError
        return result
    except (ValueError, KeyError, TypeError):
        logger.debug("_result: handled exception", exc_info=True, extra=STACK_ONLY)
        return ExtractionResult(format=file_kind, reason="PARSER_FAILURE")


def _spawn(request, data, limits, file_kind, progress):
    """문서 하나에 파서 프로세스 하나를 띄워 추출(os.fork가 없는 곳)"""
    # 고정된 형제 스크립트를 실행해 파서 프로세스에 SaaS·클라우드·DB 모듈을 불러오지 않는다. 형제 모듈은 보통의
    # 스크립트 import로 찾으며, sys.path를 동적으로 고치거나 믿을 수 없는 프로그램 경로를 쓰지 않는다.
    command = [sys.executable, "-B", "-E", "-s", str(Path(__file__).with_name("parser_worker_engine.py"))]
    payload = json.dumps(request).encode("ascii") + b"\n" + data
    try:
        process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL,
                                   # 수집기 자격증명·프록시·클라우드 신원·DB URL을
                                   # 파서에 넘기지 않는다.
                                   env={k: os.environ[k] for k in ("SystemRoot", "WINDIR")
                                        if k in os.environ} if os.name == "nt" else {},
                                   close_fds=True,
                                   creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0)
    except OSError:
        logger.warning("_spawn: handled exception", exc_info=True, extra=STACK_ONLY)
        return ExtractionResult(format=file_kind, reason="PARSER_UNAVAILABLE")
    deadline = time.monotonic() + limits.seconds
    try:
        pending = payload
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return ExtractionResult(format=file_kind, reason="PARSE_TIMEOUT")
            try:
                output, _ = process.communicate(input=pending, timeout=min(EXTRACTION_POLL_SECONDS, remaining))
                break
            except subprocess.TimeoutExpired:
                pending = None
                if progress is not None:
                    progress()
        return _result(process.returncode, output, limits, file_kind)
    finally:
        # 취소·진행 확인 예외는 프로세스를 거둔 뒤에 올라간다
        if process.poll() is None:
            process.kill()
        process.communicate()


class _Fault(Exception):
    """문서가 아니라 파서 서버가 실패함. 사유는 다시 시도할 수 있는 것이다"""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class _ForkServer:
    """
    parser_server_engine.py의 부모 쪽: 스캔 프로세스마다 상주 파서 서버 하나

    요청은 잠금으로 하나씩 보낸다. 프로토콜을 어기거나 파이프를 닫거나 시간 한도를 `margin` 넘게 넘긴 서버는
    버리고 다음 문서에서 새로 띄운다. 자식이 신호로 죽은 서버와 `recycle_after`개 문서를 처리한 서버도 같다.
    """

    recycle_after = EXTRACTION_RECYCLE_DOCUMENTS
    # limits.seconds를 넘어 이만큼(초) 지나면 서버 자체가 멈춘 것으로 본다. 서버 시작과 느린 디스크에서 파서를
    # 불러오는 시간도 포함한다. 파싱 시간 한도는 서버가 직접 지키므로 이만큼 기다리는 것은 고장 난 서버뿐이다.
    margin = EXTRACTION_SERVER_MARGIN_SECONDS

    def __init__(self):
        self.lock = threading.Lock()
        self.process = None
        self.served = 0

    def forget(self):
        """fork한 자식에서 부모의 서버를 잊음(파이프만 닫고 서버 프로세스는 건드리지 않는다)"""
        # 이 프로세스를 fork한 사본은 부모의 서버 파이프를 함께 쓰면 안 된다
        self.lock = threading.Lock()
        if self.process is not None:
            for stream in (self.process.stdin, self.process.stdout):
                try:
                    stream.close()
                except OSError as exc:
                    logger.debug("_ForkServer.forget: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        self.process, self.served = None, 0

    def stop(self):
        """서버를 닫고 거둠. 정상 종료하지 않았으면 프로세스 그룹째 죽인다"""
        process, self.process, self.served = self.process, None, 0
        if process is None:
            return
        for stream in (process.stdin, process.stdout):
            try:
                stream.close()
            except OSError as exc:
                logger.debug("_ForkServer.stop: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        # 파이프를 닫으면 정상 서버는 실행 중인 자식을 죽여 거두고 0으로 끝난다
        try:
            process.wait(timeout=EXTRACTION_SHUTDOWN_SECONDS)
        except subprocess.TimeoutExpired as exc:
            logger.debug("_ForkServer.stop: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        if process.returncode != 0:
            # 멈췄거나 죽었거나 요청 도중 죽임: 파서 자식이 아직 돌 수 있다. 서버를 거두지 않았거나 그룹에 자식이
            # 남아 있는 동안 그룹 id는 서버의 것으로 남는다.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except OSError as exc:
                logger.debug("_ForkServer.stop: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            process.wait()

    def extract(self, request, data, limits, file_kind, progress):
        """잠금을 기다리며(그동안 progress) 문서 하나를 서버로 추출

        Args:
            request: 자식 파서에 전달할 형식·제한 헤더.
            data: 추출할 문서 바이트.
            limits: 시간·메모리·출력 크기 제한.
            file_kind: 결과에 남길 문서 형식.
            progress: 잠금 대기와 처리 중 lease를 확인할 선택 콜백.

        Returns:
            ExtractionResult: 추출 텍스트와 완전성·중단 사유.
        """
        lock = self.lock
        while not lock.acquire(timeout=EXTRACTION_POLL_SECONDS):
            if progress is not None:
                progress()
        try:
            return self._extract(request, data, limits, file_kind, progress)
        finally:
            lock.release()

    def _extract(self, request, data, limits, file_kind, progress):
        """필요하면 서버를 (다시) 띄우고 요청 하나를 주고받아 추출 결과로 바꿈"""
        if self.process is not None and (self.served >= self.recycle_after
                                         or self.process.poll() is not None):
            self.stop()
        if self.process is None:
            try:
                # parser_worker_engine.py와 같은 격리: 고정된 형제 스크립트, 물려받는 환경변수(수집기 자격증명·
                # 프록시·DB URL)와 핸들 없음.
                process = subprocess.Popen(
                    [sys.executable, "-B", "-E", "-s", str(_SERVER_SCRIPT)],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                    env=dict(_SERVER_ENV), close_fds=True, start_new_session=True)
            except OSError:
                logger.warning("_extract: handled exception", exc_info=True, extra=STACK_ONLY)
                return ExtractionResult(format=file_kind, reason="PARSER_UNAVAILABLE")
            os.set_blocking(process.stdin.fileno(), False)
            os.set_blocking(process.stdout.fileno(), False)
            self.process = process
        self.served += 1
        header = json.dumps({**request, "size": len(data)}).encode("ascii") + b"\n"
        try:
            status, returncode, output = self._exchange(header, data, limits, progress)
        except _Fault as fault:
            logger.debug("_extract: handled exception", exc_info=True, extra=STACK_ONLY)
            self.stop()
            return ExtractionResult(format=file_kind, reason=fault.reason)
        except BaseException:
            self.stop()  # 요청 도중 취소: 이 서버의 상태를 알 수 없다
            raise
        if status == "timeout":
            result = ExtractionResult(format=file_kind, reason="PARSE_TIMEOUT")
        elif status == "oversized":
            result = ExtractionResult(format=file_kind, reason="PARSER_RESOURCE_LIMIT")
        elif returncode == -signal.SIGKILL:
            # 밖에서 죽임(예: OOM killer): 문서에 대해서는 아무것도 알려 주지 않는다
            result = ExtractionResult(format=file_kind, reason="PARSER_UNAVAILABLE")
        else:
            result = _result(returncode, output, limits, file_kind)
        if returncode < 0:
            # 자식이 신호로 죽음: 다음 문서는 새 서버를 받아, 같은 메모리 배치·상태에서 충돌이 되풀이되지 않게 한다
            self.stop()
        return result

    def _exchange(self, header, data, limits, progress):
        """요청을 쓰고 응답을 막힘 없이 읽음, 0.2초마다 progress"""
        to_server, from_server = self.process.stdin.fileno(), self.process.stdout.fileno()
        pending = [memoryview(header), memoryview(data)]
        reply = bytearray()
        fields = None
        from cremore.engine.extraction.extraction_contract_engine import FRAME_HEADER_BYTES
        cap = limits.text_bytes + FRAME_HEADER_BYTES
        now = time.monotonic()
        deadline, tick = now + limits.seconds + self.margin, now + 0.2
        with selectors.DefaultSelector() as selector:
            selector.register(to_server, selectors.EVENT_WRITE)
            selector.register(from_server, selectors.EVENT_READ)
            while True:
                now = time.monotonic()
                if now >= tick:
                    if progress is not None:
                        progress()
                    tick = now + 0.2
                if now >= deadline:
                    raise _Fault("PARSE_TIMEOUT")
                for key, _ in selector.select(min(tick, deadline) - now):
                    try:
                        if key.fd == to_server:
                            pending[0] = pending[0][os.write(to_server, pending[0]):]
                            if not pending[0]:
                                pending.pop(0)
                            if not pending:
                                selector.unregister(to_server)
                            continue
                        chunk = os.read(from_server, 1 << 20)
                    except BlockingIOError as exc:
                        logger.debug("_ForkServer._exchange: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
                        continue
                    except OSError:
                        logger.warning("_exchange: handled exception", exc_info=True, extra=STACK_ONLY)
                        raise _Fault("PARSER_UNAVAILABLE") from None
                    if not chunk:
                        raise _Fault("PARSER_UNAVAILABLE")
                    reply += chunk
                    if fields is None:
                        end = reply.find(b"\n")
                        if end < 0:
                            if len(reply) > 4096:
                                raise _Fault("PARSER_UNAVAILABLE")
                            continue
                        fields = _reply_fields(reply[:end], cap)
                        del reply[:end + 1]
                    # 서버는 요청을 다 받은 뒤에만, 정확히 `size` 바이트로 답한다
                    if pending or len(reply) > fields["size"]:
                        raise _Fault("PARSER_UNAVAILABLE")
                    if len(reply) == fields["size"]:
                        return fields["status"], fields["returncode"], bytes(reply)


def _reply_fields(line, cap):
    """서버 응답 헤더 한 줄을 검사(어기면 _Fault(PARSER_UNAVAILABLE))"""
    try:
        fields = json.loads(line)
        status, returncode, size = fields["status"], fields["returncode"], fields["size"]
    except (ValueError, KeyError, TypeError):
        logger.debug("_reply_fields: handled exception", exc_info=True, extra=STACK_ONLY)
        raise _Fault("PARSER_UNAVAILABLE") from None
    if (status not in ("exit", "timeout", "oversized") or type(returncode) is not int
            or type(size) is not int or not 0 <= size <= (cap if status == "exit" else 0)):
        raise _Fault("PARSER_UNAVAILABLE")
    return fields


_SERVER = _ForkServer()
if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_SERVER.forget)
