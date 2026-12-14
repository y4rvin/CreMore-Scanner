"""
문서 하나를 파싱하는 고정된 자원 제한 파서 프로세스: 파일·URL·프로그램을 의도적으로 열지 않는다

1. 어떤 파서도 불러오기 전에 진단 출력을 끈다(오류 문구에 문서 내용이 실릴 수 있다)
2. 요청 헤더 한 줄(한도·확장자)을 읽고 메모리 한도를 건다
3. 문서 바이트를 읽어 파싱하고 고정 필드 JSON 헤더 한 줄과 텍스트로 답한다(frame)

OS 보안 sandbox가 아니다: 배포 격리는 여전히 필요하다.
"""

import json
import logging
import os
import sys
import warnings


def memory_limit(amount):
    """
    이 프로세스에 메모리 한도를 건다(POSIX는 RLIMIT_AS와 core 덤프 0, Windows는 Job 객체)

    Args:
        amount: 메모리 한도(바이트)

    Returns:
        Windows면 프로세스가 끝날 때까지 쥐고 있어야 하는 Job 핸들, 그 밖에는 None
    """
    if os.name == "posix":
        import resource

        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        if sys.platform == 'darwin':
            # macOS does not enforce RLIMIT_AS. Fail closed if RSS accounting is
            # unavailable; a watchdog complements input/output, CPU and wall limits.
            import ctypes
            import threading

            library = ctypes.CDLL('/usr/lib/libproc.dylib', use_errno=True)
            library.proc_pidinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64,
                                            ctypes.c_void_p, ctypes.c_int]
            library.proc_pidinfo.restype = ctypes.c_int
            buffer = ctypes.create_string_buffer(256)

            def exceeded():
                size = library.proc_pidinfo(os.getpid(), 4, 0, buffer, len(buffer))
                if size < 16:
                    raise OSError('PARSER_MEMORY_ACCOUNTING_UNAVAILABLE')
                return int.from_bytes(buffer.raw[8:16], sys.byteorder) > amount

            if exceeded():
                raise MemoryError('PARSER_RESOURCE_LIMIT')

            def monitor():
                interval = threading.Event()
                while not interval.wait(0.05):
                    try:
                        if exceeded():
                            os._exit(1)
                    except OSError:
                        os._exit(1)

            threading.Thread(target=monitor, daemon=True, name='parser-rss-limit').start()
            return None
        resource.setrlimit(resource.RLIMIT_AS, (amount, amount))
        return None
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        class BasicLimits(ctypes.Structure):
            _fields_ = [("process_time", ctypes.c_int64), ("job_time", ctypes.c_int64),
                        ("flags", wintypes.DWORD), ("min_set", ctypes.c_size_t),
                        ("max_set", ctypes.c_size_t), ("active", wintypes.DWORD),
                        ("affinity", ctypes.c_size_t), ("priority", wintypes.DWORD),
                        ("scheduling", wintypes.DWORD)]

        class ExtendedLimits(ctypes.Structure):
            _fields_ = [("basic", BasicLimits), ("io", ctypes.c_uint64 * 6),
                        ("process_memory", ctypes.c_size_t), ("job_memory", ctypes.c_size_t),
                        ("peak_process", ctypes.c_size_t), ("peak_job", ctypes.c_size_t)]

        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
        kernel.CreateJobObjectW.restype = wintypes.HANDLE
        kernel.GetCurrentProcess.restype = wintypes.HANDLE
        kernel.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
        kernel.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        job = kernel.CreateJobObjectW(None, None)
        limits = ExtendedLimits()
        limits.basic.flags = 0x100  # JOB_OBJECT_LIMIT_PROCESS_MEMORY
        limits.process_memory = amount
        if not job or not kernel.SetInformationJobObject(job, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
            raise OSError("parser memory limit unavailable")
        if not kernel.AssignProcessToJobObject(job, kernel.GetCurrentProcess()):
            raise OSError("parser memory limit unavailable")
        return job  # 이 프로세스가 끝날 때까지 쥐고 있는다
    return None


def frame(result):
    """
    파서의 유일한 출력: 고정 필드 JSON 헤더 한 줄과 텍스트 바이트

    Args:
        result: ExtractionResult

    Returns:
        bytes: {"format", "complete", "reason", "size"} 헤더 + 줄바꿈 + 텍스트
    """
    response = {"format": result.format, "complete": result.complete,
                "reason": result.reason, "size": len(result.data), "segments": result.segments}
    return json.dumps(response, ensure_ascii=False).encode("utf-8") + b"\n" + result.data


def main():
    """요청 하나를 읽어 파싱하고 응답한다(입력이 한도를 넘으면 아무것도 쓰지 않고 끝낸다)"""
    from extraction_contract_engine import ExtractionLimits

    # 1. 어떤 파서도 불러오기 전에 진단 출력을 끈다. 오류 문구에 내용이 실릴 수 있어 작업자에게는
    # 고정 상태 어휘만 돌아간다.
    logging.disable(logging.CRITICAL)
    warnings.simplefilter("ignore")
    # 2. 요청 헤더와 메모리 한도
    header = sys.stdin.buffer.readline(4096)
    request = json.loads(header)
    limits = ExtractionLimits(**request["limits"])
    memory_job = memory_limit(limits.memory_bytes)
    # 3. 문서 읽기·파싱·응답
    data = sys.stdin.buffer.read(limits.input_bytes + 1)
    if len(data) > limits.input_bytes:
        return
    from document_format_engine import parse

    sys.stdout.buffer.write(frame(parse(data, request["suffix"], limits)))
    sys.stdout.buffer.flush()
    del memory_job


if __name__ == "__main__":
    try:
        main()
    except Exception:  # noqa: BLE001 -- 파서 traceback이나 문서 텍스트를 절대 내보내지 않는다
        # 부모는 0이 아닌 종료를 안전한 불완전 결과로 바꾼다. 특히 메모리 한도·디코더 예외를
        # stderr에 찍지 않는다.
        sys.exit(1)
