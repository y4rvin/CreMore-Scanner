"""승인된 읽기 호출 동안 AWS SDK 요청·응답 세부를 로그에서 뺀다"""
from __future__ import annotations

import logging
from contextlib import contextmanager
from contextvars import ContextVar
from threading import Lock

_QUIET = ContextVar("aws_sdk_private_call", default=False)
_LOCK = Lock()
_FACTORY = None
_NAMES = ("botocore", "boto3", "urllib3")


def _install():
    """로그 레코드 생성기를 한 번만 감싸, 조용한 구간의 SDK 로그 문구를 고정 문구로 바꾸게 함"""
    global _FACTORY
    with _LOCK:
        previous = logging.getLogRecordFactory()
        if previous is _FACTORY:
            return

        def factory(name, level, fn, lno, msg, args, exc_info, func=None, sinfo=None, **kwargs):
            """조용한 구간의 SDK 로그 레코드는 문구·인자·예외를 고정 문구로 바꿔 만든다"""
            if (_QUIET.get() and isinstance(name, str)
                    and any(name == prefix or name.startswith(prefix + ".") for prefix in _NAMES)):
                msg, args, exc_info, sinfo = "AWS SDK request details omitted", (), None, None
            return previous(name, level, fn, lno, msg, args, exc_info, func, sinfo, **kwargs)

        _FACTORY = factory
        logging.setLogRecordFactory(factory)


@contextmanager
def quiet_sdk_logs():
    """
    블록 안에서 botocore·boto3·urllib3 로그의 문구·인자·예외를 고정 문구로 바꿈

    Returns:
        Iterator[None]: 문맥 관리자
    """
    # 핸들러나 다른 생성기가 인자를 보기 전에 가린다. 비밀 목록을 들고 있거나 로그 레벨을 바꾸지 않는다
    _install()
    token = _QUIET.set(True)
    try:
        yield
    finally:
        _QUIET.reset(token)
