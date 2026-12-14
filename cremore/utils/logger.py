"""
로그 형식과 요청 ID

1. 레벨별 태그를 메시지 앞에 붙임: INFO [*] · DEBUG [DEBUG] · WARNING [WARN] · ERROR [ERROR]
    1-1. 탐지·차단 같은 중요 이벤트는 호출하는 쪽이 메시지를 [!]로 시작하고, 이미 태그가 있으면 그대로 둔다
2. 요청 하나(API 요청·작업자 작업)를 따라가도록 요청 ID를 |{requestId}| 형식으로 앞에 붙임
3. 예외 스택트레이스는 토큰·비밀번호처럼 보이는 값을 가린 뒤 남김
    3-1. 예외 문구에 비밀·SaaS·클라우드 응답이 실릴 수 있는 곳은 extra=STACK_ONLY로 스택과 예외 종류만 남김
4. 외부 입력을 한 줄로 만들어 로그 위조를 막음(log_safe)
"""

from __future__ import annotations

import contextvars
import logging
import re
import traceback
import uuid
from collections.abc import Iterator
from contextlib import contextmanager

from cremore.config import LOG_LEVEL

LOG_FORMAT = "%(asctime)s %(levelname)s %(name)s %(message)s"
TAGS = {logging.DEBUG: "[DEBUG]", logging.INFO: "[*]", logging.WARNING: "[WARN]", logging.ERROR: "[ERROR]",
        logging.CRITICAL: "[ERROR]"}
_TAGGED = ("[*]", "[DEBUG]", "[WARN]", "[ERROR]", "[!]")
_REQUEST_ID: contextvars.ContextVar[str | None] = contextvars.ContextVar("cremore_request_id", default=None)
# logger.warning(..., exc_info=True, extra=STACK_ONLY): 스택(파일·줄·함수)과 예외 종류만, 문구는 남기지 않는다
STACK_ONLY = {"stack_only": True}

# 비밀처럼 보이는 값: 이름=값 쌍, Bearer 토큰, URL의 계정·경로·쿼리(웹훅 URL은 경로가 비밀이다), 검증 오류의 입력값,
# 이메일(개인정보), 알려진 토큰 모양, 긴 base64·16진수 덩어리
_SECRET_PATTERNS = (
    (re.compile(r"(?i)\b(password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|authorization|"
                r"cookie|signature|credential)s?\b([\"']?\s*[:=]\s*[\"']?)([^\s\"',;&)]+)"), r"\1\2***"),
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/-]+=*"), "Bearer ***"),
    # OAuth 콜백의 인가 코드와 state(접근 로그의 경로 쿼리)
    (re.compile(r"(?i)([?&](?:code|state|code_verifier|session_state)=)[^\s&\"']+"), r"\1***"),
    (re.compile(r"(://)[^/\s:@]+:[^/\s@]+@"), r"\1***@"),
    (re.compile(r"(https?://[^/\s\"'<>?#]+)/[^\s\"'<>]*"), r"\1/***"),
    (re.compile(r"(https?://[^\s?#\"']+)\?[^\s\"']*"), r"\1?***"),
    (re.compile(r"input_value=(?:'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"|[^,\]\s]+)"), "input_value=***"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b"), "***@***"),
    (re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), "***"),
    # 탐지 규칙이 찾는 가상 키 꼴 crm_: 40자라 아래 긴 덩어리 규칙에 걸리지 않는다
    (re.compile(r"\bcrm_[A-Za-z0-9_-]{20,}"), "***"),
    (re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[abprs]-[A-Za-z0-9-]{10,})"), "***"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "***"),
    (re.compile(r"[A-Za-z0-9+/]{40,}={0,2}"), "***"),
    (re.compile(r"\b[0-9a-fA-F]{32,}\b"), "***"),
)


def _mask_secrets(text: str) -> str:
    """
    로그로 남길 문자열에서 비밀처럼 보이는 값을 가림

    Args:
        text: 예외 문구·스택트레이스 등

    Returns:
        str: 가린 문자열

    Examples:
        "token=abc123 failed" -> "token=*** failed"
    """
    for pattern, replacement in _SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def log_safe(value: object) -> str:
    """
    믿을 수 없는 텍스트를 로그에 안전한 한 줄로 바꿈

    줄바꿈과 제어 문자를 이스케이프해 값 하나가 여러 기록으로 읽히지 않게 한다.

    Args:
        value: 외부 입력

    Returns:
        str: 이스케이프한 한 줄

    Examples:
        "a\\nb" -> "a\\\\nb"
    """
    text = str(value).replace("\r", "\\r").replace("\n", "\\n")
    return "".join(ch if ch.isprintable() else f"\\x{ord(ch):02x}" for ch in text)


def _new_request_id() -> str:
    """
    새 요청 ID

    Returns:
        str: uuid4 문자열
    """
    return str(uuid.uuid4())


@contextmanager
def request_scope(request_id: str | None = None) -> Iterator[str]:
    """
    블록 안의 로그에 같은 요청 ID를 붙임

    Args:
        request_id: 쓸 ID(없으면 새로 만듦)

    Returns:
        Iterator[str]: 이 블록의 요청 ID
    """
    value = request_id or _new_request_id()
    token = _REQUEST_ID.set(value)
    try:
        yield value
    finally:
        _REQUEST_ID.reset(token)


class TagFormatter(logging.Formatter):
    """태그·요청 ID를 붙이고 예외 문구의 비밀을 가리는 포맷터"""

    def format(self, record: logging.LogRecord) -> str:
        """
        태그·요청 ID를 붙인 로그 한 줄(STACK_ONLY면 예외 문구 없이 스택과 예외 종류만)

        Args:
            record: 로그 레코드 (msg·args는 끝나면 원래대로 돌려놓는다)

        Returns:
            str: 형식을 맞춘 로그
        """
        original = record.msg, record.args
        message = record.getMessage()
        # 1. 레벨 태그 (호출하는 쪽이 이미 태그를 붙였으면 그대로 둔다)
        if not message.startswith(_TAGGED):
            message = f"{TAGS.get(record.levelno, '[*]')} {message}"
        # 2. 요청 ID
        request_id = _REQUEST_ID.get()
        if request_id:
            message = f"|{request_id}|{message}"
        record.msg, record.args = message, None
        # 3-1. STACK_ONLY면 예외 문구를 감추고 스택과 예외 종류만 남긴다
        if record.exc_info and getattr(record, "stack_only", False) and not record.exc_text:
            kind, _value, trace = record.exc_info
            record.exc_text = ("Traceback (most recent call last):\n" + "".join(traceback.format_tb(trace))
                               + f"{kind.__name__}: (message hidden)")
        try:
            return super().format(record)
        finally:
            record.msg, record.args = original

    def formatException(self, ei) -> str:
        """
        예외 스택트레이스에서 비밀처럼 보이는 값을 가림

        Args:
            ei: sys.exc_info() 튜플

        Returns:
            str: 가린 스택트레이스
        """
        return _mask_secrets(super().formatException(ei))


def configure_logging(level: int | str | None = None) -> None:
    """
    프로세스의 로그를 태그 형식으로 설정하고 프로세스를 고정(harden — 모든 진입점이 부른다)

    Args:
        level: 루트 로거 레벨 (없으면 config의 LOG_LEVEL)
    """
    handler = logging.StreamHandler()
    handler.setFormatter(TagFormatter(LOG_FORMAT))
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(LOG_LEVEL if level is None else level)
    harden()


def harden() -> None:
    """
    서버 프로세스 시작 때 한 번: 코어 덤프를 끄고(메모리의 연결 자격이 덤프 파일로 남지 않게) SDK 로거를 WARNING으로
    고정한다(요청 본문이 로그에 남지 않게)

    configure_logging()이 불러 API·작업자·Slack 수신기·SIEM 전달·토큰 갱신 진입점에 적용한다
    """
    try:
        import resource

        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ImportError, ValueError, OSError):  # Windows에는 resource가 없다
        pass
    for name in ("botocore", "boto3", "urllib3", "httpx", "httpcore"):
        logging.getLogger(name).setLevel(logging.WARNING)
