"""전송 방식과 무관한 실패 분류.

1. 호출자는 사유 코드로 실패를 전달한다.
2. HTTP 상태나 응답 형식은 controller가 결정한다.
3. SaaS·클라우드 예외에서는 문구 없이 안전한 오류 코드만 꺼낸다(error_code).
"""

import re
from enum import StrEnum


class FailureReason(StrEnum):
    """같은 오류 문구라도 입력 오류·경합·외부 장애를 구분하기 위한 고정 코드."""

    MALFORMED = "MALFORMED"
    FORBIDDEN = "FORBIDDEN"
    NOT_FOUND = "NOT_FOUND"
    MISDIRECTED = "MISDIRECTED"
    CONFLICT = "CONFLICT"
    EXPIRED = "EXPIRED"
    TOO_LARGE = "TOO_LARGE"
    MEDIA_TYPE = "MEDIA_TYPE"
    INVALID = "INVALID"
    RATE_LIMITED = "RATE_LIMITED"
    INTERNAL = "INTERNAL"
    UNSUPPORTED = "UNSUPPORTED"
    UPSTREAM = "UPSTREAM"
    UNAVAILABLE = "UNAVAILABLE"


def error_code(exc: BaseException) -> str:
    """
    예외에서 꺼낸 안전한 오류 코드

    SaaS·클라우드 응답의 Error.Code, 예외의 code 속성, 예외 클래스 이름 중 형식이 맞는 첫 값을 쓴다(오류 문구는 쓰지 않는다).

    Args:
        exc: 예외

    Returns:
        str: 오류 코드, 맞는 값이 없으면 'ProviderError'

    Examples:
        ClientError(Error.Code='AccessDenied') -> 'AccessDenied'
    """
    response = getattr(exc, "response", None)
    detail = response.get("Error") if isinstance(response, dict) else None
    candidates = [detail.get("Code") if isinstance(detail, dict) else None,
                  getattr(exc, "code", None), type(exc).__name__]
    return next((code for code in candidates if isinstance(code, str)
                 and re.fullmatch(r"(?:[A-Za-z][A-Za-z0-9_.-]{0,79}|[1-5][0-9]{2})", code)), "ProviderError")
