"""실패 사유를 기존 HTTP 응답 상태에 대응시킨다.

1. engine·service는 고정 사유 코드만 전달한다.
2. 응답 경계에서 기존 상태 코드로 바꾸며 본문과 헤더는 각 핸들러가 보존한다.
"""

from cremore.utils.failure import FailureReason

FAILURE_HTTP_STATUS = {
    FailureReason.MALFORMED: 400,
    FailureReason.FORBIDDEN: 403,
    FailureReason.NOT_FOUND: 404,
    FailureReason.MISDIRECTED: 421,
    FailureReason.CONFLICT: 409,
    FailureReason.EXPIRED: 410,
    FailureReason.TOO_LARGE: 413,
    FailureReason.MEDIA_TYPE: 415,
    FailureReason.INVALID: 422,
    FailureReason.RATE_LIMITED: 429,
    FailureReason.INTERNAL: 500,
    FailureReason.UNSUPPORTED: 501,
    FailureReason.UPSTREAM: 502,
    FailureReason.UNAVAILABLE: 503,
}


def http_status(reason: FailureReason) -> int:
    """실패 분류에 맞는 응답 상태를 반환한다.

    Args:
        reason: 내부의 고정 실패 분류 코드.

    Returns:
        int: 이 분류에 대응하는 기존 HTTP 상태.
    """
    return FAILURE_HTTP_STATUS[reason]
