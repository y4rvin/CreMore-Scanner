"""
제어면 오류 코드

service는 HTTP를 모른다. controller가 code로 HTTP 상태를 정한다.
"""

from __future__ import annotations

from cremore.utils.failure import FailureReason

# 코드 -> FailureReason
CODES = {
    "VALIDATION_FAILED": FailureReason.MALFORMED,
    "FORBIDDEN": FailureReason.FORBIDDEN,
    "NOT_FOUND": FailureReason.NOT_FOUND,
    "VERSION_CONFLICT": FailureReason.CONFLICT,
    "IDEMPOTENCY_KEY_REUSED": FailureReason.CONFLICT,
    "STAGE_GUARD_FAILED": FailureReason.CONFLICT,
    "PLAN_CHANGED": FailureReason.CONFLICT,
    # main.py 스키마 미들웨어가 낸다
    "SCHEMA_UPGRADE_REQUIRED": FailureReason.UNAVAILABLE,
    # 출처 검사(controller/local_access_middleware.py): 받지 않는 Host 이름, 다른 출처의 바꾸는 요청, JSON이 아닌 본문
    "REQUEST_HOST_REFUSED": FailureReason.MISDIRECTED,
    "CROSS_ORIGIN_REFUSED": FailureReason.FORBIDDEN,
    "JSON_BODY_REQUIRED": FailureReason.MEDIA_TYPE,
}


class ControlPlaneError(Exception):
    """
    제어면 API 오류(code는 CODES의 값만)

    Args:
        code: 오류 코드
        message: 사람이 읽는 설명(분기에 쓰지 않는다)
        details: 더 필요한 정보(위치·값을 넣지 않는다)
    """

    def __init__(self, code: str, message: str = "", details: dict | None = None) -> None:
        if code not in CODES:
            raise ValueError(f"unknown control plane error code {code}")
        super().__init__(code)
        self.code, self.message, self.details = code, message or code, details or {}

    @property
    def reason(self) -> FailureReason:
        """HTTP 상태를 정할 실패 분류"""
        return CODES[self.code]
