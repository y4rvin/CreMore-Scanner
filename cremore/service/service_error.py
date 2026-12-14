"""
service 흐름을 끝내는 오류

1. ServiceError: 실패 분류와 detail을 전달하고, controller가 HTTP 응답을 결정한다
2. parse_uuid: 사용자가 보낸 id를 UUID로 해석하고, 형식이 틀리면 INVALID로 거절한다
"""

from __future__ import annotations

import uuid

from cremore.utils.failure import FailureReason


class ServiceError(Exception):
    """
    요청을 더 진행할 수 없을 때 service가 던지는 오류

    고정 실패 분류와 사유 문자열만 든다. 응답 상태와 모양은 controller가 정한다.

    Args:
        reason: 실패 분류 (예: NOT_FOUND, CONFLICT, INVALID)
        detail: 사유 코드나 문장 (예: "scope profile not found")
    """

    def __init__(self, reason: FailureReason, detail: str, *, details: dict | None = None) -> None:
        super().__init__(detail)
        self.reason, self.detail = reason, detail
        self.details = details


def parse_uuid(value, what: str) -> uuid.UUID:
    """
    사용자가 보낸 id를 UUID로 해석

    Args:
        value: 경로·본문에서 받은 값
        what: 오류 문장에 쓸 이름 (예: "profile_id")

    Returns:
        uuid.UUID: 해석한 값

    Examples:
        parse_uuid("not-a-uuid", "profile_id") -> ServiceError(FailureReason.INVALID, "profile_id must be a UUID")
    """
    try:
        return uuid.UUID(str(value))
    except (ValueError, AttributeError, TypeError):
        raise ServiceError(FailureReason.INVALID, f"{what} must be a UUID") from None
