"""
SIEM 출력 어댑터 계약: 어댑터는 가린 이벤트만 받고 저장소나 스캔 자격증명은 받지 않는다
"""

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Protocol

from cremore.config import (
    SIEM_RETRY_AFTER_MAX_SECONDS,
)

EVENT_FAMILIES = ("finding", "connection", "collection", "platform", "siem", "audit", "control")
# 제어면 발신 이벤트(위험도 기준). 분류는 모두 control이다
CONTROL_EVENT_TYPES = frozenset({"risk_criteria.changed"})


def event_family(event_type) -> str:
    """
    출력이 이벤트에 붙일 수 있는 이벤트 유형의 분류 (예: Splunk sourcetype)

    Args:
        event_type: 이벤트 유형 (예: 'finding.created')

    Returns:
        str: EVENT_FAMILIES 중 하나, 아니면 "other"

    Examples:
        "finding.created" -> "finding"
    """
    if event_type in CONTROL_EVENT_TYPES:
        return "control"
    family = event_type.split(".", 1)[0] if isinstance(event_type, str) else ""
    return family if family in EVENT_FAMILIES else "other"


class DeliveryError(Exception):
    """보내기 실패 (dispatcher는 예외 문구가 아니라 고정 코드만 기록한다)"""

    def __init__(self, code: str = "DELIVERY_FAILED", *, retry_after_seconds: int | None = None):
        self.code = code
        # SaaS·클라우드 힌트는 dispatcher의 재시도 대기를 늘릴 수만 있고 줄이지는 못한다 (0~86400초)
        self.retry_after_seconds = (min(SIEM_RETRY_AFTER_MAX_SECONDS, max(0, retry_after_seconds))
                                    if type(retry_after_seconds) is int else None)
        super().__init__(code)


class Sink(Protocol):
    """SIEM 출력 하나 (send·close)"""

    def send(self, event: dict) -> None:
        """
        이벤트 하나를 목적지로 보냄: 받아들여진 뒤 돌아오거나 예외를 던진다 (재시도해도 같은 event_id를 쓴다)

        Args:
            event: 가린 이벤트
        """
        ...

    def close(self) -> None:
        """출력 구현이 보유한 연결과 버퍼를 정리하는 계약이다.

        Returns:
            None: 자원 정리가 끝나면 반환한다.
        """
        ...  # 출력이 가진 연결 등을 정리한다


@dataclass(frozen=True)
class SinkProvider:
    """설치형 출력 패키지가 내놓는 출력 SaaS·클라우드 (id·build·api_version·지원 이벤트 스키마 버전)"""

    id: str
    build: Callable[[Mapping[str, object]], Sink]
    api_version: int = 1
    event_schema_versions: tuple[int, ...] = (1,)
