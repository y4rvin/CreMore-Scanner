"""
가린 이벤트를 프로세스 stdout에 한 줄씩 씀 (운영자의 로그 수집기가 가져간다)
"""

import logging
import sys
from collections.abc import Mapping

from cremore.engine.siem.sink_contract_model import DeliveryError, SinkProvider
from cremore.engine.siem.sinks.http_delivery_engine import json_line
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)


class JsonlSink:
    """stdout JSON Lines 출력 (jsonl, 옵션 없음)"""

    def __init__(self, options: Mapping[str, object]):
        if not isinstance(options, Mapping) or options:
            raise ValueError("SIEM_OPTIONS_INVALID")

    def send(self, event: dict) -> None:
        """
        이벤트 하나를 JSON 한 줄로 씀

        Args:
            event: 가린 이벤트

        Raises:
            DeliveryError: STDOUT_DELIVERY_FAILED·INVALID_EVENT
        """
        line = json_line(event) + "\n"
        try:
            sys.stdout.write(line)
            sys.stdout.flush()
        except Exception:
            logger.debug("send: handled exception", exc_info=True, extra=STACK_ONLY)
            raise DeliveryError("STDOUT_DELIVERY_FAILED") from None

    def close(self) -> None:
        """stdout을 닫지 않음: 호출자가 주입한 스트림이라도 프로세스의 것이다"""


PROVIDER = SinkProvider(id="jsonl", build=JsonlSink)
