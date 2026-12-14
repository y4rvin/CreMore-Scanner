"""
Splunk HTTP Event Collector event 엔드포인트 출력 (받아들여졌다고 indexer ACK인 것은 아니다)
"""

import logging

from cremore.engine.siem.sink_contract_model import DeliveryError, SinkProvider, event_family
from cremore.engine.siem.sinks.http_delivery_engine import HTTPSink, event_time
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)


class SplunkHECSink(HTTPSink):
    """Splunk HEC 출력 (splunk_hec, /services/collector/event)"""

    def __init__(self, options):
        super().__init__(options, scheme="Splunk", require_token=True,
                         required_path="/services/collector/event")

    def send(self, event: dict) -> None:
        """
        이벤트 하나를 HEC로 보냄 (응답 code가 0이어야 받아들여진 것이다)

        Args:
            event: 가린 이벤트

        Raises:
            DeliveryError: HEC_RESPONSE_REJECTED·INVALID_EVENT_TIME 또는 HTTP 전달 오류 코드
        """
        # 이벤트 분류마다 sourcetype 하나: cremore:finding은 원래 뜻을 지키고, 운영 이벤트(cremore:connection·
        # cremore:platform 등)는 자기 sourcetype을 받는다
        sourcetype = "cremore:" + event_family(event.get("event_type"))
        response = self._post({"event": event, "time": event_time(event).timestamp(),
                               "source": "cremore", "sourcetype": sourcetype}, status=200)
        try:
            result = response.json()
            if not isinstance(result, dict) or type(result.get("code")) is not int or result["code"] != 0:
                raise ValueError
        except (TypeError, ValueError, RecursionError):
            logger.debug("send: handled exception", exc_info=True, extra=STACK_ONLY)
            raise DeliveryError("HEC_RESPONSE_REJECTED") from None


PROVIDER = SinkProvider(id="splunk_hec", build=SplunkHECSink)
