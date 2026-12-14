"""
Falcon LogScale 구조화 수집 출력 (Falcon NG-SIEM 커넥터가 아니다)

https://library.humio.com/logscale-api/api-ingest-structured-data.html
https://library.humio.com/logscale-api/api-ingest.html
"""

from cremore.engine.siem.sink_contract_model import SinkProvider, event_family
from cremore.engine.siem.sinks.http_delivery_engine import HTTPSink, event_time


class LogScaleSink(HTTPSink):
    """LogScale 출력 (logscale, /api/v1/ingest/humio-structured)"""

    def __init__(self, options):
        super().__init__(options, require_token=True,
                         required_path="/api/v1/ingest/humio-structured")

    def send(self, event: dict) -> None:
        """
        이벤트 하나를 구조화 수집 형식으로 보냄

        Args:
            event: 가린 이벤트

        Raises:
            DeliveryError: HTTP 전달 오류 코드·INVALID_EVENT_TIME
        """
        # 이벤트 분류를 tag로 넣어 종류마다 자기 datasource에 들어가게 한다(finding·connection·collection·platform 등 적고 고정된 값)
        self._post([{"tags": {"source": "cremore", "family": event_family(event.get("event_type"))}, "events": [
            {"timestamp": event_time(event).isoformat(), "attributes": event},
        ]}], status=200)


PROVIDER = SinkProvider(id="logscale", build=LogScaleSink)
