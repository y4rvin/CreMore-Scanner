"""고객 측 수집기 API의 멱등 요청과 받은 설정으로 만드는 탐지기.

1. 같은 요청을 제한된 횟수만 다시 보낸다.
2. 응답 본문을 제한하고 실패는 고정 코드로 돌려준다.
3. 연결 설정의 규칙·꺼진 탐지기로 서버와 같은 탐지기를 만들고 지문 계약이 같은지 확인한다.
"""
import logging
import time

import httpx

from cremore.config import (
    COLLECTOR_CLI_ATTEMPTS,
    COLLECTOR_CLI_BACKOFF_FACTOR,
    COLLECTOR_CLI_MAX_RESPONSE_BYTES,
)
from cremore.utils.http_client import bounded_request
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

def requester(client, base, collector_token):
    """클라이언트·연결 주소에 묶인 API 요청 함수를 돌려준다.

    Args:
        client: 연결 수명을 호출자가 관리하는 HTTP 클라이언트.
        base: CreMore 수집 API 기준 주소.
        collector_token: 이 연결에 발급한 수집기 인증 토큰.

    Returns:
        Callable: method·suffix·body를 받아 멱등 재시도 후 JSON을 반환하는 요청 함수.
    """
    def request(method, suffix="", body=None):
        """CreMore API에 요청 하나를 보내고 JSON 응답을 돌려준다 (일시 오류는 정해진 횟수까지 다시 시도, 끝내 안 되면 ValueError)"""
        # 시작 UUID·바뀌지 않는 묶음·종료 본문은 멱등이다. 응답을 잃으면 같은 요청을 다시 보내고 새 실행을 만들지 않는다
        for attempt in range(COLLECTOR_CLI_ATTEMPTS):
            try:
                response = bounded_request(client, method, base + suffix, json=body,
                    headers={"X-Cremore-Collector-Token": collector_token}, follow_redirects=False,
                    max_response_bytes=COLLECTOR_CLI_MAX_RESPONSE_BYTES)
            except httpx.TransportError:
                logger.warning("COVERAGE_API_TRANSPORT_FAILED", exc_info=True, extra=STACK_ONLY)
                response = None
            if response is not None and response.status_code in (200, 201):
                return response.json()
            if response is not None and response.status_code not in (429, 500, 502, 503, 504):
                break
            if attempt < COLLECTOR_CLI_ATTEMPTS - 1:
                time.sleep(COLLECTOR_CLI_BACKOFF_FACTOR ** attempt)
        raise ValueError("COVERAGE_API_REQUEST_FAILED")

    return request


def detection_engine(config, fingerprint_key):
    """수집 설정(규칙·꺼진 탐지기·계약)으로 서버와 같은 탐지기를 만든다 (고객 측 수집기가 쓴다)

    Args:
        config: 수집 설정 응답 (rules·disabled_detectors·contract)
        fingerprint_key: 지문 키 (32바이트 이상)

    Returns:
        tuple: (DetectionEngine, 계약 dict). 계산한 계약이 설정의 계약과 다르면 ValueError(FINGERPRINT_CONTRACT_MISMATCH)
    """
    from cremore.engine.coverage.coverage_model import Contract, digest
    from cremore.engine.detection.custom_rule_engine import rule_definition, rule_detection_policy
    from cremore.engine.detection.detection_engine import DetectionEngine, EngineConfig
    from cremore.engine.detection.rule_catalog_engine import builtin_definitions
    from cremore.engine.model.domain_model import CustomRule

    rules = [r for item in config["rules"] if (r := CustomRule.model_validate(item)).purpose == "secret"]
    disabled = set(config.get("disabled_detectors") or [])
    has_policy = config.get("disabled_detectors") is not None
    builtins = [definition for definition in builtin_definitions() if definition.catalog.id not in disabled
                and (has_policy or definition.catalog.default_enabled)]
    engine = DetectionEngine(EngineConfig(fingerprint_key=fingerprint_key), definitions=builtins + [rule_definition(rule) for rule in rules])
    policy = digest([engine.detection_digest, {rule_definition(rule).catalog.id: rule_detection_policy(rule) for rule in rules}])
    contract = Contract(engine_digest=engine.detection_digest, policy_digest=policy).model_dump()
    if contract != config["contract"]:
        raise ValueError("FINGERPRINT_CONTRACT_MISMATCH")
    return engine, contract
