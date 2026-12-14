"""
고객 측 AWS 수집 진입점 (cremore-coverage): SaaS·클라우드 값을 출력하거나 저장하지 않는다

1. 인자와 환경변수(CREMORE_COLLECTOR_TOKEN, FINGERPRINT_KEY) 읽기
2. 수집 실행
3. 결과 요약(JSON) 출력. 실패는 고정 문구만 출력한다(SDK·HTTP 예외에는 값이나 인증 헤더가 들어 있을 수 있다)
"""

from __future__ import annotations

import argparse
import json
import logging
import sys

from cremore.config import collector_fingerprint_key, collector_token
from cremore.service import coverage_collector_service
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)


def run(argv=None) -> int:
    """
    고객 측 수집 실행

    Args:
        argv: 명령행 인자 (없으면 sys.argv)

    Returns:
        int: 종료 코드 (0 COMPLETE, 1 실패, 2 PARTIAL 등 완료가 아닌 결과)
    """
    # 1. 인자 읽기
    parser = argparse.ArgumentParser(description="Observe approved AWS scope locally; submit fingerprints and metadata only.")
    parser.add_argument("--api-url", required=True)
    parser.add_argument("--connection-id", required=True)
    args = parser.parse_args(argv)
    # 2. 수집 실행
    try:
        result = coverage_collector_service.execute(args.api_url, args.connection_id,
                                                    collector_token(), collector_fingerprint_key())
    except Exception as exc:  # SDK·검증 오류에는 비밀값이 있을 수 있어 고정 코드만 알린다
        logger.debug("run: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        print("COVERAGE_COLLECTION_FAILED: check scope, identity, TLS and fingerprint contract.", file=sys.stderr)
        return 1
    # 3. 결과 요약
    print(json.dumps(result))
    return 0 if result["status"] == "COMPLETE" else 2


if __name__ == "__main__":
    sys.exit(run())
