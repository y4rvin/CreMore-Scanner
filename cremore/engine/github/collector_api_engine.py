"""GitHub 고객 측 수집기 API의 요청 경계.

1. 안전한 주소와 연결 ID를 확인한다.
2. 멱등 요청을 제한된 횟수만 재시도하고 앞뒤에서 작업 권한을 확인한다.
"""
import logging
import re
import time
import uuid
from urllib.parse import urlsplit

from cremore.config import (
    COLLECTOR_CLI_ATTEMPTS,
    COLLECTOR_CLI_BACKOFF_FACTOR,
    COLLECTOR_CLI_MAX_RESPONSE_BYTES,
    GITHUB_COLLECTOR_API_PATH,
)
from cremore.engine.github.collector_run_store import CliError
from cremore.engine.github.http_request_engine import bounded_request
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)
_CODE = re.compile(r"[A-Z][A-Z0-9_]{0,95}")


def requester(api_url, connection_id, token, client, sleep=time.sleep, *, request_check=None):
    """수집기 API 요청 함수 (HTTPS 주소(로컬만 http)와 수집기 토큰을 먼저 확인한다)

    Args:
        api_url: 제품의 API 기준 URL. HTTPS를 쓰며 localhost만 HTTP를 허용한다.
        connection_id: 수집 연결의 UUID.
        token: 요청 헤더에 넣을 수집기 토큰.
        client: 크기 제한 HTTP 요청을 실행할 클라이언트.
        sleep: 재시도 사이에 대기할 함수.
        request_check: 쓰기 요청 전후에 현재 작업 권한을 확인할 함수. 없으면 생략한다.

    Returns:
        Callable: method·suffix·body를 받아 API JSON 응답을 돌려주는 요청 함수. 실패는 안전한 CliError 코드로 전파한다.
    """
    parsed = urlsplit(api_url or "")
    if ((parsed.scheme != "https" and not (parsed.scheme == "http" and parsed.hostname in ("localhost", "127.0.0.1", "::1")))
            or parsed.username or parsed.password or parsed.query or parsed.fragment):
        raise CliError("HTTPS_API_URL_REQUIRED")
    if not token:
        raise CliError("CREMORE_COLLECTOR_TOKEN_REQUIRED")
    try:
        base = api_url.rstrip("/") + GITHUB_COLLECTOR_API_PATH + str(uuid.UUID(str(connection_id)))
    except ValueError:
        raise CliError("GITHUB_CLI_CONNECTION_ID_INVALID") from None

    def request(method, suffix="", body=None):
        """요청 하나 (429·5xx와 전송 실패는 같은 요청으로 3번까지)"""
        # 시작(요청 ID)·묶음(번호)·종료는 멱등이다: 잃은 응답은 새 실행이 아니라 같은 요청으로 다시 보낸다
        for attempt in range(COLLECTOR_CLI_ATTEMPTS):
            if request_check is not None and method != "GET":
                request_check()
            try:
                response = bounded_request(client, method, base + suffix, json=body,
                                           headers={"X-Cremore-Collector-Token": token},
                                           follow_redirects=False, max_response_bytes=COLLECTOR_CLI_MAX_RESPONSE_BYTES)
            except Exception as exc:  # 전송 오류에는 URL이 실릴 수 있어 고정 코드만 남긴다
                logger.debug("_api.request: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
                response = None
            if request_check is not None and method != "GET":
                request_check()
            status = getattr(response, "status_code", 0)
            if status in (200, 201):
                return response.json()
            if response is not None and status not in (429, 500, 502, 503, 504):
                try:
                    error = response.json().get("error", "")
                except (ValueError, AttributeError):
                    error = ""
                raise CliError(error if isinstance(error, str) and _CODE.fullmatch(error) else f"COVERAGE_API_HTTP_{status}")
            if attempt < COLLECTOR_CLI_ATTEMPTS - 1:
                sleep(COLLECTOR_CLI_BACKOFF_FACTOR ** attempt)
        raise CliError("COVERAGE_API_REQUEST_FAILED")

    return request
