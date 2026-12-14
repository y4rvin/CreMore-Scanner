"""
Slack HTTP 서명 검증. 원문 바이트를 검증한 뒤에만 JSON을 읽는다.

1. 크기 상한과 헤더 모양을 검사한다.
2. 서명 시각이 허용 범위 안인지 확인한다.
3. HMAC-SHA256 서명을 상수 시간으로 비교한다.
4. 중복 키 없는 JSON 객체로 읽는다.
"""

import hashlib
import hmac
import json
import logging
import re
import time

from slack_sdk.signature import SignatureVerifier

from cremore.config import SLACK_DLP_HTTP_MAX_BYTES, SLACK_DLP_SIGNATURE_MAX_AGE_SECONDS
from cremore.engine.governance.contact_setting_store import ContactError
from cremore.utils.failure import FailureReason
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def validate_envelope(raw, signature, timestamp, *, now=None):
    """Reject oversized, malformed, or stale requests before opening the signing secret."""
    if len(raw) > SLACK_DLP_HTTP_MAX_BYTES:
        raise ContactError("SLACK_EVENTS_BODY_LIMIT", FailureReason.TOO_LARGE)
    if (not isinstance(signature, str) or not re.fullmatch(r"v0=[0-9a-f]{64}", signature) or
        not isinstance(timestamp, str) or not re.fullmatch(r"[0-9]{10,12}", timestamp)):
        raise ContactError("SLACK_EVENTS_SIGNATURE_INVALID", FailureReason.FORBIDDEN)
    if abs((time.time() if now is None else now) - int(timestamp)) > SLACK_DLP_SIGNATURE_MAX_AGE_SECONDS:
        raise ContactError("SLACK_EVENTS_SIGNATURE_EXPIRED", FailureReason.FORBIDDEN)


def verified_payload(raw, signature, timestamp, secret, *, now=None):
    """
    Slack Events API 요청의 서명과 본문을 검증한 뒤 JSON 객체로 읽는다.

    HMAC·시각 경계(SLACK_DLP_SIGNATURE_MAX_AGE_SECONDS)·중복 JSON 키·크기를 검사한다. 본문이나 비밀을 오류에 넣지 않는다.

    Args:
        raw: 요청 본문 원문 바이트. 서명 검증을 통과한 뒤에만 JSON으로 읽는다.
        signature: X-Slack-Signature 헤더 값 (예: 'v0=' 뒤에 16진수 64자).
        timestamp: X-Slack-Request-Timestamp 헤더 값 (초 단위 epoch 문자열).
        secret: 앱의 Signing Secret.
        now: 합성 시험에서 고정할 현재 시각(epoch 초). 없으면 지금.

    Returns:
        dict: 검증을 통과한 이벤트 본문. 실패하면 ContactError(고정 코드, HTTP 상태)를 올린다.
    """
    # 검증을 다른 수신 경계에서도 재사용한다. 직접 부른 경우에도 반드시 확인한다.
    validate_envelope(raw, signature, timestamp, now=now)
    # 3. Bolt도 사용하는 공식 SDK verifier. JSON 해석보다 먼저 원문·시각을 검증한다.
    class RequestClock:
        def now(self):
            return time.time() if now is None else now

    try:
        valid = SignatureVerifier(secret, clock=RequestClock()).is_valid(raw, timestamp, signature)
    except UnicodeError:
        # SDK verifier는 UTF-8 문자열만 지원한다. 잘못된 바이트도 서명 우선의 기존 403/400
        # 구분을 유지하되, 이런 본문은 Bolt/JSON 파서로 절대 넘기지 않는다.
        expected = "v0=" + hmac.new(secret.encode(), b"v0:" + timestamp.encode() + b":" + raw, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, signature):
            raise ContactError("SLACK_EVENTS_SIGNATURE_INVALID", FailureReason.FORBIDDEN) from None
        raise ContactError("SLACK_EVENTS_INVALID_JSON", FailureReason.MALFORMED) from None
    if not valid:
        raise ContactError("SLACK_EVENTS_SIGNATURE_INVALID", FailureReason.FORBIDDEN)
    # 4. 서명을 통과한 뒤에만 JSON으로 읽는다
    try:
        payload = json.loads(raw.decode("utf-8"), object_pairs_hook=_object)
    except (ValueError, UnicodeError, RecursionError):
        logger.debug("verified_payload: handled exception", exc_info=True, extra=STACK_ONLY)
        raise ContactError("SLACK_EVENTS_INVALID_JSON", FailureReason.MALFORMED) from None
    if not isinstance(payload, dict):
        raise ContactError("SLACK_EVENTS_INVALID_JSON", FailureReason.MALFORMED)
    return payload
