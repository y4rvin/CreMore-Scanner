"""
Slack Web API 호출

1. 메서드 하나를 POST로 부름(사람 주소는 URL이 아니라 본문에 실어 프록시·로그에 남지 않게 한다)
2. 429·5xx·응답 오류를 고정 코드로 바꿈(전송 오류 문구에는 토큰이 실릴 수 있어 남기지 않는다)
3. Slack이 문자 그대로 보이게 텍스트를 이스케이프
"""

from __future__ import annotations

import datetime as _dt
import logging
import math
import re
from email.utils import parsedate_to_datetime

from slack_sdk.errors import SlackApiError

from cremore.config import SLACK_API_MAX_RETRY_AFTER_SECONDS
from cremore.utils.failure import FailureReason
from cremore.utils.http_client import HTTPResponseTooLargeError
from cremore.utils.logger import STACK_ONLY
from cremore.utils.slack_sdk_client import BoundedSlackWebClient, SlackSDKInvalidResponse

logger = logging.getLogger(__name__)

_SLACK_ERROR = re.compile(r"[a-z_]{1,60}")


class SlackError(Exception):
    """
    Slack 호출 실패를 고정 코드·실패 분류·Retry-After(초)로 전한다.

    Args:
        code: 고정 오류 코드 (예: 'SLACK_RATE_LIMITED')
        reason: 이 오류를 응답으로 바꿀 때 쓸 실패 분류 코드
        retry_after: 429일 때 Slack이 알려 준 대기 시간(초), 없으면 None
    """

    def __init__(self, code: str, reason: FailureReason = FailureReason.UPSTREAM, retry_after: int | None = None) -> None:
        super().__init__(code)
        self.code, self.reason, self.retry_after = code, reason, retry_after


class Slack:
    """Slack Web API 클라이언트 도우미"""

    @staticmethod
    def client(http_client_factory=None):
        """
        Slack 호출에 쓸 HTTP 클라이언트

        Args:
            http_client_factory: 주입할 클라이언트 생성기(없으면 리다이렉트를 따르지 않는 httpx.Client)

        Returns:
            httpx.Client 호환 객체
        """
        if http_client_factory is not None:
            return http_client_factory()
        import httpx

        return httpx.Client(follow_redirects=False)

    @staticmethod
    def call(client, token: str, method: str, *, data=None, json=None, granted_scopes: set[str] | None = None) -> dict:
        """
        Web API 메서드 하나를 호출

        Args:
            client: HTTP 클라이언트
            token: 봇 토큰(호출 동안만 메모리에 있다)
            method: Web API 메서드 이름 (예: 'chat.postMessage')
            data: 폼 본문
            json: JSON 본문
            granted_scopes: 전달하면 성공 응답의 OAuth scope 헤더를 이 집합에 추가한다

        Returns:
            dict: Slack의 ok 응답

        Examples:
            Slack.call(client, token, "users.lookupByEmail", data={"email": "a@example.com"}) -> {"ok": True, "user": {...}}
        """
        # 1. 공식 SDK를 통해 메서드를 한 번만 POST한다. HTTP 주입 경계는 이전과 같다.
        try:
            sdk = BoundedSlackWebClient(client, token)
            try:
                response = sdk.api_call(method, data=data, json=json)
            except SlackApiError as exc:
                response = exc.response  # 예외 문자열에는 SaaS·클라우드 본문이 있어 출력하지 않는다.
        except SlackSDKInvalidResponse:
            raise SlackError("SLACK_REQUEST_REFUSED", FailureReason.UPSTREAM) from None
        except HTTPResponseTooLargeError as exc:
            logger.warning("Slack.call: %s response too large: %s", method, type(exc).__name__, exc_info=True,
                           extra=STACK_ONLY)
            raise SlackError("SLACK_RESPONSE_LIMIT", FailureReason.UPSTREAM) from None
        except Exception as exc:  # 전송 오류 문구에 토큰이 실릴 수 있다
            logger.warning("Slack.call: %s request failed: %s", method, type(exc).__name__, exc_info=True,
                           extra=STACK_ONLY)
            raise SlackError("SLACK_UNAVAILABLE", FailureReason.UPSTREAM) from None
        # 2. 429·5xx·응답 오류를 고정 코드로 바꾼다
        if response.status_code == 429:
            logger.warning("Slack.call: %s rate limited", method)
            headers = getattr(response, "headers", None) or {}
            raise SlackError("SLACK_RATE_LIMITED", FailureReason.UPSTREAM, Slack.retry_after(headers.get("retry-after")))
        if response.status_code >= 500:  # 본문과 관계없이 Slack 자체가 실패했다: 지금은 다른 것도 가지 않는다
            logger.warning("Slack.call: %s failed with HTTP %s", method, response.status_code)
            raise SlackError("SLACK_UNAVAILABLE", FailureReason.UPSTREAM)
        try:
            payload = response.data
        except (ValueError, RecursionError) as exc:
            logger.debug("Slack.call: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            payload = None
        if not isinstance(payload, dict) or payload.get("ok") is not True:
            logger.warning("Slack.call: %s refused by Slack", method)
            error = payload.get("error") if isinstance(payload, dict) else None
            raise SlackError("SLACK_" + error.upper() if isinstance(error, str) and _SLACK_ERROR.fullmatch(error)
                             else "SLACK_REQUEST_REFUSED", FailureReason.UPSTREAM)
        if granted_scopes is not None:
            headers = getattr(response, "headers", None) or {}
            scopes = headers.get("x-oauth-scopes", "")
            if isinstance(scopes, str):
                granted_scopes.update(scope.strip() for scope in scopes.split(",")
                                      if re.fullmatch(r"[a-z][a-z0-9_.:-]{0,100}", scope.strip()))
        return payload

    @staticmethod
    def retry_after(value) -> int | None:
        """
        429 응답의 Retry-After(초 또는 HTTP 날짜)를 하루 안의 정수 초로 해석

        Args:
            value: Retry-After 헤더 값

        Returns:
            int | None: 기다릴 초, 알 수 없으면 None

        Examples:
            "30" -> 30, "Wed, 21 Oct 2015 07:28:00 GMT" -> 0 (이미 지난 시각)
        """
        if not isinstance(value, str) or len(value) > 128:
            return None
        try:
            seconds = float(value)
        except ValueError:
            try:
                stamp = parsedate_to_datetime(value)
            except (TypeError, ValueError, OverflowError):
                return None
            if stamp.tzinfo is None:
                return None
            seconds = (stamp - _dt.datetime.now(_dt.UTC)).total_seconds()
        return min(SLACK_API_MAX_RETRY_AFTER_SECONDS, max(0, math.ceil(seconds))) if math.isfinite(seconds) else None

    @staticmethod
    def escape(value: str) -> str:
        """
        Slack이 쓴 그대로 보여 주는 텍스트

        ``<…>``는 링크나 멘션이 되고 ``<!channel>``은 모두에게 알림을 보내므로 꺾쇠를 이스케이프한다.

        Args:
            value: 원문

        Returns:
            str: 이스케이프한 텍스트

        Examples:
            "<!channel> a&b" -> "&lt;!channel&gt; a&amp;b"
        """
        return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
