"""공식 SDK와 기존 제한된 HTTP 전송 사이의 어댑터. 원문 로그·자동 재시도·우회 전송은 없다."""

from __future__ import annotations

import json
import logging
import re

from slack_sdk.web import WebClient

from cremore.config import CONTACT_CALL_TIMEOUT_SECONDS, SLACK_API_MAX_RESPONSE_BYTES, SLACK_API_URL
from cremore.utils.http_client import bounded_request


class _OmitPayload(logging.Filter):
    """SDK/Bolt의 진단에도 메시지 본문·승인 코드·토큰·응답이 남지 않게 한다."""

    def filter(self, record):
        record.msg, record.args = "Slack framework diagnostic (payload omitted)", ()
        record.exc_info = record.exc_text = record.stack_info = None
        return True


FRAMEWORK_LOGGER = logging.getLogger("cremore.slack.framework")
FRAMEWORK_LOGGER.setLevel(logging.WARNING)
FRAMEWORK_LOGGER.addFilter(_OmitPayload())


class SlackSDKInvalidResponse(ValueError):
    """SDK에 넘기기 전에 잘못된 SaaS·클라우드 JSON을 고정 오류로 바꾼다."""


class BoundedSlackWebClient(WebClient):
    """SDK의 인증·메서드·응답 객체는 쓰되 HTTP는 기존 httpx 경계로만 보낸다.

    SDK 3.45.0의 전송 확장 지점 하나만 재정의한다. 업그레이드는 OAuth Basic 인증,
    응답 크기·TLS·리다이렉트·단일 전송 회귀 검사를 동반해야 한다.
    """

    def __init__(self, transport=None, token=None):
        super().__init__(token=token, base_url=SLACK_API_URL, timeout=CONTACT_CALL_TIMEOUT_SECONDS,
                         logger=FRAMEWORK_LOGGER, retry_handlers=[])
        self.transport = transport

    def _perform_urllib_http_request(self, *, url, args):
        if (self.transport is None or not url.startswith(SLACK_API_URL)
                or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.]{0,100}", url[len(SLACK_API_URL):])
                or args.get("files") or args.get("data")):
            # 이 수신기의 client/say/respond로 직접 네트워크를 보내거나 파일을 전송하지 않는다.
            raise ValueError("SLACK_SDK_TRANSPORT_NOT_ALLOWED")
        headers = {key: value for key, value in (args.get("headers") or {}).items()
                   if key.lower() not in {"content-type", "content-length"}}
        headers["Content-Type"] = ("application/json;charset=utf-8" if args.get("json") is not None
                                   else "application/x-www-form-urlencoded")
        response = bounded_request(
            self.transport, "POST", url, data=args.get("params") or None, json=args.get("json"),
            headers=headers, timeout=self.timeout, follow_redirects=False,
            max_response_bytes=SLACK_API_MAX_RESPONSE_BYTES,
        )
        try:
            payload = response.json()
        except (ValueError, RecursionError):
            payload = None
        if not isinstance(payload, dict):
            if response.status_code == 200:
                raise SlackSDKInvalidResponse("SLACK_SDK_INVALID_RESPONSE") from None
            payload = {"ok": False}
        return {"status": response.status_code, "headers": dict(getattr(response, "headers", None) or {}),
                "body": json.dumps(payload)}
