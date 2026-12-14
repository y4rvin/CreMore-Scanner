"""
Slack 봇·사용자·레거시 토큰 확인

토큰을 ``Authorization: Bearer``로 ``auth.test``에 한 번 보낸다. 필요한 범위가 없는 신원 조회다. 응답은 늘 HTTP 200이고
``ok``와 ``error``로 가른다. 부여된 범위는 응답 머리글 ``x-oauth-scopes``에 있다.

1. 부르는 토큰: ``xoxb-``·``xoxp-``·레거시(``xoxa-``·``xoxs-``·``xoxo-``)와 회전하는 접근 토큰(``xoxe.xoxb-``·``xoxe.xoxp-``).
   새로 고침 토큰(``xoxe-``)·앱 수준 토큰(``xapp-``)은 부르지 않는다(받는지 문서로 확인하지 못했다)
2. ``ok``면 유효(팀·사용자·봇·범위), ``invalid_auth``·``not_authed``·``account_inactive``·``token_revoked``는 무효,
   ``token_expired``는 만료, ``ratelimited``는 한도

문서: https://docs.slack.dev/reference/methods/auth.test, https://api.slack.com/docs/oauth-scopes
"""

from __future__ import annotations

import re

from cremore.engine.detection.service_check_engine import (
    Reply,
    Request,
    ServiceCheck,
    json_value,
    register_checks,
    result,
)
from cremore.engine.detection.verifier_engine import VerificationState

HOST = "slack.com"
DETECTOR_IDS = ("slack-oauth-token-v1", "slack-legacy-token-v1", "gitleaks-slack-bot-token-v1",
                "gitleaks-slack-user-token-v1", "gitleaks-slack-legacy-bot-token-v1", "gitleaks-slack-legacy-token-v1",
                "gitleaks-slack-legacy-workspace-token-v1")
_TOKEN = re.compile(r"(?:xoxe\.)?xox[bp]-[A-Za-z0-9-]{10,400}|xox[aso]-[A-Za-z0-9-]{10,400}")
_REJECTED = {"invalid_auth", "not_authed", "account_inactive", "token_revoked"}
_SCOPES = re.compile(r"[a-z0-9_.:-]{1,64}(?:,[a-z0-9_.:-]{1,64}){0,127}")
_ERROR = re.compile(r"[a-z_]{1,64}")
_USER = re.compile(r"T[A-Z0-9]{8,20}/[UW][A-Z0-9]{8,20}")


def _request(secret: str, _context: dict, _config):
    """auth.test 요청 (본문 없음)"""
    if not _TOKEN.fullmatch(secret):
        return result(VerificationState.UNSUPPORTED, "SLACK_TOKEN_KIND")
    return Request("POST", f"https://{HOST}/api/auth.test",
                   {"Authorization": "Bearer " + secret, "Content-Type": "application/x-www-form-urlencoded"})


def _read(reply: Reply):
    """ok·error를 상태로, 신원과 범위를 사실로"""
    data = reply.data if isinstance(reply.data, dict) else {}
    if reply.status == 200 and data.get("ok") is True:
        scopes = reply.header("x-oauth-scopes").replace(" ", "")
        # 주인 ID는 "워크스페이스/사용자"
        user = f"{json_value(data, 'team_id')}/{json_value(data, 'user_id')}"
        return result(VerificationState.VERIFIED, owner_name=json_value(data, "user"),
                      owner_id=user if _USER.fullmatch(user) else json_value(data, "user_id"),
                      owner_kind="slack_bot" if json_value(data, "bot_id") else "slack_user",
                      workspace=json_value(data, "team"), scopes=scopes if _SCOPES.fullmatch(scopes) else "")
    error = json_value(data, "error")
    if error in _REJECTED:
        return result(VerificationState.REJECTED, error)
    if error == "token_expired":
        return result(VerificationState.EXPIRED, error)
    if error == "ratelimited":
        return result(VerificationState.INDETERMINATE, "PROVIDER_RATE_LIMITED")
    return result(VerificationState.INDETERMINATE, error if _ERROR.fullmatch(error) else f"HTTP_{reply.status}")


def _workflow_request(secret: str, _context: dict, _config):
    """워크플로 토큰(15분이면 끝난다) auth.test — 받지 않는 종류면 not_allowed_token_type으로 결론 없음"""
    if not re.fullmatch(r"xwfp-[A-Za-z0-9-]{10,400}", secret):
        return result(VerificationState.UNSUPPORTED, "SLACK_TOKEN_KIND")
    return Request("POST", f"https://{HOST}/api/auth.test",
                   {"Authorization": "Bearer " + secret, "Content-Type": "application/x-www-form-urlencoded"})


CHECKS = (ServiceCheck("slack", DETECTOR_IDS, (HOST,), _request, _read, "https://docs.slack.dev/reference/methods/auth.test"),
          ServiceCheck("slack", ("slack-workflow-token-v1",), (HOST,), _workflow_request, _read,
                       "https://docs.slack.dev/authentication/tokens/"))


def _app_request(secret: str, _context: dict, _config):
    """앱 수준 토큰(xapp-)을 받는 유일한 메서드 apps.connections.open — 새 소켓 연결 주소를 하나 만든다(연결하지 않는다)"""
    if not re.fullmatch(r"xapp-[0-9]-[A-Za-z0-9]+-[0-9]+-[A-Za-z0-9]+", secret):
        return result(VerificationState.UNSUPPORTED, "SLACK_TOKEN_KIND")
    return Request("POST", f"https://{HOST}/api/apps.connections.open",
                   {"Authorization": "Bearer " + secret, "Content-Type": "application/x-www-form-urlencoded"})


def _app_read(reply: Reply):
    """ok면 유효(받은 주소는 읽지 않는다), 인증 오류는 무효"""
    data = reply.data if isinstance(reply.data, dict) else {}
    if reply.status == 200 and data.get("ok") is True:
        return result(VerificationState.VERIFIED, owner_kind="slack_app")
    error = json_value(data, "error")
    if error in _REJECTED:
        return result(VerificationState.REJECTED, error)
    return result(VerificationState.INDETERMINATE, error if _ERROR.fullmatch(error) else f"HTTP_{reply.status}")


INTRUSIVE_CHECKS = (ServiceCheck("slack", ("gitleaks-slack-app-token-v1", "slack-app-token-v1"), (HOST,), _app_request, _app_read,
                                 "https://docs.slack.dev/reference/methods/apps.connections.open",
                                 intrusive="Socket Mode 연결 주소를 하나 만든다(연결하지 않는다)"),)


def register_all() -> None:
    """Slack 토큰 탐지기에 검증기를 등록(앱 수준 토큰은 기본 꺼짐)"""
    register_checks(CHECKS + INTRUSIVE_CHECKS)
