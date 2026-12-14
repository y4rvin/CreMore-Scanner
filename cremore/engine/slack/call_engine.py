"""
Slack 연동 앱의 토큰으로 연결 설정·발급 목록 쪽 호출을 보내는 하나뿐인 곳(send·audit)과 그 호출 전부

1. WEB_CALLS: Web API 메서드(https://slack.com/api/<메서드>, POST — cremore.utils.slack.Slack.call) — 토큰 자신·조직 앱의 워크스페이스
   목록(auth.test·auth.teams.list), 승인된 앱 목록(admin.apps.approved.list — Enterprise). 모두 읽기다(메시지 보내기·채널 들어가기·
   사용자 바꾸기 같은 메서드는 목록에 없다)
2. AUDIT_URL: Enterprise 감사 로그 API(GET https://api.slack.com/audit/v1/logs — auditlogs:read)

알림·대응 채널과 공개 채널 감시의 호출은 기존 Slack 설정(slack_connection_engine 등)의 몫이고 이 목록을 쓰지 않는다. 목록 밖의 메서드는
요청을 만들기 전에 거절한다(SlackCallError — 부른 코드의 잘못이다). 리디렉션을 따르지 않는다. 토큰·응답 본문을 로그에 남기지 않는다.
"""

from __future__ import annotations

import re
import urllib.parse

from cremore.config import SLACK_API_MAX_RESPONSE_BYTES
from cremore.utils.http_client import bounded_request
from cremore.utils.slack import Slack

# 연동 앱 토큰의 Web API 호출 전부
WEB_CALLS = frozenset({
    "auth.test",                  # 토큰 자신(워크스페이스·조직)
    "auth.teams.list",            # Enterprise 조직 앱을 넣은 워크스페이스 목록(연결 설정의 워크스페이스 찾기)
    "admin.apps.approved.list",   # 워크스페이스에 승인된 앱과 scope(사용자 토큰 admin.apps:read — 발급 목록, Enterprise)
})
AUDIT_URL = "https://api.slack.com/audit/v1/logs"
ORIGIN = "https://slack.com"
WORKSPACE = re.compile(r"T[A-Z0-9]{8,20}")
# 자격·권한이 없다는 Slack 답(다시 해도 같다)
REFUSED = frozenset({"SLACK_MISSING_SCOPE", "SLACK_NOT_ALLOWED_TOKEN_TYPE", "SLACK_INVALID_AUTH", "SLACK_NOT_AUTHED",
                     "SLACK_ACCOUNT_INACTIVE", "SLACK_TOKEN_REVOKED", "SLACK_TOKEN_EXPIRED", "SLACK_NO_PERMISSION",
                     "SLACK_FEATURE_NOT_ENABLED", "SLACK_TEAM_ACCESS_NOT_GRANTED", "SLACK_TEAM_NOT_FOUND"})


class SlackCallError(ValueError):
    """닫힌 목록 밖의 호출 — 부른 코드의 잘못이다(원천 오류가 아니다). 부르는 쪽이 삼키지 않는다"""


def send(client, token: str, method: str, data: dict | None = None, *, granted_scopes: set[str] | None = None) -> dict:
    """
    목록 안의 Web API 메서드 하나

    Args:
        client: HTTP 클라이언트
        token: 연동 앱의 봇 토큰 또는 조직 앱의 사용자 토큰
        method: Web API 메서드 이름
        data: 폼 본문(쪽 — cursor·limit, 워크스페이스 — team_id)
        granted_scopes: 주면 성공 응답의 scope 머리글을 이 집합에 더한다

    Returns:
        dict: Slack의 ok 응답

    Raises:
        SlackCallError: SLACK_CALL_NOT_LISTED — 목록 밖의 메서드(요청을 보내지 않았다)
        SlackError: Slack의 거절·호출 제한·장애(고정 코드)

    Examples:
        send(c, t, "users.list", {"limit": 100}) -> {"ok": True, "members": [...]}
        send(c, t, "chat.postMessage") -> SlackCallError
    """
    if method not in WEB_CALLS:
        raise SlackCallError("SLACK_CALL_NOT_LISTED")
    return Slack.call(client, token, method, data=data, granted_scopes=granted_scopes)


def audit(client, token: str, params: dict, *, timeout: float | None = None):
    """
    Enterprise 감사 로그 한 쪽(GET — 질의는 action·limit·cursor만)

    Returns:
        응답 그대로(상태 코드의 뜻은 부르는 쪽이 정한다). 전송 예외도 그대로 올린다

    Raises:
        SlackCallError: SLACK_CALL_NOT_LISTED — 다른 질의(요청을 보내지 않았다)
    """
    if set(params) - {"action", "limit", "cursor"}:
        raise SlackCallError("SLACK_CALL_NOT_LISTED")
    extra = {"timeout": timeout} if timeout is not None else {}
    return bounded_request(client, "GET", AUDIT_URL + "?" + urllib.parse.urlencode(params),
                           headers={"Authorization": "Bearer " + token, "Accept": "application/json"},
                           follow_redirects=False, max_response_bytes=SLACK_API_MAX_RESPONSE_BYTES, **extra)
