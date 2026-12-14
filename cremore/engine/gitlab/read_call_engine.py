"""
회사 GitLab 연결의 수집 토큰으로 연결 설정 쪽 HTTP를 보내는 하나뿐인 함수(send)와 그 호출 전부(READ_CALLS)

연결 설정(onboarding_engine — 그룹 찾기·요금제·권한 확인)이 이 함수로 보낸다. 같은 토큰의 발급 목록·저장소 노출 검사
호출은 collect_call_engine의 목록이다(목록 둘은 서로의 경로를 받지 않는다). 닫힌 목록
밖의 메서드·경로는 요청을 만들기 전에 거절한다(ReadCallError — 부른 코드의 잘못이다). 리디렉션을 따르지 않아 토큰이 다른 호스트로
가지 않고, 토큰·응답 본문을 로그에 남기지 않는다. 호출을 더해야 하면 READ_CALLS에 GET 줄을 더하고 그 까닭을 주석에 적는다.

한계: 이 목록은 CreMore가 그 토큰으로 무엇을 부르는가를 고정할 뿐이다. 토큰 자체가 GitLab에서 가진 권한(넓은 역할·scope)은 그대로
남고, 토큰 문자열이 새면 그 권한 전부가 샌다. 원본을 읽기 전용 토큰으로 바꾸는 것은 관리자가 GitLab에서 토큰을 다시 만드는 일이다.
"""

from __future__ import annotations

import re
import urllib.parse

from cremore.config import GITLAB_USER_AGENT, ONBOARDING_PROBE_RESPONSE_MAX_BYTES
from cremore.engine.gitlab.address_engine import ADDRESS
from cremore.utils.http_client import bounded_request

_ID = r"[1-9][0-9]{0,18}"
_GROUP = r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,254}"  # 최상위 그룹 경로 또는 숫자 ID — 슬래시·%·?·#이 들어갈 수 없다
# 회사 GitLab 주소(포트·하위 경로 포함 — address_engine) 뒤의 /api/v4. http는 연결 설정이 확인한 평문 서버만 만든다(insecure_http)
_BASE = re.compile(rf"https?://{ADDRESS}/api/v4")
QUOTA_HEADERS = ("ratelimit-remaining", "ratelimit-reset")  # GitLab 사용량 머리(남은 횟수, 초기화 epoch 초)
# 연결 설정 쪽 호출 전부: (메서드, /api/v4 뒤 경로의 틀 — 질의 문자열 없이 통째로 맞아야 한다)
READ_CALLS = tuple((method, re.compile(path)) for method, path in (
    ("GET", r"/groups"),                                           # 토큰이 보는 그룹 목록(연결 설정의 최상위 그룹 찾기 — 질의 top_level_only)
    ("GET", rf"/groups/{_GROUP}"),                                 # 그룹 하나(연결 확인, 권한 확인의 group_read)
    ("GET", rf"/namespaces/{_ID}"),                                # 최상위 그룹의 요금제(GitLab.com — 권한 확인의 plan)
    ("GET", r"/license"),                                          # 인스턴스의 요금제(자체 운영 — 권한 확인의 plan, 관리자)
    ("GET", rf"/groups/{_ID}/projects"),                           # 그룹의 프로젝트 목록(권한 확인)
    ("GET", r"/personal_access_tokens/self"),                      # 이 토큰의 scope(권한 확인의 scope 검사·경고)
    ("GET", r"/version"),                                          # GitLab 판(연결 확인 — 판 하한, 15.5 미만의 인증 갈래)
    ("GET", r"/user"),                                             # 토큰의 사용자(15.5 미만 — 토큰 자신 읽기가 없는 판의 인증)
))


class ReadCallError(ValueError):
    """닫힌 목록 밖의 호출 — 부른 코드의 잘못이다(원천 오류가 아니다). 부르는 쪽이 삼키지 않는다"""


def send(client, method: str, base: str, token: str, path: str, *, params: dict | None = None,
         timeout: float | None = None, max_response_bytes: int = ONBOARDING_PROBE_RESPONSE_MAX_BYTES):
    """
    목록 안의 읽기 호출 하나

    Args:
        client: HTTP 클라이언트
        method: HTTP 메서드(GET만 목록에 있다)
        base: API 기준 주소 'https://<호스트>/api/v4'
        token: 연결의 수집 토큰
        path: /api/v4 뒤의 경로(질의 문자열 없이 — 질의는 params로)
        params: 질의 인자(쪽·필터)
        timeout: 요청 시간 제한(초), 없으면 클라이언트 기본
        max_response_bytes: 응답 본문 상한

    Returns:
        응답 그대로(상태 코드의 뜻은 부르는 쪽이 정한다). 전송 예외도 그대로 올린다

    Raises:
        ReadCallError: GITLAB_READ_CALL_NOT_LISTED — 목록 밖의 메서드·경로·기준 주소(요청을 보내지 않았다)

    Examples:
        send(c, "GET", "https://gitlab.com/api/v4", t, "/groups/acme") -> 응답
        send(c, "POST", "https://gitlab.com/api/v4", t, "/groups/1") -> ReadCallError
    """
    return closed_send(READ_CALLS, "GITLAB_READ_CALL_NOT_LISTED", client, method, base, token, path, params=params,
                       timeout=timeout, max_response_bytes=max_response_bytes)


def closed_stream(calls, code: str, base: str, token: str, path: str, params: dict | None = None) -> tuple[str, dict]:
    """
    닫힌 호출 목록 하나(calls) 안의 받기(GET) 하나를 흘려 읽을 주소와 머리 — 압축 파일처럼 큰 본문은 부르는 쪽이 스트림으로 읽는다
    (engine/source/archive_stream_engine, 리디렉션은 그 GitLab의 origin 안에서만). 토큰을 머리에 싣는 곳은 이 함수와 closed_send뿐이다

    Raises:
        ReadCallError: code — 목록 밖의 경로·기준 주소
    """
    if not _BASE.fullmatch(base) or not any(m == "GET" and p.fullmatch(path) for m, p in calls):
        raise ReadCallError(code)
    return base + path + ("?" + urllib.parse.urlencode(params) if params else ""), _auth(token)


def _auth(token) -> dict:
    """토큰 머리: 수집 토큰(문자열)은 PRIVATE-TOKEN, OAuth 접근 토큰(oauth_engine.AccessToken — 부르면 지금 값)은 Bearer.
    GitLab 접근 로그에서 CreMore의 요청을 알아보게 User-Agent를 함께 싣는다"""
    auth = {"Authorization": "Bearer " + token()} if callable(token) else {"PRIVATE-TOKEN": token}
    return {**auth, "User-Agent": GITLAB_USER_AGENT}


def closed_send(calls, code: str, client, method: str, base: str, token: str, path: str, *, params: dict | None = None,
                timeout: float | None = None, max_response_bytes: int = ONBOARDING_PROBE_RESPONSE_MAX_BYTES, pacer=None):
    """
    닫힌 호출 목록 하나(calls) 안의 호출만 그 토큰으로 보냄 — 읽기 연결 토큰(send — READ_CALLS)과 수집용 토큰
    (collect_call_engine.send — COLLECT_CALLS)이 저마다의 목록으로 부른다. 토큰을 머리에 싣는 곳은 이 함수 하나다

    pacer를 주면(작업자의 수집) 요청마다 차례를 기다리고, 한도 응답(429, RateLimit 소진)·바쁜 서버(GET의 502·503·504)는
    기다렸다 다시 보낸다(bounded_request). 없으면 한 번만 보낸다(사람이 기다리는 연결 확인)

    Raises:
        ReadCallError: code — 목록 밖의 메서드·경로·기준 주소(요청을 보내지 않았다)
    """
    if not _BASE.fullmatch(base) or not any(m == method and p.fullmatch(path) for m, p in calls):
        raise ReadCallError(code)
    url = base + path + ("?" + urllib.parse.urlencode(params) if params else "")
    paced = {"pacer": pacer, "retry_429": True, "quota_headers": QUOTA_HEADERS} if pacer is not None else {}
    return bounded_request(client, method, url, headers={**_auth(token), "Accept": "application/json"},
                           follow_redirects=False, max_response_bytes=max_response_bytes, **paced,
                           **({"timeout": timeout} if timeout is not None else {}))
