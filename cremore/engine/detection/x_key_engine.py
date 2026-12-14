"""
X(옛 Twitter) 사용자 토큰 확인 부품: 키 옆의 짝 값 묶기와 OAuth 1.0a 서명 (외부 호출 없음)

X 사용자 토큰(access token)은 혼자서는 부를 수 없고 consumer key·consumer secret·access token secret이 함께 있어야
`GET /2/users/me`를 서명해 부를 수 있다. 짝 값은 토큰 앞뒤 2 KiB에서 gitleaks 규칙과 같은 모양(twitter 이름표 + 길이)으로
찾고, 종류마다 서로 다른 값이 정확히 하나일 때만 묶는다. 묶은 값은 검증 문맥(메모리)에만 있고 결과·로그에 남기지 않는다.
한계: twitter 이름표가 없는 짝 값(예: X_API_KEY)은 묶지 않는다

서명 근거: https://docs.x.com/fundamentals/authentication/oauth-1-0a/creating-a-signature
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import time
from urllib.parse import quote

_WINDOW = 2048
# gitleaks twitter-api-key(25)·twitter-api-secret(50)·twitter-access-secret(45)과 같은 이름표·값 모양
_VALUE = (rb"""(?i)twitter[ \t\w.-]{0,20}[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[`'"\s=]{0,5}"""
          rb"""([a-z0-9]{%d})(?:[`'"\s;]|\\[nr]|$)""")
_PARTS = {name: re.compile(_VALUE % size) for name, size in
          (("x_consumer_key", 25), ("x_consumer_secret", 50), ("x_access_secret", 45))}


def user_context(view: bytes, start: int, end: int, _secret: str) -> dict[str, str]:
    """
    사용자 토큰 앞뒤에서 찾은 짝 값 세 개 (검증 문맥 — 하나라도 없거나 여럿이면 빈 dict)

    Args:
        view: 스캔한 원문
        start: 토큰 시작 위치
        end: 토큰 끝 위치
        _secret: 토큰 (쓰지 않는다)

    Returns:
        dict[str, str]: x_consumer_key·x_consumer_secret·x_access_secret, 못 묶으면 {}
    """
    around = view[max(0, start - _WINDOW):end + _WINDOW]
    found = {}
    for name, pattern in _PARTS.items():
        values = {match.group(1) for match in pattern.finditer(around)}
        if len(values) != 1:
            return {}
        found[name] = values.pop().decode("ascii")
    return found


def _pct(value: str) -> str:
    return quote(value, safe="-._~")


def oauth1_header(method: str, url: str, params: dict[str, str], consumer_key: str, consumer_secret: str,
                  token: str, token_secret: str, *, nonce: str = "", timestamp: int = 0) -> str:
    """
    OAuth 1.0a HMAC-SHA1로 서명한 Authorization 머리글 값 (X가 정한 서명 방식)

    Args:
        method: HTTP 메서드
        url: 쿼리 없는 기본 URL
        params: 쿼리·본문 매개변수
        consumer_key: consumer key
        consumer_secret: consumer secret
        token: access token
        token_secret: access token secret
        nonce: 일회 값 (비면 새로 만든다, 시험용)
        timestamp: 초 단위 시각 (0이면 지금, 시험용)

    Returns:
        str: "OAuth ..." 머리글 값
    """
    oauth = {"oauth_consumer_key": consumer_key, "oauth_nonce": nonce or secrets.token_hex(16),
             "oauth_signature_method": "HMAC-SHA1", "oauth_timestamp": str(timestamp or int(time.time())),
             "oauth_token": token, "oauth_version": "1.0"}
    pairs = "&".join(f"{k}={v}" for k, v in sorted((_pct(k), _pct(v)) for k, v in {**params, **oauth}.items()))
    base = "&".join((method.upper(), _pct(url), _pct(pairs)))
    key = f"{_pct(consumer_secret)}&{_pct(token_secret)}".encode()
    # X의 OAuth 1.0a가 정한 HMAC-SHA1이다(바꿀 수 없다)
    oauth["oauth_signature"] = base64.b64encode(hmac.new(key, base.encode(), hashlib.sha1).digest()).decode()
    return "OAuth " + ", ".join(f'{_pct(k)}="{_pct(v)}"' for k, v in sorted(oauth.items()))
