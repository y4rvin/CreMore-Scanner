"""
GCP 서비스 계정 JSON 키 읽기와 수집용 접근 토큰 받기

1. credential: 서비스 계정 JSON 키 문서를 검사해 쓰는 칸만 남긴다(중복 칸·다른 토큰 주소는 거절)
2. TokenSource: 그 키로 서명한 JWT를 Google 토큰 주소 하나에만 보내 짧은 접근 토큰을 받는다(키 안의 다른 주소는 따르지 않는다)
3. 오류는 고정 코드(GcpError)만 밖으로 낸다. SaaS·클라우드 본문·키 값은 넘기지 않는다
"""

from __future__ import annotations

import json
import re
import time

import httpx
import jwt

from cremore.utils.http_client import HTTPResponseTooLargeError, bounded_request

PROJECT = re.compile(r"[a-z][a-z0-9-]{4,28}[a-z0-9]")
EMAIL = re.compile(r"[A-Za-z0-9._+-]{1,128}@[a-z0-9.-]{1,190}\.gserviceaccount\.com")
KEY_ID = re.compile(r"[0-9a-f]{40}")
TOKEN_URL = "https://oauth2.googleapis.com/token"
SCOPE = "https://www.googleapis.com/auth/cloud-platform"
_FIELDS = ("type", "project_id", "client_email", "private_key_id", "private_key", "token_uri")


class GcpError(ValueError):
    """고정 코드 하나(SaaS·클라우드 본문·비밀 값은 담지 않는다)"""


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise GcpError("GCP_DUPLICATE_JSON_FIELD")
        result[key] = value
    return result


def credential(value) -> dict:
    """
    서비스 계정 JSON 키 문서를 검사

    Args:
        value: JSON 문서 글

    Returns:
        dict: type·project_id·client_email·private_key_id·private_key·token_uri, 틀리면 GcpError
    """
    if not isinstance(value, str) or not 1 <= len(value) <= 32768:
        raise GcpError("GCP_SERVICE_ACCOUNT_JSON_REQUIRED")
    try:
        data = json.loads(value, object_pairs_hook=_unique)
    except GcpError:
        raise
    except (ValueError, RecursionError):
        raise GcpError("GCP_SERVICE_ACCOUNT_JSON_INVALID") from None
    if (not isinstance(data, dict) or data.get("type") != "service_account"
            or not PROJECT.fullmatch(str(data.get("project_id", "")))
            or not EMAIL.fullmatch(str(data.get("client_email", "")))
            or not KEY_ID.fullmatch(str(data.get("private_key_id", "")))
            or data.get("token_uri") != TOKEN_URL
            or not isinstance(data.get("private_key"), str)
            or not 256 <= len(data["private_key"]) <= 16384):
        raise GcpError("GCP_SERVICE_ACCOUNT_JSON_INVALID")
    return {name: data[name] for name in _FIELDS}


class TokenSource:
    """수집 한 번 동안 접근 토큰을 받고 만료 1분 전까지 다시 씀"""

    def __init__(self, value, client, *, principal=None):
        """
        Args:
            value: 서비스 계정 JSON 키 문서
            client: HTTP 클라이언트
            principal: 고정한 수집 주체(서비스 계정 이메일), 다르면 GCP_COLLECTOR_PRINCIPAL_CHANGED
        """
        self.data, self.client = credential(value), client
        self.principal = self.data["client_email"]
        if principal and principal != self.principal:
            raise GcpError("GCP_COLLECTOR_PRINCIPAL_CHANGED")
        self.token, self.until = "", 0

    def __call__(self) -> str:
        """
        접근 토큰

        Returns:
            str: Bearer 토큰, 받지 못하면 GcpError(GCP_AUTHENTICATION_FAILED·GCP_AUTH_TEMPORARILY_UNAVAILABLE 등)
        """
        if self.token and time.time() < self.until:
            return self.token
        now = int(time.time())
        try:
            assertion = jwt.encode({"iss": self.principal, "scope": SCOPE, "aud": TOKEN_URL, "iat": now, "exp": now + 600},
                                   self.data["private_key"], algorithm="RS256", headers={"kid": self.data["private_key_id"]})
            response = bounded_request(self.client, "POST", TOKEN_URL, timeout=20, follow_redirects=False,
                                       max_response_bytes=65536,
                                       data={"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": assertion})
        except (ValueError, TypeError, jwt.PyJWTError, httpx.HTTPError, HTTPResponseTooLargeError):
            raise GcpError("GCP_AUTH_REQUEST_FAILED") from None
        if response.status_code != 200:
            raise GcpError("GCP_AUTH_TEMPORARILY_UNAVAILABLE" if response.status_code == 429
                           or response.status_code >= 500 else "GCP_AUTHENTICATION_FAILED")
        try:
            body = response.json()
            token, expires = body["access_token"], body["expires_in"]
            if (not isinstance(token, str) or not 1 <= len(token) <= 16384 or not token.isascii()
                    or any(c.isspace() or ord(c) < 33 for c in token) or type(expires) is not int or not 0 < expires <= 3600):
                raise ValueError
        except (ValueError, TypeError, KeyError):
            raise GcpError("GCP_AUTH_RESPONSE_INVALID") from None
        self.token, self.until = token, now + max(0, expires - 60)
        return token
