"""
OAuth 2.0 client credentials grant(RFC 6749 4.4절), 여러 호출자가 함께 씀

SIEM HTTPS 출력(cremore.engine.siem.sinks.http_json_sink)은 Entra가 보호하는 수집 API에 닿을 때 이것을 쓴다. 실패는
응답 본문·클라이언트 비밀·토큰을 담지 않은 ``ValueError``이며 호출한 쪽이 자기 고정 코드로 바꾼다.
"""

from __future__ import annotations

import base64
import logging
import re
from urllib.parse import quote, urlsplit

from cremore.config import (
    OAUTH_DEFAULT_LIFETIME_SECONDS,
    OAUTH_MAX_RESPONSE_BYTES,
)
from cremore.utils.http_client import bounded_request
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

MAX_RESPONSE_BYTES = OAUTH_MAX_RESPONSE_BYTES
_CLIENT_ID = re.compile(r"[A-Za-z0-9._:@/-]{1,256}\Z")
_SCOPE = re.compile(r"[A-Za-z0-9._:/ -]{1,512}\Z")


class OAuthTokenError(ValueError):
    """
    토큰을 받지 못함(``OAUTH_TOKEN_FAILED``). 엔드포인트가 클라이언트를 거절한 경우(429가 아닌 4xx)가 아니면 ``retryable``

    Args:
        retryable: 다시 시도할 만한 실패인지
    """

    def __init__(self, retryable: bool) -> None:
        super().__init__("OAUTH_TOKEN_FAILED")
        self.retryable = retryable


def _https_url(value) -> str:
    """
    토큰 엔드포인트 주소 검사(https, 사용자 정보·프래그먼트·공백·비ASCII 없음)

    Args:
        value: 주소

    Returns:
        str: 그대로의 주소, 맞지 않으면 ValueError(OAUTH_TOKEN_URL_INVALID)
    """
    parsed = urlsplit(value) if isinstance(value, str) else None
    if (parsed is None or parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
            or parsed.fragment or any(ord(c) < 33 or ord(c) > 126 for c in value)):
        raise ValueError("OAUTH_TOKEN_URL_INVALID")
    return value


class ClientCredentialsGrant:
    """
    client credentials grant 하나의 설정

    Args:
        token_url: 토큰 엔드포인트 (https)
        client_id: 클라이언트 id
        client_secret: 클라이언트 비밀, 또는 요청마다 읽는 함수(파일 교체 대응)
        scope: 요청할 scope
        audience: 요청할 audience
        auth_method: client_secret_post·client_secret_basic
        token_field: 응답에서 쓸 토큰 필드 (access_token·id_token)
    """

    def __init__(self, *, token_url, client_id, client_secret, scope=None, audience=None,
                 auth_method="client_secret_post", token_field="access_token"):
        self.token_url = _https_url(token_url)
        if not isinstance(client_id, str) or not _CLIENT_ID.fullmatch(client_id):
            raise ValueError("OAUTH_CLIENT_ID_INVALID")
        if auth_method not in ("client_secret_post", "client_secret_basic"):
            raise ValueError("OAUTH_AUTH_METHOD_INVALID")
        if token_field not in ("access_token", "id_token"):
            raise ValueError("OAUTH_TOKEN_FIELD_INVALID")
        self.form = {"grant_type": "client_credentials"}
        for name, value in (("scope", scope), ("audience", audience)):
            if value is not None:
                if not isinstance(value, str) or not _SCOPE.fullmatch(value):
                    raise ValueError("OAUTH_SCOPE_INVALID")
                self.form[name] = value
        self.client_id, self.auth_method, self.token_field = client_id, auth_method, token_field
        self.secret = client_secret  # 문자열, 또는 요청마다 읽는 함수(파일 교체 대응)

    def _secret(self) -> str:
        """클라이언트 비밀을 읽어 검사(출력 가능한 ASCII 8192자까지)"""
        value = self.secret() if callable(self.secret) else self.secret
        if not isinstance(value, str) or not value or len(value) > 8192 or any(not 33 <= ord(c) <= 126 for c in value):
            raise ValueError("OAUTH_CLIENT_SECRET_UNAVAILABLE")
        return value

    def fetch(self, client) -> tuple[str, int]:
        """
        토큰을 받음

        Args:
            client: HTTP 클라이언트

        Returns:
            tuple[str, int]: (토큰, 수명 초), 응답에 수명이 없으면 300초. 실패는 모두 고정 ValueError(``OAuthTokenError``)
        """
        secret = self._secret()
        form, headers = dict(self.form), {"Accept": "application/json"}
        if self.auth_method == "client_secret_basic":
            # RFC 6749 2.3.1: 각 부분을 form 인코딩한 뒤 HTTP Basic으로
            pair = f"{quote(self.client_id, safe='')}:{quote(secret, safe='')}".encode()
            headers["Authorization"] = "Basic " + base64.b64encode(pair).decode("ascii")
        else:
            form.update(client_id=self.client_id, client_secret=secret)
        refused = False
        try:
            response = bounded_request(client, "POST", self.token_url, data=form, headers=headers,
                                       max_response_bytes=MAX_RESPONSE_BYTES, retry_429=False, follow_redirects=False)
            if response.status_code != 200:
                refused = response.status_code < 500 and response.status_code != 429
                raise ValueError
            payload = response.json()
            token = payload[self.token_field]
            kind = payload.get("token_type", "Bearer")
            lifetime = payload.get("expires_in")
            if (not isinstance(token, str) or not token or len(token) > 16384
                    or any(not 33 <= ord(c) <= 126 for c in token)
                    or (self.token_field == "access_token" and str(kind).lower() != "bearer")):
                raise ValueError
            lifetime = int(lifetime) if lifetime is not None else OAUTH_DEFAULT_LIFETIME_SECONDS
            if lifetime <= 0:
                raise ValueError
        except Exception as exc:  # 토큰 응답이 자격증명을 되비칠 수 있다
            logger.warning("ClientCredentialsGrant.fetch: token request failed (refused=%s): %s", refused,
                           type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            raise OAuthTokenError(retryable=not refused) from None
        return token, lifetime
