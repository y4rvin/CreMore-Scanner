"""
Okta 서비스 앱 인증과 닫힌 호출 목록: private_key_jwt 토큰으로 정한 읽기 경로만 부름

1. private_key_jwt client assertion으로 토큰을 요청한다(DPoP나 nonce를 요구하면 증명을 붙여 다시 시도)
2. 닫힌 목록(OKTA_CALLS)의 경로만 보낸다 — 밖의 경로는 보내기 전에 거절한다
3. 응답 Link 헤더의 rel="next"에서 다음 커서를 꺼낸다(이 조직 밖을 가리키면 거절)

서비스 앱이 DPoP를 요구하면 토큰 요청과 모든 API 호출에 이번 실행을 위해 만든 키로 서명한 증명을 싣는다(RFC 9449).
DPoP나 nonce를 요구하는 첫 응답에서 그 방식으로 바꾼다.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import re
import time
import uuid
from urllib.parse import parse_qs, urlsplit

import jwt

from cremore.config import (
    IDENTITY_USER_AGENT,
    OKTA_API_VERSION,
    OKTA_AUTH_ATTEMPTS,
    OKTA_CLIENT_ASSERTION_SECONDS,
    OKTA_DIRECTORY_ATTEMPTS,
    OKTA_TOKEN_MAX_RESPONSE_BYTES,
)
from cremore.engine.identity.idp_collector_sync import ReadError, status_error
from cremore.utils.http_client import HTTPResponseTooLargeError, bounded_request
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

API_VERSION = OKTA_API_VERSION
# Okta 객체 ID(API 토큰·사용자)
USER_ID = re.compile(r"[0-9A-Za-z]{10,32}")
# 보낼 수 있는 호출(메서드, 경로): API 토큰 목록, System Log
OKTA_CALLS = (("GET", "/api/v1/api-tokens"), ("GET", "/api/v1/logs"))
# Okta가 private_key_jwt에 받는 client assertion 알고리즘
_ALGORITHMS = ("RS256", "RS384", "RS512", "ES256", "ES384", "ES512")
_HOST = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+")


def validate_spec(spec):
    """
    Okta 수집 설정 검사(맞지 않으면 ValueError)

    조직 호스트 origin·테넌트, 조직 범위 하나, private_key_jwt 서비스 앱이어야 하고 지원하지 않는 옵션이 없어야 한다.

    Args:
        spec: 수집 설정
    """
    host = urlsplit(spec.origin).hostname or ""
    if spec.edition != "cloud" or not _HOST.fullmatch(host) or urlsplit(spec.origin).port not in (None, 443):
        raise ValueError("OKTA_ORG_ORIGIN_REQUIRED")
    if spec.tenant != host or not spec.tenant_confirmed:
        raise ValueError("OKTA_TENANT_IS_THE_ORG_HOST")
    if len(spec.scopes) != 1 or spec.scopes[0].kind != "organization" or spec.scopes[0].id != host:
        raise ValueError("OKTA_ONE_ORGANIZATION_SCOPE")
    if spec.auth_type != "private_key_jwt" or set(spec.secret_refs) != {"client_id", "private_key"}:
        raise ValueError("OKTA_SERVICE_APP_PRIVATE_KEY_JWT_REQUIRED")
    if (spec.options.mode != "inventory" or spec.options.page_size > 1000
            or spec.options.sources):
        raise ValueError("OKTA_COLLECTION_OPTION_NOT_SUPPORTED")


def _b64(data: bytes) -> str:
    """패딩 없는 base64url"""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def signing_key(value):
    """
    서비스 앱 키를 서명 키로 읽음: PEM 개인 키, 또는 kid가 있을 수 있는 JWK(JSON)

    Args:
        value: 키 텍스트

    Returns:
        tuple: (서명 키, 알고리즘, kid 또는 None), 쓸 수 없으면 ValueError(OKTA_PRIVATE_KEY_INVALID)
    """
    if not isinstance(value, str) or not value or len(value) > 32768:
        raise ValueError("OKTA_PRIVATE_KEY_INVALID")
    text = value.strip()
    try:
        if text.startswith("{"):
            # PyJWK는 JWK의 "alg"를 쓰거나 키 종류·곡선으로 알아낸다
            jwk = jwt.PyJWK(json.loads(text))
            if jwk.algorithm_name not in _ALGORITHMS or not hasattr(jwk.key, "sign"):
                raise ValueError
            return jwk.key, jwk.algorithm_name, jwk.key_id
        from cryptography.hazmat.primitives.asymmetric import ec, rsa
        from cryptography.hazmat.primitives.serialization import load_pem_private_key

        key = load_pem_private_key(text.encode(), password=None)
    except Exception as exc:  # 키 해석 오류 문구에 키가 실릴 수 있다
        logger.debug("signing_key: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        raise ValueError("OKTA_PRIVATE_KEY_INVALID") from None
    if isinstance(key, rsa.RSAPrivateKey):
        return key, "RS256", None
    if isinstance(key, ec.EllipticCurvePrivateKey):
        return key, {256: "ES256", 384: "ES384", 521: "ES512"}[key.curve.key_size], None
    raise ValueError("OKTA_PRIVATE_KEY_INVALID")


class _Proof:
    """실행 하나를 위해 만든 DPoP 키, 공개 반쪽만 프로세스 밖으로 나간다"""

    def __init__(self):
        from cryptography.hazmat.primitives.asymmetric import rsa

        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        numbers = self.key.public_key().public_numbers()
        self.jwk = {"kty": "RSA", "e": _b64(numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big")),
                    "n": _b64(numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big"))}
        self.nonce = None

    def __call__(self, method, url, token=None):
        claims = {"htm": method, "htu": url.split("?", 1)[0], "iat": int(time.time()), "jti": str(uuid.uuid4())}
        if self.nonce:
            claims["nonce"] = self.nonce
        if token:
            claims["ath"] = _b64(hashlib.sha256(token.encode()).digest())
        return jwt.encode(claims, self.key, algorithm="RS256", headers={"typ": "dpop+jwt", "jwk": self.jwk})


class Reader:
    """
    Okta 서비스 앱 리더: 토큰 발급(필요하면 DPoP)과 닫힌 목록 경로의 쪽 단위 목록

    Args:
        spec: 수집 설정
        secrets: 연결 비밀 (client_id·private_key)
        client: HTTP 클라이언트
        pacer: 공통 수집기의 Pacer
        scope: 토큰에 요청할 scope 하나
    """

    def __init__(self, spec, secrets, client, pacer, scope):
        self.spec, self.client, self.pacer = spec, client, pacer
        self.origin = spec.origin
        self.token_url = self.origin + "/oauth2/v1/token"
        self.client_id = secrets.get("client_id", "")
        self.key = secrets.get("private_key", "")
        self.token, self.expires, self.proof = None, 0.0, None
        self.scope = scope

    @property
    def requests(self):
        """
        이 리더가 쓴 요청 수

        Returns:
            int: 공통 수집기의 Pacer가 센 요청 수
        """
        return self.pacer.requests

    def close(self):
        """토큰과 키를 메모리에서 지움"""
        self.token = self.key = None

    def _post_token(self):
        """client assertion으로 토큰을 요청(전송 오류는 assertion이 실릴 수 있어 고정 코드로 바꾼다)"""
        self.pacer.before()
        try:
            key, algorithm, kid = signing_key(self.key)
        except ValueError:
            logger.debug("_post_token: handled exception", exc_info=True, extra=STACK_ONLY)
            raise ReadError("OKTA_PRIVATE_KEY_INVALID") from None
        now = int(time.time())
        assertion = jwt.encode({"iss": self.client_id, "sub": self.client_id, "aud": self.token_url, "iat": now,
                                "exp": now + OKTA_CLIENT_ASSERTION_SECONDS, "jti": str(uuid.uuid4())}, key, algorithm=algorithm,
                               headers={"kid": kid} if kid else None)
        form = {"grant_type": "client_credentials", "scope": self.scope,
                "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                "client_assertion": assertion}
        headers = {"Accept": "application/json"}
        if self.proof:
            headers["DPoP"] = self.proof("POST", self.token_url)
        try:
            return bounded_request(self.client, "POST", self.token_url, data=form, headers=headers,
                                   timeout=self.spec.options.timeout_seconds, follow_redirects=False,
                                   max_response_bytes=OKTA_TOKEN_MAX_RESPONSE_BYTES)
        except Exception as exc:  # 전송 오류에 assertion이 실릴 수 있다
            logger.warning("Reader._post_token: token request failed: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            raise ReadError("OKTA_TOKEN_UNAVAILABLE", retryable=True) from None
        finally:
            self.pacer.check()

    def authenticate(self):
        """토큰을 받음: DPoP나 nonce를 요구하면 증명을 붙여 다시 시도하고, 토큰 종류가 DPoP 사용과 맞는지 확인"""
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", self.client_id or ""):
            raise ReadError("OKTA_CLIENT_ID_INVALID")
        for _attempt in range(OKTA_AUTH_ATTEMPTS):
            response = self._post_token()
            if response.status_code == 200:
                break
            error = ""
            try:
                error = response.json().get("error", "")
            except (ValueError, AttributeError) as exc:
                logger.debug("Reader.authenticate: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            if response.status_code == 400 and error in ("invalid_dpop_proof", "use_dpop_nonce"):
                self.proof = self.proof or _Proof()
                nonce = response.headers.get("dpop-nonce")
                if error == "use_dpop_nonce" and not nonce:
                    raise ReadError("OKTA_DPOP_NONCE_MISSING")
                self.proof.nonce = nonce if isinstance(nonce, str) and len(nonce) <= 512 else self.proof.nonce
                continue
            if response.status_code in (429, 408) or response.status_code >= 500:
                raise status_error("OKTA_TOKEN", response)
            raise ReadError("OKTA_TOKEN_REFUSED")
        else:
            raise ReadError("OKTA_TOKEN_REFUSED")
        try:
            payload = response.json()
            token, kind = payload["access_token"], str(payload.get("token_type", "Bearer"))
            lifetime = int(payload.get("expires_in", 3600))
        except (ValueError, KeyError, TypeError, AttributeError):
            logger.debug("authenticate: handled exception", exc_info=True, extra=STACK_ONLY)
            raise ReadError("OKTA_TOKEN_REFUSED") from None
        if not isinstance(token, str) or not token or any(not 33 <= ord(c) <= 126 for c in token):
            raise ReadError("OKTA_TOKEN_REFUSED")
        if (kind.lower() == "dpop") != bool(self.proof):
            raise ReadError("OKTA_TOKEN_TYPE_UNEXPECTED")
        self.token, self.expires = token, time.monotonic() + max(60, lifetime) - 60

    def _get(self, path, params, *, link=None):
        """크기가 제한되고 인증된 같은 origin 요청(닫힌 목록 밖의 경로는 보내기 전에 거절), 응답 모양은 호출한 쪽이 정한다"""
        if ("GET", path) not in OKTA_CALLS:
            raise ValueError("OKTA_CALL_NOT_LISTED")
        url = _checked_link(link, self.origin, path) if link is not None else self.origin + path
        if self.token is None or time.monotonic() >= self.expires:
            self.authenticate()
        for _attempt in range(OKTA_DIRECTORY_ATTEMPTS):
            self.pacer.before()
            headers = {"Accept": "application/json", "User-Agent": IDENTITY_USER_AGENT}
            if self.proof:
                headers["Authorization"] = "DPoP " + self.token
                headers["DPoP"] = self.proof("GET", url, self.token)
            else:
                headers["Authorization"] = "Bearer " + self.token
            try:
                response = bounded_request(self.client, "GET", url, params=params, headers=headers,
                                           timeout=self.spec.options.timeout_seconds, follow_redirects=False,
                                           max_response_bytes=self.spec.options.max_response_bytes)
            except HTTPResponseTooLargeError:
                logger.debug("_get: handled exception", exc_info=True, extra=STACK_ONLY)
                raise ReadError("OKTA_RESPONSE_LIMIT") from None
            except Exception as exc:  # 전송 오류에 bearer 토큰이 실릴 수 있다
                logger.warning("Reader._get: request failed: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
                raise ReadError("OKTA_UNAVAILABLE", retryable=True) from None
            finally:
                self.pacer.check()
            nonce = response.headers.get("dpop-nonce")
            if (response.status_code == 401 and self.proof and nonce and len(nonce) <= 512
                    and "use_dpop_nonce" in response.headers.get("www-authenticate", "")):
                self.proof.nonce = nonce
                continue
            break
        if response.status_code == 429:
            retry = 60
            try:
                retry = int(response.headers["x-rate-limit-reset"]) - int(time.time())
            except (KeyError, TypeError, ValueError, OverflowError):
                logger.debug("_get: invalid or missing rate limit reset")
            raise ReadError("OKTA_RATE_LIMITED", retryable=True, retry_after=retry)
        if response.status_code != 200:
            raise status_error("OKTA", response)
        return response

    def _list(self, path, params, *, max_rows):
        """목록 한 쪽의 행과 다음 커서"""
        response = self._get(path, params)
        try:
            rows = response.json()
        except (ValueError, RecursionError):
            logger.debug("_list: handled exception", exc_info=True, extra=STACK_ONLY)
            raise ReadError("OKTA_INVALID_RESPONSE") from None
        if not isinstance(rows, list) or len(rows) > max_rows:
            raise ReadError("OKTA_INVALID_RESPONSE")
        return rows, next_cursor(response.headers.get_list("link") if hasattr(response.headers, "get_list")
                                 else [response.headers.get("link", "")], self.origin, path)


def _checked_link(link, origin, path):
    """응답의 다음 쪽 주소도 같은 HTTPS origin·정확한 경로만 허용한다."""
    try:
        target, base = urlsplit(link), urlsplit(origin)
        if (target.scheme != base.scheme or target.hostname != base.hostname
                or (443 if target.port is None else target.port) != (443 if base.port is None else base.port) or target.path != path
                or target.username or target.password or target.fragment or "\\" in link
                or any(ord(c) <= 32 or ord(c) == 127 for c in link)):
            raise ValueError
    except (ValueError, TypeError):
        raise ReadError("OKTA_INVALID_CURSOR") from None
    return link


_LINK_VALUE = re.compile(r'\s*<([^<>]{1,8192})>((?:\s*;[^;,<]*)*)\s*(?:,|$)')


def next_link(links, origin, path):
    """rel=next 주소를 변형하지 않고 반환하며, 다른 조직·경로와 중복 next를 거절한다. 읽지 못한 Link 값에 next가
    보이면 다음 쪽을 버리지 않고 OKTA_INVALID_CURSOR로 거절한다(따옴표 없는 rel, 다른 매개변수, 주소 안 쉼표는 읽는다)"""
    found = []
    for header in links:
        header, position = header or "", 0
        while position < len(header.rstrip()):
            match = _LINK_VALUE.match(header, position)
            if not match:
                if "next" in header[position:].lower():
                    raise ReadError("OKTA_INVALID_CURSOR")
                break
            position = match.end()
            rels = [value.strip().strip('"').lower() for name, _, value in
                    (part.partition("=") for part in match.group(2).split(";")) if name.strip().lower() == "rel"]
            if "next" in " ".join(rels).split():
                found.append(_checked_link(match.group(1), origin, path))
    if len(found) > 1:
        raise ReadError("OKTA_INVALID_CURSOR")
    return found[0] if found else ""


def next_cursor(links, origin, path):
    """토큰 목록의 다음 쪽 주소에서 after만 꺼낸다(감사는 next_link 원문을 쓴다)."""
    link = next_link(links, origin, path)
    if not link:
        return ""
    after = parse_qs(urlsplit(link).query).get("after", [])
    if len(after) != 1:
        raise ReadError("OKTA_INVALID_CURSOR")
    return after[0]
