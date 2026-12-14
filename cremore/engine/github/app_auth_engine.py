"""
수명이 짧은 GitHub App 설치 토큰 인증

App JWT로 App·설치를 확인하고 설치 토큰을 발급해 캐시한다. 실패는 비밀 자료가 없는 오류 코드(GitHubAuthError)로만 알린다.
"""

from __future__ import annotations

import base64
import binascii
import datetime as dt
import logging
import re
import threading
from collections.abc import Callable
from contextlib import ExitStack

import jwt

from cremore.config import GITHUB_API_URL as _API
from cremore.config import (
    GITHUB_API_VERSION,
    GITHUB_APP_JWT_CLOCK_SKEW_SECONDS,
    GITHUB_APP_JWT_EXPIRY_SECONDS,
    GITHUB_SETUP_RESPONSE_MAX_BYTES,
)
from cremore.config import GITHUB_TOKEN_REFRESH_SKEW as _REFRESH_SKEW
from cremore.engine.github.http_request_engine import bounded_request, refusal
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

_PRIVATE_KEY_MAX_BYTES = 64 << 10
_TOKEN_MAX_CHARS = 8192
# read 단계가 없는 설치 토큰 권한(REST 2022-11-28 "Create an installation access token for an app", 26.09.30 확인:
# workflows, profile)과, 예전 스키마가 write 전용으로 적고 CreMore가 읽지 않는 Copilot 좌석 관리. 읽기 전용 토큰은 이를 뺀다
_WRITE_ONLY = frozenset({"workflows", "profile", "organization_copilot_seat_management"})


def readable(held: dict) -> dict:
    """
    읽기 전용 토큰이 요청할 권한: 가진 권한 중 read 단계가 있는 것을 모두 read로

    Args:
        held: 설치가 가진 권한 (이름 -> 'read'·'write'·'admin')

    Returns:
        dict: 요청할 권한 (이름 -> 'read')

    Examples:
        {'contents': 'write', 'workflows': 'write', 'metadata': 'read'} -> {'contents': 'read', 'metadata': 'read'}
    """
    return {name: "read" for name, level in held.items()
            if isinstance(name, str) and level in ("read", "write", "admin") and name not in _WRITE_ONLY}


class GitHubAuthError(RuntimeError):
    """안전한 GitHub App 인증 오류 코드 (비밀 자료는 담지 않는다). cause = GitHub가 거절한 까닭(http_request_engine.refusal의 이름), 거절이
    아니면 None"""

    def __init__(self, code: str, cause: str | None = None) -> None:
        super().__init__(code)
        self.code, self.cause = code, cause


def _refused(response) -> str | None:
    """GitHub가 App·설치를 거절한 까닭(401·404는 auth — 키를 받아들이지 않거나 설치를 찾지 못함, 403은 refusal의 까닭), 거절이 아니면 None.
    rate limit 표지가 있는 403은 거절이 아니라 일시 장애다(GITHUB_APP_UNAVAILABLE로 간다)"""
    status = getattr(response, "status_code", 0)
    if status != 403:
        return "auth" if status in (401, 404) else None
    try:
        payload = response.json()
    except (ValueError, RecursionError):
        payload = None
    return refusal(response, payload)


def _positive_id(value: object, name: str) -> str:
    text = str(value or "").strip()
    if not re.fullmatch(r"[1-9][0-9]{0,19}", text):
        raise GitHubAuthError(f"GITHUB_APP_{name}_INVALID")
    return text


# GitHub는 App JWT의 issuer로 두 식별자를 모두 받는다: 숫자 App ID, 또는 App의 Client ID("Iv1." + 16진수,
# "Iv23" + 영문·숫자)(REST 문서 "Generating a JSON Web Token for a GitHub App"). 점이 있는 형식도 유효하다
_CLIENT_ID = re.compile(r"Iv(?:[0-9A-Za-z]{3,126}|[0-9A-Za-z]{1,8}\.[0-9A-Za-z]{3,100})")


def app_issuer(value: object) -> str:
    """
    App JWT의 issuer 확인 (숫자 App ID 또는 Client ID만)

    다른 형식이면 GitHubAuthError(GITHUB_APP_ID_INVALID)를 올린다.

    Args:
        value: App ID 또는 Client ID (예: '123456', 'Iv23liAbCdEf')

    Returns:
        str: 앞뒤 공백을 뗀 issuer
    """
    text = str(value or "").strip()
    if re.fullmatch(r"[1-9][0-9]{0,19}", text) or _CLIENT_ID.fullmatch(text):
        return text
    raise GitHubAuthError("GITHUB_APP_ID_INVALID")


def app_identity(body: object, issuer: object) -> dict:
    """
    GET /app 응답을 설정한 issuer와 대조해 App 신원으로 줄임

    키가 서명하는 App이다: 숫자 id(설치가 가리키는 값), Client ID, slug, 이름, 소유자, 설치에 요청하는 권한.
    설정한 App ID나 Client ID가 이 App의 것이 아니면 아무것도 믿지 않는다(GITHUB_APP_IDENTITY_MISMATCH).

    Args:
        body: GET /app 응답 본문
        issuer: 설정한 App ID 또는 Client ID

    Returns:
        dict: id·client_id·slug·name·owner·owner_type·permissions (길이를 넘거나 출력할 수 없는 문자열은 None)
    """
    expected = app_issuer(issuer)
    if not isinstance(body, dict) or type(body.get("id")) is not int or body["id"] < 1:
        raise GitHubAuthError("GITHUB_APP_RESPONSE_MALFORMED")
    if expected not in (str(body["id"]), body.get("client_id")):
        raise GitHubAuthError("GITHUB_APP_IDENTITY_MISMATCH")
    owner, permissions = body.get("owner"), body.get("permissions")
    if not isinstance(owner, dict) or not isinstance(permissions, dict):
        raise GitHubAuthError("GITHUB_APP_RESPONSE_MALFORMED")

    def text(value, limit):
        return value if isinstance(value, str) and 0 < len(value) <= limit and value.isprintable() else None

    return {"id": body["id"], "client_id": text(body.get("client_id"), 128),
            "slug": text(body.get("slug"), 100), "name": text(body.get("name"), 200),
            "owner": text(owner.get("login") or owner.get("slug"), 100), "owner_type": text(owner.get("type"), 32),
            "permissions": {name: level for name, level in sorted(permissions.items())
                            if text(name, 100) and text(level, 32)}}


def _private_key(value: object) -> bytes:
    """Base64로 감싼 PEM 개인키를 디코드하고 크기·형식을 확인"""
    encoded = str(value or "").strip()
    if not encoded or len(encoded) > (_PRIVATE_KEY_MAX_BYTES * 2):
        raise GitHubAuthError("GITHUB_APP_PRIVATE_KEY_INVALID")
    try:
        decoded = base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error):
        logger.debug("_private_key: operation could not complete", exc_info=True, extra=STACK_ONLY)
        raise GitHubAuthError("GITHUB_APP_PRIVATE_KEY_INVALID") from None
    if not decoded or len(decoded) > _PRIVATE_KEY_MAX_BYTES or b"PRIVATE KEY" not in decoded:
        raise GitHubAuthError("GITHUB_APP_PRIVATE_KEY_INVALID")
    return decoded


# 연결이 GitHub App으로 저장하는 값. 작업자가 secret_ref를 풀 때 찾는 이름을 그대로 쓴다
# (cremore.engine.secretstore.secret_resolver_engine)
APP_FIELDS = ("GITHUB_APP_ID", "GITHUB_APP_INSTALLATION_ID", "GITHUB_APP_PRIVATE_KEY_BASE64")


def github_app_fields(value: object) -> dict:
    """
    저장하기 전에 GitHub App의 ID와 키, 주어진 경우 설치 ID를 확인

    처음 쓸 때가 아니라 여기서 확인하는 이유는 운영자가 아직 입력 화면에 있기 때문이다. 줄이 빠진 PEM은 다음 검사 때가
    아니라 지금 거절하는 편이 낫다. 개인키는 디코드해서 확인할 뿐 로그에 남기지 않는다.

    Args:
        value: GITHUB_APP_ID·GITHUB_APP_INSTALLATION_ID·GITHUB_APP_PRIVATE_KEY_BASE64만 가진 dict

    Returns:
        dict: 확인한 값 (개인키는 받은 Base64에서 앞뒤 공백만 뗀다)
    """
    if not isinstance(value, dict):
        raise GitHubAuthError("GITHUB_APP_FIELDS_INVALID")
    unknown = set(value) - set(APP_FIELDS)
    if unknown:
        raise GitHubAuthError("GITHUB_APP_FIELDS_INVALID")
    app_id, installation_id, key = (value.get(name) for name in APP_FIELDS)
    fields = {"GITHUB_APP_ID": app_issuer(app_id)}
    if installation_id is not None and str(installation_id).strip():
        fields["GITHUB_APP_INSTALLATION_ID"] = _positive_id(installation_id, "INSTALLATION_ID")
    _private_key(key)  # 디코드해 PEM인지 확인한다. 디코드한 키는 남기지 않는다
    fields["GITHUB_APP_PRIVATE_KEY_BASE64"] = str(key).strip()
    return fields


def _utc(value: dt.datetime) -> dt.datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=dt.UTC)
    return value.astimezone(dt.UTC)


def _expiry(value: object) -> dt.datetime:
    """설치 토큰 응답의 expires_at(시간대가 있는 ISO 8601)을 UTC로"""
    if not isinstance(value, str) or len(value) > 64:
        raise GitHubAuthError("GITHUB_APP_RESPONSE_MALFORMED")
    try:
        parsed = dt.datetime.fromisoformat(value)
    except ValueError:
        logger.debug("_expiry: operation could not complete", exc_info=True, extra=STACK_ONLY)
        raise GitHubAuthError("GITHUB_APP_RESPONSE_MALFORMED") from None
    if parsed.tzinfo is None:
        raise GitHubAuthError("GITHUB_APP_RESPONSE_MALFORMED")
    return parsed.astimezone(dt.UTC)


def app_assertion(app_id: object, private_key_base64: object, *, now=None) -> str:
    """
    토큰을 발급하기 전에 설치를 찾을 때 쓰는 App JWT

    설치 토큰 발급은 GitHubAppTokenSource가 맡는다. 이 함수는 어느 설치가 조직을 맡는지 먼저 물어야 하는 호출자가
    그 소스와 같은 키 처리와 같은 claim 기간(iat는 60초 앞, exp는 9분 뒤)을 쓰게 하려고만 있다.

    Args:
        app_id: App ID 또는 Client ID
        private_key_base64: Base64로 감싼 PEM 개인키
        now: 현재 시각을 주는 함수 (없으면 현재 UTC)

    Returns:
        str: RS256으로 서명한 JWT
    """
    moment = _utc(now() if callable(now) else dt.datetime.now(dt.UTC))
    try:
        return jwt.encode(
            {"iat": int(moment.timestamp()) - GITHUB_APP_JWT_CLOCK_SKEW_SECONDS, "exp": int(moment.timestamp()) + GITHUB_APP_JWT_EXPIRY_SECONDS,
             "iss": app_issuer(app_id)},
            _private_key(private_key_base64),
            algorithm="RS256",
        )
    except GitHubAuthError:
        raise
    except Exception:
        logger.warning("app_assertion: operation could not complete", exc_info=True, extra=STACK_ONLY)
        raise GitHubAuthError("GITHUB_APP_PRIVATE_KEY_INVALID") from None


class GitHubAppTokenSource:
    """
    설치 토큰을 발급해 캐시하고, 만료 직전에 다시 발급하는 토큰 소스

    1. 조직을 정했으면 그 설치를 App JWT로 다시 확인 (계정·종류·정지 여부·App ID)
    2. 읽기 전용이면 설치가 가진 권한 중 read 단계가 있는 것을 모두 read로 요청
    3. 설치 토큰 발급(POST /app/installations/{id}/access_tokens)과 응답 확인
        3-1. 읽기 전용 요청에 read가 아닌 권한이 섞여 오면 그 토큰은 쓰지 않는다

    호출하면 토큰 문자열을 돌려준다. 동시에 기다린 읽기는 처음 발급한 토큰을 함께 쓴다.
    """

    def __init__(
        self,
        client_factory: Callable[[], object],
        app_id: object,
        installation_id: object,
        private_key_base64: object,
        *,
        base_url: str = _API,
        now: Callable[[], dt.datetime] | None = None,
        close_client: bool = True,
        permissions: dict | None = None,
        read_only: bool = False,
        organization: str | None = None,
    ) -> None:
        """
        설치 하나의 토큰 소스를 만듦 (개인키는 여기서 디코드해 메모리에만 둔다)

        Args:
            client_factory: HTTP 클라이언트를 만드는 함수
            app_id: App ID 또는 Client ID
            installation_id: 설치 ID
            private_key_base64: Base64로 감싼 PEM 개인키
            base_url: GitHub REST API 기준 주소
            now: 현재 시각을 주는 함수 (없으면 현재 UTC)
            close_client: 요청마다 만든 클라이언트를 닫을지
            permissions: 이 권한만 담은 토큰을 요청 (없으면 설치의 모든 권한)
            read_only: 가진 권한을 모두 read로만 요청 (permissions가 있으면 쓰지 않는다)
            organization: 토큰을 받을 때마다 이 조직의 설치인지 다시 확인
        """
        if not callable(client_factory):
            raise GitHubAuthError("GITHUB_APP_HTTP_CLIENT_UNAVAILABLE")
        self._client_factory = client_factory
        self._close_client = close_client
        # 이 권한만 담은 토큰(설치가 가지지 않은 권한이면 GitHub가 거절한다). None이면 전부
        self._requested = dict(permissions) if permissions else None
        # 검사·수집은 App이 쓰기 권한을 가져도 가진 권한을 모두 read로 읽는다
        self._read_only = read_only and not self._requested
        self._app_id = app_issuer(app_id)
        if organization is not None and (not isinstance(organization, str)
                or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?", organization)):
            raise GitHubAuthError("GITHUB_ORGANIZATION_INVALID")
        self._organization = organization
        if installation_id is None or not str(installation_id).strip():
            if organization is None:
                raise GitHubAuthError("GITHUB_APP_INSTALLATION_ID_INVALID")
            self._installation_id = None
        else:
            self._installation_id = _positive_id(installation_id, "INSTALLATION_ID")
        self._private_key = _private_key(private_key_base64)
        self._base_url = base_url.rstrip("/")
        self._now = now or (lambda: dt.datetime.now(dt.UTC))
        # (token, expires_at)을 한 값으로 바꾼다. 동시에 읽어도 토큰이 다른 토큰의 만료와 짝지어지지 않는다
        self._issued: tuple[str, dt.datetime] | None = None
        self._lock = threading.Lock()
        self._permissions: tuple[str, ...] = ()
        # installation_info가 받은 설치 정보(GET /app/installations/{id} 또는 /orgs/{org}/installation):
        # 설치된 계정, 숫자 App ID, 가진 권한
        self.installation: dict | None = None

    def __call__(self) -> str:
        issued = self._issued
        if issued and _utc(self._now()) + _REFRESH_SKEW < issued[1]:
            return issued[0]
        with self._lock:
            # 여기서 기다린 검사 읽기들은 그중 처음 발급한 토큰을 함께 쓴다
            now, issued = _utc(self._now()), self._issued
            if issued and now + _REFRESH_SKEW < issued[1]:
                return issued[0]
            return self._issue(now)

    def expire(self) -> None:
        """받아 둔 토큰을 버려 다음 호출이 새로 발급하게 함(GitHub가 그 토큰을 거절했을 때)"""
        with self._lock:
            self._issued = None

    def pacing_identity(self) -> str:
        """
        GitHub가 이 소스의 요청을 세는 대상: 이 소스가 발급하는 모든 토큰이 함께 쓰는 App 설치

        요청 속도는 토큰 하나가 아니라 이 값의 digest로 조절한다(cremore.engine.github.repository_collector_sync.github_pacer).

        Returns:
            str: 'app:{App ID}:installation:{설치 ID}'
        """
        target = (f"installation:{self._installation_id}" if self._installation_id is not None
                  else f"organization:{self._organization.lower()}")
        return f"app:{self._app_id}:{target}"

    def _app_request(self, now: dt.datetime, method: str, path: str, **kwargs):
        """App JWT로 GitHub API 요청 하나를 보냄 (실패는 비밀 없는 오류 코드로만 알린다)"""
        try:
            assertion = jwt.encode(
                {"iat": int(now.timestamp()) - GITHUB_APP_JWT_CLOCK_SKEW_SECONDS, "exp": int(now.timestamp()) + GITHUB_APP_JWT_EXPIRY_SECONDS,
                 "iss": self._app_id},
                self._private_key,
                algorithm="RS256",
            )
        except Exception:
            logger.warning("_app_request: operation could not complete", exc_info=True, extra=STACK_ONLY)
            raise GitHubAuthError("GITHUB_APP_PRIVATE_KEY_INVALID") from None
        try:
            client = self._client_factory()
        except Exception:
            logger.warning("_app_request: operation could not complete", exc_info=True, extra=STACK_ONLY)
            raise GitHubAuthError("GITHUB_APP_HTTP_CLIENT_UNAVAILABLE") from None
        try:
            with ExitStack() as cleanup:
                close = getattr(client, "close", None)
                if self._close_client and callable(close):
                    cleanup.callback(close)
                return bounded_request(
                    client, method, self._base_url + path,
                    headers={"Accept": "application/vnd.github+json", "Authorization": f"Bearer {assertion}",
                             "X-GitHub-Api-Version": GITHUB_API_VERSION},
                    max_response_bytes=GITHUB_SETUP_RESPONSE_MAX_BYTES, follow_redirects=False, **kwargs,
                )
        except Exception:
            logger.warning("_app_request: operation could not complete", exc_info=True, extra=STACK_ONLY)
            raise GitHubAuthError("GITHUB_APP_UNAVAILABLE") from None

    def identity(self) -> dict:
        """
        이 키가 서명하는 App (App JWT로 GET /app), 설정한 ID와 대조

        Returns:
            dict: app_identity가 줄인 App 신원
        """
        response = self._app_request(_utc(self._now()), "GET", "/app")
        status = getattr(response, "status_code", 0)
        if cause := _refused(response):
            raise GitHubAuthError("GITHUB_APP_REJECTED", cause)
        if status != 200:
            raise GitHubAuthError("GITHUB_APP_UNAVAILABLE")
        try:
            body = response.json()
        except ValueError:
            logger.debug("identity: operation could not complete", exc_info=True, extra=STACK_ONLY)
            raise GitHubAuthError("GITHUB_APP_RESPONSE_MALFORMED") from None
        return app_identity(body, self._app_id)

    @property
    def holds_no_read(self) -> bool:
        """
        설치가 답했고, 읽기 전용 토큰이 요청할 수 있는 권한이 하나도 없는지 (권한 없는 App)

        Returns:
            bool: 설치 정보를 받았고 read로 요청할 권한이 없으면 True, 설치를 아직 읽지 못했으면 False
        """
        held = self.installation.get("permissions") if isinstance(self.installation, dict) else None
        return isinstance(held, dict) and not readable(held)

    def installation_info(self, now: dt.datetime | None = None) -> dict:
        """
        고른 조직의 설치를 이 App의 JWT로 확인 (토큰을 새로 받을 때마다)

        조직을 정했으면 설치 계정·종류(Organization)·정지 여부·App ID가 맞아야 하고, 그 설치의 ID를 쓴다.

        Args:
            now: 현재 시각 (없으면 now 함수)

        Returns:
            dict: 설치 정보 응답 본문
        """
        path = (f"/orgs/{self._organization}/installation" if self._organization
                else f"/app/installations/{self._installation_id}")
        response = self._app_request(now or _utc(self._now()), "GET", path)
        status = getattr(response, "status_code", 0)
        if cause := _refused(response):
            raise GitHubAuthError("GITHUB_APP_REJECTED", cause)
        if status != 200:
            raise GitHubAuthError("GITHUB_APP_UNAVAILABLE")
        try:
            body = response.json()
        except (KeyError, TypeError, ValueError):
            logger.debug("installation_info: operation could not complete", exc_info=True, extra=STACK_ONLY)
            raise GitHubAuthError("GITHUB_APP_RESPONSE_MALFORMED") from None
        if not isinstance(body, dict):
            raise GitHubAuthError("GITHUB_APP_RESPONSE_MALFORMED")
        if self._organization:
            account = body.get("account")
            if (not isinstance(account, dict) or str(account.get("login", "")).lower() != self._organization.lower()
                    or body.get("target_type", account.get("type")) != "Organization"
                    or body.get("suspended_at") is not None):
                # 정지된 설치는 조직이 막은 것(접근 제한), 다른 계정·종류는 연결 설정이 틀린 것
                raise GitHubAuthError("GITHUB_APP_INSTALLATION_MISMATCH",
                                      "restricted" if body.get("suspended_at") is not None else "auth")
            if self._app_id.isdigit() and str(body.get("app_id")) != self._app_id:
                raise GitHubAuthError("GITHUB_APP_IDENTITY_MISMATCH")
            self._installation_id = _positive_id(body.get("id"), "INSTALLATION_ID")
        self.installation = body
        return body

    def _readable(self, now: dt.datetime) -> dict:
        """설치가 가진 권한을 모두 read로 요청할 목록"""
        held = self.installation_info(now).get("permissions")
        if not isinstance(held, dict):
            raise GitHubAuthError("GITHUB_APP_RESPONSE_MALFORMED")
        wanted = readable(held)
        if not wanted:
            raise GitHubAuthError("GITHUB_APP_REJECTED")  # 빈 요청은 모든 권한을 요청하는 셈이다
        return wanted

    def _issue(self, now: dt.datetime) -> str:
        """설치 토큰을 새로 발급해 캐시"""
        # 1. 조직을 정했으면 설치 다시 확인 (읽기 전용이면 _readable이 확인한다)
        if self._organization and not self._read_only:
            self.installation_info(now)
        # 2. 요청할 권한
        requested = self._readable(now) if self._read_only else self._requested
        # 3. 설치 토큰 발급과 응답 확인
        response = self._app_request(now, "POST", f"/app/installations/{self._installation_id}/access_tokens",
                                     json={"permissions": requested} if requested else {})
        status = getattr(response, "status_code", 0)
        if status == 422 and self._read_only:
            # GitHub가 가진 권한 중 하나를 read로 주지 않았다. App이 지워진 것처럼이 아니라 그대로 알린다
            raise GitHubAuthError("GITHUB_APP_READ_ONLY_REFUSED")
        cause = "permission" if status == 422 else _refused(response)  # 422: 요청한 권한을 설치가 주지 않는다
        if cause:
            raise GitHubAuthError("GITHUB_APP_REJECTED", cause)
        if status != 201:
            raise GitHubAuthError("GITHUB_APP_UNAVAILABLE")
        try:
            body = response.json()
            token = body["token"]
            expires_at = _expiry(body["expires_at"])
        except (KeyError, TypeError, ValueError, GitHubAuthError):
            logger.debug("_issue: operation could not complete", exc_info=True, extra=STACK_ONLY)
            raise GitHubAuthError("GITHUB_APP_RESPONSE_MALFORMED") from None
        if (
            not isinstance(token, str)
            or not token
            or len(token) > _TOKEN_MAX_CHARS
            or any(ch.isspace() or not ch.isprintable() for ch in token)
            or expires_at <= now
        ):
            raise GitHubAuthError("GITHUB_APP_RESPONSE_MALFORMED")
        permissions = body.get("permissions") or {}
        if self._read_only and (not isinstance(permissions, dict) or not permissions
                                or any(level != "read" for level in permissions.values())):
            raise GitHubAuthError("GITHUB_APP_TOKEN_NOT_READ_ONLY")  # 3-1. 이 토큰은 쓰지 않는다. 한 시간 안에 만료된다
        self._permissions = tuple(
            sorted(
                f"{key}:{value}"
                for key, value in permissions.items()
                if isinstance(key, str) and isinstance(value, str)
                and len(key) <= 100 and len(value) <= 32
            )
        ) if isinstance(permissions, dict) else ()
        self._issued = (token, expires_at)
        return token

    def evidence(self) -> dict:
        """
        연결 근거에 남길 자격증명 방식과 만료 (토큰 값은 담지 않는다)

        Returns:
            dict: credential_mode·refresh_supported·expires_at (아직 발급하지 않았으면 expires_at은 None)
        """
        issued = self._issued
        return {
            "credential_mode": "GITHUB_APP",
            "refresh_supported": True,
            "expires_at": issued[1].isoformat() if issued else None,
        }

    def scopes(self) -> tuple[str, ...]:
        """
        마지막으로 발급한 토큰의 권한 ('이름:단계', 정렬, 발급 전이면 빈 tuple)

        Returns:
            tuple[str, ...]: 권한 목록 (예: ('contents:read', 'metadata:read'))
        """
        return self._permissions


# 토큰 문자열, 또는 부를 때마다 토큰을 주는 소스(GitHubAppTokenSource)
GitHubToken = str | Callable[[], str]


def resolve_github_token(source: GitHubToken) -> str:
    """
    토큰 문자열이나 토큰 소스에서 지금 쓸 토큰을 꺼내 확인

    길이가 넘치거나 공백·출력할 수 없는 문자가 있으면 GitHubAuthError(GITHUB_CREDENTIAL_INVALID)를 올린다.

    Args:
        source: 토큰 문자열 또는 호출 가능한 토큰 소스

    Returns:
        str: 토큰 (토큰 없는 요청이면 빈 문자열)
    """
    value = source() if callable(source) else source
    if (
        not isinstance(value, str)
        or len(value) > _TOKEN_MAX_CHARS
        or (value and any(ch.isspace() or not ch.isprintable() for ch in value))
    ):
        raise GitHubAuthError("GITHUB_CREDENTIAL_INVALID")
    return value


def github_token_evidence(source: GitHubToken) -> dict:
    """
    토큰 소스가 알려 주는 자격증명 근거 (없으면 빈 dict)

    Args:
        source: 토큰 문자열 또는 토큰 소스 (evidence()를 가진 GitHubAppTokenSource만 근거를 준다)

    Returns:
        dict: credential_mode·refresh_supported·expires_at, 문자열 토큰이거나 dict가 아니면 빈 dict
    """
    evidence = getattr(source, "evidence", None)
    value = evidence() if callable(evidence) else {}
    return value if isinstance(value, dict) else {}


def github_token_scopes(source: GitHubToken) -> tuple[str, ...]:
    """
    토큰 소스가 알려 주는 토큰 권한 (없으면 빈 tuple)

    Args:
        source: 토큰 문자열 또는 토큰 소스 (scopes()를 가진 GitHubAppTokenSource만 권한을 준다)

    Returns:
        tuple[str, ...]: 문자열 권한 목록 (예: ('contents:read',)), 문자열 토큰이거나 tuple이 아니면 빈 tuple
    """
    scopes = getattr(source, "scopes", None)
    value = scopes() if callable(scopes) else ()
    return tuple(item for item in value if isinstance(item, str)) if isinstance(value, tuple) else ()
