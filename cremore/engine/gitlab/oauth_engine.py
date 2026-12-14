"""
GitLab OAuth(승인한 사람의 권한으로 읽는 연결): 인가 주소, 인가 코드 교환, 토큰 갱신, 호출마다 쓰는 접근 토큰

1. authorize_url: 브라우저가 갈 GitLab 승인 주소(범위 read_api, PKCE S256, state)
2. exchange·refresh: 토큰 주소(POST /oauth/token) 하나만 부른다. 리디렉션을 따르지 않고, 자동으로 다시 보내지 않는다(코드는 한 번만
   쓸 수 있고, 갱신하면 옛 접근·갱신 토큰이 무효가 된다 — https://docs.gitlab.com/api/oauth2/). 응답 원문·토큰은 오류에 싣지 않는다
3. AccessToken: 부르면 지금 쓸 접근 토큰. 닫힌 호출(read_call_engine.closed_send)이 부를 때마다 Bearer 머리로 싣는다

교환·갱신은 작업자만 부른다(격리 설치는 수집기 역할). API는 GitLab에 나가지 않는다.
"""

from __future__ import annotations

import base64
import hashlib
import secrets
from datetime import UTC, datetime
from urllib.parse import urlencode

from cremore.config import GITLAB_USER_AGENT
from cremore.engine.gitlab import address_engine as address
from cremore.utils.http_client import bounded_request, create_client

TOKEN_PATH = "/oauth/token"
AUTHORIZE_PATH = "/oauth/authorize"
SCOPE = "read_api"
GITLAB_OAUTH_REFRESH_MARGIN_SECONDS = 600  # 만료까지 이보다 적게 남으면 쓰기 전에 갱신한다
TOKEN_TIMEOUT_SECONDS = 20
_TOKEN_MAX_BYTES = 65536


class OAuthError(ValueError):
    """토큰 주소 호출이 실패함(고정 코드만 — 응답 원문·토큰을 싣지 않는다)"""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def new_state() -> str:
    """인가 요청의 state(32바이트 무작위, base64url 43자)"""
    return secrets.token_urlsafe(32)


def new_verifier() -> str:
    """PKCE code_verifier(32바이트 무작위, base64url 43자 — RFC 7636 §4.1의 43~128자)"""
    return secrets.token_urlsafe(32)


def challenge(verifier: str) -> str:
    """
    PKCE code_challenge = BASE64URL(SHA-256(verifier)), 끝 '=' 없음(S256)

    Examples:
        challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk") -> "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    """
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode("ascii").rstrip("=")


def _origin(origin: str) -> str:
    if not isinstance(origin, str) or not address.ORIGIN_RE.fullmatch(origin):
        raise OAuthError("GITLAB_HOST_INVALID")
    return origin


def authorize_url(origin, client_id, redirect_uri, state, code_challenge) -> str:
    """
    브라우저가 갈 GitLab 승인 주소(범위 read_api, PKCE S256)

    Args:
        origin: 그 GitLab의 origin(address_engine.origin — 하위 경로 설치 포함)
        client_id: OAuth 앱의 Application ID
        redirect_uri: 콘솔의 돌아오는 주소(앱에 적은 값과 같아야 한다)
        state: new_state()
        code_challenge: challenge(verifier)

    Examples:
        authorize_url("https://gitlab.example.com", "app", "https://c.example/gitlab/oauth", "s", "c")
            -> "https://gitlab.example.com/oauth/authorize?client_id=app&redirect_uri=...&response_type=code&state=s&
                scope=read_api&code_challenge=c&code_challenge_method=S256"
    """
    return _origin(origin) + AUTHORIZE_PATH + "?" + urlencode({
        "client_id": client_id, "redirect_uri": redirect_uri, "response_type": "code", "state": state,
        "scope": SCOPE, "code_challenge": code_challenge, "code_challenge_method": "S256"})


def _token(origin, fields, *, client=None, refreshing=False) -> dict:
    """토큰 주소에 한 번 보내고 (access_token, refresh_token, expires_at)을 돌려준다(실패는 고정 코드의 OAuthError)"""
    temporary = "METADATA_TEMPORARY_FAILURE" if refreshing else "GITLAB_OAUTH_UNAVAILABLE"
    url = _origin(origin) + TOKEN_PATH
    own = client is None
    if own:
        client = create_client(timeout=TOKEN_TIMEOUT_SECONDS, follow_redirects=False)
    try:
        try:
            response = bounded_request(client, "POST", url, data=fields, headers={"Accept": "application/json", "User-Agent": GITLAB_USER_AGENT},
                                       timeout=TOKEN_TIMEOUT_SECONDS, follow_redirects=False,
                                       max_response_bytes=_TOKEN_MAX_BYTES, retry_429=False)
        except Exception:  # noqa: BLE001 -- 전송 예외 문구에 주소·본문이 실릴 수 있어 고정 코드만 낸다
            raise OAuthError(temporary) from None
        if response.status_code in (400, 401):
            try:
                rejected = response.json().get("error")
            except Exception:  # noqa: BLE001 -- 거절 본문이 JSON이 아니어도 거절이다
                rejected = None
            if refreshing:
                # 갱신 토큰 거절(invalid_grant — 승인 취소·앱 지움·이미 씀)과 앱 거절(invalid_client — Secret 바뀜)만 영구다.
                # 회사 GitLab 앞 프록시의 401처럼 OAuth 오류가 아닌 답은 일시 장애로 보고 다음에 같은 쌍으로 다시 묻는다
                raise OAuthError("GITLAB_OAUTH_REFRESH_FAILED" if rejected in ("invalid_grant", "invalid_client") else temporary)
            # 앱 ID·Secret이 틀리면 invalid_client(401), 코드가 만료·이미 씀·redirect 다름이면 invalid_grant(400)
            raise OAuthError("GITLAB_OAUTH_APP_INVALID" if rejected == "invalid_client" else "GITLAB_OAUTH_CODE_REJECTED")
        if response.status_code != 200:
            raise OAuthError(temporary)
        try:
            body = response.json()
            if not isinstance(body, dict):
                raise TypeError
            tokens = {name: body.get(name) for name in ("access_token", "refresh_token")}
            if any(not isinstance(value, str) or not 1 <= len(value) <= 4096
                   or any(ch.isspace() or not ch.isprintable() for ch in value) for value in tokens.values()):
                raise ValueError
            created, lifetime = body.get("created_at"), body.get("expires_in")
            if type(created) is not int or created < 0 or type(lifetime) is not int or lifetime <= 0:
                raise ValueError
            expires_at = datetime.fromtimestamp(created + lifetime, UTC).isoformat()
            scope = body.get("scope", SCOPE)
            if not isinstance(scope, str):
                raise TypeError
        except (ValueError, TypeError, OverflowError, OSError):
            raise OAuthError(temporary) from None
        if set(scope.split()) != {SCOPE}:
            # 승인 주소는 read_api만 묻는다: 다른 범위로 준 토큰은 쓰지 않는다(GitLab이 범위를 적지 않으면 물은 범위다)
            raise OAuthError("GITLAB_OAUTH_REFRESH_FAILED" if refreshing else "GITLAB_OAUTH_SCOPE_INVALID")
        return {**tokens, "expires_at": expires_at}
    finally:
        if own:
            client.close()


def exchange(origin, client_id, secret, code, verifier, redirect_uri, *, client=None) -> dict:
    """
    인가 코드를 PKCE 검증값과 함께 한 번 바꾼다(비밀형 앱 — client_secret도 보낸다)

    Returns:
        dict: access_token·refresh_token·expires_at(ISO)

    Raises:
        OAuthError: GITLAB_OAUTH_APP_INVALID(invalid_client)·GITLAB_OAUTH_CODE_REJECTED(그 밖의 400·401)·
            GITLAB_OAUTH_SCOPE_INVALID(read_api가 아닌 범위)·GITLAB_OAUTH_UNAVAILABLE(전송 실패·그 밖의 상태·응답 모양 틀림)
    """
    return _token(origin, {"grant_type": "authorization_code", "client_id": client_id, "client_secret": secret,
                           "code": code, "code_verifier": verifier, "redirect_uri": redirect_uri}, client=client)


def refresh(origin, client_id, secret, refresh_token, redirect_uri, *, client=None) -> dict:
    """
    갱신 토큰으로 새 접근·갱신 토큰 한 쌍을 받는다(옛 쌍은 GitLab에서 무효가 된다 — 새 쌍을 바로 봉인해야 한다)

    Raises:
        OAuthError: GITLAB_OAUTH_REFRESH_FAILED(invalid_grant·invalid_client 거절, read_api가 아닌 범위),
            METADATA_TEMPORARY_FAILURE(전송 실패·OAuth 오류가 아닌 400·401·그 밖의 상태·모양)
    """
    return _token(origin, {"grant_type": "refresh_token", "client_id": client_id, "client_secret": secret,
                           "refresh_token": refresh_token, "redirect_uri": redirect_uri}, client=client, refreshing=True)


def expiring(expires_at: str, now: datetime) -> bool:
    """만료까지 GITLAB_OAUTH_REFRESH_MARGIN_SECONDS보다 적게 남았는가(읽을 수 없는 시각도 그렇다고 본다)"""
    try:
        left = (datetime.fromisoformat(expires_at) - now).total_seconds()
    except (TypeError, ValueError):
        return True
    return left <= GITLAB_OAUTH_REFRESH_MARGIN_SECONDS


class AccessToken:
    """
    호출마다 지금 쓸 GitLab OAuth 접근 토큰(부르면 값). 닫힌 호출만 불러 `Authorization: Bearer`로 싣는다

    str()은 비밀이 아닌 이름(요청 속도를 맞추는 키 — 같은 연결의 작업들이 같은 차례를 쓴다)
    """

    def __init__(self, fetch, name: str):
        self._fetch, self._name = fetch, name
        self.last = None  # 마지막으로 내준 값(누출 검사가 GitLab을 다시 부르지 않고 본다 — 내준 적 없으면 새어 나갈 값도 없다)

    def __call__(self) -> str:
        self.last = self._fetch()
        return self.last

    def __str__(self) -> str:
        return self._name

    __repr__ = __str__
