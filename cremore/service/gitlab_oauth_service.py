"""
GitLab OAuth 연결의 작업자 쪽: 인가 코드 교환, 쓸 때 갱신, 접근 토큰을 내주는 비밀 해석기

1. exchange: oauth-complete가 넣은 인증 작업에서 코드·PKCE 검증값·앱 Secret을 열어 한 번 교환하고, 받은 토큰 쌍을 세션에 봉인한다
2. access_token: 만료까지 GITLAB_OAUTH_REFRESH_MARGIN_SECONDS(600)보다 적게 남았으면 연결 행을 SELECT … FOR UPDATE로 잠그고 다시
   읽어, 아직 갱신 전이면 갱신한 뒤 새 접근·갱신 토큰 한 쌍을 같은 트랜잭션에서 봉인해 바꾼다(갱신하면 옛 쌍이 무효다). 거절이면
   연결 이유 GITLAB_OAUTH_REFRESH_FAILED·감사 connection.oauth_refresh_failed를 남긴다
3. TokenResolver: 작업자의 비밀 해석기를 감싼다. GitLab OAuth 봉투(토큰 쌍 credential, 앱 Secret secret)를 열면 값 대신 접근 토큰
   (oauth_engine.AccessToken)을 준다 — 저장된 연결의 봉투면 부를 때마다 access_token, 저장 전 세션의 새 쌍이면 그 값 그대로

교환·갱신은 작업자만 한다(격리 설치는 수집기 역할 — 연결 개인키를 가진 쪽). API는 이 모듈을 부르지 않고 GitLab에 나가지 않는다.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import logging

from cremore.engine.gitlab import address_engine as address
from cremore.engine.gitlab import oauth_engine as oauth
from cremore.engine.gitlab.onboarding_engine import OAUTH_METHOD
from cremore.engine.onboarding.connection_store import ProviderConnectionStore
from cremore.engine.store.transaction import atomic

logger = logging.getLogger(__name__)

ACTOR = "system:gitlab-oauth"
REFRESH_FAILED = "GITLAB_OAUTH_REFRESH_FAILED"
_FAILED_PAIR = "oauth_refresh_failed"  # checks 칸: 거절된 토큰 쌍 봉투의 지문(같은 쌍으로 GitLab을 다시 부르지 않는다)


def _now():
    return dt.datetime.now(dt.UTC)


def _digest(ref: str) -> str:
    return hashlib.sha256(ref.encode()).hexdigest()


def _base(resolver):
    """감싼 해석기면 그 안의 것(앱 Secret·코드 원문을 열 때 — 접근 토큰으로 바꾸지 않는다)"""
    return getattr(resolver, "base", resolver)


def _binding(settings, record):
    """격리 설치면 그 연결(또는 세션)의 봉인 묶음, 아니면 None"""
    if not getattr(settings, "isolated_deployment", False) and not any(
            str(ref).startswith("sealed:v3:") for ref in (record.get("secret_refs") or {}).values()):
        return None
    from cremore.engine.secretstore.isolation_key_engine import binding_for_record

    return binding_for_record(record)


def _open(opener, settings, record, ref) -> dict:
    data = opener.resolve(ref, binding=_binding(settings, record))
    if not isinstance(data, dict):
        raise oauth.OAuthError("CREDENTIAL_UNAVAILABLE")
    return data


def _seal(settings, record, fields) -> str:
    from cremore.engine.secretstore.isolation_key_engine import credential_binding, seal_credential

    binding = credential_binding(record["provider"], record["target"], auth_method=record["auth_method"]) \
        if getattr(settings, "isolated_deployment", False) else None
    return seal_credential(settings, fields, binding)


def fixed(value: str) -> oauth.AccessToken:
    """값이 정해진 접근 토큰(저장 전 세션의 새 쌍 — 세션은 30분이라 갱신하지 않는다)"""
    return oauth.AccessToken(lambda: value, "gitlab-oauth:" + _digest(value)[:16])


def exchange(worker, data, client) -> dict:
    """
    인증 작업에서 인가 코드를 한 번 교환하고 토큰 쌍을 세션의 credential 역할로 봉인한다(data를 바꾼다)

    코드·검증값·돌아오는 주소는 교환 전에 세션 데이터에서 뺀다(코드는 한 번만 쓸 수 있다 — 실패해도 다시 쓰지 않는다).

    Args:
        worker: 작업자 (metadata_secret_resolver·settings)
        data: 세션 데이터 (oauth_code·oauth_verifier·oauth_redirect_uri·secret_refs.secret·target.auth.application_id)
        client: 이 작업의 HTTP 클라이언트(요청 예산을 쓴다)

    Returns:
        dict: 이번 작업이 쓸 열린 credential 봉투 {"token": 접근 토큰}

    Raises:
        oauth.OAuthError: GITLAB_OAUTH_APP_INVALID·GITLAB_OAUTH_CODE_REJECTED·GITLAB_OAUTH_UNAVAILABLE·GITLAB_OAUTH_STATE_INVALID(값 없음)
    """
    settings = worker.settings
    code_ref, verifier_ref = data.pop("oauth_code", None), data.pop("oauth_verifier", None)
    redirect = data.pop("oauth_redirect_uri", None)
    secret_ref = (data.get("secret_refs") or {}).get("secret")
    if not code_ref or not verifier_ref or not redirect or not secret_ref:
        raise oauth.OAuthError("GITLAB_OAUTH_STATE_INVALID")
    opener = _base(worker.metadata_secret_resolver)
    opened = [_open(opener, settings, data, ref) for ref in (code_ref, verifier_ref, secret_ref)]
    try:
        pair = oauth.exchange(address.origin(data["target"]), data["target"]["auth"]["application_id"],
                              opened[2]["secret"], opened[0]["code"], opened[1]["verifier"], redirect, client=client)
    finally:
        for envelope in opened:
            envelope.clear()
    data["secret_refs"] = {**data["secret_refs"], "credential": _seal(settings, data, {**pair, "redirect_uri": redirect})}
    data["oauth_exchanged"] = True
    return {"token": fixed(pair["access_token"])}


def access_token(repo, settings, opener, connection_id, *, http_client_factory=None, now=None) -> tuple[str, str]:
    """
    저장된 OAuth 연결의 지금 쓸 접근 토큰(만료 600초 안이면 행 잠금 아래 갱신)

    Args:
        repo: 저장소(갱신은 이 저장소의 새 트랜잭션 — 부르는 쪽이 DB 잠금을 잡고 있지 않아야 한다)
        settings: 설정(봉인 키)
        opener: 봉투를 여는 해석기(감싸지 않은 것)
        connection_id: 연결 ID
        http_client_factory: 토큰 주소에 쓸 HTTP 클라이언트(없으면 만든다)
        now: 지금 시각(시험용)

    Returns:
        tuple: (접근 토큰, 만료 시각 ISO)

    Raises:
        oauth.OAuthError: GITLAB_OAUTH_REFRESH_FAILED(거절 — 다시 연결해야 한다), METADATA_TEMPORARY_FAILURE(일시 장애 — 쌍은 그대로),
            CREDENTIAL_OWNER_UNAVAILABLE(연결이 없거나 OAuth 연결이 아니다)
    """
    now = now or _now()
    record = ProviderConnectionStore(repo).get(connection_id)
    if record is None or record["auth_method"] != OAUTH_METHOD or "credential" not in record["secret_refs"]:
        raise oauth.OAuthError("CREDENTIAL_OWNER_UNAVAILABLE")
    pair = _open(opener, settings, record, record["secret_refs"]["credential"])
    try:
        if not oauth.expiring(pair["expires_at"], now):
            return pair["access_token"], pair["expires_at"]
    finally:
        pair.clear()
    failed = fresh = None
    # 한계: 갱신 호출(최대 oauth_engine.TOKEN_TIMEOUT_SECONDS) 동안 이 연결 행을 잠근 채 DB 연결 하나를 쥔다 — 같은 연결을 고치는
    # API 요청은 그동안 기다린다. 잠그지 않으면 두 작업자가 같은 갱신 토큰을 써 한쪽이 받은 쌍이 무효가 된다(갱신하면 옛 쌍이 무효)
    with atomic(repo) as bound:
        store = ProviderConnectionStore(bound)
        locked = store.get(connection_id, lock=True)
        if locked is None or locked["auth_method"] != OAUTH_METHOD or "credential" not in locked["secret_refs"]:
            raise oauth.OAuthError("CREDENTIAL_OWNER_UNAVAILABLE")
        current, checks = locked["secret_refs"]["credential"], locked.get("checks") or {}
        pair = _open(opener, settings, locked, current)
        try:
            if not oauth.expiring(pair["expires_at"], now):
                return pair["access_token"], pair["expires_at"]  # 기다리는 동안 다른 작업자가 갱신했다
            if checks.get(_FAILED_PAIR) == _digest(current):
                failed = oauth.OAuthError(REFRESH_FAILED)  # 이미 거절된 쌍: GitLab을 다시 부르지 않는다
                if checks.get("error") != REFRESH_FAILED:  # 다른 쓰기가 연결 이유를 덮었으면 되살린다(감사는 처음 한 번만)
                    store.set_renewal(connection_id, secret_refs=locked["secret_refs"], checks={**checks, "error": REFRESH_FAILED})
            else:
                fresh, failed = _refresh(bound, settings, opener, locked, pair, http_client_factory)
        finally:
            pair.clear()
    if failed is not None:
        raise failed
    try:
        return fresh["access_token"], fresh["expires_at"]
    finally:
        fresh.clear()


def _refresh(repo, settings, opener, locked, pair, http_client_factory):
    """
    잠근 행의 쌍을 갱신하고 새 쌍을 같은 트랜잭션에 봉인해 둔다

    Returns:
        tuple: (새 쌍, None), 거절이면 (None, OAuthError) — 연결 이유·감사를 남긴 뒤. 일시 장애는 그대로 올린다(쌍은 그대로)
    """
    # 봉인 키를 갱신 전에 확인한다: 갱신하면 GitLab이 옛 쌍을 무효로 하므로, 그 뒤 봉인이 실패하면 쓸 수 있는 쌍이 남지 않는다
    _seal(settings, locked, {"probe": "-"})
    app = _open(opener, settings, locked, locked["secret_refs"]["secret"])
    client = http_client_factory() if http_client_factory is not None else None
    try:
        fresh = oauth.refresh(address.origin(locked["target"]), locked["target"]["auth"]["application_id"],
                              app["secret"], pair["refresh_token"], pair["redirect_uri"], client=client)
    except oauth.OAuthError as exc:
        if exc.code != REFRESH_FAILED:
            raise  # 일시 장애: 쌍을 바꾸지 않았다(다음 시도도 같은 쌍)
        _refused(repo, locked, locked["secret_refs"]["credential"])
        return None, exc
    finally:
        app.clear()
        if client is not None:
            client.close()
    ref = _seal(settings, locked, {**fresh, "redirect_uri": pair["redirect_uri"]})
    ProviderConnectionStore(repo).set_renewal(locked["id"], secret_refs={**locked["secret_refs"], "credential": ref},
                                              checks=locked.get("checks") or {})
    return fresh, None


def _refused(repo, record, current) -> None:
    """갱신 거절: 연결 이유와 거절된 쌍의 지문을 남기고 감사 한 줄(같은 쌍이면 감사를 되풀이하지 않는다)"""
    from cremore.service.onboarding_service import audit

    checks = dict(record.get("checks") or {})
    first = checks.get(_FAILED_PAIR) != _digest(current)
    checks.update(error=REFRESH_FAILED, **{_FAILED_PAIR: _digest(current)})
    ProviderConnectionStore(repo).set_renewal(record["id"], secret_refs=record["secret_refs"], checks=checks)
    if first:
        audit(repo, record["id"], ACTOR, "connection.oauth_refresh_failed", f"reason={REFRESH_FAILED}")

class TokenResolver:
    """
    작업자의 비밀 해석기를 감싼 것: GitLab OAuth 봉투를 열면 접근 토큰을 준다(그 밖의 봉투는 그대로)

    봉투가 어느 연결의 것인지는 봉투 머리가 아니라 저장된 연결의 봉인 참조와 같은지로 찾는다(토큰 쌍은 credential, 앱 Secret은 secret —
    하위 수집은 앱 Secret 역할을 가리킨다, gitlab onboarding_engine.children).
    """

    def __init__(self, base, repo, settings, http_client_factory=None):
        self.base, self.repo, self.settings, self.http_client_factory = base, repo, settings, http_client_factory

    def bound(self, binding):
        return TokenResolver(self.base.bound(binding), self.repo, self.settings, self.http_client_factory)

    def resolve(self, ref, *, binding=None):
        data = self.base.resolve(ref, binding=binding)
        if not isinstance(data, dict):
            return data
        role = "credential" if {"access_token", "refresh_token"} <= set(data) else "secret" if set(data) == {"secret"} else None
        if role is None:
            return data
        owner = next((record for record in ProviderConnectionStore(self.repo).list(provider="gitlab", auth_method=OAUTH_METHOD)
                      if record["secret_refs"].get(role) == ref), None)
        if owner is not None:
            data.clear()
            return {"token": self._owned(owner["id"])}
        if role == "credential":
            value = data["access_token"]
            data.clear()
            return {"token": fixed(value)}
        return data

    def _owned(self, connection_id) -> oauth.AccessToken:
        """연결 하나의 접근 토큰: 받은 값을 만료 600초 전까지 쓰고, 그 뒤 access_token(갱신). 거절되면 이 토큰은 다시 묻지 않는다"""
        state = {}

        def fetch():
            if "failed" in state:
                raise state["failed"]
            now = _now()
            held = state.get("pair")
            if held and not oauth.expiring(held[1], now):
                return held[0]
            try:
                state["pair"] = access_token(self.repo, self.settings, self.base, connection_id,
                                             http_client_factory=self.http_client_factory, now=now)
            except oauth.OAuthError as exc:
                if exc.code == REFRESH_FAILED:
                    state["failed"] = exc
                raise
            return state["pair"][0]

        return oauth.AccessToken(fetch, f"gitlab-oauth:{connection_id}")
