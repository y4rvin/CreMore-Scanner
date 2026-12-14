"""
연동 모듈이 없는 SaaS의 찾은 키 확인 (요청 한 번, 서비스마다 공식 문서의 신원 조회)

서비스마다 고정 호스트의 읽기 전용 신원·토큰 조회 하나를 부르고, 신원·권한·만료만 꺼낸다. 데이터 내용(모델 출력·메일·
결제·파일)을 읽거나 무언가를 만드는 호출은 쓰지 않는다. 무효로 볼 상태는 그 서비스 문서가 인증 실패라고 적은 것뿐이다.
무료 확인 호출이 없는 서비스(X 사용자 토큰)만 과금 호출을 쓰고 ``billable``로 표시한다(엔진이 키마다 한 번만 부른다).
확인 응답에 권한이 없는 서비스는 문서화된 무료 읽기 호출(``Probe``)로 키 자신의 권한이나 닿는 곳 수를 더 본다(Cloudflare
토큰 정책·영역·계정, DigitalOcean Droplet, Heroku 앱, Airtable 베이스, npm 토큰의 읽기 전용 여부). 권한을 알려 주는 문서화된
호출이 없는 서비스(OpenAI·Anthropic API 키·Cohere·Perplexity·Pulumi·Doppler·Postman·X)는 신원만 남긴다.
한계: 지역·자체 설치마다 호스트가 다른 서비스(Sentry·Datadog·Snyk·Typeform 등)와 짝 값(계정 ID·사이트·이메일)이 필요한
서비스는 여기 없다 — 다른 지역 키를 무효로 오판하거나 스캔한 내용의 주소로 키를 보내게 되기 때문이다

서비스별 근거 주소는 각 ServiceCheck의 doc에 있다.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
import urllib.parse
from datetime import UTC, datetime

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cremore.engine.detection import x_key_engine
from cremore.engine.detection.service_check_engine import (
    MAX_LIST_ITEMS,
    REGION_MISMATCH,
    Probe,
    Reply,
    Request,
    ServiceCheck,
    by_status,
    facts_from,
    iso_time,
    json_value,
    register_checks,
    result,
)
from cremore.engine.detection.verifier_engine import VerificationState, register

VERIFIED, REJECTED, EXPIRED = VerificationState.VERIFIED, VerificationState.REJECTED, VerificationState.EXPIRED
INDETERMINATE, UNSUPPORTED = VerificationState.INDETERMINATE, VerificationState.UNSUPPORTED


def _bearer(url: str, shape: str, *, method: str = "GET", headers: dict | None = None, prefix: str = "Bearer "):
    """키 모양이 맞으면 그 키를 Authorization에 실은 요청"""
    pattern = re.compile(shape)

    def build(secret: str, _context: dict, _config):
        if not pattern.fullmatch(secret):
            return result(UNSUPPORTED, "KEY_FORMAT")
        return Request(method, url, {"Authorization": prefix + secret, "Accept": "application/json", **(headers or {})})
    return build


def _header(url: str, shape: str, name: str, *, headers: dict | None = None):
    """키 모양이 맞으면 그 키를 지정한 머리글에 실은 요청"""
    pattern = re.compile(shape)

    def build(secret: str, _context: dict, _config):
        if not pattern.fullmatch(secret):
            return result(UNSUPPORTED, "KEY_FORMAT")
        return Request("GET", url, {name: secret, "Accept": "application/json", **(headers or {})})
    return build


def _facts(paths: dict[str, str], owner_kind: str, *, reject=(401,)):
    """200이면 경로표의 사실로 유효, reject면 무효"""
    return lambda reply: by_status(reply, facts_from(reply.data, paths), reject=reject, owner_kind=owner_kind)


def _openai_request(secret: str, context: dict, config):
    """관리 키(sk-admin-)는 모델 목록을 부를 수 없어 묻지 않는다"""
    if secret.startswith("sk-admin-"):
        return result(UNSUPPORTED, "OPENAI_ADMIN_KEY")
    return _bearer("https://api.openai.com/v1/models", r"sk-[A-Za-z0-9_-]{20,300}|[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}")(
        secret, context, config)


def _openai_read(reply: Reply):
    """200 유효, 401은 invalid_api_key일 때만 무효(IP 허용 목록 밖도 401이다)"""
    if reply.status == 200:
        return result(VERIFIED, owner_kind="openai_api_key")
    if reply.status == 401 and json_value(reply.data, "error.code") == "invalid_api_key":
        return result(REJECTED, "invalid_api_key")
    return result(INDETERMINATE, f"HTTP_{reply.status}")


def _cohere_read(reply: Reply):
    """valid 거짓이거나 401이면 무효"""
    if reply.status == 200 and isinstance(reply.data, dict) and reply.data.get("valid") is True:
        return result(VERIFIED, owner_id=json_value(reply.data, "organization_id"), owner_kind="cohere_organization")
    if reply.status == 401 or (reply.status == 200 and isinstance(reply.data, dict) and reply.data.get("valid") is False):
        return result(REJECTED, "COHERE_KEY_INVALID")
    return result(INDETERMINATE, f"HTTP_{reply.status}")


def _cloudflare_read(reply: Reply):
    """토큰 상태 active·disabled·expired. 401은 계정 소유 토큰일 수 있어(다른 확인 경로) 무효로 보지 않는다"""
    status = json_value(reply.data, "result.status")
    if reply.status == 200 and status == "active":
        return result(VERIFIED, token_id=json_value(reply.data, "result.id"), owner_kind="cloudflare_user_token",
                      expires_at=iso_time(json_value(reply.data, "result.expires_on")))
    if reply.status == 200 and status == "disabled":
        return result(REJECTED, "CLOUDFLARE_TOKEN_DISABLED")
    if reply.status == 200 and status == "expired":
        return result(EXPIRED, "CLOUDFLARE_TOKEN_EXPIRED")
    return result(INDETERMINATE, f"HTTP_{reply.status}")


def _cloudflare_policies(data, _secret: str) -> str:
    """토큰 정보의 허용(allow) 정책 권한 묶음 이름 (거부 정책은 할 수 있는 일이 아니라 뺀다)"""
    policies = data.get("result", {}).get("policies") if isinstance(data, dict) and isinstance(data.get("result"), dict) else None
    names: list[str] = []
    for policy in policies if isinstance(policies, list) else []:
        if not isinstance(policy, dict) or policy.get("effect") != "allow":
            continue
        for group in policy.get("permission_groups") or []:
            name = group.get("name") if isinstance(group, dict) else None
            if isinstance(name, str) and name and "," not in name and name not in names:
                names.append(name)
    return ", ".join(names[:MAX_LIST_ITEMS])


def _npm_own_token(data, secret: str) -> str:
    """
    사용자 토큰 목록에서 이 키의 항목(key = 토큰의 sha512 16진)을 찾아 읽기 전용 여부를 권한으로

    한계: 목록 첫 100개 안에서만 찾는다. 못 찾으면 권한을 남기지 않는다
    """
    digest = hashlib.sha512(secret.encode()).hexdigest()
    rows = data.get("objects") if isinstance(data, dict) else None
    for row in rows if isinstance(rows, list) else []:
        if isinstance(row, dict) and row.get("key") == digest and isinstance(row.get("readonly"), bool):
            return "read_only" if row["readonly"] else "read_write"
    return ""


CLOUDFLARE_PROBES = (
    # 토큰 정보는 'API Tokens Read' 권한이 있는 토큰만 읽힌다(없으면 권한 칸이 빈다)
    Probe("token_policies", "/client/v4/user/tokens/{token_id}",
          "https://developers.cloudflare.com/api/resources/user/subresources/tokens/methods/get/",
          scopes=_cloudflare_policies),
    Probe("read_zones", "/client/v4/zones?per_page=5", "https://developers.cloudflare.com/api/resources/zones/methods/list/",
          count="result_info.total_count"),
    Probe("read_accounts", "/client/v4/accounts?per_page=5",
          "https://developers.cloudflare.com/api/resources/accounts/methods/list/", count="result_info.total_count"),
)


def _mapbox_read(reply: Reply):
    """응답 code로 가른다(무효 토큰도 200으로 온다). 범위·만료는 임시 토큰(tk)에만 있다"""
    code = json_value(reply.data, "code")
    if code == "TokenValid":
        usage = json_value(reply.data, "token.usage")
        return result(VERIFIED, owner_name=json_value(reply.data, "token.user"),
                      owner_kind=f"mapbox_{usage}" if usage in ("pk", "sk", "tk") else "mapbox_token",
                      scopes=json_value(reply.data, "token.scopes"), expires_at=iso_time(json_value(reply.data, "token.expires")))
    if code in ("TokenInvalid", "TokenMalformed", "TokenRevoked"):
        return result(REJECTED, code)
    if code == "TokenExpired":
        return result(EXPIRED, code)
    return result(INDETERMINATE, f"HTTP_{reply.status}")


def _mapbox_request(secret: str, _context: dict, _config):
    """Mapbox는 토큰을 쿼리로만 받는다(우리 로그는 URL을 남기지 않는다)"""
    if not re.fullmatch(r"(?:pk|sk|tk)\.[A-Za-z0-9_-]{20,200}\.[A-Za-z0-9_-]{10,100}", secret):
        return result(UNSUPPORTED, "KEY_FORMAT")
    return Request("GET", "https://api.mapbox.com/tokens/v2?access_token=" + secret, {"Accept": "application/json"})


def _fastly_read(reply: Reply):
    """200 유효(범위·만료), 401·403 무효"""
    if reply.status == 200:
        return result(VERIFIED, scopes=json_value(reply.data, "scope").replace(" ", ","),
                      owner_id=json_value(reply.data, "user_id"), owner_kind="fastly_token",
                      expires_at=iso_time(json_value(reply.data, "expires_at")))
    return by_status(reply, {}, reject=(401, 403))


def _anthropic_headers(secret: str) -> dict:
    return {"x-api-key": secret, "anthropic-version": "2023-06-01", "Accept": "application/json"}


def _anthropic(url: str, shape: str):
    pattern = re.compile(shape)

    def build(secret: str, _context: dict, _config):
        if not pattern.fullmatch(secret):
            return result(UNSUPPORTED, "KEY_FORMAT")
        return Request("GET", url, _anthropic_headers(secret))
    return build


_SK_ANT = r"sk-ant-{kind}[0-9]{{2}}-[A-Za-z0-9_-]{{20,200}}"

X_ME = "https://api.x.com/2/users/me"


def _x_read(owner_kind: str, paths: dict[str, str]):
    """200 유효, 401 무효, 403은 인증은 됐지만 그 기능 권한이 없음(제한)"""
    def read(reply: Reply):
        if reply.status == 403:
            return result(VerificationState.RESTRICTED, "X_FORBIDDEN", owner_kind=owner_kind)
        return by_status(reply, facts_from(reply.data, paths), owner_kind=owner_kind)
    return read


def _x_user_request(secret: str, context: dict, _config):
    """사용자 토큰은 키 옆에서 묶은 짝 값 세 개로 OAuth 1.0a 서명을 해야 부를 수 있다"""
    pair = (context.get("x_consumer_key"), context.get("x_consumer_secret"), context.get("x_access_secret"))
    if not re.fullmatch(r"[0-9]{15,25}-[A-Za-z0-9]{20,40}", secret):
        return result(UNSUPPORTED, "KEY_FORMAT")
    if not all(pair):
        return result(UNSUPPORTED, "X_KEYS_NOT_PAIRED")
    return Request("GET", X_ME, {"Accept": "application/json",
                                 "Authorization": x_key_engine.oauth1_header("GET", X_ME, {}, pair[0], pair[1], secret, pair[2])})

def _deepl_request(secret: str, _context: dict, _config):
    """무료 키(끝이 :fx)는 api-free, 그 밖은 api 호스트 — 키 글자가 호스트를 정한다"""
    if not re.fullmatch(r"[A-Za-z0-9-]{20,80}(?::fx)?", secret):
        return result(UNSUPPORTED, "KEY_FORMAT")
    host = "api-free.deepl.com" if secret.endswith(":fx") else "api.deepl.com"
    return Request("GET", f"https://{host}/v2/usage", {"Authorization": "DeepL-Auth-Key " + secret, "Accept": "application/json"})


def _xai_read(reply: Reply):
    """200이어도 키·팀이 막히거나 꺼졌으면 쓸 수 없는 키다"""
    data = reply.data if isinstance(reply.data, dict) else {}
    if reply.status == 200 and any(data.get(flag) is True for flag in ("api_key_disabled", "api_key_blocked", "team_blocked")):
        return result(REJECTED, "XAI_KEY_BLOCKED")
    if reply.status == 400 and str(data.get("error", "")).startswith("Incorrect API key provided"):
        return result(REJECTED, "XAI_INCORRECT_API_KEY")
    return by_status(reply, facts_from(data, {"owner_name": "name", "owner_id": "user_id", "workspace": "team_id",
                                              "scopes": "acls"}), owner_kind="xai_api_key")


def _qianfan_read(reply: Reply):
    """401 가운데 invalid_iam_token만 무효(요금제 전용 키 같은 다른 401은 결론 없음)"""
    code = json_value(reply.data, "code") or json_value(reply.data, "error.code")
    if reply.status == 401 and code == "invalid_iam_token":
        return result(REJECTED, code)
    return by_status(reply, {}, reject=(), owner_kind="baidu_qianfan_api_key")


def _fly_request(secret: str, _context: dict, _config):
    """매커룬 토큰만(옛 OAuth 토큰 fo1_은 이 호출이 다루지 못한다)"""
    if not re.fullmatch(r"(?:fm1[ar]|fm2)_[A-Za-z0-9+/]{100,4000}={0,3}", secret):
        return result(UNSUPPORTED, "KEY_FORMAT")
    return Request("GET", "https://api.machines.dev/v1/tokens/current", {"Authorization": "FlyV1 " + secret,
                                                                       "Accept": "application/json"})


def _fly_read(reply: Reply):
    """
    검증된 토큰이 있으면 유효. 401·빈 목록은 결론 없음

    한계: 실제 토큰은 매커룬 여러 개를 쉼표로 잇는데 탐지는 첫 조각만 잡아, 첫 조각만으로는 검증이 실패할 수 있다
    """
    tokens = reply.data.get("tokens") if isinstance(reply.data, dict) else None
    first = tokens[0] if isinstance(tokens, list) and tokens and isinstance(tokens[0], dict) else None
    if reply.status == 200 and first is not None:
        return result(VERIFIED, workspace=json_value(first, "org_slug"), token_id=json_value(first, "token_id"),
                      owner_kind="flyio_token")
    return result(INDETERMINATE, f"HTTP_{reply.status}")


_LINEAR_KEY = re.compile(r"lin_api_[A-Za-z0-9]{40}")


def _linear_request(secret: str, _context: dict, _config):
    """GraphQL 읽기 질의 하나(viewer). 개인 API 키는 방식 이름 없이 보낸다"""
    if not _LINEAR_KEY.fullmatch(secret):
        return result(UNSUPPORTED, "KEY_FORMAT")
    return Request("POST", "https://api.linear.app/graphql",
                   {"Authorization": secret, "Content-Type": "application/json", "Accept": "application/json"},
                   b'{"query":"{ viewer { id name } }"}')


def _linear_read(reply: Reply):
    """viewer가 오면 유효, 오류의 extensions.code가 AUTHENTICATION_ERROR면 무효"""
    data = reply.data if isinstance(reply.data, dict) else {}
    if reply.status == 200 and json_value(data, "data.viewer.id"):
        return result(VERIFIED, owner_id=json_value(data, "data.viewer.id"), owner_name=json_value(data, "data.viewer.name"),
                      owner_kind="linear_user")
    errors = data.get("errors")
    if isinstance(errors, list) and any(isinstance(e, dict) and json_value(e, "extensions.code") == "AUTHENTICATION_ERROR"
                                        for e in errors):
        return result(REJECTED, "AUTHENTICATION_ERROR")
    return result(INDETERMINATE, f"HTTP_{reply.status}")


SENTRY_HOSTS = ("sentry.io", "us.sentry.io", "de.sentry.io")
_SENTRY_ORG = re.compile(r"sntrys_([A-Za-z0-9+/]{20,400}={0,2})_[A-Za-z0-9+/]{43}")


def _sentry_org_request(secret: str, _context: dict, _config):
    """
    조직 토큰 안의 region_url이 Sentry 공식 호스트일 때만 그 호스트로(그 밖 주소 — 자체 설치 — 에는 보내지 않는다)

    토큰 가운데 칸은 base64 JSON({iat, url, region_url, org})이다(Sentry 소스 orgauthtoken_token.py)
    """
    found = _SENTRY_ORG.fullmatch(secret)
    if not found:
        return result(UNSUPPORTED, "KEY_FORMAT")
    try:
        payload = json.loads(base64.b64decode(found.group(1) + "=" * (-len(found.group(1)) % 4)))
    except (ValueError, binascii.Error):
        return result(UNSUPPORTED, "KEY_FORMAT")
    region = payload.get("region_url") if isinstance(payload, dict) else None
    host = region.removeprefix("https://").rstrip("/") if isinstance(region, str) else ""
    if host not in SENTRY_HOSTS:
        return result(UNSUPPORTED, "SENTRY_REGION_NOT_LISTED")
    # 현재 자격 조회(GET /api/0/)는 sentry.io에만 있다 — 지역 호스트(us·de)는 이 경로에 늘 404를 준다(실제 확인)
    return Request("GET", "https://sentry.io/api/0/", {"Authorization": "Bearer " + secret, "Accept": "application/json"})


def _basic_key(url: str, shape: str, *, headers: dict | None = None):
    """키를 Basic 사용자 이름으로(비밀번호는 비움)"""
    pattern = re.compile(shape)

    def build(secret: str, _context: dict, _config):
        if not pattern.fullmatch(secret):
            return result(UNSUPPORTED, "KEY_FORMAT")
        basic = base64.b64encode((secret + ":").encode()).decode()
        return Request("GET", url, {"Authorization": "Basic " + basic, "Accept": "application/json", **(headers or {})})
    return build


def _alive_on(*statuses: int, reject_code: tuple[str, str] = ("", "")):
    """
    신원 조회가 없는 서비스의 참고 자료 읽기: 200과 statuses(인증은 됐지만 그 기능 권한이 없음)는 유효, 401은 무효

    reject_code가 (경로, 값)이면 401 가운데 그 오류 코드일 때만 무효로 본다
    """
    def read(reply: Reply):
        if reply.status == 200 or reply.status in statuses:
            return result(VERIFIED)
        path, value = reject_code
        if reply.status == 401 and (not path or json_value(reply.data, path) == value):
            return result(REJECTED, "HTTP_401")
        return result(INDETERMINATE, f"HTTP_{reply.status}")
    return read


def _kakao_read(reply: Reply):
    """200 유효, 403 code -3(기능 꺼짐·어드민 키 사용 API 제한)도 유효, 401 code -401 무효"""
    code = json_value(reply.data, "code")
    if reply.status == 403 and code == "-3":
        return result(VERIFIED, restriction="api")
    if reply.status == 401 and json_value(reply.data, "errorType") == "AccessDeniedError" \
            and json_value(reply.data, "message").endswith("does not exist"):
        return result(REJECTED, "KAKAO_APP_KEY_NOT_FOUND")
    return _alive_on(reject_code=("code", "-401"))(reply)


def _telegram_request(secret: str, _context: dict, _config):
    """봇 토큰은 경로로만 받는다(우리 로그는 URL을 남기지 않는다). getUpdates는 부르지 않는다(받은 갱신을 소비할 수 있다)"""
    if not re.fullmatch(r"[0-9]{5,16}:[A-Za-z0-9_-]{30,64}", secret):
        return result(UNSUPPORTED, "KEY_FORMAT")
    return Request("GET", f"https://api.telegram.org/bot{secret}/getMe", {"Accept": "application/json"})


def _telegram_read(reply: Reply):
    if reply.status == 200 and isinstance(reply.data, dict) and reply.data.get("ok") is True:
        return result(VERIFIED, owner_id=json_value(reply.data, "result.id"), owner_name=json_value(reply.data, "result.username"),
                      owner_kind="telegram_bot")
    return by_status(reply, {})


def _dropbox_request(secret: str, _context: dict, _config):
    """인자 없는 RPC(본문 null)"""
    if not re.fullmatch(r"[A-Za-z0-9]{11}AAAAAAAAAA[A-Za-z0-9_=-]{43}|sl\.[A-Za-z0-9_=-]{135}", secret):
        return result(UNSUPPORTED, "KEY_FORMAT")
    return Request("POST", "https://api.dropboxapi.com/2/users/get_current_account",
                   {"Authorization": "Bearer " + secret, "Content-Type": "application/json"}, b"null")


def _dropbox_read(reply: Reply):
    """AuthError 태그로 가른다: 범위 없음은 산 키(제한), 만료·무효·정지는 그대로"""
    if reply.status == 200:
        return result(VERIFIED, owner_id=json_value(reply.data, "account_id"),
                      owner_name=json_value(reply.data, "name.display_name"), owner_kind="dropbox_account")
    error = reply.data.get("error") if isinstance(reply.data, dict) else None
    tag = error.get(".tag") if isinstance(error, dict) else None
    if reply.status == 401 and tag == "missing_scope":
        return result(VERIFIED, restriction="api", owner_kind="dropbox_account")
    if reply.status == 401 and tag == "expired_access_token":
        return result(EXPIRED, tag)
    if reply.status == 401 and tag in ("invalid_access_token", "user_suspended"):
        return result(REJECTED, tag)
    return result(INDETERMINATE, f"HTTP_{reply.status}")


_FB_APP_TOKEN = re.compile(r"[0-9]{15,16}\|[0-9A-Za-z_-]{25,40}")


def _facebook_app_request(secret: str, _context: dict, _config):
    """앱 토큰(앱 ID|비밀)으로 자신을 debug_token에 묻는다(%7C로 적힌 것은 |로 되돌린다)"""
    token = urllib.parse.unquote(secret)
    if not _FB_APP_TOKEN.fullmatch(token):
        return result(UNSUPPORTED, "KEY_FORMAT")
    quoted = urllib.parse.quote(token, safe="")
    return Request("GET", f"https://graph.facebook.com/debug_token?input_token={quoted}&access_token={quoted}",
                   {"Accept": "application/json"})


def _facebook_read(paths: dict[str, str], owner_kind: str, *, check_valid: bool = False):
    """200은 유효(check_valid면 debug_token의 is_valid가 참일 때만), 오류 code 190(OAuthException)은 무효"""
    def read(reply: Reply):
        data = reply.data if isinstance(reply.data, dict) else {}
        inner = data.get("data") if isinstance(data.get("data"), dict) else {}
        if reply.status == 200 and check_valid and inner.get("is_valid") is not True:
            return result(REJECTED if inner.get("is_valid") is False else INDETERMINATE, "FACEBOOK_TOKEN_INVALID")
        if reply.status == 200:
            return result(VERIFIED, owner_kind=owner_kind, **facts_from(data, paths))
        if json_value(data, "error.code") == "190":
            return result(REJECTED, "OAUTH_190")
        return result(INDETERMINATE, f"HTTP_{reply.status}")
    return read


def _facebook_page_request(secret: str, _context: dict, _config):
    if not re.fullmatch(r"EAA[MC][A-Za-z0-9]{100,1000}", secret):
        return result(UNSUPPORTED, "KEY_FORMAT")
    return Request("GET", "https://graph.facebook.com/me?fields=id,name&access_token=" + secret, {"Accept": "application/json"})


def _valid_only(paths: dict[str, str], owner_kind: str, *, ok=lambda data: True, mismatch=lambda reply: reply.status in (401, 403)):
    """
    지역·자체 설치 호스트가 여럿인 서비스: 200(ok가 참)은 유효, mismatch(이 지역의 인증 실패)는 REGION_MISMATCH(엔진이 다른
    공식 지역을 차례로 부른다), 그 밖은 결론 없음

    한계: 자체 설치판이 있는 서비스는 모든 지역이 거절해도 무효로 보지 않는다(ServiceCheck.reject_all_regions 거짓)
    """
    def read(reply: Reply):
        if reply.status == 200 and ok(reply.data):
            return result(VERIFIED, owner_kind=owner_kind, **facts_from(reply.data, paths))
        if mismatch(reply):
            return result(INDETERMINATE, REGION_MISMATCH)
        return result(INDETERMINATE, f"HTTP_{reply.status}")
    return read


def _invalid_when(read, test, code: str):
    """
    서비스가 본문에 '틀린 키'라고 적은 응답(test가 참)은 무효, 그 밖은 read대로

    유효만 판정하던 서비스 가운데, 틀린 키에 주는 응답이 키 문제만 뜻하는 고정 문구인 것에 쓴다(가짜 키로 실제 응답을 확인)
    """
    return lambda reply: result(REJECTED, code) if test(reply) else read(reply)


def _error_codes(data) -> set[str]:
    """오류 목록(errors[].code)의 코드들"""
    errors = data.get("errors") if isinstance(data, dict) else None
    return {str(e.get("code")) for e in errors if isinstance(e, dict)} if isinstance(errors, list) else set()


def _twitch_token_rejected(reply: Reply) -> bool:
    """문서의 무효 응답이고 이름표가 접근 토큰일 때만(client ID·secret·refresh 토큰이 같은 30자 모양이다)"""
    label = reply.context.get("value_label", "")
    return (reply.status == 401 and json_value(reply.data, "message") == "invalid access token" and "token" in label
            and not any(word in label for word in ("client", "secret", "refresh")))


_HARNESS_KEY = re.compile(r"(?:pat|sat)\.([A-Za-z0-9_-]{22})\.[A-Za-z0-9]{24}\.[A-Za-z0-9]{20}")


def _harness_request(secret: str, _context: dict, _config):
    """키 둘째 칸이 계정 ID다(공식 키 형식 pat.<계정 ID>.<토큰 ID>.<비밀>)"""
    found = _HARNESS_KEY.fullmatch(secret)
    if not found:
        return result(UNSUPPORTED, "KEY_FORMAT")
    return Request("GET", "https://app.harness.io/ng/api/user/currentUser?accountIdentifier=" + found.group(1),
                   {"x-api-key": secret, "Accept": "application/json"})


def _graphql(url: str, shape: str, header: str, query: bytes, prefix: str = ""):
    """GraphQL 읽기 질의 하나"""
    pattern = re.compile(shape)

    def build(secret: str, _context: dict, _config):
        if not pattern.fullmatch(secret):
            return result(UNSUPPORTED, "KEY_FORMAT")
        return Request("POST", url, {header: prefix + secret, "Content-Type": "application/json", "Accept": "application/json"},
                       query)
    return build


# 지금 있는 데이터 센터(us1~us22, 이름 풀이로 확인 — 없는 호스트는 설치 진단의 송신 확인을 실패시킨다)
MAILCHIMP_HOSTS = tuple(f"us{n}.api.mailchimp.com" for n in range(1, 23))


def _mailchimp_request(secret: str, _context: dict, _config):
    """키 끝(-usNN)의 데이터센터가 호스트를 정한다"""
    found = re.fullmatch(r"[a-f0-9]{32}-(us[1-9][0-9]?)", secret)
    host = f"{found.group(1)}.api.mailchimp.com" if found else ""
    if host not in MAILCHIMP_HOSTS:
        return result(UNSUPPORTED, "KEY_FORMAT")
    basic = base64.b64encode(("cremore:" + secret).encode()).decode()
    return Request("GET", f"https://{host}/3.0/ping", {"Authorization": "Basic " + basic, "Accept": "application/json"})


def _google_token_request(secret: str, _context: dict, _config):
    """토큰은 쿼리로(문서의 예). 우리 로그는 URL을 남기지 않는다"""
    if not re.fullmatch(r"ya29\.[A-Za-z0-9_-]{1,1000}(?:\.[A-Za-z0-9_-]{2,1000})?", secret):
        return result(UNSUPPORTED, "KEY_FORMAT")
    return Request("GET", "https://www.googleapis.com/oauth2/v3/tokeninfo?access_token=" + secret, {"Accept": "application/json"})


def _google_token_read(reply: Reply):
    """200은 유효(범위·만료), 400 invalid_token은 무효·만료"""
    if reply.status == 200:
        expires = json_value(reply.data, "exp")
        return result(VERIFIED, scopes=json_value(reply.data, "scope").replace(" ", ","), owner_kind="google_oauth_token",
                      expires_at=datetime.fromtimestamp(int(expires), UTC).isoformat() if expires.isdigit() else "")
    if reply.status == 400 and (json_value(reply.data, "error") == "invalid_token"
                                or json_value(reply.data, "error_description") == "Invalid Value"):
        return result(REJECTED, "invalid_token")
    return result(INDETERMINATE, f"HTTP_{reply.status}")


_STRIPE_REQUEST = _basic_key("https://api.stripe.com/v1/country_specs?limit=1", r"(?:sk|rk)_(?:test|live)_[A-Za-z0-9]{10,99}")


def _stripe_request(secret: str, context: dict, config):
    """sk_는 전체 권한 키, rk_는 권한을 고른 제한 키다(고른 권한은 응답에 없다) — 키 값이 아니라 종류만 문맥에 둔다"""
    context["stripe_full_access"] = secret.startswith("sk_")
    return _STRIPE_REQUEST(secret, context, config)


def _stripe_read(reply: Reply):
    """401 무효(api_key_expired는 만료), 403은 권한이 좁은 제한 키(산 키). 유효한 sk_ 키는 권한 full_access"""
    full = "full_access" if reply.context.get("stripe_full_access") is True else ""
    if reply.status == 200:
        return result(VERIFIED, owner_kind="stripe_api_key", scopes=full)
    if reply.status == 403:
        return result(VERIFIED, restriction="api", owner_kind="stripe_api_key", scopes=full)
    if reply.status == 401:
        code = json_value(reply.data, "error.code")
        return result(EXPIRED, code) if code == "api_key_expired" else result(REJECTED, "HTTP_401")
    return result(INDETERMINATE, f"HTTP_{reply.status}")


def _portone_read(reply: Reply):
    """
    없는 프로모션 ID 조회: 401 무효, 403 산 키(권한 없음)

    한계: 404는 인증 검사가 먼저인지 문서에 없어 결론 없음으로 둔다
    """
    if reply.status == 401:
        return result(REJECTED, "HTTP_401")
    if reply.status == 403:
        return result(VERIFIED, restriction="api", owner_kind="portone_api_secret")
    return result(INDETERMINATE, f"HTTP_{reply.status}")


def _rubygems_read(reply: Reply):
    """200 유효, 401 무효, 403은 공식 서버의 글로 가른다(지운 키 무효, "doesn't have access"는 범위가 좁은 산 키)"""
    if reply.status == 403 and "An invalid API key cannot be used" in reply.text:
        return result(REJECTED, "RUBYGEMS_KEY_DELETED")
    if reply.status == 403 and "doesn't have access" in reply.text:
        return result(VERIFIED, restriction="api", owner_kind="rubygems_api_key")
    return by_status(reply, {}, owner_kind="rubygems_api_key")


_SAFE = r"[A-Za-z0-9._~+/=-]"


def _query_key(url: str, shape: str):
    """키를 쿼리로만 받는 서비스(우리 로그는 URL을 남기지 않는다)"""
    pattern = re.compile(shape)

    def build(secret: str, _context: dict, _config):
        if not pattern.fullmatch(secret):
            return result(UNSUPPORTED, "KEY_FORMAT")
        return Request("GET", url + urllib.parse.quote(secret, safe=""), {"Accept": "application/json"})
    return build


def _slack_config_read(reply: Reply):
    """ok 또는 invalid_manifest(인증은 통과)는 유효, 인증 오류는 무효, token_expired는 만료"""
    data = reply.data if isinstance(reply.data, dict) else {}
    error = json_value(data, "error")
    if reply.status == 200 and (data.get("ok") is True or error == "invalid_manifest"):
        return result(VERIFIED, owner_kind="slack_app_configuration")
    if error in ("invalid_auth", "not_authed", "token_revoked", "account_inactive"):
        return result(REJECTED, error)
    if error == "token_expired":
        return result(EXPIRED, error)
    return result(INDETERMINATE, f"HTTP_{reply.status}")


def _flickr_read(reply: Reply):
    """stat ok 유효, code 100(Invalid API Key) 무효"""
    if reply.status == 200 and json_value(reply.data, "stat") == "ok":
        return result(VERIFIED, owner_kind="flickr_api_key")
    if json_value(reply.data, "code") == "100":
        return result(REJECTED, "FLICKR_100")
    return result(INDETERMINATE, f"HTTP_{reply.status}")


def _easypost_read(reply: Reply):
    """200 유효. 시험 키가 운영 전용 호출에 받는 MODE.UNAUTHORIZED도 인증은 통과한 것이다. 401은 무효"""
    if reply.status == 200 or json_value(reply.data, "error.code") == "MODE.UNAUTHORIZED":
        return result(VERIFIED, owner_kind="easypost_api_key")
    if reply.status == 401:
        return result(REJECTED, "HTTP_401")
    if json_value(reply.data, "error.code") == "APIKEY.INACTIVE":
        return result(REJECTED, "APIKEY.INACTIVE")
    return result(INDETERMINATE, f"HTTP_{reply.status}")


def _not_found_is_alive(owner_kind: str, *, region: bool = False):
    """없는 자원 조회: 404는 인증을 통과한 산 키, 401은 무효(region이면 다른 지역을 부른다)"""
    def read(reply: Reply):
        if reply.status in (200, 404):
            return result(VERIFIED, owner_kind=owner_kind)
        if reply.status == 401:
            return result(INDETERMINATE, REGION_MISMATCH) if region else result(REJECTED, "HTTP_401")
        return result(INDETERMINATE, f"HTTP_{reply.status}")
    return read


def _braze_read(reply: Reply):
    """200·403(권한 없음)은 유효, 401은 그 클러스터의 거절(문서: 지역 엔드포인트가 틀려도 401)"""
    if reply.status in (200, 403):
        return result(VERIFIED, owner_kind="braze_rest_key")
    if reply.status == 401:
        return result(INDETERMINATE, REGION_MISMATCH)
    return result(INDETERMINATE, f"HTTP_{reply.status}")


BRAZE_HOSTS = (*(f"rest.iad-0{n}.braze.com" for n in range(1, 9)), "rest.us-10.braze.com", "rest.fra-01.braze.eu",
               "rest.fra-02.braze.eu", "rest.au-01.braze.com", "rest.id-01.braze.com", "rest.jp-01.braze.com",
               "rest.kr-01.braze.com")


def _sonar_request(secret: str, context: dict, config):
    """접두(squ_·sqp_·sqa_)가 붙은 토큰은 자체 설치(SonarQube Server) 것이라 부르지 않는다"""
    if secret.startswith(("squ_", "sqp_", "sqa_")):
        return result(UNSUPPORTED, "SELF_HOSTED_TOKEN")
    return _bearer("https://sonarcloud.io/api/authentication/validate", r"[a-z0-9_=-]{40}")(secret, context, config)


class RetiredService:
    """끝난 서비스의 키: 부르지 않고 무효(서비스 종료). 공식 종료 공지 주소는 doc"""

    recheck = True
    billable = False
    intrusive = False

    def __init__(self, service: str, doc: str) -> None:
        self.service, self.doc = service, doc

    def verify(self, *, secret: str, identifier: str, config, client=None, context=None):
        if not config.enabled:
            return result(VerificationState.NOT_ATTEMPTED)
        return result(REJECTED, "SERVICE_RETIRED", owner_kind=f"{self.service}_retired")


RETIRED = {
    "gitleaks-bittrex-access-key-v1": RetiredService("bittrex", "https://bittrexglobal.zendesk.com/hc/en-us/articles/14887148127517"),
    "gitleaks-bittrex-secret-key-v1": RetiredService("bittrex", "https://bittrexglobal.zendesk.com/hc/en-us/articles/14887148127517"),
    "gitleaks-gitter-access-token-v1": RetiredService("gitter", "https://blog.gitter.im/2023/02/13/gitter-has-fully-migrated-to-matrix/"),
    # 옛 Airtable API 키(17자)는 2024년에 없어졌다 — 모양만으로 잡힌 값도 키로 쓸 수 없다
    "gitleaks-airtable-api-key-v1": RetiredService("airtable", "https://airtable.com/developers/web/api/authentication"),
    # Origin CA 키는 2026-09-30에 없어졌다(API 토큰으로 바뀜)
    "gitleaks-cloudflare-origin-ca-key-v1": RetiredService("cloudflare", "https://developers.cloudflare.com/fundamentals/api/get-started/ca-keys/"),
    # Teams의 Office 365 커넥터(webhook.office.com 들어오는 웹훅)는 2026-05-22에 끝났다("no longer function"). 새 Workflows
    # 웹훅은 주소가 달라(Power Automate) 이 규칙에 잡히지 않는다
    "gitleaks-microsoft-teams-webhook-v1": RetiredService(
        "microsoft_teams", "https://devblogs.microsoft.com/microsoft365dev/retirement-of-office-365-connectors-within-microsoft-teams/"),
}


def _slack_webhook_request(secret: str, _context: dict, _config):
    """들어오는 웹훅(services)만, 빈 본문 {} — 글이 없어 메시지는 가지 않는다(workflows·triggers는 실행이라 부르지 않는다)"""
    # 스킴 없이·http로 적힌 주소도 같은 웹훅이다(보낼 때는 늘 https)
    url = "https://" + secret.removeprefix("https://").removeprefix("http://")
    if not re.fullmatch(r"https://hooks\.slack\.com/services/[A-Za-z0-9+/]{43,56}", url):
        return result(UNSUPPORTED, "KEY_FORMAT")
    return Request("POST", url, {"Content-Type": "application/json"}, b"{}")


def _slack_webhook_read(reply: Reply):
    """오류 이름(본문 글)으로: no_text·invalid_payload 유효, invalid_token·no_service·team_disabled 무효"""
    word = reply.text.strip()
    if word in ("no_text", "invalid_payload", "missing_text_or_fallback_or_attachments", "channel_is_archived", "action_prohibited"):
        return result(VERIFIED, owner_kind="slack_incoming_webhook")
    if word in ("invalid_token", "no_service", "no_active_hooks", "team_disabled", "no_team"):
        return result(REJECTED, word)
    return result(INDETERMINATE, f"HTTP_{reply.status}")


def _assemblyai_read(reply: Reply):
    if reply.status == 200:
        return result(VERIFIED, owner_kind="assemblyai_api_key")
    if reply.status == 401:
        return result(INDETERMINATE, REGION_MISMATCH)
    return result(INDETERMINATE, f"HTTP_{reply.status}")


def _sso_request(secret: str, context: dict, _config):
    """SSO 캐시의 같은 객체에 적힌 지역의 포털로 계정 목록 한 줄"""
    region = context.get("aws_sso_region") or ""
    if not re.fullmatch(r"[a-z]{2}(?:-gov)?-[a-z]+-[0-9]", region):
        return result(UNSUPPORTED, "PAIR_NOT_FOUND")
    if not re.fullmatch(r"[A-Za-z0-9:._+/=-]{20,8192}", secret):
        return result(UNSUPPORTED, "KEY_FORMAT")
    return Request("GET", f"https://portal.sso.{region}.amazonaws.com/assignment/accounts?max_result=1",
                   {"x-amz-sso_bearer_token": secret, "Accept": "application/json"})


_CODECOV_HOSTS = ("codecov.io", "api.codecov.io", "app.codecov.io")


def _codecov_request(secret: str, context: dict, config):
    """사용자 API 토큰은 UUID라 32자 16진만 보낸다. 같은 파일에 codecov.io가 아닌 Codecov 주소가 있으면 자체 설치 것이라 보내지 않는다"""
    if not re.fullmatch(r"[0-9a-f]{32}", secret):
        return result(UNSUPPORTED, "KEY_FORMAT")
    if context.get("codecov_url") and urllib.parse.urlsplit(context["codecov_url"]).hostname not in _CODECOV_HOSTS:
        return result(UNSUPPORTED, "SELF_HOSTED_TOKEN")
    return _bearer("https://api.codecov.io/api/v2/github/codecov/repos/codecov-cli/", r"[0-9a-f]{32}")(secret, context, config)


# Authress 서비스 클라이언트 접근 키: <clientId>.<keyId>.<accountId>.<base64 PKCS#8 DER Ed25519 개인 키>
_AUTHRESS_KEY = re.compile(r"((?:sc|ext|scauth|authress)_[A-Za-z0-9]{5,30})\.([A-Za-z0-9]{4,6})\.(acc[_-][A-Za-z0-9-]{10,32})"
                           r"\.([A-Za-z0-9+/_=-]{30,120})")


def _authress_request(secret: str, context: dict, _config):
    """개인 키에서 공개 키를 만들고, 그 계정의 공개 키 목록(kid)을 받는다. 계정 ID가 호스트 글자가 아니면(_) 부르지 않는다"""
    found = _AUTHRESS_KEY.fullmatch(secret)
    if not found:
        return result(UNSUPPORTED, "KEY_FORMAT")
    client_id, key_id, account, private = found.groups()
    try:
        raw = base64.b64decode(private.replace("-", "+").replace("_", "/").rstrip("=") + "=" * (-len(private.rstrip("=")) % 4))
        key = serialization.load_der_private_key(raw, password=None)
    except (ValueError, TypeError, UnsupportedAlgorithm):
        return result(UNSUPPORTED, "KEY_FORMAT")
    if not isinstance(key, Ed25519PrivateKey):
        return result(UNSUPPORTED, "KEY_FORMAT")
    if not re.fullmatch(r"[a-z0-9-]{1,63}", account.lower()):
        return result(INDETERMINATE, "ACCOUNT_HOST_UNSAFE")
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    context["authress_key_id"] = key_id
    context["authress_public_x"] = base64.urlsafe_b64encode(public).rstrip(b"=").decode()
    return Request("GET", f"https://{account.lower()}.api.authress.io/v1/clients/{urllib.parse.quote(client_id, safe='')}"
                          f"/.well-known/openid-configuration/jwks?kid={urllib.parse.quote(key_id, safe='')}",
                   {"Accept": "application/json"})


def _authress_read(reply: Reply):
    """그 kid의 공개 키가 만든 공개 키와 같으면 유효, 다르면 무효, kid가 목록에 없으면 무효(삭제 — 새 키는 반영까지 최대 5분)"""
    keys = reply.data.get("keys") if reply.status == 200 and isinstance(reply.data, dict) else None
    if not isinstance(keys, list):
        return result(INDETERMINATE, f"HTTP_{reply.status}")
    mine = [k for k in keys if isinstance(k, dict) and k.get("kid") == reply.context.get("authress_key_id")]
    if not mine:
        return result(REJECTED, "SIGNING_KEY_NOT_PUBLISHED")
    if any(isinstance(k.get("x"), str) and hmac.compare_digest(k["x"], reply.context.get("authress_public_x", "")) for k in mine):
        return result(VERIFIED, owner_kind="authress_service_client")
    return result(REJECTED, "PUBLIC_KEY_MISMATCH")


CHECKS = (
    # Yandex Cloud API 키: 번역 언어 목록(401 무효, 403은 다른 서비스 범위라 결론 없음 — 무료 여부는 추정)
    ServiceCheck("yandex", ("gitleaks-yandex-api-key-v1",), ("translate.api.cloud.yandex.net",),
                 lambda secret, ctx, cfg: Request("POST", "https://translate.api.cloud.yandex.net/translate/v2/languages",
                                                  {"Authorization": "Api-Key " + secret, "Content-Type": "application/json"}, b"{}")
                 if re.fullmatch(r"AQVN[A-Za-z0-9_-]{35,38}", secret) else result(UNSUPPORTED, "KEY_FORMAT"),
                 _facts({}, "yandex_api_key"), "https://yandex.cloud/en/docs/iam/concepts/authorization/api-key"),
    ServiceCheck("openai", ("gitleaks-openai-api-key-v1", "slack-message-openai-key-v1"), ("api.openai.com",),
                 _openai_request, _openai_read, "https://developers.openai.com/api/reference/resources/models/methods/list"),
    ServiceCheck("anthropic", ("gitleaks-anthropic-api-key-v1",), ("api.anthropic.com",),
                 _anthropic("https://api.anthropic.com/v1/models?limit=1", _SK_ANT.format(kind="api")),
                 _facts({}, "anthropic_api_key"), "https://platform.claude.com/docs/en/api/models-list"),
    ServiceCheck("anthropic", ("gitleaks-anthropic-admin-api-key-v1",), ("api.anthropic.com",),
                 _anthropic("https://api.anthropic.com/v1/organizations/me", _SK_ANT.format(kind="admin")),
                 lambda reply: by_status(reply, {**facts_from(reply.data, {"owner_id": "id", "owner_name": "name"}),
                                                 "scopes": "organization_admin"}, owner_kind="anthropic_organization"),
                 "https://platform.claude.com/docs/en/api/admin/organizations/me"),
    ServiceCheck("cohere", ("gitleaks-cohere-api-token-v1",), ("api.cohere.com",),
                 _bearer("https://api.cohere.com/v1/check-api-key", r"[A-Za-z0-9]{40}", method="POST"),
                 _cohere_read, "https://docs.cohere.com/reference/check-api-key"),
    ServiceCheck("huggingface", ("gitleaks-huggingface-access-token-v1", "gitleaks-huggingface-organization-api-token-v1"),
                 ("huggingface.co",), _bearer("https://huggingface.co/api/whoami-v2", r"(?:hf_|api_org_)[A-Za-z0-9]{30,40}"),
                 # 조직 토큰의 주인은 조직이다(사람 잇기에 쓰지 않게 종류를 가른다)
                 lambda reply: by_status(reply, facts_from(reply.data, {"owner_name": "name", "scopes": "auth.accessToken.role"}),
                                         owner_kind="huggingface_org" if json_value(reply.data, "type") == "org"
                                         else "huggingface_account"),
                 "https://huggingface.co/docs/hub/api"),
    ServiceCheck("cloudflare", ("gitleaks-cloudflare-api-key-v1",), ("api.cloudflare.com",),
                 _bearer("https://api.cloudflare.com/client/v4/user/tokens/verify", r"[A-Za-z0-9_-]{40}"),
                 _cloudflare_read,
                 "https://developers.cloudflare.com/api/resources/user/subresources/tokens/methods/verify/",
                 probes=CLOUDFLARE_PROBES),
    # 팀 문맥 토큰이면 팀 이름. 범위(사용자 지정 권한)를 알려 주는 호출은 문서에 없어 Droplet 수를 센다(droplet:read)
    ServiceCheck("digitalocean", ("gitleaks-digitalocean-access-token-v1", "gitleaks-digitalocean-pat-v1"),
                 ("api.digitalocean.com",), _bearer("https://api.digitalocean.com/v2/account", r"do[op]_v1_[a-f0-9]{64}"),
                 _facts({"owner_name": "account.email", "owner_id": "account.uuid", "workspace": "account.team.name"},
                        "digitalocean_account"),
                 "https://docs.digitalocean.com/reference/api/reference/account/",
                 probes=(Probe("read_droplets", "/v2/droplets?per_page=1",
                               "https://docs.digitalocean.com/reference/api/reference/droplets/", count="meta.total"),)),
    # 앱 목록 한 쪽(기본 200개)의 길이 — 그보다 많으면 200으로 보인다
    ServiceCheck("heroku", ("gitleaks-heroku-api-key-v1", "gitleaks-heroku-api-key-v2-v1"), ("api.heroku.com",),
                 _bearer("https://api.heroku.com/account", r"[0-9a-fA-F-]{36}|HRKU-AA[0-9a-zA-Z_-]{58}",
                         headers={"Accept": "application/vnd.heroku+json; version=3"}),
                 _facts({"owner_name": "email", "owner_id": "id"}, "heroku_account"),
                 "https://devcenter.heroku.com/articles/platform-api-reference",
                 probes=(Probe("read_apps", "/apps", "https://devcenter.heroku.com/articles/platform-api-reference#app-list",
                               count="[]"),)),
    ServiceCheck("pulumi", ("gitleaks-pulumi-api-token-v1",), ("api.pulumi.com",),
                 _bearer("https://api.pulumi.com/api/user", r"pul-[a-f0-9]{40}", prefix="token "),
                 _facts({"owner_name": "name"}, "pulumi_user"), "https://www.pulumi.com/docs/reference/cloud-rest-api/users/"),
    ServiceCheck("doppler", ("gitleaks-doppler-api-token-v1",), ("api.doppler.com",),
                 _bearer("https://api.doppler.com/v3/me", r"dp\.pt\.[A-Za-z0-9]{43}"),
                 _facts({"workspace": "workplace.name", "owner_name": "name"}, "doppler_token"),
                 "https://docs.doppler.com/reference/auth-me"),
    ServiceCheck("npm", ("gitleaks-npm-access-token-v1", "slack-message-npm-token-v1"), ("registry.npmjs.org",),
                 _bearer("https://registry.npmjs.org/-/whoami", r"npm_[A-Za-z0-9]{36}"),
                 _facts({"owner_name": "username"}, "npm_user"), "https://docs.npmjs.com/cli/v7/commands/npm-whoami",
                 probes=(Probe("token_permissions", "/-/npm/v1/tokens?perPage=100",
                               "https://github.com/npm/registry/blob/main/docs/user/authentication.md",
                               scopes=_npm_own_token),)),
    # API 키는 만든 사용자의 권한을 따르고 키 자신의 권한은 응답에 없다 — 팀 이름만
    ServiceCheck("postman", ("gitleaks-postman-api-token-v1",), ("api.postman.com",),
                 _header("https://api.postman.com/me", r"PMAK-[A-Za-z0-9]{24}-[A-Za-z0-9]{34}", "X-Api-Key"),
                 _facts({"owner_name": "user.username", "owner_id": "user.id", "workspace": "user.teamName",
                         "scopes": "user.roles"}, "postman_user"),
                 "https://learning.postman.com/api-docs/api-reference/users/get-authenticated-user"),
    ServiceCheck("launchdarkly", ("gitleaks-launchdarkly-access-token-v1",), ("app.launchdarkly.com",),
                 _bearer("https://app.launchdarkly.com/api/v2/caller-identity", r"api-[A-Za-z0-9-]{20,60}", prefix=""),
                 _facts({"owner_id": "accountId", "owner_name": "tokenName", "scopes": "scopes"}, "launchdarkly_token"),
                 "https://launchdarkly.com/docs/api/other/get-caller-identity"),
    # 옛 API 키(17자)는 2024년에 없어졌고 모양만으로는 아무 값이나 잡혀 보내지 않는다 — 개인 액세스 토큰만
    ServiceCheck("airtable", ("gitleaks-airtable-personnal-access-token-v1",),
                 ("api.airtable.com",), _bearer("https://api.airtable.com/v0/meta/whoami", r"pat[A-Za-z0-9]{14}\.[a-f0-9]{64}"),
                 _facts({"owner_id": "id", "owner_name": "email", "scopes": "scopes"}, "airtable_user"),
                 "https://airtable.com/developers/web/api/get-user-id-scopes",
                 # 닿는 베이스 수(schema.bases:read, 한 쪽 최대 1000)
                 probes=(Probe("read_bases", "/v0/meta/bases", "https://airtable.com/developers/web/api/list-bases",
                               count="bases"),)),
    ServiceCheck("fastly", ("gitleaks-fastly-api-token-v1",), ("api.fastly.com",),
                 _header("https://api.fastly.com/tokens/self", r"[A-Za-z0-9=_-]{32}", "Fastly-Key"), _fastly_read,
                 "https://docs.fastly.com/documentation/reference/api/auth-tokens/user"),
    ServiceCheck("sendgrid", ("gitleaks-sendgrid-api-token-v1", "slack-message-sendgrid-key-v1"), ("api.sendgrid.com",),
                 _bearer("https://api.sendgrid.com/v3/scopes", r"SG\.[A-Za-z0-9=_.-]{40,100}"),
                 _facts({"scopes": "scopes"}, "sendgrid_api_key"),
                 "https://www.twilio.com/docs/sendgrid/api-reference/api-key-permissions/retrieve-a-list-of-scopes-for-which-this-user-has-access"),
    ServiceCheck("mapbox", ("gitleaks-mapbox-api-token-v1",), ("api.mapbox.com",), _mapbox_request, _mapbox_read,
                 "https://docs.mapbox.com/api/accounts/tokens/"),
    ServiceCheck("square", ("gitleaks-square-access-token-v1",), ("connect.squareup.com",),
                 _bearer("https://connect.squareup.com/oauth2/token/status", r"(?:EAAA|sq0atp-)[A-Za-z0-9_-]{22,80}",
                         method="POST", headers={"Content-Type": "application/json"}),
                 lambda reply: by_status(reply, {**facts_from(reply.data, {"scopes": "scopes", "owner_id": "merchant_id"}),
                                                 "expires_at": iso_time(json_value(reply.data, "expires_at"))},
                                         owner_kind="square_merchant"),
                 "https://developer.squareup.com/reference/square/oauth-api/retrieve-token-status"),
    # 앱 전용 Bearer: 사용량 조회는 글·사용자 같은 과금 단위를 돌려주지 않는다(요금표에 없음 — 무과금 추정)
    ServiceCheck("x", ("gitleaks-twitter-bearer-token-v1",), ("api.x.com",),
                 _bearer("https://api.x.com/2/usage/tweets?days=1&usage.fields=project_id", r"A{22}[A-Za-z0-9%]{80,100}"),
                 _x_read("x_app", {"owner_id": "data.project_id"}), "https://docs.x.com/x-api/usage/get-usage"),
    # 사용자 토큰: 무료 확인 호출이 없다. 자기 정보 조회 한 번이 사용자 읽기 1건으로 과금된다
    ServiceCheck("x", ("gitleaks-twitter-access-token-v1",), ("api.x.com",), _x_user_request,
                 _x_read("x_user", {"owner_id": "data.id", "owner_name": "data.username"}),
                 "https://docs.x.com/x-api/users/get-my-user",
                 billable="User: Read $0.010 per resource (https://docs.x.com/x-api/getting-started/pricing)"),
    # 401은 무효·삭제뿐 아니라 크레딧이 떨어진 계정의 키도 받는다(공식 FAQ) — 무효로 보지 않는다
    ServiceCheck("perplexity", ("gitleaks-perplexity-api-key-v1",), ("api.perplexity.ai",),
                 _bearer("https://api.perplexity.ai/orchestrator/v1/models", r"pplx-[A-Za-z0-9]{48}"),
                 # 틀린 키는 401 error.type invalid_api_key(실제 응답)
                 lambda reply: result(REJECTED, "invalid_api_key") if reply.status == 401
                 and json_value(reply.data, "error.type") == "invalid_api_key" else _facts({}, "perplexity_api_key", reject=())(reply),
                 "https://docs.perplexity.ai/api-reference/gateway-models-get"),
    # --- 공식 문서의 읽기 전용 신원·키 조회(고정 호스트)
    ServiceCheck("deepgram", ("deepgram-api-key-context-v1",), ("api.deepgram.com",),
                 _bearer("https://api.deepgram.com/v1/projects", r"[A-Za-z0-9]{20,128}", prefix="Token "),
                 _facts({}, "deepgram_api_key"), "https://developers.deepgram.com/reference/manage/projects/list"),
    # 무효는 403이다(문서: valid DeepL-Auth-Key를 달라)
    ServiceCheck("deepl", ("deepl-api-key-context-v1",), ("api.deepl.com", "api-free.deepl.com"), _deepl_request,
                 _facts({}, "deepl_api_key", reject=(403,)), "https://developers.deepl.com/api-reference/usage-and-quota"),
    ServiceCheck("deepseek", ("deepseek-api-key-context-v1",), ("api.deepseek.com",),
                 _bearer("https://api.deepseek.com/models", r"[A-Za-z0-9_-]{20,128}"),
                 _facts({}, "deepseek_api_key"), "https://api-docs.deepseek.com/quick_start/error_codes"),
    ServiceCheck("groq", ("groq-api-key-context-v1",), ("api.groq.com",),
                 _bearer("https://api.groq.com/openai/v1/models", r"gsk_[A-Za-z0-9]{20,128}"),
                 _facts({}, "groq_api_key"), "https://console.groq.com/docs/errors"),
    ServiceCheck("mistral", ("mistral-api-key-context-v1",), ("api.mistral.ai",),
                 _bearer("https://api.mistral.ai/v1/models", r"[A-Za-z0-9]{20,128}"),
                 _facts({}, "mistral_api_key"), "https://docs.mistral.ai/api/endpoint/models"),
    ServiceCheck("xai", ("xai-api-key-context-v1",), ("api.x.ai",),
                 _bearer("https://api.x.ai/v1/api-key", r"xai-[A-Za-z0-9]{20,200}"), _xai_read,
                 "https://docs.x.ai/developers/rest-api-reference/inference/other"),
    ServiceCheck("replicate", ("replicate-api-token-v1",), ("api.replicate.com",),
                 _bearer("https://api.replicate.com/v1/account", r"r8_[A-Za-z0-9]{37}"),
                 lambda reply: by_status(reply, facts_from(reply.data, {"owner_name": "username"}),
                                         owner_kind="replicate_organization" if json_value(reply.data, "type") == "organization"
                                         else "replicate_user"),
                 "https://replicate.com/docs/reference/http#account.get"),
    # 응답의 이메일은 남기지 않는다
    ServiceCheck("stability", ("stability-api-key-context-v1",), ("api.stability.ai",),
                 _bearer("https://api.stability.ai/v1/user/account", r"sk-[A-Za-z0-9]{20,128}"),
                 _facts({"owner_id": "id"}, "stability_account"), "https://docs.stability.ai/api-reference/user/account-details.md"),
    ServiceCheck("baidu", ("baidu-qianfan-api-key-context-v1",), ("qianfan.baidubce.com",),
                 _bearer("https://qianfan.baidubce.com/v2/models", r"bce-v3/ALTAK-[A-Za-z0-9]{10,64}/[A-Za-z0-9]{20,128}"),
                 _qianfan_read, "https://cloud.baidu.com/doc/qianfan-api/s/Dmba8k71y"),
    ServiceCheck("netlify", ("gitleaks-netlify-access-token-v1",), ("api.netlify.com",),
                 _bearer("https://api.netlify.com/api/v1/user", r"[A-Za-z0-9=_-]{40,46}"),
                 _facts({"owner_id": "id", "owner_name": "full_name"}, "netlify_user"), "https://open-api.netlify.com/"),
    ServiceCheck("flyio", ("gitleaks-flyio-access-token-v1",), ("api.machines.dev",), _fly_request, _fly_read,
                 "https://docs.fly.io/api/machines/openapi.json"),
    ServiceCheck("linear", ("gitleaks-linear-api-key-v1",), ("api.linear.app",), _linear_request, _linear_read,
                 "https://linear.app/developers/graphql"),
    ServiceCheck("prefect", ("gitleaks-prefect-api-token-v1",), ("api.prefect.cloud",),
                 _bearer("https://api.prefect.cloud/api/me/", r"pnu_[A-Za-z0-9]{36}"),
                 _facts({"owner_id": "id", "owner_name": "handle"}, "prefect_user"),
                 "https://www.prefect.io/docs/v3/how-to-guides/cloud/troubleshoot-cloud"),
    # 401은 없거나 만료된 키. 403은 본문 글로 가른다: 지운 키("An invalid API key")는 무효, 범위가 좁은 키는 산 키
    ServiceCheck("rubygems", ("gitleaks-rubygems-api-token-v1",), ("rubygems.org",),
                 _bearer("https://rubygems.org/api/v1/gems.json", r"rubygems_[a-f0-9]{48}", prefix=""),
                 _rubygems_read, "https://guides.rubygems.org/rubygems-org-api/"),
    # 응답이 큰 프로젝트 설정이라 이름만 꺼낸다
    ServiceCheck("readme", ("gitleaks-readme-api-token-v1",), ("api.readme.com",),
                 _bearer("https://api.readme.com/v2/projects/me", r"rdme_[a-z0-9]{70}"),
                 _facts({"workspace": "data.name"}, "readme_project"), "https://docs.readme.com/main/reference/intro/authentication"),
    ServiceCheck("defined_networking", ("gitleaks-defined-networking-api-token-v1",), ("api.defined.net",),
                 _bearer("https://api.defined.net/v2/whoami", r"dnkey-[A-Za-z0-9=_-]{26}-[A-Za-z0-9=_-]{52}"),
                 _facts({"owner_name": "data.actor.name", "owner_id": "data.organization.id",
                         "workspace": "data.organization.name"}, "defined_networking_api_key"),
                 "https://www.defined.net/docs/openapi.yaml"),
    # 옛(v2) 개발자 토큰. v2가 내려가 404·410이면 결론 없음
    ServiceCheck("frameio", ("gitleaks-frameio-api-token-v1",), ("api.frame.io",),
                 _bearer("https://api.frame.io/v2/me", r"fio-u-[A-Za-z0-9_=-]{64}"),
                 _facts({"owner_id": "id", "owner_name": "name"}, "frameio_user"),
                 "https://developer.frame.io/platform/v2/api-reference/users/get-me.md"),
    ServiceCheck("sentry", ("gitleaks-sentry-org-token-v1",), SENTRY_HOSTS[:1], _sentry_org_request,
                 _facts({"scopes": "auth.scopes"}, "sentry_org_token"),
                 "https://docs.sentry.io/api/users/retrieve-the-current-credentials/"),
    ServiceCheck("telegram", ("gitleaks-telegram-bot-api-token-v1", "slack-message-telegram-token-v1"), ("api.telegram.org",),
                 _telegram_request, _telegram_read, "https://core.telegram.org/bots/api#getme"),
    ServiceCheck("dropbox", ("gitleaks-dropbox-long-lived-api-token-v1", "gitleaks-dropbox-short-lived-api-token-v1"),
                 ("api.dropboxapi.com",),
                 _dropbox_request, _dropbox_read, "https://www.dropbox.com/developers/documentation/http/documentation#users-get_current_account"),
    ServiceCheck("facebook", ("gitleaks-facebook-access-token-v1",), ("graph.facebook.com",), _facebook_app_request,
                 _facebook_read({"owner_id": "data.app_id", "owner_name": "data.application", "scopes": "data.scopes"},
                                "facebook_app", check_valid=True),
                 "https://developers.facebook.com/docs/graph-api/reference/debug_token/"),
    ServiceCheck("facebook", ("gitleaks-facebook-page-access-token-v1",), ("graph.facebook.com",), _facebook_page_request,
                 _facebook_read({"owner_id": "id", "owner_name": "name"}, "facebook_page_or_user"),
                 "https://developers.facebook.com/docs/graph-api/overview"),
    # 문서: User-Agent가 없는 요청은 거절된다. 응답에는 주소가 없다(지역·나라만)
    ServiceCheck("squarespace", ("gitleaks-squarespace-access-token-v1",), ("api.squarespace.com",),
                 _bearer("https://api.squarespace.com/1.0/authorization/website",
                         r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", headers={"User-Agent": "CreMore"}),
                 _facts({"owner_id": "siteId", "workspace": "title"}, "squarespace_site"),
                 "https://developers.squarespace.com/commerce-apis/retrieve-basic-site-info"),
    ServiceCheck("adafruit", ("gitleaks-adafruit-api-key-v1",), ("io.adafruit.com",),
                 _header("https://io.adafruit.com/api/v2/user", r"[A-Za-z0-9_-]{32}", "X-AIO-Key"),
                 _facts({"owner_id": "id", "owner_name": "username"}, "adafruit_user"), "https://io.adafruit.com/api/docs/http.html"),
    # --- 기본 호스트의 200만 유효(다른 지역 키일 수 있어 401·403은 결론 없음)
    ServiceCheck("intercom", ("gitleaks-intercom-api-key-v1",), ("api.intercom.io",),
                 _bearer("https://api.intercom.io/me", r"[A-Za-z0-9=_-]{60}"),
                 _valid_only({"owner_id": "id", "owner_name": "name", "workspace": "app.name"}, "intercom_admin",
                             mismatch=lambda reply: reply.status == 401 and "unauthorized" in _error_codes(reply.data)),
                 "https://developers.intercom.com/docs/references/rest-api/api.intercom.io/admins/identifyadmin",
                 regions=("api.eu.intercom.io", "api.au.intercom.io"), reject_all_regions=True),
    ServiceCheck("typeform", ("gitleaks-typeform-api-token-v1",), ("api.typeform.com",),
                 _bearer("https://api.typeform.com/me", r"tfp_[A-Za-z0-9_.=-]{59}"),
                 _valid_only({"owner_name": "alias"}, "typeform_account"),
                 "https://www.typeform.com/developers/get-started/responses-data-center/",
                 regions=("api.eu.typeform.com", "api.typeform.eu"), reject_all_regions=True),
    ServiceCheck("snyk", ("gitleaks-snyk-api-token-v1",), ("api.snyk.io",),
                 _bearer("https://api.snyk.io/rest/self?version=2024-10-15",
                         r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", prefix="token "),
                 _valid_only({"owner_id": "data.id", "owner_name": "data.attributes.username"}, "snyk_user",
                             mismatch=lambda reply: reply.status == 401),
                 "https://docs.snyk.io/snyk-api/rest-api/about-the-rest-api",
                 regions=("api.us.snyk.io", "api.eu.snyk.io", "api.au.snyk.io"), reject_all_regions=True),
    ServiceCheck("sentry", ("gitleaks-sentry-user-token-v1", "gitleaks-sentry-access-token-v1"), ("sentry.io",),
                 _bearer("https://sentry.io/api/0/", r"(?:sntryu_)?[a-f0-9]{64}"),
                 _valid_only({"owner_id": "user.id", "owner_name": "user.username", "scopes": "auth.scopes"}, "sentry_user"),
                 "https://docs.sentry.io/api/users/retrieve-the-current-credentials/"),
    # 데이터 센터 지역은 US·EU·JP 셋뿐이고(choose-your-data-center) NerdGraph 주소도 그 셋이다(FedRAMP 주소 목록에 NerdGraph는
    # 없다). 모르는 키는 세 지역 모두 401 "authentication required"(가짜 키로 확인) — 셋 다 401이면 무효.
    # 오류만 온 200·403은 키 문제로 단정하지 않고 결론 없음
    ServiceCheck("newrelic", ("gitleaks-new-relic-user-api-key-v1",), ("api.newrelic.com",),
                 _graphql("https://api.newrelic.com/graphql", r"NRAK-[A-Za-z0-9]{27}", "API-Key",
                          b'{"query":"{ actor { user { id name } } }"}'),
                 _valid_only({"owner_id": "data.actor.user.id", "owner_name": "data.actor.user.name"}, "newrelic_user",
                             ok=lambda data: bool(json_value(data, "data.actor.user.id")),
                             mismatch=lambda reply: reply.status == 401),
                 "https://docs.newrelic.com/docs/apis/nerdgraph/get-started/introduction-new-relic-nerdgraph/",
                 regions=("api.eu.newrelic.com", "api.jp.newrelic.com"), reject_all_regions=True),
    ServiceCheck("meraki", ("gitleaks-cisco-meraki-api-key-v1",), ("api.meraki.com",),
                 _bearer("https://api.meraki.com/api/v1/administered/identities/me", r"[0-9a-f]{40}"),
                 _valid_only({"owner_name": "name"}, "meraki_admin", mismatch=lambda reply: reply.status == 401),
                 "https://developer.cisco.com/meraki/api-v1/get-administered-identities-me/",
                 regions=("api.meraki.ca", "api.meraki.cn", "api.meraki.in", "api.gov-meraki.com"), reject_all_regions=True),
    ServiceCheck("hcp_terraform", ("gitleaks-hashicorp-tf-api-token-v1",), ("app.terraform.io",),
                 _bearer("https://app.terraform.io/api/v2/account/details", r"[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_=-]{60,70}",
                         headers={"Content-Type": "application/vnd.api+json"}),
                 _valid_only({"owner_id": "data.id", "owner_name": "data.attributes.username"}, "terraform_user"),
                 "https://developer.hashicorp.com/terraform/cloud-docs/api-docs/account", regions=("app.eu.terraform.io",)),
    ServiceCheck("harness", ("gitleaks-harness-api-key-v1",), ("app.harness.io",), _harness_request,
                 _valid_only({"owner_id": "data.uuid", "owner_name": "data.name"}, "harness_user",
                             ok=lambda data: json_value(data, "status") == "SUCCESS", mismatch=lambda reply: reply.status == 401),
                 "https://developer.harness.io/docs/platform/automation/api/api-quickstart",
                 regions=("app3.harness.io", "accounts.harness.io", "accounts.eu.harness.io")),
    ServiceCheck("elevenlabs", ("elevenlabs-api-key-context-v1",), ("api.elevenlabs.io",),
                 _header("https://api.elevenlabs.io/v1/user", r"[A-Za-z0-9_-]{20,128}", "xi-api-key"),
                 lambda reply: result(UNSUPPORTED, "KEY_FORMAT") if json_value(reply.data, "detail.status") == "invalid_api_key_length"
                 else _valid_only({"owner_id": "user_id"}, "elevenlabs_user",
                                  mismatch=lambda reply: reply.status in (400, 401)
                                  and json_value(reply.data, "detail.code") == "invalid_api_key")(reply),
                 "https://elevenlabs.io/docs/api-reference/user/get",
                 regions=("api.eu.residency.elevenlabs.io", "api.in.residency.elevenlabs.io", "api.sg.residency.elevenlabs.io"),
                 reject_all_regions=True),
    # 문서: 유효하지 않은 토큰은 401 {"status":401,"message":"invalid access token"}. 30자 모양이 client id·secret과 겹쳐(규칙은
    # twitch 이름표의 값을 모두 잡는다) 그 401은 값 바로 앞 이름표가 token을 담고 client·secret·refresh를 담지 않을 때만 무효
    ServiceCheck("twitch", ("gitleaks-twitch-api-token-v1",), ("id.twitch.tv",),
                 _bearer("https://id.twitch.tv/oauth2/validate", r"[A-Za-z0-9]{30}", prefix="OAuth "),
                 _invalid_when(_valid_only({"owner_id": "user_id", "owner_name": "login", "scopes": "scopes"}, "twitch_token",
                                           mismatch=lambda reply: False), _twitch_token_rejected, "HTTP_401"),
                 "https://dev.twitch.tv/docs/authentication/validate-tokens/"),
    ServiceCheck("planetscale", ("gitleaks-planetscale-oauth-token-v1",), ("api.planetscale.com",),
                 _bearer("https://api.planetscale.com/v1/user", r"pscale_oauth_[A-Za-z0-9_=.-]{32,64}"),
                 _invalid_when(_valid_only({"owner_id": "id", "owner_name": "display_name"}, "planetscale_user",
                                           mismatch=lambda reply: False),
                               lambda reply: reply.status == 401 and json_value(reply.data, "error") == "invalid_token", "invalid_token"),
                 "https://planetscale.com/docs/api/reference/get_current_user"),
    # 월 요청 한도에 1건 들어간다(넘으면 초과 과금) — 과금 확인으로 키마다 한 번
    ServiceCheck("beamer", ("gitleaks-beamer-api-token-v1",), ("api.getbeamer.com",),
                 _header("https://api.getbeamer.com/v0/ping", r"b_[A-Za-z0-9=_-]{44}", "Beamer-Api-Key"),
                 # 틀린 키는 401 "The API key is invalid."(실제 응답)
                 lambda reply: result(REJECTED, "BEAMER_KEY_INVALID") if reply.status == 401
                 and reply.text.strip().strip('"') == "The API key is invalid." else _valid_only({}, "beamer_api_key", mismatch=lambda reply: False)(reply),
                 "https://help.userflow.com/beamer/docs/developers",
                 billable="1 request of the monthly API quota (https://help.userflow.com/beamer/docs/is-there-any-message-limit-for-single-user-notifications)"),
    # --- 그 밖
    # 공식 키 확인 호출. 주소·크레딧은 꺼내지 않는다
    ServiceCheck("brevo", ("gitleaks-sendinblue-api-token-v1",), ("api.brevo.com",),
                 _header("https://api.brevo.com/v3/account", r"xkeysib-[a-f0-9]{64}-[A-Za-z0-9]{16}", "api-key"),
                 _facts({"owner_id": "organization_id", "workspace": "companyName"}, "brevo_account"),
                 "https://developers.brevo.com/docs/api-key-authentication"),
    # 어느 계정에나 같은 국가 정보(고객·정산 데이터 없음)
    ServiceCheck("stripe", ("gitleaks-stripe-access-token-v1", "slack-message-stripe-key-v1"), ("api.stripe.com",),
                 _stripe_request, _stripe_read, "https://docs.stripe.com/api/country_specs/list"),
    ServiceCheck("mailchimp", ("gitleaks-mailchimp-api-key-v1",), MAILCHIMP_HOSTS, _mailchimp_request, _facts({}, "mailchimp_api_key"),
                 "https://mailchimp.com/developer/marketing/api/ping/"),
    ServiceCheck("google_oauth", ("google-oauth-access-token-v1",), ("www.googleapis.com",), _google_token_request,
                 _google_token_read, "https://developers.google.com/identity/sign-in/web/backend-auth"),
    ServiceCheck("portone", ("portone-api-secret-context-v1",), ("api.portone.io",),
                 _bearer("https://api.portone.io/promotions/cremore-key-check", r"[A-Za-z0-9_~.+/=-]{8,512}", prefix="PortOne "),
                 _portone_read, "https://developers.portone.io/api/rest-v2?v=v2"),
    # --- 읽기 전용 확인
    ServiceCheck("slack", ("gitleaks-slack-config-access-token-v1",), ("slack.com",),
                 lambda secret, ctx, cfg: Request("POST", "https://slack.com/api/apps.manifest.validate",
                                                  {"Authorization": "Bearer " + secret,
                                                   "Content-Type": "application/x-www-form-urlencoded"},
                                                  b"manifest=" + urllib.parse.quote('{"display_information":{"name":"cremore-check"}}').encode())
                 if re.fullmatch(r"xoxe\.xox[bp]-[0-9]-[A-Za-z0-9-]{20,300}", secret) else result(UNSUPPORTED, "KEY_FORMAT"),
                 _slack_config_read, "https://docs.slack.dev/reference/methods/apps.manifest.validate"),
    ServiceCheck("flickr", ("gitleaks-flickr-access-token-v1",), ("api.flickr.com",),
                 _query_key("https://api.flickr.com/services/rest/?method=flickr.test.echo&format=json&nojsoncallback=1&api_key=",
                            r"[A-Za-z0-9]{32}"), _flickr_read, "https://www.flickr.com/services/api/flickr.test.echo.html"),
    ServiceCheck("steam", ("steam-web-api-key-context-v1",), ("api.steampowered.com",),
                 _query_key("https://api.steampowered.com/ISteamUserStats/GetSchemaForGame/v2/?appid=440&key=", r"[A-Za-z0-9]{32}"),
                 _facts({}, "steam_web_api_key", reject=(401, 403)), "https://partner.steamgames.com/doc/webapi_overview/responses"),
    ServiceCheck("flutterwave", ("gitleaks-flutterwave-secret-key-v1",), ("api.flutterwave.com",),
                 _bearer("https://api.flutterwave.com/v3/banks/NG", r"FLWSECK_TEST-[A-Za-z0-9]{32}-X"),
                 _facts({}, "flutterwave_secret_key"), "https://developer.flutterwave.com/v3.0/docs/authentication"),
    # 없는 주소 ID 조회: 404는 산 키(자료를 읽지 않는다), 401은 무효
    ServiceCheck("lob", ("gitleaks-lob-api-key-v1",), ("api.lob.com",),
                 _basic_key("https://api.lob.com/v1/addresses/adr_0000000000000000", r"(?:live|test)_[a-f0-9]{35}"),
                 _not_found_is_alive("lob_api_key"), "https://help.lob.com/developer-docs/error-reference"),
    ServiceCheck("grafana", ("gitleaks-grafana-cloud-api-token-v1",), ("grafana.com",),
                 _bearer("https://grafana.com/api/instances?pageSize=1", r"glc_[A-Za-z0-9+/]{32,400}={0,3}"),
                 _alive_on(403), "https://grafana.com/docs/grafana-cloud/developer-resources/api-reference/cloud-api/"),
    # 무효 응답이 문서에 없다 — 틀린 키에 주는 실제 응답(401 "Invalid API key")만 무효, 그 밖은 유효만
    ServiceCheck("finnhub", ("gitleaks-finnhub-access-token-v1",), ("finnhub.io",),
                 _header("https://finnhub.io/api/v1/quote?symbol=AAPL", r"[A-Za-z0-9]{20}", "X-Finnhub-Token"),
                 _invalid_when(_valid_only({}, "finnhub_api_key", mismatch=lambda reply: False),
                               lambda reply: reply.status == 401 and json_value(reply.data, "error") == "Invalid API key",
                               "FINNHUB_INVALID_API_KEY"),
                 "https://finnhub.io/docs/api/authentication"),
    ServiceCheck("infracost", ("gitleaks-infracost-api-token-v1",), ("pricing.api.infracost.io",),
                 lambda secret, ctx, cfg: Request("POST", "https://pricing.api.infracost.io/graphql",
                                                  {"X-Api-Key": secret, "Content-Type": "application/json",
                                                   "Accept": "application/json"},
                                                  b'{"query":"{ products(filter: {vendorName: \\"aws\\", service: \\"AmazonEC2\\", '
                                                  b'region: \\"us-east-1\\", attributeFilters: [{key: \\"instanceType\\", value: '
                                                  b'\\"t3.micro\\"}]}) { sku } }"}')
                 if re.fullmatch(r"ico-[A-Za-z0-9]{32}", secret) else result(UNSUPPORTED, "KEY_FORMAT"),
                 lambda reply: result(REJECTED, "invalid_api_key") if json_value(reply.data, "error_code") == "invalid_api_key"
                 else _valid_only({}, "infracost_api_key", ok=lambda data: isinstance(data, dict) and "data" in data and not data.get("errors"),
                                  mismatch=lambda reply: False)(reply),
                 "https://www.infracost.io/docs/supported_resources/cloud_pricing_api"),
    ServiceCheck("travisci", ("gitleaks-travisci-access-token-v1",), ("api.travis-ci.com",),
                 _bearer("https://api.travis-ci.com/user", r"[A-Za-z0-9]{22}", prefix="token ", headers={"Travis-API-Version": "3"}),
                 _valid_only({"owner_id": "id", "owner_name": "login"}, "travisci_user", mismatch=lambda reply: False),
                 "https://developer.travis-ci.com/authentication"),
    ServiceCheck("nytimes", ("gitleaks-nytimes-access-token-v1",), ("api.nytimes.com",),
                 _query_key("https://api.nytimes.com/svc/topstories/v2/home.json?api-key=", r"[A-Za-z0-9=_-]{32}"),
                 _invalid_when(_valid_only({}, "nytimes_api_key", mismatch=lambda reply: False),
                               lambda reply: reply.status == 401
                               and json_value(reply.data, "fault.detail.errorcode") == "oauth.v2.InvalidApiKey",
                               "oauth.v2.InvalidApiKey"),
                 "https://developer.nytimes.com/get-started"),
    ServiceCheck("braze", ("braze-rest-api-key-context-v1",), BRAZE_HOSTS[:1],
                 _bearer("https://rest.iad-01.braze.com/catalogs", _SAFE + "{20,128}"), _braze_read,
                 "https://www.braze.com/docs/api/errors", regions=BRAZE_HOSTS[1:], reject_all_regions=True),
    # 없는 도메인 조회: 404는 산 키, 401은 그 지역(US·EU)의 거절
    ServiceCheck("mailgun", ("gitleaks-mailgun-private-api-token-v1",), ("api.mailgun.net",),
                 lambda secret, ctx, cfg: Request("GET", "https://api.mailgun.net/v3/domains/cremore-nonexistent.invalid",
                                                  {"Authorization": "Basic " + base64.b64encode(f"api:{secret}".encode()).decode(),
                                                   "Accept": "application/json"})
                 if re.fullmatch(r"key-[a-f0-9]{32}", secret) else result(UNSUPPORTED, "KEY_FORMAT"),
                 _not_found_is_alive("mailgun_api_key", region=True), "https://documentation.mailgun.com/docs/mailgun/api-reference/",
                 regions=("api.eu.mailgun.net",), reject_all_regions=True),
    # SonarQube Cloud 두 지역, valid 참만 유효(자체 설치 토큰일 수 있어 무효는 판정하지 않는다)
    ServiceCheck("sonar", ("gitleaks-sonar-api-token-v1",), ("sonarcloud.io",), _sonar_request,
                 _valid_only({}, "sonarcloud_token", ok=lambda data: isinstance(data, dict) and data.get("valid") is True,
                             mismatch=lambda reply: reply.status in (200, 401)),
                 "https://docs.sonarsource.com/sonarqube-cloud/advanced-setup/web-api/", regions=("sonarqube.us",)),
    # 아래는 기본 꺼짐(로그인해서 확인)
    # 아래는 키 자신을 읽는 호출이 없어, 어느 계정에나 같은 공개 참고 자료를 읽는 가장 가벼운 인증 호출로 확인한다
    # (고객 주소·결제·잔액을 돌려주는 신원 조회는 쓰지 않는다)
    ServiceCheck("easypost", ("gitleaks-easypost-api-token-v1", "gitleaks-easypost-test-api-token-v1"), ("api.easypost.com",),
                 _basic_key("https://api.easypost.com/v2/carrier_types", r"EZ[AT]K[A-Za-z0-9]{54}"), _easypost_read,
                 "https://docs.easypost.com/docs/carrier-types"),
    ServiceCheck("gocardless", ("gitleaks-gocardless-api-token-v1",), ("api.gocardless.com",),
                 _bearer("https://api.gocardless.com/currency_exchange_rates?source=GBP&target=EUR",
                         r"live_[A-Za-z0-9_=-]{40}", headers={"GoCardless-Version": "2015-07-06"}), _alive_on(),
                 "https://docs.gocardless.com/docs/api-reference/currency-exchange-rate"),
    # 사용자 템플릿이 섞이지 않게 운송사 표준 상자만
    ServiceCheck("shippo", ("gitleaks-shippo-api-token-v1",), ("api.goshippo.com",),
                 _bearer("https://api.goshippo.com/parcel-templates?carrier=usps", r"shippo_(?:live|test)_[a-fA-F0-9]{40}",
                         prefix="ShippoToken "), _alive_on(),
                 "https://docs.goshippo.com/api-reference/carrier-parcel-templates/list-all-carrier-parcel-templates"),
    # 403 insufficient_permissions는 키가 살아 있다는 뜻이다
    ServiceCheck("duffel", ("gitleaks-duffel-api-token-v1",), ("api.duffel.com",),
                 _bearer("https://api.duffel.com/air/airlines?limit=1", r"duffel_(?:test|live)_[A-Za-z0-9_=-]{43}",
                         headers={"Duffel-Version": "v2"}), _alive_on(403),
                 "https://duffel.com/docs/api/overview/response-handling"),
    ServiceCheck("tosspayments", ("toss-payments-secret-key-v1",), ("api.tosspayments.com",),
                 _basic_key("https://api.tosspayments.com/v1/promotions/card", r"(?:live|test)_(?:sk|gsk)_[A-Za-z0-9]{8,512}"),
                 _alive_on(reject_code=("code", "UNAUTHORIZED_KEY")), "https://docs.tosspayments.com/reference/error-codes"),
    # 공공 행정구역 조회(무료 쿼터 1회). 403 code -3(기능 꺼짐·어드민 키 사용 API 제한)은 키가 살아 있다
    ServiceCheck("kakao", ("kakao-admin-key-context-v1", "kakao-api-key-context-v1"), ("dapi.kakao.com",),
                 _bearer("https://dapi.kakao.com/v2/local/geo/coord2regioncode.json?x=127.0&y=37.5", r"[A-Za-z0-9]{20,64}",
                         prefix="KakaoAK "), _kakao_read,
                 "https://developers.kakao.com/docs/ko/rest-api/error-code"),
    # 공개 저장소 하나를 사용자 API 토큰으로 읽는다. 업로드 토큰도 같은 UUID라 401("Invalid token.")은 결론 없음
    # (인증 순서·토큰 형식: https://github.com/codecov/umbrella/blob/main/apps/codecov-api/codecov_auth/authentication/__init__.py)
    ServiceCheck("codecov", ("gitleaks-codecov-access-token-v1",), ("api.codecov.io",), _codecov_request,
                 _valid_only({}, "codecov_user_token", mismatch=lambda reply: False), "https://docs.codecov.com/reference/overview"),
    # 공개 키 목록만 받는다(인증 머리글 없음, 개인 키는 보내지 않는다 — 공식 SDK serviceClientTokenProvider.js·tokenVerifier.js)
    ServiceCheck("authress", ("gitleaks-authress-service-client-access-key-v1",), (), _authress_request, _authress_read,
                 "https://github.com/Authress/authress-sdk.js/blob/main/src/tokenVerifier.js"),
)


_S3_URL = re.compile(r"https://[a-z0-9.-]{1,253}\.amazonaws\.com(?:\.cn)?/[^\s#]{0,2000}")


def _s3_presigned_request(secret: str, _context: dict, _config):
    """
    만료(X-Amz-Date + X-Amz-Expires)를 값에서 먼저 읽고, 지나지 않았으면 1바이트만 받는다(Range 0-0)

    호스트는 URL에 적힌 AWS 도메인(amazonaws.com) 아래만 — 검사한 내용의 다른 주소로는 보내지 않는다
    """
    if not _S3_URL.fullmatch(secret):
        return result(UNSUPPORTED, "KEY_FORMAT")
    query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(secret).query))
    try:
        signed = datetime.strptime(query.get("X-Amz-Date", ""), "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)
        lifetime = int(query.get("X-Amz-Expires", ""))
    except ValueError:
        return result(UNSUPPORTED, "KEY_FORMAT")
    if "X-Amz-Signature" not in query:
        return result(UNSUPPORTED, "KEY_FORMAT")
    if signed.timestamp() + lifetime < datetime.now(UTC).timestamp():
        return result(EXPIRED, "TOKEN_PAST_EXPIRY")
    return Request("GET", secret, {"Range": "bytes=0-0"})


def _s3_presigned_read(reply: Reply):
    """200·206 유효(받은 1바이트는 버린다), InvalidAccessKeyId 무효, 만료 글은 만료. 서명 불일치는 PUT용 URL일 수 있어 결론 없음"""
    if reply.status in (200, 206):
        return result(VERIFIED, owner_kind="aws_s3_presigned_url")
    if "<Code>InvalidAccessKeyId</Code>" in reply.text:
        return result(REJECTED, "InvalidAccessKeyId")
    if "Request has expired" in reply.text or "<Code>ExpiredToken</Code>" in reply.text:
        return result(EXPIRED, "REQUEST_EXPIRED")
    return result(INDETERMINATE, f"HTTP_{reply.status}")


def _pypi_upload_request(secret: str, _context: dict, _config):
    """Basic __token__:<값>, 폼 칸은 :action=file_upload·protocol_version=1뿐(파일·메타데이터 없음)"""
    if not re.fullmatch(r"pypi-[A-Za-z0-9_-]{16,16384}", secret):
        return result(UNSUPPORTED, "KEY_FORMAT")
    return Request("POST", "https://upload.pypi.org/legacy/",
                   {"Authorization": "Basic " + base64.b64encode(f"__token__:{secret}".encode()).decode(),
                    "Content-Type": "application/x-www-form-urlencoded"},
                   b"%3Aaction=file_upload&protocol_version=1")


def _pypi_upload_read(reply: Reply):
    """400(인증은 통과, 칸이 모자라 거절) 유효, 403과 인증 실패 문구 무효, 그 밖(읽기 전용 모드·업로드 중지 403 등)은 결론 없음"""
    if reply.status == 400:
        return result(VERIFIED, owner_kind="pypi_api_token")
    if reply.status == 403 and "Invalid or non-existent authentication information" in reply.text:
        return result(REJECTED, "HTTP_403")
    return result(INDETERMINATE, f"HTTP_{reply.status}")


INTRUSIVE_CHECKS = (
    # 글이 없는 빈 본문이라 메시지는 가지 않는다(오류 이름으로만 판정 — 토큰 검사가 먼저인지는 문서에 없다)
    ServiceCheck("slack", ("gitleaks-slack-webhook-url-v1",), ("hooks.slack.com",), _slack_webhook_request, _slack_webhook_read,
                 "https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks",
                 intrusive="웹훅에 빈 본문을 보낸다(글이 없어 메시지는 가지 않는다)"),
    ServiceCheck("freshbooks", ("gitleaks-freshbooks-access-token-v1",), ("api.freshbooks.com",),
                 _bearer("https://api.freshbooks.com/auth/api/v1/users/me", r"[A-Za-z0-9]{64}"), _facts({}, "freshbooks_user"),
                 "https://www.freshbooks.com/api/identity_model", intrusive="응답에 주소·전화가 섞여 온다(버린다)"),
    ServiceCheck("messagebird", ("gitleaks-messagebird-api-token-v1",), ("rest.messagebird.com",),
                 _bearer("https://rest.messagebird.com/balance", r"[A-Za-z0-9]{25}", prefix="AccessKey "),
                 _facts({}, "messagebird_api_key"), "https://developers.messagebird.com/api/balance/",
                 intrusive="잔액을 읽는다(버린다)"),
    ServiceCheck("here", ("here-api-key-context-v1",), ("revgeocode.search.hereapi.com",),
                 _query_key("https://revgeocode.search.hereapi.com/v1/revgeocode?at=0,0&apiKey=", _SAFE + "{20,128}"),
                 _facts({}, "here_api_key"), "https://docs.here.com/identity-and-access-management/docs/plat-using-apikeys",
                 intrusive="역지오코딩 거래 1건(무료 한도 안이면 무료)"),
    ServiceCheck("tomtom", ("tomtom-api-key-context-v1",), ("api.tomtom.com",),
                 _query_key("https://api.tomtom.com/map/1/copyrights/caption.json?key=", r"[A-Za-z0-9]{20,64}"),
                 _invalid_when(_valid_only({}, "tomtom_api_key", mismatch=lambda reply: False),
                               lambda reply: reply.status == 401 and json_value(reply.data, "detailedError.code") == "Unauthorized",
                               "TOMTOM_UNAUTHORIZED"),
                 "https://docs.tomtom.com/map-display-api/documentation/copyrights/caption", intrusive="거래 1건"),
    ServiceCheck("azure_maps", ("azure-maps-subscription-key-context-v1",), ("atlas.microsoft.com",),
                 _query_key("https://atlas.microsoft.com/search/address/json?api-version=1.0&query=Seoul&subscription-key=",
                            _SAFE + "{20,128}"),
                 _facts({}, "azure_maps_key"), "https://learn.microsoft.com/en-us/azure/azure-maps/azure-maps-authentication",
                 intrusive="검색 거래 1건(유효한 키면 과금, 401·403은 무료)"),
    ServiceCheck("assemblyai", ("assemblyai-api-key-context-v1",), ("api.assemblyai.com",),
                 _bearer("https://api.assemblyai.com/v2/transcript?limit=1", r"[A-Za-z0-9]{20,128}", prefix=""), _assemblyai_read,
                 "https://www.assemblyai.com/docs/errors.md", regions=("api.eu.assemblyai.com",), reject_all_regions=True,
                 intrusive="전사 1건의 메타데이터를 읽는다(버린다)"),
    ServiceCheck("scalingo", ("gitleaks-scalingo-api-token-v1",), ("auth.scalingo.com",),
                 lambda secret, ctx, cfg: Request("POST", "https://auth.scalingo.com/v1/tokens/exchange",
                                                  {"Authorization": "Basic " + base64.b64encode((":" + secret).encode()).decode(),
                                                   "Accept": "application/json"})
                 if re.fullmatch(r"tk-us-[A-Za-z0-9_-]{48}", secret) else result(UNSUPPORTED, "KEY_FORMAT"),
                 # 틀린 토큰은 401 "Invalid credentials"(실제 응답)
                 lambda reply: result(REJECTED, "SCALINGO_INVALID_CREDENTIALS") if reply.status == 401
                 and json_value(reply.data, "error") == "Invalid credentials"
                 else _valid_only({}, "scalingo_token", ok=lambda data: True, mismatch=lambda reply: False)(reply),
                 "https://developers.scalingo.com/index", intrusive="1시간짜리 Bearer를 하나 받는다(버린다)"),
    # 색인(/, /versions, /info)은 인증 없이도 200이라 쓰면 가짜 키도 유효가 된다(실제 확인) — 인증이 필요한
    # 젬 파일에 HEAD(본문 없음). Pro 젬은 두 서버(Pro·Enterprise)에 다 있다(공개 색인 /info/sidekiq-pro)
    ServiceCheck("sidekiq", ("gitleaks-sidekiq-secret-v1", "gitleaks-sidekiq-sensitive-url-v1"), ("gems.contribsys.com",),
                 lambda secret, ctx, cfg: Request("HEAD", "https://gems.contribsys.com/gems/sidekiq-pro-7.3.0.gem",
                                                  {"Authorization": "Basic " + base64.b64encode(secret.encode()).decode()})
                 if re.fullmatch(r"[a-f0-9]{8}:[a-f0-9]{8}", secret) else result(UNSUPPORTED, "KEY_FORMAT"),
                 lambda reply: result(VERIFIED, owner_kind="sidekiq_license") if reply.status in (200, 302)
                 else result(INDETERMINATE, REGION_MISMATCH) if reply.status == 401 else result(INDETERMINATE, f"HTTP_{reply.status}"),
                 "https://github.com/sidekiq/sidekiq/wiki/Sidekiq-Pro", regions=("enterprise.contribsys.com",),
                 reject_all_regions=True, intrusive="상용 젬 서버에 로그인한다(젬 파일 머리만, 받지 않는다)"),
    ServiceCheck("yandex", ("gitleaks-yandex-access-token-v1",), ("resource-manager.api.cloud.yandex.net",),
                 _bearer("https://resource-manager.api.cloud.yandex.net/resource-manager/v1/clouds?pageSize=1", _SAFE + "{20,400}"),
                 _facts({}, "yandex_iam_token"), "https://yandex.cloud/en/docs/resource-manager/api-ref/Cloud/list",
                 intrusive="클라우드 이름을 읽는다(버린다)"),
    ServiceCheck("aws_s3", ("aws-s3-presigned-url-v1",), (), _s3_presigned_request, _s3_presigned_read,
                 "https://docs.aws.amazon.com/AmazonS3/latest/API/sigv4-query-string-auth.html",
                 intrusive="서명 URL로 객체 첫 1바이트를 받는다(버린다)"),
    ServiceCheck("aws_sso", ("aws-sso-access-token-v1",), (), _sso_request, _facts({}, "aws_sso_user"),
                 "https://docs.aws.amazon.com/singlesignon/latest/PortalAPIReference/API_ListAccounts.html",
                 intrusive="그 사용자의 계정 목록 한 줄을 읽는다(버린다)"),
    # OAuth 접근 토큰(1시간). 64자 값만으로는 refresh 토큰과 가르지 못해, 401은 값 바로 앞 이름표가 access를 담고 refresh를
    # 담지 않을 때만 무효(만료·폐기된 접근 토큰), 그 밖은 결론 없음(refresh 토큰은 교환하지 않는다)
    ServiceCheck("coinbase", ("gitleaks-coinbase-access-token-v1",), ("api.coinbase.com",),
                 _bearer("https://api.coinbase.com/v2/user", r"[A-Za-z0-9_-]{64}"),
                 _invalid_when(_valid_only({}, "coinbase_user", mismatch=lambda reply: False),
                               lambda reply: reply.status == 401 and "access" in reply.context.get("value_label", "")
                               and "refresh" not in reply.context.get("value_label", ""), "HTTP_401"),
                 "https://docs.cdp.coinbase.com/coinbase-app/oauth2-integration/access-and-refresh-tokens",
                 intrusive="그 사용자의 이름·이메일을 읽는다(버린다)"),
    # 업로드 주소에 파일 없는 폼(:action·protocol_version뿐). Warehouse는 신원(서명·DB에 있음 — last_used 갱신 없음)을 폼 검사보다
    # 먼저 본다: 없거나 틀린 토큰은 403 "Invalid or non-existent authentication information", 산 토큰은 폼 검사에서 400(올라가는
    # 것이 없다 — 권한 검사·last_used 갱신은 그 뒤). 만료 caveat는 값에서 먼저 본다(signed_value_verifier_engine.ExpiryFirst)
    # 근거: https://github.com/pypi/warehouse/blob/main/warehouse/forklift/decorators.py (ensure_uploads_allowed),
    # https://github.com/pypi/warehouse/blob/main/warehouse/forklift/legacy.py (file_upload: protocol_version → UploadForm),
    # https://github.com/pypi/warehouse/blob/main/warehouse/macaroons/security_policy.py (identity = verify_signature_only),
    # https://github.com/pypi/warehouse/blob/main/warehouse/macaroons/services.py (last_used는 verify에서만)
    ServiceCheck("pypi", ("gitleaks-pypi-upload-token-v1",), ("upload.pypi.org",), _pypi_upload_request, _pypi_upload_read,
                 "https://github.com/pypi/warehouse/blob/main/warehouse/forklift/decorators.py",
                 intrusive="업로드 주소에 파일 없는 폼을 보낸다(인증 뒤 폼 검사에서 거절 — 올라가는 것이 없다)"),
)


def register_all() -> None:
    """연동 모듈이 없는 SaaS 탐지기에 검증기를 등록(기본 꺼짐 확인과 끝난 서비스 포함)"""
    register_checks(CHECKS + INTRUSIVE_CHECKS)
    for detector_id, verifier in RETIRED.items():
        register(detector_id, verifier)
