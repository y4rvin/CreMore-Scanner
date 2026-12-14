"""
짝 값이 있어야 부를 수 있는 키의 확인 (요청 한 번, 짝은 ``pair_context_engine``이 키 옆에서 묶은 검증 문맥)

짝이 없으면 부르지 않는다(``PAIR_NOT_FOUND``). 서명이 필요한 서비스(Alibaba ACS3-HMAC-SHA256, Tencent TC3-HMAC-SHA256,
NCP API Gateway 서명 v2, SOLAPI HMAC-SHA256, KuCoin)는 공식 서명 규격대로 메모리에서 서명한다. 호스트는 고정이거나 짝 값으로
만들되 공식 모양(앱 ID·서브도메인·지역 이름)만 받는다. 응답에서는 신원만 꺼내고 개인 정보·잔액은 남기지 않는다.
무효로 보는 응답은 문서가 인증 실패라고 적은 것뿐이고, 짝이 틀렸거나 다른 지역·자원 전용 키일 수 있는 실패는 결론 없음이다.

서비스별 근거 주소는 각 ServiceCheck의 doc에 있다.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import time
import urllib.parse
from datetime import UTC, datetime

from cremore.config import AWS_USAGE_FALLBACK_REGIONS
from cremore.engine.detection.service_check_engine import (
    REGION_MISMATCH,
    Fallback,
    Reply,
    Request,
    ServiceCheck,
    ServiceVerifier,
    facts_from,
    iso_time,
    json_value,
    register_checks,
    result,
    scope_names,
)
from cremore.engine.detection.verifier_engine import (
    VerificationResult,
    VerificationState,
    register,
    verifier_for,
)

VERIFIED, REJECTED, INDETERMINATE = VerificationState.VERIFIED, VerificationState.REJECTED, VerificationState.INDETERMINATE
UNSUPPORTED = VerificationState.UNSUPPORTED


def _basic(user: str, password: str) -> str:
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


def _need(context: dict, *names: str) -> list[str] | None:
    """문맥의 짝 값들 (하나라도 없으면 None)"""
    values = [context.get(name) or "" for name in names]
    return values if all(values) else None


def _missing():
    return result(UNSUPPORTED, "PAIR_NOT_FOUND")


def _shape(secret: str, shape: str):
    return None if re.fullmatch(shape, secret) else result(UNSUPPORTED, "KEY_FORMAT")


def _read(paths: dict[str, str], owner_kind: str, *, reject=(401,), alive=(), ok=lambda data: True, scopes=None):
    """200(ok 참)·alive는 유효, reject는 무효, 그 밖은 결론 없음. scopes는 200 응답에서 권한 이름을 꺼내는 함수"""
    def read(reply: Reply):
        if (reply.status == 200 and ok(reply.data)) or reply.status in alive:
            facts = facts_from(reply.data, paths) if reply.status == 200 else {}
            if scopes is not None and reply.status == 200:
                facts["scopes"] = scopes(reply.data)
            return result(VERIFIED, owner_kind=owner_kind, **facts)
        if reply.status in reject:
            return result(REJECTED, f"HTTP_{reply.status}")
        return result(INDETERMINATE, f"HTTP_{reply.status}")
    return read


def _databricks_scopes(data) -> str:
    """현재 사용자의 권한: 작업 공간 관리자 그룹(admins)에 들었는지와 entitlements 값 (다른 그룹 이름은 남기지 않는다)"""
    groups = data.get("groups") if isinstance(data, dict) else None
    admin = isinstance(groups, list) and any(isinstance(group, dict) and group.get("display") == "admins" for group in groups)
    names = scope_names(data, "entitlements", "value")
    return ", ".join(filter(None, ("admins" if admin else "", names)))


# --- Alibaba Cloud STS GetCallerIdentity (V3 ACS3-HMAC-SHA256)
ALIBABA_HOST = "sts.ap-southeast-1.aliyuncs.com"
_EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()


def alibaba_headers(key_id: str, secret: str, *, now: datetime | None = None, nonce: str = "") -> dict[str, str]:
    """
    GetCallerIdentity 요청 머리글(서명 포함)

    Args:
        key_id: AccessKey ID
        secret: AccessKey Secret (서명에만 쓴다)
        now: 시각 (시험용)
        nonce: 일회 값 (시험용)

    Returns:
        dict[str, str]: 머리글
    """
    headers = {"host": ALIBABA_HOST, "x-acs-action": "GetCallerIdentity", "x-acs-version": "2015-04-01",
               "x-acs-date": (now or datetime.now(UTC)).strftime("%Y-%m-%dT%H:%M:%SZ"),
               "x-acs-signature-nonce": nonce or secrets.token_hex(16), "x-acs-content-sha256": _EMPTY_SHA256}
    signed = ";".join(sorted(headers))
    canonical = "\n".join(("POST", "/", "", "".join(f"{name}:{headers[name].strip()}\n" for name in sorted(headers)),
                           signed, _EMPTY_SHA256))
    to_sign = "ACS3-HMAC-SHA256\n" + hashlib.sha256(canonical.encode()).hexdigest()
    signature = hmac.new(secret.encode(), to_sign.encode(), hashlib.sha256).hexdigest()
    return {**headers, "Accept": "application/json",
            "Authorization": f"ACS3-HMAC-SHA256 Credential={key_id},SignedHeaders={signed},Signature={signature}"}


def _alibaba_request(secret: str, context: dict, _config):
    if bad := _shape(secret, r"[A-Za-z0-9]{30}"):
        return bad
    if not (pair := _need(context, "alibaba_key_id")):
        return _missing()
    return Request("POST", f"https://{ALIBABA_HOST}/", alibaba_headers(pair[0], secret))


_ALIBABA_REJECT = {"InvalidAccessKeyId.NotFound", "InvalidAccessKeyId.Inactive", "SignatureDoesNotMatch"}


def _alibaba_read(reply: Reply):
    if reply.status == 200 and json_value(reply.data, "AccountId"):
        kind = json_value(reply.data, "IdentityType")
        return result(VERIFIED, owner_id=json_value(reply.data, "AccountId"), owner_name=json_value(reply.data, "Arn"),
                      owner_kind=f"alibaba_{kind.lower()}" if re.fullmatch(r"[A-Za-z]{1,32}", kind) else "alibaba_principal")
    code = json_value(reply.data, "Code")
    if code in _ALIBABA_REJECT:
        return result(REJECTED, code)
    return result(INDETERMINATE, f"HTTP_{reply.status}")


# --- Tencent Cloud STS GetCallerIdentity (TC3-HMAC-SHA256)
TENCENT_HOST = "sts.tencentcloudapi.com"


def tencent_headers(secret_id: str, secret_key: str, *, timestamp: int = 0) -> dict[str, str]:
    """
    GetCallerIdentity 요청 머리글(TC3 서명 포함, 본문 ``{}``)

    Args:
        secret_id: SecretId
        secret_key: SecretKey (서명에만 쓴다)
        timestamp: 초 단위 시각 (시험용)

    Returns:
        dict[str, str]: 머리글
    """
    ts = timestamp or int(time.time())
    date = datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%d")
    content_type = "application/json; charset=utf-8"
    canonical = "\n".join(("POST", "/", "", f"content-type:{content_type}\nhost:{TENCENT_HOST}\n", "content-type;host",
                           hashlib.sha256(b"{}").hexdigest()))
    scope = f"{date}/sts/tc3_request"
    to_sign = "\n".join(("TC3-HMAC-SHA256", str(ts), scope, hashlib.sha256(canonical.encode()).hexdigest()))
    key = hmac.new(("TC3" + secret_key).encode(), date.encode(), hashlib.sha256).digest()
    for part in ("sts", "tc3_request"):
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    signature = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
    return {"Content-Type": content_type, "Host": TENCENT_HOST, "X-TC-Action": "GetCallerIdentity", "X-TC-Version": "2018-08-13",
            "X-TC-Region": "ap-guangzhou", "X-TC-Timestamp": str(ts),
            "Authorization": f"TC3-HMAC-SHA256 Credential={secret_id}/{scope}, SignedHeaders=content-type;host, Signature={signature}"}


def _tencent_request(secret: str, context: dict, _config):
    if bad := _shape(secret, r"[A-Za-z0-9]{32}"):
        return bad
    if not (pair := _need(context, "tencent_secret_id")):
        return _missing()
    return Request("POST", f"https://{TENCENT_HOST}/", tencent_headers(pair[0], secret), b"{}")


_TENCENT_REJECT = {"AuthFailure.SecretIdNotFound", "AuthFailure.SignatureFailure", "AuthFailure.AccessKeyIllegal"}


def _tencent_read(reply: Reply):
    code = json_value(reply.data, "Response.Error.Code")
    if code in _TENCENT_REJECT:
        return result(REJECTED, code)
    if reply.status == 200 and not code and json_value(reply.data, "Response.AccountId"):
        return result(VERIFIED, owner_id=json_value(reply.data, "Response.AccountId"), owner_name=json_value(reply.data, "Response.Arn"),
                      owner_kind="tencent_cam_role" if json_value(reply.data, "Response.Type") == "CAMRole" else "tencent_cam_user")
    return result(INDETERMINATE, f"HTTP_{reply.status}")


# --- NCP API Gateway 서명 v2
NCP_HOST = "ncloud.apigw.ntruss.com"
_NCP_PATH = "/vserver/v2/getRegionList?responseFormatType=json"


def ncp_headers(access_key: str, secret_key: str, *, timestamp_ms: int = 0) -> dict[str, str]:
    """getRegionList 요청 머리글 (서명 = Base64(HMAC-SHA256(secret, "GET <경로>\\n<시각>\\n<access key>")))"""
    ts = str(timestamp_ms or int(time.time() * 1000))
    message = f"GET {_NCP_PATH}\n{ts}\n{access_key}"
    signature = base64.b64encode(hmac.new(secret_key.encode(), message.encode(), hashlib.sha256).digest()).decode()
    return {"x-ncp-apigw-timestamp": ts, "x-ncp-iam-access-key": access_key, "x-ncp-apigw-signature-v2": signature,
            "Accept": "application/json"}


def _ncp_request(secret: str, context: dict, _config):
    if bad := _shape(secret, r"[A-Za-z0-9_]{16,64}"):
        return bad
    if not (pair := _need(context, "ncp_access_key")):
        return _missing()
    return Request("GET", f"https://{NCP_HOST}{_NCP_PATH}", ncp_headers(pair[0], secret))


def _ncp_read(reply: Reply):
    """200 유효, 401 errorCode 200 무효, 401 errorCode 210(권한 없음)은 산 키"""
    code = json_value(reply.data, "error.errorCode") or json_value(reply.data, "errorCode")
    if reply.status == 200:
        return result(VERIFIED, owner_kind="ncp_access_key")
    if reply.status == 401 and code == "210":
        return result(VERIFIED, restriction="api", owner_kind="ncp_access_key")
    if reply.status == 401 and code == "200":
        return result(REJECTED, "NCP_AUTHENTICATION_FAILED")
    return result(INDETERMINATE, f"HTTP_{reply.status}")


# --- SOLAPI HMAC-SHA256
def solapi_header(api_key: str, secret: str, *, date: str = "", salt: str = "") -> str:
    """Authorization 머리글 (signature = hex(HMAC-SHA256(secret, date + salt)))"""
    date = date or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    salt = salt or secrets.token_hex(16)
    signature = hmac.new(secret.encode(), (date + salt).encode(), hashlib.sha256).hexdigest()
    return f"HMAC-SHA256 apiKey={api_key}, date={date}, salt={salt}, signature={signature}"


def _solapi_request(secret: str, context: dict, _config):
    if bad := _shape(secret, r"[A-Z0-9]{20,64}"):
        return bad
    if not (pair := _need(context, "solapi_key")):
        return _missing()
    # 같은 주소의 POST는 충전이라 GET만
    return Request("GET", "https://api.solapi.com/cash/v1/balance",
                   {"Authorization": solapi_header(pair[0], secret), "Accept": "application/json"})


def _solapi_read(reply: Reply):
    """200 유효(잔액은 꺼내지 않는다), 403 InvalidAPIKey·SignatureDoesNotMatch 무효"""
    if reply.status == 200:
        return result(VERIFIED, owner_kind="solapi_api_key")
    code = json_value(reply.data, "errorCode")
    if code.lower() in ("invalidapikey", "signaturedoesnotmatch"):
        return result(REJECTED, code)
    return result(INDETERMINATE, f"HTTP_{reply.status}")


# --- KuCoin Get API Key Info (서명 v2)
def kucoin_headers(key: str, secret: str, passphrase: str, *, timestamp_ms: int = 0) -> dict[str, str]:
    ts = str(timestamp_ms or int(time.time() * 1000))
    sign = base64.b64encode(hmac.new(secret.encode(), (ts + "GET/api/v1/user/api-key").encode(), hashlib.sha256).digest()).decode()
    phrase = base64.b64encode(hmac.new(secret.encode(), passphrase.encode(), hashlib.sha256).digest()).decode()
    return {"KC-API-KEY": key, "KC-API-TIMESTAMP": ts, "KC-API-SIGN": sign, "KC-API-PASSPHRASE": phrase,
            "KC-API-KEY-VERSION": "2", "Accept": "application/json"}


def _kucoin_request(secret: str, context: dict, _config):
    if bad := _shape(secret, r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"):
        return bad
    if not (pair := _need(context, "kucoin_key", "kucoin_passphrase")):
        return _missing()
    return Request("GET", "https://api.kucoin.com/api/v1/user/api-key", kucoin_headers(pair[0], secret, pair[1]))


def _kucoin_read(reply: Reply):
    """code 200000 유효(uid·KYC는 꺼내지 않는다), 400003(키 없음)만 무효 — passphrase·서명 실패는 짝이 틀렸을 수 있다"""
    code = json_value(reply.data, "code")
    if code == "200000":
        return result(VERIFIED, scopes=json_value(reply.data, "data.permission"), owner_kind="kucoin_api_key")
    if code == "400003":
        return result(REJECTED, "KUCOIN_KEY_NOT_EXISTS")
    return result(INDETERMINATE, f"HTTP_{reply.status}")


# --- 그 밖(짝으로 Basic·머리글·호스트를 만든다)
def _cloudflare_request(secret: str, context: dict, _config):
    if bad := _shape(secret, r"[a-f0-9]{37}"):
        return bad
    if not (pair := _need(context, "cloudflare_email")):
        return _missing()
    return Request("GET", "https://api.cloudflare.com/client/v4/user",
                   {"X-Auth-Email": pair[0], "X-Auth-Key": secret, "Accept": "application/json"})


def _cloudflare_read(reply: Reply):
    """200 유효(id만 — 이름·전화·주소는 남기지 않는다), 오류 9103(모르는 키·이메일) 무효"""
    if reply.status == 200 and isinstance(reply.data, dict) and reply.data.get("success") is True:
        return result(VERIFIED, owner_id=json_value(reply.data, "result.id"), owner_kind="cloudflare_user")
    errors = reply.data.get("errors") if isinstance(reply.data, dict) else None
    if isinstance(errors, list) and any(isinstance(e, dict) and e.get("code") == 9103 for e in errors):
        return result(REJECTED, "CLOUDFLARE_9103")
    return result(INDETERMINATE, f"HTTP_{reply.status}")


def _algolia_request(secret: str, context: dict, _config):
    if bad := _shape(secret, r"[a-z0-9]{32}"):
        return bad
    if not (pair := _need(context, "algolia_app_id")):
        return _missing()
    app = pair[0].upper()
    return Request("GET", f"https://{app.lower()}.algolia.net/1/keys/{secret}",
                   {"x-algolia-application-id": app, "x-algolia-api-key": secret, "Accept": "application/json"})


def _contentful_read(reply: Reply):
    """200 유효(스페이스 이름), 404는 토큰은 유효하나 다른 스페이스, 401 AccessTokenInvalid 무효"""
    if reply.status == 200:
        return result(VERIFIED, workspace=json_value(reply.data, "name"), owner_id=json_value(reply.data, "sys.id"),
                      owner_kind="contentful_space")
    if reply.status == 404:
        return result(VERIFIED, owner_kind="contentful_space")
    if reply.status == 401 and json_value(reply.data, "sys.id") == "AccessTokenInvalid":
        return result(REJECTED, "AccessTokenInvalid")
    return result(INDETERMINATE, f"HTTP_{reply.status}")


def _zendesk_request(secret: str, context: dict, _config):
    if bad := _shape(secret, r"[A-Za-z0-9]{40}"):
        return bad
    if not (pair := _need(context, "zendesk_subdomain", "zendesk_email")):
        return _missing()
    return Request("GET", f"https://{pair[0].lower()}.zendesk.com/api/v2/users/me.json",
                   {"Authorization": _basic(pair[1] + "/token", secret), "Accept": "application/json"})


def _zendesk_read(reply: Reply):
    """user.id가 있으면 유효, 익명 사용자(id null)·401은 무효"""
    if reply.status == 200 and json_value(reply.data, "user.id"):
        return result(VERIFIED, owner_id=json_value(reply.data, "user.id"), scopes=json_value(reply.data, "user.role"),
                      owner_kind="zendesk_user")
    if reply.status == 401 or (reply.status == 200 and isinstance(reply.data, dict)):
        return result(REJECTED, f"HTTP_{reply.status}")
    return result(INDETERMINATE, f"HTTP_{reply.status}")


def _planetscale_request(secret: str, context: dict, _config):
    """ID가 있으면 ID:토큰(옛·새 토큰 모두), 없으면 Bearer"""
    if bad := _shape(secret, r"pscale_tkn_[A-Za-z0-9_=.-]{32,64}"):
        return bad
    token_id = context.get("planetscale_token_id")
    return Request("GET", "https://api.planetscale.com/v1/organizations",
                   {"Authorization": f"{token_id}:{secret}" if token_id else "Bearer " + secret, "Accept": "application/json"})


def _planetscale_read(reply: Reply):
    """200 유효, 403·404(조직 읽기 권한 없음) 산 키, 401은 ID와 함께 보냈을 때만 무효"""
    if reply.status == 200:
        return result(VERIFIED, owner_kind="planetscale_service_token")
    if reply.status in (403, 404):
        return result(VERIFIED, restriction="api", owner_kind="planetscale_service_token")
    if reply.status == 401 and reply.context.get("planetscale_token_id"):
        return result(REJECTED, "HTTP_401")
    return result(INDETERMINATE, f"HTTP_{reply.status}")


DATADOG_SITES = ("datadoghq.com", "us3.datadoghq.com", "us5.datadoghq.com", "datadoghq.eu", "ap1.datadoghq.com",
                 "ap2.datadoghq.com", "uk1.datadoghq.com", "ddog-gov.com", "us2.ddog-gov.com")


def _datadog_site(context: dict) -> str:
    """키 옆에 적힌 사이트(허용 목록 안일 때만), 없으면 기본 US1"""
    site = (context.get("datadog_site") or "").lower()
    return site if site in DATADOG_SITES else ""


def _datadog_pair_request(secret: str, context: dict, _config):
    if bad := _shape(secret, r"[a-z0-9]{40}"):
        return bad
    if not (pair := _need(context, "datadog_api_key")):
        return _missing()
    site = _datadog_site(context) or DATADOG_SITES[0]
    return Request("GET", f"https://api.{site}/api/v2/validate_keys",
                   {"DD-API-KEY": pair[0], "DD-APPLICATION-KEY": secret, "Accept": "application/json"})


def _datadog_api_request(secret: str, context: dict, _config):
    if bad := _shape(secret, r"[A-Za-z0-9]{32}"):
        return bad
    site = _datadog_site(context) or DATADOG_SITES[0]
    return Request("GET", f"https://api.{site}/api/v1/validate", {"DD-API-KEY": secret, "Accept": "application/json"})


def _datadog_read(reply: Reply):
    """200 유효. 401·403은 키 옆에 사이트가 적혀 있을 때만 무효(아니면 다른 사이트 키일 수 있다)"""
    if reply.status == 200 and (json_value(reply.data, "status") == "ok" or
                                (isinstance(reply.data, dict) and reply.data.get("valid") is True)):
        return result(VERIFIED, owner_kind="datadog_key")
    if reply.status in (401, 403):
        # 사이트가 적혀 있으면 그 사이트의 거절은 무효, 아니면 다른 사이트를 차례로(엔진)
        return result(REJECTED, f"HTTP_{reply.status}") if _datadog_site(reply.context) else result(INDETERMINATE, REGION_MISMATCH)
    return result(INDETERMINATE, f"HTTP_{reply.status}")


SUMO_REGIONS = ("us2", "au", "ca", "ch", "de", "esc", "eu", "fed", "jp", "kr")
SUMO_HOSTS = ("api.sumologic.com", *(f"api.{region}.sumologic.com" for region in SUMO_REGIONS))


def _sumo_request(secret: str, context: dict, _config):
    if bad := _shape(secret, r"[A-Za-z0-9]{64}"):
        return bad
    if not (pair := _need(context, "sumo_access_id")):
        return _missing()
    region = (context.get("sumo_region") or "").lower()
    host = f"api.{region}.sumologic.com" if region in SUMO_REGIONS else SUMO_HOSTS[0]
    return Request("GET", f"https://{host}/api/v1/account/status", {"Authorization": _basic(pair[0], secret),
                                                                    "Accept": "application/json"})


def _sumo_read(reply: Reply):
    """200 유효, 401은 지역을 알거나 기본(us1)이라고 적혀 있을 때만 무효"""
    if reply.status == 200:
        return result(VERIFIED, owner_kind="sumologic_access_key")
    if reply.status == 401:
        known = (reply.context.get("sumo_region") or "").lower() in (*SUMO_REGIONS, "us1")
        return result(REJECTED, "HTTP_401") if known else result(INDETERMINATE, REGION_MISMATCH)
    return result(INDETERMINATE, f"HTTP_{reply.status}")


def _maxmind_request(secret: str, _context: dict, _config):
    if bad := _shape(secret, r"[A-Za-z0-9]{6}_[A-Za-z0-9]{29}_mmk"):
        return bad
    return Request("POST", "https://secret-scanning.maxmind.com/secrets/validate-license-key",
                   {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
                   b"license_key=" + secret.encode())


def _discord_request(secret: str, context: dict, _config):
    """GET만(POST는 메시지 보내기다)"""
    if bad := _shape(secret, r"[A-Za-z0-9_-]{50,128}"):
        return bad
    if not (pair := _need(context, "discord_webhook_id")):
        return _missing()
    return Request("GET", f"https://discord.com/api/v10/webhooks/{pair[0]}/{secret}", {"Accept": "application/json"})


def _discord_read(reply: Reply):
    """200 유효(웹훅 이름·서버 ID — 응답의 토큰은 꺼내지 않는다), 10015(모르는 웹훅)·50027(틀린 토큰) 무효"""
    if reply.status == 200:
        return result(VERIFIED, owner_name=json_value(reply.data, "name"), owner_id=json_value(reply.data, "guild_id"),
                      owner_kind="discord_webhook")
    if json_value(reply.data, "code") in ("10015", "50027"):
        return result(REJECTED, "DISCORD_" + json_value(reply.data, "code"))
    return result(INDETERMINATE, f"HTTP_{reply.status}")


def _plaid_request(secret: str, context: dict, _config):
    if bad := _shape(secret, r"[a-z0-9]{30}"):
        return bad
    if not (pair := _need(context, "plaid_client_id")):
        return _missing()
    host = "sandbox.plaid.com" if context.get("plaid_env") == "sandbox" else "production.plaid.com"
    return Request("POST", f"https://{host}/institutions/get",
                   {"PLAID-CLIENT-ID": pair[0], "PLAID-SECRET": secret, "Content-Type": "application/json",
                    "Accept": "application/json"}, b'{"count":1,"offset":0,"country_codes":["US"]}')


def _plaid_read(reply: Reply):
    """200 유효, INVALID_API_KEYS는 환경이 적혀 있을 때만 무효(아니면 sandbox 비밀일 수 있다)"""
    if reply.status == 200:
        return result(VERIFIED, owner_kind="plaid_client")
    if json_value(reply.data, "error_code") == "INVALID_API_KEYS":
        # 환경이 적혀 있으면 무효, 아니면 다른 환경(sandbox)을 부른다(엔진)
        return result(REJECTED, "INVALID_API_KEYS") if reply.context.get("plaid_env") else result(INDETERMINATE, REGION_MISMATCH)
    return result(INDETERMINATE, f"HTTP_{reply.status}")


def _pair_basic(url: str, shape: str, pair_name: str, *, user_is_secret: bool = False):
    """짝(ID)과 비밀로 Basic 인증 요청"""
    def build(secret: str, context: dict, _config):
        if bad := _shape(secret, shape):
            return bad
        if not (pair := _need(context, pair_name)):
            return _missing()
        return Request("GET", url.format(**context), {"Authorization": _basic(secret, pair[0]) if user_is_secret
                                                      else _basic(pair[0], secret), "Accept": "application/json"})
    return build


def _pair_headers(url: str, shape: str, headers):
    """짝과 비밀로 만든 머리글 요청 (headers(비밀, 문맥) → dict, 짝이 없으면 None)"""
    def build(secret: str, context: dict, _config):
        if bad := _shape(secret, shape):
            return bad
        made = headers(secret, context)
        if made is None:
            return _missing()
        return Request("GET", url, {**made, "Accept": "application/json"})
    return build


# --- 가짜 인가 코드 교환(토큰이 만들어지지 않는다 — 클라이언트 확인에서 막히면 무효, 코드에서 막히면 산 짝)
_FAKE_CODE = "cremore-key-check-" + "0" * 12


def _fake_code(url: str, shape: str, pair_name: str, *, extra: dict | None = None, basic: bool = False):
    """client id(짝)와 secret으로 없는 인가 코드를 토큰 주소에 한 번"""
    def build(secret: str, context: dict, _config):
        if bad := _shape(secret, shape):
            return bad
        if not (pair := _need(context, pair_name)):
            return _missing()
        form = {"grant_type": "authorization_code", "code": _FAKE_CODE, **(extra or {})}
        headers = {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}
        if basic:
            headers["Authorization"] = _basic(pair[0], secret)
        else:
            form.update(client_id=pair[0], client_secret=secret)
        return Request("POST", url, headers, urllib.parse.urlencode(form).encode())
    return build


def _fake_code_read(owner_kind: str, *, invalid: tuple[str, ...], alive: tuple[str, ...], path: str = "error"):
    """오류 이름으로: invalid는 무효(클라이언트 거절), alive는 산 짝(코드만 거절)"""
    def read(reply: Reply):
        error = json_value(reply.data, path)
        if error in invalid:
            return result(REJECTED, error)
        if error in alive or (alive and reply.status == 200):
            return result(VERIFIED, owner_kind=owner_kind)
        return result(INDETERMINATE, f"HTTP_{reply.status}")
    return read


def _vendor_host(pair_name: str, path: str, shape: str, headers):
    """짝 값(벤더 도메인 아래 공식 모양의 호스트)으로 만든 주소에 한 번"""
    def build(secret: str, context: dict, _config):
        if bad := _shape(secret, shape):
            return bad
        if not (pair := _need(context, pair_name)):
            return _missing()
        made = headers(secret, context)
        return Request("GET", f"https://{pair[0].lower()}{path}", {**made, "Accept": "application/json"})
    return build


def _sendbird_read(reply: Reply):
    """없는 사용자 조회: 400201(없는 자원)은 산 키, 400401(InvalidApiToken)은 무효"""
    code = json_value(reply.data, "code")
    if code == "400201" or reply.status == 200:
        return result(VERIFIED, owner_kind="sendbird_api_token")
    if code == "400401":
        return result(REJECTED, "SENDBIRD_400401")
    return result(INDETERMINATE, f"HTTP_{reply.status}")


def _dynatrace_read(reply: Reply):
    """토큰 정보: enabled 거짓 무효, 만료일이 지났으면 만료, 401 무효"""
    if reply.status == 200 and isinstance(reply.data, dict):
        if reply.data.get("enabled") is False:
            return result(REJECTED, "DYNATRACE_TOKEN_DISABLED")
        return result(VERIFIED, scopes=json_value(reply.data, "scopes"), owner_name=json_value(reply.data, "name"),
                      owner_kind="dynatrace_token", expires_at=json_value(reply.data, "expirationDate"))
    if reply.status == 401:
        return result(REJECTED, "HTTP_401")
    return result(INDETERMINATE, f"HTTP_{reply.status}")


def _client_credentials(url: str, shape: str, pair_name: str, *, basic: bool = True, form: dict | None = None, json_body=None):
    """client_credentials 토큰 한 번(받은 토큰은 버린다 — 기본 꺼짐)"""
    def build(secret: str, context: dict, _config):
        if bad := _shape(secret, shape):
            return bad
        if not (pair := _need(context, pair_name)):
            return _missing()
        if json_body is not None:
            return Request("POST", url, {"Content-Type": "application/json", "Accept": "application/json"},
                           json_body(pair[0], secret).encode())
        fields = {"grant_type": "client_credentials", **(form or {})}
        headers = {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}
        if basic:
            headers["Authorization"] = _basic(pair[0], secret)
        else:
            fields.update(client_id=pair[0], client_secret=secret)
        return Request("POST", url, headers, urllib.parse.urlencode(fields).encode())
    return build


def _token_read(owner_kind: str, *, reject_errors=("invalid_client", "unauthorized_client"), reject_status=(401,)):
    """200 유효(토큰은 버린다), invalid_client·401 무효"""
    def read(reply: Reply):
        if reply.status == 200:
            return result(VERIFIED, owner_kind=owner_kind)
        if json_value(reply.data, "error") in reject_errors or reply.status in reject_status:
            return result(REJECTED, json_value(reply.data, "error") or f"HTTP_{reply.status}")
        return result(INDETERMINATE, f"HTTP_{reply.status}")
    return read


def _mailgun_signing_request(secret: str, context: dict, _config):
    """같은 파일의 private API 키로 지금 쓰는 HTTP 웹훅 서명 키를 읽는다(찾은 값은 보내지 않고 해시로만 비교)"""
    if bad := _shape(secret, r"[a-h0-9]{32}-[a-h0-9]{8}-[a-h0-9]{8}"):
        return bad
    if not (pair := _need(context, "mailgun_private_key")):
        return _missing()
    context["found_sha256"] = hashlib.sha256(secret.encode()).hexdigest()
    return Request("GET", "https://api.mailgun.net/v5/accounts/http_signing_key",
                   {"Authorization": _basic("api", pair[0]), "Accept": "application/json"})


def _mailgun_signing_read(reply: Reply):
    """같은 값이면 유효, 다르면 무효(교체됨). 401은 짝 키의 다른 지역(엔진이 EU를 부른다) — 짝 키가 무효면 결론 없음"""
    current = json_value(reply.data, "http_signing_key")
    if reply.status == 200 and current:
        same = hmac.compare_digest(hashlib.sha256(current.encode()).hexdigest(), reply.context.get("found_sha256", ""))
        return result(VERIFIED, owner_kind="mailgun_signing_key") if same else result(REJECTED, "SIGNING_KEY_REPLACED")
    if reply.status in (401, 403):
        return result(INDETERMINATE, REGION_MISMATCH)
    return result(INDETERMINATE, f"HTTP_{reply.status}")


def _hubspot_developer_request(secret: str, context: dict, _config):
    """개발자 API 키(폐지 대상 아님)로 그 앱의 웹훅 설정 읽기 — 앱 ID가 같은 파일에 있을 때만"""
    if bad := _shape(secret, _GUID_ANY):
        return bad
    if not (pair := _need(context, "hubspot_app_id")):
        return _missing()
    return Request("GET", f"https://api.hubapi.com/webhooks/v3/{pair[0]}/settings?" + urllib.parse.urlencode({"hapikey": secret}),
                   {"Accept": "application/json"})


def _hubspot_developer_read(reply: Reply):
    """200 유효, 키가 틀렸다는 401만 무효(앱 ID가 다른 계정 것이면 결론 없음)"""
    if reply.status == 200:
        return result(VERIFIED, owner_kind="hubspot_developer_key")
    if reply.status == 401 and "api key" in reply.text.lower():
        return result(REJECTED, "HTTP_401")
    return result(INDETERMINATE, f"HTTP_{reply.status}")


def _settlemint_request(secret: str, context: dict, _config):
    """같은 파일의 SettleMint 서비스 주소(*.settlemint.com)에 x-auth-token으로 GET"""
    if bad := _shape(secret, r"sm_(?:aat|pat|sat)_[A-Za-z0-9]{16}"):
        return bad
    if not (pair := _need(context, "settlemint_url")):
        return _missing()
    return Request("GET", pair[0], {"x-auth-token": secret, "Accept": "application/json"})


def _twitter_read(reply: Reply):
    """200 유효(앱 전용 토큰은 버린다), 오류 코드 99(자격을 확인할 수 없음)만 무효"""
    if reply.status == 200 and json_value(reply.data, "token_type").lower() == "bearer":
        return result(VERIFIED, owner_kind="x_app")
    errors = reply.data.get("errors") if isinstance(reply.data, dict) else None
    if isinstance(errors, list) and any(isinstance(item, dict) and item.get("code") == 99 for item in errors):
        return result(REJECTED, "X_CREDENTIALS_REJECTED")
    return result(INDETERMINATE, f"HTTP_{reply.status}")


def _sso_client_request(secret: str, context: dict, _config):
    """IAM Identity Center OIDC: 등록한 클라이언트 ID(짝)와 비밀로 없는 인가 코드를 교환 — 토큰은 생기지 않는다"""
    if bad := _shape(secret, r"[A-Za-z0-9_~.+/=-]{20,4000}"):
        return bad
    if not (pair := _need(context, "sso_client_id")):
        return _missing()
    body = json.dumps({"clientId": pair[0], "clientSecret": secret, "grantType": "authorization_code", "code": _FAKE_CODE,
                       "redirectUri": "http://127.0.0.1/"}).encode()
    region = context.get("aws_region") or "us-east-1"
    return Request("POST", f"https://oidc.{region}.amazonaws.com/token", {"Content-Type": "application/json"}, body)


def _sso_client_read(reply: Reply):
    """InvalidGrantException(코드만 거절)은 유효, InvalidClientException은 이 지역에서 무효(엔진이 다른 지역을 부른다)"""
    error = json_value(reply.data, "error") or reply.header("x-amzn-errortype").split(":")[0]
    if "InvalidGrant" in error or error == "invalid_grant":
        return result(VERIFIED, owner_kind="aws_sso_client")
    if "InvalidClient" in error or error == "invalid_client":
        return result(INDETERMINATE, REGION_MISMATCH)
    return result(INDETERMINATE, f"HTTP_{reply.status}")


def _cognito_client_request(secret: str, context: dict, _config):
    """Cognito 앱 클라이언트: 같은 파일의 client_id·사용자 풀 도메인으로 없는 인가 코드(토큰이 생기지 않아 과금 없음)"""
    if bad := _shape(secret, r"[A-Za-z0-9_+]{24,64}"):
        return bad
    if not (pair := _need(context, "cognito_client_id", "cognito_domain")):
        return _missing()
    form = urllib.parse.urlencode({"grant_type": "authorization_code", "code": _FAKE_CODE, "redirect_uri": "https://localhost",
                                   "client_id": pair[0]}).encode()
    return Request("POST", f"https://{pair[1].lower()}/oauth2/token",
                   {"Authorization": _basic(pair[0], secret), "Content-Type": "application/x-www-form-urlencoded"}, form)


def _plaid_item_request(secret: str, context: dict, _config):
    """접근 토큰(환경은 토큰 앞머리)과 같은 파일의 client ID·비밀로 /item/get"""
    if bad := _shape(secret, r"access-(?:sandbox|development|production)-" + _GUID_ANY):
        return bad
    if not (pair := _need(context, "plaid_client_id", "plaid_secret")):
        return _missing()
    env = secret.split("-")[1]
    body = json.dumps({"client_id": pair[0], "secret": pair[1], "access_token": secret}).encode()
    return Request("POST", f"https://{env}.plaid.com/item/get", {"Content-Type": "application/json"}, body)


def _plaid_item_read(reply: Reply):
    """200 유효(아이템 정보는 버린다), INVALID_ACCESS_TOKEN 무효, 짝 키가 틀리면 결론 없음"""
    if reply.status == 200:
        return result(VERIFIED, owner_kind="plaid_item")
    code = json_value(reply.data, "error_code")
    if code == "INVALID_ACCESS_TOKEN":
        return result(REJECTED, code)
    return result(INDETERMINATE, code if re.fullmatch(r"[A-Z_]{1,64}", code) else f"HTTP_{reply.status}")


def _lob_request(secret: str, _context: dict, config):
    """공개 키로 주소 자동 완성 1건 — test_pub_는 무료, live_pub_는 과금이라 '유료 조회 허용'일 때만"""
    if bad := _shape(secret, r"(?:test|live)_pub_[a-f0-9]{31}"):
        return bad
    if secret.startswith("live_") and not getattr(config, "billable", False):
        return result(VerificationState.NOT_ATTEMPTED, "BILLABLE_CHECK_OFF")
    return Request("POST", "https://api.lob.com/v1/us_autocompletions",
                   {"Authorization": _basic(secret, ""), "Content-Type": "application/json"}, b'{"address_prefix":"1"}')


def _status_read(owner_kind: str, *, ok=(200,), reject=(401,)):
    def read(reply: Reply):
        if reply.status in ok:
            return result(VERIFIED, owner_kind=owner_kind)
        if reply.status in reject:
            return result(REJECTED, f"HTTP_{reply.status}")
        return result(INDETERMINATE, f"HTTP_{reply.status}")
    return read


_GUID_ANY = r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}"

# --- NHN Cloud: 서비스(호스트) → 목록 조회 경로. 요청 ID는 서비스 전 날짜라 있을 수 없다(25자 — SMS 최대 길이)
# 문서: https://docs.nhncloud.com/ko/Notification/SMS/ko/api-guide/, https://docs.nhncloud.com/ko/Notification/Email/ko/api-guide/
NHN_HOSTS = ("sms.api.nhncloudservice.com", "email.api.nhncloudservice.com")
_NHN_PATHS = {NHN_HOSTS[0]: ("sms", "/sms/v3.0/appKeys/{}/sender/sms"), NHN_HOSTS[1]: ("email", "/email/v2.1/appKeys/{}/sender/mails")}
_NHN_REQUEST_ID = "20000101000000CREMORE0000"


def _nhn_request(*, appkey_found: bool):
    """찾은 값과 같은 파일의 짝(appkey ↔ secret key)으로, 같은 파일 API 주소의 서비스에 없는 요청 ID 조회"""
    def build(secret: str, context: dict, _config):
        if bad := _shape(secret, r"[A-Za-z0-9]{8,64}"):
            return bad
        if not (pair := _need(context, "nhn_secret_key" if appkey_found else "nhn_appkey", "nhn_host")):
            return _missing()
        appkey, key = (secret, pair[0]) if appkey_found else (pair[0], secret)
        service, path = _NHN_PATHS.get(pair[1].lower(), ("", ""))
        # Email 비밀 키는 문서상 영숫자 8자
        if not service or not re.fullmatch(r"[A-Za-z0-9]{8,64}", appkey) or (service == "email" and not re.fullmatch(r"[A-Za-z0-9]{8}", key)):
            return result(UNSUPPORTED, "KEY_FORMAT")
        context["nhn_service"] = service
        return Request("GET", f"https://{pair[1].lower()}{path.format(appkey)}?requestId={_NHN_REQUEST_ID}",
                       {"X-Secret-Key": key, "Content-Type": "application/json;charset=UTF-8", "Accept": "application/json"})
    return build


def _nhn_read(*, appkey_found: bool):
    """
    header.isSuccessful 참이면 둘 다 유효. −1000·−1001·−1002(appkey 무효·없음·종료)는 appkey 행만 무효, Email −1004(secretKey 무효)는
    secret key 행 무효·appkey 행 유효. SMS 결과 코드에는 secret key 오류가 없어 SMS의 secret key 행은 유효만 판정한다
    """
    def read(reply: Reply):
        code = json_value(reply.data, "header.resultCode")
        if isinstance(reply.data, dict) and isinstance(reply.data.get("header"), dict) and reply.data["header"].get("isSuccessful") is True:
            return result(VERIFIED, owner_kind="nhn_cloud_" + reply.context.get("nhn_service", ""))
        if code in ("-1000", "-1001", "-1002"):
            return result(REJECTED if appkey_found else INDETERMINATE, "NHN_APPKEY_INVALID")
        if code == "-1004" and reply.context.get("nhn_service") == "email":
            return result(VERIFIED, owner_kind="nhn_cloud_email") if appkey_found else result(REJECTED, "NHN_SECRET_KEY_INVALID")
        return result(INDETERMINATE, f"HTTP_{reply.status}")
    return read


CHECKS = (
    # 웹훅 서명 키: private API 키로 읽은 지금 값과 같은지(POST는 재발급이라 부르지 않는다)
    ServiceCheck("mailgun", ("gitleaks-mailgun-signing-key-v1",), ("api.mailgun.net",), _mailgun_signing_request, _mailgun_signing_read,
                 "https://documentation.mailgun.com/docs/mailgun/api-reference/send/mailgun/account-management/get-v5-accounts-http_signing_key",
                 regions=("api.eu.mailgun.net",)),
    ServiceCheck("hubspot", ("gitleaks-hubspot-api-key-v1",), ("api.hubapi.com",), _hubspot_developer_request, _hubspot_developer_read,
                 "https://developers.hubspot.com/docs/api/webhooks"),
    # 서비스 주소는 키마다 다르다(같은 파일의 *.settlemint.com). 401 무효는 추정
    ServiceCheck("settlemint", ("gitleaks-settlemint-application-access-token-v1", "gitleaks-settlemint-personal-access-token-v1",
                                "gitleaks-settlemint-service-access-token-v1"), (), _settlemint_request,
                 _read({}, "settlemint_token", alive=(201, 204)),
                 "https://console.settlemint.com/documentation/platform-components/security-and-authentication/application-access-tokens"),
    # --- 가짜 코드·짝
    ServiceCheck("aws_sso", ("aws-sso-client-secret-v1",), ("oidc.us-east-1.amazonaws.com",), _sso_client_request, _sso_client_read,
                 "https://docs.aws.amazon.com/singlesignon/latest/OIDCAPIReference/API_CreateToken.html",
                 regions=tuple(f"oidc.{region}.amazonaws.com" for region in AWS_USAGE_FALLBACK_REGIONS)),
    ServiceCheck("aws_cognito", ("aws-cognito-client-secret-v1",), (), _cognito_client_request,
                 _fake_code_read("aws_cognito_client", invalid=("invalid_client",), alive=("invalid_grant",)),
                 "https://docs.aws.amazon.com/cognito/latest/developerguide/token-endpoint.html"),
    ServiceCheck("onesignal", ("onesignal-api-key-v1",), ("api.onesignal.com",),
                 lambda secret, ctx, cfg: (_shape(secret, r"os_v2_app_[A-Za-z0-9]{20,200}") or
                                           (Request("GET", f"https://api.onesignal.com/apps/{ctx['onesignal_app_id'].lower()}",
                                                    {"Authorization": "Key " + secret, "Accept": "application/json"})
                                            if ctx.get("onesignal_app_id") else _missing())),
                 _status_read("onesignal_app", reject=(401,)), "https://documentation.onesignal.com/reference/view-an-app"),
    ServiceCheck("lob", ("gitleaks-lob-pub-api-key-v1",), ("api.lob.com",), _lob_request, _status_read("lob_publishable_key"),
                 "https://docs.lob.com/#tag/US-Autocompletions"),
    ServiceCheck("alibaba", ("gitleaks-alibaba-secret-key-v1",), (ALIBABA_HOST,), _alibaba_request, _alibaba_read,
                 "https://www.alibabacloud.com/help/en/ram/developer-reference/api-sts-2015-04-01-getcalleridentity"),
    ServiceCheck("tencent", ("tencent-cloud-secret-key-context-v1",), (TENCENT_HOST,), _tencent_request, _tencent_read,
                 "https://www.tencentcloud.com/document/api/1150/49453"),
    ServiceCheck("ncp", ("ncp-iam-secret-key-context-v1",), (NCP_HOST,), _ncp_request, _ncp_read,
                 "https://api.ncloud-docs.com/docs/common-ncpapi"),
    ServiceCheck("solapi", ("solapi-api-secret-context-v1",), ("api.solapi.com",), _solapi_request, _solapi_read,
                 "https://solapi.com/developers/api/authentication-api-key"),
    ServiceCheck("kucoin", ("gitleaks-kucoin-secret-key-v1",), ("api.kucoin.com",), _kucoin_request, _kucoin_read,
                 "https://www.kucoin.com/docs-new/rest/account-info/account-funding/get-apikey-info"),
    ServiceCheck("cloudflare", ("gitleaks-cloudflare-global-api-key-v1",), ("api.cloudflare.com",), _cloudflare_request,
                 _cloudflare_read, "https://developers.cloudflare.com/api/resources/user/methods/get/"),
    # 앱 ID로 호스트를 만든다(앱 ID 모양만). 관리 키는 키 목록에 없어 404일 수 있다(결론 없음)
    ServiceCheck("algolia", ("gitleaks-algolia-api-key-v1",), (), _algolia_request,
                 _read({"scopes": "acl"}, "algolia_api_key", reject=(403,)), "https://www.algolia.com/doc/rest-api/search/get-api-key"),
    ServiceCheck("clickhouse", ("gitleaks-clickhouse-cloud-api-secret-key-v1",), ("api.clickhouse.cloud",),
                 _pair_basic("https://api.clickhouse.cloud/v1/organizations", r"4b1d[A-Za-z0-9]{38}", "clickhouse_key_id"),
                 _read({}, "clickhouse_api_key"), "https://clickhouse.com/docs/cloud/manage/openapi"),
    # 클러스터·Schema Registry 전용 키도 관리 API에서 401이라 유효만 판정
    ServiceCheck("confluent", ("gitleaks-confluent-secret-key-v1",), ("api.confluent.cloud",),
                 _pair_basic("https://api.confluent.cloud/iam/v2/api-keys/{confluent_key}", r"[A-Za-z0-9]{64}", "confluent_key"),
                 _read({"owner_id": "spec.owner.id"}, "confluent_cloud_api_key", reject=()),
                 "https://docs.confluent.io/cloud/current/api.html"),
    ServiceCheck("contentful", ("gitleaks-contentful-delivery-api-token-v1",), ("cdn.contentful.com",),
                 lambda secret, context, config: _shape(secret, r"[A-Za-z0-9=_-]{43}") or (
                     Request("GET", f"https://cdn.contentful.com/spaces/{context['contentful_space']}",
                             {"Authorization": "Bearer " + secret, "Accept": "application/json"})
                     if context.get("contentful_space") else _missing()),
                 _contentful_read, "https://www.contentful.com/developers/docs/references/content-delivery-api/"),
    ServiceCheck("channel_talk", ("channel-talk-access-secret-context-v1",), ("api.channel.io",),
                 _pair_headers("https://api.channel.io/open/v4/channel", r"[A-Za-z0-9]{8,64}",
                               lambda secret, ctx: {"x-access-key": ctx["channel_access_key"], "x-access-secret": secret}
                               if ctx.get("channel_access_key") else None),
                 _read({"owner_id": "channel.id", "workspace": "channel.name"}, "channel_talk_channel"),
                 "https://developers.channel.io/docs/get-a-channel"),
    ServiceCheck("zendesk", ("gitleaks-zendesk-secret-key-v1",), (), _zendesk_request, _zendesk_read,
                 "https://developer.zendesk.com/api-reference/introduction/security-and-auth/"),
    ServiceCheck("planetscale", ("gitleaks-planetscale-api-token-v1",), ("api.planetscale.com",), _planetscale_request,
                 _planetscale_read, "https://planetscale.com/docs/api/reference/service-tokens"),
    # 20003은 무효와 권한 부족을 함께 뜻해 유효만 판정
    ServiceCheck("twilio", ("gitleaks-twilio-api-key-v1",), ("api.twilio.com",),
                 lambda secret, context, config: _shape(secret, r"SK[0-9a-fA-F]{32}") or (
                     Request("GET", f"https://api.twilio.com/2010-04-01/Accounts/{context['twilio_account']}/AvailablePhoneNumbers.json",
                             {"Authorization": _basic(secret, context["twilio_secret"]), "Accept": "application/json"})
                     if _need(context, "twilio_secret", "twilio_account") else _missing()),
                 _read({}, "twilio_api_key", reject=()), "https://www.twilio.com/docs/usage/requests-to-twilio"),
    ServiceCheck("datadog", ("gitleaks-datadog-access-token-v1",), ("api.datadoghq.com",),
                 _datadog_pair_request, _datadog_read,
                 "https://docs.datadoghq.com/api/latest/key-management/validate-api-and-application-keys/",
                 regions=tuple(f"api.{site}" for site in DATADOG_SITES), reject_all_regions=True),
    ServiceCheck("datadog", ("datadog-api-key-context-v1",), ("api.datadoghq.com",),
                 _datadog_api_request, _datadog_read, "https://docs.datadoghq.com/api/latest/authentication/",
                 regions=tuple(f"api.{site}" for site in DATADOG_SITES), reject_all_regions=True),
    ServiceCheck("sumologic", ("gitleaks-sumologic-access-token-v1",), SUMO_HOSTS[:1], _sumo_request, _sumo_read,
                 "https://www.sumologic.com/help/docs/api/account-management/", regions=SUMO_HOSTS[1:], reject_all_regions=True),
    # 비밀 스캐너용 공식 검증 엔드포인트(인증 없음, 조회 횟수를 쓰지 않음)
    ServiceCheck("maxmind", ("gitleaks-maxmind-license-key-v1",), ("secret-scanning.maxmind.com",), _maxmind_request,
                 lambda reply: result(VERIFIED, owner_kind="maxmind_license_key") if reply.status == 204 else
                 result(VERIFIED, restriction="api", owner_kind="maxmind_license_key") if reply.status == 403 else
                 result(REJECTED, "AUTHORIZATION_INVALID") if reply.status == 401 else result(INDETERMINATE, f"HTTP_{reply.status}"),
                 "https://dev.maxmind.com/license-key-validation-api/"),
    # 규칙이 잡는 값은 keystring(앱 ID)이다. shared secret이 옆에 있을 때만
    ServiceCheck("etsy", ("gitleaks-etsy-access-token-v1",), ("api.etsy.com",),
                 _pair_headers("https://api.etsy.com/v3/application/openapi-ping", r"[a-z0-9]{24}",
                               lambda secret, ctx: {"x-api-key": f"{secret}:{ctx['etsy_secret']}"} if ctx.get("etsy_secret") else None),
                 _read({"owner_id": "application_id"}, "etsy_app", reject=()),
                 "https://developers.etsy.com/documentation/essentials/authentication"),
    ServiceCheck("discord", ("discord-webhook-token-v1",), ("discord.com",), _discord_request, _discord_read,
                 "https://docs.discord.com/developers/resources/webhook"),
    # 401(024)은 틀린 키와 검색 API를 추가하지 않은 앱이 같아 유효만 판정. 하루 무료 한도 1회
    ServiceCheck("naver", ("naver-developers-client-secret-context-v1",), ("openapi.naver.com",),
                 _pair_headers("https://openapi.naver.com/v1/search/errata.json?query=a", r"[A-Za-z0-9_-]{8,128}",
                               lambda secret, ctx: {"X-Naver-Client-Id": ctx["naver_client_id"], "X-Naver-Client-Secret": secret}
                               if ctx.get("naver_client_id") else None),
                 _read({}, "naver_developers_app", reject=()),
                 "https://github.com/naver/naver-openapi-guide/blob/master/ko/errorcode.md"),
    # --- 가짜 인가 코드(토큰이 만들어지지 않는다)
    ServiceCheck("github", ("github-client-secret-v1",), ("github.com",),
                 _fake_code("https://github.com/login/oauth/access_token", r"[a-f0-9]{40}", "github_client_id"),
                 _fake_code_read("github_oauth_app", invalid=("incorrect_client_credentials",),
                                 alive=("bad_verification_code", "redirect_uri_mismatch")),
                 "https://docs.github.com/en/apps/oauth-apps/maintaining-oauth-apps/troubleshooting-oauth-app-access-token-request-errors"),
    ServiceCheck("google", ("google-oauth-client-secret-v1",), ("oauth2.googleapis.com",),
                 _fake_code("https://oauth2.googleapis.com/token", r"GOCSPX-[A-Za-z0-9_-]{28}|[A-Za-z0-9_-]{24}", "google_client_id",
                            extra={"redirect_uri": "http://localhost"}),
                 _fake_code_read("google_oauth_client", invalid=("invalid_client",), alive=("invalid_grant",)),
                 "https://developers.google.com/identity/protocols/oauth2/web-server"),
    ServiceCheck("kakao", ("kakao-oauth-client-secret-context-v1",), ("kauth.kakao.com",),
                 _fake_code("https://kauth.kakao.com/oauth/token", r"[A-Za-z0-9]{16,64}", "kakao_client_id",
                            extra={"redirect_uri": "https://localhost"}),
                 _fake_code_read("kakao_app", invalid=("KOE010",), alive=("KOE320",), path="error_code"),
                 "https://developers.kakao.com/docs/ko/kakaologin/trouble-shooting"),
    # 가짜 인가 코드 — 클라이언트 거절(invalid_client)만 무효로 판정(서버가 클라이언트를 먼저 보는지 문서에 없어 유효는 판정하지 않는다)
    ServiceCheck("asana", ("gitleaks-asana-client-secret-v1",), ("app.asana.com",),
                 _fake_code("https://app.asana.com/-/oauth_token", r"[a-z0-9]{32}", "asana_client_id",
                            extra={"redirect_uri": "urn:ietf:wg:oauth:2.0:oob"}),
                 _fake_code_read("asana_app", invalid=("invalid_client",), alive=()), "https://developers.asana.com/docs/oauth"),
    ServiceCheck("linear", ("gitleaks-linear-client-secret-v1",), ("api.linear.app",),
                 _fake_code("https://api.linear.app/oauth/token", r"[a-f0-9]{32}", "linear_client_id",
                            extra={"redirect_uri": "http://localhost"}),
                 _fake_code_read("linear_app", invalid=("invalid_client",), alive=()),
                 "https://linear.app/developers/oauth-2-0-authentication"),
    ServiceCheck("linkedin", ("gitleaks-linkedin-client-secret-v1",), ("www.linkedin.com",),
                 _fake_code("https://www.linkedin.com/oauth/v2/accessToken", r"[A-Za-z0-9]{16}", "linkedin_client_id",
                            extra={"redirect_uri": "http://localhost"}),
                 _fake_code_read("linkedin_app", invalid=("invalid_client",), alive=()),
                 "https://learn.microsoft.com/en-us/linkedin/shared/authentication/authorization-code-flow"),
    # --- 짝으로 바로 확인
    ServiceCheck("facebook", ("gitleaks-facebook-secret-v1",), ("graph.facebook.com",),
                 lambda secret, ctx, cfg: _shape(secret, r"[a-f0-9]{32}") or (
                     Request("GET", f"https://graph.facebook.com/{ctx['facebook_app_id']}?fields=id,name&access_token="
                             + urllib.parse.quote(f"{ctx['facebook_app_id']}|{secret}", safe=""), {"Accept": "application/json"})
                     if ctx.get("facebook_app_id") else _missing()),
                 lambda reply: result(VERIFIED, owner_id=json_value(reply.data, "id"), owner_name=json_value(reply.data, "name"),
                                      owner_kind="facebook_app") if reply.status == 200 else
                 result(REJECTED, "OAUTH_190") if json_value(reply.data, "error.code") == "190" else
                 result(INDETERMINATE, f"HTTP_{reply.status}"),
                 "https://developers.facebook.com/docs/facebook-login/guides/access-tokens/"),
    ServiceCheck("dropbox", ("gitleaks-dropbox-api-token-v1",), ("api.dropboxapi.com",),
                 lambda secret, ctx, cfg: _shape(secret, r"[a-z0-9]{15}") or (
                     Request("POST", "https://api.dropboxapi.com/2/check/app",
                             {"Authorization": _basic(secret, ctx["dropbox_app_secret"]), "Content-Type": "application/json"},
                             b'{"query":"cremore"}') if ctx.get("dropbox_app_secret") else _missing()),
                 _read({}, "dropbox_app"), "https://github.com/dropbox/dropbox-api-spec/blob/main/check.stone"),
    ServiceCheck("dynatrace", ("gitleaks-dynatrace-api-token-v1",), (),
                 lambda secret, ctx, cfg: _shape(secret, r"dt0c01\.[A-Za-z0-9]{24}\.[A-Za-z0-9]{64}") or (
                     Request("POST", f"https://{ctx['dynatrace_env'].lower()}/api/v2/apiTokens/lookup",
                             {"Authorization": "Api-Token " + secret, "Content-Type": "application/json", "Accept": "application/json"},
                             json.dumps({"token": secret}).encode()) if ctx.get("dynatrace_env") else _missing()),
                 _dynatrace_read, "https://docs.dynatrace.com/docs/dynatrace-api/environment-api/tokens-v2/api-tokens/post-token-lookup"),
    ServiceCheck("sendbird", ("gitleaks-sendbird-access-token-v1", "sendbird-api-token-context-v1"), (),
                 lambda secret, ctx, cfg: _shape(secret, r"[A-Za-z0-9]{40}") or (
                     Request("GET", f"https://api-{ctx['sendbird_app_id'].lower()}.sendbird.com/v3/users/cremore-key-check",
                             {"Api-Token": secret, "Accept": "application/json"}) if ctx.get("sendbird_app_id") else _missing()),
                 _sendbird_read, "https://docs.sendbird.com/platform/error_codes"),
    ServiceCheck("playfab", ("playfab-secret-key-context-v1",), (),
                 lambda secret, ctx, cfg: _shape(secret, r"[A-Za-z0-9]{20,80}") or (
                     Request("POST", f"https://{ctx['playfab_title'].lower()}.playfabapi.com/Admin/GetTitleData",
                             {"X-SecretKey": secret, "Content-Type": "application/json", "Accept": "application/json"},
                             b'{"Keys":["cremore-key-check"]}') if ctx.get("playfab_title") else _missing()),
                 _read({}, "playfab_title", reject=(401,)),
                 "https://learn.microsoft.com/en-us/rest/api/playfab/admin/title-wide-data-management/get-title-data"),
    ServiceCheck("shopify", ("gitleaks-shopify-access-token-v1", "gitleaks-shopify-custom-access-token-v1",
                             "gitleaks-shopify-private-app-access-token-v1"), (),
                 _vendor_host("shopify_shop", "/admin/oauth/access_scopes.json", r"shp(?:at|ca|pa)_[a-fA-F0-9]{32}",
                              lambda secret, ctx: {"X-Shopify-Access-Token": secret}),
                 _read({}, "shopify_app", scopes=lambda data: scope_names(data, "access_scopes", "handle")),
                 "https://shopify.dev/docs/api/admin-rest/latest/resources/accessscope"),
    ServiceCheck("okta", ("gitleaks-okta-access-token-v1",), (),
                 _vendor_host("okta_org", "/api/v1/users/me", r"00[A-Za-z0-9_-]{40}", lambda secret, ctx: {"Authorization": "SSWS " + secret}),
                 _read({}, "okta_api_token"), "https://developer.okta.com/docs/reference/error-codes/"),
    ServiceCheck("databricks", ("gitleaks-databricks-api-token-v1",), (),
                 _vendor_host("databricks_host", "/api/2.0/preview/scim/v2/Me", r"dapi[a-f0-9]{32}(?:-[0-9])?",
                              lambda secret, ctx: {"Authorization": "Bearer " + secret}),
                 _read({}, "databricks_user", scopes=_databricks_scopes), "https://docs.databricks.com/api/workspace/currentuser/me"),
    ServiceCheck("jfrog", ("gitleaks-jfrog-identity-token-v1", "gitleaks-artifactory-reference-token-v1"), (),
                 _vendor_host("jfrog_host", "/access/api/v1/tokens/me", r"[A-Za-z0-9._=-]{40,1024}",
                              lambda secret, ctx: {"Authorization": "Bearer " + secret}),
                 _read({}, "jfrog_token", scopes=lambda data: scope_names(data, "scope")),
                 "https://docs.jfrog.com/administration/reference/gettokenbyid"),
    ServiceCheck("jfrog", ("gitleaks-jfrog-api-key-v1", "gitleaks-artifactory-api-key-v1"), (),
                 _vendor_host("jfrog_host", "/artifactory/api/system/version", r"[A-Za-z0-9]{64,73}",
                              lambda secret, ctx: {"X-JFrog-Art-Api": secret}),
                 _read({}, "jfrog_api_key"), "https://docs.jfrog.com/administration/reference/gettokenbyid-1"),
    ServiceCheck("grafana", ("gitleaks-grafana-api-key-v1", "gitleaks-grafana-service-account-token-v1"), (),
                 _vendor_host("grafana_stack", "/api/org", r"eyJrIjoi[A-Za-z0-9]{70,400}={0,3}|glsa_[A-Za-z0-9]{32}_[A-Fa-f0-9]{8}",
                              lambda secret, ctx: {"Authorization": "Bearer " + secret}),
                 _read({"workspace": "name"}, "grafana_stack"), "https://grafana.com/docs/grafana/latest/developers/http_api/org/"),
    ServiceCheck("plaid", ("gitleaks-plaid-secret-key-v1",), ("production.plaid.com",), _plaid_request,
                 _plaid_read, "https://plaid.com/docs/api/institutions/", regions=("sandbox.plaid.com",), reject_all_regions=True),
    # --- NHN Cloud SMS·Email 없는 요청 ID 조회(보내기 없음). 결과 코드는 서비스마다 뜻이 다르다(SMS −1004는 허용 IP)
    ServiceCheck("nhn_cloud", ("nhn-cloud-appkey-context-v1",), NHN_HOSTS, _nhn_request(appkey_found=True),
                 _nhn_read(appkey_found=True), "https://docs.nhncloud.com/ko/Notification/SMS/ko/error-code/"),
    ServiceCheck("nhn_cloud", ("nhn-cloud-secret-key-context-v1",), NHN_HOSTS, _nhn_request(appkey_found=False),
                 _nhn_read(appkey_found=False), "https://docs.nhncloud.com/ko/Notification/Email/ko/error-code/"),
)


def _entra_request(secret: str, context: dict, _config):
    """앱 비밀로 client_credentials 토큰을 한 번 받는다(받은 토큰은 읽지 않고 버린다)"""
    if bad := _shape(secret, r"[A-Za-z0-9_~.]{3}[0-9]Q~[A-Za-z0-9_~.-]{31,34}"):
        return bad
    if not (pair := _need(context, "entra_tenant", "entra_client")):
        return _missing()
    form = urllib.parse.urlencode({"grant_type": "client_credentials", "client_id": pair[1], "client_secret": secret,
                                   "scope": "https://graph.microsoft.com/.default"})
    return Request("POST", f"https://login.microsoftonline.com/{pair[0].lower()}/oauth2/v2.0/token",
                   {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}, form.encode())


def _token_roles(data) -> str:
    """
    받은 접근 토큰(JWT) 몸통의 roles — client credentials 토큰은 앱이 받은 응용 프로그램 권한을 여기에 싣는다
    (learn.microsoft.com/en-us/entra/identity-platform/access-token-claims-reference). 토큰은 메모리에서만 풀고 버린다
    """
    token = data.get("access_token") if isinstance(data, dict) else None
    parts = token.split(".") if isinstance(token, str) else []
    if len(parts) != 3:
        return ""
    try:
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except (ValueError, UnicodeDecodeError):
        return ""
    return scope_names(claims, "roles")


def _entra_read(reply: Reply):
    """200 유효(앱 권한 roles), AADSTS7000215(틀린 비밀) 무효, 7000222(만료) 만료, 그 밖(앱·테넌트 짝이 틀림 등)은 결론 없음"""
    if reply.status == 200:
        return result(VERIFIED, owner_id=reply.context.get("entra_client", ""), owner_kind="entra_app",
                      scopes=_token_roles(reply.data))
    codes = reply.data.get("error_codes") if isinstance(reply.data, dict) else None
    codes = set(codes) if isinstance(codes, list) else set()
    if 7000222 in codes:
        return result(VerificationState.EXPIRED, "AADSTS7000222")
    if 7000215 in codes:
        return result(REJECTED, "AADSTS7000215")
    return result(INDETERMINATE, f"HTTP_{reply.status}")


def _atlassian_request(secret: str, context: dict, _config):
    if bad := _shape(secret, r"ATATT3[A-Za-z0-9_=-]{186}|[a-z0-9]{20}[a-f0-9]{4}"):
        return bad
    if not (pair := _need(context, "atlassian_email", "atlassian_site")):
        return _missing()
    return Request("GET", pair[1].rstrip("/") + "/rest/api/3/myself",
                   {"Authorization": _basic(pair[0], secret), "Accept": "application/json"})


# 기본 꺼짐(관리자가 '로그인해서 확인'을 켰을 때만)
# --- 기본 꺼짐: Cognito refresh 토큰, Yandex 정적 키, Freemius 비밀 키
_COGNITO_REGION = re.compile(r"[a-z]{2}(?:-gov)?-[a-z]{2,16}-[0-9]")


def _cognito_refresh_request(secret: str, context: dict, _config):
    """
    InitiateAuth REFRESH_TOKEN_AUTH(서명 없는 공개 호출) — 같은 파일의 앱 클라이언트 ID, 지역은 사용자 풀 ID·주소에서. refresh 토큰 회전을
    켠 앱은 이 흐름을 받지 않고(옛 토큰은 그대로), 끈 앱은 접근·ID 토큰만 새로 나오고 원래 refresh 토큰은 그대로 유효하다(공식 문서)
    """
    if bad := _shape(secret, r"[A-Za-z0-9_~.+/=-]{16,8192}"):
        return bad
    if not (pair := _need(context, "cognito_client_id", "cognito_region")) or not _COGNITO_REGION.fullmatch(pair[1]):
        return _missing()
    host = f"cognito-idp.{pair[1]}.amazonaws.com" + (".cn" if pair[1].startswith("cn-") else "")
    body = json.dumps({"AuthFlow": "REFRESH_TOKEN_AUTH", "ClientId": pair[0], "AuthParameters": {"REFRESH_TOKEN": secret}}).encode()
    return Request("POST", f"https://{host}/", {"Content-Type": "application/x-amz-json-1.1",
                                                "X-Amz-Target": "AWSCognitoIdentityProviderService.InitiateAuth"}, body)


def _cognito_refresh_read(reply: Reply):
    """
    AuthenticationResult(접근 토큰)가 오면 유효 — 토큰은 버린다. 그 밖은 결론 없음: "Invalid Refresh Token"은 다른 앱 클라이언트·기기 키
    없음에도 나오고(공식 문제 해결 문서), 비밀이 있는 앱은 SECRET_HASH가 없어 거절한다
    """
    found = reply.data.get("AuthenticationResult") if isinstance(reply.data, dict) else None
    if reply.status == 200 and isinstance(found, dict) and isinstance(found.get("AccessToken"), str):
        return result(VERIFIED, owner_kind="aws_cognito_user")
    error = (json_value(reply.data, "__type") or reply.header("x-amzn-errortype")).split("#")[-1].split(":")[0]
    return result(INDETERMINATE, error if re.fullmatch(r"[A-Za-z]{1,64}", error) else f"HTTP_{reply.status}")


# --- Yandex Object Storage 정적 키: ListBuckets(GET /), AWS SigV4(지역 ru-central1, 서비스 s3)
YANDEX_STORAGE_HOST = "storage.yandexcloud.net"
_YANDEX_SIGNED = "host;x-amz-content-sha256;x-amz-date"


def yandex_storage_headers(key_id: str, secret: str, *, now: datetime | None = None) -> dict[str, str]:
    """
    ListBuckets 요청 머리글(서명 포함) — 서명 머리글 host·x-amz-content-sha256·x-amz-date, 빈 본문

    Args:
        key_id: 정적 키 ID(같은 파일의 짝, YC로 시작하는 25자)
        secret: 비밀 키(메모리에서 서명에만 쓴다)
        now: 서명 시각(시험용)

    Returns:
        dict[str, str]: 머리글
    """
    at = now or datetime.now(UTC)
    stamp, day = at.strftime("%Y%m%dT%H%M%SZ"), at.strftime("%Y%m%d")
    scope = f"{day}/ru-central1/s3/aws4_request"
    canonical = "\n".join(("GET", "/", "", f"host:{YANDEX_STORAGE_HOST}", f"x-amz-content-sha256:{_EMPTY_SHA256}",
                           f"x-amz-date:{stamp}", "", _YANDEX_SIGNED, _EMPTY_SHA256))
    to_sign = "\n".join(("AWS4-HMAC-SHA256", stamp, scope, hashlib.sha256(canonical.encode()).hexdigest()))
    key = ("AWS4" + secret).encode()
    for part in (day, "ru-central1", "s3", "aws4_request"):
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    signature = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
    return {"x-amz-date": stamp, "x-amz-content-sha256": _EMPTY_SHA256,
            "Authorization": f"AWS4-HMAC-SHA256 Credential={key_id}/{scope}, SignedHeaders={_YANDEX_SIGNED}, Signature={signature}"}


def _yandex_request(secret: str, context: dict, _config):
    """규칙이 잡는 40자 값은 비밀 키(공식 문서: 키 ID 25자·비밀 키 40자, 둘 다 YC로 시작) — 같은 파일의 키 ID로 서명한 ListBuckets"""
    if bad := _shape(secret, r"YC[A-Za-z0-9_-]{38}"):
        return bad
    if not (pair := _need(context, "yandex_key_id")):
        return _missing()
    return Request("GET", f"https://{YANDEX_STORAGE_HOST}/", yandex_storage_headers(pair[0], secret))


def _yandex_read(reply: Reply):
    """200 유효(버킷 이름은 버린다), 403 InvalidAccessKeyId(Unknown key)·SignatureDoesNotMatch 무효(공식 응답 코드 표), 그 밖 결론 없음"""
    if reply.status == 200:
        return result(VERIFIED, owner_kind="yandex_static_key")
    code = re.search(r"<Code>([A-Za-z]{1,64})</Code>", reply.text)
    if reply.status == 403 and code and code.group(1) in ("InvalidAccessKeyId", "SignatureDoesNotMatch"):
        return result(REJECTED, code.group(1))
    return result(INDETERMINATE, code.group(1) if code else f"HTTP_{reply.status}")


# --- Freemius(공식 SDK 서명): FS <제품 ID>:<공개 키>:<서명>
FREEMIUS_HOST = "api.freemius.com"
_DAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def freemius_headers(product_id: str, public_key: str, secret: str, path: str, *, now: datetime | None = None) -> dict[str, str]:
    """
    공식 SDK의 GET 서명 머리글 — 서명할 글은 메서드·Content-MD5(GET은 빈칸)·Content-Type·Date(RFC 2822, +0000)·경로를 줄바꿈으로 이은 것,
    서명은 HMAC-SHA256(비밀 키)의 16진 글자를 base64로(= 없이)

    Args:
        product_id: 제품(플러그인) ID
        public_key: 공개 키(pk_)
        secret: 비밀 키(sk_, 메모리에서 서명에만 쓴다)
        path: 경로(/v1/plugins/<ID>.json)
        now: 서명 시각(시험용)

    Returns:
        dict[str, str]: 머리글
    """
    at = now or datetime.now(UTC)
    date = f"{_DAYS[at.weekday()]}, {at:%d} {_MONTHS[at.month - 1]} {at:%Y %H:%M:%S} +0000"
    digest = hmac.new(secret.encode(), f"GET\n\napplication/json\n{date}\n{path}".encode(), hashlib.sha256).hexdigest()
    signature = base64.b64encode(digest.encode()).decode().rstrip("=")
    return {"Date": date, "Content-Type": "application/json", "Authorization": f"FS {product_id}:{public_key}:{signature}"}


def _freemius_request(secret: str, context: dict, _config):
    """WordPress SDK 초기화 배열의 비밀 키: 같은 배열의 제품 id·public_key로 제품 정보 GET /v1/plugins/<id>.json"""
    if bad := _shape(secret, r"sk_[!-~]{29}"):
        return bad
    if not (pair := _need(context, "freemius_id", "freemius_public_key")):
        return _missing()
    path = f"/v1/plugins/{pair[0]}.json"
    return Request("GET", f"https://{FREEMIUS_HOST}{path}", freemius_headers(pair[0], pair[1], secret, path))


INTRUSIVE_CHECKS = (
    ServiceCheck("naver_maps", ("naver-cloud-api-key-context-v1",), ("maps.apigw.ntruss.com",),
                 _pair_headers("https://maps.apigw.ntruss.com/map-geocode/v2/geocode?query=%EB%B6%88%EC%A0%95%EB%A1%9C%206",
                               r"[A-Za-z0-9]{16,128}",
                               lambda secret, ctx: {"x-ncp-apigw-api-key-id": ctx["naver_maps_key_id"], "x-ncp-apigw-api-key": secret}
                               if ctx.get("naver_maps_key_id") else None),
                 _status_read("naver_maps_key"), "https://api.ncloud-docs.com/docs/ai-naver-mapsgeocoding-geocode",
                 billable="지오코딩 1건(무료 한도 뒤 과금)",
                 intrusive="지오코딩 1건(무료 한도를 넘으면 과금)"),
    # --- 기본 꺼짐: 레지스트리·git·관리 API 로그인
    ServiceCheck("aws_ecr", ("aws-ecr-docker-auth-v1",), (),
                 lambda secret, ctx, cfg: (_shape(secret, r"[A-Za-z0-9+/]{16,20000}={0,2}") or
                                           (Request("GET", f"https://{ctx['ecr_host'].lower()}/v2/", {"Authorization": "Basic " + secret})
                                            if ctx.get("ecr_host") else _missing())),
                 _status_read("aws_ecr_login"), "https://docs.aws.amazon.com/AmazonECR/latest/userguide/registry_auth.html",
                 intrusive="ECR 레지스트리에 로그인한다(이미지 목록은 읽지 않는다)"),
    ServiceCheck("aws_codecommit", ("aws-codecommit-password-v1",), (),
                 lambda secret, ctx, cfg: (_shape(secret, r"[A-Za-z0-9_~.+/=-]{20,1000}") or
                                           (Request("GET", ctx["codecommit_repo"] + "/info/refs?service=git-upload-pack",
                                                    {"Authorization": _basic(ctx["codecommit_user"], secret)})
                                            if _need(ctx, "codecommit_user", "codecommit_repo") else _missing())),
                 _status_read("aws_codecommit_user", reject=(401, 403)),
                 "https://docs.aws.amazon.com/codecommit/latest/userguide/setting-up-gc.html",
                 intrusive="저장소에 git 로그인한다(ref 목록을 받지만 버린다)"),
    # 배포 토큰은 프로젝트마다 — 같은 파일의 다른 프로젝트 주소일 수 있어 유효만
    ServiceCheck("gitlab", ("gitlab-deploy-token-v1", "gitleaks-gitlab-deploy-token-v1"), ("gitlab.com",),
                 lambda secret, ctx, cfg: (_shape(secret, r"gldt-[A-Za-z0-9_.-]{20,600}") or
                                           (Request("GET", "https://" + ctx["gitlab_project_url"].removesuffix("/").removesuffix(".git")
                                                    + ".git/info/refs?service=git-upload-pack",
                                                    {"Authorization": _basic(ctx["gitlab_deploy_user"], secret)})
                                            if _need(ctx, "gitlab_deploy_user", "gitlab_project_url") else _missing())),
                 _read({}, "gitlab_deploy_token", reject=()), "https://docs.gitlab.com/user/project/deploy_tokens/",
                 intrusive="프로젝트 저장소에 git 로그인한다(ref 목록을 받지만 버린다)"),
    ServiceCheck("gitlab", ("gitleaks-gitlab-feature-flag-client-token-v1",), ("gitlab.com",),
                 lambda secret, ctx, cfg: (_shape(secret, r"glffct-[0-9a-zA-Z_-]{20}") or
                                           (Request("GET", ctx["gitlab_unleash_url"] + "/client/features",
                                                    {"Authorization": secret, "Accept": "application/json"})
                                            if ctx.get("gitlab_unleash_url") else _missing())),
                 _status_read("gitlab_feature_flag_client"), "https://docs.gitlab.com/operations/feature_flags/",
                 intrusive="기능 플래그 목록을 읽는다(버린다)"),
    ServiceCheck("cafe24", ("cafe24-access-token-context-v1",), (),
                 _vendor_host("cafe24_mall", ".cafe24api.com/api/v2/admin/store", r"[A-Za-z0-9_~.+/=-]{8,512}",
                              lambda secret, ctx: {"Authorization": "Bearer " + secret}),
                 _status_read("cafe24_access_token"), "https://developers.cafe24.com/docs/api/admin/#store",
                 intrusive="상점 정보를 읽는다(버린다)"),
    ServiceCheck("looker", ("gitleaks-looker-client-secret-v1",), (),
                 lambda secret, ctx, cfg: (_shape(secret, r"[a-z0-9]{24}") or
                                           (Request("POST", f"https://{ctx['looker_host'].lower()}/api/4.0/login",
                                                    {"Content-Type": "application/x-www-form-urlencoded"},
                                                    urllib.parse.urlencode({"client_id": ctx["looker_client_id"],
                                                                            "client_secret": secret}).encode())
                                            if _need(ctx, "looker_client_id", "looker_host") else _missing())),
                 _status_read("looker_api_user", reject=(401, 404)), "https://cloud.google.com/looker/docs/api-auth",
                 intrusive="API 로그인으로 1시간짜리 토큰을 받는다(버린다)"),
    ServiceCheck("plaid", ("gitleaks-plaid-api-token-v1",), (), _plaid_item_request, _plaid_item_read,
                 "https://plaid.com/docs/api/items/#itemget", intrusive="연결된 금융 계정(아이템)의 정보를 읽는다(버린다)"),
    ServiceCheck("agora", ("agora-customer-secret-context-v1",), ("api.agora.io",),
                 _pair_basic("https://api.agora.io/dev/v1/projects", r"[A-Za-z0-9]{16,128}", "agora_customer_id"),
                 _status_read("agora_customer"), "https://docs.agora.io/en/api-reference/api-ref/conversational-ai/authentication.md",
                 intrusive="프로젝트 목록을 읽는다(버린다)"),
    # X(Twitter) API 키·비밀: 앱 전용 Bearer를 받는다(버린다, invalidate는 부르지 않는다)
    ServiceCheck("x", ("gitleaks-twitter-api-secret-v1",), ("api.x.com",),
                 _client_credentials("https://api.x.com/oauth2/token", r"[A-Za-z0-9]{50}", "twitter_api_key"), _twitter_read,
                 "https://docs.x.com/resources/fundamentals/authentication/oauth-2-0/bearer-tokens",
                 intrusive="앱 전용 Bearer 토큰을 받는다(버린다)"),
    ServiceCheck("entra", ("gitleaks-azure-ad-client-secret-v1",), ("login.microsoftonline.com",), _entra_request, _entra_read,
                 "https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow",
                 intrusive="앱으로 접근 토큰을 하나 발급받는다(쓰지 않고 버린다, 테넌트 로그인 기록에 남는다)"),
    # --- 기본 꺼짐: client_credentials(받은 토큰은 버린다, 옛 값은 그대로)
    ServiceCheck("adobe", ("gitleaks-adobe-client-secret-v1",), ("ims-na1.adobelogin.com",),
                 _client_credentials("https://ims-na1.adobelogin.com/ims/token/v3", r"p8e-[A-Za-z0-9_-]{32}", "adobe_client_id",
                                     basic=False, form={"scope": "openid,AdobeID"}),
                 _token_read("adobe_client"), "https://developer.adobe.com/developer-console/docs/guides/authentication/ServerToServerAuthentication/implementation",
                 intrusive="client_credentials 토큰을 하나 받는다(버린다)"),
    ServiceCheck("bitbucket", ("gitleaks-bitbucket-client-secret-v1",), ("bitbucket.org",),
                 _client_credentials("https://bitbucket.org/site/oauth2/access_token", r"[A-Za-z0-9=_-]{32,64}", "bitbucket_key"),
                 _token_read("bitbucket_consumer", reject_status=(400, 401)), "https://developer.atlassian.com/cloud/bitbucket/oauth-2/",
                 intrusive="client_credentials 토큰을 하나 받는다(버린다)"),
    ServiceCheck("discord", ("gitleaks-discord-client-secret-v1",), ("discord.com",),
                 _client_credentials("https://discord.com/api/v10/oauth2/token", r"[A-Za-z0-9=_-]{32}", "discord_client_id",
                                     form={"scope": "identify"}),
                 _token_read("discord_app"), "https://docs.discord.com/developers/topics/oauth2",
                 intrusive="client_credentials 토큰을 하나 받는다(버린다)"),
    ServiceCheck("intra42", ("gitleaks-intra42-client-secret-v1",), ("api.intra.42.fr",),
                 _client_credentials("https://api.intra.42.fr/oauth/token", r"s-s4t2(?:ud|af)-[a-f0-9]{64}", "intra42_uid", basic=False),
                 _token_read("intra42_app"), "https://api.intra.42.fr/apidoc/guides/getting_started",
                 intrusive="client_credentials 토큰을 하나 받는다(버린다)"),
    ServiceCheck("epic", ("epic-eos-client-secret-context-v1",), ("api.epicgames.dev",),
                 _client_credentials("https://api.epicgames.dev/auth/v1/oauth/token", r"[A-Za-z0-9+/=_-]{20,128}", "epic_client_id"),
                 _token_read("epic_eos_client"), "https://dev.epicgames.com/docs/web-api-ref/authentication",
                 intrusive="client_credentials 토큰을 하나 받는다(버린다)"),
    ServiceCheck("baidu", ("baidu-ai-secret-key-context-v1",), ("aip.baidubce.com",),
                 lambda secret, ctx, cfg: _shape(secret, r"[A-Za-z0-9]{16,128}") or (
                     Request("POST", "https://aip.baidubce.com/oauth/2.0/token?" + urllib.parse.urlencode(
                         {"grant_type": "client_credentials", "client_id": ctx["baidu_api_key"], "client_secret": secret}),
                         {"Accept": "application/json"}) if ctx.get("baidu_api_key") else _missing()),
                 _token_read("baidu_ai_app"), "https://ai.baidu.com/ai-doc/REFERENCE/Ck3dwjhhu",
                 intrusive="access_token을 하나 받는다(버린다)"),
    ServiceCheck("portone", ("portone-v1-secret-context-v1",), ("api.iamport.kr",),
                 _client_credentials("https://api.iamport.kr/users/getToken", r"[A-Za-z0-9]{20,128}", "portone_imp_key",
                                     json_body=lambda key, secret: json.dumps({"imp_key": key, "imp_secret": secret})),
                 lambda reply: result(VERIFIED, owner_kind="portone_v1") if json_value(reply.data, "code") == "0" and reply.status == 200
                 else result(REJECTED, "PORTONE_V1_401") if reply.status == 401 else result(INDETERMINATE, f"HTTP_{reply.status}"),
                 "https://portone.gitbook.io/docs/api/rest-api-access-token", intrusive="30분짜리 토큰을 하나 받는다(버린다)"),
    ServiceCheck("slack", ("slack-session-token-v1",), ("slack.com",),
                 lambda secret, ctx, cfg: _shape(secret, r"xoxc-[A-Za-z0-9-]{20,400}") or (
                     Request("POST", "https://slack.com/api/auth.test",
                             {"Authorization": "Bearer " + secret, "Cookie": "d=" + ctx["slack_d_cookie"],
                              "Content-Type": "application/x-www-form-urlencoded"}) if ctx.get("slack_d_cookie") else _missing()),
                 lambda reply: result(VERIFIED, owner_kind="slack_user_session")
                 if isinstance(reply.data, dict) and reply.data.get("ok") is True else
                 result(REJECTED, "invalid_auth") if json_value(reply.data, "error") in ("invalid_auth", "not_authed") else
                 result(INDETERMINATE, f"HTTP_{reply.status}"),
                 "https://docs.slack.dev/authentication/tokens/", intrusive="그 사용자의 브라우저 세션으로 로그인한다"),
    # 문서: 로그인 실패가 연달아 쌓이면 그 사용자 계정에 CAPTCHA가 걸린다
    ServiceCheck("atlassian", ("gitleaks-atlassian-api-token-v1",), (), _atlassian_request,
                 _read({"owner_id": "accountId"}, "atlassian_account"),
                 "https://developer.atlassian.com/cloud/jira/platform/basic-auth-for-rest-apis/",
                 intrusive="그 사용자로 로그인한다(실패가 쌓이면 계정에 CAPTCHA가 걸린다)"),
    # --- 기본 꺼짐: Cognito refresh 토큰, Yandex 정적 키, Freemius 비밀 키
    ServiceCheck("aws_cognito", ("aws-cognito-refresh-token-v1",), (), _cognito_refresh_request, _cognito_refresh_read,
                 "https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-using-the-refresh-token.html",
                 intrusive="refresh 토큰으로 1시간짜리 접근·ID 토큰을 받는다(버린다, 원래 refresh 토큰은 그대로)"),
    ServiceCheck("yandex", ("gitleaks-yandex-aws-access-token-v1",), (YANDEX_STORAGE_HOST,), _yandex_request, _yandex_read,
                 "https://yandex.cloud/en/docs/storage/s3/api-ref/response-codes", intrusive="버킷 이름 목록을 받는다(버린다)"),
    # 문서에 거절 응답이 없어 유효만
    ServiceCheck("freemius", ("gitleaks-freemius-secret-key-v1",), (FREEMIUS_HOST,), _freemius_request,
                 _status_read("freemius_product", reject=()),
                 "https://raw.githubusercontent.com/Freemius/freemius-node-sdk/master/Freemius.js",
                 intrusive="제품 정보 1건을 읽는다(버린다)"),
)


class FromIdentifier:
    """
    식별자만 잡힌 규칙: 같은 소스에서 짝 비밀을 찾았으면 비밀 쪽 규칙의 검증기로 확인(짝이 없으면 부르지 않는다)

    비밀 쪽 검증기는 등록된 것을 그때 찾는다. 서비스 이름·다시 확인 주기·과금·기본 꺼짐은 그 검증기를 따른다
    """

    def __init__(self, target: str, secret_name: str, id_name: str) -> None:
        self.target, self.secret_name, self.id_name = target, secret_name, id_name

    def _verifier(self):
        return verifier_for(self.target)

    def __getattr__(self, name: str):
        if name in ("service", "recheck", "billable", "intrusive"):
            return getattr(self._verifier(), name, False if name != "service" else "")
        raise AttributeError(name)

    def verify(self, *, secret: str, identifier: str, config, client=None, context=None):
        ctx = context or {}
        paired_secret = ctx.get(self.secret_name) or ""
        if not paired_secret:
            return result(UNSUPPORTED, "PAIR_NOT_FOUND")
        return self._verifier().verify(secret=paired_secret, identifier=secret, config=config, client=client,
                                       context={**ctx, self.id_name: secret})


class AwsPart:
    """
    AWS 키 쌍이 1 KiB 안에 붙어 있지 않아 '비밀 키만'·'키 ID만'으로 따로 잡힌 것: 같은 소스에서 짝을 찾았으면 STS로 확인

    문서: https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html
    """

    service, recheck, billable, intrusive = "aws", False, False, False

    def __init__(self, secret_is_found: bool) -> None:
        # 참이면 잡힌 값이 비밀 키(짝은 키 ID), 거짓이면 잡힌 값이 키 ID(짝은 비밀 키)
        self.secret_is_found = secret_is_found

    def verify(self, *, secret: str, identifier: str, config, client=None, context=None):
        ctx = context or {}
        pair = ctx.get("aws_key_id" if self.secret_is_found else "aws_secret") or ""
        if not pair:
            return result(UNSUPPORTED, "PAIR_NOT_FOUND")
        key_id, secret_key = (pair, secret) if self.secret_is_found else (secret, pair)
        return verifier_for("aws-access-key-pair-v1").verify(secret=secret_key, identifier=key_id, config=config,
                                                            client=client, context=ctx)


# 식별자 규칙 → (비밀 쪽 규칙, 문맥의 비밀 이름, 비밀 쪽 검증기가 읽는 식별자 이름)
FROM_IDENTIFIER = {
    "gitleaks-looker-client-id-v1": ("gitleaks-looker-client-secret-v1", "looker_secret", "looker_client_id"),
    "naver-maps-client-id-context-v1": ("naver-cloud-api-key-context-v1", "naver_maps_key", "naver_maps_key_id"),
    "gitleaks-twitter-api-key-v1": ("gitleaks-twitter-api-secret-v1", "twitter_api_secret", "twitter_api_key"),
    "gitleaks-alibaba-access-key-id-v1": ("gitleaks-alibaba-secret-key-v1", "alibaba_secret", "alibaba_key_id"),
    "ncp-iam-access-key-context-v1": ("ncp-iam-secret-key-context-v1", "ncp_secret", "ncp_access_key"),
    "solapi-api-key-context-v1": ("solapi-api-secret-context-v1", "solapi_secret", "solapi_key"),
    "gitleaks-kucoin-access-token-v1": ("gitleaks-kucoin-secret-key-v1", "kucoin_secret", "kucoin_key"),
    "gitleaks-confluent-access-token-v1": ("gitleaks-confluent-secret-key-v1", "confluent_secret", "confluent_key"),
    "gitleaks-sumologic-access-id-v1": ("gitleaks-sumologic-access-token-v1", "sumo_key", "sumo_access_id"),
    "channel-talk-access-key-context-v1": ("channel-talk-access-secret-context-v1", "channel_secret", "channel_access_key"),
    "naver-developers-client-id-context-v1": ("naver-developers-client-secret-context-v1", "naver_secret", "naver_client_id"),
    "gitleaks-plaid-client-id-v1": ("gitleaks-plaid-secret-key-v1", "plaid_secret", "plaid_client_id"),
    "gitleaks-sendbird-access-id-v1": ("sendbird-api-token-context-v1", "sendbird_token", "sendbird_app_id"),
    "portone-v1-api-key-context-v1": ("portone-v1-secret-context-v1", "portone_imp_secret", "portone_imp_key"),
    "gitleaks-discord-client-id-v1": ("gitleaks-discord-client-secret-v1", "discord_secret", "discord_client_id"),
    "gitleaks-adobe-client-id-v1": ("gitleaks-adobe-client-secret-v1", "adobe_secret", "adobe_client_id"),
    "gitleaks-bitbucket-client-id-v1": ("gitleaks-bitbucket-client-secret-v1", "bitbucket_secret", "bitbucket_key"),
    "gitleaks-linkedin-client-id-v1": ("gitleaks-linkedin-client-secret-v1", "linkedin_secret", "linkedin_client_id"),
    "gitleaks-asana-client-id-v1": ("gitleaks-asana-client-secret-v1", "asana_secret", "asana_client_id"),
}


class K8sTlsExpiry:
    """
    Kubernetes Secret: type kubernetes.io/tls면 같은 문서 data의 tls.crt notAfter(문맥 k8s_tls_not_after)가 지났으면 만료, 아니면 결론
    없음 — 호출 없음. 다른 type은 이 규칙으로 확인하지 않는다(NOT_TLS_SECRET): data 값은 디코딩 보기로 그 값의 규칙(GitHub 토큰·ECR
    레지스트리 인증 등)이 따로 잡아 제 검증기로 확인한다

    근거: https://raw.githubusercontent.com/kubernetes/website/main/content/en/docs/concepts/configuration/secret.md (TLS Secrets)
    """

    service, recheck, billable, intrusive = "kubernetes", False, False, False

    def verify(self, *, secret: str, identifier: str, config, client=None, context=None):
        if not config.enabled:
            return VerificationResult(VerificationState.NOT_ATTEMPTED)
        ends = iso_time(str((context or {}).get("k8s_tls_not_after") or ""))
        if not ends:
            return result(UNSUPPORTED, "NOT_TLS_SECRET")
        if datetime.fromisoformat(ends) <= datetime.now(UTC):
            return result(VerificationState.EXPIRED, "CERTIFICATE_EXPIRED")
        return result(INDETERMINATE, "NOT_EXPIRED")


def _confluent_rest_request(secret: str, context: dict, _config):
    """같은 파일의 클러스터 REST 주소(pkc-….<지역>.<클라우드>.confluent.cloud)와 클러스터 ID(lkc-…)로 클러스터 정보 한 번, Basic 키:비밀"""
    if bad := _shape(secret, r"[A-Za-z0-9]{64}"):
        return bad
    if not (pair := _need(context, "confluent_key", "confluent_rest", "confluent_cluster")):
        return _missing()
    key, rest, cluster = pair
    return Request("GET", f"https://{rest.lower()}/kafka/v3/clusters/{cluster}", {"Authorization": _basic(key, secret),
                                                                                  "Accept": "application/json"})


# 클러스터 전용(리소스 범위) API 키는 관리 API(api.confluent.cloud)가 받지 않는다 — 그 클러스터의 REST에 Basic(키를 사용자 이름으로).
# 유효만(다른 클러스터의 키면 401이라 무효로 보지 않는다)
CONFLUENT_REST = ServiceCheck("confluent", (), (), _confluent_rest_request, _read({}, "confluent_cluster_api_key", reject=()),
                              "https://docs.confluent.io/cloud/current/kafka-rest/kafka-rest-cc.html")


def register_all() -> None:
    """짝 값이 있어야 부를 수 있는 키의 검증기를 등록(기본 꺼짐 확인, 따로 잡힌 식별자·AWS 조각 포함)"""
    register_checks(CHECKS + INTRUSIVE_CHECKS)
    # Confluent: 관리 API가 유효를 주지 못하면 같은 파일의 클러스터 REST로
    register("gitleaks-confluent-secret-key-v1", Fallback(verifier_for("gitleaks-confluent-secret-key-v1"), ServiceVerifier(CONFLUENT_REST)))
    for detector_id, (target, secret_name, id_name) in FROM_IDENTIFIER.items():
        register(detector_id, FromIdentifier(target, secret_name, id_name))
    register("gitleaks-kubernetes-secret-yaml-v1", K8sTlsExpiry())
    register("aws-secret-access-key-v1", AwsPart(secret_is_found=True))
    for detector_id in ("aws-access-key-id-v1", "gitleaks-aws-access-token-v1"):
        register(detector_id, AwsPart(secret_is_found=False))


__all__ = (
    "CHECKS",
    "DATADOG_SITES",
    "FREEMIUS_HOST",
    "SUMO_HOSTS",
    "YANDEX_STORAGE_HOST",
    "K8sTlsExpiry",
    "alibaba_headers",
    "freemius_headers",
    "kucoin_headers",
    "ncp_headers",
    "register_all",
    "solapi_header",
    "tencent_headers",
    "yandex_storage_headers",
)
