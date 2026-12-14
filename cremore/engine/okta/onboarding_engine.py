"""
연결 마법사의 Okta(cremore.engine.onboarding): API 토큰 목록과 System Log

서비스 앱은 ``private_key_jwt``(앱이 요구하면 DPoP도)로 인증하고 고른 기능의 scope만 가진다(연동 계약
feature_contract_model — 읽기 전용 관리자 역할 위에서). CreMore가 키를 만들고(``made_key``) 개인 키는 바로 봉인하고
``kid``가 있는 공개 JWK만 앱에 붙여 넣도록 보여 준다. 관리자가 개인 키를 입력하는 옛 방식(``private_key_jwt``)은 새 연결에
쓰지 않는다(그 방식으로 도는 연결은 같은 리더로 그대로 돈다). 확인은 로그인한 뒤 수집과 같은 리더로 API 토큰 목록을 읽고, 감사를
골랐으면 System Log 한 줄을 읽는다.
"""

from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import json
import logging
import re

from cremore.config import OKTA_AUDIT_SCHEDULE_MINUTES, OKTA_INVENTORY_SCHEDULE_MINUTES
from cremore.engine.okta import feature_contract_model
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

CONTRACTS = feature_contract_model.CONTRACTS

_CLIENT = re.compile(r"[A-Za-z0-9._-]{1,128}")
_HOST = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")
# 권한 확인의 읽기(권한 ID = 토큰에 요청할 scope, 감사를 고를 때만인가, 경로, 쿼리)
_CHECKS = (("okta.apiTokens.read", False, "/api/v1/api-tokens", {}),
           ("okta.logs.read", True, "/api/v1/logs", {"limit": 1}))

DESCRIPTORS = [{
    "provider": "okta",
    "label": "Okta", "label_ko": "Okta",
    "category": "identity",
    "editions": [{"id": "cloud", "label": "Okta", "label_ko": "Okta"}],
    "target": [{"name": "organization", "label": "Okta organization host", "label_ko": "Okta 조직 호스트",
                "kind": "text", "required": True, "hint": "acme.okta.com"}],
    "purposes": {"inventory": {"permissions": [
        {"id": "okta.apiTokens.read", "label": "okta.apiTokens.read", "label_ko": "okta.apiTokens.read", "feature": "keys"},
        # System Log 읽기는 연동 계약의 감사 기능이 맡는다(기능별 확인 결과가 그 줄에 둔다)
        {"id": "okta.logs.read", "label": "okta.logs.read", "label_ko": "okta.logs.read", "option": "audit", "feature": "audit"}],
        "plan": [{"name": "audit", "kind": "bool", "default": False, "label": "System Log", "label_ko": "System Log"}],
        # 연동 서비스 추가 카드의 "발급 목록 N종"과 발급 목록 화면의 유형은 이 목록을 센다(없으면 0종으로 보였다)
        "types": [{"id": "api_token", "label": "API tokens", "label_ko": "API 토큰", "permission": "okta.apiTokens.read",
                   "support": "YNYYNPPNY",  # id name created expires scopes creator owner last_used state
                   "reasons": {"name": ["토큰 이름은 저장하지 않습니다", "Token names are not stored"],
                               "scopes": ["Okta API 토큰은 범위 없이 만든 관리자의 권한으로 동작합니다",
                                          "Okta API tokens act with their creating admin's permissions, without scopes"],
                               "creator": ["만든 관리자의 Okta 사용자 ID만 남기고 프로필은 읽지 않습니다",
                                           "Only the creating admin's Okta user ID is kept; profiles are not read"],
                               "owner": ["만든 관리자의 Okta 사용자 ID만 남기고 프로필은 읽지 않습니다",
                                         "Only the creating admin's Okta user ID is kept; profiles are not read"],
                               "last_used": ["토큰 목록은 마지막 사용 시각을 주지 않습니다", "The token list does not report last use"]},
                   "match": [{"provider": "okta", "kind": "credential"}]}]}},
    "auth_methods": [{"id": "made_key", "label": "Service app with a key CreMore makes",
                      "auth_first": {"context": ["organization"]},
                      "label_ko": "서비스 앱(CreMore가 만든 키)", "renewal": "AUTOMATIC", "generated": True,
                      "purposes": ["inventory"],
                      "fields": [{"name": "client_id", "label": "Client ID", "label_ko": "클라이언트 ID", "kind": "text",
                                  "public": True}]},
                     {"id": "private_key_jwt",
                      "auth_first": {"context": ["organization"]},
                      "label": "Service app with a private key", "label_ko": "개인 키 서비스 앱",
                      "renewal": "AUTOMATIC", "purposes": ["inventory"], "new_setup": False,
                      "fields": [{"name": "client_id", "label": "Client ID", "label_ko": "클라이언트 ID", "kind": "text"},
                                 {"name": "private_key", "label": "Private key (PEM or JWK with kid)",
                                  "label_ko": "개인 키(PEM 또는 kid가 있는 JWK)", "kind": "multiline",
                                  # 파일로만 받는다. JWK(JSON)도 받으므로 PEM 머리·꼬리는 보지 않는다(서버가 형식을 본다)
                                  "secret": True, "file": {"accept": ".pem,.key,.json", "encoding": "text", "max": 65536}}]}],
}]


class OnboardingValueError(ValueError):
    """온보딩 입력을 받아들일 수 없음(오류 코드)"""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def target(provider, edition, values):
    """
    Okta 조직 호스트를 검사해 연결 대상으로 만듦

    Args:
        provider: SaaS·클라우드
        edition: 판
        values: 입력 값 (organization)

    Returns:
        dict: {"organization": 소문자 호스트}, 형식이 틀리면 OnboardingValueError(OKTA_ORGANIZATION_HOST_INVALID)

    Examples:
        {"organization": "https://Acme.okta.com/"} -> {"organization": "acme.okta.com"}
    """
    host = values.get("organization", "").strip().lower().removeprefix("https://").rstrip("/")
    if not _HOST.fullmatch(host):
        raise OnboardingValueError("OKTA_ORGANIZATION_HOST_INVALID")
    return {"organization": host}


# 인증 전 맥락도 조직 호스트 검사만 필요하므로 target을 그대로 쓴다
auth_context = target


def _reader(connection, secrets, context, scope):
    """수집과 같은 리더(scope 하나의 토큰)와 그 HTTP 클라이언트"""
    from cremore.engine.coverage.metadata_model import PLACEHOLDER_REF, MetadataConnectionSpec
    from cremore.engine.identity.idp_collector_sync import Pacer
    from cremore.engine.okta.service_app_engine import Reader

    model = MetadataConnectionSpec.model_validate({**spec(connection), "secret_refs": {
        "client_id": PLACEHOLDER_REF, "private_key": PLACEHOLDER_REF}})
    client = context.http_client()
    return Reader(model, dict(secrets.get("credential") or {}), client, Pacer(model, lambda: None), scope), client


def authenticate(connection, secrets, context):
    """
    서비스 앱으로 로그인만 해 봄(아무것도 나열하지 않는다)

    Args:
        connection: SaaS·클라우드 연결 (target.organization)
        secrets: 연결 비밀 (credential.client_id·private_key)
        context: 온보딩 맥락 (http_client)

    Returns:
        dict: {"status": "GRANTED", "subject": 조직 호스트}, 실패는 수집 리더의 ReadError
    """
    read, client = _reader(connection, secrets, context, _CHECKS[0][0])
    try:
        read.authenticate()  # 기존 private_key_jwt·DPoP 절차, 아무것도 나열하지 않는다
        return {"status": "GRANTED", "subject": connection["target"]["organization"]}
    finally:
        read.close()
        client.close()


def discover(connection, secrets, context):
    """
    연결 대상 후보: 입력한 조직 하나

    Args:
        connection: SaaS·클라우드 연결
        secrets: 연결 비밀
        context: 온보딩 맥락

    Returns:
        tuple: ([{"target", "label"}], "COMPLETE")
    """
    selected = {"organization": connection["target"]["organization"]}
    return [{"target": selected, "label": selected["organization"]}], "COMPLETE"


def credential(provider, method, fields):
    """
    입력한 클라이언트 ID와 개인 키를 검사해 연결 자격증명으로 만듦

    Args:
        provider: SaaS·클라우드
        method: 인증 방식 (made_key·private_key_jwt)
        fields: 입력 필드 (client_id·private_key)

    Returns:
        dict: {"credential": {"client_id", "private_key"}}, 맞지 않으면 OnboardingValueError
    """
    from cremore.engine.okta.service_app_engine import signing_key

    client_id, key = fields.get("client_id", "").strip(), fields.get("private_key", "").strip()
    if not _CLIENT.fullmatch(client_id):
        raise OnboardingValueError("OKTA_CLIENT_ID_INVALID")
    if method not in ("made_key", "private_key_jwt"):
        raise OnboardingValueError("OKTA_AUTH_METHOD_INVALID")
    try:
        signing_key(key)
    except ValueError:
        logger.debug("credential: handled exception", exc_info=True, extra=STACK_ONLY)
        raise OnboardingValueError("OKTA_PRIVATE_KEY_INVALID") from None
    return {"credential": {"client_id": client_id, "private_key": key}}


def generate(provider, method, fields, target):
    """
    서비스 앱용 2048비트 RSA 키를 만듦

    개인 JWK는 봉인하고, 같은 ``kid``(RFC 7638 thumbprint)를 가진 공개 JWK만 보여 준다.

    Args:
        provider: SaaS·클라우드
        method: 인증 방식
        fields: 입력 필드 (client_id)
        target: 연결 대상

    Returns:
        tuple: ({"credential": {"client_id", "private_key"}}, {"public_jwk", "kid", "created_at"})
    """
    from cryptography.hazmat.primitives.asymmetric import rsa
    from jwt.algorithms import RSAAlgorithm

    client_id = str(fields.get("client_id") or "").strip()
    if not _CLIENT.fullmatch(client_id):
        raise OnboardingValueError("OKTA_CLIENT_ID_INVALID")
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = json.loads(RSAAlgorithm.to_jwk(key.public_key()))
    required = {"e": numbers["e"], "kty": "RSA", "n": numbers["n"]}
    canonical = json.dumps(required, separators=(",", ":"), sort_keys=True).encode()
    kid = base64.urlsafe_b64encode(hashlib.sha256(canonical).digest()).rstrip(b"=").decode()
    private = {**json.loads(RSAAlgorithm.to_jwk(key)), "kid": kid, "alg": "RS256"}
    public = {**required, "kid": kid, "alg": "RS256", "use": "sig"}
    made = {"public_jwk": public, "kid": kid, "created_at": _dt.datetime.now(_dt.UTC).isoformat()}
    return {"credential": {"client_id": client_id, "private_key": json.dumps(private)}}, made


def spec(connection):
    """
    API 토큰 목록 수집 설정

    Args:
        connection: SaaS·클라우드 연결 (target.organization)

    Returns:
        dict: schema 2 수집 설정(OKTA_INVENTORY_SCHEDULE_MINUTES마다)
    """
    host = connection["target"]["organization"]
    return {"schema_version": 2, "provider": "okta", "name": f"Okta · {host}",
            "origin": f"https://{host}", "edition": "cloud", "tenant": host, "tenant_confirmed": True,
            "scopes": [{"kind": "organization", "id": host}], "capabilities": ["inventory"],
            "auth_type": "private_key_jwt", "options": {"mode": "inventory"},
            "schedule_minutes": OKTA_INVENTORY_SCHEDULE_MINUTES}


def feature_plan(purpose, plan, options):
    """감사 기능을 고른 상태를 계획에 적용한다(System Log 권한을 확인할지)"""
    if purpose != "inventory" or (plan is not None and not isinstance(plan, dict)):
        return plan
    return {**(plan or {}), "audit": "audit" in options}


def check(connection, purpose, secrets, context):
    """
    okta.apiTokens.read 권한 확인: 수집과 같은 리더로 API 토큰 목록을 읽는다. 감사를 골랐으면 System Log 한 줄을 okta.logs.read로
    읽어 본다(scope마다 따로 받는 토큰이다 — 리더가 scope 하나로 토큰을 받는다)

    Args:
        connection: SaaS·클라우드 연결
        purpose: 용도 (inventory만)
        secrets: 연결 비밀
        context: 온보딩 맥락

    Returns:
        list[dict]: okta.apiTokens.read(·okta.logs.read) 권한 항목(GRANTED·MISSING·ERROR)
    """
    if purpose != "inventory":
        raise OnboardingValueError("OKTA_PURPOSE_INVALID")
    from cremore.engine.identity.idp_collector_sync import ReadError

    plan = (connection.get("checks") or {}).get("requested_plans", {}).get(purpose, (connection.get("plans") or {}).get(purpose) or {})
    out = []
    for permission, audit, path, params in _CHECKS:
        if audit and plan.get("audit") is not True:
            continue
        read, client = _reader(connection, secrets, context, permission)
        try:
            read._get(path, params)
            out.append({"permission": permission, "status": "GRANTED"})
        except ReadError as exc:
            logger.debug("check: handled exception", exc_info=True, extra=STACK_ONLY)
            refused = exc.code.endswith(("_ACCESS_DENIED", "_TOKEN_REFUSED", "_CLIENT_ID_INVALID", "_KEY_INVALID"))
            out.append({"permission": permission, "status": "MISSING" if refused else "ERROR", "detail": exc.code})
        finally:
            read.close()
            client.close()
    return out


def collection_identity_purpose(spec, purpose):
    """같은 조직의 목록·감사 자식을 나누되 부모 연결의 용도는 유지한다."""
    return "audit" if set(spec.get("capabilities") or []) == {"audit"} else purpose


def children(connection, purpose, plan):
    """
    SaaS·클라우드 연결이 만들 하위 수집: API 토큰 목록과 선택한 System Log 감사(각각 하루·한 시간마다)

    Args:
        connection: SaaS·클라우드 연결
        purpose: 용도 (inventory만)
        plan: 연결 계획

    Returns:
        list[dict]: 메타데이터 하위 수집 정의
    """
    if purpose != "inventory":
        raise OnboardingValueError("OKTA_PURPOSE_INVALID")
    children = [{"kind": "metadata", "purpose": purpose, "spec": spec(connection),
                 "secret_slots": {"client_id": "credential", "private_key": "credential"}}]
    if plan.get("audit") is True:
        audit = {**spec(connection), "name": f"Okta System Log · {connection['target']['organization']}",
                 "capabilities": ["audit"], "options": {"include_audit_events": True, "audit_lookback_days": 7,
                                                        # 한 쪽 1,000 이벤트(한 건 수 KB)가 기본 1 MiB를 넘을 수 있다
                                                        "max_response_bytes": 8 * 1024 * 1024},
                 "schedule_minutes": OKTA_AUDIT_SCHEDULE_MINUTES}
        children.append({"kind": "metadata", "purpose": purpose, "spec": audit,
                         "secret_slots": {"client_id": "credential", "private_key": "credential"}})
    return children
