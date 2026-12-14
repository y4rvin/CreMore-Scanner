"""
연결 마법사의 Microsoft Entra ID(cremore.engine.onboarding): 앱·서비스 주체의 비밀·인증서 목록과 감사 로그

앱 등록은 CreMore가 만든 인증서로 로그인하고(``made_certificate``) Microsoft Graph 애플리케이션 권한 ``Application.Read.All``
(키 목록)과 ``AuditLog.Read.All``(감사)을 가진다(연동 계약 feature_contract_model). CreMore가 RSA 키와 자체 서명 인증서를
만들어 개인 키는 바로 봉인하고, 인증서만 내려받아 앱 등록에 올리게 한다. 확인은 로그인한 뒤 앱 목록 한 줄(감사를 고르면 감사 로그
한 줄도)을 읽는다.
"""

from __future__ import annotations

import datetime as _dt
import logging
from urllib.parse import urlencode

from cremore.config import (
    ENTRA_AUDIT_SCHEDULE_MINUTES,
    ENTRA_CERTIFICATE_DAYS,
    ENTRA_GRAPH_ORIGIN,
    ENTRA_INVENTORY_SCHEDULE_MINUTES,
)
from cremore.engine.entra import feature_contract_model
from cremore.engine.entra.graph_call_engine import GUID
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

CONTRACTS = feature_contract_model.CONTRACTS
_SLOTS = {"client_id": "credential", "private_key": "credential"}
# 권한 확인의 읽기(권한 ID, 감사를 고를 때만인가, 경로·쿼리)
_CHECKS = (("application_read_all", False, "/v1.0/applications?" + urlencode({"$top": 1, "$select": "id"})),
           ("auditlog_read_all", True, "/v1.0/auditLogs/directoryAudits?" + urlencode({"$top": 1})))
# 비밀·인증서 목록이 주지 않는 항목의 사유(이름 사유는 종류마다 다르다)
_CREDENTIAL_REASONS = {
    "created": ["유효 시작 시각이며 발급 시각과 구분합니다", "Validity start is not an issuance timestamp"],
    "scopes": ["비밀·인증서 자체에는 권한이 없고 앱에 있습니다", "Permissions belong to the application"],
    "creator": ["목록은 만든 사람을 주지 않습니다", "The listing does not report who created it"],
    "owner": ["앱 소유자 목록은 읽지 않습니다", "Application owners are not read"],
    "last_used": ["목록은 마지막 사용 시각을 주지 않습니다", "The listing does not report last use"]}

DESCRIPTORS = [{
    "provider": "entra",
    "label": "Microsoft Entra ID", "label_ko": "Microsoft Entra ID",
    "category": "identity",
    "editions": [{"id": "cloud", "label": "Microsoft Entra ID", "label_ko": "Microsoft Entra ID"}],
    "target": [{"name": "tenant", "label": "Directory (tenant) ID", "label_ko": "디렉터리(테넌트) ID", "kind": "text",
                "required": True, "hint": "00000000-0000-0000-0000-000000000000"}],
    "purposes": {"inventory": {"permissions": [
        {"id": "application_read_all", "label": "Application.Read.All (application)",
         "label_ko": "Application.Read.All(애플리케이션 권한)", "feature": "keys"},
        # 감사 로그 읽기는 연동 계약의 감사 기능이 맡는다(기능별 확인 결과가 그 줄에 둔다)
        {"id": "auditlog_read_all", "label": "AuditLog.Read.All (application)", "label_ko": "AuditLog.Read.All(애플리케이션 권한)",
         "option": "audit", "feature": "audit"}],
        "plan": [{"name": "audit", "kind": "bool", "default": False, "label": "Audit logs", "label_ko": "감사 로그"}],
        # 연동 서비스 추가 카드의 "발급 목록 N종"과 발급 목록 화면의 유형은 이 목록을 센다(없으면 0종으로 보였다).
        # 앱 등록과 서비스 주체의 비밀·인증서를 함께 읽는다. 인증서는 공개 키라 자격증명 수에 넣지 않는다
        "types": [{"id": "client_secret", "label": "Client secrets", "label_ko": "클라이언트 비밀", "permission": "application_read_all",
                   "support": "YPPYNNNNY",  # id name created expires scopes creator owner last_used state
                   "reasons": _CREDENTIAL_REASONS | {"name": ["설명 없이 만든 비밀은 비어 있습니다", "Empty for secrets created without a description"]},
                   "match": [{"provider": "entra", "kind": "credential"}]},
                  {"id": "certificate", "label": "Certificates", "label_ko": "인증서", "permission": "application_read_all",
                   "role": "public", "support": "YPPYNNNNY",
                   "reasons": _CREDENTIAL_REASONS | {"name": ["이름 없이 올린 인증서는 비어 있습니다", "Empty for certificates uploaded without a name"]},
                   "match": [{"provider": "entra", "kind": "public_key"}]}]}},
    "auth_methods": [{"id": "made_certificate", "label": "App registration with a certificate CreMore makes",
                      "label_ko": "앱 등록(CreMore가 만든 인증서)", "auth_first": {"context": ["tenant"]},
                      "renewal": "AUTOMATIC", "generated": True, "purposes": ["inventory"],
                      "fields": [{"name": "client_id", "label": "Application (client) ID", "label_ko": "애플리케이션(클라이언트) ID",
                                  "kind": "text", "public": True}]},
                     # 회사 정책상 사내 인증 기관 인증서를 쓸 때: 인증서와 그 개인 키를 넣는다(개인 키는 바로 봉인한다)
                     {"id": "certificate", "label": "App registration with a company CA certificate",
                      "label_ko": "앱 등록(사내 인증 기관 인증서)", "auth_first": {"context": ["tenant"]},
                      "renewal": "AUTOMATIC", "purposes": ["inventory"],
                      "fields": [{"name": "client_id", "label": "Application (client) ID", "label_ko": "애플리케이션(클라이언트) ID",
                                  "kind": "text", "public": True},
                                 {"name": "certificate", "label": "Certificate (PEM)", "label_ko": "인증서(PEM)", "kind": "multiline",
                                  "file": feature_contract_model.PEM_CERT_FILE},
                                 {"name": "private_key", "label": "Private key (PEM, no passphrase)", "label_ko": "개인 키(PEM, 암호 없음)",
                                  "kind": "multiline", "secret": True, "file": feature_contract_model.PEM_KEY_FILE}]}],
}]


class OnboardingValueError(ValueError):
    """온보딩 입력을 받아들일 수 없음(오류 코드)"""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def target(provider, edition, values):
    """
    테넌트 ID를 검사해 연결 대상으로 만듦

    Args:
        provider: SaaS·클라우드
        edition: 판
        values: 입력 값 (tenant)

    Returns:
        dict: {"tenant": 소문자 GUID}, 형식이 틀리면 OnboardingValueError(ENTRA_TENANT_ID_INVALID)

    Examples:
        {"tenant": " 9F0C…-… "} -> {"tenant": "9f0c…-…"}
    """
    tenant = str(values.get("tenant") or "").strip().lower()
    if not GUID.fullmatch(tenant):
        raise OnboardingValueError("ENTRA_TENANT_ID_INVALID")
    return {"tenant": tenant}


# 인증 전 맥락도 테넌트 검사만 필요하므로 target을 그대로 쓴다
auth_context = target


def spec(connection):
    """
    Graph 읽기 설정(리더가 쓰는 테넌트·한도)

    Args:
        connection: SaaS·클라우드 연결 (target.tenant)

    Returns:
        dict: schema 2 수집 설정
    """
    tenant = connection["target"]["tenant"]
    return {"schema_version": 2, "provider": "entra", "name": f"Microsoft Entra ID · {tenant}",
            "origin": ENTRA_GRAPH_ORIGIN, "edition": "cloud", "tenant": tenant, "tenant_confirmed": True,
            "scopes": [{"kind": "organization", "id": tenant}], "capabilities": ["inventory"],
            "auth_type": "private_key_jwt", "options": {"mode": "inventory", "requests_per_second": 2.0,
                                                          # 앱 999개 한 쪽의 비밀·인증서 목록이 기본 1 MiB를 넘을 수 있다
                                                          "max_response_bytes": 8 * 1024 * 1024},
            "schedule_minutes": ENTRA_INVENTORY_SCHEDULE_MINUTES}


def _reader(connection, secrets, context):
    """Graph 리더와 그 HTTP 클라이언트"""
    from cremore.engine.coverage.metadata_model import PLACEHOLDER_REF, MetadataConnectionSpec
    from cremore.engine.entra.graph_call_engine import Reader
    from cremore.engine.identity.idp_collector_sync import Pacer

    model = MetadataConnectionSpec.model_validate({**spec(connection), "secret_refs": dict.fromkeys(_SLOTS, PLACEHOLDER_REF)})
    client = context.http_client()
    return Reader(model, dict(secrets.get("credential") or {}), client, Pacer(model, lambda: None)), client


def authenticate(connection, secrets, context):
    """
    앱 등록으로 로그인만 해 봄(아무것도 나열하지 않는다)

    Args:
        connection: SaaS·클라우드 연결 (target.tenant)
        secrets: 연결 비밀 (credential.client_id·private_key — 개인 키와 인증서 PEM)
        context: 온보딩 맥락 (http_client)

    Returns:
        dict: {"status": "GRANTED", "subject": 테넌트 ID}, 실패는 리더의 ReadError
    """
    read, client = _reader(connection, secrets, context)
    try:
        read.authenticate()
        return {"status": "GRANTED", "subject": connection["target"]["tenant"]}
    finally:
        read.close()
        client.close()


def discover(connection, secrets, context):
    """
    연결 대상 후보: 입력한 테넌트 하나

    Returns:
        tuple: ([{"target", "label"}], "COMPLETE")
    """
    selected = {"tenant": connection["target"]["tenant"]}
    return [{"target": selected, "label": selected["tenant"]}], "COMPLETE"


def credential(provider, method, fields):
    """
    클라이언트 ID·개인 키·인증서를 검사해 연결 자격증명으로 만듦

    Args:
        provider: SaaS·클라우드
        method: 인증 방식 (certificate — 사내 인증 기관 인증서, 또는 made_certificate의 저장된 값)
        fields: 입력 필드 (client_id·private_key·certificate)

    Returns:
        dict: {"credential": {"client_id", "private_key"(개인 키 PEM + 인증서 PEM)}}, 맞지 않으면 OnboardingValueError
    """
    from cremore.engine.entra.graph_call_engine import bundle, signing_material

    client_id = str(fields.get("client_id") or "").strip().lower()
    key, cert = str(fields.get("private_key") or "").strip(), str(fields.get("certificate") or "").strip()
    sealed = bundle(key, cert) if cert else key  # 저장된 값(made_certificate)은 이미 키와 인증서를 함께 담고 있다
    if not GUID.fullmatch(client_id):
        raise OnboardingValueError("ENTRA_CLIENT_ID_INVALID")
    if method not in ("made_certificate", "certificate"):
        raise OnboardingValueError("ENTRA_AUTH_METHOD_INVALID")
    try:
        signing_material(sealed)
    except ValueError:
        logger.debug("credential: handled exception", exc_info=True, extra=STACK_ONLY)
        raise OnboardingValueError("ENTRA_CERTIFICATE_INVALID") from None
    return {"credential": {"client_id": client_id, "private_key": sealed}}


def generate(provider, method, fields, target):
    """
    앱 등록에 올릴 RSA 2048 키와 자체 서명 인증서(ENTRA_CERTIFICATE_DAYS일)를 만듦

    개인 키는 봉인하고 인증서·지문·만료만 보여 준다.

    Returns:
        tuple: ({"credential": {"client_id", "private_key"(키 + 인증서)}}, {"certificate", "thumbprint", "expires_at", "created_at"})
    """
    from cremore.engine.entra.graph_call_engine import bundle, make_certificate

    client_id = str(fields.get("client_id") or "").strip().lower()
    if not GUID.fullmatch(client_id):
        raise OnboardingValueError("ENTRA_CLIENT_ID_INVALID")
    private, certificate, public = make_certificate(ENTRA_CERTIFICATE_DAYS)
    made = {**public, "created_at": _dt.datetime.now(_dt.UTC).isoformat()}
    return {"credential": {"client_id": client_id, "private_key": bundle(private, certificate)}}, made


def feature_plan(purpose, plan, options):
    """감사 기능을 고른 상태를 계획에 적용한다(감사 로그 권한을 확인할지)"""
    if purpose != "inventory" or (plan is not None and not isinstance(plan, dict)):
        return plan
    return {**(plan or {}), "audit": "audit" in options}


def check(connection, purpose, secrets, context):
    """
    Application.Read.All 권한 확인: 앱 한 줄을 읽는다. 감사를 골랐으면 감사 로그 한 줄을 AuditLog.Read.All로 읽어 본다

    Args:
        connection: SaaS·클라우드 연결
        purpose: 용도 (inventory만)
        secrets: 연결 비밀
        context: 온보딩 맥락

    Returns:
        list[dict]: application_read_all(·auditlog_read_all) 권한 항목(GRANTED·MISSING·ERROR)
    """
    if purpose != "inventory":
        raise OnboardingValueError("ENTRA_PURPOSE_INVALID")
    from cremore.engine.identity.idp_collector_sync import ReadError

    plan = (connection.get("checks") or {}).get("requested_plans", {}).get(purpose, (connection.get("plans") or {}).get(purpose) or {})
    read, client = _reader(connection, secrets, context)
    out = []
    try:
        for permission, audit, path in _CHECKS:
            if audit and plan.get("audit") is not True:
                continue
            try:
                read.call("GET", ENTRA_GRAPH_ORIGIN + path)
                out.append({"permission": permission, "status": "GRANTED"})
            except ReadError as exc:
                if exc.code == "ENTRA_AUDIT_PREMIUM_REQUIRED":
                    # 권한이 아니라 테넌트 라이선스 문제다. 미리 막지 않고 수집 결과가 그 사유를 보인다(키 목록은 계속)
                    out.append({"permission": permission, "status": "GRANTED", "detail": exc.code})
                    continue
                logger.debug("check: handled exception", exc_info=True, extra=STACK_ONLY)
                refused = exc.code.endswith(("_ACCESS_DENIED", "_TOKEN_REFUSED", "_CLIENT_ID_INVALID", "_CERTIFICATE_INVALID"))
                out.append({"permission": permission, "status": "MISSING" if refused else "ERROR", "detail": exc.code})
        return out
    finally:
        read.close()
        client.close()


def children(connection, purpose, plan):
    """
    SaaS·클라우드 연결이 만들 하위 수집

    Returns:
        list[dict]: 키 목록과 선택한 감사의 독립 메타데이터 수집
    """
    if purpose != "inventory":
        raise OnboardingValueError("ENTRA_PURPOSE_INVALID")
    inventory = {"kind": "metadata", "purpose": purpose, "spec": spec(connection), "secret_slots": dict(_SLOTS)}
    children = [inventory]
    if plan.get("audit") is True:
        audit = {**spec(connection), "name": f"Microsoft Entra ID · {connection['target']['tenant']} · audit",
                 "capabilities": ["audit"], "schedule_minutes": ENTRA_AUDIT_SCHEDULE_MINUTES,
                 "options": {"mode": "inventory", "include_audit_events": True, "audit_lookback_days": 7,
                             "max_response_bytes": 8 * 1024 * 1024,
                             "requests_per_second": 0.5}}
        children.append({"kind": "metadata", "purpose": purpose, "spec": audit, "secret_slots": dict(_SLOTS)})
    return children


def collection_identity_purpose(spec, purpose):
    """같은 테넌트의 감사 자식이 키 목록을 덮어쓰지 않게 영속 식별 용도를 나눈다."""
    return "audit" if set(spec.get("capabilities") or []) == {"audit"} else purpose
