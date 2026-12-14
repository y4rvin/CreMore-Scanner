"""Entra 앱·서비스 주체의 비밀·인증서 메타데이터. 값과 소유자 디렉터리는 읽지 않는다."""

import sys
from datetime import datetime
from urllib.parse import urlencode

from cremore.engine.coverage.metadata_model import (
    EntityIdentity,
    EntityObservation,
    MetadataFact,
    in_metadata_scope,
)
from cremore.engine.entra import collection_engine as collection
from cremore.engine.entra.graph_call_engine import GUID
from cremore.engine.identity import idp_collector_sync as collector
from cremore.engine.identity.idp_collector_sync import utc_text

OPERATIONS = ("entra.application_credentials", "entra.service_principal_credentials")
CONTRACT_VERSION = "entra-app-credentials-v1"
APPLICATION_SELECT = "id,appId,displayName,passwordCredentials,keyCredentials"
SERVICE_PRINCIPAL_SELECT = "id,appId,displayName,appOwnerOrganizationId,servicePrincipalType,passwordCredentials,keyCredentials"
CAPABILITY, PURPOSE = "inventory", "issuer_inventory"
CODES = {"incomplete": "ENTRA_CREDENTIAL_LISTING_INCOMPLETE", "record": "ENTRA_INVALID_RESPONSE",
         "cursor": "ENTRA_INVALID_CURSOR", "resume": "ENTRA_INVALID_CURSOR", "clock": "ENTRA_INVALID_RESPONSE"}
reader, link_valid, fetch = collection.reader, collection.link_valid, collection.fetch
_KINDS = ("application", "servicePrincipal")
_FACTS = {"display_name", "app_id", "app_name", "created_at", "expires_at", "secret_hint", "thumbprint",
          "key_type", "usage", "owner_tenant", "principal_type"}


def guid(value):
    """Graph GUID 대소문자는 Entra 신원을 만들 때 한 번 정규화한다."""
    if not isinstance(value, str) or not GUID.fullmatch(value.lower()):
        raise ValueError("ENTRA_INVALID_RESPONSE")
    return value.lower()


def identity(spec, kind, object_id):
    """같은 테넌트의 목록과 감사가 같은 저장 신원을 사용한다."""
    return EntityIdentity(provider="entra", origin=spec.origin, tenant=spec.tenant, tenant_confirmed=True,
                          kind=kind, object_id=object_id)


def credential_identity(spec, resource_type, resource_id, credential_type, key_id):
    """앱/서비스 주체와 비밀/인증서 종류까지 구분한 키 신원."""
    if resource_type not in _KINDS or credential_type not in {"password", "key"}:
        raise ValueError("ENTRA_INVALID_RESPONSE")
    return identity(spec, "credential" if credential_type == "password" else "public_key",
                    f"{resource_type}:{guid(resource_id)}:{credential_type}:{guid(key_id)}")


def credential_valid(item):
    """저장 직전에도 신원의 네 부분과 종류를 대조한다."""
    try:
        resource, object_id, kind, key = item.object_id.split(":")
        return (resource in _KINDS and kind in {"password", "key"} and guid(object_id) == object_id
                and guid(key) == key and item.kind == ("credential" if kind == "password" else "public_key"))
    except (ValueError, AttributeError):
        return False


def facts(values):
    """선택한 스칼라 문자열만 남긴다. 원본 JSON과 자유 중첩 필드는 저장하지 않는다."""
    out = []
    for name, value in values.items():
        if value is None:
            continue
        if not isinstance(value, str):
            raise TypeError("ENTRA_INVALID_RESPONSE")
        out.append(MetadataFact(name=name, state="PRESENT", value=value))
    return out


def facts_valid(items, allowed):
    """사실 이름·중복·중첩·스칼라의 최소 저장 경계."""
    return len({f.name for f in items}) == len(items) and all(
        f.name in allowed and f.state == "PRESENT" and isinstance(f.value, str) and not f.children and f.reason is None
        for f in items)


def validate_spec(spec):
    """독립 키 목록 수집 설정 검사."""
    collection.validate_spec(spec, CAPABILITY)
    if spec.max_records < 2:
        raise ValueError("ENTRA_PURPOSE_INVALID")


def operations(spec, stamp):
    """두 목록은 서로 다른 경로·고정 select·페이지 크기를 사용한다."""
    return [(OPERATIONS[0], "/v1.0/applications", urlencode({"$select": APPLICATION_SELECT, "$top": 999}), "entra_application_credentials"),
            (OPERATIONS[1], "/v1.0/servicePrincipals", urlencode({"$select": SERVICE_PRINCIPAL_SELECT, "$top": 100}), "entra_service_principal_credentials")]


def window_start(spec, stamp):
    """목록 수집은 감사 조회 기간을 가지지 않는다."""
    return


def _credential(spec, row, credential, kind, operation, stamp):
    if not isinstance(credential, dict):
        raise TypeError("ENTRA_INVALID_RESPONSE")
    if credential.get("secretText") not in (None, "") or credential.get("key") not in (None, ""):
        raise ValueError("ENTRA_VALUE_IN_RESPONSE")
    resource = _KINDS[OPERATIONS.index(operation)]
    values = {"display_name": credential.get("displayName"), "app_id": guid(row.get("appId")), "app_name": row.get("displayName")}
    for source, target in (("startDateTime", "created_at"), ("endDateTime", "expires_at")):
        if credential.get(source) is not None:
            value = utc_text(credential[source])
            if value is None:
                raise ValueError("ENTRA_INVALID_RESPONSE")
            values[target] = value
    if kind == "password":
        hint = credential.get("hint")
        if hint is not None and (not isinstance(hint, str) or len(hint) > 3):
            raise ValueError("ENTRA_INVALID_RESPONSE")
        values["secret_hint"] = hint
    else:
        values.update(thumbprint=credential.get("customKeyIdentifier"), key_type=credential.get("type"), usage=credential.get("usage"))
    if resource == "servicePrincipal":
        values.update(owner_tenant=guid(row["appOwnerOrganizationId"]) if row.get("appOwnerOrganizationId") else None,
                      principal_type=row.get("servicePrincipalType"))
    expired = values.get("expires_at") and datetime.fromisoformat(values["expires_at"]) <= datetime.fromisoformat(stamp)
    return EntityObservation(scope=spec.scopes[0], purpose=PURPOSE,
        identity=credential_identity(spec, resource, row.get("id"), kind, credential.get("keyId")),
        provenance=collection.provenance(operation, operations(spec, stamp)[OPERATIONS.index(operation)][1], CONTRACT_VERSION, stamp),
        facts=facts(values), normalized_state="EXPIRED" if expired else "ACTIVE", state_basis="PROVIDER_REPORTED")


def project(spec, row, operation, stamp):
    """행 안에서 거절된 자격만 제외하고 다른 자격의 메타데이터는 보존한다."""
    records, reasons = [], []
    if not isinstance(row, dict):
        return records, ["ENTRA_INVALID_RESPONSE"]
    for field, kind in (("passwordCredentials", "password"), ("keyCredentials", "key")):
        entries = row.get(field, [])
        if not isinstance(entries, list):
            reasons.append("ENTRA_INVALID_RESPONSE")
            continue
        for entry in entries:
            try:
                records.append(_credential(spec, row, entry, kind, operation, stamp))
            except (ValueError, TypeError, OverflowError) as exc:
                reasons.append("ENTRA_VALUE_IN_RESPONSE" if str(exc) == "ENTRA_VALUE_IN_RESPONSE" else "ENTRA_INVALID_RESPONSE")
    return records, reasons


def record_key(item):
    """목록 객체의 중복 여부는 전체 신원으로 정한다."""
    return item.identity.object_id


def common_valid(spec, item, module):
    """원천·고정 출처·사실 외의 부가 데이터가 없는지 검사한다."""
    p = item.provenance
    ops = module.operations(spec, p.observed_at)
    expected = next((op for op in ops if op[0] == p.operation), None)
    return (in_metadata_scope(spec, item) and item.purpose == module.PURPOSE and not item.omissions
            and expected is not None and p.resource_id == expected[1] and p.contract_version == module.CONTRACT_VERSION
            and p.source_commit is None and p.provider_generated_at is None)


def report_valid(spec, item, module):
    """보고서가 실제 수집 모드와 출처에 속하는지 검사한다."""
    expected = next(op for op in module.operations(spec, item.provenance.observed_at) if op[0] == item.provenance.operation)
    return (not item.facts and not item.field_catalog and item.value_access == "NOT_REQUESTED" and item.value_contract is None
            and item.report_type == expected[3] and item.collection_mode == module.CAPABILITY
            and item.native_schema_version == "v1.0" and item.shape == "array" and item.saved_records <= item.received_records
            and item.window_start == module.window_start(spec, item.provenance.observed_at)
            and item.window_end == (item.provenance.observed_at if module.CAPABILITY == "audit" else None)
            and (not item.proves_completeness or item.status == "COMPLETE" and not item.reasons))


def validate_record(spec, item):
    """인증서 본문·비밀 값·미승인 사실이 저장 경계를 지나지 못하게 한다."""
    try:
        validate_spec(spec)
        if not common_valid(spec, item, sys.modules[__name__]):
            return False
        if item.record_type == "operation_report":
            return report_valid(spec, item, sys.modules[__name__])
        if item.record_type != "entity_observation" or not credential_valid(item.identity):
            return False
        resource = _KINDS[OPERATIONS.index(item.provenance.operation)]
        values = {f.name: f.value for f in item.facts}
        permitted = _FACTS - ({"key_type", "usage", "thumbprint"} if item.identity.kind == "credential" else {"secret_hint"})
        if resource == "application":
            permitted -= {"owner_tenant", "principal_type"}
        if (not item.identity.object_id.startswith(resource + ":") or not facts_valid(item.facts, permitted)
                or item.value_match is not None or item.permissions or item.effective_at is not None
                or item.provider_state != "UNKNOWN" or item.state_basis != "PROVIDER_REPORTED"
                or guid(values.get("app_id")) != values["app_id"] or len(values.get("secret_hint", "")) > 3):
            return False
        if any(utc_text(values[name]) != values[name] for name in ("created_at", "expires_at") if name in values):
            return False
        expired = values.get("expires_at") and datetime.fromisoformat(values["expires_at"]) <= datetime.fromisoformat(item.provenance.observed_at)
        return item.normalized_state == ("EXPIRED" if expired else "ACTIVE")
    except (ValueError, TypeError, AttributeError, KeyError):
        return False


def report(spec, operation, state, status):
    """호출 하나의 보고서."""
    return collection.report(spec, sys.modules[__name__], operation, state, status)


def collect_pages(spec, **kwargs):
    """페이지 단위 수집 진입점."""
    yield from collector.collect_operations(spec, sys.modules[__name__], **kwargs)
