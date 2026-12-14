"""Entra 비밀·인증서 변경 감사의 최소 투영. 실패한 행위는 생성·폐기 관계가 아니다."""

import json
import re
import sys
from datetime import datetime, timedelta
from urllib.parse import urlencode

from cremore.engine.coverage.metadata_model import MetadataRelation, ProviderEvent
from cremore.engine.entra import app_credential_sync as credentials
from cremore.engine.entra import collection_engine as collection
from cremore.engine.identity import idp_collector_sync as collector
from cremore.engine.identity.idp_collector_sync import utc_text

OPERATION = "entra.directory_audits"
CONTRACT_VERSION = "entra-directory-audits-v1"
PATH = "/v1.0/auditLogs/directoryAudits"
AUDIT_DAYS_MAX = 30
ACTIVITIES = ("Add service principal credentials", "Remove service principal credentials",
              "Update application - Certificates and secrets management")
CAPABILITY, PURPOSE = "audit", "usage"
CODES = {"incomplete": "ENTRA_AUDIT_LISTING_INCOMPLETE", "record": "ENTRA_INVALID_RESPONSE",
         "cursor": "ENTRA_INVALID_CURSOR", "resume": "ENTRA_INVALID_CURSOR", "clock": "ENTRA_INVALID_RESPONSE",
         "unsupported": {"ENTRA_AUDIT_PREMIUM_REQUIRED"}}
reader, link_valid, fetch = collection.reader, collection.link_valid, collection.fetch
_TYPES = {"Application": "application", "ServicePrincipal": "servicePrincipal"}
_KEY_TYPES = {"Password": "password", "AsymmetricX509Cert": "key"}
_DESCRIPTION = re.compile(r"^\[?KeyIdentifier=([0-9a-fA-F-]{36}),KeyType=(Password|AsymmetricX509Cert),KeyUsage=[^,\r\n]*,DisplayName=[^\r\n]*\]$")
_FACTS = {"result", "actor_name", "app_name", "target_object_id", "target_type"}


def validate_spec(spec):
    """감사 능력 하나와 허용한 조회 옵션만 받는다. 조회 기간은 보존 상한(30일) 안이어야 한다."""
    collection.validate_spec(spec, CAPABILITY)
    if not spec.options.include_audit_events:
        raise ValueError("ENTRA_PURPOSE_INVALID")
    if (spec.options.audit_lookback_days or 7) > AUDIT_DAYS_MAX:
        raise ValueError("ENTRA_AUDIT_WINDOW_TOO_OLD")


def window_start(spec, stamp):
    """실행 내내 고정되는 조회 시작 시각."""
    return (datetime.fromisoformat(stamp) - timedelta(days=spec.options.audit_lookback_days or 7)).isoformat()


def operations(spec, stamp):
    """이벤트 이름은 응답에서 고르며 기간 양끝은 재시도에도 고정한다."""
    query = {"$filter": f"category eq 'ApplicationManagement' and activityDateTime ge {collector.query_time(window_start(spec, stamp))}"
                        f" and activityDateTime le {collector.query_time(stamp)}",
             "$orderby": "activityDateTime asc"}
    return [(OPERATION, PATH, urlencode(query), "entra_directory_audits")]


def _descriptions(value):
    """Sentinel 공식 규칙의 JSON 문자열 배열 형식만 읽는다. 실테넌트 변형은 별도 확인이 필요하다."""
    # 한계: Microsoft Graph는 KeyDescription 내부 문법을 계약하지 않는다. 모르는 형식은 정확 관계로 만들지 않는다.
    if not isinstance(value, str):
        raise TypeError("ENTRA_INVALID_RESPONSE")
    decoded = json.loads(value)
    if not isinstance(decoded, list):
        raise TypeError("ENTRA_INVALID_RESPONSE")
    keys = {}
    for description in decoded:
        match = _DESCRIPTION.fullmatch(description) if isinstance(description, str) else None
        if not match:
            raise ValueError("ENTRA_INVALID_RESPONSE")
        key, kind = credentials.guid(match[1]), _KEY_TYPES[match[2]]
        if key in keys and keys[key] != kind:
            raise ValueError("ENTRA_INVALID_RESPONSE")
        keys[key] = kind
    return keys


def _changes(spec, target):
    changes = {}
    properties = target.get("modifiedProperties")
    if target.get("type") not in _TYPES or not isinstance(properties, list):
        return []
    try:
        object_id = credentials.guid(target.get("id"))
        for prop in properties:
            if not isinstance(prop, dict) or prop.get("displayName") != "KeyDescription":
                continue
            before, after = _descriptions(prop.get("oldValue")), _descriptions(prop.get("newValue"))
            # 표시 이름·usage만 바뀌면 같은 keyId이므로 새 발급/폐기로 보지 않는다.
            for key in after.keys() - before.keys():
                changes[(key, "created_by")] = after[key]
            for key in before.keys() - after.keys():
                changes[(key, "revoked_by")] = before[key]
        if any((key, "created_by") in changes and (key, "revoked_by") in changes for key, _ in changes):
            return []
        return [(credentials.credential_identity(spec, _TYPES[target["type"]], object_id, kind, key), relation)
                for (key, relation), kind in sorted(changes.items())]
    except (ValueError, TypeError, RecursionError):
        return []


def _actor(spec, row):
    initiator = row.get("initiatedBy") or {}
    if not isinstance(initiator, dict):
        raise TypeError("ENTRA_INVALID_RESPONSE")
    user, app = initiator.get("user") or {}, initiator.get("app") or {}
    if not isinstance(user, dict) or not isinstance(app, dict):
        raise TypeError("ENTRA_INVALID_RESPONSE")
    if user.get("userPrincipalName"):
        value, name = user["userPrincipalName"], user.get("displayName")
    elif app.get("appId"):
        value, name = credentials.guid(app["appId"]), app.get("displayName")
    else:
        return None, None
    return credentials.identity(spec, "principal", value), name


def project(spec, row, operation, stamp):
    """정한 활동만 이벤트로 남기고 성공한 변경의 정확한 키 ID만 관계로 만든다."""
    if not isinstance(row, dict):
        return [], ["ENTRA_INVALID_RESPONSE"]
    activity = row.get("activityDisplayName")
    activity = activity.strip().replace("–", "-") if isinstance(activity, str) else ""
    if activity not in ACTIVITIES or row.get("category") != "ApplicationManagement":
        return [], []
    try:
        occurred = utc_text(row.get("activityDateTime"))
        if occurred is None or not datetime.fromisoformat(window_start(spec, stamp)) <= datetime.fromisoformat(occurred) <= datetime.fromisoformat(stamp):
            raise ValueError("ENTRA_INVALID_RESPONSE")
        subject, name = _actor(spec, row)
        targets = row.get("targetResources")
        if not isinstance(targets, list):
            raise TypeError("ENTRA_INVALID_RESPONSE")
        provenance = collection.provenance(OPERATION, PATH, CONTRACT_VERSION, stamp)
        records = []
        for target in targets or [{}]:
            if not isinstance(target, dict):
                raise TypeError("ENTRA_INVALID_RESPONSE")
            changes = _changes(spec, target)
            values = {"result": row.get("result"), "actor_name": name, "app_name": target.get("displayName")}
            if not changes:
                values.update(target_object_id=target.get("id"), target_type=target.get("type"))
            for key, relation in changes or [(None, None)]:
                event = ProviderEvent(scope=spec.scopes[0], purpose=PURPOSE, provenance=provenance,
                    event_id=row.get("id"), event_type=activity, occurred_at=occurred, subject=subject, target=key,
                    match_basis="AUDIT_REFERENCE" if key else "UNKNOWN", confidence="EXACT" if key else "UNKNOWN",
                    facts=credentials.facts(values))
                records.append(event)
                if key is not None and subject is not None and row.get("result") == "success":
                    records.append(MetadataRelation(scope=spec.scopes[0], purpose=PURPOSE, provenance=provenance,
                        subject=key, target=subject, relation=relation, match_basis="AUDIT_REFERENCE", confidence="EXACT",
                        window_start=occurred, window_end=occurred,
                        facts=credentials.facts({"event_id": event.event_id, "result": "success"})))
        return records, []
    except (ValueError, TypeError, OverflowError, AttributeError):
        return [], ["ENTRA_INVALID_RESPONSE"]


def record_key(item):
    """다중 대상 이벤트의 각 키와 관계를 보존하면서 같은 페이지 중복은 거절한다."""
    if item.record_type == "provider_event":
        values = {f.name: f.value for f in item.facts}
        return (item.record_type, item.event_id, item.target.object_id if item.target else values.get("target_object_id"))
    values = {f.name: f.value for f in item.facts}
    return (item.record_type, values.get("event_id"), item.subject.object_id, item.target.object_id, item.relation)


def validate_record(spec, item):
    """IP·원본 properties·실패한 사건의 관계가 저장되지 않도록 다시 검사한다."""
    try:
        validate_spec(spec)
        if not credentials.common_valid(spec, item, sys.modules[__name__]):
            return False
        if item.record_type == "operation_report":
            return credentials.report_valid(spec, item, sys.modules[__name__])
        if item.record_type == "provider_event":
            return (item.event_type in ACTIVITIES and item.value_match is None
                    and (item.subject is None or item.subject.kind == "principal")
                    and credentials.facts_valid(item.facts, _FACTS)
                    and datetime.fromisoformat(window_start(spec, item.provenance.observed_at)) <= datetime.fromisoformat(item.occurred_at) <= datetime.fromisoformat(item.provenance.observed_at)
                    and ((item.target is None and item.match_basis == item.confidence == "UNKNOWN")
                         or (item.target is not None and credentials.credential_valid(item.target)
                             and item.match_basis == "AUDIT_REFERENCE" and item.confidence == "EXACT")))
        if item.record_type == "relation":
            values = {f.name: f.value for f in item.facts}
            return (item.relation in {"created_by", "revoked_by"} and credentials.credential_valid(item.subject)
                    and item.target.kind == "principal" and item.match_basis == "AUDIT_REFERENCE" and item.confidence == "EXACT"
                    and credentials.facts_valid(item.facts, {"event_id", "result"})
                    and set(values) == {"event_id", "result"} and values["result"] == "success" and bool(values["event_id"])
                    and item.window_start is not None and item.window_start == item.window_end
                    and datetime.fromisoformat(window_start(spec, item.provenance.observed_at)) <= datetime.fromisoformat(item.window_start) <= datetime.fromisoformat(item.provenance.observed_at))
        return False
    except (ValueError, TypeError, AttributeError, KeyError):
        return False


def report(spec, operation, state, status):
    """호출 하나의 보고서. 라이선스 거절이면 상태 UNSUPPORTED."""
    return collection.report(spec, sys.modules[__name__], operation, state, status)


def collect_pages(spec, **kwargs):
    """감사 로그를 읽는다. 라이선스 거절(ENTRA_AUDIT_PREMIUM_REQUIRED)은 이 수집만 UNSUPPORTED로 보고한다."""
    yield from collector.collect_operations(spec, sys.modules[__name__], **kwargs)
