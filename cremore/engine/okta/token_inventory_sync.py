"""Okta 활성 API 토큰의 공개 메타데이터 수집. 값과 사람 프로필은 저장하지 않는다."""

import re
from copy import deepcopy
from datetime import UTC, datetime

from cremore.config import OKTA_DIRECTORY_PAGE_SIZE
from cremore.engine.coverage.coverage_model import digest
from cremore.engine.coverage.metadata_model import (
    RECORD_ADAPTER,
    EntityIdentity,
    EntityObservation,
    MetadataConnectionSpec,
    MetadataFact,
    MetadataPage,
    MetadataProvenance,
    OperationReport,
    RecordQuality,
    checkpoint_json,
    in_metadata_scope,
)
from cremore.engine.identity.idp_collector_sync import Pacer, ReadError, utc_text
from cremore.engine.okta import service_app_engine as service_app
from cremore.utils.http_client import create_client

SCOPE = "okta.apiTokens.read"
PATH = "/api/v1/api-tokens"
OPERATION = "okta.api_tokens"
CONTRACT_VERSION = "okta-api-tokens-v1"
FACTS = {"created": "created_at", "expiresAt": "expires_at", "lastUpdated": "updated_at", "userId": "owner_id"}

# 수집 계약(descriptor): 메타데이터 수집 등록(cremore.engine.coverage.provider_registry_engine)이 읽는다
DESCRIPTOR = {
    "provider": "okta",
    "label": "Okta",
    "purpose": ["issuer_inventory", "usage"],
    "editions": ["cloud"],
    "origins": [],
    "origin_hint": "https://example.okta.com",
    "tenant": "origin_host",
    "auth_types": ["private_key_jwt"],
    "auth_secret_roles": {"private_key_jwt": ["client_id", "private_key"]},
    "scope_kinds": ["organization"],
    "capabilities": ["inventory", "audit"],
    "modes": ["inventory"],
    "options": ["page_size", "include_audit_events", "audit_lookback_days"],
    "defaults": {"options": {"page_size": OKTA_DIRECTORY_PAGE_SIZE}},
    "required_permissions": ["okta.apiTokens.read (inventory)", "okta.logs.read (audit)"],
    "native_export": False,
    "compare": False,
    "recollect": False,
    "limitations": ["SERVICE_APP_WITH_PRIVATE_KEY_JWT_AND_ONE_READ_SCOPE_PER_COLLECTION"],
}


def validate_spec(spec):
    """같은 조직의 읽기 전용 서비스 앱을 사용하며 사람 수집과 섞지 않는다."""
    service_app.validate_spec(spec)
    if spec.provider != "okta" or set(spec.capabilities) != {"inventory"}:
        raise ValueError("OKTA_TOKEN_INVENTORY_CAPABILITY_REQUIRED")
    options = spec.options
    if (options.include_audit_events or options.page_size > 200 or options.include_values or options.include_actions or options.locations or options.include_deleted
            or options.include_provider_hashes or options.keep_profiles or spec.principal_pin is not None
            or options.audit_created_after is not None):
        raise ValueError("OKTA_TOKEN_INVENTORY_OPTION_NOT_SUPPORTED")


def _state(spec, checkpoint, stamp):
    expected = {"version": 1, "spec": digest(spec.model_dump()), "stamp": stamp, "offset": 0,
                "requests": 0, "pages": 0, "retries": 0, "snapshot": None, "total": None,
                "received": 0, "status": None, "reasons": []}
    if not checkpoint:
        return expected
    state = checkpoint_json(deepcopy(checkpoint))
    if (set(state) != set(expected) or state["version"] != 1 or isinstance(state["version"], bool)
            or state["spec"] != expected["spec"] or not isinstance(state["stamp"], str)
            or utc_text(state["stamp"]) is None
            or state["status"] not in (None, "COMPLETE", "PARTIAL", "FAILED")
            or not isinstance(state["reasons"], list)
            or not all(isinstance(code, str) and re.fullmatch(r"[A-Z][A-Z0-9_]{0,95}", code) for code in state["reasons"])):
        raise ValueError("OKTA_TOKEN_CHECKPOINT_MISMATCH")
    for field in ("offset", "requests", "pages", "retries", "received"):
        if type(state[field]) is not int or not 0 <= state[field] <= max(spec.max_records, spec.max_requests, spec.max_pages):
            raise ValueError("OKTA_TOKEN_CHECKPOINT_MISMATCH")
    if state["total"] is not None and (type(state["total"]) is not int or not state["offset"] <= state["total"] < spec.max_records):
        raise ValueError("OKTA_TOKEN_CHECKPOINT_MISMATCH")
    if state["snapshot"] is not None and not re.fullmatch(r"[a-f0-9]{64}", str(state["snapshot"])):
        raise ValueError("OKTA_TOKEN_CHECKPOINT_MISMATCH")
    if state["offset"] > state["received"] or state["offset"] and (state["snapshot"] is None or state["total"] is None):
        raise ValueError("OKTA_TOKEN_CHECKPOINT_MISMATCH")
    if state["status"] == "COMPLETE" and (state["total"] != state["offset"] or state["snapshot"] is None or state["reasons"]):
        raise ValueError("OKTA_TOKEN_CHECKPOINT_MISMATCH")
    return state


def _record(spec, row, stamp):
    if not isinstance(row, dict) or not isinstance(row.get("id"), str) or not service_app.USER_ID.fullmatch(row["id"]):
        raise ValueError("OKTA_TOKEN_INVALID_RECORD")
    facts, created = [], None
    for source, target in FACTS.items():
        value = row.get(source)
        if value is None:
            continue
        if source == "userId":
            if not isinstance(value, str) or not service_app.USER_ID.fullmatch(value):
                raise ValueError("OKTA_TOKEN_INVALID_RECORD")
        else:
            if not isinstance(value, str):
                raise ValueError("OKTA_TOKEN_INVALID_RECORD")
            value = utc_text(value)
            if value is None:
                raise ValueError("OKTA_TOKEN_INVALID_RECORD")
            if source == "created":
                created = value
        facts.append(MetadataFact(name=target, state="PRESENT", value=value))
    return EntityObservation(scope=spec.scopes[0], purpose="issuer_inventory",
        identity=EntityIdentity(provider="okta", origin=spec.origin, tenant=spec.tenant,
            tenant_confirmed=spec.tenant_confirmed, kind="credential", object_id=row["id"]),
        provenance=MetadataProvenance(operation=OPERATION, observed_at=stamp, resource_id=PATH,
            provider_generated_at=created, contract_version=CONTRACT_VERSION),
        facts=facts, provider_state="ACTIVE", normalized_state="ACTIVE", state_basis="PROVIDER_REPORTED")


def _report(spec, state, status):
    return OperationReport(scope=spec.scopes[0], purpose="issuer_inventory",
        provenance=MetadataProvenance(operation=OPERATION, observed_at=state["stamp"], resource_id=PATH,
                                     contract_version=CONTRACT_VERSION),
        status=status, reasons=state["reasons"], pages=state["pages"], received_records=state["received"],
        saved_records=state["offset"], proves_completeness=status == "COMPLETE" and not state["reasons"],
        record_quality=RecordQuality(records=state["received"], identified=state["offset"]),
        shape="array", native_schema_version=service_app.API_VERSION, report_type="okta_api_tokens", collection_mode="inventory")


def _finish(spec, state, reason=None):
    if reason:
        state["reasons"] = sorted(set(state["reasons"]) | {reason})
    state["status"] = "COMPLETE" if not state["reasons"] else "PARTIAL" if state["offset"] else "FAILED"
    return MetadataPage(records=[_report(spec, state, state["status"])], checkpoint=deepcopy(state),
                        status=state["status"], reasons=state["reasons"])


def validate_record(spec, item):
    """원천 범위·화이트리스트·값 없는 계약을 저장 직전에 다시 확인한다."""
    try:
        validate_spec(spec)
        p = item.provenance
        if (not in_metadata_scope(spec, item) or item.purpose != "issuer_inventory" or item.omissions
                or p.operation != OPERATION or p.contract_version != CONTRACT_VERSION
                or p.resource_id != PATH or p.source_commit is not None):
            return False
        if item.record_type == "operation_report":
            return (not item.facts and item.report_type == "okta_api_tokens" and item.collection_mode == "inventory"
                    and item.native_schema_version == service_app.API_VERSION and item.shape == "array"
                    and item.value_access == "NOT_REQUESTED" and item.value_contract is None
                    and item.saved_records <= item.received_records
                    and (not item.proves_completeness or item.status == "COMPLETE" and not item.reasons))
        if item.record_type != "entity_observation":
            return False
        if (item.identity.kind != "credential" or not service_app.USER_ID.fullmatch(item.identity.object_id)
                or item.value_match or item.permissions
                or item.effective_at or item.provider_state != "ACTIVE" or item.normalized_state != "ACTIVE"
                or item.state_basis != "PROVIDER_REPORTED"):
            return False
        values = {fact.name: fact.value for fact in item.facts}
        return (values.get("created_at") == p.provider_generated_at and all(
            f.name in FACTS.values() and f.state == "PRESENT" and not f.children and f.reason is None
            and isinstance(f.value, str) and (bool(service_app.USER_ID.fullmatch(f.value)) if f.name == "owner_id"
                                             else utc_text(f.value) == f.value) for f in item.facts))
    except (ValueError, TypeError, AttributeError):
        return False


def validate_machine_record(spec, item):
    """
    기계가 제출한 기록은 언제나 거절: 작업자가 Okta 응답으로 만든 것인지 작업자 밖에서는 증명할 수 없다

    Args:
        spec: 수집 설정
        item: 제출된 기록

    Returns:
        bool: 항상 False
    """
    return False


def collect_pages(spec, *, secrets, checkpoint, check, read_records=None, client=None, now=None, sleep=None):
    """공식 API의 메타데이터 배열을 읽어 분할 저장하며 재시작은 같은 snapshot만 이어 간다."""
    if not isinstance(spec, MetadataConnectionSpec):
        spec = MetadataConnectionSpec.model_validate(spec)
    validate_spec(spec)
    stamp = utc_text((now() if callable(now) else now or datetime.now(UTC)).isoformat())
    if stamp is None:
        raise ValueError("OKTA_TOKEN_CLOCK_INVALID")
    state = _state(spec, checkpoint or {}, stamp)
    if checkpoint and read_records is None:
        raise ValueError("OKTA_TOKEN_RECORD_REPLAY_REQUIRED")
    previous = []
    for raw in read_records() if read_records else ():
        item = RECORD_ADAPTER.validate_python(raw)
        if not validate_record(spec, item):
            raise ValueError("OKTA_TOKEN_REPLAY_RECORD_REJECTED")
        previous.append(item)
        if len(previous) > spec.max_records:
            raise ValueError("OKTA_TOKEN_REPLAY_COUNT_MISMATCH")
    if len(previous) != state["offset"] + int(state["status"] is not None):
        raise ValueError("OKTA_TOKEN_REPLAY_COUNT_MISMATCH")
    if state["status"] is not None:
        if (not previous or previous[-1].model_dump(mode="json") != _report(spec, state, state["status"]).model_dump(mode="json")
                or state["status"] == "COMPLETE" and digest([r.model_dump(mode="json") for r in previous[:-1]]) != state["snapshot"]):
            raise ValueError("OKTA_TOKEN_REPLAY_PROGRESS_MISMATCH")
        yield MetadataPage(checkpoint=state, status=state["status"], reasons=state["reasons"])
        return
    if state["pages"] >= spec.max_pages:
        yield _finish(spec, state, "PAGE_BUDGET_EXCEEDED")
        return
    own_client = client is None
    if own_client:
        client = create_client(timeout=spec.options.timeout_seconds, follow_redirects=False)
    pacer = Pacer(spec, check, requests=state["requests"], **({"sleep": sleep} if sleep else {}))
    reader = service_app.Reader(spec, dict(secrets), client, pacer, SCOPE)
    try:
        check()
        try:
            raw_rows, cursor = reader._list(PATH, {}, max_rows=spec.max_records)
        except ReadError as exc:
            state["requests"] = pacer.requests
            if exc.retryable and state["retries"] < min(spec.options.max_retries, spec.options.max_consecutive_rate_limits):
                state["retries"] += 1
                yield MetadataPage(checkpoint=state, status="WAITING", reasons=[exc.code], retry_after_seconds=exc.retry_after)
            else:
                yield _finish(spec, state, exc.code)
            return
        state["requests"], state["pages"], state["received"], state["retries"] = (
            pacer.requests, state["pages"] + 1, max(state["received"], len(raw_rows)), 0)
        records, known = [], set()
        for index, raw in enumerate(raw_rows):
            if index % spec.options.page_size == 0:
                check()
            try:
                item = _record(spec, raw, state["stamp"])
            except (ValueError, TypeError, AttributeError, KeyError, OverflowError):
                state["reasons"] = sorted(set(state["reasons"]) | {"OKTA_TOKEN_INVALID_RECORD"})
                continue
            if item.identity.object_id in known:
                state["reasons"] = sorted(set(state["reasons"]) | {"OKTA_TOKEN_DUPLICATE_RECORD"})
                continue
            known.add(item.identity.object_id)
            records.append(item)
        records.sort(key=lambda item: item.identity.object_id)
        snapshot = digest([record.model_dump(mode="json") for record in records])
        if state["snapshot"] is not None and snapshot != state["snapshot"]:
            yield _finish(spec, state, "OKTA_TOKEN_SNAPSHOT_CHANGED")
            return
        if cursor:
            state["reasons"] = sorted(set(state["reasons"]) | {"OKTA_TOKEN_LISTING_INCOMPLETE"})
        if len(records) + 1 > spec.max_records:
            yield _finish(spec, state, "RECORD_BUDGET_EXCEEDED")
            return
        if [item.model_dump(mode="json") for item in previous] != [item.model_dump(mode="json") for item in records[:state["offset"]]]:
            raise ValueError("OKTA_TOKEN_REPLAY_RECORD_MISMATCH")
        state["snapshot"], state["total"] = snapshot, len(records)
        while state["offset"] < len(records):
            check()
            batch = records[state["offset"]:state["offset"] + spec.options.page_size]
            if not all(validate_record(spec, item) for item in batch):
                raise ValueError("OKTA_TOKEN_RECORD_REJECTED")
            state["offset"] += len(batch)
            yield MetadataPage(records=batch, checkpoint=deepcopy(state))
        check()
        yield _finish(spec, state)
    finally:
        reader.close()
        if own_client:
            client.close()
