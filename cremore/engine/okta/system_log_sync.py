"""기간을 정해 Okta API 토큰 이벤트를 읽고 허용한 메타데이터만 남긴다(쪽 넘김·재시도·재개는 collect_operations)."""

import sys
import uuid
from datetime import datetime, timedelta

from cremore.engine.coverage.metadata_model import (
    EntityIdentity,
    MetadataFact,
    MetadataProvenance,
    MetadataRelation,
    OperationReport,
    ProviderEvent,
    RecordQuality,
    in_metadata_scope,
)
from cremore.engine.identity import idp_collector_sync as collector
from cremore.engine.identity.idp_collector_sync import ReadError, utc_text
from cremore.engine.okta import service_app_engine as service_app

SCOPE = "okta.logs.read"
PATH = "/api/v1/logs"
OPERATION = "okta.system_log"
CONTRACT_VERSION = "okta-system-log-v1"
EVENT_TYPES = ("system.api_token.create", "system.api_token.revoke", "system.api_token.enable", "system.api_token.update")
LOG_DAYS_MAX = 90
FILTER = " or ".join(f'eventType eq "{kind}"' for kind in EVENT_TYPES)
# 한계: API 토큰을 가리키는 target[].type 값은 공식 문서·예제에서 펼쳐 확인하지 못한 추정이다(시험 조직 확인 대기).
# 틀리면 대상이 비고(UNKNOWN) 관계를 만들지 않을 뿐, 다른 객체에 잇지는 않는다
TOKEN_TARGET_TYPE = "Token"
CODES = {"incomplete": "OKTA_LOG_LISTING_INCOMPLETE", "record": "OKTA_LOG_INVALID_EVENT", "cursor": "OKTA_INVALID_CURSOR",
         "resume": "OKTA_LOG_CHECKPOINT_MISMATCH", "clock": "OKTA_LOG_CLOCK_INVALID", "retry": "OKTA_RETRY_LIMIT"}
_RELATIONS = {"system.api_token.create": "created_by", "system.api_token.revoke": "revoked_by"}


def validate_spec(spec):
    """감사 단독 능력과 1~90일 조회 기간, 값 없는 수집 옵션을 검사한다."""
    service_app.validate_spec(spec)
    if spec.provider != "okta" or set(spec.capabilities) != {"audit"}:
        raise ValueError("OKTA_CAPABILITY_UNSUPPORTED")
    options = spec.options
    if (not options.include_audit_events or options.include_values or options.include_actions or options.locations
            or options.include_deleted or options.include_provider_hashes or options.keep_profiles
            or options.audit_created_after is not None or spec.principal_pin is not None):
        raise ValueError("OKTA_SYSTEM_LOG_OPTION_NOT_SUPPORTED")
    if (options.audit_lookback_days or 7) > LOG_DAYS_MAX:
        raise ValueError("OKTA_LOG_WINDOW_TOO_OLD")


def window_start(spec, stamp):
    """실행 내내 고정되는 조회 시작 시각."""
    return (datetime.fromisoformat(stamp) - timedelta(days=spec.options.audit_lookback_days or 7)).isoformat()


def operations(spec, stamp):
    """호출은 하나: 기간을 정한 System Log 조회(다음 쪽은 Link 원문)."""
    return [(OPERATION, PATH, {"since": collector.query_time(window_start(spec, stamp)), "until": collector.query_time(stamp),
                               "filter": FILTER, "limit": 1000, "sortOrder": "ASCENDING"}, "okta_api_token_events")]


def reader(spec, secrets, client, pacer):
    """System Log scope로 토큰을 받는 서비스 앱 리더."""
    return service_app.Reader(spec, secrets, client, pacer, SCOPE)


def link_valid(spec, operation, link):
    """저장한 다음 쪽 주소가 같은 조직의 로그 경로인가."""
    try:
        service_app._checked_link(link, spec.origin, PATH)
    except ReadError:
        return False
    return True


def fetch(reader, spec, operation, link):
    """한 쪽의 행과 다음 쪽 주소(Link rel="next" 원문, 없으면 "")."""
    response = reader._get(PATH, None if link else operation[2], link=link or None)
    try:
        rows = response.json()
    except (ValueError, RecursionError):
        raise ReadError("OKTA_INVALID_RESPONSE") from None
    if not isinstance(rows, list) or len(rows) > 1000:
        raise ReadError("OKTA_INVALID_RESPONSE")
    return rows, service_app.next_link(response.headers.get_list("link"), spec.origin, PATH)


def _provenance(stamp, published=None):
    return MetadataProvenance(operation=OPERATION, observed_at=stamp, resource_id=PATH,
                              provider_generated_at=published, contract_version=CONTRACT_VERSION)


def _identity(spec, kind, object_id):
    return EntityIdentity(provider="okta", origin=spec.origin, tenant=spec.tenant, tenant_confirmed=True,
                          kind=kind, object_id=object_id)


def _facts(values):
    out = []
    for name, value in values.items():
        if value is None:
            continue
        if not isinstance(value, str):
            raise TypeError("OKTA_LOG_INVALID_EVENT")
        out.append(MetadataFact(name=name, state="PRESENT", value=value))
    return out


def _facts_valid(items, allowed):
    return len({f.name for f in items}) == len(items) and all(
        f.name in allowed and f.state == "PRESENT" and isinstance(f.value, str) and not f.children and f.reason is None
        for f in items)


def _token(spec, targets):
    """target[] 가운데 토큰 종류·목록 ID 모양이 맞는 것이 정확히 하나일 때만 (토큰 신원, 토큰 이름)."""
    if targets is None:
        return None, None
    if not isinstance(targets, list):
        raise TypeError("OKTA_LOG_INVALID_EVENT")
    found = [t for t in targets if isinstance(t, dict) and t.get("type") == TOKEN_TARGET_TYPE]
    if len(found) != 1 or not isinstance(found[0].get("id"), str) or not service_app.USER_ID.fullmatch(found[0]["id"]):
        return None, None
    name = found[0].get("displayName")
    return _identity(spec, "credential", found[0]["id"]), name if isinstance(name, str) else None


def project(spec, row, operation, stamp):
    """네 이벤트의 식별자·시각·행위자·결과·대상 토큰만 투영한다. 성공한 만들기·지우기만 생성·폐기 관계가 된다.
    transaction.detail.requestApiTokenId(행위에 쓴 토큰)는 대상으로 쓰지 않는다"""
    if not isinstance(row, dict):
        return [], [CODES["record"]]
    if row.get("eventType") not in EVENT_TYPES:
        return [], []
    try:
        event_id = str(uuid.UUID(row["uuid"]))
        published = utc_text(row.get("published"))
        if (published is None or not datetime.fromisoformat(window_start(spec, stamp))
                <= datetime.fromisoformat(published) <= datetime.fromisoformat(stamp)):
            raise ValueError(CODES["record"])
        actor, outcome = row.get("actor") or {}, row.get("outcome") or {}
        if not isinstance(actor, dict) or not isinstance(outcome, dict):
            raise TypeError(CODES["record"])
        actor_id = actor.get("alternateId") or actor.get("id")
        subject = _identity(spec, "principal", actor_id) if actor_id is not None else None
        token, name = _token(spec, row.get("target"))
        provenance = _provenance(stamp, published)
        records = [ProviderEvent(scope=spec.scopes[0], purpose="usage", provenance=provenance, event_id=event_id,
                                 event_type=row["eventType"], occurred_at=published, subject=subject, target=token,
                                 match_basis="PROVIDER_ID" if token else "UNKNOWN", confidence="EXACT" if token else "UNKNOWN",
                                 facts=_facts({"outcome": outcome.get("result"), "actor_name": actor.get("displayName"),
                                               "token_name": name}))]
        relation = _RELATIONS.get(row["eventType"])
        if relation and token is not None and subject is not None and outcome.get("result") == "SUCCESS":
            records.append(MetadataRelation(scope=spec.scopes[0], purpose="usage", provenance=provenance, subject=token,
                                            target=subject, relation=relation, match_basis="AUDIT_REFERENCE",
                                            confidence="EXACT", window_start=published, window_end=published,
                                            facts=_facts({"event_id": event_id})))
        return records, []
    except (ValueError, TypeError, AttributeError, KeyError, OverflowError):
        return [], [CODES["record"]]


def record_key(item):
    """같은 실행 안의 중복 판정: 이벤트는 uuid, 관계는 (uuid, 관계)."""
    if item.record_type == "relation":
        return ("relation", next(f.value for f in item.facts if f.name == "event_id"), item.relation)
    return (item.record_type, item.event_id)


def report(spec, operation, state, status):
    """조회 기간과 읽은 범위의 보고."""
    return OperationReport(scope=spec.scopes[0], purpose="usage", provenance=_provenance(state["stamp"]),
        status=status, reasons=state["reasons"], pages=state["op_pages"], received_records=state["received"],
        saved_records=state["saved"], proves_completeness=status == "COMPLETE" and not state["reasons"],
        record_quality=RecordQuality(records=state["received"], identified=state["saved"]), shape="array",
        native_schema_version=service_app.API_VERSION, report_type=operation[3], collection_mode="audit",
        window_start=window_start(spec, state["stamp"]), window_end=state["stamp"])


def validate_record(spec, item):
    """범위·출처·허용 필드를 저장 직전에 다시 검사한다."""
    try:
        validate_spec(spec)
        p = item.provenance
        if (not in_metadata_scope(spec, item) or item.purpose != "usage" or item.omissions
                or p.operation != OPERATION or p.resource_id != PATH or p.contract_version != CONTRACT_VERSION
                or p.source_commit is not None):
            return False
        start, end = datetime.fromisoformat(window_start(spec, p.observed_at)), datetime.fromisoformat(p.observed_at)
        if item.record_type == "operation_report":
            return (not item.facts and not item.field_catalog and p.provider_generated_at is None
                    and item.report_type == "okta_api_token_events" and item.collection_mode == "audit"
                    and item.native_schema_version == service_app.API_VERSION and item.shape == "array"
                    and item.value_access == "NOT_REQUESTED" and item.value_contract is None
                    and item.window_end == p.observed_at and item.window_start == window_start(spec, p.observed_at)
                    and item.saved_records <= item.received_records
                    and item.proves_completeness == (item.status == "COMPLETE" and not item.reasons))
        if item.record_type == "provider_event":
            exact = item.target is not None
            return (item.event_type in EVENT_TYPES and str(uuid.UUID(item.event_id)) == item.event_id
                    and item.value_match is None and (item.subject is None or item.subject.kind == "principal")
                    and p.provider_generated_at == item.occurred_at
                    and start <= datetime.fromisoformat(item.occurred_at) <= end
                    and (item.match_basis == item.confidence == "UNKNOWN" if not exact else
                         item.target.kind == "credential" and bool(service_app.USER_ID.fullmatch(item.target.object_id))
                         and item.match_basis == "PROVIDER_ID" and item.confidence == "EXACT")
                    and _facts_valid(item.facts, {"outcome", "actor_name"} | ({"token_name"} if exact else set())))
        if item.record_type == "relation":
            values = {f.name: f.value for f in item.facts}
            return (item.relation in _RELATIONS.values() and item.subject.kind == "credential"
                    and bool(service_app.USER_ID.fullmatch(item.subject.object_id)) and item.target.kind == "principal"
                    and item.match_basis == "AUDIT_REFERENCE" and item.confidence == "EXACT"
                    and _facts_valid(item.facts, {"event_id"}) and set(values) == {"event_id"}
                    and str(uuid.UUID(values["event_id"])) == values["event_id"]
                    and item.window_start is not None and item.window_start == item.window_end == p.provider_generated_at
                    and start <= datetime.fromisoformat(item.window_start) <= end)
        return False
    except (ValueError, TypeError, AttributeError, KeyError, OverflowError):
        return False


def collect_pages(spec, **kwargs):
    """실행 안에서는 같은 기간의 다음 쪽을 재개하고, 새 실행은 기간 전체를 다시 읽는다."""
    yield from collector.collect_operations(spec, sys.modules[__name__], **kwargs)
