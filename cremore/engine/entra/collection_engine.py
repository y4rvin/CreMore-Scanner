"""Entra 메타데이터 수집의 공통 조각: 설정 검사·출처·보고서와 Graph 쪽 읽기. 쪽 넘김·예산·재시도·실행 안 재개는
``idp_collector_sync.collect_operations``가 Okta 감사와 함께 맡는다. 원본 응답은 상태에 남기지 않는다."""

from cremore.config import ENTRA_GRAPH_ORIGIN
from cremore.engine.coverage.metadata_model import (
    MetadataOptions,
    MetadataProvenance,
    OperationReport,
    RecordQuality,
)
from cremore.engine.entra import graph_call_engine as graph


def validate_spec(spec, capability):
    """테넌트 하나·능력 하나·값 없는 읽기 옵션만 허용한다."""
    if (spec.provider != "entra" or spec.edition != "cloud" or spec.origin != ENTRA_GRAPH_ORIGIN
            or not graph.GUID.fullmatch(spec.tenant) or not spec.tenant_confirmed
            or len(spec.scopes) != 1 or spec.scopes[0].kind != "organization" or spec.scopes[0].id != spec.tenant
            or set(spec.capabilities) != {capability} or spec.auth_type != "private_key_jwt"
            or set(spec.secret_refs) != {"client_id", "private_key"} or spec.principal_pin is not None):
        raise ValueError("ENTRA_PURPOSE_INVALID")
    allowed = {"page_size", "requests_per_second", "burst", "timeout_seconds", "max_retries",
               "max_consecutive_rate_limits", "retry_min_seconds", "max_response_bytes"}
    if capability == "audit":
        allowed |= {"include_audit_events", "audit_lookback_days"}
    defaults = MetadataOptions().model_dump()
    if (any(value != defaults[name] for name, value in spec.options.model_dump().items() if name not in allowed)
            or spec.options.requests_per_second > (0.5 if capability == "audit" else 2.0)):
        raise ValueError("ENTRA_PURPOSE_INVALID")


def provenance(operation, path, version, stamp):
    """비밀·커서·응답 본문이 없는 고정 출처."""
    return MetadataProvenance(operation=operation, resource_id=path, contract_version=version, observed_at=stamp)


def report(spec, module, operation, state, status):
    """호출 하나의 완전성과 저장 건수를 보고한다."""
    op, path, _, report_type = operation
    return OperationReport(scope=spec.scopes[0], purpose=module.PURPOSE,
        provenance=provenance(op, path, module.CONTRACT_VERSION, state["stamp"]), status=status,
        reasons=state["reasons"], pages=state["op_pages"], received_records=state["received"],
        saved_records=state["saved"], proves_completeness=status == "COMPLETE" and not state["reasons"],
        record_quality=RecordQuality(records=state["received"], identified=state["saved"]),
        report_type=report_type, collection_mode=module.CAPABILITY, native_schema_version="v1.0", shape="array",
        window_start=module.window_start(spec, state["stamp"]),
        window_end=state["stamp"] if module.CAPABILITY == "audit" else None)


def reader(spec, secrets, client, pacer):
    """테넌트 앱 인증서로 토큰을 받는 Graph 리더."""
    return graph.Reader(spec, secrets, client, pacer)


def link_valid(spec, operation, link):
    """저장한 다음 쪽 주소가 같은 Graph 호스트의 그 경로인가."""
    return graph.graph_url(link, operation[1])


def fetch(reader, spec, operation, link):
    """한 쪽의 행과 ``@odata.nextLink``(없으면 "")."""
    return reader.page(link or spec.origin + operation[1] + "?" + operation[2], operation[1], 1000)
