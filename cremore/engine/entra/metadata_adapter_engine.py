"""Entra의 독립 키 목록·감사 수집을 능력으로 선택한다."""

from cremore.config import ENTRA_GRAPH_ORIGIN
from cremore.engine.entra import app_credential_sync, directory_audit_sync

DESCRIPTOR = {
    "provider": "entra", "label": "Microsoft Entra ID", "purpose": ["issuer_inventory", "usage"],
    "editions": ["cloud"], "origins": [ENTRA_GRAPH_ORIGIN], "tenant": "tenant_id",
    "auth_types": ["private_key_jwt"], "auth_secret_roles": {"private_key_jwt": ["client_id", "private_key"]},
    "scope_kinds": ["organization"], "capabilities": ["inventory", "audit"], "modes": ["inventory"],
    "options": ["page_size", "audit_lookback_days"], "defaults": {"options": {"requests_per_second": 2.0}},
    "required_permissions": ["Application.Read.All (inventory)", "AuditLog.Read.All (audit)"],
    "native_export": False, "compare": False, "recollect": False,
    "limitations": ["ONE_CAPABILITY_PER_COLLECTION"],
}


def _adapter(spec):
    if set(spec.capabilities) == {"inventory"}:
        return app_credential_sync
    if set(spec.capabilities) == {"audit"}:
        return directory_audit_sync
    raise ValueError("ENTRA_PURPOSE_INVALID")


def validate_spec(spec):
    """선택한 독립 수집의 설정을 검사한다."""
    _adapter(spec).validate_spec(spec)


def validate_record(spec, item):
    """선택한 수집의 저장 경계로 검사한다."""
    return _adapter(spec).validate_record(spec, item)


def validate_machine_record(spec, item):
    """Graph 응답의 출처를 입증할 수 없는 기계 제출은 항상 거절한다."""
    return False


def collect_pages(spec, **kwargs):
    """작업자가 선택한 능력의 수집만 실행한다."""
    yield from _adapter(spec).collect_pages(spec, **kwargs)
