"""Okta 메타데이터 수집은 키 목록 또는 감사 하나로 나누어 실행한다."""

from cremore.engine.okta import system_log_sync, token_inventory_sync


def _adapter(spec):
    if set(spec.capabilities) == {"inventory"}:
        return token_inventory_sync
    if set(spec.capabilities) == {"audit"}:
        return system_log_sync
    raise ValueError("OKTA_CAPABILITY_UNSUPPORTED")


def validate_spec(spec):
    """선택한 수집 하나의 설정을 검사한다."""
    _adapter(spec).validate_spec(spec)


def validate_record(spec, record):
    """선택한 수집의 저장 계약을 적용한다."""
    return _adapter(spec).validate_record(spec, record)


def validate_machine_record(spec, record):
    """작업자가 직접 읽은 응답만 저장하며 기계 제출은 받지 않는다."""
    return False


def collect_pages(spec, **kwargs):
    """키 목록과 감사의 독립된 실행·재개 상태를 해당 수집기로 넘긴다."""
    yield from _adapter(spec).collect_pages(spec, **kwargs)
