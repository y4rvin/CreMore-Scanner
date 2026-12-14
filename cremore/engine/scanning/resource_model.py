"""SaaS·클라우드와 무관한 카탈로그 리소스의 신원과 공개 필드 계약."""
from __future__ import annotations

import datetime as _dt
import uuid


def _now():
    return _dt.datetime.now(_dt.UTC)

def resource_id(kind: str, connection_id, resource_type: str, provider_resource_id: str) -> str:
    """
    연결 하나의 리소스 하나를 가리키는 안정적이고 불투명한 ID

    Args:
        kind: 연결 종류 ("aws" 또는 "source")
        connection_id: 연결 ID
        resource_type: 리소스 유형 (예: 'GITHUB_REPOSITORY')
        provider_resource_id: SaaS·클라우드의 리소스 ID

    Returns:
        str: UUID5 문자열
    """

    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"cremore:scope:{kind}:{connection_id}:{resource_type}:{provider_resource_id}"))


def resource(kind: str, connection_id, resource_type: str, provider_resource_id: str, display_name: str,
             canonical_reference: str, provider_instance_id: str, *, now: _dt.datetime | None = None, **extra) -> dict:
    """
    대시보드가 읽는 ScopeResource 하나 (메타데이터만)

    Args:
        kind: 연결 종류
        connection_id: 연결 ID
        resource_type: 리소스 유형
        provider_resource_id: SaaS·클라우드의 리소스 ID
        display_name: 표시 이름 (없으면 SaaS·클라우드 ID)
        canonical_reference: 표준 참조 (예: 저장소 전체 이름)
        provider_instance_id: SaaS·클라우드 인스턴스 ID
        now: 동기화 시각 (없으면 지금)
        **extra: 더할 필드 (None 값은 뺀다)

    Returns:
        dict: 리소스
    """

    out = {
        "id": resource_id(kind, connection_id, resource_type, provider_resource_id),
        "provider_resource_id": provider_resource_id, "resource_type": resource_type,
        "display_name": display_name or provider_resource_id, "canonical_reference": canonical_reference,
        "provider_instance_id": provider_instance_id, "visibility": "UNKNOWN", "list_visibility": "VISIBLE",
        "content_readiness": "NOT_PROBED", "last_sync_status": "METADATA_OBSERVED",
        "last_synced_at": (now or _now()).isoformat(), "subtree_expansion_allowed": False,
    }
    out.update({k: v for k, v in extra.items() if v is not None})
    return out
