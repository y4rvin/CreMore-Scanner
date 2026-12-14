"""
루트 스캔 실행이 함께 쓰는 재시도 상태와 범위 소속 판단

재시도 키·점검 공백·수집기 상태는 작업 상태로 저장되므로 개수와 인코딩 크기에 한도를 둔다. 한도를 넘으면 조용히
줄이지 않고 넘쳤다고 표시해, 빠진 키가 있는데도 다 읽은 것처럼 보이지 않게 한다.
"""

from __future__ import annotations

import json
import logging

from cremore.config import (
    SCAN_ROOT_RESERVE_REQUESTS,
)
from cremore.engine.collector.collector_base_engine import path_under
from cremore.engine.model.task_state_engine import safe_task_state
from cremore.engine.source.source_contract_model import RESOURCE_SOURCE, exposure_resource_id
from cremore.engine.source.source_registry_engine import BY_RESOURCE_TYPE
from cremore.engine.store.scan_store import stable_digest
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

FAILURE_KEY_LIMIT = 10_000
FAILURE_BYTES_LIMIT = 256_000
PROVIDER_STATE_BYTES = 65_536
RESERVE_REQUESTS = SCAN_ROOT_RESERVE_REQUESTS
STOP_COUNTS = (
    "objects",
    "findings",
    "requests",
    "bytes",
    "skipped_unsupported",
    "skipped_media",
    "extraction_reasons",
    "partially_inspected",
    "detection_policy_digest",
    "engine_name",
    "engine_version",
)


def failure_state(keys, *, overflow=False):
    """
    다시 시도할 키를 개수와 인코딩 크기로 제한 (넘친 것을 숨기지 않는다)

    Args:
        keys: 다시 시도할 키 (중복은 한 번만, 정렬해서 쓴다)
        overflow: 앞 단계에서 이미 일부를 버렸는지

    Returns:
        dict: {"failed_keys": 한도 안의 키 목록, "retry_overflow": 넘쳤는지}
    """
    kept, size = ([], 0)
    for key in sorted(set(keys)):
        size += len(json.dumps(key).encode()) + 2
        if len(kept) >= FAILURE_KEY_LIMIT or size > FAILURE_BYTES_LIMIT:
            overflow = True
            break
        kept.append(key)
    return {"failed_keys": kept, "retry_overflow": bool(overflow)}


def gap_list(gaps):
    """
    점검하지 못한 공백(키 -> 사유)을 개수와 인코딩 크기로 제한

    Args:
        gaps: {키: 사유}

    Returns:
        tuple: ([[키, 사유], ...] 한도 안의 공백 목록(키 순서), 한도 때문에 일부를 뺐는지)
    """
    kept, size = ([], 0)
    for key, reason in sorted(gaps.items()):
        size += len(json.dumps([key, reason]).encode()) + 2
        if len(kept) >= FAILURE_KEY_LIMIT or size > FAILURE_BYTES_LIMIT:
            return (kept, True)
        kept.append([key, reason])
    return (kept, False)


def gaps_seen(state):
    """이 체크포인트 이후 다른 시도가 쓴 루트 공백을 알아보는 digest (공백 목록과 넘침 여부로 만든다)

    Args:
        state: 현재 루트 checkpoint 상태.

    Returns:
        str: 공백 목록과 넘침 상태가 바뀌었는지 확인할 digest.
    """
    return stable_digest(
        [state.get("inspection_gaps") or [], bool(state.get("inspection_gaps_overflow"))]
    )


def bounded_state(value, limit: int = PROVIDER_STATE_BYTES):
    """수집기 상태 중 작고 안전한 것만 남김 (내용이나 비밀은 저장하지 않고, 안전하지 않거나 크면 None)

    Args:
        value: 저장할 루트 checkpoint 상태.
        limit: JSON 인코딩 크기 상한(이력 진행은 브랜치·태그 목록이 들어가게 더 크다 — HISTORY_STATE_BYTES)

    Returns:
        dict | None: 안전하고 크기 한도 안인 상태. 형식·내용·크기 검사를 통과하지 못하면 None.
    """
    if not isinstance(value, dict):
        return None
    try:
        value = safe_task_state(value)
    except (TypeError, ValueError):
        logger.debug("bounded_state: handled exception", exc_info=True, extra=STACK_ONLY)
        return None
    return value if len(json.dumps(value)) <= limit else None


def resumable_type(resource_type) -> bool:
    """그 리소스 종류의 소스 모듈이 객체 커서 이어 읽기를 지원하는지(소스 모듈 플래그 ``RESUMABLE`` — 객체를 키 순서로
    내보내고 ``start_after`` 뒤부터 읽는다: S3 버킷, Subversion 저장소)"""
    return bool(getattr(BY_RESOURCE_TYPE.get(resource_type), "RESUMABLE", False))


def resumable_source(source_type) -> bool:
    """그 source_type의 객체가 이어 읽기 커서(``last_key``)를 옮기는지"""
    return any(getattr(module, "RESUMABLE", False) and module.SOURCE_TYPE == source_type
               for module in BY_RESOURCE_TYPE.values())


def resumable(payload):
    """승인한 루트가 객체 커서로 이어 읽을 수 있는지 (정확한 키·경로·이벤트·인벤토리·이력·재스캔 실행이 아닌, 이어 읽기를
    지원하는 소스의 스캔만. 이력 검사는 루트 상태의 history에 자기 진행을 둔다)

    Args:
        payload: 작업의 소스·모드·재개 커서 payload.

    Returns:
        bool: 그 작업이 이어 읽기 계약을 지원하면 True.
    """
    root = payload["scope"]
    return (
        resumable_type(root["resource_type"])
        and "exact_keys" not in root
        and "exact_paths" not in root
        and (payload.get("mode") not in ("EVENT", "INVENTORY", "HISTORY"))
        and (payload["job_payload"].get("trigger") not in ("EVENT", "RESCAN"))
    )


def inside(root, exposure):
    """저장된 노출이 승인한 루트의 범위 안에 있고 제외 규칙에 걸리지 않는지

    Args:
        root: 승인된 스캔 루트와 포함·제외 범위.
        exposure: 기존 노출 레코드.

    Returns:
        bool: 노출 좌표가 이 루트의 승인 범위에 있으면 True.
    """
    rt, location = (root["resource_type"], exposure.location)
    module = BY_RESOURCE_TYPE.get(rt)
    if module is not None and module.SCOPE_KIND == "object":
        return (
            exposure.source_type == RESOURCE_SOURCE[rt]
            and exposure_resource_id(exposure) == root["provider_resource_id"]
            and (not any(location.startswith(p) for p in root.get("excluded_prefixes") or []))
            and (
                root.get("all_current_objects")
                or any(location.startswith(p) for p in root.get("prefixes") or [])
            )
            # 버킷 전체를 키 구간으로 나눈 조각은 (앞 경계, 뒤 경계] 안의 키만
            and ("key_after" not in root or location > root["key_after"])
            and ("key_until" not in root or location <= root["key_until"])
        )
    if module is not None and module.SCOPE_KIND == "path":
        return (
            exposure.source_type == RESOURCE_SOURCE[rt]
            and exposure_resource_id(exposure) == root["provider_resource_id"]
            and (not path_under(location, root.get("excluded_paths") or []))
            and (not root.get("paths") or path_under(location, root["paths"]))
        )
    page_id = str(root["provider_resource_id"]).replace("-", "").lower()
    return exposure.source_type == "notion" and exposure.metadata.get("page_id") == page_id
