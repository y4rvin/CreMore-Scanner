"""
버킷 전체 루트를 나누는 키 구간 경계의 저장 자리

경계는 루트의 첫 전체 검사(그 루트에 진행 상태가 아직 없을 때)에 한 번 정하고 바꾸지 않는다: 조각마다 진행 상태(커서·기준
시각)가 따로 있어 경계가 바뀌면 조각의 진행을 잃는다. 이미 나누지 않고 검사한 루트는 그대로 둔다.
자리는 루트 진행 상태 표의 따로 정한 ID(루트 신원에서 나온 값)다. 경계는 객체 키라 좌표 보호(key_ranges)를 받는다.
"""

from __future__ import annotations

import hashlib

from cremore.engine.scanning.scope_engine import root_identity
from cremore.engine.store.scan_store import ScanStore

RANGE_MODES = ("BASELINE", "DELTA", "RECONCILE")  # 나열로 읽는 실행만 나눈다(이벤트·이력·인벤토리 보고서 실행은 그대로)


def eligible(root) -> bool:
    """키 구간으로 나눌 수 있는 루트: AWS S3 버킷 전체(정확한 키·접두어 선택이 아님)"""
    return (root.get("resource_type") == "S3_BUCKET" and root.get("all_current_objects") is True
            and not root.get("exact_keys") and "key_after" not in root and "key_until" not in root)


def ranges_id(connection_id, root) -> str:
    """경계를 두는 진행 상태 행 ID"""
    return hashlib.sha256(("key-ranges:" + root_identity(connection_id, root)).encode()).hexdigest()


def attach(repo, connection_id, roots) -> list[dict]:
    """
    정해 둔 경계를 루트에 붙임(split_roots가 조각으로 나눈다)

    Args:
        repo: 저장소
        connection_id: 연결 ID
        roots: 계획 루트

    Returns:
        list[dict]: 경계가 있는 루트는 key_ranges를 단 루트(나머지는 그대로)
    """
    wanted = {i: ranges_id(connection_id, root) for i, root in enumerate(roots) if eligible(root)}
    if not wanted:
        return list(roots)
    saved = ScanStore(repo).roots(list(wanted.values()))
    out = []
    for i, root in enumerate(roots):
        ranges = (saved.get(wanted.get(i)) or {}).get("key_ranges") if i in wanted else None
        out.append({**root, "key_ranges": list(ranges)} if ranges else root)
    return out


def unscanned(repo, connection_id, roots) -> list[dict]:
    """경계를 정할 수 있는 루트: 나눌 수 있고, 경계가 아직 없고, 진행 상태도 없는(처음 검사하는) 루트"""
    candidates = [root for root in roots if eligible(root)]
    if not candidates:
        return []
    store = ScanStore(repo)
    states = store.roots([root_identity(connection_id, r) for r in candidates] + [ranges_id(connection_id, r) for r in candidates])
    return [r for r in candidates if root_identity(connection_id, r) not in states and ranges_id(connection_id, r) not in states]


def save(repo, connection_id, root, boundaries) -> None:
    """
    루트의 경계를 정함(빈 목록도 남겨 다시 찾지 않는다)

    Args:
        repo: 저장소
        connection_id: 연결 ID
        root: 계획 루트
        boundaries: 경계 키(정렬)
    """
    ScanStore(repo).save_root(ranges_id(connection_id, root), connection_id, {"key_ranges": list(boundaries)})
