"""
운영 상태의 키 회전 구성 요소(GET /api/v1/operations/status에 더한다)

진행 중인 키 회전과 "키가 바뀌었는데 새 백업이 없음". 위치·값은 없다
"""

from __future__ import annotations

from cremore.service import key_rotation_service as keys


def status(svc) -> dict:
    """운영 요약과 경고 코드"""
    with svc.store.tx() as conn:
        rotation = keys._active(svc, conn)
        backup = keys.pending_backup(svc, conn)
    warnings = [code for code, on in (
        ("KEY_CHANGED_NO_BACKUP", backup),
    ) if on]
    return {"key_rotation": rotation and {"key": rotation["key"], "state": rotation["state"]},
            "key_changed_no_backup": backup, "warnings": warnings}
