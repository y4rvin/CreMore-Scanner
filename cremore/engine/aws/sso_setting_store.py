"""
CreMore가 쓰는 IAM Identity Center 권한 세트

CreMore는 운영자가 돌리지만 다시 설정하지는 못하는 배포로 넘겨지는 경우가 많다: 환경 변수를 고치고 스택을 다시
시작하는 것은 다른 사람의 변경 요청이다. 그래서 이 선택을 ``installation_settings``에 두고 운영자가 대시보드에서
정한다. 자격증명 검증과 두 스캔 스위치가 이미 그렇게 한다
(``cremore/engine/scanning/verification_switch_store.py``, ``cremore/engine/github/scan_switch_store.py``).

기본 권한 세트는 일부러 두지 않는다. 운영자는 읽기 전용 세트와 함께 ``AdministratorAccess``도 가진 경우가 흔해 추측하면
스캔에 필요한 것보다 훨씬 많은 권한을 조용히 집게 된다. 하나를 고르기 전까지 Identity Center 경로에는 고를 것이 없다.
"""

from __future__ import annotations

PERMISSION_SET_KEY = "aws_sso_permission_set"


def permission_set(settings, repo) -> dict:
    """
    관리자가 고른 권한 세트

    Args:
        settings: 설정
        repo: 저장소

    Returns:
        dict: name·updated_by·updated_at
    """
    record = repo.get_setting(PERMISSION_SET_KEY)
    value = (record or {}).get("value") or {}
    name = str(value.get("permission_set") or "").strip() or None
    return {"name": name, "updated_by": (record or {}).get("updated_by") if name else None,
            "updated_at": (record or {}).get("updated_at") if name else None}
