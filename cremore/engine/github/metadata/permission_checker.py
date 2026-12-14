"""
조직 읽기마다 필요한 App 권한과 조직 설치 상태

권한 이름은 GitHub의 것이다(REST "Permissions required for GitHub Apps", API 2026-03-10). 권한을 가졌다고 수집이
확인된 것은 아니다. SAML SSO·요금제·저장소 선택·페이지·rate limit이 여전히 읽기를 막을 수 있다. 상태 화면은 관측한
설치 기록에서 만들며 GitHub를 부르지 않는다.
"""

from __future__ import annotations

from cremore.engine.github.metadata.metadata_descriptor import SOURCE_PERMISSIONS

LEVELS = {"read": 1, "write": 2, "admin": 3}


def missing(required, granted):
    """
    설치가 필요한 단계로 가지지 못한 권한 이름

    Args:
        required: 필요한 권한 (이름 -> 단계)
        granted: 설치가 가진 권한 (dict가 아니면 모두 없는 것으로 본다)

    Returns:
        list[str]: 정렬한 권한 이름

    Examples:
        ({'members': 'read'}, {'members': 'write'}) -> []
    """
    return sorted(name for name, level in required.items()
                  if not isinstance(granted, dict) or LEVELS.get(granted.get(name), 0) < LEVELS[level])


# 각 읽기의 페이지가 무엇을 담든 이어질 수 있는 읽기 (page_engine.handle_page)
FOLLOW_UPS = {"org_fgpat": ("org_fgpat_repositories",), "org_pat_requests": ("org_pat_request_repositories",),
              "repo_actions_runs": ("run_jobs",)}


def planned_kinds(spec):
    """
    연결이 할 모든 조직 읽기 (이어지는 읽기 포함)

    Args:
        spec: 수집 spec

    Returns:
        set[str]: SOURCE_PERMISSIONS에 있는 작업 종류
    """
    from cremore.engine.github.metadata.page_engine import repository_read_kinds, seed_org_tasks

    options = {"sources": tuple(spec.options.sources), "include_actions": spec.options.include_actions}
    kinds = {item["kind"] for item in seed_org_tasks("", "planned", **options, server=spec.edition == "enterprise_server")}
    if "org_repositories" in kinds:
        kinds.update(repository_read_kinds(options))
    kinds.update(follow for kind in list(kinds) for follow in FOLLOW_UPS.get(kind, ()))
    return kinds & set(SOURCE_PERMISSIONS)


def organization_health(installation, kinds, *, failure=None):
    """
    조직 설치 상태와 읽기마다의 권한 이름 대조

    정지 여부를 먼저 보고 다음으로 읽기마다 권한 이름을 본다. 조회에 실패했으면 설치되지 않음이 아니라 unknown이다.

    Args:
        installation: 관측한 설치 기록 (installed·suspended·permissions·checked_at·basis·repository_selection)
        kinds: 계획한 읽기 종류
        failure: 조회 실패 사유

    Returns:
        dict: status·reason·checked_at·basis·api_access_verified(늘 False)·repository_selection·sources
    """
    status, reason = "unknown", failure or "installation_not_checked"
    permissions = (installation or {}).get("permissions")
    if installation is not None:
        if installation.get("installed") is False:
            status, reason = "not_installed", "absent_from_complete_app_installation_list"
        elif installation.get("suspended"):
            status, reason = "suspended", "installation_suspended"
        elif not isinstance(permissions, dict):
            reason = "installation_permissions_unavailable"
        else:
            status, reason = "permissions_present", "permission_names_only_not_collection_validation"
    rows = []
    for kind in sorted(set(kinds) & set(SOURCE_PERMISSIONS)):
        lacking = missing(SOURCE_PERMISSIONS[kind], permissions) if status == "permissions_present" else []
        rows.append({"kind": kind, "required": dict(SOURCE_PERMISSIONS[kind]), "missing": lacking,
                     "status": ("missing_permissions" if lacking else "permissions_present")
                     if status == "permissions_present" else status})
    if status == "permissions_present" and any(row["missing"] for row in rows):
        status, reason = "limited", "required_installation_permissions_missing"
    installation = installation or {}
    return {"status": status, "reason": reason, "checked_at": installation.get("checked_at"),
            "basis": installation.get("basis"), "api_access_verified": False,
            "repository_selection": installation.get("repository_selection") or "unknown", "sources": rows}
