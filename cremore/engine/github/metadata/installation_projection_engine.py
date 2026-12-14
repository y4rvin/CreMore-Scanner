"""설치 확인 결과를 승인한 범위의 관측으로 투영한다.

1. 연결에서 기록의 범위를 고른다.
2. API 호출 없이 설치 근거 필드만 기록으로 만든다.
"""

from cremore.engine.github.metadata.normalization_engine import observation


def scope_for(spec, current):
    """기록이 속할 연결 범위 (그 읽기를 승인한 범위)

    Args:
        spec: 조직 또는 Enterprise 범위를 가진 수집 명세.
        current: 현재 작업의 조직 이름 등을 담은 매핑.

    Returns:
        object: 작업을 승인한 spec의 범위 객체. 조직이 맞지 않거나 Enterprise 모드이면 첫 범위.
    """
    if spec.options.mode == "enterprise":
        return spec.scopes[0]
    org = (current.get("org") or "").lower()
    for scope in spec.scopes:
        if scope.id.lower() == org:
            return scope
    return spec.scopes[0]


def installation_records(spec, discoveries, *, operation="github.installation"):
    """이 App 자신의 조회가 본 조직·Enterprise 설치

    조직 상태에 쓰는, App 자신에 대한 근거다. 조직·Enterprise 목록이 자기 모양으로 기록하는 설치 엔티티의 두 번째
    관측이 아니므로, 그 엔티티는 한 모양을 지킨다.

    Args:
        spec: 관측이 속할 수집 명세.
        discoveries: 범위 종류·소유자·App 설치 응답을 담은 튜플 목록.
        operation: 관측에 기록할 설치 확인 작업 이름.

    Returns:
        list: 값 원문 없이 허용한 설치 필드만 담은 context 관측 레코드 목록.
    """
    records = []
    for scope_kind, owner, info in discoveries:
        row = {key: info[key] for key in ("id", "app_id", "target_type", "account_id",
                                          "repository_selection", "suspended_at", "permissions")
               if info.get(key) is not None}
        enterprise = scope_kind == "enterprise"
        row["enterprise" if enterprise else "org"] = owner
        records.append(observation(spec, scope_for(spec, {"org": "" if enterprise else owner}),
                                   kind="context", object_id=f"appInstallation:{info['id']}",
                                   operation=operation, row=row,
                                   resource_id=f"/{'enterprises' if enterprise else 'orgs'}/{owner}/installation"))
    return records
