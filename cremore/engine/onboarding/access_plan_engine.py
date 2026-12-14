"""주기와 접근 범위를 구분하는 SaaS·클라우드 계획 계약."""
from cremore.engine.onboarding import connection_catalog_engine as catalog


def access_plan(plan, *, record=None, purpose=None):
    """
    계획에서 주기 필드를 뺀 접근 계획 (주기만 바꾸는 것은 새 접근이 아니다)

    Args:
        plan: 계획
        record: SaaS·클라우드 연결 레코드 (없으면 schedule_minutes만 뺀다)
        purpose: 용도

    Returns:
        dict: 주기 필드를 뺀 계획
    """
    schedules = {f["name"] for f in catalog.schedule_fields(record["provider"], purpose)} if record else {"schedule_minutes"}
    if record:
        # 옛 계획 필드의 제거만으로 새 접근을 요구하지 않는다.
        schedules.update((getattr(catalog.module(record["provider"]), "RETIRED_PLAN_FIELDS", None) or {}).get(purpose, ()))
    if record and record["provider"] == "github" and purpose == "inventory":
        schedules.add("inventory_schedule_by_target")
    result = {key: value for key, value in plan.items() if key not in schedules}
    if record and record["provider"] == "github" and purpose == "inventory":
        # Credential 유형은 순서와 무관한 집합이다.
        if isinstance(result.get("inventory_types"), list):
            result["inventory_types"] = sorted(result["inventory_types"])
        if isinstance(result.get("inventory_types_by_target"), dict):
            result["inventory_types_by_target"] = {
                target: sorted(types) if isinstance(types, list) else types
                for target, types in result["inventory_types_by_target"].items()
            }
    return result
