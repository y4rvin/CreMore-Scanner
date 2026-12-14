"""
자격증명 소유 연결 하나의 고른 대상을 자격증명 복사 없이 펼침

버전 1은 기존의 단일 대상이다. 버전 2는 인증 문맥을 명시적 루트 옆에 둔다. SaaS·클라우드 모듈 함수는 늘 완전한 대상 하나를 받고,
자격증명 갱신은 여전히 소유 연결에서 한 번만 돌아 하위 레코드 모두를 다시 가리키게 한다.
"""

import hashlib
import json


def target_id(target):
    """
    대상 dict의 안정적인 ID

    Args:
        target: 대상 필드

    Returns:
        str: 정렬한 JSON의 SHA-256 앞 32자
    """
    return hashlib.sha256(json.dumps(target, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:32]


def records_of(record, purpose=None):
    """
    연결 레코드를 대상 하나짜리 레코드 목록으로 펼침

    버전 2 대상이면 루트마다 인증 문맥과 합친 대상·target_id·용도를 가진 레코드를 만든다.

    Args:
        record: SaaS·클라우드 연결 레코드
        purpose: 이 용도를 맡는 대상만 (None이면 전부)

    Returns:
        list[dict]: 대상 하나짜리 레코드 목록

    Raises:
        ValueError: TARGET_VERSION_UNSUPPORTED·TARGET_ROOT_INVALID
    """
    target = record["target"]
    if "version" not in target:
        return [record] if purpose is None or purpose in record["purposes"] else []
    if (type(target.get("version")) is not int or target["version"] != 2
            or not isinstance(target.get("roots"), list) or not 1 <= len(target["roots"]) <= 100):
        raise ValueError("TARGET_VERSION_UNSUPPORTED")
    ids = set()
    for root in target["roots"]:
        if (not isinstance(root, dict) or set(root) not in ({"id", "target"}, {"id", "target", "purposes"})
                or not isinstance(root["target"], dict) or root["id"] != target_id(root["target"])
                or root["id"] in ids or set(root["target"]) & {"version", "roots", "auth", "generated"}):
            raise ValueError("TARGET_ROOT_INVALID")
        if "purposes" in root and (not isinstance(root["purposes"], list) or not root["purposes"]
                                    or any(p not in record["purposes"] for p in root["purposes"])):
            raise ValueError("TARGET_ROOT_INVALID")
        ids.add(root["id"])
    context = {key: value for key, value in target.items() if key not in ("version", "roots")}
    return [{**record, "target": {**context, **root["target"]}, "target_id": root["id"],
             "purposes": root.get("purposes", record["purposes"])}
            for root in target["roots"] if purpose is None or purpose in root.get("purposes", record["purposes"])]


def described(module, record, purpose, plan):
    """
    대상마다 SaaS·클라우드 모듈의 children이 선언하는 하위 레코드

    Args:
        module: SaaS·클라우드 onboarding 모듈
        record: SaaS·클라우드 연결 레코드
        purpose: 용도
        plan: 계획 (대상마다 적용되는 필드만 검사해 넘긴다)

    Returns:
        list[dict]: 하위 레코드 선언
    """
    return [child for root in records_of(record, purpose)
            for child in module.children(root, purpose, plan_for(root, purpose, plan))]


def plan_for(record, purpose, given):
    """대상 하나에 적용되는 계획 필드만 검사한 계획 (target_default로 대상 값을 기본값으로 쓴다)

    Args:
        record: 현재 SaaS·클라우드 연결과 대상 선언.
        purpose: 계획을 적용할 기능 용도.
        given: 호출자가 제시한 계획 값.

    Returns:
        dict: 대상·용도에 적용할 선언 필드만 추린 계획.
    """
    from cremore.engine.onboarding import connection_catalog_engine as catalog
    from cremore.engine.onboarding import onboarding_model

    module = catalog.module(record["provider"])
    target_plan = getattr(module, "target_plan", None)
    if callable(target_plan):
        given = target_plan(record, purpose, given or {})
    fields = catalog.descriptor(record["provider"])["purposes"][purpose].get("plan") or []
    applicable = {f["name"] for f in fields if catalog.applies(f, record["target"])
                  and (not f.get("editions") or record["edition"] in f["editions"])}
    values = {**{f["name"]: record["target"][f["target_default"]] for f in fields
                 if f.get("target_default") in record["target"]}, **(given or {})}
    return onboarding_model.validated_fields(fields, {k: v for k, v in values.items() if k in applicable}, record["edition"],
                           what="PLAN", target=record["target"])


def _applicable(fields, edition, roots):
    """이 제품에 있고 대상 가운데 하나에라도 적용되는 계획 항목 이름"""
    from cremore.engine.onboarding import connection_catalog_engine as catalog

    return {f["name"] for f in fields if (not f.get("editions") or edition in f["editions"])
            and any(catalog.applies(f, root["target"]) for root in roots)}


def fitted_plan(record, purpose, plan):
    """
    대상이 바뀐 연결의 저장된 계획에서, 남은 대상 어디에도 적용되지 않는 선언 항목을 뺀다

    대상을 빼면(예: 조직 대상이 모두 빠지고 엔터프라이즈 대상만 남음) 그 대상에만 있던 항목이 계획에 남아 다음 확인이
    PLAN_FIELD_UNKNOWN으로 막힌다. 값은 바꾸지 않고 더하지도 않는다(기본값은 normalize_plan이 채운다). SaaS·클라우드가 대상별로
    따로 두는 항목(선언에 없는 이름)은 그대로 둔다.

    Args:
        record: 바뀐 대상을 가진 SaaS·클라우드 연결 레코드
        purpose: 용도
        plan: 저장된 계획

    Returns:
        dict: 남은 대상에 적용되는 항목만 가진 계획 (그 용도를 맡는 대상이 없으면 plan 그대로)
    """
    from cremore.engine.onboarding import connection_catalog_engine as catalog

    fields = catalog.descriptor(record["provider"])["purposes"][purpose].get("plan") or []
    roots = records_of(record, purpose)
    if not roots:
        return plan
    gone = {f["name"] for f in fields} - _applicable(fields, record["edition"], roots)
    return {name: value for name, value in plan.items() if name not in gone}


def normalize_plan(record, purpose, given):
    """
    계획을 모든 대상에 대해 검사하고 하나로 합침

    대상마다 다른 선택이 필요하면 거절한다. 계획의 대상을 모두 아는 곳은 여기뿐이라 SaaS·클라우드의 plan_problem도 여기서 부른다.

    Args:
        record: SaaS·클라우드 연결 레코드
        purpose: 용도
        given: 입력 계획

    Returns:
        dict: 정규화한 계획

    Raises:
        OnboardingError: ONBOARDING_EACH_FEATURE_NEEDS_TARGET·PLAN_INVALID·PLAN_FIELD_UNKNOWN·
            TARGETS_REQUIRE_DIFFERENT_OPTIONS 또는 plan_problem의 코드
    """
    from cremore.engine.onboarding import connection_catalog_engine as catalog
    from cremore.engine.onboarding import onboarding_model

    fields = catalog.descriptor(record["provider"])["purposes"][purpose].get("plan") or []
    roots = records_of(record, purpose)
    if not roots:
        raise onboarding_model.OnboardingError("ONBOARDING_EACH_FEATURE_NEEDS_TARGET")
    given = given or {}
    if not isinstance(given, dict):
        raise onboarding_model.OnboardingError("PLAN_INVALID")
    module = catalog.module(record["provider"])
    # SaaS·클라우드가 지운 계획 항목은 저장된 계획에 남아 있어도 거절하지 않고 버린다(확인·재적용이 저장된 계획을 다시 넣는다)
    retired = (getattr(module, "RETIRED_PLAN_FIELDS", None) or {}).get(purpose, ())
    given = {name: value for name, value in given.items() if name not in retired}
    normalize_targets = getattr(module, "normalize_target_plan", None)
    extras = {}
    if callable(normalize_targets):
        given, extras = normalize_targets(roots, purpose, given)
    allowed = _applicable(fields, record["edition"], roots)
    # 비워 둔 수집 주기는 '요청할 때만(0)'이 아니라 그 칸의 기본 주기다(이 판·대상에 있는 칸만). 0은 관리자가 적었을 때만이다
    for field in catalog.schedule_fields(record["provider"], purpose):
        if field["name"] in allowed and given.get(field["name"]) in (None, "") and isinstance(field.get("default"), int):
            given = {**given, field["name"]: field["default"]}
    if set(given) - allowed:
        raise onboarding_model.OnboardingError(f"PLAN_FIELD_UNKNOWN:{min(set(given) - allowed)}")
    merged = {}
    for root in roots:
        for name, value in plan_for(root, purpose, given).items():
            if name in merged and merged[name] != value:
                raise onboarding_model.OnboardingError("TARGETS_REQUIRE_DIFFERENT_OPTIONS")
            merged[name] = value
    # 계획의 대상을 한꺼번에 아는 곳은 여기뿐이다(뒤에서는 루트마다 대상 하나씩)
    merged.update(extras)
    problem = getattr(module, "plan_problem", None)
    if callable(problem) and (code := problem(roots, purpose, merged)):
        raise onboarding_model.OnboardingError(code)
    return merged
