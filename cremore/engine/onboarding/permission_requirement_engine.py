"""
관리자가 막 켜려는 정확한 선택에 필요한 접근

worker 작업이 끝났다고 권한 점검이 성공한 것은 아니다. 어떤 읽기가 필요한지는 카탈로그가 정하고, 그 읽기는 명시적인
GRANTED 답만 채운다.
"""

from datetime import UTC, datetime

from cremore.config import ONBOARDING_CHECK_MAX_AGE as CHECK_MAX_AGE
from cremore.engine.onboarding import connection_catalog_engine as catalog
from cremore.engine.onboarding import target_engine as targets
from cremore.engine.onboarding.access_plan_engine import access_plan
from cremore.engine.onboarding.connection_record_engine import connection_record
from cremore.utils.failure import FailureReason


def _required(record, purpose, plan):
    """
    대상 하나·용도·계획에 꼭 필요한 권한

    SaaS·클라우드 모듈에 permission_plan이 있으면 실제로 적용되는 계획으로 바꾼 뒤, required: false인 권한, option 선택이 꺼진
    권한, nonempty 목록이 빈 권한, unless 선택이 켜진 권한은 뺀다.

    Args:
        record: 대상 하나로 펼친 SaaS·클라우드 연결 레코드
        purpose: 용도
        plan: 계획

    Returns:
        list[dict]: 필요한 권한 정의
    """
    effective = getattr(catalog.module(record["provider"]), "permission_plan", None)
    plan = effective(record, purpose, plan) if callable(effective) else plan
    return [p for p in catalog.permissions_for(record["provider"], purpose, record["auth_method"], record["target"])
            if p.get("required", True) and not (p.get("option") and plan.get(p["option"]) is not True)
            and not (p.get("nonempty") and not plan.get(p["nonempty"]))
            and not (p.get("selected_types") and "inventory_types" in plan
                     and not set(p["selected_types"]) & set(plan["inventory_types"]))
            and not (p.get("unless") and plan.get(p["unless"]) is True)]


def reductions_only(before, after, *, record=None, purpose=None):
    """
    계획 변경이 새 접근 없이 줄이기만 하는지

    descriptor가 뒷받침하는 선택적 읽기 끄기(option이 True에서 False로)와 주기 변경만 줄이기로 본다.

    Args:
        before: 이전 계획
        after: 새 계획
        record: SaaS·클라우드 연결 레코드 (없으면 주기 필드는 schedule_minutes뿐이다)
        purpose: 용도

    Returns:
        bool: 줄이기만 하면 True
    """
    optional = set()
    schedules = {"schedule_minutes"}
    if record is not None:
        schedules.update(f["name"] for f in catalog.schedule_fields(record["provider"], purpose))
        schedules.update((getattr(catalog.module(record["provider"]), "RETIRED_PLAN_FIELDS", None) or {}).get(purpose, ()))
        if record["provider"] == "github" and purpose == "inventory":
            schedules.add("inventory_schedule_by_target")
        declared = catalog.descriptor(record["provider"])["purposes"][purpose].get("permissions") or []
        optional = {p["option"] for p in declared if p.get("option")} - {p["unless"] for p in declared if p.get("unless")}
    for name in set(before) | set(after):
        if name in schedules or before.get(name) == after.get(name):
            continue
        if name in optional and before.get(name) is True and after.get(name) is False:
            continue
        # 빈 목록은 "전부"일 수 있고 false는 제한을 끄는 것일 수 있다(예: 생성 이벤트만). 범위가 줄었다고 추정하지 않는다
        return False
    return True


def blockers(record, plans, *, now=None):
    """
    계획을 켜지 못하게 막는 안전한 표시용 실패 목록 (자격증명·SaaS·클라우드 응답은 여기서 나가지 않는다)

    점검이 오래됐거나 stale 표시가 있거나 digest·요청 계획이 지금과 다르면 PERMISSION_CHECK_REQUIRED 하나를 돌려준다.
    그 밖에는 대상마다 필요한 권한 중 GRANTED가 아닌 답(답이 없으면 NOT_CHECKED)을 모은다. partial 권한의 답과 부를 대상이
    없어 확인하지 못한 답(NO_TARGET_DETAILS)은 막지 않는다 — 준비 상태(readiness)가 PARTIAL·unverified로 보인다.

    1. 요청한 용도가 모두 descriptor에 있는지 확인
    2. 점검 근거가 신선하고 지금 digest·요청 계획과 같은지 확인
    3. 용도·대상마다 필요한 권한을 점검 답과 맞춰, GRANTED가 아닌 것을 모음

    Args:
        record: SaaS·클라우드 연결 레코드
        plans: 용도 -> 계획
        now: 현재 시각 (없으면 지금)

    Returns:
        list[dict]: 실패 항목 (purpose·target_id·permission·status·detail), 없으면 빈 목록
    """
    from cremore.engine.onboarding.onboarding_model import check_digest

    # 1. 요청한 용도
    if set(plans) - set(catalog.descriptor(record["provider"])["purposes"]):
        return [{"status": "MISSING", "detail": "PURPOSES_INVALID"}]

    # 2. 점검 근거의 신선도와 일치 여부
    checks = record.get("checks") or {}
    now = now or datetime.now(UTC)
    try:
        at = datetime.fromisoformat(checks["checked_at"])
        fresh = at.tzinfo is not None and now - CHECK_MAX_AGE <= at <= now
    except (KeyError, TypeError, ValueError):
        fresh = False
    if (not fresh or checks.get("stale") or checks.get("digest") != check_digest(record)
            or any(purpose not in checks.get("requested_plans", {}) or
                   access_plan(checks["requested_plans"][purpose], record=record, purpose=purpose)
                   != access_plan(plan, record=record, purpose=purpose) for purpose, plan in plans.items())):
        return [{"status": "NOT_REPORTED", "detail": "PERMISSION_CHECK_REQUIRED"}]
    # 3. 용도·대상별 필요한 권한과 점검 답
    return _unmet(record, plans)


def _unmet(record, plans):
    """저장된 점검 답에서 용도·대상마다 필요한 권한 중 기능을 막는 답 (근거가 신선한지는 호출자가 본다)"""
    return _answers(record, plans)[0]


def partial_answers(record, plans):
    """저장된 점검 답에서 없어도 기능은 도는 권한(descriptor partial)의 막힌 답 (근거가 신선한지는 호출자가 본다)"""
    return _answers(record, plans)[1]


def _answers(record, plans):
    """
    용도·대상마다 필요한 권한 중 GRANTED가 아닌 답을 셋으로 나눈다

    * 막는 답: 그 기능을 켜지 못한다
    * 일부만 막는 답: descriptor의 partial 권한(없어도 기능은 돌고, 준비 상태가 PARTIAL이다)
    * 부를 대상이 없어 확인하지 못한 답: NOT_APPLICABLE이고 detail이 SaaS·클라우드 모듈 NO_TARGET_DETAILS에 있다(막지 않지만
      그 권한을 확인했다고 하지 않는다)

    Returns:
        tuple[list, list, list]: (막는 답, 일부만 막는 답, 확인하지 못한 답)
    """
    blocking, partial, unverified = [], [], []
    no_target = getattr(catalog.module(record["provider"]), "NO_TARGET_DETAILS", ())
    for item, permission in _open(record, plans):
        if item.get("status") == "NOT_APPLICABLE" and item.get("detail") in no_target:
            unverified.append(item)
        else:
            (partial if permission.get("partial") else blocking).append(item)
    return blocking, partial, unverified


def _open(record, plans):
    """저장된 점검 답에서 용도·대상마다 필요한 권한 중 GRANTED가 아닌 (답, 권한 정의)"""
    checks = record.get("checks") or {}
    out = []
    for purpose, plan in plans.items():
        answers = (checks.get("results", {}).get(purpose) or {}).get("items") or []
        roots = targets.records_of(record, purpose)
        if not roots:
            out.append(({"purpose": purpose, "status": "MISSING", "detail": "ONBOARDING_EACH_FEATURE_NEEDS_TARGET"}, {}))
        for root in roots:
            root_plan = targets.plan_for(root, purpose, plan)
            for permission in _required(root, purpose, root_plan):
                found = [item for item in answers if item.get("permission") == permission["id"]
                         and item.get("target_id") == root.get("target_id")]
                subjects_for = getattr(catalog.module(root["provider"]), "permission_subjects", None)
                subjects = subjects_for(root, purpose, permission["id"], root_plan) if callable(subjects_for) else []
                found.extend({"permission": permission["id"], "subject": subject, "status": "NOT_REPORTED",
                              "detail": "NOT_CHECKED"} for subject in subjects
                             if not any(item.get("subject") == subject for item in found))
                if not found:
                    found = [{"permission": permission["id"], "status": "NOT_REPORTED", "detail": "NOT_CHECKED"}]
                # 한 대상의 허용이 다른 대상의 거절을 지우지 않는다
                out.extend(({"purpose": purpose, **({"target_id": root["target_id"]} if "target_id" in root else {}),
                             **item}, permission) for item in found if item.get("status") != "GRANTED")
    return out


def require(record, plans, *, now=None):
    """
    계획을 막는 실패가 있으면 거절

    Args:
        record: SaaS·클라우드 연결 레코드
        plans: 용도 -> 계획
        now: 현재 시각

    Raises:
        OnboardingError: PERMISSION_CHECK_REQUIRED 또는 REQUIRED_PERMISSIONS_NOT_GRANTED (409)
    """
    from cremore.engine.onboarding.onboarding_model import OnboardingError

    missing = blockers(record, plans, now=now)
    if missing:
        code = "PERMISSION_CHECK_REQUIRED" if missing[0].get("detail") == "PERMISSION_CHECK_REQUIRED" else "REQUIRED_PERMISSIONS_NOT_GRANTED"
        raise OnboardingError(code, FailureReason.CONFLICT)


def core_purposes(record):
    """
    이 연결의 인증 방식이 이 제품에서 맡는 핵심 기능

    평문 노출 검사는 범위를 골라 켜는 연결이라 핵심 기능이 아니다(콘텐츠 검사 위치 연결에서 정한다).

    Args:
        record: SaaS·클라우드 연결 레코드 (provider·edition·auth_method)

    Returns:
        list[str]: 기능 목록 (descriptor 순서)
    """
    return [purpose for purpose in catalog.descriptor(record["provider"])["purposes"] if purpose != "exposure"
            and any(method["id"] == record["auth_method"]
                    for method in catalog.methods_for(record["provider"], [purpose], record["edition"]))]


def readiness(record, *, checking=False):
    """
    핵심 기능마다 지금의 준비 상태와 그 까닭 하나 (표시용, 자격증명·SaaS·클라우드 응답은 나가지 않는다)

    기능을 켜고 끄는 선택이 아니라 확인 결과를 보인다. 까닭이 다르면 상태도 다르다:

    * READY: 막는 답이 없다 (active가 False면 아직 시작 전). unverified가 있으면 그 권한은 부를 대상이 없어 확인하지 못했다.
      unavailable이 있으면 그 권한(일부만 막는 권한)은 그 요금제·구성에 없어 빠졌다(UNSUPPORTED_DETAILS — 다시 확인해도 풀리지 않는다)
    * PARTIAL: 기능은 돌지만 일부만 충족했다 (descriptor의 partial 권한이 막혔다 — permission·detail이 빠진 부분)
    * CHECKING: 확인하는 중이다
    * AUTH_UNCONFIRMED: 기본 인증·연결 대상부터 확인되지 않았다 (정상 연결로 보이면 안 된다)
    * NEEDS_ACTION: 권한이나 자격증명이 없다 (permission·detail이 할 일을 가리킨다)
    * UNSUPPORTED: SaaS·클라우드·구성이 아직 지원 전이다 (권한을 더 주어도 풀리지 않는다)
    * CHECK_FAILED: 확인 요청이 실패했거나 답을 받지 못했다 (권한 부족으로 단정하지 않는다)
    * NOT_APPLICABLE: 이 연결의 대상에는 해당하지 않는다
    * REVIEW_REQUIRED: 관리자가 꺼 둔(또는 고르지 않은) 기능이다. 관리자가 설정을 저장하기 전에는 켜지 않는다

    Args:
        record: SaaS·클라우드 연결 레코드
        checking: 권한 확인 작업이 돌고 있는지

    Returns:
        list[dict]: {purpose, state, active, 있으면 permission·detail·target_ids·held_targets·unverified}. 수집을 시작하지 않은
        연결(초안·인증만 한 연결)과 멈춘 연결은 빈 목록이다(그 상태가 먼저다)
    """
    checks = record.get("checks") or {}
    plans = record.get("plans") or {}
    if record["status"] != "ACTIVE" or not plans:
        return []
    module = catalog.module(record["provider"])
    base, unsupported = getattr(module, "BASE_PERMISSIONS", ()), getattr(module, "UNSUPPORTED_DETAILS", ())
    disabled = set(record.get("disabled_purposes") or [])
    held = set(checks.get("held_purposes") or [])
    held_targets = checks.get("held_targets") or {}
    from cremore.engine.onboarding.onboarding_model import check_digest

    unchecked = (not checks.get("checked_at") or bool(checks.get("stale"))
                 or bool(checks.get("digest")) and checks["digest"] != check_digest(record))
    out = []
    core = core_purposes(record)
    if not any(purpose in plans or purpose in record["purposes"] for purpose in core):
        return []  # 콘텐츠 검사 위치만 연결했다: 계정 기능은 계정 연결에서 준비한다
    for purpose in core:
        active = purpose in plans and purpose not in disabled
        entry = {"purpose": purpose, "active": active}
        paused = sorted(target_id for target_id, reasons in held_targets.items() if purpose in reasons)
        if paused:
            entry["held_targets"] = paused
        if purpose in disabled:
            out.append({**entry, "state": "REVIEW_REQUIRED"})
            continue
        if purpose not in record["purposes"]:
            # 연결에 없는 기능: 대상마다 보류한 까닭이 있으면 그것. 그 밖에는 고르지 않은 기능이라 보이지 않는다
            # (기능은 체크한 것만 쓴다 — 고르지 않은 기능을 '설정 확인 필요'로 보이면 할 일이 없는 경고가 된다)
            reasons = [held_targets[target_id][purpose] for target_id in paused]
            if not reasons:
                continue
            state, first = _hold_state(reasons, base, unsupported)
        elif not active and purpose not in held:
            # 예전 설정에서 고르기만 하고 켜지 않은 기능: 읽는 범위를 스스로 늘리지 않는다
            state, first = "REVIEW_REQUIRED", {}
        else:
            # 켜고 끌 때의 관문(blockers)과 달리 근거의 나이는 보지 않는다: 지난 확인의 답이 지금 상태다
            asked = (checks.get("requested_plans") or {}).get(purpose, plans.get(purpose) if active else None)
            failed, partial, unverified = ([], [], []) if asked is None or unchecked else _answers(record, {purpose: asked})
            # 그 요금제·구성에 없어 일부만 빠진 것(GitLab Free·CE의 감사 로그)은 다시 확인해도 풀리지 않는다: 일부 충족(할 일)으로
            # 세지 않고 unavailable로만 보인다
            unavailable = [item for item in partial if item.get("detail") in unsupported]
            partial = [item for item in partial if item not in unavailable]
            if asked is None or unchecked:
                state, first = "CHECKING" if checking else "CHECK_FAILED", {"detail": "PERMISSION_CHECK_REQUIRED"}
            elif failed:
                state, first = _hold_state(failed, base, unsupported, checks.get("error"))
            elif partial:
                # 기능은 돈다: 나머지 권한으로 읽은 것은 남기고, 빠진 부분만 까닭으로 보인다(준비 완료가 아니다)
                state, first = "PARTIAL", partial[0]
            else:
                state, first = "READY", {}
            blocked = sorted({item["target_id"] for item in failed + partial if item.get("target_id")})
            if blocked:
                entry["target_ids"] = blocked
            # 부를 대상이 없어 확인하지 못한 권한: 막지 않지만 확인했다고 하지 않는다
            seen = dict.fromkeys((item["permission"], item.get("detail")) for item in unverified)  # 권한 선언 순서
            if seen and state in ("READY", "PARTIAL"):
                entry["unverified"] = [{"permission": p, "detail": d} for p, d in seen]
            gone = dict.fromkeys((item["permission"], item.get("detail")) for item in unavailable)
            if gone and state in ("READY", "PARTIAL"):
                entry["unavailable"] = [{"permission": p, "detail": d} for p, d in gone]
        entry.update({key: first[key] for key in ("permission", "detail") if first.get(key)})
        out.append({**entry, "state": state})
    return out


def _hold_state(failed, base, unsupported, error=None):
    """막는 답들에서 상태와 그 까닭 하나: 기본 인증, 없는 권한, 지원 전 구성, 그 밖에는 확인 실패 순으로 고른다"""
    basic = next((item for item in failed if item.get("permission") in base), None)
    if error or basic:
        return "AUTH_UNCONFIRMED", basic or failed[0]
    missing = next((item for item in failed if item.get("status") == "MISSING"), None)
    if missing:
        return "NEEDS_ACTION", missing
    blocked = next((item for item in failed if item.get("detail") in unsupported), None)
    return ("UNSUPPORTED", blocked) if blocked else ("CHECK_FAILED", failed[0])


def scope_reduction(existing, fields):
    """
    범위 변경이 루트를 통째로 빼거나 ID를 제외하기만 하는지 (그러면 새 접근을 얻지 않는다)

    Args:
        existing: 기존 범위 (없으면 None)
        fields: 새 범위 필드 (selected_roots·excluded_ids)

    Returns:
        bool: 줄이기만 하면 True (기존 범위가 없으면 고른 루트가 없을 때만 True). 새 리소스도 읽기를 새로 켜면 줄이기가 아니다
    """
    widens = fields.get("include_new_resources", False) and not getattr(existing, "include_new_resources", False)
    if existing is None:
        return not fields["selected_roots"] and not widens
    old = {r["resource_id"]: r for r in existing.selected_roots}
    return (not widens and all(old.get(r["resource_id"]) == r for r in fields["selected_roots"])
            and set(existing.excluded_ids) <= set(fields["excluded_ids"]))


def require_scope(repo, kind, cid, fields, existing=None):
    """
    범위 변경의 권한 관문 (처음 마법사와 기존 범위 API에 같은 관문을 쓴다)

    줄이기만 하면 통과한다. 아니면 소유 SaaS·클라우드 연결이 ACTIVE이고 노출 권한이 승인돼 있어야 하며, 고른 루트는 최근에
    새로 고친 같은 카탈로그 스냅숏(같은 인증 revision)에 선택할 수 있는 항목으로 있어야 한다.

    Args:
        repo: 저장소
        kind: "aws"면 AWS 계정, 그 밖은 콘텐츠 연결
        cid: AWS 계정 또는 콘텐츠 연결 ID
        fields: 새 범위 필드 (selected_roots·excluded_ids·catalog_snapshot_id)
        existing: 기존 범위

    Raises:
        OnboardingError: PROVIDER_CONNECTION_NOT_ACTIVE·SCOPE_CATALOG_RECHECK_REQUIRED·ONBOARDING_RESOURCES_INVALID(409)
            또는 권한 점검 오류
    """
    from cremore.engine.onboarding import onboarding_model
    from cremore.engine.onboarding.connection_store import ProviderConnectionStore, active_plans
    from cremore.engine.scanning import scope_engine as scope
    from cremore.engine.store.catalog_store import CatalogStore

    if scope_reduction(existing, fields):
        return
    owner = ProviderConnectionStore(repo).parent_of("aws_account" if kind == "aws" else "content", cid)
    if owner:
        record = connection_record(repo, owner)
        if record["status"] != "ACTIVE" or "exposure" not in active_plans(record):
            raise onboarding_model.OnboardingError("PROVIDER_CONNECTION_NOT_ACTIVE", FailureReason.CONFLICT)
        require(record, {"exposure": record["plans"]["exposure"]})
    ids = [r["resource_id"] for r in fields["selected_roots"]]
    listed = CatalogStore(repo).selected(kind, cid, ids)
    now = datetime.now(UTC)
    if (listed is None or listed.snapshot_id != fields["catalog_snapshot_id"]
            or listed.refreshed_at is None or listed.refreshed_at.tzinfo is None
            or not now - CHECK_MAX_AGE <= listed.refreshed_at <= now):
        raise onboarding_model.OnboardingError("SCOPE_CATALOG_RECHECK_REQUIRED", FailureReason.CONFLICT)
    current = (repo.get_aws_account if kind == "aws" else repo.get_connection)(cid)
    if current is None or listed.auth_revision != scope.auth_revision(kind, current):
        raise onboarding_model.OnboardingError("SCOPE_CATALOG_RECHECK_REQUIRED", FailureReason.CONFLICT)
    by_id = {r["id"]: r for r in listed.items}
    if any(i not in by_id or not scope.selectable(by_id[i]) for i in ids):
        raise onboarding_model.OnboardingError("ONBOARDING_RESOURCES_INVALID", FailureReason.CONFLICT)
