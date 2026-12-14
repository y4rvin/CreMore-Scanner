"""
회사의 위험도 기준(판정 방식·요소 가중치·하위 범주 반영 비율·등급 기준 점수·조건 규칙과 맞는 규칙이 없을 때의 등급)

1. view: 지금 기준·기본·규칙 수 상한·바꾼 기록(감사에서 최근 20건)
2. change: 바꾸기 요청 검사. 틀린 값(가중치 합이 100이 아님 등)·바뀌는 것 없음은 VALIDATION_FAILED
3. set_criteria: 바꾸기 확정(요청 하나에 바로). 요청이 본 값과 지금 값이 다르면(그사이 다른 요청이 바꿨으면) PLAN_CHANGED.
   감사(바뀐 칸의 이전 → 새 값, 선택 사유, 바꾸기 ID change_id)와 SIEM 대기열을 같은 트랜잭션에 남긴다. 저장된 노출은 작업자의
   다시 평가가 다이제스트 변화로 새 기준에 맞춰 다시 매긴다
"""

from __future__ import annotations

import json
import uuid

from cremore.engine.risk import risk_score_engine as risk
from cremore.engine.risk.risk_criteria_store import KEY, from_value
from cremore.service.control_errors import ControlPlaneError

TARGET = uuid.uuid5(uuid.NAMESPACE_URL, "cremore:risk_criteria")
HISTORY = 20
EVENT = "risk_criteria.changed"


def _current(svc, conn, *, lock=False) -> tuple[risk.Criteria, dict | None]:
    """지금 기준과 그 설정 행(틀린 저장 값은 기본 기준과 None — 그 행의 바꾼 사람·시각을 기준의 것처럼 보이지 않는다)"""
    row = svc.store.get(conn, "installation_settings", key=KEY, lock=lock)
    now, kept = from_value((row or {}).get("value"))
    return now, row if kept else None


def _wanted(body: dict) -> risk.Criteria:
    """요청의 기준(틀리면 ValueError — 엔진의 검사 코드)"""
    return risk.criteria_from({name: body.get(name) for name in risk.DEFAULT_VALUE})


def view(svc) -> dict:
    """
    설정 화면의 위험도 기준

    Returns:
        dict: mode·weights·ratios·thresholds·rules·default_level·custom(기본과 다른지)·default·max_rules·updated_by·
            updated_at·history[{at, actor, changes, reason, change_id}]
    """
    events = svc.store.table("finding_events")
    with svc.store.tx() as conn:
        now, row = _current(svc, conn)
        rows = svc.store.find(conn, "finding_events", where={"target_type": "risk_criteria", "target_id": TARGET,
                                                             "event_type": EVENT},
                              order_by=[events.c.created_at.desc(), events.c.id.desc()], limit=HISTORY)
    history = []
    for item in rows:
        try:
            note = json.loads(item["note"] or "{}")
        except ValueError:
            note = {}
        history.append({"at": item["created_at"], "actor": item["actor"], "changes": note.get("changes") or {},
                        "reason": note.get("reason"), "change_id": note.get("change_id")})
    return {**risk.criteria_value(now), "custom": now != risk.DEFAULT_CRITERIA,
            "default": risk.criteria_value(risk.DEFAULT_CRITERIA), "max_rules": risk.MAX_RULES,
            "updated_by": row["updated_by"] if row else None, "updated_at": row["updated_at"] if row else None,
            "history": history}


def change(svc, body: dict) -> dict:
    """
    바꾸기 요청 검사

    Args:
        body: mode·weights·ratios·thresholds·rules·default_level, 선택 항목 reason

    Returns:
        dict: set_criteria에 넘길 본문(요청이 본 지금 값 base 포함)
    """
    reason = str(body.get("reason") or "").strip() or None
    try:
        wanted = _wanted(body)
    except ValueError as exc:
        raise ControlPlaneError("VALIDATION_FAILED", details={"risk_criteria": str(exc)}) from None
    with svc.store.tx() as conn:
        now, _ = _current(svc, conn)
    if wanted == now:
        raise ControlPlaneError("VALIDATION_FAILED", details={"risk_criteria": "unchanged"})
    return {**risk.criteria_value(wanted), "reason": reason, "base": risk.criteria_value(now)}


def set_criteria(svc, conn, actor: str, body: dict, change_id) -> dict:
    """
    위험도 기준 바꾸기 확정. 요청이 본 값(base) 뒤에 다른 요청이 먼저 바꿨으면 PLAN_CHANGED

    Args:
        conn: 부른 쪽 트랜잭션(감사 행과 업무 변경이 함께 커밋·롤백된다)
        actor: 수행자
        body: change가 돌려준 본문
        change_id: 이 바꾸기의 ID(요청마다 새 UUID — 감사 note와 화면 기록에 남는다)

    Returns:
        dict: 저장 뒤의 기준
    """
    # 두 요청의 확정이 겹쳐도 하나씩 돈다(행이 아직 없는 첫 저장도). 뒤에 온 쪽은 base 비교에서 PLAN_CHANGED
    svc.store.lock_record(conn, f"installation_settings:{KEY}")
    now, _ = _current(svc, conn, lock=True)
    if body.get("base") != risk.criteria_value(now):
        raise ControlPlaneError("PLAN_CHANGED")
    try:
        new = _wanted(body)
    except ValueError:
        raise ControlPlaneError("VALIDATION_FAILED", details={"risk_criteria": "invalid"}) from None
    before, after = risk.criteria_value(now), risk.criteria_value(new)
    # 바뀐 칸(mode·weights·ratios·thresholds·rules·default_level)만 이전 → 새 값
    changes = {name: [before[name], after[name]] for name in after if before[name] != after[name]}
    if not changes:
        raise ControlPlaneError("PLAN_CHANGED")
    svc.store.upsert(conn, "installation_settings", ("key",), key=KEY, value=after,
                     updated_by=actor, updated_at=svc.now())
    note = json.dumps({"changes": changes, "reason": body.get("reason"), "change_id": str(change_id)},
                      ensure_ascii=False, sort_keys=True)
    svc.audit(conn, "risk_criteria", TARGET, actor, EVENT, note=note,
              from_status="DEFAULT" if now == risk.DEFAULT_CRITERIA else "CUSTOM",
              to_status="DEFAULT" if new == risk.DEFAULT_CRITERIA else "CUSTOM")
    return after
