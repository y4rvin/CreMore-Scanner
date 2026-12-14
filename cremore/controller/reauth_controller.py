"""
위험도 기준 API(판정 방식·가중치·반영 비율·등급 기준 점수·조건 규칙과 맞는 규칙이 없을 때의 등급)

1. GET: 지금 값·기본·규칙 수 상한·바꾼 기록
2. PUT: 요청 하나에 바로 확정한다 — 감사 행과 업무 변경이 한 트랜잭션이라 감사를 쓰지 못하면 바뀌지 않는다
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field, StrictInt, StrictStr

from cremore.controller.control_dependency import Person, control_core, idempotent, operator
from cremore.service import risk_criteria_service as risk_criteria

router = APIRouter()


class RiskRuleBody(BaseModel):
    """규칙 하나: 조건마다 고른 선택지(조건·선택지·등급은 서비스가 엔진 규칙으로 본다)"""

    model_config = ConfigDict(extra="forbid")
    when: dict[StrictStr, list[StrictStr]]
    level: StrictStr


class RiskCriteriaBody(BaseModel):
    """기준 전체(값의 범위·가중치 합·기준 점수 순서는 서비스가 엔진 규칙으로 본다)"""

    model_config = ConfigDict(extra="forbid")
    mode: StrictStr
    weights: dict[StrictStr, StrictInt]
    ratios: dict[StrictStr, dict[StrictStr, StrictInt]]
    thresholds: dict[StrictStr, StrictInt]
    rules: list[RiskRuleBody]
    default_level: StrictStr
    # 이전 클라이언트가 보낸 사유는 감사 기록에 유지한다.
    reason: str | None = Field(default=None, max_length=1000)


@router.get("/api/v1/settings/risk-criteria", operation_id="get_risk_criteria")
def get_risk_criteria(request: Request, _who: Person = Depends(operator)) -> dict:
    """위험도 기준(지금 판정 방식·가중치·반영 비율·기준 점수·규칙과 기본 등급, 기본, 규칙 수 상한, 바꾼 기록)"""
    return risk_criteria.view(control_core(request))


@router.put("/api/v1/settings/risk-criteria", operation_id="put_risk_criteria")
def put_risk_criteria(body: RiskCriteriaBody, request: Request, who: Person = Depends(operator)) -> dict:
    """위험도 기준 바꾸기(바로 적용). 감사에 이전 → 새 값이 남고 저장된 노출은 새 기준으로 다시 매긴다"""
    svc = control_core(request)

    def run() -> dict:
        change = risk_criteria.change(svc, body.model_dump())
        with svc.store.tx() as conn:
            risk_criteria.set_criteria(svc, conn, who.subject, change, uuid.uuid4())
        return risk_criteria.view(svc)

    return idempotent(request, who, body.model_dump(), run)
