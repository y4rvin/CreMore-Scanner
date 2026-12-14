"""
감사 기록 controller

1. 최근 감사 기록('내 기록'이면 수행자 operator의 행위만)
2. 이상 징후 후보
3. 점검 기록·보존과 시각 상태·사유를 받는 내려받기
4. 감사 기록 해시 체인 무결성 검사와, 검사가 찾은 문제 인정
"""

from __future__ import annotations

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator

from cremore.config import (
    API_AUDIT_PAGE_SIZE,
)
from cremore.controller.control_dependency import Person, operator
from cremore.controller.dependency import app_context
from cremore.service import audit_integrity_service as audit_integrity
from cremore.service import audit_service

router = APIRouter()
AuditValues = Annotated[list[str] | None, Query()]
ActorGroup = Literal["operator", "system"]


def _scope(who: Person, actors, mine: bool):
    """볼 행위자: '내 기록'이면 수행자(operator)만, 아니면 요청한 필터 그대로"""
    return [who.subject] if mine else actors


class AuditAcknowledgement(BaseModel):
    """관리자가 살펴본 감사 체인 문제 인정 요청 (문제마다 마지막 검사가 준 ``ack`` 키와 사유)"""

    model_config = ConfigDict(extra="forbid")
    items: list[str] = Field(min_length=1, max_length=100)
    reason: str = Field(min_length=1, max_length=500)

    @field_validator("items")
    @classmethod
    def known(cls, value):
        """
        문제 키가 모두 검사가 주는 형식(KIND@seq:N#evidence)이고 서로 다른지 확인

        Args:
            value: 인정할 문제 키 목록

        Returns:
            list[str]: 검증을 통과한 문제 키 목록, 형식이 틀리거나 겹치면 ValueError(AUDIT_ACK_INVALID)
        """
        if any(not audit_integrity.ITEM.match(item) for item in value) or len(set(value)) != len(value):
            raise ValueError("AUDIT_ACK_INVALID: items are distinct problem keys (KIND@seq:N#evidence) from the last check")
        return value

    @field_validator("reason")
    @classmethod
    def said(cls, value):
        """
        사유가 공백만이 아니고 출력 가능한 문자로만 되어 있는지 확인, 앞뒤 공백은 뗀다

        Args:
            value: 인정 사유

        Returns:
            str: 앞뒤 공백을 뗀 사유, 비었거나 출력할 수 없는 글자가 있으면 ValueError(AUDIT_ACK_REASON_REQUIRED)
        """
        if not value.strip() or not value.isprintable():
            raise ValueError("AUDIT_ACK_REASON_REQUIRED")
        return value.strip()


class AuditReview(BaseModel):
    """감사 기록 점검 한 번: 점검한 기간·결과·발견한 것·한 조치"""

    model_config = ConfigDict(extra="forbid")
    since: AwareDatetime
    until: AwareDatetime
    result: Literal["NO_ISSUES", "ACTION_TAKEN", "FOLLOW_UP"]
    findings: str = Field(default="", max_length=1000)
    actions: str = Field(default="", max_length=1000)

    @field_validator("findings", "actions")
    @classmethod
    def printable(cls, value):
        """줄바꿈은 두고 그 밖의 제어 문자는 받지 않는다, 앞뒤 공백은 뗀다"""
        if not value.replace("\n", " ").isprintable():
            raise ValueError("AUDIT_REVIEW_TEXT_INVALID")
        return value.strip()


class AuditExport(BaseModel):
    """감사 기록 내려받기: 사유(필수)와 목록과 같은 조건"""

    model_config = ConfigDict(extra="forbid")
    reason: str = Field(min_length=2, max_length=500)
    since: AwareDatetime | None = None
    until: AwareDatetime | None = None
    action: list[str] = Field(default_factory=list, max_length=50)
    actor_group: ActorGroup | None = None
    actor: list[str] = Field(default_factory=list, max_length=50)
    target: list[str] = Field(default_factory=list, max_length=50)
    subject: str | None = Field(default=None, pattern="^[A-Za-z0-9-]{8,36}$")
    mine: bool = False

    @field_validator("reason")
    @classmethod
    def said(cls, value):
        """사유가 공백만이 아니고 출력 가능한 문자로만 되어 있는지 확인, 앞뒤 공백은 뗀다"""
        if not value.strip() or not value.isprintable():
            raise ValueError("AUDIT_EXPORT_REASON_REQUIRED")
        return value.strip()


"""
감사 기록
/api/v1/audit
"""
@router.get("/api/v1/audit")
def audit(_who: Person = Depends(operator), limit: int = API_AUDIT_PAGE_SIZE, ctx=Depends(app_context)) -> list[dict]:
    """
    최근 감사 기록, 최근 것부터 (limit은 1~1000으로 자른다)

    Args:
        _who: 수행자 (값은 쓰지 않는다)
        limit: 돌려줄 기록 수 (1~1000으로 잘린다, 기본 200)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        list[dict]: 감사 기록, 최근 것부터
    """
    return audit_service.audit_log(ctx.repo, limit)


@router.get("/api/v1/audit/page", operation_id="audit_history_page")
def audit_history_page(since: AwareDatetime | None = None, until: AwareDatetime | None = None,
                       q: str = Query("", max_length=500), action: AuditValues = None,
                       actor: AuditValues = None, target: AuditValues = None,
                       actor_group: ActorGroup | None = None,
                       alias: AuditValues = None, cursor: str | None = Query(None, max_length=180),
                       before: str | None = Query(None, max_length=180),
                       limit: int = Query(50, ge=1, le=1000), record_id: str | None = Query(None, max_length=80),
                       subject: str | None = Query(None, pattern="^[A-Za-z0-9-]{8,36}$"), mine: bool = False,
                       who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """보존 중인 공개 감사 행을 조회 조건에 맞춰 최신 시각·ID 순으로 읽는다(subject: 대상 ID 하나, mine: 내 행위만)."""
    return audit_service.history_page(ctx.repo, since=since, until=until, q=q, actions=action,
                                      actors=_scope(who, actor, mine), targets=target, aliases=alias or (), cursor=cursor,
                                      limit=limit, record_id=record_id, before_id=before, subject=subject,
                                      actor_group=actor_group,
                                      settings=ctx.settings)


@router.get("/api/v1/audit/facets", operation_id="audit_history_facets")
def audit_history_facets(since: AwareDatetime | None = None, until: AwareDatetime | None = None, mine: bool = False,
                         who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """선택 기간의 전체 건수와 필터 선택지 (mine이면 수행자 operator의 행위만)."""
    return audit_service.history_facets(ctx.repo, since, until, _scope(who, (), mine))


@router.get("/api/v1/audit/signals", operation_id="audit_signals")
def audit_signals(since: AwareDatetime | None = None, until: AwareDatetime | None = None, mine: bool = False,
                  zone: str = Query("UTC", max_length=64, pattern=r"^[A-Za-z0-9_+/-]+$"),
                  who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """기간 안의 이상 징후 후보: 대량 개인정보 조회·내려받기, 거절·실패 반복, 업무시간 밖 행위(zone 시간대 기준)."""
    return audit_service.signals(ctx.repo, since, until, _scope(who, (), mine), zone)


@router.get("/api/v1/audit/status", operation_id="audit_status")
def audit_status(_who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """보존(지우지 않음, 가장 오래된 기록)·마지막 점검과 다음 점검일·API와 DB 시각 차."""
    return audit_service.status(ctx.repo)


@router.post("/api/v1/audit/reviews", operation_id="record_audit_review")
def record_audit_review(body: AuditReview, who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """감사 기록 점검 한 번을 남긴다(점검자는 요청한 관리자). 글에 비밀값이 보이면 400."""
    return audit_service.record_review(ctx, who.subject, since=body.since, until=body.until, result=body.result,
                                       findings=body.findings, actions=body.actions)


@router.post("/api/v1/audit/export", operation_id="export_audit_records")
def export_audit_records(body: AuditExport, who: Person = Depends(operator),
                         ctx=Depends(app_context)) -> dict:
    """사유를 받아 목록과 같은 조건의 감사 기록을 내려준다. 내려받기 자체가 사유·건수와 함께 감사 행으로 먼저 남는다."""
    scope = {"since": body.since, "until": body.until, "actions": body.action, "actors": _scope(who, body.actor, body.mine),
             "actor_group": body.actor_group, "targets": body.target, "subject": body.subject}
    return audit_service.export(ctx, who.subject, reason=body.reason, scope=scope)


"""
감사 기록 무결성
/api/v1/audit/integrity
"""
@router.get("/api/v1/audit/integrity", operation_id="audit_integrity_check")
def audit_integrity_check(_who: Person = Depends(operator),
                          anchor_seq: int | None = None, anchor_mac: str | None = None,
                          problem_offset: int = Query(default=0, ge=0), ctx=Depends(app_context)) -> dict:
    """
    감사 기록 해시 체인 검사, CreMore 밖에 둔 머리(anchor_seq·anchor_mac)와도 맞춰 볼 수 있다

    Args:
        _who: 수행자 (값은 쓰지 않는다)
        anchor_seq: CreMore 밖에 둔 체인 머리의 위치 (anchor_mac과 함께 줄 때만 대조한다)
        anchor_mac: 그 위치의 체인 MAC (소문자 16진수 64자)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 검사 결과 (상태, 확인한 위치, 머리, 문제 목록, anchor 상태)
    """
    return audit_service.integrity_check(ctx.repo, ctx.settings, anchor_seq, anchor_mac, problem_offset=problem_offset)


# 감사 기록 체인 문제 인정
# /api/v1/audit/integrity/acknowledge
@router.post("/api/v1/audit/integrity/acknowledge")
def acknowledge_audit_problems(body: AuditAcknowledgement, who: Person = Depends(operator),
                               ctx=Depends(app_context)) -> dict:
    """
    지금 열린 문제를 지금 모습 그대로 인정한다. 인정도 체인에 묶이는 감사 행이다

    Args:
        body (AuditAcknowledgement): 관리자가 살펴본 감사 체인 문제 인정 요청 (문제마다 마지막 검사가 준 ``ack`` 키와 사유)
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: {'acknowledged': 인정한 문제 수}
    """
    return audit_service.acknowledge(ctx, who.subject, body.items, body.reason)
