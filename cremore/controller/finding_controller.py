"""발견 리소스의 HTTP 입구.

1. 요청 모델과 인증 의존성으로 입력을 확인한다.
2. 서비스가 처리한 결과를 기존 HTTP 형식으로 돌려준다.
3. 라우터 묶음은 main에서 기존 등록 순서를 유지하도록 조립한다.
"""

from __future__ import annotations

import datetime as _dt
import uuid
from typing import Literal

from fastapi import APIRouter, Depends, Query, Response
from fastapi.encoders import jsonable_encoder
from pydantic import BaseModel, ConfigDict, Field, StrictInt

from cremore.config import (
    API_FINDING_PAGE_SIZE,
)
from cremore.controller.control_dependency import Person, operator
from cremore.controller.dependency import app_context
from cremore.controller.response_helper import parse_uuid
from cremore.controller.text_request_model import TextBody
from cremore.engine.governance.contact_delivery_engine import BODY_MAX, SUBJECT_MAX
from cremore.engine.governance.contact_setting_store import MAX_RECIPIENTS
from cremore.service import (
    credential_service,
    finding_annotation_service,
    finding_service,
    siem_destination_service,
)
from cremore.service.finding_annotation_service import MAX_TEXT, STAGES, STEP_STATES

router = APIRouter()


get_finding_router = APIRouter()
context_router = APIRouter()
rescan_profiles_router = APIRouter()
forward_finding_router = APIRouter()
annotations_router = APIRouter()
send_contact_router = APIRouter()


class ResolveRequest(BaseModel):
    """해결·다시 열기 사유"""

    resolution: str = Field(default="", max_length=500)


class RemediationResolveRequest(ResolveRequest):
    """조치 탭에서 완료를 확정하면 담당자가 확인한 주석 버전도 받는다."""

    annotations_revision: StrictInt | None = Field(default=None, ge=0)


class ReasonRequest(BaseModel):
    """오탐·무시 사유 코드"""

    reason_code: str = Field(default="", max_length=500)


class BulkTriageRequest(BaseModel):
    """함께 판정하는 여러 발견. 기록은 발견마다 따로 남는다"""

    finding_ids: list[uuid.UUID] = []
    reason_code: str = Field(default="", max_length=500)


MAX_TAGS = 20


CHANNELS = ("mail", "slack")


TEMPLATES = ("info", "revoke", "purpose", "scope")


class _Revised(BaseModel):
    """주석을 바꾸는 요청의 공통 칸: revision은 요청이 읽은 주석의 판"""

    model_config = ConfigDict(extra="forbid")
    revision: StrictInt = Field(ge=0)


class TagsBody(_Revised):
    """태그 바꾸기 요청"""

    tags: list[str] = Field(max_length=MAX_TAGS)


class StageBody(_Revised):
    """검토 단계 바꾸기 요청"""

    stage: Literal[STAGES]


class StepBody(_Revised):
    """조치 단계 하나의 상태·댓글 바꾸기 요청 (comment가 None이면 전의 댓글을 둔다)"""

    status: Literal[STEP_STATES]
    comment: str | None = Field(default=None, max_length=MAX_TEXT)


class ContactBody(_Revised):
    """담당자에게 물었다는 기록 요청 (CreMore가 보내지 않은 연락)"""

    channel: Literal[CHANNELS]
    template: Literal[TEMPLATES]
    recipients: StrictInt = Field(ge=1, le=500)
    owner_contact: bool | None = None
    due_at: _dt.date


class SendBody(_Revised):
    """CreMore가 직접 보내는 연락 요청 (받는 주소와 글은 기록에 남지 않는다)"""

    channel: Literal[CHANNELS]
    template: Literal[TEMPLATES]
    due_at: _dt.date
    to: list[str] = Field(min_length=1, max_length=MAX_RECIPIENTS)
    owner_address: str | None = Field(default=None, max_length=320)
    subject: str = Field(default="", max_length=SUBJECT_MAX)
    body: str = Field(min_length=1, max_length=BODY_MAX)


# 발견
# /api/v1/findings
@router.get("/api/v1/findings")
def list_findings(
    response: Response,
    _who: Person = Depends(operator),
    severity: str | None = None,
    workflow_status: str | None = None,
    provider: str | None = None,
    limit: int = Query(default=API_FINDING_PAGE_SIZE, ge=1, le=500),
    cursor: uuid.UUID | None = None,
    ctx=Depends(app_context),
) -> list[dict]:
    """
    발견 목록 한 페이지 (다음 페이지 커서는 X-Next-Cursor 헤더)

    Args:
        response: 응답 (쪽 넘김 헤더 X-Page-Limit·X-Next-Cursor를 단다)
        _who: 수행자
        severity: 이 심각도만 (대소문자 무관)
        workflow_status: 이 처리 상태만 (대소문자 무관)
        provider: 이 SaaS·클라우드만
        limit: 쪽 크기 (1~500, 기본 200)
        cursor: 이전 쪽의 X-Next-Cursor 값 (없으면 처음부터)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        list[dict]: 심각도 순 발견 요약 한 쪽 (다음 쪽 커서는 X-Next-Cursor 헤더)
    """
    findings, next_cursor = finding_service.list_findings(
        ctx.repo, ctx.settings, limit, cursor, severity=severity, workflow_status=workflow_status,
        provider=provider, encode=jsonable_encoder)
    if next_cursor is not None:
        response.headers["X-Next-Cursor"] = next_cursor
    response.headers["X-Page-Limit"] = str(limit)
    return findings


# 발견
# /api/v1/findings/{finding_id}
@get_finding_router.get("/api/v1/findings/{finding_id}", operation_id="get_finding")
def get_finding(finding_id: uuid.UUID, _who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    발견 하나의 상세

    Args:
        finding_id: 발견 ID
        _who: 수행자
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 발견 상세 (원문 비밀이나 식별자는 없다)
    """
    detail = finding_service.finding_detail(ctx.repo, ctx.settings, finding_id, ctx.orchestrator)
    return detail


# 발견
# /api/v1/findings/{finding_id}/acknowledge
@get_finding_router.post("/api/v1/findings/{finding_id}/acknowledge")
def acknowledge_finding(
    finding_id: uuid.UUID, who: Person = Depends(operator), ctx=Depends(app_context)
) -> dict:
    """
    발견 확인 (ACKNOWLEDGED)

    Args:
        finding_id: 발견 ID
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: id, workflow_status
    """
    return finding_service.acknowledge(ctx, finding_id, who.subject)


# 발견
# /api/v1/findings/{finding_id}/resolve
@get_finding_router.post("/api/v1/findings/{finding_id}/resolve")
def resolve_finding(
    finding_id: uuid.UUID, body: RemediationResolveRequest, who: Person = Depends(operator),
    ctx=Depends(app_context),
) -> dict:
    """
    발견 해결 (RESOLVED)

    Args:
        finding_id: 발견 ID
        body: 해결 사유와 조치 탭에서 확인한 주석 버전(선택)
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: id, workflow_status, resolution
    """
    return finding_service.resolve(
        ctx, finding_id, body.resolution, who.subject, annotations_revision=body.annotations_revision
    )


# 발견
# /api/v1/findings/{finding_id}/reopen
@get_finding_router.post("/api/v1/findings/{finding_id}/reopen")
def reopen_finding(
    finding_id: uuid.UUID, body: ResolveRequest, who: Person = Depends(operator),
    ctx=Depends(app_context),
) -> dict:
    """
    발견 다시 열기 (OPEN, 학습된 오탐 프로필이 닫은 발견이면 그 프로필을 끈다)

    Args:
        finding_id: 발견 ID
        body: 다시 여는 사유 {'resolution'}
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: id, workflow_status
    """
    return finding_service.reopen(ctx, finding_id, body.resolution, who.subject)


# 발견
# /api/v1/findings/{finding_id}/false-positive
@get_finding_router.post("/api/v1/findings/{finding_id}/false-positive")
def false_positive_finding(
    finding_id: uuid.UUID, body: ReasonRequest, who: Person = Depends(operator),
    ctx=Depends(app_context),
) -> dict:
    """
    분석가 판정: 일치한 값은 자격증명이 아니다. 감사 기록이 남고 다시 열 수 있다

    Args:
        finding_id: 발견 ID
        body: 사유 코드 {'reason_code'} (없으면 FALSE_POSITIVE_CONFIRMED)
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: id, workflow_status
    """

    return finding_service.false_positive(ctx, finding_id, body.reason_code, who.subject)


# 발견
# /api/v1/findings/false-positive
@get_finding_router.post("/api/v1/findings/false-positive")
def false_positive_findings(
    body: BulkTriageRequest, who: Person = Depends(operator), ctx=Depends(app_context)
) -> dict:
    """
    여러 발견을 분석가 한 번의 동작으로 오탐 확정한다.
    상태 변경과 감사 기록은 발견 하나 경로처럼 하나씩 하고, 없는 ID는 전체를 실패시키지 않고 따로 알린다

    Args:
        body: {'finding_ids': 발견 ID 목록 (1~200개), 'reason_code'}
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: confirmed, missing, confirmed_count
    """

    return finding_service.false_positive_many(ctx, body.finding_ids, body.reason_code, who.subject)


# 발견
# /api/v1/findings/{finding_id}/ignore
@get_finding_router.post("/api/v1/findings/{finding_id}/ignore")
def ignore_finding(
    finding_id: uuid.UUID, body: ReasonRequest, who: Person = Depends(operator),
    ctx=Depends(app_context),
) -> dict:
    """
    결정으로 받아들였거나 범위 밖(IGNORED). 감사 기록이 남고 다시 열 수 있다

    Args:
        finding_id: 발견 ID
        body: 사유 코드 {'reason_code'} (없으면 TRIAGED)
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: id, workflow_status
    """

    return finding_service.ignore(ctx, finding_id, body.reason_code, who.subject)


# 발견
# /api/v1/findings/{finding_id}/events
@get_finding_router.get("/api/v1/findings/{finding_id}/events")
def list_events(finding_id: uuid.UUID, _who: Person = Depends(operator), ctx=Depends(app_context)) -> list[dict]:
    """
    발견 하나의 감사 기록

    Args:
        finding_id: 발견 ID
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        list[dict]: 감사 기록 (오래된 것부터)
    """
    return finding_service.finding_events(ctx.repo, finding_id)


# 발견
# /api/v1/findings/{finding_id}/context
@context_router.get("/api/v1/findings/{finding_id}/context")
def finding_context(finding_id: str, _who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    노출 파일마다의 소유자·작성자와 SaaS·클라우드가 알려 준 협업자·구성원 (상한 포함)

    Args:
        finding_id: 발견 ID
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 저장된 맥락과 진행 중인 읽기 작업
    """
    return credential_service.finding_context(ctx.repo, finding_id)


# 발견
# /api/v1/findings/{finding_id}/context
@context_router.post("/api/v1/findings/{finding_id}/context", status_code=202)
def collect_finding_context(finding_id: str, _who: Person = Depends(operator),
                            ctx=Depends(app_context)) -> dict:
    """
    맥락을 지금 다시 읽게 한다 (소스 연결마다 자기 자격증명으로, 발견마다 작업 하나)

    Args:
        finding_id: 발견 ID
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 저장된 맥락과 넣은 (또는 이미 있던) 작업, 202
    """
    return credential_service.collect_finding_context(ctx.repo, finding_id)


# 발견
# /api/v1/findings/{finding_id}/rescan-profiles
@rescan_profiles_router.get("/api/v1/findings/{finding_id}/rescan-profiles")
def rescan_profiles(finding_id: str, exposure_id: str, _who: Person = Depends(operator),
                    ctx=Depends(app_context)) -> dict:
    """
    노출을 찾은 연결의 승인된, 준비된(READY) 범위 프로필

    Args:
        finding_id: 발견 ID
        exposure_id: 노출 ID
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 노출을 찾은 연결과 준비된 프로필 목록 (최대 100개)
    """

    return credential_service.rescan_profiles(ctx, finding_id, exposure_id)


# 발견
# /api/v1/findings/{finding_id}/rescan-preview
@rescan_profiles_router.post("/api/v1/findings/{finding_id}/rescan-preview")
def rescan_preview(finding_id: str, body: dict, _who: Person = Depends(operator),
                   ctx=Depends(app_context)) -> dict:
    """
    승인된 프로필 하나 안에서 노출의 지금 위치만 읽는 고정 계획

    Args:
        finding_id: 발견 ID
        body: {'exposure_id', 'profile_id', 'verify'}
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 계획 ID·판·정책 다이제스트·만료와 재스캔 대상
    """

    return credential_service.rescan_preview(ctx, finding_id, body)


# 발견
# /api/v1/findings/{finding_id}/rescan
@rescan_profiles_router.post("/api/v1/findings/{finding_id}/rescan", status_code=202)
def rescan_finding(finding_id: str, body: dict, who: Person = Depends(operator),
                   ctx=Depends(app_context)) -> dict:
    """
    확인한 정확한 위치 계획을 실행 (trigger RESCAN)

    Args:
        finding_id: 발견 ID
        body: {'confirm': true, 'plan_id', 'profile_version'}
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 실행의 공개 모양, 202
    """

    return credential_service.rescan(ctx, finding_id, body, who.subject)


# 발견
# /api/v1/findings/{finding_id}/forward
@forward_finding_router.post("/api/v1/findings/{finding_id}/forward", status_code=202)
def forward_finding(finding_id: str, who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    발견 하나를 지금 모습 그대로 SIEM·웹훅 목적지로 보낸다 (``finding.forwarded``, 감사 행은 같은 트랜잭션)
    사람·발견·분마다 이벤트는 하나라서 거듭 누르면 같은 이벤트가 된다.

    Args:
        finding_id: 발견 ID
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 이벤트 ID·종류와 받을 목적지 수, 202
    """
    return siem_destination_service.forward_finding(ctx.repo, parse_uuid(finding_id, "finding_id"), who.subject)


# 발견
# /api/v1/findings/{finding_id}/annotations
@annotations_router.get("/api/v1/findings/{finding_id}/annotations")
def annotations(finding_id: uuid.UUID, _who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    발견 하나의 주석 (태그·검토 단계·조치 단계·연락)

    Args:
        finding_id: 발견 ID
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 주석 (태그·검토 단계·조치 단계·연락, 아직 없으면 빈 주석과 판 0)
    """
    return finding_annotation_service.annotations(ctx.repo, finding_id)


# 발견
# /api/v1/findings/{finding_id}/tags
@annotations_router.put("/api/v1/findings/{finding_id}/tags")
def set_tags(finding_id: uuid.UUID, body: TagsBody, who: Person = Depends(operator),
             ctx=Depends(app_context)) -> dict:
    """
    태그 바꾸기 (앞의 #과 공백을 지우고, 더하고 뺀 태그를 기록에 남긴다)

    Args:
        finding_id: 발견 ID
        body (TagsBody): 태그 바꾸기 요청
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 바뀐 주석
    """
    return finding_annotation_service.set_tags(ctx, finding_id, who.subject, revision=body.revision, requested=body.tags)


# 발견
# /api/v1/findings/{finding_id}/stage
@annotations_router.put("/api/v1/findings/{finding_id}/stage")
def set_stage(finding_id: uuid.UUID, body: StageBody, who: Person = Depends(operator),
              ctx=Depends(app_context)) -> dict:
    """
    검토 중 또는 조치 중: 확인(ACKNOWLEDGED)한 발견을 나누는 두 단계

    Args:
        finding_id: 발견 ID
        body (StageBody): 검토 단계 바꾸기 요청
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 바뀐 주석
    """
    return finding_annotation_service.set_stage(ctx.repo, finding_id, who.subject, revision=body.revision,
                                                stage=body.stage)


# 발견
# /api/v1/findings/{finding_id}/remediation/{step}
@annotations_router.put("/api/v1/findings/{finding_id}/remediation/{step}")
def set_step(finding_id: uuid.UUID, step: str, body: StepBody, who: Person = Depends(operator),
             ctx=Depends(app_context)) -> dict:
    """
    조치 단계 하나의 상태와 댓글 바꾸기

    Args:
        finding_id: 발견 ID
        step: 조치 단계 (revoke·cleanup·vault·scope·rotate·unused)
        body (StepBody): 조치 단계 하나의 상태·댓글 바꾸기 요청 (comment가 None이면 전의 댓글을 둔다)
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 바뀐 주석
    """
    return finding_annotation_service.set_step(ctx, finding_id, step, who.subject, revision=body.revision,
                                               status=body.status, comment=body.comment)


# 발견
# /api/v1/findings/{finding_id}/comments
@annotations_router.post("/api/v1/findings/{finding_id}/comments", status_code=201)
def comment(finding_id: uuid.UUID, body: TextBody, who: Person = Depends(operator),
            ctx=Depends(app_context)) -> dict:
    """
    발견 기록에 댓글 하나

    Args:
        finding_id: 발견 ID
        body (TextBody): 글 하나 (댓글·초안 검사)
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 남긴 기록 행
    """
    return finding_annotation_service.add_comment(ctx, finding_id, who.subject, body.text)


# 발견
# /api/v1/findings/{finding_id}/contacts
@annotations_router.post("/api/v1/findings/{finding_id}/contacts", status_code=201)
def contact(finding_id: uuid.UUID, body: ContactBody, who: Person = Depends(operator),
            ctx=Depends(app_context)) -> dict:
    """
    담당자에게 물었다는 것과 기한을 기록한다. CreMore는 메시지를 보내지 않는다

    Args:
        finding_id: 발견 ID
        body (ContactBody): 담당자에게 물었다는 기록 요청 (CreMore가 보내지 않은 연락)
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 연락을 적은 주석
    """
    return finding_annotation_service.record_contact(ctx.repo, finding_id, who.subject, revision=body.revision,
                                                     channel=body.channel, template=body.template,
                                                     recipients=body.recipients, due_at=body.due_at, owner_contact=body.owner_contact)


# 발견
# /api/v1/findings/{finding_id}/contacts/send
@send_contact_router.post("/api/v1/findings/{finding_id}/contacts/send")
def send_contact(finding_id: uuid.UUID, body: SendBody, who: Person = Depends(operator),
                 ctx=Depends(app_context)) -> dict:
    """
    CreMore가 직접 보내는 채널로 연락을 보내고 /contacts처럼 연락을 기록한다.
    기록에는 채널·템플릿·받은 수만 남고 글과 주소는 남지 않는다

    Args:
        finding_id: 발견 ID
        body (SendBody): CreMore가 직접 보내는 연락 요청 (받는 주소와 글은 기록에 남지 않는다)
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 받은 곳, 실패한 곳, 연락을 적은 주석 (적지 못했으면 None)
    """
    return finding_annotation_service.send_contact(ctx, finding_id, who.subject, revision=body.revision,
                                                   channel=body.channel, template=body.template,
                                                   due_at=body.due_at, to=body.to, subject=body.subject,
                                                   body=body.body, owner_address=body.owner_address)
