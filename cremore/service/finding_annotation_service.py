"""
분석가가 발견에 더하는 것: 태그·검토 단계·조치 단계·댓글·담당자 연락, 그리고 연락 발송

1. 발견이 있는지 확인 (없으면 404)
2. 자유 글은 숨는 문자도 자격증명도 없을 때만 받는다 (탐지 엔진이 메모리에서만 읽고, 기록에 비밀이 들어가지 않는다)
3. 주석은 판(revision)이 그대로일 때만 바꾸고, 바꾼 내용을 발견 기록(finding_events)에 남긴다
4. 연락 발송(send_contact)
    4-1. 채널·수신자·글·시간당 한도를 확인한다
    4-2. 발송한다
    4-3. 감사 기록 행을 먼저 남긴다
    4-4. 주석에 연락을 적는다
"""

from __future__ import annotations

import datetime as _dt
import logging

from cremore.config import (
    FINDING_ANNOTATION_WRITE_ATTEMPTS,
)
from cremore.engine.governance import contact_delivery_engine as contact_delivery
from cremore.engine.governance import contact_setting_store as delivery
from cremore.engine.model.domain_model import FindingEvent
from cremore.engine.store.annotation_store import (
    STAGES,  # noqa: F401 -- 요청 본문 검사(finding_controller)가 쓰는 단계 값
    STEP_IDS,
    STEP_STATES,  # noqa: F401 -- 요청 본문 검사(finding_controller)가 쓰는 단계 상태 값
    AnnotationConflictError,
    AnnotationStore,
)
from cremore.service.response_report_service import same_address
from cremore.service.service_error import ServiceError
from cremore.utils.failure import FailureReason
from cremore.utils.logger import STACK_ONLY
from cremore.utils.text import unsafe_text

logger = logging.getLogger(__name__)

MAX_TEXT = 2000
MAX_TAG = 40


def credentials_in(orchestrator, text: str) -> list[str]:
    """
    글에서 탐지 엔진이 찾은 자격증명 종류 (글은 메모리에서만 읽는다)

    Args:
        orchestrator: 스캔 orchestrator (설치의 탐지 규칙)
        text: 검사할 글

    Returns:
        list[str]: 찾은 자격증명 종류, 없으면 빈 목록
    """
    from cremore.service.response_report_service import credential_types

    return credential_types(orchestrator, text)


def _hides_text(text: str) -> bool:
    """
    댓글에 둘 수 없는 글인지: 줄바꿈과 탭은 두고, 글을 숨기거나 끊거나 순서를 바꾸는 문자는 안 된다

    Args:
        text: 검사할 글

    Returns:
        bool: 둘 수 없으면 True
    """
    return unsafe_text(text.replace("\t", " "), newlines=True)


def finding_or_404(repo, finding_id):
    """
    발견 하나, 없으면 404

    Args:
        repo: Repository
        finding_id: 발견 ID

    Returns:
        Finding: 발견
    """
    finding = repo.get_finding(finding_id)
    if finding is None:
        raise ServiceError(FailureReason.NOT_FOUND, "FINDING_NOT_FOUND")
    return finding


def clean(ctx, text: str) -> str:
    """
    분석가가 쓴 글을 기록에 둘 수 있는 모양으로: 앞뒤 공백을 지우고, 숨는 문자나 자격증명이 있으면 422

    Args:
        ctx: AppContext (탐지 엔진)
        text: 받은 글 (None이면 빈 글)

    Returns:
        str: 앞뒤 공백을 지운 글
    """
    text = (text or "").strip()
    if _hides_text(text):
        raise ServiceError(FailureReason.INVALID, "TEXT_CONTROL_CHARACTERS")
    if credentials_in(ctx.orchestrator, text):
        raise ServiceError(FailureReason.INVALID, "TEXT_CONTAINS_CREDENTIAL")
    return text


def _annotation_public(row) -> dict:
    """
    주석 행의 공개 모양

    Args:
        row: finding_annotations 행 (없던 발견은 빈 주석)

    Returns:
        dict: 태그·단계·조치 단계·연락·판·마지막으로 바꾼 사람과 시각
    """
    return {"finding_id": str(row["finding_id"]), "tags": list(row["tags"]), "stage": row["stage"],
            "steps": row["steps"], "contact": row["contact"], "revision": row["revision"],
            "updated_by": row["updated_by"],
            "updated_at": row["updated_at"].isoformat() if hasattr(row["updated_at"], "isoformat") else row["updated_at"]}


def _change(repo, finding_id, revision, actor, event_type, note, **changes) -> dict:
    """
    주석을 판이 그대로일 때만 바꾸고 발견 기록에 남긴다

    Args:
        repo: Repository
        finding_id: 발견 ID
        revision: 요청이 읽은 판 (다르면 409)
        actor: 바꾼 사람
        event_type: 발견 기록의 종류 (예: TAGS_CHANGED)
        note: 발견 기록에 남길 요약
        changes: 바꿀 주석 칸

    Returns:
        dict: 바뀐 주석의 공개 모양
    """
    from cremore.engine.store.settings_store import locked_finding

    with locked_finding(repo, finding_id) as bound:
        if "stage" in changes and finding_or_404(bound, finding_id).workflow_status != "ACKNOWLEDGED":
            raise ServiceError(FailureReason.CONFLICT, "FINDING_NOT_ACKNOWLEDGED")
        try:
            saved = AnnotationStore(bound).change(finding_id, revision, actor, **changes)
        except AnnotationConflictError:
            raise ServiceError(FailureReason.CONFLICT, "ANNOTATIONS_CHANGED") from None
        bound.record_finding_event(FindingEvent(finding_id=finding_id, actor=actor, event_type=event_type, note=note))
        return _annotation_public(saved)


def text_check(ctx, text: str) -> dict:
    """
    초안 글 검사: 저장하지 않고 자격증명과 숨는 문자만 본다

    Args:
        ctx: AppContext (탐지 엔진)
        text: 초안 글

    Returns:
        dict: 자격증명이 있는지, 그 종류, 둘 수 없는 문자가 있는지
    """
    found = credentials_in(ctx.orchestrator, text)
    return {"contains_credential": bool(found), "credential_types": found, "unsafe": _hides_text(text)}


def annotations(repo, finding_id) -> dict:
    """
    발견 하나의 주석

    Args:
        repo: Repository
        finding_id: 발견 ID

    Returns:
        dict: 주석의 공개 모양 (아직 없으면 빈 주석, 판 0)
    """
    finding_or_404(repo, finding_id)
    return _annotation_public(AnnotationStore(repo).get(finding_id))


def set_tags(ctx, finding_id, actor: str, *, revision: int, requested: list[str]) -> dict:
    """
    태그 바꾸기: 앞의 #과 공백을 지우고 겹치는 것은 하나로, 더하고 뺀 태그를 기록에 남긴다

    Args:
        ctx: AppContext
        finding_id: 발견 ID
        actor: 바꾼 사람
        revision: 요청이 읽은 주석의 판
        requested: 받은 태그 목록

    Returns:
        dict: 바뀐 주석의 공개 모양
    """
    repo = ctx.repo
    finding_or_404(repo, finding_id)
    tags = []
    for raw in requested:
        tag = raw.strip().lstrip("#").strip()
        if not tag or len(tag) > MAX_TAG or unsafe_text(tag):
            raise ServiceError(FailureReason.INVALID, "TAG_INVALID")
        if tag not in tags:
            tags.append(tag)
    clean(ctx, "\n".join(tags))
    before = AnnotationStore(repo).get(finding_id)["tags"]
    added, removed = [t for t in tags if t not in before], [t for t in before if t not in tags]
    note = " ".join(["+#" + t for t in added] + ["-#" + t for t in removed])[:MAX_TEXT] or "unchanged"
    return _change(repo, finding_id, revision, actor, "TAGS_CHANGED", note, tags=tags)


def set_stage(repo, finding_id, actor: str, *, revision: int, stage: str) -> dict:
    """
    검토 단계 바꾸기: 확인(ACKNOWLEDGED)한 발견만 검토 중·조치 중으로 나눈다

    Args:
        repo: Repository
        finding_id: 발견 ID
        actor: 바꾼 사람
        revision: 요청이 읽은 주석의 판
        stage: review 또는 action

    Returns:
        dict: 바뀐 주석의 공개 모양
    """
    return _change(repo, finding_id, revision, actor, "STAGE_CHANGED", stage, stage=stage)


def set_step(ctx, finding_id, step: str, actor: str, *, revision: int, status: str, comment: str | None) -> dict:
    """
    조치 단계 하나의 상태와 댓글 바꾸기 (댓글을 보내지 않으면 전의 댓글을 둔다)

    Args:
        ctx: AppContext
        finding_id: 발견 ID
        step: 조치 단계 (revoke·cleanup·vault·scope·rotate·unused)
        actor: 바꾼 사람
        revision: 요청이 읽은 주석의 판
        status: 단계 상태
        comment: 새 댓글, None이면 그대로

    Returns:
        dict: 바뀐 주석의 공개 모양
    """
    repo = ctx.repo
    finding_or_404(repo, finding_id)
    if step not in STEP_IDS:
        raise ServiceError(FailureReason.NOT_FOUND, "REMEDIATION_STEP_NOT_FOUND")
    current = AnnotationStore(repo).get(finding_id)
    previous = (current["steps"] or {}).get(step) or {}
    comment = previous.get("comment", "") if comment is None else clean(ctx, comment)
    steps = {**(current["steps"] or {}), step: {
        "status": status, "comment": comment, "updated_by": actor,
        "updated_at": _dt.datetime.now(_dt.UTC).isoformat()}}
    note = f"{step}: {status}" + (" · comment" if comment != previous.get("comment", "") else "")
    return _change(repo, finding_id, revision, actor, "REMEDIATION_STEP", note, steps=steps)


def add_comment(ctx, finding_id, actor: str, text: str) -> dict:
    """
    발견 기록에 댓글 하나

    Args:
        ctx: AppContext
        finding_id: 발견 ID
        actor: 쓴 사람
        text: 댓글

    Returns:
        dict: 남긴 기록 행 (기록 행을 돌려받지 못하면 발견 ID와 댓글)
    """
    repo = ctx.repo
    finding_or_404(repo, finding_id)
    text = clean(ctx, text)
    if not text:
        raise ServiceError(FailureReason.INVALID, "TEXT_EMPTY")
    event = repo.record_finding_event(FindingEvent(finding_id=finding_id, actor=actor, event_type="COMMENT",
                                                   note=text))
    return event.model_dump(mode="json") if event is not None else {"finding_id": str(finding_id), "note": text}


def record_contact(repo, finding_id, actor: str, *, revision: int, channel: str, template: str, recipients: int,
                   due_at: _dt.date, owner_contact=None) -> dict:
    """
    담당자에게 물었다는 것과 기한을 기록 (CreMore는 메시지를 보내지 않는다)

    Args:
        repo: Repository
        finding_id: 발견 ID
        actor: 기록한 사람
        revision: 요청이 읽은 주석의 판
        channel: mail 또는 slack
        template: 물은 내용의 종류
        recipients: 받은 사람 수
        due_at: 답 기한 (오늘부터 1년 안)

    Returns:
        dict: 바뀐 주석의 공개 모양
    """
    finding_or_404(repo, finding_id)
    today = _dt.datetime.now(_dt.UTC).date()
    if not today <= due_at <= today + _dt.timedelta(days=365):
        raise ServiceError(FailureReason.INVALID, "DUE_DATE_OUT_OF_RANGE")
    record = {"channel": channel, "template": template, "recipients": recipients,
              "due_at": due_at.isoformat(), "at": _dt.datetime.now(_dt.UTC).isoformat(), "by": actor,
              "owner_contact": owner_contact}
    note = f"{channel} · {template} · {recipients} · {due_at.isoformat()}"
    return _change(repo, finding_id, revision, actor, "OWNER_CONTACTED", note, contact=record)


def contact_channels(repo) -> dict:
    """
    연락 창이 쓰는 것: CreMore가 직접 보내는 채널과 보낼 수 있는 도메인·Slack 채널

    Args:
        repo: Repository

    Returns:
        dict: mail·slack 설정 여부, 허용 도메인·채널, 콘솔 주소
    """
    return delivery.channels(repo)


def _response_owner_email(repo, finding):
    """주인 주소: 적어 둔 업무 담당 → CODEOWNERS 주인 이름 가운데 전자우편 꼴인 것(사람 디렉터리는 읽지 않는다)"""
    from cremore.engine.governance.ownership_store import ContextStore

    credential = repo.get_credential(finding.credential_id) if finding.credential_id else None
    label = credential.business_owner if credential else None
    if not label:
        context = ContextStore(repo).summaries([finding.id]).get(finding.id) or {}
        label = (context.get("owner") or {}).get("name")
    label = (label or "").strip()
    return label if "@" in label else None


def send_contact(ctx, finding_id, actor: str, *, revision: int, channel: str, template: str, due_at: _dt.date,
                 to: list[str], subject: str, body: str, owner_address=None) -> dict:
    """
    CreMore가 직접 보내는 채널로 연락을 보내고, /contacts처럼 주석에 연락을 적는다

    기록에는 채널·템플릿·받은 수와 지문만 남고 글과 주소는 남지 않는다.

    Args:
        ctx: AppContext
        finding_id: 발견 ID
        actor: 보낸 사람
        revision: 요청이 읽은 주석의 판 (보내기 전에 확인)
        channel: mail 또는 slack
        template: 보낸 내용의 종류
        due_at: 답 기한 (오늘부터 1년 안)
        to: 받는 사람 (허용 도메인의 주소, slack이면 허용 채널도)
        subject: 메일 제목 (slack은 쓰지 않는다)
        body: 보낼 글

    Returns:
        dict: 받은 곳, 실패한 곳, 연락을 적은 주석 (적지 못했으면 None)
    """
    repo, settings = ctx.repo, ctx.settings
    store = AnnotationStore(repo)
    finding = finding_or_404(repo, finding_id)
    now = _dt.datetime.now(_dt.UTC)
    if not now.date() <= due_at <= now.date() + _dt.timedelta(days=365):
        raise ServiceError(FailureReason.INVALID, "DUE_DATE_OUT_OF_RANGE")
    if store.get(finding_id)["revision"] != revision:
        raise ServiceError(FailureReason.CONFLICT, "ANNOTATIONS_CHANGED")  # 무엇이든 나가기 전에 확인한다

    def failed(code: str) -> None:
        """보내지 못한 연락을 발견 기록에 남긴다 (채널·템플릿·코드만)"""
        repo.record_finding_event(FindingEvent(finding_id=finding_id, actor=actor, event_type="OWNER_CONTACT_FAILED",
                                               note=f"{channel} · {template} · {code}"))

    # 4-1. 채널·수신자·글·시간당 한도 확인
    ready = delivery.channels(repo)
    if not ready[channel]:
        raise ServiceError(FailureReason.CONFLICT, "CONTACT_CHANNEL_NOT_SET_UP")
    try:
        to = delivery.recipients(channel, to, ready["allowed_domains"], ready["allowed_channels"])
        subject, text = contact_delivery.message(channel, subject, body,
                                                 lambda value: bool(credentials_in(ctx.orchestrator, value)))
        owner = _response_owner_email(repo, finding) if owner_address else None
        delivery.reserve(repo, actor, len(to), now)
        # 4-2. 발송
        sent = contact_delivery.send(repo, settings, channel, to, subject, text)
    except delivery.ContactError as exc:
        if exc.reason in (FailureReason.RATE_LIMITED, FailureReason.UPSTREAM):  # 나가지 않았다: 가는 길에 거절됐거나 시간당 한도
            failed(exc.code)
        raise ServiceError(exc.reason, exc.code) from None
    if not sent["delivered"]:
        code = sent["failed"][0]["code"] if sent["failed"] else "CONTACT_NOT_DELIVERED"
        failed(code)
        raise ServiceError(FailureReason.UPSTREAM, code)
    # 4-3. 메시지는 나갔다: 감사 행을 먼저 남긴다. 지문으로 조사자가 가진 메시지와 맞춰 볼 수 있다
    marks = contact_delivery.fingerprints(settings, sent["delivered"], subject, text)
    failed_codes = sorted({item["code"] for item in sent["failed"]})
    attempted = len(sent["delivered"]) + len(sent["failed"])
    owner_contact = bool(owner_address and same_address(owner_address.strip(), owner)
                         and any(same_address(address.strip(), owner) for address in sent["delivered"]))
    repo.record_finding_event(FindingEvent(
        finding_id=finding_id, actor=actor, event_type="OWNER_CONTACT_SENT",
        note=f"{channel} · {template} · {len(sent['delivered'])} · {due_at.isoformat()}"
             f" · to={marks[0]} · text={marks[1]}"
             f" · attempted={attempted} · failed={len(sent['failed'])}"
             + (f" · failure_reasons={','.join(failed_codes)}" if failed_codes else "")))
    # 4-4. 주석에 연락 적기
    record = {"channel": channel, "template": template, "recipients": len(sent["delivered"]),
              "due_at": due_at.isoformat(), "at": now.isoformat(), "by": actor, "sent": True, "owner_contact": owner_contact,
              "attempted": attempted, "failed": len(sent["failed"]), "failure_reasons": failed_codes}
    saved = None
    for _attempt in range(FINDING_ANNOTATION_WRITE_ATTEMPTS):
        # 앞에서 무엇을 읽었든 지금의 주석에 적는다. 여기서 실패해도 감사 기록은 잃지 않는다
        try:
            saved = store.change(finding_id, store.get(finding_id)["revision"], actor, contact=record)
            break
        except AnnotationConflictError as error:
            logger.debug("send_contact: %s ignored", type(error).__name__, exc_info=True, extra=STACK_ONLY)
            continue
        except Exception as exc:  # 발송과 그 감사 행은 그대로 유효하다
            logger.warning("contact sent but not recorded on the annotations: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            break
    return {"delivered": sent["delivered"], "failed": sent["failed"],
            "annotations": _annotation_public(saved) if saved else None}
