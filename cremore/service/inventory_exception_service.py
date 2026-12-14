"""
발급 목록 자격증명의 예외 처리

노출이 없는 발급 목록 행은 발견(finding)이 없어 처리 상태를 둘 곳이 없다. 운영자가 일부러 두는 토큰(만료 없는 배포용
토큰을 승인했거나, 끝난 토큰을 기록으로만 남기는 등)을 사유와 함께 '예외'로 정하면 자격증명 목록의 조치 필요에서 빠지고,
정하고 푼 일은 감사 기록(대상 issued_credential)에 남는다. CreMore는 발급 서비스의 토큰을 지우거나 바꾸지 않는다.

1. ignore: 발급 목록에만 있는 행(노출·발견 없음)만 정한다. 노출된 자격증명은 발견의 예외 처리를 쓴다. 사유는 꼭 받는다.
2. reopen: 예외를 풀어 다시 조치 필요 판정에 넣는다.
3. 표와 감사 기록은 한 트랜잭션에 쓰고, 끝나면 이 프로세스의 목록 캐시를 버린다.
"""

from __future__ import annotations

import datetime as _dt
import uuid

from cremore.engine.model.domain_model import FindingEvent
from cremore.engine.store.inventory_exception_store import InventoryExceptionStore
from cremore.engine.store.settings_store import locked_record
from cremore.service import credential_record_service
from cremore.service.finding_annotation_service import clean
from cremore.service.service_error import ServiceError
from cremore.utils.failure import FailureReason

TARGET = "issued_credential"
SET_EVENT, CLEARED_EVENT = "INVENTORY_IGNORED", "INVENTORY_REOPENED"
MAX_REASON = 500


def target_id(record_id: str) -> uuid.UUID:
    """감사 기록의 대상 ID: 행 ID는 UUID가 아니라서 고정 이름공간의 UUID로 바꾼다(같은 행이면 늘 같다)"""
    return uuid.uuid5(uuid.NAMESPACE_URL, "cremore:issued-credential:" + record_id)


def _issued_row(ctx, record_id: str) -> dict:
    """발급 목록에만 있는 그 행(없으면 404, 노출·발견이 있으면 409)"""
    snapshot = credential_record_service.cached(ctx.repo, ctx.settings, ctx.orchestrator)
    row = next((item for item in snapshot["items"] if item["id"] == record_id), None)
    if row is None or not row.get("issued_sources"):
        raise ServiceError(FailureReason.NOT_FOUND, "INVENTORY_RECORD_NOT_FOUND")
    if row["exposed"] or row.get("finding_id"):
        raise ServiceError(FailureReason.CONFLICT, "INVENTORY_RECORD_EXPOSED")
    return row


def _label(row) -> str:
    """감사 기록에 남길 이름(이름 · 유형 · 가린 식별자). 목록에 이미 보이는 값만 쓰고 비밀은 넣지 않는다"""
    return " · ".join(value for value in (row.get("name"), row.get("credential_type"), row.get("hint")) if value)[:200] or row["id"]


def ignore(ctx, record_id: str, reason: str, actor: str) -> dict:
    """
    발급 목록 행을 예외로 정함(이미 예외면 새 사유로 덮어씀)

    Args:
        ctx: AppContext
        record_id: 자격증명 목록의 행 ID(issued:...)
        reason: 판단 사유 (비어 있으면 422)
        actor: 정한 사람

    Returns:
        dict: record_id·status·exception
    """
    text = clean(ctx, reason)[:MAX_REASON]
    if not text:
        raise ServiceError(FailureReason.INVALID, "REASON_REQUIRED")
    row = _issued_row(ctx, record_id)
    label, now = _label(row), _dt.datetime.now(_dt.UTC)
    with locked_record(ctx.repo, "inventory-exception:" + record_id) as bound, bound.engine.begin() as conn:
        InventoryExceptionStore(bound).put(conn, {
            "record_id": record_id, "label": label, "reason": text, "created_by": actor, "created_at": now})
        bound.record_finding_event(FindingEvent(target_type=TARGET, target_id=target_id(record_id), actor=actor,
                                                event_type=SET_EVENT, to_status="IGNORED", note=f"{label}: {text}"))
    credential_record_service.invalidate()
    return {"record_id": record_id, "status": "ignored",
            "exception": {"reason": text, "by": actor, "at": now.isoformat()}}


def reopen(ctx, record_id: str, actor: str) -> dict:
    """
    발급 목록 행의 예외를 풂(예외가 아니면 409)

    Args:
        ctx: AppContext
        record_id: 자격증명 목록의 행 ID(issued:...)
        actor: 푼 사람

    Returns:
        dict: record_id·status
    """
    # 행이 노출됐거나 목록에서 사라졌어도 남은 예외는 풀 수 있다(그때는 이미 효과가 없다)
    with locked_record(ctx.repo, "inventory-exception:" + record_id) as bound, bound.engine.begin() as conn:
        label = InventoryExceptionStore(bound).remove(conn, record_id)
        if label is None:
            raise ServiceError(FailureReason.CONFLICT, "INVENTORY_RECORD_NOT_EXCEPTED")
        bound.record_finding_event(FindingEvent(target_type=TARGET, target_id=target_id(record_id), actor=actor,
                                                event_type=CLEARED_EVENT, from_status="IGNORED", to_status="OPEN",
                                                note=label))
    credential_record_service.invalidate()
    return {"record_id": record_id, "status": None}
