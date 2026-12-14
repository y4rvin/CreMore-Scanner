"""
바깥 보안 모니터링으로 보내는 버전 있는 허용 목록 스냅숏 (SIEM 이벤트 모양)

생성 이벤트는 나중의 검토·검증 전에 처음 관측한 것을 기록한다. 내보내기는 알려진 코드와 내부 UUID를 사용한다.
"""
from __future__ import annotations

import logging
import re
import uuid
from datetime import UTC, datetime
from functools import lru_cache
from typing import get_args

from cremore.engine.model.domain_model import (
    CredentialStatus,
    Severity,
    WorkflowStatus,
)
from cremore.engine.source.source_contract_model import CONTENT_SCAN_KINDS
from cremore.engine.store.audit_chain_engine import collector_source
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

# 운영 이벤트는 "지금 상태를 보러 가라"는 뜻이다. 이름·경로·SaaS·클라우드 문구·비밀은 없고 내부 UUID와 알려진 코드만 담는다
OPERATIONAL_EVENT_TYPES = (
    "connection.auth_expiring", "connection.auth_failed", "connection.auth_recovered",
    "collection.failed", "collection.stale", "collection.recovered",
)
_CODE = re.compile(r"[A-Z][A-Z0-9_]{0,95}")
_HEALTH_ENUMS = {
    "kind": ("CONTENT", "METADATA", "AWS_ACCOUNT", "AWS_INVENTORY"),
    "auth_state": ("READY", "EXPIRING", "REAUTH_REQUIRED", "PERMISSION_LIMITED",
                   "SECRET_UNAVAILABLE", "DISABLED", "UNKNOWN"),
    "auth_renewal": ("AUTO", "MANUAL", "HUMAN_SESSION", "EXTERNAL", "UNKNOWN"),
    "expiry_stage": ("NONE", "D14", "D3", "EXPIRED"),
    "freshness": ("FRESH", "STALE", "NEVER_COLLECTED", "NOT_SCHEDULED"),
    "last_status": ("COMPLETE", "PARTIAL", "FAILED", "NOT_COLLECTED"),
}


@lru_cache(maxsize=1)
def _providers():
    """이벤트에 쓸 수 있는 SaaS·클라우드 이름 (콘텐츠 source·aws·coverage·metadata SaaS·클라우드)"""
    from cremore.engine.coverage.coverage_model import ConnectionSpec
    from cremore.engine.coverage.metadata_model import MetadataConnectionSpec
    from cremore.engine.source.source_registry_engine import BY_SOURCE
    names = set(BY_SOURCE) | {"aws", "slack"}
    for model in (ConnectionSpec, MetadataConnectionSpec):
        names.update(get_args(model.model_fields["provider"].annotation))
    return frozenset(names)


@lru_cache(maxsize=1)
def _catalog_codes():
    """내장 카탈로그의 (SaaS·클라우드, 자격증명 유형) 쌍"""
    # 탐지·검증을 돌리지 않고 카탈로그 메타데이터만 다시 쓴다
    from cremore.engine.detection.rule_catalog_engine import builtin_definitions
    from cremore.engine.detection.slack_rule_engine import slack_definitions
    return frozenset((item.catalog.provider, item.catalog.credential_type)
                     for item in builtin_definitions() + slack_definitions())


def _uuid(value, *, optional=False):
    """UUID 문자열로 정규화 (아니면 SIEM_INVALID_ID, optional이면 None을 그대로 둔다)"""
    if value is None and optional:
        return None
    try:
        return str(uuid.UUID(str(value)))
    except (ValueError, TypeError, AttributeError):
        logger.debug("_uuid: handled exception", exc_info=True, extra=STACK_ONLY)
        raise ValueError("SIEM_INVALID_ID") from None


def _enum(value, enum):
    return value if value in {item.value for item in enum} else "UNKNOWN"


def _code(value):
    return value if isinstance(value, str) and _CODE.fullmatch(value) else None


def _stamp(value) -> str | None:
    """UTC ISO-8601 문자열('Z')로 (tz 없는 시각은 UTC로 본다)"""
    if value is None:
        return None
    value = value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
    return value.isoformat().replace("+00:00", "Z")


def operational_event(event_type: str, item: dict, *, previous: dict | None, sequence: int, now,
                      recovered_from: str | None = None) -> dict:
    """
    연결 상태 전환 하나를 상태 화면의 허용 필드로만 이벤트로 만듦

    Args:
        event_type: OPERATIONAL_EVENT_TYPES 중 하나
        item: 연결 상태 화면 행 (id·kind·provider·auth_state 등)
        previous: 이전 상태 행 (없으면 None)
        sequence: 전환 순번 (같은 전환을 다시 써도 event_id가 같다)
        now: 현재 시각
        recovered_from: 회복 전 상태 (FAILED·STALE)

    Returns:
        dict: 이벤트

    Raises:
        ValueError: SIEM_UNKNOWN_EVENT_TYPE·SIEM_INVALID_ID
    """
    if event_type not in OPERATIONAL_EVENT_TYPES:
        raise ValueError("SIEM_UNKNOWN_EVENT_TYPE")

    def enum(field, value):
        return value if value in _HEALTH_ENUMS[field] else "UNKNOWN"

    def when(value):
        try:
            return _stamp(datetime.fromisoformat(value)) if isinstance(value, str) else None
        except ValueError:
            logger.debug("operational_event: handled exception", exc_info=True, extra=STACK_ONLY)
            return None

    connection_id = _uuid(item["id"])
    marker = f"{event_type}:{item['kind']}:{connection_id}:{sequence}:{recovered_from or ''}"
    return {
        "schema_version": 1,
        "event_id": str(uuid.uuid5(uuid.NAMESPACE_URL, "cremore:" + marker)),
        "event_type": event_type,
        "occurred_at": _stamp(now),
        "product": "CreMore",
        "connection": {
            "id": connection_id,
            "kind": enum("kind", item["kind"]),
            "provider": item["provider"] if item["provider"] in _providers() else "UNKNOWN",
        },
        "health": {
            "auth_state": enum("auth_state", item["auth_state"]),
            "previous_auth_state": enum("auth_state", previous["auth_state"]) if previous else None,
            "reason": _code(item["auth_reason"]),
            "auth_renewal": enum("auth_renewal", item["auth_renewal"]),
            "expiry_stage": enum("expiry_stage", item["expiry_stage"]),
            "expires_at": when(item["expires_at"]),
            "freshness": enum("freshness", item["freshness"]),
            "last_status": enum("last_status", item["last_status"]),
            "last_success_at": when(item["last_success_at"]),
            "last_failure_code": _code(item["last_failure_code"]),
            "recovered_from": recovered_from if recovered_from in ("FAILED", "STALE", None) else None,
        },
    }


DELIVERY_EVENT_TYPES = ("siem.delivery_backlog", "siem.delivery_recovered")
_DESTINATION = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")


def delivery_state(event_type: str, row: dict, *, sequence: int, now) -> dict:
    """
    목적지 하나가 밀리거나 따라잡았다는 이벤트 (다른 목적지들이 이것을 받는다)

    Args:
        event_type: siem.delivery_backlog 또는 siem.delivery_recovered
        row: 목적지 대기 현황 (destination·pending·held·oldest_pending_at·consecutive_failures·last_error_code)
        sequence: 전환 순번
        now: 현재 시각

    Returns:
        dict: 이벤트

    Raises:
        ValueError: SIEM_UNKNOWN_EVENT_TYPE
    """
    if event_type not in DELIVERY_EVENT_TYPES:
        raise ValueError("SIEM_UNKNOWN_EVENT_TYPE")
    destination = row["destination"] if _DESTINATION.fullmatch(str(row["destination"])) else "UNKNOWN"
    oldest = row.get("oldest_pending_at")
    waited = int((now - datetime.fromisoformat(oldest)).total_seconds()) if oldest else None
    return {
        "schema_version": 1,
        "event_id": str(uuid.uuid5(uuid.NAMESPACE_URL, f"cremore:{event_type}:{destination}:{sequence}")),
        "event_type": event_type,
        "occurred_at": _stamp(now),
        "product": "CreMore",
        "delivery": {
            "destination": destination,
            "pending": _count(row.get("pending")),
            "held": _count(row.get("held")),
            "oldest_pending_seconds": _count(max(waited, 0)) if waited is not None else None,
            "consecutive_failures": _count(row.get("consecutive_failures")),
            "last_error_code": _code(row.get("last_error_code")),
        },
    }


def siem_test(*, now, nonce) -> dict:
    """
    관리자가 요청한 시험 이벤트 (목적지마다 CreMore 이벤트를 받는지 확인한다)

    Args:
        now: 현재 시각
        nonce: 요청마다 새로 만든 UUID

    Returns:
        dict: 이벤트
    """
    nonce = _uuid(nonce)
    return {
        "schema_version": 1,
        "event_id": str(uuid.uuid5(uuid.NAMESPACE_URL, "cremore:siem.test:" + nonce)),
        "event_type": "siem.test",
        "occurred_at": _stamp(now),
        "product": "CreMore",
        "test": {"nonce": nonce},
    }


def _count(value, maximum=2**31 - 1):
    """0 이상 maximum 이하의 정수면 그대로, 아니면 None"""
    return value if type(value) is int and 0 <= value <= maximum else None


def platform_heartbeat(*, now, slot: int, interval_seconds: int, workers_alive: int, queued_jobs: int,
                       oldest_queued_seconds: int | None) -> dict:
    """
    주기마다 한 번 보내는 생존 신호 (SIEM은 내용이 아니라 신호가 없을 때 알린다)

    Args:
        now: 현재 시각
        slot: 주기 칸 번호 (같은 칸이면 event_id가 같다)
        interval_seconds: 주기(초)
        workers_alive: 살아 있는 worker 수
        queued_jobs: 대기 중인 작업 수
        oldest_queued_seconds: 가장 오래 기다린 작업의 대기 시간(초)

    Returns:
        dict: 이벤트
    """
    return {
        "schema_version": 1,
        "event_id": str(uuid.uuid5(uuid.NAMESPACE_URL, f"cremore:platform.heartbeat:{interval_seconds}:{slot}")),
        "event_type": "platform.heartbeat",
        "occurred_at": _stamp(now),
        "product": "CreMore",
        "platform": {
            "interval_seconds": _count(interval_seconds, 86400),
            "workers_alive": _count(workers_alive),
            "queued_jobs": _count(queued_jobs),
            "oldest_queued_seconds": _count(oldest_queued_seconds),
        },
    }




AUDIT_CHAIN_STATES = ("INTACT", "BROKEN", "UNAUTHENTICATED", "ANCHOR_MISMATCH", "UNKNOWN")
AUDIT_CHAIN_PROBLEMS = ("SEQUENCE_GAP", "SEQUENCE_INVALID", "MAC_MISMATCH", "GENESIS_MISSING", "GENESIS_INVALID",
                        "GENESIS_MOVED", "CHAIN_RESET", "KEY_MISMATCH", "ANCHOR_CLAIM_MISMATCH", "ANCHOR_SEQUENCE_GAP",
                        "CHAIN_REWOUND", "UNAUTHENTICATED")
_MAC = re.compile(r"[0-9a-f]{64}")


def _chain_mac(value):
    """64자 소문자 16진수 MAC이면 그대로, 아니면 None"""
    return value if isinstance(value, str) and _MAC.fullmatch(value) else None


def audit_chain_anchor(*, now, slot: int, report: dict, number: int | None = None) -> dict:
    """
    감사 기록 체인의 머리·시작과 검증 결과 (한 시간에 한 번)

    SIEM은 INTACT가 아닌 상태, 바뀐 시작(genesis), 지난번보다 하나 크지 않은 anchor 번호, 줄어든 머리 순번에 알린다. 모두
    감사 기록이 다시 쓰였다는 뜻이다.

    Args:
        now: 현재 시각
        slot: 시간 칸 번호
        report: 체인 검증 보고 (state·head·genesis·problems·unauthenticated·pending·open_problems)
        number: anchor 번호

    Returns:
        dict: 이벤트
    """
    head = report.get("head") or {}
    genesis = report.get("genesis") or {}
    first = next((item for item in report.get("problems") or [] if not item.get("acknowledged")), {})
    unauthenticated = report.get("unauthenticated") or {}
    return {
        "schema_version": 1,
        "event_id": str(uuid.uuid5(uuid.NAMESPACE_URL, f"cremore:audit.chain_anchor:{slot}")),
        "event_type": "audit.chain_anchor",
        "occurred_at": _stamp(now),
        "product": "CreMore",
        "audit": {
            "chain_state": report.get("state") if report.get("state") in AUDIT_CHAIN_STATES else "UNKNOWN",
            "chain_seq": _count(head.get("seq")),
            "chain_mac": _chain_mac(head.get("mac")),
            "genesis_seq": _count(genesis.get("seq")),
            "genesis_mac": _chain_mac(genesis.get("mac")),
            "anchor_no": _count(number),
            "open_problems": _count(report.get("open_problems")),
            "problem_seq": _count(first.get("seq")),
            "problem_reason": first.get("kind") if first.get("kind") in AUDIT_CHAIN_PROBLEMS else None,
            "unauthenticated": _count((unauthenticated.get("sealed_count") or 0) + (unauthenticated.get("pending_count") or 0)),
            "pending": _count(report.get("pending")),
        },
    }


def stamped(event: dict, installation_id) -> dict:
    """
    이벤트에 보낸 설치를 붙임

    설치마다 무작위 UUID라 SIEM 하나가 여러 설치를 담을 수 있다. 이벤트를 기록할 때 쓰는 쪽이 붙이므로 내보내는 쪽은 설치
    설정을 볼 필요가 없다.

    Args:
        event: 이벤트
        installation_id: 설치 ID

    Returns:
        dict: installation_id를 더한 이벤트
    """
    return {**event, "installation_id": _uuid(installation_id)}


def _finding_codes(credential):
    """자격증명의 (SaaS·클라우드, 유형) 코드: 사용자 규칙은 (custom, CUSTOM), 카탈로그에 없으면 (UNKNOWN, UNKNOWN)"""
    provider = getattr(credential, "provider", None)
    credential_type = getattr(credential, "credential_type", None)
    if provider == "custom":
        return provider, "CUSTOM"
    if (provider, credential_type) not in _catalog_codes():
        return "UNKNOWN", "UNKNOWN"
    return provider, credential_type


# ROLLUP: 노출 관측이 바꾼 집계, RESCORE: 저장된 근거로 다시 매긴 등급(위험 정책 판·회사 위험도 기준·규칙 심각도 변경)
FINDING_CHANGES = ("WORKFLOW", "VERIFICATION", "ROLLUP", "RESCORE")


def finding_updated(finding, credential, *, change: str, previous_workflow_status=None, previous_severity=None,
                    previous_credential_status=None, marker) -> dict:
    """
    탐지 결과의 상태가 바뀐 이벤트 (분류, 검증 결과, 스캔 집계)

    ``marker``는 변경을 가리키는 값(기록 시각)이라, 같은 기록을 다시 쓰면 ``event_id``가 같고 새 변경이면 새 ID가 된다.

    Args:
        finding: 탐지 결과
        credential: 자격증명
        change: WORKFLOW·VERIFICATION·ROLLUP·RESCORE
        previous_workflow_status: 이전 처리 상태
        previous_severity: 이전 심각도
        previous_credential_status: 이전 자격증명 상태
        marker: 변경 표지

    Returns:
        dict: 이벤트

    Raises:
        ValueError: SIEM_UNKNOWN_FINDING_CHANGE·SIEM_MISSING_EVENT_TIME
    """
    if change not in FINDING_CHANGES:
        raise ValueError("SIEM_UNKNOWN_FINDING_CHANGE")
    finding_id = _uuid(finding.id)
    stamp = finding.updated_at if change != "VERIFICATION" else getattr(credential, "updated_at", None)
    if stamp is None:
        raise ValueError("SIEM_MISSING_EVENT_TIME")
    provider, credential_type = _finding_codes(credential)

    def status(value):
        return _enum(value, CredentialStatus) if value is not None else None

    return {
        "schema_version": 1,
        "event_id": str(uuid.uuid5(uuid.NAMESPACE_URL, f"cremore:finding.updated:{finding_id}:{change}:{marker}")),
        "event_type": "finding.updated",
        "occurred_at": _stamp(stamp),
        "product": "CreMore",
        "change": change,
        "finding": {
            "id": finding_id,
            "credential_id": _uuid(finding.credential_id),
            "severity": _enum(finding.severity, Severity),
            "previous_severity": _enum(previous_severity, Severity) if previous_severity is not None else None,
            "workflow_status": _enum(finding.workflow_status, WorkflowStatus),
            "previous_workflow_status": (_enum(previous_workflow_status, WorkflowStatus)
                                         if previous_workflow_status is not None else None),
        },
        "credential": {
            "provider": provider,
            "credential_type": credential_type,
            "status": status(getattr(credential, "credential_status", None)) or "UNKNOWN",
            "previous_status": status(previous_credential_status),
        },
    }


def finding_forwarded(finding, credential, *, now, request_id) -> dict:
    """
    분석가가 탐지 결과를 지금 모습 그대로 SIEM·웹훅 목적지에 보낸 이벤트 (콘솔의 "웹훅 이벤트 보내기")

    메모·이름은 없다: 누가 보냈는지는 함께 가는 audit.action 이벤트에 있다. ``request_id``는 요청을 가리킨다(API가 사람·
    결과·분마다 하나 만들므로 같은 클릭을 되풀이해도 같은 이벤트다).

    Args:
        finding: 탐지 결과
        credential: 자격증명
        now: 현재 시각
        request_id: 요청 ID

    Returns:
        dict: 이벤트
    """
    finding_id = _uuid(finding.id)
    provider, credential_type = _finding_codes(credential)
    status = _enum(finding.workflow_status, WorkflowStatus)
    credential_status = getattr(credential, "credential_status", None)
    return {
        "schema_version": 1,
        "event_id": str(uuid.uuid5(uuid.NAMESPACE_URL, f"cremore:finding.forwarded:{finding_id}:{_uuid(request_id)}")),
        "event_type": "finding.forwarded",
        "occurred_at": _stamp(now),
        "product": "CreMore",
        "change": "FORWARDED",
        "finding": {
            "id": finding_id,
            "credential_id": _uuid(finding.credential_id),
            "severity": _enum(finding.severity, Severity),
            # 바뀐 것이 없다: 종료를 매핑하는 SIEM은 여기서 아무것도 읽지 않는다
            "workflow_status": status, "previous_workflow_status": status,
        },
        "credential": {
            "provider": provider,
            "credential_type": credential_type,
            "status": _enum(credential_status, CredentialStatus) if credential_status is not None else "UNKNOWN",
        },
    }


# 감사 기록은 사람의 행동을 남긴다. 스캐너 자체의 기록과 누구를 대신하지도 않는 스케줄러는 관리자 활동이 아니다
_SYSTEM_ACTOR = re.compile(r"(?:scanner|worker|api|aws-inventory|[a-z0-9-]+-schedule|system:[a-z0-9_:-]+)\Z")
_TARGET = re.compile(r"[a-z][a-z0-9_]{0,63}")
_KIND = re.compile(r"[a-z][a-z0-9_.]{0,63}")
# 감사 행동 이름: 코드가 정한 대문자 코드(RISK_REEVALUATED) 또는 소문자·점 이름(risk_criteria.changed). 어느 쪽이든 그대로 싣는다
_ACTION = re.compile(r"[A-Z][A-Z0-9_]{0,95}|[a-z][a-z0-9_]{0,63}(?:\.[a-z][a-z0-9_]{0,63}){1,3}")


def control_event(event_type: str, *, audit_id, target_type: str, target_id, from_status=None, to_status=None, kind=None,
                  now) -> dict:
    """
    제어면 발신 이벤트. ID·상태 코드·작업 종류만 넣고 위치·이름은 넣지 않는다

    Args:
        event_type: CONTROL_EVENT_TYPES 중 하나
        audit_id: 이 이벤트를 만든 감사 행 ID(같은 감사 행은 같은 event_id)
        target_type: 감사 대상 종류
        target_id: 감사 대상 ID
        from_status: 이전 상태 코드
        to_status: 다음 상태 코드
        kind: 작업·조치 종류
        now: 발생 시각

    Returns:
        dict: 이벤트

    Raises:
        ValueError: SIEM_UNKNOWN_EVENT_TYPE
    """
    from cremore.engine.siem.sink_contract_model import CONTROL_EVENT_TYPES

    if event_type not in CONTROL_EVENT_TYPES:
        raise ValueError("SIEM_UNKNOWN_EVENT_TYPE")
    return {
        "schema_version": 1,
        "event_id": str(uuid.uuid5(uuid.NAMESPACE_URL, f"cremore:{event_type}:{audit_id}")),
        "event_type": event_type,
        "occurred_at": _stamp(now),
        "product": "CreMore",
        "control": {
            "target_type": target_type if isinstance(target_type, str) and _TARGET.fullmatch(target_type) else "unknown",
            "target_id": _uuid(target_id, optional=True),
            "from_status": _code(from_status),
            "to_status": _code(to_status),
            "kind": kind if isinstance(kind, str) and _KIND.fullmatch(kind) else None,
        },
    }


def _is_system_actor(actor) -> bool:
    """
    행위자가 시스템(스캐너·worker·스케줄러 등)인지

    Args:
        actor: 감사 행의 행위자

    Returns:
        bool: 시스템 행위자이거나 문자열이 아니면 True
    """
    return not isinstance(actor, str) or bool(_SYSTEM_ACTOR.fullmatch(actor))


def export_audit(event) -> bool:
    """
    사람이 수행한 감사 행을 SIEM으로 내보낼지

    Args:
        event: 감사 행

    Returns:
        bool: 내보내면 True
    """
    actor = event.actor.removeprefix("collector:") if collector_source(event) else event.actor
    return not _is_system_actor(actor)


def audit_action(event) -> dict:
    """
    관리자 행동의 SIEM 이벤트

    행위자는 subject에서 만든 안정적인 참조로 바꾼다. SIEM은 한 사람의 행동을 묶어 볼 수 있고, 이름·이메일·IdP subject는
    CreMore 자체 감사 기록에만 남는다.

    Args:
        event: 감사 행

    Returns:
        dict: 이벤트

    Raises:
        ValueError: SIEM_MISSING_EVENT_TIME·SIEM_INVALID_ID
    """
    audit_id = _uuid(event.id)
    collector = collector_source(event)
    stamp = event.created_at
    if stamp is None:
        raise ValueError("SIEM_MISSING_EVENT_TIME")

    def workflow(value):
        if not value:
            return None
        # 예전 SaaS·클라우드 조치 감사 행은 원래 상태 어휘를 그대로 쓴다
        if event.target_type == "action_plan" and value in (
                "PENDING_APPROVAL", "APPROVED", "QUEUED", "EXECUTING", "OUTCOME_UNKNOWN",
                "VERIFIED", "FAILED", "CANCELLED", "EXPIRED"):
            return value
        return _enum(value, WorkflowStatus)

    return {
        "schema_version": 1,
        "event_id": str(uuid.uuid5(uuid.NAMESPACE_URL, "cremore:audit.action:" + audit_id)),
        "event_type": "audit.action",
        "occurred_at": _stamp(stamp),
        "product": "CreMore",
        "audit": {
            "id": audit_id,
            "action": event.event_type if isinstance(event.event_type, str) and _ACTION.fullmatch(event.event_type) else "UNKNOWN",
            "target_type": event.target_type if isinstance(event.target_type, str) and _TARGET.fullmatch(event.target_type) else "unknown",
            "target_id": _uuid(event.target_id, optional=True) if event.target_id is not None else None,
            "finding_id": _uuid(event.finding_id, optional=True),
            # 실제 IdP subject가 collector:로 시작해도 수집기 주장과 같은 참조가 되지 않는다.
            "actor_ref": str(uuid.uuid5(uuid.NAMESPACE_URL,
                ("cremore:collector-actor:" if collector else "cremore:actor:") + str(event.actor))),
            **({"actor_source": "collector"} if collector else {}),
            "from_status": workflow(event.from_status),
            "to_status": workflow(event.to_status),
        },
    }


def finding_created(finding, credential, exposure) -> dict:
    """
    새로 저장한 탐지 결과 하나를 이벤트로 만듦 (예전 데이터의 빠진 관계는 견딘다)

    Args:
        finding: 탐지 결과
        credential: 자격증명 (없을 수 있다)
        exposure: 대표 노출 (없을 수 있다)

    Returns:
        dict: 이벤트

    Raises:
        ValueError: SIEM_MISSING_EVENT_TIME·SIEM_INVALID_ID
    """
    finding_id = _uuid(finding.id)
    stamp = finding.created_at
    if stamp is None:
        raise ValueError("SIEM_MISSING_EVENT_TIME")
    stamp = stamp.replace(tzinfo=UTC) if stamp.tzinfo is None else stamp.astimezone(UTC)
    provider, credential_type = _finding_codes(credential)
    source_type = getattr(exposure, "source_type", None)
    line = getattr(exposure, "line_number", None)
    return {
        "schema_version": 1,
        "event_id": str(uuid.uuid5(uuid.NAMESPACE_URL, "cremore:finding.created:" + finding_id)),
        "event_type": "finding.created",
        "occurred_at": stamp.isoformat().replace("+00:00", "Z"),
        "product": "CreMore",
        "finding": {
            "id": finding_id,
            "credential_id": _uuid(finding.credential_id),
            "severity": _enum(finding.severity, Severity),
            "workflow_status": _enum(finding.workflow_status, WorkflowStatus),
        },
        "credential": {
            "provider": provider,
            "credential_type": credential_type,
            "status": _enum(getattr(credential, "credential_status", None), CredentialStatus),
        },
        "exposure": {
            "id": _uuid(finding.primary_exposure_id),
            "source_type": source_type if source_type in (*CONTENT_SCAN_KINDS, "slack") else "UNKNOWN",
            "source_connection_id": _uuid(getattr(exposure, "source_connection_id", None), optional=True),
            "aws_account_id": _uuid(getattr(exposure, "aws_account_id", None), optional=True),
            "line_number": line if type(line) is int and 0 <= line <= 2**31 - 1 else None,
        },
    }


def finding_exposure(finding, credential, exposure, *, reappeared=False, removed_at=None) -> dict:
    """
    기존 자격증명이 새 위치를 얻었거나, 제거를 확인한 뒤 다시 나타난 이벤트

    정규화한 enum과 내부 ID만 담고, 페이지 이름·경로·일치한 값·source 응답·주변 텍스트는 절대 담지 않는다.

    Args:
        finding: 탐지 결과
        credential: 자격증명
        exposure: 새 노출
        reappeared: 다시 나타났는지 (아니면 위치 추가)
        removed_at: 제거를 확인한 시각 (다시 나타났을 때)

    Returns:
        dict: finding.reappeared 또는 finding.location_added 이벤트
    """
    event = finding_created(finding, credential, exposure)
    kind = "finding.reappeared" if reappeared else "finding.location_added"
    marker = f"{kind}:{_uuid(exposure.id)}:{_stamp(removed_at) if reappeared else ''}"
    event.update(event_type=kind, event_id=str(uuid.uuid5(uuid.NAMESPACE_URL, "cremore:" + marker)),
                 occurred_at=_stamp(exposure.last_seen_at))
    event["exposure"]["id"] = _uuid(exposure.id)
    # 막 넣은 위치는 점수를 매기기 전까지 UNKNOWN 자리표시자를 가진다: 그때는 탐지 결과의 심각도를 그대로 쓴다
    if _enum(exposure.severity, Severity) != "UNKNOWN":
        event["finding"]["severity"] = _enum(exposure.severity, Severity)
    return event
