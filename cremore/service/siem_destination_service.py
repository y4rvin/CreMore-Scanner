"""
SIEM 전달 운영(API)

1. 목적지별 전달 상태
2. 시험 이벤트
3. 발견 하나를 지금 보내기
4. 이벤트 하나의 목적지별 전달
5. 멈춘 전달 다시 시도

API는 목적지 주소나 토큰을 보지 않고 전달기가 목적지 ID마다 기록한 것만 읽는다.
"""

import uuid

from cremore.engine.model.domain_model import FindingEvent
from cremore.engine.siem.event_engine import finding_forwarded, siem_test
from cremore.engine.siem.outbox_store import SiemOutbox
from cremore.service.health_event_service import backlogged, exporter_active
from cremore.service.retention_service import ACTIVE_WITHIN
from cremore.service.service_error import ServiceError, parse_uuid
from cremore.utils.failure import FailureReason
from cremore.utils.time_format import utc_now as _now


def destination_status(repo) -> dict:
    """
    목적지마다 전달 상태

    Args:
        repo: Repository

    Returns:
        dict: 생성 시각, 설치 ID, 목적지마다 상태(전달기가 살아 있는지·밀렸는지 포함), 전달기가 살아 있는지
    """
    now = _now()
    destinations = SiemOutbox(repo).status()
    for row in destinations:
        row["exporter_active"] = exporter_active(row, now)
        row["backlogged"] = backlogged(row, now)
    # 모든 이벤트가 싣는 설치 ID. 공용 SIEM에서 설치 하나를 거를 때 쓴다
    return {"generated_at": now.isoformat(), "installation_id": repo.installation_id(),
            "destinations": destinations,
            "exporter_active": any(row["exporter_active"] for row in destinations)}


def queue_test_event(repo, actor: str) -> dict:
    """
    모든 목적지에 보낼 siem.test 이벤트를 큐에 넣는다 (전달 결과는 이벤트의 전달 조회로 본다)

    Args:
        repo: Repository
        actor: 넣은 관리자

    Returns:
        dict: 이벤트 ID와 종류
    """
    event = siem_test(now=_now(), nonce=uuid.uuid4())
    repo.record_siem_event(event)
    repo.record_finding_event(FindingEvent(target_type="siem_event", target_id=uuid.UUID(event["event_id"]),
                                           actor=actor, event_type="SIEM_TEST_EVENT_QUEUED"))
    return {"event_id": event["event_id"], "event_type": event["event_type"]}


def forward_finding(repo, finding_id, actor: str) -> dict:
    """
    발견 하나를 지금 모습 그대로 SIEM·웹훅 목적지로 보낸다 (finding.forwarded, 감사 행은 같은 트랜잭션)

    같은 사람·발견·분(minute)에는 이벤트가 하나라서, 거듭 누른 것은 같은 이벤트가 된다.

    Args:
        repo: Repository
        finding_id: 발견 ID
        actor: 보낸 사람

    Returns:
        dict: 이벤트 ID·종류와 받을 목적지 수
    """
    finding = repo.get_finding(finding_id)
    if finding is None:
        raise ServiceError(FailureReason.NOT_FOUND, "FINDING_NOT_FOUND")
    now = _now()
    destinations = SiemOutbox(repo).seen_since(now - ACTIVE_WITHIN)
    if not destinations:
        raise ServiceError(FailureReason.CONFLICT, "SIEM_NOT_CONFIGURED: no SIEM or webhook destination takes events from this installation")
    minute = now.replace(second=0, microsecond=0).isoformat()
    event = finding_forwarded(finding, repo.get_credential(finding.credential_id), now=now,
                              request_id=uuid.uuid5(uuid.NAMESPACE_URL, f"cremore:forward:{actor}:{finding.id}:{minute}"))
    repo.record_siem_event(event, audit=FindingEvent(finding_id=finding.id, actor=actor, event_type="FORWARDED_TO_SIEM",
                                                     note=f"event_id={event['event_id']}"))
    return {"event_id": event["event_id"], "event_type": event["event_type"], "destinations": len(destinations)}


def event_deliveries(repo, event_id: str) -> dict:
    """
    이벤트 하나가 목적지마다 어디까지 갔는지 (예: 시험 이벤트)

    Args:
        repo: Repository
        event_id: 이벤트 ID

    Returns:
        dict: 이벤트 ID와 목적지마다 전달 상태
    """
    return {"event_id": str(parse_uuid(event_id, "event_id")),
            "deliveries": SiemOutbox(repo).deliveries(event_id)}


def release_held(repo, destination: str, actor: str) -> dict:
    """
    목적지의 멈춘 전달에 새로 시도할 기회를 준다 (감사 행을 남긴다)

    Args:
        repo: Repository
        destination: 목적지 ID (소문자·숫자·-·_)
        actor: 요청한 관리자

    Returns:
        dict: 목적지와 다시 시도하게 된 전달 수
    """
    try:
        released = SiemOutbox(repo).release_held(destination)
    except ValueError:
        raise ServiceError(FailureReason.INVALID, "SIEM_INVALID_DESTINATION: destination ids are lowercase letters, digits, - and _") from None
    repo.record_finding_event(FindingEvent(target_type="siem_destination", actor=actor,
                                           event_type="SIEM_HELD_RELEASED", note=f"{destination}:{released}"))
    return {"destination": destination, "released": released}
