"""승인된 범위 이벤트를 실행 계획·수신 기록·작업으로 저장하는 흐름.

1. 이벤트 형식과 승인 범위를 검사한다.
2. 실행 모드·합치기 키·대기 시각을 계산한다.
3. 승인을 재검사하고 계획·수신 기록·작업을 원자적으로 저장한다.
"""

from datetime import UTC, datetime

from cremore.config import TRIGGER_DEBOUNCE_SECONDS as DEBOUNCE_SECONDS
from cremore.engine.model.domain_model import ScanJob
from cremore.engine.scanning import scope_engine as scope
from cremore.engine.scanning import trigger_contract_model as trigger_settings
from cremore.engine.scanning.trigger_plan_engine import (
    CONTROL,
    approved_profile,
    as_utc,
    event_root,
    prepare_trigger_plan,
    receipt_digest,
)


def _event_origin(origin) -> str:
    """
    이벤트 실행이 어디서 왔는지 (payload의 ``requested_by``에 남기는 값)

    실행할 때는 이벤트 작업이 가진 승인 범위에서 ``requested_by``를 빼므로, 출처가 다른 실행도 작업 하나로 합쳐진다.

    Args:
        origin: 이벤트 출처 (예: 'change-feed', 대기열 이름, 'webhook', 'notion:<id>')

    Returns:
        str: feed(변경 피드)·queue(고객 자신의 대기열)·webhook
    """
    return "feed" if origin == "change-feed" else "queue" if origin in trigger_settings.QUEUES else "webhook"


def enqueue_event(repo, settings, profile_id, event, *, origin="webhook", receipt_id=None, now=None, mode=None):
    """
    이벤트 하나로 루트 하나의 작업을 대기열에 넣음

    ``mode="BASELINE"``이면 루트를 처음부터 다시 읽고(변경 피드가 이력이 다시 쓰인 것을 봤을 때), 아니면 이벤트의 경로가
    EVENT와 DELTA 중 하나를 정한다. 같은 루트의 이벤트는 같은 합치기 키와 디바운스 칸 끝(not_before)을 받는다.

    1. 이벤트 ID를 검사
    2. 승인한 프로필로 트리거 실행 계획을 만듦 (prepare_trigger_plan)
    3. 이벤트를 승인한 루트 하나로 좁히고 실행 모드를 정함
    4. 작업 payload를 만들고 합치기 키와 디바운스 칸 끝을 붙임
    5. 대기열에 넣기 직전에 프로필과 승인을 다시 확인
    6. 수신 기록과 함께 작업을 대기열에 넣음

    Args:
        repo: 저장소
        settings: 설정
        profile_id: 스캔 프로필 ID
        event: 이벤트 (event_id·resource_id와, 루트에 맞는 keys·paths·page_ids 중 하나)
        origin: 이벤트 출처
        receipt_id: 수신 기록 ID (없으면 출처·프로필·이벤트 ID로 만든다)
        now: 현재 시각
        mode: "BASELINE"이면 처음부터 다시

    Returns:
        tuple: (작업, 새로 넣었는지)

    Raises:
        ScopeError: EVENT_ID_REQUIRED·EVENT_INVALID_PAYLOAD·EVENT_OUT_OF_SCOPE 또는 트리거 계획 오류
    """
    # 1. 이벤트 ID
    event_id = event.get("event_id") if isinstance(event, dict) else None
    if not isinstance(event_id, str) or not event_id or len(event_id) > 256 or CONTROL.search(event_id):
        raise scope.ScopeError("EVENT_ID_REQUIRED")
    # 2. 트리거 실행 계획
    now = as_utc(now)
    profile, plan, target, base, source = prepare_trigger_plan(repo, settings, profile_id, "EVENT", now=now)
    # 3. 이벤트를 승인한 루트 하나로 좁히고 실행 모드를 정함
    root, derived = event_root(plan, event)
    mode = "BASELINE" if mode == "BASELINE" else derived
    # 4. 작업 payload: 같은 루트의 이벤트가 하나로 합쳐지게 합치기 키와 디바운스 칸 끝을 붙인다
    scope.narrow(plan, [root])
    plan.known_count = 1
    plan.policy_digest = scope.policy_digest(profile, plan.catalog_snapshot_id, plan.auth_revision,
                                             {"event_roots": plan.roots})
    payload = scope.run_payload(plan, profile, base, source)
    payload.update(mode=mode, requested_by=_event_origin(origin), event_coalesce_key=receipt_digest(
        str(profile.id), profile.version, plan.auth_revision, root["resource_id"]),
        not_before=datetime.fromtimestamp((int(now.timestamp()) // DEBOUNCE_SECONDS + 1) * DEBOUNCE_SECONDS, UTC).isoformat())
    # 5. 트랜잭션으로 넣기 바로 전에 다시 확인한다. worker도 결과 작업을 가져갈 때 같은 버전·인증 묶음을 다시 확인한다
    current_profile = approved_profile(repo, profile_id)
    scope.validate_execution(plan, current_profile, target, require_unexpired=True, now=now)
    # 6. 수신 기록과 함께 대기열에 넣는다
    receipt = receipt_id or receipt_digest(origin, str(profile.id), event_id)
    job = ScanJob(kind="scope", connection_id=profile.connection_id, payload=payload)
    return repo.enqueue_triggered_scope(plan, job, receipt)
