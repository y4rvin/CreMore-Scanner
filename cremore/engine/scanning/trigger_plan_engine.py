"""
승인된 범위의 트리거 계획: 일정 칸 계산, 이벤트를 범위 안의 루트로 좁히기, 작업 큐에 넣기
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import UTC, datetime, timedelta
from typing import NamedTuple

from cremore.config import (
    SCAN_FULL_SPREAD_MAX_MINUTES,
)
from cremore.engine.scanning import scope_engine as scope
from cremore.engine.scanning import trigger_contract_model as trigger_settings
from cremore.engine.scanning.trigger_contract_model import MAX_EVENT_KEYS
from cremore.engine.source.connection_checker import job_payload_for
from cremore.engine.source.source_contract_model import EXACT_FIELDS, S3_LIKE_RESOURCE_TYPES
from cremore.engine.source.source_registry_engine import BY_RESOURCE_TYPE
from cremore.engine.store.catalog_store import CatalogStore
from cremore.utils.failure import FailureReason

MAX_EVENT_RECORDS = 4096


CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def receipt_digest(*parts):
    """
    수신 기록 digest (값들을 JSON으로 이은 SHA-256)

    Args:
        *parts: digest에 넣을 값들

    Returns:
        str: 64자 16진수
    """
    return hashlib.sha256(json.dumps(parts, separators=(",", ":")).encode()).hexdigest()


def as_utc(value=None):
    """
    시각을 UTC로 (tz 없는 시각은 UTC로 본다)

    Args:
        value: 시각 (None이면 지금)

    Returns:
        datetime: UTC 시각
    """
    value = value or datetime.now(UTC)
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def aws_payload(repo, account, region):
    """
    AWS 계정 범위 작업의 기본 payload

    Args:
        repo: 저장소
        account: AWS 계정 행
        region: 설치의 AWS 리전

    Returns:
        dict: 계정·리전·스캐너 역할·ExternalId, 소유 연결의 노출 탐지 계획이 S3 주소를 골랐으면 그 칸(s3_endpoint —
            작업자가 S3 client를 만들 때 다시 검사한다), 연결 고급 설정을 골랐으면 기본과 다른 칸(options), S3 검사를
            껐으면 s3_scan: False(목록 새로 고침이 버킷을 나열하지 않는다)
    """
    from cremore.engine.onboarding.connection_store import owner_plan
    from cremore.engine.source.source_option_engine import options_from_plan

    plan = owner_plan(repo, "aws", account.id, "exposure")
    endpoint = {name: plan[name] for name in ("s3_endpoint_url", "s3_endpoint_variant")
                if plan.get(name) not in (None, "", "standard")}
    options = options_from_plan(plan)
    # 따로 켜는 EC2 서버 안 키 검사: 리전(비면 설치 리전)과 태그 붙인 서버만인지
    servers = ({"regions": sorted(set(plan.get("server_scan_regions") or [region])),
                "tagged": plan.get("server_scan_targets") == "tagged"} if plan.get("server_scan") is True else None)
    return {"account_id": account.account_id, "region": region, "scanner_role_arn": account.scanner_role_arn,
            "external_id": account.external_id, **({"s3_endpoint": endpoint} if endpoint else {}),
            **({"options": options} if options else {}), **({"server_scan": servers} if servers else {}),
            **({"s3_scan": False} if plan.get("s3_scan") is False else {})}


def approved_profile(repo, profile_id):
    """승인 주체와 시각이 있는 READY 스캔 프로필을 읽는다.

    Args:
        repo: 프로필을 읽을 저장소.
        profile_id: UUID로 해석할 프로필 ID.

    Returns:
        ScopeProfile: 승인을 완료한 프로필.

    Raises:
        ScopeError: 프로필이 없거나 실행 준비·승인이 끝나지 않은 경우.
    """
    try:
        profile = repo.get_scope_profile(uuid.UUID(str(profile_id)))
    except (ValueError, TypeError, AttributeError):
        profile = None
    if profile is None or profile.state != "READY" or not profile.approved_at or not profile.approved_by:
        raise scope.ScopeError("TRIGGER_PROFILE_NOT_READY", reason=FailureReason.CONFLICT)
    return profile


def prepare_trigger_plan(repo, settings, profile_id, trigger, *, now=None):
    """
    승인한 루트 ID만 지금 연결 권한에 맞춰 풀어 트리거 실행 계획을 만듦

    1. 승인을 마친 READY 프로필인지, 그 트리거(이벤트·일정)가 켜져 있는지 확인
    2. 프로필이 가리키는 연결 대상을 읽고 권한 revision과 켜짐 상태를 구함
    3. 선택한 루트의 카탈로그로 계획을 만들고, 지금 연결로 실행해도 되는지 검증
    4. 작업 payload의 기본값(AWS 계정·역할 또는 콘텐츠 연결 payload)을 만듦

    Args:
        repo: 저장소
        settings: 설정
        profile_id: 스캔 프로필 ID
        trigger: "EVENT" 또는 "SCHEDULE"
        now: 현재 시각 (없으면 지금)

    Returns:
        tuple: (프로필, 계획, 연결 대상, 기본 payload, source 이름)

    Raises:
        ScopeError: TRIGGER_PROFILE_NOT_READY·TRIGGER_EVENTS_DISABLED·TRIGGER_SCHEDULE_DISABLED·
            TRIGGER_CONNECTION_UNAVAILABLE(409) 또는 실행 검사 오류
    """
    # 1. 승인한 프로필과 트리거 켜짐
    profile = approved_profile(repo, profile_id)
    if trigger == "EVENT" and profile.event_mode != "ENABLED":
        raise scope.ScopeError("TRIGGER_EVENTS_DISABLED", reason=FailureReason.CONFLICT)
    if trigger == "SCHEDULE" and not (profile.schedule_minutes or full_scan_cadence(
            profile, trigger_settings.FULL_SCAN_DEFAULT)):
        raise scope.ScopeError("TRIGGER_SCHEDULE_DISABLED", reason=FailureReason.CONFLICT)
    # 2. 연결 대상, 권한 revision, 켜짐 상태
    target = (repo.get_aws_account(profile.connection_id) if profile.kind == "aws"
              else repo.get_connection(profile.connection_id))
    if target is None:
        raise scope.ScopeError("TRIGGER_CONNECTION_UNAVAILABLE", reason=FailureReason.CONFLICT)
    auth = scope.auth_revision(profile.kind, target)
    enabled = target.enabled if profile.kind == "aws" else (
        target.status != "DISABLED" and not (target.credential_evidence or {}).get("revoked_at"))
    from cremore.engine.onboarding.connection_store import child_feature_enabled

    enabled = enabled and child_feature_enabled(repo, profile.kind, target.id, "exposure")
    # 3. 선택한 루트의 카탈로그로 계획을 만들고 검증
    catalog = CatalogStore(repo).selected(profile.kind, profile.connection_id,
                                        [r["resource_id"] for r in scope.effective_roots(profile)])
    from cremore.engine.detection.coordinate_engine import opened_model

    profile = opened_model(repo, profile, ("selected_roots",))
    if catalog:
        catalog = opened_model(repo, catalog, ("items",))
    # 새로 생기는 하위 페이지를 읽는 범위는 목록의 Notion 항목을 더 읽는다
    store = CatalogStore(repo)
    types = scope.listing_types(profile)
    listed = store.of_types(profile.kind, profile.connection_id, types) if types else None
    if listed and catalog:  # 고른 루트의 항목처럼 보호한 좌표를 연다
        listed = opened_model(repo, catalog.model_copy(update={"items": listed}), ("items",)).items
    # 새 리소스도 읽는 범위: 계획에는 표시만 단다(전체 실행은 실행기가 목록에서 더함). 루트 일부를 고르는 트리거는 고를
    # 루트가 있어야 하므로 목록의 새 리소스를 펼쳐 넣는다
    new_rows = (store.walk(profile.kind, profile.connection_id, scope.NEW_RESOURCE_TYPES)
                if profile.include_new_resources else None)
    plan = scope.build_plan(profile, catalog, auth=auth, enabled=enabled, now=as_utc(now),
                            configured_triggers={trigger}, listed=listed, new_rows=new_rows)
    plan.id = uuid.uuid4()
    plan.trigger = trigger
    # 자동 검사(일정·이벤트·룰 변경·이력)도 사람 실행처럼 설치의 확인 설정(활성 여부 확인)을 따른다 — 작업자가 설치 상한과
    # 스위치로 정한다. 끄면 확인한 적 없는 키가 계속 확인 전으로 남는다(이력은 한 번 걸은 커밋을 다시 읽지 않는다)
    plan.verify = None
    if trigger in scope.NARROW_TRIGGERS:
        plan = scope.with_new_roots(plan, profile, store.walk(
            profile.kind, profile.connection_id, scope.NEW_RESOURCE_TYPES, opened=True))
    scope.validate_execution(plan, profile, target, require_unexpired=True, now=as_utc(now))
    # 4. 작업 payload 기본값
    provider = scope.provider_of(profile.kind, target)
    if profile.kind == "aws":
        base = aws_payload(repo, target, settings.aws_region)
    else:
        base = job_payload_for(target)
        if target.secret_ref:
            base["secret_ref"] = target.secret_ref
    return profile, plan, target, base, {"aws": "s3"}.get(provider, provider)


def event_root(plan, event):
    """이벤트의 경로를 승인한 루트 하나의 범위 안으로 제한한다.

    Args:
        plan: 승인 범위와 SaaS·클라우드 좌표가 고정된 실행 계획.
        event: 대상 루트 ID와 변경 객체 키·경로·페이지 ID.

    Returns:
        tuple: 대상이 제한된 루트와 EVENT 또는 DELTA 실행 모드.

    Raises:
        ScopeError: 이벤트 형식이 잘못됐거나 승인한 루트·경로 밖인 경우.
    """
    if not isinstance(event, dict) or set(event) - {"event_id", "resource_id", "keys", "paths", "page_ids"}:
        raise scope.ScopeError("EVENT_INVALID_PAYLOAD")
    root = next((r for r in plan.roots if r["resource_id"] == event.get("resource_id")), None)
    if root is None:
        raise scope.ScopeError("EVENT_OUT_OF_SCOPE", reason=FailureReason.FORBIDDEN)
    exact = EXACT_FIELDS[root["resource_type"]]
    field = exact.removeprefix("exact_")
    if any(key in event for key in {"keys", "paths", "page_ids"} - {field}):
        raise scope.ScopeError("EVENT_INVALID_PAYLOAD")
    values = event.get(field, [])
    if (not isinstance(values, list) or len(values) > MAX_EVENT_RECORDS
            or any(not isinstance(v, str) or not v or CONTROL.search(v) or len(v.encode()) > 4096 for v in values)):
        raise scope.ScopeError("EVENT_INVALID_PAYLOAD")
    values = list(dict.fromkeys(values))
    for value in values:
        if field == "keys":
            allowed = len(value.encode()) <= 1024 and (
                root.get("all_current_objects") or any(value.startswith(p) for p in root.get("prefixes") or []))
            allowed = allowed and not any(value.startswith(p) for p in root.get("excluded_prefixes") or [])
        elif field == "paths":
            allowed = scope.path_allowed(BY_RESOURCE_TYPE[root["resource_type"]], value, root)
        else:
            approved = [] if root["resource_type"] == "NOTION_DATA_SOURCE" else [root["provider_resource_id"]]
            if root.get("page_mode") != "PAGE_ONLY":
                approved.extend(root.get("descendant_ids") or [])
            allowed = value.replace("-", "") in {page.replace("-", "") for page in approved}
        if not allowed:
            raise scope.ScopeError("EVENT_OUT_OF_SCOPE", reason=FailureReason.FORBIDDEN)
    narrowed = dict(root)
    mode = "EVENT"
    if not values or len(values) > MAX_EVENT_KEYS:
        mode = "DELTA"
    else:
        narrowed[exact] = values
    return narrowed, mode


def change_triggered(resource_type) -> bool:
    """
    SaaS·클라우드의 변경 신호로 이 종류의 루트 스캔을 시작할 수 있는지

    변경 피드, source 모듈이 읽는 대기열 알림, S3 자체 알림 중 하나가 있으면 된다(Notion 페이지의 웹훅은 그 피드와 함께
    온다).

    Args:
        resource_type: 리소스 유형

    Returns:
        bool: 변경 신호로 시작할 수 있으면 True
    """
    from cremore.engine.scanning import change_feed_engine as changes

    return (resource_type in S3_LIKE_RESOURCE_TYPES or changes.supports(resource_type)
            or callable(getattr(BY_RESOURCE_TYPE.get(resource_type), "queue_changes", None)))






def full_scan_cadence(profile, default: int) -> int:
    """
    범위의 전체 스캔 주기(분)

    Args:
        profile: 스캔 프로필
        default: 설치 기본값

    Returns:
        int: 프로필 자체 값(0이면 꺼짐), 없으면 설치 기본값
    """
    return default if profile.full_scan_minutes is None else profile.full_scan_minutes


class _Slot(NamedTuple):
    """일정 칸 하나의 상태"""

    kind: str
    mode: str
    receipt: str
    begins: datetime
    ends: datetime
    answered: bool
    replaces: uuid.UUID | None  # 다시 연 칸의 수신 기록이 아직 가리키는 끝난 실행. 새 수신 기록이 그것을 바꿔 넣는다


def slot_states(repo, profile, now, cadence):
    """
    지금 차례인 일정 칸마다의 상태 (worker와 일정 화면이 똑같이 쓴다)

    수신 기록이 있거나 그 칸을 포함하는 전체 스캔이 있으면 칸은 답을 받은 것이다. 칸이 합쳐진 다른 실행을 가리키는 수신
    기록은 그 실행이 취소·실패하면 더는 답이 아니고, 칸 자신의 예약 실행은 어떻게 끝났든 칸을 소비한다. 전체 스캔 칸의
    ``ends``는 다음 칸이 차례가 되는 때다.

    Args:
        repo: 저장소
        profile: 스캔 프로필
        now: 현재 시각
        cadence: (전체 스캔 기본 주기 분, 전체 스캔 시작 분)

    Returns:
        list[_Slot]: kind·mode·receipt·begins·ends·answered·replaces
    """
    out = []
    for kind, interval, slot, mode in _schedule_slots(profile, now, *cadence):
        receipt = slot_receipt(profile, kind, interval, slot, cadence[1])
        begins = datetime.fromtimestamp(_slot_start(kind, interval, slot, cadence[1]), UTC)
        spread = full_scan_offset(profile, interval) if kind == "full-scan" else 0
        answered, replaces = repo.slot_receipt_state(receipt, begins)
        out.append(_Slot(kind, mode, receipt, begins, begins + timedelta(seconds=interval + spread),
                         answered or _schedule_subsumed(repo, profile, kind, interval, slot, now, *cadence), replaces))
    return out


def _slot_start(kind, interval, slot, start_minute=trigger_settings.FULL_SCAN_START) -> int:
    """
    칸이 시작하는 시각 (epoch 초)

    전체 스캔 칸은 시작 분부터, 나머지는 UTC 자정부터 센다.

    Args:
        kind: "full-scan" 또는 "schedule"
        interval: 칸 길이(초)
        slot: 칸 번호
        start_minute: 전체 스캔 시작 분 (UTC 하루 중 분)

    Returns:
        int: epoch 초
    """
    return (start_minute * 60 if kind == "full-scan" else 0) + slot * interval


def slot_receipt(profile, kind, interval, slot, start_minute=trigger_settings.FULL_SCAN_START) -> str:
    """
    칸의 수신 기록 digest

    전체 스캔의 수신 기록은 칸 번호가 아니라 칸이 시작하는 시각과 길이를 담는다. 그래서 예전의 기준점 없는 번호나 다른
    시작 분의 수신 기록이 아직 돌지 않은 칸에 답하지 않는다.

    Args:
        profile: 스캔 프로필
        kind: "full-scan" 또는 "schedule"
        interval: 칸 길이(초)
        slot: 칸 번호
        start_minute: 전체 스캔 시작 분

    Returns:
        str: 수신 기록 digest
    """
    if kind == "full-scan":
        return receipt_digest(kind, str(profile.id), profile.version, _slot_start(kind, interval, slot, start_minute), interval)
    return receipt_digest(kind, str(profile.id), profile.version, slot)


def full_scan_offset(profile, interval) -> int:
    """
    범위의 전체 스캔이 칸 시작 뒤 몇 초에 차례가 되는지

    범위 ID로 정한 안정적인 분산 값(최대 min(4시간, 칸 길이의 절반))이라 하룻밤의 전체 스캔이 시작 분에 한꺼번에
    시작하지 않는다. 날마다, 어느 복제본에서나, worker와 일정 화면에서 같다.

    Args:
        profile: 스캔 프로필
        interval: 전체 스캔 칸 길이(초)

    Returns:
        int: 초 (분 단위로 떨어진다)
    """
    spread = max(1, min(SCAN_FULL_SPREAD_MAX_MINUTES, interval // 120))
    return int(hashlib.sha256(str(profile.id).encode()).hexdigest(), 16) % spread * 60


def _full_scan_slot(profile, now, interval, start_minute) -> int:
    """
    ``now``에 차례인 범위의 전체 스캔 칸 번호 (시작 + full_scan_offset이 지난 가장 늦은 칸)

    Args:
        profile: 스캔 프로필
        now: 현재 시각
        interval: 칸 길이(초)
        start_minute: 전체 스캔 시작 분

    Returns:
        int: 칸 번호
    """
    return (int(now.timestamp()) - start_minute * 60 - full_scan_offset(profile, interval)) // interval


def _schedule_slots(profile, now, full_default=0, start_minute=trigger_settings.FULL_SCAN_START):
    """
    worker와 대시보드가 똑같이 쓰는 실제 주기와 칸

    전체 스캔(RECONCILE)은 범위 자체 주기나 ``full_default``를 따르며 ``start_minute``(UTC 하루 중 분)부터 칸을 센다:
    하루 주기면 그 분부터 매일, 12시간 주기면 그때와 12시간 뒤이고, 각각 시작 뒤 범위의 full_scan_offset에 차례가 된다.
    증분 칸은 UTC 자정부터 세며 늘 DELTA다.

    Args:
        profile: 스캔 프로필
        now: 현재 시각
        full_default: 설치의 전체 스캔 기본 주기(분)
        start_minute: 전체 스캔 시작 분

    Returns:
        Iterator[tuple]: (kind, interval 초, 칸 번호, mode)
    """
    full = full_scan_cadence(profile, full_default)
    if full:
        interval = full * 60
        yield "full-scan", interval, _full_scan_slot(profile, now, interval, start_minute), "RECONCILE"
    if profile.schedule_minutes:
        interval = profile.schedule_minutes * 60
        yield "schedule", interval, int(now.timestamp()) // interval, "DELTA"


def _schedule_subsumed(repo, profile, kind, interval, slot, now, full_default=0,
                      start_minute=trigger_settings.FULL_SCAN_START):
    """
    전체 스캔이 이 증분 칸에 답하는지

    이 증분 칸과 함께(또는 뒤에) 시작한 전체 스캔 칸에 넣은 전체 스캔이 있거나, 다음 전체 스캔 칸이 이 증분 칸이 시작할
    때까지 시작했고 이 증분 칸이 끝나기 전에 차례가 되면(시작 + 범위의 분산 값) 답한 것이다. 그 증분은 전체 스캔을
    기다렸다가 넣을 때 합쳐진다(분산 전 시작 분에서 그랬던 것처럼). 증분 칸이 끝난 뒤에 차례가 되는 전체 스캔은 답하지
    않으며 증분이 돈다.

    Args:
        repo: 저장소
        profile: 스캔 프로필
        kind: 칸 종류 ("schedule"이 아니면 False)
        interval: 증분 칸 길이(초)
        slot: 증분 칸 번호
        now: 현재 시각
        full_default: 설치의 전체 스캔 기본 주기(분)
        start_minute: 전체 스캔 시작 분

    Returns:
        bool: 전체 스캔이 답하면 True
    """
    full = full_scan_cadence(profile, full_default)
    if kind != "schedule" or not full:
        return False
    full_interval = full * 60
    full_slot = _full_scan_slot(profile, now, full_interval, start_minute)
    full_begins = _slot_start("full-scan", full_interval, full_slot, start_minute)
    delta_begins = _slot_start(kind, interval, slot)
    following = full_begins + full_interval
    if following <= delta_begins and following + full_scan_offset(profile, full_interval) < delta_begins + interval:
        return True
    return (full_begins >= delta_begins and repo.slot_receipt_state(
        slot_receipt(profile, "full-scan", full_interval, full_slot, start_minute),
        datetime.fromtimestamp(full_begins, UTC))[0])
