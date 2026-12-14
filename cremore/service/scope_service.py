"""
스캔 범위 흐름: 대상 확인 → 범위 저장 → 계획 실행

1. 대상(소스 연결·AWS 계정)과 그 인증 판, 노출 기능이 켜져 있는지 확인
2. 범위 프로필 저장: 입력 검사, 판 충돌 확인, 권한·카탈로그 확인, 승인 기록
3. 계획 실행: 같은 범위의 진행 중인 실행이 있으면 그것을 돌려주고, 없으면 작업을 넣는다
4. 범위 보기: 대상의 프로필·범위 실행, 저장한 프로필을 지금 카탈로그로 푼 계획 미리 보기
"""

from __future__ import annotations

import logging

from cremore.config import (
    SCAN_SCOPE_PROFILE_DISPLAY_LIMIT,
    SCAN_SCOPE_RUN_HISTORY_LIMIT,
)
from cremore.engine.model.actor_model import actor_uuid
from cremore.engine.model.domain_model import ConnectionStatus, ScanJob, ScopeProfile
from cremore.engine.scanning import scope_engine as _scope
from cremore.engine.scanning import trigger_setting_store as trigger_settings
from cremore.engine.source.connection_checker import job_payload_for
from cremore.engine.source.source_lookup_engine import provider_to_source
from cremore.service.service_error import ServiceError, parse_uuid
from cremore.utils.failure import FailureReason
from cremore.utils.logger import log_safe
from cremore.utils.time_format import utc_now

logger = logging.getLogger(__name__)


def current_detection_digest(ctx) -> str | None:
    """
    지금 스캔을 시작하면 기록될 탐지 정책 다이제스트

    Args:
        ctx: AppContext

    Returns:
        str | None: 다이제스트, 이 앱에 탐지 엔진이 없으면 None
    """
    orchestrator = ctx.orchestrator
    if orchestrator is None:
        return None
    orchestrator.refresh_rules()
    return orchestrator.detection_policy_digest


def scope_error(exc: _scope.ScopeError) -> ServiceError:
    """
    범위 오류를 같은 상태 코드와 '코드: 사유' detail의 ServiceError로

    Args:
        exc: ScopeError

    Returns:
        ServiceError: HTTP 상태는 그대로, detail은 '코드: 사유'
    """
    return ServiceError(exc.reason, f"{exc.code}: {exc}")


def resolve(ctx, kind: str, connection_id: str):
    """
    범위 대상 하나

    Args:
        ctx: AppContext
        kind: "source"(소스 연결) 또는 "aws"(AWS 계정)
        connection_id: 대상 ID

    Returns:
        Connection | AwsAccount: 대상
    """
    if kind == "source":
        conn = ctx.repo.get_connection(parse_uuid(connection_id, "connection_id"))
        if conn is None:
            raise ServiceError(FailureReason.NOT_FOUND, "connection not found")
        return conn
    if kind == "aws":
        acct = ctx.repo.get_aws_account(parse_uuid(connection_id, "connection_id"))
        if acct is None:
            raise ServiceError(FailureReason.NOT_FOUND, "account not found")
        return acct
    raise ServiceError(FailureReason.INVALID, "kind must be 'aws' or 'source'")


def scope_target(ctx, kind: str, connection_id: str):
    """
    범위 대상과 그 상태

    소스 연결은 꺼졌거나 사용 중지됐으면, AWS 계정은 꺼졌으면, 둘 다 SaaS·클라우드 연결의 노출 기능이 멈췄으면 켜져 있지 않다.

    Args:
        ctx: AppContext
        kind: "source" 또는 "aws"
        connection_id: 대상 ID

    Returns:
        tuple: (대상, SaaS·클라우드, 켜져 있는지, 인증 판, 대상 UUID)
    """
    from cremore.engine.onboarding.connection_store import child_feature_enabled

    target = resolve(ctx, kind, connection_id)
    if kind == "source":
        evidence = target.credential_evidence or {}
        enabled = target.status != ConnectionStatus.DISABLED.value and not evidence.get("revoked_at")
    else:
        enabled = bool(target.enabled)
    enabled = enabled and child_feature_enabled(ctx.repo, kind, target.id, "exposure")
    return target, _scope.provider_of(kind, target), enabled, _scope.auth_revision(kind, target), target.id


def base_payload(ctx, kind: str, target, provider: str) -> dict:
    """
    대상 종류별 스캔 작업의 기본 payload (자격증명은 봉인 참조만)

    Args:
        ctx: AppContext (AWS 리전)
        kind: "source" 또는 "aws"
        target: 대상 (소스 연결 또는 AWS 계정)
        provider: SaaS·클라우드

    Returns:
        dict: AWS면 계정·리전·스캐너 역할·ExternalId(고른 S3 주소가 있으면 s3_endpoint), 소스면 연결 payload와 secret_ref
    """
    if kind == "aws":
        from cremore.engine.scanning.trigger_plan_engine import aws_payload

        return aws_payload(ctx.repo, target, ctx.settings.aws_region)
    payload = job_payload_for(target)
    if target.secret_ref:
        payload["secret_ref"] = target.secret_ref
    return payload


def profiles_with_state(ctx, kind: str, cid, auth: str, enabled: bool):
    """
    대상의 범위 프로필과 각 프로필의 현재 상태

    Args:
        ctx: AppContext
        kind: "source" 또는 "aws"
        cid: 대상 UUID
        auth: 대상의 지금 인증 판
        enabled: 대상이 켜져 있는지

    Returns:
        list[tuple]: (프로필, 상태)
    """
    rows = ctx.repo.list_scope_profiles(kind, cid)
    return [(p, _scope.profile_state(p, auth=auth, enabled=enabled)) for p in rows]


def audit_scope(actor: str, note: str) -> None:
    """
    범위 변경 기록 로그

    운영자가 쓴 변경 사유의 줄바꿈이 다른 로그 줄로 보이지 않게 이스케이프한다.

    Args:
        actor: 바꾼 사람
        note: 기록할 내용 (운영자가 쓴 사유 포함)
    """
    logger.info("scope: %s by %s", log_safe(note), log_safe(actor))


def save_profile(ctx, kind: str, connection_id: str, body: dict, actor: str, existing=None) -> dict:
    """
    범위 프로필 저장

    1. 입력 검사와 판 확인
    2. 권한·카탈로그 확인
    3. 저장과 상태 갱신, 기록

    Args:
        ctx: AppContext
        kind: "source" 또는 "aws"
        connection_id: 대상 ID
        body: 화면이 보낸 프로필
        actor: 저장한 사람
        existing: 바꿀 기존 프로필 (새로 만들면 None)

    Returns:
        dict: 저장한 프로필의 공개 모양
    """
    from cremore.engine.onboarding import permission_requirement_engine as permissions
    from cremore.engine.onboarding.onboarding_model import OnboardingError

    repo = ctx.repo
    # 1. 입력 검사와 판 확인
    _t, _p, enabled, auth, cid = scope_target(ctx, kind, connection_id)
    try:
        fields = _scope.validate_profile_input(body)
    except _scope.ScopeError as exc:
        raise scope_error(exc)
    expected = fields.pop("expected_version")
    if existing is None and expected != 0:
        raise ServiceError(FailureReason.CONFLICT, "SCOPE_VERSION_CONFLICT: a new profile must be saved with expected_version 0")
    if existing is not None and expected != existing.version:
        raise ServiceError(FailureReason.CONFLICT, "SCOPE_VERSION_CONFLICT: the saved profile changed since it was read")
    # 2. 권한·카탈로그 확인
    try:
        permissions.require_scope(repo, kind, cid, fields, existing)
    except OnboardingError as exc:
        raise ServiceError(exc.reason, exc.code) from None
    catalog = ctx.catalog_store.header(kind, cid)
    if fields["selected_roots"] and (catalog is None or not catalog.snapshot_id) and not permissions.scope_reduction(existing, fields):
        raise ServiceError(FailureReason.CONFLICT, "SCOPE_CATALOG_NOT_COLLECTED: refresh the resource catalog before selecting targets")
    if (fields["selected_roots"] and not permissions.scope_reduction(existing, fields)
            and (catalog is None or fields["catalog_snapshot_id"] != catalog.snapshot_id)):
        raise ServiceError(FailureReason.CONFLICT, "SCOPE_CATALOG_CHANGED: the catalog was refreshed; review the selection against it")
    # 3. 저장과 상태 갱신, 기록
    now = utc_now()
    if existing is None:
        profile = repo.create_scope_profile(ScopeProfile(
            kind=kind, connection_id=cid, version=1, auth_revision=auth, approved_by=actor, approved_at=now, **fields))
    else:
        profile = repo.update_scope_profile(existing.id, expected_version=expected, version=expected + 1, auth_revision=auth,
                                            approved_by=actor, approved_at=now, **fields)
        if profile is None:
            raise ServiceError(FailureReason.CONFLICT, "SCOPE_VERSION_CONFLICT: the saved profile changed since it was read")
    state = _scope.profile_state(profile, auth=auth, enabled=enabled)
    repo.update_scope_profile(profile.id, expected_version=profile.version, state=state)
    audit_scope(actor, f"scope profile {profile.id} v{profile.version} saved: {fields['change_reason']}")
    return _scope.profile_public(profile, state)


def profile_or_404(ctx, profile_id: str):
    """
    범위 프로필 하나

    Args:
        ctx: AppContext
        profile_id: 범위 프로필 ID

    Returns:
        ScopeProfile: 프로필, 없으면 404
    """
    profile = ctx.repo.get_scope_profile(parse_uuid(profile_id, "profile_id"))
    if profile is None:
        raise ServiceError(FailureReason.NOT_FOUND, "scope profile not found")
    return profile


def _active_scope_run(ctx, connection_id, profile_id: str, profile_version: int, mode: str, auth_revision=None,
                     verify=None):
    """
    이 프로필 판·모드의 대기 중이거나 실행 중인 전체 범위 작업

    처음 저장한 범위의 전체 읽기 요청은 같은 승인의 예약 전체 스캔으로도 답한다: 범위 저장과 스캔 시작 사이에
    일정 폴링이 끼어도 스캔이 두 번 되지 않게 하려는 것이다. 변경 이벤트나 발견 재스캔은 자기 경로만 읽으므로
    다른 실행에 답하지 않고, 찾은 것을 검증하라는 요청은 검증하지 않는 실행(예약 실행)이 답하지 못한다.

    Args:
        ctx: AppContext
        connection_id: 대상 UUID
        profile_id: 범위 프로필 ID
        profile_version: 프로필 판
        mode: BASELINE·DELTA·RECONCILE·INVENTORY
        auth_revision: 계획의 인증 판 (예약 RECONCILE 실행이 BASELINE 요청에 답할 때 비교)
        verify: 찾은 것을 검증할지 (None이면 설치 설정)

    Returns:
        ScanJob | None: 답이 되는 진행 중인 작업
    """
    from cremore.engine.scanning import verification_switch_store as verification_switch

    # 작업자가 정하는 방식 그대로(cremore.service.worker_service WorkerService.verify): 설치 상한과 스위치
    on = verification_switch.effective(ctx.settings, ctx.repo)

    def verifies(requested) -> bool:
        """
        이 요청이 찾은 것을 검증하는지

        Args:
            requested: 요청이 정한 검증 여부 (None이면 설치 설정을 따른다)

        Returns:
            bool: 검증하면 True (설치 상한과 스위치가 꺼져 있으면 항상 False)
        """
        return on if requested is None else bool(requested) and on

    wanted = verifies(verify)
    # 저장소는 이 연결에서 이 프로필 판의 대기·실행 중인 전체 범위 실행만 최신순으로 돌려준다(옆에 변경 이벤트 실행이
    # 아무리 많이 기다려도)
    for job in ctx.repo.active_scope_runs(connection_id, profile_id, profile_version):
        p = job.payload or {}
        # 전체 범위 실행만 답한다: 변경 이벤트·다시 스캔·정책 스윕·중간에서 시작하는 이어 읽기(RESUME) 실행은 답하지
        # 않는다. coalesce_scheduled_scope가 받는 실행과 같다
        if p.get("trigger", "BASELINE") not in ("BASELINE", "SCHEDULE") or (wanted and not verifies(p.get("verify"))):
            continue
        if p.get("mode", "BASELINE") == mode:
            return job
        if (mode == "BASELINE" and p.get("mode") == "RECONCILE" and p.get("requested_by") == "schedule"
                and auth_revision is not None and p.get("auth_revision") == auth_revision):
            return job
    return None


def start_run(ctx, plan, requested_version, actor: str, mode: str = "BASELINE") -> dict:
    """
    준비한 범위 계획으로 스캔 시작

    1. 모드와 계획의 판 확인 (같은 계획을 다시 보내면 만든 실행을 돌려준다)
    2. 같은 범위의 진행 중인 실행이 있으면 그것을 돌려준다
    3. 실행 조건을 확인하고 작업을 넣는다

    Args:
        ctx: AppContext
        plan: 범위 계획
        requested_version: 화면이 본 프로필 판
        actor: 시작한 사람
        mode: BASELINE·DELTA·RECONCILE·INVENTORY

    Returns:
        dict: 실행의 공개 모양
    """
    repo = ctx.repo
    # 1. 모드와 계획의 판 확인
    if mode not in ("BASELINE", "DELTA", "RECONCILE", "INVENTORY"):
        raise ServiceError(FailureReason.INVALID, "mode must be BASELINE, DELTA, RECONCILE or INVENTORY")
    if mode == "INVENTORY" and (any(r.get("resource_type") != "S3_BUCKET" for r in plan.roots)
                                or (plan.include_new_resources and plan.kind != "aws")):
        raise ServiceError(FailureReason.INVALID, "INVENTORY_REQUIRES_S3_ROOTS")
    if plan.job_id is not None:
        # 바뀌지 않는 같은 요청을 다시 보냈다: 그것이 만든 실행을 돌려준다
        job = repo.get_job(plan.job_id)
        if job is not None:
            if (job.payload or {}).get("mode", "BASELINE") != mode:
                raise ServiceError(FailureReason.CONFLICT, "SCOPE_RUN_MODE_CONFLICT: this plan was already used with another mode")
            return _scope.run_public(job, plan.kind, plan.connection_id)
    profile = repo.get_scope_profile(plan.profile_id)
    if profile is None:
        raise ServiceError(FailureReason.NOT_FOUND, "scope profile not found")
    if requested_version != plan.profile_version or profile.version != plan.profile_version:
        raise ServiceError(FailureReason.CONFLICT, "SCOPE_PLAN_STALE: the profile changed since this plan was prepared")
    target, provider, _enabled, _auth, cid = scope_target(ctx, plan.kind, str(plan.connection_id))
    # 2. 같은 범위의 진행 중인 실행이 있으면 그것을 돌려준다 (다시 미리 본 계획이 스캔을 두 번 시작하지 않게)
    # 발견의 다시 스캔은 정확한 위치를 읽고 검증한다: 다른 실행은 그것에 답하지 못한다
    active = None if plan.trigger == "RESCAN" else _active_scope_run(
        ctx, cid, str(plan.profile_id), plan.profile_version, mode, plan.auth_revision, plan.verify)
    if active is not None:
        return _scope.run_public(active, plan.kind, cid)
    # 3. 실행 조건을 확인하고 작업을 넣는다
    try:
        from cremore.engine.onboarding.connection_store import child_feature_enabled

        if not child_feature_enabled(repo, plan.kind, target.id, "exposure"):
            raise _scope.ScopeError("CONNECTION_PAUSED", reason=FailureReason.CONFLICT)
        from cremore.engine.detection.coordinate_engine import opened_model

        _scope.validate_execution(opened_model(repo, plan, ("roots", "resources", "rescan_target")),
                                  opened_model(repo, profile, ("selected_roots",)), target, require_unexpired=True)
    except _scope.ScopeError as exc:
        raise scope_error(exc)
    payload = _scope.run_payload(plan, profile, base_payload(ctx, plan.kind, target, provider),
                                 provider_to_source(provider))
    payload["mode"] = mode
    payload["requested_by"] = str(actor_uuid(actor))
    try:
        job, created = repo.consume_scope_plan(plan.id, requested_version,
                                               ScanJob(kind="scope", payload=payload, connection_id=cid))
    except ValueError as exc:
        raise ServiceError(FailureReason.CONFLICT, str(exc))
    if (job.payload or {}).get("mode", "BASELINE") != mode:
        raise ServiceError(FailureReason.CONFLICT, "SCOPE_RUN_MODE_CONFLICT: this plan was already used with another mode")
    if created:
        audit_scope(actor, f"{plan.trigger.lower()} run {job.id} started from plan {plan.id}")
    return _scope.run_public(job, plan.kind, cid)


def scope_plan_or_404(ctx, plan_id):
    """
    범위 계획 하나

    Args:
        ctx: AppContext
        plan_id: 범위 계획 ID

    Returns:
        ScopePlan: 계획, 없으면 404
    """
    plan = ctx.repo.get_plan(parse_uuid(plan_id, "plan_id"))
    if plan is None:
        raise ServiceError(FailureReason.NOT_FOUND, "scope plan not found")
    return plan


def scope_runs(repo, kind: str, cid) -> list:
    """
    대상 하나의 범위 실행

    Args:
        repo: Repository
        kind: "source" 또는 "aws"
        cid: 대상 UUID

    Returns:
        list: 이 대상의 범위 실행 최근 200개 (개수를 자르기 전에 대상으로 먼저 거른다)
    """
    return repo.scope_runs_for_connection(kind, cid, limit=SCAN_SCOPE_RUN_HISTORY_LIMIT)


def connection_profiles(ctx, kind: str, connection_id: str) -> dict:
    """
    대상 하나의 저장한 범위 프로필과 범위 실행, 범위 상태

    Args:
        ctx: AppContext
        kind: "source" 또는 "aws"
        connection_id: 대상 ID

    Returns:
        dict: kind·connection_id·profiles(최대 200개)·runs·state
    """
    _t, _p, enabled, auth, cid = scope_target(ctx, kind, connection_id)
    rows = profiles_with_state(ctx, kind, cid, auth, enabled)
    return {"kind": kind, "connection_id": str(cid),
            "profiles": [_scope.profile_public(p, s) for p, s in rows[:SCAN_SCOPE_PROFILE_DISPLAY_LIMIT]],
            "runs": [_scope.run_public(j, kind, cid) for j in scope_runs(ctx.repo, kind, cid)],
            "state": _scope.connection_state([s for _, s in rows], enabled=enabled)}


def update_profile(ctx, profile_id: str, body: dict, actor: str) -> dict:
    """
    범위 프로필의 새 판 저장 (expected_version이 그사이 바뀐 프로필 덮어쓰기를 막는다)

    Args:
        ctx: AppContext
        profile_id: 범위 프로필 ID
        body: 화면이 보낸 프로필
        actor: 저장한 사람

    Returns:
        dict: 저장한 프로필의 공개 모양
    """
    existing = profile_or_404(ctx, profile_id)
    return save_profile(ctx, existing.kind, str(existing.connection_id), body, actor, existing=existing)


def preview_profile(ctx, profile_id: str) -> dict:
    """
    저장한 프로필을 지금 카탈로그로 풀어 고정된, 만료되는 계획을 만든다

    1. 프로필과 대상의 상태, 프로필이 고른 리소스의 카탈로그 행
    2. 설정된 자동 실행 계기(일정·변경 이벤트)
    3. 계획 저장

    Args:
        ctx: AppContext
        profile_id: 범위 프로필 ID

    Returns:
        dict: 계획의 공개 모양 (프로필 포함)
    """
    repo = ctx.repo
    # 1. 프로필과 대상의 상태, 프로필이 고른 리소스의 카탈로그 행
    profile = profile_or_404(ctx, profile_id)
    _t, _p, enabled, auth, cid = scope_target(ctx, profile.kind, str(profile.connection_id))
    catalog = ctx.catalog_store.selected(profile.kind, cid, [r["resource_id"] for r in _scope.effective_roots(profile)])
    # 2. 설정된 자동 실행 계기(일정·변경 이벤트)
    configured = {"SCHEDULE"}
    if (str(profile.id) in trigger_settings.event_profiles(repo)
            or _scope.provider_of(profile.kind, _t) in trigger_settings.CHANGE_FEED_PROVIDERS):
        configured.add("EVENT")
    # 3. 계획 저장(새로 생기는 하위 페이지를 읽는 범위는 목록의 Notion 항목을 더 읽고, 새 리소스도 읽는 범위는 표시만 —
    # 실행기가 목록에서 더한다)
    types = _scope.listing_types(profile)
    listed = ctx.catalog_store.of_types(profile.kind, cid, types) if types else None
    new_rows = (ctx.catalog_store.walk(profile.kind, cid, _scope.NEW_RESOURCE_TYPES)
                if profile.include_new_resources else None)
    plan = repo.create_plan(_scope.build_plan(profile, catalog, auth=auth, enabled=enabled,
                                             configured_triggers=configured, listed=listed, new_rows=new_rows))
    state = _scope.profile_state(profile, auth=auth, enabled=enabled)
    return _scope.plan_public(plan, _scope.profile_public(profile, state))
