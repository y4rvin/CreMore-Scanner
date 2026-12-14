"""
발견 뒤의 자격증명: 검색·목록, 관찰된 사용, 담당 검토와 맥락, 정확한 위치 재스캔

1. 검색과 목록: 읽을 수 있는 객체 검색, 발견 페이지의 자격증명, 신원별 노출 면
2. 관찰된 사용: 저장된 스냅샷을 보이고, AWS 키의 소유 계정에서 읽기 전용으로 다시 모은다(격리 배포는 작업자에게)
3. 담당 검토와 맥락: 검토 상태를 판과 함께 한 번에 바꾸고, 노출 파일의 소유자 맥락을 읽거나 다시 읽게 한다
4. 재스캔: 노출 위치 하나만 읽는 계획을 승인된 범위 안에서 만들고 실행한다.
"""

from __future__ import annotations

import datetime as _dt
import logging
import uuid

from cremore.config import (
    CREDENTIAL_SCOPE_PROFILE_DISPLAY_LIMIT,
    FINDING_EXPOSURE_FETCH_LIMIT,
    FINDING_EXPOSURE_TOTAL_LIMIT,
    SCOPE_PLAN_TTL,
)
from cremore.engine.aws import account_access_checker as aws_access
from cremore.engine.aws import scanner_identity_engine as aws_identity
from cremore.engine.aws.account_session_engine import account_of_arn
from cremore.engine.governance import ownership_store
from cremore.engine.model.domain_model import ScopePlan
from cremore.engine.scanning import scope_engine as _scope
from cremore.service import aws_service, scope_service
from cremore.service import ownership_service as ownership
from cremore.service.finding_view_service import present_finding
from cremore.service.search_service import search_payload
from cremore.service.service_error import ServiceError, parse_uuid
from cremore.utils.failure import FailureReason
from cremore.utils.time_format import isoformat, utc_now

logger = logging.getLogger(__name__)
# 담당자 회신으로 시작한 재스캔의 행위자 (사람이 누른 재스캔과 구별한다)
# 재스캔으로 확인할 수 있는 지금 위치


def _credential_or_404(repo, credential_id: str):
    """자격증명 하나, ID 형식이 틀리면 422, 없으면 404"""
    cred = repo.get_credential(parse_uuid(credential_id, "credential_id"))
    if cred is None:
        raise ServiceError(FailureReason.NOT_FOUND, "credential not found")
    return cred


def search(repo, q: str, limit: int, *, kind: str | None = None, offset: int = 0) -> dict:
    """
    목록으로 볼 수 있는 객체들을 한 번에 검색

    Args:
        repo: Repository
        q: 검색어
        limit: 묶음마다의 개수 (1~50)

    Returns:
        dict: 검색어와 종류별 묶음
    """
    if limit < 1 or limit > 50:
        raise ServiceError(FailureReason.INVALID, "limit must be between 1 and 50")
    return search_payload(repo, q, limit, kind=kind, offset=offset)


def list_credentials(repo, page) -> list[dict]:
    """
    발견 한 페이지의 자격증명 (자격증명이 없는 발견은 건너뛴다)

    Args:
        repo: Repository
        page: 발견 목록 (finding_service.finding_page를 페이지 크기로 자른 것)

    Returns:
        list[dict]: 자격증명의 표시 필드
    """
    out = []
    for finding in page:
        cred = repo.get_credential(finding.credential_id)
        if cred is None:
            continue
        out.append({
            "id": str(cred.id),
            "credential_type": cred.credential_type,
            "provider": cred.provider,
            "identifier_hint": cred.identifier_hint,
            "credential_status": cred.credential_status,
            "principal_name": cred.principal_name,
            "business_owner": cred.business_owner,
            "team": cred.team,
        })
    return out


def exposure_surface(repo, settings, page) -> dict:
    """
    열린 발견을 자격증명이 속한 신원별로 묶은 노출 면

    Args:
        repo: Repository
        settings: cremore.config.Settings
        page: 발견 목록 (finding_service.finding_page를 페이지 크기로 자른 것)

    Returns:
        dict: 신원 묶음·신원 없는 수·합계
    """
    from cremore.engine.risk.risk_criteria_store import criteria as risk_criteria
    from cremore.service.exposure_surface_service import surface

    rows, criteria = [], risk_criteria(repo)
    joined = repo.findings_with_exposures([f.id for f in page], exposure_limit=FINDING_EXPOSURE_FETCH_LIMIT)
    if sum(len(exposures) for _, _, exposures in joined) > FINDING_EXPOSURE_TOTAL_LIMIT:
        raise ServiceError(FailureReason.TOO_LARGE, "FINDING_PAGE_TOO_LARGE: request fewer findings")
    for finding, cred, exposures in joined:
        row = present_finding(finding, cred, exposures, settings=settings, criteria=criteria)
        # 대표 위치만이 아니라 이 자격증명이 발견된 모든 곳
        rows.append({**row, "source_types": sorted({e.source_type for e in exposures if e.source_type})})
    return surface(rows)


def usage(repo, credential_id: str) -> dict:
    """
    저장된 관찰된 사용 스냅샷

    소유 계정을 기록하지 않았거나 다른 소유자의 것이면 보여 주되 완전한 근거로 보이지 않는다(ACCOUNT_UNVERIFIED).

    Args:
        repo: Repository
        credential_id: 자격증명 ID (문자열)

    Returns:
        dict: 기법 표시를 붙인 스냅샷, 진행 중인 백그라운드 수집이 있으면 refresh_job
    """
    # 호출의 기법 표시는 읽을 때 붙이므로, 그 대응이 생기기 전에 저장한 스냅샷도 같은 표시를 받는다
    from cremore.engine.aws.investigation.key_usage_engine import classify_events, empty_usage
    from cremore.service.credential_usage_service import public_job

    cred = _credential_or_404(repo, credential_id)
    snapshot = dict(cred.usage_snapshot or empty_usage(cred.identifier or ""))
    if refresh_job := public_job(repo, cred):
        snapshot["refresh_job"] = refresh_job
    if snapshot["collection_status"] == "NOT_COLLECTED":
        return classify_events(snapshot)
    owner = account_of_arn(cred.principal_arn)
    if not owner or snapshot.get("collected_account_id") != owner:
        # 수집이 계정을 기록하기 전에 남았거나 다른 소유자의 스냅샷: 보여 주되 다시 모을 때까지 완전한 근거로 보이지 않는다
        return classify_events({**snapshot, "collection_status": "ACCOUNT_UNVERIFIED",
                                "recorded_collection_status": snapshot.get("collection_status"),
                                "account_verified": False})
    return classify_events({**snapshot, "account_verified": True})


def refresh_usage(ctx, credential_id: str, background: bool) -> tuple[bool, dict]:
    """
    키의 관찰된 사용을 지금 다시 모아 저장 (읽기 전용 AWS 호출, 소유 계정의 스캐너 세션)

    1. 대상 확인: 발견한 AWS 액세스 키이고 관찰된 사용 조회가 켜져 있는지
    2. 소유 계정: 키 소유자 ARN, 없으면 현재 IAM 인벤토리의 유일한 소유자
    3. 백그라운드(또는 격리 배포)면 작업을 넣고 끝
    4. CloudTrail·IAM 정책·잠재 접근·키 메타데이터·마지막 사용을 읽는다
    5. 계정 잠금 아래에서 그 사이 시작된 수집이 없는지 확인하고 저장

    Args:
        ctx: AppContext
        credential_id: 자격증명 ID (문자열)
        background: 작업자에게 맡길지

    Returns:
        tuple[bool, dict]: (작업자에게 맡겼는지, 응답 본문). 맡겼으면 202로 답한다
    """
    from cremore.engine.aws.investigation.key_usage_engine import (
        potential_access_view,
        require_usage_session,
    )

    repo, settings = ctx.repo, ctx.settings
    # 1. 대상 확인
    cred = _credential_or_404(repo, credential_id)
    if cred.provider != "aws" or not cred.identifier or not cred.identifier.startswith(("AKIA", "ASIA")):
        raise ServiceError(FailureReason.INVALID, "observed-use lookup applies to discovered AWS access keys")
    if ctx.usage_service_factory is None:
        raise ServiceError(FailureReason.UNSUPPORTED, "USAGE_LOOKUP_UNAVAILABLE: this process has no AWS access for observed-use lookup")
    # 2. 소유 계정
    # CloudTrail 기록과 IAM 마지막 사용은 키 소유 계정에 있다. 식별자 하나로 연결된 모든 계정의 IAM을 훑지 않는다.
    # 현재 인벤토리의 정확한 근거를 다시 쓰고, 없으면 모름으로 둔다
    owner_arn, owner_user, owner_evidence = cred.principal_arn or "", "", None
    if not owner_arn or cred.principal_arn_source == "IAM_INVENTORY":
        from cremore.engine.aws.inventory_view_store import key_owner

        resolved = key_owner(repo, cred.identifier)
        if resolved is None or (owner_arn and resolved[0].principal_arn != owner_arn):
            raise ServiceError(FailureReason.CONFLICT, "ACCOUNT_OWNER_UNKNOWN: current IAM inventory does not establish a unique owner. "
                                    "Refresh the owning account's IAM inventory, or verify the complete key pair first.")
        owner, owner_evidence = resolved
        owner_arn, owner_user = owner.principal_arn, owner.user_name
        account_id = owner.account_id
    else:
        account_id = account_of_arn(owner_arn)
    session = aws_service.open_account_session(ctx.aws_sessions, account_id, aws_access.SCANNER)
    from cremore.engine.model.domain_model import ACTIVE_JOB_STATUSES
    from cremore.engine.store.settings_store import locked_settings
    from cremore.service.credential_usage_service import enqueue, job_for

    # 3. 백그라운드면 작업을 넣고 끝
    if background or getattr(settings, "isolated_deployment", False):
        queued = enqueue(repo, settings, cred, session, owner_arn, owner_user, owner_evidence=owner_evidence)
        return True, {"job_id": str(queued.id), "status": queued.status}
    # 4. 읽기
    active = job_for(repo, cred)
    previous_job_id = (cred.usage_snapshot or {}).get("refresh_job_id")
    if active and active.status in ACTIVE_JOB_STATUSES:
        raise ServiceError(FailureReason.CONFLICT, "USAGE_COLLECTION_RUNNING: a background collection is already running")
    try:
        usage = ctx.usage_service_factory(session)
        snapshot = {**usage.collect(cred.identifier, owner_arn), **session.evidence()}
        require_usage_session(snapshot)
        if owner_evidence:
            snapshot["owner_lookup"] = owner_evidence
        if owner_arn:
            from cremore.engine.aws.investigation.identity_policy_sync import (
                collect_identity_policies,
            )

            # 발견한 키는 절대 쓰지 않고 소유 계정의 스캐너 세션으로 읽는다
            snapshot["identity_policies"] = collect_identity_policies(session.client("iam"), owner_arn)
        if ctx.potential_access_factory is not None and owner_arn:
            # 시뮬레이션은 ``*``에 더해 방금 읽은 정책이 이름 붙인 리소스도 확인한다
            snapshot["potential_access"] = potential_access_view(ctx.potential_access_factory(session).collect(
                owner_arn, identity_policies=snapshot["identity_policies"]))
        snapshot["access_key"] = aws_service.access_key_metadata(session, cred, owner_user)
        require_usage_session(snapshot)
        last = usage.last_used(cred.identifier)
        snapshot["last_used"] = last.snapshot()
    except Exception as exc:
        if aws_identity.is_login_required(exc):
            raise ServiceError(FailureReason.CONFLICT, "AWS_LOGIN_REQUIRED: CreMore's AWS session is unavailable; sign in again. "
                                    "Previously saved evidence and collection times were not changed.") from None
        raise
    # 5. 저장
    changes: dict = {"usage_snapshot": snapshot}
    if owner_arn and not cred.principal_arn:
        # 키를 검증해서가 아니라 저장된 IAM 인벤토리에서 알아낸 값이다. principal_arn_source가 그 출처를 값과 함께 남겨
        # 거버넌스 투영이 이 값을 SaaS·클라우드 검증으로 보고하지 않게 한다
        changes.update(principal_arn=owner_arn, principal_arn_source="IAM_INVENTORY",
                       **({"principal_name": owner_user} if owner_user else {}))
    # 바로 이 키에 대한 IAM 자체의 상태. 문서에 있는 두 값만 받는다. "NOT_FOUND"는 목록 결과이지 SaaS·클라우드의 수명 상태가 아니다
    if key_status := {"Active": "Active", "Inactive": "Inactive"}.get(
            str(snapshot["access_key"].get("status") or "")):
        changes["credential_status"] = key_status
    if snapshot["access_key"].get("created_at"):
        changes["credential_created_at"] = _dt.datetime.fromisoformat(snapshot["access_key"]["created_at"])
    if last.status == "AVAILABLE" and last.at is not None:
        changes.update(last_used_at=last.at, last_used_service=last.service or None,
                       last_used_region=last.region or None)
    with locked_settings(repo, account_id=account_id) as bound:
        current = bound.get_credential(cred.id)
        active = job_for(bound, current)
        if ((active and active.status in ACTIVE_JOB_STATUSES)
                or (current.usage_snapshot or {}).get("refresh_job_id") != previous_job_id):
            raise ServiceError(FailureReason.CONFLICT, "USAGE_COLLECTION_RUNNING: a background collection is already running")
        bound.update_credential(cred.id, **changes)
    return False, snapshot


def finding_context(repo, finding_id: str) -> dict:
    """
    노출 파일마다의 소유자·작성자와 SaaS·클라우드가 알려 준 협업자·구성원 (상한 포함)

    Args:
        repo: Repository
        finding_id: 발견 ID (문자열)

    Returns:
        dict: 저장된 맥락과 진행 중인 읽기 작업
    """
    fid = parse_uuid(finding_id, "finding_id")
    if repo.get_finding(fid) is None:
        raise ServiceError(FailureReason.NOT_FOUND, "finding not found")
    return ownership_store.public(ownership_store.ContextStore(repo).get(fid), ownership.active_job(repo, fid))


def collect_finding_context(repo, finding_id: str) -> dict:
    """
    맥락을 지금 다시 읽게 한다 (소스 연결마다 자기 자격증명으로, 발견마다 작업 하나)

    Args:
        repo: Repository
        finding_id: 발견 ID (문자열)

    Returns:
        dict: 저장된 맥락과 넣은(또는 이미 있던) 작업
    """
    fid = parse_uuid(finding_id, "finding_id")
    if repo.get_finding(fid) is None:
        raise ServiceError(FailureReason.NOT_FOUND, "finding not found")
    job = ownership.enqueue(repo, fid)
    return ownership_store.public(ownership_store.ContextStore(repo).get(fid), job)


def _rescan_context(repo, finding_id: str, exposure_id):
    """재스캔할 발견과 그 노출 하나 (등록된 연결로 찾은 노출만)"""
    finding = repo.get_finding(parse_uuid(finding_id, "finding_id"))
    if finding is None:
        raise ServiceError(FailureReason.NOT_FOUND, "finding not found")
    eid = parse_uuid(exposure_id, "exposure_id")
    exposure = next((e for e in repo.exposures_for_credential(finding.credential_id) if e.id == eid), None)
    if exposure is None:
        raise ServiceError(FailureReason.NOT_FOUND, "exposure not found on this finding")
    if exposure.source_connection_id is None:
        raise ServiceError(FailureReason.INVALID, "RESCAN_UNAVAILABLE: this exposure was not found through a registered connection")
    return finding, exposure


def rescan_profiles(ctx, finding_id: str, exposure_id: str) -> dict:
    """
    노출을 찾은 연결의 승인된, 준비된(READY) 범위 프로필

    Args:
        ctx: AppContext
        finding_id: 발견 ID (문자열)
        exposure_id: 노출 ID (문자열)

    Returns:
        dict: 연결과 프로필 목록 (최대 100개)
    """
    finding, exposure = _rescan_context(ctx.repo, finding_id, exposure_id)
    cid = str(exposure.source_connection_id)
    _t, _p, enabled, auth, cuuid = scope_service.scope_target(ctx, "source", cid)
    rows = [(p, s) for p, s in scope_service.profiles_with_state(ctx, "source", cuuid, auth, enabled) if s == "READY"]
    return {"finding_id": str(finding.id), "exposure_id": str(exposure.id), "kind": "source", "connection_id": cid,
            "profiles": [_scope.profile_public(p, s) for p, s in rows[:CREDENTIAL_SCOPE_PROFILE_DISPLAY_LIMIT]]}


def rescan_preview(ctx, finding_id: str, body: dict) -> dict:
    """
    승인된 프로필 하나 안에서 노출의 지금 위치만 읽는 고정 계획 (예전 커밋에서 본 노출이면 그 커밋의 그 경로를 읽는다)

    1. 노출과 프로필이 같은 연결이고 프로필이 준비됐는지
    2. 카탈로그에서 그 위치의 리소스를 찾아 재스캔 대상을 정한다
    3. 계획 저장 (실행은 rescan)

    Args:
        ctx: AppContext
        finding_id: 발견 ID (문자열)
        body: {"exposure_id", "profile_id", "verify"}

    Returns:
        dict: 계획 ID·판·정책 다이제스트·만료와 재스캔 대상
    """
    repo = ctx.repo
    # 1. 노출과 프로필 확인
    finding, exposure = _rescan_context(repo, finding_id, (body or {}).get("exposure_id"))
    profile = scope_service.profile_or_404(ctx, (body or {}).get("profile_id"))
    if profile.kind != "source" or profile.connection_id != exposure.source_connection_id:
        raise ServiceError(FailureReason.INVALID, "RESCAN_OUT_OF_SCOPE: the profile belongs to a different connection")
    _t, _p, enabled, auth, cid = scope_service.scope_target(ctx, "source", str(profile.connection_id))
    if _scope.profile_state(profile, auth=auth, enabled=enabled) != "READY":
        raise ServiceError(FailureReason.CONFLICT, "NEEDS_SCOPE_REVIEW: the profile is not ready; review it first")
    # 2. 재스캔 대상
    from cremore.engine.detection import coordinate_engine as coordinates

    exposure = coordinates.for_scan(repo, exposure)
    profile = coordinates.opened_model(repo, profile, ("selected_roots",))
    from cremore.engine.source.source_contract_model import RESOURCE_SOURCE, exposure_resource_id
    resource_type = next((kind for kind, source in RESOURCE_SOURCE.items() if source == exposure.source_type), None)
    if resource_type is None:
        raise ServiceError(FailureReason.INVALID, "RESCAN_UNSUPPORTED_SOURCE: this location cannot be rescanned exactly")
    references = [exposure_resource_id(exposure)]
    if exposure.source_type == "notion":
        page_id = _scope.notion_id(exposure.location)
        references = [page_id]
        if len(page_id) == 32 and all(c in "0123456789abcdef" for c in page_id.lower()):
            references.append(str(uuid.UUID(page_id)))
    ids = [_scope.resource_id("source", cid, resource_type, ref) for ref in references]
    catalog = ctx.catalog_store.selected("source", cid, ids)
    if catalog:
        catalog = coordinates.opened_model(repo, catalog, ("items",))
    try:
        root, target = _scope.rescan_target(finding, exposure, profile, catalog)
    except _scope.ScopeError as exc:
        raise scope_service.scope_error(exc)
    # 3. 계획 저장
    verify = bool((body or {}).get("verify"))
    plan = repo.create_plan(ScopePlan(
        kind="source", connection_id=cid, profile_id=profile.id, profile_version=profile.version,
        catalog_snapshot_id=profile.catalog_snapshot_id, auth_revision=profile.auth_revision,
        policy_digest=_scope.policy_digest(profile, catalog.snapshot_id if catalog else "", auth,
                                           {"rescan": target, "verify": verify}),
        resources=[next(i for i in catalog.items if i["id"] == target["resource_id"])], roots=[root],
        known_count=1, unresolved_count=0, warnings=[], executable=True, trigger="RESCAN",
        rescan_target=target, verify=verify, expires_at=utc_now() + SCOPE_PLAN_TTL))
    return {"kind": "source", "connection_id": str(cid), "plan_id": str(plan.id), "profile_id": str(profile.id),
            "profile_version": profile.version, "policy_digest": plan.policy_digest,
            "expires_at": isoformat(plan.expires_at), "executable": True, "known_count": 1, "rescan_target": plan.rescan_target}


def rescan(ctx, finding_id: str, body: dict, actor: str) -> dict:
    """
    확인한 정확한 위치 계획을 실행 (trigger RESCAN)

    Args:
        ctx: AppContext
        finding_id: 발견 ID (문자열)
        body: {"confirm": true, "plan_id", "profile_version"}
        actor: 실행한 사람

    Returns:
        dict: 실행의 공개 모양
    """
    if (body or {}).get("confirm") is not True:
        raise ServiceError(FailureReason.INVALID, "confirm must be true")
    plan = scope_service.scope_plan_or_404(ctx, (body or {}).get("plan_id"))
    if plan.trigger != "RESCAN" or (plan.rescan_target or {}).get("finding_id") != str(parse_uuid(finding_id, "finding_id")):
        raise ServiceError(FailureReason.INVALID, "RESCAN_PLAN_MISMATCH: the plan was not prepared for this finding")
    return scope_service.start_run(ctx, plan, (body or {}).get("profile_version"), actor)
