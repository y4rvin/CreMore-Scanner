"""
콘텐츠 소스 연결 조회·변경·스캔과 연결 자격증명 관리

연결은 SaaS·클라우드 연결의 4단계가 만든다. 여기서는 상태와 설정만 바꾸고, 자격증명은 SaaS·클라우드 연결에서만 바꾼다.

1. 연결 하나 조회·변경·지금 스캔, 소스 종류와 연결 목록
2. 연결 자격증명: 읽기 전용 신원 확인 요청, 확인 기록, 사용 중지(SaaS·클라우드 쪽 토큰은 폐기하지 않는다)
3. GitHub secret scanning 경고: 마지막으로 읽은 결과, 읽기 요청
4. 연결이 닿은 범위(관측한 것만)와 Secrets Manager 비밀 메타데이터
5. 소스 스캔 작업 목록과 중지
"""

from __future__ import annotations

from cremore.config import DETECTION_ENGINE_NAME, DETECTION_ENGINE_VERSION
from cremore.engine.aws import scanner_identity_engine as aws_identity
from cremore.engine.model.actor_model import actor_uuid
from cremore.engine.model.domain_model import (
    ConnectionStatus,
    FindingEvent,
    ScanJob,
)
from cremore.engine.scanning import verification_switch_store as verification_switch
from cremore.engine.source.connection_checker import (
    ConnectionValidationError,
    job_kind_for,
    job_payload_for,
    queue_credential_check,
    validate_connection,
)
from cremore.engine.source.source_contract_model import CONTENT_SCAN_KINDS, SCOPE_ONLY_JOB_KINDS
from cremore.engine.source.source_lookup_engine import (
    REVOCATION_GUIDANCE,
    SECRET_ARN_PREFIX,
    SECRET_SCANNING,
    scope_ref,
)
from cremore.engine.source.source_registry_engine import SOURCE_CAPABILITIES
from cremore.service import aws_service, scope_service
from cremore.service.service_error import ServiceError, parse_uuid
from cremore.service.source_view_service import connection_public, present_connection, present_job
from cremore.utils.failure import FailureReason
from cremore.utils.time_format import isoformat, utc_now


def _connection_or_404(repo, connection_id):
    conn = repo.get_connection(connection_id)
    if conn is None:
        raise ServiceError(FailureReason.NOT_FOUND, "connection not found")
    return conn


def get_connection(repo, connection_id) -> dict:
    """
    연결 하나의 공개 모양 (비밀은 있는지만 보인다)

    Args:
        repo: Repository
        connection_id: 연결 UUID

    Returns:
        dict: 연결의 공개 모양, 없으면 404
    """
    return connection_public(_connection_or_404(repo, connection_id))


def update_connection(repo, connection_id, *, status=None, config=None, secret_ref=None, token=None) -> dict:
    """
    연결의 상태·설정 변경

    Args:
        repo: Repository
        connection_id: 연결 ID
        status: ACTIVE 또는 DISABLED
        config: 새 설정 (SaaS·클라우드 모듈이 검사)
        secret_ref: 받으면 거절한다. 자격증명은 SaaS·클라우드 연결의 것이다
        token: 받으면 거절한다. 자격증명은 SaaS·클라우드 연결의 것이다

    Returns:
        dict: 바뀐 연결의 공개 모양
    """
    conn = _connection_or_404(repo, connection_id)
    if secret_ref is not None or token is not None:
        raise ServiceError(FailureReason.CONFLICT, "CREDENTIAL_BELONGS_TO_PROVIDER_CONNECTION: change it on the provider connection")
    changes: dict = {}
    if status is not None:
        if status not in (ConnectionStatus.ACTIVE.value, ConnectionStatus.DISABLED.value):
            raise ServiceError(FailureReason.INVALID, "status must be ACTIVE or DISABLED")
        changes["status"] = status
    if config is not None:
        candidate = conn.model_copy(update={"config": config})
        try:
            validate_connection(candidate)
        except ConnectionValidationError as exc:
            raise ServiceError(FailureReason.INVALID, str(exc))
        changes["config"] = config
    updated = repo.update_connection(connection_id, **changes)
    return connection_public(updated)


def scan_connection(repo, connection_id) -> dict:
    """
    연결 하나를 지금 스캔하도록 작업을 넣는다

    Args:
        repo: Repository
        connection_id: 연결 UUID

    Returns:
        dict: {"id": 작업 ID, "status": 작업 상태}, 연결이 없으면 404, 꺼져 있으면 409
    """
    conn = _connection_or_404(repo, connection_id)
    if job_kind_for(conn) in SCOPE_ONLY_JOB_KINDS:
        raise ServiceError(FailureReason.CONFLICT, "SCOPE_APPROVAL_REQUIRED: use an approved scope plan")
    if conn.status == ConnectionStatus.DISABLED.value:
        raise ServiceError(FailureReason.CONFLICT, "connection is disabled")
    payload = job_payload_for(conn)
    if conn.secret_ref:
        payload["secret_ref"] = conn.secret_ref
    job = repo.enqueue_job(ScanJob(kind=job_kind_for(conn), payload=payload, connection_id=conn.id))
    return {"id": str(job.id), "status": job.status}


def source_types(repo, settings) -> dict:
    """
    대시보드의 연결 등록 화면이 쓰는 소스 종류 목록

    Args:
        repo: Repository
        settings: cremore.config.Settings

    Returns:
        dict: 탐지 엔진 이름·판, 비밀 참조 방식, 네트워크 검증 스위치, 소스별 기능
    """
    return {
        "engine": DETECTION_ENGINE_NAME,
        "engine_version": DETECTION_ENGINE_VERSION,
        "profile_secret_mode": "SECRET_REFERENCE",
        # 폼의 "승인된 비밀 ARN" 선택은 Secrets Manager 전용 방식이라 쓰지 않는다. 연결 자격증명은 SaaS·클라우드 연결이
        # 봉인(sealed:)해 붙인다
        "secret_reference_enabled": False,
        "allowed_secret_refs": [],
        "dashboard_queue": True,
        "source_runtime": "native",
        "network_verification": verification_switch.effective(settings, repo),
        "capabilities": [dict(c) for c in SOURCE_CAPABILITIES],
    }


def list_source_connections(repo) -> list[dict]:
    """
    소스 연결 전체를 대시보드 모양으로

    Args:
        repo: Repository

    Returns:
        list[dict]: 연결마다 자격증명 상태·만료·secret scanning 개수
    """
    return [present_connection(c) for c in repo.list_connections()]


def queue_source_scan(repo, connection_id) -> dict:
    """
    연결 하나의 콘텐츠 스캔 작업을 넣는다

    Args:
        repo: Repository
        connection_id: 연결 UUID

    Returns:
        dict: 넣은 작업의 대시보드 모양, 연결이 없으면 404, 꺼져 있으면 409
    """
    conn = _connection_or_404(repo, connection_id)
    if job_kind_for(conn) in SCOPE_ONLY_JOB_KINDS:
        raise ServiceError(FailureReason.CONFLICT, "SCOPE_APPROVAL_REQUIRED: use an approved scope plan")
    if conn.status == ConnectionStatus.DISABLED.value:
        raise ServiceError(FailureReason.CONFLICT, "CONNECTION_DISABLED: connection is disabled")
    payload = job_payload_for(conn)
    if conn.secret_ref:
        payload["secret_ref"] = conn.secret_ref
    job = repo.enqueue_job(ScanJob(kind=job_kind_for(conn), payload=payload, connection_id=conn.id))
    return present_job(job, conn)


def list_source_scan_jobs(ctx) -> list[dict]:
    """
    최근 작업 200개를 소스 스캔 작업 모양으로 (AWS 역할 확인 작업은 뺀다)

    Args:
        ctx: AppContext

    Returns:
        list[dict]: 작업마다 연결 이름·상태·안전한 오류 코드, 끝난 콘텐츠 스캔은 지금 탐지 정책 대비 기준
    """
    repo = ctx.repo
    cache: dict = {}

    def lookup(cid):
        """작업의 연결을 한 번만 읽는다 (같은 연결의 작업이 여럿이어도 조회는 하나)"""
        if cid is None:
            return None
        if cid not in cache:
            cache[cid] = repo.get_connection(cid)
        return cache[cid]

    digest = scope_service.current_detection_digest(ctx)
    return [present_job(job, lookup(job.connection_id), digest) for job in repo.list_jobs(200)
            if job.kind != aws_identity.ROLE_CHECK_JOB]


def check_credential(repo, connection_id, actor: str) -> dict:
    """
    연결 자신의 자격증명을 읽기 전용으로 확인하는 작업을 넣는다

    Args:
        repo: Repository
        connection_id: 연결 UUID
        actor: 요청한 사람

    Returns:
        dict: 넣은 확인 작업의 대시보드 모양, 연결이 없으면 404, 꺼져 있으면 409
    """
    conn = _connection_or_404(repo, connection_id)
    if conn.status == ConnectionStatus.DISABLED.value:
        raise ServiceError(FailureReason.CONFLICT, "CONNECTION_DISABLED: connection is disabled")
    return present_job(queue_credential_check(repo, conn, actor_uuid(actor)), conn)


def secret_scanning_report(repo, connection_id) -> dict:
    """
    GitHub가 직접 낸 secret scanning 경고 (마지막으로 읽은 것)

    Args:
        repo: Repository
        connection_id: 연결 UUID

    Returns:
        dict: 공개 보고서, 아직 읽지 않았으면 NOT_COLLECTED. GitHub 연결이 아니면 422
    """
    conn = _connection_or_404(repo, connection_id)
    if conn.provider != "github":
        raise ServiceError(FailureReason.INVALID, "secret-scanning alerts are a GitHub read")
    from cremore.engine.github.secret_scanning_sync import NOT_ESTABLISHED, public_report

    return public_report(conn.secret_scanning) if conn.secret_scanning else {
        "collection_status": "NOT_COLLECTED", "reason_code": "", "alerts": [], "truncated": False,
        "counts": {"alerts": 0}, "limitations": list(NOT_ESTABLISHED),
        "bypass_requests": [], "bypass_requests_status": "DISABLED", "bypass_requests_reason_code": "",
    }


def queue_secret_scanning(repo, connection_id, body: dict | None, actor: str) -> dict:
    """
    GitHub secret scanning 경고 읽기 작업을 넣는다 (이 설치가 가진 연결만, 읽기 전용)

    Args:
        repo: Repository
        connection_id: 연결 UUID
        body: {"include_bypass_requests": bool} (없으면 False)
        actor: 요청한 사람

    Returns:
        dict: 넣은 작업의 대시보드 모양
    """
    conn = _connection_or_404(repo, connection_id)
    if conn.provider != "github":
        raise ServiceError(FailureReason.INVALID, "secret-scanning alerts are a GitHub read")
    if conn.status == ConnectionStatus.DISABLED.value:
        raise ServiceError(FailureReason.CONFLICT, "CONNECTION_DISABLED: connection is disabled")
    include_bypass_requests = (body or {}).get("include_bypass_requests", False)
    if type(include_bypass_requests) is not bool:
        raise ServiceError(FailureReason.INVALID, "include_bypass_requests must be a boolean")
    payload = {"provider": conn.provider, **job_payload_for(conn), "requested_by": str(actor_uuid(actor))}
    payload["include_bypass_requests"] = include_bypass_requests
    if conn.secret_ref:
        payload["secret_ref"] = conn.secret_ref
    return present_job(repo.enqueue_job(
        ScanJob(kind=SECRET_SCANNING, payload=payload, connection_id=conn.id)), conn)


def revoke_credential(repo, connection_id, body: dict, actor: str) -> dict:
    """
    이 플랫폼이 연결을 더 쓰지 않게 한다: 기다리는 작업을 거두고 연결을 끈다

    SaaS·클라우드 쪽 토큰은 폐기하지 않는다. 응답이 어디서 폐기하는지 알려 준다.

    1. 기다리는 작업 취소 (자격증명 확인 작업은 확인 기록에 남긴다)
    2. 연결 끄기와 감사 기록
    3. SaaS·클라우드 쪽 폐기 안내

    Args:
        repo: Repository
        connection_id: 연결 UUID
        body: {"reason": 사유 (512자까지)}
        actor: 중지한 사람

    Returns:
        dict: 중지 시각, 취소한 작업 수, 폐기 안내와 셀프 서비스 주소
    """
    from cremore.engine.store.settings_store import locked_record

    with locked_record(repo, f"connection-stop:{connection_id}") as bound:
        return _revoke_credential(bound, connection_id, body, actor)


def _revoke_credential(repo, connection_id, body, actor):
    conn = _connection_or_404(repo, connection_id)
    reason = str((body or {}).get("reason") or "").strip()[:512]
    now = utc_now()
    # 1. 기다리는 작업 취소
    cancelled = len(repo.cancel_connection_jobs(conn.id))
    # 2. 연결 끄기와 감사 기록
    evidence = dict(conn.credential_evidence or {})
    evidence.update({"revoked_at": now.isoformat(), "revocation_reason": reason or None, "revoked_by": actor})
    from_status = conn.status
    repo.update_connection(conn.id, status=ConnectionStatus.DISABLED.value, credential_evidence=evidence,
                           last_error="CONNECTION_REVOKED")
    repo.record_finding_event(FindingEvent(
        target_type="connection", target_id=conn.id, actor=actor,
        event_type="CONNECTION_STOPPED", from_status=from_status,
        to_status=ConnectionStatus.DISABLED.value, note=reason or None))
    # 3. SaaS·클라우드 쪽 폐기 안내
    guidance, url = REVOCATION_GUIDANCE.get(conn.provider, ("Revoke the credential at its provider.", None))
    return {"connection_id": str(conn.id), "revoked_at": now.isoformat(), "jobs_cancelled": cancelled,
            "guidance": guidance, "self_service_url": url}


def verification_history(repo, connection_id, limit: int, cursor: str | None) -> dict:
    """
    연결 자격증명 확인의 추가 전용 기록 (요청·작업자 수령·종료)

    Args:
        repo: Repository
        connection_id: 연결 UUID
        limit: 한 쪽의 개수 (1~20으로 자른다)
        cursor: 이전 쪽 마지막 기록 ID (기록이 사라졌으면 410)

    Returns:
        dict: 기록 한 쪽과 다음 커서
    """
    conn = _connection_or_404(repo, connection_id)
    limit = max(1, min(limit, 20))
    events = repo.list_check_events(conn.id)
    if cursor:
        cursor_id = parse_uuid(cursor, "cursor")
        index = next((i for i, e in enumerate(events) if e.id == cursor_id), None)
        if index is None:
            raise ServiceError(FailureReason.EXPIRED, "HISTORY_CURSOR_EXPIRED: history cursor expired")
        events = events[index + 1:]
    page, rest = events[:limit], events[limit:]
    items = [{
        "id": str(e.id), "job_id": str(e.job_id), "source_type": e.source_type, "stage": e.stage,
        "job_status": e.job_status, "outcome": e.outcome, "reason_code": e.reason_code, "provenance": e.provenance,
        "requested_by": str(e.requested_by or actor_uuid("unknown")), "requested_at": isoformat(e.requested_at) or isoformat(e.recorded_at),
        "recorded_at": isoformat(e.recorded_at),
    } for e in page]
    out = {"connection_id": str(conn.id), "scope": "CONNECTION_AUTHENTICATION", "coverage": "RECORDED_EVENTS_ONLY",
           "network_dispatch": "NOT_CAPTURED", "items": items}
    if rest and items:
        out["next_cursor"] = items[-1]["id"]
    return out


def blast_radius(repo, connection_id) -> dict:
    """
    연결의 자격증명이 닿은 것: 그 연결로 기록된 리소스·위치·발견 (관측한 것만, 추정하지 않는다)

    Args:
        repo: Repository
        connection_id: 연결 UUID

    Returns:
        dict: 리소스별 위치 수, 발견 수와 심각도별 개수, 스캔 횟수·처음·마지막 시각, 폐기 안내
    """
    conn = _connection_or_404(repo, connection_id)
    from cremore.engine.source.source_contract_model import exposure_resource_id
    from cremore.service.finding_evidence_service import gitlab_paths

    exposures, = gitlab_paths(repo, [[e for e in repo.exposures_for_connection(conn.id) if e.status != "REMOVED"]])
    by_resource: dict[str, dict] = {}
    for e in exposures:
        # 리소스는 노출 신원의 리소스 ID로 묶는다(GitLab 경로를 바꾸기 전에 번호 이름으로 저장된 행도 같은 프로젝트)
        row = by_resource.setdefault(exposure_resource_id(e), {"resource": e.resource_name, "locations": 0, "last_seen_at": ""})
        row["locations"] += 1
        row["last_seen_at"] = max(row["last_seen_at"], isoformat(e.last_seen_at) or "")
    credential_ids = {e.credential_id for e in exposures}
    findings = [f for f in repo.list_findings() if f.credential_id in credential_ids]
    severity_counts: dict[str, int] = {}
    for f in findings:
        severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1
    scans = repo.connection_scan_summary(conn.id)
    shown = present_connection(conn)
    guidance, url = REVOCATION_GUIDANCE.get(conn.provider, ("", None))
    return {
        "connection_id": str(conn.id), "display_name": conn.name, "source_type": shown["source_type"],
        "credential": shown["credential"], "expiry_state": shown["expiry_state"],
        "declared_scopes": [scope_ref(conn)],
        "resources_reached": len(by_resource), "resources": sorted(by_resource.values(), key=lambda r: r["resource"]),
        "findings_found": len(findings), "severity_counts": severity_counts,
        "first_scan_at": isoformat(scans["first_scan_at"]),
        "last_scan_at": isoformat(scans["last_scan_at"]),
        "scan_count": scans["scan_count"], "revocation_guidance": guidance, "revocation_url": url,
        "provider_revocable": conn.provider in ("github", "notion"),
    }


def secret_metadata(ctx, connection_id, actor: str) -> tuple[bool, dict]:
    """
    연결이 쓰는 Secrets Manager 비밀의 메타데이터 (값은 읽지 않는다)

    격리 배포에서는 API가 AWS를 부르지 않으므로 작업자에게 맡긴다.

    Args:
        ctx: AppContext
        connection_id: 연결 UUID
        actor: 요청한 사람

    Returns:
        tuple[bool, dict]: (작업자에게 맡겼는지, 응답 본문). 맡겼으면 202로 답한다
    """
    conn = _connection_or_404(ctx.repo, connection_id)
    if not (conn.secret_ref or "").startswith(SECRET_ARN_PREFIX):
        raise ServiceError(FailureReason.INVALID, "this connection's secret reference is not a Secrets Manager ARN")
    if getattr(ctx.settings, "isolated_deployment", False):
        return True, aws_service.queue_aws_read(ctx.repo, ctx.settings, "secret-metadata", actor,
                                                {"kind": "connection", "id": str(conn.id)})
    return False, {"connection_id": str(conn.id), **aws_service.secret_metadata(ctx, conn.secret_ref)}


def cancel_source_scan(repo, job_id, actor: str) -> dict:
    """
    소스 스캔 작업 중지 (기다리던 자격증명 확인을 거두면 확인 기록에 남긴다)

    Args:
        repo: Repository
        job_id: 작업 UUID
        actor: 중지한 사람

    Returns:
        dict: 작업의 대시보드 모양, 없으면 404, 이미 멈출 수 없으면 409
    """
    before = repo.get_job(job_id)
    if before is None:
        raise ServiceError(FailureReason.NOT_FOUND, "job not found")
    # 콘텐츠 스캔·사용 기록 수집은 도는 중에도 멈출 수 있다(모든 태스크가 멈출 때까지 CANCELLING).
    # 그 밖의 작업(확인 등)은 아직 대기 중일 때만 거둘 수 있다
    job = (repo.request_job_cancel(before.id) if before.kind in (*CONTENT_SCAN_KINDS, "credential-usage")
           else repo.cancel_job(before.id))
    if job is None:
        raise ServiceError(FailureReason.NOT_FOUND, "job not found")
    if job.status not in ("CANCELLED", "CANCELLING"):
        raise ServiceError(FailureReason.CONFLICT, f"JOB_NOT_STOPPABLE: job is {job.status}; it can no longer be stopped")
    conn = repo.get_connection(job.connection_id) if job.connection_id else None
    return present_job(job, conn)
