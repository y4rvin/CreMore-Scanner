"""
연결과 수집·스캔 작업의 응답 모양

1. 소스 연결: 공개 모양과 인증·만료 상태(present_connection, connection_public)
2. 작업: 대시보드 SourceScanJob 모양(present_job), 스캔 실행 모양(present_scan_run), 호환 응답(scan_job_public)

SaaS·클라우드 예외 문구와 자격증명 값은 어느 모양에도 들어가지 않는다.
"""

from __future__ import annotations

import datetime as _dt
import logging
import re

from cremore.config import (
    SOURCE_CREDENTIAL_EXPIRY_WARNING,
)
from cremore.engine.coverage import JOB_KIND, METADATA_JOB_KIND
from cremore.engine.extraction.extraction_contract_engine import public_reasons
from cremore.engine.scanning.scope_engine import (
    FAILURE_BASIS,
    job_error_code,
    job_is_partial,
    rule_basis,
)
from cremore.engine.secretstore.sealing_engine import is_sealed
from cremore.engine.source.connection_checker import CREDENTIAL_CHECK
from cremore.engine.source.source_contract_model import CONTENT_SCAN_KINDS
from cremore.engine.source.source_lookup_engine import (
    SECRET_SCANNING,
    job_source_type,
    provider_to_source,
    scope_ref,
)
from cremore.utils.logger import STACK_ONLY
from cremore.utils.time_format import isoformat, utc_now

logger = logging.getLogger(__name__)

JOB_STATUS_TO_WEB = {"QUEUED": "QUEUED", "RUNNING": "RUNNING", "SUCCEEDED": "COMPLETED",
                      "FAILED": "FAILED", "CANCELLING": "CANCELLING", "CANCELLED": "CANCELLED"}


def _public_attachment_hosts(value) -> list[str]:
    """Expose only bounded DNS names, never Notion's signed attachment URL or query."""
    if not isinstance(value, list):
        return []
    return sorted({host for host in value[:8] if isinstance(host, str) and re.fullmatch(r"[a-z0-9.-]{1,253}", host)})


def present_connection(c) -> dict:
    """
    소스 연결의 공개 모양과 인증·만료 상태

    연결 확인 근거(credential_evidence)로 인증 상태(READY·REAUTH_REQUIRED·SECRET_UNAVAILABLE·AUTH_EXPIRED·
    AUTH_LIFETIME_TOO_SHORT·AUTH_FRESHNESS_UNKNOWN·DISABLED)와 만료 상태를 정한다. 자격증명 값은 담지 않는다.

    Args:
        c: 소스 연결

    Returns:
        dict: 표시 이름·소스 종류·자격증명 출처와 확인 결과·만료 상태·secret scanning 수·연결 인증
    """
    evidence = c.credential_evidence or {}
    check_status = evidence.get("status", "UNKNOWN")
    refresh_supported = evidence.get("refresh_supported") is True
    recorded_expires_at = (
        evidence.get("expires_at") if isinstance(evidence.get("expires_at"), str) else None
    )
    expiry_state = "UNKNOWN"
    expires = None
    if recorded_expires_at:
        try:
            expires = _dt.datetime.fromisoformat(recorded_expires_at)
            expires = expires.astimezone(_dt.UTC) if expires.tzinfo else None
        except ValueError:
            logger.debug("present_connection: handled with a fallback", exc_info=True, extra=STACK_ONLY)
            expires = None
    expires_at = expires.isoformat() if expires else None
    if evidence.get("revoked_at"):
        expiry_state = "REVOKED"
    elif expires and refresh_supported and check_status == "ACTIVE":
        expiry_state = "VALID"
    elif expires and expires <= utc_now():
        expiry_state = "EXPIRED"
    elif expires and expires <= utc_now() + SOURCE_CREDENTIAL_EXPIRY_WARNING:
        expiry_state = "EXPIRING_SOON"
    elif expires:
        expiry_state = "VALID"
    if c.status == "DISABLED":
        auth_state = "DISABLED"
    elif check_status == "ACTIVE":
        auth_state = "READY"
    elif check_status == "REJECTED":
        auth_state = "SECRET_UNAVAILABLE" if evidence.get("error") == "SECRET_UNAVAILABLE" else "REAUTH_REQUIRED"
    else:
        auth_state = "AUTH_FRESHNESS_UNKNOWN"
    if not refresh_supported and expiry_state == "EXPIRED" and auth_state == "READY":
        auth_state = "AUTH_EXPIRED"
    elif not refresh_supported and expiry_state == "EXPIRING_SOON" and auth_state == "READY":
        auth_state = "AUTH_LIFETIME_TOO_SHORT"
    return {
        "id": str(c.id),
        "profile_ref": scope_ref(c),
        "display_name": c.name,
        "source_type": provider_to_source(c.provider),
        "enabled": c.status != "DISABLED",
        "created_at": isoformat(c.created_at) or "",
        "updated_at": isoformat(c.updated_at) or "",
        # 봉인한 토큰은 CreMore가 암호화해 보관한다. S3는 스캐너 자신의 신원을 쓴다
        "credential_source": "GITHUB_APP" if (c.config or {}).get("auth_kind") == "GITHUB_APP"
        else "CREMORE_ENCRYPTED" if is_sealed(c.secret_ref)
        else "OPERATOR_MOUNTED_ENV" if c.secret_ref else "NONE",
        "credential_ref": "",
        "credential": {
            "status": "REVOKED" if evidence.get("revoked_at") else
            check_status if check_status in ("ACTIVE", "REJECTED", "INDETERMINATE") else "UNKNOWN",
            "owner": evidence.get("owner") or None,
            "workspace": evidence.get("workspace") or None,
            "scopes": list(evidence.get("scopes") or []),
            "checked_at": evidence.get("checked_at"),
            "expires_at": expires_at,
            "check_error": evidence.get("error") or None,
            "revoked_at": evidence.get("revoked_at"),
            "revocation_reason": evidence.get("revocation_reason"),
            "checkable": not evidence.get("revoked_at"),
        },
        "expiry_state": expiry_state,
        # 수만 담는다. 알림 자체는 연결 하나씩 읽는다
        "secret_scanning": {key: value for key, value in (c.secret_scanning or {}).items()
                            if key in {"collection_status", "reason_code", "truncated", "collected_at",
                                       "counts", "limitations", "scope", "target",
                                       "bypass_requests_status", "bypass_requests_reason_code"}} or None,
        "connection_auth": {
            "state": auth_state,
            "reason_code": (
                "AUTH_EXPIRED" if auth_state == "AUTH_EXPIRED" else
                "AUTH_LIFETIME_TOO_SHORT" if auth_state == "AUTH_LIFETIME_TOO_SHORT" else
                evidence.get("error") or None
            ),
            "checked_at": evidence.get("checked_at"),
            "expires_at": expires_at,
            "refresh_supported": refresh_supported,
            "source_freshness": "UNKNOWN",
            "check_scope": "CONNECTION_AUTHENTICATION",
        },
    }


def present_job(job, conn, current_digest: str | None = None) -> dict:
    """
    스캔 작업을 대시보드 SourceScanJob 모양으로

    저장된 오류는 예외 종류와 문구다. 종류에서 나온 코드와 고정 문구만 내보내므로 SaaS·클라우드 오류 글이 요청 내용을 밖으로
    실어 나르지 못한다.

    Args:
        job: 스캔 작업
        conn: 그 작업의 소스 연결 (없으면 None)
        current_digest: 지금 탐지 규칙 다이제스트 (있으면 끝난 콘텐츠 스캔에 rule_basis를 붙인다)

    Returns:
        dict: SourceScanJob 모양 (안전한 오류 코드·문구만)
    """

    coverage = job.coverage or {}
    failed = int(coverage.get("failed", job.objects_failed or 0) or 0)
    new_basis = coverage.get("failure_basis") == FAILURE_BASIS
    partial = job_is_partial(job)
    status = JOB_STATUS_TO_WEB.get(job.status, job.status)
    if job.status == "SUCCEEDED" and partial:
        status = "PARTIAL"
    error_code = job_error_code(job)
    if job.error:
        message = "The scope could not be listed; the run is not a clean result."\
            if error_code and error_code.endswith(("_LIST_FAILED", "_UNAVAILABLE", "_SEARCH_FAILED"))\
            else "The job failed; the worker log has the details."
    elif failed and (new_basis or not coverage.get("skipped_unsupported")):
        # `failed`는 읽을 수 없었거나 끝까지 스캔하지 못한 객체 수다(예: 탐지 상한에 닿음). 형식 건너뛰기는 들어 있지 않다
        blocked = public_reasons(coverage.get("failure_reasons"))
        error_code = next((code for code in ("NOTION_ATTACHMENT_ADDRESS_BLOCKED", "NOTION_ATTACHMENT_DNS_FAILED")
                           if blocked.get(code)), "OBJECTS_INCOMPLETE")
        message = f"{failed} listed object(s) failed or were not fully scanned."
    elif failed:
        # 형식 건너뛰기를 따로 세기 전에 기록된 것: 나중에 둘을 가를 수 없으므로 어느 쪽이라고도 주장하지 않는다
        error_code, message = "OBJECTS_NOT_SCANNED", (
            f"{failed} listed object(s) failed, were not fully scanned or were in unsupported formats "
            "(counted together before format skips were separated).")
    elif partial:
        error_code = str(coverage.get("stopped_reason") or "SCOPE_INCOMPLETE")
        message = "The run stopped before its full approved scope was covered."
    else:
        message = None
    # 둘 다 콘텐츠를 읽지 않는다: 연결 자체에 대한 SaaS·클라우드 읽기다
    is_check = job.kind in (CREDENTIAL_CHECK, SECRET_SCANNING)
    payload = job.payload or {}
    if job.kind in ("scope", "catalog-refresh"):
        source_type = payload.get("source_type") or (provider_to_source(conn.provider) if conn else "s3")
    elif is_check and conn:
        source_type = provider_to_source(conn.provider)
    else:
        source_type = job_source_type(job.kind)
    content_scan = job.kind in CONTENT_SCAN_KINDS
    extra = {}
    if content_scan and job.status in ("SUCCEEDED", "FAILED", "CANCELLED"):
        # 범위 실행이 아닌 연결 전체 스캔은 목록이 연결 전체를 덮었는지를 싣는다(연결 카드의 규칙 상태에 쓴다)
        extra["connection_wide"] = job.kind != "scope"
        extra["authoritative_listing"] = bool(coverage.get("authoritative_listing"))
        extra["objects_failed"] = failed
        if current_digest is not None:
            extra["rule_basis"] = rule_basis(coverage, current_digest)
        if new_basis:
            extra["format_skips"] = {"unsupported": int(coverage.get("skipped_unsupported") or 0),
                                     "media": int(coverage.get("skipped_media") or 0)}
    return {
        **extra,
        "id": str(job.id),
        "source_connection_id": str(job.connection_id) if job.connection_id else "",
        "display_name": conn.name if conn else job.kind,
        "profile_ref": scope_ref(conn) if conn else job.kind,
        "source_type": source_type,
        "status": status,
        "attempt": 1,
        "started_at": isoformat(job.started_at),
        "completed_at": isoformat(job.finished_at),
        "findings_total": job.findings,
        "result_status": (
            "SCANNED" if job.status == "SUCCEEDED" and content_scan and not partial else None
        ),
        "safe_error_code": error_code,
        "safe_error_message": message,
        "created_at": isoformat(job.created_at) or "",
        "job_kind": "SECRET_SCANNING" if job.kind == SECRET_SCANNING
        else "CREDENTIAL_CHECK" if is_check else "INVENTORY" if job.kind == "catalog-refresh" else "SCAN",
    }


def connection_public(conn) -> dict:
    """
    API가 내보내는 연결: 범위와 상태, 비밀은 절대 담지 않는다

    자격증명 참조와 봉인된 토큰은 표시(봉인 판 또는 "configured")로 바꾼다. 암호문은 설치의 저장소 경계 밖으로 나가지
    않는다.

    Args:
        conn: 소스 연결

    Returns:
        dict: ID·SaaS·클라우드·이름·상태·설정·참조 표시·마지막 오류·마지막 확인 시각
    """

    from cremore.engine.secretstore.sealing_engine import public_ref

    return {
        "id": str(conn.id),
        "provider": conn.provider,
        "name": conn.name,
        "status": conn.status,
        "config": conn.config,
        "secret_ref": public_ref(conn.secret_ref),
        "last_error": conn.last_error,
        "last_verified_at": conn.last_verified_at.isoformat() if conn.last_verified_at else None,
    }


def present_scan_run(job, current_digest=None, *, task_states=None) -> dict:
    """
    스캔 작업을 스캔 실행 모양으로 (로그 화면)

    Args:
        job: 스캔 작업
        current_digest: 지금 탐지 규칙 다이제스트 (있으면 끝난 콘텐츠 실행에 rule_basis를 붙인다)
        task_states: run_id -> 작업 상태 함수 (진행 중이면 진행 상황, 실패가 있으면 루트별 실패 코드를 붙인다)

    Returns:
        dict: 실행의 공개 모양
    """
    cov = job.coverage or {}
    start, end = job.started_at, job.finished_at
    elapsed = ((end or utc_now()) - start).total_seconds() if start is not None else None
    timings = cov.get("timings") or {}
    # 실제 스캔 시간: 엔진·목록·저장·내려받기 작업 시간의 합. 실행이 멈춰 기다린 시간(예: AWS 다시 로그인)은 뺀다
    active = sum(v for v in timings.values() if isinstance(v, (int, float))) if timings else None
    payload = job.payload or {}
    detail = {
        "id": str(job.id),
        # 예산에서 멈췄거나, 행을 건너뛰었거나, 루트 읽기에 실패한 실행은 범위의 일부만 읽었다. run_public처럼 여기서도
        # PARTIAL로 보인다(그대로의 SUCCEEDED를 보이면 스캔 기록이 제한된 멈춤을 완료한 스캔이라고 부른다).
        # 메타데이터 수집(schema 2, 또는 schema 1: AWS 인벤토리)은 저장한 실행이 PARTIAL이면
        # PARTIAL이다. finalize_runs가 둘을 같은 수 기준으로 기록한다.
        "status": "PARTIAL" if job.status == "SUCCEEDED" and (job_is_partial(job)
            or (job.kind in (METADATA_JOB_KIND, JOB_KIND) and cov.get("coverage_status") == "PARTIAL")) else job.status,
        "kind": job.kind,
        "mode": payload.get("mode", "BASELINE"),
        "trigger_type": "MANUAL" if payload.get("trigger", "BASELINE") == "BASELINE"
        else payload.get("trigger") if payload.get("trigger") in {"RESCAN", "SCHEDULE", "EVENT", "POLICY_SWEEP", "HISTORY", "RESUME"}
        else "UNKNOWN",
        "connection_id": str(job.connection_id) if job.connection_id else None,
        "resources_succeeded": job.objects,
        "resources_failed": job.objects_failed or 0,
        "findings_total": job.findings,
        "duration_seconds": round(active, 1) if active is not None else (round(elapsed, 1) if elapsed is not None else None),
        "elapsed_seconds": round(elapsed, 1) if elapsed is not None else None,
        "bytes": cov.get("bytes"),
        "requests": cov.get("requests"),
        "reused": cov.get("reused"),
        "skipped": cov.get("skipped"),
        "skipped_unchanged": cov.get("skipped_unchanged"),
        "skipped_unsupported": cov.get("skipped_unsupported"),
        "skipped_media": cov.get("skipped_media"),
        "skipped_oversize": cov.get("skipped_oversize"),
        "extraction_reasons": public_reasons(cov.get("extraction_reasons")),
        "unread_reasons": public_reasons(cov.get("unread_reasons")),
        "failure_reasons": public_reasons(cov.get("failure_reasons")),
        "blocked_attachment_hosts": _public_attachment_hosts(cov.get("blocked_attachment_hosts")),
        "failure_basis": cov.get("failure_basis"),
        "skipped_archived": cov.get("skipped_archived"),
        "skipped_submodules": cov.get("skipped_submodules"),
        "roots_failed": cov.get("roots_failed"),
        "stopped_reason": cov.get("stopped_reason"),
        "history_scope": cov.get("history_scope") if isinstance(cov.get("history_scope"), dict) else None,
        "engine_seconds": (cov.get("timings") or {}).get("engine_seconds"),
        "error": job_error_code(job),
        "created_at": isoformat(job.created_at) or "",
        "started_at": isoformat(job.started_at),
        "completed_at": isoformat(job.finished_at),
    }
    if job.kind == "customer-collection":
        if cov.get("customer_metadata"):
            detail.update(metadata_items=job.objects, count_basis="COMMITTED_METADATA_RECORDS",
                          coverage_run_ids=[str(job.id)] if end else [])
        detail["coverage_reasons"] = cov.get("coverage_reasons") or []
    if job.kind == "scope":
        detail.update(profile_version=payload.get("profile_version"), policy_digest=payload.get("policy_digest"),
                      target_count=len(payload["roots"]) if isinstance(payload.get("roots"), list) else None)
        # 예전 커밋에서 본 노출의 다시 검사: 읽은 커밋과 그 커밋이 브랜치에서 사라졌는지
        commit = next((root.get("history_commit") for root in payload.get("roots") or []
                       if isinstance(root, dict) and root.get("history_commit")), None)
        if commit:
            detail.update(history_commit=str(commit), history_commit_gone=bool(cov.get("history_commit_gone")))
    # 실행이 속한 연결·범위·SaaS·클라우드 연결·발견 (로그 화면용, ID만)
    for key in ("connection_kind", "profile_id", "provider_connection_id", "coverage_connection_id", "finding_id"):
        if payload.get(key):
            detail[key] = str(payload[key])
    # 수집이 저장한 schema 2 메타데이터 실행 (작업 보고·내보내기용, ID만). schema 1 수집(AWS 인벤토리)도
    # 실행을 기록하지만 v2 실행 경로는 그것을 읽지 않는다
    if job.kind == METADATA_JOB_KIND and cov.get("coverage_run_ids"):
        detail["coverage_run_ids"] = [str(rid) for rid in cov["coverage_run_ids"]]
    if (job.kind in (METADATA_JOB_KIND, JOB_KIND) and cov.get("count_basis") == "COMMITTED_METADATA_RECORDS"
            and type(cov.get("metadata_items")) is int and cov["metadata_items"] >= 0):
        detail.update(metadata_items=cov["metadata_items"], count_basis="COMMITTED_METADATA_RECORDS")
        # 일부 완료의 이유 코드(고정 코드만). 없으면 내보내지 않는다
        if cov.get("coverage_reasons"):
            detail["coverage_reasons"] = [str(code) for code in cov["coverage_reasons"]]
    # 실행마다 자기가 기록한 정책으로 비교하므로 나중의 전체 재스캔이 예전 실행의 표시를 바꾸지 않는다
    if (current_digest is not None and job.status in ("SUCCEEDED", "FAILED", "CANCELLED")
            and job.kind in CONTENT_SCAN_KINDS):
        detail["rule_basis"] = rule_basis(cov, current_digest)
    # 진행 중인 실행은 실시간 진행 상황과 기다림·보류 사유를, 실패·부분 실행은 무엇이 깨졌는지 보이게 루트별 실패 코드를
    # 받는다
    active_run = job.status in ("QUEUED", "RUNNING", "CANCELLING")
    wants_failures = job.error or (job.objects_failed or 0) or (cov.get("roots_failed") or 0) or job.status == "FAILED"
    if task_states is not None and (active_run or wants_failures):
        try:
            state = task_states(job.id)
        except Exception as exc:  # 진행 상황은 할 수 있는 만큼만 보이고 목록을 실패시키지 않는다
            logger.debug("present_scan_run: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            state = None
        if state:
            if active_run:
                detail["progress"] = {"done": state["done"], "total": state["total"],
                                      "running": state["running"], "queued": state["queued"]}
                if job.kind == JOB_KIND and state.get("collection_progress"):
                    detail["collection_progress"] = state["collection_progress"]
                if state.get("hold_code"):
                    detail["hold"] = {"code": state["hold_code"], "next_attempt_at": state["next_attempt_at"],
                                      "waiting_tasks": len(state["held"])}
            if state.get("failures"):
                detail["failures"] = [{"root": f["root"][:12], "code": f["code"], **({"name": f["name"]} if f.get("name") else {})}
                                      for f in state["failures"]]
    return detail


def scan_job_public(job) -> dict:
    """
    호환용 작업 응답: payload와 SaaS·클라우드 예외 문구는 없다

    Args:
        job: 스캔 작업

    Returns:
        dict: 작업 칸(payload 제외)과 안전한 오류 코드
    """
    return {**job.model_dump(mode="json", exclude={"payload"}), "error": job_error_code(job)}
