"""
연결 하나의 설정 진행 근거 (이미 저장된 것에서만 읽는다)

일곱 단계는 선언·자격증명 확인·카탈로그 스냅샷·승인된 범위·저장한 메모에서 읽는다. 어느 것도 운영자가 무엇을
눌렀는지의 기록이 아니다: 화면을 열어도 아무것도 기록하지 않고, 단계는 그 뒤의 근거가 있을 때만 COMPLETE다.

화면이 기대는 두 가지 구분이 여기 있다.
- 관리 메타데이터만 수집하는 연결에는 콘텐츠 카탈로그·대상 선택·승인된 스캔 범위가 없다. 그 단계는 PENDING이
  아니라 NOT_APPLICABLE이라, 관리 전용 연결이 덜 끝난 콘텐츠 연결로 보이지 않는다.
- 저장한 메모(checkpoint)는 운영자 자신의 진행 메모다. 쓸 때 있던 근거에 묶이므로, 그 뒤 근거가 바뀌면 메모가
  새 상태를 조용히 대신하지 않고 오래된 것으로 보인다.
"""

from __future__ import annotations

import hashlib
import json

CHOICES = ("DRAFT", "SAVE_ONLY", "RUN_NOW", "SCHEDULED", "EVENTS", "MANAGEMENT_ONLY")
# 관리 전용 연결에는 선택이 가리킬 범위가 없다
MANAGEMENT_CHOICES = ("DRAFT", "MANAGEMENT_ONLY")
# 설정 요약에 싣는 범위 프로필 수 상한
PROFILE_LIMIT = 50
# 대시보드 설정 요약이 받는 실행 상태. 멈추는 중인 작업은 아직 도는 중이므로 멈출 때까지 RUNNING으로 알린다
RUN_STATUS = {"QUEUED": "QUEUED", "RUNNING": "RUNNING", "SUCCEEDED": "COMPLETED",
              "FAILED": "FAILED", "CANCELLING": "RUNNING", "CANCELLED": "CANCELLED"}
FAILED_RUN = ("FAILED", "CANCELLED")


def checkpoint_key(kind: str, connection_id) -> str:
    """
    연결 하나의 설정 진행 메모를 저장하는 설정 키

    Args:
        kind: 연결 종류 (예: 'source', 'aws', 'metadata')
        connection_id: 연결 ID

    Returns:
        str: 설정 키

    Examples:
        ("source", "<UUID>") -> 'connection_setup:source:<UUID>'
    """
    return f"connection_setup:{kind}:{connection_id}"


def _step(code: str, status: str, observed_at=None, evidence_id=None) -> dict:
    row = {"code": code, "status": status}
    if observed_at:
        row["observed_at"] = observed_at
    if evidence_id:
        row["evidence_id"] = evidence_id
    return row


def _digest(payload) -> str:
    encoded = json.dumps(payload, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _path_exclusions(roots) -> int:
    total = 0
    for root in roots or []:
        if isinstance(root, dict):
            total += len(root.get("excluded_prefixes") or []) + len(root.get("excluded_paths") or [])
    return total


def _profile_row(profile, state: str, auth: str, iso) -> dict:
    """
    저장한 범위 프로필 하나를 설정 요약이 세는 모양으로

    Args:
        profile: 범위 프로필
        state: 프로필 상태 (예: 'READY')
        auth: 연결의 지금 인증 판
        iso: 시각을 ISO 문자열로 바꾸는 함수

    Returns:
        dict: ID·판·상태·선택·제외 수·주기·사건 모드·인증 판이 지금 것인지, 승인했으면 approved_at
    """
    row = {
        "id": str(profile.id), "version": int(profile.version), "state": state,
        # 목록이 아니라 개수다: 요약은 몇 개를 골랐는지만 말하고 대상 자체는 범위 화면에서 읽는다
        "selected_roots": len(profile.selected_roots or []),
        "excluded_resources": len(profile.excluded_ids or []),
        "excluded_paths": _path_exclusions(profile.selected_roots),
        "schedule_minutes": int(profile.schedule_minutes or 0),
        "full_scan_minutes": profile.full_scan_minutes,
        "event_mode": profile.event_mode if profile.event_mode in ("ENABLED", "DISABLED") else "DISABLED",
        "authorization_current": profile.auth_revision == auth,
    }
    approved = iso(profile.approved_at)
    # 없는 시각은 칸을 빼서 나타낸다. null은 기록된 빈 시각으로 읽혀 대시보드가 쪽 전체를 거절한다
    if approved:
        row["approved_at"] = approved
    return row


def runs_of(jobs, iso) -> tuple[dict | None, dict | None]:
    """
    가장 최근 실행과 가장 최근 실패·취소 실행을 요약 행으로

    Args:
        jobs: 최신순 실행 작업 목록
        iso: 시각을 ISO 문자열로 바꾸는 함수

    Returns:
        tuple[dict | None, dict | None]: (최근 실행, 최근 실패·취소 실행), 없으면 None
    """
    return (run_row(next(iter(jobs), None), iso),
            run_row(next((job for job in jobs if job.status in FAILED_RUN), None), iso))


def run_row(job, iso) -> dict | None:
    """
    실행 작업 하나의 요약 행

    Args:
        job: 실행 작업 (없으면 None)
        iso: 시각을 ISO 문자열로 바꾸는 함수

    Returns:
        dict | None: ID·프로필·판·상태(RUN_STATUS)·만든 시각, 끝났으면 completed_at. 작업이 없으면 None
    """
    if job is None:
        return None
    payload = job.payload or {}
    row = {"id": str(job.id), "profile_id": str(payload.get("profile_id", "")),
           "profile_version": int(payload.get("profile_version", 0) or 0),
           "status": RUN_STATUS.get(job.status, "UNKNOWN"),
           "created_at": iso(job.created_at) or ""}
    finished = iso(job.finished_at)
    if finished:
        row["completed_at"] = finished
    return row


def _catalog_block(catalog, known_count: int, auth: str, job_status: str, iso) -> dict:
    """
    리소스 카탈로그가 가진 것과 그것이 아직 지금 인증에 맞는지

    Args:
        catalog: 카탈로그 머리 (없으면 None)
        known_count: 카탈로그의 알려진 항목 수
        auth: 연결의 지금 인증 판
        job_status: 카탈로그 새로 고침 작업 상태
        iso: 시각을 ISO 문자열로 바꾸는 함수

    Returns:
        dict: 스냅샷 ID·상태(COMPLETE·PARTIAL·UNKNOWN, 모은 적 없으면 NOT_COLLECTED)·항목 수·인증 판 일치·작업 상태
    """
    if catalog is None or not catalog.snapshot_id:
        # 모은 적 없음은 빈 카탈로그(개수 0)와 다르다
        return {"snapshot_id": "", "status": "NOT_COLLECTED", "known_count": 0,
                "authorization_current": False, "job_status": job_status}
    status = catalog.completeness if catalog.completeness in ("COMPLETE", "PARTIAL") else "UNKNOWN"
    block = {"snapshot_id": catalog.snapshot_id, "status": status,
             "known_count": max(0, int(known_count or 0)),
             "authorization_current": catalog.auth_revision == auth, "job_status": job_status}
    updated = iso(getattr(catalog, "updated_at", None))
    if updated:
        block["updated_at"] = updated
    return block


def steps(*, declaration, authenticated_at, management_only, catalog, profiles, checkpoint, iso):
    """
    일곱 단계 (근거가 있는 단계만 COMPLETE)

    Args:
        declaration: 연결 선언 (제품 종류·환경)
        authenticated_at: 마지막으로 확인된 인증 시각 (없으면 None)
        management_only: 관리 메타데이터만 수집하는 연결인지 (콘텐츠 단계는 NOT_APPLICABLE)
        catalog: 카탈로그 머리
        profiles: (범위 프로필, 상태) 목록
        checkpoint: 저장한 메모
        iso: 시각을 ISO 문자열로 바꾸는 함수

    Returns:
        list[dict]: 단계마다 code·status(COMPLETE·PENDING·NOT_APPLICABLE)와 관측 시각·근거 ID
    """
    declared = declaration or {}
    declared_at = declared.get("declared_at")
    environment = declared.get("environment") or {}
    approved = [(profile, state) for profile, state in profiles if profile.approved_at]
    with_targets = [(profile, state) for profile, state in profiles if profile.selected_roots or profile.include_new_resources]
    ready = [(profile, state) for profile, state in approved if state == "READY"]

    def content(code, done, observed=None, evidence=None):
        """콘텐츠 단계 하나: 관리 전용 연결이면 해당 없음, 아니면 근거가 있을 때만 완료"""
        if management_only:
            return _step(code, "NOT_APPLICABLE")
        return _step(code, "COMPLETE" if done else "PENDING", observed, evidence)

    return [
        # 제품을 모르는 선언은 목적에 대해 아무것도 말하지 않는다
        _step("PURPOSE", "COMPLETE" if declared.get("product_type") not in (None, "", "UNKNOWN")
              else "PENDING", declared_at),
        _step("ENVIRONMENT", "COMPLETE" if any(environment.get(field) for field in
              ("deployment_type", "account_kind", "plan", "topology", "partition", "sso",
               "user_management", "api_base_url")) or environment.get("regions")
              else "PENDING", declared_at),
        # 저장된 자격증명이 아니라 기록된 확인이다: 비밀을 가졌다고 SaaS·클라우드가 아직 받아 주는지는 증명되지 않는다
        _step("AUTHENTICATION", "COMPLETE" if authenticated_at else "PENDING", authenticated_at),
        content("CATALOG", bool(catalog and catalog.snapshot_id),
                iso(getattr(catalog, "updated_at", None)) if catalog else None,
                catalog.snapshot_id if catalog and catalog.snapshot_id else None),
        content("SELECTION", bool(with_targets),
                iso(with_targets[0][0].updated_at) if with_targets else None,
                str(with_targets[0][0].id) if with_targets else None),
        content("SCOPE_SAVED", bool(ready),
                iso(ready[0][0].approved_at) if ready else None,
                str(ready[0][0].id) if ready else None),
        _step("EXECUTION_CHOICE", "COMPLETE" if checkpoint else "PENDING",
              (checkpoint or {}).get("saved_at")),
    ]


def evidence(*, kind, connection_id, enabled, declaration, authenticated_at, management_only,
             catalog, known_count, catalog_job_status, auth, profiles, checkpoint, iso,
             recent_run=None, recent_failure=None, probe="AVAILABLE", investigation="NOT_AVAILABLE"):
    """
    대시보드가 연결 하나에 대해 읽는 설정 진행 블록 전체

    1. 일곱 단계와 아직 남은 첫 단계(stage), 연결 상태
    2. 카탈로그·범위 프로필 요약과 최근 실행·실패
    3. 근거 다이제스트: 저장한 메모가 지금 근거에 맞는지(checkpoint_current)

    Args:
        kind: 연결 종류
        connection_id: 연결 ID
        enabled: 연결이 켜져 있는지
        declaration: 연결 선언 (steps와 같다)
        authenticated_at: 마지막으로 확인된 인증 시각 (steps와 같다)
        management_only: 관리 메타데이터만 수집하는 연결인지 (steps와 같다)
        catalog: 카탈로그 머리 (steps와 같다)
        known_count: 카탈로그의 알려진 항목 수
        catalog_job_status: 카탈로그 새로 고침 작업 상태
        auth: 연결의 지금 인증 판
        profiles: (범위 프로필, 상태) 목록 (steps와 같다)
        checkpoint: 저장한 메모 (steps와 같다)
        iso: 시각을 ISO 문자열로 바꾸는 함수
        recent_run: runs_of의 최근 실행 요약 행 (없으면 None)
        recent_failure: runs_of의 최근 실패·취소 요약 행 (없으면 None)
        probe: 읽기 전용 신원 확인이 있는지 (예: 'AVAILABLE')
        investigation: 서버 쪽 조사를 시작할 수 있는지 (이 API에는 없다: 'NOT_AVAILABLE')

    Returns:
        dict: 단계·stage·status·카탈로그·프로필과 합계, 근거 다이제스트, 메모의 판·선택·현재 여부
    """
    # 1. 일곱 단계와 남은 단계
    rows = steps(declaration=declaration, authenticated_at=authenticated_at,
                 management_only=management_only, catalog=catalog, profiles=profiles,
                 checkpoint=checkpoint, iso=iso)
    pending = [row["code"] for row in rows if row["status"] == "PENDING"]
    # 2. 카탈로그·프로필 요약과 최근 실행
    shown = sorted(profiles, key=lambda pair: (pair[0].updated_at or pair[0].created_at or 0,
                                               str(pair[0].id)), reverse=True)[:PROFILE_LIMIT]
    profile_rows = [_profile_row(profile, state, auth, iso) for profile, state in shown]
    block = {
        # 이 연결에 오래 가는 서버 쪽 조사를 시작할 수 있는지. 이 API에는 없다: 콘텐츠는 대기열의 스캔 작업으로
        # 스캔하므로 화면이 그런 버튼을 내면 안 된다
        "investigation": investigation,
        # 읽기 전용 신원 확인 호출이 아예 있는지. 없는 SaaS·클라우드는 '확인 안 함'이 아니라 확인할 방법이 없는 것이고,
        # 화면은 돌 수 없는 버튼을 내면 안 된다
        "probe": probe,
        "stage": pending[0] if pending else "REVIEWED",
        # 꺼진 연결은 '진행 중'이 아니다: 더 돌 수 있는 것이 없다
        "status": "DISCONNECTED" if not enabled else "IN_PROGRESS" if pending else "REVIEWED",
        "management_only": bool(management_only),
        "steps": rows,
        "catalog": _catalog_block(catalog, known_count, auth, catalog_job_status, iso),
        "profiles": profile_rows,
        "profile_count": len(profiles),
        # 저장한 프로필 전체의 합계다. 조직의 서로 다른 리소스 수가 아니라 고른 횟수를 센다
        "selected_roots": sum(len(profile.selected_roots or []) for profile, _ in profiles),
        "excluded_resources": sum(len(profile.excluded_ids or []) for profile, _ in profiles),
        "excluded_paths": sum(_path_exclusions(profile.selected_roots) for profile, _ in profiles),
    }
    if recent_run:
        block["recent_run"] = recent_run
    if recent_failure:
        block["recent_failure"] = recent_failure
    # 3. 근거 다이제스트와 메모
    # 메모는 쓸 때 있던 근거에 묶인다. EXECUTION_CHOICE는 그 단계가 곧 메모라서 뺀다: 넣으면 저장할 때마다
    # 스스로를 무효로 만든다
    digest = _digest({"kind": kind, "connection_id": str(connection_id),
                      "steps": [row for row in block["steps"] if row["code"] != "EXECUTION_CHOICE"],
                      "catalog": block["catalog"], "profiles": profile_rows,
                      "management_only": block["management_only"]})
    saved = checkpoint or {}
    block.update({
        "evidence_digest": digest,
        "version": int(saved.get("version") or 0),
        "choice": saved.get("choice") if saved.get("choice") in CHOICES else "DRAFT",
        "checkpoint_current": bool(saved) and saved.get("evidence_digest") == digest,
    })
    for field in ("profile_id", "saved_at", "saved_by", "saved_stage"):
        if saved.get(field):
            block[field] = saved[field]
    return block


def validate_checkpoint(body, current: dict, profile_ids: set[str]) -> dict:
    """
    운영자의 메모를 그 메모가 설명한다는 근거와 맞춰 검사

    오래된 expected_version이나 그 뒤 바뀐 근거의 다이제스트는 덮어쓰기가 아니라 충돌이다: 운영자는 자기가 본 것을
    기록하는데, 지금 근거는 본 적이 없다. 맞지 않으면 고정 코드의 ValueError를 낸다.

    Args:
        body: 화면이 보낸 메모 (choice·expected_version·evidence_digest·profile_id)
        current: 지금의 설정 진행 블록 (evidence의 결과)
        profile_ids: 이 연결이 저장한 범위 프로필 ID

    Returns:
        dict: 저장할 메모 (판을 하나 올리고 근거 다이제스트·stage를 함께 둔다)
    """
    body = body if isinstance(body, dict) else {}
    choice = body.get("choice")
    allowed = MANAGEMENT_CHOICES if current["management_only"] else CHOICES
    if choice not in allowed:
        raise ValueError("SETUP_CHOICE_NOT_SUPPORTED")
    if body.get("expected_version") != current["version"]:
        raise ValueError("SETUP_VERSION_CONFLICT")
    if body.get("evidence_digest") != current["evidence_digest"]:
        raise ValueError("SETUP_EVIDENCE_CHANGED")
    profile_id = body.get("profile_id") or ""
    if choice in ("DRAFT", "MANAGEMENT_ONLY"):
        profile_id = ""
    elif profile_id not in profile_ids:
        # 범위를 가리키는 선택은 이 연결이 저장한 범위여야 한다
        raise ValueError("SETUP_PROFILE_NOT_FOUND")
    return {"version": current["version"] + 1, "choice": choice, "profile_id": profile_id,
            "evidence_digest": current["evidence_digest"], "saved_stage": current["stage"]}
