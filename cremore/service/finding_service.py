"""
발견 목록·상세와 분석가의 분류(triage)

1. 목록: 발견 ID 순서의 한 페이지를 읽고, 노출 행 수와 응답 크기에 상한을 두고, 걸러서 심각도 순으로 돌려준다
2. 발견 하나: 자격증명·노출 위치·검증·발급 목록 근거·AWS 계정을 모아 상세 모양으로 만든다
3. 분류: 메모를 검사하고, 상태를 바꾸고, 확인 단계의 검토를 끝내고, 감사 기록을 남긴다
4. 담당자 지정(서비스 쪽 이름·이메일 글)과 발견 기록 조회
"""

from __future__ import annotations

import json

from cremore.config import (
    FINDING_EXPOSURE_FETCH_LIMIT,
    FINDING_EXPOSURE_TOTAL_LIMIT,
    FINDING_LIST_MAX_RESPONSE_BYTES,
)
from cremore.engine.model.domain_model import FindingEvent
from cremore.engine.slack.presentation_engine import exposure_view as slack_exposure_view
from cremore.engine.store.annotation_store import AnnotationStore
from cremore.engine.store.scan_state_engine import SEVERITY_RANK
from cremore.engine.store.settings_store import locked_finding
from cremore.service.finding_view_service import detail_credential
from cremore.service.metadata_coverage_service import public_metadata
from cremore.service.service_error import ServiceError
from cremore.utils.failure import FailureReason
from cremore.utils.text import unsafe_text


def finding_page(repo, limit: int, cursor) -> list:
    """
    발견 ID 순서의 한 페이지와, 다음 페이지가 있는지 알려 줄 한 행 더

    Args:
        repo: Repository
        limit: 페이지 크기
        cursor: 이전 페이지의 마지막 발견 ID (없으면 처음부터)

    Returns:
        list[Finding]: 최대 limit + 1개
    """
    return repo.list_findings(limit=limit + 1, after=cursor)


def list_findings(repo, settings, limit: int, cursor, *, severity=None, workflow_status=None, provider=None,
                  encode) -> tuple[list[dict], str | None]:
    """
    발견 목록 한 페이지를 대시보드 요약으로

    1. 한 페이지와 다음 페이지 커서
    2. 노출 행 수 상한 (10,000)
    3. 요약 표시, 페이지 안에서 거르기, 응답 크기 상한 (8 MiB)
    4. 심각도 순 정렬

    Args:
        repo: Repository
        settings: cremore.config.Settings
        limit: 페이지 크기 (1~500)
        cursor: 이전 페이지의 X-Next-Cursor (없으면 처음부터)
        severity: 이 심각도만 (대소문자 무관)
        workflow_status: 이 처리 상태만 (대소문자 무관)
        provider: 이 SaaS·클라우드만
        encode: 응답을 JSON 값으로 바꾸는 함수(controller가 넘긴다). 응답 크기를 응답과 같은 모양으로 잰다

    Returns:
        tuple[list[dict], str | None]: (심각도 순 요약 목록, 다음 페이지 커서 또는 None)
    """
    from cremore.service.finding_view_service import present_finding as _dashboard_finding

    # 1. 한 페이지와 다음 페이지 커서
    page = finding_page(repo, limit, cursor)
    next_cursor = str(page[limit - 1].id) if len(page) > limit else None
    # 2. 노출 행 수 상한
    # 모델로 만들기 전에도 딸린 행 수를 묶는다. 일부만 읽은 노출로 완전한 발견 요약을 보일 수는 없다
    rows = repo.findings_with_exposures([f.id for f in page[:limit]], exposure_limit=FINDING_EXPOSURE_FETCH_LIMIT)
    if sum(len(exposures) for _, _, exposures in rows) > FINDING_EXPOSURE_TOTAL_LIMIT:
        raise ServiceError(FailureReason.TOO_LARGE, "FINDING_PAGE_TOO_LARGE: request fewer findings")
    from cremore.service.finding_evidence_service import gitlab_paths

    rows = [(finding, cred, named) for (finding, cred, _), named in zip(rows, gitlab_paths(repo, [e for *_, e in rows]))]
    # 3. 요약 표시, 거르기, 응답 크기 상한
    out = []
    from cremore.engine.risk.risk_criteria_store import criteria as risk_criteria

    criteria = risk_criteria(repo)
    response_bytes = 2
    for finding, cred, exposures in rows:
        summary = _dashboard_finding(
            finding, cred, exposures, settings=settings, criteria=criteria
        )
        if severity and summary["severity"] != severity.upper():
            continue
        if workflow_status and summary["workflow_status"] != workflow_status.upper():
            continue
        if provider and summary["provider"] != provider:
            continue
        response_bytes += len(json.dumps(encode(summary), ensure_ascii=False).encode("utf-8")) + 1
        if response_bytes > FINDING_LIST_MAX_RESPONSE_BYTES:
            raise ServiceError(FailureReason.TOO_LARGE, "FINDING_PAGE_TOO_LARGE: request fewer findings")
        out.append(summary)
    # 4. 심각도 순 정렬
    # 실제 심각도와 거르기는 ID 순서로 고정된 이 페이지 안에서만 적용된다. 호출한 쪽은 빈 페이지여도 X-Next-Cursor를 따라간다
    out.sort(key=lambda f: SEVERITY_RANK.get(f["severity"], -1), reverse=True)
    return out, next_cursor


def stats(repo) -> dict:
    """
    발견 수: 전체·미해결(현재 노출되며 수동 종결·검증 완료가 아님)과 심각도·처리 상태별 묶음

    Args:
        repo: Repository

    Returns:
        dict: total, open, by_severity, by_workflow_status 등
    """
    grouped = repo.finding_stats()
    total = sum(grouped["by_severity"].values())
    return {
        "total": total,
        **grouped,
    }


def _rescan_targets(rows) -> list[dict]:
    """
    같은 위치에서 아직 열린 관측을 연결별로 하나씩 반환한다

    예전 커밋에서 본 관측은 다시 검사가 지금 파일 대신 그 커밋을 읽으므로 따로 담고 그 커밋(history_commit)을 붙인다.
    """
    from cremore.engine.scanning.scope_engine import history_commit

    targets = {}
    for row in rows:
        if row.source_connection_id and row.status not in {"REMOVED", "FALSE_POSITIVE"}:
            connection_id, commit = str(row.source_connection_id), history_commit(row)
            targets.setdefault((connection_id, bool(commit)), {"exposure_id": str(row.id), "connection_id": connection_id,
                                                              **({"history_commit": commit} if commit else {})})
    return list(targets.values())


def finding_detail(repo, settings, finding_id, orchestrator=None) -> dict:
    """
    발견 하나의 상세 (대시보드 FindingDetail 모양)

    1. 발견·자격증명·노출과 최신 검증
    2. 구성요소 근거와 요약 (부분 AWS 관측은 같은 구성요소를 가진 완전한 쌍의 검증을 쓴다)
    3. 발급 목록 근거와 조직 접근 신호
    4. 조사할 AWS 계정, 위치별 노출·탐지 상세, 감사 기록

    Args:
        repo: Repository
        settings: cremore.config.Settings
        finding_id: 발견 ID
        orchestrator: 스캔 orchestrator (주면 목록과 같은 기록 단계 판정 — 연동 목록 대조 — 을 위험도·유효성에 쓴다)

    Returns:
        dict: 상세 (원문 비밀이나 식별자는 없다)
    """
    # 1. 발견·자격증명·노출과 최신 검증
    finding = repo.get_finding(finding_id)
    if finding is None:
        raise ServiceError(FailureReason.NOT_FOUND, "finding not found")
    from cremore.service.finding_evidence_service import (
        credential_metadata,
        detection_details,
        exposure_path,
        gitlab_paths,
        history_presence,
        merged_locations,
        removal_pending,
        source_location,
    )
    from cremore.service.finding_view_service import present_finding as _dashboard_finding

    cred = repo.get_credential(finding.credential_id)
    exposures, = gitlab_paths(repo, [repo.exposures_for_credential(finding.credential_id)])
    from cremore.engine.risk.verification_record_engine import latest_verification

    verification = latest_verification(exposures, cred)
    if orchestrator is not None and cred is not None:
        from cremore.service.credential_record_service import listed_verification

        verification = listed_verification(repo, settings, orchestrator, cred.id, verification)
    from cremore.service.credential_component_service import component_evidence

    # 2. 구성요소 근거와 요약
    # 투영보다 먼저 만든다: 부분 AWS 관측은 같은 구성요소를 가진 완전한 쌍에서 검증을 가져온다
    component = component_evidence(repo, cred, exposures)
    # 상세는 늘 지금의 회사 위험도 기준으로 다시 계산한다(바꾼 직후 저장된 심각도를 다시 매기는 동안에도 까닭이 맞게)
    from cremore.engine.risk.risk_criteria_store import criteria as risk_criteria

    criteria = risk_criteria(repo)
    detail = _dashboard_finding(
        finding, cred, exposures, settings=settings,
        verification=verification, component=component, criteria=criteria,
    )
    # 3. 발급 목록 근거와 조직 접근 신호
    detail["organization_access_signals"] = []
    if cred:
        from cremore.engine.coverage.metadata_correlation_engine import (
            MAX_INVENTORY_ROWS,
            finding_links,
        )
        from cremore.engine.coverage.metadata_store import MetadataStore
        from cremore.service.credential_governance_service import apply_later_issuer_evidence

        issuer = finding_links(MetadataStore(repo), repo, finding.id, limit=MAX_INVENTORY_ROWS, include_removed=True)
        if verification.state in {"verified", "restricted"}:
            apply_later_issuer_evidence(detail["governance"], issuer["items"])
        signals = {}
        for item in issuer["items"]:
            for signal in item.get("organization_access_signals", []):
                signals[(signal["connection_id"], signal["event_id"])] = signal
        detail["organization_access_signals"] = list(signals.values())
    # 4. 조사할 AWS 계정, 위치별 노출·탐지 상세, 감사 기록
    # 조사가 도는 계정: 검증된 키 소유자의 연결된 계정(cremore.engine.aws.account_session_engine의 계정 고르기),
    # 없으면 키를 찾은 계정
    from cremore.engine.aws.account_session_engine import account_of_arn

    owner = account_of_arn(cred.principal_arn) if cred else None
    account = next((a for a in repo.list_aws_accounts() if owner and a.account_id == owner), None) or (
        repo.get_aws_account(cred.aws_account_id) if cred and cred.aws_account_id else None
    )
    locations = merged_locations(exposures)
    current_location_count = sum(e.status != "REMOVED" for e, _ in locations)
    metadata = credential_metadata(cred, exposures, verification=verification) if cred else {}
    primary_id = detail["primary_exposure_id"]
    detail.update(
        {
            "primary_exposure_id": str(primary_id),
            "component_evidence": component,
            # 대시보드 FindingDetail 모양의 자격증명 신원. 원문 비밀이나 식별자는 절대 넣지 않는다
            "credential": {**detail_credential(cred), "governance": detail["governance"],
                           "credential_metadata": metadata} if cred else None,
            # 여섯 단계, 각각 위에서 모은 근거로. 아무도 모으지 않은 단계는 안전해 보이지 않게 모으지 않았다고 알린다
            "exposure_path": exposure_path(cred, exposures, finding=finding,
                                           verification=verification, metadata=metadata),
            "source_scope": {
                "id": detail.get("scope_id", ""),
                "name": detail.get("scope_name", ""),
                "type": detail.get("scope_type", ""),
            },
            "aws_account": {
                "id": str(account.id),
                "name": account.name,
                "environment": account.environment,
            }
            if account
            else None,
            "exposures": [
                {
                    **e.model_dump(mode="json"),
                    "metadata": public_metadata(
                        {key: value for key, value in e.metadata.items()
                         if key != "issuer_comparison" and not key.endswith("fingerprint")}, people=True),
                    "provider": cred.provider if cred else "",
                    "scope_id": str(e.source_connection_id or e.aws_account_id or ""),
                    "scope_name": e.resource_name,
                    # 바로 이 위치를 찾은 모든 연결
                    "source_connection_ids": sorted({str(r.source_connection_id or r.aws_account_id or "") for r in rows} - {""}),
                    "rescan_targets": _rescan_targets(rows),
                    "removal_pending": removal_pending(e, rows),
                    "pending_rescan_ids": [target["exposure_id"] for target in _rescan_targets(
                        row for row in rows if bool((row.metadata or {}).get("history")) == bool((e.metadata or {}).get("history"))
                    )] if removal_pending(e, rows) else [],
                    # 같은 위치의 값이 이력(예전 커밋·버전)에도 남았는지
                    **({"history": history} if (history := history_presence(e, rows)) else {}),
                    "detection_details": detection_details(e, cred, occurrences=current_location_count, verification=verification,
                                                           criteria=criteria),
                    "source_location": source_location(e),
                    **({"slack": slack} if (slack := slack_exposure_view(e)) else {}),
                }
                for e, rows in locations
            ],
            "events": [e.model_dump(mode="json") for e in repo.list_finding_events(finding_id)],
        }
    )
    return detail


def _validate_note(orchestrator, value) -> None:
    """분류 메모·담당 이름 검사: 한 줄(메모는 줄바꿈 허용) 평문이고 자격증명처럼 보이는 값이 없어야 한다"""
    from cremore.engine.detection.safe_text_checker import safe_fact_text
    from cremore.service.response_report_service import credential_types as _credentials_in

    if value and (unsafe_text(value, newlines=True) or safe_fact_text(value.replace("\n", " ")) is None
                  or _credentials_in(orchestrator, value)):
        raise ServiceError(FailureReason.INVALID, "TRIAGE_NOTE_INVALID: use a short note without credentials")


def _transition(ctx, finding_id, to_status, actor, *, event_type, resolution=None, note=None, annotations_revision=None):
    """
    발견 상태 바꾸기: 메모 검사, 상태 갱신, 확인 단계의 검토 끝내기, 감사 기록

    Args:
        ctx: AppContext
        finding_id: 발견 ID
        to_status: 새 처리 상태
        actor: 바꾼 사람
        event_type: 감사 기록의 사건 종류
        resolution: 해결 사유 (해결할 때)
        note: 기록에 남길 메모
        annotations_revision: 조치 완료를 확인한 화면의 주석 버전

    Returns:
        Finding: 바뀐 발견
    """
    _validate_note(ctx.orchestrator, resolution)
    _validate_note(ctx.orchestrator, note)
    with locked_finding(ctx.repo, finding_id) as repo:
        before = repo.get_finding(finding_id)
        if before is None:
            raise ServiceError(FailureReason.NOT_FOUND, "finding not found")
        if annotations_revision is not None:
            # 개별 조치 저장과 같은 잠금 안에서 확인한다. 다른 담당자가 바꾼 처리 상태도 덮어쓰지 않는다.
            if before.workflow_status not in ("OPEN", "ACKNOWLEDGED"):
                raise ServiceError(FailureReason.CONFLICT, "VERSION_CONFLICT")
            if AnnotationStore(repo).get(finding_id)["revision"] != annotations_revision:
                raise ServiceError(FailureReason.CONFLICT, "ANNOTATIONS_CHANGED")
        finding = repo.update_finding_status(finding_id, to_status, resolution=resolution, actor=actor)
        repo.record_finding_event(FindingEvent(
            finding_id=finding_id, actor=actor, event_type=event_type,
            from_status=before.workflow_status, to_status=to_status, note=note or resolution))
        return finding


def acknowledge(ctx, finding_id, actor: str) -> dict:
    """
    발견 확인 (ACKNOWLEDGED)

    Args:
        ctx: AppContext
        finding_id: 발견 ID
        actor: 확인한 사람

    Returns:
        dict: id, workflow_status
    """
    finding = _transition(ctx, finding_id, "ACKNOWLEDGED", actor, event_type="ACKNOWLEDGED")
    return {"id": str(finding.id), "workflow_status": finding.workflow_status}


def resolve(ctx, finding_id, resolution: str, actor: str, *, annotations_revision: int | None = None) -> dict:
    """
    발견 해결 (RESOLVED)

    Args:
        ctx: AppContext
        finding_id: 발견 ID
        resolution: 해결 사유
        actor: 해결한 사람
        annotations_revision: 조치 탭에서 확인한 주석 버전. 기존 직접 해결 요청에서는 생략한다.

    Returns:
        dict: id, workflow_status, resolution
    """
    finding = _transition(
        ctx, finding_id, "RESOLVED", actor, event_type="RESOLVED", resolution=resolution,
        annotations_revision=annotations_revision,
    )
    return {
        "id": str(finding.id),
        "workflow_status": finding.workflow_status,
        "resolution": finding.resolution,
    }


def reopen(ctx, finding_id, resolution: str, actor: str) -> dict:
    """
    발견 다시 열기 (OPEN)

    Args:
        ctx: AppContext
        finding_id: 발견 ID
        resolution: 다시 여는 사유 (기록 메모)
        actor: 다시 연 사람

    Returns:
        dict: id, workflow_status
    """
    finding = _transition(
        ctx, finding_id, "OPEN", actor, event_type="REOPENED", note=resolution
    )
    return {"id": str(finding.id), "workflow_status": finding.workflow_status}


def false_positive(ctx, finding_id, reason_code: str, actor: str) -> dict:
    """
    발견 하나를 오탐으로 확정 (FALSE_POSITIVE)

    Args:
        ctx: AppContext
        finding_id: 발견 ID
        reason_code: 사유 (없으면 FALSE_POSITIVE_CONFIRMED)
        actor: 확정한 사람

    Returns:
        dict: id, workflow_status
    """
    finding = _transition(
        ctx,
        finding_id,
        "FALSE_POSITIVE",
        actor,
        event_type="FALSE_POSITIVE",
        note=reason_code or "FALSE_POSITIVE_CONFIRMED",
    )
    return {
        "id": str(finding.id),
        "workflow_status": finding.workflow_status,
    }


def false_positive_many(ctx, finding_ids, reason_code: str, actor: str) -> dict:
    """
    여러 발견을 한 번에 오탐으로 확정

    하나씩 상태를 바꾸고 하나씩 기록한다. 없는 ID는 전체를 실패시키지 않고 missing으로 알린다.

    Args:
        ctx: AppContext
        finding_ids: 발견 ID 목록 (중복은 한 번만, 1~200개)
        reason_code: 사유 (없으면 FALSE_POSITIVE_CONFIRMED)
        actor: 확정한 사람

    Returns:
        dict: confirmed, missing, confirmed_count
    """
    ids = list(dict.fromkeys(finding_ids))
    if not ids or len(ids) > 200:
        raise ServiceError(FailureReason.INVALID, "finding_ids must hold 1-200 unique ids")
    confirmed, missing = [], []
    for finding_id in ids:
        try:
            finding = _transition(
                ctx, finding_id, "FALSE_POSITIVE", actor, event_type="FALSE_POSITIVE",
                note=reason_code or "FALSE_POSITIVE_CONFIRMED")
        except ServiceError as failure:
            if failure.reason != FailureReason.NOT_FOUND:
                raise
            missing.append(str(finding_id))
            continue
        confirmed.append(str(finding.id))
    return {"confirmed": confirmed, "missing": missing, "confirmed_count": len(confirmed)}


def ignore(ctx, finding_id, reason_code: str, actor: str) -> dict:
    """
    발견 무시 (IGNORED: 결정으로 받아들였거나 범위 밖)

    Args:
        ctx: AppContext
        finding_id: 발견 ID
        reason_code: 사유 (없으면 TRIAGED)
        actor: 무시한 사람

    Returns:
        dict: id, workflow_status
    """
    finding = _transition(
        ctx, finding_id, "IGNORED", actor, event_type="IGNORED", note=reason_code or "TRIAGED"
    )
    return {"id": str(finding.id), "workflow_status": finding.workflow_status}


def finding_events(repo, finding_id) -> list[dict]:
    """
    발견 하나의 감사 기록

    Args:
        repo: Repository
        finding_id: 발견 ID

    Returns:
        list[dict]: 기록 (오래된 것부터)
    """
    if repo.get_finding(finding_id) is None:
        raise ServiceError(FailureReason.NOT_FOUND, "finding not found")
    return [e.model_dump(mode="json") for e in repo.list_finding_events(finding_id)]
