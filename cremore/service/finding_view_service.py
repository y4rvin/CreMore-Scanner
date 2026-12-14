"""여러 API가 함께 쓰는 발견 응답 모양"""

from __future__ import annotations

from cremore.service.credential_governance_service import credential_governance
from cremore.utils.time_format import isoformat


def present_finding(finding, cred, exposures, settings=None, *, verification=None,
                       component=None, criteria) -> dict:
    """
    발견 하나를 대시보드 목록이 기대하는 모양으로

    평평한 칸은 자격증명과 대표 노출(지금 남은 위치 중 실제 심각도가 가장 높은 것, 같으면 발견의 대표 노출)에서 채운다.
    자격증명이 있으면 거버넌스 투영을 붙인다.

    Args:
        finding: 발견
        cred: 자격증명 (없으면 None)
        exposures: 노출 목록
        settings: cremore.config.Settings
        verification: 이미 구한 latest_verification 결과 (없으면 여기서 구한다)
        component: component_evidence 결과
        criteria: 회사의 위험도 기준(목록·상세의 심각도를 저장 값이 아니라 지금 기준으로 매긴다)

    Returns:
        dict: 목록 행 (심각도·대표 위치·자격증명 요약·위치 수·처음/마지막 본 시각, governance)
    """

    from cremore.engine.risk.verification_record_engine import latest_verification
    from cremore.engine.store.scan_state_engine import SEVERITY_RANK
    from cremore.service.finding_evidence_service import merged_locations, removal_pending, risk

    # 같은 곳을 찾은 겹치는 연결은 위치 하나로 센다
    locations = merged_locations(exposures)
    current = [(e, rows) for e, rows in locations if getattr(e, "status", "OPEN") != "REMOVED"]
    exps = [e for e, _ in current]
    primary = next((e for e, rows in current if any(r.id == finding.primary_exposure_id for r in rows)),
                   exps[0] if exps else None)
    # 만료와 뒤의 검증은 저장된 모든 위치의 자격증명에 적용된다. 백그라운드 재점수 전에도 목록과 상세가 같은 투영을 쓴다
    verification = verification or latest_verification(exposures, cred)
    levels = {e.id: risk(e, cred, occurrences=len(current), verification=verification, criteria=criteria)["effective_severity"]
              for e in exps}
    if exps:
        primary = min(exps, key=lambda e: (-SEVERITY_RANK.get(levels[e.id], -1), e.id != primary.id, str(e.id)))
    provider = (cred.provider if cred else None) or ""
    first = min((r.first_seen_at for _, rows in current for r in rows if r.first_seen_at), default=None)
    last = max((e.last_seen_at for e in exps if e.last_seen_at), default=None)
    return {
        "id": str(finding.id),
        "severity": levels[primary.id] if primary else finding.severity,
        "primary_exposure_id": str(primary.id if primary else finding.primary_exposure_id),
        "workflow_status": finding.workflow_status,
        "all_locations_removed": finding.all_locations_removed,
        "credential_id": str(finding.credential_id),
        "credential_type": cred.credential_type if cred else "UNKNOWN",
        "provider": provider or None,
        "providers": [provider] if provider else [],
        "identifier_hint": (cred.identifier_hint if cred else None) or None,
        "credential_status": (cred.credential_status if cred else "UNKNOWN"),
        "principal_name": (cred.principal_name if cred else None),
        # 키를 검증할 때 SaaS·클라우드가 돌려준 신원 (예: IAM 사용자 ARN)
        "principal": (cred.principal_name or cred.principal_arn) if cred else None,
        "business_owner": (cred.business_owner if cred else None),
        "team": (cred.team if cred else None),
        "last_used_at": isoformat(getattr(cred, "last_used_at", None)) if cred else None,
        "scope_id": str(primary.source_connection_id) if primary and primary.source_connection_id else "",
        "scope_name": primary.resource_name if primary else "",
        "scope_type": primary.source_type if primary else "",
        "source_connection_id": str(primary.source_connection_id) if primary and primary.source_connection_id else None,
        "source_type": primary.source_type if primary else "",
        "resource_name": primary.resource_name if primary else "",
        "location": primary.location if primary else "",
        "exposure_count": len(exps),
        "removal_pending_location_count": sum(removal_pending(e, rows) for e, rows in locations),
        "first_seen_at": isoformat(first) or isoformat(getattr(finding, "created_at", None)) or "",
        "last_seen_at": isoformat(last) or isoformat(getattr(finding, "updated_at", None)) or "",
        **({"governance": credential_governance(cred, exposures, observation=verification,
                                                component=component)} if cred else {}),
    }


def detail_credential(cred) -> dict:
    """
    대시보드 FindingDetail.credential: 저장된 자격증명 칸과 계약의 이름(``type``, ``status``, ``principal`` 등)

    원문 식별자(identifier)와 지문(fingerprint)은 넣지 않는다.

    Args:
        cred: 자격증명

    Returns:
        dict: 자격증명 칸과 종류(credential_class: TEMPORARY_STS·LONG_LIVED·UNKNOWN), 비밀은 저장하지 않는다는 표시
    """

    hint = cred.identifier_hint or ""
    klass = (
        "TEMPORARY_STS"
        if hint.startswith("ASIA")
        else "LONG_LIVED"
        if hint.startswith("AKIA")
        else "UNKNOWN"
    )
    out = cred.model_dump(mode="json", exclude={"identifier", "fingerprint"})
    out.update(
        {
            "id": str(cred.id),
            "type": cred.credential_type,
            "credential_class": klass,
            "provider": cred.provider or "",
            "observed_providers": [cred.provider] if cred.provider else [],
            "identifier_hint": hint or None,
            "secret_stored": False,
            "status": cred.credential_status,
            "principal": cred.principal_name or cred.principal_arn or None,
            "capabilities": {"disable": False, "delete": False},
        }
    )
    return out


def finding_summary(finding, cred) -> dict:
    """
    발견의 짧은 요약 (배포물 검사의 응답)

    Args:
        finding: 발견
        cred: 자격증명 (없으면 None)

    Returns:
        dict: ID·심각도·처리 상태·자격증명 종류와 표시 힌트
    """
    return {
        "id": str(finding.id),
        "severity": finding.severity,
        "workflow_status": finding.workflow_status,
        "all_locations_removed": finding.all_locations_removed,
        "credential_id": str(finding.credential_id),
        "provider": cred.provider if cred else None,
        "credential_type": cred.credential_type if cred else None,
        "identifier_hint": cred.identifier_hint if cred else None,
        "credential_status": cred.credential_status if cred else None,
    }
