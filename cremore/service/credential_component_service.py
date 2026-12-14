"""
저장된 키 지문으로 보는 AWS 자격증명 구성요소(접근 키 ID·비밀 접근 키)의 동일성

소스를 다시 읽거나 인증을 시도하지 않는다. 같은 입력에서 함께 관측된 쌍과, 구성요소가 따로 노출된 위치만 보인다.
"""

import re

from cremore.config import (
    CREDENTIAL_COMPONENT_LINK_LIMIT,
)
from cremore.engine.risk.verification_record_engine import latest_verification, timestamp
from cremore.engine.store.scan_state_engine import exposure_version

_FIELDS = {"AWS_ACCESS_KEY_ID": "aws_id_component_fingerprint",
           "AWS_SECRET_ACCESS_KEY": "aws_secret_component_fingerprint"}
_LIMIT = CREDENTIAL_COMPONENT_LINK_LIMIT
_HEX64 = re.compile(r"[a-f0-9]{64}")


def _subject(credential, exposures) -> tuple[str, str, bool]:
    """
    (찾을 구성요소 종류, 그 지문, 모양만 맞았는지)

    AWS 구성요소는 자기 자격증명 신원으로 찾는다. AWS 비밀 키 모양일 뿐인 값은 노출에 기록된 구성요소 해시로 찾는다:
    바이트가 같다는 뜻이지 그 값이 AWS 것이라는 주장이 아니다.
    """
    if credential.provider == "aws" and credential.credential_type in _FIELDS:
        return credential.credential_type, credential.fingerprint, False
    field = _FIELDS["AWS_SECRET_ACCESS_KEY"]
    for exposure in exposures:
        value = str((exposure.metadata or {}).get(field, ""))
        if _HEX64.fullmatch(value):
            return "AWS_SECRET_ACCESS_KEY", value, True
    return "", "", False


def _locations(rows):
    return [{"source_type": row.source_type, "resource": row.resource_name, "location": row.location,
             "version": exposure_version(row), "status": row.status,
             "observed_at": at.isoformat() if (at := timestamp(row.last_seen_at)) else None}
            for row in rows[:_LIMIT]]


def component_evidence(repo, credential, exposures):
    """
    발견 하나의 AWS 구성요소 근거 패널

    완전한 AWS 접근 키 발견은 그 구성요소가 따로 노출된 위치를 보이고, 구성요소 하나(또는 AWS 비밀 키 모양)의
    발견은 그 구성요소 지문을 가진 쌍 관측을 찾는다. 오탐으로 닫힌 발견은 세지 않는다.

    Args:
        repo: Repository
        credential: 발견의 자격증명 (없으면 None)
        exposures: 그 자격증명의 노출 목록

    Returns:
        dict | None: 상태(BOTH_COMPONENTS_OBSERVED·PAIR_EVIDENCE_FOUND·RELATION_UNCONFIRMED)·쌍 링크·잘림·
            오래된 근거 여부, 보일 것이 없으면 None
    """
    if not credential:
        return None
    complete = credential.provider == "aws" and credential.credential_type == "AWS_ACCESS_KEY"
    component_type, component_fingerprint, shape_only = ("", "", False) if complete else _subject(credential, exposures)
    if not complete and not component_fingerprint:
        return None
    finding = repo.get_finding_for_credential(credential.id)
    if not finding or finding.workflow_status == "FALSE_POSITIVE":
        return None
    if complete:
        candidates = [e for e in exposures if e.status != "FALSE_POSITIVE"]
    else:
        candidates = repo.find_component_pairs(component_type, component_fingerprint, _LIMIT + 1)
    truncated = len(candidates) > _LIMIT
    links, seen, stale = [], set(), False
    for evidence in candidates[:_LIMIT]:
        meta = evidence.metadata or {}
        if any(not re.fullmatch(r"[a-f0-9]{64}", str(meta.get(field, ""))) for field in _FIELDS.values()):
            # 구성요소 지문을 기록하기 전의 관측이다. 칸이 없다는 것은 근거가 빠졌다는 뜻이지 이어진 것이 없다는
            # 근거가 아니다
            stale = True
            continue
        if evidence.credential_id in seen:
            continue
        seen.add(evidence.credential_id)
        pair = repo.get_credential(evidence.credential_id)
        pair_finding = repo.get_finding_for_credential(evidence.credential_id)
        if not pair or not pair_finding or pair_finding.workflow_status == "FALSE_POSITIVE":
            continue
        components = []
        for kind, field in _FIELDS.items():
            part = repo.get_credential_by_fingerprint(meta[field], kind)
            part_finding = repo.get_finding_for_credential(part.id) if part else None
            if not part_finding or part_finding.workflow_status == "FALSE_POSITIVE":
                continue
            rows = [e for e in repo.exposures_for_credential(part.id) if e.status not in {"REMOVED", "FALSE_POSITIVE"}]
            if rows:
                truncated |= len(rows) > _LIMIT
                components.append({"credential_type": kind, "finding_id": str(part_finding.id),
                                   "locations": _locations(rows)})
        verification = latest_verification([evidence], pair)
        links.append({"pair_finding_id": str(pair_finding.id), "basis": "SAME_INPUT_OBSERVATION",
                      "pair_location": _locations([evidence])[0], "components": components,
                      "verification_state": verification.state,
                      "verification_checked_at": verification.checked_at.isoformat() if verification.checked_at else None})
    if complete and not any(link["components"] for link in links):
        return None  # 완전한 발견에는 구성요소가 따로 관측됐을 때만 이 패널이 필요하다
    if shape_only and not links:
        return None  # AWS와 이어 주는 것이 없다. 패널을 보이면 AWS일 수도 있다는 암시만 준다
    return {"status": "BOTH_COMPONENTS_OBSERVED" if any(len(link["components"]) == 2 for link in links)
            else "PAIR_EVIDENCE_FOUND" if links else "RELATION_UNCONFIRMED",
            "subject_component": component_type, "subject_matched_by_shape": shape_only,
            "truncated": truncated, "stale_evidence": stale, "links": links, "authentication_attempted": False}
