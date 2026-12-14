"""
조직의 노출된 자격증명이 모이는 곳을 그 자격증명이 속한 신원별로 묶은 노출 면

발견 목록은 "무엇이 발견됐나"에 답한다. 이것은 "누구의 키이고 몇 곳에 있나"에 답한다: 키가 저장소 세 곳과 버킷 두 곳에
있는 IAM 사용자 하나는 문제 다섯이 아니라 하나이고, 목록은 그것을 보여 주지 못한다.

묶음의 키는 자격증명의 *신원*뿐이다: SaaS·클라우드가 돌려준 IAM 주체 ARN, ARN이 없으면 SaaS·클라우드가 돌려준 계정 이름. 소유자·팀
배정은 따로 검토 흐름이 있는 별개의 판단이라 여기에 섞지 않는다. 신원이 없는 자격증명은 사람처럼 읽힐 묶음에 넣지 않고
신원 없음 수 하나로 센다.

묶음 하나는 근거 하나를 쓴다. 근거가 다른 두 묶음은 합치지 않는다: 같은 사람이 한쪽에는 ARN으로, 다른 쪽에는 로그인
이름으로 나올 수 있고, 합치면 아무도 확인하지 않은 신원을 주장하게 된다.

여기서는 SaaS·클라우드를 부르지 않는다.
"""

from __future__ import annotations

from cremore.engine.store.scan_state_engine import SEVERITY_RANK

REVISION = "cremore-exposure-surface-v1"
# 분석가가 거절한 일치나 범위 밖으로 받아들인 일치는 노출 면이 아니다
EXCLUDED_STATUSES = ("FALSE_POSITIVE", "IGNORED")


def _identity(finding: dict) -> tuple[str, str, str]:
    """자격증명이 가진 가장 강한 신원: (키, 근거, 표시 이름), 없으면 빈 글 셋"""

    arn = (finding.get("principal") or "").strip()
    name = (finding.get("principal_name") or "").strip()
    if arn.startswith("arn:"):
        return arn, "PRINCIPAL_ARN", arn.rsplit("/", 1)[-1] or arn
    if name:
        return f"{finding.get('provider') or ''}:{name}", "PRINCIPAL_NAME", name
    if arn:
        return f"{finding.get('provider') or ''}:{arn}", "PRINCIPAL_NAME", arn
    return "", "", ""


def _account_of(key: str, basis: str) -> str:
    """ARN 근거 키의 AWS 계정 ID, 아니면 빈 글"""
    if basis != "PRINCIPAL_ARN":
        return ""
    parts = key.split(":")
    return parts[4] if len(parts) > 5 and parts[4].isdigit() else ""


def surface(findings) -> dict:
    """
    열린 발견을 자격증명이 속한 신원별로 묶는다

    Args:
        findings: 발견의 표시 행 (present_finding 결과에 source_types를 더한 것)

    Returns:
        dict: 판, 신원 묶음(심각도·위치·자격증명 수 순), 신원 없음 수, 있는 근거, 합계
    """

    groups: dict[str, dict] = {}
    unattributed = {"credentials": 0, "locations": 0}
    for finding in findings:
        if finding.get("workflow_status") in EXCLUDED_STATUSES:
            continue
        locations = int(finding.get("exposure_count") or 0)
        key, basis, label = _identity(finding)
        if not key:
            unattributed["credentials"] += 1
            unattributed["locations"] += locations
            continue
        group = groups.setdefault(key, {
            "key": key, "basis": basis, "label": label, "account_id": _account_of(key, basis),
            "severity": "INFO", "credentials": 0, "locations": 0, "found_in": [], "findings": [],
        })
        group["credentials"] += 1
        group["locations"] += locations
        severity = str(finding.get("severity") or "INFO")
        if SEVERITY_RANK.get(severity, -1) > SEVERITY_RANK.get(group["severity"], -1):
            group["severity"] = severity
        provider = finding.get("provider") or ""
        # 발급처가 아니라 자격증명이 나타난 곳: 노출 면은 장소의 집합이고 발급처는 이미 발견 행마다 있다
        for source in set(finding.get("source_types") or [finding.get("source_type") or ""]) - {""}:
            if source not in group["found_in"]:
                group["found_in"].append(source)
        group["findings"].append({
            "id": finding.get("id"), "severity": severity, "provider": provider or None,
            "credential_type": finding.get("credential_type"),
            "identifier_hint": finding.get("identifier_hint"),
            "exposure_count": locations,
        })

    ranked = sorted(groups.values(), key=lambda group: (
        -SEVERITY_RANK.get(group["severity"], -1), -group["locations"], -group["credentials"], group["label"]))
    for group in ranked:
        group["found_in"].sort()
        group["findings"].sort(key=lambda row: (-SEVERITY_RANK.get(row["severity"], -1), str(row["id"])))
    return {
        "revision": REVISION,
        "principals": ranked,
        "unattributed": unattributed,
        # 실제로 있는 근거만: 이 설치의 데이터가 보여 줄 수 없는 묶음을 읽는 사람에게 내놓지 않는다
        "bases": sorted({group["basis"] for group in ranked}),
        "totals": {
            "principals": len(ranked),
            "credentials": sum(group["credentials"] for group in ranked) + unattributed["credentials"],
            "locations": sum(group["locations"] for group in ranked) + unattributed["locations"],
            "shared_identities": sum(1 for group in ranked if group["credentials"] > 1),
        },
    }
