"""검사 관측과 finding 집계가 함께 쓰는 작은 저장 규칙(노출 신원·위치 키, 관측 메타데이터 병합, finding 집계 변경)"""

from __future__ import annotations

import hashlib
import json

# 노출 식별 규칙은 SaaS·클라우드 실행 모듈을 불러오지 않는 하위 계약에서 읽는다.
from cremore.engine.source.source_contract_model import INSTANCE_SOURCES, exposure_resource_id

SEVERITY_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
# 관측이 노출 메타데이터에 남길 수 있는 키(허용 목록). 그 밖의 키는 저장하지 않는다.
OBSERVATION_METADATA = frozenset({
    "coverage_engine_digest", "coverage_policy_digest", "source_instance",
    "collector_epoch", "source_type", "page_id", "notion_part", "notion_block_id", "exposure", "revision",
    "notion_content_gaps",
    # 다시 본 관측이 링크의 커밋·blob을 새로 고친다. history는 이력(커밋·예전 버전)에서 본 행의 표시, history_ref는
    # 그 행이 마지막으로 가리킨 판(blob SHA·S3 버전 ID)이다. history_branch는 기본 브랜치가 아닌 브랜치의 지금 head에 그대로
    # 있던 값의 브랜치 이름(GitLab 이력 — 그 칸이 없는 관측은 지우지 않는다)
    "commit_sha", "blob_sha", "history", "history_ref", "history_branch",
    # GitLab 프로젝트 번호(노출 신원 — 이름은 경로)와 원본 링크의 서버 주소(scheme 포함), 위치를 볼 수 있는 사람을 exposure보다
    # 자세히(private 구성원만·org 로그인한 모든 사용자·public — 화면의 공개 범위 글, 위험 판단은 exposure 그대로)
    "project_id", "server_url", "visibility",
    # GitHub Actions 산출물의 실행 ID(노출 위치를 그 실행 화면으로 연다)
    "actions_run_id",
    "document_format", "document_extraction_status",
    "slack_team_id", "slack_channel_id", "slack_channel_name", "slack_user_id", "slack_user_name",
    "slack_message_ts", "slack_thread_ts",
    # rule_severity: 사용자 정의 탐지 규칙의 노출을 마지막으로 매길 때의 규칙 등급(AUTO면 위험도 기준으로 매겼다)
    "catalog_id", "rule_detection_digest", "rule_severity", "risk_facts", "rescore", "detection_confidence", "detector_name", "fp_signal",
    "literal_basis", "index_eligible", "index_policy", "occurrences", "source_member", "span_kind",
    "start_byte", "end_byte", "detection_reasons", "matched_rules", "decoder_type",
    "decoded_start_byte", "decoded_end_byte", "decoded_line_number",
    "aws_material_kind", "container_contents", "public_client_key", "dummy_value", "member_offset",
    "aws_id_component_fingerprint", "aws_secret_component_fingerprint",
    "aws_session_fingerprint", "aws_session_material",
    "github_runner_action", "github_management_principal",
    "issuer_comparison",
    "docker_registry", "docker_secret_kind",
    "verification_state", "verification_checked_at", "verification_last_confirmed", "verification_error", "verification_account",
    "verification_arn", "verification_user_id", "verification_scopes", "verification_capabilities",
    "verification_owner_name", "verification_owner_id", "verification_owner_kind",
    "verification_expires_at", "verification_host", "github_host",
    "verification_restriction", "verification_workspace", "verification_token_id", "verification_billable",
    "verification_app_id", "verification_app_association_basis",
    "verification_issuer_lookup_status", "verification_issuer_lookup_binding", "verification_issuer_lookup_origin",
    "verification_issuer_lookup_object_id", "verification_issuer_lookup_type", "verification_issuer_lookup_user_id",
    "verification_issuer_lookup_login", "verification_issuer_lookup_client_id",
    # 기록 단계 판정(처음 본 시각 + 최대 수명)의 근거: 값이 이보다 먼저 있었다는 시각(S3 GET의 LastModified, 커밋을 고정한
    # 뒤에 읽은 GitHub 저장소 pushed_at)과 조건부 룰의 값 앞 이름표·같은 파일의 ASIA 키 ID 여부
    "source_last_modified", "pushed_at", "value_label", "aws_session_key_in_file", "gitlab_deploy_token_id",
})
# 다시 본 관측이 늦은 값으로 바꾸지 않고 가장 이른 값을 남기는 시각 칸(그때도 값이 있었다)
EARLIEST_METADATA = ("source_last_modified", "pushed_at")


def exposure_identity(exposure) -> str:
    """
    노출 행의 모호하지 않은 신원 digest(명시적 NULL과 설치 안의 ID까지 포함)

    Args:
        exposure: 노출 (dict 또는 Exposure)

    Returns:
        str: 자격증명·AWS 계정·원천 연결·소스·리소스(ID — exposure_resource_id)·위치·객체 버전의 SHA-256 16진수
    """
    fields = ("credential_id", "aws_account_id", "source_connection_id", "source_type",
              "resource_name", "location", "object_version")
    # GitLab 행은 프로젝트 번호로 식별한다: 다시 본 관측이 번호로 남은 예전 행과 이름을 바꾼 프로젝트의 행을 새 이름으로 고친다
    values = [exposure_resource_id(exposure) if k == "resource_name"
              else exposure.get(k) if hasattr(exposure, "get") else getattr(exposure, k) for k in fields]
    encoded = json.dumps(values, default=str, ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


LOCATION_FIELDS = ("source_type", "resource_name", "location", "object_version")
# INSTANCE_SOURCES(위에서 import): 리소스 이름이 설치마다 겹치는 소스. 인스턴스가 위치의 일부다.


def exposure_location(exposure) -> tuple:
    """
    자격증명이 놓인 물리적 위치(어느 연결·계정이 관측했든 같다)

    노출 행은 연결마다 따로 둔다(연결마다 자기 제거를 추적한다). 개수·점수·대시보드는 이 키가 같은 행을 한 위치로 본다.
    이력(예전 커밋·버전)에서 본 행은 판 표지 대신 빈 판으로 보아, 같은 파일의 지금 내용 행과 한 위치가 된다
    (finding_evidence_service.merged_locations·location_count가 이 키로 위치를 묶는다). 리소스는 노출 신원과 같은
    exposure_resource_id다: GitLab 위치 이름을 경로로 바꾸기 전에 번호 이름으로 저장된 행도 같은 파일의 새 행과 한 위치다.

    Args:
        exposure: 노출 (dict 또는 Exposure)

    Returns:
        tuple: (source_type, 리소스 ID, location, object_version, 인스턴스)
    """
    get = exposure.get if hasattr(exposure, "get") else lambda key: getattr(exposure, key, None)
    source = get("source_type")
    meta = get("metadata") or {}
    instance = ""
    if source in INSTANCE_SOURCES:
        # 기존 GitHub 행은 이미 수집기가 정규화한 호스트를 담고 있다.
        field = "github_host" if source == "github" else "source_instance"
        instance = meta.get(field) or ""
    return tuple("" if k == "object_version" and meta.get("history") else
                 (exposure_resource_id(exposure) if k == "resource_name" else get(k)) or "" for k in LOCATION_FIELDS) + (instance,)


def observation_metadata(existing: dict, incoming: dict) -> dict:
    """
    기존 노출 메타데이터에 새 관측을 병합

    새 관측만 허용 목록(OBSERVATION_METADATA)의 근거를 바꿀 수 있고, 그 밖의 기존 값은 남긴다. 검증을 시도하지 않은
    관측은 검증 근거를 바꾸지 않는다.

    Args:
        existing: 저장된 메타데이터
        incoming: 새 관측의 메타데이터

    Returns:
        dict: 병합한 메타데이터
    """
    if "revision" in incoming:
        # 새 관측에는 오래된 parser·block 근거를 남기지 않는다.
        replaced = {"document_format", "document_extraction_status"}
        if incoming.get("page_id"):
            replaced.add("notion_block_id")
        existing = {k: v for k, v in existing.items() if k not in replaced}
    if "aws_session_material" in incoming:
        # 묶이지 않았거나 모호한 새 관측이 예전 토큰 묶음을 남기면 안 된다.
        existing = {k: v for k, v in existing.items() if k not in {"aws_session_fingerprint", "aws_session_material"}}
    state = incoming.get("verification_state")
    if state in ("not_attempted", "disabled"):
        incoming = {k: v for k, v in incoming.items() if not k.startswith("verification_")}
    elif state:
        # 실제 시도 하나를 통째로 바꾸고, 새 시도가 실패하면(예: 세션 만료) 마지막으로 결론 난 이전 시도를 남긴다.
        previous = existing.get("verification_last_confirmed")
        if existing.get("verification_state") in {"verified", "restricted", "rejected", "expired"}:
            previous = {k: v for k, v in existing.items()
                        if k.startswith("verification_") and k != "verification_last_confirmed"}
            if "risk_facts" in existing:
                previous["risk_facts"] = existing["risk_facts"]
        existing = {k: v for k, v in existing.items()
                    if not k.startswith("verification_") and k not in {"risk_facts", "rescore"}}
        if previous:
            existing["verification_last_confirmed"] = previous
    merged = {**existing, **{k: v for k, v in incoming.items() if k in OBSERVATION_METADATA}}
    for key in EARLIEST_METADATA:
        stamps = [(_stamp(value), value) for value in (existing.get(key), incoming.get(key)) if _stamp(value)]
        if stamps:
            merged[key] = min(stamps)[1]
    return merged


def _stamp(value):
    """ISO 시각 문자열의 UTC datetime (읽을 수 없으면 None)"""
    from datetime import UTC, datetime

    try:
        parsed = datetime.fromisoformat(value) if isinstance(value, str) else None
    except ValueError:
        return None
    return parsed and (parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC))


def exposure_resource_key(exposure) -> str:
    """
    연결 안의 리소스 위치 digest(원천 연결·소스·리소스·위치, 객체 버전 제외)

    Args:
        exposure: 노출 (dict 또는 Exposure)

    Returns:
        str: SHA-256 16진수
    """
    fields = ("source_connection_id", "source_type", "resource_name", "location")
    values = [exposure.get(k) if hasattr(exposure, "get") else getattr(exposure, k) for k in fields]
    return hashlib.sha256(json.dumps(values, default=str, separators=(",", ":")).encode()).hexdigest()


def exposure_version(exposure) -> str:
    """
    SaaS·클라우드에 넘길 노출의 판 (이력 행은 판 표지 대신 마지막으로 본 blob SHA·S3 버전 ID)

    Args:
        exposure: 노출

    Returns:
        str: 판 ID (없으면 빈 문자열). S3의 "null" 버전은 판에 ETag를 붙여 두므로 앞부분만 돌려준다
    """
    meta = exposure.metadata or {}
    if meta.get("history"):
        return str(meta.get("history_ref") or "").partition(":")[0]
    return exposure.object_version or ""


def exposure_container_key(exposure) -> str:
    """
    색인에 쓰는 물리적 루트 digest(원천 연결·소스·리소스)

    Notion은 페이지 제목이 아니라 페이지 ID로, GitLab은 경로가 아니라 프로젝트 번호로 식별한다.

    Args:
        exposure: 노출 (dict 또는 Exposure)

    Returns:
        str: SHA-256 16진수
    """
    get = exposure.get if hasattr(exposure, "get") else lambda key: getattr(exposure, key)
    source, resource = get("source_type"), exposure_resource_id(exposure)
    page_id = (get("metadata") or {}).get("page_id")
    if source == "notion" and page_id:
        resource = str(page_id).replace("-", "").lower()
    values = [get("source_connection_id"), source, resource]
    return hashlib.sha256(json.dumps(values, default=str, separators=(",", ":")).encode()).hexdigest()


def rollup_changes(finding, best: tuple, *, active: bool, unknown: bool) -> dict:
    """
    노출 상태로 finding 집계의 바뀔 칸을 계산

    노출이 남아 있는지는 자격증명 폐기와 별개이며 폐기를 추론하지 않는다. 재검사로 제거돼 RESOLVED였던 finding은
    노출이 다시 보이면 OPEN으로 되돌린다.

    Args:
        finding: Finding
        best: (가장 높은 심각도, 그 노출 ID)
        active: 남은 노출이 있는지
        unknown: 심각도를 확인하지 못한 노출이 있는지(그때는 심각도를 낮추지 않는다)

    Returns:
        dict: 실제로 값이 바뀌는 칸만
    """
    changes = {"all_locations_removed": not active}
    severity, exposure_id = best
    if exposure_id is not None:
        changes["primary_exposure_id"] = exposure_id
        if not unknown or SEVERITY_RANK.get(severity, -1) >= SEVERITY_RANK.get(finding.severity, -1):
            changes["severity"] = severity
    if active and finding.workflow_status == "RESOLVED" and finding.resolution == "REMOVED_BY_RESCAN":
        changes.update(workflow_status="OPEN", resolution=None, resolved_at=None)
    return {k: v for k, v in changes.items() if getattr(finding, k) != v}
