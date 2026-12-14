"""
정리된 탐지 결과를 플랫폼 저장 모델로 옮김

탐지 엔진과 저장 사이의 경계다: 탐지 하나는 :class:`Credential` 신원과 발견 위치의 :class:`Exposure`가 된다.
원래 비밀은 넘기지 않고 지문과 가린 힌트만 넘긴다.
"""

from __future__ import annotations

import logging
import uuid

from cremore.engine.detection.coordinate_engine import SOURCES, display, exposure_fields
from cremore.engine.detection.detection_model import ResourceRef, SanitizedDetection
from cremore.engine.model.domain_model import (
    Credential,
    CredentialStatus,
    Exposure,
    ExposureStatus,
    Severity,
)
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

# 검증 상태 -> 자격증명에 기록할 상태
_STATUS_FROM_VERIFICATION = {
    "verified": CredentialStatus.ACTIVE.value,
    "rejected": CredentialStatus.INACTIVE.value,
    "expired": CredentialStatus.EXPIRED.value,
}


def credential_from_detection(det: SanitizedDetection) -> Credential:
    """
    탐지 하나의 자격증명 신원

    Args:
        det: 정리된 탐지

    Returns:
        Credential: 지문·유형·SaaS·클라우드·식별자·힌트·검증 상태(검증하지 않았으면 UNKNOWN)
    """
    state = det.extra_safe_data.get("verification_state", "")
    return Credential(
        fingerprint=det.fingerprint,
        credential_type=det.credential_type,
        provider=det.provider or None,
        identifier=det.identifier or None,
        identifier_hint=det.identifier_hint or None,
        principal_arn=det.extra_safe_data.get("verification_arn") or None,
        credential_status=_STATUS_FROM_VERIFICATION.get(state, CredentialStatus.UNKNOWN.value),
    )


def exposure_from_detection(
    det: SanitizedDetection,
    resource: ResourceRef,
    credential_id: uuid.UUID,
    *,
    severity: str = Severity.UNKNOWN.value,
    source_connection_id: uuid.UUID | None = None,
    scan_id: uuid.UUID | None = None,
) -> Exposure:
    """
    탐지 하나의 노출 위치

    Args:
        det: 정리된 탐지
        resource: 발견한 리소스
        credential_id: 자격증명 id
        severity: 심각도
        source_connection_id: 노출을 만든 연결
        scan_id: 스캔 실행 id (s3·aws면 AWS 스캔 범위, 그 밖에는 소스 스캔 범위에 넣는다)

    Returns:
        Exposure: OPEN 상태 노출
    """
    name, location = resource.resource or resource.location, resource.location
    if resource.source_type == "notion":
        from cremore.engine.source.provider_content_engine import notion_content

        content = notion_content()
        page_url, safe_title = content.page_url, content.safe_title

        page = {"id": resource.metadata.get("page_id", ""), "title": name, "url": location}
        name, location = safe_title(page), page_url(page)
    exposure = Exposure(
        credential_id=credential_id,
        source_type=resource.source_type,
        resource_name=name,
        location=location,
        object_version=resource.version_id or "",
        line_number=det.line_number,
        severity=severity,
        status=ExposureStatus.OPEN.value,
        resource_arn=resource.resource_arn or None,
        redacted_line=det.redacted_line or None,
        metadata={
            **det.extra_safe_data,
            "start_byte": det.start_byte, "end_byte": det.end_byte,
            "source_member": det.source_member, "span_kind": det.span_kind,
            "decoder_type": det.decoder_type,
            "verification_state": det.extra_safe_data.get("verification_state", "not_attempted"),
            # 수집기가 가진 점수·출처 필드만 이 경계를 넘는다
            **{k: resource.metadata[k] for k in ("collector_epoch", "page_id", "notion_part", "exposure", "notion_content_gaps", "commit_sha", "blob_sha", "github_host", "source_instance",
                                               "history", "history_ref", "history_branch", "external_url", "project_id", "server_url",
                                               "actions_run_id")
               if k in resource.metadata},
            **{k: resource.metadata[k] for k in ("document_format", "document_extraction_status")
               if k in resource.metadata},
            **{k: resource.metadata[k] for k in ("slack_team_id", "slack_channel_id", "slack_channel_name",
                                               "slack_user_id", "slack_user_name", "slack_message_ts", "slack_thread_ts")
               if k in resource.metadata},
            # 값이 이보다 먼저 있었다는 시각(기록 단계 판정의 근거): S3 GET이 알린 LastModified, GitHub 저장소 pushed_at
            **({"source_last_modified": resource.metadata["last_modified"]}
               if resource.source_type == "s3" and resource.metadata.get("last_modified") else {}),
            **({"pushed_at": resource.metadata["pushed_at"]} if resource.metadata.get("pushed_at") else {}),
            # EC2 서버 안 키 검사: 그 서버와 태그의 이름·주인 실마리(값이 아닌 메타데이터)
            **{k: resource.metadata[k] for k in ("instance_id", "instance_name", "platform", "owner_hint")
               if k in resource.metadata},
            # "원본 열기" 링크의 좌표(S3 콘솔은 버킷 리전이 필요하다)
            **({"region": resource.region} if getattr(resource, "region", "") else {}),
            "revision": resource.revision,
            # 탐지 신뢰도를 노출과 함께 넘겨, 분류와 위험 모델이 신뢰도 낮은 수동 일치를 다르게 다루게 한다.
            "detection_confidence": det.confidence,
            "detector_name": det.detector_name,
        },
    )
    if exposure.source_type in SOURCES:
        for field, safe in exposure_fields(vars(exposure), display).items():
            original = getattr(exposure, field)
            if safe != original:
                exposure._original_coordinates[field] = original
                setattr(exposure, field, safe)
    # 모든 소스에서 노출을 만든 연결을 기록해, 그 연결의 완전한 재스캔이 더 이상 보이지 않는 위치를 정리할 수 있게 한다.
    exposure.source_connection_id = source_connection_id
    if resource.source_type in ("s3", "aws"):
        exposure.aws_account_id = _maybe_uuid(resource.account_id)
        exposure.first_scan_id = scan_id
        exposure.last_scan_id = scan_id
    else:
        exposure.first_source_scan_id = scan_id
        exposure.last_source_scan_id = scan_id
    return exposure


def _maybe_uuid(value: str) -> uuid.UUID | None:
    """UUID 문자열이면 UUID, 아니면 None"""
    try:
        return uuid.UUID(value) if value else None
    except (ValueError, AttributeError):
        logger.debug("_maybe_uuid: handled exception", exc_info=True, extra=STACK_ONLY)
        return None
