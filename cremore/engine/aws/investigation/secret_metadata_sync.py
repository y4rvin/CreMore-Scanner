"""
정확한 ARN 하나의 Secrets Manager 보관 메타데이터(값은 읽지 않는다)

``DescribeSecret``과 ``ListSecretVersionIds``만 부른다. 태그와 설명은 민감한 문구가 있을 수 있어 정책상 빼고,
대시보드가 "SaaS·클라우드에 없음"으로 읽지 않도록 ``OMITTED_BY_SECURITY_POLICY``로 알린다.

https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_DescribeSecret.html
https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_ListSecretVersionIds.html
"""

from __future__ import annotations

import datetime as _dt
import logging

from cremore.config import (
    AWS_SECRET_METADATA_MAX_PAGES,
    AWS_SECRET_METADATA_MAX_VERSIONS,
    AWS_SECRETS_MANAGER_PAGE_SIZE,
)
from cremore.engine.aws.scanner_identity_engine import collection_error_code as _safe_code
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)


class SecretMetadataError(RuntimeError):
    """메타데이터 조회 실패(안전한 코드만 담는다)"""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _iso(value) -> str | None:
    """시각을 ISO 문자열로 바꿈 (datetime에 시간대가 없으면 UTC로 봄, 값이 없으면 None)"""
    if value is None:
        return None
    if isinstance(value, _dt.datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=_dt.UTC)
        return value.isoformat()
    return str(value)


def _reference_name(arn: str) -> str:
    """
    ARN에 든 비밀 이름(':secret:' 뒤에서 무작위 접미사를 뺀 부분)

    Args:
        arn: Secrets Manager 비밀 ARN

    Returns:
        str: 비밀 이름, ':secret:'이 없으면 빈 문자열

    Examples:
        arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/db-AbC123 -> 'prod/db'
    """

    name = arn.split(":secret:", 1)[1] if ":secret:" in arn else ""
    parts = name.rsplit("-", 1)
    return parts[0] if len(parts) == 2 and len(parts[1]) == 6 and parts[1].isalnum() else name


class SecretMetadataService:
    """비밀 하나의 보관 메타데이터를 읽는 서비스(읽기 전용 Secrets Manager client)"""

    def __init__(self, client) -> None:
        self.client = client

    def describe(self, arn: str) -> dict:
        """
        ``arn``의 대시보드 비밀 메타데이터 모양

        Args:
            arn: Secrets Manager 비밀 ARN

        Returns:
            dict: 버전·회전·KMS 키·복제·날짜와 field_status(태그·설명은 OMITTED_BY_SECURITY_POLICY)

        Raises:
            SecretMetadataError: 대상이 다르거나 응답이 잘못됐거나 버전 목록이 불완전할 때, SaaS·클라우드 실패(안전한 코드)
        """
        try:
            return self._describe(arn)
        except SecretMetadataError:
            raise
        except Exception as exc:
            logger.warning("describe: operation could not complete", exc_info=True, extra=STACK_ONLY)
            raise SecretMetadataError(_safe_code(exc)) from None

    def _describe(self, arn: str) -> dict:
        """DescribeSecret과 ListSecretVersionIds(최대 10쪽·1000개)로 메타데이터를 만듦"""
        info = self.client.describe_secret(SecretId=arn)
        if not isinstance(info, dict) or info.get("ARN", arn) != arn:
            raise SecretMetadataError("SECRET_METADATA_TARGET_MISMATCH")
        versions = []
        token, seen = None, set()
        for _ in range(AWS_SECRET_METADATA_MAX_PAGES):
            kwargs = {"SecretId": arn, "IncludeDeprecated": True, "MaxResults": AWS_SECRETS_MANAGER_PAGE_SIZE}
            if token:
                kwargs["NextToken"] = token
            page = self.client.list_secret_version_ids(**kwargs)
            rows = page.get("Versions")
            if not isinstance(rows, list) or len(versions) + len(rows) > AWS_SECRET_METADATA_MAX_VERSIONS:
                raise SecretMetadataError("SECRET_VERSION_LIST_INCOMPLETE")
            for v in rows:
                if not isinstance(v, dict) or not isinstance(v.get("VersionId"), str) \
                        or not isinstance(v.get("VersionStages", []), list):
                    raise SecretMetadataError("SECRET_METADATA_MALFORMED")
                versions.append({
                    "version_id": v["VersionId"],
                    "stages": [s for s in v.get("VersionStages", []) if s in ("AWSCURRENT", "AWSPENDING", "AWSPREVIOUS")],
                    "created_date": _iso(v.get("CreatedDate")),
                    "last_accessed_date": _iso(v.get("LastAccessedDate")),
                })
            token = page.get("NextToken")
            if token is None or token == "":
                break
            if not isinstance(token, str) or len(token) > 4096 or token in seen:
                raise SecretMetadataError("SECRET_VERSION_LIST_INCOMPLETE")
            seen.add(token)
        else:
            raise SecretMetadataError("SECRET_VERSION_LIST_INCOMPLETE")
        stages = info.get("VersionIdsToStages") or {}
        if not isinstance(stages, dict) or any(not isinstance(value, list) for value in stages.values()) \
                or type(info.get("RotationEnabled", False)) is not bool:
            raise SecretMetadataError("SECRET_METADATA_MALFORMED")
        current = next((vid for vid, st in stages.items() if "AWSCURRENT" in (st or [])), "")
        parts = arn.split(":")
        rules = info.get("RotationRules") or {}
        replication = [{
            "region": r.get("Region", ""), "status": r.get("Status", "UNKNOWN"),
            "kms_key_id": r.get("KmsKeyId"), "last_accessed_date": _iso(r.get("LastAccessedDate")),
        } for r in (info.get("ReplicationStatus") or [])]
        return {
            "arn": info.get("ARN", arn),
            "region": parts[3] if len(parts) > 3 else "",
            "account_id": parts[4] if len(parts) > 4 else "",
            "reference_name": _reference_name(arn),
            "current_version_id": current,
            "rotation_enabled": bool(info.get("RotationEnabled", False)),
            "rotation_configured": bool(info.get("RotationLambdaARN")),
            "rotation_lambda_arn": info.get("RotationLambdaARN"),
            "rotation_rules": {
                "automatically_after_days": rules.get("AutomaticallyAfterDays"),
                "duration": rules.get("Duration"),
                "schedule_expression": rules.get("ScheduleExpression"),
            } if rules else None,
            "kms_key_id": info.get("KmsKeyId"),
            "primary_region": info.get("PrimaryRegion"),
            "managed_external": None,
            "owning_service": "AWS_SERVICE_MANAGED" if info.get("OwningService") else None,
            "replication": replication,
            "created_date": _iso(info.get("CreatedDate")),
            "last_changed_date": _iso(info.get("LastChangedDate")),
            "last_rotated_date": _iso(info.get("LastRotatedDate")),
            "last_accessed_date": _iso(info.get("LastAccessedDate")),
            "next_rotation_date": _iso(info.get("NextRotationDate")),
            "deleted_date": _iso(info.get("DeletedDate")),
            "field_status": {
                "name": "AVAILABLE",
                "tags": "OMITTED_BY_SECURITY_POLICY",
                "description": "OMITTED_BY_SECURITY_POLICY",
                "rotation_lambda_arn": "AVAILABLE" if info.get("RotationLambdaARN") else "NOT_RETURNED",
                "rotation_rules": "AVAILABLE" if rules else "NOT_RETURNED",
                "resource_policy": "NOT_COLLECTED",
                "provenance": "NOT_COLLECTED",
            },
            "versions": versions,
        }
