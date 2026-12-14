"""명시적으로 고르는 AWS 이름 있는 인벤토리 선택지와 그 온보딩 사전 점검"""
from __future__ import annotations

import logging
from datetime import UTC, datetime

from cremore.config import (
    AWS_INVENTORY_CHECK_MAX_RECORDS,
    AWS_INVENTORY_CHECK_MAX_REQUESTS,
    AWS_USAGE_WINDOW_DAYS,
)
from cremore.engine.coverage.collection_budget_engine import Collection
from cremore.engine.coverage.coverage_model import AWS_NAMED_INVENTORIES, ConnectionSpec
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

RESOURCES = [
    ("log_queries", "Approved existing log query observations", "승인된 기존 로그 조회 관측"),
]
VALUES = [
    ("rds_managed_passwords", "RDS/Aurora managed password secrets (metadata only)", "RDS/Aurora 관리 암호 비밀(메타데이터만)"),
    ("redshift_managed_passwords", "Redshift managed password secrets (metadata only)", "Redshift 관리 암호 비밀(메타데이터만)"),
    ("lightsail_passwords", "Lightsail database password versions", "Lightsail DB 암호 버전"),
    ("amplify_values", "Amplify stored settings and webhook values", "Amplify 저장 설정·웹훅 값"),
    ("ivs_stream_keys", "IVS stream key values", "IVS 스트림 키 값"),
]
TYPE_CHOICES = [
    ("lightsail_db_password", "AWS_LIGHTSAIL_DB_PASSWORD", "lightsail_passwords", "service_key_values"),
    ("ivs_stream_key", "AWS_IVS_STREAM_KEY", "ivs_stream_keys", "service_key_values"),
]
PLAN = [
    {"name": "service_resource_arns", "kind": "list", "default": [],
     "label": "Approved service resource ARNs", "label_ko": "승인할 서비스 리소스 ARN",
     "description": "Exact resource ARNs in the chosen accounts and inventory regions. No discovery expands approval. Requires each service's documented read permission and any query cost approval.",
     "description_ko": "계정·인벤토리 리전 안에서 정확한 리소스 ARN을 지정합니다. 발견으로 승인을 확대하지 않습니다. 서비스별 읽기 권한과 쿼리 비용 승인이 필요합니다."},
    {"name": "log_query_sources", "kind": "list", "default": [], "binding": True,
     "label": "Approved existing log query sources", "label_ko": "승인한 기존 로그 쿼리 출처",
     "description": "Each line: CLOUDTRAIL_LAKE|EDS ARN or CLOUDWATCH_LOGS|log group ARN; ATHENA|workgroup ARN|completed query ID|exact s3://output/key|database|table. Also approve the resource ARN above. Fixed metadata-only queries use the CloudTrail history-day window. Athena never starts a query or writes S3 results; existing approved SELECT results only.",
     "description_ko": "한 줄에 CLOUDTRAIL_LAKE|EDS ARN 또는 CLOUDWATCH_LOGS|로그 그룹 ARN을 적습니다. Athena는 ATHENA|workgroup ARN|완료 쿼리 ID|정확한 s3://출력/key|database|table입니다. 위 리소스 ARN도 승인합니다. 고정 메타데이터 쿼리는 CloudTrail 조회 일수만 사용합니다. Athena 새 실행·S3 쓰기는 없고 승인된 기존 SELECT 결과만 읽습니다."},
]


def scope_fields(plan, account):
    """
    마법사 입력 문자열을 연결 명세의 타입 있는 필드로 정리(비밀 값은 다루지 않는다)

    Args:
        plan: 연결 계획 (service_resource_arns·log_query_sources)
        account: 이 연결의 AWS 계정 ID (다른 계정의 ARN은 버린다)

    Returns:
        dict: service_resource_arns(ARN 목록), log_query_sources(kind·resource_arn·query_id·
            output_uri·database·table)

    Raises:
        TypeError: 로그 쿼리 출처 줄이 문자열이 아닐 때
        ValueError: 로그 쿼리 출처 줄의 칸 수가 2나 6이 아닐 때

    Examples:
        'CLOUDWATCH_LOGS|arn:aws:logs:us-east-1:123456789012:log-group:app'
            -> {'kind': 'CLOUDWATCH_LOGS', 'resource_arn': 'arn:aws:logs:us-east-1:123456789012:log-group:app'}
    """
    fields = {"service_resource_arns": [arn for arn in plan.get("service_resource_arns") or []
                                      if arn.split(":", 5)[4:5] == [account]]}
    sources = []
    for line in plan.get("log_query_sources") or []:
        if not isinstance(line, str):
            raise TypeError("LOG_SOURCE_INVALID")
        parts = line.split("|")
        if len(parts) not in (2, 6):
            raise ValueError("LOG_SOURCE_INVALID")
        source = dict(zip(("kind", "resource_arn", "query_id", "output_uri", "database", "table"), parts, strict=False))
        if source["resource_arn"].split(":", 5)[4:5] == [account]:
            sources.append(source)
    fields["log_query_sources"] = sources
    return fields


def permission_items(connection, plan, session, context, secrets=None):
    """
    고른 이름 있는 인벤토리의 예산 안 읽기 경로를 실제로 돌려 권한을 점검

    밖으로는 고정된 권한 상태만 나간다.

    Args:
        connection: SaaS·클라우드 연결 (쓰지 않음)
        plan: 연결 계획 (resource_inventories·service_key_values·inventory_regions·cloudtrail_days 등)
        session: 계정의 읽기 전용 세션
        context: 점검 맥락 (before_request·settings)
        secrets: 쓰지 않음

    Returns:
        list[dict]: 권한 항목 (status 'GRANTED'·'MISSING'·'ERROR'), 고른 인벤토리가 없으면 빈 목록
    """
    from cremore.engine.aws import resource_inventory_sync as resource_inventory
    from cremore.engine.aws.readonly_operation_checker import INVENTORY_OPERATIONS

    named = set((plan.get("resource_inventories") or []) + (plan.get("service_key_values") or [])) & AWS_NAMED_INVENTORIES
    if not named:
        return []
    permission = {"permission": "named_inventory_read", "subject": session.account_id}
    try:
        fields = scope_fields(plan, session.account_id)
        spec = ConnectionSpec(name="AWS named inventory preflight", provider="aws_iam", account_id=session.account_id,
                              regions=plan.get("inventory_regions") or [], max_requests=AWS_INVENTORY_CHECK_MAX_REQUESTS, max_records=AWS_INVENTORY_CHECK_MAX_RECORDS,
                              window_days=AWS_USAGE_WINDOW_DAYS,
                              resource_inventories=[c for c in plan.get("resource_inventories") or [] if c in named],
                              service_key_values=[c for c in plan.get("service_key_values") or [] if c in named], **fields)
        check = context.before_request or (lambda: None)
        out = Collection(spec, checkpoint=check)

        def clients(service, region):
            return session.client(service, region, operations=INVENTORY_OPERATIONS)


        resource_inventory.collect_resources(out, clients, resource_inventory.operations(spec),
            fingerprint_key=context.settings.fingerprint_key_bytes, now=datetime.now(UTC).isoformat())
        if out.reasons:
            return [{**permission, "status": "MISSING", "detail": "AWS_NAMED_INVENTORY_INCOMPLETE"}]
        return [{**permission, "status": "GRANTED"}]
    except Exception as exc:  # SDK·자격증명 오류는 경계 밖으로 나가면 안 된다
        logger.debug("permission_items: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return [{**permission, "status": "ERROR", "detail": "AWS_NAMED_INVENTORY_CHECK_FAILED"}]
