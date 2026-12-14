"""
메타데이터만 읽는 AWS(S3 버킷) 리소스 목록

범위 선택 화면에 버킷 목록을 준다. 목록 한도(CATALOG_MAX_LISTED)를 넘거나 쪽 cursor가 반복되면 PARTIAL이며,
HeadBucket 실패는 없음이 아니라 보이지 않음(DENIED)으로 남긴다.
"""
from __future__ import annotations

import logging

from cremore.config import (
    AWS_S3_BUCKET_PAGE_SIZE,
)
from cremore.config import CATALOG_MAX_LISTED as MAX_LISTED
from cremore.engine.aws.server_scan_sync import is_output_bucket
from cremore.engine.collector.collector_base_engine import (
    CollectorError,
    RequestBudget,
)
from cremore.engine.scanning.resource_model import resource
from cremore.utils.failure import error_code
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)


def _bucket(kind, cid, name: str, account_id: str, now, *, partition: str = "aws",
            visible: bool = True, reason: str | None = None, **extra) -> dict:
    """버킷 하나의 범위 목록 항목"""
    return resource(kind, cid, "S3_BUCKET", name, name, f"arn:{partition}:s3:::{name}", "aws", now=now,
                    account_id=account_id or None, list_visibility="VISIBLE" if visible else "DENIED",
                    reason_code=reason, **extra)


def _head(client, name: str, budget: RequestBudget) -> tuple[bool, str | None]:
    """HeadBucket으로 버킷이 보이는지와 실패 사유"""
    budget.consume()
    try:
        client.head_bucket(Bucket=name)
        return True, None
    except Exception as exc:  # SaaS·클라우드 실패는 보이지 않음과 안전한 사유로 남기며, 없다고 확정하지 않는다
        logger.debug("_head: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return False, "INSUFFICIENT_PERMISSION" if error_code(exc) in ("403", "AccessDenied", "Forbidden") else error_code(exc)


def catalog_resources(payload, kind, cid, client, now, budget: RequestBudget, *, partition: str = "aws") -> tuple[list[dict], str]:
    """연결이나 원본의 S3 버킷 목록과 완전성

    reference가 있으면 그 버킷 하나, 원본(kind 'source')이면 그 원본의 버킷 하나, 아니면 ListBuckets로 전체를 읽는다.

    Args:
        payload: 연결 또는 원본의 인증·범위 정보와 선택적 reference.
        kind: 목록이 속할 연결 종류(예: source).
        cid: 목록이 속할 연결 식별자.
        client: 목록 요청에 사용할 읽기 클라이언트.
        now: 리소스 관측에 기록할 현재 시각.
        budget: SaaS·클라우드 호출마다 차감할 요청 예산.
        partition: 리소스 ARN에 사용할 AWS 파티션.

    Returns:
        tuple[list[dict], str]: 버킷 리소스 목록과 COMPLETE 또는 PARTIAL. 접근 거절은 DENIED 리소스로 남긴다.
    """
    if partition not in ("aws", "aws-cn", "aws-us-gov", "aws-eusc"):
        raise CollectorError("AWS_PARTITION_UNAVAILABLE")
    account = str(payload.get("account_id") or "")
    reference = payload.get("reference")
    if reference:
        if kind == "source" and reference != payload.get("bucket"):
            return [_bucket(kind, cid, reference, account, now, partition=partition,
                            visible=False, reason="OUT_OF_CONNECTION_SCOPE")], "PARTIAL"
        visible, reason = _head(client, reference, budget)
        return [_bucket(kind, cid, reference, account, now, partition=partition, visible=visible, reason=reason)], "PARTIAL"
    if kind == "source":
        name = payload.get("bucket", "")
        visible, reason = _head(client, name, budget)
        return [_bucket(kind, cid, name, account, now, partition=partition, visible=visible, reason=reason)], "COMPLETE"
    out, cursor, seen = [], None, set()
    while len(out) < MAX_LISTED:
        budget.consume()
        kwargs = {"MaxBuckets": AWS_S3_BUCKET_PAGE_SIZE}
        if cursor:
            kwargs["ContinuationToken"] = cursor
        try:
            listed = client.list_buckets(**kwargs)
        except Exception as exc:
            logger.warning("catalog_resources: operation could not complete", exc_info=True, extra=STACK_ONLY)
            raise CollectorError("S3_LIST_FAILED", error_code(exc)) from exc
        if not isinstance(listed, dict) or not isinstance(listed.get("Buckets", []), list):
            raise CollectorError("S3_LIST_FAILED", "invalid listing response")
        for b in listed.get("Buckets", []):
            name = b.get("Name")
            # CreMore가 만든 서버 검사 출력 버킷은 검사 대상이 아니다(잠깐 머무는 암호문뿐이고 다른 주체의 읽기는 막혀 있다)
            if name and not is_output_bucket(name, account):
                created = b.get("CreationDate")
                out.append(_bucket(kind, cid, name, account, now, partition=partition,
                                   region=b.get("BucketRegion") or None,
                                   last_edited_at=created.isoformat() if hasattr(created, "isoformat") else None))
            if len(out) > MAX_LISTED:
                return out[:MAX_LISTED], "PARTIAL"
        cursor = listed.get("ContinuationToken")
        if not cursor:
            return out, "COMPLETE"
        if cursor in seen:
            return out, "PARTIAL"
        seen.add(cursor)
    return out, "PARTIAL"
