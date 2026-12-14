"""수집기 실행부가 함께 쓰는 크기 제한 metadata 배치와 작업 보고 요약"""

import json
import re

from cremore.config import (
    METADATA_SOURCE_REPORT_BYTES,
    METADATA_SOURCE_REPORT_LIMIT,
)
from cremore.engine.coverage.coverage_model import MAX_BATCH
from cremore.engine.coverage.coverage_store import CoverageError
from cremore.engine.coverage.metadata_model import MetadataBatch


def safe_error_code(exc):
    """
    예외에서 저장해도 되는 오류 코드만 꺼냄(예외 문구는 남기지 않는다)

    Args:
        exc: 수집 중 난 예외

    Returns:
        str: exc.code(CoverageError는 메시지)가 대문자 코드 형식이면 그 값, 아니면 METADATA_COLLECTION_FAILED

    Examples:
        CoverageError('RUN_NOT_FOUND') -> 'RUN_NOT_FOUND'
        ValueError('token=abc') -> 'METADATA_COLLECTION_FAILED'
    """
    code = getattr(exc, "code", "")
    if isinstance(exc, CoverageError):
        code = str(exc)
    return code if isinstance(code, str) and re.fullmatch(r"[A-Z][A-Z0-9_]{0,95}", code) else "METADATA_COLLECTION_FAILED"


def batches_for(records, index):
    """
    레코드를 저장 배치로 나눔

    트랜잭션을 열기 전에 항목 수 한도(MAX_BATCH)와 바이트 예산(JSON 약 2MB)을 함께 지킨다.

    Args:
        records: 저장할 metadata 레코드
        index: 첫 배치 번호

    Returns:
        Iterator[MetadataBatch]: 번호가 이어지는 배치
    """
    pending, size = [], 100
    for record in records:
        count = len(record.model_dump_json().encode()) + 1
        if pending and (len(pending) == MAX_BATCH or size + count > 1_999_900):
            yield MetadataBatch(index=index, items=pending)
            index += 1
            pending, size = [], 100
        pending.append(record)
        size += count
    if pending:
        yield MetadataBatch(index=index, items=pending)


def source_summary(store, rid):
    """
    실행의 작업 보고(operation_report)를 (operation, scope, resource_id)마다 마지막 것만 모아 요약

    Args:
        store: MetadataStore
        rid: metadata 실행 ID

    Returns:
        dict: source_reports(최대 1,000행·256,000바이트), source_reports_total, source_reports_truncated
    """
    latest = {}
    for record in store.iter_records(rid):
        if record["record_type"] == "operation_report":
            key = (record["provenance"]["operation"], str(record["scope"]), record["provenance"]["resource_id"])
            latest[key] = {"operation": key[0], "scope": record["scope"], "resource_id": key[2],
                           "status": record["status"], "reasons": record["reasons"],
                           "received_records": record["received_records"], "saved_records": record["saved_records"]}
    shown, size = [], 0
    for key in sorted(latest):
        row = latest[key]
        size += len(json.dumps(row).encode())
        if len(shown) >= METADATA_SOURCE_REPORT_LIMIT or size > METADATA_SOURCE_REPORT_BYTES:
            break
        shown.append(row)
    return {"source_reports": shown, "source_reports_total": len(latest), "source_reports_truncated": len(shown) < len(latest)}
