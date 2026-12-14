"""
인벤토리 연결의 최근 수집 작업(AWS 계정의 수집 일정은 engine/aws/inventory_schedule_store)

1. 연결의 최근 작업(connection_job): worker 복제본 전체의 대기열에서 연결 ID로 찾음
"""

from __future__ import annotations

from cremore.engine.coverage import JOB_KIND
from cremore.engine.coverage.collection_schedule_engine import connection_job as collection_job


def connection_job(repo, cid, *, active=False):
    """
    연결의 가장 최근 인벤토리 작업

    worker 복제본 전체의 대기열(CANCELLING 작업 포함)에서 연결 ID로 바로 찾는다.

    Args:
        repo: 저장소
        cid: coverage 연결 ID
        active: True면 QUEUED·RUNNING·CANCELLING 작업만 찾음

    Returns:
        ScanJob | None: 가장 최근 작업, 없으면 None
    """
    return collection_job(repo, cid, active=active, job_kind=JOB_KIND)
