"""수집 일정 시계: 연결의 마지막 작업과 다음 수집 시각

1. 연결별 작업을 조회해 진행 중인 수집과 마지막 수집을 구분한다.
2. 마지막 수집이 끝난 뒤 주기를 기다린다. 오래 걸린 수집도 곧바로 반복하지 않는다.
3. 작업이 없는 설치는 수집 표지를 따르고, 작업·표지가 모두 없으면 즉시 시작한다.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select

from cremore.engine.coverage import JOB_KIND, METADATA_JOB_KIND
from cremore.engine.store.schema import scan_jobs, scan_tasks
from cremore.utils.database import Database
from cremore.utils.time_format import utc


def _connection_job_query(cid, active, job_kind):
    """연결의 가장 최근 metadata 작업 조회문(active면 QUEUED·RUNNING·CANCELLING 작업만)"""
    query = select(scan_jobs.c.id).where(
        scan_jobs.c.kind == job_kind,
        scan_jobs.c.payload["coverage_connection_id"].as_string() == str(cid))
    if active:
        query = query.where(scan_jobs.c.status.in_(("QUEUED", "RUNNING", "CANCELLING")))
    return query.order_by(scan_jobs.c.created_at.desc()).limit(1)


def connection_job(repo, cid, *, active=False, job_kind=METADATA_JOB_KIND):
    """
    연결의 가장 최근 metadata 수집 작업

    설치 전체 작업 목록을 일부만 읽어 거르지 않고 연결 ID로 바로 찾는다(목록이 잘려 작업을 놓치지 않게).

    Args:
        repo: 저장소
        cid: coverage 연결 ID
        active: True면 QUEUED·RUNNING·CANCELLING 작업만 찾음
        job_kind: 같은 연결을 읽는 수집 작업 종류

    Returns:
        ScanJob | None: 가장 최근 작업, 없으면 None
    """
    with repo.engine.connect() as conn:
        jid = Database.scalar(conn, _connection_job_query(cid, active, job_kind))
    return repo.get_job(jid) if jid else None


def next_collection_at(repo, receipt_key, latest, minutes, *, revision=None, now=None):
    """
    연결의 다음 수집 가능 시각(공통 일정 시계)

    마지막 작업의 종료 시각과 수집 표지(setting)의 queued_at 중 늦은 쪽에 주기를 더한다.
    성공·실패·취소 모두 종료 뒤 주기를 기다린다. 종료 시각이 없는 과거 작업은 생성 시각을 쓴다.
    호출자는 진행 중인 작업을 먼저 확인한다. 아직 끝나지 않은 작업의 다음 시각은 확정하지 않는다.
    연결 판(revision)이 바뀐 뒤에는 그 전 판의 작업·표지를 세지 않는다: 바뀐 범위는 아직 한 번도 읽지 않았으므로 곧바로 차례다.
    계획을 바꾼 뒤 늦게 돈 이전 판 작업이 CONNECTION_REVISION_CONFLICT로 끝나면, 바뀐 범위가 주기 하나(기본 하루)를 통째로
    기다렸다. revision=None이면 비교하지 않는다.

    Args:
        repo: 저장소
        receipt_key: 수집 표지 setting 키 (예: 'metadata-schedule:<연결 ID>')
        latest: 연결의 가장 최근 작업 (없으면 None)
        minutes: 수집 주기(분)
        revision: 지금 연결 판 — 이 판의 작업·표지만 셈, None이면 비교하지 않음
        now: 기준 시각 (없으면 현재 UTC)

    Returns:
        datetime: 다음 수집 가능 시각, 작업·표지가 모두 없으면 now
    """
    receipt = (repo.get_setting(receipt_key) or {}).get("value", {})
    queued = (utc(datetime.fromisoformat(receipt["queued_at"]))
              if receipt.get("queued_at") and (revision is None or receipt.get("revision") == revision) else None)
    if latest and revision is not None and (latest.payload or {}).get("coverage_revision") not in (None, revision):
        latest = None
    ended = utc(latest.finished_at or latest.created_at) if latest else None
    times = [at for at in (ended, queued) if at]
    return max(times) + timedelta(minutes=minutes) if times else utc(now or datetime.now(UTC))


def deferred_collections(repo, now) -> dict[str, datetime]:
    """
    사용량 제한으로 미룬 수집 작업의 다음 시도 시각(진행 중인 작업의 대기열로 돌아간 task — 오류 코드에 RATE_LIMIT)

    Args:
        repo: 저장소
        now: 기준 시각 (이보다 늦게 다시 시도하는 것만)

    Returns:
        dict: {수집 연결 ID 글: 다시 시도하는 시각}
    """
    cid = scan_jobs.c.payload["coverage_connection_id"].as_string()
    query = (select(cid, func.max(scan_tasks.c.available_at)).join(scan_tasks, scan_tasks.c.run_id == scan_jobs.c.id)
             .where(scan_jobs.c.kind.in_((JOB_KIND, METADATA_JOB_KIND)), scan_jobs.c.status.in_(("QUEUED", "RUNNING")),
                    scan_tasks.c.status == "QUEUED", scan_tasks.c.available_at > now, scan_tasks.c.error.like("%RATE_LIMIT%"))
             .group_by(cid))
    with repo.engine.connect() as conn:
        return {key: utc(at) for key, at in Database.execute(conn, query) if key}
