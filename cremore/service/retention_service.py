"""
SIEM 발신 대기열·CloudTrail 색인·수집 기록의 보존 기간 정리

1. prune: 시간 슬롯을 잡은 제어 작업자만 정리한다. CloudTrail의 90일 이전 색인, 지금 쓰지 않는 epoch의 7일 지난 색인,
   전달이 끝난 SIEM 이벤트를 각 보존 정책으로 정리한다.
2. prune_metadata: 시간 슬롯을 잡은 수집 쪽 작업자가 지운 연결의 수집 기록(metadata-purge:* 표식)과 보존 기간
   (CREMORE_METADATA_RETENTION_DAYS)이 지난 수집 기록을 지운다. 수집 연결마다 지운 행과 감사 한 줄을 한 트랜잭션에 쓴다.

heartbeat·시험 이벤트는 몇 분 동안만 의미가 있으므로 전달 뒤 일주일이면 지운다. 탐지·연결 이벤트는
SIEM_EVENT_RETENTION_DAYS가 달리 정하기 전까지(기본 0: 계속 보관) 남긴다. 새 목적지 ID는 남아 있는 것을 다시 보내기
때문이다. 발견·노출·감사 기록은 수집 기록 정리가 지우지 않는다.
"""

from __future__ import annotations

import datetime as _dt
import logging
import uuid

from cremore.config import AWS_CLOUDTRAIL_RETENTION_DAYS, AWS_CLOUDTRAIL_STALE_EPOCH_DAYS
from cremore.config import RETENTION_ACTIVE_WITHIN as ACTIVE_WITHIN
from cremore.config import RETENTION_INTERVAL_SECONDS as INTERVAL_SECONDS
from cremore.config import RETENTION_SHORT_LIVED_FOR as SHORT_LIVED_FOR
from cremore.engine.coverage.cloudtrail_store import CloudTrailStore
from cremore.engine.coverage.coverage_store import CoverageStore
from cremore.engine.coverage.metadata_store import MetadataStore
from cremore.engine.model.domain_model import FindingEvent
from cremore.engine.onboarding.connection_store import ProviderConnectionStore
from cremore.engine.siem.outbox_store import SiemOutbox
from cremore.engine.store.transaction import bind_repository
from cremore.service.health_service import utc
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

SLOT_KEY = "operations:siem-retention"
SHORT_LIVED = ("platform.heartbeat", "siem.test")
METADATA_SLOT_KEY = "operations:metadata-retention"
# 연결 지우기(onboarding_service.delete)가 하위 수집 연결마다 쓰는 표식: metadata-purge:<수집 연결 ID>
PURGE_PREFIX = "metadata-purge:"
METADATA_ACTOR = "metadata-retention"


def prune(repo, settings, *, now=None, actor: str = "worker") -> int | None:
    """
    한 시간에 복제본 하나가 정리한다

    Args:
        repo: Repository
        settings: cremore.config.Settings (SIEM_EVENT_RETENTION_DAYS)
        now: 지금 시각 (없으면 지금)
        actor: 슬롯을 잡는 주체

    Returns:
        int | None: 지운 이벤트 수, 이번 시간을 다른 복제본이 가졌으면 None
    """
    now = utc(now) or _dt.datetime.now(_dt.UTC)
    if not repo.claim_slot(SLOT_KEY, int(now.timestamp()) // INTERVAL_SECONDS, actor):
        return None
    store = CloudTrailStore(repo)
    store.prune_items(now - _dt.timedelta(days=AWS_CLOUDTRAIL_RETENTION_DAYS))
    store.prune_stale_epochs(now - _dt.timedelta(days=AWS_CLOUDTRAIL_STALE_EPOCH_DAYS))
    days = settings.siem_event_retention_days
    return SiemOutbox(repo).prune(before=now - _dt.timedelta(days=days) if days else None,
                                  short_lived_before=now - SHORT_LIVED_FOR, short_lived_types=SHORT_LIVED,
                                  active_since=now - ACTIVE_WITHIN)


def _purge_runs(repo, store, cid, *, before, keep=(), reason) -> int:
    """
    수집 연결 하나의 끝난 실행·레코드를 지우고, 지운 실행이 있으면 같은 트랜잭션에 감사 한 줄(METADATA_RECORDS_PURGED)을 쓴다.
    감사 쓰기가 실패하면 지운 행도 함께 되돌아간다
    """
    with store.transaction() as conn:
        runs = store.prune_runs(cid, before=before, keep=keep, conn=conn)
        if runs:
            repo.audit_store().append(conn, FindingEvent(
                target_type="coverage_connection", target_id=uuid.UUID(str(cid)), actor=METADATA_ACTOR,
                event_type="METADATA_RECORDS_PURGED", note=f"reason={reason} runs={runs}"))
    return runs


def prune_metadata(repo, settings, *, now=None) -> int | None:
    """
    한 시간에 복제본 하나가 수집 기록을 정리한다

    1. metadata-purge:<수집 연결 ID> 표식마다: 그 수집 연결이 꺼져 있고 어느 SaaS·클라우드 연결에도 이어져 있지 않으면 끝난 실행을
       모두 지운다(reason=connection_deleted). 다시 이어졌거나 켜졌거나 사라졌으면 지우지 않는다. 끝나지 않은 실행이 남지 않았을
       때만 커밋 뒤 따로 관측한 표식을 지운다(남으면 다음 슬롯에 다시 본다). 소유권 쓰기와 같은 수집 연결 행을 잠가
       그 안에서 켜짐·소유 관계를 다시 읽고, 그 뒤 같은 키에 들어온 새 요청 표식은 남긴다
    2. 나머지 수집 연결마다 보존 기간(metadata_retention_days)보다 먼저 끝난 실행을 지운다(reason=retention). 가장 최근의 완료
       실행은 늘 남긴다

    Args:
        repo: Repository
        settings: cremore.config.Settings (metadata_retention_days)
        now: 지금 시각 (없으면 지금)

    Returns:
        int | None: 지운 실행 수, 이번 시간을 다른 복제본이 가졌으면 None
    """
    now = utc(now) or _dt.datetime.now(_dt.UTC)
    if not repo.claim_slot(METADATA_SLOT_KEY, int(now.timestamp()) // INTERVAL_SECONDS, "worker"):
        return None
    store = MetadataStore(repo)
    rows = {str(row["id"]): row for row in store.list_connections()}
    marked = {row["key"][len(PURGE_PREFIX):]: row for row in repo.list_settings(PURGE_PREFIX)}
    pruned = 0
    for cid in sorted(marked):
        try:
            try:
                connection_id = uuid.UUID(cid)
            except ValueError:
                repo.delete_setting_if_unchanged(marked[cid])
                continue
            with store.transaction() as conn:
                bound = bind_repository(repo, conn)
                row = store.get_row(conn, "connections", connection_id, lock=True)
                owners = ProviderConnectionStore(bound)
                linked = row is not None and any(owners.parent_of(kind, cid) for kind in ("metadata", "coverage"))
                deleted = 0
                pending = False
                if row is not None and not row["enabled"] and not linked:
                    deleted = _purge_runs(repo, MetadataStore(bound), cid, before=now, reason="connection_deleted")
                    # schema 1·2 모두 확인한다. MetadataStore.connection_runs는 schema 2만 받는다.
                    pending = bool(CoverageStore(bound).connection_runs(cid, limit=1))
            pruned += deleted
            if not pending:
                repo.delete_setting_if_unchanged(marked[cid])
        except Exception as exc:  # 이 수집 연결은 다음 슬롯에 처음부터 다시 한다
            logger.warning("collection record purge failed: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
    before = now - _dt.timedelta(days=settings.metadata_retention_days)
    for cid in sorted(set(rows) - marked.keys()):
        try:
            latest = store.latest_success(cid)
            pruned += _purge_runs(repo, store, cid, before=before, keep={latest["id"]} if latest else (),
                                  reason="retention")
        except Exception as exc:  # 이 수집 연결은 다음 슬롯에 다시 한다
            logger.warning("collection record retention failed: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
    return pruned
