"""
오래 남는 루트 checkpoint, 요청 속도 조절, 크기 제한·가림 처리한 콘텐츠 탐지 캐시

상태가 없으면 검사한다는 뜻이지 깨끗하다는 뜻이 아니다. 캐시 행은 이 탐지 정책이 읽은 정확한 revision 하나에서
찾은 것만 말한다. S3 행은 깨끗한 행도 GET이 관측한 revision(ETag·크기·last-modified)을 담으므로, 적중은 바로 그
revision을 이 digest로 읽었다는 뜻이다. 다른 revision·digest는 빗나가 다시 읽으며, 빗나감은 아무것도 입증하지 않는다.
객체·digest마다 한 행이 최신 revision을 갖고, 새 revision은 그 행을 제자리에서 바꾼다. table은 앱의 schema·초기화
잠금을 함께 쓰며 따로 DB를 두지 않는다.
"""

from __future__ import annotations

import hashlib
import json
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta

from sqlalchemy import (
    Float,
    Integer,
    bindparam,
    delete,
    select,
    text,
)
from sqlalchemy.dialects.postgresql import insert as pg_insert

from cremore.config import (
    COLLECTOR_MAX_COOLDOWN_SECONDS,
    SCAN_CACHE_MAX_ENTRIES,
    SCAN_CACHE_PRUNE_BATCH,
    SCAN_CACHE_RETENTION_DAYS,
    SCAN_REQUEST_MAX_INTERVAL_SECONDS,
    SCAN_STORE_LOOKUP_BATCH_SIZE,
)
from cremore.engine.detection.coordinate_engine import display
from cremore.engine.store.schema import scan_detection_cache, scan_request_pacing, scan_root_states
from cremore.engine.store.source_coordinate_store import transform
from cremore.utils.database import Database

SELECT_ROOT_STATE_QUERY = select(scan_root_states.c.connection_id, scan_root_states.c.state).where(scan_root_states.c.id == bindparam("root_id"))
INSERT_PACING_QUERY = pg_insert(scan_request_pacing).on_conflict_do_nothing(index_elements=[scan_request_pacing.c.id])
SELECT_PACING_FOR_UPDATE_QUERY = select(scan_request_pacing.c.next_at).where(
    scan_request_pacing.c.id == bindparam("key")).with_for_update()
UPDATE_PACING_QUERY = scan_request_pacing.update().where(scan_request_pacing.c.id == bindparam("key")).values(
    next_at=bindparam("next_at", type_=Float))
SELECT_ROOT_STATES_QUERY = select(scan_root_states.c.id, scan_root_states.c.connection_id, scan_root_states.c.state).where(
    scan_root_states.c.id.in_(bindparam("ids", expanding=True)))
_UPSERT_ROOT_STATE = pg_insert(scan_root_states)
UPSERT_ROOT_STATE_QUERY = _UPSERT_ROOT_STATE.on_conflict_do_update(
    index_elements=[scan_root_states.c.id],
    set_={name: _UPSERT_ROOT_STATE.excluded[name] for name in ("connection_id", "state", "updated_at")})
SELECT_CACHE_ENTRIES_QUERY = select(scan_detection_cache.c.id, scan_detection_cache.c.revision,
                                    scan_detection_cache.c.detections).where(
    scan_detection_cache.c.id.in_(bindparam("ids", expanding=True)))
_UPSERT_CACHE_ENTRY = pg_insert(scan_detection_cache)
UPSERT_CACHE_ENTRY_QUERY = _UPSERT_CACHE_ENTRY.on_conflict_do_update(
    index_elements=[scan_detection_cache.c.id],
    set_={name: _UPSERT_CACHE_ENTRY.excluded[name] for name in (
        "connection_id", "root_id", "subject", "revision", "digest", "detections", "updated_at")})
SELECT_EXPIRED_CACHE_IDS_QUERY = select(scan_detection_cache.c.id).where(
    scan_detection_cache.c.updated_at < bindparam("cutoff")).order_by(scan_detection_cache.c.updated_at).limit(
    bindparam("batch", type_=Integer))
SELECT_SURPLUS_CACHE_IDS_QUERY = select(scan_detection_cache.c.id).order_by(
    scan_detection_cache.c.updated_at.desc(), scan_detection_cache.c.id).offset(
    bindparam("max_entries", type_=Integer)).limit(bindparam("remaining", type_=Integer))
DELETE_CACHE_ENTRIES_QUERY = delete(scan_detection_cache).where(
    scan_detection_cache.c.id.in_(bindparam("ids", expanding=True)))
SELECT_TABLE_ESTIMATE_QUERY = text("SELECT reltuples FROM pg_class WHERE oid = to_regclass(:name)")


def stable_digest(value):
    """
    값의 정규 JSON(키 정렬·공백 없음, 모르는 타입은 str)을 SHA-256 16진수로

    Args:
        value: JSON으로 바꿀 값

    Returns:
        str: 64자 16진수
    """
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode()
    ).hexdigest()


# 행 값: {"v": 2, "detections": [...], "skip": None | "MEDIA_FORMAT" | "UNSUPPORTED_FORMAT",
# "reasons": {추출 이유: 1}, "format": 문서 형식}. reasons는 다시 쓸 때마다 다시 보고하는 결정적 빈틈
# (부분 검사나 건너뛴 검사)을 밝힌다.
CACHE_SKIPS = frozenset({"MEDIA_FORMAT", "UNSUPPORTED_FORMAT"})


def _identity(connection_id, root_id, subject, digest):
    """캐시 행 ID: 연결·루트·대상·탐지 digest의 digest(revision은 키가 아님)"""
    # revision은 키가 아니라 비교 대상이다: 새 revision을 쓰면 행을 바꾸므로 쓸 때마다 DELETE 검사가 필요 없다.
    # 이전에 revision을 키로 썼던 행은 시간이 지나 정리(prune)된다.
    return stable_digest([str(connection_id), root_id, subject, digest])


def _entry(value):
    """v2 이전에 쓴 행은 완전한 텍스트 읽기의 탐지 목록뿐이다(v2 모양으로 바꿈)."""
    if isinstance(value, list):
        return {"v": 2, "detections": value, "skip": None, "reasons": {}, "format": "text"}
    return value


_CACHED_FIELDS = (
    "detector_name",
    "credential_type",
    "fingerprint",
    "provider",
    "identifier_hint",
    "line_number",
    "redacted_line",
    "confidence",
    "decoder_type",
    "material_kind",
    "start_byte", "end_byte", "source_member", "span_kind",
    "extra_safe_data",
)


def _cache_row(connection_id, root_id, subject, revision, digest, detections, skip, reasons, fmt):
    """
    캐시 행 하나의 값(허용한 탐지 필드만). JSON이 128,000바이트를 넘으면 None(캐시하지 않아도 안전하다)

    Raises:
        ValueError: CACHE_SKIP_INVALID(건너뛴 이유가 틀렸거나 탐지가 함께 있음), LIVE_VERIFICATION_NOT_CACHEABLE
    """
    # 호출자는 수동 SanitizedDetection만 넘긴다. 식별자는 직렬화하지 않는다.
    if skip is not None and (skip not in CACHE_SKIPS or detections):
        raise ValueError("CACHE_SKIP_INVALID")
    encoded = []
    for detection in detections:
        value = {key: getattr(detection, key) for key in _CACHED_FIELDS}
        if any(key.startswith("verification_") for key in value["extra_safe_data"]):
            raise ValueError("LIVE_VERIFICATION_NOT_CACHEABLE")
        encoded.append(value)
    # 고정 이유 코드와 형식 라벨만 남긴다. 추출한 텍스트는 절대 넣지 않는다.
    encoded = {"v": 2, "detections": encoded, "skip": skip,
               "reasons": {str(k): int(v) for k, v in (reasons or {}).items()}, "format": str(fmt)[:32]}
    if len(json.dumps(encoded).encode()) > 128_000:
        return None  # 캐시하지 않아도 안전하다. 탐지 결과는 평소대로 저장된다.
    return {"id": _identity(connection_id, root_id, subject, digest), "connection_id": connection_id,
            "root_id": root_id, "subject": display(subject), "revision": display(revision), "digest": digest, "detections": encoded,
            "updated_at": datetime.now(UTC)}


class ScanStore:
    """루트 checkpoint, 요청 속도 조절, 가림 처리한 탐지 캐시 저장소"""

    def __init__(self, repo):
        self.repo = repo
        self.engine = repo.engine

        self.tables = {"pacing": scan_request_pacing, "roots": scan_root_states, "cache": scan_detection_cache}

    @contextmanager
    def _transaction(self):
        with self.engine.begin() as connection:
            yield connection

    def root(self, root_id):
        """
        루트 하나의 checkpoint

        Args:
            root_id: 루트 ID

        Returns:
            dict: 저장된 상태, 없으면 빈 dict(검사가 필요하다는 뜻)
        """
        with self._transaction() as connection:
            row = Database.first(connection, SELECT_ROOT_STATE_QUERY, {"root_id": root_id})
            return transform(connection, row["connection_id"], row["state"], getattr(self.repo, "coordinate_settings", None), opening=True) if row else {}

    def request_delay(self, key, interval, *, cooldown=None):
        """
        요청 하나를 원자적으로 허용하거나 기다릴 시간을 돌려줌(잠금을 쥔 채 잠들지 않는다)

        키는 SaaS·클라우드·토큰의 digest이며 토큰 자체가 아니다. DB 시계를 쓰므로 상한이 worker 호스트 시계와 무관하다.
        cooldown은 요청을 허용하지 않고 대기만 함께 늘린다. 지난 행은 인증 신원마다 아주 작은 행 하나로 남는다.

        Args:
            key: 64자 소문자 16진수 digest
            interval: 요청 사이 최소 간격(초, 0 초과 60 이하)
            cooldown: 지금부터 함께 기다릴 시간(초, 0~3600), 주면 요청을 허용하지 않고 대기만 늘림

        Returns:
            float: 기다릴 초, cooldown 없이 0이면 이번 요청을 허용했다는 뜻
        """
        import math

        if (len(key) != 64 or any(c not in "0123456789abcdef" for c in key)
                or not math.isfinite(interval) or not 0 < interval <= SCAN_REQUEST_MAX_INTERVAL_SECONDS
                or cooldown is not None and (not math.isfinite(cooldown)
                                             or not 0 <= cooldown <= COLLECTOR_MAX_COOLDOWN_SECONDS)):
            raise ValueError("REQUEST_PACING_INVALID")
        with self._transaction() as connection:
            Database.execute(connection, INSERT_PACING_QUERY, {"id": key, "next_at": 0})
            next_at = Database.execute(connection, SELECT_PACING_FOR_UPDATE_QUERY, {"key": key}).scalar_one()
            now = Database.now(connection).timestamp()
            delay = max(0.0, next_at - now)
            if cooldown is not None or not delay:
                next_at = max(next_at, now + cooldown) if cooldown is not None else now + interval
                Database.execute(connection, UPDATE_PACING_QUERY, {"key": key, "next_at": next_at})
            return delay

    def roots(self, root_ids):
        """
        루트 checkpoint 여러 개를 500개씩 묶어 읽음(루트마다 SQL을 따로 보내지 않는다)

        Args:
            root_ids: 루트 ID

        Returns:
            dict: {루트 ID: 상태}, 상태가 없는 루트는 빠짐
        """
        identities = list(dict.fromkeys(root_ids))
        with self._transaction() as connection:
            states = {}
            for offset in range(0, len(identities), SCAN_STORE_LOOKUP_BATCH_SIZE):
                rows = Database.execute(
                    connection, SELECT_ROOT_STATES_QUERY, {"ids": identities[offset : offset + SCAN_STORE_LOOKUP_BATCH_SIZE]}
                )
                states.update({identity: transform(connection, cid, state, getattr(self.repo, "coordinate_settings", None), opening=True)
                               for identity, cid, state in rows})
            return states

    def save_root(self, root_id, connection_id, state):
        """
        루트 checkpoint 저장(JSON 2,000,000자 이하)

        Args:
            root_id: 루트 ID
            connection_id: 연결 ID
            state: 루트 상태
        """
        # 루트 상태에는 실패한 키가 들어갈 수 있지만 내려받은 바이트나 토큰은 절대 넣지 않는다.
        if len(json.dumps(state, default=str)) > 2_000_000:
            raise ValueError("ROOT_STATE_LIMIT")
        with self._transaction() as connection:
            Database.execute(
                connection,
                UPSERT_ROOT_STATE_QUERY,
                {
                    "id": root_id,
                    "connection_id": connection_id,
                    "state": transform(connection, connection_id, state, getattr(self.repo, "coordinate_settings", None)),
                    "updated_at": datetime.now(UTC),
                },
            )

    def cached(self, connection_id, root_id, subject, revision, digest):
        """
        객체 revision 하나의 캐시 항목

        Args:
            connection_id: 연결 ID
            root_id: 루트 ID
            subject: 객체 (예: 파일 경로)
            revision: 읽은 revision
            digest: 탐지 정책 digest

        Returns:
            dict | None: 캐시 항목(v2 모양), 빗나가면 None
        """
        return self.cached_many(connection_id, [(root_id, subject, revision)], digest).get(
            (root_id, subject, revision))

    def cached_many(self, connection_id, keys, digest):
        """
        (root_id, subject, revision) 키를 한꺼번에 찾음(행은 자기 revision에만 답한다)

        Args:
            connection_id: 연결 ID
            keys: (root_id, subject, revision) 목록
            digest: 탐지 정책 digest

        Returns:
            dict: {키: 캐시 항목}, 빗나간 키는 빠짐
        """
        wanted = {}
        for root_id, subject, revision in keys:
            wanted.setdefault(_identity(connection_id, root_id, subject, digest), []).append((root_id, subject, revision))
        with self._transaction() as connection:
            ids, rows = list(wanted), []
            for offset in range(0, len(ids), SCAN_STORE_LOOKUP_BATCH_SIZE):
                rows += Database.execute(connection, SELECT_CACHE_ENTRIES_QUERY,
                                         {"ids": ids[offset : offset + SCAN_STORE_LOOKUP_BATCH_SIZE]}).all()
        return {key: _entry(value) for identity, revision, value in rows for key in wanted[identity]
                if display(key[2]) == revision}

    def cache(self, connection_id, root_id, subject, revision, digest, detections, *,
              skip=None, reasons=None, fmt="text"):
        """
        객체 revision 하나의 탐지 결과를 캐시에 저장

        허용한 탐지 필드만 남긴다. 검증 결과(verification_*)는 캐시하지 않고(LIVE_VERIFICATION_NOT_CACHEABLE),
        JSON이 128,000바이트를 넘으면 저장하지 않는다(캐시하지 않아도 안전하다).

        Args:
            connection_id: 연결 ID
            root_id: 루트 ID
            subject: 객체
            revision: 읽은 revision
            digest: 탐지 정책 digest
            detections: 가림 처리한 탐지 결과 (SanitizedDetection)
            skip: 건너뛴 이유 (CACHE_SKIPS 중 하나, 그때 detections는 비어야 함)
            reasons: 추출 이유 코드별 횟수
            fmt: 문서 형식 라벨
        """
        row = _cache_row(connection_id, root_id, subject, revision, digest, detections, skip, reasons, fmt)
        if row is not None:
            with self._transaction() as connection:
                Database.execute(connection, UPSERT_CACHE_ENTRY_QUERY, row)

    def cache_many(self, connection_id, entries, digest):
        """
        객체 여러 개의 탐지 결과를 문장 하나로 캐시에 저장(호출자의 트랜잭션 하나 안에서 cache를 차례로 부른 것과 같다)

        행 검사는 cache와 같다: 고칠 수 없는 행(CACHE_SKIP_INVALID·LIVE_VERIFICATION_NOT_CACHEABLE)이 하나라도 있으면
        아무것도 쓰지 않고 그 오류를 올린다(트랜잭션 하나라 차례로 쓰다 멈춘 것과 남는 것이 같다). 같은 행(연결·루트·
        대상·digest)이 여러 번 나오면 마지막 것만 쓴다(차례로 쓰면 마지막이 남는다).

        Args:
            connection_id: 연결 ID
            entries: (루트 ID, 대상, revision, 탐지 결과, 건너뛴 이유, 추출 이유, 형식 라벨) 목록, 목록 순서대로
            digest: 탐지 정책 digest
        """
        rows = {}
        for root_id, subject, revision, detections, skip, reasons, fmt in entries:
            row = _cache_row(connection_id, root_id, subject, revision, digest, detections, skip, reasons, fmt)
            if row is not None:
                rows.pop(row["id"], None)  # 마지막 쓰기를 마지막 자리에
                rows[row["id"]] = row
        if rows:
            with self._transaction() as connection:
                Database.execute(connection, UPSERT_CACHE_ENTRY_QUERY, list(rows.values()))

    def prune_cache(self, *, max_entries=SCAN_CACHE_MAX_ENTRIES, days=SCAN_CACHE_RETENTION_DAYS, batch=SCAN_CACHE_PRUNE_BATCH):
        """
        버려도 되는 가림 처리 결과의 크기 제한 정리(원천 근거는 건드리지 않는다)

        행 수 상한은 내보낼 목표이지 엄격한 바이트 할당량이 아니다. 정리 사이에 돌아가는 worker가 잠시 넘길 수 있다.
        캐시가 빗나가면 승인된 원천을 다시 읽으며, 그것을 깨끗한 결과로 해석할 수 없다.

        Args:
            max_entries: 남길 최대 행 수
            days: 이보다 오래된 행을 지움
            batch: 한 번에 지울 최대 행 수

        Returns:
            int: 지운 행 수
        """
        with self._transaction() as connection:
            table = self.tables["cache"]
            cutoff = datetime.now(UTC) - timedelta(days=days)
            old = list(
                Database.execute(
                    connection, SELECT_EXPIRED_CACHE_IDS_QUERY, {"cutoff": cutoff, "batch": batch}
                ).scalars()
            )
            # max_entries개를 건너뛰려면 그만큼 읽어야 하므로 table이 그보다 클 수 있을 때만 한다.
            if len(old) < batch and self._may_exceed(connection, table, max_entries):
                old += list(
                    Database.execute(
                        connection,
                        SELECT_SURPLUS_CACHE_IDS_QUERY,
                        {"max_entries": max_entries, "remaining": batch - len(old)},
                    ).scalars()
                )
            if old:
                Database.execute(connection, DELETE_CACHE_ENTRIES_QUERY, {"ids": old})
            return len(set(old))

    @staticmethod
    def _may_exceed(connection, table, bound):
        """PostgreSQL planner 추정으로 bound를 넘을 수 있는지(추정이 아직 없으면 넘을 수 있다고 보고, 오래된 추정을 위해 10% 여유)"""
        estimate = Database.scalar(connection, SELECT_TABLE_ESTIMATE_QUERY, {"name": table.name})
        return estimate is None or estimate < 0 or estimate > bound * 0.9
