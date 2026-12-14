"""CloudTrail 이력을 승인 범위별 색인에 한 번만 저장한다.

1. 연결 판·접근 승인·수집 계약으로 epoch를 고정하고 진행 상태를 만든다.
2. 연결 → 상태 순서로 잠근 뒤 version을 비교해 한 페이지와 다음 위치를 함께 저장한다.
3. 같은 이벤트는 재사용하고, 내용이 다른 재전송은 기존 근거를 남긴 채 충돌 사유로 보고한다.
4. 현재 epoch의 기간별 관측을 제한 조회하며, 보존 기간 삭제는 control DB 역할만 수행한다.
"""

from __future__ import annotations

import copy
import hashlib
import threading
import time
from datetime import UTC, datetime

from sqlalchemy import (
    JSON,
    DateTime,
    Integer,
    Text,
    and_,
    bindparam,
    cast,
    delete,
    func,
    insert,
    literal_column,
    or_,
    select,
    true,
    update,
)
from sqlalchemy.dialects.postgresql import ARRAY, aggregate_order_by

from cremore.config import CLOUDTRAIL_VIEW_CACHE_MAX_ITEMS, CLOUDTRAIL_VIEW_CACHE_SECONDS
from cremore.engine.coverage.coverage_error import CoverageError
from cremore.engine.coverage.coverage_model import (
    MAX_BATCH,
    ConnectionSpec,
    Contract,
    Observation,
    digest,
    in_scope,
)
from cremore.engine.model.task_state_engine import safe_task_state
from cremore.engine.store.schema import (
    cloudtrail_observations,
    cloudtrail_states,
    coverage_connections,
)
from cremore.engine.store.transaction import atomic
from cremore.utils.database import Database

# read_view의 건수·본문 캐시: (연결, 조회 종류) -> (열쇠, 시각, 결과). 열쇠는 epoch·저장한 관측 수·기간·조회 값이다.
# 관측은 commit_page가 새로 넣을 때만 state.observations를 올린다. 상태 version은 이미 있는 이벤트만 다시 읽은
# 페이지(하루 한 번의 90일 대조)에도 오르므로 열쇠로 쓰지 않는다. 행을 지우는 보존 기간 삭제(prune_items)는
# CLOUDTRAIL_VIEW_CACHE_SECONDS 뒤에 반영된다
_VIEW_CACHE: dict = {}
_VIEW_CACHE_LOCK = threading.Lock()

SELECT_OWNER_QUERY = select(coverage_connections).where(coverage_connections.c.id == bindparam("cid"))
LOCK_OWNER_QUERY = SELECT_OWNER_QUERY.with_for_update()
SELECT_STATE_QUERY = select(cloudtrail_states).where(cloudtrail_states.c.connection_id == bindparam("cid"))
LOCK_STATE_QUERY = SELECT_STATE_QUERY.with_for_update()
INSERT_STATE_QUERY = insert(cloudtrail_states).returning(cloudtrail_states)
UPDATE_STATE_QUERY = (update(cloudtrail_states).where(
    cloudtrail_states.c.connection_id == bindparam("target_cid"),
    cloudtrail_states.c.epoch == bindparam("expected_epoch"),
    cloudtrail_states.c.version == bindparam("expected_version"))
    .values(**{key: bindparam("new_" + key) for key in (
        "epoch", "revision", "access_pin", "contract", "version", "state", "updated_at")})
    .returning(cloudtrail_states))
SELECT_EVENT_DIGESTS_QUERY = select(cloudtrail_observations.c.event_key, cloudtrail_observations.c.digest).where(
    cloudtrail_observations.c.connection_id == bindparam("cid"),
    cloudtrail_observations.c.epoch == bindparam("epoch"),
    cloudtrail_observations.c.event_key.in_(bindparam("event_keys", expanding=True)))
INSERT_OBSERVATIONS_QUERY = insert(cloudtrail_observations)
COUNT_EPOCH_ITEMS_QUERY = select(func.count()).select_from(cloudtrail_observations).where(
    cloudtrail_observations.c.connection_id == bindparam("cid"), cloudtrail_observations.c.epoch == bindparam("epoch"))
_CURRENT_OBSERVATIONS = (cloudtrail_observations.join(cloudtrail_states, and_(
    cloudtrail_observations.c.connection_id == cloudtrail_states.c.connection_id,
    cloudtrail_observations.c.epoch == cloudtrail_states.c.epoch))
    .join(coverage_connections, cloudtrail_states.c.connection_id == coverage_connections.c.id))
_CURRENT_WINDOW = (
    cloudtrail_observations.c.connection_id == bindparam("cid"),
    cloudtrail_observations.c.epoch == bindparam("epoch"),
    cloudtrail_observations.c.event_time >= bindparam("start"),
    cloudtrail_observations.c.event_time <= bindparam("end"),
    coverage_connections.c.enabled.is_(True),
    coverage_connections.c.revision == cloudtrail_states.c.revision,
)
COUNT_ITEMS_QUERY = select(func.count()).select_from(_CURRENT_OBSERVATIONS).where(*_CURRENT_WINDOW)
PRUNE_ITEMS_QUERY = delete(cloudtrail_observations).where(cloudtrail_observations.c.event_time < bindparam("before"))
# 지금 epoch가 아닌 관측: (연결, epoch) 기본키 색인에서 지금 epoch의 앞·뒤 범위만 읽어 지금 epoch 행은 건드리지 않는다
SELECT_STATE_EPOCHS_QUERY = select(cloudtrail_states.c.connection_id, cloudtrail_states.c.epoch)
PRUNE_STALE_EPOCH_QUERY = delete(cloudtrail_observations).where(
    cloudtrail_observations.c.connection_id == bindparam("cid"),
    or_(cloudtrail_observations.c.epoch < bindparam("epoch"), cloudtrail_observations.c.epoch > bindparam("epoch")),
    cloudtrail_observations.c.first_seen_at < bindparam("before"))

# 상태·현재 연결을 먼저 읽고 그 epoch·기간을 바인딩 값으로 넘겨 관측을 읽는다. 기간을 같은 SQL의
# CTE에서 꺼내면 플래너가 행 수를 모른 채 기간 전체를 디스크에서 정렬했다.
# read_view의 문장들은 REPEATABLE READ 트랜잭션 하나에서 같은 MVCC 스냅샷을 본다. SELECT 역할에 행 잠금 권한은 필요 없다.
READ_SCOPE_QUERY = (select(cloudtrail_states, func.coalesce(and_(
    coverage_connections.c.enabled.is_(True),
    coverage_connections.c.revision == cloudtrail_states.c.revision,
    func.coalesce(coverage_connections.c.spec["schema_version"].as_integer(), 1) == 1,
    coverage_connections.c.spec["provider"].as_string() == "aws_cloudtrail",
    func.coalesce(coverage_connections.c.spec["cloudtrail_source"].as_string(), "event_history").in_(("event_history", "s3_history")),
), False).label("scope_current"))
    .select_from(cloudtrail_states.outerjoin(coverage_connections,
        cloudtrail_states.c.connection_id == coverage_connections.c.id))
    .where(cloudtrail_states.c.connection_id == bindparam("cid")))
# 연결 하나에서 같은 SQL이 반복되면 psycopg가 문장을 준비하고, PostgreSQL이 기간 값을 모르는 일반
# 계획으로 바꿔 같은 정렬로 돌아갈 수 있다. 이 트랜잭션에서만 실제 값으로 계획을 세운다.
READ_CUSTOM_PLAN_QUERY = select(func.set_config("plan_cache_mode", "force_custom_plan", True))
_READ_WINDOW = (
    cloudtrail_observations.c.connection_id == bindparam("cid"),
    cloudtrail_observations.c.epoch == bindparam("epoch"),
    cloudtrail_observations.c.event_time >= cast(bindparam("window_start", type_=Text), DateTime(timezone=True)),
    cloudtrail_observations.c.event_time <= cast(bindparam("window_end", type_=Text), DateTime(timezone=True)),
)
_READ_REGION = cloudtrail_observations.c.region
_READ_REGION_COUNTS = (select(_READ_REGION.label("region"), func.count().label("observations"))
    .where(*_READ_WINDOW).group_by(_READ_REGION).cte("cloudtrail_read_region_counts"))
_READ_COUNT = select(func.coalesce(func.sum(_READ_REGION_COUNTS.c.observations), 0)).scalar_subquery()
_READ_REGION_MAP = select(func.json_object_agg(_READ_REGION_COUNTS.c.region,
    _READ_REGION_COUNTS.c.observations, type_=JSON)).scalar_subquery()


def _read_items_query(*, include_usage, recent_sessions=False):
    """본문 조회만 분리해 준비된 SQL도 발급 전용 부분 색인을 쓸 수 있게 한다.

    Args:
        include_usage: 사용 근거 본문까지 함께 읽을지 여부
        recent_sessions: True면 ``session_before``보다 오래된 STS 세션 발급 본문은 ``keep_ids``(키 ID)나
            ``keep_tokens``(세션 토큰 지문)에 있을 때만 읽는다. 건수·리전 집계는 그대로다
    Returns:
        READ_SCOPE_QUERY가 고른 epoch·기간의 집계와 본문을 읽는 SQL
    """
    items = select(cloudtrail_observations.c.item, cloudtrail_observations.c.event_time,
        cloudtrail_observations.c.event_key).where(*_READ_WINDOW)
    if not include_usage:
        items = items.where(cloudtrail_observations.c.evidence != literal_column("'USAGE'"))
    if recent_sessions:
        item = cloudtrail_observations.c.item
        items = items.where(or_(
            cloudtrail_observations.c.evidence != literal_column("'SESSION_ISSUED'"),
            cloudtrail_observations.c.event_time >= bindparam("session_before"),
            item["identifier"].as_string().in_(bindparam("keep_ids", expanding=True)),
            item["session_token_fingerprint"].as_string().in_(bindparam("keep_tokens", expanding=True))))
    items = (items.order_by(cloudtrail_observations.c.event_time.desc(), cloudtrail_observations.c.event_key)
        .limit(bindparam("read_limit", type_=Integer)).cte("cloudtrail_read_items"))
    body = (select(func.json_agg(aggregate_order_by(items.c.item,
        items.c.event_time.desc(), items.c.event_key), type_=JSON)).select_from(items).scalar_subquery())
    return select(_READ_COUNT.label("item_count"), body.label("read_items"), _READ_REGION_MAP.label("region_counts"))


READ_ITEMS_QUERY = _read_items_query(include_usage=True)
READ_ISSUANCE_ITEMS_QUERY = _read_items_query(include_usage=False)
READ_RECENT_ISSUANCE_ITEMS_QUERY = _read_items_query(include_usage=False, recent_sessions=True)

# 사용 이벤트를 (식별자, 리전)마다 묶어 읽는다(fold_usage_events와 같은 규칙). 묶음마다 기간 안 건수·처음·
# 마지막 사용 시각과, 기존 순서(시각 내림차순, event_key)에서 가장 먼저 오는 이벤트의 키를 사용 이벤트 색인에서만 구하고,
# 그 이벤트 본문만 기본 키로 읽는다. 본문 수십만 개를 읽고 정렬하지 않는다.
# 한계: array_agg는 묶음의 키를 모두 모은 뒤 첫 키만 쓴다. 한 키·리전의 이벤트가 수십만이 되면 대표 키만 고르게 바꾼다
_USAGE_GROUPS = (select(
    cloudtrail_observations.c.identifier, cloudtrail_observations.c.region,
    func.count().label("events"),
    func.min(cloudtrail_observations.c.event_time).label("first_used"),
    func.max(cloudtrail_observations.c.event_time).label("last_used"),
    func.array_agg(aggregate_order_by(cloudtrail_observations.c.event_key, cloudtrail_observations.c.event_time.desc(),
                                      cloudtrail_observations.c.event_key), type_=ARRAY(Text))[1].label("latest_key"))
    .where(*_READ_WINDOW, cloudtrail_observations.c.evidence == literal_column("'USAGE'"))
    .group_by(cloudtrail_observations.c.identifier, cloudtrail_observations.c.region)
    .cte("cloudtrail_usage_groups"))
# 합친 목록은 앞 read_limit개만 쓴다. 대표의 시각·키가 곧 묶음의 마지막 사용 시각·latest_key라 같은 순서로 먼저 자른다
_USAGE_TOP = (select(_USAGE_GROUPS)
    .order_by(_USAGE_GROUPS.c.last_used.desc(), _USAGE_GROUPS.c.latest_key)
    .limit(bindparam("read_limit", type_=Integer)).cte("cloudtrail_usage_top"))
# 대표 본문은 묶음마다 기본 키로 하나씩 읽는다(LATERAL). 묶음 수를 크게 어림한 플래너가 연결 전체를 훑지 않게 한다
_USAGE_LATEST = (select(cloudtrail_observations.c.item, cloudtrail_observations.c.event_time,
                        cloudtrail_observations.c.event_key)
    .where(cloudtrail_observations.c.connection_id == bindparam("cid"),
           cloudtrail_observations.c.epoch == bindparam("epoch"),
           cloudtrail_observations.c.event_key == _USAGE_TOP.c.latest_key)
    .limit(1).lateral("cloudtrail_usage_latest"))
READ_USAGE_GROUPS_QUERY = (select(_USAGE_LATEST.c.item, _USAGE_LATEST.c.event_time, _USAGE_LATEST.c.event_key,
                                  _USAGE_TOP.c.events, _USAGE_TOP.c.first_used, _USAGE_TOP.c.last_used)
    .select_from(_USAGE_TOP.join(_USAGE_LATEST, true())))
# 묶어 읽을 때의 나머지(사용 외) 본문과 기간 전체 건수·리전 집계
READ_OTHER_ITEMS_QUERY = (select(cloudtrail_observations.c.item, cloudtrail_observations.c.event_time,
                                 cloudtrail_observations.c.event_key)
    .where(*_READ_WINDOW, cloudtrail_observations.c.evidence != literal_column("'USAGE'"))
    .order_by(cloudtrail_observations.c.event_time.desc(), cloudtrail_observations.c.event_key)
    .limit(bindparam("read_limit", type_=Integer)))
READ_COUNTS_QUERY = select(_READ_COUNT.label("item_count"), _READ_REGION_MAP.label("region_counts"))


def _approved_owner(conn, cid, *, lock=False):
    """현재 켜진 Event History 연결을 읽는다. AWS 승인 재검사는 호출자 트랜잭션의 책임이다."""
    owner = Database.first(conn, LOCK_OWNER_QUERY if lock else SELECT_OWNER_QUERY, {"cid": cid})
    if not owner or not owner["enabled"]:
        raise CoverageError("CONNECTION_DISABLED_OR_MISSING")
    spec = ConnectionSpec.model_validate(owner["spec"])
    if spec.provider != "aws_cloudtrail" or spec.cloudtrail_source not in ("event_history", "s3_history"):
        raise CoverageError("COVERAGE_SCHEMA_MISMATCH")
    return owner, spec


def _current(conn, cid, epoch, *, lock=False):
    """연결을 먼저 읽고 상태의 epoch와 연결 판을 검사한다."""
    owner, spec = _approved_owner(conn, cid, lock=lock)
    row = Database.first(conn, LOCK_STATE_QUERY if lock else SELECT_STATE_QUERY, {"cid": cid})
    if not row or row["epoch"] != epoch or row["revision"] != owner["revision"]:
        raise CoverageError("CLOUDTRAIL_SCOPE_REVOKED")
    return row, spec


def _safe_state(state):
    """비밀 원문을 담지 않는 JSON 사본만 상태로 허용한다."""
    if not isinstance(state, dict):
        raise CoverageError("INVALID_CLOUDTRAIL_STATE")
    return safe_task_state(state)


def _stamp(value):
    """시간대가 있는 datetime 또는 ISO 문자열을 UTC로 맞춘다."""
    try:
        stamp = datetime.fromisoformat(value) if isinstance(value, str) else value
    except ValueError:
        raise CoverageError("CLOUDTRAIL_EVENT_TIME_REQUIRED") from None
    if not isinstance(stamp, datetime) or stamp.tzinfo is None:
        raise CoverageError("CLOUDTRAIL_EVENT_TIME_REQUIRED")
    return stamp.astimezone(UTC)


def _usage_summary(events, first, last):
    """
    묶은 사용 이벤트의 요약

    Args:
        events: 묶음의 기간 안 이벤트 수
        first: 처음 사용 시각 (UTC datetime, 모르면 None)
        last: 마지막 사용 시각 (UTC datetime, 모르면 None)

    Returns:
        dict: events·first_used_at·last_used_at (시각은 UTC ISO 문자열 또는 None)
    """
    return {"events": events, "first_used_at": first.isoformat() if first else None,
            "last_used_at": last.isoformat() if last else None}


def fold_usage_events(items):
    """
    사용 이벤트를 (식별자, 리전)마다 가장 최근 관측 하나로 묶음

    묶음은 처음 나온 자리에 두고 그 묶음의 다른 관측은 뺀다. 남는 관측은 사용 시각이 가장 늦은 것(같으면 먼저 나온
    것)이고, 묶음의 건수와 처음·마지막 사용 시각을 usage_summary로 붙인다. 시각 내림차순으로 읽은 목록이면 read_view의
    fold_usage와 결과가 같다. 사용 외 관측은 그대로 둔다. 실행 이력 방식은 같은 이벤트가 한 실행의 배치에 두 번, 여러
    실행에 걸쳐, 또는 다른 경로(Athena·CloudWatch 로그 조회)로 저장될 수 있어 CloudTrail 이벤트 ID로 한 번만 센다.
    이벤트 ID는 reference의 마지막 부분이다(수집 범위 검사가 '<출처>/<이벤트 ID>'를 강제하고, session이 없는 예전 행도
    같은 모양이다). 새 저장소도 이벤트 ID가 들어간 event_key로 이벤트를 한 번만 저장한다.

    Args:
        items: 읽은 순서의 관측 dict 목록 (예: 실행 이력 방식 CloudTrail 연결의 끝난 실행들을 최신 실행부터 이어 붙인 것)

    Returns:
        list[dict]: 묶은 관측 목록. 대표 관측은 usage_summary를 붙인 새 dict

    Examples:
        [USAGE(AKIA1, us-east-1, 09:00), USAGE(AKIA1, us-east-1, 10:00)] -> [USAGE(10:00) + {events: 2, ...}]
    """
    order, groups = [], {}
    for item in items:
        if item.get("evidence") != "USAGE":
            order.append(item)
            continue
        key = (item.get("identifier"), item.get("region"))
        event = (item.get("reference") or "").rpartition("/")[2]
        if key in groups and event and event in groups[key]["seen"]:
            continue
        try:
            used = _stamp(item.get("last_used_at") or (item.get("session") or {}).get("last_used_at"))
        except CoverageError:
            used = None
        if key not in groups:
            groups[key] = {"item": item, "latest": used, "events": 0, "times": [], "seen": set()}
            order.append(key)
        elif used is not None and (groups[key]["latest"] is None or used > groups[key]["latest"]):
            groups[key].update(item=item, latest=used)
        groups[key]["events"] += 1
        if event:
            groups[key]["seen"].add(event)
        if used is not None:
            groups[key]["times"].append(used)
    return [{**groups[entry]["item"], "usage_summary": _usage_summary(
                groups[entry]["events"], min(groups[entry]["times"], default=None),
                max(groups[entry]["times"], default=None))}
            if isinstance(entry, tuple) else entry for entry in order]


def _window(cid, epoch, start, end):
    """양 끝을 포함하는 조회 기간을 검사한다."""
    start, end = _stamp(start), _stamp(end)
    if start > end:
        raise CoverageError("CLOUDTRAIL_WINDOW_INVALID")
    return {"cid": cid, "epoch": epoch, "start": start, "end": end}


def _update_state(conn, previous, row):
    """잠근 상태라도 version을 SQL 조건에 함께 넣어 잘못된 재전송을 거절한다."""
    params = {"target_cid": previous["connection_id"], "expected_epoch": previous["epoch"],
              "expected_version": previous["version"],
              **{"new_" + key: row[key] for key in ("epoch", "revision", "access_pin", "contract", "version", "state", "updated_at")}}
    updated = Database.first(conn, UPDATE_STATE_QUERY, params)
    if updated is None:
        raise CoverageError("CLOUDTRAIL_STATE_CONFLICT")
    return updated


def _observations(spec, cid, epoch, items, now):
    """페이지 관측의 범위·시각을 검사하고 원문 없는 저장 행으로 만든다."""
    if len(items) > MAX_BATCH:
        raise CoverageError("CLOUDTRAIL_PAGE_LIMIT")
    rows = []
    for raw in items:
        item = Observation.model_validate(raw.model_dump() if isinstance(raw, Observation) else raw)
        if not in_scope(spec, item):
            raise CoverageError("OBSERVATION_OUTSIDE_SCOPE")
        if item.evidence == "OPERATION":
            continue
        if item.session is None:
            raise CoverageError("CLOUDTRAIL_EVENT_ID_REQUIRED")
        event_time = ((item.last_used_at or item.session.last_used_at) if item.evidence == "USAGE" else item.created_at)
        body = item.model_dump()
        comparable = body
        if spec.cloudtrail_source == "s3_history":
            # 같은 AWS 이벤트도 S3와 Event History의 참조와 출처 표지만 다르다.
            comparable = {**body, "reference": item.session.event_id,
                          "session": {**body["session"], "evidence_source": None}}
        rows.append({"connection_id": cid, "epoch": epoch,
            "event_key": digest([item.region, item.session.event_id, item.evidence, item.identifier]),
            "event_time": _stamp(event_time), "digest": digest(comparable), "item": body, "first_seen_at": now})
    return rows


class CloudTrailStore:
    """현재 승인 epoch의 진행 위치와 중복 없는 CloudTrail 관측을 저장한다."""

    def __init__(self, repo):
        self.repo, self.engine = repo, repo.engine

    def initialize(self, cid, revision, contract, access_pin, state):
        """같은 승인 범위는 이어 쓰고, 바뀐 범위는 새 epoch로 시작한다.

        Args:
            cid: 현재 승인 검사를 마친 CloudTrail 연결 ID.
            revision: 작업이 승인받은 연결 판.
            contract: 현재 엔진·정책 계약.
            access_pin: AWS 접근 설정·승인 판을 고정한 문자열.
            state: 최초 진행 상태. 같은 epoch가 이미 있으면 사용하지 않는다.

        Returns:
            dict: epoch·version·state를 포함한 저장 상태 행.
        """
        if type(revision) is not int or not isinstance(access_pin, str) or not access_pin:
            raise CoverageError("INVALID_CLOUDTRAIL_SCOPE")
        contract = Contract.model_validate(contract).model_dump()
        epoch = digest({"connection_id": str(cid), "revision": revision, "contract": contract, "access_pin": access_pin})
        state = _safe_state(state)
        with atomic(self.repo) as bound, bound.engine.begin() as conn:
            owner, _ = _approved_owner(conn, cid, lock=True)
            if owner["revision"] != revision:
                raise CoverageError("CONNECTION_REVISION_CONFLICT")
            previous = Database.first(conn, LOCK_STATE_QUERY, {"cid": cid})
            if previous and previous["epoch"] == epoch:
                return previous
            state["observations"] = Database.scalar(conn, COUNT_EPOCH_ITEMS_QUERY, {"cid": cid, "epoch": epoch})
            row = {"connection_id": cid, "epoch": epoch, "revision": revision, "contract": contract,
                   "access_pin": access_pin, "version": previous["version"] + 1 if previous else 0,
                   "state": state, "updated_at": datetime.now(UTC)}
            return _update_state(conn, previous, row) if previous else Database.first(conn, INSERT_STATE_QUERY, row)

    def get(self, cid):
        """현재 승인 검사를 수행할 내부 조회 계층에 저장 상태를 반환한다.

        상태에는 SDK 커서가 있으므로 HTTP 응답으로 그대로 내보내면 안 된다.
        호출자는 반환 행의 revision·access_pin·contract를 현재 승인 정보와 대조해야 한다.

        Args:
            cid: CloudTrail 연결 ID.

        Returns:
            dict | None: 내부 상태 행. 아직 수집하지 않았으면 None.
        """
        with self.engine.begin() as conn:
            return Database.first(conn, SELECT_STATE_QUERY, {"cid": cid})

    def load(self, cid, revision, contract, access_pin):
        """현재 승인 정보와 정확히 같은 상태만 읽는다.

        Args:
            cid: 현재 승인 검사를 마친 연결 ID.
            revision: 현재 연결 판.
            contract: 현재 수집 계약.
            access_pin: 현재 AWS 접근·승인 판.

        Returns:
            dict | None: 일치하는 상태, 없거나 승인 정보가 다르면 None.
        """
        if type(revision) is not int or not isinstance(access_pin, str) or not access_pin:
            return None
        contract = Contract.model_validate(contract).model_dump()
        with self.engine.begin() as conn:
            owner, _ = _approved_owner(conn, cid)
            row = Database.first(conn, SELECT_STATE_QUERY, {"cid": cid})
            if (owner["revision"] != revision or not row or row["revision"] != revision
                    or row["contract"] != contract or row["access_pin"] != access_pin):
                return None
            return row

    def commit_page(self, cid, epoch, expected_version, state, items):
        """관측 삽입과 다음 진행 위치를 같은 트랜잭션에 저장한다.

        호출자는 TaskStore.fenced에 묶은 저장소에서 AWS 승인을 다시 검사해야 한다.
        기존 이벤트와 다른 내용이 도착해도 원래 근거는 바꾸지 않는다.

        Args:
            cid: 승인된 연결 ID.
            epoch: initialize 또는 load가 반환한 현재 승인 범위 식별자.
            expected_version: 마지막으로 읽은 상태 판.
            state: 저장할 다음 진행 위치와 안전한 보고.
            items: 한 페이지의 Observation 또는 그 dict 목록. OPERATION은 상태 보고에만 둔다.

        Returns:
            dict: 갱신 상태 행과 added(새 관측 수), conflicts(고정 충돌 사유 목록).
        """
        if type(expected_version) is not int or expected_version < 0:
            raise CoverageError("CLOUDTRAIL_STATE_CONFLICT")
        state = _safe_state(state)
        with atomic(self.repo) as bound, bound.engine.begin() as conn:
            previous, spec = _current(conn, cid, epoch, lock=True)
            if previous["version"] != expected_version:
                raise CoverageError("CLOUDTRAIL_STATE_CONFLICT")
            now = datetime.now(UTC)
            rows = _observations(spec, cid, epoch, items, now)
            existing = {row.event_key: row.digest for row in Database.execute(conn, SELECT_EVENT_DIGESTS_QUERY, {
                "cid": cid, "epoch": epoch, "event_keys": list({row["event_key"] for row in rows})})} if rows else {}
            pending, conflicts = [], set()
            for row in rows:
                old_digest = existing.get(row["event_key"])
                if old_digest is not None:
                    if old_digest != row["digest"]:
                        conflicts.add("CLOUDTRAIL_EVENT_CONFLICT")
                    continue
                pending.append(row)
                existing[row["event_key"]] = row["digest"]
            if pending:
                Database.execute(conn, INSERT_OBSERVATIONS_QUERY, pending)
            observed = previous["state"].get("observations", 0)
            previous_pass = previous["state"].get("reconciliation", 0)
            current_pass = state.get("reconciliation", 0)
            if (type(previous_pass) is not int or type(current_pass) is not int
                    or current_pass not in (previous_pass, previous_pass + 1)):
                raise CoverageError("INVALID_CLOUDTRAIL_STATE")
            restarted = current_pass != previous_pass
            if restarted and (not state.get("reconcile_target") or not state.get("regions")
                    or any(row["backfill"]["done"] or row["backfill"]["cursor"] is not None
                           for row in state["regions"].values())):
                raise CoverageError("INVALID_CLOUDTRAIL_STATE")
            # 같은 전체 대조에서는 알려진 누락을 보존한다. 새 전체 대조가 시작된 경우에만 이전 사유를 비운다.
            reason_lists = ([] if restarted else previous["state"].get("data_reasons", []), state.get("data_reasons", []))
            if (type(observed) is not int or observed < 0 or any(not isinstance(reasons, list)
                    or any(not isinstance(reason, str) for reason in reasons) for reasons in reason_lists)):
                raise CoverageError("INVALID_CLOUDTRAIL_STATE")
            reasons = reason_lists[0] + reason_lists[1]
            state.update(observations=observed + len(pending), data_reasons=sorted(set(reasons) | conflicts))
            reasons = state.get("reasons", [])
            if not isinstance(reasons, list) or any(not isinstance(reason, str) for reason in reasons):
                raise CoverageError("INVALID_CLOUDTRAIL_STATE")
            state["reasons"] = sorted(set(reasons) | set(state["data_reasons"]))
            if state["data_reasons"] and state.get("status") == "COMPLETE":
                state["status"] = "PARTIAL"
            row = _update_state(conn, previous, {**previous, "state": state,
                "version": expected_version + 1, "updated_at": now})
            return {**row, "added": len(pending), "conflicts": sorted(conflicts)}

    def read_view(self, cid, limit=None, *, include_usage=True, sessions=None, fold_usage=False):
        """조회 계층에 같은 DB 시점의 상태·기간 내 건수·관측을 반환한다.

        상태에 담긴 승인 판·계약의 현재 유효성은 호출자가 대조한다. 상태와 관측은 이 메서드가 여는
        REPEATABLE READ 트랜잭션의 한 스냅샷에서 읽으므로 페이지 저장·삭제와 섞이지 않는다. 그래서 이미 열린
        트랜잭션에 묶인 저장소(bind_repository·atomic)에서는 부를 수 없다.

        Args:
            cid: 조회할 연결 ID.
            limit: None이면 건수만 조회. 0이면 빈 목록과 생략 여부만 반환한다.
            include_usage: False면 사용 이벤트 본문만 제외한다. 전체 건수·상태는 유지한다.
            sessions: {'before', 'keep_ids', 'keep_tokens'}를 주면(include_usage=False일 때만) before보다 오래된 STS
                세션 발급 본문은 keep에 든 것만 읽는다. 전체 건수·상태는 유지한다.
            fold_usage: True면 사용 이벤트를 (식별자, 리전)마다 대표 하나로 묶어 읽는다(fold_usage_events와 같은 규칙).
                limit은 묶은 목록에 적용하고, 전체 건수·리전 집계는 이벤트 단위 그대로다. include_usage가 필요하다.

        Returns:
            dict | None: row·item_count·items·truncated·scope_current·region_counts. 상태가 없을 때만 None.
                연결 판이 바뀐 상태도 행은 남겨 예전 coverage 결과로 되돌아가지 않게 한다.

        Raises:
            CoverageError: limit이 음수·정수가 아닐 때(CLOUDTRAIL_READ_LIMIT_INVALID), 사용 이벤트 없이 묶으라고
                할 때(CLOUDTRAIL_READ_OPTIONS_INVALID), 저장소가 바깥 트랜잭션에 묶여 있을 때
                (CLOUDTRAIL_READ_NEEDS_OWN_TRANSACTION)
        """
        if limit is not None and (type(limit) is not int or limit < 0):
            raise CoverageError("CLOUDTRAIL_READ_LIMIT_INVALID")
        if fold_usage and not include_usage:
            raise CoverageError("CLOUDTRAIL_READ_OPTIONS_INVALID")
        # 바깥 트랜잭션의 격리 수준은 바꿀 수 없고, 그 READ COMMITTED에서 두 문장을 읽으면 시점이 갈린다
        if getattr(self.engine, "_task_bound", False):
            raise CoverageError("CLOUDTRAIL_READ_NEEDS_OWN_TRANSACTION")
        params = {"cid": cid, "read_limit": 0 if limit is None else limit + 1}
        query = READ_ITEMS_QUERY if include_usage else READ_ISSUANCE_ITEMS_QUERY
        if sessions is not None and not include_usage:
            query = READ_RECENT_ISSUANCE_ITEMS_QUERY
            # 경계는 "지금 - 기간"이라 부를 때마다 바뀐다. 분 단위로 내려 같은 분의 조회가 같은 캐시 열쇠를 쓰게 한다
            # (경계가 이르게 잡혀 최대 59초 오래된 세션을 더 읽을 뿐 빠뜨리지 않는다)
            before = sessions["before"]
            before = before.replace(second=0, microsecond=0) if isinstance(before, datetime) else before
            params.update(session_before=before, keep_ids=sorted(sessions["keep_ids"]),
                          keep_tokens=sorted(sessions["keep_tokens"]))
        with self.engine.connect() as bare:
            conn = bare.execution_options(isolation_level="REPEATABLE READ")
            with conn.begin():
                # 1. 상태와 연결이 지금 이 상태를 쓰는지
                Database.execute(conn, READ_CUSTOM_PLAN_QUERY)
                scope = Database.first(conn, READ_SCOPE_QUERY, {"cid": cid})
                if scope is None:
                    return None
                # 2. 그 epoch·기간의 건수·리전 집계·제한 본문 (지금 쓰지 않는 상태면 관측 없음)
                state = scope["state"]
                window = {"epoch": scope["epoch"], "window_start": state.get("window_start"),
                          "window_end": state.get("window_end")}
                # 같은 epoch·관측 수·기간·조회면 지난 결과를 다시 쓴다 (32만 행을 세는 집계를 요청마다 하지 않는다)
                slot = (str(cid), include_usage, fold_usage, sessions is not None, params["read_limit"])
                key = hashlib.sha256(repr((scope["epoch"], state.get("observations"), scope["scope_current"], id(query),
                                           sorted((k, str(v)) for k, v in {**params, **window}.items()))).encode()).hexdigest()
                with _VIEW_CACHE_LOCK:
                    hit = _VIEW_CACHE.get(slot)
                if hit and hit[0] == key and time.monotonic() - hit[1] < CLOUDTRAIL_VIEW_CACHE_SECONDS:
                    result = copy.deepcopy(hit[2])
                else:
                    if not scope["scope_current"]:
                        result = {}
                    elif fold_usage:
                        result = self._folded_items(conn, {"cid": cid, **window}, params["read_limit"])
                    else:
                        result = Database.first(conn, query, {**params, **window})
                    result = dict(result) if result else {}
                    # 본문이 많은 결과는 메모리를 위해 남기지 않는다(건수만·발급 본문 조회가 주로 다시 쓰인다)
                    if len(result.get("read_items") or []) <= CLOUDTRAIL_VIEW_CACHE_MAX_ITEMS:
                        with _VIEW_CACHE_LOCK:
                            _VIEW_CACHE[slot] = (key, time.monotonic(), copy.deepcopy(result))
        row = {column.name: scope[column.name] for column in cloudtrail_states.columns}
        count, items = int(result.get("item_count") or 0), result.get("read_items") or []
        return {"row": row, "item_count": count, "items": items[:limit] if limit is not None else [],
                "truncated": limit is not None and len(items) > limit, "scope_current": scope["scope_current"],
                "region_counts": result.get("region_counts") or {}}

    @staticmethod
    def _folded_items(conn, window, read_limit):
        """
        read_view의 fold_usage 본문: 사용 외 본문과 사용 묶음 대표를 기존 순서로 합침

        Args:
            conn: read_view가 연 REPEATABLE READ 트랜잭션의 연결
            window: cid·epoch·window_start·window_end 바인딩 값
            read_limit: 읽을 본문 수 (잘림 확인용 하나 포함, 0이면 건수만)

        Returns:
            dict: item_count·region_counts·read_items (read_view의 한 문장 조회와 같은 모양)
        """
        counts = Database.first(conn, READ_COUNTS_QUERY, window)
        if not read_limit:
            return {**counts, "read_items": []}
        others = Database.rows(conn, READ_OTHER_ITEMS_QUERY, {**window, "read_limit": read_limit})
        groups = Database.rows(conn, READ_USAGE_GROUPS_QUERY, {**window, "read_limit": read_limit})
        for group in groups:
            group["item"] = {**group["item"], "usage_summary": _usage_summary(
                group["events"], _stamp(group["first_used"]), _stamp(group["last_used"]))}
        # 시각 내림차순, 같은 시각은 event_key 오름차순(SQL 본문 조회와 같은 순서). 정렬은 안정적이라 두 번 정렬한다
        merged = sorted(sorted(others + groups, key=lambda row: row["event_key"]),
                        key=lambda row: row["event_time"], reverse=True)
        return {**counts, "read_items": [row["item"] for row in merged[:read_limit]]}

    def count_items(self, cid, epoch, start, end):
        """현재 epoch의 기간 내 관측 수를 항목 본문을 읽지 않고 센다.

        Args:
            cid: 승인 확인을 마친 연결 ID.
            epoch: 현재 승인 범위 식별자.
            start: 포함할 최초 이벤트 시각.
            end: 포함할 마지막 이벤트 시각.

        Returns:
            int: 해당 기간의 정확한 관측 수.
        """
        params = _window(cid, epoch, start, end)
        with self.engine.begin() as conn:
            _current(conn, cid, epoch)
            return Database.scalar(conn, COUNT_ITEMS_QUERY, params)

    def prune_items(self, before):
        """보존 기간보다 오래된 관측을 삭제한다. control DB 역할에서만 허용한다.

        Args:
            before: 삭제 경계. 이 시각과 같은 관측은 유지한다.

        Returns:
            int: 삭제한 관측 수.
        """
        with self.engine.begin() as conn:
            return Database.execute(conn, PRUNE_ITEMS_QUERY, {"before": _stamp(before)}).rowcount

    def prune_stale_epochs(self, before):
        """지금 쓰지 않는 epoch의 관측 중 before 전에 처음 저장한 것을 삭제한다. control DB 역할에서만 허용한다.

        연결 판·계약·접근 승인이 바뀌면 새 epoch로 다시 수집하고 예전 epoch 관측은 아무도 읽지 않는다(read_view는
        지금 epoch만 읽는다). 같은 범위로 돌아오면 예전 epoch를 이어 쓰므로 유예 기간(before)이 지난 것만 지운다.

        Args:
            before: 이 시각 전에 처음 저장한 예전 epoch 관측을 지운다.

        Returns:
            int: 삭제한 관측 수.
        """
        with self.engine.begin() as conn:
            current = Database.rows(conn, SELECT_STATE_EPOCHS_QUERY)
        removed = 0
        for row in current:
            # 연결마다 짧은 트랜잭션: 같은 연결의 페이지 저장과 오래 겹치지 않는다
            with self.engine.begin() as conn:
                removed += Database.execute(conn, PRUNE_STALE_EPOCH_QUERY, {
                    "cid": row["connection_id"], "epoch": row["epoch"], "before": _stamp(before)}).rowcount
        return removed
