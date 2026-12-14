"""알림이 읽는 노출 행: id로 한 번에, 자격증명의 열린 위치를 예산만큼"""

from __future__ import annotations

from sqlalchemy import Integer, bindparam, select

from cremore.config import ALERT_PLACES_READ as PLACES_READ
from cremore.engine.model.domain_model import Exposure
from cremore.engine.store.scan_state_engine import LOCATION_FIELDS, exposure_location
from cremore.engine.store.schema import exposures
from cremore.utils.database import Database

_CLOSED = ("REMOVED", "FALSE_POSITIVE")  # 둘 중 한 상태인 위치는 열린 위치로 세지 않는다
SELECT_EXPOSURES_BY_ID_QUERY = select(exposures).where(exposures.c.id.in_(bindparam("ids", expanding=True)))
SELECT_OPEN_PLACES_QUERY = (
    select(*(exposures.c[name] for name in ("id", "first_seen_at", *LOCATION_FIELDS, "metadata", "severity")))
    .where(exposures.c.credential_id == bindparam("credential_id"), exposures.c.status.not_in(_CLOSED))
    .limit(bindparam("limit", type_=Integer)))


def exposures_by_id(repo, ids) -> dict:
    """
    id 목록의 노출 행을 한 번에 읽음

    Args:
        repo: 저장소
        ids: 노출 id 목록

    Returns:
        dict: 노출 id -> Exposure, 없는 id는 빠진다
    """
    with repo.engine.connect() as conn:
        return {row["id"]: Exposure.model_validate(row)
                for row in Database.rows(conn, SELECT_EXPOSURES_BY_ID_QUERY, {"ids": list(ids)})}


def credential_open_places(repo, credential_id) -> tuple[set, bool, bool, dict]:
    """
    자격증명의 열린 위치(제거·오탐 아님)를 행 PLACES_READ개까지만 읽어 모음

    행은 연결·계정마다 따로 있고, 같은 위치를 가리키는 행은 한 위치로 센다.

    Args:
        repo: 저장소
        credential_id: 자격증명 id

    Returns:
        tuple: (위치 집합, 심각도를 아직 매기지 않은(UNKNOWN) 행이 있는지, 읽은 것보다 행이 더 있는지,
            위치 -> 그 위치 행의 (처음 발견 시각, id) 목록)
    """
    with repo.engine.connect() as conn:
        rows = [(row["id"], row["first_seen_at"], exposure_location(row), row["severity"]) for row in Database.execute(
            conn, SELECT_OPEN_PLACES_QUERY, {"credential_id": credential_id, "limit": PLACES_READ + 1}).mappings()]
    holders = {}
    for ident, seen, place, _severity in rows[:PLACES_READ]:
        holders.setdefault(place, []).append((seen, str(ident)))
    return (set(holders), any(row[3] == "UNKNOWN" for row in rows), len(rows) > PLACES_READ, holders)
