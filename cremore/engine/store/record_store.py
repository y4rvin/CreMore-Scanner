"""
행 변환과 한도 있는 CRUD 기본 동작(도메인 흐름은 두지 않는다)

_to는 DB 행을 모델로 바꾸고(시간대 없는 시각은 UTC로 읽는다) 예전 가림 방식의 노출 줄은 숨긴다. 다른 저장소가 RecordStore를
조합해 쓴다.
"""

from __future__ import annotations

import datetime as _dt
import uuid

from sqlalchemy import (
    delete,
    insert,
    select,
    update,
)

from cremore.engine.model.domain_model import (
    Exposure,
)
from cremore.utils.database import Database

REDACTION_VERSION = 4


def _crud_create_query(table, data):
    return insert(table).values(**data)


def _crud_list_query(table, limit, after, filters=None):
    """table 목록 조회문(페이지가 없으면 최신 순, 있으면 ID 순 keyset)"""
    order = (
        table.c.created_at.desc()
        if "created_at" in table.c and limit is None and after is None
        else table.c.id
    )
    query = select(table).order_by(order)
    for field, value in (filters or {}).items():
        query = query.where(table.c[field] == value)
    if after is not None:
        query = query.where(table.c.id > after)
    if limit is not None:
        query = query.limit(limit)
    return query


def _crud_get_query(table, entity_id):
    return select(table).where(table.c.id == entity_id)


def _crud_update_query(table, entity_id, changes, expected):
    """expected 필드가 그대로일 때만 바꾸는 조회문"""
    query = update(table).where(table.c.id == entity_id)
    for field, value in (expected or {}).items():
        query = query.where(table.c[field] == value)
    return query.values(**changes)


def _crud_delete_query(table, entity_id):
    return delete(table).where(table.c.id == entity_id)


class RecordStore:
    """행 변환과 한도 있는 CRUD 기본 동작을 묶은 저장소(도메인 오케스트레이션은 없다)"""

    def __init__(self, engine):
        self.engine = engine

    def create(self, table, cls, model, *, connection=None):
        """
        모델 행을 새 ID·시각으로 넣음(connection을 주면 그 트랜잭션에서)

        Args:
            table: 대상 테이블
            cls: 돌려줄 모델 클래스
            model: 넣을 모델 (id·created_at·updated_at은 새로 정하고 resolved_at은 넣지 않는다)
            connection: 이미 열린 트랜잭션의 Connection (없으면 새 트랜잭션)

        Returns:
            cls의 인스턴스: 새 ID와 시각이 채워진 모델
        """
        data = model.model_dump(exclude={"id", "created_at", "updated_at", "resolved_at"})
        now = utc_now()
        data["id"] = uuid.uuid4()
        if "created_at" in table.c:
            data["created_at"] = now
        if "updated_at" in table.c:
            data["updated_at"] = now
        if connection is not None:
            Database.execute(connection, _crud_create_query(table, data))
        else:
            with self.engine.begin() as conn:
                Database.execute(conn, _crud_create_query(table, data))
        return to_model(cls, data)

    def read_many(self, query, values):
        """
        중복을 없앤 키 집합을 500개씩 나눠 읽음(빈 집합이면 조회하지 않는다)

        Args:
            query: "ids" 바인딩을 받는 조회 상수
            values: 읽을 키 목록

        Returns:
            list[dict]: 조회된 행
        """
        ids = list(dict.fromkeys(values))
        if not ids:
            return []
        rows = []
        with self.engine.connect() as conn:
            for start in range(0, len(ids), 500):
                rows.extend(Database.rows(conn, query, {"ids": ids[start : start + 500]}))
        return rows

    def list(self, table, cls, *, limit=None, after=None, filters=None):
        """
        테이블의 행 목록

        Args:
            table: 대상 테이블
            cls: 돌려줄 모델 클래스
            limit: 최대 행 수 (limit·after가 모두 없고 created_at 열이 있으면 최신 순, 아니면 ID 순)
            after: 이 ID보다 큰 행부터 (keyset 페이지)
            filters: {열: 같아야 하는 값}

        Returns:
            list: cls 모델 목록
        """
        with self.engine.connect() as conn:
            rows = Database.rows(conn, _crud_list_query(table, limit, after, filters))
            return [to_model(cls, dict(r)) for r in rows]

    def get(self, table, cls, entity_id):
        """
        ID로 행 하나를 읽음

        Args:
            table: 대상 테이블
            cls: 돌려줄 모델 클래스
            entity_id: 행 ID

        Returns:
            cls의 인스턴스 | None: 모델, 없으면 None
        """
        with self.engine.connect() as conn:
            row = Database.first(conn, _crud_get_query(table, entity_id))
            return to_model(cls, dict(row)) if row else None

    def update(
        self, table, cls, entity_id, changes: dict, *, expected: dict | None = None, connection=None
    ):
        """
        expected 필드가 그대로일 때만 바꾸고 바뀐 모델을 돌려줌(어긋나거나 없으면 None)

        Args:
            table: 대상 테이블
            cls: 돌려줄 모델 클래스
            entity_id: 행 ID
            changes: 바꿀 {열: 값} (updated_at 열이 있으면 자동으로 지금 시각)
            expected: 지금 이 값이어야 바꾼다는 {열: 값}
            connection: 이미 열린 트랜잭션의 Connection (없으면 새 트랜잭션)

        Returns:
            cls의 인스턴스 | None: 바뀐 모델, 어긋나거나 행이 없으면 None
        """
        if "updated_at" in table.c:
            changes = {**changes, "updated_at": utc_now()}
        if connection is None:
            with self.engine.begin() as conn:
                return self.update(
                    table, cls, entity_id, changes, expected=expected, connection=conn
                )
        if (
            Database.execute(
                connection, _crud_update_query(table, entity_id, changes, expected)
            ).rowcount
            == 0
        ):
            return None
        row = Database.first(connection, _crud_get_query(table, entity_id))
        return to_model(cls, dict(row))

    def delete(self, table, entity_id) -> bool:
        """
        ID로 행 하나를 지움

        Args:
            table: 대상 테이블
            entity_id: 행 ID

        Returns:
            bool: 지운 행이 있으면 True
        """
        with self.engine.begin() as conn:
            return Database.execute(conn, _crud_delete_query(table, entity_id)).rowcount > 0


def to_model(cls, mapping: dict, *, public_coordinate=None):
    """DB 행을 모델로(시간대 없는 시각은 UTC, 예전 가림 방식의 노출 줄은 숨김)

    Args:
        cls: 변환할 도메인 모델 클래스.
        mapping: DB에서 읽은 컬럼별 행 값.
        public_coordinate: 일괄 조회에서만 공유하는 좌표 표시 함수.

    Returns:
        BaseModel: UTC 시각과 가림 버전 정책을 적용한 도메인 모델.
    """
    value = dict(mapping)
    # 저장된 시각은 UTC다: 시간대 없는 값(Python에서 만든 값)은 UTC로 읽는다.
    for key, item in value.items():
        if isinstance(item, _dt.datetime) and item.tzinfo is None:
            value[key] = item.replace(tzinfo=_dt.UTC)
    if cls is Exposure:
        from cremore.engine.detection import coordinate_engine as coordinates

        if value.get("source_type") in coordinates.SOURCES:
            value.update(coordinates.exposure_fields(value, public_coordinate or coordinates.public))
    if cls is Exposure and value.get("redaction_version") != REDACTION_VERSION:
        # 저장된 근거는 보존하되, 예전 가림 알고리즘의 맥락은 보여 주지 않는다. 새 완전 관측이 안전한 맥락을 준다.
        value["redacted_line"] = None
    return cls.model_validate(value)


def utc_now() -> _dt.datetime:
    """시간대가 명시된 현재 UTC 시각을 만든다.

    Returns:
        datetime: UTC 시간대를 가진 현재 시각.
    """
    return _dt.datetime.now(_dt.UTC)
