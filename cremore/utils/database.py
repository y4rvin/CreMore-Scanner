"""
PostgreSQL 연결과 쿼리 실행 헬퍼

1. 프로세스마다 URL 하나에 엔진 하나(싱글톤). 작업 실행 프로세스는 spawn으로 떠서 부모의 연결을 물려받지 않는다
2. 쿼리 실행: engine이 모듈 상단에 둔 쿼리 상수(SQLAlchemy Core)와 바인딩 값만 받아 실행
3. 결과를 dict·스칼라로 꺼냄
"""

from __future__ import annotations

import os
import sys
import threading
from datetime import datetime
from pathlib import Path
from typing import ClassVar

from sqlalchemy import Connection, Engine, create_engine, func, select

SELECT_CLOCK_QUERY = select(func.clock_timestamp())
# 인증서를 확인하는 sslmode(이때만 sslrootcert가 쓰인다)
VERIFYING_SSLMODES = ("verify-ca", "verify-full")


def with_company_ca(url: str, ca_file: str) -> str:
    """
    회사 DB 주소의 TLS 신뢰: sslmode가 verify-ca·verify-full인데 sslrootcert가 없으면 회사 CA 묶음을 쓴다

    libpq의 기본 sslrootcert(~/.postgresql/root.crt)는 컨테이너에 없으므로 `?sslmode=verify-full`만 적어도 회사 CA로 확인되게 한다.
    sslrootcert를 적었거나 회사 CA 파일이 비었거나 읽지 못하면 주소를 그대로 둔다.

    Args:
        url: SQLAlchemy URL
        ca_file: 회사 CA 묶음 경로(CREMORE_EXTRA_CA_FILE)

    Returns:
        str: sslrootcert를 더한 URL 또는 받은 URL
    """
    from sqlalchemy.engine import make_url

    parsed = make_url(url)
    if parsed.query.get("sslmode") not in VERIFYING_SSLMODES or "sslrootcert" in parsed.query or not ca_file:
        return url
    try:
        if not Path(ca_file).read_bytes().strip():
            return url
    except OSError:
        return url
    return parsed.update_query_dict({"sslrootcert": ca_file}).render_as_string(hide_password=False)


class Database:
    """엔진 싱글톤과 쿼리 실행 헬퍼"""

    _engines: ClassVar[dict[str, Engine]] = {}
    _lock = threading.Lock()

    @classmethod
    def engine(cls, url: str) -> Engine:
        """
        URL의 엔진(프로세스당 하나)

        연결 오류 메시지에 SQL 파라미터 값이 실리지 않게 hide_parameters를 켠다.

        Args:
            url: SQLAlchemy URL (postgresql+psycopg://...)

        Returns:
            Engine: 연결 풀을 가진 엔진
        """
        with cls._lock:
            if url not in cls._engines:
                # 접속마다 구성 요소 이름을 붙인다(keys split-audit가 다른 CreMore 프로세스가 남았는지 본다)
                name = "cremore-" + Path(sys.argv[0] or "admin").name.removeprefix("cremore-").removesuffix(".py")[:40]
                target = with_company_ca(url, os.environ.get("CREMORE_EXTRA_CA_FILE", ""))
                cls._engines[url] = create_engine(target, pool_pre_ping=True, hide_parameters=True,
                                                  connect_args={"application_name": name})
            return cls._engines[url]

    @staticmethod
    def execute(conn, query, params: dict | None = None):
        """
        쿼리 상수 하나를 실행

        Args:
            conn: 트랜잭션 안의 Connection
            query: SQLAlchemy Core 문장(값은 bindparam으로 받는다)
            params: 바인딩 값

        Returns:
            CursorResult: 실행 결과
        """
        return conn.execute(query, params) if params else conn.execute(query)

    @staticmethod
    def rows(conn, query, params: dict | None = None) -> list[dict]:
        """
        모든 행을 dict 목록으로

        Args:
            conn: 트랜잭션 안의 Connection
            query: SQLAlchemy Core 문장
            params: 바인딩 값

        Returns:
            list[dict]: 행마다 열 이름 -> 값, 결과가 없으면 빈 목록
        """
        return [dict(row) for row in Database.execute(conn, query, params).mappings()]

    @staticmethod
    def first(conn, query, params: dict | None = None) -> dict | None:
        """
        첫 행을 dict로

        Args:
            conn: 트랜잭션 안의 Connection
            query: SQLAlchemy Core 문장
            params: 바인딩 값

        Returns:
            dict | None: 열 이름 -> 값, 결과가 없으면 None
        """
        row = Database.execute(conn, query, params).mappings().first()
        return dict(row) if row is not None else None

    @staticmethod
    def scalar(conn, query, params: dict | None = None):
        """
        첫 행 첫 열 값

        Args:
            conn: 트랜잭션 안의 Connection
            query: SQLAlchemy Core 문장
            params: 바인딩 값

        Returns:
            첫 행 첫 열의 값, 결과가 없으면 None
        """
        return Database.execute(conn, query, params).scalar()

    @staticmethod
    def now(conn: Connection) -> datetime:
        """
        DB의 벽시계 시각 (트랜잭션 안에서 흐른 시간까지 반영한다)

        Args:
            conn: 트랜잭션 안의 Connection

        Returns:
            datetime: 지금 DB 시각 (clock_timestamp)
        """
        return Database.execute(conn, SELECT_CLOCK_QUERY).scalar_one()
