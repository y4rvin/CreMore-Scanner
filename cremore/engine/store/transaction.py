"""
저장소와 도메인 저장소가 함께 쓰는 트랜잭션 경계

bind_repository는 이미 열린 트랜잭션에 합류할 뿐 그 수명을 소유하지 않는다. atomic은 트랜잭션을 소유하며, 묶인
저장소에서 부르면 savepoint를 쓴다. 작업 lease 검증은 계속 TaskStore.fenced의 몫이다.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import Connection


class _ConnectionEngine:
    """기존 저장소가 커밋·종료 없이 connection을 빌려 쓰게 하는 어댑터"""

    # 기존 SaaS·클라우드 fence와 계정 잠금이 쓰는 호환용 표식이다.
    _task_bound = True

    def __init__(self, connection: Connection) -> None:
        self.connection = connection
        self.dialect = connection.dialect

    @contextmanager
    def begin(self) -> Iterator[Connection]:
        """빌린 connection을 그대로 내줌(커밋·종료는 바깥 범위의 몫)

        Returns:
            Iterator[Connection]: 바깥 트랜잭션 수명을 그대로 유지하는 DB 연결.
        """
        yield self.connection

    connect = begin


def bind_engine(connection: Connection) -> _ConnectionEngine:
    """
    도메인 저장소가 수명을 소유하지 않고 트랜잭션을 빌려 쓰게 함

    Args:
        connection: 이미 트랜잭션이 열린 Connection

    Returns:
        _ConnectionEngine: 커밋·종료하지 않는 엔진 어댑터 (트랜잭션이 없으면 ValueError)
    """
    if not connection.in_transaction():
        raise ValueError("Repository binding requires an active transaction")
    return _ConnectionEngine(connection)


def bind_repository(repo, connection: Connection):
    """
    활성 트랜잭션과 감사 키는 공유하되 커밋 전 캐시는 공유하지 않는 저장소를 만듦

    Args:
        repo: 원본 저장소
        connection: 이미 트랜잭션이 열린 Connection

    Returns:
        Repository: 같은 트랜잭션에 묶인 새 저장소
    """
    return repo.with_engine(bind_engine(connection))


@contextmanager
def atomic(repo) -> Iterator:
    """
    블록 전체를 커밋하고, 중첩이면 이 블록만 롤백

    중첩된 savepoint 덕분에 호출자는 실패한 단계를 잡아도 그 단계의 부분 쓰기를 커밋하지 않는다. 빌린 connection의
    수명은 바깥 범위가 소유한다.

    Args:
        repo: 저장소 (이미 트랜잭션에 묶여 있으면 savepoint를 쓴다)

    Returns:
        Iterator[Repository]: 같은 트랜잭션에 묶인 저장소
    """
    with repo.engine.begin() as connection:
        if getattr(repo.engine, "_task_bound", False):
            with connection.begin_nested():
                yield bind_repository(repo, connection)
        else:
            yield bind_repository(repo, connection)


def fenced_repository(repo, context, check):
    """각 DB 접근 전에 기존 임대 맥락과 재검증을 통과하는 저장소를 만든다.

    Args:
        repo: 감사 키와 DB 방언을 유지할 원본 저장소.
        context: 임대가 검증된 저장소를 제공하는 맥락 관리자.
        check: 쓰기 직전에 bound 저장소로 실행할 상태 검사.

    Returns:
        Repository: 기존 캐시를 공유하지 않는 감싼 저장소.
    """
    class FencedEngine:
        dialect = repo.engine.dialect
        _task_bound = True

        @contextmanager
        def begin(self):
            """쓰기 직전에 보호 조건을 검사하고 묶인 저장소 연결을 빌린다.

            Returns:
                Iterator[Connection]: 바깥 트랜잭션 수명을 그대로 유지하는 DB 연결.
            """
            with context() as bound:
                check(bound)
                with bound.engine.begin() as conn:
                    yield conn

        connect = begin

    return repo.with_engine(FencedEngine())
