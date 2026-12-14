"""실시간 수신 역할의 DB 세션 잠금.

1. 기존 advisory lock 신원으로 단일 실행 소유권을 획득한다.
2. 같은 세션을 점검하고 기존 연결 반납·프로세스 종료 수명을 그대로 유지한다.
"""

from contextlib import contextmanager

from sqlalchemy import bindparam, text
from sqlalchemy.exc import SQLAlchemyError

from cremore.config import SLACK_DLP_LEASE_KEY, SLACK_DLP_LEASE_NAMESPACE
from cremore.utils.database import Database

LOCK_QUERY = text("SELECT pg_try_advisory_lock(:namespace, :key)").bindparams(
    bindparam("namespace", value=SLACK_DLP_LEASE_NAMESPACE), bindparam("key", value=SLACK_DLP_LEASE_KEY))
PING_QUERY = text("SELECT 1")
UNLOCK_QUERY = text("SELECT pg_advisory_unlock(:namespace, :key)").bindparams(
    bindparam("namespace", value=SLACK_DLP_LEASE_NAMESPACE), bindparam("key", value=SLACK_DLP_LEASE_KEY))


class RuntimeLeaseEngine:
    """기존 잠금 세션만 보유하며 저장소·탐지 작업에는 관여하지 않는다."""

    def __init__(self, connection):
        """진행 중인 잠금 연결을 참조한다.

        Args:
            connection: 바깥 acquire가 수명을 관리하는 DB 세션.
        """
        self._connection = connection

    def ping(self):
        """소유 세션의 생존을 점검한다. 실패는 전파해 오래된 실행기를 중단한다.

        Returns:
            int: DB가 반환한 1.
        """
        return Database.scalar(self._connection, PING_QUERY)


@contextmanager
def acquire(repo):
    """기존 DB 세션 잠금을 획득하고 연결 반납 동작을 유지한다.

    HTTP 앱이 정상 종료되면 같은 세션에서 잠금을 해제한다. 세션이 손실되면 물리 연결을
    폐기하여 잠금이 풀에 남거나 오래된 수신기가 계속 동작하지 않게 한다.

    Args:
        repo: 실행기가 사용하는 기존 저장소.

    Yields:
        RuntimeLeaseEngine: 생존을 점검할 동일 DB 세션.

    Raises:
        RuntimeError: 다른 수신 실행기가 이미 잠금을 보유한 경우.
    """
    with repo.engine.connect().execution_options(isolation_level="AUTOCOMMIT") as connection:
        if not Database.scalar(connection, LOCK_QUERY):
            raise RuntimeError("SLACK_DLP_ALREADY_RUNNING")
        try:
            yield RuntimeLeaseEngine(connection)
        finally:
            try:
                Database.scalar(connection, UNLOCK_QUERY)
            except SQLAlchemyError:
                connection.invalidate()
