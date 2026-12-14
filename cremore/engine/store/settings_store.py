"""기존 저장소 트랜잭션 경계 안에서 부모 행 잠금을 잡고 하는 설정 갱신"""

from contextlib import contextmanager

from sqlalchemy import bindparam, select, text

from cremore.engine.store.schema import aws_accounts, findings, installation_settings
from cremore.engine.store.transaction import bind_repository
from cremore.utils.database import Database

LOCK_ACCOUNT_QUERY = select(aws_accounts.c.id).where(aws_accounts.c.account_id == bindparam("account_id")).with_for_update()
LOCK_SETTING_QUERY = select(installation_settings.c.key).where(
    installation_settings.c.key == bindparam("setting_key")).with_for_update()
LOCK_RECORD_QUERY = text("SELECT pg_advisory_xact_lock(hashtextextended(:record_key, 0))")
# 같은 열쇠의 읽는 쪽 잠금: 읽는 쪽끼리는 서로 막지 않고, 쓰는 쪽(LOCK_RECORD_QUERY)과는 차례가 하나로 정해진다
LOCK_RECORD_SHARED_QUERY = text("SELECT pg_advisory_xact_lock_shared(hashtextextended(:record_key, 0))")
LOCK_SESSION_QUERY = text("SELECT pg_advisory_lock(hashtextextended(:record_key, 0))")
UNLOCK_SESSION_QUERY = text("SELECT pg_advisory_unlock(hashtextextended(:record_key, 0))")
LOCK_FINDING_QUERY = select(findings.c.id).where(findings.c.id == bindparam("finding_id")).with_for_update()


@contextmanager
def locked_finding(repo, finding_id):
    """
    기존 finding 행을 잠가 워크플로·주석 쓰기를 직렬화

    Args:
        repo: 저장소
        finding_id: 잠글 finding ID

    Returns:
        Iterator: 같은 트랜잭션에 묶인 저장소
    """
    with repo.engine.begin() as conn:
        Database.execute(conn, LOCK_FINDING_QUERY, {"finding_id": finding_id}).all()
        yield bind_repository(repo, conn)


@contextmanager
def locked_record(repo, key: str):
    """
    논리 레코드(첫 쓰기 포함)를 한 트랜잭션에서 직렬화

    Args:
        repo: 저장소
        key: 잠글 레코드 키 (advisory lock의 해시 입력)

    Returns:
        Iterator: 같은 트랜잭션에 묶인 저장소
    """
    with repo.engine.begin() as conn:
        Database.execute(conn, LOCK_RECORD_QUERY, {"record_key": key})
        yield bind_repository(repo, conn)


@contextmanager
def session_record_lock(repo, key: str):
    """네트워크 대기를 포함한 관리 작업을 트랜잭션 없이 세션 잠금으로 직렬화한다."""
    with repo.engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
        try:
            Database.execute(conn, LOCK_SESSION_QUERY, {"record_key": key})
            yield
        finally:
            try:
                Database.execute(conn, UNLOCK_SESSION_QUERY, {"record_key": key})
            except BaseException:
                conn.invalidate()  # 잠긴 세션을 풀에 돌려주지 않는다.
                raise


@contextmanager
def locked_settings(repo, *, account_id=None, setting_key=None):
    """
    이미 있는 부모 행 하나의 잠금을 잡은 채 트랜잭션에 묶인 저장소를 돌려줌

    부모(AWS 계정 행 또는 설정 행)는 이미 있어야 한다. 그 잠금이 아직 자기 행이 없는 자식 설정의 첫 쓰기도
    직렬화한다. 블록이 끝나면 함께 커밋한다.

    Args:
        repo: 저장소
        account_id: 잠글 AWS 계정 ID (setting_key와 둘 중 하나만)
        setting_key: 잠글 설정 키 (예: 'installation-settings:lock')

    Returns:
        Iterator: 같은 트랜잭션에 묶인 저장소
    """
    if (account_id is None) == (setting_key is None):
        raise ValueError("Exactly one settings lock parent is required")
    with repo.engine.begin() as conn:
        bound = bind_repository(repo, conn)
        query, params = ((LOCK_ACCOUNT_QUERY, {"account_id": account_id})
                         if account_id is not None else
                         (LOCK_SETTING_QUERY, {"setting_key": setting_key}))
        Database.execute(conn, query, params).all()
        yield bound
