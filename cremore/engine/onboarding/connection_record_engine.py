"""등록한 SaaS·클라우드의 연결 레코드 조회와 존재 여부 검사.

1. 저장소에서 연결 ID를 조회한다.
2. 없거나 현재 등록한 SaaS·클라우드가 아니면 같은 도메인 오류로 거절한다.
"""

from cremore.engine.onboarding import connection_catalog_engine as catalog
from cremore.engine.onboarding.connection_store import ProviderConnectionStore
from cremore.engine.onboarding.onboarding_model import OnboardingError
from cremore.utils.failure import FailureReason


def connection_record(repo, connection_id, *, lock=False) -> dict:
    """
    SaaS·클라우드 연결 레코드를 읽음

    Args:
        repo: 저장소
        connection_id: 연결 ID
        lock: 바깥 트랜잭션에서 부모 행을 잠글지.

    Returns:
        dict: 연결 레코드

    Raises:
        OnboardingError: PROVIDER_CONNECTION_NOT_FOUND(404), 없거나 등록되지 않은 SaaS·클라우드의 연결일 때
    """
    try:
        record = ProviderConnectionStore(repo).get(connection_id, lock=lock)
    except (ValueError, TypeError):
        record = None
    if record is None or record["provider"] not in catalog.providers():
        raise OnboardingError("PROVIDER_CONNECTION_NOT_FOUND", FailureReason.NOT_FOUND)
    return record
