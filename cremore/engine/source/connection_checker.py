"""
연결 등록 검사: 연결 설정에 비밀이 없고 SaaS·클라우드의 필수 범위 필드가 있는지

연결은 연동의 *범위*만 기록하고 자격증명은 기록하지 않는다. 이 모듈은 연결의 ``config``가 비밀이 아닌 범위만 담고
SaaS·클라우드의 필수 범위 필드가 있는지 확인해, 비밀이 실수로 연결 행에 저장되지 않게 한다.
"""

from __future__ import annotations

import logging

from cremore.engine.model.domain_model import Connection
from cremore.engine.source.source_registry_engine import PROVIDERS
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

# 연결에 비밀을 실수로 저장하고 있다는 뜻인 설정 키. 자격증명은 비밀 저장소에 두고 secret_ref로 가리킨다.
_SECRET_KEYS = {
    "token", "secret", "password", "passwd", "api_key", "apikey", "key",
    "access_key", "secret_key", "aws_secret_access_key", "private_key",
    "client_secret", "authorization", "bearer", "credential", "credentials",
}


class ConnectionValidationError(ValueError):
    """연결의 SaaS·클라우드나 설정이 잘못됨"""


def validate_connection(conn: Connection) -> None:
    """
    연결을 저장해도 안전한지 검사(아니면 :class:`ConnectionValidationError`)

    SaaS·클라우드·이름을 확인하고, 설정 어디에든 비밀 같은 키가 있으면 거절한 뒤 SaaS·클라우드 모듈의 validate_config로 정규화한다.

    Args:
        conn: 연결 (config는 정규화한 값으로 바뀐다)
    """

    provider = (conn.provider or "").lower()
    if provider not in PROVIDERS:
        raise ConnectionValidationError(f"unknown provider {conn.provider!r}")
    if not conn.name or not conn.name.strip():
        raise ConnectionValidationError("connection name is required")

    def secret_fields(value):
        """설정을 끝까지 돌며 비밀 같은 키 이름을 내줌"""
        if isinstance(value, dict):
            for key, child in value.items():
                if key.strip().lower() in _SECRET_KEYS:
                    yield key
                yield from secret_fields(child)
        elif isinstance(value, list):
            for child in value:
                yield from secret_fields(child)
    offending = sorted(set(secret_fields(conn.config)))
    if offending:
        raise ConnectionValidationError(
            "config must not contain secrets "
            f"({', '.join(offending)}); put the credential in the secret store "
            "and reference it with secret_ref"
        )

    try:
        conn.config = PROVIDERS[provider].validate_config(conn.config)
    except ValueError as exc:
        logger.debug("validate_connection: handled exception", exc_info=True, extra=STACK_ONLY)
        raise ConnectionValidationError(str(exc)) from None


def job_payload_for(conn: Connection) -> dict:
    """
    연결로 스캔 작업 payload의 비밀 아닌 부분을 만듦

    해석한 비밀(``secret_ref``에서)은 작업자가 실행할 때 더하며 이 payload에는 담지 않는다.

    Args:
        conn: 연결

    Returns:
        dict: 작업 payload
    """

    return _provider(conn).job_payload(conn.config)


def job_kind_for(conn: Connection) -> str:
    """
    연결의 스캔 작업 종류

    Args:
        conn: 연결

    Returns:
        str: 작업 종류 (예: 'notion')
    """
    return _provider(conn).job_kind(conn.config)


def _provider(conn: Connection):
    """연결의 SaaS·클라우드 소스 모듈, 모르는 SaaS·클라우드면 ConnectionValidationError"""
    provider = (conn.provider or "").lower()
    if provider not in PROVIDERS:
        raise ConnectionValidationError(f"unknown provider {conn.provider!r}")
    return PROVIDERS[provider]


CREDENTIAL_CHECK = "credential-check"


def queue_credential_check(repo, conn: Connection, requested_by):
    """
    콘텐츠 연결 자격증명의 읽기 전용 신원 확인을 작업자 대기열에 넣음

    확인은 GitHub /user, Notion /users/me, STS GetCallerIdentity + HeadBucket이다.

    Args:
        repo: 저장소
        conn: 연결
        requested_by: 요청한 사람

    Returns:
        ScanJob: 넣은 credential-check 작업
    """
    from cremore.engine.model.domain_model import ScanJob
    from cremore.engine.source.source_lookup_engine import provider_to_source

    payload = {"provider": conn.provider, **job_payload_for(conn), "requested_by": str(requested_by),
               "source_type": provider_to_source(conn.provider)}
    if conn.secret_ref:
        payload["secret_ref"] = conn.secret_ref
    # API는 요청자·시각·원천 이름을 작업에 보존한다(한 번 정한 스냅샷). 확인 원장은 작업을 접수하는 수집기만 쓴다.
    return repo.enqueue_job(ScanJob(kind=CREDENTIAL_CHECK, payload=payload, connection_id=conn.id))
