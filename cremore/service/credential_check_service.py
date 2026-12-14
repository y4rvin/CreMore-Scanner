"""
연결 자격증명을 풀어 SaaS·클라우드의 읽기 전용 신원 확인으로 넘긴다 (credential-check 작업)

토큰은 여기서만 메모리에 풀고 저장하지 않는다.
"""
from __future__ import annotations

import logging

from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

from cremore.engine.aws.credential_checker import check_s3
from cremore.engine.collector.credential_result_model import (
    ACTIVE,
    INDETERMINATE,
    REJECTED,
    CredentialCheck,
)
from cremore.engine.github.credential_checker import check_github
from cremore.engine.notion.credential_checker import check_notion

__all__ = [
    "ACTIVE", "INDETERMINATE", "REJECTED", "CredentialCheck",
    "check_github", "check_notion", "check_s3", "run_credential_check",
]


def run_credential_check(payload: dict, *, http_client_factory=None, s3_client_factory=None,
                         sts_client_factory=None, secret_resolver=None) -> CredentialCheck:
    """
    credential-check 작업 payload를 SaaS·클라우드의 확인 함수로 넘긴다

    payload에는 연결의 SaaS·클라우드와 비밀이 아닌 범위, 그리고 secret_ref가 있다. 토큰은 여기서 풀고 저장하지 않는다.

    Args:
        payload: 작업 payload (provider·범위·secret_ref)
        http_client_factory: HTTP 클라이언트 생성기 (토큰으로 인증하는 SaaS·클라우드는 필수)
        s3_client_factory: S3 클라이언트 생성기
        sts_client_factory: STS 클라이언트 생성기
        secret_resolver: 봉인된 secret_ref를 여는 SecretResolver

    Returns:
        CredentialCheck: 확인 결과 (ACTIVE·REJECTED·INDETERMINATE), 비밀을 열 수 없으면 REJECTED(SECRET_UNAVAILABLE).
            지원하지 않는 SaaS·클라우드면 ValueError
    """

    from cremore.engine.secretstore.secret_resolver_engine import SecretRefError, inject_secret
    from cremore.engine.source.source_registry_engine import PROVIDERS

    provider = str(payload.get("provider", "")).lower()
    source = PROVIDERS.get(provider)
    if source is None:
        raise ValueError(f"unsupported provider for credential check: {provider!r}")
    resolved = payload
    if source.TOKEN_AUTH:
        if http_client_factory is None:
            raise ValueError(f"{provider} credential check requires an http client factory")
        try:
            resolved = inject_secret(
                provider,
                payload,
                secret_resolver,
                github_client_factory=http_client_factory,
            )
        except SecretRefError:
            logger.debug("run_credential_check: handled with a fallback", exc_info=True, extra=STACK_ONLY)
            return CredentialCheck(REJECTED, error="SECRET_UNAVAILABLE")
    return source.check_credential(
        resolved,
        http_client_factory=http_client_factory,
        s3_client_factory=s3_client_factory,
        sts_client_factory=sts_client_factory,
    )
