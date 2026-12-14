"""소스 모듈 조회: SaaS·클라우드·작업 종류·소스 종류 사이의 이름 대응과 회수 안내"""

from __future__ import annotations

from cremore.engine.source.source_registry_engine import BY_JOB_KIND, BY_SOURCE, PROVIDERS

SECRET_SCANNING = "github-secret-scanning"
SECRET_ARN_PREFIX = ("arn:aws:secretsmanager:", "arn:aws-us-gov:secretsmanager:", "arn:aws-cn:secretsmanager:",
                     "arn:aws-eusc:secretsmanager:")
SOURCE_TO_PROVIDER = {source: module.PROVIDER for source, module in BY_SOURCE.items()}
REVOCATION_GUIDANCE = {key: module.REVOCATION_GUIDANCE for key, module in PROVIDERS.items()
                       if module.REVOCATION_GUIDANCE is not None}


def scope_ref(conn) -> str:
    """
    연결의 범위 참조 이름

    Args:
        conn: 연결

    Returns:
        str: SaaS·클라우드 모듈의 scope_ref, 모르는 SaaS·클라우드면 "workspace"
    """
    module = PROVIDERS.get(conn.provider)
    return module.scope_ref(conn.config or {}) if module else "workspace"


def provider_to_source(provider: str) -> str:
    """
    SaaS·클라우드 이름 -> 소스 유형

    Args:
        provider: SaaS·클라우드 (예: 'aws')

    Returns:
        str: 소스 유형 (예: 's3'), 모르면 입력 그대로
    """
    module = PROVIDERS.get(provider or "")
    return module.SOURCE_TYPE if module else provider or ""


def job_source_type(kind: str) -> str:
    """
    작업 종류 -> 소스 유형

    Args:
        kind: 작업 종류 (예: 'github-org')

    Returns:
        str: 소스 유형 (예: 'github'), 모르면 입력 그대로
    """
    module = BY_JOB_KIND.get(kind)
    return module.SOURCE_TYPE if module else kind
