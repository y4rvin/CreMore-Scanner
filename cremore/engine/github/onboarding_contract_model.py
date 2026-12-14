"""GitHub 온보딩 대상과 오류의 공통 계약.

1. 조직·호스트 입력을 확인한다.
2. 두 온보딩 경로가 같은 오류 코드와 원본 주소를 쓴다.
"""

import logging
import re

from cremore.config import GITHUB_WEB_URL
from cremore.engine.github.host_engine import normalize_host, web_base
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

_ORG = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?")

class OnboardingValueError(ValueError):
    """온보딩 입력·계획을 거절하는 고정 코드"""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def organization_target(provider, edition, values):
    """
    마법사의 대상 입력 정리

    개인 계정·Server 관리 범위는 전용 모듈이 정리한다. 형식이 아니면 OnboardingValueError(GITHUB_ORGANIZATION_INVALID·
    GITHUB_ENTERPRISE_INVALID·GITHUB_HOST_INVALID)를 올린다.

    Args:
        provider: SaaS·클라우드 ('github')
        edition: 에디션 ('enterprise_cloud'·'dedicated'·'enterprise_server')
        values: 입력 (organization·enterprise·host·scope)

    Returns:
        dict: organization과, 있으면 소문자 enterprise·정규화한 host
    """
    organization = values.get("organization", "")
    enterprise = values.get("enterprise", "")
    if not organization and edition == "enterprise_cloud" and _ORG.fullmatch(enterprise):
        return {"enterprise": enterprise.lower()}
    if not _ORG.fullmatch(organization):
        raise OnboardingValueError("GITHUB_ORGANIZATION_INVALID")
    out = {"organization": organization}
    if values.get("enterprise"):
        if not _ORG.fullmatch(values["enterprise"]):
            raise OnboardingValueError("GITHUB_ENTERPRISE_INVALID")
        out["enterprise"] = values["enterprise"].lower()
    if edition in ("dedicated", "enterprise_server"):
        try:
            host = normalize_host(values.get("host"))
        except ValueError:
            logger.debug("organization_target: operation could not complete", exc_info=True, extra=STACK_ONLY)
            raise OnboardingValueError("GITHUB_HOST_INVALID") from None
        if not host or host.endswith(".ghe.com") != (edition == "dedicated"):
            raise OnboardingValueError("GITHUB_HOST_INVALID")
        out["host"] = host
    return out


def origin(connection):
    """연결의 웹 origin

    Args:
        connection: 선택적 target.host를 가진 GitHub 연결 레코드.

    Returns:
        str: 정규화한 웹 origin. GitHub.com 연결이면 공개 웹 origin을 반환한다.
    """
    host = connection["target"].get("host")
    return web_base(host) if host else GITHUB_WEB_URL
