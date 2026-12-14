"""
SaaS·클라우드 연결마다 받는 설정 목록(온보딩이 추측하지 않도록)

대시보드는 SaaS·클라우드의 edition·scope 종류·비밀 역할을 레코드 모델에서 알 수 없다(각 adapter의 validate_spec에 있다).
이 모듈은 SaaS·클라우드가 소유한 descriptor를 등록 순서대로 보여 준다. 항목마다 SaaS·클라우드가 입증하지 않는 것도
입증하는 것만큼 분명하게 적는다.
"""

from __future__ import annotations

import logging

from cremore.engine.coverage.metadata_model import MetadataOptions
from cremore.engine.coverage.provider_registry_engine import ADAPTERS
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)


def _descriptor(entry):
    # 온보딩과 수집이 같은 옵션 기본값을 쓴다. SaaS·클라우드가 정한 값(소스 선택 포함)이 우선한다.
    defaults = entry.get("defaults", {})
    options = MetadataOptions().model_dump()
    return {**entry, "defaults": {**defaults, "options": {
        **{name: options[name] for name in entry.get("options", [])},
        **defaults.get("options", {}),
    }}}


PROVIDERS = tuple(_descriptor(registration.descriptor) for registration in ADAPTERS.values())
_BY_NAME = {entry["provider"]: entry for entry in PROVIDERS}


def catalog():
    """
    adapter가 실제로 설치된 SaaS·클라우드의 descriptor 목록

    Returns:
        list[dict]: 등록 순서의 descriptor 사본, adapter를 불러올 수 없는 SaaS·클라우드는 뺀다
    """
    from cremore.engine.coverage.coverage_store import CoverageError
    from cremore.engine.coverage.provider_registry_engine import adapter_for

    result = []
    for entry in PROVIDERS:
        try:
            adapter_for(entry["provider"])
        except CoverageError as exc:
            logger.debug("catalog: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            continue
        result.append(dict(entry))
    return result


def descriptor(provider):
    """
    SaaS·클라우드 하나의 descriptor

    Args:
        provider: SaaS·클라우드 이름 (예: 'github', 'okta', 'aws_iam')

    Returns:
        dict | None: 옵션 기본값을 채운 descriptor, 등록되지 않은 SaaS·클라우드면 None
    """
    return _BY_NAME.get(provider)
