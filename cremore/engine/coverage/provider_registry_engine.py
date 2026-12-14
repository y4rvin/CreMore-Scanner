"""
schema 2 metadata 수집 adapter의 명시적 등록(같은 프로세스 안에서 import)

등록되지 않은 SaaS·클라우드는 METADATA_ADAPTER_UNAVAILABLE로 거절하며 다른 adapter로 대체하지 않는다.
"""

import logging
from dataclasses import dataclass
from importlib import import_module

from cremore.engine.coverage.collector_runtime_engine import CollectorRuntime
from cremore.engine.coverage.coverage_error import CoverageError
from cremore.engine.entra.metadata_adapter_engine import DESCRIPTOR as ENTRA
from cremore.engine.gcp.key_inventory_descriptor import DESCRIPTOR as GCP
from cremore.engine.github.metadata.metadata_descriptor import DESCRIPTOR as GITHUB
from cremore.engine.gitlab.inventory.inventory_descriptor import DESCRIPTOR as GITLAB
from cremore.engine.notion.inventory.inventory_descriptor import DESCRIPTOR as NOTION
from cremore.engine.okta.token_inventory_sync import DESCRIPTOR as OKTA
from cremore.engine.slack.inventory.inventory_descriptor import DESCRIPTOR as SLACK
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class AdapterRegistration:
    """
    SaaS·클라우드 adapter 하나의 등록 정보

    module은 adapter 모듈 경로, descriptor는 온보딩 descriptor다. 나머지 표시는 adapter가 받는 선택 기능이다:
    value_context(값 지문 맥락), recollection(재수집 계획), comparison(실행 비교),
    export_control(GitHub 내보내기 제어, github_export_store.ExportControl).
    """

    module: str
    descriptor: dict[str, object]
    value_context: bool = False
    recollection: bool = False
    comparison: bool = False
    # 기계가 제출한 레코드는 adapter의 validate_machine_record를 통과해야 하며, adapter를 불러올 때 그 함수가 있어야 한다.
    machine_guard: bool = False
    export_control: bool = False
    # credential_owner(row)로 발급 자격증명의 소유 계정(서비스 쪽 이름 — 사람 디렉터리와 잇지 않는다)을 알려 주는 모듈
    owners: str = ""


ADAPTERS = {
    "entra": AdapterRegistration("cremore.engine.entra.metadata_adapter_engine", ENTRA, machine_guard=True),
    # 재수집은 설치 확인뿐이다(plan_recollection이 다른 재시도는 거절한다).
    "github": AdapterRegistration("cremore.engine.github.metadata.metadata_adapter_engine", GITHUB, value_context=True, export_control=True,
                                  recollection=True, owners="cremore.engine.github.metadata.owner_engine"),
    # Okta API 토큰 목록(서비스 앱, 값과 사람 프로필은 남기지 않는다)
    "okta": AdapterRegistration("cremore.engine.okta.metadata_adapter_engine", OKTA, machine_guard=True),
    # Google Cloud 연결의 하위 수집: 승인한 프로젝트의 서비스 계정·키 목록(읽기 전용)
    "gcp": AdapterRegistration("cremore.engine.gcp.key_inventory_sync", GCP, machine_guard=True),
    # GitLab 연결의 하위 수집(같은 수집 토큰): 발급 목록(회사 계정 토큰·SSH 키의 주인은 그 계정)
    "gitlab": AdapterRegistration("cremore.engine.gitlab.inventory.inventory_sync", GITLAB, machine_guard=True, value_context=True,
                                  owners="cremore.engine.gitlab.inventory.owner_engine"),
    # Notion 연결의 하위 수집: Enterprise 개인 액세스 토큰 목록(주인은 만든 사람)
    "notion": AdapterRegistration("cremore.engine.notion.inventory.inventory_sync", NOTION, machine_guard=True,
                                  owners="cremore.engine.notion.inventory.owner_engine"),
    # Slack 연결의 하위 수집: Enterprise 앱 설치 목록(설치한 사람은 만든 사람일 뿐이라 주인 모듈을 두지 않는다)
    "slack": AdapterRegistration("cremore.engine.slack.inventory.inventory_sync", SLACK, machine_guard=True),
}


def collector_for(provider: str) -> CollectorRuntime:
    """
    등록된 SaaS·클라우드의 adapter를 불러와 수집기 runtime으로 묶음

    등록·import·필수 함수(collect_pages·validate_spec·validate_record와 등록이 선언한 선택 함수) 중
    하나라도 없으면 METADATA_ADAPTER_UNAVAILABLE로 거절한다.

    Args:
        provider: SaaS·클라우드 이름 (예: 'github')

    Returns:
        CollectorRuntime: adapter와 선언한 선택 기능
    """
    registration = ADAPTERS.get(provider)
    if registration is None:
        raise CoverageError("METADATA_ADAPTER_UNAVAILABLE")
    try:
        adapter = import_module(registration.module)
    except ImportError as exc:
        logger.debug("collector_for: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        raise CoverageError("METADATA_ADAPTER_UNAVAILABLE") from None
    if not all(callable(getattr(adapter, method, None)) for method in ("collect_pages", "validate_spec", "validate_record")):
        raise CoverageError("METADATA_ADAPTER_UNAVAILABLE")
    planner = getattr(adapter, "plan_recollection", None) if registration.recollection else None
    if registration.recollection and not callable(planner):
        raise CoverageError("METADATA_ADAPTER_UNAVAILABLE")
    if registration.machine_guard and not callable(getattr(adapter, "validate_machine_record", None)):
        raise CoverageError("METADATA_ADAPTER_UNAVAILABLE")
    comparison = getattr(adapter, "_compare_runs", None) if registration.comparison else None
    if registration.comparison and not callable(comparison):
        raise CoverageError("METADATA_ADAPTER_UNAVAILABLE")
    return CollectorRuntime(adapter=adapter, uses_value_context=registration.value_context,
                            uses_export_control=registration.export_control,
                            planner=planner, comparison=comparison,
                            optional_secret_roles=frozenset(registration.descriptor.get("optional_secret_roles", ())))


def adapter_for(provider):
    """
    SaaS·클라우드 adapter 모듈(SaaS·클라우드별 레코드·재실행 helper가 쓰는 호환 진입점)

    Args:
        provider: SaaS·클라우드 이름

    Returns:
        module: adapter 모듈
    """
    return collector_for(provider).adapter


def validate_spec(spec):
    """
    연결 spec을 SaaS·클라우드 adapter로 검사

    Args:
        spec: MetadataConnectionSpec

    Returns:
        module: 검사한 adapter 모듈
    """
    collector = collector_for(spec.provider)
    collector.validate_spec(spec)
    return collector.adapter


def validate_record(spec, record, *, trusted_discovery=False):
    """
    레코드 하나가 연결 spec과 SaaS·클라우드 문법에 맞는지 검사

    Args:
        spec: MetadataConnectionSpec
        record: metadata 레코드
        trusted_discovery: True면 worker가 직접 수집한 레코드(수집기 토큰 제출이 아님)라
            기계 제출 검사(validate_machine_record)를 건너뜀

    Returns:
        bool: 맞으면 True, 거절하거나 검사 중 TypeError·ValueError가 나면 False
    """
    adapter = validate_spec(spec)
    try:
        if not adapter.validate_record(spec, record):
            return False
        if not trusted_discovery:
            guard = getattr(adapter, "validate_machine_record", None)
            # 객체 문법만으로 정확한 범위가 입증되는 SaaS·클라우드만 이 검사를 생략할 수 있다. machine_guard를 선언한 등록은
            # 더 엄격한 검사가 필요하다. collector_for가 이미 그 함수 없는 adapter를 거절하며, 이 검사는 다중 방어로 남긴다.
            if guard is None and ADAPTERS[spec.provider].machine_guard:
                return False
            if guard is not None and not guard(spec, record):
                return False
    except (TypeError, ValueError) as exc:
        logger.debug("validate_record: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return False
    return True
