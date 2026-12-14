"""
worker와 독립된 metadata 수집기 실행 계약

SaaS·클라우드 모듈은 자기 collect_pages 진입점을 그대로 둔다. adapter가 받는 선택 worker 기능(value_context 등)은
등록(provider_registry_engine)이 선언하며, 함수 인자 이름만으로 지원한다고 보지 않는다.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any, Protocol

# coverage_store가 아니라 coverage_error에서 가져온다: 실행 계약이 SQLAlchemy를 끌어오면 안 된다.
from cremore.engine.coverage.coverage_error import CoverageError
from cremore.engine.coverage.metadata_model import MetadataConnectionSpec, MetadataPage
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

RecordReader = Callable[[], Iterable[dict[str, Any]]]


class ProviderAdapter(Protocol):
    """SaaS·클라우드 adapter 모듈이 갖춰야 할 함수(collect_pages·validate_spec)"""

    # adapter마다 받는 transport·선택 기능이 다르다. 호출자는 공통 타입 진입점인 CollectorRuntime을 쓴다.
    collect_pages: Callable[..., Iterable[MetadataPage]]

    # 연결 spec이 이 SaaS·클라우드의 범위 규칙에 맞는지 검사한다(맞지 않으면 예외). 인자: spec은 연결 spec이다.
    def validate_spec(self, spec: MetadataConnectionSpec) -> None:
        """SaaS·클라우드의 범위 규칙에 맞는 수집 spec인지 검사한다.

        Args:
            spec: 형식 검증을 마친 schema 2 연결 spec.

        Returns:
            None: 허용된 spec이면 정상 반환하며 잘못된 범위는 예외로 거절한다.
        """
        ...


class RecollectionPlanner(Protocol):
    """이전 실행의 레코드에서 다시 읽을 범위를 정하는 재수집 계획 함수"""

    def __call__(
        self, records: Iterable[dict[str, Any]], *, scope_id: str | None = None,
        operations: list[str] | None = None, include_unverified: bool = False,
    ) -> dict[str, Any]: ...


class RecordComparer(Protocol):
    """커밋된 두 실행의 레코드를 비교하는 함수"""

    def __call__(
        self, before: Iterable[dict[str, Any]], after: Iterable[dict[str, Any]], *,
        spec: MetadataConnectionSpec, scope_id: str | None = None,
    ) -> dict[str, Any] | list[dict[str, Any]]: ...


@dataclass(frozen=True, slots=True, kw_only=True)
class CollectionContext:
    """
    수집 시도 한 번에 넘기는 기능 묶음

    풀린 비밀(secrets)이 들어 있으므로 이 객체를 작업 상태(task state)에 직렬화하지 않는다.
    """

    secrets: dict[str, str] = field(repr=False)
    checkpoint: dict[str, Any]
    check: Callable[[], None] = field(repr=False)
    read_records: RecordReader = field(repr=False)
    value_context: dict[str, Any] | None = field(default=None, repr=False)
    recollection_plan: dict[str, Any] | None = field(default=None, repr=False)
    export_control: Any | None = field(default=None, repr=False)
    audit_state: dict[str, Any] | None = field(default=None, repr=False)
    token_source: Callable[[], str] | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True, kw_only=True)
class CollectorRuntime:
    """등록된 adapter와 그 adapter가 받는 선택 기능(값 맥락·내보내기 제어·재수집·비교)"""

    adapter: ProviderAdapter = field(repr=False)
    uses_value_context: bool = False
    uses_export_control: bool = False
    planner: RecollectionPlanner | None = field(default=None, repr=False)
    comparison: RecordComparer | None = field(default=None, repr=False)
    # 없어도 실행할 수 있는 비밀 역할. 풀지 못한 역할은 빼고 실행한다.
    optional_secret_roles: frozenset[str] = frozenset()

    @property
    def supports_recollection(self) -> bool:
        """
        재수집 계획 함수가 등록돼 있는지

        Returns:
            bool: 있으면 True
        """
        return self.planner is not None

    @property
    def supports_comparison(self) -> bool:
        """
        실행 비교 함수가 등록돼 있는지

        Returns:
            bool: 있으면 True
        """
        return self.comparison is not None

    def compare_records(
        self, before: Iterable[dict[str, Any]], after: Iterable[dict[str, Any]], *,
        spec: MetadataConnectionSpec, scope_id: str | None = None,
    ) -> dict[str, Any] | list[dict[str, Any]]:
        """
        커밋된 두 실행을 시간 순서대로 adapter 고유 출력으로 비교

        비교 함수가 없는 adapter는 CoverageError('METADATA_COMPARISON_UNSUPPORTED')로 거절한다.

        Args:
            before: 이전 실행의 레코드
            after: 나중 실행의 레코드
            spec: 연결 spec
            scope_id: 비교할 범위 ID (없으면 전체)

        Returns:
            dict | list[dict]: adapter가 돌려준 비교 결과
        """
        if self.comparison is None:
            raise CoverageError("METADATA_COMPARISON_UNSUPPORTED")
        return self.comparison(before, after, spec=spec, scope_id=scope_id)

    def validate_spec(self, spec: MetadataConnectionSpec) -> None:
        """
        adapter의 validate_spec으로 연결 spec을 검사

        adapter의 TypeError·ValueError는 INVALID_METADATA_PROVIDER_SCOPE로 바꾼다(예외 문구를 내보내지 않는다).

        Args:
            spec: 연결 spec
        """
        try:
            self.adapter.validate_spec(spec)
        except CoverageError:
            raise
        except (TypeError, ValueError):
            logger.debug("validate_spec: handled exception", exc_info=True, extra=STACK_ONLY)
            raise CoverageError("INVALID_METADATA_PROVIDER_SCOPE") from None

    def plan_recollection(
        self, records: Iterable[dict[str, Any]], *, scope_id: str | None = None,
        operations: list[str] | None = None, include_unverified: bool = False,
    ) -> dict[str, Any]:
        """
        이전 실행의 레코드로 재수집 계획을 세움

        계획 함수가 없는 adapter는 CoverageError('METADATA_RECOLLECTION_UNSUPPORTED')로 거절한다.

        Args:
            records: 이전 실행의 레코드
            scope_id: 다시 읽을 범위 ID (없으면 전체)
            operations: 다시 실행할 작업 이름 목록 (없으면 계획 함수가 정함)
            include_unverified: 확인되지 않은 항목도 다시 읽을지

        Returns:
            dict: 재수집 계획
        """
        if self.planner is None:
            raise CoverageError("METADATA_RECOLLECTION_UNSUPPORTED")
        return self.planner(records, scope_id=scope_id, operations=operations,
                            include_unverified=include_unverified)

    def collect(
        self, spec: MetadataConnectionSpec, context: CollectionContext,
    ) -> Iterable[MetadataPage]:
        """
        adapter의 collect_pages를 등록이 허용한 기능만 넘겨 호출

        지연 스트림만 돌려준다. 레코드 검사와 저장은 호출자가 맡는다. 등록하지 않은 기능(value_context·
        export_control·재수집 계획)을 넘기면 거절한다.

        Args:
            spec: 연결 spec
            context: 이번 시도의 CollectionContext

        Returns:
            Iterable[MetadataPage]: SaaS·클라우드 페이지의 지연 스트림
        """
        kwargs: dict[str, Any] = {
            "secrets": context.secrets, "checkpoint": context.checkpoint,
            "check": context.check, "read_records": context.read_records,
        }
        if self.uses_value_context:
            kwargs["value_context"] = context.value_context
        elif context.value_context is not None:
            raise CoverageError("METADATA_VALUE_CONTEXT_UNSUPPORTED")
        if context.recollection_plan is not None:
            if not self.supports_recollection:
                raise CoverageError("METADATA_RECOLLECTION_UNSUPPORTED")
            kwargs["recollection_plan"] = context.recollection_plan
        if context.export_control is not None:
            if not self.uses_export_control:
                raise CoverageError("METADATA_EXPORT_CONTROL_UNSUPPORTED")
            kwargs["export_control"] = context.export_control
        if context.audit_state is not None:
            kwargs["audit_state"] = context.audit_state
        if context.token_source is not None:
            kwargs["token_source"] = context.token_source
        return self.adapter.collect_pages(spec, **kwargs)
