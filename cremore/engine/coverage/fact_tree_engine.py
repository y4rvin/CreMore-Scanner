"""
응답이 평범한 JSON인 SaaS·클라우드가 함께 쓰는 승인 이름 사실(fact) 트리

응답 문법에 고유 규칙이 필요한 SaaS·클라우드는 자기 작성기를 둔다. 이 작성기는 공통 모델이 거절하는 것만 거절한다:
승인되지 않은 이름, 깊이, 노드 수, 타입 모델이 거절한 값. 거절한 값은 레코드에 다시 담지 않고 경로와 이유만
생략(omission)으로 남는다.
"""

from __future__ import annotations

import hashlib
import logging

from pydantic import ValidationError

from cremore.engine.coverage.metadata_model import (
    FACT_NAMES,
    MetadataFact,
    MetadataOmission,
    metadata_text,
)
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)


class FactWriter:
    """사실 트리 작성기: 중첩 필드도 모두 승인된 이름이어야 하며 거절한 값은 다시 담지 않는다"""

    def __init__(self):
        self.omissions = []
        self.count = 0

    def omit(self, path, reason):
        """
        생략 항목 하나를 남김(최대 511개)

        경로가 안전하지 않거나 512자를 넘으면 경로 대신 'field/<SHA-256>'을 남긴다.

        Args:
            path: 필드 경로 (예: 'permissions/admin')
            reason: 이유 코드 (예: 'UNAPPROVED_METADATA_FIELD')
        """
        if len(self.omissions) >= 511:
            return
        try:
            safe = metadata_text(path)
            if len(safe) > 512:
                raise ValueError("PATH_LIMIT")
        except ValueError:
            safe = "field/" + hashlib.sha256(path.encode()).hexdigest()
        self.omissions.append(MetadataOmission(path=safe, reason=reason))

    def fact(self, name, value, path, depth=1):
        """
        값 하나를 사실(MetadataFact)로 바꿈

        승인되지 않은 이름, 깊이 6 초과, 전체 노드 2,048개 초과는 생략한다. 객체·배열은 자식을 512개까지만 담고,
        타입 모델이 거절한 값은 INVALID 사실과 생략으로 남긴다.

        Args:
            name: 필드 이름 (FACT_NAMES에 있어야 함)
            value: SaaS·클라우드 응답 값
            path: 생략 기록에 쓸 경로
            depth: 현재 깊이

        Returns:
            MetadataFact | None: 사실, 생략했으면 None
        """
        if name not in FACT_NAMES:
            self.omit(path, "UNAPPROVED_METADATA_FIELD")
            return None
        if depth > 6 or self.count >= 2048:
            self.omit(path, "METADATA_FACT_LIMIT")
            return None
        self.count += 1
        if value is None:
            return MetadataFact(name=name, state="NULL")
        if isinstance(value, dict):
            children = []
            for key, item in value.items():
                if len(children) == 512:
                    self.omit(path, "METADATA_FACT_LIMIT")
                    break
                child = self.fact(str(key), item, path + "/" + str(key), depth + 1)
                if child is not None:
                    children.append(child)
            return MetadataFact(name=name, container="object", children=children)
        if isinstance(value, list) and any(
            isinstance(item, (dict, list)) or item is None for item in value
        ):
            if depth == 6:
                self.omit(path, "METADATA_FACT_LIMIT")
                return MetadataFact(name=name, state="INVALID", reason="METADATA_FACT_LIMIT")
            children = []
            for index, item in enumerate(value[:512]):
                if self.count >= 2048:
                    self.omit(path, "METADATA_FACT_LIMIT")
                    break
                child = self.fact("entry", item, path + "/" + str(index), depth + 1)
                if child is not None:
                    children.append(child)
            if len(value) > 512:
                self.omit(path, "METADATA_FACT_LIMIT")
            return MetadataFact(name=name, container="array", children=children)
        try:
            return MetadataFact(name=name, value=value)
        except (ValidationError, ValueError):
            logger.debug("fact: handled exception", exc_info=True, extra=STACK_ONLY)
            self.omit(path, "INVALID_METADATA_VALUE")
            return MetadataFact(name=name, state="INVALID", reason="INVALID_METADATA_VALUE")

    def facts(self, value):
        """
        dict의 최상위 키마다 사실을 만듦

        Args:
            value: SaaS·클라우드 응답 dict

        Returns:
            list[MetadataFact]: 생략하지 않은 사실
        """
        output = []
        for key, item in value.items():
            fact = self.fact(key, item, key)
            if fact is not None:
                output.append(fact)
        return output


def unpack_facts(facts):
    """
    저장된 사실 목록을 dict로 되돌림

    Args:
        facts: 사실 dict 목록 (MetadataFact.model_dump 모양)

    Returns:
        dict: {이름: 값}, NULL·INVALID는 None, MISSING 사실은 뺀다

    Examples:
        [{'name': 'enabled', 'state': 'PRESENT', 'value': True}] -> {'enabled': True}
    """
    def unpack(fact):
        if fact["state"] in {"NULL", "INVALID"}:
            return None
        if fact.get("container") == "object":
            return unpack_facts(fact.get("children", []))
        if fact.get("container") == "array":
            return [unpack(child) for child in fact.get("children", [])]
        return fact.get("value")

    return {fact["name"]: unpack(fact) for fact in facts if fact["state"] != "MISSING"}
