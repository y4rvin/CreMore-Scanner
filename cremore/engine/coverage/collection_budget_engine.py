"""
SaaS·클라우드 인벤토리 읽기가 함께 쓰는 요청 예산·관측 목록·값 지문

예산이나 페이지 한도에 걸리면 CollectionLimit으로 멈춘다. 범위 밖·미해결 항목은 이유(reason)로 남겨
부분 수집을 빈 목록이나 완전 수집으로 처리하지 않는다.
"""
from __future__ import annotations

import json
from datetime import datetime

from cremore.engine.coverage.coverage_model import (
    ConnectionSpec,
    Observation,
    in_scope,
)
from cremore.engine.coverage.vault_hasher_engine import hash_value


class CollectionLimitError(ValueError):
    """수집 한도에 걸린 오류. 메시지는 REQUEST_LIMIT·RECORD_LIMIT·PAGINATION_INCOMPLETE·PAGINATION_LOOP 같은 코드다"""


class Collection:
    """
    연결 하나를 읽는 동안의 수집 상태: 요청 예산, 관측 목록, 부분 수집 이유

    checkpoint는 SaaS·클라우드 요청 전후에 부르는 확인 함수다. 작업 lease·승인·연결 범위가 바뀌었으면 예외로
    수집을 멈춘다(없으면 아무것도 하지 않는다).
    """

    def __init__(self, spec: ConnectionSpec, *, checkpoint=None):
        self.spec = spec
        self.items: list[Observation] = []
        self.reasons: set[str] = set()
        self.requests = 0
        self.checkpoint = checkpoint or (lambda: None)

    def charge(self):
        """checkpoint를 확인하고 요청 예산을 하나 씀(예산을 다 쓰면 CollectionLimitError('REQUEST_LIMIT'))"""
        self.checkpoint()
        if self.requests >= self.spec.max_requests:
            raise CollectionLimitError("REQUEST_LIMIT")
        self.requests += 1

    def call(self, fn, **kwargs):
        """
        요청 예산을 하나 쓰고 SaaS·클라우드 API를 호출한 뒤 checkpoint를 다시 확인

        호출이 실패해도 checkpoint를 먼저 확인한다(lease·승인 변경 오류가 SaaS·클라우드 오류보다 우선).
        호출 뒤 checkpoint가 실패하면 응답의 Body 스트림(예: S3 get_object)을 닫고 예외를 올린다.

        Args:
            fn: SaaS·클라우드 SDK 함수 (예: client.list_users)
            **kwargs: fn에 넘길 인자

        Returns:
            dict: SaaS·클라우드 응답
        """
        self.charge()
        try:
            response = fn(**kwargs)
        except Exception:
            self.checkpoint()
            raise
        try:
            self.checkpoint()
        except Exception:
            body = response.get("Body") if isinstance(response, dict) else None
            if body is not None and callable(getattr(body, "close", None)):
                body.close()
            raise
        return response

    def add(self, item):
        """
        관측 하나를 목록에 추가

        레코드 예산을 넘으면 CollectionLimitError('RECORD_LIMIT')을 던진다. 연결 범위 밖의 관측은 버리고
        PROVIDER_SCOPE_MISMATCH 이유를 남긴다. UNRESOLVED 관측은 그 이유도 함께 남긴다.

        Args:
            item: Observation
        """
        if len(self.items) >= self.spec.max_records:
            raise CollectionLimitError("RECORD_LIMIT")
        if not in_scope(self.spec, item):
            self.reasons.add("PROVIDER_SCOPE_MISMATCH")
            return
        self.items.append(item)
        if item.evidence == "UNRESOLVED":
            self.reasons.add(item.reason)

    def unresolved(self, location, reason):
        """
        확인하지 못한 위치와 이유를 UNRESOLVED로 남김.

        Args:
            location: Observation의 위치 필드 (예: {'reference': ..., 'account_id': ..., 'region': ...})
            reason: 이유 코드 (예: 'IAM_KEY_LIST_DENIED')
        """
        self.reasons.add(reason)
        self.add(Observation(**location, evidence="UNRESOLVED", reason=reason))

    def value(self, engine, value, location):
        """
        수집한 값을 메모리에서 지문 관측으로 바꿔 추가(원문은 남기지 않는다)

        Args:
            engine: 탐지 엔진 (설치 지문 키와 탐지 규칙을 씀)
            value: 읽은 값, bytes가 아니면 문자열은 UTF-8, 그 밖은 JSON으로 인코딩
            location: Observation의 위치 필드
        """
        if not isinstance(value, bytes):
            value = value.encode() if isinstance(value, str) else json.dumps(value, ensure_ascii=False).encode()
        items = hash_value(engine, value, location, max_bytes=self.spec.max_value_bytes)
        for item in items:
            self.add(item)

    @property
    def status(self):
        """
        수집 결과 상태

        Returns:
            str: 이유가 없으면 COMPLETE, 이유가 있고 작업 보고(OPERATION) 밖의 관측이 있으면 PARTIAL,
            이유만 있으면 FAILED
        """
        data = any(item.evidence != "OPERATION" for item in self.items)
        return ("PARTIAL" if data else "FAILED") if self.reasons else "COMPLETE"

    def pages(self, fn, field, *, token_in="Marker", token_out="Marker", **kwargs):
        """
        페이지 응답을 끝까지 따라가며 항목을 하나씩 돌려줌

        토큰 없이 IsTruncated면 PAGINATION_INCOMPLETE, 같은 토큰이 다시 오면 PAGINATION_LOOP로 멈춘다.

        Args:
            fn: SaaS·클라우드 SDK 목록 함수
            field: 응답에서 항목 목록을 담은 필드 (예: 'Users')
            token_in: 다음 요청에 토큰을 넣을 인자 이름 (예: 'NextToken')
            token_out: 응답에서 다음 토큰을 담은 필드 이름
            **kwargs: fn에 넘길 인자

        Returns:
            Iterator: 각 페이지의 field 항목
        """
        seen = set()
        while True:
            response = self.call(fn, **kwargs)
            yield from response.get(field, [])
            token = response.get(token_out)
            if not token:
                if response.get("IsTruncated"):
                    raise CollectionLimitError("PAGINATION_INCOMPLETE")
                return
            if token in seen:
                raise CollectionLimitError("PAGINATION_LOOP")
            seen.add(token)
            kwargs[token_in] = token


def iso(value):
    """
    SaaS·클라우드 응답의 시각을 ISO 문자열로 바꿈

    Args:
        value: datetime 또는 이미 문자열인 값

    Returns:
        str: ISO 문자열, datetime이 아니면 값 그대로(None·빈 값은 '')

    Examples:
        datetime(2026, 1, 1, tzinfo=UTC) -> '2026-01-01T00:00:00+00:00'
        None -> ''
    """
    return value.isoformat() if isinstance(value, datetime) else value or ""
