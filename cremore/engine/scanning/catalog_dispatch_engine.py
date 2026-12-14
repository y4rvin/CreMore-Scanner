"""
명시적으로 등록한 source 라이브러리로 보내는 메타데이터 전용 카탈로그 조회
"""
from __future__ import annotations

import datetime as _dt
from collections.abc import Callable

from cremore.config import CATALOG_MAX_LISTED as MAX_LISTED
from cremore.engine.collector.collector_base_engine import CollectorError, RequestBudget
from cremore.engine.source.source_registry_engine import PROVIDERS

__all__ = ["MAX_LISTED", "list_resources"]

def _now() -> _dt.datetime:
    return _dt.datetime.now(_dt.UTC)


def list_resources(payload: dict, *, s3_client: Callable[[], object] | None = None,
                   http_client: Callable[[], object] | None = None, now: _dt.datetime | None = None,
                   request_budget: RequestBudget | None = None, progress: dict | None = None,
                   deadline: float | None = None) -> tuple[list[dict], str]:
    """
    catalog-refresh payload의 (리소스, 완전성)

    ``payload["reference"]``는 이미 승인한 참조 하나를 확인하는 일로 좁히고, ``payload["query"]``는 명시적인 Notion 제목
    검색을 돈다. 둘 다 worker가 카탈로그에 합치며, 일반 새로 고침은 카탈로그를 바꾼다.

    Args:
        payload: catalog-refresh 작업 payload (provider·connection_kind·connection_id 등)
        s3_client: S3 클라이언트 생성기
        http_client: HTTP 클라이언트 생성기
        now: 현재 시각 (없으면 지금)
        request_budget: 요청 예산 (없으면 기본 예산)
        progress: 나눠 이어 읽기의 자리(그 SaaS·클라우드 모듈이 RESUMABLE_LISTING일 때만 넘긴다)
        deadline: 이 구간을 멈출 시각(time.monotonic)

    Returns:
        tuple[list[dict], str]: (리소스 목록, 완전성)

    Raises:
        CollectorError: UNSUPPORTED_PROVIDER 또는 SaaS·클라우드 모듈의 오류
    """

    provider = payload.get("provider", "")
    kind, cid = payload["connection_kind"], payload["connection_id"]
    now = now or _now()
    request_budget = request_budget or RequestBudget()
    module = PROVIDERS.get(provider)
    if module is None:
        raise CollectorError("UNSUPPORTED_PROVIDER", provider or "unknown")
    resumable = ({"progress": progress, "deadline": deadline}
                 if progress is not None and getattr(module, "RESUMABLE_LISTING", False) else {})
    return module.list_resources(payload, kind, cid, s3_client=s3_client,
        http_client=http_client, now=now, request_budget=request_budget, **resumable)
