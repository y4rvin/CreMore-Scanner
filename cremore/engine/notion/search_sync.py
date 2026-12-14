"""
승인된 페이지에 대해 Notion 검색이 알려 주는 것: 실행 계획용 머리 정보와 지난번 이후 바뀐 페이지(변경 피드)

변경 피드는 cremore.service.change_feed_service가 부른다. 둘 다 ``POST /v1/search``로 페이지를 최근 편집 순으로 돌며,
수집기의 간격·예산이 걸린 요청과 그 Notion-Version을 쓴다(2025-09-03부터 데이터베이스 결과와 부모가 데이터 소스가
됐지만, 여기서 읽는 페이지의 id·url·제목·편집 시각은 모양이 그대로다). 검색은 편집보다 조금 늦고 여러 이유(공유, 색인
지연, 휴지통)로 페이지를 빠뜨리므로, 검색에서 찾지 못한 페이지는 자기 머리 정보를 따로 읽고 삭제는 보고하지 않는다.
[Search](https://developers.notion.com/reference/post-search)
"""

from __future__ import annotations

import datetime as _dt
import logging
import math
import re

from cremore.config import (
    NOTION_SEARCH_BUDGET_EXTRA_REQUESTS,
    NOTION_SEARCH_BUDGET_MULTIPLIER,
    NOTION_SEARCH_BUDGET_PAGE_SIZE,
)
from cremore.config import NOTION_SEARCH_MAX_WINDOW as MAX_WINDOW
from cremore.config import NOTION_SEARCH_OVERLAP as OVERLAP
from cremore.engine.collector.change_contract_engine import Changes
from cremore.engine.collector.collector_base_engine import (
    CollectorError,
    RequestBudget,
    RequestBudgetExceeded,
)
from cremore.engine.notion.content_engine import page_title, page_url, safe_title
from cremore.engine.notion.page_collector_sync import NotionCollector, timestamp, trashed
from cremore.engine.notion.page_identity_engine import approved_pages
from cremore.engine.notion.request_pacing_engine import SlotsOnly
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

_PAGE_ID = re.compile(r"[0-9a-f]{32}")
_MAX_TEXT = 2048


class _WalkCap(RequestBudgetExceeded):
    """한 바퀴 검색 자체의 요청 상한: 닿으면 검색을 일찍 끝낼 뿐 실패가 아니다"""


class _CappedBudget:
    """이 검색의 상한 아래에서 요청마다 실행 예산을 차감"""

    def __init__(self, budget, cap):
        self.budget, self.left = budget, cap

    def consume(self):
        """요청 하나를 씀: 상한에 닿으면 _WalkCap, 아니면 실행 예산도 차감"""
        if self.left <= 0:
            raise _WalkCap()
        self.budget.consume()
        self.left -= 1


def _identity(page_id) -> str:
    """페이지 id를 하이픈 없는 소문자로"""
    return str(page_id).replace("-", "").lower()


def _notion(payload, http_client, budget, *, feed=False):
    """검색에 쓸 NotionCollector(feed면 대기를 기다리지 않는 limiter)"""
    # 모든 변경 피드처럼 생성기를 받거나 클라이언트를 받는다
    client = http_client() if callable(http_client) else http_client
    notion = NotionCollector(client, payload.get("token") or "", request_budget=budget)
    if feed:  # 제어 루프에서 조회: 대기를 기다리지 않는다(cremore.engine.notion.request_pacing_engine.SlotsOnly)
        notion.rate_limiter = SlotsOnly(notion.rate_limiter)
    return notion


def _header(item):
    """완전한 페이지 결과의 ``(identity, {"url", "title", "last_edited_time"})``, 아니면 None"""
    identity = _identity(item.get("id", ""))
    url, edited = item.get("url"), item.get("last_edited_time")
    try:
        title = page_title(item)
    except TypeError:  # 텍스트가 아닌 제목 구간
        logger.debug("_header: handled exception", exc_info=True, extra=STACK_ONLY)
        return None
    if (item.get("object") != "page" or not _PAGE_ID.fullmatch(identity) or not isinstance(url, str)
            or not url or len(url) > _MAX_TEXT or len(title) > _MAX_TEXT
            or not isinstance(edited, str) or timestamp(edited) is None or trashed(item)):
        return None  # 부분·이상한·휴지통 결과: 그 페이지는 자기 머리 정보를 따로 읽는다(휴지통이면 수집기가 지워진 것으로 확인한다)
    return identity, {"url": page_url(item), "title": safe_title(item), "last_edited_time": edited}


def plan_metadata(payload, roots, *, http_client, request_budget) -> dict:
    """
    한 바퀴 검색이 찾은 승인 페이지의 머리 정보

    모든 승인 페이지를 찾으면 멈추고, 승인 페이지 A개에 대해 요청을 min(ceil(A/100)*3 + 10, A)번까지만 보낸다:
    승인 범위보다 훨씬 큰 워크스페이스도 최근 편집 페이지의 앞부분만큼만 쓰고, 검색이 아낄 수 있는 머리 정보
    읽기보다 많은 요청을 쓰지 않는다. ``observed_at``은 검색 시작 시각이다: 수집기는 더 오래된 메타데이터로 페이지가
    바뀌지 않았다고 정하지 않는다. 요청 예산이 떨어지면 상한처럼 검색을 끝내고 찾은 것은 남긴다. 실행의 다른
    멈춤(취소, lease 잃음)은 Notion 실패가 아니므로 그대로 올린다.

    Args:
        payload: 작업 payload (token)
        roots: 승인된 루트
        http_client: HTTP 클라이언트 또는 그 생성기
        request_budget: 실행 요청 예산 (없으면 새 예산)

    Returns:
        dict: 페이지 id(소문자 16진수 32자) -> {"url", "title", "last_edited_time", "observed_at"},
            Notion이 실패하거나 모르는 모양으로 답하면 {}
    """
    wanted = {_identity(page) for root in roots for page in approved_pages(root)}
    if not wanted:
        return {}
    observed = _dt.datetime.now(_dt.UTC).isoformat()
    cap = min(math.ceil(len(wanted) / NOTION_SEARCH_BUDGET_PAGE_SIZE) * NOTION_SEARCH_BUDGET_MULTIPLIER + NOTION_SEARCH_BUDGET_EXTRA_REQUESTS, len(wanted))
    notion = _notion(payload, http_client, _CappedBudget(request_budget or RequestBudget(), cap))
    found = {}
    try:
        for result in notion.search():
            for item in result["results"]:
                header = _header(item)
                if header is not None and header[0] in wanted:
                    found[header[0]] = {**header[1], "observed_at": observed}
            if len(found) == len(wanted):
                break
    except RequestBudgetExceeded as error:
        # 이 검색의 상한이나 실행 예산: 나머지는 자기 머리 정보를 따로 읽는다
        logger.debug("plan_metadata: %s ignored", type(error).__name__, exc_info=True, extra=STACK_ONLY)
    except CollectorError as exc:
        logger.debug("plan_metadata: handled exception", exc_info=True, extra=STACK_ONLY)
        if not exc.code.startswith("NOTION_"):
            raise
        return {}  # 실패했거나 모양이 틀린 검색: 모든 페이지가 대신 자기 머리 정보를 읽는다
    return found


def changes_since_batch(payload, roots, states, *, http_client, request_budget):
    """
    루트마다 지난번 이후 고친 승인 페이지

    커서는 이전 조회의 시작 시각이다. 최근 편집 순으로 한 바퀴 돌며 결과가 가장 오래된 커서에서 OVERLAP을 뺀
    시각보다 오래되면 멈추고, 루트마다 자기 창 안에서 고친 승인 페이지를 가져간다. 한 번도 보지 않은 루트는 이번
    조회의 시작만 기록한다(그 상태를 정한 스캔이 현재까지를 다룬다). 일찍 멈춘 검색도 창 전체를 읽은 루트에는 답한다.
    나머지는 예산이나 Notion 자체 목록이 끝났으면 전체를 읽게 해(DELTA) 창이 끝없이 길어지지 않게 커서를 옮기고,
    검색이 실패했으면 그 오류를 받아 다음 조회에서 다시 읽는다. 검색은 작업자 제어 루프에서 돌므로 429 뒤 연결의
    대기를 기다리지 않는다: 곧바로 NOTION_RATE_LIMITED로 실패하고 커서는 그대로 둔다.

    Args:
        payload: 작업 payload (token)
        roots: 승인된 루트
        states: 루트별 지난 피드 상태 (cursor)
        http_client: HTTP 클라이언트 또는 그 생성기
        request_budget: 요청 예산

    Returns:
        dict: resource_id -> Changes, 검색이 실패한 루트는 그 CollectorError
    """
    now = _dt.datetime.now(_dt.UTC)
    head = now.isoformat()
    out, known = {}, []
    for root in roots:
        cursor = (states.get(root["resource_id"]) or {}).get("cursor")
        since = timestamp(cursor) if cursor else None
        if not cursor:
            out[root["resource_id"]] = Changes(head=head)
        elif since is None or now - since > MAX_WINDOW:
            reason = "NOTION_WINDOW_TOO_OLD" if since else "NOTION_CURSOR_INVALID"
            out[root["resource_id"]] = Changes(head=head, paths=None, reason=reason)
        else:
            pages = {_identity(page): page for page in approved_pages(root)}
            known.append((root, since - OVERLAP, pages))
    if not known:
        return out
    floor = min(bound for _root, bound, _pages in known)
    edited, oldest, reached, limited, failure = [], None, False, False, None
    try:
        for result in _notion(payload, http_client, request_budget, feed=True).search():
            for item in result["results"]:
                when = timestamp(item.get("last_edited_time"))
                if when is not None and when < floor:
                    reached = True  # 최근 순 정렬: 나머지는 더 오래됐다
                    break
                # 시각이 없는 결과는 이웃 사이에 정렬된 것이므로 읽는다
                edited.append((_identity(item.get("id", "")), when))
                if when is not None and (oldest is None or when < oldest):
                    oldest = when
            status = result.get("request_status")
            limited = limited or (isinstance(status, dict) and status.get("type") == "incomplete")
            if reached:
                break
    except CollectorError as exc:
        failure = exc
    whole = reached or (failure is None and not limited)
    for root, bound, pages in known:
        # 읽은 가장 오래된 편집보다 뒤에 시작하는 창은 다 읽었다. 바로 그 시각에 시작하는 창은 아니다
        # (읽지 않은 응답에 같은 분의 페이지가 더 있을 수 있다).
        if not whole and (oldest is None or bound <= oldest):
            if isinstance(failure, RequestBudgetExceeded):
                out[root["resource_id"]] = Changes(head=head, paths=None, reason="NOTION_FEED_BUDGET")
            elif failure is not None:
                out[root["resource_id"]] = failure
            else:  # Notion이 창에 못 미쳐 목록을 멈춤
                out[root["resource_id"]] = Changes(head=head, paths=None, reason="NOTION_SEARCH_INCOMPLETE")
            continue
        paths = [pages[identity] for identity, when in edited
                 if identity in pages and (when is None or when >= bound)]
        out[root["resource_id"]] = Changes(head=head, paths=list(dict.fromkeys(paths)), reason="search")
    return out
