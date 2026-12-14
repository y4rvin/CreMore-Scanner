"""
승인된 Notion 페이지를 크기 상한 안의 구조화 텍스트와 Markdown으로 읽는 수집기

1. 읽을 페이지 정하기: 승인된 page_ids, 없으면 검색 결과와 다시 읽을 실패 페이지
2. 작업자가 페이지 하나 읽기: 속성 -> Markdown·블록 본문 -> 머리 정보 재확인(편집 시각이 같아야 완전한 읽기)
3. 기다리는 동안 소유 스레드에서 요청 간격과 예산 승인
4. 탐지 뒤 줄 내용으로 블록 id 연결

링크·하위 페이지·relation 대상은 따라가지 않는다. Notion에 올린 파일(파일·PDF 블록, 파일 속성)은 그 임시 주소에서
받아 따로 객체(위치 페이지 주소#첨부, notion_part)로 낸다. 읽기가 불완전하면 삭제의 증거로 쓰지 않는다. 공개 URL이
있어야 공개로 보고, 없으면 노출 여부는 unknown으로 둔다.

페이지 머리 정보(GET /v1/pages/{id} — 읽을 때마다 받는다)가 휴지통(in_trash, 2026-03-11 앞 판의 같은 값 archived —
https://developers.notion.com/reference/page)이면 그 페이지를 읽지 않고 저장된 노출 위치(본문·첨부·댓글)를 지워진 것으로
확인한다(confirmed_missing_keys — 요청을 더 쓰지 않는다). 404는 지운 페이지와 연결 공유를 끊은 페이지를 가를 수 없어("A missing
page or missing access returns 404" — https://developers.notion.com/reference/retrieve-a-page) 지금처럼 읽지 못한 것이고, 보관
(is_archived)은 지운 것이 아니다. 휴지통에서 본 페이지는 durable_state(trashed)에 남겨, 되살리면 편집 시각이 그대로여도 다음 실행이
처음부터 읽는다.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import threading
import time
from collections import deque
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextvars import copy_context
from datetime import UTC, datetime, timedelta
from urllib.parse import quote, unquote, urlsplit

from cremore.config import COLLECTOR_MAX_OBJECT_BYTES as DEFAULT_MAX_OBJECT_BYTES
from cremore.config import NOTION_AHEAD_LIMIT as _AHEAD
from cremore.config import NOTION_API_URL as _API
from cremore.config import NOTION_CLOCK_SKEW as CLOCK_SKEW
from cremore.config import (
    NOTION_COLLECTION_API_VERSION,
    NOTION_MAX_BLOCK_DEPTH,
    NOTION_PAGE_MAX_REQUESTS,
    NOTION_PAGE_SIZE,
)
from cremore.config import NOTION_FETCH_WORKERS as _FETCH_WORKERS
from cremore.config import NOTION_META_FRESH as META_FRESH
from cremore.config import NOTION_SEARCH_LAG as SEARCH_LAG
from cremore.engine.collector.collector_base_engine import (
    CollectedObject,
    CollectorError,
    CursorHistory,
    RequestBudget,
    RequestBudgetExceeded,
)
from cremore.engine.detection.detection_model import ResourceRef
from cremore.engine.notion.content_engine import (
    NON_TEXT_PROPERTIES,
    TEXT_PROPERTIES,
    TextBuffer,
    block_complete,
    hosted_media_key,
    page_url,
    property_complete,
    property_text,
    rich_text,
    rich_text_complete,
    rich_text_links,
    safe_title,
    visibility,
    without_hosted_media_urls,
)
from cremore.engine.notion.content_engine import (
    block_text_runs as _block_text_runs,
)
from cremore.engine.notion.page_identity_engine import notion_id
from cremore.engine.notion.request_pacing_engine import RequestDispatcher, connection_limiter, paced
from cremore.utils.failure import error_code
from cremore.utils.http_client import (
    HTTPDestinationBlockedError,
    HTTPDestinationUnresolvedError,
    bounded_request,
    create_client,
    pinned_request,
)
from cremore.utils.https_url import https_origin
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

_VERSION = NOTION_COLLECTION_API_VERSION
# 블록은 얼마든지 중첩될 수 있다: 두 단계면 흔한 페이지·토글·열 모양이라 그만큼은 끝까지 읽고, 더 깊은 블록은
# 페이지당 요청 상한(NOTION_PAGE_MAX_REQUESTS) 안에서 읽는다(_page_data)
_MAX_BLOCK_DEPTH = NOTION_MAX_BLOCK_DEPTH
NOTION_COLLECTOR_EPOCH = "notion-page-only-v1"
# Notion에 올린 파일을 따로 받아 문서 추출(PDF·Office·HWP·압축)에 넘기는 블록. 이미지·영상·소리는 지금처럼 미디어로 둔다
ATTACHMENT_BLOCKS = frozenset({"file", "pdf"})
# Notion은 편집 시각을 분 단위로 내려 알린다
EDIT_ROUNDING = timedelta(seconds=60)
# 증분 실행은 알려진 편집 시각이 watermark_since(지난 실행 시작에서 실행기 overlap을 뺀 값)에서 이 look-back을
# 뺀 것보다 오래됐을 때만 페이지를 건너뛴다(_read_page).
LOOKBACK = SEARCH_LAG + EDIT_ROUNDING + CLOCK_SKEW


def trashed(page) -> bool:
    """페이지·검색 결과가 휴지통에 있는지(in_trash, 2026-03-11 앞 판에서는 같은 값의 옛 이름 archived — 보관 is_archived는 아니다)"""
    return page.get("in_trash") is True or page.get("archived") is True


class NotionCollector:
    """
    승인된 페이지를 요청·바이트 예산을 나눠 쓰며 동시에 읽는 수집기

    1. 승인된 page_ids(또는 검색)로 읽을 페이지를 정한다
    2. 작업자 스레드가 페이지를 읽고, 소유 스레드가 요청 간격·예산을 승인한다
    3. 읽은 페이지를 NotionPage 스캔 객체로 내준다

    검색 메타데이터는 증분 판단의 힌트일 뿐이다. 스캔하는 페이지는 언제나 속성과 구조화 블록 텍스트를 읽고 페이지
    판을 다시 확인한다. ``page_ids=None``은 검색 도우미 전용이며 예약된 콘텐츠 작업은 승인 범위 빌더를 써야 한다.
    읽기 실패는 다시 시도할 수 있는 불완전로 남는다.
    """

    # 검색에 없다는 것은 삭제 증거가 아니다(색인 지연, 공유 변경) — 지워짐은 머리 정보의 휴지통만(confirmed_missing_keys)
    authoritative_listing = False

    def __init__(
        self,
        client,
        token: str,
        *,
        max_object_bytes: int = DEFAULT_MAX_OBJECT_BYTES,
        max_pages: int | None = None,
        base_url: str = _API,
        notion_version: str = _VERSION,
        page_ids: list[str] | None = None,
        request_budget: RequestBudget | None = None,
        watermark_since: datetime | str | None = None,
        failed_page_ids: list[str] | None = None,
        watched_keys: list[str] | None = None,
        rate_limiter=None,
        page_meta: dict | None = None,
        read_concurrency: int = _FETCH_WORKERS,
        min_interval: float | None = None,
        durable_state: dict | None = None,
    ) -> None:
        if max_object_bytes <= 0:
            raise ValueError("max_object_bytes must be positive")
        # 페이지 수 상한은 기본으로 두지 않는다(실행의 요청·시간 예산이 멈춘다). 부르는 쪽이 줄 때만 쓴다
        if max_pages is not None and max_pages <= 0:
            raise ValueError("max_pages must be positive")
        self.client = client
        self.token = token
        self.max_object_bytes = max_object_bytes
        self.max_pages = max_pages
        self.base_url = base_url.rstrip("/")
        self.notion_version = notion_version
        self.request_budget = request_budget or RequestBudget()
        self._cursors = CursorHistory()
        self._cursor_lock = threading.Lock()
        self._dispatcher = None
        self._attachment_lock = threading.Lock()
        self._attachment_client = None
        self.rate_limiter = rate_limiter or connection_limiter(token, self.base_url)
        # 연결 고급 설정: 한 번에 읽는 페이지 수, 속도 상한(토큰의 limiter 위에 이 연결의 간격을 더 건다)
        self.read_concurrency = read_concurrency
        if min_interval:
            self.rate_limiter = _SlowerLimiter(self.rate_limiter, min_interval)
        # 승인 범위: 정확히 이 페이지 id들(검색 없음). 가져올 수 없는 페이지는 없음이 아니라 읽지 못함으로 센다.
        self.page_ids = None if page_ids is None else list(page_ids)
        self.watermark_since = timestamp(watermark_since)
        if watermark_since is not None and self.watermark_since is None:
            raise ValueError("watermark_since must be an ISO timestamp")
        self.retry_page_ids = frozenset(page.replace("-", "").lower() for page in (failed_page_ids or []))
        self.failed_page_ids: set[str] = set(self.retry_page_ids)
        # 승인 페이지의 검색 머리 정보(plan_metadata), 하이픈 없는 소문자 id로 찾는다.
        # 쓸 수 없는 항목은 무시하고 그 페이지는 대신 자기 머리 정보를 읽는다.
        self.page_meta = {str(key).replace("-", "").lower(): meta
                          for key, meta in (page_meta.items() if isinstance(page_meta, dict) else ())
                          if _usable_meta(meta)}
        self.skipped_unchanged = 0
        # 증분 실행이 바뀌지 않았다고 본 감시 중 페이지 위치: 페이지를 다시 읽지 않아도 기록된 노출은 그대로 있다.
        self._watched = frozenset(watched_keys or [])
        self.unchanged_locations: set[str] = set()
        # 찾았지만 블록을 읽지 못한 페이지 수
        self.failed_objects = 0
        self.failure_reasons: dict[str, int] = {}
        # 서명 URL의 경로·쿼리·토큰은 저장하지 않는다. 진단에는 최대 8개 호스트 이름만 남긴다.
        self.blocked_attachment_hosts: set[str] = set()
        self.requests = 0
        # 댓글을 읽을지: 연결에 "댓글 읽기" 기능이 없으면(403) 이 실행에서는 더 묻지 않는다
        self.read_comments = True
        # 휴지통에 있는 페이지의 저장된 노출 위치(와 그 페이지 id — 앞 실행의 읽지 못한 페이지 표시도 지운다)
        self.confirmed_missing_keys: set[str] = set()
        # 앞 실행들이 휴지통에서 본 페이지(되살리면 편집 시각과 상관없이 처음부터 읽는다), 이번에 휴지통에서 본 것·되살려 읽은 것
        saved = (durable_state or {}).get("trashed") if isinstance(durable_state, dict) else None
        self.trashed_before = frozenset(str(page) for page in saved) if isinstance(saved, list) else frozenset()
        self.trashed_now: set[str] = set()
        self.restored: set[str] = set()

    @property
    def durable_state(self) -> dict:
        """실행이 완전하지 않아도 남길 상태: 휴지통에서 본 페이지 id(되살려 읽기 전까지)"""
        pages = sorted((self.trashed_before - self.restored) | self.trashed_now)
        return {"trashed": pages} if pages else {}

    def _headers(self) -> dict[str, str]:
        """Notion API 요청 헤더"""
        return {
            "Authorization": f"Bearer {self.token}",
            "Notion-Version": self.notion_version,
            "Content-Type": "application/json",
        }

    # paced()(request_pacing_engine)가 쓰는 limiter 규약: 간격·예산·대기는 실행의 guard와 예산이 있는
    # 소유 스레드에서 승인한다.
    def acquire(self) -> None:
        """요청 하나의 차례와 예산을 소유 스레드에서 승인"""
        def authorize():
            self.rate_limiter.acquire()
            self.request_budget.consume()
            self.requests += 1
        if self._dispatcher is None:
            authorize()
        else:
            self._dispatcher.call(authorize)

    def defer(self, delay) -> None:
        """
        연결의 모든 호출자를 ``delay``초 동안 멈춤(소유 스레드에서)

        Args:
            delay: 대기(초)
        """
        # 재시도는 이 호출만이 아니라 작업자 셋과 형제 루트를 모두 멈춘다
        if self._dispatcher is None:
            self.rate_limiter.defer(delay)
        else:
            self._dispatcher.call(lambda: self.rate_limiter.defer(delay))

    def _fetch(self, method, path, **kwargs):
        """요청 하나를 간격·재시도 아래에서 보냄: (JSON 객체, "OK") 또는 (None, 안전한 오류 표시)"""
        failed = []

        def send():
            try:
                return bounded_request(
                    self.client, method, self.base_url + path, headers=self._headers(), **kwargs,
                )
            except RequestBudgetExceeded:
                raise
            except Exception as exc:  # 안전한 SaaS·클라우드 오류 표시만 이 경계를 넘는다
                logger.debug("NotionCollector._fetch.send: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
                failed.append(error_code(exc))
                return None

        # 승인 중 올라온 guard·lease 예외는 SaaS·클라우드 오류로 바꾸지 않고 그대로 올린다
        resp = paced(self, send)
        return (None, failed[-1]) if failed else self._json_ok(resp)

    def _post(self, path: str, body: dict) -> tuple[dict | None, str]:
        return self._fetch("POST", path, json=body)

    def get_json(self, path: str) -> tuple[dict | None, str]:
        """Notion GET 응답을 수집기의 속도·요청 예산 안에서 읽는다.

        Args:
            path: Notion API 기준 상대 경로.

        Returns:
            tuple: JSON 객체와 OK, 실패하면 None과 안전한 오류 코드.
        """
        return self._fetch("GET", path)

    @staticmethod
    def _json_ok(resp) -> tuple[dict | None, str]:
        """200이면 (JSON 객체, "OK"), 아니면 (None, 안전한 표시)"""
        status = getattr(resp, "status_code", 200)
        if status != 200:
            return None, f"HTTP {status}"
        try:
            data = resp.json()
        except Exception as exc:  # SaaS·클라우드 실패는 부분 수집이며 안전한 오류 표시만 드러낸다
            logger.debug("NotionCollector._json_ok: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            return None, error_code(exc)
        return (data if isinstance(data, dict) else None), "OK"

    def collect(self) -> Iterator[CollectedObject]:
        """
        승인된 페이지를 읽어 스캔 객체로 내줌

        Returns:
            Iterator[CollectedObject]: 페이지마다 NotionPage (바뀌지 않은 페이지는 건너뛴다)
        """
        dispatcher = self._dispatcher = RequestDispatcher()
        executor = ThreadPoolExecutor(max_workers=self.read_concurrency, thread_name_prefix="notion-fetch")
        pending = deque()
        # 1. 읽을 페이지
        pages = iter(self._iter_pages())
        exhausted = False
        attempted = 0
        try:
            while pending or not exhausted:
                while len(pending) < self.read_concurrency and not exhausted:
                    try:
                        page = next(pages)
                    except StopIteration:
                        logger.debug("collect: handled exception", exc_info=True, extra=STACK_ONLY)
                        exhausted = True
                        break
                    if self.max_pages is not None and attempted >= self.max_pages:
                        self.failed_objects += 1
                        exhausted = True
                        break
                    attempted += 1
                    # 2. 작업자가 페이지를 읽는다. 작업마다 새 context를 주고 요청 guard는 소유 스레드만 돌린다
                    future = executor.submit(copy_context().run, self._read_page, page)
                    future.add_done_callback(dispatcher.completed)
                    pending.append(future)
                if not pending:
                    break
                future = pending[0]
                # 3. 기다리는 동안 소유 스레드에서 간격·예산을 승인한다
                while not future.done():
                    dispatcher.pump()
                pending.popleft()
                page, data, complete, mode = future.result()
                page_id = str(page.get("id", ""))
                identity = page_id.replace("-", "").lower()
                if mode == "file":
                    obj = self._attachment_object(page, data, complete, identity)
                    if obj is not None:
                        yield obj
                    continue
                if mode == "trashed":
                    self._trashed_page(identity)
                    continue
                if identity in self.trashed_before and mode != "unreadable":
                    self.restored.add(identity)
                for part in page.get("_attachments") or ():
                    future = executor.submit(copy_context().run, self._read_attachment, page, part)
                    future.add_done_callback(dispatcher.completed)
                    pending.append(future)
                if mode == "unchanged":
                    self.skipped_unchanged += 1
                    if page.get("url", page_id) in self._watched:
                        self.unchanged_locations.add(page.get("url", page_id))
                    continue
                if data is None or not complete:
                    self.failed_objects += 1
                    if identity:
                        self.failed_page_ids.add(identity)
                else:
                    self.failed_page_ids.discard(identity)
                if data is not None:
                    obj = NotionPage(
                        ResourceRef(
                            source_type="notion", resource=safe_title(page) or page_id,
                            location=page_url(page), size=len(data),
                            revision=str(page.get("last_edited_time") or "") if complete else "",
                            metadata={"exposure": visibility(page), "page_id": identity,
                                      "collector_epoch": NOTION_COLLECTOR_EPOCH, "content_format": mode,
                                      "notion_content_gaps": ",".join(sorted(page.get("_content_gaps", ())))},
                        ), data, complete=complete, failure_counted=not complete,
                    )
                    obj.blocks = page.get("_scan_blocks", [])
                    # 4. 탐지 뒤 위치 다듬기
                    obj.refiner = lambda detections, obj=obj: self._refine(obj, detections)
                    yield obj
                # 댓글은 페이지 뒤에 따로 낸다(못 읽은 댓글이 페이지의 다시 읽기 표시를 남기도록 페이지 판정 뒤에)
                comments = page.get("_comments")
                if comments is not None:
                    obj = self._attachment_object({**page, "_part": {"part": "comments"}}, comments[0], comments[1], identity)
                    if obj is not None:
                        yield obj
        finally:
            dispatcher.stopped.set()
            for future in pending:
                future.cancel()
            executor.shutdown(wait=True, cancel_futures=True)
            if self._attachment_client is not None:
                self._attachment_client.close()
                self._attachment_client = None
            self._dispatcher = None

    def _trashed_page(self, identity):
        """휴지통에 있는 페이지: 그 페이지의 저장된 노출 위치(본문·첨부·댓글)를 지워진 것으로 — 읽지 못한 것으로 세지 않는다"""
        self.trashed_now.add(identity)
        self.failed_page_ids.discard(identity)
        self.confirmed_missing_keys.add(identity)
        self.confirmed_missing_keys.update(
            location for location in self._watched if notion_id(location.split("#", 1)[0]).lower() == identity)

    def _read_page(self, page):
        """
        페이지 하나를 읽음: (page, data, complete, mode), mode는 unreadable·unchanged·trashed(휴지통 — 읽지 않는다)·markdown·
        markdown+blocks·blocks
        """
        requested = page.get("_requested_page_id")
        if requested:
            page = self._header(requested)
            if page is None:
                return {"id": requested}, None, False, "unreadable"
        page_id = page.get("id")
        if page.get("object") != "page" or not isinstance(page_id, str) or not page_id:
            return {}, None, False, "unreadable"
        identity = page_id.replace("-", "").lower()
        if trashed(page):
            return page, None, True, "trashed"
        modified = timestamp(page.get("last_edited_time"))
        # LOOKBACK은 편집 시각을 어디서 알든 똑같이 넓힌다: 지난 실행은 watermark가 실행 시작을 가리키는 동안 검색
        # 메타데이터(_fresh)로 이 페이지를 건너뛰었을 수 있다. 같은 여유만큼 거슬러 보면 이번 실행이 시각을 어떻게
        # 알든 그 건너뜀이 놓친 것을 잡는다.
        # 휴지통에서 되살린 페이지는 편집 시각이 그대로일 수 있어 건너뛰지 않는다
        if (self.watermark_since is not None and modified is not None
                and modified < self.watermark_since - LOOKBACK and identity not in self.retry_page_ids
                and identity not in self.trashed_before):
            return page, None, True, "unchanged"
        # 저장된 검색 메타데이터에는 안전한 제목만 있고 스캔할 원본 속성은 없다.
        if page.get("_metadata_only"):
            page = self._header(page_id)
            if page is None:
                return {"id": page_id}, None, False, "unreadable"
            if trashed(page):
                return page, None, True, "trashed"
            modified = timestamp(page.get("last_edited_time"))
        gaps, blocks, attachments = set(), [], []
        properties, props_complete = self._property_data(page, gaps)
        for name, prop in (page.get("properties") or {}).items() if isinstance(page.get("properties"), dict) else ():
            if isinstance(prop, dict) and prop.get("type") == "files" and isinstance(prop.get("files"), list):
                for index, item in enumerate(prop["files"]):
                    if isinstance(item, dict):
                        _attachment(attachments, f"files/{quote(str(prop.get('id') or name), safe='')}/{index}", item)
        data, complete, mode = self._markdown_data(page_id, blocks=blocks, gaps=gaps, attachments=attachments)
        joined = TextBuffer(self.max_object_bytes)
        joined.append(properties.decode("utf-8"))
        if data is not None:
            joined.append(data.decode("utf-8"))
        if not joined.complete:
            gaps.add("SIZE_LIMIT")
        # 깨끗한 결과도 옛 노출을 지우기 전에 같은 판(편집 시각)인지 한 번 더 확인해야 한다.
        header = self._header(page_id)
        stable = (header is not None and modified is not None
                  and timestamp(header.get("last_edited_time")) == modified)
        if not stable:
            gaps.add("PAGE_CHANGED_OR_UNREADABLE")
        complete = complete and props_complete and joined.complete and stable
        data = bytes(joined.data) if data is not None or properties else None
        page = {**page, "_scan_blocks": blocks, "_content_gaps": gaps, "_attachments": attachments,
                "_comments": self._comments(page_id)}
        return page, data, complete, mode

    def _comments(self, page_id):
        """
        페이지의 댓글 글자를 쪽마다 읽음(GET /v1/comments?block_id=<페이지>): (바이트, 끝까지 읽었는지), 없거나 읽지 않으면 None

        연결에 "댓글 읽기" 기능이 없으면 Notion이 403으로 답한다 — 그때부터 이 실행의 다른 페이지 댓글은 묻지 않는다(빠짐으로
        세지 않는다: 그 기능은 연결 확인의 막지 않는 항목이다).
        """
        if not self.read_comments:
            return None
        out, cursor, seen = TextBuffer(self.max_object_bytes), None, self._cursors.fork()
        while True:
            path = f"/v1/comments?block_id={quote(page_id, safe='')}&page_size={NOTION_PAGE_SIZE}"
            if cursor:
                path += "&start_cursor=" + quote(cursor, safe="")
            result, status = self.get_json(path)
            if result is None:
                if status == "HTTP 403":
                    self.read_comments = False
                    return None
                return (bytes(out.data), False) if out.data else (b"", False)
            rows = result.get("results")
            for row in rows if isinstance(rows, list) else []:
                for text in rich_text(row.get("rich_text") if isinstance(row, dict) else None):
                    if not out.append(text, separate=False):
                        return bytes(out.data), False
                out.append("\n", separate=False)
            if result.get("has_more") is not True:
                return (bytes(out.data), isinstance(rows, list)) if out.data else None
            cursor = result.get("next_cursor")
            try:
                with self._cursor_lock:
                    seen.add(cursor)
            except CollectorError:
                logger.debug("_comments: handled exception", exc_info=True, extra=STACK_ONLY)
                return bytes(out.data), False

    def _attachment_failure(self, code: str, url: str) -> None:
        """Record only a fixed reason and a bounded, non-secret hostname for the scan report."""
        try:
            host = https_origin(url)[1]
        except ValueError:
            host = ""
        with self._attachment_lock:
            self.failure_reasons[code] = self.failure_reasons.get(code, 0) + 1
            if host and len(self.blocked_attachment_hosts) < 8 and re.fullmatch(r"[a-z0-9.-]{1,253}", host):
                self.blocked_attachment_hosts.add(host)

    def _read_attachment(self, page, part):
        """
        첨부 하나를 Notion이 준 임시 주소(한 시간)에서 받음: (page, data, complete, "file"), 연결 토큰은 싣지 않는다

        크기 상한을 넘거나 받지 못하면 그 첨부는 읽지 못함으로 센다(페이지는 다음 실행에 다시 읽는다).
        """
        page = {**page, "_part": part}
        failed = []

        def send():
            try:
                # 공급자 응답의 URL은 신뢰하지 않는다. 공인 IP만 허용하고 그 IP로 TLS 연결을 고정한다.
                if self._dispatcher is None:
                    return pinned_request("GET", part["url"], max_response_bytes=self.max_object_bytes)
                with self._attachment_lock:
                    if self._attachment_client is None:
                        self._attachment_client = create_client(timeout=5.0, follow_redirects=False)
                    client = self._attachment_client
                return pinned_request("GET", part["url"], client=client, max_response_bytes=self.max_object_bytes)
            except RequestBudgetExceeded:
                raise
            except HTTPDestinationBlockedError:
                self._attachment_failure("NOTION_ATTACHMENT_ADDRESS_BLOCKED", part["url"])
                failed.append("NOTION_ATTACHMENT_ADDRESS_BLOCKED")
                return None
            except HTTPDestinationUnresolvedError:
                self._attachment_failure("NOTION_ATTACHMENT_DNS_FAILED", part["url"])
                failed.append("NOTION_ATTACHMENT_DNS_FAILED")
                return None
            except Exception as exc:  # 크기 상한·연결 실패는 안전한 표시만 남긴다
                logger.debug("NotionCollector._read_attachment: %s handled with a fallback", type(exc).__name__,
                             exc_info=True, extra=STACK_ONLY)
                failed.append(error_code(exc))
                return None
        resp = paced(self, send)
        if failed or getattr(resp, "status_code", 0) != 200:
            return page, None, False, "file"
        return page, bytes(resp.content), True, "file"

    def _property_data(self, page, gaps):
        """속성 값을 읽음: 지원하는 종류만 읽고 relation 대상이나 URL은 따라가지 않는다"""
        out = TextBuffer(self.max_object_bytes)
        props = page.get("properties")
        if not isinstance(props, dict):
            gaps.add("PROPERTIES_UNAVAILABLE")
            return b"", False
        for name, prop in props.items():
            if not isinstance(prop, dict):
                gaps.add("PROPERTY_UNSUPPORTED")
                continue
            kind = prop.get("type")
            if not isinstance(kind, str) or kind not in TEXT_PROPERTIES:
                if not isinstance(kind, str) or kind not in NON_TEXT_PROPERTIES:
                    gaps.add("PROPERTY_UNSUPPORTED")
                continue
            if not property_complete(prop):
                gaps.add("PROPERTY_INCOMPLETE")
            if not out.append(str(name) + "="):
                break
            value = prop.get(kind)
            # 페이지 응답은 인라인 멘션을 잘라 낼 수 있고, 속성 항목은 자기 cursor로 따로 읽는다.
            paginated = (kind in ("title", "rich_text") and
                         (prop.get("has_more") or isinstance(value, list) and len(value) >= 25))
            partial = None
            if paginated:
                if not prop.get("id"):
                    gaps.add("PROPERTY_INCOMPLETE")
                else:
                    partial = TextBuffer(out.limit - len(out.data))
                    if self._property_items(page["id"], prop, partial):
                        out.append(partial.data.decode("utf-8"), separate=False)
                        continue
                    gaps.add("PROPERTY_INCOMPLETE")
                    if not partial.complete:
                        gaps.add("SIZE_LIMIT")
            if kind == "formula" and (not isinstance(value, dict) or
                                      value.get("type") not in ("string", "number", "boolean", "date")):
                gaps.add("PROPERTY_UNSUPPORTED")
            for text in property_text(prop):
                if not out.append(text, separate=False):
                    break
            if partial is not None:
                # 실패하면 인라인 스냅숏을 먼저 둔다. 두 응답 어디에도 없던 자격증명이 생기도록
                # 두 스냅숏을 이어 붙이지 않는다.
                out.append(partial.data.decode("utf-8"))
            if not out.complete:
                break
        if not out.complete:
            gaps.add("SIZE_LIMIT")
        return bytes(out.data), not gaps and out.complete

    def _property_items(self, page_id, prop, out):
        """제목·rich_text 속성을 쪽마다 읽어, API 쪽이 바뀌어도 글자 구간이 이어지게 한다"""
        cursor, seen = None, self._cursors.fork()
        kind = prop["type"]
        links = TextBuffer(self.max_object_bytes)
        complete = False
        while out.complete and links.complete:
            prop_id = quote(unquote(str(prop["id"])), safe="")
            path = f"/v1/pages/{quote(page_id, safe='')}/properties/{prop_id}?page_size={NOTION_PAGE_SIZE}"
            if cursor:
                path += "&start_cursor=" + quote(cursor, safe="")
            result, _ = self.get_json(path)
            if not isinstance(result, dict) or not isinstance(result.get("results"), list):
                break
            valid = True
            for item in result["results"]:
                if (not isinstance(item, dict) or item.get("type") != kind
                        or not rich_text_complete([item.get(kind)])):
                    valid = False
                    break
                for text in rich_text([item[kind]], links=False):
                    if not out.append(text, separate=False):
                        break
                for text in rich_text_links([item[kind]]):
                    if not links.append(text):
                        break
                if not out.complete or not links.complete:
                    break
            if not valid or not out.complete or not links.complete:
                break
            if result.get("has_more") is False:
                complete = True
                break
            if result.get("has_more") is not True:
                break
            cursor = result.get("next_cursor")
            try:
                with self._cursor_lock:
                    seen.add(cursor)
            except CollectorError:
                logger.debug("_property_items: handled exception", exc_info=True, extra=STACK_ONLY)
                break
        # 뒤쪽 쪽에서 실패해도 이미 받은 쪽의 링크는 버리지 않는다.
        return out.append(links.data.decode("utf-8")) and links.complete and complete

    def _header(self, page_id):
        """페이지 자체의 머리 정보, 이 페이지로 읽을 수 없으면 None"""
        current, _ = self.get_json(f"/v1/pages/{quote(page_id, safe='')}")
        if (current is None or current.get("object") != "page"
                or str(current.get("id", "")).replace("-", "").lower() != page_id.replace("-", "").lower()):
            return None
        return current

    def _markdown_data(self, page_id, *, blocks=None, gaps=None, attachments=None):
        """구조화 텍스트와 상한 안의 Markdown을 읽음: 지원하지 않는 내용은 gaps에 드러낸다"""
        result, _ = self.get_json(f"/v1/pages/{quote(page_id, safe='')}/markdown")
        valid = (isinstance(result, dict) and result.get("object") == "page_markdown"
                 and str(result.get("id", result.get("page_id", ""))).replace("-", "").lower()
                 == page_id.replace("-", "").lower()
                 and isinstance(result.get("markdown"), str)
                 and isinstance(result.get("truncated"), bool)
                 and isinstance(result.get("unknown_block_ids"), list))
        gaps = gaps if gaps is not None else set()
        if valid:
            text = result["markdown"]
            encoded = text[:self.max_object_bytes].encode("utf-8")
            data = encoded[:self.max_object_bytes].decode("utf-8", "ignore").encode("utf-8")
            within_cap = len(text) <= self.max_object_bytes and len(encoded) <= self.max_object_bytes
        # 응답이 온전해도 Markdown 문법이 토큰을 쪼갤 수 있다.
        # 구조화된 보이는 텍스트를 항상 검사하고, Markdown은 보조 입력으로 함께 둔다.
        hosted = set()
        fallback, complete = self._page_data(page_id, blocks=blocks, gaps=gaps, hosted=hosted, attachments=attachments)
        if valid:
            data = without_hosted_media_urls(data.decode("utf-8"), hosted).encode("utf-8")
            if fallback is None:
                return data, False, "markdown"
            # 관측한 두 표현을 모두 둔다: 부분 블록 순회가 Markdown 조각에 이미 있는 탐지를 버리면 안 된다.
            joined = fallback + (b"\n" if data and fallback else b"") + data
            within_cap = within_cap and len(joined) <= self.max_object_bytes
            joined = joined[:self.max_object_bytes].decode("utf-8", "ignore").encode("utf-8")
            if result["unknown_block_ids"] or "<unknown" in text:
                gaps.add("MARKDOWN_UNKNOWN_BLOCK")
            if not within_cap:
                gaps.add("SIZE_LIMIT")
            return joined, complete and within_cap and not gaps, "markdown+blocks"
        return fallback, complete, "blocks"

    def _attachment_object(self, page, data, complete, identity):
        """받은 첨부 하나의 스캔 객체(위치 페이지 주소#첨부, notion_part로 페이지 본문 노출과 따로 맞춘다)"""
        part = page["_part"]
        if data is None or not complete:
            self.failed_objects += 1
            if identity:
                self.failed_page_ids.add(identity)
            return None
        return CollectedObject(
            ResourceRef(
                source_type="notion", resource=safe_title(page) or str(page.get("id", "")),
                location=f"{page_url(page)}#{part['part']}", size=len(data),
                revision=str(page.get("last_edited_time") or ""),
                metadata={"exposure": visibility(page), "page_id": identity, "collector_epoch": NOTION_COLLECTOR_EPOCH,
                          "content_format": "comments" if part["part"] == "comments" else "file", "notion_part": part["part"]},
            ), data, complete=True)

    def _refine(self, obj, detections):
        """완전하고 안정된 읽기에서 줄이 하나의 블록에만 해당할 때 그 블록 id를 붙인다"""
        if not detections or not obj.complete:
            return detections
        blocks = obj.blocks
        # 줄 내용은 메모리에만 둔다. 가린 힌트는 매칭 근거가 아니다.
        # 정확히 하나뿐인 블록에, 같은 판일 때만 연결한다.
        lines = (obj.data or b"").decode("utf-8").splitlines()
        for detection in detections:
            number = detection.line_number
            # 디코딩한 보기의 줄 번호가 Markdown 줄과 같다는 보장은 없다
            if detection.decoder_type or number is None or not 1 <= number <= len(lines):
                continue
            line = lines[number - 1].strip()
            matches = {block_id for block_id, text in blocks if line and line in text}
            if len(matches) == 1:
                block_id = matches.pop()
                detection.extra_safe_data["notion_block_id"] = block_id
        return detections

    def search(self) -> Iterator[dict]:
        """
        연결에 공유된 페이지의 검색 응답을 최근 편집 순으로 내줌

        응답마다 ``results``는 객체 목록이다. 실패·모양 오류·반복은 일찍 끝내지 않고 오류를 올려, 호출한 쪽이 전체
        목록으로 착각하지 않게 한다.

        Returns:
            Iterator[dict]: 검색 응답, 실패는 CollectorError(NOTION_SEARCH_FAILED·NOTION_SEARCH_INCOMPLETE)
        """
        cursor: str | None = None
        seen_cursors = self._cursors.fork()
        while True:
            body: dict = {"filter": {"property": "object", "value": "page"}, "page_size": NOTION_PAGE_SIZE,
                          "sort": {"direction": "descending", "timestamp": "last_edited_time"}}
            if cursor:
                body["start_cursor"] = cursor
            result, label = self._post("/v1/search", body)
            if result is None:
                # 검색이 곧 범위다: 권한이 없거나 실패한 검색은 워크스페이스를 나열하지 못했다는 뜻이다
                raise CollectorError("NOTION_SEARCH_FAILED", label)
            items = result.get("results")
            if not isinstance(items, list) or any(not isinstance(item, dict) for item in items):
                raise CollectorError("NOTION_SEARCH_INCOMPLETE", "invalid results")
            yield result
            if not result.get("has_more"):
                return
            cursor = result.get("next_cursor")
            try:
                with self._cursor_lock:
                    seen_cursors.add(cursor)
            except CollectorError:
                logger.debug("search: handled exception", exc_info=True, extra=STACK_ONLY)
                raise CollectorError("NOTION_SEARCH_INCOMPLETE", "invalid cursor") from None

    def _iter_pages(self) -> Iterator[dict]:
        """읽을 페이지: 승인된 page_ids(머리 정보가 있으면 그것으로) 또는 검색 결과와 다시 읽을 실패 페이지"""
        if self.page_ids is not None:
            for index, page_id in enumerate(self.page_ids):
                if self.max_pages is not None and index >= self.max_pages:
                    self.failed_objects += len(self.page_ids) - index
                    self.failed_page_ids.update(page.replace("-", "").lower() for page in self.page_ids[index:])
                    return
                meta = self.page_meta.get(page_id.replace("-", "").lower())
                # 오래된 메타데이터도 페이지 이름에는 쓸 수 있다. 새로워야 하는 것은 증분 판단뿐이다
                if meta is not None and (self.watermark_since is None or _fresh(meta)):
                    yield {"object": "page", "id": page_id, "url": meta["url"], "title": meta["title"],
                           "last_edited_time": meta["last_edited_time"], "_metadata_only": True}
                else:
                    yield {"_requested_page_id": page_id}
            return
        pending_retries = set(self.retry_page_ids)
        for result in self.search():
            for item in result["results"]:
                pending_retries.discard(str(item.get("id", "")).replace("-", "").lower())
                yield item
        # 실패한 페이지는 결국 색인되는 Notion 검색에 아직 없을 수 있다. 이미 아는 id로 다시 읽으며, 빠졌거나 404여도
        # 삭제의 증거가 아니다.
        for page_id in sorted(pending_retries):
            page = self._header(page_id)
            if page is None:
                self.failed_objects += 1
            else:
                yield page

    def _page_data(self, block_id: str, *, blocks=None, gaps=None, hosted=None,
                   attachments=None) -> tuple[bytes | None, bool]:
        """크기 상한 안의 페이지 바이트와, 알려진 블록을 모두 읽었는지"""

        out = bytearray()
        gaps = gaps if gaps is not None else set()

        def append(text: str, *, separate: bool) -> bool:
            """출력에 텍스트를 덧붙임, 상한에 닿으면 False"""
            if not text:
                return True
            prefix = b"\n" if separate and out else b""
            remaining = self.max_object_bytes - len(out)
            if remaining <= len(prefix):
                return False
            if prefix:
                out.extend(prefix)
                remaining -= len(prefix)
            # 먼저 글자 수로 잘라, SaaS·클라우드가 정한 구간 하나를 인코딩해도 남은 상한의 몇 배 넘게 할당하지 않게 한다
            encoded = text[:remaining].encode("utf-8")
            if len(encoded) <= remaining and len(text) <= remaining:
                out.extend(encoded)
                return True
            out.extend(encoded[:remaining].decode("utf-8", "ignore").encode("utf-8"))
            return False

        # 깊이 _MAX_BLOCK_DEPTH까지는 끝까지 읽는다(요청 상한 없음). 더 깊은
        # 블록은 대기열에 넣어 그 뒤에 너비 우선으로 읽고(본문 끝에 붙는다), 그 요청이 페이지마다 NOTION_PAGE_MAX_REQUESTS에
        # 닿으면 멈추고 일부(PAGE_REQUEST_LIMIT)로 센다 — 깊게 중첩된 페이지 하나가 끝없는 요청을 쓰지 않게
        deeper: deque[str] = deque()
        deep_requests = [0]

        def walk(parent_id: str, depth: int) -> tuple[bool, bool]:
            """블록 자식을 쪽마다 읽음: (읽을 수 있었는지, 완전한지)"""
            readable = False
            complete = True
            cursor: str | None = None
            seen_cursors = self._cursors.fork()
            while True:
                if depth > _MAX_BLOCK_DEPTH:
                    if deep_requests[0] >= NOTION_PAGE_MAX_REQUESTS:
                        gaps.add("PAGE_REQUEST_LIMIT")
                        return readable, False
                    deep_requests[0] += 1
                path = f"/v1/blocks/{quote(parent_id, safe='')}/children?page_size={NOTION_PAGE_SIZE}"
                if cursor:
                    path += "&start_cursor=" + quote(cursor, safe="")
                result, _ = self.get_json(path)
                if result is None:
                    gaps.add("BLOCKS_UNREADABLE")
                    return readable, False
                readable = True
                results = result.get("results")
                if not isinstance(results, list):
                    gaps.add("BLOCKS_INVALID")
                    return readable, False
                for block in results:
                    if not isinstance(block, dict):
                        gaps.add("BLOCKS_INVALID")
                        complete = False
                        continue
                    # 선택한 페이지는 중첩 블록까지만 가지고 하위 페이지·데이터베이스 본문은 가지지 않는다(따로 승인이 필요하다)
                    if block.get("type") in ("child_page", "child_database"):
                        continue
                    kind = block.get("type")
                    payload = block.get(kind) if isinstance(kind, str) else None
                    if hosted is not None and (key := hosted_media_key(block)) is not None:
                        hosted.add(key)
                    if attachments is not None and kind in ATTACHMENT_BLOCKS and isinstance(payload, dict):
                        _attachment(attachments, f"file/{block.get('id', '')}", payload)
                    if not block_complete(block):
                        gaps.add("BLOCK_UNSUPPORTED")
                        complete = False
                    if (kind == "synced_block" and isinstance(payload, dict)
                            and payload.get("synced_from") and not block.get("has_children")):
                        gaps.add("SYNCED_BLOCK_UNAVAILABLE")
                        complete = False
                    if blocks is not None:
                        block_buffer = TextBuffer(self.max_object_bytes - len(out) or 1)
                        for text in _block_text_runs(block):
                            if not block_buffer.append(text, separate=False):
                                break
                        block_text = block_buffer.data.decode("utf-8")
                        identifier = str(block.get("id", "")).replace("-", "").lower()
                        if identifier and len(identifier) == 32 and all(c in "0123456789abcdef" for c in identifier):
                            blocks.append((identifier, block_text[:self.max_object_bytes]))
                    first_run = True
                    for block_text in _block_text_runs(block):
                        if not append(block_text, separate=first_run):
                            gaps.add("SIZE_LIMIT")
                            return True, False
                        first_run = False
                    if block.get("has_children"):
                        if not isinstance(block.get("id"), str) or not block["id"]:
                            gaps.add("BLOCK_DEPTH_LIMIT")
                            complete = False
                        elif depth >= _MAX_BLOCK_DEPTH:
                            deeper.append(block["id"])
                        else:
                            _, child_complete = walk(block["id"], depth + 1)
                            complete = complete and child_complete
                if result.get("has_more") is False:
                    return readable, complete
                if result.get("has_more") is not True:
                    gaps.add("BLOCK_CURSOR_INVALID")
                    return readable, False
                cursor = result.get("next_cursor")
                try:
                    with self._cursor_lock:
                        seen_cursors.add(cursor)
                except CollectorError:
                    logger.debug("_page_data: handled exception", exc_info=True, extra=STACK_ONLY)
                    gaps.add("BLOCK_CURSOR_INVALID")
                    return readable, False

        readable, complete = walk(block_id, 0)
        # 크기·요청 상한에 닿으면 더 읽어도 붙일 수 없다. 그 밖의 빠짐(모르는 블록 등)이 있어도 깊은 블록은 읽는다
        while readable and deeper and not gaps & {"SIZE_LIMIT", "PAGE_REQUEST_LIMIT"}:
            _, child_complete = walk(deeper.popleft(), _MAX_BLOCK_DEPTH + 1)
            complete = complete and child_complete
        return (bytes(out) if readable else None), complete


class _SlowerLimiter:
    """토큰의 limiter 위에 이 연결의 최소 요청 간격(연결 고급 설정의 속도 상한)을 더 거는 limiter"""

    def __init__(self, limiter, interval, *, clock=time.monotonic, sleep=time.sleep):
        self.limiter, self.interval, self.clock, self.sleep = limiter, interval, clock, sleep
        self._next, self._lock = 0.0, threading.Lock()

    def acquire(self):
        """이 연결의 간격을 기다린 뒤 토큰의 차례를 받는다"""
        with self._lock:
            now = self.clock()
            wait, self._next = self._next - now, max(self._next, now) + self.interval
        if wait > 0:
            self.sleep(wait)
        self.limiter.acquire()

    def defer(self, delay):
        """SaaS·클라우드가 요구한 대기는 토큰의 limiter가 맡는다"""
        self.limiter.defer(delay)


def _attachment(attachments, part, payload):
    """
    Notion이 호스팅한 파일(type file)의 임시 주소를 첨부로 더함

    외부 링크(type external)는 받지 않는다(주소는 본문 글자로 이미 검사한다). 주소는 https이고 IP·localhost가 아닌 호스트만.

    Args:
        attachments: 첨부 목록 (바꾼다)
        part: 페이지 안의 첨부 위치 (file/<블록 ID>·files/<속성 ID>/<순번>)
        payload: 파일 블록 내용이나 파일 속성 항목
    """
    file = payload.get("file") if payload.get("type") == "file" else None
    url = file.get("url") if isinstance(file, dict) else None
    if not isinstance(url, str):
        return
    split = urlsplit(url)
    host = split.hostname or ""
    try:
        ipaddress.ip_address(host)
        return
    except ValueError:
        pass
    if split.scheme == "https" and "." in host and not host.endswith(".localhost"):
        attachments.append({"part": part, "url": url})


class NotionPage(CollectedObject):
    """SaaS·클라우드 전용, 탐지 뒤 한 번만 쓰는 위치 다듬기 고리를 가진 스캔 객체"""

    refiner = None
    blocks = ()

    def refine_detections(self, detections):
        """
        탐지 뒤 위치를 한 번 다듬음(고리는 쓰고 나면 지운다)

        Args:
            detections: 이 페이지의 탐지

        Returns:
            list: 다듬은 탐지, 고리가 없으면 그대로
        """
        if self.refiner is None:
            return detections
        callback, self.refiner = self.refiner, None
        return callback(detections)


def timestamp(value) -> datetime | None:
    """ISO 시각을 UTC datetime으로(시간대가 없으면 UTC로 본다), 읽을 수 없으면 None

    Args:
        value: ISO 시각 문자열 또는 datetime.

    Returns:
        datetime | None: 시간대가 명시된 UTC 시각, 해석할 수 없으면 None.
    """
    try:
        stamp = value if isinstance(value, datetime) else datetime.fromisoformat(str(value))
        return stamp.replace(tzinfo=UTC) if stamp.tzinfo is None else stamp.astimezone(UTC)
    except (TypeError, ValueError, OverflowError):
        logger.debug("timestamp: handled exception", exc_info=True, extra=STACK_ONLY)
        return None


def _usable_meta(meta) -> bool:
    """검색 머리 정보로 쓸 수 있는지(url·제목·편집 시각)"""
    return (isinstance(meta, dict) and isinstance(meta.get("url"), str) and bool(meta["url"])
            and isinstance(meta.get("title"), str) and timestamp(meta.get("last_edited_time")) is not None)


def _fresh(meta) -> bool:
    """
    검색 메타데이터로 페이지가 바뀌지 않았다고 정해도 되는지

    페이지의 실행 watermark W는 그 task의 시작이며 계획의 검색보다 한참 뒤일 수 있다. W보다 최대 META_FRESH 전에
    관측한 메타데이터로 건너뛰면 색인이 아직 보이지 않은 편집만 놓친다: Notion 시계(우리 시계와 최대 CLOCK_SKEW
    차이)로 검색 시각에서 SEARCH_LAG를 뺀 뒤에 생기고 최대 EDIT_ROUNDING 일찍 알려진 편집, 곧
    W - META_FRESH - SEARCH_LAG - CLOCK_SKEW - EDIT_ROUNDING 뒤로 알려진 편집이다. 다음 증분 실행은
    W - overlap - LOOKBACK 전으로 알려진 페이지만 건너뛰므로(_read_page),
    META_FRESH + SEARCH_LAG + CLOCK_SKEW + EDIT_ROUNDING <= overlap + LOOKBACK, 곧 META_FRESH <= 실행기의 5분
    overlap이면 그런 편집을 모두 지킨다. 더 오래된 메타데이터, ``observed_at``이 없거나 시계가 훨씬 앞선 메타데이터는
    페이지 자체 머리 정보에 판단을 맡긴다.
    """
    observed = timestamp(meta.get("observed_at"))
    return observed is not None and -_AHEAD <= datetime.now(UTC) - observed <= META_FRESH
