"""
Notion 본문·속성에서 검사할 텍스트를 뽑고 표시용 메타데이터를 보호하는 함수 모음

블록·속성이 읽을 수 있는 모양인지 확인하고(block_complete, property_complete), 텍스트 조각을 크기 상한이 있는
TextBuffer에 모은다. Notion이 만들어 준 임시 서명 URL은 본문에서 가리고, 제목·링크는 자격증명이 섞이지 않은
것만 남긴다. 링크가 가리키는 리소스는 가져오지 않는다.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Iterator
from html import unescape
from urllib.parse import unquote, urlsplit

from cremore.config import NOTION_WEB_URL
from cremore.engine.detection.safe_text_checker import safe_fact_text
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

# 스캔 정책에 포함되어, 입력이 넓어진 뒤에도 옛 checkpoint가 새 입력을 건너뛰지 못한다.
CONTENT_POLICY_VERSION = "notion-text-properties-v3"
MEDIA_BLOCKS = frozenset({"image", "video", "audio", "file", "pdf"})
_MARKDOWN_MEDIA = re.compile(
    r'!\[(?:\\[^\n]|[^\[\]\\\n])*\]\((?:<(?P<angle_url>https?://[^<>\n]+)>'
    r'|(?P<image_url>https?://[^\s<>\[\])]+))\)'
    r'|<(?:audio|video|file|pdf)\b[^<>\n]*?\bsrc=(?P<quote>["\'])'
    r'(?P<src>[^"\'>\n]*)(?P=quote)'
)
TEXT_BLOCKS = frozenset({
    "paragraph", "heading_1", "heading_2", "heading_3", "bulleted_list_item",
    "numbered_list_item", "to_do", "toggle", "code", "quote", "callout",
    "table_row", "equation", "bookmark", "embed", "link_preview", "image",
    "video", "audio", "file", "pdf", "divider", "breadcrumb", "table_of_contents",
    "column", "column_list", "table", "synced_block", "link_to_page",
})
TEXT_PROPERTIES = frozenset({"title", "rich_text", "url", "email", "phone_number",
                             "select", "multi_select", "status", "files", "formula"})
NON_TEXT_PROPERTIES = frozenset({"number", "checkbox", "date", "people", "relation",
                                 "created_time", "created_by", "last_edited_time",
                                 "last_edited_by", "unique_id", "button", "verification"})


class TextBuffer:
    """
    UTF-8 텍스트를 바이트 상한 안에서 모으는 버퍼

    상한을 넘으면 글자 중간을 자르지 않고 버린 뒤 complete를 False로 바꿔, 호출한 쪽이 잘린 읽기를 완전한 읽기로
    착각하지 않게 한다.
    """

    def __init__(self, limit: int):
        self.limit = limit
        self.data = bytearray()
        self.complete = True

    def append(self, text: str, *, separate=True) -> bool:
        """
        텍스트를 덧붙임: 상한을 넘는 부분은 버린다

        Args:
            text: 덧붙일 텍스트
            separate: 버퍼가 비어 있지 않을 때 앞에 줄바꿈을 넣을지 (필드 사이를 나눈다)

        Returns:
            bool: 지금까지 잘린 적이 없으면 True, 상한 때문에 잘렸으면 False (빈 텍스트는 항상 True)
        """
        if not text:
            return True
        prefix = b"\n" if separate and self.data else b""
        remaining = self.limit - len(self.data) - len(prefix)
        if remaining <= 0:
            self.complete = False
            return False
        encoded = text[:remaining].encode("utf-8")
        self.data.extend(prefix)
        self.data.extend(encoded[:remaining].decode("utf-8", "ignore").encode("utf-8"))
        if len(text) > remaining or len(encoded) > remaining:
            self.complete = False
        return self.complete


def rich_text(runs, *, links=True) -> Iterator[str]:
    """
    rich_text 조각의 글자를 이어서 내줌: 링크 주소는 보이는 글자와 따로 내준다

    Args:
        runs: Notion rich_text 배열 (리스트가 아니면 아무것도 내주지 않는다)
        links: 글자 뒤에 링크 주소도 내줄지

    Returns:
        Iterator[str]: 조각마다 plain_text(없으면 text.content), 이어서 링크 주소
    """
    if not isinstance(runs, list):
        return
    for run in runs:
        if not isinstance(run, dict):
            continue
        text = run.get("plain_text")
        if not isinstance(text, str):
            payload = run.get("text") or {}
            text = payload.get("content", "") if isinstance(payload, dict) else ""
        if isinstance(text, str):
            yield text
    if links:
        yield from rich_text_links(runs)


def rich_text_links(runs) -> Iterator[str]:
    """
    rich_text 조각에 걸린 링크 주소를 앞뒤 줄바꿈을 붙여 내줌

    Args:
        runs: Notion rich_text 배열 (dict가 아닌 조각은 건너뛴다)

    Returns:
        Iterator[str]: href 또는 text.link.url이 있는 조각의 주소
    """
    for run in runs:
        if not isinstance(run, dict):
            continue
        text = run.get("text") or {}
        link = text.get("link") if isinstance(text, dict) else None
        url = run.get("href") or (link.get("url") if isinstance(link, dict) else None)
        if isinstance(url, str) and url:
            yield "\n" + url + "\n"


def rich_text_complete(runs) -> bool:
    """
    rich_text 배열의 모든 조각에서 글자를 읽을 수 있는지 확인

    Args:
        runs: Notion rich_text 배열

    Returns:
        bool: 리스트이고 조각마다 plain_text나 text.content가 문자열이면 True, 아니면 False (모르는 모양은 불완전한 읽기로 센다)
    """
    if not isinstance(runs, list):
        return False
    for run in runs:
        if not isinstance(run, dict):
            return False
        text = run.get("text")
        if not isinstance(run.get("plain_text"), str) and not (
            isinstance(text, dict) and isinstance(text.get("content"), str)
        ):
            return False
    return True


def block_complete(block: dict) -> bool:
    """
    블록 하나의 텍스트를 빠짐없이 읽을 수 있는 모양인지 확인

    모르는 블록 종류나 모양이 틀린 필드가 있으면 False라서, 호출한 쪽은 그 페이지의 읽기를 불완전으로 센다(삭제의
    증거로 쓰지 않는다).

    Args:
        block: Notion 블록 객체

    Returns:
        bool: 알려진 텍스트 블록이고 서식·캡션·표 셀·URL·미디어 원본·수식 필드가 기대한 모양이면 True
    """
    kind = block.get("type")
    if not isinstance(kind, str) or kind not in TEXT_BLOCKS:
        return False
    payload = block.get(kind)
    if not isinstance(payload, dict):
        return False
    styled = {"paragraph", "heading_1", "heading_2", "heading_3", "bulleted_list_item",
              "numbered_list_item", "to_do", "toggle", "code", "quote", "callout"}
    if kind in styled and not rich_text_complete(payload.get("rich_text")):
        return False
    if "caption" in payload and not rich_text_complete(payload["caption"]):
        return False
    if kind == "table_row" and (not isinstance(payload.get("cells"), list)
                                or not all(rich_text_complete(c) for c in payload["cells"])):
        return False
    if kind in {"bookmark", "embed", "link_preview"} and not isinstance(payload.get("url"), str):
        return False
    if kind in {"image", "video", "audio", "file", "pdf"}:
        source = payload.get("type")
        value = payload.get(source) if isinstance(source, str) else None
        if source not in ("external", "file") or not isinstance(value, dict) or not isinstance(value.get("url"), str):
            return False
    return kind != "equation" or isinstance(payload.get("expression"), str)


def property_complete(prop: dict) -> bool:
    """
    데이터베이스 속성 하나의 값을 빠짐없이 읽을 수 있는 모양인지 확인

    Args:
        prop: Notion 속성 객체 ({"type": 종류, 종류: 값})

    Returns:
        bool: 알려진 속성 종류이고 값이 기대한 모양이면 True (숫자·날짜 같은 비텍스트 속성도 True), 아니면 False
    """
    kind = prop.get("type")
    if not isinstance(kind, str):
        return False
    value = prop.get(kind)
    if kind in {"title", "rich_text"}:
        return rich_text_complete(value)
    if kind in {"url", "email", "phone_number"}:
        return value is None or isinstance(value, str)
    if kind in {"select", "status"}:
        return value is None or isinstance(value, dict) and isinstance(value.get("name"), str)
    if kind in {"multi_select", "files"}:
        return isinstance(value, list) and all(isinstance(v, dict) and isinstance(v.get("name"), str) for v in value)
    if kind == "formula":
        return isinstance(value, dict) and value.get("type") in ("string", "number", "boolean", "date")
    return kind in NON_TEXT_PROPERTIES


def block_text_runs(block: dict) -> Iterator[str]:
    """
    블록 하나에서 검사할 텍스트 조각을 내줌

    글자(rich_text·캡션·표 셀)와 수식, URL, 외부 미디어 주소, 이름을 차례로 내준다. 호스팅 파일 URL은 Notion이 만든
    임시 접근 주소이지 작성한 내용이 아니라서 내주지 않는다.

    Args:
        block: Notion 블록 객체

    Returns:
        Iterator[str]: 텍스트 조각
    """
    kind = block.get("type", "")
    if not isinstance(kind, str):
        return
    payload = block.get(kind, {})
    if not isinstance(payload, dict):
        return
    groups = [payload.get("rich_text"), payload.get("caption")]
    if kind == "table_row" and isinstance(payload.get("cells"), list):
        groups.extend(payload["cells"])
    for group in groups:
        if isinstance(group, list) and group:
            yield from rich_text(group)
            yield "\n"
    if kind == "equation" and isinstance(payload.get("expression"), str):
        yield payload["expression"] + "\n"
    if isinstance(payload.get("url"), str):
        yield payload["url"] + "\n"
    # 호스팅 파일 URL은 Notion이 만든 임시 접근 주소이지 작성한 내용이 아니라서 내주지 않는다.
    value = payload.get("external")
    if isinstance(value, dict) and isinstance(value.get("url"), str):
        yield value["url"] + "\n"
    if isinstance(payload.get("name"), str):
        yield payload["name"] + "\n"


def property_text(prop: dict) -> Iterator[str]:
    """
    데이터베이스 속성 하나의 값을 텍스트 조각으로 내줌

    Args:
        prop: Notion 속성 객체 ({"type": 종류, 종류: 값})

    Returns:
        Iterator[str]: 제목·rich_text·URL·이메일·전화·선택값·파일 이름과 외부 주소·문자열 수식 값, 그 밖의 종류는 내주지 않는다
    """
    kind = prop.get("type")
    value = prop.get(kind)
    if kind in ("title", "rich_text"):
        yield from rich_text(value)
    elif kind in ("url", "email", "phone_number") and isinstance(value, str):
        yield value
    elif kind in ("select", "status") and isinstance(value, dict):
        if isinstance(value.get("name"), str):
            yield value["name"]
    elif kind in ("multi_select", "files") and isinstance(value, list):
        for item in value:
            if not isinstance(item, dict):
                continue
            if isinstance(item.get("name"), str):
                yield item["name"] + "\n"
            data = item.get("external")
            if isinstance(data, dict) and isinstance(data.get("url"), str):
                yield data["url"] + "\n"
    elif (kind == "formula" and isinstance(value, dict) and value.get("type") == "string"
          and isinstance(value.get("string"), str)):
        yield value["string"]


def _media_url_key(url):
    """서명이 따로 붙는 응답 사이에서도 같은 호스팅 객체를 알아보는 키: (scheme, host, path), 주소가 아니면 None"""
    if isinstance(url, str):
        try:
            parsed = urlsplit(unescape(url))
            if parsed.scheme in ("https", "http") and parsed.netloc:
                return parsed.scheme, parsed.netloc.lower(), unquote(parsed.path)
        except ValueError as exc:  # 서명 URL이 문구에 실리지 않게 스택과 종류만 남긴다
            logger.debug("_media_url_key: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
    return None


def hosted_media_key(block):
    """
    Notion이 호스팅하는 미디어 블록의 파일 주소를 서명과 무관한 키로 바꿈

    같은 파일도 응답마다 서명이 달라지므로 scheme·host·path만 비교한다.

    Args:
        block: Notion 블록 객체

    Returns:
        tuple | None: (scheme, host, path), 호스팅 미디어 블록이 아니면 None
    """
    kind = block.get("type")
    if not isinstance(kind, str) or kind not in MEDIA_BLOCKS:
        return None
    payload = block.get(kind)
    if not isinstance(payload, dict) or payload.get("type") != "file":
        return None
    file = payload.get("file")
    return _media_url_key(file.get("url")) if isinstance(file, dict) else None


def without_hosted_media_urls(markdown: str, hosted: set) -> str:
    """
    Markdown에서 블록 API가 호스팅 파일로 확인한 미디어 주소만 지움

    캡션·일반 링크·붙여넣은 URL은 남긴다. 외부 미디어 주소는 같은 호스팅 객체를 가리켜도 구조화 텍스트에 그대로 남는다.

    Args:
        markdown: 페이지 Markdown
        hosted: hosted_media_key로 모은 호스팅 파일 키 집합

    Returns:
        str: 호스팅 주소를 "notion-hosted-file"로 바꾼 Markdown (hosted가 비어 있으면 그대로)
    """
    if not hosted:
        return markdown

    def replace(match):
        field = next(name for name in ("angle_url", "image_url", "src") if match.group(name) is not None)
        if _media_url_key(match.group(field)) not in hosted:
            return match.group()
        start, end = match.span(field)
        return markdown[match.start():start] + "notion-hosted-file" + markdown[end:match.end()]

    return _MARKDOWN_MEDIA.sub(replace, markdown)


def page_title(page: dict) -> str:
    """
    페이지 제목 글자 얻기

    Args:
        page: Notion 페이지·데이터 소스 객체

    Returns:
        str: title(문자열 또는 rich_text)이나 title 속성의 글자, 없으면 빈 문자열
    """
    if isinstance(page.get("title"), str):
        return page["title"]
    if isinstance(page.get("title"), list):
        return "".join(rich_text(page["title"], links=False))
    props = page.get("properties")
    for prop in props.values() if isinstance(props, dict) else ():
        if isinstance(prop, dict) and prop.get("type") == "title":
            return "".join(rich_text(prop.get("title"), links=False))
    return ""


def safe_title(page: dict) -> str:
    """
    자격증명이 섞이지 않은 표시용 제목

    Args:
        page: Notion 페이지·데이터 소스 객체

    Returns:
        str: 안전한 제목, 제목에 자격증명 모양이 있으면 "[redacted title]", 제목이 없으면 페이지 id
    """
    title = page_title(page)
    return (safe_fact_text(title) or "[redacted title]") if title else str(page.get("id", ""))


def page_url(page: dict) -> str:
    """
    안전한 기존 링크를 보존: 제목에서 만든 slug가 자격증명을 새게 하면 안 된다

    Args:
        page: Notion 페이지·데이터 소스 객체

    Returns:
        str: 안전한 page["url"], 아니면 NOTION_WEB_URL 아래 하이픈 없는 id 주소
    """
    url = safe_fact_text(page.get("url"))
    return url or NOTION_WEB_URL + "/" + str(page.get("id", "")).replace("-", "")


def visibility(page: dict) -> str:
    """
    공개 URL이 있는지로 페이지의 공개 여부를 정함

    Args:
        page: Notion 페이지 객체

    Returns:
        str: public_url이 http(s) 주소면 "public", 그 밖에는 "unknown" (공개 URL이 없다는 것이 비공개의 증거는 아니다)
    """
    value = page.get("public_url")
    if isinstance(value, str):
        try:
            parsed = urlsplit(value)
            if parsed.scheme in ("http", "https") and parsed.hostname:
                return "public"
        except ValueError as exc:  # 공개 URL이 문구에 실리지 않게 스택과 종류만 남긴다
            logger.debug("visibility: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
    return "unknown"


def protect_catalog_item(item: dict) -> dict:
    """
    카탈로그 항목의 표시 이름과 참조 주소를 색인하기 전에 보호

    새로 읽은 항목과 옛 카탈로그를 채울 때 모두 쓴다.

    Args:
        item: 카탈로그 항목 (resource_type, provider_resource_id, display_name, canonical_reference)

    Returns:
        dict: Notion 페이지·데이터 소스면 이름과 참조 주소를 안전한 값으로 바꾼 복사본, 그 밖의 항목은 그대로
    """
    if item.get("resource_type") not in ("NOTION_PAGE", "NOTION_DATA_SOURCE"):
        return item
    page = {"id": item.get("provider_resource_id", ""), "title": item.get("display_name", ""),
            "url": item.get("canonical_reference")}
    return {**item, "display_name": safe_title(page), "canonical_reference": page_url(page)}
