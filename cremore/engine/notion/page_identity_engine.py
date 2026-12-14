"""Notion URL에서 대시 없는 페이지 ID를 읽는 순수 계약."""
import re

_NOTION_ID = re.compile(r"([0-9a-f]{32})(?:[?#].*)?$")


def notion_id(location: str) -> str:
    """위치에서 Notion 페이지 ID(대시 없는 32자)를 꺼냄

    Args:
        location: Notion URL 또는 페이지 ID.

    Returns:
        str: 대시를 제거한 페이지 ID. URL 패턴이 아니면 입력의 대시만 제거한다.
    """
    m = _NOTION_ID.search(location.replace("-", "")) if location else None
    return m.group(1) if m else location.replace("-", "")


def approved_pages(root):
    """
    승인된 루트가 가리키는 페이지 id(루트에 적힌 그대로), ``exact_page_ids``가 있으면 그것으로 좁힌다

    Args:
        root: 승인된 루트

    Returns:
        list[str]: 중복을 뺀 페이지 id, PAGE_ONLY가 아니면 하위 페이지(고른 것과 계획이 목록에서 펼친 새 하위 페이지)도 포함
    """
    if "exact_page_ids" in root:
        return list(root["exact_page_ids"])
    ids = ([root["provider_resource_id"]]
           if root.get("resource_type") == "NOTION_PAGE" and root.get("provider_resource_id") else [])
    if root.get("page_mode") != "PAGE_ONLY":
        ids += (root.get("descendant_ids") or []) + (root.get("future_descendant_ids") or [])
    return list(dict.fromkeys(ids))
