"""
Notion 발급 목록 행의 소유 계정: 개인 액세스 토큰은 만든 사람으로 동작하므로 그 사람의 계정이다

계정 참조는 Notion 사용자 ID다(서비스 쪽 이름 — 회사 사람과 잇지 않는다).
"""

from __future__ import annotations

import re

from cremore.engine.coverage.fact_tree_engine import unpack_facts
from cremore.engine.notion.call_engine import UUID

# 수집한 워크스페이스의 토큰만 나열한다(같은 Notion 계정이 수집하지 않은 워크스페이스에 만든 토큰은 이 목록에 없다)
LISTS_EVERY_USER_CREDENTIAL = False
_USER = re.compile(UUID)
_ENDED_STATES = {"REVOKED", "EXPIRED"}


def credential_owner(row):
    """
    발급 목록 행의 소유 계정

    Args:
        row: 저장된 Notion 엔티티 행 (summary)

    Returns:
        dict | None: account(만든 사람의 사용자 ID)·label·keys·credential_type·name·state·last_used_at·expires_at,
            개인 액세스 토큰이 아니거나 만든 사람을 모르면 None
    """
    summary = row.get("summary") or {}
    values = unpack_facts(summary.get("facts") or [])
    creator = values.get("creator_id")
    if values.get("token_type") != "personal_access_token" or not isinstance(creator, str) or not _USER.fullmatch(creator):
        return None
    ended = summary.get("normalized_state", "UNKNOWN") in _ENDED_STATES
    return {"account": creator, "label": creator, "keys": [], "credential_type": "NOTION_PERSONAL_ACCESS_TOKEN",
            "name": values.get("name") or "", "state": "REVOKED_OR_EXPIRED" if ended else "ACTIVE",
            "last_used_at": values.get("last_used_at"), "expires_at": values.get("expires_at")}
