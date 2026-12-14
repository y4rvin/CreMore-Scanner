"""사용자 정의 공개 ID 규칙 검사."""

from __future__ import annotations

import hashlib

import re2


def public_rule(rule: dict):
    """고정한 공개 ID 규칙(RE2, 캡처 하나, 정규식 digest)을 검사한다."""
    pattern = rule.get("pattern", "")
    digest = "sha256:" + hashlib.sha256(pattern.encode()).hexdigest()
    if rule.get("purpose") != "public_id" or len(pattern) > 2048 or rule.get("digest") != digest:
        raise ValueError("KEY_ID_RULE_INVALID")
    compiled = re2.compile(pattern)
    if compiled.groups != 1:
        raise ValueError("KEY_ID_RULE_INVALID")
    return compiled
