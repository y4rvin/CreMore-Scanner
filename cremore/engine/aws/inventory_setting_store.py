"""
지운 설치 범위 AWS 자격증명 인벤토리 자동 수집 설정의 저장값

AWS 수집은 연결의 주기로만 돈다. 저장된 설정은 한 번의 이관
(cremore.engine.aws.inventory_schedule_store.migrate_installation_schedule)만 읽는다.
"""

from __future__ import annotations

import re

from cremore.config import (
    AWS_COLLECTION_DEFAULT_MINUTES,
    AWS_COLLECTION_MAX_MINUTES,
    AWS_COLLECTION_MIN_MINUTES,
)

KEY = "aws_credential_inventory"
_ACCOUNT = re.compile(r"^[0-9]{12}$")


def legacy(repo) -> dict:
    """
    저장된 예전 설정 (읽을 수 없는 값은 꺼짐으로 읽는다)

    Args:
        repo: 저장소

    Returns:
        dict: enabled·interval_minutes·account_ids (빈 목록은 모든 계정)
    """
    value = (repo.get_setting(KEY) or {}).get("value") or {}
    interval = value.get("interval_minutes", AWS_COLLECTION_DEFAULT_MINUTES)
    valid = type(interval) is int and AWS_COLLECTION_MIN_MINUTES <= interval <= AWS_COLLECTION_MAX_MINUTES
    accounts = [a for a in value.get("account_ids") or [] if isinstance(a, str) and _ACCOUNT.fullmatch(a)]
    return {"enabled": value.get("enabled") is True and valid, "interval_minutes": interval if valid else AWS_COLLECTION_DEFAULT_MINUTES,
            "account_ids": accounts}


def allowed(config: dict, account_id) -> bool:
    """
    예전 설정이 이 계정을 자동 수집했는지

    Args:
        config: legacy 결과
        account_id: AWS 계정 ID

    Returns:
        bool: 켜져 있었고 계정 목록이 비었거나 그 계정을 담았으면 True
    """
    return bool(config["enabled"] and (not config["account_ids"] or account_id in config["account_ids"]))
