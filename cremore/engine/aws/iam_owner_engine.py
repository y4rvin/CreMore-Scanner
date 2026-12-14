"""
IAM 인벤토리가 나열한 액세스 키의 소유자(서비스 쪽 이름)

화면은 IAM 사용자 이름을 그대로 보이며 회사 사람과 잇지 않는다. 인벤토리는 읽은 모든 IAM 사용자의 모든 액세스 키를
나열한다. 키를 끄는 일은 운영자가 AWS에서 하며 CreMore는 소유 근거만 알린다.
"""

from __future__ import annotations

import re

from cremore.engine.detection.fingerprint_engine import mask_hint

PROVIDER = "aws"
LISTS_EVERY_USER_CREDENTIAL = True
_USER_ARN = re.compile(r"arn:aws(?:-[a-z]+)*:iam::(\d{12}):user/(?:[\w+=,.@-]+/)*([\w+=,.@-]{1,64})")
_KEY_ID = re.compile(r"AKIA[A-Z0-9]{16}")


def user_account(principal_arn):
    """IAM 인벤토리와 발급 감시가 쓰는 계정 참조. 역할/세션을 사용자로 추측하지 않는다."""
    match = _USER_ARN.fullmatch(principal_arn) if isinstance(principal_arn, str) else None
    return ":".join(match.groups()) if match else None


def credential_owner(issued):
    """
    발급 목록 비교의 발급 키 위치에서 소유 계정 후보를 만듦

    Args:
        issued: 발급 관측 (schema 1 관측 필드: credential_type·evidence·principal_arn·identifier·state·last_used_at)

    Returns:
        dict | None: account('<계정 ID>:<사용자>')·label·keys([('PROVIDER_LOGIN', 사용자)])·name(가린 키 ID)·state·
            action 등, IAM 사용자의 AKIA 발급 행이 아니면 None
    """
    if issued.get("credential_type") != "AWS_ACCESS_KEY" or issued.get("evidence") != "ISSUED":
        return None
    owner = user_account(issued.get("principal_arn"))
    key_id = issued.get("identifier") or ""
    if not owner or not _KEY_ID.fullmatch(key_id):
        return None
    account, user = owner.split(":", 1)
    state = issued.get("state")
    hints = {}
    if issued.get("iam_owner_hint"):
        hints = {"owner_tag_digest": issued["iam_owner_hint"], "owner_tag_key_id": issued.get("iam_owner_hint_key_id")}
    creator = issued.get("creator") or {}
    creator_account = user_account(creator.get("arn")) if creator.get("current") else None
    candidates = [("PROVIDER_LOGIN", user)]
    if creator_account and creator_account.split(":", 1)[0] == account:
        candidates.append(("CREATOR_AUDIT", creator_account.split(":", 1)[1]))
    return {"account": account + ":" + user, "label": user + " (" + account + ")",
            "keys": candidates, "credential_type": "AWS_ACCESS_KEY", **hints,
            "name": mask_hint(key_id),
            "state": "ACTIVE" if state == "Active" else "REVOKED_OR_EXPIRED" if state == "Inactive" else "UNKNOWN",
            "last_used_at": issued.get("last_used_at") or None, "expires_at": None,
            "action": {"principal_arn": issued["principal_arn"], "key_id": key_id, "account_id": account}}
