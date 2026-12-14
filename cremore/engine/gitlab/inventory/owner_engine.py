"""
GitLab 발급 목록 행의 소유 계정: 회사 계정(GitLab.com enterprise user)의 개인 액세스 토큰·SSH 키만 사람 계정의 것이다

그룹·프로젝트 액세스 토큰은 봇 사용자의 것이고 배포 토큰은 사용자에 속하지 않는다 — 주인을 정하지 않는다(키 주인 확인 필요).
계정 참조는 GitLab 사용자 ID다(서비스 쪽 이름 — 회사 사람과 잇지 않는다).
"""

from __future__ import annotations

from cremore.engine.coverage.fact_tree_engine import unpack_facts

LISTS_EVERY_USER_CREDENTIAL = False  # 회사 계정 것만 나열한다(다른 사람의 토큰은 이 목록에 없다)
_TYPES = {"enterprise_personal_access_token": "GITLAB_ENTERPRISE_PERSONAL_ACCESS_TOKEN", "enterprise_ssh_key": "GITLAB_ENTERPRISE_SSH_KEY"}
_ENDED_STATES = {"REVOKED", "EXPIRED"}


def credential_owner(row):
    """
    발급 목록 행의 소유 계정

    Args:
        row: 저장된 GitLab 엔티티 행 (object_id·summary)

    Returns:
        dict | None: account(사용자 ID)·label·keys·credential_type·name·state·last_used_at·expires_at, 회사 계정 것이 아니면 None

    Examples:
        credential_owner({"summary": {"facts": [token_type=enterprise_personal_access_token, user_id=77]}}) -> {"account": "77", ...}
    """
    summary = row.get("summary") or {}
    values = unpack_facts(summary.get("facts") or [])
    kind = values.get("token_type")
    number = values.get("user_id")
    if kind not in _TYPES or type(number) is not int or number <= 0:
        return None
    ended = summary.get("normalized_state", "UNKNOWN") in _ENDED_STATES
    return {"account": str(number), "label": values.get("username") or str(number), "keys": [], "credential_type": _TYPES[kind],
            "name": values.get("name") or values.get("title") or "", "state": "REVOKED_OR_EXPIRED" if ended else "ACTIVE",
            "last_used_at": values.get("last_used_at"), "expires_at": values.get("expires_at")}
