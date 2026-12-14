"""
GitHub 발급 목록에 있는 자격증명의 소유자(서비스 쪽 이름)

GitHub는 토큰 소유자를 로그인으로 부른다. fine-grained PAT 승인, SSO 자격증명 승인, Enterprise 자격증명 목록 행이 모두
그렇다. 화면은 그 로그인을 그대로 보이며 회사 사람과 잇지 않는다. GitHub는 조직이 승인하거나 허가한 토큰만 나열하며,
멤버가 가진 모든 토큰을 나열하지는 않는다.
"""

from __future__ import annotations

from cremore.engine.coverage.fact_tree_engine import unpack_facts

LISTS_EVERY_USER_CREDENTIAL = False
_ENDED_STATES = {"REVOKED", "EXPIRED", "DELETED", "DISABLED", "INACTIVE"}
# 발급 목록 credential_type -> SaaS·클라우드 카탈로그(cremore/engine/github/onboarding_engine.py)가 선언한 코드.
# 나머지는 GITHUB_<TYPE>이다
_INVENTORY_TYPES = {"oauth_app_user_token": "GITHUB_OAUTH_TOKEN", "github_app_user_token": "GITHUB_APP_USER_TOKEN",
                    "ssh_key": "GITHUB_SSH_KEY", "SSH key": "GITHUB_SSH_KEY"}


def _state(row, expired=None):
    """목록 행의 상태를 ACTIVE·REVOKED_OR_EXPIRED·UNKNOWN으로"""
    normalized = (row.get("summary") or {}).get("normalized_state", "UNKNOWN")
    if expired is True or normalized in _ENDED_STATES:
        return "REVOKED_OR_EXPIRED"
    return "ACTIVE" if normalized == "ACTIVE" else "UNKNOWN"


def credential_owner(row):
    """
    발급 목록 행의 소유 계정

    정확한 근거가 아니라 후보(PROVIDER_LOGIN)로 돌려준다. 사용자가 아닌 소유자(조직·App 등)는 None이다.

    Args:
        row: 저장된 GitHub 엔티티 행 (object_id·object_kind·summary)

    Returns:
        dict | None: account(소문자 로그인)·label·keys·credential_type·name·state·last_used_at·expires_at
    """
    values = unpack_facts((row.get("summary") or {}).get("facts") or [])
    object_id = row.get("object_id", "")
    if object_id.startswith("fgpat:"):
        owner = values.get("owner") if isinstance(values.get("owner"), dict) else {}
        login = owner.get("login")
        if owner.get("type") not in (None, "User"):
            return None
        found = {"credential_type": "GITHUB_FINE_GRAINED_PAT", "name": values.get("token_name") or "",
                 "state": _state(row, values.get("token_expired")),
                 "last_used_at": values.get("token_last_used_at"), "expires_at": values.get("token_expires_at")}
    elif object_id.startswith("sso:"):
        login = values.get("login")
        found = {"credential_type": "GITHUB_SSO_AUTHORIZED_CREDENTIAL",
                 "name": values.get("authorized_credential_title") or values.get("authorized_credential_note") or "",
                 "state": _state(row), "last_used_at": values.get("credential_accessed_at"),
                 "expires_at": values.get("authorized_credential_expires_at")}
    elif object_id.startswith("adminToken:"):
        # Server의 전체 사용자 토큰 목록(GET /admin/tokens)은 토큰의 사용자를 알려 준다
        login = values.get("login")
        found = {"credential_type": "GITHUB_CLASSIC_PAT", "name": values.get("token_name") or "",
                 "state": _state(row), "last_used_at": None, "expires_at": values.get("expires_at")}
    elif object_id.startswith(("userKey:", "userSigningKey:")) and row.get("object_kind") == "public_key":
        login = values.get("login")
        found = {"credential_type": "GITHUB_SSH_SIGNING_KEY" if object_id.startswith("userSigningKey:") else "GITHUB_SSH_KEY",
                 "name": values.get("title") or "", "state": _state(row), "last_used_at": None, "expires_at": None}
    elif object_id.startswith("inventory:") and (
            row.get("object_kind") == "credential"
            or row.get("object_kind") == "public_key" and values.get("credential_type") in ("ssh_key", "SSH key")):
        login = values.get("owner")
        if values.get("owner_type") is not None and str(values["owner_type"]).casefold() != "user":
            return None
        kind = str(values.get("credential_type") or "CREDENTIAL")
        found = {"credential_type": _INVENTORY_TYPES.get(kind, "GITHUB_" + kind.upper()),
                 "name": values.get("display_name") or "", "state": _state(row),
                 "last_used_at": values.get("last_used_at"), "expires_at": values.get("expires_at")}
    else:
        return None
    if not isinstance(login, str) or not login:
        return None
    return {"account": login.lower(), "label": login, "keys": [("PROVIDER_LOGIN", login)], **found}
