"""
엔터프라이즈가 없는 GitHub.com 조직의 수집 App을 manifest로 만들기

1. 관리자 브라우저가 CreMore가 쓴 manifest를 조직의 "새 GitHub App" 페이지에 보내고 만들기를 누른다
2. GitHub가 한 시간짜리 code를 붙여 브라우저를 돌려보내면 서버만 그 code를 App으로 바꾼다(POST /app-manifests/{code}/conversions)
    2-1. App ID와 개인키는 브라우저나 클립보드를 거치지 않고 GitHub에서 CreMore로 온다
    2-2. 함께 오는 client secret·webhook secret은 남기지 않는다(이 App은 웹훅을 두지 않는다)
근거: https://docs.github.com/en/apps/sharing-github-apps/registering-a-github-app-from-a-manifest,
https://docs.github.com/en/rest/apps/apps#create-a-github-app-from-a-manifest
"""

from __future__ import annotations

import base64
import logging
import re
from urllib.parse import quote

from cremore.config import GITHUB_API_VERSION, GITHUB_SETUP_RESPONSE_MAX_BYTES
from cremore.engine.github.app_auth_engine import GitHubAuthError, app_assertion
from cremore.engine.github.host_engine import api_base, web_base
from cremore.engine.github.http_request_engine import bounded_request
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

_HEADERS = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": GITHUB_API_VERSION}
_CODE = re.compile(r"[A-Za-z0-9_-]{1,512}")
_SLUG = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,98}[a-z0-9])?")
_LOGIN = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?")
_PERMISSION = re.compile(r"[a-z][a-z_]{1,63}")
_NAME_MAX = 34  # GitHub App 이름 상한


def manifest(organization: str, permissions) -> dict:
    """
    GitHub에 만들어 달라고 하는 비공개 App manifest — 고른 기능이 쓰는 설치 권한(모두 read)만, 웹훅 없음

    돌아올 주소(url·redirect_url)는 브라우저가 자기 origin으로 더한다(관리자가 CreMore에 들어오는 주소는 브라우저만 안다).

    Args:
        organization: 조직 로그인
        permissions: GitHub App 권한 이름들

    Returns:
        dict: name·public·default_permissions·default_events·description 등

    Examples:
        manifest("acme", ["contents", "metadata"])["default_permissions"] -> {"contents": "read", "metadata": "read"}
    """
    if not _LOGIN.fullmatch(str(organization or "")):
        raise GitHubAuthError("GITHUB_ORGANIZATION_INVALID")
    wanted = sorted(set(permissions))
    if not wanted or any(not _PERMISSION.fullmatch(name) for name in wanted):
        raise GitHubAuthError("GITHUB_APP_REQUEST_INVALID")
    return {"name": f"CreMore {organization}"[:_NAME_MAX], "public": False,
            "default_permissions": dict.fromkeys(wanted, "read"), "default_events": [],
            "request_oauth_on_install": False, "setup_on_update": False,
            "description": "CreMore reads repositories and credential inventories (read only)."}


def form_url(host, organization) -> str:
    """
    브라우저가 manifest를 보낼 조직의 "새 GitHub App" 페이지

    Examples:
        form_url("", "acme") -> 'https://github.com/organizations/acme/settings/apps/new'
    """
    if not _LOGIN.fullmatch(str(organization or "")):
        raise GitHubAuthError("GITHUB_ORGANIZATION_INVALID")
    return f"{web_base(host)}/organizations/{quote(organization, safe='')}/settings/apps/new"


def install_url(host, slug) -> str:
    """
    관리자가 App을 조직에 설치하는 페이지

    Examples:
        install_url("", "cremore-acme") -> 'https://github.com/apps/cremore-acme/installations/new'
    """
    if not _SLUG.fullmatch(str(slug or "")):
        raise GitHubAuthError("GITHUB_APP_RESPONSE_MALFORMED")
    return f"{web_base(host)}/apps/{slug}/installations/new"


def convert(client, host, code) -> dict:
    """
    manifest code를 GitHub가 만든 App으로 바꾼다(한 번만 — 다시 쓰거나 한 시간이 지나면 GitHub가 404)

    개인키로 서명이 되는지 지금 확인하고, 안 되면 바로 거절한다. client secret·webhook secret은 돌려주지 않는다.

    Args:
        client: HTTP 클라이언트
        host: GitHub 호스트(없으면 github.com)
        code: GitHub가 브라우저와 함께 돌려준 code

    Returns:
        dict: app_id·slug·name·owner·owner_type·private_key_base64

    Raises:
        GitHubAuthError: GITHUB_MANIFEST_CODE_INVALID·GITHUB_MANIFEST_CODE_EXPIRED·GITHUB_MANIFEST_REFUSED·GITHUB_APP_UNAVAILABLE·
            GITHUB_APP_RESPONSE_MALFORMED
    """
    if not isinstance(code, str) or not _CODE.fullmatch(code):
        raise GitHubAuthError("GITHUB_MANIFEST_CODE_INVALID")
    try:
        response = bounded_request(client, "POST", f"{api_base(host)}/app-manifests/{code}/conversions", headers=_HEADERS,
                                   max_response_bytes=GITHUB_SETUP_RESPONSE_MAX_BYTES, follow_redirects=False)
    except Exception:
        logger.warning("convert: operation could not complete", exc_info=True, extra=STACK_ONLY)
        raise GitHubAuthError("GITHUB_APP_UNAVAILABLE") from None
    status = response.status_code
    if status == 404:
        raise GitHubAuthError("GITHUB_MANIFEST_CODE_EXPIRED")
    if status != 201:
        raise GitHubAuthError("GITHUB_APP_UNAVAILABLE" if status >= 500 or status == 429 else "GITHUB_MANIFEST_REFUSED")
    try:
        body = response.json()
        app_id, pem, slug, owner = body["id"], body["pem"], body.get("slug"), body.get("owner") or {}
        login, kind = owner.get("login") or owner.get("slug"), owner.get("type")
    except (ValueError, KeyError, TypeError, AttributeError):
        logger.debug("convert: operation could not complete", exc_info=True, extra=STACK_ONLY)
        raise GitHubAuthError("GITHUB_APP_RESPONSE_MALFORMED") from None
    if (type(app_id) is not int or app_id < 1 or not isinstance(pem, str) or "PRIVATE KEY" not in pem
            or not _SLUG.fullmatch(str(slug or "")) or not isinstance(login, str) or not _LOGIN.fullmatch(login)):
        raise GitHubAuthError("GITHUB_APP_RESPONSE_MALFORMED")
    key = base64.b64encode(pem.strip().encode("ascii", "ignore")).decode("ascii")
    app_assertion(app_id, key)  # 서명이 되는지 지금 확인한다
    name = body.get("name")
    return {"app_id": str(app_id), "slug": slug, "owner": login, "owner_type": kind if isinstance(kind, str) else None,
            "name": name if isinstance(name, str) and name.isprintable() and len(name) <= 200 else slug,
            "private_key_base64": key}
