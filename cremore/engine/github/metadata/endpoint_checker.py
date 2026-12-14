"""
이 SaaS·클라우드가 요청할 수 있는 정확한 읽기 경로와 페이지가 넘어가는 방법

문서화된 GET 경로의 고정 목록만 허용하며, 그 목록은 하드코딩된 엔터프라이즈 하나가 아니라 연결 자신의 엔터프라이즈·조직
범위로 채운다. 페이지 링크는 cursor만 옮길 수 있고 호스트·경로·검색 범위는 바꾸지 못한다.
"""

from __future__ import annotations

import logging
import re
from urllib.parse import parse_qs, urlencode, urlsplit

from cremore.config import (
    GITHUB_METADATA_PAGE_SIZE,
)
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

ORG = r"[A-Za-z0-9][A-Za-z0-9-]{0,38}"
# 사용자 로그인: 관리형 사용자는 "_짧은코드"가 붙는다(projection_engine.USER_LOGIN). 조직에는 붙지 않는다
USER = r"[A-Za-z0-9][A-Za-z0-9-]{0,38}(?:_[A-Za-z0-9]{1,38})?"
REPO = r"[A-Za-z0-9_.-]{1,100}"
CURSORS = {"after", "before", "page"}
INVENTORY_FLAGS = ("incomplete-results", "truncated", "sources-unavailable",
                   "metadata-incomplete", "expiry-incomplete")


class EndpointError(ValueError):
    """승인된 읽기 범위 밖의 경로나 링크"""


def _read_paths(enterprise="", site_admin=False):
    """
    허용하는 GET 경로의 정규식 목록

    Args:
        enterprise: 연결의 엔터프라이즈 slug (있으면 엔터프라이즈 경로를 더한다)
        site_admin: GHES 사이트 관리자 경로(/admin/tokens·/admin/keys)를 더할지

    Returns:
        tuple[str, ...]: 경로 전체와 맞춰야 하는 정규식
    """
    patterns = [
        # App 자신의 신원과 설치 목록 (App JWT로 읽는다)
        r"/app", r"/app/installations",
        r"/orgs/" + ORG + r"/members",
        r"/users/" + USER + r"/(?:keys|ssh_signing_keys)",
        r"/user",
        r"/users/" + USER + r"/installation",
        r"/repos/" + USER + "/" + REPO,
        r"/orgs/" + ORG + r"/(?:installation|installations|credential-authorizations|audit-log)",
        r"/orgs/" + ORG + r"/personal-access-token(?:s|-requests)(?:/[1-9][0-9]*/repositories)?",
        r"/orgs/" + ORG + r"/actions/permissions/workflow",
        r"/installation/repositories",
        r"/repos/" + USER + "/" + REPO
        + r"/(?:keys|actions/permissions(?:/workflow|/fork-pr-workflows-private-repos)?)",
        r"/repos/" + ORG + "/" + REPO + r"/actions/runs",
        r"/repos/" + ORG + "/" + REPO + r"/actions/runs/[1-9][0-9]*/attempts/[1-9][0-9]*/jobs",
    ]
    if enterprise:
        base = "/enterprises/" + re.escape(enterprise)
        patterns[0:0] = [
            base + r"/(?:installation|credentials|audit-log)",
            base + r"/credentials/exports/[A-Za-z0-9_-]{1,200}",
            base + r"/apps/installable_organizations(?:/" + ORG + r"/accessible_repositories)?",
            base + r"/apps/organizations/" + ORG + r"/installations(?:/[1-9][0-9]*/repositories)?",
        ]
    if site_admin:
        # GHES 사이트 관리자의 인스턴스 전체 목록 (그 관리자의 classic PAT로만 읽는다)
        patterns.append(r"/admin/(?:tokens|keys)")
    return tuple(patterns)


def validate_operation(method, path, *, enterprise="", allow_token_issue=True, allow_export_create=False,
                       site_admin=False):
    """
    요청 하나가 허용 범위 안인지 확인 (문서화된 읽기, 토큰 발급, 명시적으로 요청한 발급 목록 export만)

    범위 밖이면 EndpointError를 올린다.

    Args:
        method: HTTP 메서드
        path: 쿼리를 포함한 경로 (호스트 없음)
        enterprise: 연결의 엔터프라이즈 slug
        allow_token_issue: 설치 토큰 발급(POST /app/installations/{id}/access_tokens)을 허용할지
        allow_export_create: Enterprise 자격증명 export 생성을 허용할지
        site_admin: GHES 사이트 관리자 경로를 허용할지

    Returns:
        str: 쿼리를 뺀 경로
    """
    parsed = urlsplit(path)
    if (parsed.scheme or parsed.netloc or parsed.fragment or len(path) > 16384
            or any(part in (".", "..") for part in parsed.path.split("/"))
            or not re.fullmatch(r"[A-Za-z0-9_%+.,:~=&*-]*", parsed.query)):
        raise EndpointError("invalid_github_operation")
    if method == "POST":
        if (allow_export_create and enterprise and not parsed.query
                and parsed.path == f"/enterprises/{enterprise}/credentials/exports"):
            return parsed.path
        if (not allow_token_issue
                or not re.fullmatch(r"/app/installations/[1-9][0-9]*/access_tokens", parsed.path)
                or parsed.query):
            raise EndpointError("write_operation_refused")
        return parsed.path
    if method != "GET":
        raise EndpointError("write_operation_refused")
    if not any(re.fullmatch(pattern, parsed.path) for pattern in _read_paths(enterprise, site_admin)):
        raise EndpointError("unlisted_read_endpoint")
    return parsed.path


def first_path(path, *, paginated=True, page_size=GITHUB_METADATA_PAGE_SIZE):
    """
    첫 페이지 경로 (페이지가 있는 목록이고 per_page가 없으면 붙인다)

    Args:
        path: 작업 경로
        paginated: 페이지가 있는 목록인지
        page_size: 페이지 크기

    Returns:
        str: 첫 페이지 경로

    Examples:
        '/orgs/acme/members' -> '/orgs/acme/members?per_page=100'
    """
    if not paginated or "per_page=" in path:
        return path
    return path + ("&" if "?" in path else "?") + urlencode({"per_page": page_size})


def next_path(current, link, *, api):
    """
    Link 헤더의 next 링크로 다음 페이지 경로를 만듦

    next 링크는 cursor만 바꿀 수 있고 호스트·경로·범위는 바꾸지 못한다. api는 연결 자신의 API 기준 주소이므로 GHES나
    ghe.com 링크는 그 호스트에서만 받고, 다른 호스트로 가는 링크는 받지 않는다.

    Args:
        current: 지금 페이지 경로
        link: 응답의 Link 헤더
        api: 연결의 API 기준 주소

    Returns:
        str | None: 다음 경로, next 링크가 없으면 None
    """
    if not link:
        return None
    if not isinstance(link, str) or len(link) > 32768:
        raise EndpointError("invalid_pagination_link")
    matches = []
    for part in link.split(","):
        entry = re.fullmatch(r'\s*<([^<>]+)>\s*;\s*rel=(?:"([^"]+)"|([A-Za-z ]+))\s*', part)
        if not entry:
            raise EndpointError("invalid_pagination_link")
        if "next" in (entry.group(2) or entry.group(3)).split():
            matches.append(entry.group(1))
    if not matches:
        return None
    if len(matches) != 1:
        raise EndpointError("invalid_pagination_link")
    target, source, base = urlsplit(matches[0]), urlsplit(current), urlsplit(api)
    prefix = base.path.rstrip("/")
    if (target.scheme != "https" or target.fragment or target.username or target.password
            or target.netloc != base.netloc or not target.path.startswith(prefix + "/")
            or not _same_resource(target.path[len(prefix):], source.path)):
        raise EndpointError("unsafe_pagination_link")
    old = parse_qs(source.query, keep_blank_values=True, max_num_fields=20)
    new = parse_qs(target.query, keep_blank_values=True, max_num_fields=20)
    if any(len(values) != 1 for values in new.values()):
        raise EndpointError("invalid_pagination_link")
    cursors = set(new) & CURSORS
    # 감사 로그는 next 링크를 after=<cursor>&before=(둘 다 있고 before는 빈 값)로 문서화한다.
    # 다른 목록은 cursor 하나만 옮긴다.
    audit_pair = source.path.endswith("/audit-log") and cursors == {"after", "before"}
    if set(new) - set(old) - CURSORS or not (len(cursors) == 1 or audit_pair):
        raise EndpointError("invalid_pagination_link")
    for key in set(old) - CURSORS:
        if key in new and new[key] != old[key]:
            raise EndpointError("pagination_scope_changed")
    params = {key: values[0] for key, values in old.items() if key not in CURSORS}
    params.update({key: new[key][0] for key in CURSORS if key in new})
    result = source.path + "?" + urlencode(params)
    if result == current:
        raise EndpointError("pagination_not_advancing")
    return result


# GitHub는 next 링크에서 범위를 숫자 ID로 부를 수 있다(/enterprises/acme/audit-log 대신
# /enterprises/13827/audit-log). 요청은 자기 경로를 그대로 쓰고 cursor만 옮긴다
_NUMBERED = ((r"/enterprises/[^/]+", "/enterprises/"), (r"/orgs/[^/]+", "/organizations/"),
             (r"/repos/[^/]+/[^/]+", "/repositories/"))


def _same_resource(link_path, path):
    """링크 경로가 같은 리소스인지 (범위를 숫자 ID로 부른 경우 포함)"""
    if link_path == path:
        return True
    for named, numbered in _NUMBERED:
        scope = re.match(named, path)
        if scope:
            return re.fullmatch(re.escape(numbered) + r"[1-9][0-9]*" + re.escape(path[scope.end():]),
                                link_path) is not None
    return False


def validate_inventory_page(items):
    """
    발급 목록 페이지의 필수 필드 확인 (틀리면 EndpointError)

    필수 API 필드를 확인해 형식이 틀린 행이 조용히 발급 목록이 되지 않게 한다.

    Args:
        items: Enterprise 자격증명 목록의 행
    """
    text_fields = ("inventory_id", "credential_type", "item_type", "credential_state",
                   "authorization_state", "effective_access_state")
    for item in items:
        if any(not isinstance(item.get(key), str) or not item[key] or len(item[key]) > 2048
               for key in text_fields):
            raise EndpointError("invalid_inventory_record")
        if len(item["inventory_id"]) > 2000:
            raise EndpointError("invalid_inventory_identifier")
        if (item["item_type"] not in ("credential", "token_issuer_principal")
                or item["credential_state"] not in ("active", "expired", "revoked", "deleted")
                or item["authorization_state"] not in ("currently_authorized", "member_owned_only")
                or item["effective_access_state"] not in ("effective", "not_effective", "unknown")
                or type(item.get("enterprise_authorized")) is not bool
                or type(item.get("authorization_count")) is not int
                or item["authorization_count"] < 0
                or not isinstance(item.get("authorized_organizations"), list)):
            raise EndpointError("invalid_inventory_record")
        for organization in item["authorized_organizations"]:
            if (not isinstance(organization, dict)
                    or type(organization.get("id")) is not int or organization["id"] <= 0
                    or not isinstance(organization.get("login"), str)
                    or not re.fullmatch(ORG, organization["login"])):
                raise EndpointError("invalid_inventory_record")


def validate_audit_page(items, enterprise, org=None):
    """
    감사 로그 페이지의 action 형식과 범위(business·org) 확인 (다르면 EndpointError)

    Args:
        items: 감사 로그 행
        enterprise: 연결의 엔터프라이즈 slug
        org: 조직 범위 (조직 감사 로그일 때)
    """
    for item in items:
        action = item.get("action")
        if not isinstance(action, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,200}", action):
            raise EndpointError("invalid_audit_record")
        if (enterprise and item.get("business") is not None
                and (not isinstance(item["business"], str)
                     or item["business"].lower() != enterprise.lower())):
            raise EndpointError("audit_scope_mismatch")
        if org and item.get("org") is not None and (
                not isinstance(item["org"], str) or item["org"].lower() != org.lower()):
            raise EndpointError("audit_scope_mismatch")


def inventory_flags(headers):
    """
    Enterprise 발급 목록 자신의 완전성 헤더를 경고로 남김

    Args:
        headers: 응답 헤더

    Returns:
        tuple: (경고 목록 'flag:값', generated-at의 UTC ISO 시각 또는 None)
    """
    from datetime import UTC, datetime

    flags, generated_at = [], None
    for flag in INVENTORY_FLAGS:
        value = headers.get("x-github-enterprise-credentials-" + flag)
        if value and str(value).lower() not in ("false", "0", ""):
            warning = flag + ":" + str(value)[:500]
            if warning not in flags:
                flags.append(warning)
    generated = headers.get("x-github-enterprise-credentials-generated-at")
    if generated:
        try:
            if not isinstance(generated, str) or len(generated) > 100:
                raise ValueError
            parsed = datetime.fromisoformat(generated)
            if parsed.tzinfo is None:
                raise ValueError
            generated_at = parsed.astimezone(UTC).isoformat()
        except (ValueError, TypeError):
            logger.debug("inventory_flags: operation could not complete", exc_info=True, extra=STACK_ONLY)
            flags.append("generated-at:invalid")
    return flags, generated_at
