"""
발견 맥락 읽기: 노출 위치의 CODEOWNERS·마지막 작성자·접근 권한을 각 소스(GitHub·GitLab·Gitea·Forgejo·Bitbucket·S3·Notion·
Subversion)에서 읽는다.
작성자는 호스트가 준 값(이름·이메일·로그인) 그대로 남긴다(회사 사람과 잇지 않는다).

1. finding의 현재 노출 위치를 모은다(finding_places, 최대 MAX_LOCATION_RECORDS곳)
2. 위치마다 승인된 재스캔 범위 안인지 다시 확인하고, 수집 도중 연결 인증·설정이 바뀌었으면 막는다
3. 이전 수집이 완전하면 다시 쓰고, 아니면 SaaS·클라우드 요청마다 범위를 다시 확인하며 읽는다(새로 읽는 곳은 MAX_LOCATIONS곳까지)
4. 읽은 뒤에도 범위를 다시 확인하고, 위치·접근 권한·사유로 결과 상태를 정한다
"""

from __future__ import annotations

import copy
import hashlib
import json
import logging
import re
import uuid

from cremore.config import (
    OWNERSHIP_HTTP_TIMEOUT_SECONDS,
    OWNERSHIP_MAX_LOCATION_RECORDS,
    OWNERSHIP_MAX_LOCATIONS,
    OWNERSHIP_MAX_OWNERS,
    OWNERSHIP_MAX_PAGED_PEOPLE,
    OWNERSHIP_MAX_PEOPLE,
    OWNERSHIP_MEMBER_MAX_PAGE,
)
from cremore.engine.governance.codeowners_engine import owners_for, parse
from cremore.engine.source.source_contract_model import exposure_resource_id
from cremore.utils.logger import STACK_ONLY
from cremore.utils.time_format import utc_now

logger = logging.getLogger(__name__)

MAX_LOCATIONS = OWNERSHIP_MAX_LOCATIONS


MAX_LOCATION_RECORDS = OWNERSHIP_MAX_LOCATION_RECORDS


MAX_PEOPLE = OWNERSHIP_MAX_PEOPLE


MAX_PAGED_PEOPLE = OWNERSHIP_MAX_PAGED_PEOPLE


MAX_OWNERS = OWNERSHIP_MAX_OWNERS


GONE_STATUSES = ("REMOVED", "FALSE_POSITIVE")


_STATUS = re.compile(r"[A-Z_]{2,40}")


_BASIS = re.compile(r"[A-Z][A-Z0-9_]{1,60}")


_ROLE = re.compile(r"[a-z_]{2,20}")


_SHA = re.compile(r"[0-9a-f]{40,64}")


_PAGE = re.compile(r"[0-9a-f]{32}")


_VERSION = re.compile(r"[0-9]{1,12}")


def _text(value, limit=200):
    """공백을 하나로 줄이고 길이를 자른 출력 가능한 문자열, 아니면 None"""
    if not isinstance(value, str):
        return None
    value = " ".join(value.split())[:limit]
    return value if value and value.isprintable() else None


def finding_places(exposures):
    """
    현재 노출 위치 목록(접근 조회를 지원하지 않는 소스도 포함, 최대 MAX_LOCATION_RECORDS곳)

    Args:
        exposures: finding의 노출 행

    Returns:
        list[dict]: 위치마다 exposure_id·source_type·connection_id·repository·path·commit·access_key 등
    """
    from cremore.engine.store.scan_state_engine import exposure_version

    out, seen = [], set()
    # 같은 위치면 지금 내용의 행을 이력(예전 커밋·버전) 행보다 먼저 쓴다
    for exposure in sorted(exposures, key=lambda e: bool((e.metadata or {}).get("history"))):
        if exposure.status in GONE_STATUSES:
            continue
        meta = exposure.metadata or {}
        version = exposure_version(exposure)
        commit = meta.get("commit_sha") or version
        key = (exposure.source_type, str(exposure.source_connection_id), exposure_resource_id(exposure), exposure.location)
        if key in seen:
            continue
        seen.add(key)
        place = {"exposure_id": str(exposure.id), "source_type": exposure.source_type,
                 "connection_id": exposure.source_connection_id, "repository": exposure.resource_name,
                 "path": exposure.location, "commit": commit if _SHA.fullmatch(str(commit)) else ""}
        place["source_connection_id"] = str(exposure.source_connection_id) if exposure.source_connection_id else None
        place["object_version"] = _text(version, 1024)
        from cremore.engine.source.source_registry_engine import BY_SOURCE

        module = BY_SOURCE.get(exposure.source_type)
        coordinate = exposure.resource_name + ("|" + exposure.location if getattr(module, "ACCESS_CONTEXT_SCOPE", "repository") == "location" else "")
        place["access_key"] = str(uuid.uuid5(uuid.NAMESPACE_URL,
            f"cremore:location-access:{exposure.source_type}|{exposure.source_connection_id}|{coordinate}"))
        # 페이지 자체 id(Notion)
        if _PAGE.fullmatch(str(meta.get("page_id") or "")):
            place["page_id"] = meta["page_id"]
        if _VERSION.fullmatch(version):
            place["version"] = version
        out.append(place)
        if len(out) >= MAX_LOCATION_RECORDS:
            break
    return out


def _codeowners(found, path):
    """수집한 CODEOWNERS 응답을 경로의 소유자로 정리(맞는 규칙이 없으면 NO_MATCH)"""
    status = found.get("status") if isinstance(found, dict) else None
    out = {"status": status if isinstance(status, str) and _STATUS.fullmatch(status) else "UNAVAILABLE"}
    if isinstance(found, dict) and isinstance(found.get("path"), str):
        from cremore.engine.detection.coordinate_engine import display

        out["path"] = display(found["path"])[:200]
    if out["status"] == "OBSERVED" and isinstance(found.get("text"), str):
        out["owners"] = owners_for(parse(found["text"]), path)[:MAX_OWNERS]
        if not out["owners"]:
            out["status"] = "NO_MATCH"
    return out


def _author(found):
    """수집한 마지막 작성자 응답을 정리(형식이 맞지 않는 값은 버린다)"""
    if not isinstance(found, dict) or found.get("status") != "OBSERVED":
        status = found.get("status") if isinstance(found, dict) else None
        return {"status": status if isinstance(status, str) and _STATUS.fullmatch(status) else "UNAVAILABLE"}
    email = _text(found.get("email"), 254)
    out = {"status": "OBSERVED", "name": _text(found.get("name")), "login": _text(found.get("login"), 100),
           "email": email if email and "@" in email else None, "at": _text(found.get("at"), 40),
           "commit": found.get("commit") if _SHA.fullmatch(str(found.get("commit") or "")) else None}
    if _VERSION.fullmatch(str(found.get("revision") or "")):
        out["revision"] = found["revision"]  # 그 파일을 마지막으로 바꾼 판(Subversion)
    return out


def _members(found):
    """수집한 접근 권한 목록을 정리(MAX_PEOPLE명까지, 넘거나 형식이 틀린 행이 있으면 truncated)"""
    status = found.get("status") if isinstance(found, dict) else None
    out = {"status": status if isinstance(status, str) and _STATUS.fullmatch(status) else "UNAVAILABLE",
           "basis": found.get("basis") if isinstance(found, dict) and isinstance(found.get("basis"), str)
           and _BASIS.fullmatch(found["basis"]) else None}
    if out["status"] == "OBSERVED" or isinstance(found, dict) and found.get("people"):
        people = []
        rows = found.get("people") if isinstance(found.get("people"), list) else []
        malformed = False
        for row in rows[:MAX_PEOPLE]:
            login = _text(row.get("login"), 100) if isinstance(row, dict) else None
            if login is None:
                malformed = True
                continue
            role = row.get("role")
            people.append({"login": login, "name": _text(row.get("name")),
                           "role": role if isinstance(role, str) and _ROLE.fullmatch(role) else None,
                           "principal_id": _text(row.get("principal_id"), 256),
                           "principal_kind": row.get("principal_kind") if row.get("principal_kind") in (
                               "USER", "GROUP", "SERVICE_PRINCIPAL", "PUBLIC", "AUTHENTICATED", "POLICY", "UNKNOWN") else "UNKNOWN",
                           "permission": _text(row.get("permission"), 256),
                           "effect": row.get("effect") if row.get("effect") in ("ALLOW", "DENY", "RESTRICT") else "UNKNOWN",
                           "read_access": row.get("read_access") if row.get("read_access") in ("REPORTED", "UNKNOWN") else "UNKNOWN"})
        out["people"] = people
        out["truncated"] = bool(found.get("truncated")) or len(rows) > MAX_PEOPLE or malformed
    return out


def out_of_scope_reason(repo, finding, exposure, module, *, original=None):
    """
    위치 메타데이터를 읽기 전에 승인된 재스캔 범위를 그대로 다시 확인

    연결이 없어졌거나 SaaS·클라우드가 다르거나 멈췄거나 인증·설정이 바뀌었거나 범위가 승인되지 않았으면 그 사유를 돌려준다.

    Args:
        repo: 저장소
        finding: finding
        exposure: 노출 행
        module: 소스 모듈
        original: 읽기를 시작할 때의 연결 (있으면 인증·설정이 그대로인지도 본다)

    Returns:
        str | None: 막는 사유 코드, 범위 안이면 None
    """
    from cremore.engine.onboarding.connection_store import child_feature_enabled
    from cremore.engine.scanning import scope_engine as scope
    from cremore.engine.source.source_contract_model import RESOURCE_SOURCE
    from cremore.engine.store.catalog_store import CatalogStore

    cid = exposure.source_connection_id
    connection = repo.get_connection(cid) if cid else None
    if connection is None:
        return "SOURCE_CONNECTION_GONE"
    if connection.provider != module.PROVIDER:
        return "SOURCE_CONNECTION_MISMATCH"
    if (connection.status == "DISABLED" or (connection.credential_evidence or {}).get("revoked_at")
            or not child_feature_enabled(repo, "source", cid, "exposure")):
        return "SOURCE_CONNECTION_PAUSED"
    auth = scope.auth_revision("source", connection)
    if original is not None and (auth != scope.auth_revision("source", original) or connection.config != original.config):
        return "SOURCE_AUTHORIZATION_CHANGED"
    types = [rt for rt, source in RESOURCE_SOURCE.items() if source == exposure.source_type]
    from cremore.engine.detection.coordinate_engine import for_scan, opened_model

    exposure = for_scan(repo, exposure)
    references = [exposure_resource_id(exposure)]
    if exposure.source_type == "notion":
        page = scope.notion_id(exposure.location)
        references = [page]
        if _PAGE.fullmatch(page):
            references.append(str(uuid.UUID(page)))
    ids = [scope.resource_id("source", cid, rt, ref) for rt in types for ref in references]
    catalog = CatalogStore(repo).selected("source", cid, ids)
    if catalog is None or catalog.auth_revision != auth:
        return "SOURCE_SCOPE_NOT_APPROVED"
    catalog = opened_model(repo, catalog, ("items",))
    for profile in repo.list_scope_profiles("source", cid):
        profile = opened_model(repo, profile, ("selected_roots",))
        if (profile.state != "READY" or not profile.approved_at or not profile.approved_by
                or scope.profile_state(profile, auth=auth, enabled=True) != "READY"):
            continue
        try:
            root, _target = scope.rescan_target(finding, exposure, profile, catalog)
        except (scope.ScopeError, StopIteration) as exc:
            logger.debug("out_of_scope_reason: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            continue
        if any(item["id"] == root["resource_id"] and scope.selectable(item) for item in catalog.items):
            return None
        # Notion 하위 페이지는 부모로 승인되지만 페이지로 풀린다
        if exposure.source_type == "notion" and any(scope.selectable(item) for item in catalog.items):
            return None
    return "SOURCE_SCOPE_NOT_APPROVED"


class _ScopedClient:
    """SaaS·클라우드 HTTP 요청마다 현재 소스 승인을 다시 확인하는 클라이언트 감싸개"""
    def __init__(self, client, check):
        self.client, self.check = client, check

    def __enter__(self):
        self.client.__enter__()
        return self

    def __exit__(self, *args):
        return self.client.__exit__(*args)

    def __getattr__(self, name):
        method = getattr(self.client, name)
        if name not in ("stream", "request"):
            return method
        def guarded(*args, **kwargs):
            self.check()
            return method(*args, **kwargs)
        return guarded


def _access(place, found, now, *, status=None):
    """위치 하나의 접근 권한 기록: 사람 목록·근거 종류·공개 범위·완전성·한계"""
    found = found if isinstance(found, dict) else {}
    members = _members(found)
    if status:
        members = {"status": status, "basis": None}
    basis = members.get("basis")
    evidence = {"GITHUB_REPOSITORY_COLLABORATORS": "PROVIDER_COLLABORATORS",
                "AWS_S3_POLICY_ACL": "PROVIDER_GRANTS"}.get(basis, "UNSUPPORTED")
    observed = members["status"] == "OBSERVED" or bool(members.get("people"))
    limitations = ["NOT_ACCESS_HISTORY", "PUBLIC_OR_LINK_ACCESS_NOT_ENUMERATED", "TOKENS_AND_APPS_NOT_ENUMERATED"]
    limitations.extend(code for code in (found.get("limitations") or []) if isinstance(found, dict)
                       and isinstance(code, str) and _STATUS.fullmatch(code))
    return {"access_key": place["access_key"], "source_connection_id": place["source_connection_id"],
            "source_label": place.get("source_label"),
            "source_type": place["source_type"], "repository": place["repository"], **members,
            "evidence_kind": evidence, "observed_at": now.isoformat() if observed else None,
            "visibility": found.get("visibility") if found.get("visibility") in ("PUBLIC", "INTERNAL", "PRIVATE") else "UNKNOWN",
            "completeness": "PARTIAL" if observed and (members.get("truncated") or members["status"] != "OBSERVED") else "COMPLETE" if observed
                else "UNSUPPORTED" if members["status"] == "UNSUPPORTED" else "UNKNOWN",
            "limitations": list(dict.fromkeys(limitations)),
            **({"next_page": found["next_page"]} if basis == "GITHUB_REPOSITORY_COLLABORATORS"
               and type(found.get("next_page")) is int and 1 < found["next_page"] <= OWNERSHIP_MEMBER_MAX_PAGE else {})}


def access_pin(connection):
    """
    연결의 인증 판과 설정을 고정하는 digest(같은 수집 도중 바뀌면 막는 데 쓴다)

    Args:
        connection: 소스 연결

    Returns:
        str: SHA-256 16진수
    """
    from cremore.engine.scanning.scope_engine import auth_revision

    return hashlib.sha256(json.dumps([auth_revision("source", connection), connection.config],
                                    sort_keys=True, default=str).encode()).hexdigest()


def _continued_access(previous, current):
    """승인된 수집 하나 안에서만, 정리한 주체를 앞 쪽의 목록에 이어 붙임(쪽 나눔 목록)"""
    people = {person["login"].casefold(): person for person in previous.get("people", [])}
    people.update({person["login"].casefold(): person for person in current.get("people", [])})
    limits = set(previous.get("limitations", [])) - {"MEMBER_PAGE_LIMIT"}
    limits.update(current.get("limitations", []))
    limits.add("PAGED_LIST_NOT_ATOMIC")
    current["people"] = list(people.values())[:MAX_PAGED_PEOPLE]
    current["observed_at"] = current.get("observed_at") or previous.get("observed_at")
    if not current.get("basis"):
        for field in ("basis", "evidence_kind", "visibility"):
            current[field] = previous.get(field)
    if len(people) > MAX_PAGED_PEOPLE:
        limits.add("MEMBER_PAGE_LIMIT")
        current.pop("next_page", None)
    if (len(people) > MAX_PAGED_PEOPLE or "MALFORMED_MEMBER_ROWS" in limits
            or current.get("status") != "OBSERVED"):
        current.update(truncated=True, completeness="PARTIAL")
    current["limitations"] = sorted(limits)
    return current


def same_location(left, right):
    """
    두 위치 기록이 같은 위치·판인지

    Args:
        left: 위치 기록
        right: 위치 기록

    Returns:
        bool: access_key·연결·소스·저장소·경로·commit·객체 판이 모두 같으면 True
    """
    return all(left.get(field) == right.get(field) for field in (
        "access_key", "source_connection_id", "source_type", "repository", "path", "commit", "object_version"))


def read(repo, finding_id, *, secret_resolver=None, http_client_factory=None, aws_sessions=None,
         previous=None, pins=None, before_request=None):
    """
    finding 하나의 맥락을 그 노출 위치의 소스에서 읽음

    Args:
        repo: 저장소
        finding_id: finding id
        secret_resolver: 연결 비밀 해석기 (없으면 기본)
        http_client_factory: httpx 대신 쓸 클라이언트 생성기 (없으면 기본)
        aws_sessions: S3 위치를 읽을 AWS 세션
        previous: 이전 맥락 본문 (완전한 위치는 다시 쓰고, 다음 쪽이 남은 접근 목록은 이어 읽는다)
        pins: access_key -> access_pin, 같은 수집 안에서 인증·설정이 바뀌었는지 본다
        before_request: SaaS·클라우드 요청 직전마다 부를 함수(요청·시간 예산 확인과 checkpoint)

    Returns:
        tuple | None: (status, body), finding이 없어졌으면 None. status는 COMPLETE·PARTIAL·FAILED·UNSUPPORTED
    """
    from cremore.engine.secretstore.secret_resolver_engine import inject_secret
    from cremore.engine.source.source_registry_engine import BY_SOURCE

    rows = list(repo.findings_with_exposures([uuid.UUID(str(finding_id))]))
    if not rows:
        return None
    finding, _credential, exposures = rows[0]
    # 1. 현재 노출 위치
    places = finding_places(exposures)
    by_id = {str(exposure.id): exposure for exposure in exposures}
    total = len({(e.source_type, str(e.source_connection_id), exposure_resource_id(e), e.location)
                 for e in exposures if e.status not in GONE_STATUSES})
    queried = 0
    locations, repositories, reasons = [], {}, set()
    prior_locations = {row["exposure_id"]: row for row in (previous or {}).get("locations", [])}
    prior_access = {row["access_key"]: row for row in (previous or {}).get("repositories", [])}
    pins = pins if pins is not None else {}
    for place in places:
        module = BY_SOURCE.get(place["source_type"])
        connection = copy.deepcopy(repo.get_connection(place["connection_id"])) if place["connection_id"] else None
        place["source_label"] = _text(connection.name) if connection else None
        entry = {key: value for key, value in place.items() if key != "connection_id"}
        key = place["access_key"]
        now = utc_now()
        def unavailable(status, reason, *, prior=None, prior_location=None, entry=entry, key=key, place=place, now=now):
            """읽지 못한 위치를 사유와 함께 남김(이전 기록이 있으면 그 내용을 유지)"""
            reasons.add(reason)
            locations.append({**entry, "context_status": status,
                              "codeowners": prior_location["codeowners"] if prior_location else {"status": status},
                              "author": prior_location["author"] if prior_location else {"status": status}})
            if status == "BLOCKED" or key not in repositories:
                repositories[key] = _access(place, {}, now, status=status)
                if prior:
                    repositories[key] = _continued_access(prior, repositories[key])
        if module is None or not callable(getattr(module, "exposure_context", None)):
            unavailable("UNSUPPORTED", "SOURCE_ACCESS_UNSUPPORTED")
            continue
        # 2. 승인 범위와 수집 중 인증·설정 고정
        exposure = by_id[place["exposure_id"]]
        if reason := out_of_scope_reason(repo, finding, exposure, module, original=connection):
            logger.warning("[!] ownership context read blocked: %s (exposure %s)", reason, place["exposure_id"])
            unavailable("BLOCKED", reason)
            continue
        pin = access_pin(connection)
        if key in pins and pins[key] != pin:
            logger.warning("[!] ownership context read blocked: SOURCE_AUTHORIZATION_CHANGED (exposure %s)",
                           place["exposure_id"])
            unavailable("BLOCKED", "SOURCE_AUTHORIZATION_CHANGED")
            continue
        pins[key] = pin
        # 3. 완전한 이전 수집은 다시 쓰고, 아니면 SaaS·클라우드에서 읽는다
        prior = prior_access.get(key)
        prior_location = prior_locations.get(place["exposure_id"])
        if prior_location and not same_location(prior_location, entry):
            prior = prior_location = None
        if (prior and prior_location and not prior.get("next_page")
                and prior["status"] == "OBSERVED" and prior_location["context_status"] == "OBSERVED"):
            locations.append(prior_location)
            repositories[key] = prior
            queried += 1
            if prior.get("truncated"):
                reasons.add("CONTEXT_MEMBERS_PARTIAL")
            continue
        if queried >= MAX_LOCATIONS:
            unavailable("LIMIT_REACHED", "CONTEXT_LOCATION_LIMIT")
            continue
        def check_scope(exposure=exposure, module=module, connection=connection):
            """요청 직전 예산 확인과 범위 재확인"""
            if before_request is not None:
                before_request()
            if out_of_scope_reason(repo, finding, exposure, module, original=connection):
                logger.warning("[!] ownership context request blocked: SOURCE_SCOPE_NOT_APPROVED (exposure %s)",
                               exposure.id)
                raise ValueError("SOURCE_SCOPE_NOT_APPROVED")
        def client_factory(check=check_scope):
            """요청마다 범위를 다시 확인하는 HTTP 클라이언트"""
            if http_client_factory:
                raw = http_client_factory()
            else:
                import httpx

                raw = httpx.Client(timeout=OWNERSHIP_HTTP_TIMEOUT_SECONDS, follow_redirects=False)
            return _ScopedClient(raw, check)
        try:
            payload = {**module.job_payload(connection.config), "secret_ref": connection.secret_ref,
                       "source_type": module.SOURCE_TYPE, "provider": module.PROVIDER}
            from cremore.engine.onboarding.credential_access_checker import resolver_for_child

            resolver = resolver_for_child(repo, "content", connection.id, secret_resolver, payload=payload,
                                          job_kind=module.job_kind(connection.config))
            payload = inject_secret(module.job_kind(connection.config), payload, resolver,
                                    github_client_factory=client_factory, http_client_factory=client_factory)
        except Exception as exc:  # 읽을 수 없는 자격증명은 사유로만 남기고 그 내용은 남기지 않는다
            logger.warning("read: source credential unavailable: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            unavailable("UNAVAILABLE", "SOURCE_CREDENTIAL_UNAVAILABLE", prior=prior, prior_location=prior_location)
            continue
        client = client_factory()
        provider_place = place
        try:
            queried += 1
            from cremore.engine.detection.coordinate_engine import for_scan

            exact = for_scan(repo, exposure)
            from cremore.engine.store.scan_state_engine import exposure_version

            # resource_id: SaaS·클라우드 쪽 리소스 ID(GitLab 프로젝트 번호 — API가 번호로만 부른다)
            provider_place = {**place, "repository": exact.resource_name, "path": exact.location,
                              "resource_id": exposure_resource_id(exact)}
            version = exposure_version(exact)
            if _VERSION.fullmatch(version):
                provider_place["version"] = version
            found = module.exposure_context(payload, provider_place, http_client=client,
                members=key not in repositories, **({"aws_sessions": aws_sessions, "check_scope": check_scope}
                    if getattr(module, "CONTEXT_AWS_SESSION", False)
                    else {"check_scope": check_scope} if getattr(module, "CONTEXT_CHECK_SCOPE", False) else {}),
                **({"member_page": prior["next_page"]}
                   if prior and prior.get("next_page") and getattr(module, "CONTEXT_MEMBER_PAGING", False) else {}))
            if not isinstance(found, dict):
                reasons.add("SOURCE_READ_FAILED")
                found = {}
        except Exception as exc:  # 한 호스트의 실패가 다른 위치 읽기를 막지 않는다
            logger.warning("read: source read failed: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            reasons.add("SOURCE_READ_FAILED")
            found = {}
        finally:
            close = getattr(client, "close", None)
            if callable(close):
                close()
        # 4. 읽은 뒤 범위를 다시 확인하고 결과를 정리한다
        if reason := out_of_scope_reason(repo, finding, exposure, module, original=connection):
            logger.warning("[!] ownership context read blocked after reading: %s (exposure %s)", reason,
                           place["exposure_id"])
            unavailable("BLOCKED", reason)
            continue
        location = {**entry, "context_status": "OBSERVED" if found or prior_location else "UNAVAILABLE",
                    "codeowners": _codeowners(found.get("codeowners"), provider_place["path"]) if "codeowners" in found or not prior_location
                        else prior_location["codeowners"],
                    "author": _author(found.get("author")) if "author" in found or not prior_location else prior_location["author"]}
        locations.append(location)
        if "members" in found:
            repositories[key] = _access(place, found["members"], utc_now())
            if prior and prior.get("next_page") and getattr(module, "CONTEXT_MEMBER_PAGING", False):
                repositories[key] = _continued_access(prior, repositories[key])
        elif key not in repositories:
            repositories[key] = _access(place, {}, now, status="UNSUPPORTED" if found else "UNAVAILABLE")
            if prior and prior.get("next_page") and getattr(module, "CONTEXT_MEMBER_PAGING", False):
                repositories[key] = _continued_access(prior, repositories[key])
        if repositories[key].get("truncated"):
            reasons.add("CONTEXT_MEMBERS_PARTIAL")
        if repositories[key]["status"] == "UNSUPPORTED":
            reasons.add("SOURCE_ACCESS_UNSUPPORTED")
        for part in (location["codeowners"], location["author"], repositories.get(key) or {}):
            if part.get("status") in ("FORBIDDEN", "UNAVAILABLE", "TRUNCATED"):
                reasons.add("CONTEXT_" + part["status"])
    if total > len(places):
        reasons.add("CONTEXT_LOCATION_LIMIT")
    if not places or all(location["context_status"] == "UNSUPPORTED" for location in locations):
        status = "UNSUPPORTED"
    elif not any(part.get("status") == "OBSERVED" or part.get("people") for location in locations
                 for part in (location["author"], location["codeowners"], repositories[location["access_key"]])):
        status = "FAILED"
    else:
        status = "PARTIAL" if reasons else "COMPLETE"
    return status, {"locations": locations, "repositories": list(repositories.values()), "reasons": sorted(reasons),
                    "location_count": total, "queried_locations": queried,
                    "unqueried_locations": total - queried, "omitted_locations": total - len(places)}
