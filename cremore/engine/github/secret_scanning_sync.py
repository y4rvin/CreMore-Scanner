"""
우리가 소유한 저장소·조직에 대한 GitHub 자체 secret scanning 알림 수집

GitHub는 설치가 소유한 저장소를 검사하고, 파트너 프로그램으로 발급자가 유출 토큰을 직접 확인한다. 알림이 있으면
SaaS·클라우드가 노출을 확정한 것이다. 우리의 패턴 일치보다 강하고 우리가 만들 수 없는 근거다. publicly_leaked는 GitHub가
같은 비밀을 저장소 밖에서도 찾았다는 뜻이다.

1. 수집 범위(조직 또는 저장소 하나)와 값 대조 승인을 확인
2. 알림 목록(선택하면 위임 우회 요청 목록)을 페이지·요청·보관 크기 예산 안에서 읽음
    2-1. 읽기 실패·응답 모양 오류는 상태와 사유로 남기고 거기서 끝낸다
    2-2. 알림을 정해 둔 메타데이터 필드로 줄이고, 승인된 값 대조면 범위 안 알림의 값만 메모리에서 지문화한다
3. 건수와 최종 상태를 붙여 돌려줌

두 경계가 모든 것을 정한다.

- 응답에 비밀 원문이 있다: secret 필드(와 locations 엔드포인트)는 자격증명을 평문으로 준다. 이 모듈은 그 값을
  돌려주지도, 로그에 남기지도, 저장하지도 않는다. 알림은 _alert를 나가기 전에 정해 둔 메타데이터 필드로 줄어들고,
  GitHub가 나중에 더하는 필드는 기본으로 남지 않고 목록에 없어서 빠진다.
- 거절은 부재가 아니다: secret scanning은 공개 저장소에서는 무료지만 비공개·내부 저장소에는 GitHub Advanced
  Security가 필요하고, 저장소마다 끌 수 있다. 둘 다 403/404로 답하며 이를 "알림 없음"으로 보고하지 않는다.
  사유와 함께 UNSUPPORTED로 남겨, 화면이 저장소가 깨끗하다가 아니라 검사를 하지 못했다고 말할 수 있게 한다.

https://docs.github.com/rest/secret-scanning/secret-scanning
"""

from __future__ import annotations

import datetime as _dt
import json
import logging
from urllib.parse import urlsplit

from cremore.config import (
    GITHUB_API_URL,
    GITHUB_API_VERSION,
    GITHUB_SECRET_SCANNING_RESULT_MAX_BYTES,
    GITHUB_WEB_URL,
)
from cremore.config import GITHUB_SECRET_SCANNING_MAX_PAGES as MAX_PAGES
from cremore.config import GITHUB_SECRET_SCANNING_PER_PAGE as PER_PAGE
from cremore.engine.collector.collector_base_engine import (
    RequestBudget,
    RequestBudgetExceeded,
    check_request_guard,
)
from cremore.engine.detection.safe_text_checker import safe_fact_text
from cremore.engine.github.host_engine import host_from_api_base, web_base
from cremore.engine.github.repository_collector_sync import fetch_json
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

MAX_ALERTS = MAX_PAGES * PER_PAGE
MAX_RESULT_BYTES = GITHUB_SECRET_SCANNING_RESULT_MAX_BYTES


class _PageBudgetExceeded(RequestBudgetExceeded):
    """이 수집기의 페이지 한도만 뜻함. 공통 실행 중지는 그대로 위로 올라가야 한다"""


# GitHub가 문서화한 알림 상태·유효성 값. 그 밖의 값은 이 중 하나로 짐작하지 않고 unknown으로 남긴다
STATES = ("open", "resolved")
VALIDITY = ("active", "inactive", "unknown")
BYPASS_STATES = ("pending", "denied", "approved", "cancelled", "completed", "expired", "open")
# 알림에서 남기는 필드. secret·resolved_by·API 내부 URL은 여기 없으며, 목록에 없다는 것이 그 값을 빼는 방법이다
FIELDS = ("number", "created_at", "updated_at", "state", "resolution", "resolved_at",
          "secret_type", "secret_type_display_name", "validity", "publicly_leaked",
          "multi_repo", "push_protection_bypassed", "html_url", "push_protection_bypassed_at")
NOT_ESTABLISHED = (
    ("A repository without alerts may simply not be scanned: secret scanning needs "
     "GitHub Advanced Security on private and internal repositories and can be switched off."),
    ("An optional approved value comparison establishes only a same-value alert relationship, "
     "never credential issuance."),
    ('Blocked pushes without a bypass do not create alerts: GitHub says "push protection blocks '
     'pushes that contain secrets before they reach your repository." '
     "https://docs.github.com/en/code-security/concepts/secret-security/push-protection"),
    ("Delegated bypass requests are metadata, not proof of exposure or issuance. The optional "
     "request list covers the last month, not every blocked push or all historical requests."),
)


def _text(value, limit: int = 256, *, secrets=()) -> str:
    # 표시 길이로 자르기 전에 필드 전체를 검사한다. 먼저 자르면 거절해야 할 자격증명이 일부만 남은 비밀로 보관될 수 있다
    value = str(value) if type(value) is int else value
    safe = safe_fact_text(value, secrets=secrets)
    return safe if safe is not None and len(safe) <= limit else ""


def _web_url(value, web_origin: str, *, secrets=()) -> str:
    value = _text(value, 2048, secrets=secrets)
    try:
        parsed = urlsplit(value)
        trusted = urlsplit(web_origin)
        if (parsed.scheme == "https" and parsed.hostname == trusted.hostname
                and (parsed.port or 443) == (trusted.port or 443) and not parsed.username and not parsed.password):
            return value
    except ValueError as exc:
        logger.debug("_web_url: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
    return ""


def _alert(raw: dict, repository: str, *, secrets=(), web_origin=GITHUB_WEB_URL) -> dict:
    """알림 하나를 메타데이터로 줄임. 비밀 원문은 이 dict에 들어오지 않는다"""

    if isinstance(raw.get("secret"), str):
        secrets = (*secrets, raw["secret"])
    out = {"repository": _text(repository, secrets=secrets)}
    for field in FIELDS:
        value = raw.get(field)
        out[field] = value if isinstance(value, bool) else _text(
            value, 2048 if field == "html_url" else 256, secrets=secrets)
    for field in ("push_protection_bypassed_by", "push_protection_bypass_request_reviewer"):
        user = raw.get(field)
        out[field] = _text(user.get("login"), secrets=secrets) if isinstance(user, dict) else ""
    out["push_protection_bypass_request_html_url"] = _web_url(
        raw.get("push_protection_bypass_request_html_url"), web_origin, secrets=secrets)
    for field in ("push_protection_bypass_request", "push_protection_bypass_request_reviewer"):
        out[field + "_commented"] = isinstance(raw.get(field + "_comment"), str) and bool(raw[field + "_comment"])
    if out["state"] not in STATES:
        out["state"] = "unknown"
    if out["validity"] not in VALIDITY:
        out["validity"] = "unknown"
    return out


def _bypass_request(raw: dict, repository: str, *, secrets=(), web_origin: str) -> dict:
    # 일부 API 버전은 data[].secret을 준다. 남기는 필드마다 그 값과 대조해 거른다
    data = raw.get("data")
    secrets = (*secrets, *(item["secret"] for item in data
                          if isinstance(item, dict) and isinstance(item.get("secret"), str))) if isinstance(data, list) else secrets
    if isinstance(raw.get("secret"), str):
        secrets = (*secrets, raw["secret"])
    out = {field: _text(raw.get(field), secrets=secrets)
           for field in ("id", "number", "status", "created_at", "expires_at")}
    out["repository"] = _text(repository, secrets=secrets)
    requester = raw.get("requester")
    out["requester"] = _text(requester.get("actor_name"), secrets=secrets) if isinstance(requester, dict) else ""
    out["html_url"] = _web_url(raw.get("html_url"), web_origin, secrets=secrets)
    if out["status"] not in BYPASS_STATES:
        out["status"] = "unknown"
    return out


def _reason(label: str) -> tuple[str, str]:
    """실패한 페이지 읽기의 (collection_status, reason_code)"""

    if label == "HTTP 404":
        # 이 대상에서 secret scanning이 꺼져 있거나 토큰이 대상을 볼 수 없다
        return "UNSUPPORTED", "SECRET_SCANNING_NOT_ENABLED"
    if label == "HTTP 403":
        logger.warning("[!] GitHub secret scanning read was not authorized")
        # 비공개 저장소에 Advanced Security가 없거나 토큰에 scope가 없다
        return "UNSUPPORTED", "NOT_AUTHORIZED"
    if label == "HTTP 401":
        logger.warning("[!] GitHub secret scanning credential was rejected")
        return "FAILED", "CREDENTIAL_REJECTED"
    return "FAILED", label.replace(" ", "_").upper()[:64]


def collect(client, headers: dict, *, base_url: str, organization: str = "", repository: str = "",
            max_pages: int = MAX_PAGES, before_attempt=None, now=None, credential=None,
            include_bypass_requests: bool = False, value_context=None, current=None) -> dict:
    """
    조직 또는 저장소 하나의 secret scanning 알림(선택하면 위임 우회 요청)을 메타데이터로 읽음

    페이지·요청 수와 보관 결과 크기를 하나의 예산으로 묶는다. 값 대조(value_context)는 current·before_attempt로
    승인을 요청마다 다시 확인할 수 있을 때만 하며, 알림 값은 메모리에서 지문화한 뒤 버린다.

    Args:
        client: HTTP 클라이언트
        headers: 요청 헤더 (Authorization 값은 남기는 필드에서 걸러낸다)
        base_url: GitHub REST API 기준 주소 (예: 'https://api.github.com')
        organization: 조직 이름 (repository와 둘 중 하나만)
        repository: 'owner/repo' (organization과 둘 중 하나만)
        max_pages: 페이지 한도 (MAX_PAGES를 넘지 않는다)
        before_attempt: 요청마다 먼저 부르는 확인 함수
        now: 수집 시각 (없으면 현재 UTC)
        credential: 요청 속도 조절에 쓰는 연결 자격증명 (토큰 또는 App 토큰 소스)
        include_bypass_requests: 위임 우회 요청 목록(최근 한 달)도 읽을지
        value_context: 승인된 값 대조 맥락 (없으면 hide_secret=true로 읽는다)
        current: 작업·승인이 그대로인지 확인하는 함수

    Returns:
        dict: scope·target·alerts·bypass_requests·counts·collection_status·reason_code·truncated·limitations,
        값 대조를 했으면 비공개 근거(PRIVATE_FIELD)도 담는다 (밖으로 보일 때는 public_report로 뺀다)
    """
    # 1. 수집 범위와 값 대조 승인 확인
    if bool(organization) == bool(repository):
        raise ValueError("collect needs exactly one of organization or repository")
    if type(include_bypass_requests) is not bool:
        raise ValueError("include_bypass_requests must be a boolean")
    from cremore.engine.github.alert_link_engine import PRIVATE_FIELD, value_evidence, value_rows

    private = value_evidence(value_context) if value_context is not None else None
    if private is not None and (not callable(current) or not callable(before_attempt)):
        raise ValueError("GITHUB_ALERT_VALUE_APPROVAL_REQUIRED")
    if current:
        current()
    scope = "ORGANIZATION" if organization else "REPOSITORY"
    path = f"/orgs/{organization}" if organization else f"/repos/{repository}"
    result = {
        "scope": scope, "target": organization or repository, "alerts": [], "bypass_requests": [],
        "bypass_requests_status": "NOT_COLLECTED" if include_bypass_requests else "DISABLED",
        "bypass_requests_reason_code": "", "truncated": False, "reason_code": "",
        "collected_at": (now or _dt.datetime.now(_dt.UTC)).isoformat(),
        "limitations": list(NOT_ESTABLISHED),
    }
    if private is not None:
        result[PRIVATE_FIELD] = private
    seen = set()
    budget = RequestBudget(limit=min(MAX_PAGES, max(1, max_pages)))
    retained_bytes, malformed = 0, False
    authorization = next((value for key, value in headers.items() if key.casefold() == "authorization"), "")
    secrets = (authorization, authorization.partition(" ")[2]) if isinstance(authorization, str) else ()
    web_origin = web_base(host_from_api_base(base_url))
    endpoints = [("alerts", "/secret-scanning/alerts", _alert)]
    if include_bypass_requests:
        endpoints.append(("bypass_requests", "/bypass-requests/secret-scanning", _bypass_request))

    def attempt():
        if budget.used >= budget.limit:
            raise _PageBudgetExceeded()
        budget.consume()
        if before_attempt is not None:
            before_attempt()

    def finish(status, reason="", *, truncated=False):
        result.update(collection_status=status, reason_code=reason, truncated=truncated,
                      counts=_counts(result["alerts"], result["bypass_requests"]))
        return result

    # 2. 엔드포인트마다 페이지 읽기
    for kind, endpoint, project in endpoints:
        rows = result[kind]
        for page in range(1, budget.limit + 1):
            url = f"{base_url.rstrip('/')}{path}{endpoint}?per_page={PER_PAGE}&page={page}"
            if kind == "alerts":
                # 값은 승인된 메모리 안 대조에서만 받는다
                url = (f"{base_url.rstrip('/')}{path}{endpoint}?hide_secret={'false' if private is not None else 'true'}"
                       f"&per_page={PER_PAGE}&page={page}")
            if kind == "bypass_requests":
                url += "&time_period=month&request_status=all"
            try:
                body, label = fetch_json(client, url, headers, before_attempt=attempt, credential=credential)
            except _PageBudgetExceeded:
                logger.debug("collect: operation could not complete", exc_info=True, extra=STACK_ONLY)
                if kind == "bypass_requests":
                    result.update(bypass_requests_status="PARTIAL", bypass_requests_reason_code="PAGE_LIMIT_REACHED")
                return finish("PARTIAL", "PAGE_LIMIT_REACHED", truncated=True)
            check_request_guard()
            if current:
                current()
            # 2-1. 읽기 실패·응답 모양 오류는 상태와 사유로 남기고 끝낸다
            if body is None:
                status, reason = _reason(label)
                if kind == "bypass_requests":
                    if label == "HTTP 404":
                        reason = "DELEGATED_BYPASS_NOT_AVAILABLE"
                    result.update(bypass_requests_status="PARTIAL" if rows else status,
                                  bypass_requests_reason_code=reason)
                return finish("PARTIAL" if result["alerts"] or rows else status, reason)
            if not isinstance(body, list) or len(body) > PER_PAGE:
                oversized = isinstance(body, list)
                reason = "RESPONSE_PAGE_LIMIT_EXCEEDED" if oversized else "UNEXPECTED_RESPONSE_SHAPE"
                if kind == "bypass_requests":
                    result.update(bypass_requests_status="PARTIAL" if rows or oversized else "FAILED",
                                  bypass_requests_reason_code=reason)
                return finish("PARTIAL" if result["alerts"] or rows or oversized else "FAILED",
                              reason, truncated=oversized)
            # 2-2. 메타데이터로 줄이고, 승인된 값 대조면 범위 안 알림의 값만 지문화한 뒤 원문을 버린다
            page_malformed = False
            for item in body:
                if not isinstance(item, dict):
                    page_malformed = malformed = True
                    continue
                named = item.get("repository")
                name = named.get("full_name") if isinstance(named, dict) else None
                row = project(item, name or repository, secrets=secrets, web_origin=web_origin)
                matched = []
                if kind == "alerts":
                    identity = row["repository"], row["number"]
                    if identity in seen:
                        item.pop("secret", None)
                        continue
                    seen.add(identity)
                    in_scope = (row["repository"].casefold().startswith(organization.casefold() + "/")
                                if organization else row["repository"].casefold() == repository.casefold())
                    matched = value_rows(item, row, value_context) if private is not None and in_scope else []
                    item.pop("secret", None)
                retained_bytes += len(json.dumps(row, ensure_ascii=True)) + (len(json.dumps(matched)) if matched else 0) + 2
                if len(result["alerts"]) + len(result["bypass_requests"]) >= MAX_ALERTS or retained_bytes > MAX_RESULT_BYTES:
                    if kind == "bypass_requests":
                        result.update(bypass_requests_status="PARTIAL",
                                      bypass_requests_reason_code="ALERT_RESULT_LIMIT_EXCEEDED")
                    return finish("PARTIAL", "ALERT_RESULT_LIMIT_EXCEEDED", truncated=True)
                rows.append(row)
                if matched:
                    private["rows"].extend(matched)
            if kind == "bypass_requests":
                if page_malformed:
                    result["bypass_requests_reason_code"] = "UNEXPECTED_RESPONSE_SHAPE"
                result["bypass_requests_status"] = "PARTIAL" if result["bypass_requests_reason_code"] else "COMPLETE"
            if len(body) < PER_PAGE:
                break
        else:
            if kind == "bypass_requests":
                result.update(bypass_requests_status="PARTIAL", bypass_requests_reason_code="PAGE_LIMIT_REACHED")
            return finish("PARTIAL", "PAGE_LIMIT_REACHED", truncated=True)
    # 3. 건수와 최종 상태
    return finish("PARTIAL" if malformed else "COMPLETE", "UNEXPECTED_RESPONSE_SHAPE" if malformed else "")


def _counts(alerts: list[dict], bypass_requests=()) -> dict:
    return {
        "alerts": len(alerts),
        "open": sum(alert["state"] == "open" for alert in alerts),
        "resolved": sum(alert["state"] == "resolved" for alert in alerts),
        # GitHub가 비밀이 아직 동작한다고 확인함
        "validity_active": sum(alert["validity"] == "active" for alert in alerts),
        # GitHub가 같은 비밀을 이 저장소 밖에서도 찾음
        "publicly_leaked": sum(alert["publicly_leaked"] is True for alert in alerts),
        "push_protection_bypassed": sum(alert["push_protection_bypassed"] is True for alert in alerts),
        "push_protection_bypass_requests": sum(bool(alert.get("push_protection_bypass_request_html_url")) for alert in alerts),
        "bypass_requests": len(bypass_requests),
        "bypass_requests_open": sum(row["status"] in ("open", "pending") for row in bypass_requests),
    }


def unavailable(payload: dict, now=None) -> dict:
    """
    연결의 자격증명을 받지 못했을 때 기록하는 결과

    Args:
        payload: github-secret-scanning 작업 payload (org 또는 owner·repo, include_bypass_requests)
        now: 수집 시각 (없으면 현재 UTC)

    Returns:
        dict: collection_status FAILED, reason_code SECRET_UNAVAILABLE인 빈 결과
    """
    organization = str(payload.get("org") or "")
    owner, repo = str(payload.get("owner") or ""), str(payload.get("repo") or "")
    return {"scope": "ORGANIZATION" if organization else "REPOSITORY",
            "target": organization or f"{owner}/{repo}", "alerts": [], "counts": _counts([]),
            "bypass_requests": [],
            "bypass_requests_status": "NOT_COLLECTED" if payload.get("include_bypass_requests") is True else "DISABLED",
            "bypass_requests_reason_code": "",
            "collection_status": "FAILED", "reason_code": "SECRET_UNAVAILABLE", "truncated": False,
            "collected_at": (now or _dt.datetime.now(_dt.UTC)).isoformat(),
            "limitations": list(NOT_ESTABLISHED)}


def run(payload: dict, *, http_client_factory=None, now=None, value_context=None,
        before_attempt=None, current=None) -> dict:
    """
    자격증명이 이미 풀린 github-secret-scanning 작업 payload를 실행

    작업자가 cremore/service/github_alert_service.py의 read에서 연결의 secret_ref를 먼저 풀고,
    풀지 못하면 unavailable()을 기록한다. 이 라이브러리는 풀린 GitHub 자격증명(토큰 또는 App 설치 토큰 소스)을
    요청으로 바꿀 뿐이며 토큰을 저장하지 않는다.

    Args:
        payload: 작업 payload (provider·base_url·org 또는 owner·repo·token·include_bypass_requests)
        http_client_factory: HTTP 클라이언트를 만드는 함수 (필수)
        now: 수집 시각
        value_context: 승인된 값 대조 맥락
        before_attempt: 요청마다 먼저 부르는 확인 함수
        current: 작업·승인이 그대로인지 확인하는 함수

    Returns:
        dict: collect 결과, 토큰을 풀지 못하면 unavailable 결과
    """

    from cremore.engine.github.app_auth_engine import GitHubAuthError, resolve_github_token

    if str(payload.get("provider", "")).lower() not in ("github", ""):
        raise ValueError("secret-scanning alerts are a GitHub read")
    if http_client_factory is None:
        raise ValueError("secret-scanning read requires an http client factory")
    base_url = str(payload.get("base_url") or GITHUB_API_URL)
    organization = str(payload.get("org") or "")
    owner, repo = str(payload.get("owner") or ""), str(payload.get("repo") or "")
    if not organization and not (owner and repo):
        raise ValueError("secret-scanning read needs an organization or an owner and repository")
    include_bypass_requests = payload.get("include_bypass_requests", False)
    if type(include_bypass_requests) is not bool:
        raise ValueError("include_bypass_requests must be a boolean")
    if current:
        current()
    try:
        token = resolve_github_token(payload.get("token") or "")
    except GitHubAuthError:
        logger.debug("run: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return unavailable(payload, now)
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": GITHUB_API_VERSION}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    client = http_client_factory()
    try:
        return collect(client, headers, base_url=base_url, organization=organization,
                       repository="" if organization else f"{owner}/{repo}", now=now,
                       credential=payload.get("token") or "", include_bypass_requests=include_bypass_requests,
                       value_context=value_context, before_attempt=before_attempt, current=current)
    finally:
        close = getattr(client, "close", None)
        if callable(close):
            close()


def public_report(result):
    """
    공개·native 응답에 쓰는 필드만 남긴 결과

    비공개 대조 근거(PRIVATE_FIELD)는 내보내지 않는다.

    Args:
        result: collect 결과

    Returns:
        dict: 공개 필드만 남긴 결과
    """
    fields = ("scope", "target", "alerts", "counts", "collection_status", "reason_code", "truncated",
              "collected_at", "limitations", "bypass_requests", "bypass_requests_status", "bypass_requests_reason_code")
    return {name: value for name, value in result.items() if name in fields}
