"""
HTTP로 하는 GitHub 발견 토큰 검증

HTTP_VERIFY_SPECS는 GitHub 공개 API 문서의 안전한 읽기 전용 엔드포인트(doc에 기록)로 발견한 토큰이 유효한지 묻는
방법을 적는다. 검증기는 문서화된 인증 방식으로 토큰을 보내고, 주입할 수 있는 클라이언트로 요청 하나를 보내 응답을 검증
상태로 바꾼다. 비밀은 저장하지도 되돌려 보여 주지도 않는다.

1. 토큰을 찾은 호스트(cross_host면 다른 등록 호스트와 github.com도)의 API 기준 주소를 정함
2. 호스트마다 검증 요청을 보내 상태로 바꿈 (VERIFIED면 거기서 멈추고, 켰으면 권한 탐침도 한다)
3. 한 호스트만 거절했고 다른 호스트를 확인하지 않았으면 비활성이라 단정하지 않음
"""

from __future__ import annotations

import datetime as _dt
import json
import logging
from dataclasses import dataclass, field

from cremore.config import (
    GITHUB_PUBLIC_API_HOST,
    GITHUB_PUBLIC_WEB_HOST,
    GITHUB_VERIFICATION_MAX_PROBES,
)
from cremore.engine.detection.safe_text_checker import safe_fact_text
from cremore.engine.detection.verifier_engine import (
    VerificationResult,
    VerificationState,
    VerifierConfig,
    register,
)
from cremore.engine.github.host_engine import api_base as _gh_api_base
from cremore.engine.github.http_request_engine import bounded_request
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

_MAX_PROBES = GITHUB_VERIFICATION_MAX_PROBES


@dataclass(frozen=True)
class CapabilityProbe:
    """
    검증된 비밀로 무엇에 닿는지 보려고 하는 읽기 전용 호출 하나

    SaaS·클라우드가 검증 응답에서 권한을 알려 주지 않는 자격증명 종류(GitHub fine-grained PAT)에만 쓴다. URL은 고정된 문서화된
    읽기 전용 엔드포인트이며 콘텐츠에서 가져오지 않는다. 2xx면 닿는 것으로 센다. count_path를 주면 본문에서 크기 제한
    안의 개수(목록 길이 또는 정수)를 남긴다.
    """

    name: str
    method: str
    url: str
    doc: str
    body: str = ""
    count_path: str = ""


@dataclass(frozen=True)
class HTTPVerifySpec:
    """발견한 토큰 하나를 HTTP로 검증하는 방법"""

    detector_id: str
    method: str
    url: str
    # 인증 방식: 비밀을 보내는 방법 (token -> Authorization: token <secret>)
    auth: str
    doc: str
    extra_headers: dict[str, str] = field(default_factory=dict)
    success_statuses: frozenset[int] = frozenset({200})
    # 금지(403) 응답은 잘못된 키가 아니라 권한이나 rate limit을 뜻할 수 있다(그래서 401만 거절로 본다)
    reject_statuses: frozenset[int] = frozenset({401})
    restricted_statuses: frozenset[int] = frozenset()
    # 부여된 scope를 담은 헤더. 값은 facts["scopes"]에 넣는다
    scope_header: str = ""
    # 같은 성공 응답 본문에서 읽는 비밀 아닌 신원 fact: (fact 이름, 점으로 이은 JSON 경로).
    # SaaS·클라우드에 따로 요청하지 않는다.
    body_facts: tuple[tuple[str, str], ...] = ()
    # 자격증명 자신의 만료를 "YYYY-MM-DD HH:MM:SS UTC"로 담은 헤더
    expiry_header: str = ""
    # 무엇에 닿는지 남기려고 비밀로 하는 읽기 전용 호출. 권한 탐침을 켰을 때만 한다(기본 꺼짐). 쓰기는 하지 않는다
    capabilities: tuple[CapabilityProbe, ...] = ()
    # True면 url과 각 탐침 url은 토큰을 찾은 호스트(github.com 또는 GHES의 /api/v3)의 GitHub API 기준 주소 뒤에 붙는
    # 경로이고, 거절되면 알려진 다른 호스트로 다시 해 볼 수 있다
    host_scoped: bool = False


HTTP_VERIFY_SPECS: tuple[HTTPVerifySpec, ...] = (
    HTTPVerifySpec(
        "github-token-v1", "GET", "/user", "token",
        "https://docs.github.com/en/rest/users/users#get-the-authenticated-user",
        extra_headers={"Accept": "application/vnd.github+json"},
        scope_header="X-OAuth-Scopes",
        body_facts=(("owner_name", "login"), ("owner_id", "id"), ("owner_kind", "type")),
        expiry_header="GitHub-Authentication-Token-Expiration",
        host_scoped=True,
        capabilities=(
            CapabilityProbe("read_repositories", "GET",
                            "/user/repos?per_page=1&affiliation=owner,collaborator,organization_member",
                            "https://docs.github.com/en/rest/repos/repos#list-repositories-for-the-authenticated-user",
                            count_path="[]"),
            CapabilityProbe("read_organizations", "GET", "/user/orgs?per_page=1",
                            "https://docs.github.com/en/rest/orgs/orgs#list-organizations-for-the-authenticated-user", count_path="[]"),
            CapabilityProbe("read_gists", "GET", "/gists?per_page=1",
                            "https://docs.github.com/en/rest/gists/gists#list-gists-for-the-authenticated-user", count_path="[]"),
        ),
    ),
    # 설치 토큰(ghs_)은 /user를 부를 수 없다(403). 설치가 닿는 저장소 수만 읽는다(목록 한 쪽, 저장소 내용은 읽지 않는다)
    HTTPVerifySpec(
        "github-installation-token-stateless-v1", "GET", "/installation/repositories?per_page=1", "token",
        "https://docs.github.com/en/rest/apps/installations#list-repositories-accessible-to-the-app-installation",
        extra_headers={"Accept": "application/vnd.github+json"},
        host_scoped=True,
    ),
)


class HTTPVerifier:
    """spec 하나로 발견한 토큰을 검증하는 검증기"""

    # 관리자가 확인할 서비스를 고르는 단위
    service = "github"

    def __init__(self, spec: HTTPVerifySpec) -> None:
        self.spec = spec

    def _auth_headers(self, secret: str) -> dict[str, str]:
        """spec의 인증 방식으로 요청 헤더를 만듦"""
        s = self.spec
        headers = dict(s.extra_headers)
        if s.auth != "token":  # 등록할 때 이미 막는다
            raise ValueError(f"unknown auth scheme {s.auth!r}")
        headers["Authorization"] = f"token {secret}"
        return headers

    def _bases(self, config: VerifierConfig, context: dict | None) -> list[str]:
        """
        호스트 단위 자격증명에 차례로 시도할 API 기준 주소

        토큰을 찾은 호스트가 먼저다. cross_host를 켜면 다른 등록 호스트가 뒤따르므로, 이 서버의 토큰이 아니어도
        비활성으로 잘못 부르지 않고 확인할 수 있다. 호스트 단위가 아닌 spec은 빈 기준 주소 하나를 돌려준다(spec URL이
        이미 절대 주소다).
        """
        if not self.spec.host_scoped:
            return [""]
        ctx = context or {}
        primary = _gh_api_base(ctx.get("github_host"))
        bases = [primary]
        if config.cross_host:
            # 다른 등록 호스트 모두와 github.com. GHES 서버에서 찾은 토큰도 공개 GitHub의 것일 수 있다
            for host in (*config.known_github_hosts, ""):
                base = _gh_api_base(host)
                if base not in bases:
                    bases.append(base)
        return bases

    def verify(
        self,
        *,
        secret: str,
        identifier: str,
        config: VerifierConfig,
        client: object | None = None,
        context: dict | None = None,
    ) -> VerificationResult:
        """
        발견한 토큰 하나를 검증하고 요청을 보낸 호스트를 결과에 남김(감사 기록용)

        Args:
            secret: 발견한 토큰 (메모리에서만 쓴다)
            identifier: 자격증명 식별자 (쓰지 않는다)
            config: 검증 설정
            client: HTTP 클라이언트
            context: 발견 맥락

        Returns:
            VerificationResult: 검증 상태와 비밀 아닌 fact, 부른 호스트(쉼표로 이음)
        """
        called: list[str] = []
        result = self._verify(secret=secret, config=config, client=client, context=context, called=called)
        result.called_host = ",".join(called)
        return result

    def _verify(
        self,
        *,
        secret: str,
        config: VerifierConfig,
        client: object | None,
        context: dict | None,
        called: list[str],
    ) -> VerificationResult:
        """
        발견한 토큰 하나를 검증

        Args:
            secret: 발견한 토큰 (메모리에서만 쓴다)
            config: 검증 설정 (enabled·cross_host·known_github_hosts·probe_capabilities·timeout)
            client: HTTP 클라이언트 (없으면 만들어 쓰고 닫는다)
            context: 발견 맥락 (github_host·source_type)
            called: 요청을 보낸 호스트 이름표를 더할 목록

        Returns:
            VerificationResult: 검증 상태와 비밀 아닌 fact
        """
        if not config.enabled:
            return VerificationResult(VerificationState.NOT_ATTEMPTED)

        ctx = context or {}
        if (self.spec.host_scoped and not ctx.get("github_host") and ctx.get("source_type") != "github"
                and any(h not in ("", GITHUB_PUBLIC_WEB_HOST, GITHUB_PUBLIC_API_HOST) for h in config.known_github_hosts)
                and not config.cross_host):
            return VerificationResult(VerificationState.UNSUPPORTED, error_code="GITHUB_ISSUER_HOST_UNCONFIRMED")

        # 1. 시도할 API 기준 주소
        try:
            bases = self._bases(config, context)
            path = self.spec.url
            known = 1 if not self.spec.host_scoped else len({_gh_api_base(h) for h in (
                "", (context or {}).get("github_host", ""), *config.known_github_hosts)})
        except (TypeError, ValueError):
            logger.debug("verify: operation could not complete", exc_info=True, extra=STACK_ONLY)
            return VerificationResult(VerificationState.INDETERMINATE, error_code="PROVIDER_CONFIGURATION_INVALID")
        headers = self._auth_headers(secret)
        owns_client = client is None
        if client is None:
            import httpx

            client = httpx.Client(timeout=config.timeout, follow_redirects=False)
        # known은 이 토큰이 속할 수 있는 GitHub 호스트 수다. github.com은 늘 가능하므로, GHES 호스트도 등록돼 있으면
        # 한 호스트의 거절만으로는 다른 호스트에서도 죽은 토큰이라는 증거가 되지 않는다.
        try:
            rejected: VerificationResult | None = None
            inconclusive: VerificationResult | None = None
            # 2. 호스트마다 검증 요청
            for base in bases:
                called.append(_host_label(base))
                try:
                    resp = bounded_request(client, self.spec.method, base + path, headers=headers)
                except Exception as exc:  # 믿을 수 없는 SaaS·클라우드 오류는 응답의 비밀을 드러내지 않고 결론 없음으로 남긴다
                    logger.debug("HTTPVerifier.verify: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
                    return VerificationResult(VerificationState.INDETERMINATE, error_code="PROVIDER_UNREACHABLE")
                result = self._interpret(resp)
                result.facts = {name: value for name, value in result.facts.items()
                                if safe_fact_text(value, secrets=(secret,)) is not None}
                if result.state == VerificationState.VERIFIED:
                    if self.spec.host_scoped:
                        result.facts["host"] = _host_label(base)
                    if config.probe_capabilities and self.spec.capabilities:
                        caps = self._probe_capabilities(secret, client, base)
                        if caps:
                            result.facts["capabilities"] = json.dumps(caps, separators=(",", ":"))
                    return result
                if result.state == VerificationState.REJECTED:
                    rejected = result
                elif inconclusive is None:
                    inconclusive = result
            if inconclusive is not None:
                return inconclusive
            if rejected is None:
                return VerificationResult(VerificationState.INDETERMINATE, error_code="PROVIDER_UNREACHABLE")
            # 3. 한 호스트만 거절했고 다른 GitHub 호스트는 시도하지 않았다: 토큰이 비활성이라 하지 않고
            # 이 호스트가 거절했다고만 말한다
            if (self.spec.host_scoped and rejected.state == VerificationState.REJECTED
                    and len(bases) == 1 and known > 1):
                return VerificationResult(VerificationState.INDETERMINATE,
                                          error_code="REJECTED_ON_" + _host_label(bases[0]) + "_OTHER_HOSTS_UNCHECKED",
                                          facts={"host": _host_label(bases[0])})
            if self.spec.host_scoped and rejected.state == VerificationState.REJECTED:
                rejected.facts.setdefault("host", _host_label(bases[-1]))
            logger.warning("[!] GitHub rejected credential verification")
            return rejected
        finally:
            if owns_client:
                try:
                    client.close()
                except Exception as exc:  # 닫기는 최선만 다한다. 결과를 바꾸거나 자격증명이 실린 오류를 남기면 안 된다
                    logger.debug("HTTPVerifier.verify: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)

    def _interpret(self, resp) -> VerificationResult:
        """응답 상태를 검증 상태로"""
        s = self.spec
        status = resp.status_code
        if status in s.restricted_statuses:
            return VerificationResult(VerificationState.RESTRICTED, error_code=f"HTTP_{status}")
        if status in s.success_statuses:
            return self._verified(resp)
        if status in s.reject_statuses:
            return VerificationResult(VerificationState.REJECTED, error_code=f"HTTP_{status}")
        return VerificationResult(VerificationState.INDETERMINATE, error_code=f"HTTP_{status}")

    def _verified(self, resp) -> VerificationResult:
        """성공 응답에서 scope·신원·만료 fact를 꺼낸 VERIFIED 결과"""
        facts: dict[str, str] = {}
        if self.spec.scope_header:
            scopes = _header(resp, self.spec.scope_header)
            if isinstance(scopes, str) and scopes and len(scopes) <= 256 and safe_fact_text(scopes) is not None:
                facts["scopes"] = scopes
        if self.spec.body_facts:
            facts.update(_body_facts(_safe_text(resp), self.spec.body_facts))
        if self.spec.expiry_header and (expires := _expiry(_header(resp, self.spec.expiry_header))):
            facts["expires_at"] = expires
        return VerificationResult(VerificationState.VERIFIED, facts=facts)

    def _probe_capabilities(self, secret: str, client, base: str = "") -> list[dict]:
        """비밀로 하는 크기 제한 읽기 전용 호출 (각각 ALLOWED·DENIED와 개수만 남긴다)"""
        auth = self._auth_headers(secret)
        out: list[dict] = []
        for cap in self.spec.capabilities[:_MAX_PROBES]:
            headers = dict(auth)
            kwargs: dict = {}
            if cap.body:
                headers["Content-Type"] = "application/json"
                kwargs["content"] = cap.body.encode()
            try:
                resp = bounded_request(client, cap.method, base + cap.url, headers=headers, **kwargs)
            except Exception as exc:  # 믿을 수 없는 SaaS·클라우드 오류는 응답의 비밀을 드러내지 않고 결론 없음으로 남긴다
                logger.debug("HTTPVerifier._probe_capabilities: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
                out.append({"name": cap.name, "status": "UNREACHABLE"})
                continue
            code = resp.status_code
            status = "ALLOWED" if 200 <= code < 300 else "DENIED" if code in (401, 403, 404) else f"HTTP_{code}"
            row = {"name": cap.name, "status": status}
            if status == "ALLOWED" and cap.count_path:
                count = _count_at(_safe_text(resp), cap.count_path)
                if count is not None:
                    row["count"] = count
            out.append(row)
        return out


def _host_label(api_base: str) -> str:
    """fact에 쓸 짧고 안전한 호스트 이름표 (GITHUB_PUBLIC_WEB_HOST 또는 GHES 호스트 이름)"""
    from cremore.engine.github.host_engine import PUBLIC_API
    if not api_base or api_base == PUBLIC_API:
        return GITHUB_PUBLIC_WEB_HOST
    host = api_base.removeprefix("https://").split("/", 1)[0]
    return host if host and set(host) <= set("abcdefghijklmnopqrstuvwxyz0123456789.-") else "unknown_host"


def _count_at(text: str, path: str):
    """path 위치의 크기 제한 개수 (목록 길이 또는 정수, 1000에서 자름)"""
    if not text or len(text) > 1 << 20:
        return None
    try:
        data = json.loads(text)
    except ValueError:
        logger.debug("_count_at: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return None
    if path != "[]":
        for part in path.split("."):
            data = data.get(part) if isinstance(data, dict) else None
    if isinstance(data, list):
        return min(len(data), 1000)
    if isinstance(data, int) and not isinstance(data, bool) and data >= 0:
        return min(data, 1000)
    return None


def _safe_text(resp) -> str:
    """응답 본문 텍스트 (읽지 못하면 빈 문자열)"""
    try:
        return resp.text or ""
    except Exception as exc:  # 읽을 수 없는 응답 메타데이터는 근거가 아니다. 민감할 수 있는 내용은 남기지 않는다
        logger.debug("_safe_text: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return ""


def _body_facts(text: str, paths: tuple[tuple[str, str], ...]) -> dict[str, str]:
    """정해 둔 경로의 단순 값만 크기 제한 안에서 (나머지는 무시한다)"""
    if not text or len(text) > 1 << 20:
        return {}
    try:
        data = json.loads(text)
    except ValueError:
        logger.debug("_body_facts: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return {}
    out = {}
    for name, path in paths:
        value = data
        for part in path.split("."):
            value = value.get(part) if isinstance(value, dict) else None
        if isinstance(value, list) and len(value) <= 32 and all(isinstance(item, str) for item in value):
            value = ", ".join(value)
        if isinstance(value, bool) or not isinstance(value, (str, int)):
            continue
        value = str(value)
        if value and len(value) <= 256 and safe_fact_text(value) is not None:
            out[name] = value
    return out


def _expiry(raw: str) -> str:
    """만료 헤더 값을 UTC ISO 8601로 (형식이 아니면 빈 문자열)"""
    try:
        return _dt.datetime.strptime(raw.strip(), "%Y-%m-%d %H:%M:%S UTC").replace(tzinfo=_dt.UTC).isoformat()
    except ValueError:
        logger.debug("_expiry: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return ""


def _header(resp, name: str) -> str:
    """응답 헤더 값 (읽지 못하면 빈 문자열)"""
    try:
        return resp.headers.get(name, "") or ""
    except Exception as exc:  # 읽을 수 없는 응답 메타데이터는 근거가 아니다. 민감할 수 있는 내용은 남기지 않는다
        logger.debug("_header: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return ""


# 같은 토큰 모양을 잡는 gitleaks 규칙: 내장 규칙의 검증기를 같이 쓴다(같은 스캔에서 같은 키는 엔진이 한 번만 부른다)
SAME_TOKEN_DETECTORS = {"github-token-v1": ("gitleaks-github-pat-v1", "gitleaks-github-fine-grained-pat-v1",
                                            "gitleaks-github-oauth-v1", "gitleaks-github-app-token-v1")}


def register_all() -> None:
    """HTTP_VERIFY_SPECS의 검증기를 모두 등록"""
    for spec in HTTP_VERIFY_SPECS:
        verifier = HTTPVerifier(spec)
        for detector_id in (spec.detector_id, *SAME_TOKEN_DETECTORS.get(spec.detector_id, ())):
            register(detector_id, verifier)
