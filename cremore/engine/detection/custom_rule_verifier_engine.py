"""
사용자 정의 탐지 규칙(사내 키)의 유효성 확인 요청 — 회사가 규칙마다 등록한 주소로 찾은 키를 한 번 보낸다

1. 모양 검사(validate): 확인 주소는 https 하나, 요청 방법 GET·HEAD·POST, 키를 넣는 곳 넷(헤더·Basic 인증·쿼리 매개변수·
   본문 JSON — 본문은 POST만) 가운데 하나, 그 틀에 키 자리 {key}가 꼭 한 번, 고정 헤더 5개까지, 판정 상태 코드(활성·인증 실패는
   꼭, 비활성은 선택 — 서로 겹치지 않음)와 비활성 글자(선택)
2. 보내기(RuleCheck.verify): 주소의 호스트가 환경 설정 "회사 서버 주소"(VerifierConfig.allowed_hosts) 안일 때만, HTTPS(인증서 검증)·
   리디렉트 따르지 않음·5초 안·같은 호스트 요청 사이 0.2초. 확인이 곧 회사 시스템 로그인이라 "로그인해서 확인"이 켜져야 돈다
   (intrusive — 엔진이 본다). 같은 키는 다시 확인 주기(하루) 안에 다시 부르지 않는다(recheck)
3. 판정(judge): 활성 코드 → 유효, 인증 실패 코드 → 거절, 비활성 코드나 본문 앞 1KB에 비활성 글자 → 거절(COMPANY_REPORTED_INACTIVE —
   위험도에서 비활성), 그 밖·시간 초과·연결 실패 → 결론 없음. 응답은 판정에만 쓰고 저장하지 않는다

키 값은 결과·로그·오류 코드에 넣지 않는다(예외는 종류만 남긴다).
"""

from __future__ import annotations

import json
import logging
import re
from urllib.parse import quote, urlsplit

from cremore.engine.detection.service_check_engine import _take_turn, result
from cremore.engine.detection.verifier_engine import (
    VerificationResult,
    VerificationState,
    VerifierConfig,
    register,
    unregister,
)
from cremore.utils.http_client import bounded_request, create_client
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

KEY = "{key}"
METHODS = ("GET", "HEAD", "POST")
PLACES = ("header", "basic", "query", "body")
MAX_HEADERS = 5
TIMEOUT_SECONDS = 5.0
# 판정에 쓰는 본문 앞 바이트 수(비활성 글자를 찾는다)와 읽는 상한
BODY_PREFIX = 1024
MAX_RESPONSE_BYTES = 64 * 1024
# 회사 서버가 비활성이라고 답한 사내 키(verification_record_engine.ENDED_CODES — 위험도에서 비활성)
INACTIVE_CODE = "COMPANY_REPORTED_INACTIVE"
_TOKEN = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}")
_FIELDS = {"url", "method", "place", "header_name", "header_value", "basic_user", "basic_password", "query_name", "body",
           "headers", "active", "auth_failed", "inactive", "inactive_text"}
# 규칙마다 등록한 검증기(규칙 탐지기 ID) — sync가 지운 규칙·확인 요청을 뺀 규칙의 것을 거둔다
_REGISTERED: set[str] = set()


def _text(spec: dict, name: str, limit: int = 512) -> str:
    """칸 하나의 글(없으면 "", 글이 아니거나 길거나 줄바꿈이 있으면 ValueError)"""
    value = spec.get(name)
    if value is None:
        return ""
    if not isinstance(value, str) or len(value) > limit or "\r" in value or "\n" in value:
        raise ValueError(f"verification.{name} must be one line of at most {limit} characters")
    return value


def _codes(spec: dict, name: str) -> list[int]:
    """상태 코드 목록(100~599 정수, 겹치지 않게)"""
    value = spec.get(name) or []
    if not isinstance(value, list) or len(value) > 20 or any(type(code) is not int or not 100 <= code <= 599 for code in value):
        raise ValueError(f"verification.{name} must list HTTP status codes from 100 to 599")
    return sorted(set(value))


def validate(spec) -> dict:
    """
    확인 요청의 모양을 검사하고 저장 모양으로

    Args:
        spec: 요청 본문의 verification (None이면 확인 요청 없음)

    Returns:
        dict | None: 저장 모양(빈 칸은 뺀다), 없으면 None. 틀리면 ValueError(까닭 영어 한 줄)

    Examples:
        validate({"url": "https://api.corp.example/v1/me", "method": "GET", "place": "header", "header_name": "Authorization", "header_value": "Bearer {key}", "active": [200], "auth_failed": [401]})["place"] -> "header"
    """
    if spec is None:
        return None
    if not isinstance(spec, dict) or set(spec) - _FIELDS:
        raise ValueError("verification must be an object with known fields only")
    url = _text(spec, "url", 2048)
    parts = urlsplit(url)
    try:
        _ = parts.port  # 틀린 포트(글자·범위 밖)는 저장 때 거절한다 — 저장 뒤 회사 서버 주소 대조에서 터지지 않게
    except ValueError:
        raise ValueError("verification.url must be one https address with a valid port") from None
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password or parts.fragment or KEY in url:
        raise ValueError("verification.url must be one https address without user, fragment or {key}")
    method, place = spec.get("method"), spec.get("place")
    if method not in METHODS:
        raise ValueError("verification.method must be GET, HEAD or POST")
    if place not in PLACES:
        raise ValueError("verification.place must be header, basic, query or body")
    holders = {"header": ("header_name", "header_value"), "basic": ("basic_user", "basic_password"),
               "query": ("query_name",), "body": ("body",)}[place]
    saved = {"url": url, "method": method, "place": place}
    for name in holders:
        saved[name] = _text(spec, name, 2048 if name == "body" else 512)
    if place == "header" and not _TOKEN.fullmatch(saved["header_name"]):
        raise ValueError("verification.header_name must be a header name")
    if place == "query" and not _TOKEN.fullmatch(saved["query_name"]):
        raise ValueError("verification.query_name must be a parameter name")
    if place != "query" and sum(saved[name].count(KEY) for name in holders) != 1:
        raise ValueError("{key} must appear exactly once where the key goes")
    if place == "body":
        if method != "POST":
            raise ValueError("verification.body needs POST")
        try:
            json.loads(saved["body"].replace(KEY, "k"))
        except ValueError:
            raise ValueError("verification.body must be JSON with {key} inside a string") from None
    headers = spec.get("headers") or []
    if not isinstance(headers, list) or len(headers) > MAX_HEADERS or any(
            not isinstance(item, dict) or set(item) != {"name", "value"} or not isinstance(item["name"], str)
            or not _TOKEN.fullmatch(item["name"]) for item in headers):
        raise ValueError(f"verification.headers must be at most {MAX_HEADERS} name and value pairs")
    if headers:
        saved["headers"] = [{"name": item["name"], "value": _text(item, "value")} for item in headers]
        if any(KEY in item["value"] for item in saved["headers"]):
            raise ValueError("{key} must not be in a fixed header")
    active, failed, inactive = _codes(spec, "active"), _codes(spec, "auth_failed"), _codes(spec, "inactive")
    if not active or not failed:
        raise ValueError("verification.active and verification.auth_failed need at least one status code")
    if set(active) & set(failed) or set(active) & set(inactive) or set(failed) & set(inactive):
        raise ValueError("a status code can decide only one result")
    saved.update(active=active, auth_failed=failed, **({"inactive": inactive} if inactive else {}))
    if text := _text(spec, "inactive_text", 100):
        saved["inactive_text"] = text
    return saved


def host_of(spec: dict) -> str:
    """확인 주소의 호스트(포트가 있으면 호스트:포트, 소문자)"""
    parts = urlsplit(spec["url"])
    return f"{parts.hostname}:{parts.port}" if parts.port else (parts.hostname or "")


def _request(spec: dict, secret: str) -> tuple[str, str, dict, bytes, tuple | None]:
    """보낼 요청: (방법, 주소, 머리글, 본문, Basic 인증)"""
    url, headers, body, auth = spec["url"], {item["name"]: item["value"] for item in spec.get("headers", [])}, b"", None
    place = spec["place"]
    if place == "header":
        headers[spec["header_name"]] = spec["header_value"].replace(KEY, secret)
    elif place == "basic":
        auth = (spec["basic_user"].replace(KEY, secret), spec["basic_password"].replace(KEY, secret))
    elif place == "query":
        url += ("&" if urlsplit(url).query else "?") + f"{quote(spec['query_name'])}={quote(secret, safe='')}"
    else:
        body = spec["body"].replace(KEY, json.dumps(secret)[1:-1]).encode()
        headers.setdefault("Content-Type", "application/json")
    return spec["method"], url, headers, body, auth


def judge(spec: dict, status: int, text: str) -> VerificationResult:
    """
    응답 상태 코드와 본문 앞 1KB로 판정

    Examples:
        judge({"active": [200], "auth_failed": [401], "inactive": [410]}, 410, "").error_code -> "COMPANY_REPORTED_INACTIVE"
    """
    if status in spec.get("inactive", ()) or (spec.get("inactive_text") and spec["inactive_text"] in text[:BODY_PREFIX]):
        return result(VerificationState.REJECTED, INACTIVE_CODE)
    if status in spec["active"]:
        return result(VerificationState.VERIFIED, owner_kind="company_server")
    if status in spec["auth_failed"]:
        return result(VerificationState.REJECTED, f"HTTP_{status}")
    return result(VerificationState.INDETERMINATE, f"HTTP_{status}")


def send(spec: dict, secret: str, allowed_hosts, client=None) -> VerificationResult:
    """
    확인 요청 한 번(호스트가 회사 서버 주소 안일 때만, 5초, 리디렉트 따르지 않음)

    Args:
        spec: validate를 지난 확인 요청
        secret: 찾은 키(메모리에서만)
        allowed_hosts: 회사 서버 주소(호스트 또는 호스트:포트)
        client: HTTP 클라이언트(없으면 만들어 쓰고 닫는다)

    Returns:
        VerificationResult: 판정과 부른 호스트
    """
    parts = urlsplit(spec["url"])
    host = (parts.hostname or "").lower()
    if host not in allowed_hosts and host_of(spec).lower() not in allowed_hosts:
        return result(VerificationState.UNSUPPORTED, "HOST_NOT_ALLOWED")
    if not _take_turn(host):
        return result(VerificationState.INDETERMINATE, "PROVIDER_RATE_LIMITED")
    method, url, headers, body, auth = _request(spec, secret)
    owns = client is None
    client = client or create_client(timeout=TIMEOUT_SECONDS, follow_redirects=False)
    try:
        response = bounded_request(client, method, url, headers=headers, max_response_bytes=MAX_RESPONSE_BYTES,
                                   timeout=TIMEOUT_SECONDS, follow_redirects=False,
                                   **({"content": body} if body else {}), **({"auth": auth} if auth else {}))
        try:
            text = response.text[:BODY_PREFIX] if method != "HEAD" else ""
        except Exception:  # 믿을 수 없는 응답 본문: 글로 읽지 못하면 상태 코드로만
            logger.debug("send: body is not text", exc_info=True, extra=STACK_ONLY)
            text = ""
        found = judge(spec, response.status_code, text)
    except Exception as exc:  # 시간 초과·연결 실패는 무효의 증거가 아니다. 키가 실린 요청을 드러내지 않는다
        logger.debug("send: %s handled as no answer", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        found = result(VerificationState.INDETERMINATE, "PROVIDER_UNREACHABLE")
    finally:
        if owns:
            client.close()
    found.called_host = host
    return found


class RuleCheck:
    """사내 룰 하나의 검증기: 회사 서버로 한 번(로그인해서 확인이 켜져야 — intrusive, 같은 키는 하루 한 번 — recheck)"""

    recheck = True
    billable = False
    intrusive = True

    def __init__(self, detector_id: str, spec: dict) -> None:
        self.service, self.spec = f"custom:{detector_id}", spec

    def verify(self, *, secret: str, identifier: str, config: VerifierConfig, client=None, context=None) -> VerificationResult:
        if not config.enabled:
            return result(VerificationState.NOT_ATTEMPTED)
        return send(self.spec, secret, config.allowed_hosts, client)


def sync(rules: dict) -> None:
    """
    사내 룰의 확인 요청을 검증기로 등록(바뀐 것은 바꾸고, 지운 규칙·확인 요청을 뺀 규칙의 것은 거둔다)

    Args:
        rules: 탐지기 ID(custom-<규칙 ID>) → 규칙
    """
    wanted = {detector_id: rule.verification for detector_id, rule in rules.items() if getattr(rule, "verification", None)}
    for detector_id in _REGISTERED - set(wanted):
        unregister(detector_id)
    for detector_id, spec in wanted.items():
        register(detector_id, RuleCheck(detector_id, spec))
    _REGISTERED.clear()
    _REGISTERED.update(wanted)
