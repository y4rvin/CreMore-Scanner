"""GitHub HTTP 요청의 사용량 제한 정책.

1. GitHub의 사용량 헤더를 지정한다.
2. 본문 상한·재시도 예산·연결 종료는 공통 HTTP 도우미에 맡긴다.
"""

from urllib.parse import urlsplit

from cremore.engine.github.host_engine import web_base
from cremore.utils.http_client import bounded_request as _bounded_request

QUOTA_HEADERS = ("x-ratelimit-remaining", "x-ratelimit-reset")


def bounded_request(client, method: str, url: str, **options):
    """GitHub 사용량 제한을 적용한 HTTP 요청을 보낸다.

    Args:
        client: 호출자가 관리하는 HTTP 클라이언트.
        method: 요청 메서드.
        url: 대상 주소.
        **options: 본문 한도·요청 예산·pacer 등 공통 HTTP 도우미 인자.

    Returns:
        응답: 기존 재시도 순서와 본문 크기 제한을 적용한 응답.
    """
    return _bounded_request(client, method, url, quota_headers=QUOTA_HEADERS, **options)


def throttled(response, payload) -> bool:
    """
    GitHub rate limit(기본·보조 한도)에 걸린 응답인지 — REST와 GraphQL 모두

    429, retry-after나 x-ratelimit-remaining 0 머리글, 본문의 RATE_LIMITED 오류나 "rate limit" 문구(보조 한도는 머리글 없이 403과 그
    문구만 줄 수 있다). GraphQL 기본 한도는 오류와 x-ratelimit-remaining 0으로 200을, 보조 한도는 retry-after·x-ratelimit-reset 또는 그
    메시지와 함께 200이나 403을 답한다(docs.github.com/en/graphql/overview/rate-limits-and-query-limits-for-the-graphql-api).

    Args:
        response: 응답
        payload: 읽은 본문(JSON이 아니면 None)
    """
    if response.status_code == 429:
        return True
    errors = payload.get("errors") if isinstance(payload, dict) else None
    if response.status_code == 200 and not errors:
        return False  # 마지막 점수를 쓴 페이지도 데이터는 담고 있다
    headers = response.headers or {}
    if "retry-after" in headers or str(headers.get("x-ratelimit-remaining", "")).strip() == "0":
        return True
    said = [error for error in errors if isinstance(error, dict)] if isinstance(errors, list) else []
    messages = [str(error.get("message", "")) for error in said] + (
        [str(payload.get("message", ""))] if isinstance(payload, dict) else [])
    return any(error.get("type") == "RATE_LIMITED" for error in said) or any(
        "rate limit" in message.lower() for message in messages)


# 조직 정책·설치 정지로 막을 때 GitHub 본문이 말하는 구절 — 상태 403, rate limit 아님과 함께 본다(한 단어로 정하지 않는다)
_RESTRICTED = ("ip allow list", "saml enforcement", "has been suspended")


def refusal(response, payload) -> str | None:
    """
    GitHub가 401·403으로 거절한 까닭(원천 권한 읽기의 실패 까닭과 같은 이름). rate limit에 걸린 403과 그 밖의 상태는 None

    401은 auth(App 키·JWT·토큰을 받아들이지 않음 — 권한 범위 부족이 아니다). 403은 머리글·본문을 함께 본다: SAML SSO를 요구하는 머리글
    (x-github-sso: required)이나 IP 허용 목록·SAML 강제·설치 정지를 말하는 본문은 restricted, 통합이 접근할 수 없다는 본문("Resource not
    accessible by integration")은 permission, 까닭을 말하지 않으면 unknown

    Args:
        response: 응답
        payload: 읽은 본문(JSON이 아니면 None)
    """
    status = response.status_code
    if status not in (401, 403) or throttled(response, payload):
        return None
    if status == 401:
        return "auth"
    message = str(payload.get("message", "")).lower() if isinstance(payload, dict) else ""
    if str((response.headers or {}).get("x-github-sso", "")).lower().startswith("required") or any(
            phrase in message for phrase in _RESTRICTED):
        return "restricted"
    return "permission" if "not accessible by integration" in message else "unknown"


def sso_authorization(response, host: str | None = None) -> str | None:
    """
    SAML SSO 승인이 없어 거절한 403인지와 그 승인 주소 (X-GitHub-SSO: required; url=…)

    https://docs.github.com/en/rest/authentication/authenticating-to-the-rest-api — 승인하지 않은 토큰이 403을 받으면 X-GitHub-SSO
    머리글에 따라가 승인할 주소가 든다(한 시간 뒤 만료). 문서는 여러 조직의 `partial-results; organizations=…` 꼴만 예로 들어
    `required; url=…` 꼴은 추정이다(위 refusal이 같은 꼴을 본다). 주소는 그 연결의 GitHub 웹 호스트(github.com·GHE.com·Server)의
    https 주소만 받는다.

    Args:
        response: 응답 (None 가능)
        host: 연결의 GitHub 호스트 (없으면 github.com)

    Returns:
        str | None: SSO 승인이 필요한 403이 아니면 None, 맞으면 승인 주소(받을 수 있는 주소가 없으면 "")
    """
    if response is None or getattr(response, "status_code", 0) != 403:
        return None
    kind, _, rest = str((response.headers or {}).get("x-github-sso", "")).partition(";")
    if kind.strip().lower() != "required":
        return None
    for part in rest.split(";"):
        name, _, url = part.strip().partition("=")
        url = url.strip()
        if name.strip().lower() != "url" or len(url) > 2048 or any(ord(c) < 33 or ord(c) == 127 for c in url):
            continue
        try:
            parts, web = urlsplit(url), urlsplit(web_base(host))
        except ValueError:
            continue
        if parts.scheme == "https" and parts.netloc.lower() == web.netloc.lower():
            return url
    return ""
