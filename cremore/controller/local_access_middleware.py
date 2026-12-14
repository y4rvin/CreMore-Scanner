"""
로그인 없는 API의 출처 검사(LocalAccessGuard)와 api 응답 보안 머리글

로그인이 없으니 콘솔·API에 닿는 브라우저가 곧 운영자다. 다른 사이트가 그 브라우저를 빌려 요청을 보내지 못하게 한다.
1. Host 확인(host=True, 가장 바깥 — 활동 기록·DB보다 먼저): Host 이름이 허용 목록 밖이거나 없거나 둘 이상이면 421
   REQUEST_HOST_REFUSED. 포트는 보지 않고 X-Forwarded-Host는 읽지 않는다. GET /healthz만 뺀다. API_PUBLIC_HOST는 고객 쪽
   수집기 경로만, HOOK_PUBLIC_HOST는 받기 경로만 받는다. 모든 응답에 보안 머리글을 붙인다
2. 바꾸는 요청 보호(host=False, 활동 기록 안쪽 — 거절이 DENIED 행으로 남는다): Origin이 있으면 null이 아니고 host[:port]가
   요청 Host와 같아야 하고, 없으면 Sec-Fetch-Site가 없거나 same-origin(403 CROSS_ORIGIN_REFUSED). Content-Type은
   application/json(매개변수는 charset=utf-8만)이어야 한다(415 JSON_BODY_REQUIRED, 배포물 올리기만 application/octet-stream).
   받기 경로·고객 쪽 수집기 경로는 자기 서명·토큰으로 보므로 뺀다
"""

from __future__ import annotations

import logging
from urllib.parse import urlsplit

from starlette.responses import JSONResponse

from cremore.config import bind_host, public_host
from cremore.controller.control_dependency import error_response
from cremore.service.control_errors import ControlPlaneError
from cremore.utils.logger import log_safe

logger = logging.getLogger(__name__)

WRITES = frozenset({"POST", "PUT", "PATCH", "DELETE"})
HEALTH_PATH = "/healthz"
HOOK_PREFIX = "/api/v1/hooks/"
COLLECTOR_PREFIXES = ("/api/v1/coverage/collector/", "/api/v2/coverage/collector/")
ARTIFACT_PATH = "/api/v1/scans/artifact"
LOCAL_NAMES = frozenset({"localhost", "127.0.0.1", "[::1]"})
SECURITY_HEADERS = ((b"x-content-type-options", b"nosniff"),
                    (b"content-security-policy", b"default-src 'none'; frame-ancestors 'none'"),
                    (b"referrer-policy", b"no-referrer"))


def host_name(value: str) -> str:
    """
    Host 값(또는 URL의 host[:port])에서 포트를 뗀 이름. 대소문자 무시, IPv6는 대괄호를 포함한 글자 그대로

    Examples:
        "127.0.0.1:9999" -> "127.0.0.1", "[::1]:8080" -> "[::1]", "Api" -> "api"
    """
    value = value.strip().lower()
    if value.startswith("["):
        return value[:value.find("]") + 1] if "]" in value else value
    return value.split(":", 1)[0] if value.count(":") == 1 else value


def allowed_names(settings) -> tuple[frozenset, str, str]:
    """
    api의 Host 허용 이름

    Returns:
        tuple: (모든 경로에 받는 이름, 수집기 경로만 받는 API_PUBLIC_HOST 이름, 받기 경로만 받는 HOOK_PUBLIC_HOST 이름)
    """
    names = set(LOCAL_NAMES) | {"api"}
    namespace = (settings.cremore_namespace or "").strip().lower()
    if namespace:
        names |= {f"api.{namespace}.svc", f"api.{namespace}.svc.cluster.local"}
    for value in ((urlsplit(settings.cremore_api_url).netloc if settings.cremore_api_url else ""),
                  bind_host(settings) or "", public_host()):
        if value:
            names.add(host_name(value))
    api_public = host_name(settings.api_public_host or "")
    hook = settings.hook_public_host or ""
    hook_name = host_name(urlsplit(hook).netloc if "://" in hook else hook)
    return frozenset(names), api_public, hook_name


def _headers(scope) -> list[tuple[bytes, bytes]]:
    return list(scope.get("headers") or ())


def _header(scope, name: bytes) -> str | None:
    for key, value in _headers(scope):
        if key == name:
            return value.decode("latin-1")
    return None


def _json_type(value: str | None, path: str) -> bool:
    """바꾸는 요청의 Content-Type이 받는 형식인지(배포물 올리기는 application/octet-stream만)"""
    if not value:
        return False
    media, *params = (part.strip().lower() for part in value.split(";"))
    if path == ARTIFACT_PATH:
        return media == "application/octet-stream" and not params
    return media == "application/json" and all(param.replace(" ", "") == "charset=utf-8" for param in params)


class LocalAccessGuard:
    """
    출처 검사 ASGI 미들웨어(main.py가 두 번 단다: host=True는 가장 바깥, host=False는 활동 기록 안쪽)

    Args:
        app: 감싸는 ASGI 앱
        settings: 설정(Host 허용 이름)
        host: True면 Host 확인과 보안 머리글, False면 바꾸는 요청의 출처·본문 형식 검사
    """

    def __init__(self, app, settings, *, host: bool):
        self.app, self.host = app, host
        self.names, self.api_public, self.hook = allowed_names(settings)

    def _host_ok(self, scope) -> bool:
        hosts = [value for key, value in _headers(scope) if key == b"host"]
        if len(hosts) != 1:
            return False
        name, path = host_name(hosts[0].decode("latin-1")), scope.get("path", "")
        if name in self.names:
            return True
        if self.api_public and name == self.api_public and path.startswith(COLLECTOR_PREFIXES):
            return True
        return bool(self.hook) and name == self.hook and path.startswith(HOOK_PREFIX)

    def _refusal(self, scope) -> ControlPlaneError | None:
        """바꾸는 요청의 출처·본문 형식 거절(없으면 None). 받기·수집기 경로는 보지 않는다"""
        path = scope.get("path", "")
        if scope.get("method") not in WRITES or path.startswith(HOOK_PREFIX) or path.startswith(COLLECTOR_PREFIXES):
            return None
        origin = _header(scope, b"origin")
        if origin is not None:
            netloc = urlsplit(origin.strip()).netloc.lower() if origin.strip() != "null" else ""
            if not netloc or netloc != (_header(scope, b"host") or "").strip().lower():
                return ControlPlaneError("CROSS_ORIGIN_REFUSED", details={"check": "origin"})
        elif (_header(scope, b"sec-fetch-site") or "same-origin").strip().lower() != "same-origin":
            return ControlPlaneError("CROSS_ORIGIN_REFUSED", details={"check": "site"})
        if not _json_type(_header(scope, b"content-type"), path):
            return ControlPlaneError("JSON_BODY_REQUIRED")
        return None

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        if not self.host:
            refused = self._refusal(scope)
            if refused is not None:
                await error_response(refused, _header(scope, b"x-request-id") or "")(scope, receive, send)
                return
            await self.app(scope, receive, send)
            return

        async def secured(message):
            if message["type"] == "http.response.start":
                present = {key.lower() for key, _ in message.get("headers") or ()}
                message["headers"] = [*(message.get("headers") or ()),
                                      *((key, value) for key, value in SECURITY_HEADERS if key not in present)]
            await send(message)

        if not (scope.get("method") == "GET" and scope.get("path") == HEALTH_PATH) and not self._host_ok(scope):
            logger.warning("[!] request refused: REQUEST_HOST_REFUSED host=%s",
                           log_safe(";".join(value.decode("latin-1") for key, value in _headers(scope) if key == b"host")))
            body = {"detail": "REQUEST_HOST_REFUSED", "message": "REQUEST_HOST_REFUSED", "details": {}}
            await JSONResponse(body, status_code=421, headers={"Cache-Control": "no-store"})(scope, receive, secured)
            return
        await self.app(scope, receive, secured)
