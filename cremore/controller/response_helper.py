"""
controller가 함께 쓰는 HTTP 도우미 (route는 등록하지 않는다)

1. 요청 값 검증: UUID 파싱, 입력값을 뺀 검증 오류 내용, 본문 크기 제한(BoundedRequestBody)
2. 요청 ID 미들웨어와 앱 전체의 공통 오류 응답 처리기
3. 쪽 넘김 헤더와 202 응답
"""

from __future__ import annotations

import logging
import re
import uuid

from fastapi import FastAPI, HTTPException
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from cremore.config import (
    API_JSON_OVERHEAD_BYTES,
)
from cremore.controller.failure_response import http_status
from cremore.engine.coverage.coverage_error import CoverageError
from cremore.engine.model.domain_model import ScanBusyError
from cremore.service.service_error import ServiceError
from cremore.utils import text as _plain_text
from cremore.utils.logger import request_scope

logger = logging.getLogger(__name__)


async def bounded_body(request, limit: int, overflow: Exception) -> bytes:
    """서명 검증에 쓰는 원문을 변형하지 않고 상한까지만 읽는다.

    Args:
        request: 비동기 스트림을 제공하는 HTTP 요청.
        limit: 허용할 원문 바이트 수.
        overflow: 한도를 넘을 때 호출자가 정한 응답 오류.

    Returns:
        bytes: 원래 순서대로 모은 본문. 넘친 청크는 저장하지 않는다.
    """
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > limit:
            logger.warning("[!] request body limit exceeded")
            raise overflow
        raw.extend(chunk)
    return bytes(raw)


def http_error(status: int, detail: str) -> HTTPException:
    """
    상태 코드와 이유로 HTTPException 만들기

    Args:
        status: HTTP 상태 코드 (예: 422)
        detail: 응답의 detail·error에 실릴 이유

    Returns:
        HTTPException: 그대로 raise할 예외
    """
    return HTTPException(status_code=status, detail=detail)


def page_rows(rows, response, limit):
    """
    한 행 더 읽은 저장소 쪽을 limit개로 자르고 쪽 넘김 헤더를 단다

    한 행이 더 있으면 다음 쪽이 있다는 증거다. 그때만 X-Next-Cursor에 이 쪽 마지막 행의 id를 싣는다.

    Args:
        rows: 최대 limit + 1개까지 읽은 행
        response: 헤더를 달 응답
        limit: 쪽 크기

    Returns:
        list: 앞의 최대 limit개 행
    """
    response.headers["X-Page-Limit"] = str(limit)
    if len(rows) > limit:
        response.headers["X-Next-Cursor"] = str(rows[limit - 1].id)
    return rows[:limit]


# route의 문자열 규칙. FastAPI가 없는 service도 같은 규칙을 쓰도록 cremore.utils.text에 둔다
unsafe_text = _plain_text.unsafe_text


def parse_uuid(value, what: str) -> uuid.UUID:
    """
    클라이언트가 보낸 id를 UUID로 파싱

    잘못된 값은 500이 아니라 422로 답한다.

    Args:
        value: 클라이언트가 보낸 id
        what: 오류 문구에 쓸 이름 (예: 'account_id' -> "account_id must be a UUID")

    Returns:
        uuid.UUID: 파싱한 값
    """

    try:
        return uuid.UUID(str(value))
    except (ValueError, AttributeError, TypeError):
        raise http_error(422, f"{what} must be a UUID")


def _validation_details(request, exc: RequestValidationError) -> list[dict]:
    """
    실패한 요청의 검증 오류에서 선언된 필드 이름과 검증 코드만 남긴 내용

    Pydantic 오류의 입력값·문맥·메시지에는 제출한 자격증명이 있을 수 있다. 오류 위치의 사전 키도 schema 필드 이름이
    아니라 입력이므로, 선언되지 않은 위치 이름은 "<field>"로 바꾼다.

    Args:
        request: 검증에 실패한 요청
        exc: FastAPI 요청 검증 오류

    Returns:
        list[dict]: {"loc", "type", "msg": "Invalid value"} 목록, 형식이 맞지 않는 코드는 "invalid_value"

    Examples:
        loc ('body', 'labels', 'my-key') -> ['body', 'labels', '<field>'] (labels가 선언된 필드일 때)
    """
    declared = {"body", "path", "query", "header", "cookie"}
    dependant = getattr(request.scope.get("route"), "dependant", None)
    for group in ("body_params", "path_params", "query_params", "header_params", "cookie_params"):
        for field in getattr(dependant, group, ()):
            declared.update((field.name, field.alias))
            annotation = field.field_info.annotation
            for name, model_field in getattr(annotation, "model_fields", {}).items():
                declared.update((name, model_field.alias or name))
    details = []
    for error in exc.errors():
        location = [part if type(part) is int or part in declared else "<field>"
                    for part in error.get("loc", ())]
        code = error.get("type", "invalid_value")
        if not isinstance(code, str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,79}", code):
            code = "invalid_value"
        details.append({"loc": location, "type": code, "msg": "Invalid value"})
    return details


# 본문을 모으지 않고 흘려 받는 경로: 크기 한도 대신 그 경로가 받기 전에 임시 디스크 여유를 본다
STREAMED_UPLOAD_PATHS = frozenset({"/api/v1/scans/artifact"})


class BoundedRequestBody:
    """
    FastAPI가 본문을 할당·파싱하기 전에 변경 요청(POST·PUT·PATCH·DELETE)의 본문 크기를 제한하는 ASGI 미들웨어

    한도는 설정의 최대 입력 크기에 JSON 여유분 64KiB를 더한 값이다. Content-Length나 실제로 받은 본문이 한도를 넘으면
    413으로 거절하고, 다 받은 본문은 한 번에 앱에 다시 넘긴다.

    Args:
        app: 감싸는 ASGI 앱
        max_input_bytes: 설정의 최대 입력 크기 (여기에 JSON 여유분을 더한 값이 본문 한도)
    """

    _JSON_OVERHEAD = API_JSON_OVERHEAD_BYTES

    def __init__(self, app, max_input_bytes: int) -> None:
        self.app = app
        self.max_body_bytes = max_input_bytes + self._JSON_OVERHEAD

    async def __call__(self, scope, receive, send):
        """
        변경 요청의 본문이 한도를 넘지 않는지 확인하고 앱에 넘긴다

        1. http가 아니거나 본문을 싣지 않는 메서드, 흘려 받는 경로(배포물 올리기 — 그 경로가 디스크 여유를 본다)는 그대로 넘긴다
        2. Content-Length가 한도를 넘으면 본문을 읽지 않고 413
        3. 본문을 받으며 한도를 넘으면 413 (받는 동안 연결이 끊기면 응답 없이 끝낸다)
        4. 다 받은 본문을 한 번에 앱에 다시 넘긴다

        Args:
            scope: ASGI 요청 범위
            receive: ASGI 수신 함수
            send: ASGI 송신 함수
        """
        # 1. http가 아니거나 본문을 싣지 않는 메서드, 흘려 받는 경로는 그대로 넘긴다
        if (
            scope.get("type") != "http"
            or scope.get("method") not in {"POST", "PUT", "PATCH", "DELETE"}
            or (scope.get("method") == "POST" and scope.get("path") in STREAMED_UPLOAD_PATHS)
        ):
            await self.app(scope, receive, send)
            return

        limit = self.max_body_bytes

        async def reject() -> None:
            """413 응답을 내보낸다"""
            response = JSONResponse(
                {
                    "detail": "request body is too large",
                    "error": "request body is too large",
                },
                status_code=413,
            )
            await response(scope, receive, send)

        # 2. Content-Length가 한도를 넘으면 본문을 읽지 않고 거절한다
        for name, value in scope.get("headers", ()):
            if name.lower() != b"content-length":
                continue
            try:
                too_large = int(value) > limit
            except (TypeError, ValueError):
                too_large = False
            if too_large:
                await reject()
                return

        # 3. 본문을 받으며 한도를 넘는지 센다 (Content-Length를 속이거나 생략한 요청도 막는다)
        body = bytearray()
        while True:
            message = await receive()
            if message.get("type") == "http.disconnect":
                return
            chunk = message.get("body", b"")
            if len(chunk) > limit - len(body):
                await reject()
                return
            body.extend(chunk)
            if not message.get("more_body", False):
                break

        # 4. 다 받은 본문을 한 번에 앱에 다시 넘긴다
        sent = False

        async def replay():
            """받아 둔 본문을 첫 호출에 한 번에 돌려주고, 그 뒤에는 빈 본문을 돌려준다"""
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            return {"type": "http.request", "body": b"", "more_body": False}

        await self.app(scope, replay, send)


class RequestIdMiddleware:
    """
    요청마다 요청 ID를 만들어 그 요청이 남기는 로그 앞에 |{requestId}|로 붙인다

    본문·헤더·상태 코드는 건드리지 않는다. 동기 route는 스레드풀에서 돌지만 같은 문맥(contextvars)을 이어받는다.

    Args:
        app: 감싸는 ASGI 앱
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        """
        http 요청을 요청 ID 범위 안에서 처리한다

        Args:
            scope: ASGI 요청 범위
            receive: ASGI 수신 함수
            send: ASGI 송신 함수
        """
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        with request_scope():
            await self.app(scope, receive, send)


def register_http_handlers(app: FastAPI) -> None:
    """
    앱 전체의 공통 오류 응답 처리기 등록 (HTTPException·ServiceError·ScanBusyError·요청 검증 오류·CoverageError)

    Args:
        app: FastAPI 앱
    """
    # 모든 오류는 detail(FastAPI 관례)과 error(대시보드가 보이는 값)를 함께 실어,
    # 4xx·5xx가 "Request failed"가 아니라 그 이유로 읽히게 한다
    @app.exception_handler(StarletteHTTPException)
    async def _http_error(_request, exc: StarletteHTTPException):
        detail = exc.detail if isinstance(exc.detail, str) else "request failed"
        return JSONResponse(
            {"detail": exc.detail, "error": detail},
            status_code=exc.status_code,
            headers=getattr(exc, "headers", None),
        )

    # service의 ServiceError는 같은 HTTPException과 똑같이 응답한다
    @app.exception_handler(ServiceError)
    async def _service_error(_request, exc: ServiceError):
        if exc.details is not None:
            return JSONResponse({"detail": exc.detail, "error": exc.detail, "details": exc.details},
                                status_code=http_status(exc.reason), headers={"Cache-Control": "no-store"})
        return await _http_error(_request, StarletteHTTPException(status_code=http_status(exc.reason), detail=exc.detail,
                                                                  headers={"Cache-Control": "no-store"}))

    # 모든 스캔 시작 경로(수동·재스캔·계획 실행)는 자리가 찬 경우를 같은 모양으로 알리고,
    # 대시보드가 보일 수 있게 그 자리를 잡은 스캔을 함께 싣는다
    @app.exception_handler(ScanBusyError)
    async def _scan_busy(_request, exc: ScanBusyError):
        from cremore.engine.scanning.scope_engine import active_scan_public

        return JSONResponse(
            # error는 대시보드가 언어별 문구로 바꾸는 코드다
            {"detail": "ALREADY_SCANNING", "error": "ALREADY_SCANNING",
             "active_scan": active_scan_public(exc.active)},
            status_code=409,
        )

    @app.exception_handler(RequestValidationError)
    async def _validation_error(_request, exc: RequestValidationError):
        if _request.url.path.startswith(("/api/v1/coverage", "/api/v2/coverage")):
            return JSONResponse({"detail": "INVALID_COVERAGE_REQUEST", "error": "INVALID_COVERAGE_REQUEST"}, status_code=422)
        return JSONResponse(
            {
                "detail": _validation_details(_request, exc),
                "error": "request body or parameters are invalid",
            },
            status_code=422,
        )

    # 앱 전체: CoverageError가 닿는 모든 route(coverage·메타데이터·온보딩 등)가 이 모양으로 답한다
    @app.exception_handler(CoverageError)
    async def _coverage_error(_request, exc: CoverageError):
        code = str(exc)
        status = 401 if code == "COLLECTOR_UNAUTHORIZED" else 404 if code.endswith("NOT_FOUND") else 409
        return JSONResponse({"error": code, "detail": code}, status_code=status)


def accepted(payload: dict) -> JSONResponse:
    """
    워커에 맡긴 요청의 202 응답

    Args:
        payload: 상태·요청 ID·확인 주소 (service가 만든 dict)

    Returns:
        JSONResponse: 상태 코드 202
    """
    return JSONResponse(payload, status_code=202)
