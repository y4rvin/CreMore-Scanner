"""
요청 행위를 MAC으로 보호되는 추가 전용 감사 기록에 남기는 미들웨어

행위만 남긴다. 화면을 열거나 목록을 다시 읽는 조회(GET)는 남기지 않는다. 남기는 것:
- 바꾸는 요청(POST·PUT·PATCH·DELETE): 실행 전 시작 행과 결과 행. 기계의 주기 호출과 화면 설정 저장(QUIET)은 실패만
- 사람의 개인정보를 보여 주는 조회(PERSONAL_READS): 결과 행 하나, 같은 사람·같은 경로·같은 대상은 5분에 한 줄
- 어느 요청이든 거절(401·403·415·429)
선언된 route 경로, UUID 모양의 경로 변수, 확인된 신원(사람은 늘 operator, 수집기 토큰은 기계 신원 machine:<종류>:<ID>와
그 이름), 사람이면 요청 통로(client: console·cli — 머리글 X-CreMore-Client)와 접속 IP, HTTP 상태, 목록 조회면 실은
사람 수만 남긴다. 본문·쿼리 문자열·헤더·bearer 토큰·예외 문구는 기록에 들어가지 않는다.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass

from fastapi import HTTPException
from starlette.concurrency import run_in_threadpool
from starlette.responses import JSONResponse

from cremore.service import activity_audit_service
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

WRITES = frozenset({"POST", "PUT", "PATCH", "DELETE"})
DENIED = frozenset({401, 403, 415, 429})
# 성공은 남기지 않는 바꾸는 요청: 기계의 주기 호출(결과는 작업·제어 기록이 남긴다)과 화면 설정 저장
QUIET = frozenset({
    ("PUT", "/api/v2/coverage/collector/{connection_id}/runs/{run_id}/batches"),
    ("PUT", "/api/v1/coverage/collector/{connection_id}/runs/{run_id}/batches"),
    ("PATCH", "/api/v1/session/preferences"), ("PUT", "/api/v1/session/preferences"),
    # 바꾸지 않는 POST: 검색·미리 보기·계획·비밀값 문구 확인(뒤따르는 실행은 따로 남는다)
    ("POST", "/api/v1/connections/{kind}/{connection_id}/resources/search"),
    ("POST", "/api/v1/connections/{kind}/{connection_id}/resources/notion-search"),
    ("POST", "/api/v1/connections/{kind}/{connection_id}/resources/resolve-reference"),
    ("POST", "/api/v1/connections/{kind}/{connection_id}/resources/folders"),
    ("POST", "/api/v1/text-check"), ("POST", "/api/v1/findings/{finding_id}/rescan-preview"),
    ("POST", "/api/v1/scan-scope-profiles/{profile_id}/preview"),
})
# 조회도 남기는 경로: 사람의 이름·이메일·부서·접속 IP를 보여 주는 화면과 내보내기
PERSONAL_READS = frozenset({
    "/api/v1/audit", "/api/v1/audit/page", "/api/v2/coverage/runs/{run_id}/export",
    "/api/v2/coverage/connections/{connection_id}/github-export-rows",
})
# 사람(콘솔·CLI)의 요청 종류: 이 요청만 요청 통로와 접속 IP를 남긴다
_PEOPLE = frozenset({"human"})
# 요청 통로(머리글 X-CreMore-Client 값). 없거나 모르는 값은 콘솔
CLIENTS = ("cli",)


@dataclass(frozen=True)
class Principal:
    """감사 행의 행위자: 사람(subject operator)이나 기계 신원. display_name은 기계 신원의 이름"""

    subject: str
    token_kind: str
    display_name: str = ""


def client(request) -> str:
    """
    요청 통로: 머리글 X-CreMore-Client가 cli면 그 값, 아니면 console

    보안 경계가 아니다(사람은 머리글 없이 부를 수 있다) — 기록용이다.
    """
    value = request.headers.get("x-cremore-client", "")
    return value if value in CLIENTS else "console"


def client_ip(request, hops: int) -> str | None:
    """
    출발 IP: 믿는 앞단 수(CREMORE_TRUSTED_PROXY_HOPS)만큼만 X-Forwarded-For를 믿는다

    0이면 TCP 상대 주소, n이면 X-Forwarded-For의 오른쪽에서 n번째 값(앞단이 붙인 값). 값이 n개보다 적으면 TCP 상대 주소.
    브라우저가 보낸 값은 맨 왼쪽에 남으므로 고르지 않는다.
    한계: 1 이상이면 상대가 앞단(Caddy·web)인지 가리지 않는다 — 루프백 API 포트에 직접 붙는 이 서버의 프로세스는 값을 적어 보낼 수 있다

    Examples:
        hops 0, X-Forwarded-For "6.6.6.6" -> TCP 상대 주소. hops 1, "6.6.6.6, 10.0.0.2" -> "10.0.0.2"
    """
    peer = request.client.host if request.client else None
    if hops <= 0:
        return peer
    values = [value.strip() for value in ",".join(request.headers.getlist("x-forwarded-for")).split(",") if value.strip()]
    return values[-hops] if len(values) >= hops else peer


def identify(request, who) -> None:
    """
    확인한 신원(사람·기계 토큰)을 이 요청 결과 행의 행위자로 둔다

    의존성이 거절하기 전에 부르면 거절 행에도 그 신원이 남는다. 시작 행은 쓰지 않는다.

    Args:
        request: 요청
        who: 확인한 신원
    """
    request.scope.setdefault("state", {})["audit_principal"] = who


def machine(kind: str, ident, name: str | None) -> Principal:
    """
    기계 토큰으로 확인한 신원: 사람으로 보이지 않게 machine:<종류>:<ID>, 감사 note 이름은 그 신원의 이름

    Args:
        kind: collector-connection(연결에 묶인 수집기 토큰)
        ident: 그 행의 ID (수집 연결 ID)
        name: 그 신원의 이름 (없으면 None)

    Returns:
        Principal: 기계 신원 (token_kind machine — 요청 통로·접속 IP를 남기지 않는다)
    """
    return Principal(subject=f"machine:{kind}:{ident}", token_kind="machine", display_name=name or "")


def recorded(method: str, route: str, status: int) -> bool:
    """
    요청 하나의 결과 행을 남길지

    Args:
        method: HTTP 메서드
        route: 선언된 route 경로
        status: 응답 상태 코드

    Returns:
        bool: 거절, 바꾸는 요청(주기 호출·화면 설정은 실패만), 개인정보 조회면 True
    """
    if status in DENIED:
        return True
    if method in WRITES:
        return (method, route) not in QUIET or status >= 400
    return route in PERSONAL_READS


def counted(request, page: dict) -> dict:
    """개인정보 목록 한 쪽(items)에 실은 사람 수를 결과 행에 남기고 그 쪽을 그대로 돌려준다(누구인지는 남기지 않는다)"""
    request.scope.setdefault("state", {})["audit_rows"] = len(page.get("items") or [])
    return page


class ActivityAudit:
    """
    요청 범위(ASGI scope)에서 감사에 남길 값만 꺼내 activity_audit_service에 넘긴다

    수행자 의존성(control_dependency.operator)이 begin을, ActivityMiddleware가 응답을 시작할 때 finish를 부른다.

    Args:
        repo: 저장소
        hops: 감사 출발 주소를 붙인 앞단 수(CREMORE_TRUSTED_PROXY_HOPS)
    """

    def __init__(self, repo, hops: int = 0):
        self.repo, self.hops = repo, hops

    def _request(self, scope) -> dict:
        """요청 범위에서 감사 행에 남길 값: 신원·메서드·route 템플릿·UUID 경로 변수·요청 ID·통로·접속 IP"""
        from starlette.requests import Request

        state = scope.setdefault("state", {})
        targets = {}
        for name, value in scope.get("path_params", {}).items():
            try:
                targets[name] = str(uuid.UUID(str(value)))
            except (ValueError, TypeError, AttributeError) as exc:
                # 자유 형식 경로 변수에는 비밀이 있을 수 있어 route 템플릿만 남긴다
                logger.debug("ActivityAudit._request: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        who = state.get("audit_principal")
        person = getattr(who, "token_kind", None) in _PEOPLE
        return {"who": who,
                "method": scope["method"] if scope["method"] in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"} else "OTHER",
                "route": getattr(scope.get("route"), "path", "UNMATCHED"), "targets": targets,
                "request_id": state.setdefault("audit_request_id", uuid.uuid4()),
                # 통로·접속지: 사람(콘솔·CLI)의 요청만. 기계·미확인 호출의 주소는 남기지 않는다
                "client": client(Request(scope)) if person else None,
                "ip": client_ip(Request(scope), self.hops) if person else None,
                "rows": state.get("audit_rows")}

    def begin(self, request, principal):
        """
        바꾸는 요청의 시작 행을 저장

        요청 하나에 한 번만 남긴다. 기록하지 못하면 DB·신원 정보를 흘리지 않고 503 AUDIT_RECORDING_UNAVAILABLE로 거절한다.

        Args:
            request: 수행자를 정한 요청
            principal: 수행자
        """
        state = request.scope.setdefault("state", {})
        if state.get("audit_started"):
            return
        state["audit_principal"] = principal
        scope = request.scope
        try:
            # 바꾸는 요청은 route가 돌기 전에 시작 행이 저장돼 있어야 한다
            if scope["method"] in WRITES and (scope["method"], getattr(scope.get("route"), "path", "")) not in QUIET:
                activity_audit_service.record(self.repo, "API_REQUEST_STARTED", **self._request(scope))
            state["audit_started"] = True
        except Exception as exc:  # DB·신원 정보를 흘리지 않고 닫힌 쪽으로 실패한다
            logger.exception("[!] activity audit unavailable: %s", type(exc).__name__, extra=STACK_ONLY)
            raise HTTPException(503, "AUDIT_RECORDING_UNAVAILABLE") from None

    def finish(self, scope, status):
        """
        응답 상태 코드로 요청 결과 행을 남긴다

        Args:
            scope: ASGI 요청 범위
            status: 응답 상태 코드 (202는 ACCEPTED, 400 미만은 SUCCEEDED, 401·403·415·429는 DENIED, 그 밖은 FAILED)
        """
        route = getattr(scope.get("route"), "path", "UNMATCHED")
        # 공개 수집기의 미확인 호출은 공격자가 임의 횟수로 만들 수 있다. DB·SIEM에 영구 행을 쌓지 않는다.
        if (scope.get("path", "").startswith(("/api/v1/coverage/collector/", "/api/v2/coverage/collector/"))
                and scope.get("state", {}).get("audit_principal") is None):
            return
        if not recorded(scope["method"], route, status):
            return
        kind = ("API_REQUEST_ACCEPTED" if status == 202 else "API_REQUEST_SUCCEEDED" if status < 400
                else "API_REQUEST_DENIED" if status in DENIED else "API_REQUEST_FAILED")
        if scope["method"] not in WRITES and route in PERSONAL_READS and status < 400:
            activity_audit_service.record_read(self.repo, kind, status=status, **self._request(scope))
            return
        activity_audit_service.record(self.repo, kind, status=status, **self._request(scope))


class ActivityMiddleware:
    """
    /api/ 요청의 HTTP 결과를 기록하는 ASGI 미들웨어

    본문을 버퍼링하지 않고 기존 요청 크기 제한도 바꾸지 않는다. 결과 행을 쓰지 못하면 원래 응답 대신 503을 보낸다.

    Args:
        app: 감싸는 ASGI 앱
        audit: 결과 행을 남기는 ActivityAudit
    """

    def __init__(self, app, audit):
        self.app, self.audit = app, audit

    async def __call__(self, scope, receive, send):
        """
        /api/ 요청마다 응답이 시작될 때 결과 행을 남기고 응답을 내보낸다

        1. http가 아니거나 /api/ 밖의 요청은 기록 없이 그대로 넘긴다
        2. 응답 시작 메시지가 나갈 때 상태 코드로 결과 행을 쓴다 (못 쓰면 원래 응답 대신 503)
        3. 앱이 예외로 끝났는데 결과 행이 아직 없으면 500으로 쓰고, 예외는 그대로 올린다

        Args:
            scope: ASGI 요청 범위
            receive: ASGI 수신 함수
            send: ASGI 송신 함수
        """
        # 1. http가 아니거나 /api/ 밖의 요청은 기록 없이 넘긴다
        if scope["type"] != "http" or not scope.get("path", "").startswith("/api/"):
            await self.app(scope, receive, send)
            return
        recorded = False
        unavailable = False

        async def audited_send(message):
            """응답 시작 메시지에서 결과 행을 쓰고 응답을 내보낸다 (행을 못 쓰면 503으로 바꾼다)"""
            nonlocal recorded, unavailable
            # 2. 응답 시작 메시지가 나갈 때 상태 코드로 결과 행을 쓴다
            if message["type"] == "http.response.start":
                try:
                    await run_in_threadpool(self.audit.finish, scope, message["status"])
                    recorded = True
                except Exception as exc:  # 성공 응답이 빠진 결과 행을 가리면 안 된다
                    logger.exception("[!] activity audit unavailable: %s", type(exc).__name__, extra=STACK_ONLY)
                    unavailable = True
                    await JSONResponse({"detail": "AUDIT_RECORDING_UNAVAILABLE", "error": "AUDIT_RECORDING_UNAVAILABLE"},
                                       status_code=503)(scope, receive, send)
            if not unavailable:
                await send(message)

        try:
            await self.app(scope, receive, audited_send)
        except Exception:
            # 3. 앱이 예외로 끝났는데 결과 행이 아직 없으면 500으로 쓴다
            if not recorded and not unavailable:
                try:
                    await run_in_threadpool(self.audit.finish, scope, 500)
                except Exception as exc:  # 원래 실패를 그대로 올리고 예외 문구는 로그에 남기지 않는다
                    logger.exception("[!] activity audit unavailable: %s", type(exc).__name__, extra=STACK_ONLY)
            raise
