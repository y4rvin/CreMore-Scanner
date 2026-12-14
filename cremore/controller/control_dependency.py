"""
제어면 라우터 공용 의존성과 오류 응답

1. register: ControlPlaneError를 {detail, message, details, request_id} 형식으로 응답
2. operator: 사람이 부르는 모든 경로의 수행자. 로그인이 없어 늘 같은 수행자 operator다
3. control_core(제어면 공통 바탕) / store: 앱에 하나씩, 첫 요청 때 만든다(control_app_service.service_for·store_for)
4. idempotent: 변경 요청의 Idempotency-Key(같은 키·같은 본문이면 같은 결과, 다른 본문이면 409)
"""

from __future__ import annotations

import datetime as dt
import time
from dataclasses import dataclass

from fastapi import Request
from fastapi.responses import JSONResponse

from cremore.controller.activity_audit_middleware import identify
from cremore.controller.failure_response import http_status
from cremore.engine.control.plan_engine import plan_hash
from cremore.engine.model.actor_model import LOCAL_ACTOR
from cremore.service.control_app_service import service_for, store_for
from cremore.service.control_errors import ControlPlaneError

# 처리 중 표시(status_code가 빈 행)를 믿는 시간. 넘으면 앞 요청이 죽었다고 보고 이어받는다.
# 한계: 이보다 오래 도는 요청은 같은 키로 두 번 돌 수 있다. 요청 하나는 분 단위로 끝나므로 넉넉하게 잡는다.
IDEMPOTENCY_LEASE_SECONDS = 300
# 같은 키의 앞 요청을 기다리는 상한. 넘으면 409로 돌려보내 클라이언트가 같은 키로 다시 묻게 한다.
IDEMPOTENCY_WAIT_SECONDS = 30
IDEMPOTENCY_BUSY_MESSAGE = "the same key is still being processed; retry with the same key"


@dataclass(frozen=True)
class Person:
    """요청한 사람: subject는 늘 operator, token_kind는 human(콘솔·CLI)"""

    subject: str
    token_kind: str = "human"


def error_response(exc: ControlPlaneError, request_id: str) -> JSONResponse:
    """오류 본문({detail, message, details, request_id})과 그 코드의 HTTP 상태"""
    return JSONResponse({"detail": exc.code, "message": exc.message, "details": exc.details, "request_id": request_id},
                        status_code=http_status(exc.reason), headers={"Cache-Control": "no-store"})


def register(app) -> None:
    """제어면 오류 처리기를 앱에 단다"""

    @app.exception_handler(ControlPlaneError)
    async def _control_error(request: Request, exc: ControlPlaneError):
        return error_response(exc, request.headers.get("x-request-id", ""))


def operator(request: Request) -> Person:
    """
    사람이 부르는 모든 경로의 수행자(로그인이 없다 — 요청 머리글·본문으로 수행자를 바꿀 수 없다)

    1. 수행자는 늘 operator(token_kind human — 콘솔·CLI)
    2. 활동 기록이 켜진 앱(main.py)이면 바꾸는 요청의 시작 행을 route가 돌기 전에 남긴다

    Returns:
        Person: 수행자 operator
    """
    who = Person(subject=LOCAL_ACTOR)
    activity = getattr(request.app.state, "activity", None)
    if activity is not None:
        activity.begin(request, who)
    else:
        identify(request, who)
    return who


def store(request: Request):
    """앱의 ControlStore"""
    return store_for(request.app)


def control_core(request: Request):
    """앱의 제어면 공통 바탕"""
    return service_for(request.app)


def idempotent(request: Request, who: Person, body, run, *, connection=None):
    """
    Idempotency-Key 처리. 키가 없으면 VALIDATION_FAILED

    Args:
        request: 요청(Idempotency-Key 헤더)
        who: 요청한 사람
        body: 요청 본문(해시 대상)
        run: 처음 요청이면 부를 함수 -> 응답 dict
        connection: 주어진 경우 작업·IK 응답 저장도 호출자가 소유한 같은 트랜잭션에서 수행(run은 이 접속만 쓴다)

    Returns:
        dict: 응답(같은 키·같은 본문이면 저장한 응답)
    """
    key = request.headers.get("idempotency-key", "").strip()
    if not key or len(key) > 200:
        raise ControlPlaneError("VALIDATION_FAILED", "Idempotency-Key header is required")
    digest = plan_hash({"path": request.url.path, "body": body})
    st = store(request)
    identity = {"key": key, "actor": who.subject}
    if connection is not None:  # run이 이 접속만 쓰니 잠금을 쥔 채 돌아도 풀 접속을 더 쓰지 않는다
        st.lock_record(connection, f"idempotency:{who.subject}:{key}")
        saved = _claim(st, connection, identity, digest)
        if saved is _BUSY:  # 이 트랜잭션이 잠금을 쥐고 있어 기다릴 수 없다
            raise ControlPlaneError("IDEMPOTENCY_KEY_REUSED", IDEMPOTENCY_BUSY_MESSAGE)
        if saved is not _CLAIMED:
            return saved
        out = run()
        _save(st, connection, identity, digest, out)
        return out
    saved = _waited(st, identity, digest)
    if saved is not _CLAIMED:
        return saved
    # 접속을 쥐지 않고 run을 돈다: 잠금을 쥔 채 돌면 요청마다 접속을 두 개 써서, 동시 요청이 풀을 채우면 모두 서로를 기다린다
    try:
        out = run()
    except BaseException:
        with st.tx() as conn:  # 실패하면 표시를 지워 같은 키로 다시 시도할 수 있게 한다
            st.delete_where(conn, "idempotency_keys", {**identity, "status_code": None})
        raise
    with st.tx() as conn:
        _save(st, conn, identity, digest, out)
    return out


_CLAIMED, _BUSY = object(), object()


def _claim(st, conn, identity: dict, digest: str):
    """
    키 하나를 처음 요청으로 차지한다(advisory 잠금 안에서 부른다)

    Returns:
        _CLAIMED(이 요청이 돈다), _BUSY(앞 요청이 도는 중), 또는 저장된 응답
    """
    row = st.get(conn, "idempotency_keys", **identity)
    now = dt.datetime.now(dt.UTC)
    if row is None:
        st.insert(conn, "idempotency_keys", **identity, request_hash=digest, response=None, status_code=None,
                  created_at=now)
        return _CLAIMED
    if row["request_hash"] != digest:
        raise ControlPlaneError("IDEMPOTENCY_KEY_REUSED")
    if row["status_code"] is not None:
        return row["response"]
    if row["created_at"] < now - dt.timedelta(seconds=IDEMPOTENCY_LEASE_SECONDS):
        st.update_where(conn, "idempotency_keys", identity, created_at=now)
        return _CLAIMED
    return _BUSY


def _claim_once(st, identity: dict, digest: str):
    """짧은 트랜잭션 하나로 _claim. 잠금은 커밋과 함께 풀린다"""
    with st.tx() as conn:
        st.lock_record(conn, f"idempotency:{identity['actor']}:{identity['key']}")
        return _claim(st, conn, identity, digest)


def _waited(st, identity: dict, digest: str):
    """차지하거나 저장 응답을 받을 때까지 접속 없이 기다린다. 앞 요청이 실패했으면 이 요청이 차지한다"""
    until = time.monotonic() + IDEMPOTENCY_WAIT_SECONDS
    while (saved := _claim_once(st, identity, digest)) is _BUSY:
        if time.monotonic() >= until:
            raise ControlPlaneError("IDEMPOTENCY_KEY_REUSED", IDEMPOTENCY_BUSY_MESSAGE)
        time.sleep(0.05)
    return saved


def _save(st, conn, identity: dict, digest: str, out) -> None:
    st.upsert(conn, "idempotency_keys", ("key", "actor"), **identity, request_hash=digest,
              response=jsonable(out), status_code=200)


def jsonable(value):
    """응답을 JSON에 넣을 수 있는 모양으로(UUID·시각은 문자열)"""
    from fastapi.encoders import jsonable_encoder
    return jsonable_encoder(value)
