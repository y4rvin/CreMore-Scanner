"""
Slack HTTP Events API 실시간 수신 진입점 (cremore-slack-monitor)

1. 로그·설정을 읽고 DB·감사를 준비한다(slack_monitor_process_service.prepare)
2. FastAPI 앱 생성: 요청 크기 제한, 요청 ID, 수신 실행기의 시작·정지(lifespan)
3. health 체크와 Slack 이벤트 router 등록
4. config 값으로 서버 실행 (공개 HTTPS는 앞단 프록시에서 끝낸다)

중앙 API와 다른 collector 권한으로 돌아 API에 새 DB 쓰기 권한을 주지 않는다. 다른 SaaS·클라우드 Worker·예약 스캔은 시작하지 않는다.
"""

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse

from cremore.config import (
    SLACK_DLP_HTTP_MAX_BYTES,
    SLACK_EVENTS_DEFAULT_PORT,
    get_settings,
    server_options,
)
from cremore.controller import slack_event_controller
from cremore.controller.response_helper import BoundedRequestBody, RequestIdMiddleware
from cremore.service import slack_monitor_process_service as monitor
from cremore.utils.logger import configure_logging


def create_app(repo, settings, *, runtime=None) -> FastAPI:
    """
    Slack 이벤트 수신 앱 생성

    Args:
        repo: prepare가 준비한 저장소
        settings: 설치 설정
        runtime: 수신 실행기 (없으면 새로 만든다)

    Returns:
        FastAPI: router를 등록한 앱 (OpenAPI 문서는 끈다)
    """
    runtime = runtime or monitor.runtime_for(repo, settings)

    @asynccontextmanager
    async def lifespan(_app):
        # 시작에 실패해도 실행기를 멈추고 스레드를 기다린 뒤 끝낸다
        thread = monitor.start_runtime(runtime)
        try:
            await run_in_threadpool(monitor.wait_ready, runtime)
            yield
        finally:
            await run_in_threadpool(monitor.stop_runtime, runtime, thread)

    # 2. 앱 생성
    app = FastAPI(title="CreMore Slack Events", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.slack_runtime = runtime
    app.add_middleware(BoundedRequestBody, max_input_bytes=SLACK_DLP_HTTP_MAX_BYTES)
    app.add_middleware(RequestIdMiddleware)
    # 3. Slack 이벤트 router와 health 체크
    app.include_router(slack_event_controller.router)

    @app.get("/healthz")
    def healthz():
        """수신기가 이벤트를 받는지 (받지 않으면 503)"""
        healthy = monitor.healthy(runtime)
        return JSONResponse({"status": "ok" if healthy else "unavailable"}, status_code=200 if healthy else 503)

    return app


def run() -> None:
    """설치당 하나의 HTTP 수신기를 SLACK_EVENTS_BIND 주소(내부 PKI 인증서가 있으면 HTTPS)로 띄운다"""
    import uvicorn

    # 1. 로그·설정과 DB·감사 준비
    configure_logging()
    settings = get_settings("slack-events")
    app = create_app(monitor.prepare(settings), settings)
    # 4. config 값으로 서버 실행
    uvicorn.run(app, **server_options(settings.slack_events_bind, SLACK_EVENTS_DEFAULT_PORT, settings))


if __name__ == "__main__":
    run()
