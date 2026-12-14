"""
API 서버 진입점 (cremore-api)

1. 앱 단위 의존성 조립(app_context_service)
2. FastAPI 앱 생성: 출처 검사(Host·다른 출처·본문 형식), 요청 크기 제한, 활동 기록, 요청 ID, 공통 오류 응답
3. health 체크와 리소스별 router 등록
4. config 값으로 서버 실행
"""

from __future__ import annotations

import logging
import time

from fastapi import FastAPI
from sqlalchemy.exc import SQLAlchemyError
from starlette.concurrency import run_in_threadpool

from cremore.config import (
    API_DEFAULT_PORT,
    APP_NAME,
    APP_VERSION,
    MAX_INPUT_BYTES,
    Settings,
    get_settings,
    server_options,
)
from cremore.controller import (
    alert_controller,
    audit_controller,
    aws_account_controller,
    aws_credential_inventory_controller,
    aws_identity_center_controller,
    aws_onboarding_controller,
    aws_organization_controller,
    aws_request_controller,
    aws_scanner_identity_controller,
    change_hook_controller,
    connection_controller,
    contact_delivery_controller,
    control_dependency,
    coverage_controller,
    credential_controller,
    credential_record_controller,
    detection_engine_controller,
    exposure_surface_controller,
    fallback_controller,
    finding_controller,
    finding_stats_controller,
    github_manifest_controller,
    integration_setup_controller,
    inventory_manifest_controller,
    local_credential_controller,
    metadata_coverage_controller,
    notion_hook_controller,
    onboarding_session_controller,
    operations_controller,
    provider_connection_controller,
    reauth_controller,
    rule_controller,
    scan_controller,
    scan_job_controller,
    scan_run_controller,
    scan_scope_controller,
    scan_trigger_controller,
    search_controller,
    selection_draft_controller,
    session_controller,
    siem_controller,
    slack_controller,
    source_connection_controller,
    source_scan_job_controller,
    verification_setting_controller,
)
from cremore.controller.activity_audit_middleware import ActivityAudit, ActivityMiddleware
from cremore.controller.collector_pre_auth_middleware import CollectorPreAuth
from cremore.controller.local_access_middleware import LocalAccessGuard
from cremore.controller.response_helper import (
    BoundedRequestBody,
    RequestIdMiddleware,
    register_http_handlers,
)
from cremore.service import (
    app_context_service,
    credential_record_service,
    schema_upgrade_service,
)
from cremore.service.control_errors import ControlPlaneError
from cremore.utils.logger import configure_logging

logger = logging.getLogger(__name__)

# FastAPI는 등록한 순서대로 경로를 맞춘다. 고정 경로가 먼저 등록된 {변수} 경로 뒤에 오면 그 경로에 닿지 못하므로
# 이 순서를 바꾸지 않는다. 없는 경로의 404(fallback)는 맨 마지막이다.
ROUTERS = (
    finding_controller.router,
    finding_stats_controller.router,
    finding_controller.get_finding_router,
    scan_controller.router,
    scan_job_controller.router,
    scan_run_controller.router,
    scan_scope_controller.router,
    selection_draft_controller.router,
    scan_run_controller.create_scan_run_router,
    connection_controller.router,
    source_connection_controller.router,
    source_scan_job_controller.router,
    source_connection_controller.check_connection_credential_router,
    source_scan_job_controller.cancel_source_scan_router,
    connection_controller.connections_page_router,
    scan_scope_controller.scope_profiles_router,
    selection_draft_controller.create_selection_draft_router,
    coverage_controller.change_router,
    aws_credential_inventory_controller.router,
    coverage_controller.collector_config_router,
    metadata_coverage_controller.router,
    session_controller.router,
    aws_account_controller.router,
    aws_request_controller.router,
    aws_account_controller.aws_accounts_router,
    aws_scanner_identity_controller.router,
    aws_scanner_identity_controller.approve_aws_scanner_identity_router,
    aws_account_controller.aws_onboarding_router,
    aws_onboarding_controller.router,
    aws_account_controller.aws_account_onboarding_router,
    detection_engine_controller.router,
    operations_controller.router,
    audit_controller.router,
    contact_delivery_controller.router,
    contact_delivery_controller.test_contact_delivery_router,
    verification_setting_controller.router,
    local_credential_controller.router,
    verification_setting_controller.get_cross_host_router,
    inventory_manifest_controller.router,
    scan_trigger_controller.router,
    aws_identity_center_controller.router,
    aws_organization_controller.router,
    slack_controller.router,
    search_controller.router,
    credential_controller.credentials_router,
    exposure_surface_controller.router,
    credential_controller.credential_usage_router,
    finding_controller.context_router,
    finding_controller.rescan_profiles_router,
    notion_hook_controller.router,
    change_hook_controller.router,
    rule_controller.router,
    siem_controller.router,
    finding_controller.forward_finding_router,
    siem_controller.siem_event_deliveries_router,
    onboarding_session_controller.router,
    github_manifest_controller.router,
    integration_setup_controller.router,
    provider_connection_controller.router,
    provider_connection_controller.github_enterprise_status_router,
    credential_record_controller.router,
    scan_controller.text_check_router,
    finding_controller.annotations_router,
    contact_delivery_controller.contact_delivery_router,
    finding_controller.send_contact_router,
    alert_controller.router,
    reauth_controller.router,
    fallback_controller.router,
)


# 콘솔 Slack 화면이 1분마다 보내는 연결 점검.
# 자격증명 목록을 바꾸지 않고(점검은 망가진 설치의 발송·감시만 멈춘다) 바뀐 것도 목록 캐시 시간 안에 반영된다. 이 요청에도 캐시를
# 버리면 콘솔의 주기 조회가 매번 자격증명 목록 전체를 다시 계산한다
POLLING_ROUTES = frozenset({"/api/v1/settings/slack/health"})


class DropCachedLists:
    """변경 요청(GET·HEAD·OPTIONS 밖의 /api/ 요청)이 끝나면 자격증명 목록 캐시를 버린다: 방금 바꾼 것이 바로 보인다.
    콘솔의 주기 요청(POLLING_ROUTES)은 버리지 않는다"""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        try:
            await self.app(scope, receive, send)
        finally:
            if (scope["type"] == "http" and scope.get("method") not in ("GET", "HEAD", "OPTIONS")
                    and scope.get("path", "").startswith("/api/")
                    and getattr(scope.get("route"), "path", None) not in POLLING_ROUTES):
                credential_record_service.invalidate()


# 스키마 503: 막힌 동안 schema_revision을 다시 읽는 간격과 503을 거치지 않는 설치 진단 경로
SCHEMA_RECHECK_SECONDS = 10
SCHEMA_GATE_OPEN_PATH = "/api/v1/operations/setup"


def _schema_blocked(state, repo) -> bool:
    """
    db-upgrade가 남았는지. 막혀 있으면 10초에 한 번 다시 읽어 db-upgrade 뒤 재기동 없이 풀린다(풀린 뒤에는 읽지 않는다)

    Args:
        state: app.state(schema_upgrade_required·schema_checked_at)
        repo: 저장소
    """
    if state.schema_upgrade_required and time.monotonic() - state.schema_checked_at >= SCHEMA_RECHECK_SECONDS:
        state.schema_checked_at = time.monotonic()
        try:
            state.schema_upgrade_required = schema_upgrade_service.upgrade_required(repo)
        except SQLAlchemyError as exc:  # DB를 못 읽으면 막힌 채로 두고 다음 간격에 다시 본다
            logger.warning("schema revision recheck failed: %s", type(exc).__name__)
    return state.schema_upgrade_required


class SchemaUpgradeGate:
    """schema_revision이 낮은 동안 /api/*에 503 SCHEMA_UPGRADE_REQUIRED. 설치 진단 경로만 통과한다(콘솔 카드가 명령을 보인다)"""

    def __init__(self, app, state, repo):
        self.app, self.state, self.repo = app, state, repo

    async def __call__(self, scope, receive, send):
        path = scope.get("path", "") if scope["type"] == "http" else ""
        if (self.state.schema_upgrade_required and path.startswith("/api/") and path != SCHEMA_GATE_OPEN_PATH
                and await run_in_threadpool(_schema_blocked, self.state, self.repo)):
            request_id = dict(scope.get("headers") or ()).get(b"x-request-id", b"").decode("latin-1")
            error = ControlPlaneError("SCHEMA_UPGRADE_REQUIRED", "Run python -m cremore.main_admin db-upgrade.")
            await control_dependency.error_response(error, request_id)(scope, receive, send)
            return
        await self.app(scope, receive, send)


def create_app(repo, settings: Settings | None = None, **integrations) -> FastAPI:
    """
    API 앱 생성

    Args:
        repo: 저장소
        settings: 설정 (없으면 환경변수에서 읽는다)
        **integrations: SaaS·클라우드 연동 생성기 (app_context_service.build의 키워드 인자)

    Returns:
        FastAPI: router를 모두 등록한 앱
    """
    # 1. 앱 단위 의존성 조립(설정 점검 포함)
    settings = settings or get_settings()
    context = app_context_service.build(repo, settings, **integrations)

    # 2. 앱 생성
    # 문서 화면(/docs·/redoc)은 바깥 CDN에서 스크립트를 읽으므로 끈다. 계약 /openapi.json은 그대로 연다
    app = FastAPI(title=APP_NAME, version=APP_VERSION, docs_url=None, redoc_url=None)
    app.add_middleware(BoundedRequestBody, max_input_bytes=MAX_INPUT_BYTES)
    app.add_middleware(CollectorPreAuth, repo=repo)
    app.state.context = context
    app.add_middleware(DropCachedLists)
    # 다른 출처의 바꾸는 요청·JSON이 아닌 본문 거절: 활동 기록 안쪽(거절이 DENIED 행으로 남는다)
    app.add_middleware(LocalAccessGuard, settings=settings, host=False)
    # 활동 기록: 수행자 의존성(control_dependency.operator)이 시작 행을, 미들웨어가 결과 행을 남긴다
    app.state.activity = ActivityAudit(repo, settings.cremore_trusted_proxy_hops)
    app.add_middleware(ActivityMiddleware, audit=app.state.activity)
    # 활동 기록보다 바깥: 모든 요청이 503이라 콘솔이 업그레이드 게이트를 그린다
    app.state.schema_upgrade_required = schema_upgrade_service.upgrade_required(repo)
    app.state.schema_checked_at = time.monotonic()
    app.add_middleware(SchemaUpgradeGate, state=app.state, repo=repo)
    # 활동 기록 미들웨어의 로그에도 요청 ID가 붙는다
    app.add_middleware(RequestIdMiddleware)
    # 맨 바깥: 받지 않는 Host 이름은 활동 기록·DB보다 먼저 421로 거절하고, 모든 응답에 보안 머리글을 붙인다
    app.add_middleware(LocalAccessGuard, settings=settings, host=True)
    register_http_handlers(app)
    control_dependency.register(app)

    # 3. health 체크와 router 등록
    @app.get("/healthz")
    def healthz() -> dict:
        """
        API 프로세스가 살아 있는지와 앱 판. db-upgrade가 남았어도 200이다(재시작 반복에 빠지지 않게)

        Returns:
            dict: {"status": "ok", "version": 앱 판}, 업그레이드가 남았으면 "schema": "upgrade_required"도
        """
        blocked = _schema_blocked(app.state, repo)
        return {"status": "ok", "version": app.version, **({"schema": "upgrade_required"} if blocked else {})}

    for router in ROUTERS:
        app.include_router(router)
    return app


def build_app(settings, repo) -> FastAPI:
    """
    이 설치 설정이 허용하는 SaaS·클라우드 연동으로 API 앱 생성

    DB·서버 없이도 조립을 확인할 수 있게 run과 나눈다.

    Args:
        settings: 설정
        repo: 저장소

    Returns:
        FastAPI: 앱
    """
    return create_app(repo, settings, **app_context_service.integrations(settings, repo))


def run() -> None:
    """API_BIND 주소(내부 PKI 인증서가 있으면 HTTPS)로 API 서버를 띄운다"""
    import uvicorn

    configure_logging()
    settings = get_settings()
    app = build_app(settings, app_context_service.prepare(settings))
    from cremore.service import control_scheduler_service

    control_scheduler_service.start(app)  # 리더 하나만 tick을 돌린다
    # 4. config 값으로 서버 실행
    options = server_options(settings.api_bind, API_DEFAULT_PORT, settings)
    if "ssl_certfile" in options:
        logger.info("serving HTTPS with %s", settings.api_tls_cert_file)
    # OAuth callbacks carry one-time codes in the URL. Uvicorn's default access log records the full query,
    # so keep it disabled. Structured audit events record decisions safely.
    options["access_log"] = False
    uvicorn.run(app, **options)


if __name__ == "__main__":
    run()
