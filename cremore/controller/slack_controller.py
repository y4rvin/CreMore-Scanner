"""
Slack 연결·실시간 감시 controller

1. 모든 route는 Cache-Control: no-store로 답한다 (토큰이 오가는 응답이라 캐시하지 않는다)
2. 요청 본문은 여기서 해석하지 않고 service에 넘겨, service의 응답을 그대로 돌려준다
"""

from typing import Annotated

from fastapi import APIRouter, Depends, Query, Response

from cremore.controller.control_dependency import Person, operator
from cremore.controller.dependency import app_context
from cremore.service import (
    slack_connection_service,
    slack_monitor_service,
    slack_oauth_service,
    slack_public_protection_service,
)

router = APIRouter()


@router.get("/api/v1/settings/slack/oauth")
def slack_oauth_status(response: Response, _who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """공식 봇 설치 준비 상태. 서버 앱 비밀은 반환하지 않는다."""
    response.headers["Cache-Control"] = "no-store"
    return slack_oauth_service.status(ctx.repo, ctx.settings)


@router.get("/api/v1/settings/slack/app")
def slack_app_credentials(response: Response, _who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """콘솔에서 넣은 Slack 앱 자격(공개 값과 비밀이 있는지만)"""
    response.headers["Cache-Control"] = "no-store"
    return slack_oauth_service.app_credentials(ctx.repo)


@router.put("/api/v1/settings/slack/app")
def save_slack_app_credentials(body: dict, response: Response, who: Person = Depends(operator),
                               ctx=Depends(app_context)) -> dict:
    """
    Slack 앱 자격을 넣는다(Client ID·App ID·Client Secret·Signing Secret·Socket Mode 토큰, 빈 비밀 칸은 그대로)

    Args:
        body: 넣을 값
        response: 캐시 머리글
        who: 수행자 (늘 operator)
        ctx: AppContext

    Returns:
        dict: 공개 모양
    """
    response.headers["Cache-Control"] = "no-store"
    return slack_oauth_service.save_app_credentials(ctx.repo, ctx.settings, body, who.subject)


@router.get("/api/v1/settings/slack/manifest")
def slack_app_manifest(response: Response, name: str = "", features: Annotated[list[str] | None, Query()] = None,
                       socket_mode: bool = False, _who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    회사가 Slack 앱을 만들 때 붙여 넣을 매니페스트(고른 이름·기능의 scope·이벤트, 비밀 없음)

    Args:
        name: 앱 이름(35자까지)
        features: 고른 기능(반복 — alerts·exposure·people)
        socket_mode: Socket Mode로 받을지
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext

    Returns:
        dict: Slack 앱 매니페스트
    """
    response.headers["Cache-Control"] = "no-store"
    return slack_oauth_service.app_manifest(ctx.settings, name, features or [], socket_mode)


@router.post("/api/v1/settings/slack/oauth/start")
def start_slack_oauth(body: dict, response: Response, who: Person = Depends(operator),
                      ctx=Depends(app_context)) -> dict:
    """이 브라우저에 묶인 Slack 앱 설치를 시작한다."""
    response.headers["Cache-Control"] = "no-store"
    return slack_oauth_service.start(ctx.repo, ctx.settings, body, who.subject)


@router.post("/api/v1/settings/slack/oauth/complete")
def complete_slack_oauth(body: dict, response: Response, who: Person = Depends(operator),
                         ctx=Depends(app_context)) -> dict:
    """돌아온 code를 서버에서 교환한다. callback도 admin 인증과 브라우저 키가 필요하다."""
    response.headers["Cache-Control"] = "no-store"
    return slack_oauth_service.complete(ctx.repo, ctx.settings, body, who.subject)


"""
Slack 봇 연결 메타데이터
/api/v1/settings/slack/connection
"""
@router.get("/api/v1/settings/slack/connection")
def get_slack_connection(response: Response, _who: Person = Depends(operator),
                         ctx=Depends(app_context)) -> dict:
    """
    마지막 검증 정보와 선택한 알림 채널. 토큰은 반환하지 않는다.

    Args:
        response: 응답 (Cache-Control: no-store 헤더를 단다)
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 마지막 검증 정보와 선택한 알림 채널 (토큰은 없다)
    """
    response.headers["Cache-Control"] = "no-store"
    return slack_connection_service.view(ctx.repo, ctx.settings)


@router.post("/api/v1/settings/slack/health")
def check_slack_health(body: dict, response: Response, _who: Person = Depends(operator),
                       ctx=Depends(app_context)) -> dict:
    """실제 인증을 확인하고 무효한 설치의 발송·감시를 중단한다."""
    response.headers["Cache-Control"] = "no-store"
    return slack_connection_service.health(ctx.repo, ctx.settings, body)


@router.post("/api/v1/settings/slack/uninstall")
def uninstall_slack(body: dict, response: Response, who: Person = Depends(operator),
                    ctx=Depends(app_context)) -> dict:
    """명시적으로 확인한 현재 워크스페이스의 봇만 제거한다."""
    response.headers["Cache-Control"] = "no-store"
    return slack_connection_service.uninstall(ctx.repo, ctx.settings, body, who.subject)


@router.post("/api/v1/settings/slack/channels/join")
def join_slack_channels(body: dict, response: Response, who: Person = Depends(operator),
                        ctx=Depends(app_context)) -> dict:
    """공개 채널의 명시적 참여 요청. 감시 ON과는 별도 작업이다."""
    response.headers["Cache-Control"] = "no-store"
    return slack_connection_service.join_channels(ctx.repo, ctx.settings, body, who.subject)


@router.post("/api/v1/settings/slack/monitor/auto-connect")
def start_slack_public_protection(body: dict, response: Response, who: Person = Depends(operator),
                                  ctx=Depends(app_context)) -> dict:
    """현재 워크스페이스의 공개 채널 참여·DLP 활성화를 대시보드에서 요청한다."""
    response.headers["Cache-Control"] = "no-store"
    return slack_public_protection_service.start(ctx.repo, body, who.subject)


"""
Slack 봇 인증 검증
/api/v1/settings/slack/verify
"""
@router.post("/api/v1/settings/slack/verify")
def verify_slack_connection(body: dict, response: Response, _who: Person = Depends(operator),
                            ctx=Depends(app_context)) -> dict:
    """
    봇 토큰으로 Slack 인증을 확인한다. 토큰은 저장하지 않는다.

    Args:
        body: 확인할 봇 토큰
        response: 응답 (Cache-Control: no-store 헤더를 단다)
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 봇 신원과 권한
    """
    response.headers["Cache-Control"] = "no-store"
    return slack_connection_service.verify(ctx.repo, ctx.settings, body)


"""
Slack 채널 메타데이터 목록
/api/v1/settings/slack/channels
"""
@router.post("/api/v1/settings/slack/channels")
def list_slack_channels(body: dict, response: Response, _who: Person = Depends(operator),
                        ctx=Depends(app_context)) -> dict:
    """
    채널 메타데이터 한 쪽을 조회한다. 토큰은 URL이 아니라 본문으로 받는다.

    Args:
        body: 봇 토큰과 다음 쪽 커서
        response: 응답 (Cache-Control: no-store 헤더를 단다)
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 채널 목록, 다음 쪽 커서, 봇 신원
    """
    response.headers["Cache-Control"] = "no-store"
    return slack_connection_service.channels(ctx.repo, ctx.settings, body)


"""
Slack 봇 연결과 알림 목적지 저장
/api/v1/settings/slack/connection
"""
@router.put("/api/v1/settings/slack/connection", operation_id="connect_slack")
def connect_slack(body: dict, response: Response, who: Person = Depends(operator),
                   ctx=Depends(app_context)) -> dict:
    """
    봇 연결과 알림 채널을 한 번에 저장한다.

    Args:
        body: 봇 토큰, 알림 채널, 채널 참여 허용
        response: 응답 (Cache-Control: no-store 헤더를 단다)
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 저장한 뒤의 연결 공개 응답
    """
    response.headers["Cache-Control"] = "no-store"
    return slack_connection_service.connect(ctx.repo, ctx.settings, body, who.subject)


"""
Slack 실시간 감시 설정·결과
/api/v1/settings/slack/monitor
"""
@router.get("/api/v1/settings/slack/monitor")
def get_slack_monitor(response: Response, _who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    실시간 감시 설정과 실행 상태, 최근 정제 결과를 조회한다.

    Args:
        response: 응답 (Cache-Control: no-store 헤더를 단다)
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 감시 설정·실행 상태·최근 결과 (비밀은 없다)
    """
    response.headers["Cache-Control"] = "no-store"
    return slack_monitor_service.view(ctx.repo, ctx.settings)


"""
Slack 실시간 감시 ON/OFF·범위 저장
/api/v1/settings/slack/monitor
"""
@router.put("/api/v1/settings/slack/monitor")
def put_slack_monitor(body: dict, response: Response, who: Person = Depends(operator),
                      ctx=Depends(app_context)) -> dict:
    """
    실시간 감시 켜기·끄기와 범위를 저장한다. 판 충돌 검사와 긴급 끄기는 service가 맡는다.

    Args:
        body: 감시 설정 (enabled·warnings_enabled·channel_ids 중 바꿀 것과 읽었던 판 expected_version)
        response: 응답 (Cache-Control: no-store 헤더를 단다)
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 저장한 뒤의 감시 공개 응답
    """
    response.headers["Cache-Control"] = "no-store"
    return slack_monitor_service.save(ctx.repo, ctx.settings, body, who.subject)
