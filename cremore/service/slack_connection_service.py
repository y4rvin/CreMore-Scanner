"""Slack 연결·채널 선택 흐름.

1. controller 입력을 기존 연결 엔진에 전달한다.
2. 엔진 오류를 기존 서비스 코드로 매핑하며 비밀·SaaS·클라우드 응답을 노출하지 않는다.
"""

from cremore.engine.governance import contact_setting_store as contact
from cremore.engine.slack import slack_connection_engine as connection
from cremore.service.service_error import ServiceError


def view(repo, settings=None):
    """기존 Slack 연결 공개 정보를 반환한다.

    Args:
        repo: 설치 저장소.

    Returns:
        dict: 비밀 없는 기존 공개 응답.
    """
    return connection.view(repo, settings)


def status(repo):
    """공통 대시보드에 저장된 Slack 연결·감시 관측만 공개한다. 토큰을 열거나 Slack을 호출하지 않는다.

    Args:
        repo: 설치 저장소.

    Returns:
        dict: 연결 공개 정보에 감시 설정·실행 관측을 더한 대시보드용 모양.
    """
    from cremore.engine.slack import monitor_setting_engine as monitor
    from cremore.engine.slack.presentation_engine import connection_view

    return connection_view(connection.view(repo), monitor.config(repo), monitor.runtime_value(repo))


def _run(operation, repo, settings, body, actor=None, *, http_client_factory=None):
    """연결 작업의 기존 오류 코드를 서비스 경계로 전달한다.

    Args:
        operation: 실행할 연결 엔진 함수.
        repo: 설치 저장소.
        settings: 설치 설정.
        body: 기존 요청 본문.
        actor: 저장 작업의 감사 변경자.
        http_client_factory: 합성 시험용 클라이언트 생성기.

    Returns:
        dict: 엔진 응답. 실패를 빈 성공 응답으로 바꾸지 않는다.
    """
    try:
        args = (repo, settings, body, actor) if actor is not None else (repo, settings, body)
        return operation(*args, http_client_factory=http_client_factory)
    except contact.ContactError as exc:
        raise ServiceError(exc.reason, exc.code) from None


def verify(repo, settings, body, **kwargs):
    """봇 인증을 확인하되 저장하지 않는다.

    Args:
        repo: 설치 저장소.
        settings: 설치 설정.
        body: 기존 토큰 입력.
        **kwargs: 합성 시험용 클라이언트 생성기.

    Returns:
        dict: 기존 봇 신원 응답.
    """
    return _run(connection.verify, repo, settings, body, **kwargs)


def channels(repo, settings, body, **kwargs):
    """이력 없이 채널 메타데이터 한 페이지를 조회한다.

    Args:
        repo: 설치 저장소.
        settings: 설치 설정.
        body: 기존 토큰·커서 입력.
        **kwargs: 합성 시험용 클라이언트 생성기.

    Returns:
        dict: 기존 채널·커서 응답.
    """
    return _run(connection.channels, repo, settings, body, **kwargs)


def connect(repo, settings, body, actor, **kwargs):
    """봇 연결과 알림 목적지를 기존 트랜잭션으로 저장한다.

    Args:
        repo: 설치 저장소.
        settings: 설치 설정.
        body: 기존 토큰·채널·참여 허용 입력.
        actor: 감사 기록 변경자.
        **kwargs: 합성 시험용 클라이언트 생성기.

    Returns:
        dict: 저장 후 기존 연결 응답.
    """
    return _run(connection.connect, repo, settings, body, actor, **kwargs)


def health(repo, settings, body, **kwargs):
    from cremore.engine.slack import installation_management_engine

    return _run(installation_management_engine.health, repo, settings, body, **kwargs)


def uninstall(repo, settings, body, actor, **kwargs):
    from cremore.engine.slack import installation_management_engine

    return _run(installation_management_engine.uninstall, repo, settings, body, actor, **kwargs)


def join_channels(repo, settings, body, actor, **kwargs):
    from cremore.engine.slack import channel_membership_engine

    return _run(channel_membership_engine.join, repo, settings, body, actor, **kwargs)
