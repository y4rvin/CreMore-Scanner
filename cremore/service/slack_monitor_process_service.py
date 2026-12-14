"""
Slack 수신 프로세스 준비와 수신 실행기 수명 (cremore.main_slack_monitor가 부른다)

1. 수신기 안전 설정(관리자 토큰 없음, TLS 쌍)과 collector 스키마 시작 절차를 적용한다(prepare)
2. DB 저장소·감사 키를 붙인다(prepare)
3. 수신 실행기를 백그라운드 스레드로 띄우고 받을 준비가 될 때까지 기다린다(start_runtime, wait_ready)
4. 종료할 때 실행기를 멈추고 스레드가 끝나기를 기다린다(stop_runtime)

HTTP 앱 생성·라우터 등록·서버 실행은 진입점이 한다. 여기서는 웹 프레임워크를 쓰지 않는다.
"""

import threading

from cremore.config import SLACK_DLP_RECEIVER_START_SECONDS, SLACK_DLP_SHUTDOWN_WAIT_SECONDS
from cremore.engine.store.repository import Repository
from cremore.service import audit_integrity_service
from cremore.service.schema_upgrade_service import ensure
from cremore.service.slack_monitor_runtime_service import SlackMonitorRuntime
from cremore.utils.database import Database


def prepare(settings):
    """
    DB·감사 초기화 (진입점에 있던 순서 그대로)

    Args:
        settings: API와 같은 DB·봉인·지문 설정을 가진 설치 설정

    Returns:
        Repository: collector 권한으로 준비한 저장소

    Raises:
        RuntimeError: 아직 지원하지 않는 격리 배포 구성
    """
    # 1. 안전 설정과 스키마 시작 절차
    if settings.isolated_deployment:
        raise RuntimeError("SLACK_DLP_ISOLATED_NOT_CONFIGURED")
    settings.validate_safety("slack-events")
    engine = Database.engine(settings.sqlalchemy_url)
    ensure(settings, engine, runtime_role="collector")  # 버전이 낮으면 기동하지 않는다(HTTP 표면 없음)
    # 2. 저장소와 감사 키
    repo = Repository(engine)
    audit_integrity_service.attach(repo, settings)
    return repo


def runtime_for(repo, settings) -> SlackMonitorRuntime:
    """
    설치당 하나인 수신 실행기

    Args:
        repo: prepare가 준비한 저장소
        settings: 설치 설정

    Returns:
        SlackMonitorRuntime: 아직 시작하지 않은 실행기
    """
    return SlackMonitorRuntime(repo, settings)


def start_runtime(runtime) -> threading.Thread:
    """
    수신 실행기를 데몬 스레드로 시작

    Args:
        runtime: 수신 실행기

    Returns:
        threading.Thread: 실행기를 돌리는 스레드 (stop_runtime에 넘긴다)
    """
    thread = threading.Thread(target=runtime.run, name="slack-http-runtime", daemon=True)
    thread.start()
    return thread


def wait_ready(runtime) -> None:
    """
    수신 실행기가 받을 준비가 될 때까지 기다림 (블로킹, 최대 SLACK_DLP_RECEIVER_START_SECONDS)

    Args:
        runtime: 시작한 수신 실행기

    Raises:
        RuntimeError: 그 시간 안에 시작하지 못했거나 시작 오류가 났거나 받지 않는 상태일 때
    """
    started = runtime.started.wait(SLACK_DLP_RECEIVER_START_SECONDS)
    if not started or runtime.startup_error or not runtime.accepting:
        raise RuntimeError("SLACK_EVENTS_RECEIVER_UNAVAILABLE")


def stop_runtime(runtime, thread: threading.Thread) -> None:
    """
    수신 실행기를 멈추고 스레드가 끝나기를 기다림 (블로킹, 최대 SLACK_DLP_SHUTDOWN_WAIT_SECONDS)

    Args:
        runtime: 수신 실행기
        thread: start_runtime이 돌려준 스레드
    """
    runtime.stop.set()
    thread.join(SLACK_DLP_SHUTDOWN_WAIT_SECONDS)


def healthy(runtime) -> bool:
    """
    수신기가 지금 이벤트를 받는지 (health 체크)

    Args:
        runtime: 수신 실행기

    Returns:
        bool: 받는 중이고 멈추는 중이 아니면 True
    """
    return runtime.accepting and not runtime.stop.is_set()
