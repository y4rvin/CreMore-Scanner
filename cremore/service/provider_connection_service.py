"""
SaaS·클라우드 연결 API 흐름: 연결 화면의 요청 하나를 마법사·GitHub App·엔터프라이즈 service 호출로 잇는다

1. 연결 마법사 초안(onboarding session): 만들기, 그다음 단계(read·authenticate·discover·inspect·select·complete·cancel)
2. SaaS·클라우드 카탈로그와 연결 목록·하나
3. 연결 만들기·확인 요청·대상 편집·대상 빼기·용도·켜기(activate)·계획·자격증명·기능·끄기·다시 켜기·지우기
4. 매니페스트로 만드는 GitHub App: 시작, GitHub 코드 교환, 설치 확인
5. 엔터프라이즈의 다른 조직에 같은 App: 상태(같은 소스는 30초 동안 같은 답), 설치 요청, 취소, 자동 설치
6. 마법사·GitHub 오류는 같은 상태 코드와 코드의 ServiceError로 바꾼다
"""

from __future__ import annotations

import logging

from sqlalchemy.exc import DBAPIError

from cremore.engine.onboarding.connection_record_engine import connection_record
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

import time
import uuid

from cremore.config import (
    GITHUB_ENTERPRISE_CHECK_CACHE_SECONDS,
    GITHUB_ENTERPRISE_CHECK_CACHE_SIZE,
    PROVIDER_CONNECTION_HTTP_TIMEOUT_SECONDS,
)
from cremore.engine.onboarding import connection_catalog_engine as catalog
from cremore.engine.onboarding import onboarding_model
from cremore.engine.onboarding.connection_store import ProviderConnectionConflictError
from cremore.service import github_enterprise_service as github_enterprise
from cremore.service import onboarding_service as wizard
from cremore.service import onboarding_session_service as sessions
from cremore.service.service_error import ServiceError
from cremore.utils.failure import FailureReason
from cremore.utils.http_client import create_client


def _answer(function, *args):
    """function(*args)를 부르고, 마법사 오류를 같은 상태 코드와 코드의 ServiceError로 바꾼다"""
    try:
        return function(*args)
    except onboarding_model.OnboardingError as exc:
        raise ServiceError(exc.reason, exc.code) from None
    except ProviderConnectionConflictError as exc:
        raise ServiceError(FailureReason.CONFLICT, str(exc)) from None
    except DBAPIError as exc:
        # 삭제·범위 변경·소유권 이전이 겹쳐 DB가 한 트랜잭션을 되돌리면 새 상태를 읽어 재시도하게 한다.
        # 다른 DB 장애는 숨기지 않는다. 드라이버의 SQL·매개변수도 API에 노출하지 않는다.
        if getattr(exc.orig, "sqlstate", None) in {"40P01", "40001"}:
            raise ServiceError(FailureReason.CONFLICT, "PROVIDER_CONNECTION_CHANGED") from None
        raise
    except catalog.CatalogError:
        raise ServiceError(FailureReason.INVALID, "PROVIDER_UNKNOWN") from None
    except ValueError as exc:
        # SaaS·클라우드 검사기는 고정 코드만 드러낸다. 자격증명이나 SaaS·클라우드 응답은 절대 되돌려 보이지 않는다
        from cremore.engine.onboarding.permission_check_engine import error_code

        raise ServiceError(FailureReason.INVALID, error_code(exc)) from None


def create_session(repo, settings, body: dict, actor: str) -> dict:
    """
    인증부터 하는 연결 초안을 만든다 (자격증명은 받자마자 봉인하고, 확인은 작업자가 한다)

    Args:
        repo: Repository
        settings: cremore.config.Settings
        body: SaaS·클라우드·판·인증 방식·맥락·자격증명·브라우저 키
        actor: 요청한 관리자

    Returns:
        dict: 초안의 공개 모양
    """
    if "connection_id" in body:
        if set(body) - {"connection_id", "expected_revision", "browser_key", "features", "feature_options"}:
            raise ServiceError(FailureReason.INVALID, "ONBOARDING_EDIT_INPUT_INVALID")
        return _answer(sessions.edit, repo, settings, body["connection_id"], body, actor)
    return _answer(sessions.create, repo, settings, body, actor)


def advance_session(repo, settings, session_id: str, action: str, body: dict, actor: str) -> dict:
    """
    초안을 다음 단계로: complete는 연결을 만들고, 나머지는 읽기·발견·대상 확인·선택·취소·다시 인증

    Args:
        repo: Repository
        settings: cremore.config.Settings
        session_id: 초안 ID
        action: complete, supplement, read, discover, inspect, select, cancel, authenticate, oauth-start, oauth-complete 중
            하나 (아니면 404)
        body: 브라우저 키·기대 판(revision)과 단계마다의 선택
        actor: 요청한 관리자

    Returns:
        dict: 초안의 공개 모양 (complete면 만든 연결)
    """
    with_settings = {"complete": sessions.complete, "supplement": sessions.supplement,
                     "oauth-start": sessions.oauth_start, "oauth-complete": sessions.oauth_complete}
    if action in with_settings:
        return _answer(with_settings[action], repo, settings, session_id, body, actor)
    function = {"read": sessions.read, "discover": sessions.discover,
                "inspect": sessions.inspect,
                "select": sessions.select, "cancel": sessions.cancel,
                "authenticate": sessions.authenticate}.get(action)
    if function is None:
        raise ServiceError(FailureReason.NOT_FOUND, "ONBOARDING_ACTION_UNKNOWN")
    return _answer(function, repo, session_id, body, actor)


def catalog_view(settings) -> dict:
    """
    마법사가 보이는 SaaS·클라우드·판·용도·권한 목록·인증 방식

    Args:
        settings: cremore.config.Settings

    Returns:
        dict: purposes, providers
    """
    return {"purposes": list(catalog.PURPOSES), "providers": catalog.public(settings)}


def list_connections(repo) -> list[dict]:
    """
    SaaS·클라우드 연결 목록 (자격증명은 값이 아니라 어느 역할에 있는지만)

    Args:
        repo: Repository

    Returns:
        list[dict]: 연결마다 공개 모양
    """
    return wizard.list_views(repo)


def get_connection(repo, connection_id: str) -> dict:
    """
    SaaS·클라우드 연결 하나

    Args:
        repo: Repository
        connection_id: 연결 ID (없거나 모르는 SaaS·클라우드면 404 PROVIDER_CONNECTION_NOT_FOUND)

    Returns:
        dict: 연결의 공개 모양
    """
    return wizard.view(repo, _answer(connection_record, repo, connection_id))


def rename_connection(repo, connection_id: str, body: dict, actor: str) -> dict:
    """
    연결 이름 바꾸기

    Args:
        repo: Repository
        connection_id: 연결 ID
        body: {"name": 새 이름, "expected_revision": 읽었던 판(선택)}
        actor: 요청한 관리자

    Returns:
        dict: 연결의 공개 모양
    """
    return _answer(wizard.rename, repo, connection_id, body, actor)


def check_connection(repo, connection_id: str, actor: str, body: dict | None) -> dict:
    """
    3단계: 작업자가 저장된 자격증명으로 용도마다 권한을 확인하도록 작업을 넣는다

    Args:
        repo: Repository
        connection_id: 연결 ID
        actor: 요청한 관리자
        body: 확인 요청 본문 (없어도 된다)

    Returns:
        dict: 연결의 공개 모양
    """
    return _answer(wizard.request_check, repo, connection_id, actor, body)


def remove_targets(repo, settings, connection_id: str, body: dict, actor: str) -> dict:
    """
    고른 대상만 남기고 나머지를 뺀다 (SaaS·클라우드에 묻지 않고, 대상을 더하지는 않는다)

    Args:
        repo: Repository
        settings: cremore.config.Settings
        connection_id: 연결 ID
        body: {"target_ids": 남길 대상 ID 목록, "expected_revision": 읽었던 판(선택)}
        actor: 요청한 관리자

    Returns:
        dict: 연결의 공개 모양과 바뀐 기록
    """
    return _answer(wizard.remove_targets, repo, settings, connection_id, body, actor)


def renew_credential(repo, settings, connection_id: str, body: dict, actor: str) -> dict:
    """
    새 자격증명: 가진 기록을 새 봉투로 옮기고 확인을 다시 요청한다

    쓰는 인증 방식의 선택 항목만 주면(GitHub App의 감사 로그 토큰 등) 그 역할만 더하거나 바꾼다.

    Args:
        repo: Repository
        settings: cremore.config.Settings
        connection_id: 연결 ID
        body: auth_method(선택)·credential
        actor: 요청한 관리자

    Returns:
        dict: 연결의 공개 모양과 옮기지 못한 기록
    """
    return _answer(wizard.set_credential, repo, settings, connection_id, body, actor)


def disable_connection(repo, connection_id: str, actor: str) -> dict:
    """
    연결을 끈다: 가진 기록을 모두 멈춘다

    Args:
        repo: Repository
        connection_id: 연결 ID
        actor: 요청한 관리자

    Returns:
        dict: 연결의 공개 모양과 바꾸지 못한 기록
    """
    return _answer(wizard.set_enabled, repo, connection_id, False, actor)


def enable_connection(repo, connection_id: str, actor: str) -> dict:
    """
    연결을 다시 켠다

    Args:
        repo: Repository
        connection_id: 연결 ID
        actor: 요청한 관리자

    Returns:
        dict: 연결의 공개 모양과 바꾸지 못한 기록
    """
    return _answer(wizard.set_enabled, repo, connection_id, True, actor)


def delete_connection(repo, connection_id: str, actor: str) -> None:
    """
    하위 수집을 중지하고 연결과 인증 정보를 지운다. 탐지·감사 이력은 남기고, 하위 수집 연결이 모은 수집 기록은 작업자가
    다음 정리(1시간 안)에 지운다.

    Args:
        repo: Repository
        connection_id: 연결 ID
        actor: 요청한 관리자
    """
    _answer(wizard.delete, repo, connection_id, actor)


def _github_client():
    """GitHub 설치 조회·App 만들기 코드 교환에 쓰는 API 자신의 HTTP 클라이언트"""

    return create_client(timeout=PROVIDER_CONNECTION_HTTP_TIMEOUT_SECONDS, follow_redirects=False)


def start_github_app(repo, body: dict, actor: str) -> dict:
    """
    GitHub에 App 만들기(엔터프라이즈 없는 GitHub.com 조직): 고른 기능의 권한만 담은 manifest와 그것을 보낼 조직의 페이지

    Args:
        repo: Repository
        body: browser_key·edition·host(Enterprise Server)·organization·features·feature_options
        actor: 요청한 관리자

    Returns:
        dict: state·expires_at·form_url·manifest
    """
    from cremore.service import github_app_manifest_service as manifests

    return _answer(manifests.start, repo, body, actor)


def convert_github_app(repo, settings, body: dict, actor: str) -> dict:
    """
    GitHub가 만든 App의 code를 서버에서만 바꾸고 그 App으로 연결 설정 세션을 만든다 (App 키는 브라우저에 가지 않는다)

    Args:
        repo: Repository
        settings: cremore.config.Settings
        body: state·code·browser_key
        actor: 요청한 관리자

    Returns:
        dict: session·install_url·app
    """
    from cremore.service import github_app_manifest_service as manifests

    return _answer(manifests.convert, repo, settings, body, actor, _github_client)


def _enterprise(function, *args):
    """function(*args)를 부르고, 엔터프라이즈 흐름의 오류를 같은 상태 코드와 코드의 ServiceError로 바꾼다
    (GitHub 인증 실패는 502)"""
    from cremore.engine.github.app_auth_engine import GitHubAuthError

    try:
        return function(*args)
    except (github_enterprise.GitHubEnterpriseError, onboarding_model.OnboardingError) as exc:
        raise ServiceError(exc.reason, exc.code) from None
    except GitHubAuthError as exc:
        raise ServiceError(FailureReason.UPSTREAM, exc.code) from None


# 소스마다 답 하나를 30초 동안 쓴다: 답마다 GitHub에 토큰과 모든 조직을 묻는다
# API 프로세스에는 앱이 하나라 모듈에 둔다.
_enterprise_seen: dict[str, tuple[float, dict]] = {}


def _seen_key(connection_id: str) -> str:
    """같은 소스를 가리키는 ID의 여러 표기를 하나로"""
    try:
        return str(uuid.UUID(str(connection_id)))
    except ValueError:
        logger.debug("_seen_key: handled with a fallback", exc_info=True, extra=STACK_ONLY)
        return str(connection_id)


def _forget(connection_id: str) -> None:
    """바뀌는 요청 뒤에는 그 소스의 답을 다시 묻는다"""
    _enterprise_seen.pop(_seen_key(connection_id), None)
    if len(_enterprise_seen) > GITHUB_ENTERPRISE_CHECK_CACHE_SIZE:
        _enterprise_seen.clear()


def enterprise_status(repo, settings, connection_id: str) -> dict:
    """
    GitHub에서 남은 일, 그리고 엔터프라이즈의 조직마다 App 설치·연결·진행

    Args:
        repo: Repository
        settings: cremore.config.Settings
        connection_id: GitHub App으로 로그인하는 소스 연결 ID

    Returns:
        dict: 상태 (같은 소스는 30초 동안 같은 답)
    """
    key = _seen_key(connection_id)
    seen = _enterprise_seen.get(key)
    if seen is not None and time.monotonic() - seen[0] < GITHUB_ENTERPRISE_CHECK_CACHE_SECONDS:
        return seen[1]
    answer = _enterprise(github_enterprise.status, repo, settings, connection_id, _github_client)
    if not answer.get("refresh_pending"):
        _enterprise_seen[key] = (time.monotonic(), answer)
    return answer


def enterprise_refresh_status(repo, settings, connection_id: str) -> dict:
    """
    캐시를 건너뛰고 Enterprise와 Organization 상태를 다시 확인한다.

    Args:
        repo: SaaS·클라우드 연결과 수집 상태를 읽고 갱신할 저장소.
        settings: GitHub 인증 재료를 여는 애플리케이션 설정.
        connection_id: 상태를 갱신할 GitHub 연결 ID.

    Returns:
        dict: 새로 확인한 Enterprise·조직 상태. 갱신이 진행 중이면 refresh_pending으로 표시한다.
    """
    _forget(connection_id)
    answer = _enterprise(github_enterprise.refresh_status, repo, settings, connection_id, _github_client)
    if not answer.get("refresh_pending"):
        _enterprise_seen[_seen_key(connection_id)] = (time.monotonic(), answer)
    return answer


def enterprise_authorizations(repo, connection_id: str) -> dict:
    """
    Enterprise Export가 명시적으로 보고한 Org별 승인 관계 요약.

    Args:
        repo: SaaS·클라우드 연결과 Enterprise Export 관측을 읽는 저장소.
        connection_id: 승인 관계를 조회할 GitHub 연결 ID.

    Returns:
        dict: Export 관측에 근거한 조직별 승인 관계와 확인 상태.
    """
    return _enterprise(github_enterprise.authorizations, repo, connection_id)


def enterprise_install(repo, settings, connection_id: str, organizations, actor: str, collection=None) -> dict:
    """
    조직들을 대기열에 넣는다 (작업자가 조직마다 App을 설치·연결하고 확인되면 켠다)

    Args:
        repo: Repository
        settings: cremore.config.Settings
        connection_id: GitHub App으로 로그인하는 소스 연결 ID
        organizations: 조직 로그인 목록 (요청 하나에 최대 100개)
        actor: 요청한 관리자

    Returns:
        dict: 넣은 조직과 그대로인 조직
    """
    _forget(connection_id)
    return _enterprise(github_enterprise.request, repo, settings, connection_id, organizations, actor, collection)


def enterprise_connect(repo, settings, connection_id: str, organizations, actor: str) -> dict:
    """
    인증 전용 연결에 이미 설치된 Org를 추가한다. 수집 계획은 만들지 않는다.

    Args:
        repo: 조직 연결과 감사 사건을 저장할 저장소.
        settings: GitHub 인증 재료를 여는 애플리케이션 설정.
        connection_id: 조직을 추가할 인증 전용 SaaS·클라우드 연결 ID.
        organizations: 이미 App이 설치되어 연결할 조직 목록.
        actor: 연결을 요청한 관리자.

    Returns:
        dict: 조직 연결을 반영한 결과. 화면 상태 캐시는 무효화한다.
    """
    answer = _enterprise(github_enterprise.connect_installed, repo, settings, connection_id,
                         organizations, actor, _github_client)
    _forget(connection_id)
    return answer


def enterprise_display_name(repo, settings, connection_id: str, organization: str,
                            display_name: object, actor: str) -> dict:
    """
    GitHub Org slug와 별개인 CreMore 표시 이름을 저장한다.

    Args:
        repo: 조직 표시 이름과 감사 사건을 저장할 저장소.
        settings: GitHub 인증 재료를 여는 애플리케이션 설정.
        connection_id: 조직이 속한 GitHub 연결 ID.
        organization: 표시 이름을 바꿀 GitHub 조직 slug.
        display_name: 검증 후 저장할 CreMore 표시 이름.
        actor: 표시 이름 변경을 요청한 관리자.

    Returns:
        dict: 표시 이름 변경을 반영한 조직 상태. 화면 상태 캐시는 무효화한다.
    """
    answer = _enterprise(github_enterprise.set_display_name, repo, settings, connection_id,
                         organization, display_name, actor, _github_client)
    _forget(connection_id)
    return answer


def enterprise_cancel(repo, settings, connection_id: str, organizations, actor: str) -> dict:
    """
    기다리는 조직을 대기열에서 뺀다 (자동 설치도 그 뒤로 그 조직을 넣지 않는다)

    Args:
        repo: Repository
        settings: cremore.config.Settings
        connection_id: GitHub App으로 로그인하는 소스 연결 ID (멈춘 연결도 된다)
        organizations: 조직 로그인 목록
        actor: 요청한 관리자

    Returns:
        dict: 뺀 조직
    """
    _forget(connection_id)
    return _enterprise(github_enterprise.cancel, repo, settings, connection_id, organizations, actor)
