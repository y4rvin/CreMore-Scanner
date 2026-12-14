"""콘텐츠 소스 연결 리소스의 HTTP 입구.

1. 요청 모델과 인증 의존성으로 입력을 확인한다.
2. 서비스가 처리한 결과를 기존 HTTP 형식으로 돌려준다.
3. 라우터 묶음은 main에서 기존 등록 순서를 유지하도록 조립한다.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends

from cremore.config import API_CONNECTION_VERIFICATION_PAGE_SIZE
from cremore.controller.control_dependency import Person, operator
from cremore.controller.dependency import app_context
from cremore.controller.response_helper import accepted, parse_uuid
from cremore.service import (
    connection_service,
)

router = APIRouter()
check_connection_credential_router = APIRouter()


# 콘텐츠 소스 연결
# /api/v1/source-types
@router.get("/api/v1/source-types")
def source_types(_who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    대시보드의 연결 등록 화면이 쓰는 소스 종류 목록

    Args:
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 탐지 엔진 이름·판, 비밀 참조 방식, 네트워크 검증 스위치, 소스별 기능
    """

    return connection_service.source_types(ctx.repo, ctx.settings)


# 콘텐츠 소스 연결
# /api/v1/source-connections
@router.get("/api/v1/source-connections")
def source_connections(_who: Person = Depends(operator), ctx=Depends(app_context)) -> list[dict]:
    """
    소스 연결 전체를 대시보드 모양으로

    Args:
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        list[dict]: 연결마다 자격증명 상태·만료·secret scanning 개수
    """
    return connection_service.list_source_connections(ctx.repo)


# 콘텐츠 소스 연결
# /api/v1/source-connections/{connection_id}/scans
@router.post("/api/v1/source-connections/{connection_id}/scans", status_code=202)
def queue_source_scan(connection_id: str, _who: Person = Depends(operator),
                      ctx=Depends(app_context)) -> dict:
    """
    연결 하나의 콘텐츠 스캔 작업을 넣는다

    Args:
        connection_id: 소스 연결 ID
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 넣은 작업의 대시보드 모양 (연결이 없으면 404, 꺼져 있으면 409)
    """
    return connection_service.queue_source_scan(ctx.repo, parse_uuid(connection_id, "connection_id"))


# 콘텐츠 소스 연결
# /api/v1/source-connections/{connection_id}/credential/check
@check_connection_credential_router.post("/api/v1/source-connections/{connection_id}/credential/check", status_code=202,
                                         operation_id="check_connection_credential")
def check_connection_credential(connection_id: str, who: Person = Depends(operator),
                                ctx=Depends(app_context)) -> dict:
    """
    연결 자신의 자격증명을 읽기 전용으로 확인하는 작업을 넣는다
    (GitHub /user, Notion /users/me, STS GetCallerIdentity + HeadBucket)

    Args:
        connection_id: 소스 연결 ID
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 넣은 확인 작업의 대시보드 모양 (연결이 없으면 404, 꺼져 있으면 409), 202
    """

    return connection_service.check_credential(ctx.repo, parse_uuid(connection_id, "connection_id"), who.subject)


# 콘텐츠 소스 연결
# /api/v1/source-connections/{connection_id}/secret-scanning
@check_connection_credential_router.get("/api/v1/source-connections/{connection_id}/secret-scanning")
def read_secret_scanning(connection_id: str, _who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    SaaS·클라우드가 직접 낸 secret scanning 경고 (마지막으로 읽은 것)

    Args:
        connection_id: 소스 연결 ID
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 공개 보고서 (아직 읽지 않았으면 NOT_COLLECTED, GitHub 연결이 아니면 422)
    """

    return connection_service.secret_scanning_report(ctx.repo, parse_uuid(connection_id, "connection_id"))


# 콘텐츠 소스 연결
# /api/v1/source-connections/{connection_id}/secret-scanning
@check_connection_credential_router.post("/api/v1/source-connections/{connection_id}/secret-scanning", status_code=202)
def queue_secret_scanning(connection_id: str, body: dict | None = None,
                          who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    이 연결의 GitHub secret scanning 경고 읽기 작업을 넣는다 (읽기 전용, 이 설치가 가진 연결만)
    응답에 비밀 원문이 실려 오므로 읽는 쪽이 저장 전에 버린다.

    Args:
        connection_id: 소스 연결 ID
        body: {'include_bypass_requests': bool} (생략하면 False)
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 넣은 작업의 대시보드 모양, 202
    """

    return connection_service.queue_secret_scanning(ctx.repo, parse_uuid(connection_id, "connection_id"), body, who.subject)


# 콘텐츠 소스 연결
# /api/v1/source-connections/{connection_id}/credential/revoke
@check_connection_credential_router.post("/api/v1/source-connections/{connection_id}/credential/revoke")
def revoke_connection_credential(connection_id: str, body: dict, who: Person = Depends(operator),
                                 ctx=Depends(app_context)) -> dict:
    """
    이 플랫폼이 연결을 더 쓰지 않게 한다: 연결을 끄고 기다리는 작업을 거둔다
    SaaS·클라우드 쪽 토큰은 폐기하지 않는다. 어디서 폐기하는지는 응답이 알려 준다.

    Args:
        connection_id: 소스 연결 ID
        body: {'reason': 사유 (512자까지)}
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 중지 시각, 취소한 작업 수, SaaS·클라우드 쪽 폐기 안내와 셀프 서비스 주소
    """

    return connection_service.revoke_credential(ctx.repo, parse_uuid(connection_id, "connection_id"), body, who.subject)


# 콘텐츠 소스 연결
# /api/v1/source-connections/{connection_id}/verification-history
@check_connection_credential_router.get("/api/v1/source-connections/{connection_id}/verification-history",
                                        operation_id="connection_verification_history")
def connection_verification_history(connection_id: str, limit: int = API_CONNECTION_VERIFICATION_PAGE_SIZE, cursor: str | None = None,
                                    _who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    연결 자격증명 확인의 추가 전용 기록: 작업 요청·작업자 수령·종료

    Args:
        connection_id: 소스 연결 ID
        limit: 한 쪽의 개수 (1~20으로 잘린다, 기본 20)
        cursor: 이전 쪽 마지막 기록 ID (기록이 사라졌으면 410)
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 기록 한 쪽과 다음 커서
    """

    return connection_service.verification_history(ctx.repo, parse_uuid(connection_id, "connection_id"), limit, cursor)


# 콘텐츠 소스 연결
# /api/v1/source-connections/{connection_id}/blast-radius
@check_connection_credential_router.get("/api/v1/source-connections/{connection_id}/blast-radius")
def connection_blast_radius(connection_id: str, _who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    연결의 자격증명이 닿은 것: 그 연결로 기록된 서로 다른 리소스·위치·발견 (관측한 것만, 추정하지 않는다)

    Args:
        connection_id: 소스 연결 ID
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 리소스별 위치 수, 발견 수와 심각도별 개수, 스캔 횟수와 처음·마지막 시각, 폐기 안내
    """

    return connection_service.blast_radius(ctx.repo, parse_uuid(connection_id, "connection_id"))


# 콘텐츠 소스 연결
# /api/v1/source-connections/{connection_id}/secret-metadata
@check_connection_credential_router.get("/api/v1/source-connections/{connection_id}/secret-metadata")
def connection_secret_metadata(connection_id: str, who: Person = Depends(operator),
                               ctx=Depends(app_context)) -> dict:
    """
    연결이 쓰는 Secrets Manager 비밀의 메타데이터 (값은 읽지 않는다, 작업자에게 맡기면 202)

    Args:
        connection_id: 소스 연결 ID
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 비밀 메타데이터 (작업자에게 맡겼으면 202)
    """
    queued, payload = connection_service.secret_metadata(ctx, parse_uuid(connection_id, "connection_id"), who.subject)
    return accepted(payload) if queued else payload
