"""연결 리소스의 HTTP 입구.

1. 요청 모델과 인증 의존성으로 입력을 확인한다.
2. 서비스가 처리한 결과를 기존 HTTP 형식으로 돌려준다.
3. 라우터 묶음은 main에서 기존 등록 순서를 유지하도록 조립한다.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel

from cremore.config import API_CONNECTION_PAGE_SIZE
from cremore.controller.control_dependency import Person, operator
from cremore.controller.dependency import app_context
from cremore.service import (
    connection_governance_service,
    connection_service,
    scope_catalog_service,
    scope_service,
)

router = APIRouter()
connections_page_router = APIRouter()


class ConnectionUpdateRequest(BaseModel):
    """소스 연결 변경 본문: 상태와 설정 (secret_ref·token은 받으면 거절한다)"""

    status: str | None = None  # ACTIVE | DISABLED
    config: dict | None = None
    # 거절한다: 자격증명은 SaaS·클라우드 연결의 것이다 (PUT /api/v1/provider-connections/{id}/credential)
    secret_ref: str | None = None
    token: str | None = None


# 연결
# /api/v1/connections/{connection_id}
@router.get("/api/v1/connections/{connection_id}")
def get_connection(connection_id: uuid.UUID, _who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    연결 하나의 공개 모양 (비밀은 설정 여부만)

    Args:
        connection_id: 연결 ID
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 연결의 공개 모양 (비밀은 설정 여부만, 없으면 404)
    """
    return connection_service.get_connection(ctx.repo, connection_id)


# 연결
# /api/v1/connections/{connection_id}
@router.patch("/api/v1/connections/{connection_id}")
def update_connection(
    connection_id: uuid.UUID,
    body: ConnectionUpdateRequest,
    _who: Person = Depends(operator),
    ctx=Depends(app_context),
) -> dict:
    """
    연결의 상태·설정 변경 (관리자, 자격증명은 SaaS·클라우드 연결에서 바꾼다)

    Args:
        connection_id: 연결 ID
        body (ConnectionUpdateRequest): 소스 연결 변경 본문: 상태와 설정 (secret_ref·token은 받으면 거절한다)
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 바뀐 연결의 공개 모양
    """
    return connection_service.update_connection(ctx.repo, connection_id, status=body.status, config=body.config,
                                                secret_ref=body.secret_ref, token=body.token)


# 연결
# /api/v1/connections/{connection_id}/scan
@router.post("/api/v1/connections/{connection_id}/scan", status_code=202)
def scan_connection(
    connection_id: uuid.UUID, _who: Person = Depends(operator), ctx=Depends(app_context)
) -> dict:
    """
    연결 하나를 지금 스캔하도록 작업을 넣는다

    Args:
        connection_id: 연결 ID
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: {'id': 작업 ID, 'status': 작업 상태}, 연결이 없으면 404, 꺼져 있으면 409
    """
    return connection_service.scan_connection(ctx.repo, connection_id)


# 연결
# /api/v1/connections
@connections_page_router.get("/api/v1/connections")
def connections_page(q: str = "", provider: str = "", offset: int = 0,
                     limit: int = API_CONNECTION_PAGE_SIZE, _who: Person = Depends(operator),
                     ctx=Depends(app_context)) -> dict:
    """
    연결(AWS 계정과 소스 연결)을 검색한 한 쪽. 세기와 쪽 나누기는 브라우저가 아니라 여기서 한다.
    ``total``은 쪽과 같은 거르기로 세고 ``provider_counts``는 읽은 쪽의 합이 아니라 SaaS·클라우드별 실제 총수다.

    Args:
        q: 검색어 (이름·SaaS·클라우드·범위·ID, 200자까지)
        provider: SaaS·클라우드 또는 SaaS·클라우드 묶음 (비우면 전체)
        offset: 건너뛸 개수 (기본 0)
        limit: 쪽 크기 (1~200, 기본 50)
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 이 쪽의 연결, 같은 조건의 전체 개수, SaaS·클라우드별 개수, 다음 쪽이 있는지
    """
    return connection_governance_service.connections_page(ctx, q, provider, offset, limit)


# 연결
# /api/v1/connections/{kind}/{connection_id}/capabilities
@connections_page_router.get("/api/v1/connections/{kind}/{connection_id}/capabilities")
def connection_capabilities(kind: str, connection_id: str, _who: Person = Depends(operator),
                            ctx=Depends(app_context)) -> dict:
    """
    연결 하나의 기능(구현 여부와 사유)과 설정 진행

    Args:
        kind: 대상 종류: 'source'(소스 연결) 또는 'aws'(AWS 계정)
        connection_id: 대상 ID (kind가 'source'면 소스 연결, 'aws'면 AWS 계정의 ID)
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 거버넌스 항목 + onboarding (설정 진행 근거)
    """
    return connection_governance_service.capabilities(ctx, kind, connection_id)


# 연결
# /api/v1/connections/{kind}/{connection_id}/onboarding
@connections_page_router.post("/api/v1/connections/{kind}/{connection_id}/onboarding")
def save_connection_setup(kind: str, connection_id: str, body: dict,
                          who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    관리자가 본 설정 진행 메모를 그때 있던 근거에 묶어 저장한다
    아무것도 실행하지 않는다. 인증·범위 승인·스캔 제출·일정 켜기를 하지 못한다.

    Args:
        kind: 대상 종류: 'source'(소스 연결) 또는 'aws'(AWS 계정)
        connection_id: 대상 ID (kind가 'source'면 소스 연결, 'aws'면 AWS 계정의 ID)
        body: 설정 진행 메모 (본 근거의 다이제스트 포함)
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 거버넌스 항목 + onboarding (근거가 바뀌었으면 409, 지원하지 않는 선택이면 422)
    """

    return connection_governance_service.save_setup(ctx, kind, connection_id, body, who.subject)


# 연결
# /api/v1/connections/{kind}/{connection_id}/probe
@connections_page_router.post("/api/v1/connections/{kind}/{connection_id}/probe")
def probe_connection(kind: str, connection_id: str, who: Person = Depends(operator),
                     ctx=Depends(app_context)) -> dict:
    """
    SaaS·클라우드에 이 연결이 누구인지 묻고 그것만 기록한다
    SaaS·클라우드마다 읽기 전용 신원 호출 하나이며 콘텐츠를 읽거나 연결의 범위를 바꾸지 않는다.

    Args:
        kind: 대상 종류: 'source'(소스 연결) 또는 'aws'(AWS 계정)
        connection_id: 대상 ID (kind가 'source'면 소스 연결, 'aws'면 AWS 계정의 ID)
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 다시 읽은 대상의 거버넌스 항목 + onboarding
    """

    return connection_governance_service.probe(ctx, kind, connection_id, who.subject)


# 연결
# /api/v1/connections/{kind}/{connection_id}/profile
@connections_page_router.post("/api/v1/connections/{kind}/{connection_id}/profile")
def declare_connection(kind: str, connection_id: str, body: dict,
                       _who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    관리자의 비밀이 아닌 선언 저장 (제품·인증 방식·환경·용도). 선언은 관측한 근거가 아니다.

    Args:
        kind: 대상 종류: 'source'(소스 연결) 또는 'aws'(AWS 계정)
        connection_id: 대상 ID (kind가 'source'면 소스 연결, 'aws'면 AWS 계정의 ID)
        body: 선언 (제품·인증 방식·환경·용도, 허용한 필드만)
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 바뀐 대상의 거버넌스 항목 + onboarding
    """

    return connection_governance_service.declare(ctx, kind, connection_id, body)


# 연결
# /api/v1/connections/{kind}/{connection_id}/inspection
@connections_page_router.get("/api/v1/connections/{kind}/{connection_id}/inspection")
def connection_inspection(kind: str, connection_id: str, _who: Person = Depends(operator),
                          ctx=Depends(app_context)):
    """
    연결 하나의 메타데이터 조사 상태 (이 API에는 저장되는 조사가 없어 늘 null)

    Args:
        kind: 대상 종류: 'source'(소스 연결) 또는 'aws'(AWS 계정)
        connection_id: 대상 ID (kind가 'source'면 소스 연결, 'aws'면 AWS 계정의 ID)
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)
    """
    scope_service.resolve(ctx, kind, connection_id)
    # 콘텐츠는 대기열의 스캔 작업이 바로 스캔한다. null은 시작하지 않았다는 뜻이다
    return None  # noqa: RET501, PLR1711 - 모든 라우트의 응답을 명시한다.


# 연결
# /api/v1/connections/{kind}/{connection_id}/resources
@connections_page_router.get("/api/v1/connections/{kind}/{connection_id}/resources")
def scope_resources(kind: str, connection_id: str, request: Request,
                    _who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    연결의 리소스 카탈로그 한 쪽 (메타데이터만, 목록에 보인다고 콘텐츠가 승인되지 않는다)

    Args:
        kind: 대상 종류: 'source'(소스 연결) 또는 'aws'(AWS 계정)
        connection_id: 대상 ID (kind가 'source'면 소스 연결, 'aws'면 AWS 계정의 ID)
        request: 요청 (쿼리 문자열이 카탈로그 질의가 된다)
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 카탈로그 머리, 이 쪽의 항목, 아는 개수, 다음 커서
    """

    query = dict(request.query_params)
    if resource := query.pop("resource_id", None):
        query.update(selected="true", selected_ids=[resource], page_size=1)
    return scope_catalog_service.catalog_view(ctx, kind, connection_id, query)


# 연결
# /api/v1/connections/{kind}/{connection_id}/resources/search
@connections_page_router.post("/api/v1/connections/{kind}/{connection_id}/resources/search")
def scope_resources_search(kind: str, connection_id: str, body: dict,
                           _who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    선택 상태로 거른 카탈로그 한 쪽 (selected_ids는 본문으로 보낸다)

    Args:
        kind: 대상 종류: 'source'(소스 연결) 또는 'aws'(AWS 계정)
        connection_id: 대상 ID (kind가 'source'면 소스 연결, 'aws'면 AWS 계정의 ID)
        body: 카탈로그 질의 (검색어·선택 상태 selected_ids·커서)
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 카탈로그 머리, 이 쪽의 항목, 아는 개수, 다음 커서
    """

    return scope_catalog_service.catalog_view(ctx, kind, connection_id, body)


# 연결
# /api/v1/connections/{kind}/{connection_id}/resources/refresh
@connections_page_router.post("/api/v1/connections/{kind}/{connection_id}/resources/refresh")
def scope_resources_refresh(kind: str, connection_id: str, _who: Person = Depends(operator),
                            ctx=Depends(app_context)) -> dict:
    """
    메타데이터 새로 고침 작업(catalog-refresh)을 넣는다. 콘텐츠는 스캔하지 않는다.

    Args:
        kind: 대상 종류: 'source'(소스 연결) 또는 'aws'(AWS 계정)
        connection_id: 대상 ID (kind가 'source'면 소스 연결, 'aws'면 AWS 계정의 ID)
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 카탈로그 첫 쪽 (새로 고침 작업을 넣은 뒤)
    """

    return scope_catalog_service.refresh(ctx, kind, connection_id)


# 연결
# /api/v1/connections/{kind}/{connection_id}/resources/folders
@connections_page_router.post("/api/v1/connections/{kind}/{connection_id}/resources/folders")
def scope_resource_folders(kind: str, connection_id: str, body: dict,
                           _who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    검사 범위 화면의 폴더 나무 한 단계(Subversion 저장소 — 메타데이터만, 작업자가 읽는다)

    Args:
        kind: 대상 종류: 'source'(소스 연결)
        connection_id: 소스 연결 ID
        body: {'resource_id': 카탈로그 리소스 ID, 'path': 저장소 안 폴더(맨 위는 ''), 'job_id'?: 앞서 받은 작업 ID}
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: {'state': WORKING·READY·FAILED, 'job_id', READY면 'folders'·'more', FAILED면 'reason'}
    """

    return scope_catalog_service.folders(ctx, kind, connection_id, body)


# 연결
# /api/v1/connections/{kind}/{connection_id}/resources/resolve-reference
@connections_page_router.post("/api/v1/connections/{kind}/{connection_id}/resources/resolve-reference")
def scope_resolve_reference(kind: str, connection_id: str, body: dict,
                            _who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    이미 승인한 SaaS·클라우드 참조 하나를 이 연결로 확인한다 (메타데이터만)

    Args:
        kind: 대상 종류: 'source'(소스 연결) 또는 'aws'(AWS 계정)
        connection_id: 대상 ID (kind가 'source'면 소스 연결, 'aws'면 AWS 계정의 ID)
        body: {'reference': SaaS·클라우드 참조 (2048자 이하)}
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 카탈로그 첫 쪽
    """

    return scope_catalog_service.resolve_reference(ctx, kind, connection_id, body)


# 연결
# /api/v1/connections/{kind}/{connection_id}/resources/notion-search
@connections_page_router.post("/api/v1/connections/{kind}/{connection_id}/resources/notion-search", status_code=202)
def scope_notion_search(kind: str, connection_id: str, body: dict,
                        _who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    통합의 경계 안에서 명시적으로 하는 Notion 제목 검색 (메타데이터만)

    Args:
        kind: 대상 종류: 'source'(소스 연결) 또는 'aws'(AWS 계정)
        connection_id: 대상 ID (kind가 'source'면 소스 연결, 'aws'면 AWS 계정의 ID)
        body: {'query': 검색어 (256자 이하)}
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 넣은 작업 ID와 상태, 202
    """

    return scope_catalog_service.notion_search(ctx, kind, connection_id, body)
