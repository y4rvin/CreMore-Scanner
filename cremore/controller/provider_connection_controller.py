"""SaaS·클라우드 연결 리소스의 HTTP 입구.

1. 요청 모델과 인증 의존성으로 입력을 확인한다.
2. 서비스가 처리한 결과를 기존 HTTP 형식으로 돌려준다.
3. 라우터 묶음은 main에서 기존 등록 순서를 유지하도록 조립한다.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Response

from cremore.controller.control_dependency import Person, operator
from cremore.controller.dependency import app_context
from cremore.service import provider_connection_service

router = APIRouter()
github_enterprise_status_router = APIRouter()


# SaaS·클라우드 연결
# /api/v1/provider-connections/catalog
@router.get("/api/v1/provider-connections/catalog")
def provider_catalog(_who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """마법사가 보이는 SaaS·클라우드·판·용도·권한 목록·인증 방식

    Args:
        _who: 수행자 (값은 쓰지 않는다)
        ctx: 저장소와 설치 설정을 제공하는 앱 의존성.

    Returns:
        dict: SaaS·클라우드별 지원 용도·인증 방식.
    """
    return provider_connection_service.catalog_view(ctx.settings)


# SaaS·클라우드 연결
# /api/v1/provider-connections
@router.get("/api/v1/provider-connections")
def list_provider_connections(_who: Person = Depends(operator), ctx=Depends(app_context)) -> list[dict]:
    """SaaS·클라우드 연결 목록 (자격증명은 값이 아니라 어느 역할에 있는지만)

    Args:
        _who: 수행자 (값은 쓰지 않는다)
        ctx: 저장소와 설치 설정을 제공하는 앱 의존성.

    Returns:
        list[dict]: 비밀 값을 제외한 연결의 공개 상태 목록.
    """
    return provider_connection_service.list_connections(ctx.repo)


# SaaS·클라우드 연결
# /api/v1/provider-connections/{connection_id}
@router.get("/api/v1/provider-connections/{connection_id}")
def get_provider_connection(connection_id: str, _who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """SaaS·클라우드 연결 하나

    Args:
        connection_id: 변경하거나 조회할 SaaS·클라우드 연결 ID.
        _who: 수행자 (값은 쓰지 않는다)
        ctx: 저장소와 설치 설정을 제공하는 앱 의존성.

    Returns:
        dict: 지정한 SaaS·클라우드 연결의 공개 상태.
    """
    return provider_connection_service.get_connection(ctx.repo, connection_id)


# SaaS·클라우드 연결
# /api/v1/provider-connections/{connection_id}
@router.patch("/api/v1/provider-connections/{connection_id}")
def rename_provider_connection(connection_id: str, body: dict, who: Person = Depends(operator),
                               ctx=Depends(app_context)) -> dict:
    """연결 이름 바꾸기

    Args:
        connection_id: 변경하거나 조회할 SaaS·클라우드 연결 ID.
        body: 연결의 새 표시 이름.
        who: 수행자 (늘 operator)
        ctx: 저장소와 설치 설정을 제공하는 앱 의존성.

    Returns:
        dict: 이름 변경 후 연결의 공개 상태.
    """
    return provider_connection_service.rename_connection(ctx.repo, connection_id, body, who.subject)


# SaaS·클라우드 연결
# /api/v1/provider-connections/{connection_id}/check
@router.post("/api/v1/provider-connections/{connection_id}/check", status_code=202)
def check_provider_connection(connection_id: str, body: dict | None = None,
                              who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """3단계: 작업자가 저장된 자격증명으로 용도마다 권한을 확인한다

    Args:
        connection_id: 변경하거나 조회할 SaaS·클라우드 연결 ID.
        body: 확인할 용도 등의 선택 입력. 생략하면 서비스의 기본 확인 범위.
        who: 수행자 (늘 operator)
        ctx: 저장소와 설치 설정을 제공하는 앱 의존성.

    Returns:
        dict: 권한 확인 작업 접수 결과.
    """
    return provider_connection_service.check_connection(ctx.repo, connection_id, who.subject, body)


# SaaS·클라우드 연결
# /api/v1/provider-connections/{connection_id}/targets
@router.put("/api/v1/provider-connections/{connection_id}/targets")
def remove_provider_targets(connection_id: str, body: dict, response: Response,
                            who: Person = Depends(operator), ctx=Depends(app_context)):
    """고른 대상만 남긴다 (SaaS·클라우드에 묻지 않고, 대상을 더하지는 않는다)

    Args:
        connection_id: 변경하거나 조회할 SaaS·클라우드 연결 ID.
        body: 연결에 계속 남길 대상 선택.
        response: Cache-Control: no-store를 적용할 응답.
        who: 수행자 (늘 operator)
        ctx: 저장소와 설치 설정을 제공하는 앱 의존성.

    Returns:
        dict: 선택한 대상만 남긴 연결 상태.
    """
    response.headers["Cache-Control"] = "no-store"
    return provider_connection_service.remove_targets(ctx.repo, ctx.settings, connection_id, body, who.subject)


# SaaS·클라우드 연결
# /api/v1/provider-connections/{connection_id}/disable
@router.post("/api/v1/provider-connections/{connection_id}/disable")
def disable_provider_connection(connection_id: str, who: Person = Depends(operator),
                                ctx=Depends(app_context)) -> dict:
    """연결을 끈다: 가진 기록을 모두 멈춘다

    Args:
        connection_id: 변경하거나 조회할 SaaS·클라우드 연결 ID.
        who: 수행자 (늘 operator)
        ctx: 저장소와 설치 설정을 제공하는 앱 의존성.

    Returns:
        dict: 연결과 소속 실행을 중지한 뒤의 공개 상태.
    """
    return provider_connection_service.disable_connection(ctx.repo, connection_id, who.subject)


# SaaS·클라우드 연결
# /api/v1/provider-connections/{connection_id}/enable
@router.post("/api/v1/provider-connections/{connection_id}/enable")
def enable_provider_connection(connection_id: str, who: Person = Depends(operator),
                               ctx=Depends(app_context)) -> dict:
    """연결을 다시 켠다

    Args:
        connection_id: 변경하거나 조회할 SaaS·클라우드 연결 ID.
        who: 수행자 (늘 operator)
        ctx: 저장소와 설치 설정을 제공하는 앱 의존성.

    Returns:
        dict: 다시 켠 연결의 공개 상태.
    """
    return provider_connection_service.enable_connection(ctx.repo, connection_id, who.subject)


# SaaS·클라우드 연결
# /api/v1/provider-connections/{connection_id}
@router.delete("/api/v1/provider-connections/{connection_id}", status_code=204)
def delete_provider_connection(connection_id: str, who: Person = Depends(operator),
                               ctx=Depends(app_context)) -> Response:
    """관리자가 수집을 중지하고 연결을 삭제한다. 탐지·감사 기록은 보존하고, 그 연결의 하위 수집 연결이 모은 수집 기록은
    작업자가 다음 정리(1시간 안)에 지운다.

    Args:
        connection_id: 변경하거나 조회할 SaaS·클라우드 연결 ID.
        who: 수행자 (늘 operator)
        ctx: 저장소와 설치 설정을 제공하는 앱 의존성.

    Returns:
        Response: 연결 삭제를 마친 본문 없는 204 응답.
    """
    provider_connection_service.delete_connection(ctx.repo, connection_id, who.subject)
    return Response(status_code=204)


# SaaS·클라우드 연결
# /api/v1/provider-connections/{connection_id}/github-enterprise
@github_enterprise_status_router.get("/api/v1/provider-connections/{connection_id}/github-enterprise")
def github_enterprise_status(connection_id: str, response: Response, _who: Person = Depends(operator),
                             ctx=Depends(app_context)) -> dict:
    """GitHub에서 남은 일과 엔터프라이즈의 조직마다 App 설치·연결·진행

    Args:
        connection_id: 변경하거나 조회할 SaaS·클라우드 연결 ID.
        response: Cache-Control: no-store를 적용할 응답.
        _who: 수행자 (값은 쓰지 않는다)
        ctx: 저장소와 설치 설정을 제공하는 앱 의존성.

    Returns:
        dict: 조직별 App 설치·연결·진행 상태와 남은 작업.
    """
    response.headers["Cache-Control"] = "no-store"
    return provider_connection_service.enterprise_status(ctx.repo, ctx.settings, connection_id)


# SaaS·클라우드 연결
# /api/v1/provider-connections/{connection_id}/github-enterprise/refresh
@github_enterprise_status_router.post("/api/v1/provider-connections/{connection_id}/github-enterprise/refresh", status_code=202)
def github_enterprise_refresh(connection_id: str, _who: Person = Depends(operator),
                              ctx=Depends(app_context)) -> dict:
    """캐시 TTL과 무관하게 GitHub의 Enterprise와 Organization 상태 재확인을 요청한다.

    Args:
        connection_id: 변경하거나 조회할 SaaS·클라우드 연결 ID.
        _who: 수행자 (값은 쓰지 않는다)
        ctx: 저장소와 설치 설정을 제공하는 앱 의존성.

    Returns:
        dict: 상태 재확인 작업의 접수 결과.
    """
    return provider_connection_service.enterprise_refresh_status(ctx.repo, ctx.settings, connection_id)


# SaaS·클라우드 연결
# /api/v1/provider-connections/{connection_id}/github-enterprise/authorizations
@github_enterprise_status_router.get("/api/v1/provider-connections/{connection_id}/github-enterprise/authorizations")
def github_enterprise_authorizations(connection_id: str, response: Response,
                                     _who: Person = Depends(operator),
                                     ctx=Depends(app_context)) -> dict:
    """완료된 Enterprise Export의 Org별 Credential 승인 관계 수.

    Args:
        connection_id: 변경하거나 조회할 SaaS·클라우드 연결 ID.
        response: Cache-Control: no-store를 적용할 응답.
        _who: 수행자 (값은 쓰지 않는다)
        ctx: 저장소와 설치 설정을 제공하는 앱 의존성.

    Returns:
        dict: 완료된 Export를 기준으로 집계한 조직별 승인 관계.
    """
    response.headers["Cache-Control"] = "no-store"
    return provider_connection_service.enterprise_authorizations(ctx.repo, connection_id)


# SaaS·클라우드 연결
# /api/v1/provider-connections/{connection_id}/github-enterprise/install
@github_enterprise_status_router.post("/api/v1/provider-connections/{connection_id}/github-enterprise/install", status_code=202)
def github_enterprise_install(connection_id: str, body: dict, who: Person = Depends(operator),
                              ctx=Depends(app_context)) -> dict:
    """조직들을 대기열에 넣는다. 작업자가 조직마다 App을 설치·연결하고 확인되면 켠다

    Args:
        connection_id: 변경하거나 조회할 SaaS·클라우드 연결 ID.
        body: organizations 목록과 선택적인 collection 설정.
        who: 수행자 (늘 operator)
        ctx: 저장소와 설치 설정을 제공하는 앱 의존성.

    Returns:
        dict: 선택 조직의 App 설치·연결 작업 접수 결과.
    """
    return provider_connection_service.enterprise_install(ctx.repo, ctx.settings, connection_id,
                                                          (body or {}).get("organizations"), who.subject,
                                                          (body or {}).get("collection"))


# SaaS·클라우드 연결
# /api/v1/provider-connections/{connection_id}/github-enterprise/connect
@github_enterprise_status_router.post("/api/v1/provider-connections/{connection_id}/github-enterprise/connect")
def github_enterprise_connect(connection_id: str, body: dict, who: Person = Depends(operator),
                              ctx=Depends(app_context)) -> dict:
    """GitHub에서 설치가 확인된 Org만 인증 전용 연결에 추가한다. 수집은 시작하지 않는다.

    Args:
        connection_id: 변경하거나 조회할 SaaS·클라우드 연결 ID.
        body: 인증 전용으로 연결할 organizations 목록.
        who: 수행자 (늘 operator)
        ctx: 저장소와 설치 설정을 제공하는 앱 의존성.

    Returns:
        dict: 설치가 확인된 조직을 인증 전용으로 연결한 결과.
    """
    return provider_connection_service.enterprise_connect(ctx.repo, ctx.settings, connection_id,
                                                          (body or {}).get("organizations"), who.subject)


# SaaS·클라우드 연결
# /api/v1/provider-connections/{connection_id}/github-enterprise/organizations/{organization}/display-name
@github_enterprise_status_router.put("/api/v1/provider-connections/{connection_id}/github-enterprise/organizations/{organization}/display-name")
def github_enterprise_display_name(connection_id: str, organization: str, body: dict,
                                   who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """Enterprise에서 조회한 Org의 CreMore 표시 이름만 바꾼다.

    Args:
        connection_id: 변경하거나 조회할 SaaS·클라우드 연결 ID.
        organization: 표시 이름을 바꿀 GitHub 조직 이름.
        body: 갱신할 display_name.
        who: 수행자 (늘 operator)
        ctx: 저장소와 설치 설정을 제공하는 앱 의존성.

    Returns:
        dict: 해당 조직의 표시 이름 갱신 결과.
    """
    return provider_connection_service.enterprise_display_name(ctx.repo, ctx.settings, connection_id,
                                                               organization, (body or {}).get("display_name"), who.subject)


# SaaS·클라우드 연결
# /api/v1/provider-connections/{connection_id}/github-enterprise/cancel
@github_enterprise_status_router.post("/api/v1/provider-connections/{connection_id}/github-enterprise/cancel")
def github_enterprise_cancel(connection_id: str, body: dict, who: Person = Depends(operator),
                             ctx=Depends(app_context)) -> dict:
    """기다리는 조직을 설치 대기열에서 뺀다.

    Args:
        connection_id: 변경하거나 조회할 SaaS·클라우드 연결 ID.
        body: 대기열에서 취소할 organizations 목록.
        who: 수행자 (늘 operator)
        ctx: 저장소와 설치 설정을 제공하는 앱 의존성.

    Returns:
        dict: 선택한 대기 조직의 설치 취소 결과.
    """
    return provider_connection_service.enterprise_cancel(ctx.repo, ctx.settings, connection_id,
                                                         (body or {}).get("organizations"), who.subject)
