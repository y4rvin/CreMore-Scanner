"""연결 설정 세션 리소스의 HTTP 입구.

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


# 연결 설정 세션
# /api/v1/onboarding-sessions
@router.post("/api/v1/onboarding-sessions", status_code=202)
def create_onboarding_session(body: dict, response: Response, who: Person = Depends(operator),
                              ctx=Depends(app_context)):
    """인증부터 하는 연결 초안을 만든다 (자격증명은 받자마자 봉인하고, 확인은 작업자가 한다)

    Args:
        body: SaaS·클라우드·인증 방식·자격증명을 담은 연결 초안 입력.
        response: Cache-Control: no-store를 적용할 응답.
        who: 수행자 (늘 operator)
        ctx: 저장소와 설치 설정을 제공하는 앱 의존성.

    Returns:
        dict: 새 연결 초안의 세션 상태와 후속 단계 정보.
    """
    response.headers["Cache-Control"] = "no-store"
    return provider_connection_service.create_session(ctx.repo, ctx.settings, body, who.subject)


# 연결 설정 세션
# /api/v1/onboarding-sessions/{session_id}/{action}
@router.post("/api/v1/onboarding-sessions/{session_id}/{action}")
def advance_onboarding_session(session_id: str, action: str, body: dict, response: Response,
                               who: Person = Depends(operator), ctx=Depends(app_context)):
    """초안을 다음 단계로 (read·authenticate·supplement·discover·inspect·select·complete·cancel, GitLab OAuth의 oauth-start·oauth-complete, complete는 연결을 만든다)

    Args:
        session_id: 이어 진행할 온보딩 세션 ID.
        action: read·authenticate·supplement·discover·inspect·select·complete·cancel·oauth-start·oauth-complete 중 실행할 단계.
        body: 현재 세션 판과 실행할 단계에 필요한 입력.
        response: Cache-Control: no-store를 적용할 응답.
        who: 수행자 (늘 operator)
        ctx: 저장소와 설치 설정을 제공하는 앱 의존성.

    Returns:
        dict: 요청한 단계 처리 후 세션 또는 완성된 연결 정보.
    """
    response.headers["Cache-Control"] = "no-store"
    return provider_connection_service.advance_session(ctx.repo, ctx.settings, session_id, action, body, who.subject)
