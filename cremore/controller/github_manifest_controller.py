"""GitHub에 App 만들기 리소스의 HTTP 입구.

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


# GitHub에 App 만들기
# /api/v1/github/app-manifest/start
@router.post("/api/v1/github/app-manifest/start", operation_id="github_manifest_start")
def github_manifest_start(body: dict, response: Response, who: Person = Depends(operator),
                          ctx=Depends(app_context)) -> dict:
    """고른 기능의 권한만 담은 manifest와 그것을 보낼 조직의 GitHub 페이지(state를 붙임)

    Args:
        body: browser_key·edition·host(Enterprise Server)·organization·features·feature_options.
        response: Cache-Control: no-store를 적용할 응답.
        who: 수행자 (늘 operator)
        ctx: 저장소와 설치 설정을 제공하는 앱 의존성.

    Returns:
        dict: state·expires_at·form_url·manifest.
    """
    response.headers["Cache-Control"] = "no-store"
    return provider_connection_service.start_github_app(ctx.repo, body, who.subject)


# GitHub에 App 만들기
# /api/v1/github/app-manifest/convert
@router.post("/api/v1/github/app-manifest/convert", operation_id="github_manifest_convert")
def github_manifest_convert(body: dict, response: Response, who: Person = Depends(operator),
                            ctx=Depends(app_context)) -> dict:
    """GitHub가 만든 App의 code를 서버에서만 바꾸고 그 App으로 연결 설정 세션을 만든다. App 키는 브라우저에 가지 않는다

    Args:
        body: GitHub가 돌려준 state·code와 browser_key.
        response: Cache-Control: no-store를 적용할 응답.
        who: 수행자 (늘 operator)
        ctx: 저장소와 설치 설정을 제공하는 앱 의존성.

    Returns:
        dict: session·install_url·app.
    """
    response.headers["Cache-Control"] = "no-store"
    return provider_connection_service.convert_github_app(ctx.repo, ctx.settings, body, who.subject)
