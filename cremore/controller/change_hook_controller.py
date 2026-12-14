"""
Subversion 커밋 직후 알림 controller

1. 운영자: 받기 상태 보기·토큰 만들기(새 토큰과 훅 스크립트는 그 응답에 한 번만 보인다)·끄기
2. SVN 서버가 부르는 받기 주소: 로그인하지 않는다(토큰은 service가 상수 시간으로 견준다). 본문은 상한까지만 읽고(압축한 본문은
   읽기 전에 거절한다), 거절은 까닭을 가르지 않는 같은 답이다
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request, Response
from fastapi.concurrency import run_in_threadpool

from cremore.controller.activity_audit_middleware import client_ip
from cremore.controller.control_dependency import Person, operator
from cremore.controller.dependency import app_context
from cremore.controller.response_helper import bounded_body, http_error
from cremore.service import svn_hook_service

router = APIRouter()


"""
Subversion 커밋 직후 알림 (설치에 받기 주소 하나·토큰 하나)
/api/v1/settings/svn-hook, /api/v1/hooks/svn
"""
@router.get("/api/v1/settings/svn-hook")
def svn_hook(response: Response, _who: Person = Depends(operator), ctx=Depends(app_context)):
    """
    SVN 커밋 알림의 상태(토큰 값은 없다)

    Args:
        response: 응답 (Cache-Control: no-store 헤더를 단다)
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: {'enabled', 'url', 'created_at', 'created_by', 'received', 'last_received_at', 'woken'}
    """
    response.headers["Cache-Control"] = "no-store"
    return svn_hook_service.status(ctx.repo, ctx.settings)


@router.post("/api/v1/settings/svn-hook")
def create_svn_hook(response: Response, who: Person = Depends(operator), ctx=Depends(app_context)):
    """
    새 토큰을 만든다(옛 토큰은 바로 끊긴다). 토큰으로 할 수 있는 일은 그 저장소의 새 커밋을 지금 확인하게 하는 것뿐이라 다시 로그인을
    받지 않는다. 새 토큰과 그것을 넣은 훅 스크립트는 이 응답에만 있다

    Args:
        response: 응답 (Cache-Control: no-store 헤더를 단다)
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 상태 + {'token', 'scripts': {'linux', 'visualsvn'}} (알림 받기 주소 HOOK_PUBLIC_HOST가 없는 설치는 409 SVN_HOOK_ADDRESS_REQUIRED)
    """
    response.headers["Cache-Control"] = "no-store"
    return svn_hook_service.create(ctx.repo, who.subject, ctx.settings)


@router.delete("/api/v1/settings/svn-hook")
def disable_svn_hook(who: Person = Depends(operator), ctx=Depends(app_context)):
    """
    SVN 커밋 알림을 끈다(토큰을 지운다 — 알림은 모두 거절, 주기 확인은 그대로)

    Args:
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 상태
    """
    return svn_hook_service.disable(ctx.repo, who.subject, ctx.settings)


@router.post("/api/v1/hooks/svn")
async def svn_incoming(request: Request, ctx=Depends(app_context)):
    """
    SVN 서버의 post-commit 훅이 보낸 알림 하나 (로그인 없음, 본문은 MAX_BODY까지만 읽고 토큰은 service가 상수 시간으로 견준다)

    Args:
        request: SVN 서버가 보낸 요청 (X-CreMore-Hook-Secret 머리글, 본문 {"uuid", "revision"})
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: {'accepted': True, 'woken': 깨운 루트 수} (본문이 상한을 넘으면 413, 압축한 본문이면 400)
    """
    if request.headers.get("content-encoding", "identity").strip().lower() != "identity":
        raise http_error(400, "SVN_HOOK_BODY_INVALID")
    raw = await bounded_body(request, svn_hook_service.MAX_BODY, http_error(413, "SVN_HOOK_BODY_INVALID"))
    return await run_in_threadpool(svn_hook_service.receive, ctx.repo, request.headers.get(svn_hook_service.HEADER), raw,
                                   source=client_ip(request, ctx.settings.cremore_trusted_proxy_hops))
