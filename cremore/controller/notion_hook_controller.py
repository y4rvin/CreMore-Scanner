"""
Notion 웹훅 controller

1. 관리자: 구독 목록·만들기·확인 토큰·확정·끄기
2. Notion이 부르는 받기 주소: 인증하지 않는다(서명과 구독별 검사가 지킨다). 본문은 상한까지만 읽는다
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request, Response
from fastapi.concurrency import run_in_threadpool

from cremore.controller.control_dependency import Person, operator
from cremore.controller.dependency import app_context
from cremore.controller.response_helper import bounded_body, http_error, parse_uuid
from cremore.service import notion_hook_service

router = APIRouter()


"""
Notion 웹훅 구독
/api/v1/settings/notion-webhooks
"""
@router.get("/api/v1/settings/notion-webhooks")
def subscriptions(_who: Person = Depends(operator), ctx=Depends(app_context)):
    """
    구독 목록과 구독을 걸 수 있는 범위 프로필

    Args:
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: {'bindings': 구독의 공개 모양, 'profiles': 구독을 걸 수 있는 범위 프로필,
            'receive_origin': 받기 주소의 origin(HOOK_PUBLIC_HOST, 없거나 잘못됐으면 None — 콘솔 주소로 만들지 않는다)}
    """
    from cremore.config import hook_origin

    return {**notion_hook_service.subscriptions(ctx.repo), "receive_origin": hook_origin(ctx.settings)[0]}


@router.post("/api/v1/settings/notion-webhooks")
def create_subscription(body: dict, who: Person = Depends(operator), ctx=Depends(app_context)):
    """
    범위 프로필 하나에 구독을 만든다 (30분 안에 Notion의 확인과 운영자의 확정을 마쳐야 켜진다)

    Args:
        body: {'profile_id': 구독을 걸 범위 프로필 ID}
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 구독과 Notion에 적을 받기 경로
    """
    binding = notion_hook_service.create(ctx.repo, ctx.settings,
                                         str(parse_uuid(body.get("profile_id"), "profile_id")), who.subject)
    return {**binding, "path": f"/api/v1/hooks/notion/{binding['id']}"}


# Notion 웹훅 구독의 확인 토큰
# /api/v1/settings/notion-webhooks/{binding_id}/verification
@router.get("/api/v1/settings/notion-webhooks/{binding_id}/verification")
def verification(binding_id: str, response: Response, _who: Person = Depends(operator),
                 ctx=Depends(app_context)):
    """
    확인을 기다리는 구독의 확인 토큰 (운영자가 Notion에 적는다, 캐시하지 않는다)

    Args:
        binding_id: 구독 ID
        response: 응답 (Cache-Control: no-store 헤더를 단다)
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: {'verification_token'}, 확인을 기다리지 않거나 기한이 지났으면 409
    """
    response.headers["Cache-Control"] = "no-store"
    return notion_hook_service.verification(ctx.repo, ctx.settings, str(parse_uuid(binding_id, "binding_id")))


# Notion 웹훅 구독 확정
# /api/v1/settings/notion-webhooks/{binding_id}/confirm
@router.post("/api/v1/settings/notion-webhooks/{binding_id}/confirm")
def confirm(binding_id: str, body: dict, who: Person = Depends(operator), ctx=Depends(app_context)):
    """
    운영자가 Notion에서 확인한 구독을 서명된 시험 사건과 맞춰 켠다

    Args:
        binding_id: 구독 ID
        body: {'verified_in_notion': true (운영자가 Notion에서 확인했다는 표시), 'probe_digest': 화면이 본 시험 사건의
            다이제스트}
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: {'state': 'ACTIVE'}
    """
    return notion_hook_service.confirm(ctx.repo, ctx.settings, binding_id, body.get("verified_in_notion"),
                                       body.get("probe_digest"), who.subject)


# Notion 웹훅 구독 끄기
# /api/v1/settings/notion-webhooks/{binding_id}
@router.delete("/api/v1/settings/notion-webhooks/{binding_id}")
def disable(binding_id: str, who: Person = Depends(operator), ctx=Depends(app_context)):
    """
    구독을 끈다: 인증 설정만 지우고 탐지·감사 기록은 남긴다

    Args:
        binding_id: 구독 ID
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: {'disabled': True}
    """
    return notion_hook_service.disable(ctx.repo, str(parse_uuid(binding_id, "binding_id")), who.subject)


"""
Notion 웹훅 받기 (인증 없음)
/api/v1/hooks/notion/{binding_id}
"""
@router.post("/api/v1/hooks/notion/{binding_id}")
async def incoming(binding_id: str, request: Request, ctx=Depends(app_context)):
    """
    Notion이 보낸 사건 하나 (인증 없음, 본문은 MAX_BODY까지만 읽고 서명은 service가 확인한다)

    Args:
        binding_id: 구독 ID
        request: Notion이 보낸 요청 (본문은 상한까지만 읽는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 받았는지와 상태, 켜진 구독이면 넣은 작업 수 (본문이 상한을 넘으면 413)
    """
    identity = str(parse_uuid(binding_id, "binding_id"))
    raw = await bounded_body(request, notion_hook_service.MAX_BODY, http_error(413, "NOTION_WEBHOOK_BODY_LIMIT"))
    return await run_in_threadpool(notion_hook_service.receive, ctx.repo, ctx.settings, identity, raw,
                                   request.headers.get("X-Notion-Signature"))
