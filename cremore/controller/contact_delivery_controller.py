"""담당자 연락 발송 리소스의 HTTP 입구.

1. 요청 모델과 인증 의존성으로 입력을 확인한다.
2. 서비스가 처리한 결과를 기존 HTTP 형식으로 돌려준다.
3. 라우터 묶음은 main에서 기존 등록 순서를 유지하도록 조립한다.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Response

from cremore.controller.control_dependency import Person, operator
from cremore.controller.dependency import app_context
from cremore.service import (
    contact_setting_service,
    finding_annotation_service,
)

router = APIRouter()
test_contact_delivery_router = APIRouter()
contact_delivery_router = APIRouter()


# 담당자 연락 발송
# /api/v1/settings/contact-delivery
@router.get("/api/v1/settings/contact-delivery")
def get_contact_delivery(response: Response, _who: Person = Depends(operator),
                         ctx=Depends(app_context)) -> dict:
    """
    연락 발송 설정 (비밀번호와 토큰은 저장 여부만, 응답은 캐시하지 않는다)

    Args:
        response: 응답 (Cache-Control: no-store 헤더를 단다)
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 메일·Slack 설정과 허용 도메인
    """
    response.headers["Cache-Control"] = "no-store"
    return contact_setting_service.contact_delivery_view(ctx.repo, ctx.settings)


# 담당자 연락 발송
# /api/v1/settings/contact-delivery
@router.put("/api/v1/settings/contact-delivery")
def put_contact_delivery(body: dict, response: Response, who: Person = Depends(operator),
                         ctx=Depends(app_context)) -> dict:
    """
    연락 발송 설정 바꾸기 (빈 비밀은 저장된 것을 그대로 둔다)

    Args:
        body: mail·slack·allowed_domains (콘솔 주소는 PUBLIC_HOST)
        response: 응답 (Cache-Control: no-store 헤더를 단다)
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 저장 뒤의 연락 발송 설정
    """
    response.headers["Cache-Control"] = "no-store"
    return contact_setting_service.save_contact_delivery(ctx.repo, ctx.settings, body, who.subject)


# 담당자 연락 발송
# /api/v1/settings/contact-delivery/test
@test_contact_delivery_router.post("/api/v1/settings/contact-delivery/test")
def test_contact_delivery(body: dict, who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    한 채널로 한 사람에게 짧은 시험 메시지를 보내 관리자가 설정이 동작하는지 본다

    Args:
        body: {'channel': 'mail'|'slack', 'to': 받는 사람}
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: {'delivered': [...], 'failed': [{'to', 'code'}]}
    """
    return contact_setting_service.send_test_message(ctx.repo, ctx.settings, body, who.subject)


# 담당자 연락 발송
# /api/v1/contact-delivery
@contact_delivery_router.get("/api/v1/contact-delivery")
def contact_delivery(_who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    연락 창이 쓰는 것: CreMore가 직접 보내는 채널과 보낼 수 있는 도메인

    Args:
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: mail·slack 설정 여부, 허용 도메인·채널, 콘솔 주소
    """
    return finding_annotation_service.contact_channels(ctx.repo)
