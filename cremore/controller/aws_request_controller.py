"""AWS 위임 요청 리소스의 HTTP 입구.

1. 요청 모델과 인증 의존성으로 입력을 확인한다.
2. 서비스가 처리한 결과를 기존 HTTP 형식으로 돌려준다.
3. 라우터 묶음은 main에서 기존 등록 순서를 유지하도록 조립한다.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends

from cremore.controller.control_dependency import Person, operator
from cremore.controller.dependency import app_context
from cremore.controller.response_helper import accepted, parse_uuid
from cremore.service import aws_request_service

router = APIRouter()


# AWS 위임 요청
# /api/v1/aws/requests/{request_id}
@router.get("/api/v1/aws/requests/{request_id}")
def aws_request_result(request_id: str, principal: Person = Depends(operator), ctx=Depends(app_context)):
    """
    작업자에게 맡긴 AWS 읽기 하나의 결과, 맡긴 사람만 본다 (아직 끝나지 않았으면 202)

    Args:
        request_id: 작업자에게 맡긴 AWS 읽기 요청 ID
        principal: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 끝났으면 결과, 아직이면 상태·요청 ID·확인 주소 (202)
    """
    done, payload = aws_request_service.request_result(ctx.repo, parse_uuid(request_id, "request_id"),
                                                       principal.subject)
    return payload if done else accepted(payload)
