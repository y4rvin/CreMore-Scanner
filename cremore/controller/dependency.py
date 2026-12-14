"""
controller가 요청마다 받는 앱 단위 의존성

1. app_context: main이 조립해 app.state.context에 둔 AppContext(저장소·설정·service·SaaS·클라우드 연동 생성기)
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from fastapi import Request

if TYPE_CHECKING:
    from cremore.service.app_context_service import AppContext


def app_context(request: Request) -> AppContext:
    """
    요청을 처리하는 앱의 AppContext

    Args:
        request: FastAPI가 넘기는 요청 (OpenAPI 매개변수가 생기지 않는다)

    Returns:
        AppContext: main이 조립한 묶음
    """
    return request.app.state.context
