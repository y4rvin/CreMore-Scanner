"""설치 자격증명 리소스의 HTTP 입구.

1. 요청 모델과 인증 의존성으로 입력을 확인한다.
2. 서비스가 처리한 결과를 기존 HTTP 형식으로 돌려준다.
3. 라우터 묶음은 main에서 기존 등록 순서를 유지하도록 조립한다.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends

from cremore.controller.control_dependency import Person, operator
from cremore.controller.dependency import app_context
from cremore.service import (
    settings_service,
)

router = APIRouter()


# 설치 자격증명
# /api/v1/settings/local-credentials
@router.get("/api/v1/settings/local-credentials")
def get_local_credentials(_who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    이 설치가 자기 디스크에 두는 자격증명 (값은 없이 설정 여부만, 봉인 키 식별자는 키가 없을 때의 거절에도 나오는 HKDF 출력)

    SEALING_KMS_KEY_ID 설정과 마스터 키가 실제로 KMS에 있는 것은 다르고 그 차이는 .env를 복사할 때에야 드러나므로,
    프로세스가 시작할 때 읽은 설정으로 어느 쪽인지 알린다.

    Args:
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 자격증명마다 어디에 있는지와 교체할 수 있는지
    """
    return settings_service.local_credentials(ctx.settings)
