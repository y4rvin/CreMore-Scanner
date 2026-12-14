"""
탐지 엔진 controller

1. 탐지 엔진 정보와 내장 탐지기 목록, 내장 탐지기 하나 켜고 끄기
2. 자격증명 유형 목록과 유형 수명 주기 카탈로그
"""

from __future__ import annotations

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, StrictBool

from cremore.controller.control_dependency import Person, operator
from cremore.controller.dependency import app_context
from cremore.service import detection_catalog_service, detection_engine_service

router = APIRouter()


class DetectorSwitch(BaseModel):
    """이 설치에서 내장 탐지기 하나를 켜거나 끄는 요청"""

    model_config = ConfigDict(extra="forbid")
    enabled: StrictBool


"""
탐지 엔진
/api/v1/detection-engine
"""
@router.get("/api/v1/detection-engine")
def detection_engine(_who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    탐지 엔진 정보와 내장 탐지기 목록

    Args:
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 엔진 이름·판·모드, 수집 소스, 네트워크 검증, 위험·스캔 정책, 탐지기 목록
    """
    return detection_engine_service.engine_view(ctx.repo, ctx.settings)


# 내장 탐지기 켜기·끄기
# /api/v1/detection-engine/detectors/{detector_id}
@router.put("/api/v1/detection-engine/detectors/{detector_id}")
def switch_detector(detector_id: str, body: DetectorSwitch, who: Person = Depends(operator),
                    ctx=Depends(app_context)) -> dict:
    """
    내장 탐지기 하나를 다음 규칙 갱신부터 스캔에서 빼거나 되돌린다
    다른 설치 설정처럼 바뀐 값은 그 변경을 적은 감사 행과 함께 저장하고, 바뀌지 않은 스위치는 아무것도 저장하지 않는다

    Args:
        detector_id: 내장 탐지기 ID
        body (DetectorSwitch): 이 설치에서 내장 탐지기 하나를 켜거나 끄는 요청
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 탐지기 ID, 켜짐, 마지막으로 바꾼 사람과 시각
    """
    return detection_engine_service.switch_detector(ctx, detector_id, body.enabled, who.subject)


"""
자격증명 유형
/api/v1/credential-types, /api/v1/credential-type-catalog
"""
@router.get("/api/v1/credential-types")
def credential_types(_who: Person = Depends(operator)) -> list[dict]:
    """
    내장 탐지기가 찾는 자격증명 유형 목록 (유형마다 탐지기 수)

    Args:
        _who: 수행자 (값은 쓰지 않는다)

    Returns:
        list[dict]: 유형 이름순, 유형마다 SaaS·클라우드와 그 유형을 찾는 탐지기 수
    """
    return detection_catalog_service.credential_types()


@router.get("/api/v1/credential-type-catalog")
def credential_type_catalog(_who: Person = Depends(operator)) -> dict:
    """
    검토한 수명 주기 의미로 만든 자격증명 유형 카탈로그 (읽기 전용)

    Args:
        _who: 수행자 (값은 쓰지 않는다)

    Returns:
        dict: 판·모드·평가 시각, 유형·탐지기별 대응과 수, 호환 정보
    """
    return detection_catalog_service.credential_type_catalog()
