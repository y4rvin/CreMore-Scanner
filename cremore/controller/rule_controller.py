"""
탐지 규칙 controller

이 설치가 더한 탐지 규칙 목록·만들기·수정·삭제와 초안 시험 (시험은 저장하지 않는다)
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query

from cremore.controller.control_dependency import Person, operator
from cremore.controller.dependency import app_context
from cremore.controller.response_helper import parse_uuid
from cremore.service import rule_service

router = APIRouter()


"""
탐지 규칙
/api/v1/rules
"""
@router.get("/api/v1/rules")
def list_rules(_who: Person = Depends(operator), ctx=Depends(app_context)) -> list[dict]:
    """
    이 설치의 탐지 규칙 전부

    Args:
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        list[dict]: 규칙마다의 공개 모양
    """
    return rule_service.list_rules(ctx.repo)


@router.post("/api/v1/rules", status_code=201)
def create_rule(body: dict, who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    탐지 규칙을 만든다 (관리자)

    Args:
        body: 규칙 본문
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 만든 규칙의 공개 모양 (같은 이름이 있으면 409)
    """
    return rule_service.create_rule(ctx.repo, body, who.subject)


# 탐지 규칙 하나 수정
# /api/v1/rules/{rule_id}
@router.put("/api/v1/rules/{rule_id}")
def update_rule(rule_id: str, body: dict, who: Person = Depends(operator), ctx=Depends(app_context)):
    """
    탐지 규칙을 고친다 (관리자, 고칠 때마다 새 판)

    Args:
        rule_id: 규칙 ID
        body: 바꿀 칸
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 고친 규칙의 공개 모양
    """
    return rule_service.update_rule(ctx.repo, parse_uuid(rule_id, "rule_id"), body, who.subject)


# 탐지 규칙 하나 삭제
# /api/v1/rules/{rule_id}
@router.delete("/api/v1/rules/{rule_id}", status_code=204, response_model=None)
def delete_rule(rule_id: str, expected_revision: int | None = Query(None, ge=1),
                _who: Person = Depends(operator), ctx=Depends(app_context)):
    """
    탐지 규칙을 지운다 (관리자, 없으면 404)

    Args:
        rule_id: 규칙 ID
        expected_revision: 확인창에서 본 버전 (생략하면 기존 API 호출과 호환)
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)
    """
    rule_service.delete_rule(ctx.repo, parse_uuid(rule_id, "rule_id"), expected_revision=expected_revision)


# 사내 룰 확인 요청 시험 보내기
# /api/v1/rules/verification-test
@router.post("/api/v1/rules/verification-test")
def test_rule_verification(body: dict, _who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    사내 룰의 유효성 확인 요청을 시험 값으로 회사 서버에 한 번 보내 판정만 본다. 값과 응답은 저장하지 않는다.

    Args:
        body: {'verification': 확인 요청, 'value': 시험 값}
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: {'result': ACTIVE·AUTH_FAILED·INACTIVE·CHECK_FAILED, 'code', 'host'}
    """
    return rule_service.test_verification(ctx.repo, body)


# 탐지 규칙 초안 시험
# /api/v1/rules/{rule_id}/test
@router.post("/api/v1/rules/{rule_id}/test")
def test_rule(rule_id: str, body: dict, _who: Person = Depends(operator),
              ctx=Depends(app_context)) -> dict:
    """
    규칙 초안을 운영자 표본이나 합성 고정 예제에 돌려 본다. 아무것도 저장하지 않고 표본도 남기지 않는다.

    Args:
        rule_id: 바탕이 될 규칙 ID ('new'면 새 규칙)
        body: {'rule': 규칙 초안, 'fixture_id': 고정 예제 ID (있으면 표본 대신), 'sample': 표본 문자열 (64KiB까지)}
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 고정 예제면 {'id', 'matched', 'expected', 'passed'}, 표본이면 {'matched'}
    """
    return rule_service.test_rule(ctx.repo, rule_id, body.get("rule") or {}, body.get("fixture_id"),
                                  body.get("sample"))
