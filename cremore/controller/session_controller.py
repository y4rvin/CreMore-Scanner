"""
화면 설정 controller

수행자(operator)의 화면 설정(북마크 · 최근 본 화면 · 읽은 알림)을 읽고 저장한다. 수행자가 하나라 설치 하나에 설정 하나다.
"""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from cremore.controller.control_dependency import Person, operator
from cremore.controller.dependency import app_context
from cremore.service import user_preference_service

router = APIRouter()


class PreferencesBody(BaseModel):
    """화면 설정 저장 요청: 북마크 화면 키 목록과 최근 본 화면({key, at}) 목록"""

    bookmarks: list[str] = []
    recent: list[dict] = []


class PreferenceChangeBody(BaseModel):
    """다른 탭의 설정을 보존하며 본인 설정에 적용할 변경 하나"""

    model_config = {"extra": "forbid"}
    operation: Literal["bookmark_add", "bookmark_remove", "visit", "recent_clear", "notice_read", "notice_dismiss"]
    key: str | None = None
    at: str | None = None
    keys: list[str] | None = Field(default=None, min_length=1, max_length=25)


"""
화면 설정
/api/v1/session/preferences
"""
@router.get("/api/v1/session/preferences")
def preferences(who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    북마크와 최근 본 화면

    Args:
        who: 수행자 (늘 operator)
        ctx: AppContext

    Returns:
        dict: {'bookmarks', 'recent'}
    """
    return user_preference_service.view(ctx, who)


@router.put("/api/v1/session/preferences")
def save_preferences(body: PreferencesBody, who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    북마크와 최근 본 화면을 통째로 저장

    Args:
        body: 북마크 · 최근 본 화면
        who: 수행자 (늘 operator)
        ctx: AppContext

    Returns:
        dict: 저장한 값
    """
    return user_preference_service.save(ctx, who, body.bookmarks, body.recent)


@router.patch("/api/v1/session/preferences")
def change_preferences(body: PreferenceChangeBody, who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    최신 설정에 북마크·방문 변경 하나를 적용한다.

    Args:
        body: 적용할 작업과 화면 키·방문 시각.
        who: 수행자 (늘 operator)
        ctx: AppContext.

    Returns:
        dict: 변경 후 북마크와 최근 본 화면.
    """
    return user_preference_service.mutate(ctx, who, body.operation, key=body.key, at=body.at, keys=body.keys)
