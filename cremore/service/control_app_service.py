"""
앱에 하나씩 두는 제어면 저장소와 공통 바탕: 첫 요청(또는 스케줄러 시작) 때 만든다(앱 조립 때 DB에 닿지 않게)

1. store_for(app): 앱의 ControlStore(처음 부를 때 데이터 키를 연다)
2. service_for(app): 앱의 제어면 공통 바탕 ControlCore. 요청 의존성(control_dependency)과 스케줄러가 함께 쓴다
"""

from __future__ import annotations

import threading

_LOCK = threading.RLock()  # service_for가 잡은 채 store_for를 부른다


def store_for(app):
    """앱의 ControlStore(요청 밖에서도, 스케줄러)"""
    state = app.state
    if getattr(state, "control_store", None) is None:
        with _LOCK:
            if getattr(state, "control_store", None) is None:
                from cremore.engine.store.control_store import ControlStore
                context = state.context
                engine = context.repo.engine
                state.control_store = ControlStore(engine)
    return state.control_store


def service_for(app):
    """앱의 제어면 공통 바탕(요청 밖에서도, 스케줄러)"""
    state = app.state
    if getattr(state, "control_core", None) is None:
        with _LOCK:
            if getattr(state, "control_core", None) is None:
                from cremore.service.control_core_service import ControlCore
                context = state.context
                state.control_core = ControlCore(context.repo, context.settings, store_for(app))
    return state.control_core
