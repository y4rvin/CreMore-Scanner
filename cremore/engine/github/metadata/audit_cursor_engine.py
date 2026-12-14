"""
감사 로그의 제한된 겹침 구간과, 이어 받을 수 있고 완전히 커밋된 페이지 위치

1. prepare: 구간과 첫 경로를 정함 (한도로 멈춘 실행은 같은 쿼리를 이어 받고, 끝난 실행은 겹친 새 구간을 연다)
2. select: 페이지의 행을 정확한 구간·중복 제거로 거름
3. advance: 다음 페이지 위치를 남기고, 마지막 페이지면 구간 끝까지 처리한 것으로 둠
"""
from copy import deepcopy
from datetime import datetime

from cremore.config import (
    GITHUB_AUDIT_CURSOR_SEEN_LIMIT,
    GITHUB_METADATA_PAGE_SIZE,
)
from cremore.config import GITHUB_AUDIT_OVERLAP as OVERLAP
from cremore.engine.github.metadata.normalization_engine import occurred_at
from cremore.engine.github.metadata.page_engine import audit_path

SEEN_LIMIT = GITHUB_AUDIT_CURSOR_SEEN_LIMIT


def prepare(current, saved, window, page_size=GITHUB_METADATA_PAGE_SIZE):
    """
    작업의 감사 로그 경로와 상태를 정함

    한도에 걸려 멈춘 실행은 정확히 같은 쿼리를 이어 받고, 끝난 실행은 지난 끝에서 OVERLAP만큼 겹친 새 구간을 연다.
    저장된 구간이 새 구간 시작보다 앞에서 끝났으면 상태를 버린다.

    Args:
        current: 감사 로그 작업 (enterprise·kind, path·next_path를 여기서 채운다)
        saved: 저장된 상태 (window·path·next_path·through·seen)
        window: [시작, 끝] ISO 8601 시각
        page_size: 페이지 크기

    Returns:
        dict: 이번 실행의 상태
    """
    state = deepcopy(saved or {})
    if state.get("window") and datetime.fromisoformat(state["window"][1]) < datetime.fromisoformat(window[0]):
        state = {}
    if state.get("next_path"):
        current["path"] = state["path"]
        current["next_path"] = state["next_path"]
        return state
    if state.get("through"):
        window = [max(datetime.fromisoformat(window[0]),
                      datetime.fromisoformat(state["through"]) - OVERLAP).isoformat(), window[1]]
    current["path"] = audit_path(current["enterprise"], window, enterprise=True,
                                  include="git" if current["kind"] == "git_audit" else "web")
    from cremore.engine.github.metadata.endpoint_checker import first_path
    current["next_path"] = first_path(current["path"], page_size=page_size)
    state.update(window=window, path=current["path"], next_path=current["next_path"])
    return state


def select(rows, state):
    """
    정규화 전에 API의 UTC 날짜 단위(양 끝 포함) 결과를 정확한 구간으로 거름

    겹침 구간에서 이미 본 문서 ID는 다시 내지 않는다. 문서 ID나 시각이 없는 이벤트와, 겹침 구간의 본 목록이 SEEN_LIMIT을
    넘는 경우는 BudgetError 예외로 멈춘다.

    Args:
        rows: 감사 로그 페이지의 행
        state: prepare가 만든 상태 (seen·through를 갱신한다)

    Returns:
        list: 구간 안의 새 행
    """
    start, end = map(datetime.fromisoformat, state["window"])
    seen = dict(state.get("seen", []))
    selected = []
    for row in rows:
        stamp, document = occurred_at(row), row.get("_document_id")
        if stamp is None or not isinstance(document, str) or not document:
            from cremore.engine.github.metadata.metadata_http_sync import BudgetError
            raise BudgetError("INVALID_AUDIT_EVENT_IDENTITY")
        if start <= stamp <= end and document not in seen:
            selected.append(row)
            seen[document] = stamp.isoformat()
    # 지금 겹침 구간을 통째로 남긴다. 그러지 못하면 이 페이지의 어느 부분도 내기 전에 멈춘다
    latest = max([datetime.fromisoformat(state.get("through") or state["window"][0]),
                  *(occurred_at(row) for row in selected)])
    floor = latest - OVERLAP
    kept = sorted(((document, stamp) for document, stamp in seen.items()
                   if datetime.fromisoformat(stamp) >= floor), key=lambda pair: (pair[1], pair[0]))
    if len(kept) > SEEN_LIMIT:
        from cremore.engine.github.metadata.metadata_http_sync import BudgetError
        raise BudgetError("AUDIT_OVERLAP_BUDGET_EXCEEDED")
    state["seen"] = kept
    state["through"] = latest.isoformat()
    return selected


def advance(state, following):
    """
    다음 페이지 위치를 남김

    마지막 페이지면 구간 끝까지 처리한 것으로 두고, 겹침 구간 밖의 본 목록을 버린다.

    Args:
        state: 작업 상태
        following: 다음 페이지 경로 (마지막 페이지면 빈 값)
    """
    state["next_path"] = following
    if not following:
        state["through"] = state["window"][1]
        floor = datetime.fromisoformat(state["through"]) - OVERLAP
        state["seen"] = [(document, stamp) for document, stamp in state.get("seen", [])
                         if datetime.fromisoformat(stamp) >= floor]
