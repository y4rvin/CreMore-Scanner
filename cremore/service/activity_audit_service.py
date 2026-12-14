"""
요청 활동 기록 (요청마다 남기는 감사 행)

1. 쓰기: 바꾸는 요청의 시작·결과 행, 개인정보 조회 행(5분에 한 줄)
    1-1. 시작 행은 route가 돌기 전에 저장돼야 한다
2. 읽기: 감사 행의 공개 모양

사람 요청의 수행자는 늘 operator이고 note에 통로(client: console·cli)와 출발 주소를 남긴다. 요청 범위에서 남길 값만
꺼내는 일은 controller의 activity_audit_middleware가 한다. 본문·쿼리·헤더·bearer 토큰·예외 문구는 행에 들어가지 않는다.
경로 변수는 UUID일 때만 남긴다(자유 형식 값에는 비밀이 있을 수 있다).
"""

from __future__ import annotations

import logging

from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

import datetime as dt
import json
import threading

from cremore.engine.model.domain_model import FindingEvent
from cremore.engine.store.audit_chain_engine import collector_source

PERSONAL_READ_AUDIT_MINUTES = 5  # 같은 사람이 같은 경로·같은 대상의 개인정보를 다시 본 것은 이 안에 한 줄
_READ: dict[tuple, dt.datetime] = {}  # (보는 사람, 경로, 대상) → 마지막 조회 행 시각
_READ_LOCK = threading.Lock()


def _text(value, limit):
    return "".join(char for char in (value or "") if char.isprintable())[:limit] or None


def _event(kind, *, who, method, route, targets, request_id, status=None, client=None, ip=None,
           rows=None) -> FindingEvent:
    """요청 하나의 감사 행: note는 판(schema 1)을 단 JSON으로 신원 이름(기계만)·요청 값·통로(client)를 담는다"""
    note = {"schema": 1, "name": _text(getattr(who, "display_name", ""), 200) if who else None,
            "method": method, "route": route, "targets": targets, "status": status}
    if client:
        note["client"] = client
    if ip:
        note["ip"] = _text(ip, 45)
    if rows is not None:
        note["rows"] = rows
    return FindingEvent(target_type="api_request", target_id=request_id,
                        actor=who.subject if who else "UNKNOWN", event_type=kind,
                        note=json.dumps(note, ensure_ascii=False, separators=(",", ":")))


def record(repo, kind: str, *, status=None, **request) -> None:
    """
    요청 하나의 감사 행

    Args:
        repo: 저장소
        kind: API_REQUEST_STARTED · _ACCEPTED · _SUCCEEDED · _DENIED · _FAILED
        status: 응답 상태 코드 (시작 행은 None)
        **request: who·method·route·targets·request_id (controller가 요청 범위에서 꺼낸 값)
    """
    repo.record_finding_event(_event(kind, status=status, **request))


def record_read(repo, kind: str, *, status=None, **request) -> None:
    """
    개인정보 조회 행: 같은 사람·같은 경로·같은 대상이 PERSONAL_READ_AUDIT_MINUTES분 안에 남긴 줄이 없을 때만 쓴다

    화면이 주기적으로 다시 읽어도 조회 한 번으로 센다. 쓰지 못하면 예외가 올라가 응답 대신 503이 나간다.

    Args:
        repo: 저장소
        kind: API_REQUEST_SUCCEEDED · _ACCEPTED
        status: 응답 상태 코드
        **request: record와 같은 요청 값
    """
    who = request.get("who")
    key = (who.subject if who else None, request["route"], tuple(sorted(request["targets"].items())))
    now = dt.datetime.now(dt.UTC)
    window = dt.timedelta(minutes=PERSONAL_READ_AUDIT_MINUTES)
    with _READ_LOCK:
        last = _READ.get(key)
    if last is not None and now - last < window:
        return
    repo.record_finding_event(_event(kind, status=status, **request))
    # 한계: 묶음은 api 프로세스 메모리라 복제본·재시작마다 따로 센다 — 창 하나에 줄이 프로세스 수만큼 남을 수 있다(덜 남기지는 않는다)
    with _READ_LOCK:
        if len(_READ) >= 10_000:
            for old in [k for k, at in _READ.items() if now - at >= window]:
                del _READ[old]
        _READ[key] = now


def public(event):
    """
    요청 감사 행의 기록 당시 표시 값과 활동 기록. 원본 이벤트·해시 체인은 바꾸지 않는다.

    Args:
        event: 감사 행
    Returns:
        dict: schema 1 요청 행이면 표시 이름·이메일·activity, 그 밖에는 빈 dict
    """
    # 수집기가 적은 이름·역할을 사람 프로필로 투영하지 않는다.
    if collector_source(event) or event.target_type != "api_request":
        return {}
    try:
        data = json.loads(event.note or "")
    except (TypeError, ValueError):
        logger.debug("public: handled with a fallback", exc_info=True, extra=STACK_ONLY)
        return {}
    if not isinstance(data, dict) or data.get("schema") != 1:
        return {}
    return {"actor_name": data.get("name"), "actor_email": data.get("email"),
            "actor_profile_basis": "EVENT_SNAPSHOT",
            "activity": {key: data.get(key) for key in ("method", "route", "targets", "status", "client", "ip", "rows")}}
