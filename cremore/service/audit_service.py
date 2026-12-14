"""
감사 기록 조회와 해시 체인 무결성 검사

1. 감사 기록: 최근 행에 행위자 프로필과 대상 이름(연결 이름, 발견은 목록과 같은 가린 힌트, 요청 행은 경로 변수의
   지금 이름)을 붙인다. 요청 시작 행은 결과 행이 있으면 목록에서 접는다(결과가 없는 미완료 요청만 보인다).
   예전 설치가 감사 행 없이 남긴 연결 중지 근거는 그대로 드러내고, 행위자나 새 행을 지어내지 않는다
1-1. 이상 징후: 하루 개인정보 조회·내려받기가 많은 사람, 거절·실패가 반복된 행위자
2. 무결성 검사: 1분이 안 된 마지막 검사를 다시 쓰고, 아니면 한 번에 하나만 체인을 훑는다(돌고 있으면 429).
   밖에 둔 머리(anchor)는 그 결과 위에서 한 번 더 찾아 본다
3. 문제 인정: 사유가 비밀값이 아닌지 보고, 검사와 같은 잠금 안에서 체인에 묶이는 감사 행으로 남긴 뒤 마지막 검사를 버린다
4. 점검·보존: 점검 기록(점검자·기간·결과·조치)을 체인에 묶이는 감사 행으로, 보존·마지막 점검·시각 차 상태,
   사유를 받는 내려받기(내려받기도 사유·건수와 함께 감사 행)
"""

from __future__ import annotations

import datetime as _dt
import heapq
import json
import re
import threading
import time
import uuid
import weakref
from collections import Counter
from contextlib import closing
from itertools import islice
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from cremore.config import (
    AUDIT_CLOCK_SKEW_WARN_MS,
    AUDIT_EXPORT_MAX_ROWS,
    AUDIT_REVIEW_EVERY_DAYS,
    AUDIT_SIGNAL_BULK_READS,
    AUDIT_SIGNAL_BULK_ROWS,
    AUDIT_SIGNAL_FAILURES,
    AUDIT_WALK_CACHE_SECONDS,
    AUDIT_WORK_HOURS,
)
from cremore.engine.model.domain_model import FindingEvent
from cremore.engine.store.transaction import atomic
from cremore.service import audit_integrity_service as audit_integrity
from cremore.service.activity_audit_service import public as activity_public
from cremore.service.service_error import ServiceError
from cremore.utils.failure import FailureReason
from cremore.utils.time_format import isoformat as _iso

# 앱의 저장소마다 하나: 마지막 검사 결과와 그 시각, 검사를 한 번에 하나만 돌리는 잠금
_CHECKS: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()


def _checks(repo) -> dict:
    return _CHECKS.setdefault(repo, {"lock": threading.Lock(), "walk": None, "at": 0.0})


def audit_log(repo, limit: int) -> list[dict]:
    """
    최근 감사 기록

    행위자의 표시 값은 activity_audit_service가 요청 행의 기록 당시 스냅샷에서 읽는다.

    Args:
        repo: Repository
        limit: 개수 (1~1000으로 자른다)

    Returns:
        list[dict]: 감사 행, 최근 것부터
    """
    limit = max(1, min(limit, 1000))
    events = repo.list_events(limit)
    connections = repo.list_connections()
    rows = _project(repo, events, {c.id: c.name for c in connections})
    rows.extend(_recovered(repo, connections))
    return sorted(rows, key=_order, reverse=True)[:limit]


def _project(repo, events, connection_names, settings=None):
    names = _request_names(repo, events, connection_names, settings)
    hints = repo.finding_credential_hints({e.target_id or e.finding_id for e in events
        if (e.target_type or "finding") == "finding" and (e.target_id or e.finding_id)})
    finding_names = {finding_id: " · ".join(value for value in (
        row["credential_type"], row["identifier_hint"]) if value) for finding_id, row in hints.items()}
    # 이름을 바꾸기 전에 쌓인 감사 행은 해시 체인에 들어 있어 고치지 않는다. 체인 검증은 원본 행을 읽고, 여기서만 지금 이름으로 보인다
    return [{
        "id": str(e.id),
        "actor_id": e.actor,
        # 발견의 이벤트는 읽는 쪽이 이미 아는 FINDING_ 접두사를 유지한다. 그 밖의 대상은 자기 동작 이름을 쓴다
        # ("FINDING_CONNECTION_STOPPED"는 엉뚱한 것을 가리킨다)
        "action": f"FINDING_{e.event_type}" if (e.target_type or "finding") == "finding" else e.event_type,
        "target_type": e.target_type or "finding",
        "target_id": str(e.target_id or e.finding_id or ""),
        "target_name": connection_names.get(e.target_id) if e.target_type == "connection" else
            finding_names.get(e.target_id or e.finding_id) if (e.target_type or "finding") == "finding" else None,
        "from_status": e.from_status,
        "to_status": e.to_status,
        "note": e.note,
        "created_at": _iso(e.created_at) or "",
        **_named(activity_public(e), names),
    } for e in events]


def _named(row, names):
    """요청 행의 경로 변수 값 옆에 지금 이름(target_names)을 붙인다"""
    targets = (row.get("activity") or {}).get("targets") or {}
    found = {key: names[key][value] for key, value in targets.items() if value in names.get(key, {})}
    return {**row, "target_names": found} if found else row


def _request_names(repo, events, connection_names, settings):
    """한 쪽의 요청 행이 가리키는 연결의 지금 이름을 한 번에 찾는다"""
    wanted = {}
    for event in events:
        if event.target_type != "api_request":
            continue
        for key, value in ((activity_public(event).get("activity") or {}).get("targets") or {}).items():
            wanted.setdefault(key, set()).add(value)
    if not wanted:
        return {}
    return {"connection_id": {value: connection_names[uuid.UUID(value)] for value in wanted.get("connection_id", ())
                              if _uuid_or_none(value) in connection_names}}


def _uuid_or_none(value):
    try:
        return uuid.UUID(str(value))
    except ValueError:
        return None


def _recovered(repo, connections):
    connections = [c for c in connections if (c.credential_evidence or {}).get("revoked_at")]
    recorded_stops = repo.audit_store().recorded_stops([c.id for c in connections]) if connections else set()
    rows = []
    # 예전 설치는 감사 행 없이 연결 중지 근거만 저장했다. 그 근거를 그대로 드러내고 행위자나 새 이벤트를 지어내지 않는다
    for connection in connections:
        evidence = connection.credential_evidence or {}
        if not evidence.get("revoked_at") or connection.id in recorded_stops:
            continue
        rows.append({
            "id": f"connection-stop-record:{connection.id}",
            "actor_id": evidence.get("revoked_by") or "UNKNOWN",
            "action": "CONNECTION_STOPPED", "target_type": "connection",
            "target_id": str(connection.id), "target_name": connection.name,
            "from_status": None, "to_status": "DISABLED",
            "note": evidence.get("revocation_reason"),
            "created_at": str(evidence["revoked_at"]),
            "recovered_from_connection": True,
        })

    return rows


def _order(row):
    try:
        stamp = _dt.datetime.fromisoformat(row["created_at"])
        stamp = stamp if stamp.tzinfo else stamp.replace(tzinfo=_dt.UTC)
    except (ValueError, TypeError):
        stamp = _dt.datetime.min.replace(tzinfo=_dt.UTC)
    return stamp, bool(row.get("recovered_from_connection")), row["id"]


def _cursor(value):
    if not value:
        return None
    try:
        at, key = value.split("|", 1)
        stamp = _dt.datetime.fromisoformat(at)
        if stamp.tzinfo is None:
            raise ValueError
        prefix = "connection-stop-record:"
        uuid.UUID(key.removeprefix(prefix))
        return stamp, key.startswith(prefix), key
    except ValueError as exc:
        raise ServiceError(FailureReason.INVALID, "Invalid audit cursor") from exc


_SYSTEM_ACTORS = frozenset({
    "system", "scanner", "worker", "api", "migration", "metadata-schedule",
    "aws-inventory", "aws-inventory-migration", "aws-inventory-schedule",
})


def _actor_group(actor: str) -> str | None:
    """기록에 남은 수행자로 구분한다. 확인할 수 없는 호출은 전체에서만 보인다."""
    if actor == "operator":
        return "operator"
    if actor in _SYSTEM_ACTORS or actor.startswith(("system:", "collector:", "machine:")):
        return "system"
    return None


def history_facets(repo, since, until, actors=()):
    """기간 전체의 종류별 건수(요청은 결과 행 하나로 센다). 예전 연결 중지 근거도 한 번만 센다. actors가 있으면 그 행위자만"""
    counts = [Counter(), Counter(), Counter()]
    for action, actor, target, n in repo.audit_store().history_facets(since, until, actors):
        for group, value in zip(counts, (action, actor, target), strict=True):
            group[value] += n
    for row in _recovered(repo, repo.list_connections()):
        stamp = _order(row)[0]
        if (not since or stamp >= since) and (not until or stamp < until) and (not actors or row["actor_id"] in actors):
            for group, key in zip(counts, ("action", "actor_id", "target_type"), strict=True):
                group[row[key]] += 1
    # 사람 요청의 수행자는 고정 operator다. 기간·수행자 필터에 남은 경우만 한 명으로 센다.
    people = int("operator" in counts[1])
    return {"action": counts[0], "actor": counts[1], "target": counts[2], "total": sum(counts[0].values()),
            "people": people, "actor_groups": {actor: _actor_group(actor) for actor in counts[1]}}


def history_page(repo, *, since=None, until=None, actions=(), actors=(), targets=(), q="", aliases=(),
                 cursor=None, limit=50, record_id=None, before_id=None, subject=None, settings=None, actor_group=None):
    """
    공개 행에 표시할 이름·HTTP 결과까지 검색한 후 페이지를 자른다

    요청 시작 행은 결과 행이 있으면 건너뛴다(작업 필터로 시작 행을 고른 경우는 그대로). subject는 대상 ID 하나 —
    그 대상의 감사 행과 그 대상을 경로에 둔 요청 행을 함께 고른다.
    """
    if before_id and not cursor:
        if "|" in before_id:
            cursor = before_id
        else:
            try:
                event_id = uuid.UUID(before_id)
            except ValueError as exc:
                raise ServiceError(FailureReason.INVALID, "Invalid audit cursor") from exc
            stamp = repo.audit_store().event_time(event_id)
            if stamp is None:
                raise ServiceError(FailureReason.INVALID, "Unknown audit cursor")
            cursor = stamp.isoformat() + "|" + str(event_id)
    before = _cursor(cursor)
    # 고정된 사람 ID는 DB에서 먼저 좁힌다. 명시한 수행자·본인 조건과는 교집합이다.
    if actor_group == "operator" and not actors:
        actors = ("operator",)
    filters = (actions, actors, targets)
    needle = q.strip().casefold()
    alias_set = set(aliases)
    connections = repo.list_connections()
    names = {row.id: row.name for row in connections}

    def matches(row):
        if actor_group and _actor_group(row["actor_id"]) != actor_group:
            return False
        if record_id and row["id"] != record_id:
            return False
        activity = row.get("activity") or {}
        codes = [row[key] for key in ("action", "actor_id", "target_type")]
        if any(values and code not in values for code, values in zip(codes, filters, strict=True)):
            return False
        if not needle or any(f"{key}:{value}" in alias_set for key, value in zip(("action", "actor", "target"), codes, strict=True)):
            return True
        fields = [*codes, row["action"].replace("_", " "), row["target_id"], row["target_name"], row.get("actor_name"),
                  row.get("actor_email"), row["note"] if not activity else "", activity.get("method"), activity.get("route"),
                  f"HTTP {activity['status']}" if activity.get("status") is not None else "", activity.get("ip"),
                  *(row.get("target_names") or {}).values()]
        return needle in " ".join(str(value) for value in fields if value).casefold()

    def persisted(bound):
        try:
            event_id = uuid.UUID(record_id) if record_id else None
        except ValueError:
            return
        size = max(limit + 1, 200)
        fold = "API_REQUEST_STARTED" not in (actions or ())
        sql_limit = None if needle or fold or actor_group else limit + 1
        finished = set()  # 이 쪽에서 이미 본 결과 행의 요청 ID (최신 순이라 결과가 시작보다 먼저 온다)
        # 시스템 작업을 찾을 때 사람의 요청 행까지 모두 읽고 표시용으로 변환하지 않는다.
        exclude_actor = "operator" if actor_group == "system" else None
        with closing(bound.audit_store().history_batches(since, until, before, filters, event_id, sql_limit, size,
                                                         subject, exclude_actor=exclude_actor)) as batches:
            for events in batches:
                if fold:
                    finished.update(e.target_id for e in events if e.target_type == "api_request"
                                    and e.event_type != "API_REQUEST_STARTED")
                    pending = [(e.target_id, e.created_at) for e in events if e.event_type == "API_REQUEST_STARTED"
                               and e.target_id not in finished]
                    finished.update(bound.audit_store().finished_requests(pending))
                    events = [e for e in events if e.event_type != "API_REQUEST_STARTED" or e.target_id not in finished]
                yield from (row for row in _project(bound, events, names, settings) if matches(row))

    recovered = []
    for row in _recovered(repo, connections) if not subject else ():
        key = _order(row)
        if (not before or key < before) and (not since or key[0] >= since) and (not until or key[0] < until) and matches(row):
            recovered.append(row)
    with atomic(repo) as bound, closing(persisted(bound)) as stream:
        combined = heapq.merge(stream, sorted(recovered, key=_order, reverse=True), key=_order, reverse=True)
        items = list(islice(combined, limit + 1))
    for row in items[:limit]:
        row["actor_group"] = _actor_group(row["actor_id"])
    last = items[limit - 1] if len(items) > limit else None
    return {"items": items[:limit], "next_cursor": (_order(last)[0].isoformat() + "|" + last["id"]) if last else None}


def signals(repo, since, until, actors=(), zone="UTC") -> dict:
    """
    기간 안의 이상 징후 후보: 하루 개인정보 조회·내려받기가 많은 사람, 거절·실패가 반복된 행위자, 업무시간
    (AUDIT_WORK_HOURS, 평일) 밖에 행위한 사람. 하루와 업무시간은 보는 사람의 시간대(zone)로 나눈다

    Args:
        repo: Repository
        since·until: 기간 (시간대가 있는 시각)
        actors: 이 행위자만 (비면 모두)
        zone: IANA 시간대 이름 (모르는 이름이면 INVALID)

    Returns:
        dict: {"bulk": [...], "failures": [...], "off_hours": [...], "thresholds": {...}} — 행마다 행위자 이름·이메일
    """
    try:
        ZoneInfo(zone)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ServiceError(FailureReason.INVALID, "Unknown time zone") from exc
    found = repo.audit_store().activity_signals(since, until, bulk_reads=AUDIT_SIGNAL_BULK_READS,
                                                bulk_rows=AUDIT_SIGNAL_BULK_ROWS, failures=AUDIT_SIGNAL_FAILURES, actors=actors,
                                                zone=zone, work_hours=AUDIT_WORK_HOURS)

    def shown(row):
        name = row.pop("name", None)  # 요청 행 note에 기록한 기계 신원의 표시 이름
        return {**{k: _iso(v) if isinstance(v, _dt.datetime) else v for k, v in row.items()},
                "actor_name": name, "actor_email": None}

    return {**{key: [shown(row) for row in rows] for key, rows in found.items()},
            "thresholds": {"bulk_reads": AUDIT_SIGNAL_BULK_READS, "bulk_rows": AUDIT_SIGNAL_BULK_ROWS,
                           "failures": AUDIT_SIGNAL_FAILURES, "work_hours": list(AUDIT_WORK_HOURS)}}


REVIEW_EVENT = "AUDIT_REVIEW_RECORDED"
EXPORT_EVENT = "AUDIT_EXPORTED"
REVIEW_RESULTS = ("NO_ISSUES", "ACTION_TAKEN", "FOLLOW_UP")


def _no_secret(ctx, *texts):
    from cremore.service.response_report_service import credential_types as _credentials_in

    if any(text and _credentials_in(ctx.orchestrator, text) for text in texts):
        raise ServiceError(FailureReason.INVALID, "TEXT_CONTAINS_CREDENTIAL: the text looks like it holds a secret value")


def record_review(ctx, actor: str, *, since, until, result: str, findings: str, actions: str) -> dict:
    """
    감사 기록 점검 한 번을 남긴다 (점검자·점검한 기간·결과·발견한 것·한 조치, 체인에 묶이는 감사 행)

    Args:
        ctx: AppContext (글에 비밀값이 있는지 보는 탐지 엔진)
        actor: 점검한 관리자
        since·until: 점검한 기간
        result: REVIEW_RESULTS 가운데 하나
        findings·actions: 발견한 것과 한 조치 (평문)

    Returns:
        dict: {"id", "created_at"}
    """
    _no_secret(ctx, findings, actions)
    note = {"schema": 1, "since": _iso(since), "until": _iso(until), "result": result, "findings": findings, "actions": actions}
    event = ctx.repo.record_finding_event(FindingEvent(
        target_type="audit_review", target_id=uuid.uuid4(), actor=actor, event_type=REVIEW_EVENT,
        note=json.dumps(note, ensure_ascii=False, separators=(",", ":"))))
    return {"id": str(event.id), "created_at": _iso(event.created_at)}


def status(repo, now=None) -> dict:
    """
    보존·점검·시각 상태: 지우지 않는 보존과 가장 오래된 기록, 마지막 점검과 다음 점검일, API와 DB의 시각 차

    Returns:
        dict: {"retention": {"policy", "oldest_at"}, "review": {"every_days", "last", "due_at", "overdue"},
            "clock": {"server_at", "db_at", "skew_ms", "warn_ms"}}
    """
    found = repo.audit_store().keeping(REVIEW_EVENT)
    server_at = now or _dt.datetime.now(_dt.UTC)
    last = found["last_review"]
    review = None
    if last is not None:
        try:
            data = json.loads(last.note or "{}")
        except ValueError:
            data = {}
        review = {"id": str(last.id), "at": _iso(last.created_at), "actor_id": last.actor, "actor_name": None,
                  **{key: data.get(key) for key in ("since", "until", "result", "findings", "actions")}}
    due = (last.created_at + _dt.timedelta(days=AUDIT_REVIEW_EVERY_DAYS)) if last is not None else None
    db_at = found["db_at"]
    return {"retention": {"policy": "KEEP", "oldest_at": _iso(found["oldest_at"])},
            "review": {"every_days": AUDIT_REVIEW_EVERY_DAYS, "last": review, "due_at": _iso(due),
                       "overdue": due is None or due < server_at},
            "clock": {"server_at": _iso(server_at), "db_at": _iso(db_at),
                      "skew_ms": round(abs((server_at - db_at).total_seconds()) * 1000) if db_at else None,
                      "warn_ms": AUDIT_CLOCK_SKEW_WARN_MS}}


EXPORT_FIELDS = ("created_at", "actor_id", "actor_name", "actor_email", "ip", "action", "method", "route", "targets",
                 "status", "target_type", "target_id", "target_name", "from_status", "to_status", "note")


def export(ctx, actor: str, *, reason: str, scope: dict) -> dict:
    """
    감사 기록을 사유와 함께 내려받는다 — 먼저 사유·건수·기간을 감사 행으로 남기고(못 남기면 내려주지 않는다) 행을 준다

    Args:
        ctx: AppContext
        actor: 내려받는 사람
        reason: 내려받는 사유 (평문, 비밀값이 아닌지 본다)
        scope: history_page에 넘길 조건 (since·until·actions·actors·actor_group·targets·subject)

    Returns:
        dict: {"items": [EXPORT_FIELDS 행], "truncated": AUDIT_EXPORT_MAX_ROWS에서 잘렸는지}
    """
    _no_secret(ctx, reason)
    rows, cursor = [], None
    while len(rows) <= AUDIT_EXPORT_MAX_ROWS:
        page = history_page(ctx.repo, limit=1000, cursor=cursor, settings=ctx.settings, **scope)
        rows.extend(page["items"])
        cursor = page["next_cursor"]
        if not cursor:
            break
    truncated = len(rows) > AUDIT_EXPORT_MAX_ROWS
    rows = rows[:AUDIT_EXPORT_MAX_ROWS]
    note = {"schema": 1, "reason": reason, "rows": len(rows), "truncated": truncated,
            "since": _iso(scope.get("since")), "until": _iso(scope.get("until"))}
    ctx.repo.record_finding_event(FindingEvent(
        target_type="audit_export", target_id=uuid.uuid4(), actor=actor, event_type=EXPORT_EVENT,
        note=json.dumps(note, ensure_ascii=False, separators=(",", ":"))))

    def flat(row):
        activity = row.get("activity") or {}
        return {"created_at": row["created_at"], "actor_id": row["actor_id"], "actor_name": row.get("actor_name"),
                "actor_email": row.get("actor_email"), "ip": activity.get("ip"), "action": row["action"],
                "method": activity.get("method"), "route": activity.get("route"),
                "targets": json.dumps({**activity.get("targets", {}), **{f"{k}_name": v for k, v in (row.get("target_names") or {}).items()}},
                                      ensure_ascii=False) if activity.get("targets") else None,
                "status": activity.get("status"), "target_type": row["target_type"], "target_id": row["target_id"],
                "target_name": row["target_name"], "from_status": row["from_status"], "to_status": row["to_status"],
                "note": None if activity else row["note"]}

    return {"items": [flat(row) for row in rows], "truncated": truncated}


def _walked(repo, settings, fresh: bool = False) -> dict:
    """1분이 안 된 마지막 검사를 다시 쓰고, 아니면 체인을 한 번 훑는다. 동시에 둘은 돌지 않는다 (돌고 있으면 429)"""
    checks = _checks(repo)
    if not fresh and checks["walk"] is not None and time.monotonic() - checks["at"] < AUDIT_WALK_CACHE_SECONDS:
        return checks["walk"]
    if not checks["lock"].acquire(blocking=False):
        raise ServiceError(FailureReason.RATE_LIMITED, "AUDIT_CHECK_RUNNING: an integrity check is running; try again shortly")
    try:
        checks["walk"], checks["at"] = audit_integrity.walk(repo, settings), time.monotonic()
        return checks["walk"]
    finally:
        checks["lock"].release()


def integrity_check(repo, settings, anchor_seq: int | None, anchor_mac: str | None, *, problem_offset=0) -> dict:
    """
    감사 기록 해시 체인 검사, CreMore 밖에 둔 머리(anchor)와도 맞춰 볼 수 있다

    Args:
        repo: Repository
        settings: cremore.config.Settings (체인 키)
        anchor_seq: 밖에 둔 머리의 체인 위치 (anchor_mac과 함께만)
        anchor_mac: 그 위치의 체인 MAC (소문자 16진수 64자)

    Returns:
        dict: 검사 결과 (상태, 확인한 위치, 머리, 문제 목록, anchor 상태)
    """
    if (anchor_seq is None) != (anchor_mac is None):
        raise ServiceError(FailureReason.INVALID, "ANCHOR_INVALID: give both anchor_seq and anchor_mac")
    anchor = None
    if anchor_seq is not None:
        if anchor_seq < 1 or not re.fullmatch(r"[0-9a-f]{64}", anchor_mac or ""):
            raise ServiceError(FailureReason.INVALID, "ANCHOR_INVALID: anchor_seq is a chain position, anchor_mac 64 lowercase hex digits")
        anchor = (anchor_seq, anchor_mac)
    report = _walked(repo, settings)
    # 검사한 머리보다 앞선 임의의 위치를 줄 때마다 체인 전체를 다시 걷지 않게, 그 위치에 실제 행이 생겼을 때만 새로 검사한다
    if (anchor and anchor[0] > report["verified_through"]
            and repo.audit_macs_at([anchor[0]]).get(anchor[0]) is not None):
        report = _walked(repo, settings, fresh=True)
    ordered = sorted(report["_problems"], key=lambda item: item["acknowledged"])
    end = problem_offset + audit_integrity.LISTED
    page = audit_integrity.with_anchor(repo, report, anchor)
    return {**page, "problems": ordered[problem_offset:end], "problem_offset": problem_offset,
            "problems_retained": len(ordered), "next_problem_offset": end if end < len(ordered) else None,
            "prev_problem_offset": max(0, problem_offset - audit_integrity.LISTED) if problem_offset else None}


def acknowledge(ctx, actor: str, items: list[str], reason: str) -> dict:
    """
    지금 열린 체인 문제를 지금 모습 그대로 인정한다 (인정도 체인에 묶이는 감사 행)

    Args:
        ctx: AppContext (사유에 비밀값이 있는지 보는 탐지 엔진을 쓴다)
        actor: 인정한 관리자
        items: 마지막 검사가 문제마다 준 ack 키
        reason: 사유 (평문)

    Returns:
        dict: {"acknowledged": 인정한 문제 수}
    """
    from cremore.service.response_report_service import credential_types as _credentials_in

    repo, settings = ctx.repo, ctx.settings
    if _credentials_in(ctx.orchestrator, reason):
        raise ServiceError(FailureReason.INVALID, "TEXT_CONTAINS_CREDENTIAL: the reason looks like it holds a secret value")
    checks = _checks(repo)
    if not checks["lock"].acquire(blocking=False):
        raise ServiceError(FailureReason.RATE_LIMITED, "AUDIT_CHECK_RUNNING: an integrity check is running; try again shortly")
    try:
        audit_integrity.acknowledge(repo, settings, actor, items, reason)
    except ValueError as exc:
        raise ServiceError(FailureReason.INVALID, f"{exc}: acknowledge only problems open now, as the last check named them") from None
    finally:
        checks["lock"].release()
    checks["walk"] = None
    return {"acknowledged": len(items)}
