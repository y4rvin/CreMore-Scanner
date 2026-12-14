"""CloudTrail 최근 기록을 먼저 반영하고 과거 기록은 같은 위치부터 이어 읽는다.

1. 리전마다 최근 갱신과 과거 수집의 기간·cursor를 따로 고정한다.
2. 최근 기록을 우선하고 독립 리전의 AWS 요청만 병렬로 읽는다.
3. 승인 재검사 뒤 관측과 다음 위치를 원자적으로 저장한다. 중복 검사는 DB 색인이 맡는다.
4. 회차 처리량을 넘으면 실행기를 양보한다. 총 건수 때문에 뒤쪽 이력을 버리지 않는다.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from datetime import UTC, datetime, timedelta
from time import monotonic, sleep

from cremore.config import (
    AWS_CLOUDTRAIL_CURSOR_HISTORY_SIZE,
    AWS_CLOUDTRAIL_FULL_RECONCILE_SECONDS,
    AWS_CLOUDTRAIL_LOCAL_CHECKPOINT_INTERVAL_SECONDS,
    AWS_CLOUDTRAIL_PAGES_PER_TURN,
    AWS_CLOUDTRAIL_RECENT_SECONDS,
    AWS_CLOUDTRAIL_RECONCILE_DAYS,
    AWS_CLOUDTRAIL_RECONCILE_SECONDS,
    AWS_CLOUDTRAIL_REFRESH_OVERLAP_SECONDS,
    AWS_CLOUDTRAIL_REGION_CONCURRENCY,
    AWS_CLOUDTRAIL_TURN_SECONDS,
    AWS_LOOKUP_EVENTS_INTERVAL_SECONDS,
    AWS_USAGE_PAGE_SIZE,
)
from cremore.engine.aws import cloudtrail_usage_sync as history
from cremore.engine.aws.account_access_checker import AccessBlockedError
from cremore.engine.aws.scanner_identity_engine import is_login_required
from cremore.engine.coverage.collection_budget_engine import CollectionLimitError
from cremore.engine.model.task_state_engine import safe_task_state
from cremore.utils.failure import error_code
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)


def _window(start, end):
    """재개 중 조회 범위가 바뀌지 않도록 고정 구간을 만든다."""
    return {"start": start.isoformat(), "end": end.isoformat(), "cursor": None,
            "cursor_hashes": [], "done": start >= end, "failed": False, "reasons": [],
            "requests": 0, "events_read": 0, "cursor_restarted": False}


def initial_state(spec, end):
    """선택한 기간의 최근 기록부터 읽는 초기 상태를 만든다.

    Args:
        spec: 승인된 Event History 수집 명세.
        end: 시간대가 있는 첫 조회 종료 시각.

    Returns:
        dict: 리전별 최근·과거 cursor와 공개 가능한 진행 상태.
    """
    if spec.cloudtrail_source not in ("event_history", "s3_history") or end.tzinfo is None:
        raise ValueError("EVENT_HISTORY_WINDOW_REQUIRED")
    end = end.astimezone(UTC)
    start = end - timedelta(days=spec.window_days)
    recent = max(start, end - timedelta(seconds=AWS_CLOUDTRAIL_RECENT_SECONDS))
    return {"schema_version": 1, "window_start": start.isoformat(), "window_end": end.isoformat(),
            "regions": {region: {"recent": _window(recent, end), "backfill": _window(start, recent),
                "covered_start": None, "covered_end": None} for region in spec.regions},
            "full_end": None, "reconcile_target": end.isoformat(), "last_committed_at": None,
            "run_id": None, "run_sequence": 0, "requests": 0, "events_read": 0,
            "observations": 0, "reconciliation": 0, "data_reasons": [],
            "reasons": ["RECENT_COLLECTION_PENDING", "BACKFILL_PENDING"],
            "next_region": 0, "recent_ready": False, "scope_complete": False,
            "status": "PARTIAL", "mode": "RECENT"}


def _summarize(state):
    """관측의 존재와 전체 기간을 읽었다는 근거를 구별한다."""
    regions = list(state["regions"].values())
    recent = all(row["recent"]["done"] and not row["recent"]["failed"] for row in regions)
    backfill = all(row["backfill"]["done"] and not row["backfill"]["failed"] for row in regions)
    reasons = set(state.get("data_reasons", ()))
    for row in regions:
        for name in ("recent", "backfill"):
            reasons.update(row[name]["reasons"])
    if not recent:
        reasons.add("RECENT_COLLECTION_PENDING")
    if not backfill:
        reasons.add("BACKFILL_PENDING")
    start, end = datetime.fromisoformat(state["window_start"]), datetime.fromisoformat(state["window_end"])
    complete = recent and backfill and all(row["covered_start"] and row["covered_end"]
        and datetime.fromisoformat(row["covered_start"]) <= start
        and datetime.fromisoformat(row["covered_end"]) >= end for row in regions)
    state.update(recent_ready=recent, scope_complete=bool(complete), reasons=sorted(reasons),
                 status="COMPLETE" if complete and not reasons else "PARTIAL")
    if not state.get("last_committed_at") and any(row[name]["failed"] for row in regions for name in ("recent", "backfill")):
        state["status"] = "FAILED"
    if complete and state.get("reconcile_target"):
        state["full_end"] = state.pop("reconcile_target")
        # 처음 수집(reconcile_full 없음)과 전체 대조가 끝난 때만 마지막 전체 대조 시각을 옮긴다
        if state.pop("reconcile_full", True):
            state["full_reconcile_end"] = state["full_end"]


def read_ranges(state):
    """리전마다 선택 기간 안에서 끝까지 읽은 구간과 아직 읽지 못한 구간을 만든다.

    끝까지 읽은 구간은 마지막 페이지까지 읽은 조회 구간을 이어 붙인 것이다(_complete_window). 기간의 나머지는 실패·진행
    중·시작 전 어느 것이든 읽지 못한 구간이다. Event History는 계정·리전마다 최근 90일 관리 이벤트만 주므로 그보다
    오래된 구간은 다시 읽을 수 없다.

    Args:
        state: 연결의 CloudTrail 진행 상태.

    Returns:
        tuple[list[dict], list[dict]]: 읽은 구간과 읽지 못한 구간, 둘 다 리전 이름순의 {region, start, end}(ISO 시각).
    """
    start, end = datetime.fromisoformat(state["window_start"]), datetime.fromisoformat(state["window_end"])
    read, unread = [], []
    for region in sorted(state["regions"]):
        row = state["regions"][region]
        low = max(start, datetime.fromisoformat(row["covered_start"])) if row.get("covered_start") else end
        high = min(end, datetime.fromisoformat(row["covered_end"])) if row.get("covered_end") else start
        gaps = [(start, end)]
        if low < high:
            read.append({"region": region, "start": low.isoformat(), "end": high.isoformat()})
            gaps = [(start, low), (high, end)]
        unread += [{"region": region, "start": a.isoformat(), "end": b.isoformat()} for a, b in gaps if a < b]
    return read, unread


def prepare_queries(state, spec, now, *, new_job=False):
    """최근 갱신과 하루 한 번의 과거 대조를 준비하되 미완료 cursor는 유지한다.

    Args:
        state: 저장소에서 복원한 현재 승인 세대의 상태.
        spec: 승인된 리전·조회 기간·수집 주기.
        now: 시간대가 있는 현재 시각.
        new_job: 새 부모 작업이면 이전 작업에서 실패한 구간을 다시 시도한다.

    Returns:
        None: 필요한 새 구간만 state에 반영한다.
    """
    end = now.astimezone(UTC)
    period = timedelta(minutes=spec.schedule_minutes) if spec.schedule_minutes else timedelta(seconds=AWS_CLOUDTRAIL_REFRESH_OVERLAP_SECONDS)
    recent_done = all(row["recent"]["done"] for row in state["regions"].values())
    previous_end = datetime.fromisoformat(state["window_end"])
    if recent_done and (new_job or end - previous_end >= period):
        start = end - timedelta(days=spec.window_days)
        for row in state["regions"].values():
            previous = row["recent"]
            query_start = datetime.fromisoformat(previous["start"] if previous["failed"] else previous["end"])
            row["recent"] = _window(max(start, query_start - timedelta(seconds=AWS_CLOUDTRAIL_REFRESH_OVERLAP_SECONDS)), end)
        state.update(window_start=start.isoformat(), window_end=end.isoformat())
    if new_job:
        for row in state["regions"].values():
            for name in ("recent", "backfill"):
                window = row[name]
                if window["failed"]:
                    window.update(done=False, failed=False, reasons=[], cursor_restarted=False)
    full_end = state.get("full_end")
    if (full_end and not state.get("reconcile_target")
            and end - datetime.fromisoformat(full_end) >= timedelta(seconds=AWS_CLOUDTRAIL_RECONCILE_SECONDS)):
        # 매일은 최근 AWS_CLOUDTRAIL_RECONCILE_DAYS일만, AWS_CLOUDTRAIL_FULL_RECONCILE_SECONDS마다 한 번 전체 기간을
        # 대조한다(Event History 이벤트는 바뀌지 않고 늦은 전달은 며칠 안이다). 마지막 전체 대조를 모르면 전체부터 한다.
        last_full = state.get("full_reconcile_end")
        full = (last_full is None or end - datetime.fromisoformat(last_full)
                >= timedelta(seconds=AWS_CLOUDTRAIL_FULL_RECONCILE_SECONDS))
        days = spec.window_days if full else min(spec.window_days, AWS_CLOUDTRAIL_RECONCILE_DAYS)
        for row in state["regions"].values():
            row["backfill"] = _window(end - timedelta(days=days),
                                      end - timedelta(seconds=AWS_CLOUDTRAIL_RECENT_SECONDS))
        if full:
            # 이전에 못 읽은 이벤트가 기간 밖으로 나가거나 다음 전체 대조에서 복구되면 영구 실패로 남기지 않는다.
            # 일부 기간만 읽는 대조는 그 밖의 알려진 누락을 확인하지 않으므로 사유를 비우지 않는다(회차도 그대로)
            state.update(reconciliation=state.get("reconciliation", 0) + 1, data_reasons=[])
        state.update(reconcile_target=end.isoformat(), reconcile_full=full)
    _summarize(state)


def _record_observations(event, spec, start, end, region, fingerprint_key, reasons):
    """원문을 저장하지 않고 기존 CloudTrail 해석기의 허용 목록만 사용한다."""
    raw = event.get("CloudTrailEvent", "") if isinstance(event, dict) else None
    if not isinstance(raw, str):
        reasons.add("EVENT_METADATA_MALFORMED")
        return []
    if len(raw.encode()) > spec.max_value_bytes:
        reasons.add("EVENT_SIZE_LIMIT")
        return []
    try:
        record = json.loads(raw)
        return history.event_observations(record, spec, event_id=event.get("EventId", ""),
            region=region, source="EVENT_HISTORY", start=start, end=end, fingerprint_key=fingerprint_key, reasons=reasons)
    except (ValueError, TypeError, RecursionError) as exc:
        logger.debug("CloudTrail 이벤트를 해석하지 못했습니다: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        # 이벤트 원문·검증 입력은 남기지 않고 다시 찾을 수 있는 이벤트 ID만 남긴다
        identifier = event.get("EventId", "")
        identifier = identifier if isinstance(identifier, str) and re.fullmatch(r"[A-Za-z0-9-]{1,128}", identifier) else "UNKNOWN"
        reason = str(exc) if re.fullmatch(r"[A-Z_]{1,96}", str(exc)) else type(exc).__name__
        logger.warning("CloudTrail event metadata rejected: event_id=%s region=%s reason=%s",
                       identifier, region, reason)
        reasons.add("EVENT_METADATA_MALFORMED")
        return []


def _next_query(state, regions, excluded=()):
    """최근 구간을 먼저, 같은 단계 안에서는 리전을 번갈아 선택한다."""
    for name in ("recent", "backfill"):
        for offset in range(len(regions)):
            index = (state["next_region"] + offset) % len(regions)
            region = regions[index]
            if region not in excluded and not state["regions"][region][name]["done"]:
                state["next_region"] = (index + 1) % len(regions)
                state["mode"] = "RECENT" if name == "recent" else "BACKFILL"
                return region, name
    return None


def _complete_window(row, name):
    """빈 구간도 실제 마지막 페이지를 읽은 뒤에만 기간 근거에 합친다."""
    window = row[name]
    window.update(done=True, cursor=None, cursor_hashes=[])
    start, end = datetime.fromisoformat(window["start"]), datetime.fromisoformat(window["end"])
    if row["covered_start"] is None:
        row.update(covered_start=start.isoformat(), covered_end=end.isoformat())
    else:
        previous_start, previous_end = datetime.fromisoformat(row["covered_start"]), datetime.fromisoformat(row["covered_end"])
        if start <= previous_end and end >= previous_start:
            row.update(covered_start=min(start, previous_start).isoformat(), covered_end=max(end, previous_end).isoformat())
        elif previous_end < start:
            # 오래 중단돼 이전 관측 구간과 떨어졌다면 새 구간부터 이어 붙인다. 사이의 공백을 완료로 보지는 않는다.
            row.update(covered_start=start.isoformat(), covered_end=end.isoformat())


def _commit_response(spec, state, region, name, params, response, maximum, *,
                     checkpoint, save, last_request, fingerprint_key):
    """조정자만 응답을 검증하고 관측·cursor를 원자적으로 저장한다."""
    checkpoint()
    window = state["regions"][region][name]
    metadata = response.get("ResponseMetadata") if isinstance(response, dict) else None
    if isinstance(metadata, dict) and metadata.get("RetryAttempts"):
        last_request[region] = monotonic()
    events = response.get("Events") if isinstance(response, dict) else None
    following = response.get("NextToken") if isinstance(response, dict) else None
    if (not isinstance(events, list) or len(events) > maximum
            or following is not None and (not isinstance(following, str) or len(following) > 4096)):
        window.update(done=True, failed=True, reasons=["EVENT_HISTORY_COLLECTION_FAILED"])
        _summarize(state)
        save([], state)
        return 0
    reasons, items = set(window["reasons"]), []
    for event in events:
        items.extend(_record_observations(event, spec, params["StartTime"], params["EndTime"],
                                          region, fingerprint_key, reasons))
    state["events_read"] += len(events)
    window["events_read"] += len(events)
    window["reasons"] = sorted(reasons)
    state["data_reasons"] = sorted(set(state["data_reasons"]) | reasons)
    if following:
        signature = hashlib.sha256(following.encode()).hexdigest()
        if signature in window["cursor_hashes"]:
            window.update(done=True, failed=True, reasons=sorted(reasons | {"PAGINATION_LOOP"}))
        else:
            window["cursor_hashes"].append(signature)
            window["cursor_hashes"] = window["cursor_hashes"][-AWS_CLOUDTRAIL_CURSOR_HISTORY_SIZE:]
            window["cursor"] = following
            try:
                safe_task_state(state)
            except ValueError:
                window.update(done=True, failed=True, cursor_hashes=[], reasons=sorted(reasons | {"PAGINATION_STATE_LIMIT"}))
    else:
        _complete_window(state["regions"][region], name)
    state["last_committed_at"] = datetime.now(UTC).isoformat()
    _summarize(state)
    save(items, state)
    return len(events)


def _commit_failure(state, region, name, exc, *, checkpoint, save):
    """조회 실패는 해당 리전에만 남기고 승인·임대 실패는 전체 실행을 중단한다."""
    checkpoint()
    window = state["regions"][region][name]
    if isinstance(exc, (AccessBlockedError, CollectionLimitError)) or is_login_required(exc):
        raise exc
    if error_code(exc) == "InvalidNextTokenException" and window["cursor"] and not window["cursor_restarted"]:
        # AWS가 cursor를 만료시켜도 색인이 이미 저장한 이벤트를 중복으로 만들지 않는다.
        window.update(cursor=None, cursor_hashes=[], cursor_restarted=True)
    else:
        reason = "EVENT_HISTORY_COLLECTION_DENIED" if error_code(exc) in {
            "AccessDenied", "AccessDeniedException", "UnauthorizedOperation"} else "EVENT_HISTORY_COLLECTION_FAILED"
        window.update(done=True, failed=True, reasons=sorted(set(window["reasons"]) | {reason}))
        if name == "recent":
            state["regions"][region]["backfill"].update(done=True, failed=True, reasons=[reason])
    _summarize(state)
    save([], state)


def collect_history_slice(spec, client_factory, state, *, checkpoint, save, sleep_fn=sleep,
                          fingerprint_key=None, request_delay=None):
    """독립 리전의 AWS I/O를 병렬화하고 저장·승인·예산은 조정자 하나가 관리한다.

    Args:
        spec: 승인된 범위와 회차별 이벤트·요청 예산.
        client_factory: 조정자에서 생성하는 리전별 읽기 전용 AWS 클라이언트.
        state: 저장 콜백이 DB 결과로 제자리 갱신하는 영속 상태.
        checkpoint: 조정자에서 실행하는 임대·권한·연결 판 검사.
        save: 관측과 상태를 하나의 임대 트랜잭션에 저장하는 함수.
        sleep_fn: 호출 가능 시각까지 기다리는 함수.
        fingerprint_key: 세션 토큰 대조용 메모리상의 설치 키.
        request_delay: 계정·리전 공유 속도 예약 함수(region). 0이면 호출 가능.

    Returns:
        dict: 탐색 종료 여부와 전체 수집 상태·사유. 진행 중 요청은 저장 후 양보한다.
    """
    if spec.cloudtrail_source not in ("event_history", "s3_history"):
        raise ValueError("EVENT_HISTORY_SOURCE_REQUIRED")
    if spec.cloudtrail_session_token_fingerprints and (not fingerprint_key or len(fingerprint_key) < 32):
        state["data_reasons"] = sorted(set(state["data_reasons"]) | {"FINGERPRINT_KEY_REQUIRED"})
        fingerprint_key = None
    started, requests, events_read = monotonic(), 0, 0
    clients, last_request, ready_at, pending, prepared = {}, {}, {}, {}, {}
    width = min(AWS_CLOUDTRAIL_REGION_CONCURRENCY, len(spec.regions))
    # 스레드는 SDK 호출만 실행한다. 세션 갱신·권한 확인·DB 트랜잭션은 절대 넘기지 않는다.
    with ThreadPoolExecutor(max_workers=width, thread_name_prefix="cloudtrail-region") as pool:
        try:
            while True:
                checkpoint()
                for future in list(pending):
                    if not future.done():
                        continue
                    region, name, params, maximum = pending.pop(future)
                    try:
                        response = future.result()
                    except Exception as exc:
                        logger.debug("CloudTrail 페이지 조회 실패: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
                        _commit_failure(state, region, name, exc, checkpoint=checkpoint, save=save)
                    else:
                        events_read += _commit_response(spec, state, region, name, params, response, maximum,
                            checkpoint=checkpoint, save=save, last_request=last_request, fingerprint_key=fingerprint_key)
                    ready_at[region] = last_request[region] + AWS_LOOKUP_EVENTS_INTERVAL_SECONDS
                while (len(pending) + len(prepared) < width and requests < min(AWS_CLOUDTRAIL_PAGES_PER_TURN, spec.max_requests)
                       and monotonic() - started < AWS_CLOUDTRAIL_TURN_SECONDS):
                    # 진행 중 응답이 모두 꽉 차도 이벤트 예산을 넘지 않도록 먼저 예약한다.
                    remaining = spec.max_records - events_read - sum(row[3] for row in pending.values()) - sum(row[3] for row in prepared.values())
                    if remaining <= 0:
                        break
                    excluded = {row[0] for row in pending.values()} | set(prepared) | {
                        region for region, due in ready_at.items() if due > monotonic()}
                    selected = _next_query(state, spec.regions, excluded)
                    if selected is None:
                        break
                    region, name = selected
                    checkpoint()
                    try:
                        if region not in clients:
                            clients[region] = client_factory(region)
                    except Exception as exc:
                        logger.debug("CloudTrail client 생성 실패: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
                        _commit_failure(state, region, name, exc, checkpoint=checkpoint, save=save)
                        continue
                    window = state["regions"][region][name]
                    state["requests"] += 1
                    window["requests"] += 1
                    requests += 1
                    _summarize(state)
                    save([], state)  # 중단되어도 이미 예약한 요청은 되돌리지 않는다.
                    window = state["regions"][region][name]
                    maximum = min(AWS_USAGE_PAGE_SIZE, remaining)
                    params = {"StartTime": datetime.fromisoformat(window["start"]),
                              "EndTime": datetime.fromisoformat(window["end"]), "MaxResults": maximum}
                    if window["cursor"]:
                        params["NextToken"] = window["cursor"]
                    if spec.cloudtrail_event_name:
                        params["LookupAttributes"] = [{"AttributeKey": "EventName", "AttributeValue": spec.cloudtrail_event_name}]
                    prepared[region] = (region, name, params, maximum)
                for region, query in list(prepared.items()):
                    if monotonic() - started >= AWS_CLOUDTRAIL_TURN_SECONDS:
                        # 예약 뒤 양보해도 cursor는 그대로라 다음 회차가 이 페이지부터 재개한다.
                        prepared.pop(region)
                        continue
                    if ready_at.get(region, 0) > monotonic():
                        continue
                    checkpoint()
                    # 느린 저장 이후, 전송 직전에 공용 속도를 예약한다. 기다리는 리전은 다른 리전을 막지 않는다.
                    delay = request_delay(region) if request_delay else 0
                    if delay:
                        ready_at[region] = monotonic() + delay
                        continue
                    last_request[region] = monotonic()
                    pending[pool.submit(clients[region].lookup_events, **query[2])] = prepared.pop(region)
                can_submit = (requests < min(AWS_CLOUDTRAIL_PAGES_PER_TURN, spec.max_requests)
                              and events_read < spec.max_records
                              and monotonic() - started < AWS_CLOUDTRAIL_TURN_SECONDS)
                if not pending and not prepared and (not can_submit or all(row[name]["done"]
                        for row in state["regions"].values() for name in ("recent", "backfill"))):
                    break
                pause = AWS_CLOUDTRAIL_LOCAL_CHECKPOINT_INTERVAL_SECONDS
                due = [at - monotonic() for region, at in ready_at.items()
                       if region not in {row[0] for row in pending.values()} and at > monotonic()]
                if (can_submit or prepared) and len(pending) < width and due:
                    pause = min(pause, min(due))
                if pending:
                    wait(pending, timeout=pause, return_when=FIRST_COMPLETED)
                else:
                    sleep_fn(pause)
        finally:
            # 임대·승인 상실 뒤 이미 전송한 읽기는 끝날 수 있으나 결과는 절대 저장하지 않는다.
            for future in pending:
                future.cancel()
    _summarize(state)
    done = all(row[name]["done"] for row in state["regions"].values() for name in ("recent", "backfill"))
    return {"done": done, "status": state["status"], "reasons": list(state["reasons"])}
