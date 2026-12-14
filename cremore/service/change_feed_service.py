"""
변경 피드: 승인된 루트 아래에서 지난 확인 뒤로 바뀐 것을 찾아 그것만 스캔

1. 계획: 준비됐고 이벤트가 켜진 범위 중 소스에 피드가 있는 것만, SaaS·클라우드 주기가 지난 루트를 고른다
2. 읽기: 지난 확인이 가장 오래된 루트부터 읽고, 회차 시간(차례가 된 루트 수 × ROOT_SECONDS, PASS_SECONDS~PASS_MAX_SECONDS)을
   쓰면 새 연결·루트를 시작하지 않는다
3. 적용: 바뀐 것을 대기열 이벤트와 같은 작업(``enqueue_event``)으로 넣고, 작업이 들어간 뒤에만 커서를 옮긴다

"이 커서 뒤로 무엇이 바뀌었나"에 답할 수 있는 소스 모듈은 둘 중 하나를 정의한다:

* ``changes_since(payload, root, cursor, *, http_client, request_budget) -> Changes``
  (GitHub: 커서는 "<sha> <ETag>", 브랜치 머리와 그것을 읽은 요청의 ETag다. 그래서 다음 확인은 조건부 요청이고
  304는 바뀌지 않았다는 뜻이다. "<sha>"만 있어도 된다)
* ``changes_since_batch(payload, roots, states, *, http_client, request_budget) -> {resource_id: Changes}``
  (Notion: 최근 수정부터 도는 검색 한 번이 연결의 승인된 페이지들에 답하고 그것을 페이지 ID로 알린다)

둘 다 없는 소스는 일정 스캔을 그대로 쓴다. 객체 저장소(S3)는 이미 탐지 캐시를 통해 판(watermark)별로 바뀐 것만 읽는다.

작업자는 켜져 있고 승인됐고 이벤트가 켜진 범위를 폴링한다. 관리자가 SaaS·클라우드의 분을 정하지 않으면
5분마다다. SaaS·클라우드가 바뀐 파일을 알려 주면 그 파일만, 알려 줄 수 없으면(너무 많음, diff 시간 초과, 디렉터리 변경) 루트
전체를, 기록이 다시 쓰였으면(force push, 더는 없는 커밋) 기준선을 읽는다. 새 작업 종류는 없으므로 진행 중 스캔 색인은
그대로다. 피드가 놓친 것은 설치의 전체 스캔(기본 하루 한 번, cremore/service/trigger_service.py poll_schedules)이
읽는다. 일정이 꺼졌거나 전체 스캔을 0으로 둔 범위면 다시 바뀌거나 누가 스캔할 때까지 아무도 읽지 않는다.

첫 확인은 루트가 어디 있는지만 기록한다: 루트의 상태를 정한 스캔이 이미 지금을 덮는다. 커서는 결과 작업이 대기열에
확실히 들어간 뒤에만 옮기므로 실패는 다음 폴링이 다시 시도한다. 매 요청을 막는 SaaS·클라우드가 작업자의 제어 루프를 붙잡지
못하게 회차는 자기 시간을 쓰면 더 시작하지 않고, 남은 루트가 다음 회차에 먼저 읽힌다. 회차 시간은 차례가 된 루트 수에 맞춰
늘린다.

고객 큐의 push 알림은 작업을 직접 넣지 않고 루트의 피드를 깨운다(``wake``). 그래서 피드의 비교가 파일을 정하고 force
push를 알아챈다.

실패한 확인(SaaS·클라우드 속도 제한·장애, 다른 수집기 코드, 거절된 대기열 넣기)은 커서를 그대로 두고 코드와 ``failing_since``
(연속 실패의 첫 실패)를 기록한다. 성공한 확인은 둘 다 지우고, 주기와 LOOK_SLACK보다 오래 보지 않은 루트는 새 연속을
시작한다. ``failing_roots``는 회차가 아직 읽는 루트들을 연결·코드별로 세어 운영 상태
(cremore/service/health_service.py feed_alerts)에 준다.
"""

from __future__ import annotations

import datetime as _dt
import logging
import time

from cremore.config import CHANGE_FEED_DEFAULT_MINUTES as DEFAULT_MINUTES
from cremore.config import CHANGE_FEED_LOOK_SLACK as LOOK_SLACK
from cremore.config import CHANGE_FEED_MAX_PROFILES as MAX_PROFILES
from cremore.config import CHANGE_FEED_PASS_MAX_SECONDS as PASS_MAX_SECONDS
from cremore.config import CHANGE_FEED_PASS_SECONDS as PASS_SECONDS
from cremore.config import (
    CHANGE_FEED_PROFILE_PAGE_SIZE,
)
from cremore.config import CHANGE_FEED_REQUESTS_PER_ROOT as REQUESTS_PER_ROOT
from cremore.config import CHANGE_FEED_ROOT_SECONDS as ROOT_SECONDS
from cremore.engine.collector.collector_base_engine import (
    CollectorError,
)
from cremore.engine.scanning.change_cursor_store import CursorStore
from cremore.engine.scanning.change_feed_engine import PassBudget, has_feed, supports, work_for
from cremore.service.trigger_event_service import enqueue_event
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

# enqueue_event가 바뀐 경로 자체를 거절하는 코드. 그때는 대신 루트 전체의 변경분 읽기를 넣는다
PATHS_REFUSED = frozenset({"EVENT_INVALID_PAYLOAD", "EVENT_OUT_OF_SCOPE"})
_WOKEN = _dt.datetime(1970, 1, 1, tzinfo=_dt.UTC)


def _now(value=None):
    """UTC로 맞춘 시각 (없으면 지금)"""
    value = value or _dt.datetime.now(_dt.UTC)
    return value.replace(tzinfo=_dt.UTC) if value.tzinfo is None else value.astimezone(_dt.UTC)


def wake(repo, profile, root) -> bool:
    """
    다음 폴링에서 주기와 관계없이 ``root``의 피드를 읽게 한다

    Args:
        repo: Repository
        profile: 범위 프로필
        root: 계획의 루트 (resource_type·resource_id 등)

    Returns:
        bool: 깨웠는지. 피드에 그 루트의 커서가 아직 없으면 False다(첫 확인은 머리만 기록하므로 호출한 쪽이 작업을
            직접 넣는다)
    """
    from cremore.engine.scanning import scope_engine as scope

    if not supports(root["resource_type"]):
        return False
    cursors = CursorStore(repo)
    root_id = scope.root_identity(profile.connection_id, root)
    saved = cursors.get(root_id)
    if saved is None or not (saved.get("state") or {}).get("cursor"):
        return False
    cursors.put(root_id, profile.id, profile.connection_id, saved["state"], _WOKEN)
    return True


def _event_scopes(repo):
    """회차가 계획하는 범위: 준비됐고 이벤트가 켜진 것, 최대 MAX_PROFILES개까지 읽는다. 계정의 버킷은 피드가 없으므로
    (변경은 큐로 온다) 그런 범위는 아예 계획하지 않는다"""
    page_cursor, seen = None, 0
    while seen < MAX_PROFILES:
        profiles, page_cursor = repo.list_scope_profiles_page(cursor=page_cursor, limit=CHANGE_FEED_PROFILE_PAGE_SIZE)
        seen += len(profiles)
        yield from (p for p in profiles if p.state == "READY" and p.event_mode == "ENABLED" and p.kind != "aws")
        if page_cursor is None:
            return


def failing_roots(repo, settings, *, now=None) -> list[tuple]:
    """
    마지막 확인이 실패한 루트를 연결·오류별로 센다 (운영 상태의 피드 경보)

    회차가 아직 읽는 범위의 루트만, 그리고 회차가 아직 보는 동안(SaaS·클라우드 주기와 LOOK_SLACK 안)만 센다. 지웠거나
    멈췄거나 이벤트가 꺼진 범위의 커서, 범위가 더는 갖지 않는 루트는 세지 않는다. 피드가 꺼져 있으면 빈 목록이다.

    Args:
        repo: Repository
        settings: cremore.config.Settings
        now: 지금 시각 (없으면 지금)

    Returns:
        list[tuple]: (connection_id, error, 루트 수, 가장 이른 failing_since)
    """
    from cremore.engine.scanning import scope_engine as scope
    from cremore.engine.scanning import trigger_setting_store as trigger_settings

    now, intervals = _now(now), trigger_settings.CHANGE_FEED_MINUTES
    connections = {connection.id: connection for connection in repo.list_connections()}
    looked_since = {}
    for profile in _event_scopes(repo):
        if (connection := connections.get(profile.connection_id)) is not None:
            minutes = int(intervals.get(scope.provider_of(profile.kind, connection), DEFAULT_MINUTES))
            looked_since[profile.id] = now - _dt.timedelta(minutes=minutes) - LOOK_SLACK
    return CursorStore(repo).failing(looked_since)


def poll_change_feeds(repo, settings, reader, *, now=None, minutes=None, clock=time.monotonic):
    """
    이벤트가 켜진 범위를 한 번 도는 제한된 회차 (모듈 설명의 1~3단계)

    지난 확인이 가장 오래된 루트부터 읽는다. 첫 읽기부터 ``clock``으로 회차 시간(차례가 된 루트 수 × ROOT_SECONDS,
    PASS_SECONDS~PASS_MAX_SECONDS)이 지나면 더는 연결·루트를 시작하지 않는다: 그것들은 커서를 그대로 두고 다음 회차에 먼저
    읽힌다. 답을 적용하지 못한 루트는 오류와 그 확인을 기록한다.

    Args:
        repo: Repository
        settings: cremore.config.Settings
        reader: ``reader(payload, roots, states, request_budget)``, 프로필 하나의 차례가 된 루트에 대한
            ``read_changes`` 결과 (연결의 자격증명은 스캔과 같은 방식으로 푼다)
        now: 지금 시각 (없으면 지금)
        minutes: SaaS·클라우드별 주기(분) (없으면 고정 주기 CHANGE_FEED_MINUTES)
        clock: 단조 시계 (기본 time.monotonic)

    Returns:
        dict: checked·enqueued·unchanged·failed·deferred 수
    """
    from cremore.engine.scanning import scope_engine as scope
    from cremore.engine.scanning import trigger_plan_engine as triggers
    from cremore.engine.scanning import trigger_setting_store as trigger_settings
    from cremore.engine.source.source_registry_engine import PROVIDERS
    from cremore.engine.store.scan_store import stable_digest

    now = _now(now)
    intervals = minutes if minutes is not None else trigger_settings.CHANGE_FEED_MINUTES
    cursors = CursorStore(repo)
    result = {"checked": 0, "enqueued": 0, "unchanged": 0, "failed": 0, "deferred": 0}
    feeds, work = {}, []  # 연결의 소스에 피드가 있는지, (가장 오래된 지난 확인, 프로필, base, 차례가 된 루트)
    # 1. 계획
    for candidate in _event_scopes(repo):
        try:
            # 객체 저장소도 피드가 없다: 그 범위는 계획하지 않는다
            if candidate.connection_id not in feeds:
                connection = repo.get_connection(candidate.connection_id)
                feeds[candidate.connection_id] = connection is not None and has_feed(
                    PROVIDERS.get(scope.provider_of(candidate.kind, connection)))
            if not feeds[candidate.connection_id]:
                continue
            profile, plan, target, base, source = triggers.prepare_trigger_plan(
                repo, settings, candidate.id, "EVENT", now=now)
            # 스캔 작업처럼 소스 이름을 싣는다: 자격증명을 풀 때 GitHub App 비밀(앱 ID·설치·개인 키)을 이것으로 알아본다
            base = {**base, "source_type": source}
            provider = scope.provider_of(profile.kind, target)
            interval = _dt.timedelta(minutes=int(intervals.get(provider, DEFAULT_MINUTES)))
            due = []
            for root in plan.roots:
                if not supports(root["resource_type"]):
                    continue
                root_id = scope.root_identity(profile.connection_id, root)
                saved = cursors.get(root_id)
                looked, state = (_now(saved["checked_at"]), dict(saved.get("state") or {})) if saved else (None, {})
                if looked is not None and looked + interval > now:
                    continue
                if looked not in (None, _WOKEN) and looked + interval + LOOK_SLACK < now:
                    state.pop("failing_since", None)  # 한동안 읽지 않았다: 지금의 실패는 새 연속을 시작한다
                due.append((looked, root, root_id, state))
            _seed_first_cursors(repo, due)
        except scope.ScopeError as error:
            # 인증이 바뀌어 다시 승인할 범위(NEEDS_SCOPE_REVIEW)는 운영 상태·연동 줄이 알린다(health_service.scope_review).
            # 피드 계획은 자주 돌아 로그는 남기지 않는다
            logger.debug("poll_change_feeds: %s ignored", type(error).__name__, exc_info=True, extra=STACK_ONLY)
            continue
        except Exception as exc:  # 망가진 범위 하나(형식이 틀린 카탈로그 항목)가 나머지를 멈추지 않는다
            logger.warning("change feed plan for scope %s failed: %s", candidate.id, type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            continue
        if due:
            due.sort(key=_last_look)
            work.append((_last_look(due[0]), profile, base, due))
    # 2. 읽기: 차례가 된 루트 수에 맞춘 시간. 첫 읽기부터 잰다: 느린 계획 때문에 아무것도 읽지 않는 회차가 되면 안 된다
    seconds = min(PASS_MAX_SECONDS, max(PASS_SECONDS, ROOT_SECONDS * sum(len(item[3]) for item in work)))
    deadline = clock() + seconds
    for _oldest, profile, base, due in sorted(work, key=lambda item: item[0]):
        if clock() >= deadline:
            result["deferred"] += len(due)
            continue
        states = {root["resource_id"]: {"cursor": state.get("cursor"), "checked_at": looked}
                  for looked, root, _rid, state in due}
        budget = PassBudget(REQUESTS_PER_ROOT * len(due), stop=lambda: clock() >= deadline)
        try:
            answers = reader({**base, "connection_id": str(profile.connection_id)},
                             [root for _looked, root, _rid, _state in due], states, budget)
        except Exception as error:  # 자격증명·클라이언트 실패는 이 프로필만 멈춘다
            logger.debug("poll_change_feeds: %s handled with a fallback", type(error).__name__, exc_info=True, extra=STACK_ONLY)
            answers = {root["resource_id"]: CollectorError("CHANGE_FEED_FAILED") for _looked, root, _r, _s in due}
        # 3. 적용
        for _looked, root, root_id, state in due:
            answer = answers.get(root["resource_id"])
            if answer is None:
                result["deferred"] += int(clock() >= deadline)  # 제때 시작하지 못했다: 다음 회차에 먼저 읽힌다
                continue
            result["checked"] += 1
            try:
                _apply(repo, settings, profile, root, root_id, state, answer, cursors, result, now, stable_digest,
                       scope, triggers)
            except Exception as exc:  # 루트 하나의 실패가 다른 루트의 회차를 끝내지 않는다
                # 그 확인도 센다: 늘 실패하는 루트는 다음 회차의 앞이 아니라 뒤로 간다
                logger.warning("change feed root %s failed to apply: %s", root_id, type(exc).__name__, exc_info=True, extra=STACK_ONLY)
                result["failed"] += 1
                cursors.put(root_id, profile.id, profile.connection_id, _failed(state, "CHANGE_FEED_FAILED", now), now)
    return result


def _seed_first_cursors(repo, due):
    """
    커서가 없는 루트의 첫 커서를 그 루트를 다 읽은 지금 내용 검사가 본 커밋(루트 상태 ``scanned_head``)으로 둔다

    그래서 첫 확인이 검사 뒤에 올라온 커밋을 바뀐 것으로 읽는다. 그런 검사가 없으면 첫 확인은 전처럼 머리만 기록한다.
    """
    from cremore.engine.store.scan_store import ScanStore

    firsts = {root_id: state for looked, _root, root_id, state in due if looked is None and not state.get("cursor")}
    if not firsts:
        return
    for root_id, saved in ScanStore(repo).roots(list(firsts)).items():
        head = (saved or {}).get("scanned_head")
        if isinstance(head, str) and head:
            firsts[root_id]["cursor"] = head


def _last_look(item):
    """오래된 것부터: 한 번도 보지 않은 루트, 깨운 루트, 그다음 지난 확인 시각 순"""
    return (item[0] is not None, item[0] or _WOKEN)


def _failed(state, code, now):
    """실패한 확인의 상태: 커서는 그대로이고 ``failing_since``는 연속 실패의 첫 실패를 지킨다"""
    return {**state, "error": code, "failing_since": state.get("failing_since") or now.isoformat()}


def _apply(repo, settings, profile, root, root_id, state, changes, cursors, result, now, stable_digest, scope, triggers):
    """루트 하나의 답을 대기열의 작업과 옮긴 커서로 바꾼다"""
    from cremore.engine.source.source_contract_model import EXACT_FIELDS

    if changes is None:
        return
    if isinstance(changes, Exception):
        result["failed"] += 1
        code = changes.code if isinstance(changes, CollectorError) else "CHANGE_FEED_FAILED"
        cursors.put(root_id, profile.id, profile.connection_id, _failed(state, code, now), now)
        return
    if not state.get("cursor") or changes.head == state["cursor"]:
        # 첫 확인은 루트가 어디 있는지만 기록한다. 루트의 상태를 정한 스캔이 지금을 덮는다
        result["unchanged"] += bool(state.get("cursor"))
        cursors.put(root_id, profile.id, profile.connection_id,
                    {"cursor": changes.head, "changed_at": state.get("changed_at")}, now)
        return
    mode, paths = work_for(root, changes)
    if mode is not None:
        whole = {"event_id": stable_digest(["change", root_id, state["cursor"], changes.head]),
                 "resource_id": root["resource_id"]}
        # _event_root가 읽는 대로 루트 자신의 정확한 칸 아래에 둔다: Notion은 page_ids
        event = {**whole, EXACT_FIELDS[root["resource_type"]].removeprefix("exact_"): paths} if paths else whole
        reason = changes.reason
        try:
            try:
                enqueue_event(repo, settings, profile.id, event, origin="change-feed", now=now,
                                       mode=mode if mode == "BASELINE" else None)
            except scope.ScopeError as exc:
                if not paths or exc.code not in PATHS_REFUSED:
                    raise
                # 이벤트 검사가 거절하는 바뀐 이름(제어 문자, 너무 긴 경로): 이 커서에서 하는 다음 확인마다 다시 만날
                # 것이므로 루트 자신의 변경분 읽기가 그 변경을 덮고 커서는 앞으로 간다.
                mode, reason = "DELTA", exc.code
                enqueue_event(repo, settings, profile.id, whole, origin="change-feed", now=now)
        except scope.ScopeError as exc:
            # 확인은 센다(커서는 그대로): 계속되는 거절(멈췄거나 다시 승인된 범위)은 회차마다 다시 읽지 않고 루트의
            # 주기를 기다린다.
            logger.debug("_apply: handled with a fallback", exc_info=True, extra=STACK_ONLY)
            result["failed"] += 1
            cursors.put(root_id, profile.id, profile.connection_id, _failed(state, exc.code, now), now)
            return
        result["enqueued"] += 1
        recorded = {"changed_at": now.isoformat(), "last_mode": mode, "reason": reason}
    else:
        result["unchanged"] += 1
        # 읽을 것이 없다(머리가 시각인 피드는 폴링마다 머리를 옮긴다): 마지막 변경 기록은 그대로 둔다
        recorded = {key: state.get(key) for key in ("changed_at", "last_mode", "reason")}
    cursors.put(root_id, profile.id, profile.connection_id, {"cursor": changes.head, **recorded}, now)
