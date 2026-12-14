"""
새 탐지의 Slack 알림을 SIEM 발신 대기열(목적지 ``cremore.slack-alerts``)에서 보낸다

1. 알림이 꺼져 있거나 프로세스가 멈추는 중이면 아무것도 가져가지 않는다
2. 기록 정리: 켤 때마다 처음 켜기 전 기록과 꺼져 있던 동안의 일을 보내지 않고 넘기고, 한 시간에 한 번 늦게 쓰인 이벤트를 찾는다
3. 새 이벤트 읽기: 커서 뒤 이벤트마다 한 문장으로 전달 행을 준다 (알림이 필요할 수 있으면 줄 행, 아니면 보내지 않고 확인)
4. 줄 행을 BATCH개까지 가져와 DB로 하나씩 판단: 보내기·확인·미루기
5. 이 실행의 위치 알림이 이미 알리는 심각도 상승은 뺀다
6. 셋까지는 하나씩, 그보다 많으면 열다섯씩 묶은 요약으로 보낸다
7. 실행 결과를 기록하고 커서를 옮긴다

새 발견·새 위치·재등장은 그것을 기록하는 트랜잭션에서 대기열에 쓰이므로 여기서 빠지는 것이 없다. 이벤트는 Slack이 메시지를
받은 뒤에만 확인하고(최소 한 번: 오는 길에 잃은 응답 때문에 메시지가 반복될 수 있다), 실패한 메시지는 backoff로 다시 시도하며
멈춰 두지 않는다. 알림이 필요 없는 이벤트는 메시지 없이 확인한다. 다른 종류는 한꺼번에, 걸러진 종류·심각도와 오탐은 하나씩
확인하지만, 아직 정해지지 않은 상태(점수가 아직 없는 위치, 배운 프로필이 다시 열 수 있는 오탐 닫기)로는 확인하지 않고 그 알림을
잠시 미룬다. 알림을 켜면 보관된 기록과 꺼져 있던 동안의 일은 넘기지만 아직 줄 알림은 넘기지 않는다.

메시지는 보낼 때 DB로 만들고 작업자 복제본 전체에서 1.1초에 하나로 속도를 맞춘다. 429는 Slack이 요청한 시간만큼 모든 복제본을
식힌다. Slack이 내용 때문에 거절한 메시지는 나누고, 줄이고, 나머지가 계속 가는 동안 혼자 다시 시도한다. 그 밖의 실패는 실행을
멈춘다. 실행은 새 이벤트(FULL_READ_SECONDS마다 커서(늦어도 지금부터 LAG 전)부터, 그 사이에는 지난 읽기가 본 최신 이벤트 바로
앞부터)와 아직 줄 행만 인덱스로 읽으므로 긴 보관 기록·폭주·긴 장애를 매초 읽지 않는다. 한 시간에 한 번 전체 기록에서 LAG보다
늦게 쓰인 이벤트를 찾는다. 실행은 리스가 끝나기 전에 시도를 멈춘다. 웹훅 주소·봇 토큰·Slack의 응답은 로그에도 저장소에도
남기지 않고 정해진 코드만 남긴다.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import logging
import math
import time
import uuid

from cremore.config import (
    SLACK_ALERT_BACKOFF_BASE_SECONDS,
    SLACK_ALERT_BACKOFF_FACTOR,
    SLACK_ALERT_BACKOFF_MAX_EXPONENT,
    SLACK_ALERT_BACKOFF_MAX_SECONDS,
    SLACK_ALERT_COOLDOWN_DEFAULT_SECONDS,
    SLACK_ALERT_COOLDOWN_MAX_SECONDS,
    SLACK_ALERT_CURSOR_SAVE_SECONDS,
    SLACK_ALERT_DIGEST_SIZE,
    SLACK_ALERT_EXPOSED_LINK_PATH,
    SLACK_ALERT_MAX_RESPONSE_BYTES,
    SLACK_ALERT_PASS_MARGIN_SECONDS,
    SLACK_ALERT_SINGLE_UP_TO,
)
from cremore.config import SLACK_ALERT_BATCH as BATCH
from cremore.config import SLACK_ALERT_DEFER_SECONDS as DEFER_SECONDS
from cremore.config import SLACK_ALERT_FP_SETTLE_SECONDS as FP_SETTLE_SECONDS
from cremore.config import SLACK_ALERT_FULL_READ_SECONDS as FULL_READ_SECONDS
from cremore.config import SLACK_ALERT_LAG as LAG
from cremore.config import SLACK_ALERT_LEASE_SECONDS as LEASE_SECONDS
from cremore.config import SLACK_ALERT_MAX_WAIT_SECONDS as MAX_WAIT_SECONDS
from cremore.config import SLACK_ALERT_OVERLAP as OVERLAP
from cremore.config import SLACK_ALERT_PACING_SECONDS as PACING_SECONDS
from cremore.config import SLACK_ALERT_SETTLE_SECONDS as SETTLE_SECONDS
from cremore.config import SLACK_ALERT_SWEEP_SECONDS as SWEEP_SECONDS
from cremore.config import SLACK_ALERT_TIMEOUT_SECONDS as TIMEOUT
from cremore.engine.alert import alert_message_engine as messages
from cremore.engine.alert import alert_setting_store as setup
from cremore.engine.alert.alert_delivery_engine import send as _send
from cremore.engine.alert.alert_exposure_store import credential_open_places, exposures_by_id
from cremore.engine.governance import contact_setting_store as contact
from cremore.engine.model.domain_model import FindingEvent
from cremore.engine.siem.outbox_store import SiemOutbox, safe_code
from cremore.engine.siem.sink_contract_model import DeliveryError
from cremore.engine.store.scan_state_engine import SEVERITY_RANK, exposure_location
from cremore.engine.store.scan_store import ScanStore
from cremore.service.service_error import ServiceError
from cremore.service.usage_source_service import recent_sources
from cremore.utils.logger import STACK_ONLY
from cremore.utils.time_format import isoformat

logger = logging.getLogger(__name__)
# httpx는 요청마다 URL을 INFO로 남기는데 웹훅 URL은 비밀이다. 모든 CreMore 프로세스 진입점이 이미 하듯
# 알림을 보내는 곳 어디서나 조용히 한다
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)

DESTINATION = "cremore.slack-alerts"
# 설치 전체에서 PACING_SECONDS에 메시지 하나. 모든 작업자 복제본이 DB로 이 자리를 나눠 쓴다
PACING_KEY = hashlib.sha256(b"cremore:slack-alerts").hexdigest()
SINGLE_UP_TO, DIGEST_SIZE = SLACK_ALERT_SINGLE_UP_TO, SLACK_ALERT_DIGEST_SIZE
# 실행은 이 시간이 지나면 아무것도 시도하지 않는다. 그래야 마지막 메시지(자리와 Slack을 기다리는 시도 두 번)의 응답이
# 리스가 살아 있을 때 오고, 확인이 리스를 놓쳐 다시 보내는 일이 없다
PASS_SECONDS = LEASE_SECONDS - (TIMEOUT + MAX_WAIT_SECONDS + SLACK_ALERT_PASS_MARGIN_SECONDS)
MAX_RESPONSE_BYTES = SLACK_ALERT_MAX_RESPONSE_BYTES
STATE_KEY = setup.HISTORY_KEY  # 처리한 켜기, 커서, 마지막 읽기들, 마지막 훑기
# 켜기·끄기 경계를 보내는 쪽으로 이만큼 옮긴다. 이벤트 시각은 DB가 아니라(PostgreSQL에서도) 쓴 프로세스의 시계라
# 최대 LAG만큼 앞설 수 있다. 빠진 알림보다 남는 알림이 낫다
SKEW = LAG
RATE_LIMITED = ("DELIVERY_RATE_LIMITED", "SLACK_RATE_LIMITED", "SLACK_RATELIMITED")
# 메시지 하나의 거절(블록·문구·크기, 웹훅의 400·413·422는 DELIVERY_REJECTED): 나누고, 줄이고, 나머지가 계속 가는 동안
# 혼자 다시 시도한다. 그 밖의 실패(5xx, Slack의 internal_error, 토큰, 채널, 네트워크, 여기서 모르는 코드)는 모든 메시지가
# 만날 실패라 실행을 멈추고 나머지는 기다린다
ONE_MESSAGE = frozenset({
    "DELIVERY_REJECTED", "SLACK_INVALID_BLOCKS", "SLACK_INVALID_BLOCKS_FORMAT", "SLACK_MSG_TOO_LONG",
    "SLACK_MSG_BLOCKS_TOO_LONG", "SLACK_NO_TEXT", "SLACK_TOO_MANY_ATTACHMENTS", "SLACK_INVALID_ARGUMENTS",
})
_ACTOR = "system:alerts"
_TRIGGERS = ("RESCAN", "SCHEDULE", "EVENT", "POLICY_SWEEP", "HISTORY", "RESUME")
_sleep = time.sleep


class _Cooling(DeliveryError):
    """429 뒤 공유 자리가 식는 중이라 아무것도 보내지 않았다"""


def deliver_pending(repo, settings, *, http_client_factory=None, now=None, stop=None) -> dict:
    """
    알림 전달 실행 한 번 (약 1초마다)

    알림이 꺼져 있으면 아무것도 가져가지 않는다. 커서 뒤 이벤트마다 한 문장으로 행을 주고(알림이 필요할 수 있는 것이
    아니면 보내지 않고 확인), 아직 줄 행을 BATCH개까지 가져와 DB로 하나씩 판단한 뒤 알림을 보내고(셋까지는 하나씩,
    그보다 많으면 열다섯까지 묶은 요약) 실행 결과를 기록한다.

    Args:
        repo: 저장소
        settings: 설정 (봇 토큰·웹훅을 여는 봉인 키)
        http_client_factory: 웹훅·봇 발송에 쓸 HTTP 클라이언트 생성기 (없으면 기본 클라이언트)
        now: 지금 시각 (없으면 현재 UTC)
        stop: 프로세스가 멈추는 중이면 참을 돌려주는 함수. 참이면 아무것도 가져가지 않고, 손에 든 메시지 뒤에 실행을
            끝내며 나머지는 리스가 끝날 때까지 쥐고 있지 않고 바로 돌려놓는다

    Returns:
        dict: enabled, claimed·skipped·deferred·messages·delivered·retried 수, error_code
    """
    value = setup.config(repo)
    result = {"enabled": value["enabled"], "claimed": 0, "skipped": 0, "deferred": 0, "messages": 0, "delivered": 0,
              "retried": 0, "error_code": None}
    # 1. 꺼져 있거나 멈추는 중이면 아무것도 가져가지 않는다
    if not value["enabled"] or (stop is not None and stop()):
        return result
    now = now or _dt.datetime.now(_dt.UTC)
    outbox, store = SiemOutbox(repo), ScanStore(repo)
    # 2. 기록 정리
    state = _settle_history(repo, outbox, value, now)
    # 3. 새 이벤트에 전달 행 주기
    read_moved = _read(outbox, state, value, now)
    # 4. 줄 행을 가져와 하나씩 판단
    started = outbox.clock()
    claimed = outbox.claim_owed(DESTINATION, limit=BATCH, lease_seconds=LEASE_SECONDS)
    result["claimed"] = len(claimed)
    rows, read, console = _findings(repo, claimed), _reader(repo), contact.channels(repo)["console_url"]
    due = []
    for row in claimed:
        try:
            verdict, item = _decide(rows, read, value, row["event"], console, now)
        except Exception as exc:  # 읽을 수 없는 이벤트 하나는 혼자 기다리고 나머지는 계속 간다
            logger.warning("SLACK_ALERT_UNREADABLE kind=%s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            result["retried"] += outbox.retry(DESTINATION, row["event"]["event_id"], row["token"],
                                              error_code="DELIVERY_FAILED", delay_seconds=_backoff(row, None))
            continue
        if verdict == "ack":
            result["skipped"] += outbox.acknowledge(DESTINATION, row["event"]["event_id"], row["token"])
        elif verdict == "defer":
            result["deferred"] += outbox.defer(DESTINATION, row["event"]["event_id"], row["token"],
                                               delay_seconds=DEFER_SECONDS)
        else:
            due.append((row, item))
    # 5. 이 실행의 위치 알림 하나가 지금 발견만큼 높은 심각도로 이미 알리는 심각도 상승은 두 번째 메시지가 필요 없다
    announced = {}
    for _row, item in due:
        if item["kind"] != "finding.severity_raised":
            announced[item["finding_id"]] = max(announced.get(item["finding_id"], -1), _rank(item["severity"]))
    for pair in [pair for pair in due if pair[1]["kind"] == "finding.severity_raised"
                 and announced.get(pair[1]["finding_id"], -1) >= _rank(pair[1]["severity"])]:
        due.remove(pair)
        result["skipped"] += outbox.acknowledge(DESTINATION, pair[0]["event"]["event_id"], pair[0]["token"])
    # 6. 셋까지는 하나씩, 그보다 많으면 열다섯씩 묶어 보낸다
    groups = ([due[start:start + DIGEST_SIZE] for start in range(0, len(due), DIGEST_SIZE)]
              if len(due) > SINGLE_UP_TO else [[pair] for pair in due])
    outcome = _send_all(repo, settings, value, outbox, store, groups, result, http_client_factory, started, stop)
    # 7. 실행 결과 기록과 커서 옮기기
    outbox.record_status(DESTINATION, outcome, error_code=result["error_code"])
    _advance(repo, state, now, read_moved)
    return result


def _send_test(repo, settings, *, http_client_factory=None) -> dict:
    """
    저장된 설정으로 시험 메시지 하나를 부르는 프로세스(API)에서 지금 보낸다

    알림과 같은 공유 자리·식힘을 거친다. 내용 거절이면 알림의 짧은 모양처럼 버튼 없이 한 번 더 시도한다. 버튼에 든
    콘솔 주소(localhost, IP)를 Slack이 거절해도 알림이 실패하지 않는 것과 같다.

    Args:
        repo: 저장소
        settings: 설정
        http_client_factory: 웹훅·봇 발송에 쓸 HTTP 클라이언트 생성기 (없으면 기본 클라이언트)

    Returns:
        dict: {"delivered": 보냈는지, "error_code": 실패 코드, 보냈으면 None}
    """
    value, store = setup.config(repo), ScanStore(repo)
    console = contact.channels(repo)["console_url"]
    for buttons in (True, False):
        if _wait_turn(store):
            return {"delivered": False, "error_code": "DELIVERY_RATE_LIMITED"}
        payload = messages.trial_message(console, language=setup.LANGUAGE, buttons=buttons)
        try:
            _send(repo, settings, value, payload, http_client_factory)
        except DeliveryError as exc:
            logger.debug("send_test: handled with a fallback", exc_info=True, extra=STACK_ONLY)
            if exc.code in RATE_LIMITED:
                _cool(store, exc.retry_after_seconds)
            if buttons and console and exc.code in ONE_MESSAGE:
                continue
            return {"delivered": False, "error_code": safe_code(exc.code)}
        return {"delivered": True, "error_code": None}


def status(repo) -> dict:
    """
    발송 상태: 기다리는 것, 작업자가 마지막으로 본 때, 마지막 성공과 실패

    아직 줄 행과 (켜져 있으면) 커서 뒤 이벤트로만 세므로 긴 보관 기록은 읽지 않는다. 한 번도 켠 적이 없으면 아무것도
    읽지 않는다.

    Args:
        repo: 저장소

    Returns:
        dict: pending·oldest_pending_at·last_seen_at·last_success_at·last_failure_at·last_error_code·
            consecutive_failures (켠 적이 없으면 pending·consecutive_failures만 0이고 나머지는 None)
    """
    value = setup.config(repo)
    state = (repo.get_setting(STATE_KEY) or {}).get("value") or {}
    first = _time(value.get("first_enabled_at")) or _time(value.get("enabled_at"))
    cursor = _time(state.get("cursor")) or (first - SKEW if first else None)
    keys = ("pending", "oldest_pending_at", "last_seen_at", "last_success_at", "last_failure_at", "last_error_code",
            "consecutive_failures")
    if cursor is None:
        return dict.fromkeys(keys) | {"pending": 0, "consecutive_failures": 0}
    now = _dt.datetime.now(_dt.UTC)
    row = SiemOutbox(repo).destination_status(DESTINATION, since=min(cursor, now - LAG) if value["enabled"] else now)
    return {key: row[key] for key in keys}


def _settle_history(repo, outbox, value, now) -> dict:
    """
    이 실행이 시작할 곳 (STATE_KEY에 둔다)

    켤 때마다 한 번, 처음 켜기 전 기록과 마지막으로 꺼져 있던 동안의 일을 보내지 않은 채 전달로 표시한다. 경계마다 보내는
    쪽으로 SKEW만큼 옮긴다(켜져 있던 때부터 줄 알림은 넘기지 않는다). 한 시간에 한 번, 그리고 마지막 훑기가 미래로 보이면
    (시계가 앞섰던 경우) 바로, 행이 없는 이벤트(LAG가 허용한 것보다 늦게 쓰인 것)까지 커서를 되돌린다.
    """
    state = dict((repo.get_setting(STATE_KEY) or {}).get("value") or {})
    stamp, changed = value.get("enabled_at") or "", False
    if state.get("enabled_at") != stamp:
        on = _time(stamp) or now
        first, off = _time(value.get("first_enabled_at")) or on, _time(value.get("disabled_at"))
        if "enabled_at" not in state:  # 정리한 적이 없다: 처음 켜기 전 기록 (지금은 훑기가 필요 없다)
            outbox.skip_before(DESTINATION, first - SKEW)
            state["cursor"], state["swept_at"] = (first - SKEW).isoformat(), now.isoformat()
        if off is not None and off > first and off + SKEW < on - SKEW:
            outbox.skip_before(DESTINATION, on - SKEW, since=off + SKEW)
        state["enabled_at"], changed = stamp, True
        state.pop("full_at", None)
    if _time(state.get("cursor")) is None:  # 정한 적이 없거나 시각이 아니다: 처음 켠 때부터 다시 읽는다
        state["cursor"], changed = ((_time(value.get("first_enabled_at")) or now) - SKEW).isoformat(), True
        state.pop("full_at", None)
    swept = _time(state.get("swept_at"))
    if swept is None or not 0 <= (now - swept).total_seconds() < SWEEP_SECONDS:
        missing = outbox.oldest_unclaimed(DESTINATION)
        if missing is not None and missing < _time(state["cursor"]):
            state["cursor"] = missing.isoformat()
            state.pop("full_at", None)
        state["swept_at"], changed = now.isoformat(), True
    if changed:
        repo.put_setting(STATE_KEY, state, _ACTOR)
    return state


def _read(outbox, state, value, now) -> bool:
    """
    지난 읽기 뒤 이벤트에 전달 행을 준다: 알림이 필요할 수 있으면 줄 행, 아니면 보내지 않은 전달

    전체 읽기는 커서(늦어도 지금부터 LAG 전)부터, FULL_READ_SECONDS마다 그리고 켜기나 훑기가 커서를 옮겼을 때 한다. 그 사이의
    빠른 읽기는 지난 읽기가 본 최신 이벤트보다 OVERLAP 앞부터 읽어, 폭주를 LAG 동안 매초가 아니라 한 번 읽는다. OVERLAP보다
    늦게 커밋된 이벤트는 다음 전체 읽기가, LAG보다 늦은 것은 매시 훑기가 맡는다. 다음 실행의 시작점이 바뀌었으면 True.
    """
    start, full_at, newest = min(_time(state["cursor"]), now - LAG), _time(state.get("full_at")), _time(state.get("newest"))
    # LAG까지 앞선 전체 읽기 표시는 시계가 앞선 복제본이 남긴 것이라 아직 최근으로 본다. 그러지 않으면 시계가 조금 다른
    # 복제본들이 서로의 표시를 오래됐거나 미래의 것으로 보고 실행마다 전체를 읽는다
    full = full_at is None or newest is None or not (
        -LAG.total_seconds() <= (now - full_at).total_seconds() < FULL_READ_SECONDS)
    seen = outbox.skip(DESTINATION, since=start if full else max(start, min(newest, now) - OVERLAP), keep=_kept(value),
                       queue_kept=True)
    if full:
        state["full_at"] = now.isoformat()
    seen = min(seen, now) if seen is not None else None  # 쓰는 쪽의 시계가 앞서도 읽기를 앞으로 옮기지 않는다
    moved = seen is not None and (newest is None or abs((seen - newest).total_seconds()) >= OVERLAP.total_seconds())
    if moved:
        state["newest"] = seen.isoformat()
    return full or moved


def _advance(repo, state, now, changed) -> None:
    """
    커서를 지금부터 LAG 전까지 옮긴다 (이 실행이 볼 수 있던 그 앞 이벤트는 이제 모두 행이 있고, 늦게 커밋된 것은 훑기가 맡는다)

    앞선 시계가 정한 시각에 있으면 그곳으로 되돌린다. 1분 이상 움직였거나 읽기가 다음 실행의 시작점을 바꿨을 때만 저장한다.
    """
    cursor, target = _time(state["cursor"]), now - LAG
    if (target - cursor).total_seconds() >= SLACK_ALERT_CURSOR_SAVE_SECONDS or cursor > now:
        state["cursor"], changed = target.isoformat(), True
    if changed:
        repo.put_setting(STATE_KEY, state, _ACTOR)


def _kept(value) -> tuple:
    """
    실행이 하나씩 가져가는 이벤트: 고른 알림 종류, 늘 보내는 관리자 할 일, 최소 심각도가 일부 알림을 거르는 동안의 심각도 상승
    그 밖의 이벤트는 한꺼번에 확인한다.
    """
    return (*((kind, None) for kind in value["events"]),
            *((("finding.updated", "ROLLUP"),) if value["min_severity"] != "INFO" else ()))


def _send_all(repo, settings, value, outbox, store, groups, result, http_client_factory, started, stop=None) -> str:
    """
    묶음을 차례로 보내고 실행이 어떻게 됐는지 돌려준다 (IDLE·SUCCESS·FAILURE)

    메시지 하나의 거절이면 요약을 나누고, 짧은 모양(콘솔 링크는 문구로만, 이것이 나가면 이 실행의 나머지도 버튼 없이)을
    시도한 뒤, 나머지가 계속 가는 동안 그 알림만 다시 시도한다. 그 밖의 실패는 실행을 멈추고 남은 것은 모두 기다린다.
    가져온 뒤 PASS_SECONDS가 지났거나 프로세스가 멈추는 중이면 남은 것은 시도하지 않고 다음 실행에 돌려놓는다.
    """
    queue, outcome, buttons = list(groups), "IDLE", True
    while queue:
        if (outbox.clock() - started).total_seconds() > PASS_SECONDS or (stop is not None and stop()):
            for row, _item in (pair for group in queue for pair in group):
                result["deferred"] += outbox.defer(DESTINATION, row["event"]["event_id"], row["token"], delay_seconds=0)
            break
        group = queue.pop(0)
        try:
            _attempt(repo, settings, value, store, group, setup.DETAIL, http_client_factory, buttons=buttons)
        except DeliveryError as exc:
            if exc.code not in ONE_MESSAGE:
                _stop(outbox, store, [group, *queue], exc, result)
                return "FAILURE"
            if len(group) > 1:
                queue[:0] = [[pair] for pair in group]
                continue
            try:  # 버튼 없이: Slack이 버튼에서 거절하는 콘솔 주소(localhost, IP)로 이 모양까지 실패하지 않게 한다
                _attempt(repo, settings, value, store, group, "minimal", http_client_factory, buttons=False)
                refused, buttons = None, False
            except DeliveryError as again:
                logger.debug("_send_all: handled with a fallback", exc_info=True, extra=STACK_ONLY)
                if again.code not in ONE_MESSAGE:
                    _stop(outbox, store, [group, *queue], again, result)
                    return "FAILURE"
                refused = again
            if refused is not None:
                row, code = group[0][0], safe_code(refused.code)
                result["retried"] += outbox.retry(DESTINATION, row["event"]["event_id"], row["token"], error_code=code,
                                                  delay_seconds=_backoff(row, refused.retry_after_seconds))
                logger.warning("[!] SLACK_ALERT_REFUSED code=%s", code, exc_info=refused, extra=STACK_ONLY)
                result["error_code"], outcome = code, "FAILURE"
                continue
        result["messages"] += 1
        outcome = "SUCCESS" if outcome == "IDLE" else outcome
        for row, _item in group:
            result["delivered"] += outbox.acknowledge(DESTINATION, row["event"]["event_id"], row["token"])
    return outcome


def _attempt(repo, settings, value, store, group, detail, http_client_factory, *, buttons=True) -> None:
    """메시지 하나를 만들어 설치의 다음 자리에 보낸다. 나가지 않으면 DeliveryError"""
    try:
        payload = messages.render([item for _row, item in group], detail=detail, language=setup.LANGUAGE,
                                  buttons=buttons)
    except Exception as exc:  # 만들 수 없는 메시지는 Slack이 거절한 것처럼 다룬다
        logger.warning("SLACK_ALERT_RENDER_FAILED kind=%s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        raise DeliveryError("DELIVERY_REJECTED") from None
    wait = _wait_turn(store)
    if wait:
        raise _Cooling("DELIVERY_RATE_LIMITED", retry_after_seconds=math.ceil(wait))
    try:
        _send(repo, settings, value, payload, http_client_factory)
    except DeliveryError:
        raise
    except Exception as exc:  # 정해진 코드만 내보내고, 메시지는 거절된 것처럼 다시 시도한다
        logger.warning("SLACK_ALERT_SEND_FAILED kind=%s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        raise DeliveryError("DELIVERY_FAILED") from None


def _stop(outbox, store, left, exc, result) -> None:
    """
    모든 메시지가 만날 거절을 처리한다

    시도한 묶음은 backoff나 Slack의 Retry-After만큼 기다린다. 시도하지 않은 묶음은 시도 횟수를 세지 않고 Retry-After나
    DEFER_SECONDS만큼 기다린다(목적지가 실패하는 동안 저마다 시도한 묶음이 되는 차례가 와서 모두의 backoff가 커진다).
    429면 모든 복제본의 발송을 식힌다.
    """
    code, hint = safe_code(exc.code), exc.retry_after_seconds
    tried = [] if isinstance(exc, _Cooling) else left[0]
    if code in RATE_LIMITED and not isinstance(exc, _Cooling):
        _cool(store, hint)
    for row, _item in tried:
        result["retried"] += outbox.retry(DESTINATION, row["event"]["event_id"], row["token"], error_code=code,
                                          delay_seconds=_backoff(row, hint))
    for row, _item in (pair for group in left[1 if tried else 0:] for pair in group):
        result["deferred"] += outbox.defer(DESTINATION, row["event"]["event_id"], row["token"],
                                           delay_seconds=hint or DEFER_SECONDS)
    logger.warning("SLACK_ALERT_FAILED code=%s events=%d", code, sum(len(group) for group in left))
    result["error_code"] = code


def _cool(store, hint) -> None:
    """공유 자리를 Slack이 요청한 시간(없으면 10초, 최대 1시간)만큼 식힌다"""
    store.request_delay(PACING_KEY, PACING_SECONDS, cooldown=min(hint if hint is not None else SLACK_ALERT_COOLDOWN_DEFAULT_SECONDS,
                                                                SLACK_ALERT_COOLDOWN_MAX_SECONDS))


def _backoff(row, hint) -> int:
    """다시 시도까지 기다릴 초: 5초에서 시도마다 두 배, 최대 1시간 (Retry-After가 더 길면 그 값)"""
    delay = min(SLACK_ALERT_BACKOFF_MAX_SECONDS,
                SLACK_ALERT_BACKOFF_BASE_SECONDS * SLACK_ALERT_BACKOFF_FACTOR ** min(row["attempts"], SLACK_ALERT_BACKOFF_MAX_EXPONENT))
    return max(delay, hint) if hint is not None else delay


def _wait_turn(store) -> float:
    """
    설치의 다음 메시지 자리를 잡는다. 다른 메시지(어느 복제본의 것이든)가 자리를 쥐고 있으면 기다린다
    남은 기다림이 MAX_WAIT_SECONDS보다 길면(429 식힘) 그 시간을 돌려주고, 자리를 잡으면 0이다.
    """
    while (delay := store.request_delay(PACING_KEY, PACING_SECONDS)) > 0:
        if delay > MAX_WAIT_SECONDS:
            return delay
        _sleep(min(delay, PACING_SECONDS))
    return 0.0




def _findings(repo, claimed) -> dict:
    """
    가져온 이벤트마다 발견·자격증명과, 알림이 이름을 대는 노출(이벤트 자신의 위치와 발견의 대표 위치)
    실행 전체에 한 번 ID로 읽는다. 자격증명의 모든 위치를 읽지는 않는다.
    """
    ids, named = [], set()
    for row in claimed:
        try:
            ids.append(uuid.UUID(str(row["event"]["finding"]["id"])))
            named.add(uuid.UUID(str((row["event"].get("exposure") or {})["id"])))
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            logger.debug("_findings: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            continue
    if not ids:
        return {}
    found = repo.findings_with_exposures(ids, exposure_limit=0)
    exposures = exposures_by_id(repo, named | {finding.primary_exposure_id for finding, _credential, _none in found})
    return {finding.id: (finding, credential, exposures) for finding, credential, _none in found}


def _reader(repo):
    """
    실행 하나 동안 같은 읽기를 한 번만 묻는 함수 (폭주는 같은 스캔·연결·자격증명을 가리킨다)
    method는 저장소 메서드 이름이거나 (repo, key)를 받는 함수다.
    """
    seen = {}

    def read(method, key):
        if key is None:
            return None
        if (method, key) not in seen:
            seen[(method, key)] = method(repo, key) if callable(method) else getattr(repo, method)(key)
        return seen[(method, key)]

    return read


def _decide(rows, read, value, event, console, now) -> tuple[str, dict | None]:
    """
    지금 DB로 이벤트 하나를 판단: ('send', 알림 내용) 또는 ('ack' | 'defer', None)

    아직 정해지지 않은 상태로는 넘기기를 정하지 않는다. 점수가 아직 없는 위치나, 배운 프로필이 다시 여는 데 걸리는
    시간보다 어린 오탐 닫기는 잠시 기다린다.
    """
    boundary = _time(value.get("workspace_changed_at"))
    occurred = _time(event.get("occurred_at"))
    if boundary is not None and (first := _time(value.get("first_enabled_at"))) is not None:
        boundary = max(boundary, first)
    if boundary is not None and (occurred is None or occurred < boundary):
        return "ack", None  # 이전 워크스페이스의 대기 알림을 새 목적지로 옮기지 않는다.
    kind, minimum = event.get("event_type"), value["min_severity"]
    raised = kind == "finding.updated" and event.get("change") == "ROLLUP" and minimum != "INFO"
    if not raised and (kind not in setup.EVENTS or kind not in value["events"]):
        return "ack", None
    try:
        found = rows.get(uuid.UUID(str(event["finding"]["id"])))
    except (KeyError, TypeError, ValueError, AttributeError):
        logger.debug("_decide: handled with a fallback", exc_info=True, extra=STACK_ONLY)
        return "ack", None
    if found is None:
        return "ack", None
    finding, credential, exposures = found
    age = _age(event, now)
    if finding.workflow_status == "FALSE_POSITIVE":  # 닫은 때부터 잰다. 그 시각을 모르면 이벤트 때부터
        stood = (now - finding.resolved_at).total_seconds() if finding.resolved_at else age
        return ("defer", None) if stood < FP_SETTLE_SECONDS else ("ack", None)
    previous = (event.get("finding") or {}).get("previous_severity") if raised else None
    if raised:
        # 최소 심각도 아래에서 올라와 그에 닿은 발견: 지금까지 그 발견의 알림은 걸러졌다. 위치 중 하나가 아직 점수가
        # 없으면 그 위치의 알림이 상승을 알릴 수 있으니 기다린다
        if previous == "UNKNOWN" or not _rank(previous) < SEVERITY_RANK[minimum] <= _rank(finding.severity):
            return "ack", None
        if age < SETTLE_SECONDS and read(credential_open_places, finding.credential_id)[1]:
            return "defer", None
        exposure, severity = exposures.get(finding.primary_exposure_id), finding.severity
    else:
        exposure = exposures.get(_uuid((event.get("exposure") or {}).get("id")))
        if exposure is not None and exposure.status == "FALSE_POSITIVE":
            return "ack", None
        severity = exposure.severity if kind != "finding.created" and exposure is not None else finding.severity
        if severity == "UNKNOWN":
            if age < SETTLE_SECONDS:
                return "defer", None
            severity = finding.severity  # 제때 점수가 나지 않았다: 거르지 않고 발견의 심각도로 내보낸다
        elif not _due(severity, minimum):
            return "ack", None
    codes, here = event.get("credential") or {}, {exposure_location(exposure)} if exposure else set()
    places, _unscored, more, holders = read(credential_open_places, finding.credential_id)
    # 장소는 어느 연결·계정이 읽든 한 위치다. 그 장소의 첫 열린 행만 알린다
    held = holders.get(exposure_location(exposure), []) if exposure is not None else []
    if kind == "finding.location_added" and held and min(held)[1] != str(exposure.id):
        return "ack", None
    job = read("get_job", exposure.last_source_scan_id or exposure.last_scan_id) if exposure else None
    trigger = (job.payload or {}).get("trigger", "BASELINE") if job else None
    sources, sources_total, sources_more = (recent_sources(credential, messages.SOURCES_SHOWN) if credential
                                            else ([], 0, False))
    return "send", {
        "kind": "finding.severity_raised" if raised else kind, "severity": severity, "previous_severity": previous,
        "event_id": str(event.get("event_id")), "finding_id": str(finding.id), "credential_id": str(finding.credential_id),
        "provider": credential.provider if credential else codes.get("provider"),
        "credential_type": credential.credential_type if credential else codes.get("credential_type"),
        "status": credential.credential_status if credential else None,
        "source_type": exposure.source_type if exposure else (event.get("exposure") or {}).get("source_type"),
        "connection": getattr(read("get_connection", exposure.source_connection_id)
                              or read("get_aws_account", exposure.aws_account_id), "name", None) if exposure else None,
        "resource": exposure.resource_name if exposure else None,
        "location": exposure.location if exposure else None,
        "line": exposure.line_number if exposure else None,
        "first_seen": exposure.first_seen_at if exposure else finding.created_at,
        "trigger": "MANUAL" if trigger == "BASELINE" else trigger if trigger in _TRIGGERS else None,
        # 변경 이벤트의 실행은 어디서 왔는지(피드·대기열·웹훅)를 requested_by로 남긴다
        "origin": (job.payload or {}).get("requested_by") if job and trigger == "EVENT" else None,
        "others": len(places - here), "others_more": more,
        "sources": sources, "sources_total": sources_total, "sources_more": sources_more,
        "link": f"{console}{SLACK_ALERT_EXPOSED_LINK_PATH}{finding.credential_id}" if console else None,
    }


def _due(severity, minimum) -> bool:
    """INFO면 모든 알림을 통과시키고, 아니면 심각도가 최소에 닿아야 한다 (NONE은 닿지 않는다)"""
    return minimum == "INFO" or _rank(severity) >= SEVERITY_RANK[minimum]


def _rank(severity) -> int:
    return SEVERITY_RANK.get(severity, -1)


def _uuid(value) -> uuid.UUID | None:
    try:
        return uuid.UUID(str(value))
    except (TypeError, ValueError, AttributeError):
        logger.debug("_uuid: handled with a fallback", exc_info=True, extra=STACK_ONLY)
        return None


def _age(event, now) -> float:
    """이벤트가 쓰인 뒤 지난 초. 시각을 읽을 수 없으면 무한대라 기다리지 않고 바로 정한다"""
    try:
        return (now - _dt.datetime.fromisoformat(event["occurred_at"])).total_seconds()
    except (KeyError, TypeError, ValueError):
        logger.debug("_age: handled with a fallback", exc_info=True, extra=STACK_ONLY)
        return float("inf")


def _time(value) -> _dt.datetime | None:
    """ISO 시각 문자열을 datetime으로 (시간대가 없으면 UTC로 본다, 읽을 수 없으면 None)"""
    try:
        stamp = _dt.datetime.fromisoformat(value) if isinstance(value, str) and value else None
    except ValueError:
        logger.debug("_time: handled with a fallback", exc_info=True, extra=STACK_ONLY)
        return None
    return stamp.replace(tzinfo=_dt.UTC) if stamp is not None and stamp.tzinfo is None else stamp


# --- 관리자 설정 화면 (/api/v1/settings/detection-alerts): 설정과 발송 상태, 시험 메시지 ---

_TARGET = uuid.uuid5(uuid.NAMESPACE_URL, "cremore:detection_alerts")


def settings_view(repo) -> dict:
    """
    관리자가 보는 알림 설정과 발송 상태 (웹훅 주소는 저장 여부만)

    Args:
        repo: Repository

    Returns:
        dict: 설정, 마지막으로 바꾼 사람과 시각, 발송 상태
    """
    row = repo.get_setting(setup.KEY) or {}
    return {**setup.public(repo), "updated_by": row.get("updated_by"),
            "updated_at": isoformat(row.get("updated_at")), "status": status(repo)}


def save_settings(repo, settings, body, actor: str) -> dict:
    """
    보낸 칸만 바꾼다: 빈 웹훅은 저장된 것을 두고, console_url은 연락 설정의 것이다 (변경과 함께 감사 기록)

    Args:
        repo: Repository
        settings: cremore.config.Settings (웹훅 봉인 키)
        body: 바꿀 칸
        actor: 바꾼 관리자

    Returns:
        dict: 바뀐 설정과 발송 상태
    """
    try:
        setup.save(repo, settings, body, actor)
    except setup.AlertSetupError as exc:
        raise ServiceError(exc.reason, exc.code) from None
    return settings_view(repo)


def test_message(repo, settings, actor: str) -> dict:
    """
    저장된 설정으로 이 API 프로세스에서 시험 메시지 하나, 결과 코드를 감사 기록에 남긴다

    Args:
        repo: Repository
        settings: cremore.config.Settings
        actor: 요청한 관리자

    Returns:
        dict: {"delivered": 보냈는지, "error_code": 실패 코드}
    """
    sent = _send_test(repo, settings)
    repo.record_finding_event(FindingEvent(target_type="detection_alerts", target_id=_TARGET, actor=actor,
                                           event_type="DETECTION_ALERTS_TESTED",
                                           note="delivered" if sent["delivered"] else f"failed={sent['error_code']}"))
    return sent
