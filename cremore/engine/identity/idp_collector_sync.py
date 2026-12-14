"""
SaaS·클라우드 vendor 리더가 함께 쓰는 읽기 도우미

1. ReadError: 정리한 읽기 실패(고정 코드만, 다시 시도할지·얼마 뒤인지)
2. Pacer: requests_per_second와 요청 예산을 지키는 중단 가능한 간격
3. status_error: 200이 아닌 응답을 ReadError로
4. utc_text: 시간대가 있는 시각을 UTC ISO 8601로
5. collect_operations: 정한 호출 목록을 쪽 단위로 읽는 수집 줄기(쪽·레코드 예산, 재시도, 실행 안 재개)

Okta API 토큰 목록·Entra Graph 호출·GitLab·Notion·Slack 발급 목록 수집이 쓰고, collect_operations는 Okta 감사와 Entra 키
목록·감사가 함께 쓴다.
"""

from __future__ import annotations

import logging
import re
import time
from copy import deepcopy
from datetime import UTC, datetime

from cremore.config import (
    IDENTITY_RETRY_AFTER_SECONDS,
    IDENTITY_RETRY_MAX_SECONDS,
)
from cremore.engine.coverage.coverage_model import digest
from cremore.engine.coverage.metadata_model import (
    RECORD_ADAPTER,
    MetadataConnectionSpec,
    MetadataPage,
    checkpoint_json,
)
from cremore.utils.http_client import create_client
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)


class ReadError(Exception):
    """정리한 읽기 실패: 고정 코드만 담고 응답 본문·URL·토큰은 담지 않는다"""

    def __init__(self, code, *, retryable=False, retry_after=IDENTITY_RETRY_AFTER_SECONDS):
        super().__init__(code)
        self.code, self.retryable, self.retry_after = code, retryable, max(1, min(IDENTITY_RETRY_MAX_SECONDS, int(retry_after)))


def utc_text(value) -> str | None:
    """
    시간대가 있는 ISO 8601 시각을 UTC로 바꿈(밀리초 epoch 숫자도 받는다)

    Args:
        value: SaaS·클라우드 시각 (문자열 또는 밀리초)

    Returns:
        str | None: UTC ISO 8601, 시간대가 없거나 형식이 틀리면 None

    Examples:
        "2026-10-17T09:00:00Z" -> "2026-10-17T09:00:00+00:00"
    """
    if isinstance(value, int | float) and not isinstance(value, bool):
        return datetime.fromtimestamp(value / 1000, UTC).isoformat()
    if not isinstance(value, str) or not value or len(value) > 40:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))  # noqa: FURB162 -- SaaS·클라우드가 Z를 보낸다
    except ValueError:
        logger.debug("utc_text: handled exception", exc_info=True, extra=STACK_ONLY)
        return None
    return parsed.astimezone(UTC).isoformat() if parsed.tzinfo else None


class Pacer:
    """
    vendor 리더가 함께 쓰는 중단 가능한 간격: requests_per_second와 요청 예산

    Args:
        spec: 수집 설정
        check: 취소·lease 확인 함수 (기다리는 동안에도 부른다)
        requests: 이미 쓴 요청 수 (checkpoint에서)
        sleep: 잠드는 함수
    """

    def __init__(self, spec, check, *, requests=0, sleep=time.sleep):
        self.spec, self.check, self.requests, self.sleep, self.next_slot = spec, check, requests, sleep, 0.0

    def before(self):
        """요청 하나 직전: 예산을 확인하고 차례까지 0.5초씩 나눠 기다린다(그때마다 check)"""
        self.check()
        if self.requests >= self.spec.max_requests:
            raise ReadError("REQUEST_BUDGET_EXCEEDED")
        delay = self.next_slot - time.monotonic()
        while delay > 0:
            step = min(delay, 0.5)
            self.check()
            self.sleep(step)
            delay -= step
        self.next_slot = time.monotonic() + 1 / self.spec.options.requests_per_second
        self.check()
        self.requests += 1


def status_error(prefix, response):
    """
    200이 아닌 응답의 ReadError: rate limit과 장애는 다시 시도할 수 있다

    Args:
        prefix: 오류 코드 앞부분 (예: 'OKTA')
        response: HTTP 응답

    Returns:
        ReadError: 429는 _RATE_LIMITED(Retry-After 반영), 5xx·408은 _UNAVAILABLE, 401·403은 _ACCESS_DENIED,
            그 밖은 _HTTP_<상태>

    Examples:
        ("OKTA", 403 응답) -> ReadError("OKTA_ACCESS_DENIED")
    """
    code = response.status_code
    if code == 429:
        retry = 60
        try:
            retry = int(float(response.headers.get("retry-after", "60")))
        except (TypeError, ValueError, OverflowError) as exc:
            logger.debug("status_error: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return ReadError(prefix + "_RATE_LIMITED", retryable=True, retry_after=retry)
    if code >= 500 or code == 408:
        return ReadError(prefix + "_UNAVAILABLE", retryable=True)
    if code in (401, 403):
        return ReadError(prefix + "_ACCESS_DENIED")
    return ReadError(prefix + "_HTTP_" + str(code))


_CODE = re.compile(r"[A-Z][A-Z0-9_]{0,95}")
_COUNTS = ("operation", "requests", "pages", "op_pages", "received", "saved", "retries", "rate_limits", "count")
_STATUSES = ("COMPLETE", "PARTIAL", "FAILED", "UNSUPPORTED")
# MetadataPage 한 장의 레코드 상한. 한 쪽이 이보다 많이 만들 때만 나누어 낸다
_PAGE_RECORDS = 5000


def query_time(stamp):
    """
    질의에 넣는 시각: 초 단위 UTC ISO 8601에 Z(Okta since·until, Graph $filter)

    Examples:
        "2026-12-07T00:00:00+00:00" -> "2026-12-07T00:00:00Z"
    """
    return datetime.fromisoformat(stamp).astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _codes(value):
    return isinstance(value, list) and all(isinstance(code, str) and _CODE.fullmatch(code) for code in value)


def _resume(spec, module, checkpoint, stamp):
    """저장한 진행 상태를 다시 검사한다. 모양·범위·다음 쪽 주소가 틀리면 HTTP 전에 거절한다"""
    state = {"version": 2, "spec": digest(spec.model_dump()), "stamp": stamp, "next": "", **dict.fromkeys(_COUNTS, 0),
             "reasons": [], "outcomes": [], "digest": digest([])}
    if not checkpoint:
        return state
    saved = checkpoint_json(deepcopy(checkpoint))
    try:
        operations = module.operations(spec, saved["stamp"])
        if (set(saved) != set(state) or saved["version"] != state["version"] or saved["spec"] != state["spec"]
                or not isinstance(saved["stamp"], str) or utc_text(saved["stamp"]) != saved["stamp"]
                or any(type(saved[name]) is not int or saved[name] < 0 for name in _COUNTS)
                or not isinstance(saved["digest"], str) or not re.fullmatch(r"[a-f0-9]{64}", saved["digest"])
                or not isinstance(saved["next"], str) or not _codes(saved["reasons"])
                or not isinstance(saved["outcomes"], list) or len(saved["outcomes"]) != saved["operation"]
                or any(not isinstance(o, list) or len(o) != 2 or o[0] not in _STATUSES or not _codes(o[1])
                       for o in saved["outcomes"])
                or saved["operation"] > len(operations)
                or saved["requests"] > spec.max_requests or saved["pages"] > spec.max_pages
                or saved["op_pages"] > saved["pages"] or saved["count"] > spec.max_records
                or saved["retries"] > spec.options.max_retries
                or saved["rate_limits"] > spec.options.max_consecutive_rate_limits
                or saved["next"] and (saved["operation"] == len(operations)
                                      or not module.link_valid(spec, operations[saved["operation"]], saved["next"]))):
            raise ValueError
    except (ValueError, TypeError, KeyError, OverflowError, ReadError):
        raise ValueError(module.CODES["resume"]) from None
    return saved


def _replay(spec, module, state, read_records):
    """이미 저장한 레코드가 진행 상태의 건수·누적 digest와 같은지 보고, 실행 안 중복을 거를 열쇠를 되살린다"""
    seen, chain, count = {}, digest([]), 0
    for raw in read_records() if read_records else ():
        item = RECORD_ADAPTER.validate_python(raw)
        count += 1
        if (count > state["count"] or item.provenance.observed_at != state["stamp"]
                or not module.validate_record(spec, item)):
            raise ValueError(module.CODES["resume"])
        fingerprint = digest(item.model_dump(mode="json"))
        chain = digest([chain, fingerprint])
        if item.record_type != "operation_report":
            seen[module.record_key(item)] = fingerprint
    if count != state["count"] or chain != state["digest"]:
        raise ValueError(module.CODES["resume"])
    return seen


def _failure(module, state, exc):
    """끝난 재시도의 사유와 그 호출의 상태: 권한 거절이나 한 쪽도 못 읽었으면 FAILED, 정한 사유면 UNSUPPORTED"""
    code = module.CODES.get("retry") if exc.retryable and module.CODES.get("retry") else exc.code
    status = ("UNSUPPORTED" if code in module.CODES.get("unsupported", ()) else
              "FAILED" if code.endswith("_ACCESS_DENIED") or not state["op_pages"] else "PARTIAL")
    return code, status


def collect_operations(spec, module, *, secrets, checkpoint, check, read_records=None, client=None, now=None, sleep=None):
    """
    module.operations의 호출을 차례로 쪽 단위로 읽고, 쪽마다 레코드와 진행 상태를 함께 낸다

    - 실행 사이에는 커서를 넘기지 않는다(새 실행은 처음부터). 실행 안에서는 다음 쪽 주소·건수·누적 digest로 이어 간다
    - 재시도: 호출 하나에 max_retries번까지, 속도 제한은 연속 max_consecutive_rate_limits번까지 WAITING. 넘으면 그 호출을 끝낸다
    - 같은 열쇠의 레코드가 같은 내용으로 다시 오면 건너뛰고, 다른 내용이면 CODES["record"] 사유로 뺀다
    - 호출마다 보고서 하나. 실행 상태는 모두 COMPLETE면 COMPLETE, 모두 FAILED면 FAILED, 그 밖은 PARTIAL

    Args:
        spec: 수집 설정
        module: CODES·operations·reader·fetch·link_valid·project·record_key·report·validate_spec·validate_record를 가진
            수집 모듈
        secrets: 연결 비밀
        checkpoint: 같은 실행의 진행 상태(처음이면 빈 dict)
        check: 취소·lease 확인 함수
        read_records: 이미 저장한 레코드를 다시 읽는 함수(재개할 때)
        client: HTTP 클라이언트(없으면 만든다)
        now: 지금 시각(시험용)
        sleep: 잠드는 함수(시험용)

    Yields:
        MetadataPage: 쪽마다 레코드와 진행 상태, 마지막은 실행 상태
    """
    if not isinstance(spec, MetadataConnectionSpec):
        spec = MetadataConnectionSpec.model_validate(spec)
    module.validate_spec(spec)
    moment = now() if callable(now) else now or datetime.now(UTC)
    stamp = utc_text(moment.replace(microsecond=0).isoformat())
    if stamp is None:
        raise ValueError(module.CODES["clock"])
    state = _resume(spec, module, checkpoint, stamp)
    seen = _replay(spec, module, state, read_records)
    operations = module.operations(spec, state["stamp"])
    own = client is None
    if own:
        client = create_client(timeout=spec.options.timeout_seconds, follow_redirects=False)
    pacer = Pacer(spec, check, requests=state["requests"], **({"sleep": sleep} if sleep else {}))
    reader = module.reader(spec, dict(secrets), client, pacer)

    def emit(records, reasons):
        if not all(module.validate_record(spec, item) for item in records):
            raise ValueError(module.CODES["record"])
        for item in records:
            state["digest"] = digest([state["digest"], digest(item.model_dump(mode="json"))])
        state["count"] += len(records)
        state["reasons"] = sorted(reasons)
        return MetadataPage(records=records, checkpoint=deepcopy(state))

    try:
        while state["operation"] < len(operations):
            check()
            operation = operations[state["operation"]]
            status, records, reasons = None, [], set(state["reasons"])
            if state["pages"] >= spec.max_pages:
                status = "PARTIAL"
                reasons.add(module.CODES["incomplete"])
            else:
                try:
                    rows, link = module.fetch(reader, spec, operation, state["next"])
                    if link and link == state["next"]:
                        raise ReadError(module.CODES["cursor"])
                except ReadError as exc:
                    state["requests"] = pacer.requests
                    limited = exc.code.endswith("_RATE_LIMITED")
                    if exc.retryable and state["retries"] < spec.options.max_retries and (
                            not limited or state["rate_limits"] < spec.options.max_consecutive_rate_limits):
                        state["retries"] += 1
                        state["rate_limits"] = state["rate_limits"] + 1 if limited else 0
                        yield MetadataPage(checkpoint=deepcopy(state), status="WAITING", reasons=[exc.code],
                                           retry_after_seconds=exc.retry_after)
                        return
                    code, status = _failure(module, state, exc)
                    reasons.add(code)
                else:
                    # 이 호출과 남은 호출의 보고서 자리를 남긴다
                    room, taken, made = spec.max_records - state["count"] - (len(operations) - state["operation"]), 0, 0
                    check()
                    for row in rows:
                        produced, problems = module.project(spec, row, operation[0], state["stamp"])
                        reasons.update(problems)
                        made += len(produced)
                        for item in produced:
                            key, fingerprint = module.record_key(item), digest(item.model_dump(mode="json"))
                            if key in seen:
                                if seen[key] != fingerprint:
                                    reasons.add(module.CODES["record"])
                                continue
                            if taken >= room:
                                reasons.add("RECORD_BUDGET_EXCEEDED")
                                status = "PARTIAL"
                                break
                            if not module.validate_record(spec, item):
                                reasons.add(module.CODES["record"])
                                continue
                            seen[key] = fingerprint
                            records.append(item)
                            taken += 1
                            if len(records) == _PAGE_RECORDS:
                                # 아주 큰 쪽: 다음 쪽 주소는 그대로 두고 나누어 저장한다. 끊기면 같은 쪽을 다시 읽고 저장한 것은
                                # 건너뛴다
                                state["saved"] += len(records)
                                yield emit(records, reasons)
                                records = []
                                check()
                        if status:
                            break
                    state["requests"], state["pages"], state["op_pages"] = pacer.requests, state["pages"] + 1, state["op_pages"] + 1
                    state["received"] += made
                    state["rate_limits"], state["next"] = 0, link
                    if not link and not status:
                        status = "PARTIAL" if reasons else "COMPLETE"
            state["saved"] += len(records)
            if status:
                state["reasons"] = sorted(reasons)
                records.append(module.report(spec, operation, state, status))
                state["outcomes"].append([status, state["reasons"]])
                state["operation"] += 1
                state.update(next="", op_pages=0, received=0, saved=0, retries=0, rate_limits=0)
                reasons = set()
            yield emit(records, reasons)
        statuses = [status for status, _ in state["outcomes"]]
        final = ("COMPLETE" if all(s == "COMPLETE" for s in statuses) else
                 "FAILED" if all(s == "FAILED" for s in statuses) else "PARTIAL")
        reasons = sorted({code for _, codes in state["outcomes"] for code in codes})
        yield MetadataPage(checkpoint=deepcopy(state), status=final, reasons=reasons)
    finally:
        reader.close()
        if own:
            client.close()
