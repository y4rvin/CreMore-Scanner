"""
발견한 키 하나를 그 서비스에 요청 한 번으로 확인하는 공통 검증기

서비스마다 요청을 만드는 함수와 응답을 읽는 함수만 둔다(``ServiceCheck``). 호출은 읽기 전용 신원 조회이고(무료 확인
호출이 없는 서비스만 과금 호출 — ``billable``), 응답에서는 신원·권한·제한·만료 메타데이터만 꺼낸다.

1. 서비스 함수가 요청을 만든다(이 키를 부를 수 없으면 그 자리에서 결과를 돌려준다)
2. 그 호스트가 한도 대기 중이면 부르지 않는다. 같은 호스트의 요청 사이는 ``MIN_GAP_SECONDS``를 띄운다
3. 요청 한 번(재시도 없음, 응답 ``MAX_RESPONSE_BYTES`` 상한, 리다이렉트 따르지 않음)
4. 서비스가 한도를 알리면(429, Retry-After가 있는 403) 그 호스트를 그 시간만큼 쉬고 결론 없음으로 둔다
5. 서비스 함수가 응답을 읽고, 꺼낸 사실은 비밀 선별을 거친다. 결과에 부른 호스트를 남긴다(감사 기록용)
6. 유효하고 닿는 범위 확인이 켜져 있으면 그 서비스의 ``probes``(같은 호스트의 읽기 전용·무료 호출, ``MAX_PROBES``까지)로
   키 자신의 권한(확인 응답에 없을 때)과 닿는 곳 수를 본다. 과금되는 확인(``billable``)에는 하지 않는다

키 값은 결과·로그·오류 코드에 넣지 않는다. 로그에는 예외 종류만 남긴다(URL에 키가 실리는 서비스가 있다).
"""

from __future__ import annotations

import json
import logging
import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from urllib.parse import urlsplit

from cremore.config import GITHUB_VERIFICATION_MAX_PROBES
from cremore.engine.detection.safe_text_checker import safe_fact_value
from cremore.engine.detection.verifier_engine import (
    VerificationResult,
    VerificationState,
    VerifierConfig,
    register,
)
from cremore.utils.http_client import bounded_request, create_client, rate_limit_wait
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

# 응답 상한: 신원 조회 응답은 작지만 모델 목록처럼 길어질 수 있는 응답이 있다(넘으면 결론 없음)
MAX_RESPONSE_BYTES = 1 << 20
MIN_GAP_SECONDS = 0.2
# 한도 응답 뒤 그 호스트를 쉬는 시간: Retry-After가 이보다 짧아도 이만큼은 쉰다, 길면 최대값까지
MIN_BACKOFF_SECONDS = 60.0
MAX_BACKOFF_SECONDS = 3600.0
MAX_LIST_ITEMS = 64
# 키 하나에 하는 닿는 범위 호출 수 상한(GitHub 토큰 검증기의 상한을 함께 쓴다)
MAX_PROBES = GITHUB_VERIFICATION_MAX_PROBES
# 경로에 채우는 사실 값의 모양(토큰 ID 등): 경로를 바꿀 수 있는 글자는 받지 않는다
_PATH_VALUE = re.compile(r"[A-Za-z0-9_-]{1,64}")

INDETERMINATE = VerificationState.INDETERMINATE


@dataclass(frozen=True)
class Request:
    """서비스에 보낼 요청 하나 (헤더에 키가 들어 있으므로 로그에 쓰지 않는다)"""

    method: str
    url: str
    headers: dict[str, str] = field(default_factory=dict, repr=False)
    body: bytes = field(default=b"", repr=False)


@dataclass(frozen=True)
class Reply:
    """서비스 응답에서 읽는 것: 상태 코드, 헤더, 크기 제한 안에서 읽은 JSON(아니면 None), 검증 문맥, 본문 앞 글(JSON이 아닌
    오류 이름을 가를 때만 — 사실로 남기지 않는다)"""

    status: int
    headers: object
    data: object
    context: dict
    text: str = ""

    def header(self, name: str) -> str:
        """
        응답 헤더 값

        Args:
            name: 헤더 이름

        Returns:
            str: 값, 없거나 읽지 못하면 ""
        """
        try:
            value = self.headers.get(name)
        except Exception:  # 믿을 수 없는 응답 메타데이터: 읽지 못하면 없는 것으로 본다
            logger.debug("Reply.header: unreadable header", exc_info=True, extra=STACK_ONLY)
            return ""
        return value if isinstance(value, str) else ""


@dataclass(frozen=True)
class Probe:
    """
    확인된 키로 하는 읽기 전용·무료 호출 하나 (확인 요청과 같은 호스트·같은 인증 머리글, doc은 공식 문서 주소)

    count가 있으면 응답의 그 경로에서 닿는 곳 수를 세어 ``capabilities`` 행(ALLOWED·DENIED와 개수)으로 남긴다("[]"는 본문
    목록의 길이). scopes가 있으면 응답과 키(메모리 안에서 비교만)로 키 자신의 권한을 읽어 사실 ``scopes``로 둔다 — 확인
    응답에 권한이 없을 때만. path의 ``{이름}``은 확인 결과의 사실로 채운다(그 사실이 없거나 모양이 아니면 부르지 않는다).
    """

    name: str
    path: str
    doc: str
    count: str = ""
    scopes: Callable[[object, str], str] | None = None
    method: str = "GET"
    body: bytes = b""


@dataclass(frozen=True)
class ServiceCheck:
    """
    서비스 하나의 확인 방법

    request(secret, context, config)는 Request 또는(부를 수 없는 키면) VerificationResult를, read(reply)는
    VerificationResult를 돌려준다. hosts는 송신 허용 목록에 싣는 고정 호스트, doc은 호출의 공식 문서 주소다.
    billable은 과금되는 호출의 가격·단위 메모다(비면 무과금 — 엔진은 과금 호출을 키마다 한 번만 부른다).
    probes는 유효한 키의 권한·닿는 곳을 보는 무료 읽기 호출이다(과금 확인에는 두지 않는다).
    """

    service: str
    detector_ids: tuple[str, ...]
    hosts: tuple[str, ...]
    request: Callable[[str, dict, VerifierConfig], Request | VerificationResult]
    read: Callable[[Reply], VerificationResult]
    doc: str
    billable: str = ""
    probes: tuple[Probe, ...] = ()
    # 같은 서비스의 다른 공식 지역 호스트: read가 REGION_MISMATCH(이 지역에서 인증 실패)를 주면 차례로 부른다
    regions: tuple[str, ...] = ()
    # 모든 지역이 REGION_MISMATCH면 무효(자체 설치판이 있어 다른 서버의 키일 수 있는 서비스는 거짓)
    reject_all_regions: bool = False
    # 확인이 곧 로그인·데이터 읽기·토큰 발급이면 그 내용 메모(비면 아님 — 엔진은 관리자가 켰을 때만 부른다)
    intrusive: str = ""


# 이 지역(호스트)에서 인증이 실패했다 — 다른 지역의 키일 수 있다
REGION_MISMATCH = "REGION_MISMATCH"

_lock = threading.Lock()
_next_turn: dict[str, float] = {}
_resting_until: dict[str, float] = {}


def _take_turn(host: str) -> bool:
    """그 호스트를 지금 불러도 되면 차례를 잡고 True (요청 사이 간격만큼 기다린다), 한도 대기 중이면 False"""
    with _lock:
        now = time.monotonic()
        if _resting_until.get(host, 0.0) > now:
            return False
        turn = max(now, _next_turn.get(host, 0.0))
        _next_turn[host] = turn + MIN_GAP_SECONDS
    if turn > now:
        time.sleep(turn - now)
    return True


def rest(host: str, seconds: float) -> None:
    """
    서비스가 한도를 알린 호스트를 쉼 (MIN_BACKOFF_SECONDS~MAX_BACKOFF_SECONDS)

    Args:
        host: 호스트
        seconds: 서비스가 요구한 대기 초
    """
    with _lock:
        _resting_until[host] = time.monotonic() + min(max(float(seconds), MIN_BACKOFF_SECONDS), MAX_BACKOFF_SECONDS)


def json_value(data, path: str) -> str:
    """
    점으로 이은 경로의 단순 값 (문자열·정수, 문자열 목록은 쉼표로 이음)

    Args:
        data: 파싱한 JSON
        path: 경로 (예: "bot.workspace_name")

    Returns:
        str: 값, 없거나 단순 값이 아니면 ""
    """
    for part in path.split("."):
        data = data.get(part) if isinstance(data, dict) else None
    if isinstance(data, list) and all(isinstance(item, str) for item in data):
        return ", ".join(data[:MAX_LIST_ITEMS])
    if isinstance(data, bool) or not isinstance(data, (str, int)):
        return ""
    return str(data)


def scope_names(data, path: str, key: str = "") -> str:
    """
    확인 응답이 알려 준 권한 이름을 사실 ``scopes`` 모양으로 (쉼표로 이음)

    경로의 값이 문자열 목록이면 그대로, 사전 목록이면 각 사전의 key 값, 글이면 빈칸·쉼표로 나눈다. 쉼표가 든 이름은 뺀다(사실을
    쉼표로 나눠 다시 읽는다).

    Args:
        data: 파싱한 JSON
        path: 점으로 이은 경로 (예: "data.policies")
        key: 목록의 사전에서 꺼낼 이름 칸 (예: "handle")

    Returns:
        str: "a, b" 모양, 없으면 ""

    Examples:
        scope_names({"access_scopes": [{"handle": "read_products"}]}, "access_scopes", "handle") -> "read_products"
    """
    for part in path.split("."):
        data = data.get(part) if isinstance(data, dict) else None
    items = re.split(r"[\s,]+", data) if isinstance(data, str) else data if isinstance(data, list) else []
    names = [item.get(key) if key and isinstance(item, dict) else item for item in items]
    names = [name for name in names if isinstance(name, str) and name and "," not in name]
    return ", ".join(list(dict.fromkeys(names))[:MAX_LIST_ITEMS])


def iso_time(value: str) -> str:
    """
    서비스가 준 시각·날짜를 UTC ISO 8601로 (읽을 수 없으면 "")

    Args:
        value: 시각 문자열 (예: "2027-01-01T00:00:00Z", "2027-01-31")

    Returns:
        str: UTC ISO 8601, 읽을 수 없으면 ""
    """
    try:
        at = datetime.fromisoformat(value.strip())
    except (AttributeError, ValueError):
        return ""
    return (at.replace(tzinfo=UTC) if at.tzinfo is None else at.astimezone(UTC)).isoformat()


def facts_from(data, paths: dict[str, str]) -> dict[str, str]:
    """
    사실 이름 → JSON 경로 표대로 꺼낸 사실 (빈 값은 뺀다)

    Args:
        data: 파싱한 JSON
        paths: {사실 이름: 경로}

    Returns:
        dict[str, str]: 사실
    """
    return {name: value for name, path in paths.items() if (value := json_value(data, path))}


def result(state: VerificationState, error_code: str = "", **facts: str) -> VerificationResult:
    """
    빈 값을 뺀 사실로 만든 검증 결과

    Args:
        state: 상태
        error_code: 안전한 오류 코드
        **facts: 사실

    Returns:
        VerificationResult: 결과
    """
    return VerificationResult(state, facts={k: v for k, v in facts.items() if v}, error_code=error_code)


def by_status(reply: Reply, facts: dict[str, str], *, reject=(401,), owner_kind: str = "") -> VerificationResult:
    """
    가장 흔한 읽기: 200이면 유효(사실과 함께), reject에 든 상태면 무효, 그 밖은 결론 없음

    Args:
        reply: 응답
        facts: 200일 때의 사실
        reject: 무효로 볼 상태 코드
        owner_kind: 주체 종류 사실

    Returns:
        VerificationResult: 결과
    """
    if reply.status == 200:
        return result(VerificationState.VERIFIED, owner_kind=owner_kind, **facts)
    if reply.status in reject:
        return result(VerificationState.REJECTED, f"HTTP_{reply.status}")
    return result(INDETERMINATE, f"HTTP_{reply.status}")


def _head(response) -> str:
    """응답 본문 앞 256자 (읽지 못하면 '')"""
    try:
        return (response.text or "")[:256]
    except Exception:  # 믿을 수 없는 응답 본문: 읽지 못하면 글이 없는 것으로 본다
        logger.debug("_head: body is not text", exc_info=True, extra=STACK_ONLY)
        return ""


def _json(response):
    """응답 본문의 JSON (아니면 None)"""
    try:
        return response.json()
    except Exception:  # 믿을 수 없는 응답 본문: JSON이 아니면 사실이 없는 것으로 본다
        logger.debug("_json: body is not JSON", exc_info=True, extra=STACK_ONLY)
        return None


class ServiceVerifier:
    """ServiceCheck 하나로 키를 확인하는 검증기. 엔진이 같은 키의 결과를 다시 확인 주기 동안 다시 쓴다(recheck)"""

    recheck = True

    def __init__(self, check: ServiceCheck) -> None:
        self.check = check
        # 엔진이 다시 확인 주기를 세는 단위(같은 서비스의 여러 탐지기가 한 번만 부르게)
        self.service = check.service
        # 과금되는 호출: 엔진이 키마다 한 번만 부르고 결과에 표시한다
        self.billable = bool(check.billable)
        # 로그인·데이터 읽기 확인: 엔진이 관리자 스위치(기본 꺼짐)를 본다
        self.intrusive = bool(check.intrusive)

    def verify(
        self,
        *,
        secret: str,
        identifier: str,
        config: VerifierConfig,
        client: object | None = None,
        context: dict | None = None,
    ) -> VerificationResult:
        """
        키 하나를 그 서비스에 요청 한 번으로 확인

        Args:
            secret: 발견한 키 (메모리에서만 쓴다)
            identifier: 식별자 (쓰지 않는다)
            config: 검증 설정 (enabled·timeout)
            client: HTTP 클라이언트 (없으면 만들어 쓰고 닫는다)
            context: 검증 문맥 (출처 호스트·키 옆의 지역 등)

        Returns:
            VerificationResult: 상태와 비밀 아닌 사실, 부른 호스트
        """
        if not config.enabled:
            return VerificationResult(VerificationState.NOT_ATTEMPTED)
        ctx = context or {}
        # 1. 요청 만들기
        made = self.check.request(secret, ctx, config)
        if isinstance(made, VerificationResult):
            return made
        owns_client = client is None
        if client is None:
            client = create_client(timeout=config.timeout, follow_redirects=False)
        try:
            found = self._once(made, secret, ctx, config, client)
            if found.error_code != REGION_MISMATCH or not self.check.regions:
                return found
            # 7. 다른 공식 지역 호스트를 차례로(하나라도 유효면 유효, 모두 그 지역의 인증 실패면 무효로 볼 수 있다)
            tried = [found.called_host]
            first = urlsplit(made.url)
            for host in self.check.regions:
                if host in tried:
                    continue
                again = self._once(replace(made, url=first._replace(netloc=host).geturl()), secret, ctx, config, client)
                tried.append(again.called_host)
                if again.error_code != REGION_MISMATCH:
                    again.called_host = ",".join(h for h in tried if h)
                    return again
            if self.check.reject_all_regions:
                found = result(VerificationState.REJECTED, "REJECTED_IN_ALL_REGIONS")
            found.called_host = ",".join(h for h in tried if h)
            return found
        finally:
            if owns_client:
                try:
                    client.close()
                except Exception as exc:  # 닫기는 최선만 다한다
                    logger.debug("ServiceVerifier.verify: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)

    def _once(self, made: Request, secret: str, ctx: dict, config: VerifierConfig, client) -> VerificationResult:
        """요청 하나(2~6단계)와 그 결과(부른 호스트 포함)"""
        host = (urlsplit(made.url).hostname or "").lower()
        # 2. 한도 대기·요청 간격
        if not _take_turn(host):
            return result(INDETERMINATE, "PROVIDER_RATE_LIMITED")
        # 3. 요청 한 번
        try:
            response = bounded_request(client, made.method, made.url, headers=made.headers,
                                       max_response_bytes=MAX_RESPONSE_BYTES,
                                       **({"content": made.body} if made.method != "GET" else {}))
        except Exception as exc:  # 전송 실패는 무효의 증거가 아니다. 키가 실린 요청을 드러내지 않는다
            logger.debug("ServiceVerifier.verify: %s handled with a fallback", type(exc).__name__,
                         exc_info=True, extra=STACK_ONLY)
            found = result(INDETERMINATE, "PROVIDER_UNREACHABLE")
            found.called_host = host
            return found
        # 4. 한도 응답
        wait = rate_limit_wait(response)
        if wait is not None:
            rest(host, wait)
            found = result(INDETERMINATE, "PROVIDER_RATE_LIMITED")
        else:
            # 5. 응답 읽기와 비밀 선별
            found = self.check.read(Reply(response.status_code, response.headers, _json(response), ctx, _head(response)))
            found.facts = {name: value for name, value in found.facts.items()
                           if value and safe_fact_value(name, value, secrets=(secret,)) is not None}
            if found.error_code == "PROVIDER_RATE_LIMITED":
                rest(host, MIN_BACKOFF_SECONDS)
            # 6. 권한·닿는 곳 (무료 호출만)
            if (found.state == VerificationState.VERIFIED and config.probe_capabilities and self.check.probes
                    and not self.billable):
                _probe(self.check.probes, secret, made, found, client, host)
        found.called_host = host
        return found


def count_at(data, path: str) -> int | None:
    """
    점으로 이은 경로의 개수 (목록이면 길이, 0 이상 정수면 그 값, 1000에서 자름)

    Args:
        data: 파싱한 JSON
        path: 경로 ("[]"면 본문 자체)

    Returns:
        int | None: 개수, 없으면 None
    """
    if path != "[]":
        for part in path.split("."):
            data = data.get(part) if isinstance(data, dict) else None
    if isinstance(data, list):
        return min(len(data), 1000)
    if isinstance(data, int) and not isinstance(data, bool) and data >= 0:
        return min(data, 1000)
    return None


def _probe(probes: tuple[Probe, ...], secret: str, made: Request, found: VerificationResult, client, host: str) -> None:
    """
    확인된 키로 읽기 전용 호출을 MAX_PROBES까지 (키 자신의 권한은 scopes에, 닿는 곳 수는 capabilities에)

    Args:
        probes: 그 서비스의 호출 목록
        secret: 발견한 키 (사실에 섞였는지와 자기 토큰 찾기에만 메모리에서 쓴다)
        made: 확인 요청 (같은 호스트·인증 머리글을 쓴다)
        found: 확인 결과 (사실을 더한다)
        client: HTTP 클라이언트
        host: 호스트 (요청 간격·한도 대기)
    """
    origin = "{0.scheme}://{0.netloc}".format(urlsplit(made.url))
    values = {name: value for name, value in found.facts.items() if _PATH_VALUE.fullmatch(value)}
    rows: list[dict] = []
    for probe in probes[:MAX_PROBES]:
        try:
            path = probe.path.format(**values)
        except KeyError:
            continue
        if not _take_turn(host):
            break
        headers = {**made.headers, **({"Content-Type": "application/json"} if probe.body else {})}
        try:
            response = bounded_request(client, probe.method, origin + path, headers=headers,
                                       max_response_bytes=MAX_RESPONSE_BYTES,
                                       **({"content": probe.body} if probe.body else {}))
        except Exception as exc:  # 닿지 못한 호출은 막힘의 증거가 아니다. 키가 실린 요청을 드러내지 않는다
            logger.debug("_probe: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            if probe.count:
                rows.append({"name": probe.name, "status": "UNREACHABLE"})
            continue
        if (wait := rate_limit_wait(response)) is not None:
            rest(host, wait)
            break
        code = response.status_code
        data = _json(response) if 200 <= code < 300 else None
        if probe.scopes is not None:
            scopes = probe.scopes(data, secret) if data is not None and not found.facts.get("scopes") else ""
            if scopes and safe_fact_value("scopes", scopes, secrets=(secret,)) is not None:
                found.facts["scopes"] = scopes
            continue
        status = "ALLOWED" if 200 <= code < 300 else "DENIED" if code in (401, 403, 404) else f"HTTP_{code}"
        row: dict = {"name": probe.name, "status": status}
        if status == "ALLOWED" and (count := count_at(data, probe.count)) is not None:
            row["count"] = count
        rows.append(row)
    if rows:
        found.facts["capabilities"] = json.dumps(rows, separators=(",", ":"))


class Fallback:
    """
    first가 유효를 주지 못하면 second(같은 파일의 회사 서버·짝 주소 — 부를 수 없으면 first 결과 그대로)에 한 번 더 묻는다

    second의 무효는 first가 이 키를 모른다고 했을 때(REGION_MISMATCH — 모든 공식 지역의 인증 실패)만 무효이고, 아니면 결론 없음.
    서비스 이름·다시 확인 주기·과금·기본 꺼짐은 first를 따른다
    """

    def __init__(self, first, second) -> None:
        self.first, self.second = first, second
        self.service, self.recheck = first.service, first.recheck
        self.billable, self.intrusive = first.billable, first.intrusive

    def verify(self, *, secret: str, identifier: str, config: VerifierConfig, client=None, context=None) -> VerificationResult:
        found = self.first.verify(secret=secret, identifier=identifier, config=config, client=client, context=context)
        if found.state != INDETERMINATE:
            return found
        there = self.second.verify(secret=secret, identifier=identifier, config=config, client=client, context=context)
        if there.state not in (VerificationState.VERIFIED, VerificationState.REJECTED, INDETERMINATE) or not there.called_host:
            return found
        if there.state == VerificationState.REJECTED and found.error_code != REGION_MISMATCH:
            there = replace(there, state=INDETERMINATE)
        there.called_host = ",".join(host for host in (found.called_host, there.called_host) if host)
        return there


def register_checks(checks) -> None:
    """
    ServiceCheck 묶음의 탐지기 ID마다 검증기를 등록

    Args:
        checks: ServiceCheck 목록
    """
    for check in checks:
        verifier = ServiceVerifier(check)
        for detector_id in check.detector_ids:
            register(detector_id, verifier)
