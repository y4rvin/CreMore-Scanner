"""
발견한 AWS 액세스 키의 관측된 사용

읽기 전용이며 문서화된 AWS API 두 가지를 쓴다.

* ``cloudtrail:LookupEvents``를 ``AccessKeyId``로 걸러 활성 리전마다 읽는다: 최근 90일의 관리 이벤트(이벤트 기록 한도)
* ``iam:GetAccessKeyLastUsed``: 키의 마지막 사용 시각·서비스·리전

결과는 *관측된* 근거이며 대시보드가 잠재 접근(IAM 시뮬레이션)과 따로 둔다. 범위는 리전마다 알리며, 조회가
실패했거나 리전별 한도에 걸렸으면 완전하다고 하지 않는다. 관측 호출의 ATT&CK 기법 분류(classify_events)도 여기 있다.

CredentialUsageService.collect의 흐름
1. 활성 리전을 읽는다 (EC2, 못 읽으면 고정 리전 목록으로 대신하고 FALLBACK으로 알린다)
2. 리전마다 LookupEvents를 쪽 단위로 읽는다 (workers까지 동시에, 이벤트·바이트·쪽 한도 안)
3. 이벤트를 최신순으로 합치고 리전별 coverage로 전체 수집 상태를 정한다

https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_LookupEvents.html
https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetAccessKeyLastUsed.html
"""

from __future__ import annotations

import datetime as _dt
import ipaddress
import json
import logging
import re
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from time import sleep

from cremore.config import (
    AWS_LOOKUP_EVENTS_INTERVAL_SECONDS,
    AWS_USAGE_FALLBACK_REGIONS,
    AWS_USAGE_REGION_MAX_BYTES,
    AWS_USAGE_REGION_MAX_PAGES,
    AWS_USAGE_WORKERS,
)
from cremore.config import AWS_USAGE_EVENTS_PER_REGION as DEFAULT_EVENTS_PER_REGION
from cremore.config import AWS_USAGE_PAGE_SIZE as _PAGE
from cremore.config import AWS_USAGE_REGION_LIMIT as DEFAULT_REGION_LIMIT
from cremore.config import AWS_USAGE_WINDOW_DAYS as WINDOW_DAYS
from cremore.engine.aws.investigation.usage_summary_engine import TECHNIQUE_REVISION, TECHNIQUES
from cremore.engine.aws.scanner_identity_engine import (
    AwsLoginRequiredError,
    collection_error_code,
    is_login_required,
)
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

_REGION_BYTES = AWS_USAGE_REGION_MAX_BYTES
_FALLBACK_REGIONS = AWS_USAGE_FALLBACK_REGIONS


@dataclass(frozen=True)
class LastUsed:
    """IAM이 알려 준 키의 마지막 사용(시각·서비스·리전·수집 상태)"""

    at: _dt.datetime | None
    service: str = ""
    region: str = ""
    status: str = "AVAILABLE"
    observed_at: str = field(default_factory=lambda: _dt.datetime.now(_dt.UTC).isoformat())
    error_code: str = ""

    def snapshot(self) -> dict:
        """
        스냅샷에 저장할 모양

        Returns:
            dict: status·observed_at(·error_code), at·service·region은 AVAILABLE이고 시각이 있을 때만
        """
        out = {"status": self.status, "observed_at": self.observed_at}
        if self.error_code:
            out["error_code"] = self.error_code
        if self.status == "AVAILABLE" and self.at is not None:
            out.update(at=self.at.isoformat(), service=self.service, region=self.region)
        return out


def normalize_last_used(info: dict) -> LastUsed:
    """
    IAM AccessKeyLastUsed 응답 하나를 정리

    실패를 호출자의 I/O 경계에서 잃지 않도록 잘못된 응답은 예외로 올린다.

    Args:
        info: AccessKeyLastUsed 응답 (ServiceName·Region·LastUsedDate)

    Returns:
        LastUsed: 사용 기록이 없으면 status NO_INFORMATION ('N/A' 값은 빈 문자열)

    Raises:
        ValueError: 모양이나 시각(시간대 없음 포함)이 잘못됐을 때
    """
    if not isinstance(info, dict) or not {"ServiceName", "Region"}.issubset(info):
        raise ValueError("INVALID_LAST_USED_METADATA")
    at = info.get("LastUsedDate")
    if isinstance(at, str):
        at = _dt.datetime.fromisoformat(at)
    if at is not None and (not isinstance(at, _dt.datetime) or at.tzinfo is None):
        raise ValueError("INVALID_LAST_USED_TIME")
    values = []
    for name, pattern in (("ServiceName", r"[A-Za-z0-9][A-Za-z0-9.-]{0,127}"),
                          ("Region", r"[a-z][a-z0-9-]{0,63}")):
        value = info[name]
        if value == "N/A":
            value = ""
        elif not isinstance(value, str) or not re.fullmatch(pattern, value):
            raise ValueError("INVALID_LAST_USED_METADATA")
        values.append(value)
    return LastUsed(at=at, service=values[0], region=values[1], status="AVAILABLE" if at else "NO_INFORMATION")


@dataclass(frozen=True)
class KeyOwner:
    """액세스 키 ID가 속한 연결 계정과 IAM 신원"""

    account_id: str
    principal_arn: str = ""
    user_name: str = ""


def require_usage_session(snapshot: dict) -> None:
    """
    만료된 스캐너 세션의 결과로 저장된 근거를 바꾸지 않도록 거절

    수집 오류만 센다. 관측한 CloudTrail 이벤트 속 ExpiredToken은 스캐너 세션이 아니라 조사 대상 키에 대한 것이다.

    Args:
        snapshot: 새로 모은 사용 스냅샷

    Raises:
        AwsLoginRequiredError: 수집 오류 중 로그인이 필요하다는 코드가 있을 때
    """
    codes = [snapshot.get("region_discovery_error")]
    codes.extend(row.get("error_code") for row in snapshot.get("coverage") or [])
    for name in ("potential_access", "access_key", "cloudtrail_lake"):
        codes.append((snapshot.get(name) or {}).get("error_code"))
    codes.extend(row.get("error_code") for row in (snapshot.get("identity_policies") or {}).get("errors") or [])
    if any(is_login_required(code) for code in codes):
        raise AwsLoginRequiredError()


def _iso(value) -> str:
    """시각을 ISO 문자열로 바꿈 (datetime에 시간대가 없으면 UTC로 봄, 값이 없으면 빈 문자열)"""
    if isinstance(value, _dt.datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=_dt.UTC)
        return value.isoformat()
    return str(value or "")


def access_key_metadata(session, cred, user_name: str = "") -> dict:
    """
    바로 이 키의 상태와 생성 시각(그 사용자의 iam:ListAccessKeys, 읽기 전용)

    Args:
        session: 키 소유 계정의 읽기 전용 세션
        cred: 자격증명 (principal_arn·identifier)
        user_name: 소유자 조회가 알려 준 IAM 사용자 이름 (없으면 ARN 경로에서 읽음)

    Returns:
        dict: collection_status(COMPLETE·FAILED·NOT_APPLICABLE)·status(Active·Inactive·NOT_FOUND 등)·created_at·
            error_code
    """
    arn = cred.principal_arn or ""
    # 소유자 조회는 사용자를 바로 알려 주고, 확인된 ARN은 경로에 사용자를 담는다
    user = user_name or (arn.rsplit("/", 1)[-1] if ":user/" in arn else "")
    if not user:
        return {"collection_status": "NOT_APPLICABLE"}
    try:
        # IAM 사용자는 액세스 키를 최대 두 개 가지므로 한 쪽이면 전부다
        page = session.client("iam").list_access_keys(UserName=user)
    except Exception as exc:  # SaaS·클라우드 문구가 아니라 안전한 코드로 기록한다
        logger.debug("access_key_metadata: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return {"collection_status": "FAILED", "error_code": collection_error_code(exc)}
    for key in page.get("AccessKeyMetadata", []):
        if key.get("AccessKeyId") == cred.identifier:
            created = key.get("CreateDate")
            return {"collection_status": "COMPLETE", "status": str(key.get("Status") or ""),
                    "created_at": _iso(created) if hasattr(created, "isoformat") else None}
    return {"collection_status": "COMPLETE", "status": "NOT_FOUND"}


def _credential_class(access_key_id: str) -> str:
    """
    액세스 키 ID의 자격증명 분류

    Args:
        access_key_id: 액세스 키 ID

    Returns:
        str: LONG_LIVED·TEMPORARY_STS·UNKNOWN

    Examples:
        'AKIA…' -> 'LONG_LIVED'
        'ASIA…' -> 'TEMPORARY_STS'
    """
    if access_key_id.startswith("AKIA"):
        return "LONG_LIVED"
    if access_key_id.startswith("ASIA"):
        return "TEMPORARY_STS"
    return "UNKNOWN"


def _address_kind(address: str) -> str:
    """원본 주소의 종류: IPV4·IPV6·AWS_INTERNAL·HOSTNAME"""
    try:
        ip = ipaddress.ip_address(address)
        return "IPV6" if ip.version == 6 else "IPV4"
    except ValueError:
        logger.debug("_address_kind: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return "AWS_INTERNAL" if address == "AWS Internal" or address.endswith((".amazonaws.com", ".amazonaws.com.cn")) else "HOSTNAME"


def event_outcome(event_name, error_code) -> str:
    """
    CloudTrail 이벤트의 결과

    권한 거절이 아닌 실패는 공개 enum을 늘리지 않고 UNKNOWN으로 두어 거절 수에서 뺀다.

    Args:
        event_name: 이벤트 이름
        error_code: 이벤트의 errorCode (없으면 None)

    Returns:
        str: SUCCEEDED·DENIED·UNKNOWN

    Examples:
        ('GetObject', None) -> 'SUCCEEDED'
        ('GetObject', 'AccessDenied') -> 'DENIED'
        ('GetObject', 'ThrottlingException') -> 'UNKNOWN'
    """
    if error_code:
        code = str(error_code).rsplit(".", 1)[-1]
        return "DENIED" if code in {
            "AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "UnauthorizedException", "VpceAccessDenied",
        } else "UNKNOWN"
    return "SUCCEEDED" if event_name else "UNKNOWN"


def event_from_lookup(entry: dict, region: str) -> dict:
    """
    LookupEvents 항목 하나를 대시보드의 CredentialUsageEvent 모양으로 바꿈

    Args:
        entry: LookupEvents 응답의 Events 항목
        region: 조회한 리전 (이벤트에 awsRegion이 없을 때 씀)

    Returns:
        dict: event_id·event_time·region·event_name·access_mode·outcome·resources 등 (있는 값만 주체·주소 필드)
    """

    raw: dict = {}
    try:
        raw = json.loads(entry.get("CloudTrailEvent") or "{}")
    except (TypeError, ValueError):
        logger.debug("event_from_lookup: operation could not complete", exc_info=True, extra=STACK_ONLY)
        raw = {}
    raw = _mapping(raw)
    identity = _mapping(raw.get("userIdentity"))
    session = _mapping(identity.get("sessionContext"))
    issuer = _mapping(session.get("sessionIssuer"))
    attributes = _mapping(session.get("attributes"))
    read_only = raw.get("readOnly")
    error_code = raw.get("errorCode")
    address = str(raw.get("sourceIPAddress") or "")
    category = str(raw.get("eventCategory") or "Management")
    out = {
        "event_id": str(entry.get("EventId") or raw.get("eventID") or ""),
        "event_time": _iso(entry.get("EventTime") or raw.get("eventTime")),
        "region": str(raw.get("awsRegion") or region),
        "evidence_source": "EVENT_HISTORY",
        "event_category": "DATA" if category.lower() == "data" else "MANAGEMENT",
        "event_source": str(entry.get("EventSource") or raw.get("eventSource") or ""),
        "event_name": str(entry.get("EventName") or raw.get("eventName") or ""),
        "access_mode": "READ" if read_only is True else "WRITE" if read_only is False else "UNKNOWN",
        "outcome": event_outcome(raw.get("eventName"), error_code),
        "resources": [{"type": r.get("ResourceType"), "name": r.get("ResourceName")}
                      for r in (entry.get("Resources") or []) if isinstance(r, dict)],
    }
    if error_code:
        out["error_code"] = str(error_code)
    if address:
        out["source_address"] = address
        out["source_address_kind"] = _address_kind(address)
    if identity.get("arn"):
        out["principal_arn"] = str(identity["arn"])
    name = identity.get("userName") or entry.get("Username")
    if name:
        out["principal_name"] = str(name)
    if issuer.get("arn"):
        out["session_issuer_arn"] = str(issuer["arn"])
    if session.get("sourceIdentity"):
        out["source_identity"] = str(session["sourceIdentity"])
    if attributes.get("creationDate"):
        out["session_created_at"] = _iso(attributes["creationDate"])
    return out


def _mapping(value) -> dict:
    """dict가 아니면 빈 dict (CloudTrail 이벤트의 중첩 필드를 안전하게 읽으려고 씀)"""
    return value if isinstance(value, dict) else {}


class CredentialUsageService:
    """발견한 액세스 키 하나의 사용 근거를 모음(리전 발견, 마지막 사용, 리전별 이벤트 조회)"""

    def __init__(self, cloudtrail_factory: Callable[[str], object], ec2_client=None, iam_client=None, *,
                 region_limit: int = DEFAULT_REGION_LIMIT, events_per_region: int = DEFAULT_EVENTS_PER_REGION,
                 workers: int = AWS_USAGE_WORKERS, now: Callable[[], _dt.datetime] | None = None) -> None:
        """
        사용 조회 서비스 구성

        Args:
            cloudtrail_factory: 리전 -> 읽기 전용 CloudTrail client
            ec2_client: 활성 리전을 읽을 EC2 client (없으면 고정 리전 목록)
            iam_client: 마지막 사용을 읽을 IAM client (없으면 NOT_REQUESTED)
            region_limit: 조회할 최대 리전 수
            events_per_region: 리전마다 남길 최대 이벤트 수
            workers: 동시에 조회할 리전 수
            now: 현재 시각 함수
        """
        self.cloudtrail_factory = cloudtrail_factory
        self.ec2 = ec2_client
        self.iam = iam_client
        self.region_limit = max(1, region_limit)
        self.events_per_region = max(1, events_per_region)
        self.workers = max(1, workers)
        self.now = now or (lambda: _dt.datetime.now(_dt.UTC))

    # --- 리전 -----------------------------------------------------------------

    def regions(self) -> tuple[list[str], str, str]:
        """
        조회할 리전 목록

        EC2로 활성 리전을 읽고, 읽지 못하면 고정 목록으로 대신한다.

        Returns:
            tuple: (리전 목록(region_limit까지), 발견 상태 COMPLETE·CAPPED·FALLBACK·FAILED, 오류 코드 또는 '')
        """

        if self.ec2 is None:
            return list(_FALLBACK_REGIONS)[: self.region_limit], "FALLBACK", "EC2_CLIENT_NOT_CONFIGURED"
        try:
            page = self.ec2.describe_regions(AllRegions=False)
            rows = page.get("Regions")
            if not isinstance(rows, list) or any(not isinstance(r, dict) or not isinstance(r.get("RegionName"), str)
                                                or not r["RegionName"] for r in rows):
                raise ValueError("REGION_RESPONSE_MALFORMED")
            names = sorted({r["RegionName"] for r in rows})
        except Exception as exc:  # SaaS·클라우드 실패는 안전한 미완료 근거가 된다
            logger.debug("CredentialUsageService.regions: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            return list(_FALLBACK_REGIONS)[: self.region_limit], "FALLBACK", collection_error_code(exc)
        if not names:
            return [], "FAILED", "REGIONS_NOT_RETURNED"
        if len(names) > self.region_limit:
            return names[: self.region_limit], "CAPPED", "REGION_LIMIT_REACHED"
        return names, "COMPLETE", ""

    # --- 마지막 사용 -----------------------------------------------------------

    def last_used(self, access_key_id: str) -> LastUsed:
        """
        키의 마지막 사용

        Args:
            access_key_id: 액세스 키 ID

        Returns:
            LastUsed: IAM client나 키 ID가 없으면 NOT_REQUESTED, 실패하면 DENIED·FAILED와 오류 코드

        Raises:
            AwsLoginRequiredError: AWS 로그인이 필요할 때
        """
        if self.iam is None or not access_key_id:
            return LastUsed(at=None, status="NOT_REQUESTED", observed_at=_iso(self.now()))
        try:
            info = (self.iam.get_access_key_last_used(AccessKeyId=access_key_id) or {}).get("AccessKeyLastUsed") or {}
            return replace(normalize_last_used(info), observed_at=_iso(self.now()))
        except Exception as exc:
            logger.warning("last_used: operation could not complete", exc_info=True, extra=STACK_ONLY)
            if is_login_required(exc):
                raise AwsLoginRequiredError() from exc
            code = collection_error_code(exc)
            return LastUsed(at=None, status="DENIED" if event_outcome("", code) == "DENIED" else "FAILED",
                            observed_at=_iso(self.now()), error_code=code)

    # --- 이벤트 ---------------------------------------------------------------

    def _lookup_region(self, region: str, access_key_id: str, start: _dt.datetime, end: _dt.datetime) -> dict:
        """리전 하나의 LookupEvents 결과와 범위(이벤트 수·바이트·쪽 한도 안)"""
        collected_at = _iso(self.now())
        coverage = {"region": region, "status": "COMPLETE", "event_scope": "MANAGEMENT",
                    "evidence_source": "EVENT_HISTORY", "events_collected": 0,
                    "window_start": _iso(start), "window_end": _iso(end), "collected_at": collected_at}
        events: list[dict] = []
        saved_bytes = 2  # JSON 배열 괄호. 원본 응답과 cursor는 저장하지 않는다
        try:
            client = self.cloudtrail_factory(region)
            token, seen = None, set()
            for _ in range(AWS_USAGE_REGION_MAX_PAGES):
                kwargs = {"LookupAttributes": [{"AttributeKey": "AccessKeyId", "AttributeValue": access_key_id}],
                          "StartTime": start, "EndTime": end, "MaxResults": _PAGE}
                if token:
                    kwargs["NextToken"] = token
                page = client.lookup_events(**kwargs)
                rows = page.get("Events")
                if not isinstance(rows, list) or any(not isinstance(entry, dict) for entry in rows):
                    raise ValueError("CLOUDTRAIL_RESPONSE_MALFORMED")
                remaining = self.events_per_region - len(events)
                for entry in rows[:remaining]:
                    event = event_from_lookup(entry, region)
                    event_bytes = len(json.dumps(event).encode("utf-8")) + 2
                    if saved_bytes + event_bytes > _REGION_BYTES:
                        coverage.update(status="CAPPED", error_code="BYTE_LIMIT_REACHED")
                        break
                    events.append(event)
                    saved_bytes += event_bytes
                    if event["outcome"] == "UNKNOWN" and not event.get("error_code"):
                        coverage.update(status="PARTIAL", error_code="EVENT_DETAILS_UNAVAILABLE")
                if coverage.get("error_code") == "BYTE_LIMIT_REACHED":
                    break
                token = page.get("NextToken")
                if len(rows) > remaining or (token and len(events) >= self.events_per_region):
                    coverage.update(status="CAPPED", error_code="EVENT_LIMIT_REACHED")
                    break
                if not token:
                    break
                if not isinstance(token, str) or len(token) > 4096 or token in seen:
                    raise ValueError("CLOUDTRAIL_PAGINATION_INCOMPLETE")
                seen.add(token)
                # LookupEvents는 계정·리전마다 초당 2회만 허용한다. 동시에 도는 다른 조회는 SDK의 제한된 재시도에 맡긴다
                sleep(AWS_LOOKUP_EVENTS_INTERVAL_SECONDS)
            else:
                coverage.update(status="CAPPED", error_code="PAGE_LIMIT_REACHED")
        except Exception as exc:  # SaaS·클라우드 실패는 안전한 미완료 근거가 된다
            logger.debug("CredentialUsageService._lookup_region: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            coverage["status"] = "FAILED"
            coverage["error_code"] = collection_error_code(exc)
        coverage["events_collected"] = len(events)
        return {"coverage": coverage, "events": events}

    def collect(self, access_key_id: str, principal_arn: str = "") -> dict:
        """
        액세스 키 하나에 대한 대시보드 CredentialUsage 스냅샷

        리전들을 동시에(workers까지) 조회하고 이벤트를 최신순으로 합친다.

        Args:
            access_key_id: 액세스 키 ID
            principal_arn: 키의 주체 ARN (있으면 잠재 접근 자리에 남김)

        Returns:
            dict: collection_status(COMPLETE·PARTIAL·FAILED)·리전 발견·리전별 coverage·events·기간, 잠재 접근과
                CloudTrail Lake는 아직 수집하지 않은 자리
        """

        end = self.now()
        start = end - _dt.timedelta(days=WINDOW_DAYS)
        # 1. 활성 리전 읽기
        regions, discovery, discovery_error = self.regions()
        # 2. 리전마다 LookupEvents를 동시에 읽기
        with ThreadPoolExecutor(max_workers=min(self.workers, max(1, len(regions)))) as pool:
            results = list(pool.map(lambda r: self._lookup_region(r, access_key_id, start, end), regions))
        # 3. 이벤트를 합치고 리전별 coverage로 전체 수집 상태 정하기
        coverage = [r["coverage"] for r in results]
        events = [e for r in results for e in r["events"]]
        events.sort(key=lambda e: e.get("event_time", ""), reverse=True)
        failed = sum(1 for c in coverage if c["status"] == "FAILED")
        capped = sum(1 for c in coverage if c["status"] == "CAPPED")
        complete = sum(1 for c in coverage if c["status"] == "COMPLETE")
        status = "FAILED" if not regions or failed == len(regions) else "PARTIAL" if (
            complete != len(regions) or discovery != "COMPLETE"
        ) else "COMPLETE"
        snapshot = {
            "credential_class": _credential_class(access_key_id),
            "collection_status": status,
            "region_discovery_status": discovery,
            "event_scope": "MANAGEMENT",
            "window_start": _iso(start),
            "window_end": _iso(end),
            "collected_at": _iso(end),
            "regions_discovered": len(regions),
            "regions_complete": complete,
            "regions_failed": failed,
            "regions_capped": capped,
            "events_per_region": self.events_per_region,
            "events": events,
            "coverage": coverage,
            # 시나리오 그래프는 있으면 대시보드가 그리는 파생 보기다. 여기서는 계산하지 않는다(정직한 빈 목록)
            "scenarios": [],
            "cloudtrail_lake": {"configured": False, "status": "NOT_CONFIGURED",
                                "event_scope": "MANAGEMENT_AND_DATA", "evidence_source": "CLOUDTRAIL_LAKE",
                                "events_collected": 0},
            "potential_access": {"collection_status": "NOT_COLLECTED", "evidence_level": "POTENTIAL",
                                 "method": "IAM_SIMULATE_PRINCIPAL_POLICY",
                                 "scope": "CURATED_HIGH_IMPACT_ACTIONS_ON_ALL_RESOURCES",
                                 "limitations": [], "actions": []},
        }
        if discovery_error:
            snapshot["region_discovery_error"] = discovery_error
        if principal_arn:
            snapshot["potential_access"]["principal_arn"] = principal_arn
        return snapshot


def potential_access_view(access) -> dict:
    """
    PotentialAccess 결과를 대시보드의 CredentialPotentialAccess 모양으로 바꿈

    Args:
        access: potential_access_engine의 PotentialAccess

    Returns:
        dict: evidence_level POTENTIAL, 작업별 결정·위험, 이름 있는 리소스 평가, assessment_status
            (MISSING_CONTEXT·SIMULATION_ONLY) 등
    """

    return {
        "collection_status": access.collection_status,
        "evidence_level": "POTENTIAL",
        "method": access.method,
        "scope": access.scope,
        "principal_arn": access.principal_arn,
        **({"evaluated_role_arn": access.evaluated_role_arn} if access.evaluated_role_arn else {}),
        "evaluated_at": _iso(_dt.datetime.now(_dt.UTC)),
        **({"error_code": access.error_code} if access.error_code else {}),
        "limitations": list(access.limitations),
        "effective_access": "NOT_EVALUATED",
        "assessment_version": 3,
        "resource_arns": ["*", *(named.resource for named in access.named_resources)],
        # 주체 자신의 정책이 가리키는 ARN도 모두 시뮬레이션했는지
        "named_resources_complete": access.named_resources_complete,
        "named_resources": [{"resource": named.resource, "actions": list(named.actions), "allowed": list(named.allowed),
                             "explicit_deny": list(named.explicit_deny),
                             "missing_context_values": list(named.missing_context_values),
                             "resource_policy": named.resource_policy,
                             **({"key_policy_blocks": list(named.key_policy_blocks)} if named.key_policy_blocks else {}),
                             **({"conditional": list(named.conditional)} if named.conditional else {})}
                            for named in access.named_resources],
        "request_context": "NOT_SUPPLIED",
        "assessment_status": "MISSING_CONTEXT" if any(a.missing_context_values for a in access.actions)
        else "SIMULATION_ONLY",
        "actions": [{"action": a.action, "service": a.action.split(":", 1)[0], "decision": a.decision,
                     "risk": a.risk, "missing_context_values": list(a.missing_context_values),
                     "resource_scope": a.resource_scope, **({"resources": list(a.resources)} if a.resources else {}),
                     **({"organizations_allowed": a.organizations_allowed}
                        if a.organizations_allowed is not None else {}),
                     **({"permissions_boundary_allowed": a.permissions_boundary_allowed}
                        if a.permissions_boundary_allowed is not None else {})} for a in access.actions],
    }


def empty_usage(access_key_id: str = "") -> dict:
    """
    조회 전(또는 조회가 꺼졌을 때) 내보내는 스냅샷

    Args:
        access_key_id: 액세스 키 ID (자격증명 분류에만 씀)

    Returns:
        dict: collection_status NOT_COLLECTED인 빈 스냅샷
    """

    return {
        "credential_class": _credential_class(access_key_id),
        "collection_status": "NOT_COLLECTED",
        "event_scope": "MANAGEMENT",
        "regions_discovered": 0, "regions_complete": 0, "regions_failed": 0, "regions_capped": 0,
        "events": [], "coverage": [], "scenarios": [],
        "cloudtrail_lake": {"configured": False, "status": "NOT_CONFIGURED", "event_scope": "MANAGEMENT_AND_DATA",
                            "evidence_source": "CLOUDTRAIL_LAKE", "events_collected": 0},
        "potential_access": {"collection_status": "NOT_COLLECTED", "evidence_level": "POTENTIAL",
                             "method": "IAM_SIMULATE_PRINCIPAL_POLICY",
                             "scope": "CURATED_HIGH_IMPACT_ACTIONS_ON_ALL_RESOURCES", "limitations": [], "actions": []},
    }


# --- 관측한 호출이 속하는 기법 -----------------------------------------------
#
# CloudTrail 이벤트 이름으로 찾는 AWS API 호출의 ATT&CK 기법. 호출이 어느 기법에 *속하는지*만 말하며 공격이
# 있었다고 말하지 않는다. 운영자도 액세스 키를 만들고 비밀을 읽고 버킷을 나열하므로 둘을 구별할 수 없다. 표 밖의
# 호출은 분류하지 않으며, 일반 트래픽 대부분이 그렇다.
#
# https://attack.mitre.org/matrices/enterprise/cloud/iaas/
# 한계: 이벤트 이름만 본다. 운영자의 CreateAccessKey와 공격자의 것을 가르려면 요청 파라미터와 호출자의 평소
# 패턴이 필요하다. 개수만으로 조사를 시작하기 부족해지면 그때 더한다
_BY_EVENT = {name: technique for technique, (_label, names) in TECHNIQUES.items() for name in names}


def classify_call(event_name) -> str:
    """
    AWS API 호출이 속하는 ATT&CK 기법 ID

    Args:
        event_name: CloudTrail 이벤트 이름

    Returns:
        str: 기법 ID, 분류하지 않는 호출이면 ``""``

    Examples:
        'GetSecretValue' -> 'T1555.006'
        'PutObject' -> ''
    """

    return _BY_EVENT.get(str(event_name or ""), "")


def classify_events(snapshot: dict) -> dict:
    """
    관측한 호출마다 기법을 붙이고 기법별로 셈

    수집할 때가 아니라 스냅샷을 읽을 때 적용하므로, 이 표가 생기기 전에 저장한 스냅샷도 같은 방식으로 분류되며
    저장된 근거를 다시 쓰지 않는다.

    Args:
        snapshot: 사용 스냅샷

    Returns:
        dict: 이벤트마다 technique_id를 붙이고 techniques(revision·observed·classified_events·total_events)를 더한
            스냅샷, 요약(summary)이 있는 쪽 보기면 finish_view로 다시 계산한 보기, events가 목록이 아니면 그대로
    """

    events = snapshot.get("events")
    if not isinstance(events, list):
        return snapshot
    labelled, counts = [], {}
    for event in events:
        if not isinstance(event, dict):
            labelled.append(event)
            continue
        technique = classify_call(event.get("event_name"))
        labelled.append({**event, "technique_id": technique} if technique else event)
        if technique:
            counts[technique] = counts.get(technique, 0) + 1
    if "summary" in snapshot:
        from cremore.engine.aws.investigation.usage_summary_engine import finish_view

        return {**finish_view({**snapshot}), "collection_status": snapshot["collection_status"], "events": labelled}
    observed = [{"technique_id": technique, "technique_name": TECHNIQUES[technique][0], "events": count}
                for technique, count in sorted(counts.items(), key=lambda item: (-item[1], item[0]))]
    return {**snapshot, "events": labelled,
            "techniques": {"revision": TECHNIQUE_REVISION, "observed": observed,
                           "classified_events": sum(counts.values()), "total_events": len(events)}}
