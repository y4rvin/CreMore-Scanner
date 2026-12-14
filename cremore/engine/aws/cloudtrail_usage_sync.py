"""
CloudTrail에서 예산 안으로 읽는 신원 관측(완전한 STS 발급 대장이 아니다)

1. 기간(window_days)과 세션 토큰 지문 키를 확인한다
2. 리전마다(S3 로그는 한 번) 이벤트를 읽고, 이벤트마다 허용 목록의 사실만 관측으로 만든다(event_observations)
    2-1. S3 로그: CloudTrail 배치 구조를 따라 이 계정·리전·기간의 파일만 나열하고 내려받는다
    2-2. Event History: 리전마다 LookupEvents를 쪽 단위로 읽는다(쪽 사이에 쉰다)
3. 리전(또는 S3 로그)마다 수집 결과를 OPERATION 관측으로 남긴다

관측에는 토큰 바이트가 들어가지 않으며, 세션 토큰은 켰을 때 keyed 지문만 남긴다. SDK 문구·이벤트 본문·토큰
필드는 로그에 남기지 않고 고정 사유 코드만 밖으로 낸다.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import logging
import re
from datetime import UTC, datetime, timedelta
from time import monotonic, sleep

from cremore.config import (
    AWS_CLOUDTRAIL_LOCAL_CHECKPOINT_INTERVAL_SECONDS,
    AWS_CLOUDTRAIL_PROGRESS_INTERVAL_SECONDS,
    AWS_CLOUDTRAIL_READ_CHUNK_BYTES,
    AWS_LOOKUP_EVENTS_INTERVAL_SECONDS,
    AWS_S3_LIST_PAGE_SIZE,
    AWS_USAGE_PAGE_SIZE,
)
from cremore.engine.aws.investigation.key_usage_engine import event_outcome
from cremore.engine.coverage.collection_budget_engine import Collection, CollectionLimitError
from cremore.engine.coverage.coverage_model import (
    AWSSession,
    CollectionOperation,
    Observation,
    digest,
)
from cremore.engine.detection.fingerprint_engine import fingerprint
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

_KEY = re.compile(r"(?:AKIA|ASIA)[A-Z0-9]{16}")
_ARN = re.compile(r"arn:(aws|aws-us-gov|aws-cn|aws-eusc):(iam|sts)::([0-9]{12}):[A-Za-z0-9/+=,.@_-]+")
ISSUANCE_EVENTS = frozenset({"AssumeRole", "AssumeRoleWithSAML", "AssumeRoleWithWebIdentity", "GetSessionToken", "GetFederationToken", "AssumeRoot"})
_MONTHS = {name: index + 1 for index, name in enumerate(["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"])}
# CloudTrail 전달 배치 구조(User Guide, "Finding your CloudTrail log files"):
#   <trail prefix>/AWSLogs/[<organization id>/]<account id>/<event type>/<region>/<YYYY>/<MM>/<DD>/<file>
# YYYY/MM/DD는 파일이 게시된 날이다. 관리·데이터 이벤트는 "CloudTrail", 네트워크 활동 이벤트는
# "CloudTrail-NetworkActivity" 아래에 있다. digest·Insights·aggregated 파일은 호출별 신원이 없어 읽지 않는다
_EVENT_DIRECTORIES = ("CloudTrail", "CloudTrail-NetworkActivity")
_OTHER_EVENT_DIRECTORIES = ("CloudTrail-Digest", "CloudTrail-Insight", "CloudTrail-Aggregated")
_ORGANIZATION_DIRECTORY = re.compile(r"o-[a-z0-9]{10,32}")
_ACCOUNT_DIRECTORY = re.compile(r"[0-9]{12}")
_REGION_DIRECTORY = re.compile(r"[a-z]{2,4}(?:-[a-z]+)+-[0-9]+")


class _CallbackFailure(Exception):
    """임대·승인·진척 콜백의 실패를 SaaS·클라우드 실패의 대체 처리와 구분한다."""


def _mapping(value):
    return value if isinstance(value, dict) else {}


def _arn(value):
    return value if isinstance(value, str) and _ARN.fullmatch(value) else ""


def _account(arn):
    match = _ARN.fullmatch(arn)
    return match[3] if match else ""


def _history_pages(out, client, *, sleep_fn, **kwargs):
    """Event History 쪽 읽기: 요청 시작 간격의 남은 시간만 쉬고 lease·승인·범위를 다시 확인"""
    last_request_at = None

    def checked(**params):
        nonlocal last_request_at
        if params.get("NextToken"):
            if last_request_at is not None:
                remaining = AWS_LOOKUP_EVENTS_INTERVAL_SECONDS - (monotonic() - last_request_at)
                if remaining > 0:
                    sleep_fn(remaining)
            out.checkpoint()
        last_request_at = monotonic()
        response = client.lookup_events(**params)
        if (not isinstance(response, dict) or not isinstance(response.get("Events"), list)
                or (response.get("NextToken") is not None and not isinstance(response["NextToken"], str))):
            raise ValueError("INVALID_EVENT_HISTORY_PAGE")
        if _mapping(response.get("ResponseMetadata")).get("RetryAttempts"):
            # SDK 내부 재시도의 시작 시각은 모르므로 재시도한 응답 뒤에는 전체 간격을 지킨다.
            last_request_at = monotonic()
        return response
    return out.pages(checked, "Events", token_in="NextToken", token_out="NextToken", **kwargs)


def _time(value, *, legacy=False):
    """
    CloudTrail 시각 문자열을 UTC ISO 문자열로 바꿈

    legacy면 STS 응답의 'Jan 2, 2026, 3:04:05 PM' 표기도 읽는다.
    """
    if not value:
        return ""
    if not isinstance(value, str) or len(value) > 64:
        raise ValueError("INVALID_EVENT_TIME")
    try:
        stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))  # noqa: FURB162
    except ValueError:
        # 문서에 나온 STS CloudTrail 응답은 eventTime과 달리 이 UTC 표기를 쓴다.
        # 영어 월 이름은 프로세스 locale과 상관없이 직접 읽는다
        logger.debug("_time: operation could not complete", exc_info=True, extra=STACK_ONLY)
        match = re.fullmatch(r"([A-Z][a-z]{2}) ([0-9]{1,2}), ([0-9]{4}), ([0-9]{1,2}):([0-9]{2}):([0-9]{2}) (AM|PM)", value) if legacy else None
        if not match or match[1] not in _MONTHS or not 1 <= int(match[4]) <= 12:
            raise ValueError("INVALID_EVENT_TIME") from None
        hour = int(match[4]) % 12 + (12 if match[7] == "PM" else 0)
        stamp = datetime(int(match[3]), _MONTHS[match[1]], int(match[2]), hour, int(match[5]), int(match[6]), tzinfo=UTC)
    if stamp.tzinfo is None:
        raise ValueError("EVENT_TIMEZONE_REQUIRED")
    return stamp.astimezone(UTC).isoformat()


def event_observations(record, spec, *, event_id, region, source, start, end, fingerprint_key=None, reasons=None):
    """
    CloudTrail 이벤트 하나에서 허용 목록의 사실만 꺼낸 관측

    돌려주는 객체에는 토큰 바이트가 들어가지 않는다.

    Args:
        record: CloudTrail 이벤트 레코드
        spec: 수집 명세 (account_id·regions·cloudtrail_event_name·cloudtrail_session_token_fingerprints)
        event_id: 레코드에 eventID가 없을 때 쓸 이벤트 ID
        region: 레코드에 awsRegion이 없을 때 쓸 리전
        source: 근거 원본 ('EVENT_HISTORY' 또는 'TRAIL_S3')
        start: 기간 시작 (UTC)
        end: 기간 끝 (UTC)
        reasons: STS 발급 응답에서 확인할 수 없었던 항목을 누적할 집합
        fingerprint_key: 세션 토큰 지문 키 (없으면 지문을 만들지 않음)

    Returns:
        list[Observation]: KEY_CREATED(새로 만든 액세스 키)·USAGE(호출에 쓴 키)·SESSION_ISSUED(발급된 STS 세션)
            관측, 다른 계정·리전·기간·이벤트 이름이면 빈 목록

    Raises:
        TypeError: 레코드가 dict가 아닐 때
        ValueError: 계정·시각·분류·세션 만료 값이 잘못됐을 때
    """
    if not isinstance(record, dict):
        raise TypeError("EVENT_METADATA_MALFORMED")
    recipient = record.get("recipientAccountId")
    if not isinstance(recipient, str) or not re.fullmatch(r"[0-9]{12}", recipient):
        raise ValueError("EVENT_ACCOUNT_REQUIRED")
    if recipient != spec.account_id:
        return []
    event_region = record.get("awsRegion", region)
    if event_region not in spec.regions:
        return []
    stamp = _time(record.get("eventTime"))
    if not stamp:
        raise ValueError("EVENT_TIME_REQUIRED")
    if not start <= datetime.fromisoformat(stamp) <= end:
        return []
    identity = _mapping(record.get("userIdentity"))
    context = _mapping(identity.get("sessionContext"))
    issuer = _mapping(context.get("sessionIssuer"))
    attributes = _mapping(context.get("attributes"))
    event_name = record.get("eventName") or "UnknownEvent"
    if spec.cloudtrail_event_name and event_name != spec.cloudtrail_event_name:
        return []
    event_source = record.get("eventSource") or ""
    event_id = record.get("eventID") or event_id
    caller_arn = _arn(identity.get("arn"))
    caller_key = identity.get("accessKeyId")
    caller_key = caller_key if isinstance(caller_key, str) and _KEY.fullmatch(caller_key) else ""
    category = record.get("eventCategory", "Management" if source == "EVENT_HISTORY" else "Unknown")
    if category not in ("Management", "Data", "NetworkActivity", "Unknown"):
        raise ValueError("INVALID_EVENT_CATEGORY")
    common = {"recipient_account_id": spec.account_id, "event_id": event_id,
              "event_name": event_name, "event_source": event_source,
              "event_category": category, "evidence_source": source,
              "outcome": event_outcome(record.get("eventName"), record.get("errorCode"))}
    location = {"reference": ("event-history/" if source == "EVENT_HISTORY" else "trail-s3/") + str(event_id),
                "account_id": spec.account_id, "region": event_region, "credential_type": "AWS_ACCESS_KEY"}
    result = []
    if event_source == "iam.amazonaws.com" and event_name == "CreateAccessKey" and not record.get("errorCode"):
        # 만든 키는 userIdentity.accessKeyId(호출자의 키)가 아니라 응답에 있다
        key = _mapping(_mapping(record.get("responseElements")).get("accessKey"))
        created_key = key.get("accessKeyId")
        if isinstance(created_key, str) and re.fullmatch(r"AKIA[A-Z0-9]{16}", created_key) and caller_arn:
            session = AWSSession(**common, caller_arn=caller_arn, issued_at=stamp)
            result.append(Observation(**location, evidence="KEY_CREATED", identifier=created_key,
                                      state="OBSERVED", created_at=stamp, session=session))
    if caller_key:
        session_arn = caller_arn if ":sts::" in caller_arn else ""
        issuer_arn = _arn(issuer.get("arn")) or (caller_arn if ":iam::" in caller_arn else "")
        session = AWSSession(**common, issuer_account_id=_account(session_arn or issuer_arn),
            issuer_arn=issuer_arn, session_arn=session_arn, caller_arn=caller_arn,
            source_identity=context.get("sourceIdentity") or "",
            session_name=session_arn.rsplit("/", 1)[-1] if session_arn else "",
            issued_at=_time(attributes.get("creationDate")), first_used_at=stamp, last_used_at=stamp)
        result.append(Observation(**location, evidence="USAGE", identifier=caller_key,
                                  principal_arn=caller_arn, state="OBSERVED", last_used_at=stamp, session=session))
    if event_source == "sts.amazonaws.com" and event_name in ISSUANCE_EVENTS and not record.get("errorCode"):
        response = _mapping(record.get("responseElements"))
        credentials = _mapping(response.get("credentials"))
        issued_key = credentials.get("accessKeyId")
        if not isinstance(issued_key, str) or not re.fullmatch(r"ASIA[A-Z0-9]{16}", issued_key):
            if reasons is not None:
                reasons.add("STS_ISSUANCE_METADATA_NOT_RETURNED")
            return result  # 응답 근거가 없으면 발급된 키로 정하지 않는다
        request = _mapping(record.get("requestParameters"))
        principal = _mapping(response.get("assumedRoleUser")) or _mapping(response.get("federatedUser"))
        session_arn = _arn(principal.get("arn"))
        issuer_arn = _arn(request.get("roleArn"))
        if event_name in ("GetSessionToken", "GetFederationToken"):
            issuer_arn = caller_arn
        session = AWSSession(**common, issuer_account_id=_account(session_arn or issuer_arn),
            issuer_arn=issuer_arn, session_arn=session_arn, caller_arn=caller_arn, caller_access_key_id=caller_key,
            source_identity=response.get("sourceIdentity") or request.get("sourceIdentity") or "",
            session_name=request.get("roleSessionName") or (session_arn.rsplit("/", 1)[-1] if session_arn else ""),
            issued_at=stamp, expires_at=_time(credentials.get("expiration"), legacy=True))
        if session.expires_at and datetime.fromisoformat(session.expires_at) < datetime.fromisoformat(stamp):
            raise ValueError("INVALID_SESSION_EXPIRATION")
        component = {}
        if spec.cloudtrail_session_token_fingerprints and fingerprint_key:
            token = credentials.get("sessionToken")
            if (isinstance(token, str) and re.fullmatch(r"[A-Za-z0-9/+=]{16,4096}", token)
                    and token not in ("HIDDEN_DUE_TO_SECURITY_REASONS", "REDACTED")):
                component = {"session_token_fingerprint": fingerprint(b"AWS_SESSION_TOKEN\x00" + token.encode("ascii"), key=fingerprint_key),
                             "session_token_key_id": hashlib.sha256(fingerprint_key).hexdigest()}
        if reasons is not None and spec.cloudtrail_session_token_fingerprints and not component:
            reasons.add("STS_SESSION_TOKEN_NOT_RETURNED")
        result.append(Observation(**location, evidence="SESSION_ISSUED", identifier=issued_key,
            principal_arn=session_arn or issuer_arn, state="OBSERVED", created_at=stamp, session=session, **component))
    return result


def _read_body(body, limit, checkpoint):
    """로그 본문을 limit 바이트까지만 읽고(넘으면 LOG_SIZE_LIMIT) 어떤 경우에도 닫음"""
    chunks, size = [], 0
    try:
        while size <= limit:
            checkpoint()
            chunk = body.read(min(AWS_CLOUDTRAIL_READ_CHUNK_BYTES, limit + 1 - size))
            if not chunk:
                break
            if not isinstance(chunk, bytes):
                raise TypeError("INVALID_LOG_BODY")
            chunks.append(chunk)
            size += len(chunk)
        if size > limit:
            raise ValueError("LOG_SIZE_LIMIT")
        return b"".join(chunks)
    finally:
        body.close()


def _directories(out, client, prefix):
    """한 단계의 배치 근거: 하위 디렉터리 이름 목록과, 하위 디렉터리 밖에 로그 파일이 있는지"""
    names, loose_logs = [], False

    def listed(**kwargs):
        nonlocal loose_logs
        response = client.list_objects_v2(**kwargs)
        loose_logs |= any(isinstance(item, dict) and isinstance(item.get("Key"), str)
                          and item["Key"].endswith((".json", ".json.gz"))
                          for item in response.get("Contents", []))
        return response

    for entry in out.pages(listed, "CommonPrefixes", token_in="ContinuationToken",
                           token_out="NextContinuationToken", Bucket=out.spec.trail_bucket, Prefix=prefix,
                           Delimiter="/", MaxKeys=AWS_S3_LIST_PAGE_SIZE):
        value = entry.get("Prefix") if isinstance(entry, dict) else None
        name = value[len(prefix):-1] if isinstance(value, str) and value.startswith(prefix) and value.endswith("/") else ""
        if name and "/" not in name:
            names.append(name)
    return names, loose_logs


def _log_listings(out, client, prefix, start):
    """
    설정한 디렉터리 아래에서 이 계정의 기간 내 로그가 있는 위치

    레코드는 이 계정·리전·기간 것만 남기므로(event_observations) 배치 구조를 따라가 그 파일만 나열하고 내려받는다.
    조직 전체 prefix라도 계정마다 모든 계정의 이력을 읽지 않고, 실행마다 기간 이전 이력을 다시 읽지 않는다.
    (prefix, StartAfter) 목록을 돌려주며, CloudTrail이 배치한 디렉터리가 아니면(AWSLogs 아래에 그 구조가 없으면)
    None을 돌려주고 그 디렉터리를 통째로 읽는다.
    """
    account, regions = out.spec.account_id, set(out.spec.regions)
    parts = [part for part in prefix.split("/") if part]
    at = parts.index("AWSLogs") if "AWSLogs" in parts else len(parts)
    base, rest = "/".join([*parts[:at], "AWSLogs"]) + "/", parts[at + 1:]
    if at == len(parts):
        children, loose_logs = _directories(out, client, prefix)
        if loose_logs or children != ["AWSLogs"]:
            return None  # 넓은 prefix에는 가져오거나 재배치한 로그도 있을 수 있다
    organization = rest.pop(0) if rest and _ORGANIZATION_DIRECTORY.fullmatch(rest[0]) else None
    named = rest.pop(0) if rest else None
    kind = rest.pop(0) if rest else None
    region = rest.pop(0) if rest else None
    if (named is not None and not _ACCOUNT_DIRECTORY.fullmatch(named)
            or kind is not None and kind not in _EVENT_DIRECTORIES + _OTHER_EVENT_DIRECTORIES
            or region is not None and not _REGION_DIRECTORY.fullmatch(region)):
        return None  # AWSLogs 아래지만 CloudTrail 배치 구조가 아니다: 설정대로 통째로 읽는다
    if named not in (None, account) or kind in _OTHER_EVENT_DIRECTORIES or region not in (None, *regions):
        return []  # 다른 계정·이벤트 종류·리전의 파일: 남길 레코드가 없다
    if organization is not None or named is not None:
        roots = [base + (organization + "/" if organization else "")]
    else:
        # 조직 trail은 AWSLogs 아래에 조직 ID를 더하고, 단일 계정 trail은 더하지 않는다
        children, loose_logs = _directories(out, client, base)
        if loose_logs or not children or not all(
                _ACCOUNT_DIRECTORY.fullmatch(child) or _ORGANIZATION_DIRECTORY.fullmatch(child) for child in children):
            return None
        roots = ([base] if account in children else []) + [
            base + child + "/" for child in children if _ORGANIZATION_DIRECTORY.fullmatch(child)]
    # 경로 날짜는 게시일이라 파일 속 이벤트보다 이르지 않다. 하루 앞당겨 그 날짜의 시간대 차이도 덮는다
    first = (start - timedelta(days=1)).strftime("%Y/%m/%d/")
    listings = []
    for root in roots:
        if named is None:
            children, loose_logs = _directories(out, client, root)
            # 공용 AWSLogs 루트에는 조직 루트도 있을 수 있다
            if loose_logs or any(not (_ACCOUNT_DIRECTORY.fullmatch(child)
                    or root == base and _ORGANIZATION_DIRECTORY.fullmatch(child)) for child in children):
                return None
        home = root + account + "/"
        event_types, loose_logs = ([kind], False) if kind else _directories(out, client, home)
        if loose_logs or any(name not in _EVENT_DIRECTORIES + _OTHER_EVENT_DIRECTORIES for name in event_types):
            return None
        for event_type in [name for name in event_types if name in _EVENT_DIRECTORIES]:
            directory = home + event_type + "/"
            listed_regions, loose_logs = ([region], False) if region else _directories(out, client, directory)
            if loose_logs or any(not _REGION_DIRECTORY.fullmatch(name) for name in listed_regions):
                return None
            for listed_region in [name for name in listed_regions if name in regions]:
                listed = directory + listed_region + "/"
                # 이미 날짜까지 정한 prefix는 그대로 두고 통째로 읽는다
                listings.append((listed + "/".join(rest) + "/", None) if rest else (listed, listed + first))
    return listings


def _s3_events(out, client, start):
    """설정한 trail prefix마다 나열 위치를 정해 로그 파일의 레코드를 차례로 내줌"""
    seen = set()
    for prefix in out.spec.trail_prefixes:
        # 이름이 비슷한 옆 경로가 아니라 설정한 디렉터리만 맞춘다
        prefix = prefix.rstrip("/") + "/"
        listings = _log_listings(out, client, prefix, start)
        for listing, after in [(prefix, None)] if listings is None else listings:
            yield from _listed_events(out, client, listing, after, seen)


def _listed_events(out, client, prefix, after, seen):
    """prefix 하나 아래에 나열된 로그의 레코드(after가 있으면 그 키 다음부터, 객체 수 한도 안에서)"""
    for obj in out.pages(client.list_objects_v2, "Contents", token_in="ContinuationToken",
                         token_out="NextContinuationToken", Bucket=out.spec.trail_bucket, Prefix=prefix, MaxKeys=AWS_S3_LIST_PAGE_SIZE,
                         **({"StartAfter": after} if after else {})):
        if not isinstance(obj, dict) or not isinstance(obj.get("Key"), str):
            out.reasons.add("CLOUDTRAIL_LOG_LIST_MALFORMED")
            continue
        key = obj["Key"]
        if not key.startswith(prefix) or any(part in (".", "..") for part in key.split("/")) or "\\" in key:
            out.reasons.add("CLOUDTRAIL_LOG_OUTSIDE_SCOPE")
            continue
        if not key.endswith((".json.gz", ".json")) or "/CloudTrail-Digest/" in key or key in seen:
            continue
        if len(seen) >= out.spec.max_records:
            raise CollectionLimitError("LOG_OBJECT_LIMIT")
        seen.add(key)
        try:
            if type(obj.get("Size")) is not int or obj["Size"] < 0 or obj["Size"] > out.spec.max_value_bytes:
                raise ValueError("LOG_SIZE_LIMIT")
            response = out.call(client.get_object, Bucket=out.spec.trail_bucket, Key=key)
            body = response.get("Body")
            if body is None:
                raise ValueError("LOG_BODY_MISSING")
            raw = _read_body(body, out.spec.max_value_bytes, out.checkpoint)
            if key.endswith(".gz"):
                with gzip.GzipFile(fileobj=io.BytesIO(raw)) as archive:
                    raw = archive.read(out.spec.max_value_bytes + 1)
                if len(raw) > out.spec.max_value_bytes:
                    raise ValueError("LOG_SIZE_LIMIT")
            records = _mapping(json.loads(raw)).get("Records")
            if not isinstance(records, list):
                raise TypeError("LOG_RECORDS_MISSING")
            # 네트워크 청크는 매번 검사하고, 읽은 이벤트는 소비자의 시간 간격 검사로 보호한다.
            yield from records
        except (CollectionLimitError, _CallbackFailure):
            raise
        except Exception as exc:  # SDK 문구·이벤트 본문·토큰 필드는 절대 드러내지 않는다
            # Body.close의 실패가 앞선 제어 콜백 오류를 덮어도 그 오류부터 다시 올린다.
            out.checkpoint()
            logger.debug("_listed_events: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            out.reasons.add("CLOUDTRAIL_LOG_READ_FAILED")


def collect_usage(spec, client_factory, *, checkpoint=None, now=None, s3_client=None, sleep_fn=sleep,
                  fingerprint_key=None, progress=None):
    """
    CloudTrail에서 계정의 액세스 키 사용·생성과 STS 세션 발급 관측을 모음

    Args:
        spec: 수집 명세 (cloudtrail_source 'event_history'|'s3', regions, window_days, max_records,
            max_value_bytes, trail_bucket·trail_prefixes 등)
        client_factory: 리전 -> CloudTrail client (Event History용)
        checkpoint: SaaS·클라우드 요청 전후에 lease·승인·범위를 확인하는 함수
        now: 기간의 끝 (없으면 지금)
        s3_client: trail 로그를 읽을 S3 client (S3 원본이면 필수)
        sleep_fn: Event History 쪽 사이 대기 함수
        fingerprint_key: 세션 토큰 지문 키 (32바이트 미만이면 지문 없이 FINGERPRINT_KEY_REQUIRED 사유를 남김)
        progress: 원문·신원 없이 리전·단계·카운터만 받는 선택 콜백. 실패하면 수집을 중단한다

    Returns:
        Collection: 관측, 리전(또는 S3 로그)별 OPERATION 보고, 부분 수집 사유
    """
    failure = None

    def guarded(callback, *args):
        """
        첫 제어 오류를 보존해 SaaS·클라우드 대체 처리나 스트림 정리 오류로 바뀌지 않게 한다.

        Args:
            callback: 임대·승인 검사 또는 진척 저장 콜백, 없으면 실행하지 않음
            *args: 콜백에 그대로 전달할 인자

        Returns:
            None: 콜백의 반환값은 사용하지 않음

        Raises:
            _CallbackFailure: 앞선 제어 오류가 있거나 콜백 실행이 실패했을 때
        """
        nonlocal failure
        if failure is not None:
            raise _CallbackFailure from None
        if callback is not None:
            try:
                callback(*args)
            except Exception as exc:
                failure = exc
                raise _CallbackFailure from exc

    try:
        return _collect_usage(spec, client_factory, checkpoint=lambda: guarded(checkpoint), now=now,
            s3_client=s3_client, sleep_fn=sleep_fn, fingerprint_key=fingerprint_key,
            progress=(lambda payload: guarded(progress, payload)) if progress is not None else None)
    except Exception:
        if failure is not None:
            raise failure from None
        raise


def _collect_usage(spec, client_factory, *, checkpoint, now, s3_client, sleep_fn, fingerprint_key, progress):
    """
    제어 콜백 오류를 구분한 상태에서 요청 경계·메모리 처리·진척 주기를 관리한다.

    Args:
        spec: 계정·리전·기간·수집 한도를 정한 CloudTrail 수집 명세
        client_factory: 리전별 Event History 클라이언트를 만드는 함수
        checkpoint: 실패를 _CallbackFailure로 구분하는 임대·승인 검사 콜백
        now: 수집 기간의 끝, 없으면 현재 UTC 시각
        s3_client: S3 로그 원본에 접근하는 클라이언트
        sleep_fn: Event History 페이지 사이에 기다리는 함수
        fingerprint_key: 반환된 세션 토큰의 지문 키, 없거나 짧으면 지문을 만들지 않음
        progress: 정해진 진척 필드만 받는 콜백, 없으면 진척을 내보내지 않음

    Returns:
        Collection: 수집 관측, 리전별 작업 보고와 부분 수집 사유

    Raises:
        _CallbackFailure: 임대·승인 검사 또는 진척 콜백이 실패했을 때
    """
    # 1. 기간과 지문 키
    end = now or datetime.now(UTC)
    start = end - timedelta(days=spec.window_days)
    seen, reports = {}, []
    events_read = 0
    scopes = spec.regions if spec.cloudtrail_source == "event_history" else [""]
    current_region, regions_completed = "", 0
    last_checkpoint = last_progress = None

    def emit_progress(*, force=False):
        """
        전체 이벤트 수를 추정하지 않고 현재까지 읽은 카운터만 내보낸다.

        Args:
            force: 리전 전환처럼 설정 간격과 무관하게 즉시 보고해야 하는지 여부

        Returns:
            None: 콜백이 있고 보고 시점이 되었을 때만 진척을 전달함
        """
        nonlocal last_progress
        tick = monotonic()
        if progress is not None and (force or last_progress is None
                or tick - last_progress >= AWS_CLOUDTRAIL_PROGRESS_INTERVAL_SECONDS):
            progress({"provider": "aws_cloudtrail", "phase": "COLLECTING", "region": current_region,
                "regions_completed": regions_completed, "regions_total": len(spec.regions),
                "events_read": events_read, "observations": len(out.items), "requests": out.requests,
                "updated_at": datetime.now(UTC).isoformat()})
            last_progress = tick

    def checked():
        """
        요청 전후·대기 후·스트림 청크 경계에서는 간격과 무관하게 항상 검사한다.

        Args:
            없음: 현재 수집의 검사·진척 콜백을 사용함

        Returns:
            None: 검사가 성공하면 마지막 검사 시각과 필요한 진척을 갱신함
        """
        nonlocal last_checkpoint
        checkpoint()
        last_checkpoint = monotonic()
        emit_progress()

    out = Collection(spec, checkpoint=checked)
    if spec.cloudtrail_session_token_fingerprints and (not fingerprint_key or len(fingerprint_key) < 32):
        out.reasons.add("FINGERPRINT_KEY_REQUIRED")
        fingerprint_key = None

    def charge_event():
        nonlocal events_read
        # 이미 읽은 페이지의 순수 메모리 처리만 제한한다. 요청 경계 검사는 checked가 계속 맡는다.
        if last_checkpoint is None or monotonic() - last_checkpoint >= AWS_CLOUDTRAIL_LOCAL_CHECKPOINT_INTERVAL_SECONDS:
            out.checkpoint()
        if events_read >= spec.max_records:
            raise CollectionLimitError("EVENT_SCAN_LIMIT")
        events_read += 1

    def observe(record, event_id="", region=""):
        """이벤트 하나를 관측으로 바꿔 중복·충돌을 가림 (해석 실패는 사유 코드로만 남김)"""
        try:
            observations = event_observations(record, spec, event_id=event_id, region=region,
                source="EVENT_HISTORY" if spec.cloudtrail_source == "event_history" else "TRAIL_S3",
                start=start, end=end, fingerprint_key=fingerprint_key, reasons=out.reasons)
            for item in observations:
                key = (item.region, item.session.event_id, item.evidence, item.identifier)
                signature = digest(item.model_dump())
                if key in seen:
                    if seen[key] != signature:
                        out.reasons.add("CLOUDTRAIL_EVENT_CONFLICT")
                    continue
                out.add(item)
                seen[key] = signature
        except CollectionLimitError:
            raise
        except Exception as exc:  # 이벤트 해석 경계 밖으로는 고정 사유 코드만 나간다
            logger.debug("collect_usage.observe: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            out.reasons.add("EVENT_METADATA_MALFORMED")

    # 2. 리전마다(S3 로그는 한 번) 이벤트 읽기
    for region in scopes:
        current_region = region
        emit_progress(force=True)
        before_requests, before_items = out.requests, len(out.items)
        before_reasons = set(out.reasons)
        out.reasons.clear()
        error = None
        limited = False
        try:
            if spec.cloudtrail_source == "s3":
                # 2-1. trail의 S3 로그
                if s3_client is None:
                    raise ValueError("CLOUDTRAIL_LOG_CLIENT_REQUIRED")
                for record in _s3_events(out, s3_client, start):
                    charge_event()
                    observe(record)
            else:
                # 2-2. 리전의 Event History
                client = client_factory(region)
                selection = ({"LookupAttributes": [{"AttributeKey": "EventName", "AttributeValue": spec.cloudtrail_event_name}]}
                             if spec.cloudtrail_event_name else {})
                for event in _history_pages(out, client, sleep_fn=sleep_fn, StartTime=start, EndTime=end, MaxResults=AWS_USAGE_PAGE_SIZE, **selection):
                    charge_event()
                    if not isinstance(event, dict):
                        out.reasons.add("EVENT_METADATA_MALFORMED")
                        continue
                    raw = event.get("CloudTrailEvent", "")
                    if not isinstance(raw, str) or len(raw.encode()) > spec.max_value_bytes:
                        out.reasons.add("EVENT_SIZE_LIMIT")
                        continue
                    try:
                        record = json.loads(raw)
                    except (ValueError, RecursionError):
                        logger.debug("collect_usage: operation could not complete", exc_info=True, extra=STACK_ONLY)
                        out.reasons.add("EVENT_METADATA_MALFORMED")
                        continue
                    observe(record, event.get("EventId", ""), region)
        except _CallbackFailure:
            raise
        except CollectionLimitError as exc:
            logger.debug("collect_usage: operation could not complete", exc_info=True, extra=STACK_ONLY)
            error = str(exc)
            limited = True
            out.reasons.add(error)
        except Exception as exc:  # SDK 실패로 자격증명이나 원본 로그가 새어 나가면 안 된다
            logger.debug("collect_usage: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            from cremore.utils.failure import error_code

            denied = error_code(exc) in {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation"}
            error = ("EVENT_HISTORY_COLLECTION_DENIED" if denied else "EVENT_HISTORY_COLLECTION_FAILED") if region else "CLOUDTRAIL_LOG_COLLECTION_FAILED"
            out.reasons.add(error)
        # 3. 이 리전(또는 S3 로그)의 OPERATION 보고
        reasons = set(out.reasons)
        out.reasons.update(before_reasons)
        count = len(out.items) - before_items
        status = "PARTIAL" if count else "FAILED"
        reports.append(Observation(reference="region/" + region if region else "account/" + spec.account_id,
            account_id=spec.account_id, region=region, evidence="OPERATION",
            operation=CollectionOperation(name="LOOKUP_EVENTS" if region else "READ_TRAIL_LOGS",
                status=status if error or reasons else "COMPLETE", requests=out.requests - before_requests,
                records=count, reason=error or next(iter(sorted(reasons)), None))))
        if error is None:
            # S3 한 번의 탐색은 선택한 리전 전체를 훑는다. 범위 탐색이 끝났을 때만 완료로 센다.
            regions_completed += len(spec.regions) if spec.cloudtrail_source == "s3" else 1
        emit_progress(force=True)
        if limited:
            break
    for report in reports:
        try:
            out.add(report)
        except CollectionLimitError:
            logger.debug("collect_usage: operation could not complete", exc_info=True, extra=STACK_ONLY)
            out.reasons.add("OPERATION_REPORT_LIMIT")
            break
    # 마지막 페이지에는 다음 요청이 없으므로, 결과를 호출자에게 넘기기 전에도 반드시 검사한다.
    out.checkpoint()
    emit_progress(force=True)
    return out
