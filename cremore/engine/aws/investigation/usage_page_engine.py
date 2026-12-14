"""
작업자가 여러 번에 걸쳐 영구히 읽는 CloudTrail 쪽과 그 집계 근거(예산 안)

1. 스냅샷 시작(start_snapshot): 리전마다 PENDING 범위와 빈 요약
2. 쪽 하나 읽기(read_page): 키로 거른 LookupEvents 한 쪽과 다음 cursor
3. 쪽 더하기(add_page): 모든 호출을 세고 최근 세부는 제한된 개수만 남긴다
4. 보기 마무리(finish_view): 리전 수·수집 상태·기법 요약

작업자는 쪽마다 집계와 그 cursor를 함께 커밋한다. Event History는 관리 이벤트 조회이며 서비스·데이터 활동의 완전한
보관소가 아니다.
"""

import datetime as dt
import hashlib
import json
import re

from cremore.config import AWS_USAGE_MAX_REQUESTS as MAX_REQUESTS
from cremore.config import AWS_USAGE_MAX_SOURCES as MAX_SOURCES
from cremore.config import (
    AWS_USAGE_PAGE_SIZE,
    AWS_USAGE_RECENT_EVENTS,
)
from cremore.engine.aws.investigation.key_usage_engine import (
    classify_call,
    empty_usage,
    event_from_lookup,
)
from cremore.engine.aws.investigation.usage_summary_engine import (
    finish_view,  # noqa: F401 -- 페이지 조회의 공개 종료 단계
)

RECENT_EVENTS = AWS_USAGE_RECENT_EVENTS
_SERVICE = re.compile(r"[a-z0-9.-]{1,128}")
# IP, DNS 이름(최대 253자) 또는 "AWS Internal". ASCII만 받아 저장 키의 바이트 수가 글자 수와 같다
_ADDRESS = re.compile(r"[\w .:-]{1,253}", re.ASCII)


def start_snapshot(key, regions, discovery, discovery_error, start, end):
    """
    사용 조회 스냅샷 시작

    Args:
        key: 액세스 키 ID
        regions: 조회할 리전 목록
        discovery: 리전 발견 상태 (예: 'COMPLETE')
        discovery_error: 리전 발견 오류 코드 (없으면 '')
        start: 기간 시작 (ISO 문자열)
        end: 기간 끝 (ISO 문자열)

    Returns:
        dict: PARTIAL 상태 스냅샷(요청 한도·빈 요약·리전마다 PENDING 범위)
    """
    snapshot = empty_usage(key)
    snapshot.update(collection_status="PARTIAL", region_discovery_status=discovery,
                    window_start=start, window_end=end, collected_at=end,
                    regions_discovered=len(regions), requests_used=0, request_limit=MAX_REQUESTS,
                    summary={"events": 0, "denied": 0, "services": {}, "techniques": {}, "sources": {}, "sources_untracked": 0},
                    coverage=[{"region": region, "status": "PENDING", "event_scope": "MANAGEMENT",
                               "evidence_source": "EVENT_HISTORY", "events_collected": 0,
                               "window_start": start, "window_end": end, "collected_at": end}
                              for region in regions])
    if discovery_error:
        snapshot["region_discovery_error"] = discovery_error
    return snapshot


def read_page(client, key, region, start, end, cursor, seen):
    """
    키로 거른 LookupEvents 한 쪽

    Args:
        client: 리전의 CloudTrail client
        key: 액세스 키 ID
        region: 리전
        start: 기간 시작 (ISO 문자열)
        end: 기간 끝 (ISO 문자열)
        cursor: 이 쪽의 cursor (없으면 첫 쪽)
        seen: 이미 쓴 cursor의 SHA-256 집합

    Returns:
        tuple: (CredentialUsageEvent 목록, 다음 cursor 또는 None)

    Raises:
        ValueError: 응답 모양이 잘못됐거나 cursor가 반복될 때
    """
    args = {"LookupAttributes": [{"AttributeKey": "AccessKeyId", "AttributeValue": key}],
            "StartTime": dt.datetime.fromisoformat(start), "EndTime": dt.datetime.fromisoformat(end),
            "MaxResults": AWS_USAGE_PAGE_SIZE}
    if cursor:
        args["NextToken"] = cursor
    page = client.lookup_events(**args)
    rows, following = page.get("Events"), page.get("NextToken")
    if not isinstance(rows, list) or len(rows) > AWS_USAGE_PAGE_SIZE or any(not isinstance(row, dict) for row in rows):
        raise ValueError("CLOUDTRAIL_RESPONSE_MALFORMED")
    if following is not None and (not isinstance(following, str) or len(following) > 4096
                                 or hashlib.sha256(following.encode()).hexdigest() in seen):
        raise ValueError("CLOUDTRAIL_PAGINATION_INCOMPLETE")
    return [event_from_lookup(row, region) for row in rows], following


def add_page(snapshot, index, events, following):
    """
    쪽 하나를 스냅샷에 더함

    모든 호출을 세고, 최근 세부는 범위와 상관없이 제한된 개수만 남긴다.

    Args:
        snapshot: 진행 중인 스냅샷
        index: 리전 coverage 위치
        events: 쪽의 이벤트 목록
        following: 다음 cursor (없으면 그 리전이 끝남)
    """
    summary = snapshot["summary"]
    sources = summary.get("sources")  # 주소를 세기 전에 시작한 조회에는 없다: 그때는 이벤트에 맡긴다
    coverage = snapshot["coverage"][index]
    for event in events:
        summary["events"] += 1
        summary["denied"] += event["outcome"] == "DENIED"
        name = event["event_source"]
        name = name.removesuffix(".amazonaws.com") if _SERVICE.fullmatch(name) else "unknown"
        services = summary["services"]
        if name not in services and len(services) >= 512:
            name = "other"
        row = services.setdefault(name, {"service": name, "calls": 0, "writes": 0, "denied": 0, "last": None})
        row["calls"] += 1
        row["writes"] += event["access_mode"] == "WRITE"
        row["denied"] += event["outcome"] == "DENIED"
        when = event["event_time"][:40]
        if event["outcome"] == "SUCCEEDED" and when > summary.get("last_success", ""):
            summary["last_success"] = when
        if when and (not row["last"] or when > row["last"]):
            row["last"] = when
        if technique := classify_call(event["event_name"]):
            summary["techniques"][technique] = summary["techniques"].get(technique, 0) + 1
        if sources is not None and (address := event.get("source_address")):
            # 주소 모양이 아니거나 한도를 넘었으면 세되 주소별로는 세지 않는다(합계는 하한값이다)
            if not _ADDRESS.fullmatch(address) or (address not in sources and len(sources) >= MAX_SOURCES):
                summary["sources_untracked"] += 1
            else:
                seen = sources.setdefault(address, {"kind": event.get("source_address_kind") or "HOSTNAME",
                                                    "count": 0, "last": None})
                seen["count"] += 1
                if when and (not seen["last"] or when > seen["last"]):
                    seen["last"] = when
        if event["outcome"] == "UNKNOWN" and not event.get("error_code"):
            coverage["error_code"] = "EVENT_DETAILS_UNAVAILABLE"
        # 스냅샷은 조사용이지 이벤트 보관소가 아니다. 크기를 제한한 정규화 행을 최신 100개만 남기며, 뺀 세부 때문에
        # 개수가 줄지는 않는다
        detail = {key: value[:2048] if isinstance(value, str) else value
                  for key, value in event.items() if key != "resources"}
        detail["resources"] = []
        if len(json.dumps(detail).encode()) <= 8192:
            snapshot["events"].append(detail)
    snapshot["events"].sort(key=lambda row: row.get("event_time", ""), reverse=True)
    del snapshot["events"][RECENT_EVENTS:]
    coverage["events_collected"] += len(events)
    coverage["status"] = "PENDING" if following else "PARTIAL" if coverage.get("error_code") else "COMPLETE"
    snapshot["requests_used"] += 1
