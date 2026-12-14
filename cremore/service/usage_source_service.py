"""
AWS 키가 마지막으로 어디서 쓰였는지: 자격증명 행에 이미 저장된 사용 조회에서 읽는다

여기서는 SaaS·클라우드를 부르지 않는다. 다른 사용 사실(``cremore.service.credential_governance_service``)처럼 주소는 조회가 키를
가진 계정에서 돌았을 때만 센다. CloudTrail은 AWS 서비스 호출을 서비스 호스트(``AWS_INTERNAL``)로 적는다. 그것은 IP 주소가
아니며 호출한 쪽이 그렇게 알린다.
"""

from __future__ import annotations

from cremore.engine.aws.account_session_engine import account_of_arn
from cremore.engine.risk.verification_record_engine import timestamp

RECENT_SOURCES = 5


def owner_usage_snapshot(cred) -> dict | None:
    """
    저장된 사용 조회 (소유자의 계정에서 돌았다는 것이 증명될 때만)

    Args:
        cred: 자격증명 (usage_snapshot·principal_arn)

    Returns:
        dict | None: 사용 조회 스냅샷, 증명되지 않거나 없으면 None
    """
    snapshot = cred.usage_snapshot or {}
    owner = account_of_arn(cred.principal_arn)
    return snapshot if snapshot and owner and snapshot.get("collected_account_id") == owner else None


def recent_sources(cred, limit: int | None = RECENT_SOURCES) -> tuple[list[dict], int, bool]:
    """
    저장된 조회가 본 서로 다른 출처 주소 (최신부터, 주소·종류·마지막으로 본 때·이벤트 수)

    Args:
        cred: 자격증명
        limit: 돌려줄 주소 수 (None이면 전부)

    Returns:
        tuple[list[dict], int, bool]: (주소 목록, 본 서로 다른 주소 수, 그 수가 하한인지)
    """
    snapshot = owner_usage_snapshot(cred) or {}
    summary = snapshot.get("summary") if isinstance(snapshot.get("summary"), dict) else {}
    events = snapshot.get("events") or []
    if isinstance(summary.get("sources"), dict):
        # 조회가 읽은 모든 이벤트 (cremore.engine.aws.investigation.usage_page_engine.add_page)
        seen = {address: {"address": address, "kind": row.get("kind") or "HOSTNAME", "at": timestamp(row.get("last")),
                          "count": row.get("count") or 0}
                for address, row in summary["sources"].items() if isinstance(row, dict)}
        lower_bound = bool(summary.get("sources_untracked"))
        if lower_bound:
            # 추적한 주소는 최신이 아니라 처음 읽은 것이다: 남겨 둔(최신) 이벤트의 주소를 더한다
            for address, kept in _kept_sources(events).items():
                entry = seen.setdefault(address, kept)
                entry["count"] = max(entry["count"], kept["count"])
                if kept["at"] and (entry["at"] is None or kept["at"] > entry["at"]):
                    entry["at"] = kept["at"]
    else:
        # 모든 이벤트의 주소를 세기 전에 저장한 스냅샷: 남겨 둔 이벤트만 본다
        seen = _kept_sources(events)
        read = summary.get("events")
        lower_bound = isinstance(read, int) and read > len(events)  # 조회가 남긴 것보다 많은 이벤트를 읽었다
    ordered = sorted(seen.values(), key=lambda entry: (entry["at"] is not None, entry["at"]), reverse=True)
    return [{"address": e["address"], "kind": e["kind"], "last_seen_at": e["at"].isoformat() if e["at"] else None,
             "count": e["count"]} for e in ordered[:limit]], len(seen), lower_bound


def _kept_sources(events) -> dict[str, dict]:
    """스냅샷이 남긴 이벤트의 서로 다른 주소마다 마지막 시각과 그 주소를 가리킨 이벤트 수"""
    seen: dict[str, dict] = {}
    for event in events:
        address = event.get("source_address") if isinstance(event, dict) else None
        if not address or not isinstance(address, str):
            continue
        at = timestamp(event.get("event_time"))
        entry = seen.setdefault(address, {"address": address, "kind": event.get("source_address_kind") or "HOSTNAME",
                                          "at": None, "count": 0})
        entry["count"] += 1
        if at and (entry["at"] is None or at > entry["at"]):
            entry["at"] = at
    return seen
