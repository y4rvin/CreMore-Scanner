"""자격증명 목록과 같은 대조 결과에서 노출 현황과 알림에 필요한 공개 필드만 읽는다."""

from collections import Counter
from datetime import UTC, datetime, timedelta
from heapq import nlargest
from zoneinfo import ZoneInfo

from cremore.engine.risk.verification_record_engine import timestamp

# 발급처가 끝났다고 알린 상태(목록의 ended와 같은 값)
_ENDED = {"revoked", "inactive", "expired"}
# 대응 현황의 '처리': 조치 완료·오탐·예외로 닫은 것(오탐·예외도 그날 처리한 일)
_HANDLED = {"done", "fp", "ignored"}


def _day_start(now, tz):
    """콘솔 표시 시간대의 오늘 0시. 시간대가 없거나 모르는 이름이면 UTC"""
    try:
        zone = ZoneInfo(tz) if tz else UTC
    except (ValueError, KeyError):
        zone = UTC
    return now.astimezone(zone).replace(hour=0, minute=0, second=0, microsecond=0)


def _approval_only(row):
    sources = row.get("issued_sources")
    if sources is None:
        sources = [row["issued"]] if row.get("issued") else []
    return row["provider"] == "github" and not row["exposed"] and bool(sources) and all(
        source["object_id"].startswith("sso:") for source in sources)


def _selected_records(snapshot, providers, as_of):
    """발급 서비스 선택 수는 현재 목록 기준이다. 선택한 서비스의 과거 조치 이력은 보존한다."""
    items = snapshot["items"]
    counts = Counter(row["provider"] for row in items if _known_now(row, as_of))
    chosen = counts.keys() & set(providers)
    return counts, chosen, [row for row in items if row["provider"] in chosen] if chosen else items


def _handling(row):
    # 콘솔 recordState와 같은 우선순위로 이전 형식의 상태도 읽는다.
    workflow, status = row.get("workflow_status"), row.get("status")
    for phase, value in (("FALSE_POSITIVE", "fp"), ("IGNORED", "ignored"), ("RESOLVED", "done")):
        if workflow == phase or status == value:
            return value
    return status


def _expired(row, now):
    expires = timestamp(row.get("expires_at"))
    return row["verification"]["state"] == "expired" or (expires is not None and expires <= now)


def _known_now(row, now):
    return not _approval_only(row) and _handling(row) != "fp" and (_current(row) or not _expired(row, now))


def _current(row):
    return row["exposed"] and not row.get("all_locations_removed") and row.get("exposure_state") != "REMOVED"


def _locations(row, *, pending=False):
    """상세 위치가 잘리면 전체 요약을 사용한다. 확인 대기 위치와 현재 위치는 중복되지 않는다."""
    summary = row.get("pending_location_summary" if pending else "location_summary")
    if summary is not None:
        return summary["places"], summary["visibility"]
    places, visibility = Counter(), Counter()
    for place in row["exposures"]:
        if place.get("removal_pending" if pending else "current"):
            places[place["source_type"]] += 1
            visibility[place["visibility"]] += 1
    return places, visibility


def _open(row):
    return _current(row) and _handling(row) not in _HANDLED


def week_points(now):
    """8주 추이 지난 점(7주 전 ~ 1주 전)의 시각. 마지막 점은 지금이다"""
    return [now - timedelta(weeks=i) for i in range(7, 0, -1)]


def open_by_provider(snapshot) -> dict[str, int]:
    """발급 서비스별 지금 조치 필요 노출 수 — 노출 현황 큰 수·8주 추이 이번 주 점과 같은 기준(날짜별 기록에 쓴다)"""
    return dict(Counter(row["provider"] for row in snapshot["items"]
                        if not _approval_only(row) and row["exposed"] and _open(row)))


def _present(periods, at):
    """그 시각에 노출 위치가 하나라도 남아 있었나 (periods: 행의 exposure_periods)"""
    for begin, end in periods:
        start, stop = timestamp(begin), timestamp(end)
        if start is not None and start <= at and (stop is None or stop > at):
            return True
    return False


# 조치 필요와 확인 불가는 콘솔 records.ts의 knownNow · needReasons와 동일한 기준을 쓴다.
_EXPIRY_SOON, _DORMANT = timedelta(days=30), timedelta(days=90)
# 쓸 수 없는 키: 발급처가 폐기·비활성·만료로 알렸거나 확인 호출에서 서비스가 거절(인증 실패)했다 — 조치 탭의 '키 폐기' 항목이 사라지는 기준과 같다
_DISABLED = {"revoked", "inactive", "expired", "failed"}


def _issued_sources(row):
    sources = row.get("issued_sources")
    return sources if sources is not None else [row["issued"]] if row.get("issued") else []


def _target(row, now):
    """현재 자격증명에 해당하는 조치 사유 5종과 판단할 근거가 부족한 사유를 구분한다."""
    if _handling(row) in _HANDLED or not _known_now(row, now):
        return set(), set()
    issued = _issued_sources(row)
    if not row["exposed"] and not issued:
        return set(), set()
    hit, unknown = set(), set()
    state = row["verification"]["state"]
    expires = timestamp(row.get("expires_at"))
    expired = _expired(row, now)
    disabled = state in _DISABLED or expired
    if expired:
        hit.add("expired")
    elif state in {"revoked", "inactive"} or row["verification"].get("issuer_state") == "DELETED":
        hit.add("disabled")
    if row["exposed"]:
        if _current(row) or state == "active":
            hit.add("exposed")          # 노출 위치가 남았거나, 다 지웠어도 키가 아직 살아 있다
        elif not disabled:
            unknown.add("exposed")      # 위치는 다 지웠는데 키가 무력화됐는지 모른다(미확인)
    if disabled:
        return hit, unknown             # 쓸 수 없는 키는 만료 임박·휴면을 볼 일이 없다
    if expires and expires <= now + _EXPIRY_SOON:
        hit.add("expiry")
    elif row.get("expiry") == "unknown":
        unknown.add("expiry")
    used = timestamp((row.get("last_used") or {}).get("at"))
    if used:
        if used < now - _DORMANT:
            hit.add("dormant")
    elif any("last_used" in (source.get("null_reported") or ()) for source in issued):
        # 발급처가 '사용 기록 없음'으로 알렸다: 만든 지 90일이 지났으면 한 번도 안 쓴 휴면 키
        created = timestamp(row.get("created_at"))
        if not created:
            unknown.add("dormant")
        elif created < now - _DORMANT:
            hit.add("dormant")
    else:
        unknown.add("dormant")
    return hit, unknown


def _checks(row, hit, visibility, public):
    """목록의 점검 항목 필터들(대시보드 긴급 점검 필요 카드)이 쓰는 근거와 같은 시각으로 센다."""
    verification = row["verification"]
    if _open(row):
        if public:
            yield "public"
        if visibility.get("org"):
            yield "org"
        if verification["state"] == "active" and verification.get("basis") == "ACTIVE_VERIFICATION":
            checked, first = timestamp(verification.get("at")), timestamp(row.get("first_seen_at"))
            if checked and first and checked >= first:
                yield "active"
    # 쓰기·만료 미설정·담당자 미확인은 발급처에서 만료·폐기돼도 센다 — 탐지는 된 것이다.
    # 다만 조치 완료·예외로 닫은 것은 뺀다 — 공개 노출(미조치)와 같은 원칙.
    if _handling(row) not in {"fp", "done", "ignored"}:
        if any(scope["write"] for scope in row.get("scopes") or ()):
            yield "write"
        if row["expiry"] == "none":
            yield "noexp"
        owner = row.get("owner") or {}
        if not owner.get("name") and not owner.get("team"):
            yield "noowner"
    # 만료 임박·휴면·미사용은 조치 대상 카드(_target)와 같은 판정을 쓴다 — 쓸 수 없는 키(인증 실패·만료일 지남 포함)는 빼고,
    # 사용 기록이 없어도 만든 지 90일이 지났으면 휴면으로 센다. 닫은 것은 다른 줄처럼 뺀다
    if _handling(row) in {"fp", "done", "ignored"}:
        return
    if "expiry" in hit:
        yield "soon"
    if "dormant" in hit:
        yield "stale"


def _seen_millis(place):
    seen = timestamp(place.get("first_seen_at"))
    return int(seen.timestamp() * 1000) if seen else 0


def _live_places(row):
    summary = row.get("location_summary")
    return sum(summary["places"].values()) if summary else sum(1 for item in row["exposures"] if item["current"])


def _recent(row, place):
    """최근 발견 링크와 풍선에 필요한 위치와 발급 서비스(줄 로고). 본문·재검사 좌표를 내보내지 않는다."""
    location = {key: place.get(key) for key in ("source_type", "resource_name", "location", "author", "first_seen_at")}
    if slack := place.get("slack"):
        location["slack"] = {key: slack.get(key) for key in ("channel_name", "author_name")}
    display_type = row["credential_type"]
    if display_type == "GITHUB_TOKEN" and (row.get("hint") or "").startswith("ghp_"):
        display_type = "GITHUB_CLASSIC_PAT"
    return {"id": row["id"], "name": row["name"], "credential_type": row["credential_type"], "provider": row["provider"], "place": location,
            "display_type": display_type,
            "others": max(_live_places(row) - 1, 0)}


def dashboard(snapshot, providers, *, now=None, tz=None, recorded=None):
    """
    선택 범위의 카드·차트·최근 발견과 전체 설치의 연동 근거를 반환한다

    Args:
        snapshot: 자격증명 목록(credential_record_service.cached)
        providers: 고른 발급 서비스
        now: 지금 시각
        tz: '오늘'을 정하는 콘솔 표시 시간대
        recorded: 8주 추이 지난 점 날짜(UTC)의 저장값 {날짜: {발급 서비스: 조치 필요 수}} (exposure_trend_service.recorded)
    """
    now = now or datetime.now(UTC)
    today = _day_start(now, tz)
    # '오늘'과 추이는 실제 시간을 따르고, 만료·휴면 경계는 목록과 동일한 데이터 생성 시각으로 판정한다.
    as_of = timestamp(snapshot.get("generated_at")) or now
    counts, chosen, items = _selected_records(snapshot, providers, as_of)
    totals, risks, checks = Counter(), Counter(), Counter()
    locations, visibility, exposed_by_source = Counter(), Counter(), Counter()
    pending_locations, pending_visibility, pending_by_source = Counter(), Counter(), Counter()
    issuers, exposed = Counter(), Counter()
    issued_by, issued_exposed = Counter(), Counter()
    target_reasons, unknown_reasons = Counter(), Counter()
    trend = [0] * 8
    weeks = week_points(now)

    for row in items:
        if _approval_only(row):
            continue
        issuer, state = row["provider"], _handling(row)
        known = _known_now(row, as_of)
        if known:
            issuers[issuer] += 1
        # 발급된 자격증명: 발급 서비스 연동으로 발급 목록에 오른 것(노출됐든 아니든) 가운데 지금 유효한 것.
        # 발급처에서 폐기·삭제·만료된 키는 누적이라 뺀다(카드는 지금 상태, 누적은 8주 추이만)
        issued_now = (known and bool(row.get("issued")) and row["verification"]["state"] not in _ENDED
                      and not _expired(row, as_of) and row["verification"].get("issuer_state") != "DELETED")
        totals["issued"] += issued_now
        # 발급 서비스별 노출률: 분모는 발급 목록에 오른 지금 유효한 키, 분자는 그 가운데 지금 노출 중인 것.
        # 누적 기록 전부를 분모로 두면 발급 목록 연동이 없는 서비스는 하나만 노출돼도 100%였다
        issued_by[issuer] += issued_now
        # 조치 대상은 지금 상태(노출되지 않은 발급 목록 기록도 본다). 이미 대상이면 다른 사유를 몰라도 확인 불가로 세지 않는다
        hit, unknown = _target(row, as_of)
        if hit:
            totals["target"] += 1
            target_reasons.update(hit)
        elif unknown:
            totals["target_unknown"] += 1
            unknown_reasons.update(unknown)
        if not row["exposed"]:
            continue
        first, closed = timestamp(row.get("first_seen_at")), timestamp(row.get("resolved_at"))
        # 8주 추이 지난 점: 그 주에 처리 중(조치 완료·오탐·예외로 바꾸기 전)이면서 노출 위치도 남아 있던 것.
        # 이번 주 점(_open: 지금 위치가 남고 처리 중)과 같은 기준이다 — 재검사로 위치가 지워졌는데 처리 상태를
        # 그대로 둔 노출이 지난 점에만 남아 그래프 끝이 뚝 떨어져 보였다
        # 위치 기간이 있으면 그것만 본다(처음 발견도 기간에 들어 있다 — 위치가 다 지워진 행은 행의 처음 발견이 늦게 잡힌다).
        # 위치 기간이 없는 행은 처음 발견 시각으로 센다
        periods = row.get("exposure_periods")
        for i, end in enumerate(weeks):
            seen = _present(periods, end) if periods is not None else bool(first and first <= end)
            trend[i] += bool(seen and (not closed or closed > end))
        # 대응 현황은 조치 기록의 처리 상태 기준이다. 노출 위치가 모두 제거돼도 종결 전까지는 남은 대상이다.
        # 오늘 종결하면 남은 대상에서 오늘 처리한 건으로 옮긴다. 현재 노출 수와 추이는 아래에서 따로 센다.
        if state in _HANDLED:
            totals["handled_today"] += bool(closed and closed >= today)
        else:
            totals["response_remaining"] += 1
        if state == "fp":
            continue
        totals["history"] += 1
        totals["completed"] += state == "done"
        if not _current(row):
            continue
        exposed[issuer] += 1
        issued_exposed[issuer] += issued_now
        # 위치는 곳 수로 더하고 관련 자격증명은 서비스마다 한 번만 센다.
        current, vis = _locations(row)
        pending, waiting = _locations(row, pending=True)
        locations.update(current)
        visibility.update(vis)
        exposed_by_source.update(current.keys())
        pending_locations.update(pending)
        pending_visibility.update(waiting)
        pending_by_source.update(pending.keys())
        # 제거가 확인될 때까지 공개 위치가 하나라도 있으면 공개 노출이다.
        public = bool(vis.get("public") or waiting.get("public") or "public" in (row.get("exposure_visibilities") or ()))
        totals["public"] += public
        totals["pending_public"] += bool(waiting.get("public"))
        checks.update(_checks(row, hit, vis, public))
        if _open(row):
            trend[-1] += 1
            risks[row["risk"]] += 1

    # 8주 추이: 그날 저장한 값이 있는 지난 점은 그 값을 쓴다(고른 발급 서비스만 더한다). 없는 점만 위에서 지금 남은 기록으로
    # 다시 센 추정값이다(매주 실제 값 저장)
    estimated = [True] * len(weeks) + [False]
    for i, point in enumerate(weeks):
        day = (recorded or {}).get(point.astimezone(UTC).date())
        if day is not None:
            trend[i] = sum(count for provider, count in day.items() if not chosen or provider in chosen)
            estimated[i] = False
    # 위치가 10곳 상한에 잘린 행은 그 행의 가장 최근 지금 위치들(location_summary.latest)에서 고른다 — 잘린 쪽이 최신 위치였다
    places = ((row, place) for row in items if _current(row) and _handling(row) != "fp"
              for place in ((row.get("location_summary") or {}).get("latest") or row["exposures"]) if place["current"])
    # 최근 발견은 키마다 한 줄 — 가장 최근 위치 하나와 나머지 지금 위치 수(외 n곳). 위치마다 한 줄이면
    # 한 키가 여러 줄을 차지해 다른 키처럼 보였다
    newest = {}
    for row, place in places:
        if row["id"] not in newest or _seen_millis(place) > _seen_millis(newest[row["id"]][1]):
            newest[row["id"]] = (row, place)
    latest = nlargest(6, newest.values(), key=lambda pair: _seen_millis(pair[1]))
    inventory = {row["provider"] for row in snapshot["items"] if row.get("issued")}
    usage = {row["provider"] for row in snapshot["items"] if row.get("issued") and row.get("last_used")}
    return {"providers": counts, "complete": snapshot["complete"], "as_of": as_of.isoformat(),
            "issued_providers": sorted(inventory), "usage_providers": sorted(usage),
            "issuers": issuers, "exposed_by_issuer": exposed, "issued_by_issuer": issued_by, "issued_exposed_by_issuer": issued_exposed, "exposed": sum(exposed.values()), "total": sum(issuers.values()), "open": trend[-1],
            "response_remaining": totals["response_remaining"],
            **{key: totals[key] for key in ("history", "completed", "public", "issued", "handled_today", "target", "target_unknown")},
            "target_reasons": target_reasons, "target_unknown_reasons": unknown_reasons,
            "risks": risks, "checks": checks, "trend": trend, "trend_estimated": estimated, "locations": locations, "visibility": visibility,
            "pending_locations": pending_locations, "pending_visibility": pending_visibility,
            "pending_by_source": pending_by_source, "pending_public": totals["pending_public"],
            "exposed_by_source": exposed_by_source, "recent": [_recent(row, place) for row, place in latest]}


def notices(snapshot, *, now=None):
    """시간대에 따른 회신 기한 판정은 콘솔에 두고, 열린 후보와 최근 검토 대기 노출만 반환한다."""
    cutoff = (now or datetime.now(UTC)) - timedelta(days=1)
    items = []
    for row in snapshot["items"]:
        if not _open(row):
            continue
        due = (row.get("contact") or {}).get("due_at")
        first = timestamp(row.get("first_seen_at"))
        fresh = bool(_handling(row) == "pending" and first and first > cutoff)
        if fresh or due:
            items.append({"id": row["id"], "name": row["name"], "credential_type": row["credential_type"],
                          "first_seen_at": row["first_seen_at"] if fresh else None, "due_at": due,
                          "resource_name": row["exposures"][0]["resource_name"] if fresh and row["exposures"] else None})
    return {"items": items}
