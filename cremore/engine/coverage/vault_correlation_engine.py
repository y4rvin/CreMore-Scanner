"""발급 목록·사용·생성 근거와 노출을 비교한다.

연결별 최근 수집과 마지막 완전 수집의 행을 합치고, 키 생성자를 발급 행에 붙인다.
노출과 발급 목록의 값·식별자를 대조한 뒤 같은 자격증명을 한 번씩 집계한다.
부분 수집과 조회 상한에 따른 완전성, 원래 관측 순서를 보존한다.
"""

import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from cremore.config import (
    COVERAGE_FINGERPRINT_BATCH_SIZE,
    COVERAGE_INVENTORY_LINK_LIMIT,
    COVERAGE_REPORT_LIMIT,
    COVERAGE_REPORT_PAGE_SIZE,
)
from cremore.engine.coverage import provider_correlation_engine as provider_modules
from cremore.engine.coverage.cloudtrail_store import fold_usage_events
from cremore.engine.coverage.coverage_model import V1_PURPOSE
from cremore.engine.coverage.coverage_store import CoverageStore
from cremore.utils.time_format import utc

CloudTrailViewStore = provider_modules.aws_cloudtrail_view().CloudTrailViewStore

REPORT_LIMIT = COVERAGE_REPORT_LIMIT
_INVENTORY_LINK_LIMIT = COVERAGE_INVENTORY_LINK_LIMIT
_AWS_ID = re.compile(r"(?:AKIA|ASIA)[A-Z0-9]{16}")
# 공개 응답에서 빼는 관측 필드: 비공개 지문·digest, 그리고 서버 안의 결합에만 쓰는 별칭
_PRIVATE_FIELDS = ("fingerprint", "session_fingerprint", "provider_digest")
_PRIVATE_ALIASES = ("issuer_value_fingerprint", "issuer_value_key_id", "session_token_fingerprint",
                    "session_token_key_id")


def public_connection(row, *, include_references=False):
    """
    coverage 연결 행의 공개 모양

    token_hash와 schema 2의 store_values 옵션을 빼고, 비밀 참조는 'configured'(또는 공개 참조)로 바꾼다.

    Args:
        row: 연결 행
        include_references: True면 비밀 참조를 public_ref 모양으로 보여 줌

    Returns:
        dict: 공개해도 되는 연결 행
    """
    from cremore.engine.secretstore.sealing_engine import public_ref
    result = {key: value for key, value in row.items() if key != "token_hash"}
    if result.get("spec", {}).get("schema_version") == 2:
        result["spec"] = {**result["spec"], "options": {
            k: v for k, v in result["spec"].get("options", {}).items() if k != "store_values"}}
    if "secret_refs" in result.get("spec", {}):
        result["spec"] = {**result["spec"], "secret_refs": {
            slot: public_ref(ref) if include_references else "configured"
            for slot, ref in result["spec"]["secret_refs"].items()}}
    return result


def _attach_key_creators(inventory, creations, states):
    """계정·키 ID가 정확히 같은 키 생성 이벤트를 발급 행에 붙임(생성은 키 사용도 현재 유효성도 아니다)"""
    by_key = {}
    for item in creations:
        by_key.setdefault((item["account_id"], item["identifier"]), []).append(item)
    for item in inventory:
        if item["evidence"] != "ISSUED" or item["credential_type"] != "AWS_ACCESS_KEY":
            continue
        candidates = by_key.get((item["account_id"], item["identifier"]), [])
        signatures = {(c["session"]["caller_arn"], c["session"]["issued_at"]) for c in candidates}
        item["creator"] = None
        if len(signatures) > 1:
            item["creator_status"] = "CONFLICT"
        elif candidates:
            candidate = max(candidates, key=lambda c: (c["current_evidence"], utc(c["observed_at"])))
            event = candidate["session"]
            item["creator"] = {"arn": event["caller_arn"], "at": event["issued_at"], "event_id": event["event_id"],
                "region": candidate["region"], "source": event["evidence_source"],
                "current": candidate["current_evidence"], "run_id": candidate["run_id"]}
            item["creator_status"] = "OBSERVED"
        else:
            trails = [s for s in states if s["spec"]["provider"] == "aws_cloudtrail"
                      and s["spec"]["account_id"] == item["account_id"] and s["enabled"]]
            item["creator_status"] = ("NOT_CONNECTED" if not trails else
                "NOT_COLLECTED" if all(not s["latest"] for s in trails) else
                "BACKFILL_PENDING" if all(s["latest"] and s["latest"].get("recent_ready")
                    and not s.get("access_reasons") and not s["truncated"]
                    and not (set(s["reasons"]) - {"BACKFILL_PENDING", "COLLECTION_PARTIAL"}) for s in trails)
                    and any("BACKFILL_PENDING" in s["reasons"] for s in trails) else
                "RUNNING" if any(s["latest"] and s["latest"]["status"] == "RUNNING" for s in trails) else
                "INCOMPLETE" if any(s["reasons"] or s.get("access_reasons") or s["truncated"] for s in trails)
                else "NOT_OBSERVED_IN_WINDOW")


def _finding_rows(repo, hits):
    """노출 finding과 그 근거를 500개씩 묶어 읽으며 검색 순서를 유지"""
    for start in range(0, len(hits), COVERAGE_FINGERPRINT_BATCH_SIZE):
        yield from repo.findings_with_exposures([uuid.UUID(str(hit["id"])) for hit in hits[start:start + COVERAGE_FINGERPRINT_BATCH_SIZE]])


def report(repo, contract, *, offset=0, limit=COVERAGE_REPORT_PAGE_SIZE, now=None, finding_id=None,
           source_type="", origin="", fingerprint_key_id=None, private_aliases=False, include_usage=True,
           sessions=None, found=None, exposure_only=False, issuer_inventory=None):
    """발급·사용·노출 비교 행과 완전성 요약을 원래 관측 순서대로 반환한다.

    include_usage=False면 사용 이벤트 본문은 읽지 않는다. sessions는 오래된 세션 중
    노출과 연결할 항목을 고른다. found와 issuer_inventory는 같은 요청에서 이미 읽은 목록이다.
    private_aliases는 서버 내부 결합에 필요한 지문 별칭과 AWS 맥락을 포함한다.
    """
    now = now or datetime.now(UTC)
    store = CoverageStore(repo)
    connections = [row for row in store.list_connections() if row["spec"].get("schema_version", 1) == 1
                   and row["spec"].get("provider") in V1_PURPOSE]
    inventory_refusals = {}
    if any(row["spec"]["provider"] in ("aws_iam", "aws_cloudtrail") for row in connections):
        aws_access = provider_modules.aws_account_access()
        approved = aws_access.approval(repo, aws_access.SCANNER)
        inventory_refusals = {account.account_id: aws_access.use_refusal(account, aws_access.SCANNER, approved)
                             for account in repo.list_aws_accounts()}
    blockers = set()
    observed = _collect_observations(store, connections, contract, now, inventory_refusals, blockers,
                                     include_usage=include_usage, sessions=sessions)
    hidden = _PRIVATE_FIELDS if private_aliases else _PRIVATE_FIELDS + _PRIVATE_ALIASES

    def location(item):
        result = dict(item)
        for key in hidden:
            result.pop(key, None)
        return result

    results = _exposure_rows(repo, observed, blockers, finding_id, fingerprint_key_id, location, found)
    if finding_id:
        return {"item": results.rows[0] if results.rows else None}
    if not exposure_only:
        _extend_issuance(repo, contract, observed, results, blockers, now, fingerprint_key_id, location, issuer_inventory)
    return _report_page(observed, results, blockers, location, offset=offset, limit=limit,
                        source_type=source_type, origin=origin, private_aliases=private_aliases)


@dataclass
class _Observations:
    """한 번의 비교가 읽은 관측과 공통 행 예산."""
    issued: list
    roots: list
    states: list
    inventory: list
    creations: list
    aws_context: list
    remaining: int


@dataclass
class _Results:
    """표시 필터 적용 전의 비교 행·분모·노출 신원."""
    rows: list
    counts: dict
    exposed_values: set
    exposed_ids: set
    exposed_digests: set


def _collect_observations(store, connections, contract, now, inventory_refusals, blockers, *, include_usage=True,
                          sessions=None):
    """한 번의 행 예산으로 연결 상태와 현재·과거·발급 관측을 모은다.

    Args:
        store: 관측·실행을 읽고 쓰는 coverage 저장소.
        connections: 검사할 수집 연결 행.
        contract: 비교 대상과 지문 정책을 고정한 계약.
        now: 최신성 판정의 기준 시각.
        inventory_refusals: AWS 인벤토리 접근 거절 코드 대응.
        blockers: 완전한 판정을 막는 사유를 누적할 집합.
        include_usage: 사용 이벤트 본문도 가져올지 여부. 발급·생성 근거는 항상 읽는다. 가져오면 (식별자,
            리전)마다 대표 하나로 묶는다: 새 저장소는 DB에서(fold_usage), 이전 방식은 읽은 실행을 합쳐(2-2).
        sessions: report의 sessions (오래된 STS 세션 발급 관측 거르기).

    Returns:
        _Observations: 수집 상태·발급/사용 관측과 잘림 상태.
    """
    # 연결별 실행 상태와 관측 분류
    issued, roots, states, inventory, creations = [], [], [], [], []
    aws_context = []
    remaining = REPORT_LIMIT
    views = CloudTrailViewStore(store.repo)
    # 누적 CloudTrail 사용 근거보다 발급 목록을 먼저 읽어 발급 근거가 예산 밖으로 밀리지 않게 한다.
    for connection in sorted(connections, key=lambda row: row["spec"].get("provider") == "aws_cloudtrail"):
        cid, spec = connection["id"], connection["spec"]
        # 사용 이벤트는 (식별자, 리전)마다 가장 최근 이벤트 한 행과 건수·처음·마지막 사용 시각으로 묶어 읽는다.
        # 이벤트마다 한 행이면 수십만 사용 이벤트가 행 예산을 다 써서 다른 근거가 잘리고 부재 판정이 막혔다.
        snapshots = views.snapshots(connection, max_items=remaining, now=now, contract=contract, include_usage=include_usage,
                                    sessions=sessions, fold_usage=include_usage)
        remaining -= sum(len(snapshot["items"]) for snapshot in snapshots)
        truncated = any(snapshot["truncated"] for snapshot in snapshots)
        if truncated:
            blockers.add("REPORT_LIMIT_REACHED")
        latest = snapshots[0] if snapshots else None
        reasons = set()
        if not connection["enabled"]:
            reasons.add("CONNECTION_DISABLED")
        if not latest:
            reasons.add("NEVER_COLLECTED")
        else:
            if latest["revision"] != connection["revision"]:
                reasons.add("SCOPE_CHANGED")
            if latest["contract"] != contract:
                reasons.add("CONTRACT_CHANGED")
            if not latest["finished_at"] or utc(latest["started_at"]) + timedelta(hours=spec["freshness_hours"]) < now:
                reasons.add("STALE_OR_RUNNING")
            reasons.update(latest["reasons"])
            if latest["status"] != "COMPLETE":
                reasons.add("COLLECTION_" + latest["status"])
        is_issuer = V1_PURPOSE[spec["provider"]] in ("issuer_inventory", "usage")
        refusal = inventory_refusals.get(spec.get("account_id")) if is_issuer else None
        access_reasons = [refusal] if refusal else []
        states.append({**public_connection(connection), "latest": None if not latest else {
            **{key: latest[key] for key in ("id", "status", "started_at", "finished_at", "item_count", "revision")},
            "completeness": latest.get("completeness"), "recent_ready": latest.get("recent_ready", False)},
            # 행 예산이 이 연결의 행을 잘랐다: 수집 잘못이 아니라 여기 보인 행이 전부가 아닐 뿐이다.
            "reasons": sorted(reasons), "truncated": truncated, **({"access_reasons": access_reasons} if is_issuer else {})})
        # 2-1. 발급 행은 가장 최근에 끝난 실행에서 온다. 실행 중이거나 실패한 실행은 아무것도 나열하지 않으며 발급 행을
        # 지우지도 않는다. 부분 실행이 나열하지 못한 키는 마지막 완전 실행의 이력으로 남는다.
        finished = [s for s in snapshots if s["finished_at"] and s["status"] in ("COMPLETE", "PARTIAL")]
        issuer_run = max(finished, key=lambda s: s["sequence"], default=None)
        baseline = max((s for s in finished if s["status"] == "COMPLETE"), key=lambda s: s["sequence"], default=None)
        if issuer_run is not None and baseline is not None and baseline is not issuer_run:
            listed = {(o["evidence"], o["credential_type"], o["identifier"]) for o in issuer_run["items"]}
            carried = {id(o) for o in baseline["items"] if (o["evidence"], o["credential_type"], o["identifier"]) not in listed}
        else:
            carried = set()
        # 2-2. 이전 방식(실행 이력: S3 트레일, 상태 없는 Event History, IAM 연결의 로그 조회) 사용 이벤트는
        # 실행마다가 아니라 연결 전체에서 (식별자, 리전)마다 하나로 묶는다. 실행마다 묶으면 같은 묶음이 실행 수만큼 연결 목록에
        # 나오고, 키 단위 이월 때문에 이전 실행에만 있던 리전의 사용 행이 빠졌다. 사용 행은 끝난(완료·부분) 실행, 연결
        # 목록은 끝난 시각이 있는 실행(실패 포함)의 이벤트를 합쳐 이벤트마다 한 번씩 센다. 그래서 건수는 읽은 실행(최대 4개)의
        # 기간을 합친 범위이고, 실패한 실행의 이벤트만큼 연결 목록의 건수가 사용 행보다 클 수 있다(판정에는 쓰지 않는다).
        # 사용 근거를 읽지 않는 호출(include_usage=False)에는 두 저장소 모두 사용 이벤트를 돌려주지 않는다.
        legacy_usage = include_usage and not any(snapshot.get("cloudtrail_indexed") for snapshot in snapshots)
        finished_ids = {id(snapshot) for snapshot in finished}
        usage_rows, usage_seen = [], []
        for index, snapshot in enumerate(snapshots):
            valid = (index == 0 and connection["enabled"] and snapshot["revision"] == connection["revision"]
                     and snapshot["contract"] == contract and snapshot["finished_at"] is not None
                     and utc(snapshot["started_at"]) + timedelta(hours=spec["freshness_hours"]) >= now
                     and snapshot["status"] in ("COMPLETE", "PARTIAL")
                     and snapshot.get("current_evidence", True))
            for observation in snapshot["items"]:
                item = {**observation, "connection_id": str(cid), "connection_name": spec["name"],
                        "provider": spec["provider"], "run_id": str(snapshot["id"]), "observed_at": snapshot["finished_at"],
                        "collection_status": snapshot["status"], "collection_reasons": snapshot["reasons"],
                        "current_evidence": valid and observation["version_state"] == "CURRENT"}
                if is_issuer:
                    # 접근 승인 변경은 현재성에만 영향을 주고, 이미 수집한 사실에는 주지 않는다.
                    # 등록되지 않은 수집기는 기존 범위 근거 계약을 그대로 쓴다.
                    item["access_reasons"] = access_reasons
                    item["current_evidence"] = item["current_evidence"] and not access_reasons
                    if legacy_usage and item["evidence"] == "USAGE":
                        if snapshot["finished_at"]:
                            usage_seen.append(item)
                            if id(snapshot) in finished_ids:
                                usage_rows.append(item)
                        continue
                    if item["current_evidence"] and item["evidence"] == "RESOURCE":
                        aws_context.append(item)
                    if snapshot["finished_at"] and item["evidence"] in ("ISSUED", "SESSION_ISSUED", "USAGE"):
                        inventory.append(item)
                    if snapshot["finished_at"] and item["evidence"] == "KEY_CREATED":
                        creations.append(item)
                    if snapshot is issuer_run or (snapshot is baseline and id(observation) in carried):
                        (roots if item["evidence"] == "ROOT_STATUS" else issued).append(item)
        # 예산은 새 저장소처럼 내보낸 묶음 수만큼만 쓴다. 이벤트 단위로 쓰면 다른 연결·발급 목록이 잘려 부재 판정이 막힌다
        # (이 연결의 읽기 자체가 잘렸으면 그 사실은 위에서 REPORT_LIMIT_REACHED로 남는다)
        folded = fold_usage_events(usage_seen)
        inventory.extend(folded)
        issued.extend(fold_usage_events(usage_rows))
        remaining += len(usage_seen) - len(folded)
    _attach_key_creators(inventory, creations, states)
    return _Observations(issued, roots, states, inventory, creations, aws_context, remaining)


def _exposure_rows(repo, observed, blockers, finding_id, fingerprint_key_id, location, found=None):
    """노출마다 발급 식별자 일치와 노출 값 집합을 만든다."""
    inventory_by_id = {}
    for item in observed.inventory:
        if item["credential_type"] == "AWS_ACCESS_KEY" and _AWS_ID.fullmatch(item["identifier"]):
            inventory_by_id.setdefault(item["identifier"], []).append(item)
    rows, exposed_values, exposed_ids, exposed_digests = [], set(), set(), set()
    counts = {"exposed": 0, "issuance_only": 0}
    if not finding_id and found is not None and len(found) <= REPORT_LIMIT:
        candidates = found
    else:
        findings, finding_total = ([{"id": finding_id}], 1) if finding_id else repo.search_findings("", REPORT_LIMIT)
        if finding_total > REPORT_LIMIT:
            blockers.add("REPORT_LIMIT_REACHED")
        candidates = _finding_rows(repo, findings)
    for finding, credential, exposures in candidates:
        if finding.workflow_status == "FALSE_POSITIVE":
            continue
        exposures = [item for item in exposures if item.status not in ("REMOVED", "FALSE_POSITIVE")]
        if not credential or not exposures:
            continue
        for exposure in exposures:
            private = exposure.metadata.get("issuer_comparison") or {}
            if private.get("key_id") == fingerprint_key_id and private.get("github_token_digest"):
                exposed_digests.add(private["github_token_digest"])
        exposed_values.add((credential.credential_type, credential.fingerprint))
        identifier_type = "AWS_ACCESS_KEY" if credential.credential_type == "AWS_ACCESS_KEY_ID" else credential.credential_type
        if credential.identifier:
            exposed_ids.add((identifier_type, credential.identifier))
        supported_identifier = (credential.provider == "aws" and credential.credential_type in {"AWS_ACCESS_KEY", "AWS_ACCESS_KEY_ID"}
                                and _AWS_ID.fullmatch(credential.identifier or ""))
        linked = inventory_by_id.get(credential.identifier, []) if supported_identifier else []
        linked = sorted(linked, key=lambda item: (not item["current_evidence"], -utc(item["observed_at"]).timestamp()))
        counts["exposed"] += 1
        rows.append({"origin": "EXPOSURE", "credential_id": str(credential.id), "finding_id": str(finding.id),
                     "credential_type": credential.credential_type, "identifier": credential.identifier_hint or "",
                     "inventory_matches": [{**location(item), "match_basis": "IDENTIFIER"} for item in linked[:_INVENTORY_LINK_LIMIT]],
                     "inventory_match_count": len(linked), "inventory_matches_truncated": len(linked) > _INVENTORY_LINK_LIMIT,
                     "source_types": sorted({item.source_type for item in exposures}),
                     "exposure_count": sum(item.status != "REMOVED" for item in exposures)})
    return _Results(rows, counts, exposed_values, exposed_ids, exposed_digests)


def _extend_issuance(repo, contract, observed, results, blockers, now, fingerprint_key_id, location, issuer_inventory=None):
    """schema 2와 schema 1 발급·사용 근거를 같은 집계에 더한다.

    Args:
        repo: 현재 작업이 사용하는 저장소.
        contract: 비교 대상과 지문 정책을 고정한 계약.
        observed: 한 행 예산으로 수집한 연결 상태와 관측 묶음.
        results: 같은 분모로 누적하는 결과 행과 집계.
        blockers: 완전한 판정을 막는 사유를 누적할 집합.
        now: 최신성 판정의 기준 시각.
        fingerprint_key_id: 비교에 사용하는 설치 지문 키 ID.
        location: 원천 좌표를 공개 응답으로 바꾸는 함수.

    Returns:
        None: 전달한 결과 묶음에 발급·사용 관측을 추가한다.
    """
    # schema 2 발급 행과 schema 1 발급·사용·소유자 조회·리소스 행
    from cremore.engine.coverage.issuer_coverage_engine import issuance_rows
    metadata_rows, truncated = issuance_rows(repo, contract,
        key_id=fingerprint_key_id, now=now, exposed_values=results.exposed_values, exposed_digests=results.exposed_digests,
        limit=observed.remaining, inventory=issuer_inventory)
    if truncated:
        blockers.add("REPORT_LIMIT_REACHED")
    results.counts["issuance_only"] += sum(not row["exposed"] for row in metadata_rows)
    results.rows.extend(metadata_rows)
    seen_issued, counted_issued = set(), set()
    exposed_fingerprints = {fingerprint for _, fingerprint in results.exposed_values}
    for item in observed.issued:
        if item["evidence"] == "KEY_OWNER":
            # 선택 조회가 노출 키 ID에 대해 알려 준 소유자: 관계일 뿐 발급 행이 아니다.
            results.rows.append({"origin": "OWNER_LOOKUP", "credential_type": item["credential_type"],
                         "identifier": item["identifier"], "state": "OWNER_IDENTIFIED", "issued": location(item),
                         "match_basis": "IAM_ACCESS_KEY_LAST_USED", "exposed": True,
                         "reasons": ["KEY_ID_LOOKUP_ONLY", "SECRET_VALIDITY_NOT_VERIFIED"]})
            continue
        if item["evidence"] == "RESOURCE":
            results.rows.append({"origin": "RESOURCE", "credential_type": item["credential_type"],
                         "identifier": item["identifier"], "state": "METADATA_ONLY", "issued": location(item),
                         "match_basis": "NONE", "exposed": False,
                         "reasons": ["RESOURCE_IS_NOT_ISSUANCE_OR_VALUE"]})
            continue
        if item["evidence"] not in ("ISSUED", "SESSION_ISSUED", "USAGE"):
            continue
        value = item.get("issuer_value_fingerprint")
        if value and item["evidence"] == "ISSUED":
            # 발급자가 값 자체를 돌려줬다(AWS 서비스 키): 노출처럼 keyed HMAC으로 비교한다.
            compatible = fingerprint_key_id is not None and item.get("issuer_value_key_id") == fingerprint_key_id
            exposed = compatible and value in exposed_fingerprints
            if (item["credential_type"], item["identifier"]) not in counted_issued:
                results.counts["issuance_only"] += int(not exposed)
                counted_issued.add((item["credential_type"], item["identifier"]))
            reasons = [] if compatible else ["VALUE_FINGERPRINT_KEY_MISMATCH"]
            if not exposed:
                reasons.extend(["NO_EXPOSURE_OBSERVED", "EXPOSURE_COLLECTION_NOT_PROVEN_COMPLETE"])
            results.rows.append({"origin": "ISSUANCE", "credential_type": item["credential_type"], "identifier": item["identifier"],
                         "issued": location(item), "exposed": exposed, "reasons": reasons})
            continue
        key = (item["credential_type"], item["identifier"])
        observation_key = (*key, item["evidence"], item["connection_id"], item["reference"], item["region"])
        if observation_key in seen_issued:
            continue
        seen_issued.add(observation_key)
        if item["evidence"] == "ISSUED" and key not in counted_issued:
            results.counts["issuance_only"] += int(key not in results.exposed_ids)
            counted_issued.add(key)
        usage_source = ("BOUNDED_TRAIL_LOG_EVIDENCE" if (item.get("session") or {}).get("evidence_source") == "TRAIL_S3"
                        else "BOUNDED_MANAGEMENT_EVENT_HISTORY")
        reasons = (["ISSUER_CANNOT_RETURN_SECRET_VALUE"] if item["evidence"] == "ISSUED" else
                   ["OBSERVED_SESSION_ISSUANCE", "NOT_COMPLETE_SESSION_INVENTORY"] if item["evidence"] == "SESSION_ISSUED" else
                   [usage_source, "USAGE_NOT_COMPLETE_ISSUANCE_INVENTORY"])
        reasons.append("IDENTIFIER_COMPARISON_ONLY")
        if key not in results.exposed_ids:
            reasons.extend(["NO_EXPOSURE_OBSERVED", "EXPOSURE_COLLECTION_NOT_PROVEN_COMPLETE"])
        results.rows.append({"origin": "ISSUANCE" if item["evidence"] in ("ISSUED", "SESSION_ISSUED") else "USAGE", "credential_type": item["credential_type"], "identifier": item["identifier"],
                     "issued": location(item), "exposed": key in results.exposed_ids, "reasons": reasons})


def _key_listings(inventory, location) -> dict:
    """IAM 접근 키 ID·서비스 전용 자격 ID·AWS 서비스 키 ID -> 그것을 올린 발급 행들(끝난 실행마다)"""
    out = {}
    for item in inventory:
        if item["evidence"] == "ISSUED" and (
                (item["credential_type"] == "AWS_ACCESS_KEY" and _AWS_ID.fullmatch(item["identifier"]))
                or item["credential_type"] in ("AWS_SERVICE_SPECIFIC_CREDENTIAL", "AWS_API_GATEWAY_API_KEY",
                                               "AWS_APPSYNC_API_KEY", "AWS_IVS_STREAM_KEY", "AWS_LOCATION_API_KEY")):
            out.setdefault(item["identifier"], []).append(location(item))
    return out


def _report_page(observed, results, blockers, location, *, offset, limit, source_type, origin, private_aliases):
    """발급 자격증명을 한 번씩 센 뒤 표시 필터와 페이지를 적용한다."""
    issued = {row.get("entity_id") or (row["credential_type"], row["identifier"]) for row in results.rows
              if row["origin"] == "ISSUANCE" and row["issued"].get("evidence") != "SESSION_ISSUED"}
    results.counts["issued"] = len(issued)
    results.counts["complete"] = "REPORT_LIMIT_REACHED" not in blockers
    results.rows = [row for row in results.rows if (not origin or row["origin"] == origin)
                   and (not source_type or source_type in row.get("source_types", []))]
    return {"summary": results.counts,
            "connections": observed.states, "root_status": [location(item) for item in observed.roots],
            **({"aws_context": [location(item) for item in observed.aws_context],
                # 접근 키 ID마다 읽은 모든 끝난 실행의 IAM 발급 행 — 최근 완전한 수집에서 사라졌는지 보는 데 쓴다(자격증명 목록)
                "aws_key_listings": _key_listings(observed.inventory, location)} if private_aliases else {}),
            "items": results.rows[offset:offset + limit], "total": len(results.rows), "offset": offset, "limit": limit}
