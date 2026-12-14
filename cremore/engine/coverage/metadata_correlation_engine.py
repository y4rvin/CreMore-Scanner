"""
발급자 인벤토리와의 수동 연결(값·식별자·후보 근거)

콘텐츠 위치로 발급자를 알 수 없다(GitHub 토큰이 Notion에 있을 수 있다). 명시적인 공유 식별자나 호환되는 keyed
값 비교만 발급 객체를 연결한다. 이 모듈은 발견한 자격증명으로 인증하지 않는다.

finding_links의 순서
1. finding의 노출에서 연결 키·미검증 참조·인증된 App·관련 경보 원천을 모음
2. 후보 인벤토리 행을 모음: 자격증명 SaaS·클라우드의 발급 목록, 같은 키를 가진 다른 SaaS·클라우드 항목, App 맥락, 일치 snapshot
3. 행마다 근거를 정함(VALUE > IDENTIFIER > OWNER > CANDIDATE)
    3-1. 같은 소유자는 같은 토큰이 아니다(OWNER). GitHub SSO 승인 ID가 정확히 같을 때만 IDENTIFIER로 올린다
    3-2. 근거가 하나도 없는 행(CANDIDATE·NONE)은 버린다. 응답의 total도 남은 행 수다
4. 보이는 페이지에만 실행·수집 상세, 사용 횟수, 조직 접근 신호를 붙임
"""

from __future__ import annotations

import logging
import re
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit

from cremore.config import (
    METADATA_CORRELATION_MAX_ACTIVITY_SUMMARIES,
    METADATA_CORRELATION_MAX_INVENTORY_ROWS,
    METADATA_FINDING_LINK_PAGE_SIZE,
    METADATA_OPERATION_REPORT_LIMIT,
)
from cremore.engine.coverage import issuer_link_engine as issuer_links
from cremore.engine.coverage import provider_correlation_engine as provider_modules
from cremore.engine.coverage.coverage_model import SCHEME
from cremore.engine.coverage.coverage_store import CoverageError
from cremore.engine.coverage.fact_tree_engine import unpack_facts
from cremore.utils.logger import STACK_ONLY
from cremore.utils.time_format import utc

logger = logging.getLogger(__name__)
github_credentials = provider_modules.github_credential_correlation()
GITHUB_SCHEME = provider_modules.github_token_digest().SCHEME

# 노출 자격증명의 provider → 그 발급 목록을 가진 인벤토리 SaaS·클라우드
INVENTORY_PROVIDERS = {"gcp": "gcp", "github": "github"}
MAX_INVENTORY_ROWS = METADATA_CORRELATION_MAX_INVENTORY_ROWS
MAX_ACTIVITY_SUMMARIES = METADATA_CORRELATION_MAX_ACTIVITY_SUMMARIES
_DIGEST = re.compile(r"[a-f0-9]{64}")


def current_issuer_observation(entity, connection, *, now):
    """
    발급 entity의 관측이 지금도 현재 수집 근거인지(값 일치·실제 유효성과는 별개)

    켜진 연결의 현재 revision에서 끝난 COMPLETE·PARTIAL 실행이 freshness_hours 안에 관측했고, 그 연결의
    수집 상태가 같은 실행을 가리키며 범위 변경·오래됨 이유가 없어야 한다.

    Args:
        entity: metadata entity 행 (observation_run·collections 포함)
        connection: 관측한 연결 행 (없으면 False)
        now: 기준 시각

    Returns:
        bool: 현재 근거면 True
    """
    run = entity.get("observation_run") or {}
    if (not connection or not connection["enabled"] or run.get("connection_id") != connection["id"]
            or run.get("revision") != connection["revision"] or run.get("status") not in {"COMPLETE", "PARTIAL"}
            or not run.get("finished_at")):
        return False
    freshness = timedelta(hours=connection["spec"]["freshness_hours"])
    if any(not observed or utc(observed) + freshness < now
           for observed in (run.get("started_at"), entity.get("observed_at"))):
        return False
    return any(collection["connection_id"] == connection["id"] and collection["enabled"]
               and collection["latest_run_id"] == run.get("id")
               and collection["status"] in {"COMPLETE", "PARTIAL"}
               and not set(collection["reasons"]) & {"CONNECTION_SCOPE_CHANGED", "STALE_COLLECTION"}
               for collection in entity["collections"])


def issuer_observation_evidence(store, entity, connection, *, now, cache=None):
    """
    발급 entity의 관측 근거와, 최신 완전 목록에서 빠졌는지

    목록에서 빠진 것은 현재 발급자 상태와 별개이며 폐기 근거가 아니다. 이전 실행과 최신 완전 실행이 같은 범위를
    같은 원천으로 모두 읽었을 때만 NOT_IN_LATEST_COMPLETE_LISTING 이유를 붙인다.

    Args:
        store: MetadataStore
        entity: metadata entity 행
        connection: 관측한 연결 행
        now: 기준 시각
        cache: 실행 상세 캐시 (같은 요청 안에서 다시 읽지 않도록)

    Returns:
        dict: current_evidence·provider_time·state·source(EXPORT·ISSUER_INVENTORY)·reasons·complete_evidence
    """
    current = current_issuer_observation(entity, connection, now=now)
    summary = entity.get("summary") or {}
    observed = entity.get("observation_run") or {}
    snapshot = summary.get("provenance", {}).get("provider_generated_at") or observed.get("started_at")
    result = {"current_evidence": current, "provider_time": snapshot,
              "state": summary.get("normalized_state"),
              "source": "EXPORT" if summary.get("provenance", {}).get("operation") == "github.inventory" else "ISSUER_INVENTORY",
              "reasons": [] if current else ["ISSUER_OBSERVATION_NOT_CURRENT"],
              "complete_evidence": False}
    if not connection or not connection["enabled"] or observed.get("revision") != connection["revision"]:
        return result
    collection = next((item for item in entity.get("collections", [])
                       if item["connection_id"] == connection["id"]), None)
    if (not collection or collection["status"] != "COMPLETE" or collection.get("reasons")
            or not collection.get("finished_at") or not collection.get("started_at")
            or utc(collection["started_at"]) + timedelta(hours=connection["spec"]["freshness_hours"]) < now):
        return result
    cache = cache if cache is not None else {}

    def run_detail(run_id):
        if run_id not in cache:
            cache[run_id] = store.run_detail(run_id, record_type="operation_report", limit=METADATA_OPERATION_REPORT_LIMIT)
        return cache[run_id]

    latest = run_detail(collection["latest_run_id"])
    run = latest["run"]
    if (run["connection_id"] != connection["id"] or run["revision"] != connection["revision"]
            or run["status"] != "COMPLETE" or run.get("reasons")):
        return result
    if current:
        result["complete_evidence"] = summary.get("state_basis") == "PROVIDER_REPORTED"
        return result
    if (observed.get("connection_id") != connection["id"] or not observed.get("finished_at")
            or observed.get("id") == run["id"] or observed.get("status") not in {"COMPLETE", "PARTIAL"}):
        return result
    previous = run_detail(observed["id"])
    prior = previous["run"]
    if (prior["contract"].get("scope_digest") != run["contract"].get("scope_digest")
            or utc(prior["started_at"]) > utc(run["started_at"])):
        return result
    reports = latest["records"]
    if reports["total"] != len(reports["items"]):
        return result
    operation = summary.get("provenance", {}).get("operation")
    matching = [item["body"] for item in reports["items"]
                if item["body"].get("scope") == summary.get("scope")
                and item["body"].get("purpose") == entity.get("purpose")
                and item["body"].get("provenance", {}).get("operation") == operation]
    if not operation or not matching or any(item["status"] != "COMPLETE" or item.get("reasons") for item in matching):
        return result
    prior_reports = previous["records"]
    if prior_reports["total"] != len(prior_reports["items"]):
        return result
    sources = {item["body"].get("provenance", {}).get("resource_id") for item in prior_reports["items"]
               if item["body"].get("scope") == summary.get("scope")
               and item["body"].get("provenance", {}).get("operation") == operation}
    if not sources or not sources <= {item.get("provenance", {}).get("resource_id") for item in matching}:
        return result
    result["reasons"] = ["NOT_IN_LATEST_COMPLETE_LISTING"]
    return result


def _owner_values(facts, parent=""):
    """발급 객체의 사실이 밝힌 소유자 ID·로그인(GitHub login, owner·creator의 id·login)"""
    for fact in facts or []:
        name = fact.get("name")
        owner = (not parent and name == "login") or (parent in ("owner", "creator") and name in ("id", "login"))
        if owner and fact.get("value") not in (None, ""):
            yield str(fact["value"]).casefold()
        yield from _owner_values(fact.get("children"), name)


def _verified_owners(exposures, provider):
    """
    발견 토큰을 검증했을 때 SaaS·클라우드가 알려 준 소유자와 그 host

    소유자 ID는 인스턴스마다 다르므로 GitHub는 host도 남긴다. host가 None이면 인스턴스가 하나인 SaaS·클라우드다.
    """
    verified = [e.metadata for e in exposures if (e.metadata or {}).get("verification_state") in ("verified", "restricted")]
    owners = {str(m[key]).casefold() for m in verified for key in ("verification_owner_id", "verification_owner_name")
              if m.get(key)}
    hosts = ({str(m["verification_host"]).lower() for m in verified if m.get("verification_host")}
             if provider == "github" else None)
    return owners, hosts


def _compatible(meta, match):
    """비교 근거가 노출 digest와 같은 설치 키·탐지 엔진·정책으로 만들어졌는지"""
    private = meta.get("issuer_comparison") or {}
    return bool(private.get("key_id") and private["key_id"] == match.get("key_id")
                and meta.get("coverage_engine_digest") == match.get("engine_digest")
                and meta.get("coverage_policy_digest") == match.get("policy_digest")
                and match.get("material_kind") == "credential")


def latest_token_use(store, findings):
    """각 발견의 검증된 GitHub 토큰 지문과 호환되는 사용 근거 중 가장 최근 시각을 찾는다."""
    owners = {}
    for fid, exposures in findings:
        for exposure in exposures:
            digest = ((exposure.metadata or {}).get("issuer_comparison") or {}).get("github_token_digest")
            if digest:
                owners.setdefault(digest, {}).setdefault(fid, []).append(exposure)
    latest = {}
    if owners:
        for batch in store.token_activity_batches(owners):
            by_digest = {}
            for row in batch:
                digest = (row["body"].get("value_match") or {}).get("fingerprint")
                by_digest.setdefault(digest, []).append(row)
            for digest, rows in by_digest.items():
                for fid, exposures in owners[digest].items():
                    evidence = _token_activity(store, exposures, set(), rows=rows)
                    if evidence:
                        at = datetime.fromisoformat(evidence["last_seen_at"])
                        if fid not in latest or at > latest[fid]:
                            latest[fid] = at
    return {fid: at.isoformat() for fid, at in latest.items()}


def _token_activity(store, exposures, reasons, *, rows=None):
    """
    GitHub 감사 로그가 바로 이 토큰으로 했다고 기록한 항목 요약

    SaaS·클라우드가 알려 준 값이며 수집 기간, 보존 기간, GitHub Git 이벤트 7일 한도에 묶인다. 항목이 없다는 것은
    토큰을 쓰지 않았다는 증거가 아니다.
    """
    digests = {}
    for exposure in exposures:
        digest = ((exposure.metadata or {}).get("issuer_comparison") or {}).get("github_token_digest")
        if digest:
            digests.setdefault(digest, []).append(exposure.metadata)
    if not digests:
        return None
    if rows is None:
        rows = store.token_activity(digests, limit=MAX_ACTIVITY_SUMMARIES)
    if len(rows) >= MAX_ACTIVITY_SUMMARIES:
        reasons.add("TOKEN_ACTIVITY_LIMIT_REACHED")
    entries, first, last, values = set(), None, None, {"action": set(), "repo": set(), "actor": set()}
    for row in rows:
        match = row["body"].get("value_match") or {}
        if (match.get("evidence") != "PROVIDER_DIGEST" or match.get("scheme") != GITHUB_SCHEME
                or not any(_compatible(meta, match) for meta in digests.get(match.get("fingerprint"), []))):
            continue
        facts = unpack_facts(row["body"].get("facts") or [])
        # 기존 행이나 기계 제출 사실은 이 요약 계약이 목록을 기대해도 스칼라일 수 있다. 그런 행은 사용을 입증하지 않는다.
        if any(not isinstance(facts.get(name, []), list)
               or any(not isinstance(value, str) for value in facts.get(name, []))
               for name in ("_document_id", "action", "repo", "actor")):
            reasons.add("TOKEN_ACTIVITY_FACTS_INVALID")
            continue
        try:
            seen = datetime.fromisoformat(facts["first_seen_at"]), datetime.fromisoformat(facts["last_seen_at"])
        except (KeyError, TypeError, ValueError) as exc:
            logger.debug("_token_activity: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            continue
        if seen[0].tzinfo is None or seen[1].tzinfo is None:
            continue
        # 수집 기간이 겹치면 같은 항목을 다시 읽으므로 한 번만 센다.
        entries.update(document for document in facts.get("_document_id") or [] if isinstance(document, str))
        first, last = min(filter(None, (first, seen[0]))), max(filter(None, (last, seen[1])))
        for name, found in values.items():
            found.update(value for value in facts.get(name) or [] if isinstance(value, str))
    if not entries:
        reasons.add("NO_TOKEN_ACTIVITY_COLLECTED")
        return None
    return {"events": len(entries), "first_seen_at": first.isoformat(), "last_seen_at": last.isoformat(),
            "actions": sorted(values["action"])[:32], "repositories": sorted(values["repo"])[:32],
            "actors": sorted(values["actor"])[:32]}


def _link(row, credential, exposures, links=None, bridge_index=None):
    """
    인벤토리 행과 노출 자격증명의 근거 (evidence, basis)만 돌려줌(내부 비교 지문은 돌려주지 않는다)

    links는 노출의 연결 키(issuer_links.exposure_links)다. 행도 같은 키를 가리키면 그 basis가 밝힌 근거로
    바로 이 자격증명을 식별한다.
    """
    if row.get("purpose") not in (None, "issuer_inventory"):
        return "CANDIDATE", "NONE"
    if bridge_index:
        audit_bridge = provider_modules.github_audit_bridge()

        if audit_bridge.match(row, bridge_index) is not None:
            return "VALUE", "AUDIT_TOKEN_ID_BRIDGE"
    if links and (shared := issuer_links.entity_links(row) & links.keys()):
        return "IDENTIFIER", links[min(shared)]
    return value_link(row, credential, exposures)


def value_link(row, credential, exposures):
    """
    공유 값 근거로 인벤토리 행과 노출을 비교

    탐지기 라벨은 불투명 비밀의 바이트를 바꾸지 않으므로, AWS가 아닌 유형은 credential_type이 달라도 값 지문이
    같으면 일치로 본다. 비교 계약(설치 키·엔진·정책)이 노출과 같아야 한다.

    Args:
        row: 인벤토리 entity 행
        credential: 노출 자격증명
        exposures: 그 자격증명의 노출 목록

    Returns:
        tuple: ('VALUE', 'PROVIDER_DIGEST' | 'VALUE_FINGERPRINT') 또는 ('CANDIDATE', 'NONE')
    """
    match = (row.get("summary") or {}).get("value_match") or {}
    if not _DIGEST.fullmatch(str(match.get("fingerprint", ""))):
        return "CANDIDATE", "NONE"
    for exposure in exposures:
        meta = exposure.metadata or {}
        private = meta.get("issuer_comparison") or {}
        if not _compatible(meta, match):
            continue
        if (match.get("evidence") == "PROVIDER_DIGEST" and match.get("scheme") == GITHUB_SCHEME
                and row["provider"] == "github" and match.get("credential_type") == credential.credential_type == "GITHUB_TOKEN"
                and private.get("github_token_digest") == match["fingerprint"]):
            return "VALUE", "PROVIDER_DIGEST"
        if (match.get("evidence") == "VALUE" and match.get("scheme") == SCHEME
                and (match.get("credential_type") == credential.credential_type or not credential.credential_type.startswith("AWS_"))
                and credential.fingerprint == match["fingerprint"]):
            return "VALUE", "VALUE_FINGERPRINT"
    return "CANDIDATE", "NONE"


def association(row, credential, exposures):
    """
    서명 키·App 관계(두 자격증명이 같다는 뜻이 아니다)

    Args:
        row: 인벤토리 entity 행
        credential: 노출 자격증명
        exposures: 그 자격증명의 노출 목록

    Returns:
        dict | None: 관계(match_basis·reason), GitHub가 아니거나 관계가 없으면 None
    """
    if row.get("provider") == "github":
        app_association = provider_modules.github_identity_link().app_association

        if related := app_association(row, credential, exposures):
            return related
    return None


# classic PAT의 대상 종류 값은 아직 측정한 적이 없다. 모르는 종류 값이 오면 신호로 쓰지 않는다(fail closed).


def finding_links(store, repo, finding_id, *, offset=0, limit=METADATA_FINDING_LINK_PAGE_SIZE, now=None, include_removed=False):
    """
    finding의 자격증명과 발급자 인벤토리 항목의 연결(순서는 모듈 설명)

    오탐으로 처리한 finding·노출은 연결하지 않는다. 검증은 하지 않는다(verification=NOT_PERFORMED).

    Args:
        store: MetadataStore
        repo: 저장소
        finding_id: finding ID (없으면 FINDING_NOT_FOUND)
        offset: 결과 행 시작 위치
        limit: 결과 행 수
        now: 기준 시각 (없으면 현재 UTC)
        include_removed: True면 REMOVED 노출도 근거로 씀

    Returns:
        dict: items(근거 순 연결 항목)·total·evidence(LINKED·CANDIDATE·NONE)·일치 수·reasons,
        있으면 token_activity·related_sources
    """
    now = now or datetime.now(UTC)
    finding = repo.get_finding(finding_id)
    if finding is None:
        raise CoverageError("FINDING_NOT_FOUND")
    credential = repo.get_credential(finding.credential_id)
    if credential is None:
        raise CoverageError("CREDENTIAL_NOT_FOUND")
    exposures = [item for item in repo.exposures_for_credential(finding.credential_id)
                 if item.status != "FALSE_POSITIVE" and (include_removed or item.status != "REMOVED")]
    if finding.workflow_status == "FALSE_POSITIVE":
        exposures = []
    # 1. 노출에서 연결 키·참조·App·관련 경보 원천
    provider = INVENTORY_PROVIDERS.get(credential.provider or "", "")
    kind = "credential"
    links = issuer_links.exposure_links(credential, exposures)
    references = issuer_links.exposure_references(exposures)
    authenticated_apps = provider_modules.github_identity_link().authenticated_apps

    apps = authenticated_apps(credential, exposures)
    github_candidates = bool(credential.fingerprint and not credential.credential_type.startswith("AWS_"))
    related_alerts = provider_modules.github_alert_link().related_alerts

    alert_sources = []
    source_connections = repo.list_connections()
    for exposure in exposures:
        meta = exposure.metadata or {}
        for source in related_alerts(credential, exposure, source_connections,
                                    key_id=(meta.get("issuer_comparison") or {}).get("key_id"),
                                    engine_digest=meta.get("coverage_engine_digest"),
                                    policy_digest=meta.get("coverage_policy_digest")):
            if source not in alert_sources:
                alert_sources.append(source)
    result = {"schema_version": 2, "finding_id": str(finding_id),
              "credential_type": credential.credential_type, "provider": provider,
              "object_kind": kind, "origins": [], "evidence": "NONE", "items": [],
              "total": 0, "offset": offset, "limit": limit, "match_count": 0,
              "value_match_count": 0, "identifier_match_count": 0, "reasons": []}
    if alert_sources:
        result["related_sources"] = alert_sources
    if not (provider or links or references or apps or github_candidates or alert_sources) or not exposures:
        result["reasons"] = ["PROVIDER_HAS_NO_MANAGED_INVENTORY" if not (provider or links)
                             else "NO_CURRENT_EXPOSURE"]
        return result
    reasons, rows, page, bridge_index, bridge_events = _candidate_rows(
        store, credential, exposures, provider, kind, links, references, apps, github_candidates, result)
    linked, token_matches = _classify_links(
        store, rows, credential, exposures, provider, links, references, bridge_index, bridge_events, reasons)
    # 아무 근거도 없는 발급 항목(같은 서비스·종류라는 것뿐)은 보이지 않는다 — 일치·같은 소유 계정·관계만 남긴다
    linked = [item for item in linked if item[1:] != ("CANDIDATE", "NONE")]
    result["value_match_count"] = sum(evidence == "VALUE" for _, evidence, _ in linked)
    result["identifier_match_count"] = sum(evidence == "IDENTIFIER" and not token_matches.get(row["id"], {}).get(
        "same_token_entity_id") for row, evidence, _ in linked)
    result["owner_match_count"] = sum(evidence == "OWNER" for _, evidence, _ in linked)
    if result["owner_match_count"]:
        reasons.add("OWNER_MATCH_IS_NOT_A_TOKEN_MATCH")
    result["match_count"] = result["value_match_count"] + result["identifier_match_count"]
    if rows and not result["match_count"]:
        reasons.add("NO_SHARED_MATCHING_EVIDENCE")
    if not rows:
        reasons.add("NO_MANAGED_OBJECT_COLLECTED" if provider or links or references or apps
                    or alert_sources else "PROVIDER_HAS_NO_MANAGED_INVENTORY")
    items = _shown_links(store, linked, token_matches, bridge_events, now, offset, limit)
    result.update(items=items, total=len(linked), inventory_total=page["total"],
                  evidence="LINKED" if result["match_count"] else "CANDIDATE" if linked else "NONE",
                  reasons=sorted(reasons))
    return result


def _candidate_rows(store, credential, exposures, provider, kind, links, references, apps, github_candidates, result):
    """발급 목록과 정확한 공유 키·App·snapshot 후보를 예산 안에서 모은다.

    Args:
        store: 관측·실행을 읽고 쓰는 coverage 저장소.
        credential: 노출 자격증명과 검증 사실.
        exposures: 그 자격증명의 노출 레코드.
        provider: 발급 SaaS·클라우드 식별자.
        kind: 비교할 발급 자격증명 종류.
        links: 발급 객체와 노출 사이의 기존 링크.
        references: 비교할 발급 객체 참조.
        apps: GitHub App 관계 후보.
        github_candidates: GitHub 소유자·토큰 판정에서 얻은 후보.
        result: 후보 부족·잘림 등을 누적할 응답.

    Returns:
        tuple: 사유 집합, 후보 행, 원천 페이지, 감사 신호 색인과 감사 사건.
    """
    # 2. 후보 인벤토리 행
    reasons = {"ISSUER_INSTALLATION_NOT_INFERRED_FROM_CONTENT"}
    # 한계: 크기 제한이 있는 인벤토리 스캔이다. 이 읽기 경로가 비싸지면 비교 근거에 색인을 둔다.
    # 잘린 인벤토리는 부재 근거가 아니다. 행별 실행·수집 상세 없이 한 번만 읽는다(상세를 붙인
    # 페이지 읽기 20번이 10,000행에서 약 1.3초). 순위에는 entity와 요약만 필요하고 상세는 아래에서 보이는 페이지에만 붙인다.
    page = (store.inventory(provider=provider, object_kind=kind, purpose="issuer_inventory",
                            offset=0, limit=MAX_INVENTORY_ROWS, details=False)
            if provider else {"items": [], "total": 0})
    rows = page["items"]
    if page["total"] > len(rows):
        reasons.add("CANDIDATE_LIMIT_REACHED")
    # 키는 인벤토리 SaaS·클라우드를 가리키며 그 안의 어떤 종류(공개키, App)든 가리킬 수 있다. 자격증명 자기 후보 밖에서는
    # 같은 키를 가진 항목만 합류한다.
    seen = {row["id"] for row in rows}
    for named in sorted(issuer_links.providers(links.keys() | references.keys())):
        other = store.inventory(provider=named, purpose="issuer_inventory", offset=0, limit=MAX_INVENTORY_ROWS,
                                details=False)
        if other["total"] > len(other["items"]):
            reasons.add("CANDIDATE_LIMIT_REACHED")
        rows.extend(row for row in other["items"]
                    if row["id"] not in seen and issuer_links.entity_links(row) & (links.keys() | references.keys()))
        seen.update(row["id"] for row in rows)
    # App 인증 성공에는 고유한 서명 키 신원이 없다. 그 App 맥락만 정확히 읽고 일치 연결 키는 만들지 않는다.
    if len(apps) > 100:
        reasons.add("CANDIDATE_LIMIT_REACHED")
    remaining = MAX_INVENTORY_ROWS
    for origin, object_id in sorted(apps)[:100]:
        if not remaining:
            reasons.add("CANDIDATE_LIMIT_REACHED")
            break
        other = store.inventory(provider="github", object_kind="context", purpose="issuer_inventory",
                                origin=origin, q=object_id, offset=0, limit=remaining, details=False)
        if other["total"] > len(other["items"]):
            reasons.add("CANDIDATE_LIMIT_REACHED")
        remaining -= len(other["items"])
        rows.extend(row for row in other["items"] if row["id"] not in seen and row["object_id"] == object_id
                    and association(row, credential, exposures))
        seen.update(row["id"] for row in rows)
    if github_candidates:
        other = store.inventory(provider="github", object_kind="context", purpose="issuer_inventory",
                                offset=0, limit=MAX_INVENTORY_ROWS, details=False)
        if other["total"] > len(other["items"]):
            reasons.add("CANDIDATE_LIMIT_REACHED")
        rows.extend(row for row in other["items"] if row["id"] not in seen and association(row, credential, exposures))
        seen.update(row["id"] for row in rows)
    bridge_index, bridge_events = {}, {}
    if credential.credential_type == "GITHUB_TOKEN":
        snapshots = store.snapshot_matches({
            (exposure.metadata.get("issuer_comparison") or {}).get("github_token_digest")
            for exposure in exposures} - {None}, limit=MAX_INVENTORY_ROWS)
        # snapshot 행의 신원은 일부러 인벤토리에서 뺀다. 호환되는 정확한 값 일치만 노출 근거로 되살릴 수 있다.
        rows.extend(row for row in snapshots["items"] if _link(row, credential, exposures)[0] == "VALUE")
        if snapshots["truncated"]:
            reasons.add("CANDIDATE_LIMIT_REACHED")
        audit_bridge = provider_modules.github_audit_bridge()

        metas = [exposure.metadata or {} for exposure in exposures]
        digests = {(meta.get("issuer_comparison") or {}).get("github_token_digest") for meta in metas} - {None, ""}
        activity_rows = store.token_activity(digests, limit=MAX_ACTIVITY_SUMMARIES + 1) if digests else []
        if len(activity_rows) <= MAX_ACTIVITY_SUMMARIES:
            bridge_index = audit_bridge.bindings(activity_rows, metas)
        else:
            reasons.add("TOKEN_ACTIVITY_LIMIT_REACHED")
        activity = _token_activity(store, exposures, reasons, rows=activity_rows[:MAX_ACTIVITY_SUMMARIES])
        if activity is not None:
            result["token_activity"] = activity
    return reasons, rows, page, bridge_index, bridge_events


def _classify_links(store, rows, credential, exposures, provider, links, references, bridge_index, bridge_events, reasons):
    """값·식별자·소유자·후보 순으로 근거를 분류하고 안정 정렬한다.

    Args:
        store: 관측·실행을 읽고 쓰는 coverage 저장소.
        rows: 분류할 발급 관측 행.
        credential: 노출 자격증명과 검증 사실.
        exposures: 그 자격증명의 노출 레코드.
        provider: 발급 SaaS·클라우드 식별자.
        links: 발급 객체와 노출 사이의 기존 링크.
        references: 비교할 발급 객체 참조.
        bridge_index: 감사 신호와 발급 객체를 잇는 색인.
        bridge_events: 관계가 확인된 감사 사건.
        reasons: 근거가 제한된 사유를 누적할 집합.

    Returns:
        tuple: 근거 종류와 안정 정렬을 적용한 링크, 정확히 일치한 토큰 근거.
    """
    audit_bridge = provider_modules.github_audit_bridge()

    # 3. 행마다 근거
    owners, owner_hosts = _verified_owners(exposures, provider)
    linked = []
    for row in rows:
        evidence, basis = _link(row, credential, exposures, links, bridge_index)
        if basis == "AUDIT_TOKEN_ID_BRIDGE":
            bridge_events[row["id"]] = audit_bridge.match(row, bridge_index)["events"]
        related = association(row, credential, exposures)
        if related:  # GitHub app_association·resource_association만
            evidence, basis = "CANDIDATE", related["match_basis"]
            reasons.add("RESOURCE_ASSOCIATION_NOT_TOKEN_IDENTITY")
            if related.get("reason"):
                reasons.add(related["reason"])
        if evidence == "CANDIDATE" and (named := issuer_links.entity_links(row) & references.keys()):
            basis = references[min(named)]
            reasons.add("ENCRYPTED_PRIVATE_KEY_NOT_VERIFIED")
        if (evidence == "CANDIDATE" and owners
                and (owner_hosts is None or (urlsplit(row["origin"]).hostname or "").lower() in owner_hosts)
                and owners & set(_owner_values((row.get("summary") or {}).get("facts")))):
            # 3-1. 같은 소유자라고 같은 토큰인지는 입증되지 않는다.
            evidence, basis = "OWNER", "PROVIDER_REPORTED_OWNER"
        linked.append((row, evidence, basis))
    token_matches = github_credentials.github_owner_token_matches(store, linked, reasons)
    linked = [(row, "IDENTIFIER", "SSO_AUTHORIZED_CREDENTIAL_ID")
              if evidence in {"OWNER", "CANDIDATE"} and token_matches.get(row["id"], {}).get("token_match") == "SAME_TOKEN"
              else (row, evidence, basis) for row, evidence, basis in linked]
    linked.sort(key=lambda item: {"VALUE": 0, "IDENTIFIER": 1, "OWNER": 2, "CANDIDATE": 3}[item[1]])
    return linked, token_matches


def _shown_links(store, linked, token_matches, bridge_events, now, offset, limit):
    """표시할 페이지에만 현재 관측·사용·조직 접근 근거를 붙인다.

    Args:
        store: 관측·실행을 읽고 쓰는 coverage 저장소.
        linked: 분류와 안정 정렬을 마친 링크.
        token_matches: 노출 토큰과 정확히 연결된 감사 근거.
        bridge_events: 관계가 확인된 감사 사건.
        now: 최신성 판정의 기준 시각.
        offset: 표시할 첫 결과의 위치.
        limit: 표시할 최대 결과 수.

    Returns:
        list[dict]: 선택한 페이지에만 추가 사실을 붙인 공개 링크.
    """
    # 4. 보이는 페이지에만 상세·사용 횟수·조직 접근 신호
    shown = linked[offset:offset + limit]
    store.inventory_details([row for row, _, _ in shown if "observation_run" not in row])
    usage = store.usage_counts([row["id"] for row, _, _ in shown])
    connections = {row["id"]: row for row in store.list_connections()} if shown else {}
    observation_cache = {}
    access_signals = github_credentials.github_sso_audit_signals(
        store, [row for row, evidence, _ in shown if evidence in {"VALUE", "IDENTIFIER"}])
    items = []
    for row, evidence, basis in shown:
        stale = {reason for collection in row["collections"] for reason in collection["reasons"]}
        observation = issuer_observation_evidence(
            store, row, connections.get((row["observation_run"] or {}).get("connection_id")),
            now=now, cache=observation_cache)
        stale.update(observation["reasons"])
        token_match = token_matches.get(row["id"], {}) if evidence in {"OWNER", "IDENTIFIER"} else {}
        if evidence == "OWNER":
            token_match = token_match or {"token_match": "UNCONFIRMED"}
            stale.add("GITHUB_CLASSIC_PAT_DIFFERENT_TOKEN_ID" if token_match["token_match"] == "DIFFERENT_TOKEN"
                      else "OWNER_MATCH_IS_NOT_A_TOKEN_MATCH")
        items.append({**{key: row[key] for key in (
            "provider", "origin", "tenant", "tenant_confirmed", "object_kind", "object_id", "purpose",
            "observed_at", "observation_run", "collections")},
            "entity_id": row["id"], "verification": "NOT_PERFORMED", "evidence": evidence,
            "match_basis": basis, **{key: value for key, value in observation.items() if key != "reasons"},
            **token_match,
            **({"inventory_scope": scope} if (scope := github_credentials.pat_inventory_scope(row)) else {}),
            "organization_access_signals": access_signals.get(row["id"], []) if evidence in {"VALUE", "IDENTIFIER"} else [],
            "usage_events": usage.get(row["id"], 0), "reasons": sorted(stale),
            **({"events": bridge_events[row["id"]]} if row["id"] in bridge_events else {})})
    return items
