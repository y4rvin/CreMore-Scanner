"""GitHub SSO 승인·Export·감사 로그의 정확한 자격증명 근거를 맞춘다.

1. 동일 호스트·조직·토큰 ID를 확인한다.
2. 완전한 전후 목록으로 승인 해제 신호를 검증한다.
3. 같은 소유자 후보와 정확한 같은 토큰 근거를 구분한다.
"""

from __future__ import annotations

import logging
import re
from datetime import datetime, timedelta

from cremore.config import (
    METADATA_CORRELATION_MAX_INVENTORY_ROWS,
)
from cremore.engine.coverage.fact_tree_engine import unpack_facts
from cremore.utils.logger import STACK_ONLY
from cremore.utils.time_format import utc

logger = logging.getLogger(__name__)
MAX_INVENTORY_ROWS = METADATA_CORRELATION_MAX_INVENTORY_ROWS


def _sso_token_family(credential_type):
    """SSO 승인 목록의 credential_type이 Export의 어느 토큰 종류인지 (토큰이 아니면 None)"""
    from cremore.engine.github.metadata.audit_link_engine import SSO_TYPES
    from cremore.engine.github.metadata.normalization_engine import INVENTORY_ID_TYPES

    family = SSO_TYPES.get(credential_type)
    return family if family in INVENTORY_ID_TYPES else None


def pat_observation_groups(entities):
    """같은 GitHub 호스트에서 종류와 토큰 ID로 Export·조직 PAT 관측을, 조직과 승인 ID로 SSO 관측을 묶는다."""
    from cremore.engine.github.host_engine import web_base
    from cremore.engine.github.metadata.audit_bridge_engine import positive_id
    from cremore.engine.github.metadata.normalization_engine import INVENTORY_ID_TYPES

    groups = {}
    for entity in entities:
        if (entity["provider"] != "github" or entity["object_kind"] != "credential"
                or entity["purpose"] != "issuer_inventory" or not entity["origin"]):
            continue
        summary, object_id = entity["summary"], entity["object_id"]
        operation = (summary.get("provenance") or {}).get("operation")
        if operation not in {"github.inventory", "github.org_fgpat", "github.org_fgpat_repositories", "github.org_sso"}:
            continue
        facts = unpack_facts(summary.get("facts") or [])
        if operation == "github.inventory":
            token = positive_id(facts.get("credential_id"))
            family = facts.get("credential_type")
            if (family not in INVENTORY_ID_TYPES or not token
                    or object_id != f"inventory:{family}:id:{token}"):
                continue
            key = family, token
        elif operation == "github.org_sso":
            parts = object_id.split(":")
            approval = positive_id(facts.get("credential_id"))
            if (not _sso_token_family(facts.get("credential_type")) or not approval or len(parts) != 3
                    or parts[0] != "sso" or not parts[1] or parts[2] != approval):
                continue
            # 승인 ID와 승인 대상 토큰 ID는 서로 다른 번호다.
            key = "sso", parts[1].casefold(), approval, positive_id(facts.get("authorized_credential_id"))
        else:
            token = positive_id(facts.get("token_id"))
            parts = object_id.split(":")
            if (not token or len(parts) != 3 or parts[0] != "fgpat" or not parts[1]
                    or parts[2] != positive_id(facts.get("id"))):
                continue
            key = "fine_grained_pat", token
        try:
            host = web_base(entity["origin"])
        except ValueError:
            continue
        groups.setdefault((host, *key), []).append(entity)
    return [group for group in groups.values() if len(group) > 1]


def pat_inventory_scope(entity):
    """GitHub가 보고한 발급 범위. 조직 이름은 승인 레코드의 조직을 쓴다."""
    if entity["provider"] != "github":
        return None
    summary = entity.get("summary") or {}
    operation = (summary.get("provenance") or {}).get("operation")
    scope = summary.get("scope") or {}
    if operation == "github.inventory" and scope.get("kind") == "enterprise" and scope.get("id"):
        return {"kind": "enterprise", "id": scope["id"]}
    parts = entity["object_id"].split(":")
    if (operation in {"github.org_fgpat", "github.org_fgpat_repositories", "github.org_sso"}
            and len(parts) == 3 and parts[0] in {"fgpat", "sso"} and parts[1]):
        return {"kind": "organization", "id": parts[1]}
    return None


def fine_grained_pat_parents(store, groups, *, limit):
    """같은 PAT 묶음 안에서 Export가 승인한 조직만 해당 엔터프라이즈 아래에 둔다."""
    from cremore.engine.github.metadata.audit_bridge_engine import positive_id

    exports, children = {}, []
    for group in groups:
        parents = {}
        org_rows = []
        for entity in group:
            scope = pat_inventory_scope(entity)
            if not scope:
                continue
            if scope["kind"] == "organization":
                org_rows.append((entity, scope["id"].casefold()))
            else:
                parents[entity["id"]] = scope["id"].casefold()
        if not parents or not org_rows:
            continue
        for entity in group:
            run = entity.get("observation_run") or {}
            if entity["id"] in parents and run.get("id") and run.get("status") in {"COMPLETE", "PARTIAL"}:
                exports[(run["id"], entity["object_id"])] = entity
        children.extend((row, org, parents) for row, org in org_rows)

    grants, truncated = _export_authorizations(store, exports, limit)
    if truncated:
        return {}
    approved = {}
    for entity, org, org_id in grants:
        approved.setdefault((entity["id"], org), set()).add(org_id)
    result = {}
    for row, org, parents in children:
        scope = row["summary"].get("scope") or {}
        org_id = positive_id(unpack_facts(row["summary"].get("facts") or []).get("organization_id"))
        matches = []
        for eid, enterprise in parents.items():
            ids = approved.get((eid, org), set())
            if (scope.get("kind") == "enterprise" and scope.get("id", "").casefold() == enterprise
                    or len(ids) == 1 and (not org_id or org_id in ids)):
                matches.append(eid)
        if len(matches) == 1:
            result[row["id"]] = matches[0]
    return result


def _github_sso_candidates(store, entities, *, limit):
    """
    SSO 승인 행과 Export 토큰 행(classic PAT·OAuth App·GitHub App 사용자 토큰)을 (origin, 종류, 토큰 ID, 조직)으로 맞춤

    SSO의 authorized_credential_id와 Export의 credential_id는 같은 토큰 ID다. Export의 credential_id는 종류가 다르면
    겹칠 수 있어 종류도 맞춘다. 토큰 ID를 비교하려면 Export 자신의 조직 승인 근거가 있어야 한다.

    Returns:
        tuple: (SSO 행별 키, 키별 Export entity ID와 승인 범위(엔터프라이즈·조직 ID) 집합, 승인 목록이 잘렸는지)
    """
    from cremore.engine.github.host_engine import web_base
    from cremore.engine.github.metadata.audit_bridge_engine import positive_id
    from cremore.engine.github.metadata.normalization_engine import INVENTORY_ID_TYPES

    sso, exports, tokens = {}, {}, {}
    for entity in entities:
        if entity["provider"] != "github" or entity.get("object_kind") != "credential":
            continue
        summary, object_id = entity.get("summary") or {}, entity["object_id"]
        facts = unpack_facts(summary.get("facts") or [])
        try:
            origin = web_base(entity["origin"]) if entity.get("origin") else None
        except ValueError as exc:
            logger.debug("_github_sso_candidates: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            continue
        if not origin:
            continue
        kind = facts.get("credential_type")
        if object_id.startswith("sso:") and (family := _sso_token_family(kind)):
            token = positive_id(facts.get("authorized_credential_id"))
            parts = object_id.split(":", 2)
            if token and len(parts) == 3 and parts[1]:
                sso[entity["id"]] = (origin, family, token, parts[1].casefold())
        elif (object_id.startswith("inventory:") and kind in INVENTORY_ID_TYPES and kind != "fine_grained_pat"
              and summary.get("provenance", {}).get("operation") == "github.inventory"
              and summary.get("scope", {}).get("kind") == "enterprise"):
            token = positive_id(facts.get("credential_id"))
            run = entity.get("observation_run") or {}
            if token and run.get("id") and run.get("status") in {"COMPLETE", "PARTIAL"}:
                exports[(run["id"], object_id)] = entity
                tokens[entity["id"]] = (origin, kind, token)
    if not exports:
        return sso, {}, False

    grants, truncated = _export_authorizations(store, exports, limit)
    candidates = {}
    for entity, org, org_id in grants:
        members = candidates.setdefault((*tokens[entity["id"]], org), {})
        enterprise = entity["summary"]["scope"]["id"].casefold()
        members.setdefault(entity["id"], set()).add((enterprise, org_id))
    return sso, candidates, truncated


def _export_authorizations(store, exports, limit):
    """선택한 Export 실행이 같은 범위·객체에 대해 명시적으로 보고한 조직 승인만 읽는다."""
    from cremore.engine.github.metadata.audit_bridge_engine import positive_id

    grants = []
    for run in {run for run, _ in exports}:
        for record_type, prefix in (("relation", ""), ("entity_observation", "inventoryAuthorization:")):
            page = store.record_page(run_id=run, record_type=record_type, object_prefix=prefix, limit=limit)
            if page["total"] > len(page["items"]):
                return [], True  # 읽지 못한 승인이 또 다른 일치 Enterprise 행을 만들 수 있다.
            for record in page["items"]:
                body = record["body"]
                if body.get("provenance", {}).get("operation") != "github.inventory":
                    continue
                facts = unpack_facts(body.get("facts") or [])
                entity = exports.get((run, facts.get("source_scope")))
                if not entity:
                    continue
                summary = entity["summary"]
                identity = summary.get("identity") or {}
                org, org_id = facts.get("organization"), positive_id(facts.get("organization_id"))
                if (facts.get("basis") != "PROVIDER_REPORTED_AUTHORIZATION" or not org_id
                        or not isinstance(org, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}", org)
                        or body.get("scope") != summary.get("scope")):
                    continue
                if record_type == "relation":
                    target = {**identity, "kind": "resource", "object_id": "organization:" + org_id}
                    if (body.get("subject") != identity or body.get("target") != target
                            or body.get("relation") != "can_access" or body.get("confidence") != "EXACT"
                            or body.get("match_basis") != "PROVIDER_EXPLICIT"):
                        continue
                else:
                    context = body.get("identity") or {}
                    if (context.get("kind") != "context" or any(context.get(key) != identity.get(key)
                            for key in ("provider", "origin", "tenant", "tenant_confirmed"))):
                        continue
                grants.append((entity, org.casefold(), org_id))
    return grants, False


def github_sso_inventory_evidence(store, entities, *, limit, representatives):
    """
    범위가 정해진, 모호하지 않은 SSO 승인과 Export 토큰의 일치(목록·finding 화면이 함께 씀)

    Args:
        store: MetadataStore
        entities: GitHub entity 행
        representatives: 동일한 PAT로 확인된 반복 관측의 대표 entity ID
        limit: 실행마다 읽을 레코드 상한

    Returns:
        tuple: (같은 토큰으로 확인한 Export ID, 조직 접근 신호, 후보 잘림 여부). 둘 다 같은 승인 목록을 사용한다.
    """
    sso, candidates, truncated = _github_sso_candidates(store, entities, limit=limit)
    parents = {}
    for key, exports in candidates.items():
        # 여러 수집에서 같은 승인을 보고해도 토큰·엔터프라이즈·조직 ID가 각각 하나여야 한다.
        if (len({representatives.get(eid, eid) for eid in exports}) == 1
                and len(set().union(*exports.values())) == 1):
            parents[key] = min(exports, key=str)
    links = {eid: parents[key] for eid, key in sso.items() if key in parents}
    signals = github_sso_audit_signals(store, entities, limit=limit, authorized=candidates)
    return links, signals, truncated


GITHUB_AUDIT_CLASSIC_KINDS = frozenset()


def github_sso_audit_signals(store, entities, *, limit=MAX_INVENTORY_ROWS, authorized=None):
    """
    Export classic PAT마다 GitHub 감사 로그의 조직 SSO 승인·해제 신호

    범위가 정해진 조직 접근 근거일 뿐 토큰 상태나 행위자 토큰의 신원이 아니다. 대상 종류가 확인되지 않은
    해제 이벤트는 앞뒤 완전 SSO 목록에서 그 토큰이 사라졌을 때만 CONFIRMED로 올린다.

    Args:
        store: MetadataStore
        entities: entity 행 (Export classic PAT만 신호를 받는다)
        limit: 연결·실행마다 읽을 레코드 상한
        authorized: 같은 목록에서 이미 확인한 Export 조직 승인

    Returns:
        dict: {entity ID: [신호(event_id·action·organization·시각·반영 지연·confidence·match_basis)]}
    """
    from cremore.engine.github.host_engine import web_base
    from cremore.engine.github.metadata.audit_bridge_engine import positive_id
    from cremore.engine.github.metadata.audit_link_engine import SSO_TYPES
    from cremore.engine.github.metadata.normalization_engine import SSO_AUTHORIZATION_ACTIONS

    if authorized is None:
        _, authorized, _ = _github_sso_candidates(store, entities, limit=limit)
    if not authorized:
        return {}
    exports = {entity["id"]: entity for entity in entities}
    connections = {}
    for connection in store.list_connections():
        if connection["spec"].get("provider") != "github" or not connection["enabled"]:
            continue
        try:
            origin = web_base(connection["spec"]["origin"])
        except ValueError as exc:
            logger.debug("github_sso_audit_signals: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            continue
        connections[connection["id"]] = (connection, origin)
    runs, lists = {}, {}

    def run_detail(run_id):
        if run_id not in runs:
            runs[run_id] = store.run_detail(run_id, record_type="entity_observation", limit=limit)
        return runs[run_id]

    def sso_lists(origin, organization, enterprise):
        # 조직의 SSO 승인 목록 관측을 시각 순으로: (시각, 완전한지, 행, 연결, 범위 digest, freshness_hours)
        key = origin, organization, enterprise
        if key in lists:
            return lists[key]
        result = []
        for cid, (connection, host) in connections.items():
            if host != origin:
                continue
            page = store.record_page(connection_id=cid, record_type="operation_report", limit=limit)
            if page["total"] != len(page["items"]):
                lists[key] = []
                return []
            for record in page["items"]:
                body = record["body"]
                if body.get("provenance", {}).get("operation") != "github.org_sso":
                    continue
                scope = body.get("scope") or {}
                if scope.get("kind") == "enterprise" and scope.get("id", "").casefold() != enterprise:
                    continue
                facts = unpack_facts(body.get("facts") or [])
                path = body.get("provenance", {}).get("resource_id", "")
                match = re.match(r"^/orgs/([^/]+)/", path)
                org = (match.group(1) if match else
                       scope.get("id") if scope.get("kind") == "organization" else facts.get("scope"))
                if not isinstance(org, str) or org.casefold() != organization:
                    continue
                detail = run_detail(record["run_id"])
                run = detail["run"]
                if not run.get("finished_at") or run.get("revision") != connection["revision"]:
                    continue
                at = utc(datetime.fromisoformat(body["provenance"]["observed_at"]))
                complete = (run["status"] == "COMPLETE" and not run.get("reasons")
                            and body["status"] == "COMPLETE" and not body.get("reasons")
                            and detail["records"]["total"] == len(detail["records"]["items"]))
                rows = [item["body"] for item in detail["records"]["items"]
                        if item["body"].get("provenance", {}).get("operation") == "github.org_sso"
                        and item["body"].get("scope") == scope
                        and (item["body"].get("identity") or {}).get("object_id", "").casefold().startswith(
                            "sso:" + organization + ":")]
                result.append((at, complete, rows, cid, run["contract"].get("scope_digest"),
                               connection["spec"]["freshness_hours"]))
        lists[key] = sorted(result, key=lambda item: item[0])
        return lists[key]

    def transitioned(origin, org, enterprise, token, occurred):
        # 이벤트 직전 완전 목록에 classic PAT로 하나 있었고 직후 완전 목록에서 사라졌는지(같은 연결·범위일 때만)
        history = sso_lists(origin, org, enterprise)
        before = [item for item in history if item[0] < occurred]
        after = [item for item in history if item[0] > occurred and item[1]]
        if not before or not after:
            return False
        prior, following = before[-1], after[0]
        if (not prior[1] or prior[0] + timedelta(hours=prior[5]) < occurred
                or prior[3:5] != following[3:5]
                or sum(item[0] == prior[0] for item in before) != 1
                or sum(item[0] == following[0] for item in after) != 1):
            return False

        def matches(rows):
            return [facts for row in rows if positive_id(
                (facts := unpack_facts(row.get("facts") or [])).get("authorized_credential_id")) == token]

        previous = matches(prior[2])
        return (len(previous) == 1 and SSO_TYPES.get(previous[0].get("credential_type")) == "classic_pat"
                and not matches(following[2]))

    signals = {}
    for cid, (connection, origin) in connections.items():
        page = store.record_page(connection_id=cid, record_type="provider_event", limit=limit)
        if page["total"] != len(page["items"]):
            continue  # 빠진 관측이 있으면 믿을 만한 첫 관측 지연을 계산할 수 없다.
        events = {}
        for record in page["items"]:
            body = record["body"]
            if body.get("event_type") not in SSO_AUTHORIZATION_ACTIONS or body.get("purpose") != "usage":
                continue
            run = run_detail(record["run_id"])["run"]
            snapshot = run["contract"].get("spec_snapshot") or {}
            try:
                historical_origin = web_base(snapshot["origin"]) if snapshot.get("origin") else None
            except ValueError as exc:
                logger.debug("github_sso_audit_signals: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
                continue
            # 나중에 실패한 실행이 이 이벤트의 첫 커밋 관측을 지우지 않는다.
            if historical_origin != origin or snapshot.get("tenant") != connection["spec"].get("tenant"):
                continue
            event_id = body["event_id"]
            observed = utc(datetime.fromisoformat(body["provenance"]["observed_at"]))
            if event_id not in events or observed < events[event_id][0]:
                events[event_id] = observed, body
        for event_id, (observed, body) in events.items():
            facts = unpack_facts(body.get("facts") or [])
            if ("oauth_credential_type" in facts
                    and facts["oauth_credential_type"] not in GITHUB_AUDIT_CLASSIC_KINDS):
                continue
            token, org = positive_id(facts.get("token_id")), facts.get("org")
            scope = body.get("scope") or {}
            if not token or not isinstance(org, str) or scope.get("kind") != "enterprise":
                continue
            enterprise = scope["id"].casefold()
            occurred = utc(datetime.fromisoformat(body["occurred_at"]))
            state = SSO_AUTHORIZATION_ACTIONS[body["event_type"]]
            confirmed = "oauth_credential_type" in facts
            basis = "AUDIT_TARGET_KIND" if confirmed else "TOKEN_ID_KIND_UNCONFIRMED"
            for eid in authorized.get((origin, "classic_pat", token, org.casefold()), ()):
                entity = exports[eid]
                if (entity["summary"].get("scope", {}).get("id", "").casefold() != enterprise
                        or entity.get("tenant", "").casefold() != connection["spec"].get("tenant", "").casefold()):
                    continue
                if not confirmed and state == "removed" and transitioned(origin, org.casefold(), enterprise, token, occurred):
                    confirmed, basis = True, "SSO_COMPLETE_LIST_TRANSITION"
                latency = (observed - occurred).total_seconds()
                signals.setdefault(eid, []).append({
                    "connection_id": str(cid), "event_id": event_id, "action": body["event_type"],
                    "organization": org, "occurred_at": occurred.isoformat(), "observed_at": observed.isoformat(),
                    "reflection_latency_seconds": latency if latency >= 0 else None,
                    "authorization_state": state, "confidence": "CONFIRMED" if confirmed else "CANDIDATE",
                    "match_basis": basis})
    for values in signals.values():
        values.sort(key=lambda item: (item["occurred_at"], item["connection_id"], item["event_id"]))
    return signals


def github_owner_token_matches(store, linked, reasons):
    """소유자·후보로 이어진 GitHub SSO 행이 정확히 연결된 classic PAT과 같은 토큰인지(SAME_TOKEN·DIFFERENT_TOKEN)

    Args:
        store: 인벤토리 세부와 SSO 연결 후보를 읽을 저장소.
        linked: 발급 행·연결 근거·기타 연결 정보를 담은 튜플 목록.
        reasons: 후보 조회가 잘렸을 때 사유를 추가할 집합.

    Returns:
        dict: SSO 엔티티 ID별 SAME_TOKEN·DIFFERENT_TOKEN 근거. 비교할 정확한 후보가 없거나 목록이 잘렸으면 빈 매핑.
    """
    exact = {row["id"] for row, evidence, _ in linked if evidence in {"VALUE", "IDENTIFIER"}}
    if not exact or not any(row["provider"] == "github" and row["object_id"].startswith("sso:")
                            and evidence in {"OWNER", "CANDIDATE"} for row, evidence, _ in linked):
        return {}
    entities = [row for row, _, _ in linked if row["provider"] == "github"]
    store.inventory_details([row for row in entities if row["object_id"].startswith("inventory:")
                             and "observation_run" not in row])
    sso, candidates, truncated = _github_sso_candidates(store, entities, limit=MAX_INVENTORY_ROWS)
    if truncated:
        reasons.add("CANDIDATE_LIMIT_REACHED")
        return {}
    # 다른 토큰이라는 판정(GITHUB_CLASSIC_PAT_DIFFERENT_TOKEN_ID)은 classic PAT끼리만 한다
    exact_tokens = {}
    for (origin, family, token, org), ids in candidates.items():
        if family == "classic_pat" and ids.keys() & exact:
            exact_tokens.setdefault((origin, org), set()).add(token)
    compared = {}
    for eid, (origin, family, token, org) in sso.items():
        if family != "classic_pat":
            continue
        same = candidates.get((origin, family, token, org), {})
        if len(same) == 1 and same.keys() & exact and len(next(iter(same.values()))) == 1:
            compared[eid] = {"token_match": "SAME_TOKEN", "same_token_entity_id": next(iter(same))}
        elif exact_tokens.get((origin, org)) and token not in exact_tokens[(origin, org)]:
            compared[eid] = {"token_match": "DIFFERENT_TOKEN"}
    return compared
