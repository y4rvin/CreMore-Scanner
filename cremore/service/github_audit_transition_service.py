"""같은 연결의 엔터프라이즈 감사 수집이 완전하게 대신하면 조직 감사만 끈다."""

import uuid
from datetime import UTC, datetime, timedelta

from cremore.engine.coverage.metadata_model import scope_matches
from cremore.engine.coverage.metadata_store import MetadataStore
from cremore.engine.github import onboarding_engine as github
from cremore.engine.onboarding.connection_store import ProviderConnectionStore, active_plans, atomic
from cremore.engine.onboarding.target_engine import records_of
from cremore.service import onboarding_service
from cremore.service.metadata_collection_service import pause_key
from cremore.utils.time_format import utc


def _covers(store, row, organizations, now):
    """현재 판·범위·주기의 최신 완전 실행이며 웹·Git 감사를 모두 읽었는지."""
    spec = row["spec"]
    options = spec.get("options", {})
    interval = spec.get("schedule_minutes", 0)
    if (not row["enabled"] or spec.get("provider") != "github" or options.get("mode") != "enterprise"
            or not options.get("include_audit_events") or options.get("audit_scope") == "organization"
            or not options.get("include_provider_hashes") or not interval):
        return False
    enterprise = spec.get("tenant")
    if not enterprise or spec.get("scopes") != [{"kind": "enterprise", "id": enterprise}]:
        return False
    if any(root["target"].get("enterprise") != enterprise or github.origin(root) != spec["origin"]
           for root in organizations):
        return False
    if store.repo.get_setting(pause_key(row["id"])):
        return False
    run = store.latest_run(row["id"])
    if (not run or run["status"] != "COMPLETE" or run["revision"] != row["revision"]
            or not run.get("finished_at") or not timedelta(0) <= now - utc(run["started_at"]) <= timedelta(minutes=interval)
            or not scope_matches(run["contract"], spec)):
        return False
    page = store.record_page(run_id=run["id"], record_type="operation_report")
    if page["next_offset"] is not None:
        return False
    streams = {}
    for entry in page["items"]:
        report = entry["body"]
        if report["scope"] == spec["scopes"][0]:
            streams[report["provenance"]["operation"]] = report
    return all(streams.get(name, {}).get("status") == "COMPLETE"
               and streams[name].get("pages", 0) > 0 for name in ("github.audit", "github.git_audit"))


def reconcile(repo, settings, *, now=None):
    """일정 처리 전에 성공 근거를 확인해 조직 감사 계획만 줄인다. 부모부터 잠가 편집과 직렬화한다."""
    now = utc(now or datetime.now(UTC))
    changed = 0
    for candidate in ProviderConnectionStore(repo).list():
        if candidate["provider"] != "github" or not active_plans(candidate).get("inventory", {}).get("organization_audit"):
            continue
        with atomic(repo) as bound:
            parents = ProviderConnectionStore(bound)
            parent = parents.get(candidate["id"], lock=True)
            if not parent or parent["status"] != "ACTIVE":
                continue
            plan = active_plans(parent).get("inventory", {})
            if not plan.get("organization_audit"):
                continue
            organizations = [root for root in records_of(parent, "inventory") if root["target"].get("organization")]
            if not organizations:
                continue
            store = MetadataStore(bound)
            rows = []
            for child in parents.children(parent["id"], lock=True):
                if child["kind"] == "metadata" and child["purpose"] == "inventory":
                    # 조직 연결 설정과 감사 실행 종료도 이 변경 동안 함께 잠근다.
                    with store.transaction() as conn:
                        row = store.get_row(conn, "connections", uuid.UUID(child["child_id"]), lock=True)
                    if row:
                        rows.append(row)
            org_rows = [row for row in rows if row["enabled"] and row["spec"].get("options", {}).get("mode") == "organization"
                        and row["spec"].get("options", {}).get("include_audit_events")]
            if not org_rows:
                continue
            approved = {(github.origin(root), root["target"]["organization"]) for root in organizations}
            if any((row["spec"]["origin"], scope["id"]) not in approved or scope["kind"] != "organization"
                   for row in org_rows for scope in row["spec"]["scopes"]):
                continue
            for row in rows:
                spec = row["spec"]
                if not _covers(store, row, organizations, now):
                    continue
                if any(spec.get("schedule_minutes", 0) > org["spec"].get("schedule_minutes", 0)
                       or (spec.get("options", {}).get("audit_lookback_days") or 0)
                       < (org["spec"].get("options", {}).get("audit_lookback_days") or 1) for org in org_rows):
                    continue
                onboarding_service.update_plan(bound, settings, parent["id"], "inventory",
                    {"expected_revision": parent["revision"], "plan": {**plan, "organization_audit": False}},
                    "system:github-enterprise-audit")
                changed += 1
                break
    return changed
