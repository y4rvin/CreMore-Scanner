"""
실행이 커밋한 기록에서 조직·Enterprise native JSON 화면을 다시 만듦

조직 화면은 소스마다 기록을 묶고, Enterprise 화면은 수집 요약(발급 목록·감사 로그·작업)이다. 아무것도 다시 요청하지
않으며, 실패한 작업은 기록 없는 소스로 보이지 않고 그 사유를 그대로 지닌다.
"""

from __future__ import annotations

import re

from cremore.engine.github.metadata import API_VERSION, NATIVE_SCHEMA
from cremore.engine.github.metadata.normalization_engine import record_values
from cremore.engine.github.metadata.permission_checker import organization_health, planned_kinds

_SOURCE_BY_KIND = {
    "org_sso": "organization_saml_sso_authorizations",
    "org_member_ssh_keys": "organization_members",
    "member_ssh_keys": "organization_member_public_keys",
    "org_member_signing_keys": "organization_members",
    "member_signing_keys": "organization_member_ssh_signing_keys",
    "org_fgpat": "organization_fine_grained_pat",
    "org_fgpat_repositories": "organization_fine_grained_pat_repositories",
    "org_pat_requests": "organization_pat_requests",
    "org_installations": "organization_github_app_installations",
    "org_repositories": "collector_accessible_repositories",
    "org_workflow_policy": "github_actions_token_policy_context",
    "repo_deploy_keys": "repository_deploy_keys",
    "repo_workflow_policy": "github_actions_token_policy_context",
    "repo_actions_policy": "github_actions_token_policy_context",
    "repo_fork_policy": "github_actions_token_policy_context",
    "repo_actions_runs": "github_actions_token_policy_and_run_context",
    "run_jobs": "github_actions_token_policy_and_run_context",
    "enterprise_org_installations": "enterprise_organization_installations",
    "enterprise_org_repositories": "enterprise_organization_repositories",
    "enterprise_installation_repositories": "enterprise_organization_installation_repositories",
}
_STATUS = {"COMPLETE": True, "FAILED": False, "PARTIAL": False, "NOT_REQUESTED": False,
           "UNSUPPORTED": False, "UNKNOWN": False}
# 조직 하나가 아니라 Enterprise 전체(Server의 사이트 관리자 목록 포함)나 App 전체에 대한 읽기
_ENTERPRISE_KINDS = ("inventory", "organizations", "audit", "git_audit", "app", "ghes_admin_tokens", "ghes_admin_keys")

def _split(records):
    """기록을 엔티티·이벤트(토큰 활동 요약 제외)·보고로 나눔"""
    entities, events, reports = [], [], []
    for item in records:
        kind = item.get("record_type")
        if kind == "entity_observation":
            entities.append(item)
        elif kind == "provider_event" and item.get("event_type") != "token_activity":
            # GitHub 자신의 감사 어휘만. CreMore가 지문화한 요약은 감사 항목이 아니다
            events.append(item)
        elif kind == "operation_report":
            reports.append(item)
    return entities, events, reports


def _combined_status(reports):
    """보고들의 합친 상태"""
    # NOT_REQUESTED는 끝난 Enterprise 감사 로그가 이미 덮은 조직 감사 로그다. 플랫폼
    # (cremore/engine/coverage/coverage_store.py)처럼 소스를 불완전하게 만들지 않는다.
    statuses = {report["status"] for report in reports}
    if statuses == {"NOT_REQUESTED"}:
        return "NOT_REQUESTED"
    statuses.discard("NOT_REQUESTED")
    return ("NOT_COLLECTED" if not statuses else "COMPLETE" if statuses == {"COMPLETE"}
            else "PARTIAL" if "COMPLETE" in statuses or "PARTIAL" in statuses
            else "FAILED" if "FAILED" in statuses else "UNKNOWN")


def _source_summary(rows):
    """같은 소스의 작업 행들을 하나로 합침"""
    if len(rows) == 1:
        return rows[0]
    status = _combined_status(rows)
    endpoints = {row["endpoint"] for row in rows}
    # 소스 하나가 여러 저장소에 걸칠 수 있다. 엔드포인트는 작업마다 남긴다. 여기서 하나를 고르면 합친 건수·실패를
    # 그 저장소 하나의 것으로 돌리게 된다
    return {**rows[0], "endpoint": next(iter(endpoints)) if len(endpoints) == 1 else None,
            "status": status, "complete": status == "COMPLETE",
            "pages_succeeded": sum(row["pages_succeeded"] for row in rows),
            "records_collected": sum(row["records_collected"] for row in rows),
            "error": ", ".join(sorted({row["error"] for row in rows if row["error"]})) or None,
            "warnings": sorted({warning for row in rows for warning in row["warnings"]})}


def native_snapshots(records):
    """
    실행 기록에서 native 화면 묶음을 만듦

    Args:
        records: 실행이 커밋한 기록 (dict)

    Returns:
        dict: organizations·personal_accounts·management_accounts·enterprise(발급 목록·승인·감사 로그·audit_links·작업)
    """
    records = list(records)
    entities, events, reports = _split(records)
    organizations, accounts, management, tasks, warnings = {}, {}, {}, [], []
    scope_tables = {"organization": organizations, "user": accounts, "account": management}
    source_tasks = {}
    inventory, authorizations, generated_at, window = [], [], None, None
    enterprise, app = "", None
    # App이 아직 어느 조직 엔드포인트도 못 읽거나 작업자가 그 작업에 닿지 않았어도 발견은 근거다. 페이지를 모두 남긴다
    for item in entities:
        if item["provenance"]["operation"] == "github.organizations":
            for name in record_values(item).get("organization", []):
                organizations.setdefault(name, {"org": name, "sources": {}, "records": {}})
    for item in reports:
        values = record_values(item)
        kind = values.get("kind") or item["provenance"]["operation"].removeprefix("github.")
        scope = values.get("scope") or ""
        row = {"kind": kind, "scope": scope, "endpoint": values.get("path"),
               "status": item["status"], "complete": _STATUS.get(item["status"], False),
               "pages_succeeded": item["pages"], "records_collected": item["saved_records"],
               "error": (item["reasons"] or [None])[0],
               "warnings": values.get("warnings") or []}
        tasks.append(row)
        warnings.extend(row["warnings"])
        generated_at = values.get("generated_at") or generated_at
        if values.get("window_start"):
            window = window or {"start": values["window_start"]}
        if kind in _ENTERPRISE_KINDS and not enterprise:
            enterprise = scope
        if scope and kind not in _ENTERPRISE_KINDS + CHECK_OPERATIONS:
            scope_kind = item["scope"]["kind"]
            table = scope_tables.get(scope_kind, organizations)
            label = "org" if table is organizations else "account"
            table.setdefault(scope, {label: scope, "sources": {}, "records": {}})
            source_tasks.setdefault((scope_kind, scope, kind), []).append(row)

    for (scope_kind, scope, kind), rows in source_tasks.items():
        scope_tables.get(scope_kind, organizations)[scope]["sources"][kind] = {
            "source": _SOURCE_BY_KIND.get(kind, kind), **_source_summary(rows)}

    for item in entities:
        values = record_values(item)
        operation = item["provenance"]["operation"].removeprefix("github.")
        if operation == "inventory":
            if item["identity"]["kind"] == "context":
                authorizations.append(values)
            else:
                inventory.append(values)
            continue
        if operation == "app":
            app = app_identity(item)
            continue
        if operation in _ENTERPRISE_KINDS:
            continue
        scope_kind = item["scope"]["kind"]
        scope = item["scope"]["id"] if scope_kind in {"user", "account"} else _owner(values, item)
        if not scope:
            continue
        table = scope_tables.get(scope_kind, organizations)
        label = "org" if table is organizations else "account"
        group = table.setdefault(scope, {label: scope, "sources": {}, "records": {}})
        bucket = group["records"].setdefault(_group_for(item["identity"]["kind"], operation), [])
        bucket.append(values)

    audit = [record_values(item) | {"action": item["event_type"], "_document_id": item["event_id"],
                                    "created_at": item["occurred_at"]} for item in events]
    authorizations.extend(record_values(item) for item in records if item.get("record_type") == "relation"
                          and item.get("provenance", {}).get("operation") == "github.inventory")
    from cremore.engine.github.metadata.audit_link_engine import audit_links
    return {
        "organizations": {name: value for name, value in sorted(organizations.items())},
        "personal_accounts": {name: value for name, value in sorted(accounts.items())},
        "management_accounts": {name: value for name, value in sorted(management.items())},
        "enterprise": {
            "schema_version": NATIVE_SCHEMA, "api_version": API_VERSION,
            "enterprise": enterprise, "app": app, "window": window, "generated_at": generated_at,
            "inventory_count": len(inventory), "inventory": inventory,
            "authorizations": authorizations,
            "unidentified_rows": sum(row.get("basis") == "EXPORT_ROW_ONLY" for row in inventory),
            "audit_count": len(audit), "audit_events": audit,
            # 이벤트마다 정확한 식별자로만 찾은 자격증명, 그리고 자리를 찾지 못한 모든 이벤트(사유 포함)
            "audit_links": audit_links(records),
            "inventory_complete": any(t["kind"] == "inventory" and t["complete"] for t in tasks),
            "warnings": sorted(set(warnings)), "tasks": tasks,
        },
    }


# 설치 확인 실행(plan_recollection)의 읽기. 자격증명은 수집하지 않는다
CHECK_OPERATIONS = ("installation_check", "app_installations")
# 이 App 자신의 조직 설치를 관측한 읽기
INSTALLATION_OPERATIONS = ("installation", *CHECK_OPERATIONS)
# 조직 설치 조회가 비교할 설치를 주지 못한 사유
_REFUSAL = re.compile(r"(?:ORGANIZATION|ENTERPRISE)_INSTALLATION_[A-Z0-9_]{1,80}|INSTALLATION_NOT_AUTHORIZED")


def _installation_state(record):
    """
    설치 기록 하나에서 조직 상태를 판단할 사실

    Args:
        record: 설치 관측 기록

    Returns:
        dict: installed·suspended·installation_id·repository_selection·permissions·checked_at·basis
    """
    values = record_values(record)
    return {"installed": True, "suspended": bool(values.get("suspended_at")),
            "installation_id": values.get("id"), "repository_selection": values.get("repository_selection"),
            "permissions": {grant["name"]: (grant.get("actions") or [None])[0]
                            for grant in record.get("permissions") or [] if grant.get("kind") == "permission"},
            "checked_at": record["provenance"]["observed_at"],
            "basis": record["provenance"]["operation"].removeprefix("github.")}


def installation_check_run(reports):
    """
    실행이 설치 확인인지 (그런 실행의 보고는 모두 그렇게 적는다)

    Args:
        reports: 실행의 보고

    Returns:
        bool: 설치 확인 실행이면 True
    """
    return any(report.get("collection_mode") == "installation_check" for report in reports)


def _overlay(checks, organizations, installations, failures):
    """
    수집보다 새 설치 확인을 오래된 것부터 덮어씀 (가장 새 결과가 이긴다)

    실패한 조회는 이 화면에서 더 오래된 관측을 대신한다(지금은 unknown이지 설치되지 않음이 아니다). 수집이 알던 조직에
    이 App의 설치가 없다는 것은 완전한 설치 목록만 보여 줄 수 있다.
    """
    app = None
    for records in checks:
        seen, planned, complete, checked_at = set(), set(), False, None
        for item in records:
            operation = item["provenance"]["operation"].removeprefix("github.")
            values = record_values(item)
            if item["record_type"] == "entity_observation" and operation == "app":
                app = app_identity(item)
            elif item["record_type"] == "entity_observation" and operation in CHECK_OPERATIONS:
                org = values.get("org")
                if isinstance(org, str) and org:
                    installations[org.casefold()] = _installation_state(item)
                    failures.pop(org.casefold(), None)
                    seen.add(org.casefold())
            elif item["record_type"] == "operation_report" and operation == "installation_check":
                name = (values.get("scope") or "").casefold()
                if name and item["status"] != "COMPLETE":
                    installations.pop(name, None)
                    refused = [reason for reason in item.get("reasons") or [] if _REFUSAL.fullmatch(reason)]
                    failures[name] = (refused or item.get("reasons") or ["INSTALLATION_CHECK_FAILED"])[0]
            elif item["record_type"] == "operation_report" and operation == "app_installations":
                complete, checked_at = item["status"] == "COMPLETE", item["provenance"]["observed_at"]
                planned = {name.casefold() for name in values.get("organization") or [] if isinstance(name, str)}
        if complete:
            # 목록이 확인하던 조직만 목록에 없다고 할 수 있다
            for name in organizations:
                if name.casefold() in planned and name.casefold() not in seen:
                    installations[name.casefold()] = {"installed": False, "checked_at": checked_at,
                                                      "basis": "app_installations"}
                    failures.pop(name.casefold(), None)
    return app


def app_identity(record):
    """
    실행이 확인한 App (GET /app)과 설치에 요청하는 권한

    Args:
        record: App 관측 기록

    Returns:
        dict: App fact와 permissions (이름 -> 단계)
    """
    return {**record_values(record), "permissions": {
        grant["name"]: (grant.get("actions") or [None])[0]
        for grant in record.get("permissions") or [] if grant.get("kind") == "permission"}}


def organization_roster(records, *, spec=None, checks=()):
    """
    메타데이터만 담은 작은 조직 목록 (발견했지만 아직 읽지 않은 조직 포함)

    같은 소스의 저장소 작업 가운데 가장 나쁜 상태를 남긴다. 마지막 저장소가 성공했다고 앞선 권한 실패가 가려지면 안
    된다. 조직마다의 상태는 이 App의 설치 권한을 실행한 읽기(읽지 않았으면 시작할 읽기)와 비교한다. 자격증명 fact나
    비밀 참조는 돌려주지 않는다.

    Args:
        records: 수집 실행의 기록
        spec: 수집 spec (읽지 않은 조직의 계획한 읽기에 쓴다)
        checks: 이 수집보다 새 설치 확인 실행의 기록 (실행마다 목록 하나, 오래된 것부터)

    Returns:
        dict: discovery·app·installation_check·items(org·status·reasons·pages·sources·health)
    """
    organizations, discovery = {}, []
    installations, failures, app, check_run = {}, {}, None, False

    def group(name):
        """조직 항목 (없으면 만든다)"""
        return organizations.setdefault(name, {})

    def summary(reports):
        """보고들의 합친 상태·사유·페이지 수"""
        return {"status": _combined_status(reports),
                "reasons": sorted({reason for report in reports
                                   for reason in report.get("reasons", [])}),
                "pages": sum(report.get("pages", 0) for report in reports)}

    for item in records:
        operation = item["provenance"]["operation"].removeprefix("github.")
        if item["record_type"] == "entity_observation" and operation == "organizations":
            for name in record_values(item).get("organization", []):
                group(name)
        elif item["record_type"] == "entity_observation" and operation in INSTALLATION_OPERATIONS:
            org = record_values(item).get("org")
            if isinstance(org, str) and org:
                installations[org.casefold()] = _installation_state(item)
        elif item["record_type"] == "entity_observation" and operation == "app":
            app = app_identity(item)
        elif item["record_type"] == "operation_report":
            check_run = check_run or item.get("collection_mode") == "installation_check"
            if operation == "organizations":
                discovery.append(item)
            elif operation not in _ENTERPRISE_KINDS + CHECK_OPERATIONS:
                name = record_values(item).get("scope")
                if name:
                    group(name).setdefault(operation, []).append(
                        {key: item[key] for key in ("status", "reasons", "pages")})
                    refused = [reason for reason in item.get("reasons") or [] if _REFUSAL.fullmatch(reason)]
                    if refused:
                        failures.setdefault(name.casefold(), refused[0])
    app = _overlay(checks, organizations, installations, failures) or app
    planned = planned_kinds(spec) if spec is not None else set()
    return {"discovery": summary(discovery), "app": app, "installation_check": check_run, "items": [
        {"org": name, **summary([report for rows in sources.values() for report in rows]),
         "sources": [{"kind": kind, **summary(rows)} for kind, rows in sorted(sources.items())],
         "health": organization_health(installations.get(name.casefold()), set(sources) or planned,
                                       failure=failures.get(name.casefold()))}
        for name, sources in sorted(organizations.items())]}


def _owner(values, item):
    """기록의 조직(또는 계정) 이름, 찾지 못하면 빈 문자열"""
    for key in ("org", "scope", "source_scope"):
        value = values.get(key)
        if isinstance(value, str) and value:
            return value
    full = values.get("full_name")
    if isinstance(full, str) and "/" in full:
        return full.split("/", 1)[0]
    identity = item.get("identity", {}).get("object_id", "")
    # object ID는 접두사:범위:… 꼴이지만 installationRepository는 설치를 먼저 적으므로, 조직은 저장소의 소유자다
    for part in identity.split(":")[1:]:
        if "/" in part:
            return part.split("/", 1)[0]
        if part and not part.isdecimal():
            return part
    return ""


def _group_for(kind, operation):
    """화면에서 기록을 묶을 그룹 이름"""
    if operation in ("org_fgpat", "org_fgpat_repositories"):
        return "fine_grained_pats"
    if operation.startswith("personal_"):
        return operation.removeprefix("personal_")
    if operation == "org_pat_requests":
        return "pat_requests"
    if operation == "repo_deploy_keys":
        return "deploy_keys"
    if operation == "member_ssh_keys":
        return "member_ssh_keys"
    if operation in ("org_installations", "enterprise_org_installations") + INSTALLATION_OPERATIONS:
        return "installations"
    if operation == "org_sso":
        return "sso_authorizations"
    if kind == "policy":
        return "policies"
    if kind == "resource":
        return "repositories"
    return "context"
