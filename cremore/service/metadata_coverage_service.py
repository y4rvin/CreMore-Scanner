"""
메타데이터(schema 2) 수집 연결과 수집 결과를 화면에 보이는 모양으로

내부 비교에 쓰는 비공개 다이제스트·지문은 내보내지 않는다.

1. 공개 모양: public_metadata가 비공개 다이제스트를 뺀다
2. 연결: SaaS·클라우드 목록, 연결 목록·하나(마지막 실행·작업·일시정지), 설정 진행 근거와 관리자 메모, 실행 기록
3. GitHub: 내보내기 행, 조직 목록, 감사 로그 연결, 설치 다시 확인 작업
4. 연결 변경과 수집 요청·일시정지·재개·중지 (작업 넣기와 감사 기록은 같은 트랜잭션)
5. 수집기: 토큰 확인 -> 설정 전달 -> 실행 시작·배치 추가·종료
6. 조회: 인벤토리·엔터티·SaaS·클라우드 이벤트·발견의 발급 근거·실행 기록·내보내기·비교
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from itertools import chain

from cremore.config import (
    METADATA_GITHUB_CHECK_BYTE_LIMIT,
    METADATA_GITHUB_CHECK_RECORD_LIMIT,
    METADATA_GITHUB_HISTORY_RUN_LIMIT,
    METADATA_RECENT_RUN_LIMIT,
)
from cremore.engine.coverage import METADATA_JOB_KIND
from cremore.engine.coverage.collection_schedule_engine import connection_job
from cremore.engine.coverage.coverage_store import CoverageError
from cremore.engine.coverage.metadata_correlation_engine import finding_links
from cremore.engine.coverage.metadata_model import (
    MetadataConnectionSpec,
    metadata_contract,
    same_contract,
    scope_matches,
)
from cremore.engine.coverage.metadata_store import MetadataStore
from cremore.engine.coverage.provider_catalog_engine import catalog
from cremore.engine.coverage.provider_registry_engine import (
    adapter_for,
    collector_for,
    validate_spec,
)
from cremore.engine.coverage.vault_correlation_engine import public_connection
from cremore.engine.model.domain_model import FindingEvent, ScanJob
from cremore.engine.store.task_store import TaskStore
from cremore.engine.store.transaction import bind_repository
from cremore.service import connection_setup_service as connection_setup
from cremore.service.metadata_collection_service import pause_key, paused
from cremore.service.service_error import ServiceError
from cremore.utils.failure import FailureReason

_PRIVATE = {"provider_digest", "session_fingerprint", "signed_fingerprints", "private_key_links",
            "payload_digest", "store_values"}
_PRIVATE.update({"entra_secret_hint", "github_webhook_evidence"})
_PRIVATE.update({"verification_introspection_sub_hmac", "verification_introspection_device_id_hmac",
                 "verification_introspection_sid_hmac"})
_PRIVATE.update(("webhook_secret_fingerprint", "webhook_key_id"))

# Referrer·IP 정책은 내부 구성을 드러낼 수 있어 따로 경계를 둔다
_INTERNAL_RESTRICTIONS = {"browser_key_restrictions", "server_key_restrictions",
                          "allowed_referrers", "allowed_ips"}


def public_metadata(value, people=False):
    """
    밖으로 내보낼 메타데이터: 비공개 발급처·세션·신원 다이제스트를 뺀다 (내부 대조에만 쓰고 내보내지 않는다)

    ``people``이 거짓이면 내부 구성을 드러낼 수 있는 제한 칸(_INTERNAL_RESTRICTIONS)도 뺀다.

    Args:
        value: 메타데이터 값 (dict·list·그 밖의 값)
        people: 제한 칸까지 보이는지

    Returns:
        같은 모양에서 비공개 칸을 뺀 값
    """
    if isinstance(value, dict):
        if value.get("name") == "private" and value.get("container") == "object":
            return None
        out = {key: None if key == "value_match" and isinstance(item, dict)
               and item.get("evidence") == "PROVIDER_DIGEST" else public_metadata(item, people)
               for key, item in value.items() if key not in _PRIVATE
               and (people or key not in _INTERNAL_RESTRICTIONS)}
        if (value.get("record_type") == "entity_observation"
                and (value.get("identity") or {}).get("provider") == "github" and isinstance(out.get("facts"), list)):
            # 끝이 열린 GitHub 권한은 형식이 있는 권한 목록에만 완전하게 있다
            out["facts"] = [fact for fact in out["facts"]
                            if not (fact.get("name") == "permissions" and fact.get("container") == "object")]
        return out
    if isinstance(value, list):
        return [public_metadata(item, people) for item in value if not isinstance(item, dict) or (
            not (item.get("name") in _PRIVATE and "state" in item and "value" in item)
            and not (item.get("name") == "private" and item.get("container") == "object")
            and (people or item.get("name") not in _INTERNAL_RESTRICTIONS))]
    return value


def _iso(value):
    """저장된 시각을 대시보드가 읽는 모양으로, 없으면 None"""
    if value is None or value == "":
        return None
    return value if isinstance(value, str) else value.astimezone(UTC).isoformat()


def _bounded_records(store, rid):
    """
    실행 하나의 기록을 고유 호환 내보내기로 (크기 제한, 표준 내보내기는 쪽으로 나눈다)

    Args:
        store: MetadataStore
        rid: 실행 ID

    Returns:
        list: 기록, 10,000개나 8 MB를 넘으면 CoverageError NATIVE_EXPORT_LIMIT_USE_RECORD_PAGES
    """
    result, size = [], 0
    for record in store.iter_records(rid):
        size += len(json.dumps(record, ensure_ascii=True).encode())
        if len(result) >= METADATA_GITHUB_CHECK_RECORD_LIMIT or size > METADATA_GITHUB_CHECK_BYTE_LIMIT:
            raise CoverageError("NATIVE_EXPORT_LIMIT_USE_RECORD_PAGES")
        result.append(record)
    return result


GITHUB_HISTORY_RUN_LIMIT = METADATA_GITHUB_HISTORY_RUN_LIMIT
GITHUB_CHECK_RECORD_LIMIT = METADATA_GITHUB_CHECK_RECORD_LIMIT
GITHUB_CHECK_BYTE_LIMIT = METADATA_GITHUB_CHECK_BYTE_LIMIT


def _github_check_records(store, checks):
    """
    설치 확인 실행들의 근거를 모두 다시 읽거나 분명히 거절한다 (일부만 덧씌운 것을 현재로 돌려주지 않는다)

    Args:
        store: MetadataStore
        checks: 설치 확인 실행 (최신부터)

    Returns:
        list[list]: 오래된 실행부터 실행마다 기록, 한도를 넘으면 CoverageError GITHUB_INSTALLATION_HISTORY_LIMIT_USE_RUN_PAGES
    """
    result, count, size = [], 0, 0
    for run in reversed(checks):
        if run["status"] == "RUNNING":
            continue
        rows = []
        for record in store.iter_records(run["id"]):
            count += 1
            size += len(json.dumps(record, ensure_ascii=True))
            if count > GITHUB_CHECK_RECORD_LIMIT or size > GITHUB_CHECK_BYTE_LIMIT:
                raise CoverageError("GITHUB_INSTALLATION_HISTORY_LIMIT_USE_RUN_PAGES")
            rows.append(record)
        result.append(rows)
    return result


# 바뀌지 않는 소스 실행 묶음 하나를 담아 둔다. 새 인벤토리나 감사 로그 스냅샷이 생기면 키가 바뀐다.
# 다시 쓰기 전에 지금의 소유와 범위를 확인한다.
AUDIT_LINK_CACHE = {}


def _raw_spec(store, run):
    """실행이 시작할 때 고정한 spec, 없으면 연결의 지금 spec (검증하지 않은 그대로)"""
    return run["contract"].get("spec_snapshot") or store.require_connection(run["connection_id"])["spec"]


def _run_spec(store, run):
    """실행의 spec을 검증한 MetadataConnectionSpec"""
    return MetadataConnectionSpec.model_validate(_raw_spec(store, run))


def _audit(bound, cid, actor, action, note=None):
    """수집 연결의 감사 행 하나 (넘겨받은 트랜잭션 안에서)"""
    bound.record_finding_event(FindingEvent(target_type="coverage_connection", target_id=cid,
                                           actor=actor, event_type=action, note=note))


def _connection_view(repo, store, row, *, references=False):
    """수집 연결의 공개 모양과 마지막 실행·작업·일시정지 여부 (GitHub면 Enterprise 내보내기 상태도)"""
    runs = store.connection_runs(row["id"], limit=1)
    job = connection_job(repo, row["id"])
    extra = {}
    if row["spec"]["provider"] == "github":
        from cremore.engine.coverage.github_export_store import applicable, public_state

        if applicable(row["spec"]):
            extra["enterprise_export"] = public_state(repo, row["spec"])
    return {**public_connection(row, include_references=references), "latest_run": next(iter(runs["items"]), None),
            "latest_job": None if job is None else {"id": job.id, "status": job.status, "error": job.error,
                                                    "started_at": job.started_at, "finished_at": job.finished_at},
            "collection_paused": job is not None and job.status in ("QUEUED", "RUNNING")
            and paused(repo, row["id"], job.id), **extra}


class _Run:
    """설정 진행 요약이 읽는 모양의 수집 실행 하나"""

    def __init__(self, row):
        self.id = row["id"]
        self.status = {"COMPLETE": "SUCCEEDED", "PARTIAL": "SUCCEEDED", "RUNNING": "RUNNING",
                       "WAITING": "RUNNING", "FAILED": "FAILED",
                       "CANCELLED": "CANCELLED"}.get(row["status"], "QUEUED")
        self.payload = {}
        self.created_at = row["started_at"]
        self.finished_at = row["finished_at"]


def _setup_evidence(repo, store, row):
    """
    메타데이터 연결의 설정 진행 근거

    여기에는 콘텐츠 카탈로그도, 대상 선택도, 승인된 스캔 범위도 없다. 그래서 그 단계는 끝나지 않은 것이 아니라 해당 없음이다.
    인증은 SaaS·클라우드가 답한 실행으로 증명한다: 이 경로에는 따로 부를 신원 조회가 없다.
    """
    runs = [_Run(item) for item in store.connection_runs(row["id"], limit=METADATA_RECENT_RUN_LIMIT)["items"]]
    success = store.latest_success(row["id"])
    recent, failure = connection_setup.runs_of(runs, _iso)
    spec = row["spec"]
    return connection_setup.evidence(
        kind="metadata", connection_id=row["id"], enabled=row["enabled"],
        declaration={"product_type": spec.get("provider", "UNKNOWN").upper(),
                     "declared_at": _iso(row.get("created_at")),
                     # spec 자체가 선언이다: v2 연결은 만들 때 origin·판·테넌트를 적는다
                     "environment": {"deployment_type": spec.get("edition", ""),
                                     "api_base_url": spec.get("origin", ""),
                                     "account_kind": spec.get("tenant", "") if spec.get("tenant_confirmed") else ""}},
        authenticated_at=_iso(success["finished_at"]) if success else None,
        management_only=True, catalog=None, known_count=0,
        catalog_job_status="NOT_REQUESTED", auth="", profiles=[],
        checkpoint=(repo.get_setting(connection_setup.checkpoint_key("metadata", row["id"])) or {}).get("value"),
        iso=_iso, recent_run=recent, recent_failure=failure,
        probe="NOT_AVAILABLE")


def github_collection_and_checks(store, connection_id, *, finished_only=False, inventory_only=False):
    """
    마지막 GitHub 수집 실행과 그 뒤의 설치 확인 실행들 (최신부터)

    설치 확인 실행은 이 App의 설치만 읽는다: 그 앞의 수집에 덧씌우는 것이지 조직 목록 자체가 아니다.

    Args:
        store: GitHub 수집 실행과 작업 보고를 읽는 메타데이터 저장소.
        connection_id: 이력을 조회할 연결 ID.
        finished_only: COMPLETE·PARTIAL로 끝난 실행만 살필지 여부.
        inventory_only: github.inventory 관측을 가진 실행만 살필지 여부.

    Returns:
        tuple: (마지막 일반 수집 실행 또는 None, 그 뒤 설치 확인 실행 목록).
            설치 확인 목록은 최신 순이며 일반 수집이 없어도 유지한다.
    """
    from cremore.engine.github.metadata.snapshot_engine import installation_check_run

    checks = []
    runs, reports = store.recent_run_reports(connection_id, limit=GITHUB_HISTORY_RUN_LIMIT + 1)
    for index, run in enumerate(runs):
        if index >= GITHUB_HISTORY_RUN_LIMIT:
            raise CoverageError("GITHUB_INSTALLATION_HISTORY_LIMIT_USE_RUN_PAGES")
        if finished_only and run["status"] not in {"COMPLETE", "PARTIAL"}:
            continue
        if not run["item_count"]:
            continue
        if inventory_only and not any(item.get("provenance", {}).get("operation") == "github.inventory"
                                      for item in reports[run["id"]]):
            continue
        if not installation_check_run(reports[run["id"]]):
            return run, checks
        checks.append(run)
    return None, checks


def _github_audit_sources(repo, store, row):
    """
    같은 origin과 명시한 범위를 가진, 승인된 형제 수집만 함께 잇는다

    App·Enterprise 이름·토큰을 함께 쓴다고 다른 연결과 이어도 된다는 뜻은 아니다. 바뀌었거나 멈춘 형제는 캐시에서 찾은
    경우를 포함해 요청마다 뺀다. 예전의 섞인 수집은 스스로 완결된 채로 남는다.
    """
    from cremore.engine.onboarding.connection_store import ProviderConnectionStore, active_plans

    parents = ProviderConnectionStore(repo)
    parent_id = parents.parent_of("metadata", row["id"])
    parent = parents.get(parent_id) if parent_id else None
    candidates = {row["id"]: row}
    spec = row["spec"]
    if (parent is not None and row["enabled"] and parent["status"] != "DISABLED"
            and "inventory" in active_plans(parent)):
        for child in parents.children(parent_id):
            if child["kind"] != "metadata" or child["purpose"] != "inventory":
                continue
            sibling = store.get(uuid.UUID(child["child_id"]))
            if sibling is None or not sibling["enabled"]:
                continue
            other = sibling["spec"]
            if (other.get("schema_version") == 2 and other["provider"] == "github"
                    and other["origin"] == spec["origin"] and other["scopes"] == spec["scopes"]
                    and other["tenant"] == spec["tenant"]):
                candidates[sibling["id"]] = sibling
    sources, runs = [], []
    for cid, candidate in sorted(candidates.items(), key=lambda item: str(item[0])):
        latest, _checks = github_collection_and_checks(store, cid, finished_only=True)
        current = latest is None or latest["revision"] == candidate["revision"]
        if latest is not None and current:
            full = store.run_detail(latest["id"], limit=1)["run"]
            current = scope_matches(full["contract"], candidate["spec"])
        # 요청한 수집은 자기의 과거 근거를 분명히 표시해 계속 보일 수 있다. 형제의 지금 근거는 빌려 오지 못한다
        if cid != row["id"] and not current:
            latest = None
        sources.append({"connection_id": cid, "run": latest, "current_revision": current,
                        "inventory": candidate["spec"].get("options", {}).get("github_inventory", True),
                        "audit": bool(candidate["spec"].get("options", {}).get("include_audit_events"))})
        if latest is not None:
            runs.append(latest)
    own = next(source for source in sources if source["connection_id"] == row["id"])
    if not own["current_revision"]:
        sources, runs = [own], [own["run"]] if own["run"] else []
    return sources, runs


def _running_collection(repo, connection_id):
    """연결의 진행 중인 수집 작업, 없거나 중지 중이면 CoverageError METADATA_COLLECTION_NOT_RUNNING"""
    MetadataStore(repo).require_connection(connection_id)
    job = connection_job(repo, connection_id, active=True)
    if job is None or job.status == "CANCELLING":
        raise CoverageError("METADATA_COLLECTION_NOT_RUNNING")
    return job


def authorize_collector(repo, connection_id, token) -> dict:
    """
    수집기 토큰이 이 schema 2 연결의 것인지 확인

    Args:
        repo: Repository
        connection_id: 수집 연결 ID
        token: X-Cremore-Collector-Token 헤더 값

    Returns:
        dict: 그 연결 행

    Raises:
        CoverageError: 토큰이나 연결이 맞지 않을 때 (COLLECTOR_UNAUTHORIZED, CONNECTION_NOT_FOUND, COVERAGE_SCHEMA_MISMATCH)
    """
    store = MetadataStore(repo)
    store.authorize(store.get(connection_id), token)
    return store.require_connection(connection_id)


def provider_catalog() -> dict:
    """
    온보딩이 제안할 수 있는 메타데이터 SaaS·클라우드 목록

    Returns:
        dict: {"schema_version": 2, "items": 어댑터가 설치된 SaaS·클라우드}
    """
    # 온보딩이 제안할 수 있는 것. 어댑터가 설치되지 않은 SaaS·클라우드는 목록에 없으므로 화면이 서버가 거절할 연결을 제안하지 않는다
    return {"schema_version": 2, "items": catalog()}


def list_connections(repo) -> dict:
    """
    schema 2 수집 연결 목록 (자격증명 참조는 "configured"로만)

    Args:
        repo: Repository

    Returns:
        dict: {"schema_version": 2, "items": 연결마다 공개 모양·마지막 실행·작업·일시정지 여부}
    """
    store = MetadataStore(repo)
    return {"schema_version": 2, "items": [_connection_view(repo, store, row) for row in store.list_connections()
                                            if row["spec"].get("schema_version") == 2]}


def get_connection(repo, connection_id) -> dict:
    """
    schema 2 수집 연결 하나 (자격증명 참조의 공개 표시 포함)

    Args:
        repo: Repository
        connection_id: 수집 연결 ID

    Returns:
        dict: 연결의 공개 모양·마지막 실행·작업·일시정지 여부
    """
    store = MetadataStore(repo)
    return _connection_view(repo, store, store.require_connection(connection_id), references=True)


def setup_evidence(repo, connection_id) -> dict:
    """
    수집 연결의 설정 진행 근거

    Args:
        repo: Repository
        connection_id: 수집 연결 ID

    Returns:
        dict: {"schema_version": 2, "connection_id", "onboarding": 단계별 근거}
    """
    store = MetadataStore(repo)
    return {"schema_version": 2, "connection_id": str(connection_id),
            "onboarding": _setup_evidence(repo, store, store.require_connection(connection_id))}


def save_setup_note(repo, connection_id, body: dict, actor) -> dict:
    """
    관리자가 적은 설정 진행 메모 저장 (아무것도 실행하지 않는다)

    Args:
        repo: Repository
        connection_id: 수집 연결 ID
        body: 메모 (지금 근거와 맞는지 검사한다)
        actor: 저장한 관리자

    Returns:
        dict: 저장한 뒤의 설정 진행 근거
    """
    store = MetadataStore(repo)
    row = store.require_connection(connection_id)
    current = _setup_evidence(repo, store, row)
    try:
        saved = connection_setup.validate_checkpoint(body, current, set())
    except ValueError as exc:
        raise CoverageError(str(exc)) from None
    saved["saved_by"] = actor
    saved["saved_at"] = datetime.now(UTC).isoformat()
    repo.put_setting(connection_setup.checkpoint_key("metadata", row["id"]), saved, actor)
    return {"schema_version": 2, "connection_id": str(connection_id),
            "onboarding": _setup_evidence(repo, store, row)}


def connection_runs(repo, connection_id, *, offset, limit) -> dict:
    """
    schema 2 수집 연결의 실행 한 쪽

    Args:
        repo: Repository
        connection_id: 수집 연결 ID
        offset, limit: 쪽 위치와 크기

    Returns:
        dict: {"items", "total", "offset", "limit"}
    """
    return MetadataStore(repo).connection_runs(connection_id, offset=offset, limit=limit)


def github_export_rows(repo, connection_id, *, offset, limit, credential_type, run_id) -> dict:
    """
    GitHub 내보내기 스냅샷의 관측 행 한 쪽 (고유 자격증명 수가 아니다)

    Args:
        repo: Repository
        connection_id: GitHub 수집 연결 ID
        offset, limit: 쪽 위치와 크기
        credential_type: 자격증명 종류로 거르기 (없으면 None)
        run_id: 넘겨 보는 동안 고정할 실행 (없으면 마지막 끝난 인벤토리 실행)

    Returns:
        dict: 행 한 쪽, 고른 실행, 그 실행이 지금 판·범위의 것인지
    """
    from cremore.engine.github.metadata.export_csv_engine import CREDENTIAL_TYPES
    from cremore.engine.github.metadata.normalization_engine import record_values

    store = MetadataStore(repo)
    row = store.require_connection(connection_id)
    if row["spec"]["provider"] != "github":
        raise CoverageError("GITHUB_PROVIDER_REQUIRED")
    if credential_type and credential_type not in CREDENTIAL_TYPES:
        raise ServiceError(FailureReason.INVALID, "GITHUB_EXPORT_TYPE_INVALID")
    latest, full = None, None
    latest_known = True
    if run_id is not None:
        full = store.run_detail(run_id, limit=0)["run"]
        if full["connection_id"] != connection_id:
            raise ServiceError(FailureReason.NOT_FOUND, "RUN_NOT_FOUND")
        if full["status"] not in {"COMPLETE", "PARTIAL"}:
            raise ServiceError(FailureReason.CONFLICT, "RUN_NOT_FINISHED")
    try:
        latest, _ = github_collection_and_checks(store, connection_id, finished_only=True, inventory_only=True)
    except CoverageError as exc:
        if run_id is None or "GITHUB_INSTALLATION_HISTORY_LIMIT_USE_RUN_PAGES" not in str(exc):
            raise
        latest_known = False
    selected = full if run_id is not None else latest
    page = {"items": [], "total": 0, "offset": offset, "limit": limit, "next_offset": None}
    if selected:
        page = store.record_page(run_id=selected["id"], record_type="entity_observation",
            object_prefix="inventory:export:" + (credential_type + ":" if credential_type else ""),
            offset=offset, limit=limit)
    items = [{"id": str(item["id"]), "kind": item["body"]["identity"]["kind"],
              "as_of": item["body"]["provenance"].get("provider_generated_at"),
              "permissions": item["body"].get("permissions", []),
              "metadata": {key: value for key, value in record_values(item["body"]).items()
                           if key not in {"inventory_id", "permissions"}}} for item in page["items"]]
    if selected and full is None:
        full = store.run_detail(selected["id"], limit=0)["run"]
    current = bool(selected and latest and selected["id"] == latest["id"]
                   and selected["revision"] == row["revision"] and row["enabled"]
                   and scope_matches(full["contract"], row["spec"]))
    public_run = {key: selected[key] for key in ("id", "connection_id", "revision", "sequence", "status",
                  "reasons", "item_count", "started_at", "finished_at")} if selected else None
    return {**page, "items": items, "run": public_run, "current_revision": current, "latest_known": latest_known,
            "count_basis": "SNAPSHOT_ROWS_NOT_UNIQUE_CREDENTIALS"}


def github_organizations(repo, connection_id, *, offset, limit) -> dict:
    """
    GitHub 수집이 아는 조직 목록 한 쪽 (설치 다시 확인 결과를 덧씌운다)

    Args:
        repo: Repository
        connection_id: GitHub 수집 연결 ID
        offset, limit: 쪽 위치와 크기

    Returns:
        dict: 조직 한 쪽, 기준 실행, 설치 확인 실행, 발견·앱 정보
    """
    from cremore.engine.github.metadata.snapshot_engine import organization_roster

    store = MetadataStore(repo)
    row = store.require_connection(connection_id)
    if row["spec"]["provider"] != "github":
        raise CoverageError("GITHUB_PROVIDER_REQUIRED")
    latest, checks = github_collection_and_checks(store, connection_id)
    # 아직 읽지 않은 조직이 어떤 읽기로 시작할지는 spec이 정한다
    roster = organization_roster(store.iter_records(latest["id"]) if latest else [],
                                 spec=MetadataConnectionSpec.model_validate(row["spec"]),
                                 checks=_github_check_records(store, checks))
    total = len(roster["items"])
    return {"schema_version": 2, "connection_id": connection_id, "run": latest,
            "current_revision": latest is None or latest["revision"] == row["revision"],
            "installation_checks": checks, "discovery": roster["discovery"], "app": roster["app"],
            "items": roster["items"][offset:offset + limit],
            "total": total, "offset": offset, "limit": limit,
            "next_offset": offset + limit if offset + limit < total else None}


def github_audit_links(repo, connection_id, *, relation, credential_type, offset, limit) -> dict:
    """
    같은 승인 범위의 끝난 인벤토리·감사 로그 스냅샷을 정확히 이은 행 한 쪽

    Args:
        repo: Repository
        connection_id: GitHub 수집 연결 ID
        relation: target·associated·unmatched로 거르기 (없으면 None)
        credential_type: 자격증명 종류로 거르기 (없으면 None)
        offset, limit: 쪽 위치와 크기

    Returns:
        dict: 행 한 쪽, 쓴 원천 실행, 관계·종류별 수
    """
    from cremore.engine.github.metadata.audit_link_engine import (
        RELATIONS,
        audit_link_rows,
        audit_links,
        link_inputs,
        select_rows,
    )

    store = MetadataStore(repo)
    row = store.require_connection(connection_id)
    if row["spec"]["provider"] != "github":
        raise CoverageError("GITHUB_PROVIDER_REQUIRED")
    sources, runs = _github_audit_sources(repo, store, row)
    latest = next(source["run"] for source in sources if source["connection_id"] == row["id"])
    key = tuple((run["id"], run["revision"]) for run in runs)
    entry = AUDIT_LINK_CACHE.get("entry")
    if entry is not None and entry[0] == key:
        counts, everything = entry[1]
    else:
        result = audit_links(link_inputs(chain.from_iterable(store.iter_records(run["id"]) for run in runs)))
        counts, everything = result["counts"], audit_link_rows(result)
        AUDIT_LINK_CACHE["entry"] = (key, (counts, everything))
    rows = select_rows(everything, relation=relation, credential_type=credential_type)
    return {"schema_version": 2, "connection_id": connection_id, "run": latest, "sources": sources, "counts": counts,
            "relation_counts": {name: sum(item["relation"] == name for item in everything) for name in RELATIONS},
            "credential_types": sorted({item["credential_type"] for item in everything if item.get("credential_type")}),
            "items": rows[offset:offset + limit], "total": len(rows), "offset": offset, "limit": limit,
            "next_offset": offset + limit if offset + limit < len(rows) else None}


def github_installation_check(repo, connection_id, org, actor) -> dict:
    """
    GitHub 앱 설치를 다시 읽는 작업 넣기 (다른 것은 수집하지 않는다)

    1. 이 판의 마지막 수집이 끝나 있어야 하고, 그 수집이 본 조직만 고를 수 있다
    2. 연결을 잠그고 판이 그대로인지 확인한 뒤, 진행 중인 작업이 있으면 그것을 돌려준다
    3. 없으면 설치 확인 계획의 메타데이터 작업을 넣고 감사 기록을 남긴다

    Args:
        repo: Repository
        connection_id: GitHub 수집 연결 ID
        org: 다시 읽을 조직 (없으면 None, 설치 목록 전체)
        actor: 요청한 사람

    Returns:
        dict: {"job_id", "status"}
    """
    from cremore.engine.github.metadata.metadata_adapter_engine import plan_recollection

    # 1. 이 판의 마지막 수집이 끝났는지, 그 수집이 본 조직만 고르는지 확인
    store = MetadataStore(repo)
    row = store.require_connection(connection_id)
    if row["spec"]["provider"] != "github":
        raise CoverageError("GITHUB_PROVIDER_REQUIRED")
    previous, _checks = github_collection_and_checks(store, connection_id)
    if previous is None or previous["status"] == "RUNNING" or previous["revision"] != row["revision"]:
        raise CoverageError("GITHUB_INSTALLATION_CHECK_NEEDS_A_FINISHED_COLLECTION")
    plan_recollection(store.iter_records(previous["id"]), scope_id=org, operations=["installation_check"])
    # 2. 연결을 잠그고 판이 그대로인지 확인한 뒤 진행 중인 작업이 있으면 그것을 돌려준다
    with store.transaction() as conn:
        bound = TaskStore(repo).bound_repository(conn)
        current = MetadataStore(bound).get_row(conn, "connections", connection_id, lock=True)
        if not current or not current["enabled"]:
            raise CoverageError("CONNECTION_DISABLED_OR_MISSING")
        if current["revision"] != previous["revision"]:
            raise CoverageError("CONNECTION_REVISION_CONFLICT")
        existing = connection_job(bound, connection_id, active=True)
        if existing is not None:
            return {"job_id": existing.id, "status": existing.status}
        # 3. 설치 확인 계획의 작업을 넣고 감사 기록을 남긴다
        job = bound.enqueue_job(ScanJob(kind=METADATA_JOB_KIND, payload={
            "provider": "github", "coverage_connection_id": str(connection_id),
            "coverage_revision": current["revision"], "retry_from_run": str(previous["id"]),
            "retry_operations": ["installation_check"], "include_unverified": False,
            "retry_scope_id": org}))
        _audit(bound, connection_id, actor, "METADATA_COLLECTION_REQUESTED",
               "GITHUB_INSTALLATION_CHECK " + str(job.id))
    return {"job_id": job.id, "status": job.status}


def change_connection(ctx, connection_id, actor, *, revision, spec, enabled, rotate_token) -> dict:
    """
    schema 2 수집 연결의 설정·켜짐 변경과 수집기 토큰 교체

    1. 자격증명·인증 방식과 (SaaS·클라우드 연결이 있으면) 수집 범위는 SaaS·클라우드 연결의 것이라 바꾸지 못한다
    2. 연결을 바꾸고 같은 트랜잭션에서 감사 기록을 남긴다

    Args:
        ctx: AppContext
        connection_id: 수집 연결 ID
        actor: 바꾼 관리자
        revision: 바꾸기 전 연결 판
        spec: 새 MetadataConnectionSpec (없으면 None)
        enabled: 켜기/끄기 (없으면 None)
        rotate_token: 수집기 토큰을 새로 만들지

    Returns:
        dict: 연결의 공개 모양(참조 표시 포함)과 새 수집기 토큰(교체하지 않았으면 None)
    """
    from cremore.engine.onboarding.connection_store import ProviderConnectionStore

    repo = ctx.repo
    store = MetadataStore(repo)
    parent = ProviderConnectionStore(repo).parent_of("metadata", connection_id)
    owned = parent is not None
    with store.transaction() as conn:
        bound = bind_repository(repo, conn)
        current = MetadataStore(bound).require_connection(connection_id)
        if spec is not None:
            # 자격증명과 로그인 방식은 이 수집을 가진 SaaS·클라우드 연결의 것이다
            # (PUT /api/v1/provider-connections/{id}/credential). 여기서 고쳐도 참조와 인증 방식은 그대로다
            if (("secret_refs" in spec.model_fields_set and spec.secret_refs != current["spec"]["secret_refs"])
                    or spec.auth_type != current["spec"]["auth_type"]):
                raise CoverageError("CREDENTIAL_BELONGS_TO_PROVIDER_CONNECTION")
            was = MetadataConnectionSpec.model_validate(current["spec"])
            authority = ("provider", "origin", "tenant", "tenant_confirmed", "scopes", "capabilities", "options")
            if owned and any(getattr(spec, name) != getattr(was, name) for name in authority):
                raise CoverageError("COLLECTION_SCOPE_BELONGS_TO_PROVIDER_CONNECTION")
            spec = MetadataConnectionSpec.model_validate({**spec.model_dump(), "secret_refs": current["spec"]["secret_refs"]})
            validate_spec(spec)
        # 연결을 바꾸고 같은 트랜잭션에서 감사 기록을 남긴다
        row, token = MetadataStore(bound).change(connection_id, revision, actor, spec=spec,
                                                 enabled=enabled, rotate=rotate_token)
        _audit(bound, connection_id, actor, "METADATA_CONNECTION_CHANGED", "REVISION_" + str(row["revision"]))
    return {**public_connection(row, include_references=True), "collector_token": token}


def request_collection(repo, connection_id, actor, *, retry_from_run, operations, include_unverified,
                       scope_id) -> dict:
    """
    schema 2 수집 연결 하나의 수집 작업 넣기

    1. 연결을 잠그고 켜져 있는지, SaaS·클라우드 수집기가 설정을 받아들이는지 확인
    2. 다시 수집이면 같은 판·범위의 끝난 실행에서 실패한 대상만 계획한다
    3. 진행 중인 작업이 있으면 그것에 합류하고, 없으면 작업을 넣고 감사 기록을 남긴다

    Args:
        repo: Repository
        connection_id: 수집 연결 ID
        actor: 요청한 사람
        retry_from_run: 다시 수집의 기준 실행 ID (없으면 None)
        operations: 다시 수집할 작업 (다시 수집에서만)
        include_unverified: 확인하지 않은 대상도 다시 수집할지 (다시 수집에서만)
        scope_id: 다시 수집할 범위 하나 (다시 수집에서만)

    Returns:
        dict: {"job_id", "status", "joined_existing"}
    """
    store = MetadataStore(repo)
    with store.transaction() as conn:
        bound = bind_repository(repo, conn)
        current_store = MetadataStore(bound)
        # 1. 연결을 잠그고 켜져 있는지, SaaS·클라우드 수집기가 설정을 받아들이는지 확인
        row = current_store.get_row(conn, "connections", connection_id, lock=True)
        if not row or not row["enabled"]:
            raise CoverageError("CONNECTION_DISABLED_OR_MISSING")
        spec = MetadataConnectionSpec.model_validate(row["spec"])
        collector = collector_for(spec.provider)
        collector.validate_spec(spec)
        payload = {"provider": spec.provider, "coverage_connection_id": str(connection_id), "coverage_revision": row["revision"]}
        # 2. 다시 수집이면 같은 판·범위의 끝난 실행에서 실패한 대상만 계획한다
        if retry_from_run:
            previous = current_store.run_detail(uuid.UUID(retry_from_run), limit=1)["run"]
            if (previous["connection_id"] != connection_id or previous["revision"] != row["revision"]
                    or previous["status"] == "RUNNING" or not scope_matches(previous["contract"], spec)):
                raise CoverageError("INCOMPATIBLE_RECOLLECTION_RUN")
            # 검증된 고유 계획이 실패한 관측 대상만 고른다. 끝난 수집 전체를 다시 수집으로 넣지 않는다
            collector.plan_recollection(_bounded_records(current_store, previous["id"]),
                scope_id=scope_id, operations=operations or None,
                include_unverified=include_unverified)
            payload.update(retry_from_run=retry_from_run, retry_operations=operations,
                           include_unverified=include_unverified, retry_scope_id=scope_id)
        elif operations or include_unverified or scope_id:
            raise CoverageError("RETRY_RUN_REQUIRED")
        # 3. 진행 중인 작업이 있으면 합류하고, 없으면 작업을 넣고 감사 기록을 남긴다
        existing = connection_job(bound, connection_id, active=True)
        if existing is not None:
            return {"job_id": existing.id, "status": existing.status, "joined_existing": True}
        if not retry_from_run:
            from cremore.engine.coverage.github_export_store import request_refusal

            if refusal := request_refusal(bound, spec):
                raise CoverageError(refusal)
        job = bound.enqueue_job(ScanJob(kind=METADATA_JOB_KIND, payload=payload))
        _audit(bound, connection_id, actor, "METADATA_COLLECTION_REQUESTED", str(job.id))
    return {"job_id": job.id, "status": job.status, "joined_existing": False}


def pause_collection(repo, connection_id, actor) -> dict:
    """
    진행 중인 수집을 지금 요청 뒤에 멈춘다 (실행과 체크포인트는 열린 채로)

    Args:
        repo: Repository
        connection_id: 수집 연결 ID
        actor: 요청한 사람

    Returns:
        dict: {"job_id", "status", "paused": True}
    """
    job = _running_collection(repo, connection_id)
    repo.put_setting(pause_key(connection_id), {"job_id": str(job.id)}, actor)
    _audit(repo, connection_id, actor, "METADATA_COLLECTION_PAUSED", str(job.id))
    return {"job_id": job.id, "status": job.status, "paused": True}


def resume_collection(repo, connection_id, actor) -> dict:
    """
    멈춘 수집이 마지막으로 저장한 쪽부터 같은 실행을 이어 가게 한다

    Args:
        repo: Repository
        connection_id: 수집 연결 ID
        actor: 요청한 사람

    Returns:
        dict: {"job_id", "status", "paused": False}
    """
    job = _running_collection(repo, connection_id)
    repo.put_setting(pause_key(connection_id), {"job_id": None}, actor)
    _audit(repo, connection_id, actor, "METADATA_COLLECTION_RESUMED", str(job.id))
    return {"job_id": job.id, "status": job.status, "paused": False}


def stop_collection(repo, connection_id, actor) -> dict:
    """
    수집을 다음 요청에서 끝낸다 (실행은 중지로 닫히고 저장한 것은 남는다)

    Args:
        repo: Repository
        connection_id: 수집 연결 ID
        actor: 요청한 사람

    Returns:
        dict: {"job_id", "status"} (취소를 요청한 뒤의 작업 상태)
    """
    job = _running_collection(repo, connection_id)
    stopped = repo.request_job_cancel(job.id) or job
    repo.put_setting(pause_key(connection_id), {"job_id": None}, actor)
    _audit(repo, connection_id, actor, "METADATA_COLLECTION_STOP_REQUESTED", str(job.id))
    return {"job_id": stopped.id, "status": stopped.status}


def collector_config(repo, connection_id) -> dict:
    """
    고객 환경 수집기가 읽는 연결 설정 (자격증명 참조는 비운다)

    Args:
        repo: Repository
        connection_id: 수집 연결 ID (토큰은 확인한 뒤)

    Returns:
        dict: 연결 판·설정, 인증 칸 이름, 계약, 제한 사항
    """
    row = MetadataStore(repo).require_connection(connection_id)
    spec = MetadataConnectionSpec.model_validate(row["spec"])
    return {"connection_id": connection_id, "revision": row["revision"],
            "spec": {**spec.model_dump(), "secret_refs": {}}, "auth_slots": sorted(row["spec"]["secret_refs"]),
            "contract": metadata_contract(spec),
            "limitations": ["MACHINE_REQUIRES_EXPLICIT_RESOURCE_SCOPES"]}


def start_run(repo, connection_id, *, revision, request_id, contract, token) -> dict:
    """
    수집기의 실행 시작 (같은 요청 ID는 같은 실행을 돌려준다)

    Args:
        repo: Repository
        connection_id: 수집 연결 ID
        revision: 수집기가 아는 연결 판
        request_id: 수집기가 정한 요청 ID (UUID 문자열)
        contract: 수집기가 받은 계약
        token: 수집기 토큰

    Returns:
        dict: 실행
    """
    return MetadataStore(repo).start(connection_id, revision, request_id, contract, token=token)


def append_batch(repo, connection_id, run_id, batch, token) -> None:
    """
    수집기의 기록 배치 하나 저장 (같은 배치 재전송은 멱등)

    Args:
        repo: Repository
        connection_id: 수집 연결 ID
        run_id: 실행 ID
        batch: MetadataBatch (번호와 기록 목록)
        token: 수집기 토큰
    """
    MetadataStore(repo).append(connection_id, run_id, batch, token=token)


def finish_run(repo, connection_id, run_id, outcome, token) -> dict:
    """
    수집기의 실행 종료

    Args:
        repo: Repository
        connection_id: 수집 연결 ID
        run_id: 실행 ID
        outcome: MetadataFinish (배치 수·항목 수·상태·사유)
        token: 수집기 토큰

    Returns:
        dict: 끝난 실행
    """
    return MetadataStore(repo).finish(connection_id, run_id, outcome, token=token)


def inventory_page(repo, *, offset, limit, provider, object_kind, purpose, connection_id, q) -> dict:
    """
    메타데이터 인벤토리 한 쪽

    Args:
        repo: Repository
        offset, limit: 쪽 위치와 크기
        provider, object_kind, purpose, connection_id: 거르기 (없으면 None)
        q: 찾을 글자 (없으면 "")

    Returns:
        dict: 공개 모양의 엔터티 한 쪽과 수·면
    """
    store = MetadataStore(repo)
    return public_metadata(store.inventory(offset=offset, limit=limit, provider=provider or "", object_kind=object_kind or "",
                           purpose=purpose or "", connection_id=connection_id, q=q, exclude_purposes=()),
                           True)


def entity_detail(repo, entity_id, *, offset, limit) -> dict:
    """
    엔터티 하나와 그 기록 한 쪽 (감춘 용도는 없는 것으로 답한다)

    Args:
        repo: Repository
        entity_id: 엔터티 ID
        offset, limit: 기록 쪽 위치와 크기

    Returns:
        dict: 공개 모양의 엔터티·수집 연결·기록
    """
    result = MetadataStore(repo).entity_detail(entity_id, offset=offset, limit=limit)
    return public_metadata(result, True)


def provider_events(repo, *, offset, limit, provider, connection_id, event_type) -> dict:
    """
    SaaS·클라우드 자신의 이벤트 기록 한 쪽 (CreMore 감사 기록과 따로)

    Args:
        repo: Repository
        offset, limit: 쪽 위치와 크기
        provider, connection_id: 거르기 (없으면 None)
        event_type: 이벤트 종류로 거르기 (없으면 "")

    Returns:
        dict: 이벤트 한 쪽
    """
    # SaaS·클라우드 자신의 이벤트 기록은 CreMore 감사 기록과 따로 둔다: 여기 있는 누구도 그 일을 하지 않았고, 보관 기간은
    # SaaS·클라우드가 정한다
    return MetadataStore(repo).provider_events(offset=offset, limit=limit, provider=provider or "", event_type=event_type,
                                               connection_id=connection_id, exclude_purposes=())


def finding_evidence(repo, finding_id, *, offset, limit) -> dict:
    """
    발견 하나의 발급 근거

    Args:
        repo: Repository
        finding_id: 발견 ID
        offset, limit: 쪽 위치와 크기

    Returns:
        dict: 근거 표시만 (비공개 비교 자료는 없다)
    """
    # 응답에는 근거 표시만 있고 비공개 비교 자료는 절대 없다
    return finding_links(MetadataStore(repo), repo, finding_id, offset=offset, limit=limit)


def run_detail(repo, run_id, *, offset, limit, record_type, incomplete_only=False) -> dict:
    """
    수집 실행 하나와 그 기록 한 쪽

    Args:
        repo: Repository
        run_id: 실행 ID
        offset, limit: 기록 쪽 위치와 크기
        record_type: 기록 종류로 거르기 (없으면 "")

    Returns:
        dict: 공개 모양의 실행과 기록
    """
    store = MetadataStore(repo)
    result = store.run_detail(run_id, offset=offset, limit=limit, record_type=record_type, incomplete_only=incomplete_only)
    try:
        adapter = adapter_for(_raw_spec(store, result["run"]).get("provider"))
    except CoverageError as error:
        if str(error) != "METADATA_ADAPTER_UNAVAILABLE":
            raise
        adapter = None
    result["native_export_supported"] = any(
        callable(getattr(adapter, method, None)) for method in ("native_snapshots", "export_records")
    )
    result["native_export"] = result["native_export_supported"]
    return public_metadata(result, True)


def export_run(repo, run_id, *, offset, limit, format) -> dict:
    """
    수집 실행 하나의 내보내기

    Args:
        repo: Repository
        run_id: 실행 ID
        offset, limit: records 형식의 쪽 위치와 크기
        format: "records"(공통 기록 한 쪽) 또는 "native"(SaaS·클라우드 고유 모양, 크기 제한)

    Returns:
        dict: 공개 모양의 내보내기
    """
    store = MetadataStore(repo)
    result = store.run_detail(run_id, offset=offset, limit=limit)
    if format == "records":
        return public_metadata(result, True)
    spec = _run_spec(store, result["run"])
    adapter = adapter_for(spec.provider)
    records = _bounded_records(store, run_id)
    if callable(getattr(adapter, "native_snapshots", None)):
        return public_metadata({"schema_version": 2, "run": result["run"], "snapshots": adapter.native_snapshots(records)}, True)
    if callable(getattr(adapter, "export_records", None)):
        return public_metadata({"schema_version": 2, "run": result["run"], "snapshot": adapter.export_records(records, spec=spec)}, True)
    raise CoverageError("NATIVE_EXPORT_UNSUPPORTED")


def compare_runs(repo, run_id, other_id, *, scope_id) -> dict:
    """
    같은 연결·판·계약의 두 끝난 실행 비교

    Args:
        repo: Repository
        run_id: 앞 실행 ID
        other_id: 뒤 실행 ID
        scope_id: 비교할 범위 하나 (없으면 None)

    Returns:
        dict: 공개 모양의 비교 결과
    """
    store = MetadataStore(repo)
    before, after = [store.run_detail(rid, limit=1)["run"] for rid in (run_id, other_id)]
    spec = _run_spec(store, before)
    if (before["connection_id"] != after["connection_id"] or before["revision"] != after["revision"]
            or not same_contract(before["contract"], after["contract"]) or before["sequence"] >= after["sequence"]
            or not before["finished_at"] or not after["finished_at"]):
        raise CoverageError("INCOMPATIBLE_COMPARISON_RUNS")
    collector = collector_for(spec.provider)
    if not collector.supports_comparison:
        raise CoverageError("METADATA_COMPARISON_UNSUPPORTED")
    result = collector.compare_records(
        _bounded_records(store, run_id), _bounded_records(store, other_id), spec=spec, scope_id=scope_id)
    return public_metadata({"schema_version": 2, "before_run_id": run_id, "after_run_id": other_id, "comparison": result},
                           True)
