"""
Slack 워크스페이스의 발급 목록 수집: 앱 설치의 값 없는 메타데이터 (Enterprise — 조직 앱 사용자 토큰)

등록된 schema 2 adapter(provider_registry_engine의 "slack")다. 연결의 조직 앱 사용자 토큰(역할 credential)으로 call_engine만 부른다.
앱 하나의 설치가 그 워크스페이스에서 봇·사용자 토큰을 낸 자리라 객체 하나(``app_installation:<앱 ID>``)로 싣는다:

1. 승인된 앱(``admin.apps.approved.list`` team_id — admin.apps:read): 이름·scope·마지막으로 승인한 사람
2. 앱 설치·제거(감사 로그 ``app_installed``·``app_uninstalled`` — auditlogs:read): 설치한 사람(만든 사람 — 주인이 아니다)·때, 그 워크스페이스
   (또는 조직 전체) 위치의 마지막 이벤트가 상태를 정한다(제거 → REVOKED)

토큰 값은 어디서도 받지 않는다. 승인 목록이 거절되면 그때까지 읽은 행과 PARTIAL(까닭 코드), 감사 로그가 거절되면 설치한 사람 없이 PARTIAL
(SLACK_INVENTORY_AUDIT_UNAVAILABLE)이다 — 빠진 앱이 없다는 뜻이 아니다. 호출 제한·장애는 실행 전체를 나중에 다시 한다.

한계: 감사 로그는 조직 전체라 워크스페이스마다의 수집이 같은 쪽들을 읽고 그 워크스페이스 위치만 남긴다(AUDIT_PAGES_MAX쪽까지 — 넘으면
PARTIAL). 워크스페이스가 많으면 조직 범위의 수집 하나로 바꾼다. 한 번의 실행이 목록 전체를 읽어 마지막 페이지 하나로 낸다(중간 저장 없음).
"""

from __future__ import annotations

import re
from datetime import UTC, datetime

from cremore.engine.coverage.coverage_error import CoverageError
from cremore.engine.coverage.metadata_model import (
    EntityIdentity,
    EntityObservation,
    MetadataConnectionSpec,
    MetadataFact,
    MetadataPage,
    MetadataProvenance,
    OperationReport,
    RecordQuality,
    in_metadata_scope,
    timestamp,
)
from cremore.engine.identity.idp_collector_sync import Pacer, ReadError, utc_text
from cremore.engine.slack import call_engine
from cremore.engine.slack.call_engine import ORIGIN, REFUSED, WORKSPACE
from cremore.utils.http_client import create_client
from cremore.utils.slack import SlackError

CONTRACT = "slack-app-installations-v1"
OPERATION = "slack.app_installations"
REPORT = "slack.apps"
TOKEN_TYPE = "app_installation"
PAGES_MAX = 50  # 승인된 앱 5천 개까지(쪽 100개)
AUDIT_PAGES_MAX = 25  # 감사 로그 이벤트 종류마다 5천 건까지(쪽 200건)
RECORDS_MAX = 4999  # 한 페이지(MetadataPage 5,000행)에 보고 한 줄을 더해 낸다
_APP = re.compile(r"A[A-Z0-9]{8,20}")
_USER = re.compile(r"[UW][A-Z0-9]{8,20}")
_SCOPE = re.compile(r"[a-z][a-z0-9_.:-]{0,100}")
_OBJECT = re.compile(TOKEN_TYPE + ":" + _APP.pattern)
_EVENTS = (("app_installed", "ACTIVE"), ("app_uninstalled", "REVOKED"))


def validate_spec(spec):
    """
    수집 spec이 이 SaaS·클라우드 계약에 맞는지 확인(맞지 않으면 사유 코드로 ValueError)

    Args:
        spec: 수집 spec (MetadataConnectionSpec)
    """
    if spec.origin != ORIGIN or spec.edition != "cloud":
        raise ValueError("SLACK_INVENTORY_ORIGIN_INVALID")
    if len(spec.scopes) != 1 or spec.scopes[0].kind != "workspace" or not WORKSPACE.fullmatch(spec.scopes[0].id):
        raise ValueError("SLACK_INVENTORY_WORKSPACE_SCOPE_REQUIRED")
    if spec.auth_type != "bearer" or set(spec.secret_refs) != {"token"}:
        raise ValueError("SLACK_USER_TOKEN_REQUIRED")
    if (spec.capabilities != ["inventory"] or spec.options.mode != "inventory" or spec.options.page_size > 100
            or spec.options.include_values or spec.options.include_audit_events):
        raise ValueError("SLACK_INVENTORY_OPTION_NOT_SUPPORTED")


def validate_record(spec, item):
    """
    레코드가 이 수집이 내는 모양인지: 앱 설치 하나의 관측, 실행 보고

    Returns:
        bool: 맞으면 True
    """
    try:
        validate_spec(spec)
        p = item.provenance
        if not in_metadata_scope(spec, item) or p.contract_version != CONTRACT or p.source_commit is not None:
            return False
        if isinstance(item, OperationReport):
            return (item.report_type == REPORT == p.operation and item.collection_mode == "inventory"
                    and item.purpose == "issuer_inventory" and item.value_access == "NOT_REQUESTED"
                    and item.value_contract is None and item.proves_completeness == (item.status == "COMPLETE"))
        return (isinstance(item, EntityObservation) and item.purpose == "issuer_inventory" and p.operation == OPERATION
                and item.identity.kind == "credential" and bool(_OBJECT.fullmatch(item.identity.object_id))
                and item.value_match is None)
    except (ValueError, TypeError, AttributeError):
        return False


def validate_machine_record(spec, item):
    """
    작업자 밖에서 제출한 레코드: 받지 않는다(앱 ID의 문법만으로는 그 워크스페이스의 설치임이 입증되지 않는다 — 작업자만 수집한다)
    """
    return False


def _time(value):
    """Slack이 준 epoch 초(정수·글자)를 UTC 시각으로, 아니면 None"""
    try:
        return timestamp(utc_text(int(value) * 1000)) if value not in (None, "", 0) else None
    except (ValueError, TypeError, OverflowError, OSError):
        return None


def _dict(value, *keys) -> dict:
    """중첩 dict를 따라감(없거나 dict가 아니면 빈 dict)"""
    for key in keys:
        value = value.get(key) if isinstance(value, dict) else None
    return value if isinstance(value, dict) else {}


def _failed(exc: SlackError, refused: str) -> str:
    """
    실패의 까닭 코드: 거절이면 ``refused``, 모르는 답이면 SLACK_INVENTORY_REQUEST_FAILED

    Raises:
        CoverageError: 호출 제한(RATE_LIMITED)·장애(METADATA_TEMPORARY_FAILURE) — 실행 전체를 다시 한다
    """
    if exc.code == "SLACK_RATE_LIMITED":
        raise CoverageError("RATE_LIMITED") from None
    if exc.code in ("SLACK_UNAVAILABLE", "SLACK_RESPONSE_LIMIT"):
        raise CoverageError("METADATA_TEMPORARY_FAILURE") from None
    return refused if exc.code in REFUSED else "SLACK_INVENTORY_REQUEST_FAILED"


def _approved(token, client, pacer, workspace):
    """승인된 앱 전부와 빠진 까닭(없으면 None)과 읽은 쪽 수"""
    rows, cursor, pages = [], "", 0
    while True:
        try:
            pacer.before()
        except ReadError as exc:
            return rows, exc.code, pages
        try:
            body = call_engine.send(client, token, "admin.apps.approved.list",
                                    {"team_id": workspace, "limit": 100, **({"cursor": cursor} if cursor else {})})
        except SlackError as exc:
            return rows, _failed(exc, "SLACK_INVENTORY_ACCESS_DENIED"), pages
        items = body.get("approved_apps")
        following = _dict(body, "response_metadata").get("next_cursor") or ""
        if not isinstance(items, list) or not isinstance(following, str):
            return rows, "SLACK_INVENTORY_INVALID_RESPONSE", pages
        pages += 1
        rows += items
        if not following:
            return rows, None, pages
        if pages >= PAGES_MAX:
            return rows, "SLACK_INVENTORY_TOO_MANY", pages
        cursor = following


def _installs(token, client, pacer, workspace, timeout):
    """
    감사 로그의 앱 설치·제거 가운데 그 워크스페이스(또는 조직 전체) 위치의 것: {앱 ID: (상태, 설치한 사용자 ID, 때, 앱 이름)}와 빠진 까닭

    Raises:
        CoverageError: 429·5xx·전송 실패 — 실행 전체를 다시 한다
    """
    found, reason = {}, None
    for action, state in _EVENTS:
        cursor = ""
        for _page in range(AUDIT_PAGES_MAX):
            try:
                pacer.before()
            except ReadError as exc:
                return found, exc.code
            try:
                response = call_engine.audit(client, token, {"action": action, "limit": 200, **({"cursor": cursor} if cursor else {})},
                                             timeout=timeout)
            except Exception:  # noqa: BLE001 -- 전송 오류 문구에 주소·머리가 실릴 수 있어 코드만 남긴다
                raise CoverageError("METADATA_TEMPORARY_FAILURE") from None
            if response.status_code == 429:
                raise CoverageError("RATE_LIMITED")
            if response.status_code >= 500:
                raise CoverageError("METADATA_TEMPORARY_FAILURE")
            try:
                body = response.json() if response.status_code == 200 else None
            except (ValueError, RecursionError):
                body = None
            entries = body.get("entries") if isinstance(body, dict) else None
            if not isinstance(entries, list):
                return found, "SLACK_INVENTORY_AUDIT_UNAVAILABLE"
            for entry in entries:
                app, where = _dict(entry, "entity", "app").get("id"), _dict(entry, "context", "location")
                if not isinstance(app, str) or not _APP.fullmatch(app) or not (
                        where.get("id") == workspace or where.get("type") == "enterprise"):
                    continue
                at = entry.get("date_create")
                if type(at) is not int or app in found and found[app][2] >= at:
                    continue  # 그 앱의 더 늦은 이벤트가 이긴다
                actor, name = _dict(entry, "actor", "user").get("id"), _dict(entry, "entity", "app").get("name")
                found[app] = (state, actor if isinstance(actor, str) and _USER.fullmatch(actor) else None, at,
                              name if isinstance(name, str) and name else None)
            cursor = _dict(body, "response_metadata").get("next_cursor") or ""
            if not isinstance(cursor, str) or not cursor:
                break
        else:
            reason = "SLACK_INVENTORY_TOO_MANY"
    return found, reason


def _record(spec, stamp, app_id, approved, install):
    """앱 하나의 관측(승인 행·설치 이벤트를 합친다)"""
    approved = approved or {}
    app, resolver = _dict(approved, "app"), _dict(approved, "last_resolved_by")
    listed = approved.get("scopes") if isinstance(approved.get("scopes"), list) else []
    scopes = sorted({s["name"] for s in listed if isinstance(s, dict) and isinstance(s.get("name"), str) and _SCOPE.fullmatch(s["name"])})
    state, creator, installed, name = install or ("ACTIVE", None, None, None)
    name = app.get("name") if isinstance(app.get("name"), str) and app["name"] else name
    # 앱 설치에는 만료가 없다: 목록이 만료를 '미확인'이 아니라 '만료 없음'으로 보인다
    facts = [MetadataFact(name="token_type", value=TOKEN_TYPE), MetadataFact(name="scopes", value=scopes),
             MetadataFact(name="never_expires", value=True),
             MetadataFact(name="creator_id", value=creator) if creator else MetadataFact(name="creator_id", state="NULL")]
    if name:
        facts.append(MetadataFact(name="name", value=name[:200]))
    if isinstance(resolver.get("actor_id"), str) and _USER.fullmatch(resolver["actor_id"]):
        facts.append(MetadataFact(name="approved_by", value=resolver["actor_id"]))
    for name, value in (("created_at", installed), ("updated_at", approved.get("date_updated"))):
        if (at := _time(value)) is not None:
            facts.append(MetadataFact(name=name, value=at))
    return EntityObservation(
        scope=spec.scopes[0],
        identity=EntityIdentity(provider="slack", origin=spec.origin, kind="credential", object_id=f"{TOKEN_TYPE}:{app_id}"),
        provenance=MetadataProvenance(operation=OPERATION, observed_at=stamp, resource_id=spec.scopes[0].id,
                                      provider_generated_at=_time(installed), contract_version=CONTRACT),
        facts=facts, provider_state="UNINSTALLED" if state == "REVOKED" else "INSTALLED", normalized_state=state,
        state_basis="PROVIDER_REPORTED")


def collect_pages(spec, *, secrets, checkpoint, check, read_records=None, client=None, now=None):
    """
    승인된 앱과 감사 로그의 앱 설치를 읽어 마지막 페이지 하나로 낸다(앱 설치 관측 + 실행 보고 한 줄)

    Args:
        spec: 수집 spec
        secrets: 풀린 자격증명 (token — 연결의 조직 앱 사용자 토큰)
        checkpoint: 이어 읽을 위치(이 수집은 늘 비어 있어야 한다 — 끝 페이지 하나만 낸다)
        check: 취소·lease 확인 함수
        read_records: 쓰지 않는다
        client: HTTP 클라이언트(없으면 만든다)
        now: 관측 시각(시험용)

    Yields:
        MetadataPage: COMPLETE(끝까지 읽음) 또는 PARTIAL(빠진 까닭)
    """
    if not isinstance(spec, MetadataConnectionSpec):
        spec = MetadataConnectionSpec.model_validate(spec)
    validate_spec(spec)
    token = secrets.get("token")
    if not isinstance(token, str) or not token:
        raise CoverageError("SLACK_USER_TOKEN_REQUIRED")
    if checkpoint:
        raise CoverageError("SLACK_INVENTORY_CHECKPOINT_MISMATCH")
    stamp = timestamp((now() if callable(now) else now or datetime.now(UTC)).isoformat())
    workspace = spec.scopes[0].id
    own = client is None
    if own:
        client = create_client(timeout=spec.options.timeout_seconds, follow_redirects=False)  # 회사 송신 프록시(HTTPS_PROXY·NO_PROXY)를 따른다
    try:
        pacer = Pacer(spec, check)
        rows, reason, pages = _approved(token, client, pacer, workspace)
        installs, audit_reason = _installs(token, client, pacer, workspace, spec.options.timeout_seconds)
    finally:
        if own:
            client.close()
    reasons = [r for r in (reason, audit_reason) if r]
    approved = {}
    for row in rows:
        app = _dict(row, "app").get("id")
        if isinstance(app, str) and _APP.fullmatch(app):
            approved.setdefault(app, row)
        else:
            reasons.append("SLACK_INVENTORY_INVALID_RESPONSE")
    records = []
    for app_id in sorted({*approved, *installs}):
        if len(records) >= min(spec.max_records - 1, RECORDS_MAX):
            reasons.append("SLACK_INVENTORY_TOO_MANY")
            break
        records.append(_record(spec, stamp, app_id, approved.get(app_id), installs.get(app_id)))
    reasons = list(dict.fromkeys(reasons))
    status = "PARTIAL" if reasons else "COMPLETE"
    records.append(OperationReport(
        scope=spec.scopes[0], purpose="issuer_inventory",
        provenance=MetadataProvenance(operation=REPORT, observed_at=stamp, resource_id="", contract_version=CONTRACT),
        status=status, reasons=reasons, pages=pages, received_records=len(rows) + len(installs), saved_records=len(records),
        proves_completeness=status == "COMPLETE", record_quality=RecordQuality(records=len(records), identified=len(records)),
        shape="array", native_schema_version="web-api", report_type=REPORT, collection_mode="inventory"))
    if not all(validate_record(spec, record) for record in records):
        raise CoverageError("SLACK_INVENTORY_INVALID_RECORD")
    check()
    yield MetadataPage(records=records, status=status, reasons=reasons)
