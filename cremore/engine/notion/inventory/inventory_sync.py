"""
Notion 워크스페이스의 발급 목록 수집: 개인 액세스 토큰의 값 없는 메타데이터 (Enterprise — Admin API)

등록된 schema 2 adapter(provider_registry_engine의 "notion")다. 연결의 조직 토큰(역할 org_token — personal-access-token:read)으로
call_engine.send만 부른다. ``GET /admin/v1/spaces/{워크스페이스}/personal_access_tokens``를 Notion 커서로 끝까지(100개씩) 읽는다. 이 API는
토큰 값을 돌려주지 않는다. 상태는 Notion이 주는 active·expired·revoked. 만든 사람은 Notion 사용자 ID(creator.id)만 남긴다(이름·이메일은
남기지 않는다) — 개인 액세스 토큰은 만든 사람으로 동작하므로 그 계정이 주인이다(inventory.owner_engine).

거절(401·403)·없음(404 — 조직 밖의 워크스페이스)·모양 틀림이면 그때까지 읽은 행과 PARTIAL(까닭 코드)이다 — 빠진 토큰이 없다는 뜻이
아니다. 429·5xx·전송 실패는 실행 전체를 나중에 다시 한다.

한계: 한 번의 실행이 목록 전체를 읽어 마지막 페이지 하나로 낸다(중간 저장 없음) — 끊기면 처음부터 다시 읽는다. RECORDS_MAX·요청 예산을
넘는 워크스페이스는 PARTIAL이다(완전성 주장 없음). 내부 연결·공개 연결은 목록 API가 없어 모으지 않는다.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime

from cremore.config import NOTION_API_URL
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
from cremore.engine.notion import call_engine
from cremore.utils.http_client import create_client

CONTRACT = "notion-personal-access-tokens-v1"
OPERATION = "notion.personal_access_tokens"
REPORT = "notion.tokens"
TOKEN_TYPE = "personal_access_token"
PAGES_MAX = 100  # 1만 개까지(쪽 100개 × 100개)
RECORDS_MAX = 4999  # 한 페이지(MetadataPage 5,000행)에 보고 한 줄을 더해 낸다
_UUID = re.compile(call_engine.UUID)
_OBJECT = re.compile(TOKEN_TYPE + ":" + call_engine.UUID)
# Notion 상태 -> 정규 상태
_STATES = {"active": "ACTIVE", "expired": "EXPIRED", "revoked": "REVOKED"}
_TIMES = ("created_at", "expires_at", "last_used_at", "revoked_at")  # Notion은 밀리초 epoch로 준다


def validate_spec(spec):
    """
    수집 spec이 이 SaaS·클라우드 계약에 맞는지 확인(맞지 않으면 사유 코드로 ValueError)

    Args:
        spec: 수집 spec (MetadataConnectionSpec)
    """
    if spec.origin != NOTION_API_URL or spec.edition != "cloud":
        raise ValueError("NOTION_INVENTORY_ORIGIN_INVALID")
    if len(spec.scopes) != 1 or spec.scopes[0].kind != "workspace" or not _UUID.fullmatch(spec.scopes[0].id):
        raise ValueError("NOTION_INVENTORY_WORKSPACE_SCOPE_REQUIRED")
    if spec.auth_type != "bearer" or set(spec.secret_refs) != {"token"}:
        raise ValueError("NOTION_ORG_TOKEN_REQUIRED")
    if (spec.capabilities != ["inventory"] or spec.options.mode != "inventory" or spec.options.page_size > 100
            or spec.options.include_values or spec.options.include_audit_events):
        raise ValueError("NOTION_INVENTORY_OPTION_NOT_SUPPORTED")


def validate_record(spec, item):
    """
    레코드가 이 수집이 내는 모양인지: 개인 액세스 토큰 하나의 관측, 실행 보고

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
    작업자 밖에서 제출한 레코드: 받지 않는다(토큰 ID의 문법만으로는 그 워크스페이스의 토큰임이 입증되지 않는다 — 작업자만 수집한다)
    """
    return False


def _fact(name, value):
    """Notion 칸 하나의 사실: null은 NULL, 값 검사에 걸리면 INVALID(값은 남기지 않는다)"""
    if value is None:
        return MetadataFact(name=name, state="NULL")
    try:
        if name in _TIMES:
            if type(value) not in (int, float):
                raise ValueError(name)
            value = timestamp(utc_text(value))
        return MetadataFact(name=name, value=value)
    except (ValueError, TypeError, OverflowError, OSError):
        return MetadataFact(name=name, state="INVALID", reason="NOTION_FIELD_INVALID")


def _record(spec, stamp, path, row):
    """목록 행 하나의 관측(ID가 없거나 틀리면 None)"""
    tid = row.get("id") if isinstance(row, dict) else None
    if not isinstance(tid, str) or not _UUID.fullmatch(tid):
        return None
    creator = row.get("creator") if isinstance(row.get("creator"), dict) else {}
    owner = creator.get("id")
    facts = [MetadataFact(name="token_type", value=TOKEN_TYPE),
             _fact("creator_id", owner) if isinstance(owner, str) and _UUID.fullmatch(owner) else
             MetadataFact(name="creator_id", state="INVALID", reason="NOTION_FIELD_INVALID"),
             *(_fact(name, row.get(name)) for name in ("name", *_TIMES) if name in row)]
    status = row.get("status") if isinstance(row.get("status"), str) else None
    normalized = _STATES.get(status, "UNKNOWN")
    created = next((f.value for f in facts if f.name == "created_at" and f.state == "PRESENT"), None)
    return EntityObservation(
        scope=spec.scopes[0],
        identity=EntityIdentity(provider="notion", origin=spec.origin, kind="credential", object_id=f"{TOKEN_TYPE}:{tid}"),
        provenance=MetadataProvenance(operation=OPERATION, observed_at=stamp, resource_id=path, provider_generated_at=created,
                                      contract_version=CONTRACT),
        facts=facts, provider_state=status.upper() if status in _STATES else "UNKNOWN", normalized_state=normalized,
        state_basis="PROVIDER_REPORTED" if normalized != "UNKNOWN" else "UNKNOWN")


def _rows(spec, token, client, pacer, path):
    """
    목록 전체와 빠진 까닭(없으면 None)과 읽은 쪽 수. 거절·없음·모양 틀림이면 그때까지 읽은 행과 까닭

    Raises:
        CoverageError: 429(RATE_LIMITED)·5xx·전송 실패(METADATA_TEMPORARY_FAILURE) — 실행 전체를 다시 한다
    """
    rows, cursor, pages = [], "", 0
    while True:
        try:
            pacer.before()
        except ReadError as exc:
            return rows, exc.code, pages
        params = {"page_size": spec.options.page_size, **({"start_cursor": cursor} if cursor else {})}
        try:
            response = call_engine.send(client, token, path, org=True, params=params, timeout=spec.options.timeout_seconds,
                                        max_response_bytes=spec.options.max_response_bytes)
        except call_engine.NotionCallError:
            raise
        except Exception:  # noqa: BLE001 -- 전송 오류 문구에 주소·머리가 실릴 수 있어 코드만 남긴다
            raise CoverageError("METADATA_TEMPORARY_FAILURE") from None
        code = response.status_code
        if code == 429:
            raise CoverageError("RATE_LIMITED")
        if code >= 500:
            raise CoverageError("METADATA_TEMPORARY_FAILURE")
        if code in (401, 403):
            return rows, "NOTION_INVENTORY_ACCESS_DENIED", pages
        if code == 404:
            return rows, "NOTION_INVENTORY_NOT_AVAILABLE", pages
        if code != 200:
            return rows, "NOTION_INVENTORY_REQUEST_FAILED", pages
        try:
            body = response.json()
        except (ValueError, RecursionError):
            return rows, "NOTION_INVENTORY_INVALID_RESPONSE", pages
        results = body.get("results") if isinstance(body, dict) else None
        more = body.get("has_more") if isinstance(body, dict) else None
        following = body.get("next_cursor") if isinstance(body, dict) else None
        if not isinstance(results, list) or type(more) is not bool or more and not (isinstance(following, str) and following):
            return rows, "NOTION_INVENTORY_INVALID_RESPONSE", pages
        pages += 1
        rows += results
        if not more:
            return rows, None, pages
        if pages >= PAGES_MAX:
            return rows, "NOTION_INVENTORY_TOO_MANY", pages
        cursor = following


def collect_pages(spec, *, secrets, checkpoint, check, read_records=None, client=None, now=None):
    """
    개인 액세스 토큰 목록을 읽어 마지막 페이지 하나로 낸다(토큰 관측 + 실행 보고 한 줄)

    Args:
        spec: 수집 spec
        secrets: 풀린 자격증명 (token — 연결의 조직 토큰)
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
        raise CoverageError("NOTION_ORG_TOKEN_REQUIRED")
    if checkpoint:
        raise CoverageError("NOTION_INVENTORY_CHECKPOINT_MISMATCH")
    stamp = timestamp((now() if callable(now) else now or datetime.now(UTC)).isoformat())
    path = f"/v1/spaces/{spec.scopes[0].id}/personal_access_tokens"
    own = client is None
    if own:
        client = create_client(timeout=spec.options.timeout_seconds, follow_redirects=False)  # 회사 송신 프록시(HTTPS_PROXY·NO_PROXY)를 따른다
    try:
        rows, reason, pages = _rows(spec, token, client, Pacer(spec, check), path)
    finally:
        if own:
            client.close()
    reasons = [reason] if reason else []
    records, seen = [], set()
    limit = min(spec.max_records - 1, RECORDS_MAX)
    for row in rows:
        item = _record(spec, stamp, path, row)
        if item is None:
            reasons.append("NOTION_INVENTORY_INVALID_RESPONSE")
        elif item.identity.object_id not in seen:
            if len(records) >= limit:
                reasons.append("NOTION_INVENTORY_TOO_MANY")
                break
            seen.add(item.identity.object_id)
            records.append(item)
    reasons = list(dict.fromkeys(reasons))
    status = "PARTIAL" if reasons else "COMPLETE"
    records.append(OperationReport(
        scope=spec.scopes[0], purpose="issuer_inventory",
        provenance=MetadataProvenance(operation=REPORT, observed_at=stamp, resource_id="", contract_version=CONTRACT),
        status=status, reasons=reasons, pages=pages, received_records=len(rows), saved_records=len(records),
        proves_completeness=status == "COMPLETE", record_quality=RecordQuality(records=len(records), identified=len(records)),
        shape="array", native_schema_version=call_engine.ADMIN_VERSION, report_type=REPORT, collection_mode="inventory"))
    if not all(validate_record(spec, record) for record in records):
        raise CoverageError("NOTION_INVENTORY_INVALID_RECORD")
    check()
    yield MetadataPage(records=records, status=status, reasons=reasons)
