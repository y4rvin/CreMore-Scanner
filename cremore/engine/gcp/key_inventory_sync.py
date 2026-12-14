"""
GCP 서비스 계정·키 목록 수집(읽기 전용, 승인한 프로젝트만)

1. 프로젝트마다 서비스 계정 목록(iam.serviceAccounts.list) → 계정마다 키 목록(iam.serviceAccountKeys.list) → 사용자 관리
   키마다 공개 인증서(iam.serviceAccountKeys.get, publicKeyType=TYPE_X509_PEM_FILE)를 읽어 공개키 지문(SPKI SHA-256)을 남긴다
2. 페이지마다 checkpoint(프로젝트·단계·커서·계정 목록·요청 수)를 내 중간부터 다시 시작한다. 요청 예산·페이지 예산·레코드
   예산과 초당 요청 수(spec.options.requests_per_second)를 지킨다. 호출 제한·일시 장애는 기다림(WAITING)으로 낸다
3. 값은 읽지 않는다: 개인키·발급한 짧은 토큰은 목록으로 받을 수 없고, 응답의 자유 형식 노출 위치 URL도 남기지 않는다
4. 끝까지 읽은 0개 목록은 그 프로젝트의 빈 목록(COMPLETE)이다. 일부만 읽은 프로젝트는 PARTIAL로 남긴다 — 거절·읽지 못한 목록은
   키가 지워졌거나 꺼졌다는 근거가 아니다. 공개 인증서만 거절되면(GCP_PUBLIC_KEY_READ_DENIED) 키 정보는 남기고 지문만 빠진다
한계: 서비스 계정의 API 키·OAuth 클라이언트·사용 기록(Policy Analyzer 등)은 읽지 않는다. 키 폐기·교체도 하지 않는다
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import time
from copy import deepcopy
from datetime import datetime

import httpx
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization

from cremore.engine.coverage.fact_tree_engine import FactWriter, unpack_facts
from cremore.engine.coverage.metadata_model import (
    EntityIdentity,
    EntityObservation,
    MetadataPage,
    MetadataProvenance,
    MetadataRelation,
    OperationReport,
    timestamp,
)
from cremore.engine.gcp import asset_inventory_engine as assets
from cremore.engine.gcp.service_account_engine import EMAIL, KEY_ID, PROJECT, GcpError, TokenSource
from cremore.utils.http_client import HTTPResponseTooLargeError, bounded_request, create_client
from cremore.utils.time_format import utc_now

ORIGIN = "https://googleapis.com"
CONTRACT_VERSION = "gcp-service-account-keys-v1"
IAM = "https://iam.googleapis.com/v1/"
# 보낼 수 있는 경로: 프로젝트의 서비스 계정 목록, 계정의 키 목록, 키 하나
_PATH = re.compile(r"projects/(?:[a-z][a-z0-9-]{4,28}[a-z0-9]|[0-9]{1,20})/serviceAccounts"
                   r"(?:/[A-Za-z0-9.@_+-]+(?:/keys(?:/[0-9a-f]{40})?)?)?")
# 기다렸다 이어 가는 실패(나머지는 그 프로젝트의 빈틈으로 남긴다)
DEFERRED = frozenset({"GCP_RATE_LIMITED", "GCP_PROVIDER_UNAVAILABLE", "GCP_AUTH_TEMPORARILY_UNAVAILABLE",
                      "GCP_X509_FEDERATION_UNAVAILABLE"})
# 그 실행을 멈추는 실패(다음 프로젝트로 넘어가도 같은 결과)
STOPPING = frozenset({"GCP_AUTHENTICATION_FAILED", "GCP_REQUEST_BUDGET_EXCEEDED", "GCP_PAGE_BUDGET_EXCEEDED",
                      "GCP_RECORD_BUDGET_EXCEEDED", "GCP_TARGET_BUDGET_EXCEEDED"})
CAPABILITIES = frozenset({"inventory", "relations", "public_keys"})
# 공개 인증서 조회만 거절됨: 키 정보는 남고 공개키 지문만 빠진다(그 프로젝트 보고는 PARTIAL)
PUBLIC_DENIED = "GCP_PUBLIC_KEY_READ_DENIED"
_STATUS = {401: "GCP_AUTHENTICATION_FAILED", 403: "GCP_PERMISSION_DENIED_OR_API_DISABLED",
           404: "GCP_RESOURCE_NOT_VISIBLE", 429: "GCP_RATE_LIMITED"}


def validate_spec(spec):
    """
    수집 설정 검사: 승인한 프로젝트 범위·서비스 계정 키 하나·목록 수집만(아니면 ValueError)

    Args:
        spec: MetadataConnectionSpec
    """
    federated = spec.auth_type == "gcp_x509"
    if (spec.provider != "gcp" or spec.origin != ORIGIN or spec.edition != "cloud"
            or spec.auth_type not in {"gcp_service_account", "gcp_x509"} or "inventory" not in spec.capabilities
            or set(spec.capabilities) - CAPABILITIES or set(spec.secret_refs) != (set() if federated else {"private_key"})
            or spec.options.mode != "inventory" or spec.options.sources not in ([], ["creator"])
            or (not federated and spec.options.sources) or spec.options.include_values
            or spec.options.include_audit_events
            or any(not (s.kind == "project" and PROJECT.fullmatch(s.id)
                        or federated and s.kind == "organization" and assets.ORGANIZATION.fullmatch(s.id)) for s in spec.scopes)):
        raise ValueError("GCP_EXPLICIT_PROJECT_KEY_INVENTORY_REQUIRED")


def validate_record(spec, record):
    """
    저장할 기록이 이 설정의 프로젝트·출처·신원 모양에 맞는지

    Returns:
        bool: 맞으면 True
    """
    if record.scope not in spec.scopes or record.purpose != "issuer_inventory":
        return False
    if isinstance(record, OperationReport):
        return record.provenance.operation == "gcp.service_account_inventory"
    if isinstance(record, MetadataRelation):
        return (record.relation == "owns" and record.match_basis == "PROVIDER_EXPLICIT"
                and record.subject.provider == record.target.provider == "gcp"
                and record.subject.origin == record.target.origin == spec.origin
                and record.subject.object_id.startswith("serviceAccount:")
                and record.target.object_id.startswith("serviceAccountKey:"))
    if not isinstance(record, EntityObservation) or record.value_match is not None:
        return False
    facts = unpack_facts([f.model_dump() for f in record.facts])
    email = facts.get("service_account_email")
    expected = (f"serviceAccountKey:{email}:{facts.get('key_id')}" if record.identity.kind == "credential"
                else "serviceAccount:" + str(email))
    project = facts.get("project_id")
    scoped = project == record.scope.id if record.scope.kind == "project" else isinstance(project, str) and PROJECT.fullmatch(project)
    return (record.identity.provider == "gcp" and record.identity.origin == spec.origin
            and record.identity.object_id == expected and scoped
            and record.provenance.operation in {"gcp_iam_service_accounts", "gcp_iam_service_account_keys"})


def validate_machine_record(spec, record):
    """밖에서 제출한 기록은 받지 않는다: 공개키 지문·없음 판단은 작업자가 직접 읽은 것만 근거가 된다"""
    return False


class _Transport:
    """닫힌 IAM 읽기 경로만 보내는 GET(요청 예산·초당 요청 수·취소 확인)"""

    def __init__(self, client, token, spec, state, check):
        self.client, self.token, self.spec, self.state, self.check = client, token, spec, state, check
        self.next_slot = 0.0

    def get(self, path, params=None) -> dict:
        if not _PATH.fullmatch(path):
            raise GcpError("GCP_UNAPPROVED_RESOURCE")
        return self._request("GET", IAM + path, params=params)

    def organization_keys(self, organization, params):
        if not assets.ORGANIZATION.fullmatch(organization):
            raise GcpError("GCP_UNAPPROVED_RESOURCE")
        return self._request("GET", f"{assets.ASSET_API}organizations/{organization}/assets", params=params)

    def creator(self, scope, name):
        if not _PATH.fullmatch(name):
            raise GcpError("GCP_UNAPPROVED_RESOURCE")
        return assets.creator(self._request("POST", assets.LOG_URL, json=assets.creator_query(scope, name)), name)

    def _request(self, method, url, **options):
        self.check()
        if self.state["requests"] >= self.spec.max_requests:
            raise GcpError("GCP_REQUEST_BUDGET_EXCEEDED")
        self.state["requests"] += 1
        delay = self.next_slot - time.monotonic()
        while delay > 0:
            time.sleep(min(delay, .25))
            self.check()
            delay = self.next_slot - time.monotonic()
        self.next_slot = time.monotonic() + 1 / self.spec.options.requests_per_second
        try:
            response = bounded_request(self.client, method, url, **options,
                                       headers={"Authorization": "Bearer " + self.token(), "Accept": "application/json"},
                                       timeout=self.spec.options.timeout_seconds, follow_redirects=False,
                                       max_response_bytes=self.spec.options.max_response_bytes)
        except HTTPResponseTooLargeError:
            raise GcpError("GCP_RESPONSE_TOO_LARGE") from None
        except httpx.HTTPError:
            raise GcpError("GCP_PROVIDER_UNAVAILABLE") from None
        finally:
            self.check()
        if response.status_code != 200:
            raise GcpError(_STATUS.get(response.status_code, "GCP_PROVIDER_UNAVAILABLE" if response.status_code >= 500
                                       else "GCP_RESPONSE_INVALID"))
        try:
            body = response.json()
        except ValueError:
            raise GcpError("GCP_RESPONSE_INVALID") from None
        if not isinstance(body, dict):
            raise GcpError("GCP_RESPONSE_INVALID")
        return body


def _provenance(operation, resource=""):
    return MetadataProvenance(operation=operation, resource_id=resource, observed_at=utc_now().isoformat(),
                              contract_version=CONTRACT_VERSION)


def _identity(spec, kind, value):
    return EntityIdentity(provider="gcp", origin=spec.origin, tenant=spec.tenant, tenant_confirmed=spec.tenant_confirmed,
                          kind=kind, object_id=value)


def account(project, row) -> dict:
    """
    서비스 계정 목록의 행 하나를 검사한 사실

    Returns:
        dict: 프로젝트·리소스 이름·이메일·고유 ID·꺼짐·표시 이름, 모양이 틀리면 GcpError(GCP_SERVICE_ACCOUNT_IDENTITY_INVALID)
    """
    email, uid = row.get("email"), row.get("uniqueId")
    if (not isinstance(email, str) or not EMAIL.fullmatch(email)
            or not isinstance(uid, str) or not re.fullmatch(r"[0-9]{6,32}", uid)
            or row.get("projectId") != project
            or row.get("name") not in {f"projects/{project}/serviceAccounts/{email}",
                                       f"projects/{project}/serviceAccounts/{uid}"}
            or type(row.get("disabled", False)) is not bool):
        raise GcpError("GCP_SERVICE_ACCOUNT_IDENTITY_INVALID")
    return {"project_id": project, "resource_name": f"projects/{project}/serviceAccounts/{email}",
            "service_account_email": email, "id": uid, "disabled": row.get("disabled", False),
            "display_name": row.get("displayName", ""), "principal_kind": "SERVICE_ACCOUNT"}


def key(acct, row) -> dict:
    """
    키 목록의 행 하나를 검사한 사실(문서에 있는 열거 신호만, 자유 형식 노출 위치는 버린다)

    Returns:
        dict: 키 ID·종류(사용자·시스템 관리)·꺼짐·알고리즘·유효 기간 등, 모양이 틀리면 GcpError(GCP_KEY_IDENTITY_INVALID)
    """
    project, email, uid = (acct[n] for n in ("project_id", "service_account_email", "id"))
    name = row.get("name", "")
    key_id = name.rsplit("/", 1)[-1] if isinstance(name, str) else ""
    kind = row.get("keyType")
    if (not KEY_ID.fullmatch(key_id) or kind not in {"USER_MANAGED", "SYSTEM_MANAGED"}
            or name not in {f"projects/{project}/serviceAccounts/{email}/keys/{key_id}",
                            f"projects/{project}/serviceAccounts/{uid}/keys/{key_id}"}
            or type(row.get("disabled", False)) is not bool):
        raise GcpError("GCP_KEY_IDENTITY_INVALID")
    statuses = row.get("extendedStatus", [])
    if not isinstance(statuses, list) or any(not isinstance(s, dict) for s in statuses):
        raise GcpError("GCP_KEY_EXTENDED_STATUS_INVALID")
    result = {"project_id": project, "service_account_email": email, "service_account_id": uid,
              "resource_name": f"projects/{project}/serviceAccounts/{email}/keys/{key_id}", "key_id": key_id,
              "key_type": "service_account_" + kind.lower() + "_key", "disabled": row.get("disabled", False),
              "key_origin": row.get("keyOrigin"), "key_algorithm": row.get("keyAlgorithm"),
              "disabled_reason": row.get("disableReason"),
              "valid_after_time": timestamp(row.get("validAfterTime")),
              "valid_before_time": timestamp(row.get("validBeforeTime")),
              "extended_status": sorted({s["key"] for s in statuses
                                         if s.get("key") == "SERVICE_ACCOUNT_KEY_EXTENDED_STATUS_KEY_EXPOSED"})}
    return {k: v for k, v in result.items() if v is not None}


def public_fingerprint(row) -> str:
    """
    키의 공개 인증서(base64 PEM)에서 공개키 지문

    Returns:
        str: DER SubjectPublicKeyInfo의 SHA-256(소문자 16진수), 읽히지 않으면 GcpError(GCP_PUBLIC_KEY_INVALID)
    """
    raw = row.get("publicKeyData")
    try:
        if not isinstance(raw, str) or not 1 <= len(raw) <= 32768:
            raise ValueError
        public = x509.load_pem_x509_certificate(base64.b64decode(raw, validate=True)).public_key()
        der = public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        return hashlib.sha256(der).hexdigest()
    except (ValueError, TypeError, binascii.Error, UnsupportedAlgorithm):
        raise GcpError("GCP_PUBLIC_KEY_INVALID") from None


def _observation(spec, scope, facts, *, is_key=False):
    email = facts["service_account_email"]
    object_id = f"serviceAccountKey:{email}:{facts['key_id']}" if is_key else "serviceAccount:" + email
    state = "DISABLED" if facts["disabled"] else "ACTIVE"
    if (is_key and not facts["disabled"] and facts.get("valid_before_time")
            and datetime.fromisoformat(facts["valid_before_time"]) <= utc_now()):
        state = "EXPIRED"
    writer = FactWriter()
    values = writer.facts(facts)
    return EntityObservation(scope=scope, purpose="issuer_inventory",
                             identity=_identity(spec, "credential" if is_key else "principal", object_id),
                             provenance=_provenance("gcp_iam_service_account_keys" if is_key else "gcp_iam_service_accounts",
                                                    facts["resource_name"]),
                             facts=values, omissions=writer.omissions, provider_state=state.lower(),
                             normalized_state=state, state_basis="PROVIDER_REPORTED")


def _ownership(spec, scope, facts):
    email = facts["service_account_email"]
    return MetadataRelation(scope=scope, purpose="issuer_inventory",
                            subject=_identity(spec, "principal", "serviceAccount:" + email),
                            target=_identity(spec, "credential", f"serviceAccountKey:{email}:{facts['key_id']}"),
                            relation="owns", match_basis="PROVIDER_EXPLICIT", confidence="EXACT",
                            provenance=_provenance("gcp.service_account_owns_key", facts["resource_name"]))


def _config_hash(spec):
    return hashlib.sha256(json.dumps(spec.model_dump(exclude={"secret_refs"}), sort_keys=True).encode()).hexdigest()


def _report(scope, state):
    errors = sorted(set(state["project_errors"]))
    return OperationReport(scope=scope, purpose="issuer_inventory", provenance=_provenance("gcp.service_account_inventory"),
                           status="PARTIAL" if errors else "COMPLETE", reasons=errors, pages=state["project_pages"],
                           received_records=state["project_records"], saved_records=state["project_records"],
                           proves_completeness=not errors and scope.kind == "project", collection_mode="inventory",
                           report_type="service_accounts_and_keys")


def _fresh(spec):
    return {"contract": CONTRACT_VERSION, "config_hash": _config_hash(spec), "project": 0, "stage": "accounts",
            "cursor": "", "seen_cursors": [], "accounts": [], "account": 0, "requests": 0, "pages": 0, "records": 0,
            "errors": [], "project_errors": [], "project_pages": 0, "project_records": 0}


def _accounts_page(spec, scope, state, read, records):
    params = {"pageSize": min(spec.options.page_size, 100)}
    if state["cursor"]:
        params["pageToken"] = state["cursor"]
    organization = scope.kind == "organization"
    body = (read.organization_keys(scope.id, assets.asset_params(spec.options.page_size, state["cursor"]))
            if organization else read.get(f"projects/{scope.id}/serviceAccounts", params))
    rows = body.get("assets" if organization else "accounts", [])
    if (not isinstance(rows, list) or len(rows) > min(spec.options.page_size, 100)
            or any(not isinstance(r, dict) for r in rows)):
        raise GcpError("GCP_ACCOUNT_LIST_INVALID")
    accounts = []
    known_paths = {entry.get("asset_path") for entry in state["accounts"]}
    for row in rows:
        asset_path = assets.account_path(scope.id, row) if organization else None
        source = row
        if asset_path:
            if asset_path in known_paths:
                continue
            known_paths.add(asset_path)
            try:
                source = read.get(asset_path)
            except GcpError as exc:
                code = str(exc)
                if code != "GCP_PERMISSION_DENIED_OR_API_DISABLED":
                    raise
                state["errors"] = sorted(set(state["errors"]) | {code})
                state["project_errors"] = sorted(set(state["project_errors"]) | {code})
                continue
        project = source.get("projectId") if organization else scope.id
        if not isinstance(project, str) or not PROJECT.fullmatch(project):
            raise GcpError("GCP_SERVICE_ACCOUNT_IDENTITY_INVALID")
        facts = account(project, source)
        if asset_path:
            named_project, named_account = asset_path.split("/")[1::2]
            if (not named_project.isdecimal() and named_project != project
                    or named_account not in (facts["id"], facts["service_account_email"])):
                raise GcpError("GCP_ASSET_SCOPE_MISMATCH")
        if any(a["id"] == facts["id"] for a in state["accounts"] + accounts):
            if organization:
                continue
            raise GcpError("GCP_DUPLICATE_ACCOUNT")
        if len(state["accounts"]) + len(accounts) >= spec.options.max_targets:
            raise GcpError("GCP_TARGET_BUDGET_EXCEEDED")
        records.append(_observation(spec, scope, facts))
        # 다시 시작에는 검사한 신원만 있으면 된다(자유 형식 표시 이름은 checkpoint에 두지 않는다)
        accounts.append({**{k: v for k, v in facts.items() if k != "display_name"},
                         **({"asset_path": asset_path} if asset_path else {})})
    cursor = body.get("nextPageToken", "")
    if not isinstance(cursor, str) or len(cursor) > 2048 or (cursor and cursor in state["seen_cursors"]):
        raise GcpError("GCP_PAGINATION_INVALID")
    state["accounts"].extend(accounts)
    state["cursor"] = cursor
    if cursor:
        state["seen_cursors"].append(cursor)
    else:
        state["stage"] = "keys"


def _keys_page(spec, scope, state, read, records):
    acct = state["accounts"][state["account"]]
    rows = read.get(acct["resource_name"] + "/keys").get("keys", [])
    if not isinstance(rows, list) or any(not isinstance(r, dict) for r in rows):
        raise GcpError("GCP_KEY_LIST_INVALID")
    seen = set()
    for row in rows:
        facts = key(acct, row)
        if facts["key_id"] in seen:
            raise GcpError("GCP_DUPLICATE_KEY")
        seen.add(facts["key_id"])
        if (facts["key_type"] == "service_account_user_managed_key" and "public_keys" in spec.capabilities
                and PUBLIC_DENIED not in state["project_errors"]):
            try:
                public = read.get(facts["resource_name"], {"publicKeyType": "TYPE_X509_PEM_FILE"})
            except GcpError as exc:
                if str(exc) != "GCP_PERMISSION_DENIED_OR_API_DISABLED":
                    raise
                # 공개 인증서만 거절됐다: 읽은 키 정보는 남기고 공개키 지문만 빠진다(그 프로젝트의 나머지 키도 묻지 않는다)
                state["errors"] = sorted(set(state["errors"]) | {PUBLIC_DENIED})
                state["project_errors"] = sorted(set(state["project_errors"]) | {PUBLIC_DENIED})
            else:
                if key(acct, public)["key_id"] != facts["key_id"]:
                    raise GcpError("GCP_PUBLIC_KEY_IDENTITY_CHANGED")
                facts["spki_sha256"] = public_fingerprint(public)
        if ("creator" in spec.options.sources and facts["key_type"] == "service_account_user_managed_key"
                and "GCP_CREATOR_AUDIT_UNAVAILABLE" not in state["project_errors"]):
            try:
                facts.update(read.creator(scope, facts["resource_name"]))
            except GcpError as exc:
                # 거절·API 꺼짐, 그리고 닿지 못함(송신 프록시가 logging.googleapis.com을 막는 등): 만든 사람 근거만 빼고 그 프로젝트의
                # 나머지를 계속 모은다(같은 키에서 기다림을 되풀이하지 않는다)
                if str(exc) not in ("GCP_PERMISSION_DENIED_OR_API_DISABLED", "GCP_PROVIDER_UNAVAILABLE"):
                    raise
                state["errors"] = sorted(set(state["errors"]) | {"GCP_CREATOR_AUDIT_UNAVAILABLE"})
                state["project_errors"] = sorted(set(state["project_errors"]) | {"GCP_CREATOR_AUDIT_UNAVAILABLE"})
        records.append(_observation(spec, scope, facts, is_key=True))
        if "relations" in spec.capabilities:
            records.append(_ownership(spec, scope, facts))
    state["account"] += 1


def collect_pages(spec, *, secrets, checkpoint, check, read_records=None, client=None, token_source=None, **_kwargs):
    """
    승인한 프로젝트마다 서비스 계정과 키를 페이지로 냄

    Args:
        spec: MetadataConnectionSpec
        secrets: {"private_key": 서비스 계정 JSON 키 문서}
        checkpoint: 지난 페이지의 checkpoint(없으면 처음부터)
        check: 취소·시간 확인 함수
        read_records: 쓰지 않는다(계약 인자)
        client: HTTP 클라이언트(시험용, 없으면 만든다)

    Yields:
        MetadataPage: 레코드·checkpoint, 마지막은 COMPLETE·PARTIAL, 일시 실패는 WAITING, 인증 실패는 FAILED
    """
    validate_spec(spec)
    owned = client is None
    # 두 인증 방식 모두 회사 송신 프록시(HTTPS_PROXY·NO_PROXY)를 따른다
    client = client or create_client(timeout=spec.options.timeout_seconds, follow_redirects=False)
    state = deepcopy(checkpoint) if checkpoint else _fresh(spec)
    try:
        if state.get("contract") != CONTRACT_VERSION or state.get("config_hash") != _config_hash(spec):
            raise GcpError("GCP_CHECKPOINT_SCOPE_CHANGED")
        if spec.auth_type == "gcp_x509":
            source = token_source
            if source is None or not EMAIL.fullmatch(getattr(source, "principal", "")):
                raise GcpError("GCP_X509_FEDERATION_UNSET")
            if spec.principal_pin and spec.principal_pin != source.principal:
                raise GcpError("GCP_COLLECTOR_PRINCIPAL_CHANGED")
            check()
            source()
            check()
        else:
            source = TokenSource(secrets.get("private_key"), client, principal=spec.principal_pin)
        if state.get("principal") and state["principal"] != source.principal:
            raise GcpError("GCP_COLLECTOR_PRINCIPAL_CHANGED")
        state["principal"] = source.principal
        read = _Transport(client, source, spec, state, check)
        while state["project"] < len(spec.scopes):
            check()
            scope = spec.scopes[state["project"]]
            records = []
            try:
                closing = state["stage"] == "keys" and state["account"] >= len(state["accounts"])
                if not closing and state["pages"] >= spec.max_pages:
                    raise GcpError("GCP_PAGE_BUDGET_EXCEEDED")
                if state["stage"] == "accounts":
                    _accounts_page(spec, scope, state, read, records)
                elif not closing:
                    _keys_page(spec, scope, state, read, records)
                else:
                    records.append(_report(scope, state))
                    state.update(project=state["project"] + 1, stage="accounts", cursor="", seen_cursors=[], accounts=[],
                                 account=0, project_errors=[], project_pages=0, project_records=0)
                    yield MetadataPage(records=records, checkpoint=deepcopy(state), principal_id=source.principal,
                                       principal_verified=True)
                    continue
                if state["records"] + len(records) > spec.max_records:
                    raise GcpError("GCP_RECORD_BUDGET_EXCEEDED")
                state["records"] += len(records)
                state["project_records"] += len(records)
                state["pages"] += 1
                state["project_pages"] += 1
            except (GcpError, ValueError) as exc:
                code = str(exc) if isinstance(exc, GcpError) else "GCP_RESPONSE_INVALID"
                if code in DEFERRED:
                    yield MetadataPage(checkpoint=deepcopy(state), status="WAITING", reasons=[code])
                    return
                state["errors"] = sorted(set(state["errors"]) | {code})
                state["project_errors"] = sorted(set(state["project_errors"]) | {code})
                if code in STOPPING:
                    yield MetadataPage(records=[_report(scope, state)], checkpoint=deepcopy(state), status="PARTIAL",
                                       reasons=state["errors"])
                    return
                # 그 목록 하나만 빈틈으로 두고 다음 계정(또는 키 단계)으로 넘어간다
                if state["stage"] == "accounts":
                    state["stage"] = "keys"
                else:
                    state["account"] += 1
                records = []
            yield MetadataPage(records=records, checkpoint=deepcopy(state), principal_id=source.principal,
                               principal_verified=True)
        yield MetadataPage(checkpoint=deepcopy(state), principal_id=source.principal, principal_verified=True,
                           status="PARTIAL" if state["errors"] else "COMPLETE", reasons=state["errors"])
    except GcpError as exc:
        if str(exc) in DEFERRED:
            yield MetadataPage(checkpoint=deepcopy(state), status="WAITING", reasons=[str(exc)])
        else:
            yield MetadataPage(status="FAILED", reasons=[str(exc)])
    finally:
        if owned:
            client.close()
