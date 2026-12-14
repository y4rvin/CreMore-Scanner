"""
GitHub Enterprise 자격증명 CSV export를 메모리 안에서만 기록으로 바꿈

전송 방식은 구현 세부다. 호출자는 다른 메타데이터 수집기와 같은 형식의 기록을 받으며 CSV·다운로드 URL·원본 해시는
받지 않는다. 자격증명 하나의 행이 붙어 있다는 보장이 없으므로 자격증명 신원과 조직 승인을 따로 중복 제거한다.

1. rows: 다운로드 조각을 줄·행 크기 한도 안에서 허용한 열만 남긴 행으로 바꿈
2. normalize: 행 하나를 발급 목록 값과 조직 승인으로 정규화
3. Projection.project: 이미 본 자격증명·승인은 거르고 새 기록(관측·관계)으로 바꿈
"""

from __future__ import annotations

import codecs
import csv
import hashlib
import json
import logging
import re
from datetime import UTC, datetime

from cremore.config import (
    GITHUB_EXPORT_MAX_BYTES,
    GITHUB_EXPORT_MAX_ROWS,
)
from cremore.engine.coverage.metadata_model import MetadataOmission
from cremore.engine.github.metadata.metadata_http_sync import SourceError
from cremore.engine.github.metadata.normalization_engine import (
    INVENTORY_ID_TYPES,
    fingerprint_key,
    identity,
    inventory_observation,
    observation,
    record_values,
    relation,
)
from cremore.engine.github.metadata.option_contract_engine import GITHUB_EXPORT_TYPES
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

MAX_EXPORT_BYTES = GITHUB_EXPORT_MAX_BYTES
MAX_ROW_BYTES = 64 << 10
MAX_EXPORT_ROWS = GITHUB_EXPORT_MAX_ROWS
EXPORT_ID = re.compile(r"[A-Za-z0-9_-]{1,200}")
_ID = re.compile(r"[A-Za-z0-9_.:-]{1,256}")
_NUMBER = re.compile(r"(?:0|[1-9][0-9]{0,19})")
_NAME = re.compile(r"[A-Za-z0-9_./*-]{1,128}")
# Export가 주는 credential_type: 연결이 고른 유형으로 거를 때 쓰는 이름표와 같은 목록이다
CREDENTIAL_TYPES = frozenset(GITHUB_EXPORT_TYPES)
_REQUIRED = {"credential_type", "credential_id", "item_type", "fingerprint",
             "owner_id", "owner_type", "organization_id", "organization"}
_TEXT = {"display_name", "owner", "owner_type", "application", "credential_state",
         "expiry_status", "past_expiration_policy_basis", "repository_selection"}
_NUMBERS = {"owner_id", "application_id", "authorization_count", "age_days"}
_BOOLS = {"enterprise_authorized", "past_expiration_policy"}
_TIMES = {"created_at", "last_used_at", "expires_at"}


class ExportError(SourceError):
    """고정 진단 코드 (셀 내용이나 서명된 URL은 담지 않는다)"""


def export_id(value):
    """
    export ID 확인 (영문·숫자·_·- 200자 이하, 아니면 ExportError)

    Args:
        value: GitHub가 준 export ID

    Returns:
        str: 그 ID
    """
    if not isinstance(value, str) or not EXPORT_ID.fullmatch(value):
        raise ExportError("github_export_invalid_id")
    return value


def timestamp(value):
    """
    export 시각을 UTC ISO 8601로 바꿈

    export API의 as_of는 문서화된 '... UTC' 형식도 받는다. 형식이 아니면 ExportError를 올린다.

    Args:
        value: 시각 문자열

    Returns:
        str: UTC ISO 8601 시각

    Examples:
        '2026-10-01 12:00:00 UTC' -> '2026-10-01T12:00:00+00:00'
    """
    try:
        if not isinstance(value, str) or len(value) > 80:
            raise ValueError
        parsed = datetime.fromisoformat(value.removesuffix(" UTC") + ("+00:00" if value.endswith(" UTC") else ""))
        if parsed.tzinfo is None:
            raise ValueError
        return parsed.astimezone(UTC).isoformat()
    except (ValueError, TypeError, OverflowError):
        logger.debug("timestamp: operation could not complete", exc_info=True, extra=STACK_ONLY)
        raise ExportError("github_export_invalid_timestamp") from None


class _Lines:
    """물리적 줄과 CSV 레코드(따옴표 안 줄바꿈 포함) 둘 다의 크기를 제한"""

    def __init__(self, chunks, check, max_bytes):
        self.chunks, self.check = iter(chunks), check
        self.max_bytes, self.total, self.record_bytes = max_bytes, 0, 0
        self.decoder = codecs.getincrementaldecoder("utf-8-sig")("strict")
        self.buffer, self.finished = "", False

    def __iter__(self):
        return self

    def __next__(self):
        while True:
            self.check()
            split = self.buffer.find("\n")
            if split >= 0 or self.finished:
                if not self.buffer:
                    raise StopIteration
                split = split + 1 if split >= 0 else len(self.buffer)
                line, self.buffer = self.buffer[:split], self.buffer[split:]
                self.record_bytes += len(line.encode("utf-8"))
                if self.record_bytes > MAX_ROW_BYTES:
                    raise ExportError("github_export_row_limit")
                return line
            if len(self.buffer.encode("utf-8")) > MAX_ROW_BYTES:
                raise ExportError("github_export_row_limit")
            try:
                data = next(self.chunks)
            except StopIteration:
                logger.debug("__next__: operation could not complete", exc_info=True, extra=STACK_ONLY)
                self.buffer += self.decoder.decode(b"", final=True)
                self.finished = True
                continue
            if not isinstance(data, bytes) or len(data) > 64 << 10:
                raise ExportError("github_export_invalid_chunk")
            self.total += len(data)
            if self.total > self.max_bytes:
                raise ExportError("github_export_size_limit")
            self.buffer += self.decoder.decode(data)


def rows(chunks, *, check, max_bytes=MAX_EXPORT_BYTES, max_rows=MAX_EXPORT_ROWS):
    """
    허용한 열만 남긴 일시적인 행을 하나씩 내보냄 (export 파일은 쓰지 않는다)

    Args:
        chunks: 다운로드 본문 조각 (bytes, 64KiB 이하)
        check: 줄마다 부르는 취소·예산 확인 함수
        max_bytes: 전체 크기 한도
        max_rows: 행 수 한도

    Returns:
        Iterator[tuple[int, dict]]: (1부터 세는 행 번호, 열 이름 -> 셀 값)
    """
    if not 0 < max_bytes <= MAX_EXPORT_BYTES or not 0 < max_rows <= MAX_EXPORT_ROWS:
        raise ExportError("github_export_invalid_limits")
    lines = _Lines(chunks, check, max_bytes)
    reader = csv.reader(lines, strict=True)
    try:
        header = next(reader, None)
        if (not header or len(header) > 100 or len(set(header)) != len(header)
                or not _REQUIRED <= set(header) or any(not re.fullmatch(r"[a-z][a-z0-9_]{0,80}", h) for h in header)):
            raise ExportError("github_export_invalid_header")
        known = _REQUIRED | _TEXT | _NUMBERS | _BOOLS | _TIMES | {"hashed_token", "scopes", "permissions"}
        index = 0
        while True:
            lines.record_bytes = 0
            values = next(reader, None)
            if values is None:
                return
            index += 1
            check()
            if index > max_rows:
                raise ExportError("github_export_row_count_limit")
            if len(values) != len(header):
                raise ExportError("github_export_invalid_row")
            yield index, {name: value for name, value in zip(header, values, strict=True) if name in known}
    except (csv.Error, UnicodeError):
        logger.debug("rows: operation could not complete", exc_info=True, extra=STACK_ONLY)
        raise ExportError("github_export_invalid_csv") from None


def _number(value):
    if not _NUMBER.fullmatch(value):
        raise ExportError("github_export_invalid_number")
    return int(value)


def normalize(row, *, export, index):
    """
    CSV 행 하나를 발급 목록 값과 조직 승인으로 정규화

    빈 마지막 사용(last_used_at)은 비어 있음(None)으로 보고하고, 다른 빈 셀은 없는 값으로 둔다.

    Args:
        row: rows가 낸 행
        export: export ID
        index: 행 번호

    Returns:
        tuple: (값 dict, 조직 {id, login} 또는 None)
    """
    if isinstance(index, bool) or not isinstance(index, int) or not 0 < index <= MAX_EXPORT_ROWS:
        raise ExportError("github_export_invalid_row_index")
    kind, item = row.get("credential_type"), row.get("item_type")
    if kind not in CREDENTIAL_TYPES or item not in {"credential", "token_issuer_principal"}:
        raise ExportError("github_export_unsupported_credential_type")
    if (kind == "github_app_installation") != (item == "token_issuer_principal"):
        raise ExportError("github_export_invalid_item_type")
    values = {"credential_type": kind, "item_type": item,
              "inventory_id": f"export:{export_id(export)}:row:{index}", "basis": "EXPORT_ROW_ONLY"}
    credential = row.get("credential_id")
    if kind in INVENTORY_ID_TYPES and credential:
        if not _ID.fullmatch(credential):
            raise ExportError("github_export_invalid_credential_id")
        values.update(credential_id=credential, basis="PROVIDER_ID")
    elif credential:
        raise ExportError("github_export_unexpected_credential_id")
    fingerprint = row.get("fingerprint")
    if fingerprint:
        canonical = fingerprint_key(fingerprint)
        if kind != "ssh_key" or not canonical:
            raise ExportError("github_export_invalid_fingerprint")
        values.update(fingerprint=canonical, basis="PROVIDER_FINGERPRINT")
    for name in _TEXT:
        if value := row.get(name):
            if len(value) > 4096 or any(ord(c) < 32 and c not in "\r\n\t" for c in value):
                raise ExportError("github_export_invalid_text")
            values[name] = value
    for name in _NUMBERS:
        if value := row.get(name):
            values[name] = _number(value)
    for name in _BOOLS:
        if value := row.get(name):
            if value.lower() not in {"true", "false"}:
                raise ExportError("github_export_invalid_boolean")
            values[name] = value.lower() == "true"
    for name in _TIMES:
        if value := row.get(name):
            values[name] = timestamp(value)
        elif name == "last_used_at" and name in row:
            values[name] = None
    # CSV는 "만료 없음"을 빈 expires_at이 아니라 expiry_status(expires|never|unknown)의 never로 적는다
    if values.get("expiry_status") == "never":
        values["never_expires"] = True
    if value := row.get("scopes"):
        scopes = value.split(";")
        if len(scopes) > 250 or any(not re.fullmatch(r"[A-Za-z0-9_:./*-]{1,256}", s.strip()) for s in scopes):
            raise ExportError("github_export_invalid_scopes")
        values["scopes"] = sorted({s.strip() for s in scopes})
    if value := row.get("permissions"):
        permissions = {}
        for entry in value.split(";"):
            name, separator, level = entry.strip().partition(":")
            if (not separator or not _NAME.fullmatch(name) or level not in {"read", "write", "admin"}
                    or name in permissions and permissions[name] != level):
                raise ExportError("github_export_invalid_permissions")
            permissions[name] = level
        if len(permissions) > 200:
            raise ExportError("github_export_permission_limit")
        values["permissions"] = permissions
    # inventory_observation은 선택했을 때 이 값을 곧바로 설치 키로 지문화하고, 허용 목록이 원래 값을
    # 공개·저장 필드에서 모두 뺀다
    if value := row.get("hashed_token"):
        values["hashed_token"] = value
    organization = None
    org_id, org = row.get("organization_id"), row.get("organization")
    if bool(org_id) != bool(org):
        raise ExportError("github_export_invalid_organization")
    if org_id:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}", org):
            raise ExportError("github_export_invalid_organization")
        organization = {"id": _number(org_id), "login": org}
    return values, organization


def _signature(record):
    """재실행 비교용 기록 서명"""
    data = record.model_dump() if hasattr(record, "model_dump") else record
    stable = {key: data.get(key) for key in ("identity", "facts", "permissions", "normalized_state",
                                            "provider_state", "state_basis", "omissions")}
    # 행 위치와 새로 남기게 된 빈 마지막 사용이 기존 재실행 서명을 바꾸면 안 된다
    stable["facts"] = sorted((f for f in stable["facts"] if f["name"] != "inventory_id"
                             and not (f["name"] == "last_used_at" and f["state"] == "NULL")), key=lambda f: f["name"])
    stable["omissions"] = sorted(stable["omissions"], key=lambda o: (o["path"], o["reason"]))
    evidence = data.get("value_match") or {}
    stable["value_match"] = {k: evidence.get(k) for k in ("fingerprint", "scheme", "key_id")}
    return hashlib.sha256(json.dumps(stable, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class Projection:
    """커밋된 정리된 기록에서 다시 세운 실행 단위 중복 제거"""

    def __init__(self, spec, *, export, generated_at, value_context=None, committed=()):
        """
        실행의 중복 제거 상태를 커밋된 기록에서 다시 세움

        Args:
            spec: 수집 spec (범위 하나)
            export: export ID
            generated_at: export 기준 시각 (없으면 None)
            value_context: 값 대조 맥락 (SaaS·클라우드 해시를 지문화할 때)
            committed: 이번 실행에서 이미 커밋된 기록 (재시작한 뒤의 중복 제거에 쓴다)
        """
        self.spec, self.export = spec, export_id(export)
        self.generated_at = None if generated_at is None else timestamp(generated_at)
        self.value_context = value_context
        self.entities, self.grants = {}, set()
        for record in committed:
            if record.get("provenance", {}).get("operation") != "github.inventory":
                continue
            if record.get("scope") != spec.scopes[0].model_dump():
                raise ExportError("github_export_replay_scope_mismatch")
            if record["record_type"] == "entity_observation":
                if record["identity"]["object_id"].startswith("inventoryAuthorization:"):
                    values = record_values(record)
                    self.grants.add((values["source_scope"], "organization:" + str(values["organization_id"])))
                else:
                    self.entities[record["identity"]["object_id"]] = _signature(record)
            elif record["record_type"] == "relation":
                self.grants.add((record["subject"]["object_id"], record["target"]["object_id"]))

    def project(self, index, row):
        """
        CSV 행 하나를 새 기록으로 바꿈 (이미 본 자격증명·승인은 다시 내지 않는다)

        같은 자격증명이 다른 내용으로 다시 나오면 ExportError(github_export_conflicting_credential)를 올린다.

        Args:
            index: 행 번호
            row: rows가 낸 행

        Returns:
            list: 새 엔티티 관측과 조직 승인(relation 또는 context 관측)
        """
        values, organization = normalize(row, export=self.export, index=index)
        # Export는 늘 전부 받는다. 연결에서 고르지 않은 유형의 행은 기록하지 않는다(행 검사는 위에서 이미 했다)
        selected = self.spec.options.github_inventory_types
        if selected and GITHUB_EXPORT_TYPES[values["credential_type"]] not in selected:
            return []
        item = inventory_observation(self.spec, self.spec.scopes[0], values,
            operation="github.inventory", generated_at=self.generated_at, value_context=self.value_context)
        if values["basis"] == "EXPORT_ROW_ONLY":
            item.omissions.append(MetadataOmission(path="credential_id", reason="NO_STABLE_PROVIDER_IDENTIFIER"))
        signature, key = _signature(item), item.identity.object_id
        previous = self.entities.get(key)
        if previous is not None and previous != signature:
            raise ExportError("github_export_conflicting_credential")
        records = []
        if previous is None:
            self.entities[key] = signature
            records.append(item)
        if organization:
            target = identity(self.spec, "resource", "organization:" + str(organization["id"]))
            grant = (key, target.object_id)
            if grant not in self.grants:
                self.grants.add(grant)
                facts = {"organization": organization["login"], "organization_id": organization["id"],
                         "basis": "PROVIDER_REPORTED_AUTHORIZATION", "source_scope": key}
                if "relations" in self.spec.capabilities:
                    records.append(relation(self.spec, self.spec.scopes[0], item.identity, target,
                        relation_kind="can_access", match_basis="PROVIDER_EXPLICIT", confidence="EXACT",
                        operation="github.inventory", resource_id=values["inventory_id"], facts=facts))
                else:
                    # 발급 목록만 쓰는 기존 연결은 relations 기능을 조용히 켜지 않고 승인 메타데이터를 남긴다
                    grant_id = hashlib.sha256(json.dumps(grant).encode()).hexdigest()
                    records.append(observation(self.spec, self.spec.scopes[0], kind="context",
                        object_id="inventoryAuthorization:" + grant_id, operation="github.inventory",
                        resource_id=values["inventory_id"], row=facts, generated_at=self.generated_at))
        if len(self.entities) + len(self.grants) > self.spec.max_records:
            raise ExportError("github_export_record_limit")
        return records
