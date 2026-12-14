"""
공통 투영에 쓰는 형식 있는 GitHub 관측·이벤트·보고

native 기록마다 자기 object kind를 지켜, 화면이 발급 자격증명을 공개키·설치·정책·요청과 따로 셀 수 있게 한다. SaaS·클라우드
자신의 상태는 보고된 대로 남기며, 여기서는 어떤 토큰도 검증하지 않는다.
"""

from __future__ import annotations

import logging
import re
from datetime import UTC, datetime

# fact_tree_engine은 adapter 등록(모든 SaaS·클라우드)이나 coverage 저장소를 불러오지 않는다
from cremore.engine.coverage.fact_tree_engine import FactWriter, unpack_facts
from cremore.engine.coverage.metadata_model import (
    EntityIdentity,
    EntityObservation,
    MetadataOmission,
    MetadataPermission,
    MetadataProvenance,
    MetadataRelation,
    OperationReport,
    ProviderEvent,
    RecordQuality,
)
from cremore.engine.github.metadata import CONTRACT_VERSION, NATIVE_SCHEMA, SOURCE_COMMIT
from cremore.engine.github.metadata.projection_engine import (
    AUDIT_FIELDS,
    CREDENTIAL_ACTION,
    INVENTORY_FIELDS,
    allowlisted,
)
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

# native 수집 결과 키 -> (object kind, ID 접두사)
RESULT_KINDS = {
    "classic_pats": ("credential", "sso"),
    "oauth_app_tokens": ("credential", "sso"),
    "github_app_user_tokens": ("credential", "sso"),
    "user_ssh_keys": ("public_key", "sso"),
    "member_ssh_keys": ("public_key", "userKey"),
    "member_signing_keys": ("public_key", "userSigningKey"),
    "fine_grained_pats": ("credential", "fgpat"),
    "deploy_keys": ("public_key", "deployKey"),
    "installations": ("installation", "installation"),
}
# 이 표에 없는 context 종류는 엔티티를 만들지 않는다. 페이지 보고가 이미 같은 기록을 담고 있어, 정책 하나에
# 엔티티가 둘이면 두 번 세기 때문이다. "actions_policy"가 바로 그 경우다
CONTEXT_KINDS = {
    "pat_request": ("request", "patRequest"),
    "pat_request_repositories": ("request", "patRequest"),
    "collector_accessible_repository": ("resource", "repository"),
    "enterprise_org_repository": ("resource", "repository"),
    "installation_repository": ("context", "installationRepository"),
    "enterprise_org_installation": ("installation", "installation"),
    "unclassified_sso_authorization": ("unknown", "sso"),
    "enterprise_organizations": ("context", "organizations"),
}
_STATES = {
    "active": ("ACTIVE", "PROVIDER_REPORTED"),
    "expired": ("EXPIRED", "PROVIDER_REPORTED"),
    "revoked": ("REVOKED", "PROVIDER_REPORTED"),
    "deleted": ("DELETED", "PROVIDER_REPORTED"),
}


def now() -> str:
    """
    기록의 관측 시각으로 찍을 지금 UTC 시각

    Returns:
        str: ISO 8601 시각 (예: '2026-10-01T12:00:00+00:00')
    """
    return datetime.now(UTC).isoformat()


def identity(spec, kind, value) -> EntityIdentity:
    """
    이 연결의 GitHub 엔티티 신원

    Args:
        spec: 수집 spec (origin·tenant·tenant_confirmed)
        kind: object kind (예: 'credential', 'public_key')
        value: object ID

    Returns:
        EntityIdentity: 신원
    """
    return EntityIdentity(provider="github", origin=spec.origin, tenant=spec.tenant,
                          tenant_confirmed=spec.tenant_confirmed, kind=kind, object_id=value)


def provenance(operation, resource_id="", *, generated_at=None) -> MetadataProvenance:
    """
    기록 출처 (SOURCE_COMMIT·CONTRACT_VERSION을 찍는다)

    Args:
        operation: 출처 operation (128자에서 자름)
        resource_id: 출처 경로·ID (2048자에서 자름)
        generated_at: SaaS·클라우드 생성 시각

    Returns:
        MetadataProvenance: 출처
    """
    return MetadataProvenance(operation=operation[:128], observed_at=now(),
                              resource_id=resource_id[:2048],
                              provider_generated_at=generated_at, source_commit=SOURCE_COMMIT,
                              contract_version=CONTRACT_VERSION)


def _facts(values):
    """값을 fact 트리로 (None은 빼되 마지막 사용 시각은 빈 값도 남긴다)"""
    writer = FactWriter()
    return writer.facts({key: value for key, value in values.items()
                         if value is not None or key in {"credential_accessed_at", "last_used_at"}}), writer.omissions


def _permissions(row):
    """승인은 형식 있는 권한으로 남김. 저장소 권한 플래그는 토큰 scope가 아니다"""
    result = []
    permissions = row.get("permissions")
    if isinstance(permissions, dict):
        for name, level in sorted(permissions.items()):
            # Fine-grained PAT은 App 설치의 평면 권한과 달리 세 영역 아래에 권한을 묶는다.
            if name in {"organization", "repository", "other"} and isinstance(level, dict):
                for permission, access in sorted(level.items()):
                    if isinstance(permission, str) and isinstance(access, str):
                        result.append(MetadataPermission(kind="permission", name=f"{name}.{permission}"[:256],
                                                         resource_kind=name, effect="ALLOW", actions=[access[:256]]))
            elif isinstance(name, str) and isinstance(level, str):
                result.append(MetadataPermission(kind="permission", name=name[:256],
                                                 effect="ALLOW", actions=[level[:256]]))
    elif isinstance(permissions, dict | list):
        result.append(MetadataPermission(kind="permission", name="unreadable", effect="UNKNOWN"))
    scopes = row.get("scopes")
    if isinstance(scopes, list):
        for scope in scopes[:250 - len(result)]:
            if isinstance(scope, str):
                result.append(MetadataPermission(kind="scope", name=scope[:256], effect="ALLOW"))
    # 배포 키의 read_only는 해당 저장소의 Git 읽기/쓰기 권한이다. 사용자 전체 권한으로 넓히지 않는다.
    if row.get("credential_type") in {"Deploy key", "deploy_key"} and type(row.get("read_only")) is bool:
        repository = row.get("repository") if isinstance(row.get("repository"), dict) else {}
        resource = repository.get("full_name") or row.get("repository_id") or ""
        result.append(MetadataPermission(kind="permission", name="git", effect="ALLOW",
                                         resource_kind="repository", resource_id=str(resource)[:512],
                                         actions=["read"] if row["read_only"] else ["read", "write"]))
    selection = row.get("repository_selection")
    if isinstance(selection, str):
        result.append(MetadataPermission(kind="repository_grant", name=selection[:256],
                                         resource_kind="repository", effect="UNKNOWN"))
    return result[:250]


def _state(row, kind):
    """행의 (정규화 상태, 근거, SaaS·클라우드 상태)"""
    if kind == "request":
        return "PENDING", "PROVIDER_REPORTED", "requested"
    if kind == "installation":
        return (("DISABLED", "PROVIDER_REPORTED", "suspended") if row.get("suspended_at")
                else ("ACTIVE", "PROVIDER_REPORTED", "listed"))
    if isinstance(row.get("credential_state"), str):
        return _STATES.get(row["credential_state"], ("UNKNOWN", "UNKNOWN")) + (
            row["credential_state"],)
    if row.get("token_expired") is True:
        return "EXPIRED", "PROVIDER_REPORTED", "token_expired"
    if row.get("enabled") is False:
        return "DISABLED", "PROVIDER_REPORTED", "disabled"
    if kind == "public_key" and row.get("enabled") is True:
        return "ACTIVE", "PROVIDER_REPORTED", "enabled"
    if row.get("token_expired") is False or row.get("credential_authorized_at"):
        return "ACTIVE", "PROVIDER_REPORTED", "listed"
    return "UNKNOWN", "UNKNOWN", "UNKNOWN"


def object_id_for(prefix, org, row):
    """
    접두사별 엔티티 object ID

    Args:
        prefix: ID 접두사 (RESULT_KINDS·CONTEXT_KINDS의 값)
        org: 조직 이름
        row: 투영한 행

    Returns:
        str: object ID

    Examples:
        ('fgpat', 'acme', {'id': 7}) -> 'fgpat:acme:7'
    """
    if prefix in ("userKey", "userSigningKey"):
        return f"{prefix}:{row['login']}:{row['id']}"
    if prefix == "sso":
        if row.get("credential_type") == "personal access token" and row.get("credential_id"):
            org = org.lower()
        return f"sso:{org}:{row.get('credential_id') or row.get('authorized_credential_id')}"
    if prefix == "fgpat":
        return f"fgpat:{org}:{row['id']}"
    if prefix == "patRequest":
        return f"patRequest:{org}:{row['id']}"
    if prefix == "deployKey":
        return f"deployKey:{row['repository']['full_name']}:{row['id']}"
    if prefix == "installation":
        return "installation:" + str(row.get("installation_id") or row["id"])
    if prefix == "repository":
        return "repository:" + str(row.get("full_name") or f"{org}/{row.get('name')}")
    if prefix == "installationRepository":
        return (f"installationRepository:{row['installation_id']}:"
                f"{row['repository']['full_name']}")
    if prefix == "organizations":
        return "organizations:" + org
    return f"{prefix}:{org}"


def observation(spec, scope, *, kind, object_id, operation, resource_id, row, purpose="issuer_inventory",
                generated_at=None) -> EntityObservation:
    """
    행 하나를 엔티티 관측으로

    Args:
        spec: 수집 spec
        scope: 수집 범위
        kind: object kind
        object_id: object ID
        operation: 출처 operation (예: 'github.org_sso')
        resource_id: 출처 경로
        row: 투영한 행 (permissions는 형식 있는 권한으로 따로 남긴다)
        purpose: 용도
        generated_at: SaaS·클라우드 생성 시각

    Returns:
        EntityObservation: 관측
    """
    normalized, basis, provider_state = _state(row, kind)
    # GitHub App 권한 이름은 정해진 목록이 없으므로, 승인을 임의 fact 키가 아니라 형식 있는 권한으로 남긴다
    facts, omissions = _facts({key: value for key, value in row.items()
                               if key != "permissions"})
    return EntityObservation(
        scope=scope, purpose=purpose, identity=identity(spec, kind, object_id),
        provenance=provenance(operation, resource_id, generated_at=generated_at),
        facts=facts, omissions=omissions, permissions=_permissions(row),
        provider_state=provider_state, normalized_state=normalized, state_basis=basis,
    )


def report(spec, scope, operation, *, status, reasons=(), pages=0, received=0, saved=0,
           resource_id="", purpose="issuer_inventory", facts=None, shape="array",
           report_type="github_source_report", mode="", quality=None) -> OperationReport:
    """
    작업 하나의 보고 (완전성을 입증하지 않는다: proves_completeness=False)

    Args:
        spec: 수집 spec (여기서는 쓰지 않는다)
        scope: 수집 범위
        operation: 출처 operation
        status: 작업 상태 (COMPLETE·PARTIAL·FAILED 등)
        reasons: 사유 코드
        pages: 읽은 페이지 수
        received: 받은 행 수
        saved: 저장한 기록 수
        resource_id: 출처 경로
        purpose: 용도
        facts: 보고에 남길 값
        shape: 응답 모양
        report_type: 보고 종류
        mode: 수집 모드
        quality: 기록 품질 (없으면 received·saved로 만든다)

    Returns:
        OperationReport: 보고
    """
    values, omissions = _facts(facts or {})
    return OperationReport(
        scope=scope, purpose=purpose, provenance=provenance(operation, resource_id),
        status=status, reasons=sorted(set(reasons)), pages=pages, received_records=received,
        saved_records=saved, proves_completeness=False, shape=shape,
        record_quality=quality or RecordQuality(records=received, identified=saved),
        native_schema_version=NATIVE_SCHEMA, report_type=report_type, collection_mode=mode,
        facts=values, omissions=omissions,
    )


def relation(spec, scope, subject, target, *, relation_kind, match_basis, confidence,
             operation, resource_id="", facts=None, purpose="issuer_inventory") -> MetadataRelation:
    """
    두 엔티티 사이의 관계 기록

    Args:
        spec: 수집 spec (여기서는 쓰지 않는다)
        scope: 수집 범위
        subject: 주체 신원
        target: 대상 신원
        relation_kind: 관계 종류 (예: 'can_access')
        match_basis: 연결 근거 (예: 'PROVIDER_EXPLICIT')
        confidence: 확신도 (예: 'EXACT')
        operation: 출처 operation
        resource_id: 출처 경로
        facts: 관계에 남길 값
        purpose: 용도

    Returns:
        MetadataRelation: 관계
    """
    values, omissions = _facts(facts or {})
    return MetadataRelation(
        scope=scope, purpose=purpose, subject=subject, target=target, relation=relation_kind,
        match_basis=match_basis, confidence=confidence,
        provenance=provenance(operation, resource_id), facts=values, omissions=omissions,
    )


# 측정한 대상 필드만 토큰 종료 근거를 켤 수 있다 (지금은 비어 있다)
SSO_AUTHORIZATION_ACTIONS = {
    "org_credential_authorization.grant": "granted",
    "org_credential_authorization.deauthorize": "removed",
    "org_credential_authorization.revoke": "removed",
    "personal_access_token.access_revoked": "removed",
}


def audit_event(spec, scope, row, *, operation, org="", value_context=None) -> ProviderEvent | None:
    """
    감사 항목 하나 (action이 자격증명에 관한 것일 때만 남긴다)

    SaaS·클라우드 해시를 선택했으면 SSO 승인 항목의 관리형 토큰 해시를 메모리에서 이 설치의 키로 지문화해, 이벤트의 비공개 값
    일치로만 남긴다. 그래서 이벤트를 그것이 가리키는 발급 목록 자격증명과 이을 수 있고, SaaS·클라우드 해시 자체는 버린다.

    Args:
        spec: 수집 spec
        scope: 수집 범위
        row: 감사 로그 행
        operation: 출처 operation
        org: 조직 이름 (행에 org가 없을 때 쓴다)
        value_context: 값 대조 맥락

    Returns:
        ProviderEvent | None: 자격증명과 무관하거나 문서 ID·시각이 없으면 None
    """
    action = row.get("action")
    if not isinstance(action, str) or not CREDENTIAL_ACTION.match(action):
        return None
    document, occurred = _document(row), occurred_at(row)
    if document is None or occurred is None:
        return None
    occurred = occurred.isoformat()
    values = allowlisted(row, AUDIT_FIELDS)
    if action in SSO_AUTHORIZATION_ACTIONS:
        values["authorization_state"] = SSO_AUTHORIZATION_ACTIONS[action]
    if action.startswith("org_credential_authorization.") or action == "personal_access_token.access_revoked":
        from cremore.engine.github.metadata.audit_bridge_engine import positive_id

        token_id = positive_id(values.get("token_id"))
        values.pop("token_id", None)
        if token_id is not None:
            values["token_id"] = token_id
    facts, omissions = _facts(values)
    actor = values.get("actor")
    subject = (identity(spec, "principal", "principal:" + actor)
               if isinstance(actor, str) and actor else None)
    target = _audit_target(spec, values, org)
    event = ProviderEvent(
        scope=scope, purpose="usage", provenance=provenance(operation, document),
        event_id=document[:512], event_type=action[:128], occurred_at=occurred,
        subject=subject, target=target,
        match_basis="PROVIDER_ID" if target is not None else "UNKNOWN",
        confidence="EXACT" if target is not None else "UNKNOWN",
        facts=facts, omissions=omissions,
    )
    if (value_context is not None and action.startswith("org_credential_authorization.")
            and row.get("managed_hashed_token") not in (None, "")):
        from cremore.engine.github.metadata.digest_evidence_engine import keyed, match

        try:
            event.value_match = match(keyed(row["managed_hashed_token"], value_context), event.event_id,
                                      value_context, observed_at=event.provenance.observed_at)
        except ValueError:
            logger.debug("audit_event: operation could not complete", exc_info=True, extra=STACK_ONLY)
            event.omissions.append(MetadataOmission(path="managed_hashed_token", reason="INVALID_PROVIDER_DIGEST"))
    return event


def _document(row):
    """감사 항목의 문서 ID (_document_id 또는 request_id)"""
    document = row.get("_document_id") or row.get("request_id")
    return document if isinstance(document, str) and document else None


def occurred_at(row):
    """감사 항목의 시각 (밀리초 epoch 또는 ISO 8601을 UTC로, 읽지 못하면 None)

    Args:
        row: @timestamp 또는 created_at을 포함하는 감사 로그 항목.

    Returns:
        datetime | None: UTC 시간대의 시각 객체. 시각을 해석할 수 없으면 None.
    """
    occurred = row.get("created_at") or row.get("@timestamp")
    try:
        if isinstance(occurred, (int, float)) and not isinstance(occurred, bool):
            return datetime.fromtimestamp(occurred / 1000, UTC)
        if not isinstance(occurred, str):
            return None
        parsed = datetime.fromisoformat(occurred)
        return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)
    except (ValueError, OverflowError, OSError):
        logger.debug("occurred_at: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return None


# 요약 fact -> 서로 다른 값을 모아 둘 감사 필드
_ACTIVITY_VALUES = {"action": "action", "repo": "repo", "actor": "actor",
                    "programmatic_access_type": "programmatic_access_type"}


def token_activity(spec, scope, rows, context, *, operation) -> list[ProviderEvent]:
    """
    GitHub가 토큰으로 했다고 기록한 항목을 토큰·페이지마다 요약 하나로

    SaaS·클라우드 hashed_token은 메모리에서 이 설치의 키로 지문화한 뒤 버린다. 같은 방식으로 지문화한 발견 토큰만 요약과 맞을 수
    있다. 겹치는 수집 구간이 항목을 한 번만 세도록 항목 ID를 남긴다.

    Args:
        spec: 수집 spec
        scope: 수집 범위
        rows: 감사 로그 행
        context: 값 대조 맥락
        operation: 출처 operation

    Returns:
        list[ProviderEvent]: 값 일치 근거가 붙은 token_activity 이벤트
    """
    from cremore.engine.github.metadata.audit_bridge_engine import (
        ACCESS_TYPES,
        bridge_scope,
        positive_id,
    )
    from cremore.engine.github.metadata.digest_evidence_engine import keyed, match

    bridge = bridge_scope(spec, scope)

    groups = {}
    for row in rows:
        # SSO의 token_id는 대상을 가리킨다. 그 해시가 행위자를 뜻하는지 대상을 뜻하는지는 측정하지 않았다
        if str(row.get("action", "")).startswith("org_credential_authorization."):
            continue
        document, occurred = _document(row), occurred_at(row)
        if row.get("hashed_token") in (None, "") or document is None or occurred is None:
            continue
        try:
            fingerprint = keyed(row["hashed_token"], context)
        except ValueError as exc:
            # 활동은 있다는 근거로만 쓴다. 읽을 수 없는 해시는 아무것도 잇지 않는다
            logger.debug("token_activity: operation could not complete", exc_info=True, extra=STACK_ONLY)
            if str(exc) != "GITHUB_INVALID_PROVIDER_DIGEST":
                raise
            continue
        group = groups.setdefault(fingerprint, {"documents": [], "bindings": [], "first": occurred, "last": occurred,
                                                **{name: set() for name in _ACTIVITY_VALUES}})
        group["documents"].append(document)
        group["first"], group["last"] = min(group["first"], occurred), max(group["last"], occurred)
        if bridge:
            # 없는 신원 필드까지 포함해 묶음을 그대로 남긴다. 서로 다른 집합끼리 교차 결합하지 않는다
            access_type = row.get("programmatic_access_type")
            group["bindings"].append({
                "token_id": positive_id(row.get("token_id")),
                "programmatic_access_type": access_type if isinstance(access_type, str) and access_type in ACCESS_TYPES else None,
                "_document_id": row.get("_document_id") if row.get("_document_id") == document else None,
                "occurred_at": occurred.isoformat(),
            })
        for name, field in _ACTIVITY_VALUES.items():
            if isinstance(row.get(field), str) and row[field]:
                group[name].add(row[field])
    events = []
    for fingerprint, group in groups.items():
        event_id = ("token_activity:" + group["documents"][0])[:512]
        values = {"events": len(group["documents"]), "first_seen_at": group["first"].isoformat(),
                  "last_seen_at": group["last"].isoformat(), "_document_id": group["documents"],
                  **{name: sorted(group[name])[:32] for name in _ACTIVITY_VALUES}}
        if bridge:
            values.update(audit_bridge_scope=bridge, audit_token_bindings=group["bindings"])
        facts, omissions = _facts(values)
        event = ProviderEvent(scope=scope, purpose="usage", provenance=provenance(operation, event_id),
                              event_id=event_id, event_type="token_activity",
                              occurred_at=group["last"].isoformat(), facts=facts, omissions=omissions)
        event.value_match = match(fingerprint, event_id, context, observed_at=event.provenance.observed_at)
        events.append(event)
    return events


def _audit_target(spec, values, org):
    # 일반 token_id는 잇지 않는 fact다. 그 종류·범위는 따로 확인해야 한다
    fields = (("managed_token_id", "token"), ("managed_oauth_access_id", "oauth")) if (
        values.get("action", "").startswith("org_credential_authorization.")) else ()
    for key, prefix in fields:
        from cremore.engine.github.metadata.audit_bridge_engine import positive_id

        value = positive_id(values.get(key))
        if value is not None:
            scope_name = values.get("org") if isinstance(values.get("org"), str) else org
            return identity(spec, "credential", f"{prefix}:{scope_name or ''}:{value}")
    return None


# GitHub는 credential_id가 credential_type과 함께일 때만, 그리고 이 종류에서만 고유하다고 문서화한다.
# SSH 키는 지문으로 구별한다
INVENTORY_ID_TYPES = frozenset({"classic_pat", "fine_grained_pat", "oauth_app_user_token",
                                "github_app_user_token"})


def fingerprint_key(value):
    """
    신원·대조에 쓰는 SSH 공개키 지문의 한 가지 형태

    Args:
        value: 지문 (SHA256:… 또는 MD5 16진수 쌍)

    Returns:
        str | None: 끝 '='를 뗀 SHA256 지문이나 소문자 MD5 지문, 형식이 아니면 None

    Examples:
        'MD5:16:27:AC:A5:76:28:2D:36:63:1B:56:4D:EB:DF:A6:48' -> '16:27:ac:a5:76:28:2d:36:63:1b:56:4d:eb:df:a6:48'
    """
    if not isinstance(value, str):
        return None
    if re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}=?", value):
        return value.rstrip("=")
    found = re.fullmatch(r"(?:MD5:)?((?:[0-9a-fA-F]{2}:){15}[0-9a-fA-F]{2})", value)
    return found.group(1).lower() if found else None


def _inventory_object_id(values):
    """
    실행이 바뀌어도 같은 자격증명이면 같은 object ID

    inventory_id는 같은 자격증명이라도 응답마다 다를 수 있다(token inventory API, 2026-03-10). 그래서 GitHub가 행마다
    식별자를 주지 않는 행(App 설치·federated JTI·principal)에만 쓴다.

    Args:
        values: 발급 목록 값 (credential_type·credential_id·fingerprint·inventory_id)

    Returns:
        str: object ID

    Examples:
        {'credential_type': 'classic_pat', 'credential_id': 42, ...} -> 'inventory:classic_pat:id:42'
    """
    kind, credential = values.get("credential_type"), values.get("credential_id")
    if (kind in INVENTORY_ID_TYPES and not isinstance(credential, bool) and isinstance(credential, int | str)
            and re.fullmatch(r"[A-Za-z0-9_.:-]{1,256}", str(credential))):
        return f"inventory:{kind}:id:{credential}"
    fingerprint = fingerprint_key(values.get("fingerprint"))
    if kind == "ssh_key" and fingerprint:
        return "inventory:ssh_key:fingerprint:" + fingerprint
    if str(values["inventory_id"]).startswith("export:"):
        return f"inventory:export:{kind}:" + values["inventory_id"].removeprefix("export:")
    return "inventory:" + str(values["inventory_id"])


def inventory_observation(spec, scope, row, *, operation, generated_at=None, value_context=None) -> EntityObservation:
    """
    Enterprise 자격증명 목록 행 하나를 API 자신의 어휘로 관측

    SaaS·클라우드 해시를 선택했으면 hashed_token을 설치 키로 지문화해 값 일치 근거로 남기고, 읽을 수 없으면 omission으로 남긴다.

    Args:
        spec: 수집 spec
        scope: 수집 범위
        row: 목록 행
        operation: 출처 operation
        generated_at: 목록 생성 시각
        value_context: 값 대조 맥락

    Returns:
        EntityObservation: 관측
    """
    values = allowlisted(row, INVENTORY_FIELDS)
    from cremore.engine.github.metadata.audit_bridge_engine import bridge_scope

    if bridge := bridge_scope(spec, scope):
        values["audit_bridge_scope"] = bridge
    kind = ("principal" if values.get("item_type") == "token_issuer_principal"
            else "public_key" if values.get("credential_type") in ("ssh_key", "SSH key",
                                                                   "deploy_key", "Deploy key")
            else "credential")
    object_id = _inventory_object_id(values)
    normalized, basis = _STATES.get(values.get("credential_state"), ("UNKNOWN", "UNKNOWN"))
    facts, omissions = _facts(values)
    result = EntityObservation(
        scope=scope, purpose="issuer_inventory", identity=identity(spec, kind, object_id),
        provenance=provenance(operation, str(values.get("inventory_id", ""))[:2048],
                              generated_at=generated_at),
        facts=facts, omissions=omissions, permissions=_permissions(values),
        provider_state=str(values.get("credential_state", "UNKNOWN"))[:64],
        normalized_state=normalized, state_basis=basis,
    )
    if spec.options.include_provider_hashes:
        from cremore.engine.github.metadata.digest_evidence_engine import value_match

        try:
            result.value_match = value_match(row, object_id, value_context,
                                             observed_at=result.provenance.observed_at)
        except ValueError as exc:
            logger.debug("inventory_observation: operation could not complete", exc_info=True, extra=STACK_ONLY)
            if str(exc) != "GITHUB_INVALID_PROVIDER_DIGEST":
                raise
            result.omissions.append(MetadataOmission(path="hashed_token", reason="INVALID_PROVIDER_DIGEST"))
    return result


def admin_observation(spec, scope, item, *, operation, resource_id, value_context=None) -> EntityObservation:
    """
    GHES 사이트 관리자 목록의 행 하나 (토큰의 hashed_token은 메모리에서 지문화한 뒤 버린다)

    목록에 있는 토큰은 보고된 만료가 지나기 전까지 ACTIVE다. 지워진 토큰은 목록에서 빠진다.

    Args:
        spec: 수집 spec
        scope: 수집 범위
        item: kind·object_id·row(·hashed_token)
        operation: 출처 operation
        resource_id: 출처 경로
        value_context: 값 대조 맥락

    Returns:
        EntityObservation: 관측
    """
    result = observation(spec, scope, kind=item["kind"], object_id=item["object_id"], operation=operation,
                         resource_id=resource_id, row=item["row"])
    if item["kind"] != "credential":
        return result
    expires = item["row"].get("expires_at")
    try:
        expired = isinstance(expires, str) and datetime.fromisoformat(expires).astimezone(UTC) <= datetime.now(UTC)
    except ValueError:
        logger.debug("admin_observation: operation could not complete", exc_info=True, extra=STACK_ONLY)
        expired = False
    result.normalized_state, result.state_basis, result.provider_state = (
        ("EXPIRED", "PROVIDER_REPORTED", "expires_at") if expired else ("ACTIVE", "PROVIDER_REPORTED", "listed"))
    if spec.options.include_provider_hashes and item.get("hashed_token") is not None:
        from cremore.engine.github.metadata.digest_evidence_engine import keyed, match

        try:
            result.value_match = match(keyed(item["hashed_token"], value_context, any_encoding=True),
                                       item["object_id"], value_context, observed_at=result.provenance.observed_at)
        except ValueError as exc:
            logger.debug("admin_observation: operation could not complete", exc_info=True, extra=STACK_ONLY)
            if str(exc) != "GITHUB_INVALID_PROVIDER_DIGEST":
                raise
            result.omissions.append(MetadataOmission(path="hashed_token", reason="INVALID_PROVIDER_DIGEST"))
    return result


def record_values(item) -> dict:
    """
    기록(모델 또는 dict)의 fact를 풀어 dict로

    Args:
        item: 기록 (facts 속성이 있는 모델, 또는 'facts' 키가 있는 dict)

    Returns:
        dict: fact 이름 -> 값
    """
    facts = item.facts if hasattr(item, "facts") else item["facts"]
    return unpack_facts([f.model_dump() if hasattr(f, "model_dump") else f for f in facts])
