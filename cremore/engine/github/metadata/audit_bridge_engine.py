"""
Cloud 감사 로그와 Enterprise Export를 잇는, 같은 이벤트의 행위자 토큰 근거

이 결합에는 설치 키로 만든 비공개 digest만 들어가며 관리형 토큰 필드는 읽지 않는다. 호출자는 크기 제한 안의 활동 행을
한 번만 읽고, 잘린 집합은 거절한다.
"""

from __future__ import annotations

import logging
import re
from datetime import datetime
from urllib.parse import urlsplit

from cremore.config import (
    GITHUB_PUBLIC_API_HOST,
    GITHUB_PUBLIC_WEB_HOST,
)
from cremore.engine.coverage.fact_tree_engine import unpack_facts
from cremore.engine.github.token_digest_engine import SCHEME
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

# 감사 API와 Git 이벤트 export가 쓰는, 문서화된 두 어휘
ACCESS_TYPES = {
    "personal_access_token": "classic_pat",
    "Personal access token (classic)": "classic_pat",
    "fine_grained_personal_access_token": "fine_grained_pat",
    "Fine-grained personal access token": "fine_grained_pat",
    "oauth_access_token": "oauth_app_user_token",
    "OAuth access token": "oauth_app_user_token",
    "github_app_user_to_server_token": "github_app_user_token",
    "GitHub App user-to-server token": "github_app_user_token",
}
_DIGEST = re.compile(r"[a-f0-9]{64}")


def positive_id(value):
    """
    양의 정수 ID 문자열

    Args:
        value: int 또는 str ID

    Returns:
        str | None: ID 문자열, bool이거나 형식이 맞지 않으면 None

    Examples:
        42 -> '42', '0' -> None
    """
    if isinstance(value, bool) or not isinstance(value, int | str):
        return None
    text = str(value)
    return text if re.fullmatch(r"[1-9][0-9]{0,19}", text) else None


def bridge_scope(spec, scope):
    """
    감사 로그 결합에 쓸 범위 (엔터프라이즈·조직 범위, 확인된 tenant, SaaS·클라우드 해시 수집일 때만)

    GHES를 추정하지 않고, 암묵적 tenant나 조직에서 엔터프라이즈로의 추정도 하지 않는다.

    Args:
        spec: 수집 spec
        scope: 수집 범위

    Returns:
        dict | None: origin·tenant·edition과 enterprise 또는 organization 하나, 조건이 맞지 않으면 None
    """
    if (not spec.tenant_confirmed or not spec.options.include_provider_hashes
            or scope.kind not in {"enterprise", "organization"}):
        return None
    value = {"origin": spec.origin, "tenant": spec.tenant, scope.kind: scope.id, "edition": spec.edition}
    return value if _scope(value) else None


def _scope(value):
    """결합 범위를 (호스트, tenant, 범위 종류, 소문자 범위 ID)로 정규화 (Cloud·ghe.com만, 종류가 하나가 아니면 None)"""
    if not isinstance(value, dict) or value.get("edition") not in ("enterprise_cloud", "dedicated"):
        return None
    kinds = [kind for kind in ("enterprise", "organization") if kind in value]
    if len(kinds) != 1:
        return None
    kind = kinds[0]
    if any(not isinstance(value.get(k), str) or not value[k].strip() for k in ("origin", "tenant", kind)):
        return None
    try:
        parsed = urlsplit(value["origin"])
        host = parsed.hostname or ""
        if (parsed.scheme != "https" or parsed.username or parsed.password or parsed.port
                or parsed.query or parsed.fragment or parsed.path not in ("", "/")
                or not (host in {GITHUB_PUBLIC_WEB_HOST, GITHUB_PUBLIC_API_HOST}
                        or re.fullmatch(r"(?:api\.)?[a-z0-9-]+\.ghe\.com", host))):
            return None
    except ValueError:
        logger.debug("_scope: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return None
    # 같은 발급자를 웹 origin으로도 API origin으로도 설정할 수 있다
    host = host.removeprefix("api.")
    return host, value["tenant"], kind, value[kind].casefold()


def _compatible(meta, match):
    """활동 행의 PROVIDER_DIGEST 근거가 노출의 대조 계약(지문·키·digest)과 같은지"""
    private = meta.get("issuer_comparison") or {}
    return (match.get("evidence") == "PROVIDER_DIGEST" and match.get("scheme") == SCHEME
            and match.get("credential_type") == "GITHUB_TOKEN" and match.get("material_kind") == "credential"
            and all(isinstance(match.get(k), str) and _DIGEST.fullmatch(match[k])
                    for k in ("fingerprint", "key_id", "engine_digest", "policy_digest"))
            and private.get("github_token_digest") == match["fingerprint"]
            and private.get("key_id") == match["key_id"]
            and meta.get("coverage_engine_digest") == match["engine_digest"]
            and meta.get("coverage_policy_digest") == match["policy_digest"])


def _binding(value):
    """감사 이벤트의 토큰 결합 하나를 (토큰 종류, token_id, 문서 ID, 시각)으로 (형식이 아니면 None)"""
    if not isinstance(value, dict):
        return None
    access_type = value.get("programmatic_access_type")
    token_id = positive_id(value.get("token_id"))
    family = ACCESS_TYPES.get(access_type) if isinstance(access_type, str) else None
    document, occurred = value.get("_document_id"), value.get("occurred_at")
    if (not token_id or not family or not isinstance(document, str) or not document
            or len(document) > 512 or not isinstance(occurred, str)):
        return None
    try:
        if datetime.fromisoformat(occurred).tzinfo is None:
            return None
    except ValueError:
        logger.debug("_binding: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return None
    return family, token_id, document, occurred


def bindings(activity_rows, exposure_metadata):
    """
    같은 해시의 완전한 결합만 색인 (신원이 엇갈리면 풀지 않고 둔다)

    입력은 저장된 store.token_activity 행과 exposure.metadata dict다. 결과는 비공개로 남으며, match()는 finding 행을
    고르는 데에만 digest를 돌려준다.

    Args:
        activity_rows: 저장된 토큰 활동 행
        exposure_metadata: 노출의 metadata dict 목록

    Returns:
        dict: (호스트, tenant, 범위 종류, 범위 ID, 토큰 종류, token_id) -> [{fingerprint, events}]
    """
    metadata = {}
    for meta in exposure_metadata:
        digest = (meta.get("issuer_comparison") or {}).get("github_token_digest")
        if isinstance(digest, str) and _DIGEST.fullmatch(digest):
            metadata.setdefault(digest, []).append(meta)
    groups = {}
    for row in activity_rows:
        body = row.get("body") or {}
        match = body.get("value_match") or {}
        if not isinstance(match.get("fingerprint"), str):
            continue
        compatible = [meta for meta in metadata.get(match.get("fingerprint"), ()) if _compatible(meta, match)]
        if (row.get("provider") != "github" or body.get("event_type") != "token_activity"
                or body.get("purpose") != "usage" or not compatible):
            continue
        facts = unpack_facts(body.get("facts") or [])
        scope = _scope(facts.get("audit_bridge_scope"))
        declared = body.get("scope") or {}
        if (not scope or declared.get("kind") != scope[2]
                or str(declared.get("id", "")).casefold() != scope[3]):
            continue
        key = (*scope, match["fingerprint"])
        group = groups.setdefault(key, {"identities": set(), "sources": set(), "invalid": False})
        values = facts.get("audit_token_bindings")
        if (not isinstance(values, list) or not values or body.get("omissions")
                or any(not row.get(k) for k in ("id", "run_id", "connection_id"))):
            group["invalid"] = True
            continue
        families = {(meta.get("issuer_comparison") or {}).get("github_token_family") for meta in compatible}
        for value in values:
            binding = _binding(value)
            if not binding or families != {binding[0]}:
                group["invalid"] = True
                continue
            family, token_id, document, occurred = binding
            group["identities"].add((family, token_id))
            group["sources"].add((document, occurred, str(row["id"]), str(row["run_id"]), str(row["connection_id"])))
    result = {}
    for (host, tenant, kind, scope_id, digest), group in groups.items():
        if group["invalid"] or len(group["identities"]) != 1:
            continue
        family, token_id = next(iter(group["identities"]))
        result.setdefault((host, tenant, kind, scope_id, family, token_id), []).append({
            "fingerprint": digest,
            "events": [{"event_id": document, "occurred_at": occurred, "record_id": record,
                        "run_id": run, "connection_id": connection}
                       for document, occurred, record, run, connection in sorted(group["sources"])],
        })
    return result


def match(entity, index):
    """
    모호하지 않은 Export 행이나 조직 세분 PAT 승인 행에만 비공개 digest와 공개 출처를 돌려줌

    Args:
        entity: 저장된 Export 엔티티 행
        index: bindings가 만든 색인

    Returns:
        dict | None: fingerprint·events·match_basis(AUDIT_TOKEN_ID_BRIDGE), 하나로 정해지지 않으면 None
    """
    if entity.get("provider") != "github" or entity.get("object_kind") != "credential":
        return None
    summary = entity.get("summary") or {}
    facts = unpack_facts(summary.get("facts") or [])
    scope = _scope(facts.get("audit_bridge_scope"))
    identity = summary.get("identity") or {}
    declared = summary.get("scope") or {}
    if (identity.get("provider") != "github" or identity.get("kind") != "credential"
            or identity.get("tenant_confirmed") is not True
            or summary.get("purpose") != "issuer_inventory" or not scope
            or declared.get("kind") != scope[2] or str(declared.get("id", "")).casefold() != scope[3]
            or entity.get("tenant") != scope[1] or identity.get("tenant") != scope[1]):
        return None
    for origin in (entity.get("origin"), identity.get("origin")):
        if _scope({**facts["audit_bridge_scope"], "origin": origin}) != scope:
            return None
    operation = (summary.get("provenance") or {}).get("operation")
    if scope[2] == "enterprise":
        if (operation != "github.inventory" or not str(facts.get("inventory_id", "")).startswith("export:")
                or facts.get("item_type") != "credential"):
            return None
        token_id, family = positive_id(facts.get("credential_id")), facts.get("credential_type")
    else:
        # 조직의 승인 ID와 토큰 ID는 다른 ID다: 바로 그 승인 행의 문서화된 token_id로만 잇는다
        grant_id = positive_id(facts.get("id"))
        expected = f"fgpat:{scope[3]}:{grant_id}"
        if (operation not in {"github.org_fgpat", "github.org_fgpat_repositories"} or not grant_id
                or str(entity.get("object_id", "")).casefold() != expected
                or str(identity.get("object_id", "")).casefold() != expected):
            return None
        token_id, family = positive_id(facts.get("token_id")), "fine_grained_pat"
    found = index.get((*scope, family, token_id), []) if token_id and isinstance(family, str) else []
    if len(found) != 1:
        return None
    return {**found[0], "match_basis": "AUDIT_TOKEN_ID_BRIDGE"}
