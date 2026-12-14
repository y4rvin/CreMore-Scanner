"""
연결 선언과 거버넌스 응답 모양

1. 연결(소스·AWS 계정)의 거버넌스 항목: 선언과 능력 (능력은 확인하지 않은 설정 값일 뿐이다)
2. 관리자가 내는 선언 양식 검사
"""

from __future__ import annotations

from cremore.engine.aws import account_access_checker as aws_access
from cremore.engine.secretstore.sealing_engine import public_ref
from cremore.engine.source.source_lookup_engine import provider_to_source
from cremore.utils.time_format import isoformat, utc_now

DECLARATION_FIELDS = ("product_type", "auth_type", "base_url")


class DeclarationError(ValueError):
    """대시보드 양식이 저장하면 안 되는 선언 (메시지가 422의 detail이다)"""


ENVIRONMENT_FIELDS = ("deployment_type", "account_kind", "plan", "topology", "partition",
                       "sso", "user_management", "api_base_url")


PURPOSES = {"DISCOVERY", "PROVIDER_INVENTORY", "AUDIT"}


def capability(implemented: bool, reason: str) -> dict:
    """
    능력 하나 (구현됐는지만 적고, 실제로 되는지는 확인하지 않았다고 적는다)

    Args:
        implemented: CreMore에 그 기능이 구현됐는지
        reason: 사유 코드 (예: 'NO_ENDPOINT_EVIDENCE')

    Returns:
        dict: supported(늘 False)·technical_support·availability(NOT_PROBED)·reason
    """
    return {
        "supported": False,  # 아무것도 확인하지 않았다. 지원은 추정하지 않는다
        "technical_support": "IMPLEMENTED" if implemented else "NOT_IMPLEMENTED",
        "availability": "NOT_PROBED",
        "reason": reason,
        "evidence_source": "CONFIGURATION",
        "scope": "CONNECTION",
    }


def _governance_common(kind: str, connection_id: str, provider: str, source_type: str,
                       status: str, declaration: dict | None, created_at, updated_at,
                       capabilities: dict, **profile_extra) -> dict:
    """
    연결 종류와 관계없는 거버넌스 항목 (프로필과 스냅샷)

    Args:
        kind: source 또는 aws
        connection_id: 연결 ID
        provider: SaaS·클라우드
        source_type: 소스 종류
        status: 연결 상태
        declaration: 관리자 선언 (없으면 UNKNOWN으로 채운다)
        created_at: 연결 시각
        updated_at: 마지막 동기화 시각
        capabilities: 능력 (capability 결과)
        **profile_extra: 프로필에 더할 칸

    Returns:
        dict: persisted·profile·snapshot
    """
    declared = declaration or {"product_type": "UNKNOWN", "auth_type": "UNKNOWN", "base_url": ""}
    return {
        "persisted": False,
        "profile": {
            "kind": kind,
            "connection_id": connection_id,
            "provider": provider.upper(),
            "source_type": source_type,
            "product_type": declared.get("product_type", "UNKNOWN"),
            "auth_type": declared.get("auth_type", "UNKNOWN"),
            "base_url": declared.get("base_url", ""),
            "connected_at": isoformat(created_at) or "",
            "last_synced_at": isoformat(updated_at),
            "connection_status": status,
            "declaration_status": "DECLARED_NOT_VERIFIED" if declaration else "NOT_DECLARED",
            "declared": {k: v for k, v in declared.items() if k != "declared_at"},
            "declared_at": declared.get("declared_at"),
            **profile_extra,
        },
        "snapshot": {
            "schema_version": 1,
            "generated_at": utc_now().isoformat(),
            "mode": "REAL",
            "scan_coverage_type": "UNKNOWN",
            "scope": {"connection_id": connection_id, "connection_kind": kind},
            "capabilities": capabilities,
            "limitations": ["CONNECTOR_CAPABILITIES_NOT_PROBED"],
        },
    }


def governance_item_source(c) -> dict:
    """
    소스 연결 하나의 거버넌스 항목

    Args:
        c: 소스 연결

    Returns:
        dict: governance_common 결과와 연결의 평평한 칸 (봉인된 토큰은 표시만)
    """
    declaration = (c.config or {}).get("declaration")
    caps = {
        "canScanContent": capability(True, "NO_ENDPOINT_EVIDENCE"),
        "canAuthenticateConnection": capability(bool(c.secret_ref) or c.provider == "aws", "NO_ENDPOINT_EVIDENCE"),
        "canListCredentials": capability(False, "CONNECTOR_NOT_IMPLEMENTED"),
    }
    item = _governance_common("source", str(c.id), c.provider, provider_to_source(c.provider),
                              c.status, declaration, c.created_at, c.updated_at, caps)
    # API 사용자를 위한 연결의 평평한 칸. 봉인된 토큰은 표시로만 보인다
    item.update({"id": str(c.id), "provider": c.provider, "name": c.name, "status": c.status,
                 "config": {k: v for k, v in (c.config or {}).items() if k != "declaration"},
                 "secret_ref": public_ref(c.secret_ref), "last_error": c.last_error,
                 "last_verified_at": isoformat(c.last_verified_at)})
    return item


def governance_item_aws(a, settings, approvals: dict) -> dict:
    """
    AWS 계정 하나의 거버넌스 항목

    Args:
        a: AWS 계정
        settings: cremore.config.Settings
        approvals: 목적별 스캐너 신원 승인

    Returns:
        dict: governance_common 결과와 계정 번호·스캐너 역할·검증 상태
    """
    caps = {
        "canAuthenticateConnection": capability(True, "NO_ENDPOINT_EVIDENCE"),
        "canScanContent": capability(True, "NO_ENDPOINT_EVIDENCE"),
    }
    validation = aws_access.effective_validation(a, aws_access.SCANNER, approvals.get(aws_access.SCANNER))["status"]
    status = "DISABLED" if not a.enabled else ("READY" if validation == "VALID" else "PENDING")
    item = _governance_common("aws", str(a.id), "aws", "aws-account", status, a.declaration,
                              a.created_at, a.updated_at, caps, account_id=a.account_id)
    item.update({"id": str(a.id), "provider": "aws", "name": a.name, "status": status,
                 "account_id": a.account_id, "scanner_role_arn": a.scanner_role_arn,
                 "validation_status": validation})
    return item


def clean_declaration(body: dict) -> dict:
    """
    대시보드 선언 양식 검사: 정해진 키, 길이가 제한된 글

    Args:
        body: 양식 (product_type·auth_type·base_url·environment·purposes)

    Returns:
        dict: 정리한 선언과 선언 시각, 맞지 않으면 DeclarationError
    """

    if not isinstance(body, dict):
        raise DeclarationError("declaration must be an object")

    def text(value, limit: int, what: str) -> str:
        """글 칸 하나 검사: 없으면 빈 글, 글이 아니거나 limit자를 넘으면 DeclarationError"""
        if value is None:
            return ""
        if not isinstance(value, str) or len(value) > limit:
            raise DeclarationError(f"{what} must be a string of at most {limit} characters")
        return value

    out = {k: text(body.get(k), 256, k) or ("" if k == "base_url" else "UNKNOWN") for k in DECLARATION_FIELDS}
    if out["base_url"] and not out["base_url"].startswith("https://"):
        raise DeclarationError("base_url must be an https:// URL")
    env = body.get("environment")
    if env is not None:
        if not isinstance(env, dict):
            raise DeclarationError("environment must be an object")
        cleaned = {k: text(env.get(k), 256, f"environment.{k}") for k in ENVIRONMENT_FIELDS if k in env}
        regions = env.get("regions") or []
        if (not isinstance(regions, list) or len(regions) > 32
                or any(not isinstance(r, str) or len(r) > 64 for r in regions)):
            raise DeclarationError("environment.regions must be at most 32 region names")
        cleaned["regions"] = regions
        out["environment"] = cleaned
    purposes = body.get("purposes") or []
    if not isinstance(purposes, list) or len(purposes) > 5 or any(p not in PURPOSES for p in purposes):
        raise DeclarationError(f"purposes must be a subset of {sorted(PURPOSES)}")
    out["purposes"] = purposes
    out["declared_at"] = utc_now().isoformat()
    return out
