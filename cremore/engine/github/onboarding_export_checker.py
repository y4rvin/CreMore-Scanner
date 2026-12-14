"""export를 만들지도, 그 허용량을 쓰지도 않는 Enterprise 사전 점검"""

import logging

from cremore.config import (
    GITHUB_EXPORT_CHECK_MAX_REQUESTS,
)
from cremore.engine.coverage.metadata_model import MetadataOptions
from cremore.engine.github.host_engine import api_base, web_base
from cremore.engine.github.metadata import API_VERSION, SERVER_API_VERSION
from cremore.engine.github.metadata.metadata_http_sync import (
    BudgetError,
    SourceError,
    TokenBroker,
    Transport,
)
from cremore.engine.onboarding.permission_probe_checker import item, probe
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)


def inventory_access(connection, envelope, context):
    """
    Enterprise 설치에 Enterprise credentials: read 권한이 있는지 확인 (export는 만들지 않는다)

    Args:
        connection: SaaS·클라우드 연결 레코드 (target.enterprise·host, edition)
        envelope: App 자격증명 (GITHUB_APP_ID·GITHUB_APP_PRIVATE_KEY_BASE64)
        context: 점검 맥락 (http_client·memo, 같은 엔터프라이즈는 한 번만 묻는다)

    Returns:
        dict: enterprise_credentials_read 권한 항목
    """
    enterprise = connection["target"]["enterprise"]
    result = {"permission": "enterprise_credentials_read", "subject": enterprise}
    # 공개된 Export API 계약은 Enterprise Cloud(GHE.com 포함)다. 임의의 Server 버전이나 404를 권한 승인으로 바꾸지 않는다
    if connection["edition"] not in {"enterprise_cloud", "dedicated"}:
        return {**result, "status": "NOT_REPORTED", "detail": "GITHUB_ENTERPRISE_EXPORT_EDITION_UNSUPPORTED"}
    key = ("github_export_access", api_base(connection["target"].get("host")), enterprise)
    if key in context.memo:
        return dict(context.memo[key])
    client = context.http_client()
    broker = None
    try:
        tx = Transport(client, origin=web_base(connection["target"].get("host")),
            options=MetadataOptions(), enterprise=enterprise, max_requests=GITHUB_EXPORT_CHECK_MAX_REQUESTS)
        broker = TokenBroker(tx, app_id=envelope.get("GITHUB_APP_ID"),
            private_key=envelope.get("GITHUB_APP_PRIVATE_KEY_BASE64"),
            client_factory=lambda: client, enterprise=enterprise)
        broker.app()
        installation = broker.installation_for("enterprise", enterprise)
        granted = installation["permissions"].get("enterprise_credentials") in {"read", "write", "admin"}
        result.update(status="GRANTED" if granted else "MISSING",
            detail="ENTERPRISE_INSTALLATION_PERMISSION_CONFIRMED" if granted else "GITHUB_ENTERPRISE_CREDENTIALS_READ_REQUIRED")
    except SourceError as exc:
        logger.debug("inventory_access: operation could not complete", exc_info=True, extra=STACK_ONLY)
        result.update(status="MISSING" if exc.status in {401, 403, 404}
            or "installation" in exc.code else "ERROR", detail=exc.code.upper())
    except (ValueError, BudgetError):
        logger.debug("inventory_access: operation could not complete", exc_info=True, extra=STACK_ONLY)
        result.update(status="NOT_REPORTED", detail="GITHUB_ENTERPRISE_INSTALLATION_UNVERIFIED")
    finally:
        if broker is not None:
            broker.close()
        client.close()
    context.memo[key] = dict(result)
    return result


def audit_access(connection, secrets, context):
    """
    감사 로그 classic 토큰으로 Enterprise 감사 로그 한 페이지를 읽어 봄

    Args:
        connection: SaaS·클라우드 연결 레코드
        secrets: 풀린 자격증명 (audit_token)
        context: 점검 맥락

    Returns:
        dict: enterprise_audit_read 권한 항목
    """
    from cremore.engine.github.onboarding_engine import audit_token_role

    enterprise = connection["target"]["enterprise"]
    plan = connection.get("checks", {}).get("requested_plans", {}).get("inventory", connection.get("plans", {}).get("inventory", {}))
    role = audit_token_role(connection, plan) or "audit_token"
    token = (secrets.get(role) or {}).get("token")
    if not token:
        return {"permission": "enterprise_audit_read", "status": "MISSING",
                "subject": enterprise, "detail": "GITHUB_ENTERPRISE_AUDIT_TOKEN_REQUIRED"}
    with context.http_client() as client:
        return item("enterprise_audit_read", probe(client, "GET",
            f"{api_base(connection['target'].get('host'))}/enterprises/{enterprise}/audit-log?per_page=1",
            headers={"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json",
                     "X-GitHub-Api-Version": API_VERSION}), subject=enterprise)


def site_admin_access(connection, secrets, context):
    """
    사이트 관리자의 PAT로 공개키 목록 한 페이지를 읽어 봄 (GitHub 문서: "Normal users will receive a 403 response")

    Args:
        connection: SaaS·클라우드 연결 레코드
        secrets: 풀린 자격증명 (site_admin_token)
        context: 점검 맥락

    Returns:
        dict: site_admin_classic_pat 권한 항목 (Server가 아니면 NOT_REPORTED)
    """
    token = (secrets.get("site_admin_token") or {}).get("token")
    if connection["edition"] != "enterprise_server":
        return {"permission": "site_admin_classic_pat", "status": "NOT_REPORTED",
                "detail": "GITHUB_SITE_ADMIN_LISTS_SERVER_ONLY"}
    if not token:
        return {"permission": "site_admin_classic_pat", "status": "MISSING", "detail": "GITHUB_SITE_ADMIN_TOKEN_REQUIRED"}
    with context.http_client() as client:
        return item("site_admin_classic_pat", probe(client, "GET",
            f"{api_base(connection['target'].get('host'))}/admin/keys?per_page=1",
            headers={"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json",
                     "X-GitHub-Api-Version": SERVER_API_VERSION}))
