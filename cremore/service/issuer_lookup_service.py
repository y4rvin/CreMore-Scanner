"""
발견한 자격증명의 발급처 확인: 명시적이고 지금 유효한 연결 승인으로만 한다 (작업자 스캔의 검증 단계)

1. GitHub OAuth·앱 사용자 토큰(gho_·ghu_): 승인된 앱 하나의 client 자격증명으로 GitHub "Check a token"을 부른다
2. GitHub 저장소에서 찾은 개인키: 그 저장소 연결의 GitHub App ID로 그 앱의 키인지 확인한다
3. Google API 키: 승인된 GCP 발급 목록 연결의 신원으로 API Keys API에서 그 키의 제한 전체를 읽는다(권한이 없으면 아무것도 하지
   않는다)

API는 이 콜백을 받지 않고 연결의 비밀을 열지 않는다. 후보는 잠깐만 있고, 돌려주는 것은 SaaS·클라우드가 준 정해진 신원
근거뿐이다.
"""

from __future__ import annotations

import json
import logging
import uuid

from cremore.config import (
    ISSUER_LOOKUP_HTTP_TIMEOUT_SECONDS,
)
from cremore.engine.collector.collector_base_engine import CollectorError
from cremore.engine.coverage.coverage_store import CoverageStore
from cremore.engine.coverage.metadata_auth_engine import resolved_slots
from cremore.engine.coverage.metadata_model import MetadataConnectionSpec
from cremore.engine.detection.verifier_engine import VerificationResult, VerificationState
from cremore.engine.onboarding.connection_store import ProviderConnectionStore, active_plans
from cremore.engine.onboarding.credential_access_checker import lookup_approval, resolver_for_child
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)
GCP_KEY_LOOKUP_CONNECTIONS = 5  # 찾은 Google API 키 하나에 쓰는 GCP 연결 수 상한(키는 같은 Google 호스트에만 간다)


def for_worker(worker, check, spend_request, *, source_connection_id=None, timeout=ISSUER_LOOKUP_HTTP_TIMEOUT_SECONDS):
    """
    스캔 한 번에 쓸 발급처 확인 콜백을 만든다 (복호화한 비밀이 아니라 승인 확인을 묶는다)

    Args:
        worker: 작업자
        check: 요청 전후에 부르는 확인 함수 (작업·승인이 바뀌었으면 예외)
        spend_request: 요청 하나를 예산에서 빼는 함수
        source_connection_id: 스캔하는 콘텐츠 연결 ID (GitHub 개인키 확인에 쓴다)
        timeout: 요청 시간 제한(초)

    Returns:
        Callable: lookup(credential_type, secret, context) -> VerificationResult, 확인할 것이 없으면 None
    """

    def lookup(*, credential_type, secret, context):
        """발견한 자격증명 하나의 발급처를 확인한다 (gho_·ghu_ 토큰 또는 GitHub 저장소의 개인키만, 그 밖은 None)"""
        if (credential_type == "GITHUB_TOKEN" and isinstance(secret, str) and secret[:4] in ("gho_", "ghu_")):
            return _github_token(worker, check, spend_request, secret, context, timeout)
        if credential_type == "PRIVATE_KEY" and context.get("source_type") == "github" and source_connection_id:
            return _github_app(worker, check, spend_request, secret, source_connection_id, context, timeout)
        if credential_type == "GCP_API_KEY" and isinstance(secret, str):
            return _gcp_api_key(worker, check, spend_request, secret, timeout)
        return None

    return lookup


def _github_app_source(repo, connection_id):
    """개인키 확인에 쓸 GitHub App 콘텐츠 연결과 승인 판 (노출 용도가 켜진 연결만, 아니면 None)

    발견한 키로 하는 확인이라 검증 단계에서만 부른다. 설치의 검증 스위치가 켬·끔을 정한다."""
    from cremore.engine.github.host_engine import normalize_host
    from cremore.engine.scanning.scope_engine import auth_revision
    from cremore.engine.source.connection_checker import validate_connection

    source = repo.get_connection(uuid.UUID(str(connection_id)))
    if (source is None or source.provider != "github" or source.status != "ACTIVE"
            or source.config.get("auth_kind") != "GITHUB_APP" or not source.secret_ref):
        return None
    owners = ProviderConnectionStore(repo)
    parent = owners.parent_of("content", source.id)
    owner = owners.get(parent) if parent else None
    if (not owner or owner["status"] != "ACTIVE" or owner["provider"] != "github"
            or owner["auth_method"] != "github_app" or "exposure" not in owner.get("purposes", [])
            or "exposure" not in active_plans(owner)):
        return None
    links = [link for link in owners.children(parent)
             if link["kind"] == "content" and str(link["child_id"]) == str(source.id)
             and link["purpose"] == "exposure"]
    if (len(links) != 1 or links[0].get("secret_slots") != {"secret_ref": "credential"}
            or owner.get("secret_refs", {}).get("credential") != source.secret_ref):
        return None
    try:
        validated = source.model_copy(deep=True)
        validate_connection(validated)
        if (validated.config != source.config
                or normalize_host(source.config.get("github_host")) != normalize_host(owner["target"].get("host"))
                or source.config.get("org") != owner["target"].get("organization")):
            return None
    except (ValueError, TypeError):
        logger.debug("_github_app_source: handled with a fallback", exc_info=True, extra=STACK_ONLY)
        return None
    approval = (str(owner["id"]), owner["revision"], auth_revision("source", source),
                json.dumps(source.config, sort_keys=True), tuple(sorted(links[0]["secret_slots"].items())))
    return source, approval


def _github_app(worker, check, spend_request, secret, connection_id, context, timeout):
    """발견한 개인키가 그 저장소 연결의 GitHub App 키인지 확인한다 (같은 GitHub 호스트에서 찾은 키만)"""
    from cremore.engine.github.app_key_checker import confirm_app_key, rsa_private_key
    from cremore.engine.github.host_engine import normalize_host
    from cremore.engine.source.connection_checker import job_payload_for

    check()
    selected = _github_app_source(worker.repo, connection_id)
    if selected is None or not rsa_private_key(secret) or worker.metadata_secret_resolver is None:
        return None
    source, approval = selected
    try:
        host = normalize_host(source.config.get("github_host"))
        if "github_host" not in context or normalize_host(context["github_host"]) != host:
            return None
    except (ValueError, TypeError):
        logger.debug("_github_app: handled with a fallback", exc_info=True, extra=STACK_ONLY)
        return None

    def current():
        check()
        selected = _github_app_source(worker.repo, connection_id)
        if selected is None or selected[1] != approval:
            raise ValueError("ISSUER_LOOKUP_APPROVAL_CHANGED")

    payload = {**job_payload_for(source), "secret_ref": source.secret_ref}
    resolver = resolver_for_child(worker.repo, "content", source.id, worker.metadata_secret_resolver,
                                  payload=payload, settings=worker.settings)
    current()
    spend_request()
    current()
    try:
        # 저장된 봉투에는 스캐너 키도 있지만 여기서는 설정된 App ID만 쓴다. 잠깐 쓰는 assertion은 발견한 키로 만든다
        envelope = resolver.resolve(source.secret_ref)
        app_id = envelope.get("GITHUB_APP_ID")
        del envelope
    except CollectorError:
        raise
    except Exception as exc:  # 해석기 실패가 봉투 내용을 드러내면 안 된다
        logger.debug("_github_app: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        current()
        return VerificationResult(VerificationState.INDETERMINATE, error_code="GITHUB_APP_CONTEXT_UNAVAILABLE")
    current()
    with worker.http_client_factory() as client:
        result = confirm_app_key(client, secret=secret, app_id=app_id, host=host, check=current, timeout=timeout)
    current()
    return VerificationResult(VerificationState.VERIFIED if result["status"] == "CONFIRMED"
                              else VerificationState.INDETERMINATE,
                              facts=result.get("facts", {}), error_code=result.get("reason", ""))


def _gcp_api_key(worker, check, spend_request, secret, timeout):
    """
    찾은 Google API 키의 제한 전체를 승인된 GCP 연결의 신원으로 읽는다 (API Keys API — 같은 Google 호스트 하나에만)

    켜진 GCP 발급 목록 연결을 차례로(GCP_KEY_LOOKUP_CONNECTIONS개까지) 쓰고, 처음 읽힌 답을 돌려준다. 어느 연결도 그 키의
    프로젝트에 권한이 없으면 None — 키만으로 본 확인이 그대로 남는다(막지 않는다).
    한계: 회사 GCP 연결이 아주 많으면 앞의 연결만 쓴다
    """
    from types import SimpleNamespace

    from cremore.engine.gcp import api_key_restriction_engine as restriction
    from cremore.engine.gcp.service_account_engine import GcpError, TokenSource
    from cremore.engine.gcp.x509_federation_engine import from_settings

    check()
    store = CoverageStore(worker.repo)
    matches = [(row, approval) for row in store.list_connections() if row["enabled"]
               and row["spec"].get("provider") == "gcp"
               and (approval := lookup_approval(worker.repo, row, "metadata"))][:GCP_KEY_LOOKUP_CONNECTIONS]
    for row, approved in matches:
        check()
        if lookup_approval(worker.repo, row, "metadata") != approved:
            raise ValueError("ISSUER_LOOKUP_APPROVAL_CHANGED")
        spend_request()
        try:
            spec = MetadataConnectionSpec.model_validate(row["spec"])
            with worker.http_client_factory() as client:
                if spec.auth_type == "gcp_x509":
                    token = from_settings(worker.settings)
                    if spec.principal_pin and token.principal != spec.principal_pin:
                        continue
                    status, facts = restriction.read(client, token(), secret, timeout)
                else:
                    resolver = resolver_for_child(worker.repo, "metadata", row["id"], worker.metadata_secret_resolver,
                                                  spec=spec, settings=worker.settings)
                    slots = SimpleNamespace(secret_refs={"private_key": spec.secret_refs["private_key"]})
                    with resolved_slots(slots, resolver) as credentials:
                        token = TokenSource(credentials["private_key"], client, principal=spec.principal_pin)
                        status, facts = restriction.read(client, token(), secret, timeout)
        except (GcpError, KeyError, ValueError, TypeError) as exc:  # 연결 하나를 쓸 수 없으면 다음 연결
            logger.debug("_gcp_api_key: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            continue
        check()
        if status == "FOUND":
            found = VerificationResult(VerificationState.UNSUPPORTED, facts=facts)
            found.called_host = restriction.HOST
            return found
    return None


def _github_token(worker, check, spend_request, secret, context, timeout):
    """발견한 gho_·ghu_ 토큰을 승인된 앱 하나의 client 자격증명으로 GitHub "Check a token"에 확인한다"""
    from types import SimpleNamespace

    from cremore.engine.github.host_engine import normalize_host
    from cremore.engine.github.metadata.metadata_adapter_engine import validate_spec
    from cremore.engine.github.token_checker import check_token

    check()
    store = CoverageStore(worker.repo)

    def candidates():
        return [(row, approval) for row in store.list_connections() if row["enabled"]
                and row["spec"].get("provider") == "github"
                and (row["spec"].get("options") or {}).get("github_token_check") is True
                and (approval := lookup_approval(worker.repo, row, "metadata"))]

    matches = candidates()
    if len(matches) != 1:
        return None  # 승인된 앱이 하나일 때만: 토큰을 여러 앱이나 호스트에 뿌리지 않는다
    row, approved = matches[0]
    try:
        spec = MetadataConnectionSpec.model_validate(row["spec"])
        validate_spec(spec)
        host = normalize_host(spec.origin)
        # GitHub 저장소에서 찾았으면 그 GitHub 호스트로, 다른 곳에서 찾았으면 github.com으로만 보낸다. 토큰을 찾지
        # 않은 자체 호스팅 서버로는 보내지 않는다
        found_on = normalize_host(context.get("github_host")) if context.get("source_type") == "github" else ""
    except (ValueError, TypeError):
        logger.debug("_github_token: handled with a fallback", exc_info=True, extra=STACK_ONLY)
        return None
    if found_on != host:
        return None

    def current():
        check()
        matches = candidates()
        if (len(matches) != 1 or matches[0][0]["id"] != row["id"]
                or matches[0][0]["revision"] != row["revision"] or matches[0][1] != approved):
            raise ValueError("ISSUER_LOOKUP_APPROVAL_CHANGED")

    resolver = resolver_for_child(worker.repo, "metadata", row["id"], worker.metadata_secret_resolver,
                                  spec=spec, settings=worker.settings)
    current()
    spend_request()  # 앱의 client secret을 열기 전에 요청을 예산에서 미리 뺀다
    current()
    # client ID와 secret만 연다. 수집의 App 키는 봉인된 채로 둔다
    client_slots = SimpleNamespace(secret_refs={slot: spec.secret_refs[slot] for slot in ("client_id", "client_secret")})
    with resolved_slots(client_slots, resolver) as credentials, worker.http_client_factory() as client:
        current()
        found = check_token(client, host=host, client_id=credentials["client_id"],
                            client_secret=credentials["client_secret"], token=secret, check=current, timeout=timeout)
    current()
    names = ("status", "binding", "object_id", "type", "login", "user_id", "client_id", "origin")
    facts = {"issuer_lookup_" + name: str(found[name]) for name in names if found.get(name)}
    return VerificationResult(VerificationState.UNSUPPORTED, facts=facts, error_code=found.get("error_code", ""))
