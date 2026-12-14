"""
명시한 개인 계정 범위와 공개 등록 정보 수집 (개인 PAT 전수 조사가 아니다)

1. 계정 확인: PAT면 GET /user가 그 계정이어야 하고, App이면 그 계정의 설치를 App JWT로 확인한 뒤
   metadata·administration read만 담은 설치 토큰을 받음
2. 승인한 저장소(저장소·deploy key)와 사용자(SSH 키·서명 키)를 계획한 순서대로 페이지마다 읽음
    2-1. checkpoint의 다음 경로는 계획한 경로에서 페이지 쿼리만 다를 수 있다
3. 마지막에 작업 보고를 냄
"""
from __future__ import annotations

import logging
from urllib.parse import parse_qs, urlsplit

from cremore.config import (
    GITHUB_METADATA_PAGE_SIZE,
)
from cremore.engine.coverage.coverage_model import digest
from cremore.engine.coverage.metadata_model import MetadataPage
from cremore.engine.github.app_auth_engine import app_assertion, app_identity
from cremore.engine.github.metadata.endpoint_checker import first_path, next_path
from cremore.engine.github.metadata.metadata_http_sync import BudgetError, SourceError, Transport
from cremore.engine.github.metadata.normalization_engine import observation, report
from cremore.engine.github.metadata.projection_engine import (
    REPO_NAME,
    deploy_key_metadata,
    public_key_metadata,
    repository_metadata,
    require_id,
    signing_key_metadata,
    user_login,
)
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

KEY_SOURCES = {"personal_user_ssh_keys": ("keys", "userKey"),
               "personal_user_signing_keys": ("ssh_signing_keys", "userSigningKey")}
SOURCES = {"personal_repositories", *KEY_SOURCES}


def validate_spec(spec):
    """
    개인 계정 수집 spec 확인 (사용자 범위 하나·개인 계정 옵션·허용한 소스·봉인된 역할, 아니면 ValueError)

    Args:
        spec: 수집 spec
    """
    owner = spec.scopes[0].id if len(spec.scopes) == 1 and spec.scopes[0].kind == "user" else ""
    try:
        user_login(owner)
    except ValueError:
        logger.debug("validate_spec: operation could not complete", exc_info=True, extra=STACK_ONLY)
        raise ValueError("GITHUB_PERSONAL_SCOPE_REQUIRED") from None
    if (not spec.options.github_personal_account or spec.tenant != "user:" + owner.lower()
            or spec.options.mode != "personal" or spec.options.include_values
            or spec.auth_type != "github_app" or "inventory" not in spec.capabilities
            or set(spec.capabilities) - {"inventory", "relations", "public_keys"}
            or set(spec.options.sources) - SOURCES or spec.options.include_audit_events
            or spec.options.include_provider_hashes or spec.options.include_actions or spec.principal_pin
            or spec.options.enterprise_only or not spec.options.github_inventory
            or spec.options.page_size > GITHUB_METADATA_PAGE_SIZE):
        raise ValueError("GITHUB_PERSONAL_OPTIONS_INVALID")
    required = {"app_id", "private_key"}
    allowed = required | {"installation_id"} | ({"client_id", "client_secret"} if spec.options.github_token_check else set())
    if (not required <= set(spec.secret_refs) or set(spec.secret_refs) - allowed
            or any(not ref.startswith("sealed:") for ref in spec.secret_refs.values())
            or spec.options.github_token_check and not {"client_id", "client_secret"} <= set(spec.secret_refs)):
        raise ValueError("GITHUB_PERSONAL_SECRET_ROLES_INVALID")
    if set(spec.options.sources) & set(KEY_SOURCES) and "public_keys" not in spec.capabilities:
        raise ValueError("GITHUB_PERSONAL_PUBLIC_KEYS_CAPABILITY_REQUIRED")
    for full_name in spec.options.github_repositories:
        parts = full_name.split("/")
        if (len(parts) != 2 or parts[0].casefold() != owner.casefold()
                or not REPO_NAME.fullmatch(parts[1]) or parts[1] in {".", ".."}):
            raise ValueError("GITHUB_PERSONAL_REPOSITORY_OUT_OF_SCOPE")
    for login in spec.options.github_users:
        user_login(login)
    if len(spec.options.github_repositories) + len(spec.options.github_users) > spec.options.max_targets:
        raise ValueError("GITHUB_TARGET_LIMIT")


def _planned_reads(spec):
    """
    이 spec이 할 읽기 목록 (계획한 순서)

    Args:
        spec: 수집 spec

    Returns:
        list[tuple]: (종류, 경로, 페이지 여부, 저장소 또는 로그인)
    """
    reads = []
    if "personal_repositories" in spec.options.sources:
        for repo in spec.options.github_repositories:
            reads.extend([("personal_repository", "/repos/" + repo, False, repo),
                          ("personal_deploy_keys", "/repos/" + repo + "/keys", True, repo)])
    for source, (suffix, _prefix) in KEY_SOURCES.items():
        if source in spec.options.sources:
            reads.extend((source, f"/users/{login}/{suffix}", True, login) for login in spec.options.github_users)
    return reads


def validate_record(spec, item):
    """
    기록이 계획한 읽기에서 나온 이 범위의 것인지

    Args:
        spec: 수집 spec
        item: 기록

    Returns:
        bool: 맞으면 True
    """
    from cremore.engine.github.metadata import CONTRACT_VERSION, SOURCE_COMMIT
    if item.scope != spec.scopes[0] or item.provenance.contract_version != CONTRACT_VERSION or item.provenance.source_commit != SOURCE_COMMIT:
        return False
    path = item.provenance.resource_id
    if path not in {read[1] for read in _planned_reads(spec)} | {"/user", "/app", "/users/" + spec.scopes[0].id + "/installation"}:
        return False
    entity = getattr(item, "identity", None)
    if entity is None:
        return item.record_type == "operation_report"
    if (entity.provider, entity.origin, entity.tenant, entity.tenant_confirmed) != ("github", spec.origin, spec.tenant, spec.tenant_confirmed):
        return False
    oid = entity.object_id
    if entity.kind == "resource":
        return oid.startswith("repository:") and path == "/repos/" + oid.removeprefix("repository:")
    if entity.kind == "public_key":
        if oid.startswith("deployKey:"):
            return any(oid.startswith("deployKey:" + repo + ":") and path == "/repos/" + repo + "/keys" for repo in spec.options.github_repositories)
        return any(oid.startswith(prefix + ":" + login + ":") and path == f"/users/{login}/{suffix}" for source, (suffix, prefix) in KEY_SOURCES.items() if source in spec.options.sources for login in spec.options.github_users)
    return False


def validate_user(body, owner):
    """응답 계정이 범위의 사용자인지 확인하고 그 ID를 돌려줌 (아니면 ValueError)

    Args:
        body: GitHub 사용자 조회의 JSON 응답.
        owner: 수집 범위에 등록한 사용자 로그인 이름.

    Returns:
        int: 응답에서 검증한 양의 정수 사용자 ID. 계정 유형·이름·ID가 맞지 않으면 ValueError.
    """
    if (not isinstance(body, dict) or body.get("type") != "User"
            or str(body.get("login", "")).casefold() != owner.casefold()):
        raise ValueError("GITHUB_PERSONAL_ACCOUNT_MISMATCH")
    return require_id(body.get("id"))


def collect_pages(spec, *, secrets, checkpoint, check, client=None, transport=None, value_context=None, **_kwargs):
    """
    개인 계정 범위 수집을 페이지마다 실행

    Args:
        spec: 수집 spec
        secrets: 봉인 값을 여는 지연 mapping (token, 또는 app_id·private_key·installation_id)
        checkpoint: 지난 checkpoint
        check: 취소·승인 확인 함수
        client: HTTP 클라이언트 (client·transport가 모두 없으면 만들어 쓰고 닫는다)
        transport: 메타데이터 HTTP transport
        value_context: 값 대조 맥락 (여기서는 쓰지 않는다)
        **_kwargs: 쓰지 않는다 (넘어와도 무시한다)

    Returns:
        Iterator[MetadataPage]: 읽기마다 기록 페이지와 마지막 COMPLETE 보고, 예산 초과·SaaS·클라우드 실패는 PARTIAL
    """
    validate_spec(spec)
    fingerprint = digest(spec.model_dump())
    state = dict(checkpoint or {})
    if state and (state.get("config_hash") != fingerprint or state.get("personal") != 1):
        raise ValueError("GITHUB_CHECKPOINT_MISMATCH")
    index, pages, emitted, spent = (state.get(key, 0) for key in ("index", "pages", "emitted", "requests"))
    reads = _planned_reads(spec)
    if any(type(n) is not int or n < 0 for n in (index, pages, emitted, spent)) or index > len(reads):
        raise ValueError("GITHUB_CHECKPOINT_MISMATCH")
    check()
    if spent >= spec.max_requests or pages >= spec.max_pages:
        yield MetadataPage(checkpoint=state or None, status="PARTIAL", reasons=["REQUEST_BUDGET_EXCEEDED" if spent >= spec.max_requests else "PAGE_BUDGET_EXCEEDED"])
        return
    own = client is None and transport is None
    if transport is None:
        import httpx
        client = client or httpx.Client(timeout=spec.options.timeout_seconds, follow_redirects=False)
        transport = Transport(client, origin=spec.origin, options=spec.options, max_requests=spec.max_requests-spent, check=check)
    owner = spec.scopes[0].id

    def saved():
        """지금 위치의 checkpoint"""
        return {"personal": 1, "config_hash": fingerprint, "index": index, "pages": pages,
                "emitted": emitted, "requests": spent + transport.requests, "next_path": state.get("next_path")}

    try:
        # 1. App 설치 확인과 읽기 토큰
        def assertion():
            return app_assertion(secrets["app_id"], secrets["private_key"])
        app, _headers = transport.request("GET", "/app", assertion)
        app = app_identity(app, secrets["app_id"])
        installation, _headers = transport.request("GET", f"/users/{owner}/installation", assertion)
        if (not isinstance(installation, dict) or installation.get("target_type") != "User"
                or installation.get("app_id") != app["id"] or installation.get("suspended_at") is not None):
            raise ValueError("GITHUB_PERSONAL_ACCOUNT_MISMATCH")
        validate_user(installation.get("account"), owner)
        installation_id = require_id(installation.get("id"))
        if "installation_id" in spec.secret_refs and str(secrets["installation_id"]) != str(installation_id):
            raise ValueError("GITHUB_PERSONAL_ACCOUNT_MISMATCH")
        held = installation.get("permissions", {})
        permissions = {key: "read" for key in ("metadata", "administration") if held.get(key) in {"read", "write", "admin"}}
        if not permissions:
            raise ValueError("GITHUB_PERSONAL_REPOSITORY_PERMISSION_REQUIRED")
        response, _headers = transport.request("POST", f"/app/installations/{installation_id}/access_tokens", assertion,
            json={"permissions": permissions, **({"repositories": [repo.split("/", 1)[1] for repo in spec.options.github_repositories]} if spec.options.github_repositories else {})})
        token = response.get("token") if isinstance(response, dict) else None
        if not isinstance(token, str) or not token:
            raise SourceError("github_invalid_response")
        # 2. 계획한 읽기를 페이지마다
        while index < len(reads):
            if pages >= spec.max_pages:
                raise BudgetError("PAGE_BUDGET_EXCEEDED")
            kind, path, paginated, name = reads[index]
            current_path = state.get("next_path") or first_path(path, paginated=paginated, page_size=spec.options.page_size)
            # 2-1. checkpoint의 다음 경로는 계획한 경로에서 페이지 쿼리만 다를 수 있다
            parsed = urlsplit(current_path)
            query = parse_qs(parsed.query, keep_blank_values=True)
            if (parsed.fragment or set(query) - {"per_page", "page", "after", "before"}
                    or any(len(values) != 1 for values in query.values())
                    or paginated and query.get("per_page") != [str(spec.options.page_size)]
                    or not paginated and query):
                raise ValueError("GITHUB_CHECKPOINT_MISMATCH")
            if urlsplit(current_path).path != path or urlsplit(current_path).netloc or urlsplit(current_path).scheme:
                raise ValueError("GITHUB_CHECKPOINT_MISMATCH")
            payload, headers = transport.request("GET", current_path, token)
            records = project(spec, kind, path, name, payload)
            if not all(validate_record(spec, record) for record in records):
                raise ValueError("GITHUB_PERSONAL_RECORD_INVALID")
            if emitted + len(records) > spec.max_records:
                raise BudgetError("RECORD_BUDGET_EXCEEDED")
            following = next_path(current_path, headers.get("link"), api=transport.api) if paginated else None
            state["next_path"] = following
            if not following:
                index += 1
            pages += 1
            emitted += len(records)
            check()
            yield MetadataPage(records=records, checkpoint=saved())
        # 3. 작업 보고
        check()
        yield MetadataPage(records=[report(spec, spec.scopes[0], "github.personal", status="COMPLETE", pages=pages,
            received=emitted, saved=emitted, resource_id="/user", mode="personal")], checkpoint=saved(), status="COMPLETE")
    except BudgetError as exc:
        logger.debug("collect_pages: operation could not complete", exc_info=True, extra=STACK_ONLY)
        yield MetadataPage(checkpoint=saved(), status="PARTIAL", reasons=[exc.code])
    except SourceError as exc:
        logger.debug("collect_pages: operation could not complete", exc_info=True, extra=STACK_ONLY)
        yield MetadataPage(checkpoint=saved(), status="PARTIAL", reasons=[exc.code.upper()])
    finally:
        if own:
            client.close()


def project(spec, kind, path, name, payload):
    """
    개인 범위 응답 하나를 관측으로

    Args:
        spec: 수집 spec
        kind: 읽기 종류
        path: 요청 경로
        name: 저장소('owner/repo') 또는 로그인
        payload: 응답 본문

    Returns:
        list[EntityObservation]: 저장소 또는 공개키 관측
    """
    owner = spec.scopes[0].id
    if kind == "personal_repository":
        if not isinstance(payload, dict) or not isinstance(payload.get("owner"), dict) or payload["owner"].get("type") != "User":
            raise ValueError("GITHUB_PERSONAL_ACCOUNT_MISMATCH")
        row = repository_metadata(payload, owner)
        if row["full_name"].casefold() != name.casefold():
            raise ValueError("GITHUB_PERSONAL_REPOSITORY_OUT_OF_SCOPE")
        return [observation(spec, spec.scopes[0], kind="resource", object_id="repository:" + name,
                            operation="github." + kind, resource_id=path, row=row)]
    rows = payload
    if not isinstance(rows, list) or len(rows) > spec.options.page_size or not all(isinstance(row, dict) for row in rows):
        raise ValueError("GITHUB_PERSONAL_RESPONSE_INVALID")
    out = []
    for raw in rows:
        if kind == "personal_deploy_keys":
            row = deploy_key_metadata(raw, {"full_name": name, "name": name.split("/", 1)[1]})
            object_id = f"deployKey:{name}:{row['id']}"
        else:
            suffix, prefix = KEY_SOURCES[kind]
            row = (signing_key_metadata(raw, name)
                   if suffix == "ssh_signing_keys" else {"id": require_id(raw.get("id")), "login": name,
                       "credential_type": "SSH key", **public_key_metadata(raw.get("key"))})
            object_id = f"{prefix}:{name}:{row['id']}"
        out.append(observation(spec, spec.scopes[0], kind="public_key", object_id=object_id, operation="github." + kind,
                               resource_id=path, row=row))
    return out
