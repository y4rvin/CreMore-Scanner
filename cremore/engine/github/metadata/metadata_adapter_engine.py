"""
공통 lease·batch·checkpoint 수명 주기 안에서 도는 GitHub 메타데이터 수집 adapter

작업 그래프가 엔진이다. 페이지 하나는 트랜잭션 밖에서 읽고, 후속 작업은 그 페이지에서만 만들며, 작업자는 기록을 그 뒤에
이어 받을 작업 상태와 함께 커밋한다. 엔터프라이즈 범위가 없는 연결은 조직 소스별 읽기를 작업으로 돌린다. 어느 모드든
읽지 못한 소스를 비어 있다고 보고하지 않는다.

1. spec·checkpoint 확인과 실행 상태 복원 (관리 SSH 키·개인 계정 모드는 전용 수집으로 넘긴다)
2. 처음이면 첫 작업을 심음 (App 확인이 먼저, 그다음 발급 목록·조직·감사 로그 등)
3. 우선순위 순서로 대기 작업을 하나씩 읽음 (_drive)
    3-1. 보내기 전에 저장된 작업의 경로·범위·인증을 다시 확인한다
    3-2. 페이지를 기록으로 투영하고 후속 작업을 더한 뒤 기록·checkpoint 페이지를 낸다
    3-3. rate limit·서버 바쁨이면 WAITING으로 미루고, 예산을 넘으면 PARTIAL로 멈춘다
4. 대기 작업이 없으면 실행의 최종 상태와 사유를 냄
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import re
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs, urlsplit

from cremore.config import (
    GITHUB_AUDIT_DEFAULT_LOOKBACK_DAYS,
    GITHUB_AUDIT_GIT_LOOKBACK_DAYS,
    GITHUB_AUDIT_PAGE_CAP,
    GITHUB_METADATA_MAX_RETRY_SECONDS,
    GITHUB_METADATA_MAX_TASKS,
    GITHUB_METADATA_PAGE_SIZE,
    GITHUB_METADATA_RETRY_SECONDS,
)
from cremore.engine.coverage.coverage_error import CoverageError
from cremore.engine.coverage.metadata_model import (
    MetadataConnectionSpec,
    MetadataPage,
    checkpoint_json,
    in_metadata_scope,
)
from cremore.engine.github.host_engine import normalize_host
from cremore.engine.github.metadata import CONTRACT_VERSION, SOURCE_COMMIT
from cremore.engine.github.metadata import audit_cursor_engine as audit_cursor
from cremore.engine.github.metadata.endpoint_checker import EndpointError, first_path, next_path
from cremore.engine.github.metadata.installation_projection_engine import (
    installation_records,
    scope_for,
)
from cremore.engine.github.metadata.metadata_http_sync import (
    BudgetError,
    SourceError,
    TokenBroker,
    Transport,
)
from cremore.engine.github.metadata.normalization_engine import (
    CONTEXT_KINDS,
    RESULT_KINDS,
    admin_observation,
    audit_event,
    identity,
    inventory_observation,
    object_id_for,
    observation,
    record_values,
    relation,
    report,
    token_activity,
)
from cremore.engine.github.metadata.page_engine import (
    ACTIONS_SOURCES,
    ENTERPRISE_SOURCES,
    ORG_SOURCES,
    SITE_ADMIN_PATHS,
    SITE_ADMIN_SOURCES,
    audit_path,
    handle_enterprise_page,
    handle_page,
    handle_site_admin_page,
    seed_org_tasks,
    task,
    validate_task,
)
from cremore.engine.github.metadata.projection_engine import SLUG, installation_info
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

DEFERRED = {"github_rate_limited", "github_unavailable"}
# 키가 설정한 App의 것이 아니거나 서명할 수 없다: 어떤 읽기도 믿을 수 없다
APP_CREDENTIAL = {"github_app_identity_mismatch", "github_app_private_key_invalid", "github_app_id_invalid"}
STOP = {"github_http_401", "github_invalid_response", "github_response_limit", *APP_CREDENTIAL}
# Enterprise 감사 로그(REST 문서, 2026-03-10): "These endpoints only support authentication using a personal
# access token (classic)". App 설치 토큰은 거기서 거절되므로 보내지 않는다
ENTERPRISE_AUDIT_TASKS = frozenset({"audit", "git_audit"})
ORGANIZATION_AUDIT_TASKS = frozenset({"org_audit", "org_git_audit"})
# 설치 확인은 승인된 엔터프라이즈의 설치 토큰으로 지금의 엔터프라이즈 소속을 확인한 뒤 App JWT를 쓴다
CHECK_TASKS = frozenset({"app", "app_installations", "installation_check"})
APP_JWT_TASKS = frozenset({"app_installations", "installation_check"})
AUDIT_TOKEN = re.compile(r"ghp_[A-Za-z0-9]{36,251}")
# GET /admin/tokens·/admin/keys도 "only support authentication using a personal access token (classic)"
SITE_ADMIN_TASKS = frozenset(SITE_ADMIN_SOURCES)
ALL_SOURCES = ORG_SOURCES + ENTERPRISE_SOURCES + ACTIONS_SOURCES + SITE_ADMIN_SOURCES
_OBJECT_ID = {
    "credential": re.compile(r"^(?:sso|fgpat|token|oauth|inventory|adminToken):[^\s]{1,2000}$"),
    "public_key": re.compile(r"^(?:sso|deployKey|inventory|userKey|userSigningKey|adminKey):[^\s]{1,2000}$"),
    "installation": re.compile(r"^installation:[0-9]{1,20}$"),
    "policy": re.compile(r"^policy:[^\s]{1,2000}$"),
    "request": re.compile(r"^patRequest:[^\s]{1,2000}$"),
    "principal": re.compile(r"^(?:principal|inventory):[^\s]{1,2000}$"),
    "resource": re.compile(r"^(?:repository|organization):[^\s]{1,2000}$"),
    "context": re.compile(r"^(?:installationRepository|organizations|run|job):[^\s]{1,2000}$"
                          r"|^app:[1-9][0-9]{0,19}$|^appInstallation:[0-9]{1,20}$|^inventoryAuthorization:[0-9a-f]{64}$"),
    "unknown": re.compile(r"^sso:[^\s]{1,2000}$"),
}


def validate_spec(spec):
    """
    GitHub 메타데이터 수집 spec 확인

    에디션·호스트·인증·비밀 역할·옵션·범위의 조합을 본다. 맞지 않으면 사유 코드로 ValueError를 올린다.

    Args:
        spec: 수집 spec
    """
    if spec.provider != "github":
        raise ValueError("GITHUB_PROVIDER_REQUIRED")
    if spec.edition not in {"enterprise_cloud", "enterprise_server", "dedicated", "github_com"}:
        raise ValueError("GITHUB_EDITION_NOT_SUPPORTED")
    if spec.edition == "github_com" and spec.options.mode == "enterprise":
        raise ValueError("GITHUB_EDITION_NOT_SUPPORTED")  # 엔터프라이즈가 없는 조직 판
    try:
        host = normalize_host(spec.origin)
    except ValueError:
        logger.debug("validate_spec: operation could not complete", exc_info=True, extra=STACK_ONLY)
        raise ValueError("GITHUB_ORIGIN_NOT_SUPPORTED") from None
    if (spec.edition in ("enterprise_cloud", "github_com")) != (host == ""):
        raise ValueError("GITHUB_EDITION_HOST_MISMATCH")
    if spec.edition == "dedicated" and not host.endswith(".ghe.com"):
        raise ValueError("GITHUB_EDITION_HOST_MISMATCH")
    if spec.edition == "enterprise_server" and (not host or host.endswith(".ghe.com")):
        raise ValueError("GITHUB_EDITION_HOST_MISMATCH")
    if spec.options.mode == "personal":
        from cremore.engine.github.metadata.personal_scope_engine import (
            validate_spec as validate_personal,
        )
        return validate_personal(spec)
    if (spec.options.github_personal_account or spec.options.github_repositories
            or spec.options.github_users):
        raise ValueError("GITHUB_PERSONAL_OPTIONS_INVALID")
    if spec.auth_type != "github_app":
        raise ValueError("GITHUB_APP_AUTHENTICATION_REQUIRED")
    required = {"app_id", "private_key"}
    site_admin = set(spec.options.sources) & set(SITE_ADMIN_SOURCES)
    if not required <= set(spec.secret_refs) or set(spec.secret_refs) - (
            required | {"installation_id", "audit_token", "admin_token", "client_id", "client_secret"}):
        raise ValueError("GITHUB_APP_SECRET_ROLES_REQUIRED")
    if "audit_token" in spec.secret_refs and (spec.options.mode != "enterprise"
                                              or "audit" not in spec.capabilities
                                              or spec.options.audit_scope == "organization"):
        # classic PAT는 Enterprise 감사 로그에만 쓴다
        raise ValueError("GITHUB_AUDIT_TOKEN_REQUIRES_ENTERPRISE_AUDIT")
    if site_admin and (spec.edition != "enterprise_server" or spec.options.mode != "enterprise"
                       or not spec.options.enterprise_only or set(spec.options.sources) - set(SITE_ADMIN_SOURCES)):
        # 인스턴스 전체 목록은 Server에만 있고, 그것만 읽는 수집에서 읽는다
        raise ValueError("GITHUB_SITE_ADMIN_LISTS_REQUIRE_A_SERVER_ENTERPRISE_COLLECTION")
    if ("admin_token" in spec.secret_refs) != bool(site_admin):
        raise ValueError("GITHUB_SITE_ADMIN_TOKEN_IS_FOR_THE_SITE_ADMIN_LISTS")
    if ({"client_id", "client_secret"} & set(spec.secret_refs)) and (
            not spec.options.github_token_check or not {"client_id", "client_secret"} <= set(spec.secret_refs)):
        # OAuth 앱의 client 자격증명은 작업자의 토큰 확인만 연다
        raise ValueError("GITHUB_TOKEN_CHECK_NEEDS_CLIENT_ID_AND_SECRET")
    if spec.options.github_token_check and not {"client_id", "client_secret"} <= set(spec.secret_refs):
        raise ValueError("GITHUB_TOKEN_CHECK_NEEDS_CLIENT_ID_AND_SECRET")
    if "inventory" not in spec.capabilities:
        raise ValueError("GITHUB_INVENTORY_CAPABILITY_REQUIRED")
    if set(spec.capabilities) - {"inventory", "audit", "relations", "policy", "public_keys", "issuer_digest"}:
        raise ValueError("GITHUB_CAPABILITY_NOT_SUPPORTED")
    if spec.options.mode not in {"organization", "enterprise"} or spec.options.include_values:
        raise ValueError("GITHUB_INVALID_COLLECTION_MODE")
    if not spec.options.github_inventory and (not spec.options.include_audit_events
            or spec.options.sources or spec.options.include_actions):
        raise ValueError("GITHUB_AUDIT_ONLY_REQUIRES_AUDIT_WITHOUT_INVENTORY_SOURCES")
    if spec.options.sources and set(spec.options.sources) - set(ALL_SOURCES):
        raise ValueError("GITHUB_INVALID_SOURCES")
    if spec.options.page_size > GITHUB_METADATA_PAGE_SIZE:
        raise ValueError("GITHUB_PAGE_SIZE_LIMIT")
    if ("issuer_digest" in spec.capabilities or spec.options.include_provider_hashes) and not (
            spec.options.mode == "enterprise" or spec.options.mode == "organization"
            and spec.options.include_audit_events and "audit" in spec.capabilities
            and spec.tenant_confirmed):
        raise ValueError("GITHUB_PROVIDER_DIGEST_REQUIRES_ENTERPRISE_MODE")
    if set(spec.options.sources) & {"org_member_ssh_keys", "org_member_signing_keys",
                                    "ghes_admin_keys"} and "public_keys" not in spec.capabilities:
        raise ValueError("GITHUB_MEMBER_PUBLIC_KEYS_CAPABILITY_REQUIRED")
    if spec.options.mode == "organization" and set(spec.options.sources) & set(ENTERPRISE_SOURCES + SITE_ADMIN_SOURCES):
        raise ValueError("GITHUB_ENTERPRISE_SOURCE_REQUIRES_ENTERPRISE_MODE")
    if spec.principal_pin is not None:
        raise ValueError("GITHUB_PRINCIPAL_PIN_UNVERIFIABLE")
    if spec.options.include_audit_events and "audit" not in spec.capabilities:
        raise ValueError("GITHUB_AUDIT_CAPABILITY_REQUIRED")
    enterprise = [scope for scope in spec.scopes if scope.kind == "enterprise"]
    organizations = [scope for scope in spec.scopes if scope.kind == "organization"]
    if len(enterprise) + len(organizations) != len(spec.scopes):
        raise ValueError("GITHUB_INVALID_SCOPE_KIND")
    if spec.options.mode == "enterprise":
        if len(enterprise) != 1 or organizations:
            raise ValueError("GITHUB_SINGLE_ENTERPRISE_SCOPE_REQUIRED")
    elif enterprise or not organizations:
        raise ValueError("GITHUB_ORGANIZATION_SCOPES_REQUIRED")
    for scope in spec.scopes:
        if not SLUG.fullmatch(scope.id):
            raise ValueError("GITHUB_INVALID_SCOPE_SLUG")
    if len(organizations) > spec.options.max_targets:
        raise ValueError("GITHUB_TARGET_LIMIT")
    if spec.options.include_audit_events and spec.options.mode != "enterprise" and not any(
            scope.kind == "organization" for scope in spec.scopes):
        raise ValueError("GITHUB_AUDIT_SCOPE_REQUIRED")
    if spec.options.audit_scope != "both" and not spec.options.include_audit_events:
        raise ValueError("GITHUB_AUDIT_SCOPE_REQUIRES_AUDIT_EVENTS")
    if spec.options.audit_scope == "enterprise" and spec.options.mode != "enterprise":
        raise ValueError("GITHUB_ENTERPRISE_AUDIT_REQUIRES_ENTERPRISE_MODE")
    if spec.options.enterprise_only and (spec.options.mode != "enterprise"
                                         or set(spec.options.sources) - set(SITE_ADMIN_SOURCES)
                                         or spec.options.include_actions
                                         or spec.options.audit_scope == "organization"):
        # 조직이 없으면 소스·Actions 읽기·조직 감사 로그가 읽을 것이 없다
        raise ValueError("GITHUB_ENTERPRISE_ONLY_EXCLUDES_ORGANIZATION_READS")
    if spec.options.actions_run_days is not None and not (
            spec.options.include_actions or "repo_actions_runs" in spec.options.sources):
        raise ValueError("GITHUB_ACTIONS_RUN_DAYS_REQUIRES_ACTIONS")


def _root(spec):
    return spec.scopes[0]


def validate_record(spec, item):
    """
    저장할 기록이 이 spec의 계약(범위·출처·신원 형식·용도)에 맞는지

    Args:
        spec: 수집 spec
        item: 기록

    Returns:
        bool: 맞으면 True
    """
    try:
        validate_spec(spec)
    except ValueError:
        logger.debug("validate_record: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return False
    if spec.options.mode == "personal":
        from cremore.engine.github.metadata.personal_scope_engine import (
            validate_record as validate_personal,
        )
        return validate_personal(spec, item)
    if item.scope not in spec.scopes:
        return False
    if (item.provenance.contract_version != CONTRACT_VERSION
            or item.provenance.source_commit != SOURCE_COMMIT):
        return False
    for value in [getattr(item, name, None) for name in ("identity", "subject", "target")]:
        if value is None:
            continue
        if (value.provider, value.origin, value.tenant, value.tenant_confirmed) != (
                "github", spec.origin, spec.tenant, spec.tenant_confirmed):
            return False
        pattern = _OBJECT_ID.get(value.kind)
        if pattern is None or not pattern.fullmatch(value.object_id):
            return False
    if item.record_type == "provider_event" and item.purpose != "usage":
        return False
    return in_metadata_scope(spec, item)


def validate_machine_record(spec, item):
    """
    밖에서 제출한 기록은 이 연결이 이미 승인한 범위를 가리켜야 함

    Args:
        spec: 수집 spec
        item: 제출된 기록

    Returns:
        bool: 받을 수 있으면 True (개인 계정 모드는 늘 False)
    """
    if spec.options.mode == "personal":
        # 이 관측은 작업자가 실시간으로 인증한 계정 결합이 있어야 한다
        return False
    if not validate_record(spec, item):
        return False
    expected = (item.scope.kind, item.scope.id.casefold())
    # 감싸는 승인 범위가 native 객체나 엔드포인트의 이름을 바꿀 수 없다. 엔터프라이즈 아래 조직은 작업자만 찾을 수
    # 있다. 엔티티 키마다 승인 범위를 스스로 담아야 한다. 호출자가 준 엔드포인트로 전역 발급 목록·설치·principal·
    # App ID를 묶을 수 없으며, 그 키는 일부러 믿을 수 있는 작업자만 쓰게 둔다.
    identities = [value for attr in ("identity", "subject", "target")
                  if (value := getattr(item, attr, None)) is not None]
    for value in identities:
        native = tuple(_identity_scopes(value))
        if not native or any((kind, name.casefold()) != expected for kind, name in native):
            return False
    # 엔티티 없는 보고도 범위가 있는 출처 엔드포인트가 필요하다. 메타데이터 이름표나 operation 접미사만으로는
    # native 범위가 정해지지 않는다
    if not identities and not tuple(_path_scopes(item.provenance.resource_id)):
        return False
    return all((kind, name.casefold()) == expected for kind, name in _native_scopes(item))


def _path_scopes(path):
    """경로가 가리키는 (범위 종류, 이름)"""
    if not isinstance(path, str):
        return
    match = re.match(r"^/(orgs|repos|enterprises)/([^/?#]+)", path)
    if match:
        yield ("enterprise" if match[1] == "enterprises" else "organization", match[2])
    child = re.match(r"^/enterprises/[^/]+/apps/(?:organizations|installable_organizations)/([^/?#]+)", path)
    if child:
        yield "organization", child[1]


def _identity_scopes(value):
    """object ID가 가리키는 (범위 종류, 이름)"""
    prefix, rest = value.object_id.split(":", 1)
    if prefix == "organizations":
        yield "enterprise", rest
    elif prefix in {"sso", "fgpat", "token", "oauth", "patRequest", "deployKey", "repository", "run", "job"}:
        yield "organization", rest.split(":", 1)[0].split("/", 1)[0]
    elif prefix == "installationRepository":
        yield "organization", rest.split(":", 1)[-1].split("/", 1)[0]
    elif prefix == "policy":
        if rest.startswith("/"):
            yield from _path_scopes(rest)
        else:
            yield "organization", rest.split(":", 1)[0].split("/", 1)[0]


def _native_scopes(item):
    """기록의 경로·신원·operation·fact가 가리키는 모든 (범위 종류, 이름)"""
    yield from _path_scopes(item.provenance.resource_id)
    for attr in ("identity", "subject", "target"):
        value = getattr(item, attr, None)
        if value is not None:
            yield from _identity_scopes(value)
    operation = item.provenance.operation
    if ":" in operation:
        yield "organization", operation.split(":", 1)[1].split("/", 1)[0]
    values = record_values(item)
    for key, kind in (("org", "organization"), ("enterprise", "enterprise")):
        if isinstance(values.get(key), str) and values[key]:
            yield kind, values[key]
    for name in values.get("organization", []) if isinstance(values.get("organization"), list) else []:
        if isinstance(name, str):
            yield "organization", name
    if isinstance(values.get("scope"), str) and values["scope"]:
        yield item.scope.kind, values["scope"]
    yield from _path_scopes(values.get("path"))
    for row in (values, values.get("repository", {})):
        if isinstance(row, dict):
            for key in ("full_name", "repository_full_name", "repo"):
                if isinstance(row.get(key), str) and "/" in row[key]:
                    yield "organization", row[key].split("/", 1)[0]


# -- 작업 상태 --


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True,
                                     separators=(",", ":")).encode()).hexdigest()


def _task_id(item):
    """작업 ID (종류·인증·조직·경로 digest의 앞 32자)"""
    return _digest([item["kind"], item["auth"], item.get("org"), item["path"]])[:32]


def _compact(item):
    """후속 작업이 다시 만들어야 할 맥락만 넘김"""
    context = item.get("context") or {}
    trimmed = {}
    if "repository" in context:
        trimmed["repository"] = {key: context["repository"][key]
                                 for key in ("id", "name", "full_name", "visibility")
                                 if key in context["repository"]}
    if "credential" in context:
        # 투영한 자격증명 전체를 후속 작업에 싣는다. 저장소 페이지가 그 자격증명을 보고하는데, ID만 남긴 기록은
        # 상태를 갑자기 모르게 된 자격증명처럼 보이기 때문이다.
        trimmed["credential"] = deepcopy(context["credential"])
    if "installation_id" in context:
        trimmed["installation_id"] = context["installation_id"]
    if "installation" in context:
        trimmed["installation"] = {key: context["installation"][key]
                                   for key in ("id", "installation_id", "app_slug",
                                               "client_id", "repository_selection",
                                               "created_at", "updated_at", "account")
                                   if key in context["installation"]}
    if "run" in context:
        trimmed["run"] = {key: context["run"][key] for key in ("id", "run_attempt")
                          if key in context["run"]}
    if "login" in context:
        trimmed["login"] = context["login"]
    return {**{key: item[key] for key in ("kind", "scope", "org", "enterprise", "auth", "path",
                                          "paginated", "collection_key", "priority")},
            "context": trimmed}


def _config_hash(spec, check=None):
    """spec의 digest (설치 확인 실행이면 확인 계획까지)"""
    from cremore.engine.coverage.coverage_model import digest

    return digest(spec.model_dump()) if check is None else digest([spec.model_dump(), check, "live-membership-v1"])


def _legacy_config_hash(spec, check=None):
    """
    예전 checkpoint 호환용 digest: 예전에 암묵적이던 inventory=true 옵션이 빠진 경우만 맞춘다

    권한·한도·범위를 포함한 다른 필드는 모두 그대로 덮는다. 기본값에 둔감한 해시로 임의의 설정 변경을 받아들이지 않는다.
    """
    from cremore.engine.coverage.coverage_model import digest

    if not spec.options.github_inventory:
        return None
    values = spec.model_dump()
    values["options"].pop("github_inventory")
    return digest(values) if check is None else digest([values, check, "live-membership-v1"])


def _git_window(window):
    """Git 이벤트 구간 (GitHub는 Git 이벤트를 7일만 보관하므로 그보다 오래된 항목은 읽을 수 없다)"""
    end = datetime.fromisoformat(window[1])
    return [max(datetime.fromisoformat(window[0]), end - timedelta(days=GITHUB_AUDIT_GIT_LOOKBACK_DAYS)).isoformat(), window[1]]


def _run_window(spec, run):
    """Actions 실행의 created 범위 (설정했으면 자기 기간, 아니면 감사 로그 기간)"""
    if spec.options.actions_run_days is None:
        return run.window[0][:10] + ".." + run.window[1][:10]
    end = datetime.fromisoformat(run.window[1])
    return (end - timedelta(days=spec.options.actions_run_days)).date().isoformat() + ".." + end.date().isoformat()


def _window(spec, started):
    """감사 로그 구간 [시작, 끝] (기본 180일, audit_created_after보다 앞서지 않는다)"""
    end = datetime.fromisoformat(started).replace(microsecond=0)
    days = spec.options.audit_lookback_days or GITHUB_AUDIT_DEFAULT_LOOKBACK_DAYS
    start = end - timedelta(days=days)
    if spec.options.audit_created_after:
        floor = datetime.fromisoformat(spec.options.audit_created_after)
        start = max(start, floor.replace(microsecond=0))
    return [start.isoformat(), end.isoformat()]


class _Run:
    """실행 하나의 작업·예산·감사 로그 상태 (checkpoint에서 복원한다)"""

    def __init__(self, spec, state, config_hash, now=None, check=None):
        self.spec = spec
        self.check = check
        self.now = now
        self.config_hash = config_hash
        self.scope = _root(spec)
        self.enterprise = self.scope.id if self.scope.kind == "enterprise" else ""
        self.tasks = dict(state.get("tasks") or {})
        self.emitted = int(state.get("emitted", 0))
        self.requests = int(state.get("requests", 0))
        self.audit_requests = int(state.get("audit_requests", 0))
        self.reasons = set(state.get("reasons") or [])
        self.status = state.get("status", "COMPLETE")
        moment = now() if callable(now) else datetime.now(UTC)
        self.started = state.get("started_at") or moment.astimezone(UTC).replace(
            microsecond=0).isoformat()
        self.window = state.get("window") or _window(spec, self.started)
        self.audit_state = deepcopy(state.get("audit_state") or {})
        self.generated_at = state.get("generated_at")
        self.refused = dict(state.get("refused") or {})
        self.authorized_orgs = {scope.id.casefold() for scope in spec.scopes if scope.kind == "organization"}
        if self.check is not None and self.enterprise:
            planned = {org.casefold() for org in self.check["orgs"]}
            self.authorized_orgs.update(org for org in state.get("verified_check_orgs", [])
                                        if isinstance(org, str) and org in planned)

    def checkpoint(self):
        """지금 실행 상태의 checkpoint JSON

        Returns:
            dict: 재개에 필요한 작업·예산·감사 위치·거절 범위·승인 조직을 담은 JSON 호환 checkpoint.
        """
        return checkpoint_json({
            "version": 1, "provider": "github", "config_hash": self.config_hash,
            "tasks": self.tasks, "emitted": self.emitted, "requests": self.requests,
            "reasons": sorted(self.reasons), "status": self.status, "started_at": self.started,
            "window": self.window, "generated_at": self.generated_at, "refused": self.refused,
            "verified_check_orgs": sorted(self.authorized_orgs) if self.check is not None else [],
            "audit_state": self.audit_state,
            "audit_requests": self.audit_requests,
        })

    def degrade(self, status, *reasons):
        """
        실행 상태를 낮추고 사유를 더함 (FAILED는 되돌리지 않는다)

        Args:
            status: 'PARTIAL' 또는 'FAILED'
            *reasons: 사유 코드
        """
        self.reasons.update(code.upper()[:96] for code in reasons if code)
        if status == "FAILED" or self.status == "FAILED":
            self.status = "FAILED"
        elif status == "PARTIAL":
            self.status = "PARTIAL"

    def add(self, children):
        """
        후속 작업을 더함 (이미 있는 작업은 건너뛰고, 작업 수 한도를 넘으면 PARTIAL)

        Args:
            children: 작업 목록
        """
        for child in children:
            item = _compact(child)
            item_id = _task_id(item)
            if item_id in self.tasks:
                continue
            if len(self.tasks) >= min(self.spec.max_pages, GITHUB_METADATA_MAX_TASKS):
                self.degrade("PARTIAL", "TASK_BUDGET_EXCEEDED")
                return
            item.update(id=item_id, status="pending", pages=0, count=0,
                        next_path=first_path(item["path"], paginated=item["paginated"],
                                             page_size=self.spec.options.page_size),
                        error=None, warnings=[])
            self.tasks[item_id] = item

    def out_of_time(self):
        """실행이 시작한 뒤의 벽시계 시간이 한도를 넘었는지 (rate limit 대기 포함)

        Returns:
            bool: 설정한 실행 시간 한도를 넘으면 True. 시간 한도가 없으면 False.
        """
        limit = self.spec.options.run_time_limit_minutes
        if limit is None:
            return False
        moment = self.now() if callable(self.now) else datetime.now(UTC)
        return moment - datetime.fromisoformat(self.started) >= timedelta(minutes=limit)

    def pending(self):
        """우선순위가 가장 높은(값이 작은) 대기 작업, 없으면 None

        Returns:
            dict | None: priority·id 순서가 가장 앞인 pending 작업. 대기 작업이 없으면 None.
        """
        rows = [item for item in self.tasks.values() if item["status"] == "pending"]
        return min(rows, key=lambda row: (row["priority"], row["id"])) if rows else None

    def charge(self, records):
        """기록 예산을 씀 (넘으면 BudgetError)

        Args:
            records: 새로 내보낼 관측 레코드 목록. 개수만큼 예산을 차감한다.
        """
        if self.emitted + len(records) > self.spec.max_records:
            raise BudgetError("RECORD_BUDGET_EXCEEDED")
        self.emitted += len(records)


def _seed(spec, run):
    """실행의 첫 작업들"""
    # 키 뒤의 App을 먼저 확인한다: GET /app을 설정한 ID와 대조
    app = {**task(run.enterprise, "", "app", "/app", auth="app", paginated=False, priority=0),
           "scope": "", "org": ""}
    if run.check is not None:
        seeds = [app]
        if run.enterprise:
            seeds.append({**task(run.enterprise, "", "organizations",
                                f"/enterprises/{run.enterprise}/apps/installable_organizations",
                                auth="enterprise", priority=1), "scope": "", "org": ""})
        # App의 전체 설치 목록, 또는 이름을 준 조직마다의 이 App 설치
        if run.check["listing"]:
            return seeds + [{**task(run.enterprise, "", "app_installations", "/app/installations", auth="app",
                                 priority=5), "scope": "", "org": ""}]
        return seeds + [task(run.enterprise, org, "installation_check", f"/orgs/{org}/installation", auth="app",
                             paginated=False, priority=10) for org in run.check["orgs"]]
    if spec.options.mode == "enterprise":
        enterprise = run.enterprise
        seeds = [app]
        site_admin = [kind for kind in SITE_ADMIN_SOURCES if kind in spec.options.sources]
        if spec.options.github_inventory and not site_admin:
            seeds.append({**task(enterprise, "", "inventory", f"/enterprises/{enterprise}/credentials/exports",
                                auth="enterprise", paginated=False, priority=10), "scope": "", "org": ""})
        # GitHub가 Server용 Export를 발표하지 않았으므로 Server 자신의 목록이 Export를 대신한다
        seeds.extend({**task(enterprise, "", kind, SITE_ADMIN_PATHS[kind], auth="site_admin", priority=15),
                      "scope": "", "org": ""} for kind in site_admin)
        if not spec.options.enterprise_only:
            seeds.append({**task(enterprise, "", "organizations",
                                 f"/enterprises/{enterprise}/apps/installable_organizations",
                                 auth="enterprise", priority=20), "scope": "", "org": ""})
        enterprise_audit = spec.options.include_audit_events and spec.options.audit_scope != "organization"
        if enterprise_audit:
            seeds.append({**task(enterprise, "", "audit",
                                 audit_path(enterprise, run.window, enterprise=True),
                                 auth="enterprise", priority=80), "scope": "", "org": ""})
        if enterprise_audit and spec.options.include_provider_hashes:
            # 토큰으로 한 Git clone·fetch·push에도 그 해시가 있다. 이 항목에서는 설치 키로 만든 토큰 활동 요약만
            # 무언가를 남긴다
            seeds.append({**task(enterprise, "", "git_audit",
                                 audit_path(enterprise, _git_window(run.window), enterprise=True, include="git"),
                                 auth="enterprise", priority=85), "scope": "", "org": ""})
        return seeds
    seeds = [app]
    for scope in spec.scopes:
        if spec.options.github_inventory:
            seeds.extend(seed_org_tasks("", scope.id, sources=tuple(spec.options.sources),
                                        include_actions=spec.options.include_actions,
                                        server=spec.edition == "enterprise_server"))
        if spec.options.include_audit_events:
            seeds.append(task("", scope.id, "org_audit", audit_path(scope.id, run.window), priority=80))
            if spec.options.include_provider_hashes:
                seeds.append(task("", scope.id, "org_git_audit",
                                  audit_path(scope.id, _git_window(run.window), include="git"), priority=85))
    return seeds


# -- 기록 투영 --




def _records(spec, run, current, output, value_context=None, org_id=None):
    """작업 결과(output)를 기록으로 투영(org_id = 그 작업의 조직 설치가 알린 조직의 숫자 ID — 조직 승인 행에 싣는다)"""
    scope = scope_for(spec, current)
    records = []
    operation = "github." + current["kind"]
    selected = set(spec.options.github_inventory_types)
    result_types = {
        "classic_pats": "classic_pat", "oauth_app_tokens": "oauth_app_token",
        "github_app_user_tokens": "github_app_user_token", "user_ssh_keys": "ssh_key",
        "member_ssh_keys": "member_ssh_key", "member_signing_keys": "member_signing_key",
        "fine_grained_pats": "fine_grained_pat", "deploy_keys": "deploy_key",
        "installations": "app_installation",
    }
    for entry in output.get("inventory_items", []):
        records.append(inventory_observation(spec, scope, entry, operation=operation,
                                             generated_at=output.get("generated_at"), value_context=value_context))
    for entry in output.get("admin_items", []):
        records.append(admin_observation(spec, scope, entry, operation=operation, resource_id=current["path"],
                                         value_context=value_context))
        login = entry["row"].get("login")
        if "relations" in spec.capabilities and isinstance(login, str) and login:
            records.append(relation(
                spec, scope, identity(spec, "principal", "principal:" + login),
                identity(spec, entry["kind"], entry["object_id"]), relation_kind="owns", match_basis="PROVIDER_ID",
                confidence="EXACT", operation=operation, resource_id=current["path"],
                facts={"login": login, "source": current["kind"]}))
    for entry in output.get("reports", []):
        for collector, result in entry["results"].items():
            for key, (kind, prefix) in RESULT_KINDS.items():
                if selected and result_types[key] not in selected:
                    continue
                for row in result.get(key, []) or []:
                    records.extend(_result_records(spec, run, scope, current, collector, kind,
                                                   prefix, row, operation, org_id=org_id))
            for repository in result.get("repositories", []) or []:
                records.extend(_repository_records(spec, scope, current, repository, operation))
            if result.get("organization_workflow_permissions") is not None:
                records.append(observation(
                    spec, scope, kind="policy",
                    object_id="policy:/orgs/" + (current["org"] or "") + "/actions/workflow",
                    operation=operation, resource_id=current["path"],
                    row=result["organization_workflow_permissions"], purpose="issuer_inventory"))
    for entry in output.get("contexts", []):
        records.extend(_context_records(spec, run, scope, current, entry, operation, value_context))
    records.extend(installation_records(spec, output.get("installations", []), operation=operation))
    return records


def _result_records(spec, run, scope, current, collector, kind, prefix, row, operation, org_id=None):
    """수집 결과 행 하나의 관측과 (relations 기능이면) 소유·접근 관계. 조직 승인 행에는 그 조직의 숫자 ID(organization_id — 그 조직 설치의
    계정 ID, 로그인은 바뀔 수 있다)를 싣는다"""
    org = current["org"]
    object_id = object_id_for(prefix, org, row)
    if kind == "credential" and prefix == "fgpat" and scope.kind == "organization":
        from cremore.engine.github.metadata.audit_bridge_engine import bridge_scope

        if bridge := bridge_scope(spec, scope):
            row = {**row, "audit_bridge_scope": bridge}
        if org_id:
            row = {**row, "organization_id": org_id}
    records = [observation(spec, scope, kind=kind, object_id=object_id, operation=operation,
                           resource_id=current["path"], row=row)]
    if "relations" not in spec.capabilities:
        return records
    owner = row.get("owner") or row.get("account")
    login = owner.get("login") if isinstance(owner, dict) else row.get("login")
    if isinstance(login, str) and login:
        records.append(relation(
            spec, scope, identity(spec, "principal", "principal:" + login),
            identity(spec, kind, object_id), relation_kind="owns", match_basis="PROVIDER_ID",
            confidence="EXACT", operation=operation, resource_id=current["path"],
            facts={"login": login, "source": collector}))
    repository = row.get("repository")
    if isinstance(repository, dict) and repository.get("full_name"):
        records.append(relation(
            spec, scope, identity(spec, kind, object_id),
            identity(spec, "resource", "repository:" + repository["full_name"]),
            relation_kind="can_access", match_basis="PROVIDER_EXPLICIT", confidence="IDENTIFIER",
            operation=operation, resource_id=current["path"],
            facts={"full_name": repository["full_name"]}))
    return records


def _repository_records(spec, scope, current, entry, operation):
    """저장소 결과의 정책·실행 관측"""
    records = []
    repository = entry.get("repository") if isinstance(entry, dict) else None
    if not isinstance(repository, dict) or not repository.get("full_name"):
        return records
    for field in ("workflow_permissions", "actions_permissions", "fork_pr_workflow_settings"):
        if entry.get(field) is not None:
            records.append(observation(
                spec, scope, kind="policy",
                object_id=f"policy:{repository['full_name']}:{field}", operation=operation,
                resource_id=current["path"], row={**entry[field], "full_name": repository["full_name"]}))
    for run_row in entry.get("workflow_runs", []) or []:
        row = {**run_row, "full_name": repository["full_name"]}
        records.append(observation(
            spec, scope, kind="context",
            object_id=(f"run:{repository['full_name']}:{run_row['id']}"
                       f":{run_row['run_attempt']}"),
            operation=operation, resource_id=current["path"], row=row, purpose="usage"))
    return records


def _context_records(spec, run, scope, current, entry, operation, value_context=None):
    """맥락 하나를 기록으로 (감사 로그면 이벤트와 토큰 활동 요약)"""
    mapped = CONTEXT_KINDS.get(entry["kind"])
    metadata = entry.get("metadata")
    if mapped is None and entry["kind"] not in ("audit_events", "enterprise_organizations", "app_identity"):
        return []
    kind, prefix = mapped or ("context", "context")
    if entry["kind"] == "audit_events":
        events = []
        for row in metadata or []:
            event = audit_event(spec, scope, row, operation=operation, org=entry.get("org", ""),
                                value_context=value_context if spec.options.include_provider_hashes else None)
            if event is not None:
                events.append(event)
        if spec.options.include_provider_hashes:
            events.extend(token_activity(spec, scope, metadata or [], value_context, operation=operation))
        return events
    if entry["kind"] == "app_identity":
        return [observation(spec, scope, kind="context", object_id=f"app:{metadata['id']}",
                            operation=operation, resource_id=current["path"], row=dict(metadata))]
    if entry["kind"] == "enterprise_organizations":
        return [observation(spec, scope, kind="context",
                            object_id="organizations:" + (current["enterprise"] or "enterprise"),
                            operation=operation, resource_id=current["path"],
                            row={"organization": [row["login"] for row in metadata or []]})]
    if not isinstance(metadata, dict):
        return []
    object_id = object_id_for(prefix, current["org"], metadata) if prefix in (
        "repository", "installation", "installationRepository", "patRequest") else (
        f"{prefix}:{current['org']}:{entry['external_id']}")
    return [observation(spec, scope, kind=kind, object_id=object_id[:2048], operation=operation,
                        resource_id=current["path"], row=metadata, purpose="issuer_inventory")]




def _validated(spec, records):
    """기록을 모두 확인 (하나라도 틀리면 ValueError GITHUB_NORMALIZATION_FAILED)"""
    for item in records:
        if not validate_record(spec, item):
            raise ValueError("GITHUB_NORMALIZATION_FAILED")
    return records


# -- 엔진 --


def _check_plan(plan):
    """다시 수집 계획은 plan_recollection이 만든 설치 확인뿐 (형식이 틀리면 ValueError)"""
    if plan is None:
        return None
    check = plan.get("installation_check") if isinstance(plan, dict) and set(plan) == {"installation_check"} else None
    if (not isinstance(check, dict) or set(check) != {"orgs", "listing"} or not isinstance(check["listing"], bool)
            or not isinstance(check["orgs"], list) or not all(isinstance(org, str) and SLUG.fullmatch(org)
                                                               for org in check["orgs"])
            or not check["listing"] and len(check["orgs"]) != 1):
        raise ValueError("GITHUB_INVALID_INSTALLATION_CHECK")
    return {"orgs": sorted(set(check["orgs"]), key=str.casefold), "listing": check["listing"]}


def plan_recollection(records, *, scope_id=None, operations=None, include_unverified=False):
    """
    수집 뒤에는 설치 확인만 돌 수 있음: 수집이 알던 조직 하나, 또는 전부

    다시 수집하는 것은 없다. 조직을 정하면 그 설치를 다시 찾고(GET /orgs/{org}/installation), 정하지 않으면 App의 설치
    목록을 읽어(GET /app/installations) 수집이 알던 조직과 맞춘다.

    Args:
        records: 기준 수집의 기록
        scope_id: 확인할 조직 (없으면 전부)
        operations: ['installation_check']만 받는다
        include_unverified: 받지 않는다 (True면 거절)

    Returns:
        dict: {"installation_check": {"orgs": [...], "listing": bool}}
    """
    from cremore.engine.github.metadata.snapshot_engine import organization_roster

    if operations != ["installation_check"] or include_unverified:
        raise CoverageError("GITHUB_ONLY_AN_INSTALLATION_CHECK_FOLLOWS_A_COLLECTION")
    roster = organization_roster(records)
    if roster["installation_check"]:
        # 확인 실행은 자기가 확인한 것만 안다. 기준은 수집이어야 한다
        raise CoverageError("GITHUB_INSTALLATION_CHECK_NEEDS_A_COLLECTION_BASE")
    known = {row["org"].casefold(): row["org"] for row in roster["items"]}
    if scope_id is None:
        return {"installation_check": {"orgs": sorted(known.values(), key=str.casefold), "listing": True}}
    if not isinstance(scope_id, str) or scope_id.casefold() not in known:
        raise CoverageError("GITHUB_ORGANIZATION_NOT_OBSERVED_BY_THE_COLLECTION")
    return {"installation_check": {"orgs": [known[scope_id.casefold()]], "listing": False}}


def collect_pages(spec, *, secrets, checkpoint, check, read_records=None, transport=None,
                  client=None, broker=None, now=None, value_context=None, recollection_plan=None, export_control=None,
                  audit_state=None):
    """
    GitHub 메타데이터 수집을 페이지마다 실행

    Args:
        spec: 수집 spec (dict면 검증해 만든다)
        secrets: 봉인 값을 여는 지연 mapping (app_id·private_key·installation_id·audit_token·admin_token)
        checkpoint: 지난 checkpoint
        check: 취소·승인 확인 함수
        read_records: 커밋된 기록을 다시 읽는 함수 (이어 받을 때 필수)
        transport: 메타데이터 HTTP transport
        client: HTTP 클라이언트 (client·transport가 모두 없으면 만들어 쓰고 닫는다)
        broker: 토큰 broker
        now: 현재 시각을 주는 함수
        value_context: SaaS·클라우드 해시를 지문화할 값 대조 맥락
        recollection_plan: plan_recollection이 만든 설치 확인 계획
        export_control: Enterprise export 예약 서비스
        audit_state: 지난 실행의 감사 로그 위치 (새 실행일 때 쓴다)

    Returns:
        Iterator[MetadataPage]: 기록·checkpoint 페이지와 마지막 상태 페이지
    """
    # 1. spec·checkpoint 확인과 실행 상태 복원
    if not isinstance(spec, MetadataConnectionSpec):
        spec = MetadataConnectionSpec.model_validate(spec)
    validate_spec(spec)
    if spec.options.mode == "personal":
        from cremore.engine.github.metadata.personal_scope_engine import (
            collect_pages as collect_personal,
        )
        yield from collect_personal(spec, secrets=secrets, checkpoint=checkpoint, check=check,
                                   client=client, transport=transport, value_context=value_context)
        return
    if spec.options.include_provider_hashes:
        from cremore.engine.github.metadata.digest_evidence_engine import context_key

        context_key(value_context)
    if not {"app_id", "private_key"} <= set(secrets):
        raise ValueError("GITHUB_APP_SECRET_ROLES_REQUIRED")
    state = deepcopy(checkpoint or {})
    installation_check = _check_plan(recollection_plan)
    config_hash = _config_hash(spec, installation_check)
    if state and (state.get("provider") != "github" or state.get("version") != 1
                  or state.get("config_hash") not in {config_hash, _legacy_config_hash(spec, installation_check)}
                  or not state.get("config_hash")):
        raise ValueError("GITHUB_CHECKPOINT_MISMATCH")
    if state and read_records is None:
        raise ValueError("GITHUB_RECORD_REPLAY_REQUIRED")
    run = _Run(spec, state, config_hash, now, installation_check)
    if not state and audit_state:
        run.audit_state = deepcopy(audit_state)
    if run.enterprise and any(t.get("kind") == "inventory"
            and t.get("path") == f"/enterprises/{run.enterprise}/credentials" for t in run.tasks.values()):
        # 은퇴한 목록의 페이지와 새 Export는 서로 다른 스냅샷이다. 커밋된 근거는 남기고, 옛 실행을 부분 수집으로
        # 닫은 뒤 다음 수동·예약 수집이 새 Export를 시작하게 한다. 이 복구 중에는 I/O도 할당량 예약도 하지 않는다.
        check()
        run.degrade("PARTIAL", "GITHUB_INVENTORY_API_CHANGED_RECOLLECT")
        yield MetadataPage(records=[], checkpoint=run.checkpoint(), status="PARTIAL", reasons=sorted(run.reasons))
        return
    if installation_check is not None:
        orgs = {org.casefold() for org in installation_check["orgs"]}
        if spec.options.mode == "organization" and not orgs <= run.authorized_orgs:
            raise ValueError("GITHUB_INSTALLATION_CHECK_OUT_OF_SCOPE")
    if read_records is not None and spec.options.mode == "enterprise" and installation_check is None:
        for row in read_records():
            if (row.get("record_type") == "entity_observation"
                    and row.get("scope") == run.scope.model_dump()
                    and row.get("provenance", {}).get("operation") == "github.organizations"
                    and row.get("identity", {}).get("object_id") == "organizations:" + run.enterprise):
                run.authorized_orgs.update(name.casefold() for name in record_values(row).get("organization", [])
                                           if isinstance(name, str) and SLUG.fullmatch(name))
    # 2. 처음이면 첫 작업을 심음
    if not run.tasks:
        run.add(_seed(spec, run))
        for current in run.tasks.values():
            if current["kind"] in ENTERPRISE_AUDIT_TASKS:
                window = _git_window(run.window) if current["kind"] == "git_audit" else run.window
                run.audit_state[current["kind"]] = audit_cursor.prepare(
                    current, run.audit_state.get(current["kind"]), window, spec.options.page_size)

    own_client = client is None and transport is None
    if transport is None:
        import httpx

        client = client or httpx.Client(timeout=spec.options.timeout_seconds,
                                        follow_redirects=False)
        transport = Transport(client, origin=spec.origin, options=spec.options,
                              max_requests=max(0, spec.max_requests - run.requests),
                              enterprise=run.enterprise, check=check,
                              site_admin=bool(set(spec.options.sources) & SITE_ADMIN_TASKS))
    if broker is None:
        broker = TokenBroker(transport, app_id=secrets["app_id"],
                             private_key=secrets["private_key"],
                             client_factory=lambda: client, enterprise=run.enterprise,
                             installation_id=secrets.get("installation_id"), now=now)
    broker.restore(run.refused)
    spent = run.requests
    # 3. 대기 작업을 우선순위 순서로 읽음
    try:
        if run.pending() is not None and run.requests >= spec.max_requests:
            raise BudgetError("REQUEST_BUDGET_EXCEEDED")
        try:
            yield from _drive(spec, run, transport, broker, value_context,
                              secrets.get("audit_token") if "audit_token" in spec.secret_refs else None,
                              export_control=export_control,
                              admin_token=secrets.get("admin_token") if "admin_token" in spec.secret_refs else None)
        finally:
            run.requests = spent + transport.requests
            run.refused = broker.refused()
    except BudgetError as exc:
        logger.debug("collect_pages: operation could not complete", exc_info=True, extra=STACK_ONLY)
        run.degrade("PARTIAL", exc.code)
        yield MetadataPage(checkpoint=run.checkpoint(), status=run.status,
                           reasons=sorted(run.reasons))
    finally:
        broker.close()
        if own_client and client is not None:
            client.close()


def _audit_bearer(token, configured=False):
    """Enterprise 감사 로그 전용 자격증명 (App 토큰은 거기 보내지 않는다)"""
    if not token:
        # 설정했지만 작업자가 풀지 못한 PAT는 실행이 아니라 이 읽기들만 실패시킨다
        raise SourceError("github_enterprise_audit_token_unavailable" if configured
                          else "github_enterprise_audit_token_required")
    if not AUDIT_TOKEN.fullmatch(token):
        raise SourceError("github_enterprise_audit_token_invalid")
    return token


def _site_admin_bearer(token, configured=False):
    """GHES 사이트 관리자의 classic PAT (/admin/tokens·/admin/keys에만 보낸다)"""
    if not token:
        raise SourceError("github_site_admin_token_unavailable" if configured else "github_site_admin_token_required")
    if not AUDIT_TOKEN.fullmatch(token):
        raise SourceError("github_site_admin_token_invalid")
    return token


def _drive(spec, run, transport, broker, value_context=None, audit_token=None, *, export_control=None,
           admin_token=None):
    """대기 작업을 우선순위대로 하나씩 읽어 페이지를 냄"""
    spent = run.requests
    while True:
        current = run.pending()
        if current is None:
            break
        if sum(item["pages"] for item in run.tasks.values()) >= spec.max_pages:
            raise BudgetError("PAGE_BUDGET_EXCEEDED")
        if current["kind"] in ENTERPRISE_AUDIT_TASKS | ORGANIZATION_AUDIT_TASKS and run.audit_requests >= GITHUB_AUDIT_PAGE_CAP:
            raise BudgetError("AUDIT_PAGE_BUDGET_EXCEEDED")
        if run.out_of_time():
            # 읽은 것은 남는다. 나머지는 비어 있음이 아니라 닿지 못함으로 보고한다
            raise BudgetError("TIME_BUDGET_EXCEEDED")
        # 기록 예산이 받아 준 페이지만 작업 진행을 내보낼 수 있다
        current = deepcopy(current)
        records, terminal = [], None
        try:
            # 3-1. 보내기 전에 저장된 작업 확인
            _validate_pending_task(spec, run, current)
            if current["kind"] == "inventory":
                from cremore.engine.github.metadata.export_run_engine import (
                    collect as collect_export,
                )
                waiting = yield from collect_export(spec, run, current, transport, broker,
                    value_context=value_context, spent=spent, report=_task_report, validate=_validated,
                    control=export_control)
                if waiting:
                    return
                continue
            payload, headers = _request_task(spec, run, current, transport, broker, audit_token, admin_token)
            app_id = str(broker.app()["id"]) if current["kind"] in APP_JWT_TASKS else None
            output = _process(spec, run, current, payload, headers, transport, app_id)
        except SourceError as error:
            # 3-3. rate limit·서버 바쁨은 WAITING으로 미룸
            logger.debug("_drive: operation could not complete", exc_info=True, extra=STACK_ONLY)
            if error.code in DEFERRED:
                run.requests = spent + transport.requests
                yield MetadataPage(
                    checkpoint=run.checkpoint(), status="WAITING", reasons=[error.code.upper()],
                    retry_after_seconds=max(1, min(GITHUB_METADATA_MAX_RETRY_SECONDS, math.ceil(error.retry_after or GITHUB_METADATA_RETRY_SECONDS))))
                return
            code = error.code
            if (current["kind"] in ENTERPRISE_AUDIT_TASKS and code in {"github_http_400", "github_http_422"}
                    and parse_qs(urlsplit(current["next_path"]).query).get("after")):
                # 거절된 이어 받기는 앞으로 건너뛸 수 없다. 다음 실행이 설정한 조회 기간을 다시 읽는다
                run.audit_state[current["kind"]] = {}
                run.degrade("PARTIAL", "GITHUB_AUDIT_CURSOR_RESET")
            if current["kind"] in ENTERPRISE_AUDIT_TASKS and code in {"github_http_401", "github_http_403"}:
                # 거절된 감사 로그 PAT는 자기 작업만 실패시킨다. App의 읽기와 그것을 대신하는 조직 감사 로그는 그대로 돈다
                code = "github_enterprise_audit_token_rejected"
            if current["kind"] in SITE_ADMIN_TASKS and code in {"github_http_401", "github_http_403"}:
                # 사이트 관리자가 아니거나 PAT가 거절됐다: 이 목록만 실패하고 실행의 나머지는 남는다
                code = "github_site_admin_token_rejected"
            if current["kind"] == "installation_check" and code in {"github_http_403", "github_http_404"}:
                # 거절된 조회는 설치를 가릴 수 있다. 설치되지 않음으로 읽지 않는다
                code = "organization_installation_" + code
            current.update(status="failed", error=code[:96])
            run.degrade("PARTIAL", code)
            terminal = code if code in STOP else None
            output = None
        except EndpointError as error:
            logger.debug("_drive: operation could not complete", exc_info=True, extra=STACK_ONLY)
            current.update(status="failed", error=str(error)[:96])
            run.degrade("PARTIAL", str(error))
            output = None
        except CoverageError:
            # 플랫폼의 확인(일시 정지·revision 변경)은 페이지 실패가 아니다
            raise
        except ValueError as error:
            logger.debug("_drive: operation could not complete", exc_info=True, extra=STACK_ONLY)
            code = str(error) if re.fullmatch(r"[a-z_]{1,96}", str(error)) else "invalid_page_data"
            current.update(status="failed", error=code)
            run.degrade("PARTIAL", code)
            output = None
        # 3-2. 페이지를 기록으로 투영하고 후속 작업을 더함
        if output is not None:
            cursor = None
            if current["kind"] in ENTERPRISE_AUDIT_TASKS:
                cursor = deepcopy(run.audit_state.get(current["kind"]) or {
                    "window": _git_window(run.window) if current["kind"] == "git_audit" else run.window,
                    "path": current["path"]})
                for entry in output.get("contexts", []):
                    if entry.get("kind") == "audit_events":
                        entry["metadata"] = audit_cursor.select(entry["metadata"], cursor)
            # 조직 토큰으로 읽은 작업이면 그 조직 설치가 알린 조직의 숫자 ID(token_for가 이미 찾아 둔 설치 — 새로 묻지 않는다)
            org_id = broker.account_id(current["auth"], current.get("org", "")) \
                if current.get("auth") == "org" and current.get("org") and hasattr(broker, "account_id") else None
            records = _validated(spec, _records(spec, run, current, output, value_context, org_id=org_id))
            if any(omission.reason == "INVALID_PROVIDER_DIGEST" for item in records for omission in item.omissions):
                output.setdefault("warnings", []).append("invalid_provider_digest")
            current["pages"] += 1
            current["count"] += len(records)
            if "received_count" in output:
                current["received_count"] = current.get("received_count", 0) + output["received_count"]
                current["expected_count"] = output["expected_count"]
            current["warnings"] = sorted(set(current.get("warnings", []) + output.get(
                "warnings", [])))
            following = output.get("next_path")
            current["next_path"] = following
            current["status"] = "pending" if following else "complete"
            if output.get("warnings"):
                codes = [warning if re.fullmatch(r"[a-z_]{1,96}", warning)
                         else "github_inventory_metadata_incomplete" for warning in output["warnings"]]
                run.degrade("PARTIAL", *codes)
        # 이 페이지를 위해 찾아본 설치는 읽기가 실패해도 페이지와 함께 남긴다
        records.extend(installation_records(spec, broker.discovered()))
        if current["status"] != "pending":
            records.append(_task_report(spec, run, current,
                                        generated_at=(output or {}).get("generated_at")))
        _validated(spec, records)
        run.charge(records)
        run.tasks[current["id"]] = current
        if output is not None and cursor is not None:
            audit_cursor.advance(cursor, current["next_path"])
            run.audit_state[current["kind"]] = cursor
        if output is not None:
            if current["kind"] == "organizations":
                for entry in output.get("contexts", []):
                    if entry.get("kind") == "enterprise_organizations":
                        names = {row["login"].casefold() for row in entry["metadata"]}
                        if run.check is not None:
                            names &= {org.casefold() for org in run.check["orgs"]}
                        run.authorized_orgs.update(names)
            run.add(output.get("tasks", []))
            run.generated_at = output.get("generated_at") or run.generated_at
        run.requests = spent + transport.requests
        run.refused = broker.refused()
        yield MetadataPage(records=records, checkpoint=run.checkpoint())
        if terminal:
            # 확인하지 못한 App이나 서명할 수 없는 키는 신원 확인 전처럼 실행을 실패시킨다. 다른 멈춤은 읽은 것을 남긴다
            run.degrade("FAILED" if current["kind"] == "app" or terminal in APP_CREDENTIAL else "PARTIAL",
                        "COLLECTION_STOPPED")
            break
    # 4. 실행의 최종 상태와 사유
    yield MetadataPage(checkpoint=run.checkpoint(), status=run.status,
                       reasons=sorted(run.reasons))


def _installations_listed(run, payload, app_id):
    """수집이 알던 조직에 있는 이 App의 설치와, 그 밖의 설치 수"""
    if not isinstance(payload, list) or not all(isinstance(row, dict) for row in payload):
        raise EndpointError("unexpected_installation_list_shape")
    found, warnings = [], set()
    for row in payload:
        try:
            info = installation_info(row)
        except ValueError:
            logger.debug("_installations_listed: operation could not complete", exc_info=True, extra=STACK_ONLY)
            warnings.add("invalid_installation_row")
            continue
        login = info["account_login"].casefold()
        if str(info["app_id"]) != app_id:
            warnings.add("app_installation_identity_mismatch")
        elif info["target_type"] == "Organization" and login in run.authorized_orgs:
            found.append(("org", info["account_login"], info))
        elif info["target_type"] == "Enterprise" and run.enterprise and login == run.enterprise.casefold():
            found.append(("enterprise", info["account_login"], info))
        # 다른 계정의 설치는 세기만 한다(받았지만 저장하지 않는다)
    return {"installations": found, "received_count": len(payload), "expected_count": None,
            "warnings": sorted(warnings), "generated_at": None}


def _process(spec, run, current, payload, headers, transport, app_id=None):
    """작업 종류에 맞게 페이지를 처리하고 다음 경로를 정함"""
    kind = current["kind"]
    if kind == "app":
        output = {"contexts": [{"kind": "app_identity", "metadata": payload}], "warnings": [],
                  "generated_at": None}
    elif kind == "app_installations":
        output = _installations_listed(run, payload, app_id)
    elif kind == "installation_check":
        info = installation_info(payload)
        if (info["target_type"] != "Organization" or info["account_login"].casefold() != current["org"].casefold()
                or str(info["app_id"]) != app_id):
            raise EndpointError("installation_not_this_apps")
        output = {"installations": [("org", current["org"], info)], "warnings": [], "generated_at": None}
    elif kind in ("inventory", "organizations", "audit", "git_audit", *ORGANIZATION_AUDIT_TASKS):
        output = handle_enterprise_page(
            current, payload, headers, enterprise=run.enterprise, window=run.window,
            sources=tuple(spec.options.sources), include_actions=spec.options.include_actions,
            server=spec.edition == "enterprise_server")
        if run.check is not None or not spec.options.github_inventory:
            output["tasks"] = []
    elif kind in SITE_ADMIN_TASKS:
        output = handle_site_admin_page(current, payload)
    else:
        options = {"include_actions": spec.options.include_actions,
                   "sources": spec.options.sources,
                   "run_window": _run_window(spec, run)}
        output = handle_page(current, payload, options=options)
        output.setdefault("warnings", [])
        output.setdefault("generated_at", None)
    output["next_path"] = (next_path(current["next_path"], headers.get("link"),
                                     api=transport.api) if current["paginated"] else None)
    if output["next_path"] and output["next_path"] == current["next_path"]:
        raise EndpointError("pagination_not_advancing")
    return output


def _validate_pending_task(spec, run, current):
    """저장된 작업을 App 토큰을 보내기 전에 확인 (경로·범위·인증·페이지 쿼리가 바뀌었으면 EndpointError)"""
    kind = current["kind"]
    if not spec.options.github_inventory and kind not in {
            "app", "audit", "git_audit", "organizations", *CHECK_TASKS, *ORGANIZATION_AUDIT_TASKS}:
        raise EndpointError("task_inventory_disabled")
    check_membership = run.check is not None and bool(run.enterprise) and kind == "organizations"
    if ((run.check is not None) != (kind in CHECK_TASKS - {"app"})
            and kind != "app" and not check_membership):
        raise EndpointError("task_not_part_of_this_run")
    if kind == "app":
        if current.get("org") or current.get("auth") != "app" or current["path"] != "/app" or current["paginated"]:
            raise EndpointError("task_app_endpoint_changed")
    elif kind in APP_JWT_TASKS:
        expected = "/app/installations" if kind == "app_installations" else f"/orgs/{current.get('org')}/installation"
        if (current.get("auth") != "app" or current["path"] != expected
                or (kind == "app_installations") == bool(current.get("org"))):
            raise EndpointError("task_installation_check_changed")
    elif kind in SITE_ADMIN_TASKS:
        if (not run.enterprise or current.get("org") or current.get("auth") != "site_admin"
                or current["path"] != SITE_ADMIN_PATHS[kind] or not current["paginated"]
                or kind not in spec.options.sources or spec.edition != "enterprise_server"):
            raise EndpointError("task_site_admin_endpoint_changed")
    elif kind in ORGANIZATION_AUDIT_TASKS:
        git = kind == "org_git_audit"
        expected = audit_path(current.get("org", ""), _git_window(run.window) if git else run.window,
                              include="git" if git else "web")
        if (spec.options.mode != "organization" or current.get("auth") != "org"
                or not spec.options.include_audit_events or git and not spec.options.include_provider_hashes
                or current["path"] != expected or not current["paginated"]):
            raise EndpointError("task_organization_audit_changed")
    elif kind not in {"inventory", "organizations", "audit", "git_audit"}:
        validate_task(current, {"include_actions": spec.options.include_actions,
                                "run_window": _run_window(spec, run)})
    else:
        expected = {"inventory": f"/enterprises/{run.enterprise}/credentials/exports",
                    "organizations": f"/enterprises/{run.enterprise}/apps/installable_organizations",
                    "audit": audit_path(run.enterprise, run.window, enterprise=True),
                    "git_audit": audit_path(run.enterprise, _git_window(run.window), enterprise=True, include="git")}
        if kind in ENTERPRISE_AUDIT_TASKS and kind in run.audit_state:
            expected[kind] = audit_path(run.enterprise, run.audit_state[kind]["window"],
                                       enterprise=True, include="git" if kind == "git_audit" else "web")
        if (not run.enterprise or current.get("org") or current.get("auth") != "enterprise"
                or current["path"] != expected[kind]
                or kind == "inventory" and not spec.options.github_inventory
                or kind == "organizations" and spec.options.enterprise_only and run.check is None
                or kind in ("audit", "git_audit") and spec.options.audit_scope == "organization"
                or kind == "audit" and not spec.options.include_audit_events
                or kind == "git_audit" and not (spec.options.include_audit_events and spec.options.include_provider_hashes)):
            raise EndpointError("task_enterprise_endpoint_changed")
    if current.get("org") and current["org"].casefold() not in run.authorized_orgs:
        raise EndpointError("task_organization_out_of_scope")
    if (kind == "app_installations" and run.check is not None
            and not {org.casefold() for org in run.check["orgs"]} <= run.authorized_orgs):
        raise EndpointError("task_organization_out_of_scope")
    if current.get("enterprise", "") != run.enterprise:
        raise EndpointError("task_enterprise_out_of_scope")
    expected = urlsplit(first_path(current["path"], paginated=current["paginated"], page_size=spec.options.page_size))
    candidate = urlsplit(current["next_path"])
    if candidate.scheme or candidate.netloc or candidate.fragment or candidate.path != expected.path:
        raise EndpointError("task_pagination_endpoint_changed")
    original = parse_qs(expected.query, keep_blank_values=True, max_num_fields=20)
    following = parse_qs(candidate.query, keep_blank_values=True, max_num_fields=20)
    cursors = {"page", "after", "before"}
    if (set(following) - set(original) - cursors
            or any(len(value) != 1 for value in following.values())
            or any(following.get(key) != value for key, value in original.items() if key not in cursors)):
        raise EndpointError("task_pagination_scope_changed")


def _task_report(spec, run, current, *, generated_at=None):
    """작업이 끝났을 때의 보고"""
    status = {"complete": "COMPLETE", "failed": "FAILED",
              "covered_by_enterprise": "NOT_REQUESTED"}[current["status"]]
    if status == "COMPLETE" and current.get("warnings"):
        status = "PARTIAL"
    result = report(
        spec, scope_for(spec, current), "github." + current["kind"],
        status=status, reasons=[current["error"].upper()] if current.get("error") else [],
        pages=current["pages"], received=current.get("received_count", current["count"]), saved=current["count"],
        # 설치 확인 실행의 보고는 모두 그렇다고 적는다. 조직 목록이 이를 기준으로 삼는다
        resource_id=current["path"], mode="installation_check" if run.check is not None else spec.options.mode,
        purpose="usage" if current["kind"] in ("audit", "org_audit", "git_audit", "org_git_audit") else "issuer_inventory",
        facts={"kind": current["kind"], "scope": current.get("org") or run.enterprise,
               "path": current["path"], "warnings": current.get("warnings") or None,
               "generated_at": generated_at or run.generated_at,
               "stage": current.get("export", {}).get("stage"),
               "row_index": current.get("export", {}).get("rows"),
               "window_start": (_git_window(run.window)[0] if current["kind"] == "git_audit"
                                else run.window[0] if current["kind"] in ("audit", "org_audit") else None),
               # 목록이 확인하던 조직. 이 조직들만 목록에 없다고 할 수 있다
               "organization": run.check["orgs"] if current["kind"] == "app_installations" else None,
               "selection": "one page is evidence, not a fully scanned organization"})
    result.expected_records = current.get("expected_count")
    return result


def native_snapshots(records):
    """
    커밋된 기록으로 다시 만든 조직·Enterprise native JSON 화면

    Args:
        records: 실행이 커밋한 기록

    Returns:
        dict: snapshot_engine.native_snapshots 결과
    """
    from cremore.engine.github.metadata.snapshot_engine import native_snapshots as build

    return build(records)


__all__ = ["collect_pages", "native_snapshots", "plan_recollection", "validate_machine_record",
           "validate_record", "validate_spec"]


def _request_task(spec, run, current, transport, broker, audit_token, admin_token):
    """작업 종류가 승인한 인증 재료로 페이지 하나만 요청한다."""
    if current["kind"] == "app":
        payload, headers = broker.app(), {}
    else:
        if current["kind"] in ENTERPRISE_AUDIT_TASKS:
            bearer = _audit_bearer(audit_token, "audit_token" in spec.secret_refs)
            run.audit_requests += 1
        elif current["kind"] in SITE_ADMIN_TASKS:
            bearer = _site_admin_bearer(admin_token, "admin_token" in spec.secret_refs)
        elif current["kind"] in APP_JWT_TASKS:
            bearer = broker.app_jwt()
        else:
            # enterprise 인증 작업은 페이지가 어느 조직에 관한 것이든 늘 엔터프라이즈 설치를 쓴다
            bearer = broker.token_for(
                current["auth"],
                run.enterprise if current["auth"] == "enterprise" else current.get("org", ""))
            if current["kind"] in ORGANIZATION_AUDIT_TASKS:
                run.audit_requests += 1
        payload, headers = transport.request("GET", current["next_path"], bearer)
    return payload, headers
