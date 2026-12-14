"""
엔터프라이즈의 다른 조직을 CreMore의 GitHub App 연결에 더하기

CreMore의 GitHub App을 쓰고 엔터프라이즈를 밝힌 활성 GitHub 연결은 같은 App이 설치된 엔터프라이즈의 다른 조직을 조직마다
연결할 수 있다. CreMore는 조직에 App을 설치하지 않는다(연결한 서비스에 쓰기 호출이 없다): 운영자가 GitHub 화면에서 조직에
App을 설치하고, App이 엔터프라이즈 소유이고 "Enterprise organization installations: read" 권한으로 엔터프라이즈 계정에
설치되어 있으면 조직 목록을 읽는다(cremore.engine.github.enterprise_install_engine).

관리자는 조직을 고르거나(request), 기다리는 조직을 취소한다(cancel). 그 뒤 1분마다 작업자 하나가
일을 한다(sweep):

1. GitHub가 필요 없는 일: 만료된 점유를 대기열로 되돌리고, 새로 확인된 루트를 맞추고, 꺼진 원본의 대기열을 멈춘다
2. GitHub의 일: 대기열의 조직 가운데 App이 설치된 조직을 원본 연결에 루트로 더한다(설치되지 않은 조직은
   GITHUB_ORGANIZATION_APP_NOT_INSTALLED로 끝난다. 원본의 App 자격증명 하나를 함께 쓰고 보통의 권한 확인을 요청한다)

이전 버전에서 자동 설치를 켠 연결은 작업자가 이를 끄고, 아직 시작하지 않은 자동 요청을 버린다. 조직의 연결은 스캔
범위가 승인될 때까지 저장소 콘텐츠를 스캔하지 않고, 인벤토리 용도는 원본처럼 수집한다. 상태는 설치 설정의
``github_enterprise:<원본 연결 ID>``에 둔다.
"""

from __future__ import annotations

import datetime as _dt
import logging
import re
import time
import uuid

from cremore.config import (
    GITHUB_COLLECTION_DEFAULT_MINUTES,
    GITHUB_COLLECTION_MAX_MINUTES,
    GITHUB_ENTERPRISE_AUTH_CACHE_SIZE,
    GITHUB_ENTERPRISE_QUERY_MAX_CHARACTERS,
    GITHUB_ENTERPRISE_SWEEP_SECONDS,
)
from cremore.config import GITHUB_ENTERPRISE_BUDGET_SECONDS as BUDGET_SECONDS
from cremore.config import GITHUB_ENTERPRISE_FAILED_KEPT as FAILED_KEPT
from cremore.config import GITHUB_ENTERPRISE_LEASE as LEASE
from cremore.config import GITHUB_ENTERPRISE_LISTING_TTL as LISTING
from cremore.config import GITHUB_ENTERPRISE_MAX_QUEUED as MAX_QUEUED
from cremore.config import GITHUB_ENTERPRISE_MIN_SOURCE_SECONDS as MIN_SOURCE_SECONDS
from cremore.config import GITHUB_ENTERPRISE_PAUSE as PAUSE
from cremore.config import GITHUB_ENTERPRISE_PER_TICK as PER_TICK
from cremore.config import GITHUB_ENTERPRISE_SOURCE_SECONDS as SOURCE_SECONDS
from cremore.engine.onboarding import child_record_engine as children
from cremore.engine.onboarding import connection_catalog_engine as catalog
from cremore.engine.onboarding import onboarding_model
from cremore.engine.onboarding import permission_requirement_engine as permissions
from cremore.engine.onboarding import target_engine as targets
from cremore.engine.onboarding.connection_record_engine import connection_record
from cremore.engine.onboarding.connection_store import (
    ProviderConnectionConflictError,
    ProviderConnectionStore,
    active_plans,
    atomic,
)
from cremore.engine.secretstore.sealing_key_engine import credential_sealing_keys
from cremore.service import onboarding_child_service as child_service
from cremore.service import onboarding_service as service
from cremore.utils.failure import FailureReason
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

PREFIX = "github_enterprise:"
ACTOR = "system:github-enterprise"
LOCK_KEY = "onboarding:github-enterprise:lock"  # 모든 상태 변경이 잠그는 행 하나 (늘 있다)
SWEEP_KEY = "onboarding:github-enterprise:sweep"  # 1분에 작업자 하나
_LOGIN = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?")
_CODE = re.compile(r"[A-Z][A-Z0-9_]{2,80}")
# 진행 중이거나 끝난 결과: 다시 요청해도 바뀌지 않는다 (CONNECTED는 다시 본다)
_SETTLED = ("INSTALLING", "CHECKING", "ACTIVE")
_authorization_cache: dict[tuple[str, str], tuple[bool, dict[str, int]]] = {}


class GitHubEnterpriseError(ValueError):
    """고정 사유 코드로 호출 실패를 전달하는 오류"""

    def __init__(self, code: str, reason: FailureReason = FailureReason.INVALID):
        super().__init__(code)
        self.code, self.reason = code, reason


def _now() -> _dt.datetime:
    return _dt.datetime.now(_dt.UTC)


def _code(exc) -> str:
    """형식이 맞는 오류 코드, 아니면 GITHUB_ENTERPRISE_FAILED"""
    code = getattr(exc, "code", None)
    return code if isinstance(code, str) and _CODE.fullmatch(code) else "GITHUB_ENTERPRISE_FAILED"


def _audit(repo, connection_id, actor, action, note=None) -> None:
    """원본 연결 하나의 사건을 감사 기록에 남긴다"""
    from cremore.engine.model.domain_model import FindingEvent

    repo.record_finding_event(FindingEvent(target_type="provider_connection", target_id=uuid.UUID(str(connection_id)),
                                           actor=actor, event_type=action, note=note))


def _audit_logins(repo, connection_id, actor, action, logins) -> None:
    """로그인 900자마다 감사 행 하나: 잘리는 로그인이 없다"""
    chunk: list[str] = []
    for login in logins:
        if chunk and len(",".join([*chunk, login])) > GITHUB_ENTERPRISE_QUERY_MAX_CHARACTERS:
            _audit(repo, connection_id, actor, action, ",".join(chunk))
            chunk = []
        chunk.append(login)
    if chunk:
        _audit(repo, connection_id, actor, action, ",".join(chunk))


def _record(repo, connection_id, *, active: bool = False, stopping: bool = False) -> dict:
    """
    자격증명을 열지 않고 확인한 원본 연결
    ``stopping``(취소)이면 멈췄든 아니든 GitHub App 연결이면 받는다.
    """
    from cremore.engine.secretstore.sealing_engine import is_sealed

    record = connection_record(repo, connection_id)
    from cremore.engine.secretstore.isolation_key_engine import binding_for_record

    if record["provider"] != "github" or record["auth_method"] != "github_app":
        raise GitHubEnterpriseError("GITHUB_APP_CONNECTION_REQUIRED")
    # 아래의 표시·옮기기용 대체 값은 자격증명이 실제 소유자에 들어갈 때 고정된 권한을 바꾸면 안 된다
    record = {**record, "_credential_binding": binding_for_record(record)}
    if stopping:
        return record
    if record["status"] == "DISABLED":
        raise GitHubEnterpriseError("GITHUB_APP_CONNECTION_REQUIRED")
    if record["target"].get("version") == 2:
        roots = targets.records_of(record)
        # 이 조직 이름은 표시·옮기기 링크의 대체 값일 뿐이다. 고른 루트는 모두 _connected가 여전히 보고,
        # 수집과 권한은 원래 v2 소유자를 유지한다
        organization = next((root["target"]["organization"] for root in roots
                             if root["target"].get("organization")), None)
        if organization:
            record = {**record, "target": {**record["target"], "organization": organization}}
    enterprise = record["target"].get("enterprise") or record["target"].get("auth", {}).get("github_enterprise")
    if enterprise:
        record = {**record, "target": {**record["target"], "enterprise": enterprise}}
    if not record["target"].get("enterprise"):
        raise GitHubEnterpriseError("GITHUB_ENTERPRISE_REQUIRED")
    if not is_sealed((record.get("secret_refs") or {}).get("credential")):
        # 이 작업자의 App 설치 경로는 봉인된 자격증명만 열 수 있다
        raise GitHubEnterpriseError("GITHUB_ENTERPRISE_SEALED_CREDENTIAL_REQUIRED")
    if active and (record["status"] != "ACTIVE" or not _plans(record)):
        # 새 조직 루트는 원본의 활성 계획을 다시 쓴다
        raise GitHubEnterpriseError("GITHUB_ENTERPRISE_SOURCE_NOT_ACTIVE", FailureReason.CONFLICT)
    return record


def _credential(settings, record) -> dict:
    """App 자격증명(App ID·키), 여기서만 연다"""
    from cremore.engine.secretstore.isolation_key_engine import binding_for_record
    from cremore.engine.secretstore.sealing_engine import SealedSecretError, unseal

    envelope = None
    try:
        envelope = unseal(credential_sealing_keys(settings), record["secret_refs"]["credential"],
                          binding=record.get("_credential_binding") or binding_for_record(record)
                          if settings.isolated_deployment else None)
        return {"app_id": envelope["GITHUB_APP_ID"], "private_key": envelope["GITHUB_APP_PRIVATE_KEY_BASE64"]}
    except (SealedSecretError, KeyError, TypeError):
        raise GitHubEnterpriseError("CREDENTIAL_UNAVAILABLE", FailureReason.CONFLICT) from None
    finally:
        if isinstance(envelope, dict):
            envelope.clear()


def _source(repo, settings, connection_id, *, active: bool) -> tuple[dict, dict]:
    """확인한 원본 연결과 연 App 자격증명"""
    record = _record(repo, connection_id, active=active)
    return record, _credential(settings, record)


def _connected(repo, record) -> dict[str, dict]:
    """원본과 같은 서버의 GitHub 연결, 조직(소문자)별"""
    host = record["target"].get("host") or ""
    out = {}
    for other in ProviderConnectionStore(repo).list():
        if other["provider"] != "github":
            continue
        for root in targets.records_of(other):
            target = root["target"]
            if (target.get("host") or "") == host and target.get("organization"):
                out.setdefault(target["organization"].lower(), other)
    return out


def _held_logins(connection) -> dict[str, dict]:
    """권한이 모자라 기능을 보류한 조직(소문자) -> {기능: 막은 답} (checks.held_targets를 조직 이름으로)"""
    held = (connection.get("checks") or {}).get("held_targets") or {}
    return {root["target"]["organization"].lower(): held[root["target_id"]] for root in targets.records_of(connection)
            if root.get("target_id") in held and root["target"].get("organization")} if held else {}


def _permission_state(connection, login: str) -> str:
    """조직 루트의 현재 계획에 필요한 권한 확인 결과."""
    if connection is None or connection["status"] != "ACTIVE":
        return "NOT_CHECKED"
    plans = active_plans(connection)
    if not plans:
        return "NOT_CHECKED"
    root = next((item for item in targets.records_of(connection)
                 if item["target"].get("organization", "").lower() == login.lower()), None)
    if root is None:
        return "NOT_CHECKED"
    missing = permissions.blockers(connection, plans)
    if any(item.get("detail") == "PERMISSION_CHECK_REQUIRED" for item in missing):
        return "PENDING"
    relevant = [item for item in missing if not item.get("target_id") or item["target_id"] == root.get("target_id")]
    return "BLOCKED" if relevant else "GRANTED"


def authorizations(repo, connection_id) -> dict:
    """
    가장 최근 Enterprise Export에서 관측한 Credential↔Org 승인 관계 수

    조직 전체 목록의 출처는 GitHub의 별도 API다. Export에 행이 없는 조직을 여기서
    발견했다고 주장하지 않으며, 완료되지 않은 Export로 0건을 단정하지 않는다.

    Args:
        repo: 저장소
        connection_id: 원본 GitHub 연결 ID

    Returns:
        dict: state(COMPLETE·INCOMPLETE·NOT_COLLECTED), run_id, finished_at, current_revision,
            organizations(완료된 실행일 때만 조직별 승인 수)
    """
    from cremore.engine.coverage.metadata_store import MetadataStore
    from cremore.engine.github.metadata.normalization_engine import record_values
    from cremore.service.metadata_coverage_service import github_collection_and_checks

    record = _record(repo, connection_id, stopping=True)
    enterprise = record["target"].get("enterprise") or record["target"].get("auth", {}).get("github_enterprise")
    if not enterprise:
        raise GitHubEnterpriseError("GITHUB_ENTERPRISE_REQUIRED")
    store = MetadataStore(repo)
    for link in ProviderConnectionStore(repo).children(record["id"]):
        if link["kind"] != "metadata" or link["purpose"] != "inventory":
            continue
        collection = store.require_connection(link["child_id"])
        spec = collection["spec"]
        if (spec.get("provider") != "github" or spec.get("options", {}).get("mode") != "enterprise"
                or not any(scope.get("kind") == "enterprise" and scope.get("id", "").lower() == enterprise.lower()
                           for scope in spec.get("scopes", []))
                or spec.get("options", {}).get("github_inventory") is False):
            continue
        run, _checks = github_collection_and_checks(store, collection["id"], finished_only=True, inventory_only=True)
        if not run:
            continue
        cache_key = (str(collection["id"]), str(run["id"]))
        cached = _authorization_cache.get(cache_key)
        if cached is None:
            counts: dict[str, int] = {}
            complete = False
            for item in store.iter_records(run["id"]):
                if item.get("provenance", {}).get("operation") != "github.inventory":
                    continue
                if item.get("record_type") == "operation_report":
                    complete = item.get("status") == "COMPLETE"
                elif (item.get("record_type") == "relation" and item.get("relation") == "can_access"
                      or item.get("record_type") == "entity_observation"
                      and item.get("identity", {}).get("kind") == "context"):
                    values = record_values(item)
                    if values.get("basis") == "PROVIDER_REPORTED_AUTHORIZATION" and values.get("organization"):
                        key = values["organization"].lower()
                        counts[key] = counts.get(key, 0) + 1
            if len(_authorization_cache) >= GITHUB_ENTERPRISE_AUTH_CACHE_SIZE:
                _authorization_cache.clear()
            _authorization_cache[cache_key] = (complete, counts)
        else:
            complete, counts = cached
        return {"state": "COMPLETE" if complete else "INCOMPLETE", "run_id": str(run["id"]),
                "finished_at": run["finished_at"], "current_revision": run["revision"] == collection["revision"]
                and collection["enabled"] and record["status"] != "DISABLED",
                "organizations": [{"organization": name, "authorization_count": count}
                                  for name, count in sorted(counts.items())] if complete else []}
    return {"state": "NOT_COLLECTED", "run_id": None, "finished_at": None,
            "current_revision": False, "organizations": []}


def _blank() -> dict:
    return {"requested": [], "results": {}, "auto": False, "baseline": None, "excluded": [],
            "listed": None, "paused_until": None, "paused_code": None, "display_names": {}}


def _state(repo, connection_id) -> dict:
    return {**_blank(), **((repo.get_setting(PREFIX + str(connection_id)) or {}).get("value") or {})}


def _change(repo, connection_id, actor, update) -> dict:
    """모든 변경이 잡는 잠금 행 하나 아래에서 원본의 상태를 읽고 바꾸고 쓴다"""
    from cremore.engine.store.settings_store import locked_settings

    if repo.get_setting(LOCK_KEY) is None:
        repo.claim_slot(LOCK_KEY, 0, ACTOR)  # 없을 때만 넣는다: 동시에 처음 쓰는 쪽들도 그 뒤 모두 이 행을 찾는다
    key = PREFIX + str(connection_id)
    with locked_settings(repo, setting_key=LOCK_KEY) as bound:
        current = {**_blank(), **((bound.get_setting(key) or {}).get("value") or {})}
        changed = update(current)
        if changed is not current:
            bound.put_setting(key, changed, actor)
    return changed


def _logins(organizations) -> list[str]:
    """요청한 조직 로그인 1~100개를 검사해 중복 없이 소문자로"""
    if (not isinstance(organizations, list) or not 1 <= len(organizations) <= 100
            or any(not isinstance(login, str) or not _LOGIN.fullmatch(login) for login in organizations)):
        raise GitHubEnterpriseError("GITHUB_ORGANIZATIONS_INVALID")
    return list(dict.fromkeys(login.lower() for login in organizations))


def _github(record, credential, http_client, deadline=None):
    """App, 그 App이 설치된 곳, 엔터프라이즈 설치의 토큰 (2단계인 엔터프라이즈 계정 설치 전에는 ``None``)"""
    from cremore.engine.github import enterprise_install_engine as enterprise_install

    host = record["target"].get("host")
    client = http_client()
    try:
        app = enterprise_install.app(client, host, credential["app_id"], credential["private_key"])
        where = enterprise_install.installations(client, host, credential["app_id"], credential["private_key"], deadline)
    finally:
        client.close()
    installation = where["enterprises"].get(record["target"]["enterprise"].lower())
    token = (enterprise_install.enterprise_token(http_client, host, credential["app_id"], installation,
                                                 credential["private_key"]) if installation else None)
    return app, where, token


def _listed(record, token, http_client, deadline=None) -> list[str]:
    """엔터프라이즈에서 App을 설치할 수 있는 조직 목록을 GitHub에 묻는다"""
    from cremore.engine.github import enterprise_install_engine as enterprise_install

    client = http_client()
    try:
        return enterprise_install.installable_organizations(client, record["target"].get("host"), token,
                                                            record["target"]["enterprise"], deadline)
    finally:
        client.close()


def _revoke(record, token, http_client) -> None:
    """다 쓴 엔터프라이즈 설치 토큰을 폐기한다 (토큰이 없으면 아무것도 하지 않는다)"""
    from cremore.engine.github import enterprise_install_engine as enterprise_install

    if token is None:
        return
    client = http_client()
    try:
        enterprise_install.revoke(client, record["target"].get("host"), token)
    finally:
        client.close()


def status(repo, settings, connection_id, http_client) -> dict:
    """
    엔터프라이즈 조직마다 GitHub와 CreMore에 있는 것과 GitHub에서 남은 할 일

    격리 배포에서는 API가 새로 고침만 요청하고 자격증명을 가진 작업자만 GitHub에 묻는다. 그동안은 같은 자격증명으로 얻은
    마지막 결과(refresh_pending과 함께)나 state REFRESHING을 돌려준다.

    Args:
        repo: 저장소
        settings: 설정
        connection_id: 원본 GitHub 연결 ID
        http_client: GitHub 호출에 쓸 HTTP 클라이언트 생성기

    Returns:
        dict: 엔터프라이즈·호스트·조직, 원본 상태, auto, state(READY·TRANSFER_REQUIRED·ENTERPRISE_INSTALL_REQUIRED 등),
            app, 조직마다 설치 여부·연결·요청·결과, 일시 정지
    """
    if not settings.isolated_deployment:
        return _read_status(repo, settings, connection_id, http_client)
    record = _record(repo, connection_id, active=False)
    state = _state(repo, record["id"])
    cached = state.get("status_snapshot") or {}
    current = onboarding_model.check_digest(connection_record(repo, connection_id))
    fresh = cached.get("credential") == current and cached.get("at", "") > (_now() - LISTING).isoformat()
    if not fresh:
        _change(repo, record["id"], "api", lambda s: {**s, "status_requested": True})
    if cached.get("credential") == current:
        return {**_display_names(cached["data"], state),
                "refresh_pending": not fresh or bool(state.get("status_requested"))}
    return {"enterprise": record["target"]["enterprise"], "host": record["target"].get("host"),
            "organization": record["target"].get("organization"), "source_status": record["status"],
            "auto": bool(state["auto"]), "state": "REFRESHING", "app": None, "organizations": [],
            "paused_until": state["paused_until"], "paused_code": state["paused_code"],
            "refresh_pending": True}


def refresh_status(repo, settings, connection_id, http_client) -> dict:
    """
    관리자의 명시적 재확인은 목록 TTL에 관계없이 GitHub 상태 조회를 요청한다

    Args:
        repo: 저장소
        settings: 설정
        connection_id: 원본 GitHub 연결 ID
        http_client: GitHub 호출에 쓸 HTTP 클라이언트 생성기

    Returns:
        dict: status와 같은 모양 (격리 배포에서는 작업자가 새로 읽을 때까지 refresh_pending)
    """
    record = _record(repo, connection_id)
    if not settings.isolated_deployment:
        return _read_status(repo, settings, connection_id, http_client)
    _change(repo, record["id"], "api", lambda state: {**state, "status_requested": True})
    return status(repo, settings, connection_id, http_client)


def _display_names(data: dict, state: dict) -> dict:
    """CreMore 표시 이름만 덧씌운다. GitHub login은 연결·수집의 불변 식별자로 둔다."""
    names = state.get("display_names") or {}
    return {**data, "organizations": [{**row, "display_name": names.get(row["organization"].lower()) or row["organization"]}
                                      for row in data.get("organizations", [])]}


def set_display_name(repo, settings, connection_id, organization: str, display_name: object, actor: str,
                     http_client) -> dict:
    """
    Enterprise 조직의 CreMore 표시 이름을 설정하거나 비운다 (GitHub 로그인은 바꾸지 않는다)

    Args:
        repo: 저장소
        settings: 설정
        connection_id: 원본 GitHub 연결 ID
        organization: 조직 로그인 (예: 'acme-dev')
        display_name: 새 표시 이름 (80자까지, 비었거나 로그인과 같으면 초기화)
        actor: 바꾼 관리자
        http_client: GitHub 호출에 쓸 HTTP 클라이언트 생성기 (조직이 엔터프라이즈에 있는지 확인)

    Returns:
        dict: {"organization": 로그인(소문자), "display_name": 지금 표시 이름}
    """
    record = _record(repo, connection_id, stopping=True)
    if not isinstance(organization, str) or not _LOGIN.fullmatch(organization):
        raise GitHubEnterpriseError("GITHUB_ORGANIZATION_INVALID")
    if not isinstance(display_name, str):
        raise GitHubEnterpriseError("GITHUB_ORGANIZATION_DISPLAY_NAME_INVALID")
    name = display_name.strip()
    if (len(name) > 80 or any(ord(char) < 32 or ord(char) == 127 for char in name)):
        raise GitHubEnterpriseError("GITHUB_ORGANIZATION_DISPLAY_NAME_INVALID")
    login = organization.lower()
    observed = status(repo, settings, connection_id, http_client)
    if (observed.get("state") != "READY"
            or login not in {row["organization"].lower() for row in observed.get("organizations", [])}):
        raise GitHubEnterpriseError("GITHUB_ORGANIZATION_NOT_IN_ENTERPRISE", FailureReason.CONFLICT)

    def update(state):
        """표시 이름 표에 이 조직의 이름을 넣거나, 로그인과 같으면 뺀다"""
        names = dict(state.get("display_names") or {})
        if name and name.casefold() != login.casefold():
            names[login] = name
        else:
            names.pop(login, None)
        return {**state, "display_names": names}

    state = _change(repo, record["id"], actor, update)
    _audit(repo, record["id"], actor, "GITHUB_ENTERPRISE_ORG_DISPLAY_NAME_CHANGED", login)
    return {"organization": login, "display_name": state["display_names"].get(login, organization)}


def _read_status(repo, settings, connection_id, http_client, deadline=None) -> dict:
    """엔터프라이즈 조직마다 GitHub와 CreMore에 있는 것과 GitHub에서 남은 할 일 (GitHub에 직접 묻는다)"""
    from cremore.engine.github.app_auth_engine import GitHubAuthError

    record, credential = _source(repo, settings, connection_id, active=False)
    enterprise, host = record["target"]["enterprise"], record["target"].get("host")
    state = _state(repo, record["id"])  # 기록 자신의 ID: URL에서 어떻게 쓰든 같은 원본이다
    out = {"enterprise": enterprise, "host": host or None, "organization": record["target"].get("organization"),
           "source_status": record["status"], "auto": bool(state["auto"]), "state": "READY", "app": None, "organizations": [],
           "paused_until": state["paused_until"], "paused_code": state["paused_code"],
           "verification": {"app_auth": False, "enterprise_owner": False,
                            "enterprise_installation": False, "organization_roster": False}}
    token = None
    try:
        app, where, token = _github(record, credential, http_client, deadline)
        out["app"] = {"slug": app["slug"], "owner": app["owner"], "owner_type": app["owner_type"]}
        out["verification"]["app_auth"] = True
        out["verification"]["enterprise_owner"] = ((app.get("owner_type") or "").casefold() == "enterprise"
                                                 and (app.get("owner") or "").casefold() == enterprise.casefold())
        out["verification"]["enterprise_installation"] = token is not None
        if not out["verification"]["enterprise_owner"]:
            out["state"] = "TRANSFER_REQUIRED"  # 1단계: App이 아직 조직 소유다
        elif token is None:
            out["state"] = "ENTERPRISE_INSTALL_REQUIRED"  # 2단계: 엔터프라이즈 계정에 설치되지 않았다
        else:
            connected = _connected(repo, record)
            results, requested = state["results"], set(state["requested"])
            for login in _listed(record, token, http_client, deadline):
                connection = connected.get(login.lower())
                out["organizations"].append({
                    "organization": login, "installed": login.lower() in where["organizations"],
                    "connection": {"id": str(connection["id"]), "status": connection["status"],
                                   "name": connection["name"]} if connection else None,
                    "permissions": _permission_state(connection, login),
                    # 이 조직에서 보류한 핵심 기능과 그 까닭(나머지 기능은 수집한다)
                    "held": _held_logins(connection).get(login.lower(), {}) if connection else {},
                    "requested": login.lower() in requested, "result": results.get(login.lower())})
            out["verification"]["organization_roster"] = True
    except GitHubAuthError as exc:
        logger.debug("_read_status: handled with a fallback", exc_info=True, extra=STACK_ONLY)
        out["state"] = exc.code if exc.code == "GITHUB_ENTERPRISE_PERMISSION_REQUIRED" else "GITHUB_UNAVAILABLE"
        out["reason"] = exc.code
    finally:
        credential.clear()
        _revoke(record, token, http_client)
    out["checked_at"] = _now().isoformat()
    return _display_names(out, state)



def _collection_options(record, wanted: list[str], collection) -> dict[str, dict]:
    """Org별 발급 목록 설정을 검증한다. 기존 API 호출의 생략은 이전 동작과 호환한다."""
    if collection is None:
        return {}
    if (not isinstance(collection, dict) or any(not isinstance(login, str) or not _LOGIN.fullmatch(login)
                                                for login in collection)):
        raise GitHubEnterpriseError("GITHUB_ORGANIZATION_COLLECTION_INVALID")
    size = len(collection)
    collection = {login.lower(): choice for login, choice in collection.items()}
    if len(collection) != size or set(collection) != set(wanted):
        raise GitHubEnterpriseError("GITHUB_ORGANIZATION_COLLECTION_INVALID")
    if "inventory" not in _plans(record):
        raise GitHubEnterpriseError("GITHUB_ENTERPRISE_INVENTORY_PLAN_REQUIRED", FailureReason.CONFLICT)
    module = catalog.module("github")
    basis = targets.records_of(record)[0]["target"]
    selected = {}
    for login in wanted:
        choice = collection[login]
        if not isinstance(choice, dict) or set(choice) != {"inventory_types", "schedule_minutes"}:
            raise GitHubEnterpriseError("GITHUB_ORGANIZATION_COLLECTION_INVALID")
        types = choice["inventory_types"]
        minutes = choice["schedule_minutes"]
        organization = module.target("github", record["edition"], {**basis, "organization": login})
        allowed = set(module.inventory_types_for_target(organization, record["edition"]))
        if (not isinstance(types, list) or not types
                or any(not isinstance(kind, str) or kind not in allowed for kind in types)
                or len(types) != len(set(types))
                or isinstance(minutes, bool) or not isinstance(minutes, int) or not 0 <= minutes <= GITHUB_COLLECTION_MAX_MINUTES):
            raise GitHubEnterpriseError("GITHUB_ORGANIZATION_COLLECTION_INVALID")
        selected[login] = {"inventory_types": types, "schedule_minutes": minutes}
    return selected


def request(repo, settings, connection_id, organizations, actor, collection=None) -> dict:
    """
    작업자가 설치하고 연결할 조직을 대기열에 넣는다 (요청 하나에 100개까지)

    진행 중이거나 끝난 조직은 그대로 둔다. 이름으로 요청한 조직은 자동 설치 제외 목록에서 뺀다.

    Args:
        repo: 저장소
        settings: 설정
        connection_id: 원본 GitHub 연결 ID (활성이어야 한다)
        organizations: 조직 로그인 목록 (예: ['acme-dev', 'acme-ops'])
        actor: 요청한 관리자
        collection: 조직별 발급 목록 설정 {로그인: {"inventory_types": [...], "schedule_minutes": 분}}
            (없으면 원본의 계획을 이어받는다)

    Returns:
        dict: {"requested": 새로 넣은 조직, "unchanged": 그대로 둔 조직}
    """
    record = _record(repo, connection_id, active=True)
    wanted = _logins(organizations)
    choices = _collection_options(record, wanted, collection)
    queued: list[str] = []
    # 권한이 모자라 기능을 보류한 조직은 연결이 끝났어도 다시 요청할 수 있다(보류한 기능만 다시 확인한다)
    held = _held_logins(record)

    def update(state):
        """아직 끝나지 않은 조직을 요청 목록에 더하고 자동 설치 제외 목록에서 뺀다 (대기열이 가득 차면 거절)"""
        queued[:] = [login for login in wanted if (state["results"].get(login) or {}).get("state") not in _SETTLED
                     or (login in held and (state["results"].get(login) or {}).get("state") == "ACTIVE")]
        requested = list(dict.fromkeys([*state["requested"], *queued]))
        if len(requested) > MAX_QUEUED:
            raise GitHubEnterpriseError("GITHUB_ENTERPRISE_QUEUE_FULL", FailureReason.CONFLICT)
        results = {**state["results"], **{login: {"state": "REQUESTED", "by": actor, "at": _now().isoformat(),
                                           **({"collection": choices[login]} if login in choices else {})} for login in queued}}
        # 이름으로 요청했다: 더는 자동 설치에서 빼지 않는다
        return {**state, "requested": requested, "results": results, "excluded": [x for x in state["excluded"] if x not in queued]}

    _change(repo, record["id"], actor, update)
    if queued:
        _audit_logins(repo, record["id"], actor, "GITHUB_ENTERPRISE_INSTALL_REQUESTED", queued)
    return {"requested": queued, "unchanged": [login for login in wanted if login not in queued]}


def connect_installed(repo, settings, connection_id, organizations, actor, http_client) -> dict:
    """
    이미 App이 설치된 조직을 인증 전용 연결에 추가한다 (수집 작업은 만들지 않는다)

    Args:
        repo: 저장소
        settings: 설정
        connection_id: 인증 전용 GitHub 연결 ID
        organizations: 조직 로그인 목록 (예: ['acme-dev'])
        actor: 추가한 관리자
        http_client: GitHub 호출에 쓸 HTTP 클라이언트 생성기

    Returns:
        dict: {"connected": 새로 더한 조직, "unchanged": 이미 연결된 조직}
    """
    record = connection_record(repo, connection_id)
    _record(repo, connection_id)
    if record["status"] != "CHECKED" or not record["checks"].get("authentication_only") or record["purposes"] or _plans(record):
        raise GitHubEnterpriseError("GITHUB_ENTERPRISE_AUTH_ONLY_REQUIRED", FailureReason.CONFLICT)
    wanted = _logins(organizations)
    # 격리 배포에서는 worker가 만든 최신 GitHub 확인 결과를 사용한다. API에서 키를 열지 않는다.
    observed = status(repo, settings, connection_id, http_client)
    verified = observed.get("verification") or {}
    if (observed.get("state") != "READY" or observed.get("refresh_pending")
            or not all(verified.get(key) for key in
                       ("app_auth", "enterprise_owner", "enterprise_installation", "organization_roster"))):
        raise GitHubEnterpriseError("GITHUB_ENTERPRISE_VERIFICATION_REQUIRED", FailureReason.CONFLICT)
    listed = {row["organization"].lower(): row for row in observed["organizations"]}
    for login in wanted:
        if login not in listed:
            raise GitHubEnterpriseError("GITHUB_ORGANIZATION_NOT_IN_ENTERPRISE", FailureReason.CONFLICT)
        if not listed[login]["installed"]:
            raise GitHubEnterpriseError("GITHUB_ORGANIZATION_APP_NOT_INSTALLED", FailureReason.CONFLICT)
        other = listed[login]["connection"]
        if other and other["id"] != str(record["id"]):
            raise GitHubEnterpriseError("GITHUB_ORGANIZATION_ALREADY_CONNECTED", FailureReason.CONFLICT)

    target = record["target"]
    module = catalog.module("github")
    if target.get("version") == 2:
        roots = list(target["roots"])
        context = {key: value for key, value in target.items() if key not in ("version", "roots")}
    else:
        original = module.target("github", record["edition"], target)
        roots = [{"id": targets.target_id(original), "target": original}]
        context = {key: value for key, value in target.items() if key != "organization"}
    existing = {root["target"].get("organization", "").lower() for root in roots}
    added = [login for login in wanted if login not in existing]
    if len(roots) + len(added) > 100:
        raise GitHubEnterpriseError("GITHUB_ENTERPRISE_ROOT_LIMIT", FailureReason.CONFLICT)
    if not added:
        return {"connected": [], "unchanged": wanted}
    enterprise_root = any(not root["target"].get("organization") for root in roots)
    context["auth"] = {**context.get("auth", {}), "github_organization_binding": True,
                       **({"github_enterprise_root": True} if enterprise_root else {})}
    basis = targets.records_of(record)[0]["target"]
    for login in added:
        organization = module.target("github", record["edition"], {**basis, "organization": login})
        roots.append({"id": targets.target_id(organization), "target": organization})
    with atomic(repo) as bound:
        ProviderConnectionStore(bound).update(record["id"], record["revision"], actor,
                                              target={**context, "version": 2, "roots": roots})
        _audit_logins(bound, record["id"], actor, "GITHUB_ENTERPRISE_ORG_CONNECTED", added)
    return {"connected": added, "unchanged": [login for login in wanted if login in existing]}


def cancel(repo, settings, connection_id, organizations, actor) -> dict:
    """
    기다리는 조직을 대기열에서 빼고, 그 뒤로 자동 설치도 그 조직을 넣지 않는다

    멈췄든 아니든 GitHub App 연결이면 된다.

    Args:
        repo: 저장소
        settings: 설정
        connection_id: 원본 GitHub 연결 ID
        organizations: 조직 로그인 목록
        actor: 취소한 관리자

    Returns:
        dict: {"cancelled": 대기열에서 뺀 조직}
    """
    record = _record(repo, connection_id, stopping=True)
    wanted = _logins(organizations)
    cancelled: list[str] = []

    def update(state):
        """대기 중인 조직을 요청 목록과 결과에서 빼고 자동 설치 제외 목록에 넣는다 (제외 목록이 가득 차면 거절)"""
        cancelled[:] = [login for login in wanted if login in state["requested"]
                        and (state["results"].get(login) or {}).get("state") == "REQUESTED"]
        excluded = list(dict.fromkeys([*state["excluded"], *wanted]))
        if len(excluded) > MAX_QUEUED:
            raise GitHubEnterpriseError("GITHUB_ENTERPRISE_EXCLUDED_FULL", FailureReason.CONFLICT)
        return {**state, "requested": [x for x in state["requested"] if x not in cancelled],
                "results": {key: value for key, value in state["results"].items() if key not in cancelled}, "excluded": excluded}

    _change(repo, record["id"], actor, update)
    _audit_logins(repo, record["id"], actor, "GITHUB_ENTERPRISE_INSTALL_CANCELLED", wanted)
    return {"cancelled": cancelled}


def _auto_off(state) -> dict:
    """이전 버전의 자동 설치를 끄고 완료되지 않은 자동 요청을 버린다."""
    mine = {login for login, result in state["results"].items()
            if result.get("by") == ACTOR and result.get("state") in ("REQUESTED", "INSTALLING")}
    return {**state, "auto": False, "baseline": None, "requested": [x for x in state["requested"] if x not in mine],
            "results": {key: value for key, value in state["results"].items() if key not in mine}}


def _add_root(repo, connection_id, login, by, now, collection=None) -> dict:
    """
    같은 소유자로 확인 대기 루트를 저장한다. 확인을 통과하기 전에는 수집이 없다
    대기 결과는 루트·확인 요청과 함께 커밋한다. 결과를 쓰기 전에 죽은 작업자가 어떤 확인도 정리하지 못할 루트를 남기면 안 된다.
    """
    record = connection_record(repo, connection_id)
    if record["status"] != "ACTIVE" or not _plans(record):
        raise GitHubEnterpriseError("GITHUB_ENTERPRISE_SOURCE_NOT_ACTIVE", FailureReason.CONFLICT)
    target = record["target"]
    connected = next((root for root in targets.records_of(record)
                      if root["target"].get("organization", "").lower() == login), None)
    if connected is not None:
        return _retry_held(repo, record, connected, login, by, now)
    module = catalog.module("github")
    if target.get("version") == 2:
        roots = list(target["roots"])
        context = {key: value for key, value in target.items() if key not in ("version", "roots")}
    else:
        original = module.target("github", record["edition"], target)
        roots = [{"id": targets.target_id(original), "target": original}]
        context = {key: value for key, value in target.items() if key != "organization"}
    if len(roots) >= 100:
        raise GitHubEnterpriseError("GITHUB_ENTERPRISE_ROOT_LIMIT", FailureReason.CONFLICT)
    enterprise_root = any(not root["target"].get("organization") for root in roots)
    context["auth"] = {**context.get("auth", {}), "github_organization_binding": True,
                       **({"github_enterprise_root": True} if enterprise_root else {})}
    organization = module.target("github", record["edition"], {
        **targets.records_of(record)[0]["target"], "organization": login})
    plans = dict(record["plans"])
    inventory = plans.get("inventory")
    if collection and inventory:
        # 기존 대상의 계획을 보존하면서, 새 Org는 선택한 유형·주기로만 시작한다.
        existing = targets.records_of(record, "inventory")
        def key(target):
            return ("organization:" + target["organization"].lower() if target.get("organization")
                    else "enterprise:" + target["enterprise"].lower())
        type_map = dict(inventory.get("inventory_types_by_target") or {})
        schedule_map = dict(inventory.get("inventory_schedule_by_target") or {})
        for item in existing:
            target = item["target"]
            target_key = key(target)
            supported = module.inventory_types_for_target(target, record["edition"])
            type_map.setdefault(target_key, [kind for kind in inventory["inventory_types"] if kind in supported]
                                or supported)
            schedule_map.setdefault(target_key, inventory.get("schedule_minutes", GITHUB_COLLECTION_DEFAULT_MINUTES))
        type_map["organization:" + login.lower()] = collection["inventory_types"]
        schedule_map["organization:" + login.lower()] = collection["schedule_minutes"]
        plans["inventory"] = {**inventory,
            "inventory_types": list(dict.fromkeys(kind for types in type_map.values() for kind in types)),
            "inventory_types_by_target": type_map, "inventory_schedule_by_target": schedule_map}
    elif inventory and "inventory_types_by_target" in inventory:
        supported = module.inventory_types_for_target(organization, record["edition"])
        inherited = [kind for kind in inventory["inventory_types"] if kind in supported]
        chosen = inherited or supported
        plans["inventory"] = {**inventory,
            "inventory_types": list(dict.fromkeys([*inventory["inventory_types"], *chosen])),
            "inventory_types_by_target": {**inventory["inventory_types_by_target"],
                                          "organization:" + login.lower(): chosen}}
        inventory = plans["inventory"]
    if not collection and inventory and "inventory_schedule_by_target" in inventory:
        plans["inventory"] = {**inventory,
            "inventory_schedule_by_target": {**inventory["inventory_schedule_by_target"],
                                             "organization:" + login.lower(): inventory.get("schedule_minutes", GITHUB_COLLECTION_DEFAULT_MINUTES)}}
    purposes = (["inventory"] if collection else
                [p for p in record["purposes"] if p in ("exposure", "inventory")])
    # 연결에서 선택한 기능만 새 조직에서도 확인한다.
    purposes = list(dict.fromkeys([*purposes, *(p for p in _core_features(record) if p in record["purposes"])]))
    added = [p for p in purposes if p not in record["purposes"]]
    all_purposes = [*record["purposes"], *added]
    if added:
        roots = [root if "purposes" in root else {**root, "purposes": list(record["purposes"])} for root in roots]
    root = {"id": targets.target_id(organization), "target": organization}
    if purposes != all_purposes:
        root["purposes"] = purposes
    candidate = {**record, "purposes": all_purposes, "target": {**context, "version": 2, "roots": [*roots, root]}}
    for purpose in added:
        plans[purpose] = targets.normalize_plan(candidate, purpose, {})
    result = {"state": "CHECKING", "connection_id": str(record["id"]), "target_id": root["id"], "by": by, "at": now.isoformat()}
    with atomic(repo) as bound:
        saved = ProviderConnectionStore(bound).update(record["id"], record["revision"], ACTOR,
            target=candidate["target"], purposes=all_purposes,
            plans=plans,
            checks={**record["checks"], "stale": True})
        service.request_check(bound, record["id"], ACTOR, {"plans": active_plans(saved)})
        _change(bound, record["id"], ACTOR, lambda s: {**s, "requested": [x for x in s["requested"] if x != login],
                                                       "results": {**s["results"], login: result}})
        _audit(bound, record["id"], ACTOR, "GITHUB_ENTERPRISE_ORG_CONNECTED", f"{login} requested by {by}")
    return result


def _core_features(record) -> list[str]:
    """
    조직 대상에 함께 준비할 핵심 기능: 이 인증이 맡는 계정 기능 가운데 관리자가 꺼 두지 않은 것

    평문 노출 검사는 검사 위치 연결에서 범위를 골라 켠다(여기서 더하지 않는다).
    """
    disabled = set(record.get("disabled_purposes") or [])
    return [p for p in permissions.core_purposes(record) if p not in disabled]


def _retry_held(repo, record, root, login, by, now) -> dict:
    """
    이미 연결한 조직을 다시 요청했을 때: 권한이 모자라 보류한 핵심 기능이 있으면 그 기능만 다시 확인 대기로 둔다

    돌고 있는 기능과 그 수집은 그대로다(previous). 보류한 것이 없으면 CONNECTED다.
    """
    held = (record["checks"].get("held_targets") or {}).get(root.get("target_id")) or {}
    back = [p for p in _core_features(record) if p in held and p not in root["purposes"]]
    if not back:
        return {"state": "CONNECTED", "connection_id": str(record["id"])}
    added = [p for p in back if p not in record["purposes"]]
    all_purposes = [*record["purposes"], *added]
    roots = [{**item, "purposes": list(record["purposes"])} if added and "purposes" not in item else item
             for item in record["target"]["roots"]]
    roots = [{**item, "purposes": [*root["purposes"], *back]} if item["id"] == root["target_id"] else item for item in roots]
    candidate = {**record, "purposes": all_purposes, "target": {**record["target"], "roots": roots}}
    plans = dict(record["plans"])
    for purpose in added:
        plans[purpose] = targets.normalize_plan(candidate, purpose, {})
    result = {"state": "CHECKING", "connection_id": str(record["id"]), "target_id": root["target_id"], "by": by,
              "at": now.isoformat(), "previous": list(root["purposes"])}
    with atomic(repo) as bound:
        saved = ProviderConnectionStore(bound).update(record["id"], record["revision"], ACTOR,
            target=candidate["target"], purposes=all_purposes, plans=plans,
            checks={**record["checks"], "stale": True, "held_targets": {
                key: value for key, value in (record["checks"].get("held_targets") or {}).items()
                if key != root["target_id"]}})
        service.request_check(bound, record["id"], ACTOR, {"plans": active_plans(saved)})
        _change(bound, record["id"], ACTOR, lambda s: {**s, "requested": [x for x in s["requested"] if x != login],
                                                       "results": {**s["results"], login: result}})
        _audit(bound, record["id"], ACTOR, "GITHUB_ENTERPRISE_ORG_CONNECTED", f"{login} held features rechecked for {by}")
    return result


def _plans(record) -> dict:
    """원본의 활성 계획 중 조직 루트가 쓰는 용도(exposure·inventory)만"""
    return {p: plan for p, plan in active_plans(record).items() if p in ("exposure", "inventory")}


def _activate_roots(repo, settings, record, state) -> dict:
    """
    권한 확인이 끝난 대기 루트를 활성으로 올리거나 검토 필요(NEEDS_REVIEW)로 돌린다
    확인이 아직 필요하면 확인만 다시 요청한다.

    기능마다 따로 본다: 권한이 모자란 기능만 그 조직에서 보류하고(대상의 기능 목록에서 빼고 까닭을
    checks.held_targets에 남긴다) 확인된 기능은 켠다. 확인된 기능이 하나도 없는 루트(설치·기본 인증부터 안 됨)만 원본의
    대상에서 뺀다. 다시 요청한 루트(previous)가 돌리던 기능은 여기서 빼지 않는다.
    """
    pending = {login: result for login, result in state["results"].items() if result.get("state") == "CHECKING"}
    if not pending:
        return state
    plans = active_plans(record)
    failures = permissions.blockers(record, plans)
    if any(item.get("detail") == "PERMISSION_CHECK_REQUIRED" for item in failures):
        service.request_check(repo, record["id"], ACTOR, {"plans": plans})
        return state
    roots = record["target"].get("roots", [])
    ids = {root["id"] for root in roots}
    waiting = {result.get("target_id"): result for result in pending.values()}
    rejected, narrowed, holds, moved = set(), {}, {}, {}
    for login, result in pending.items():
        root_id = result.get("target_id")
        if root_id not in ids:
            moved[login] = {**result, "state": "NEEDS_REVIEW", "code": "TARGET_NOT_SELECTED"}
            continue
        blocked = [item for item in failures if item.get("target_id") == root_id]
        root = next(item for item in roots if item["id"] == root_id)
        serving = [p for p in root.get("purposes", record["purposes"]) if p in plans]
        running = result.get("previous") or []
        # 기능마다 처음 막은 답 하나(표시용: 권한 이름·상태·고정 코드뿐이다)
        held = {item["purpose"]: {key: item[key] for key in ("permission", "status", "detail") if item.get(key)}
                for item in reversed(blocked) if item.get("purpose") and item["purpose"] not in running}
        kept = [p for p in serving if p not in held]
        if blocked and not kept:
            rejected.add(root_id)
            moved[login] = {**result, "state": "NEEDS_REVIEW", "code": "PERMISSIONS_NOT_GRANTED"}
            continue
        if held:
            narrowed[root_id] = [p for p in root.get("purposes", record["purposes"]) if p not in held]
            holds[root_id] = held
        moved[login] = {key: value for key, value in {**result, "state": "ACTIVE"}.items() if key != "previous"}
    # 다시 요청한 루트는 돌리던 기능의 수집을 이미 갖고 있다: 앞쪽 설명에 그 기능만 가진 채로 넣는다
    before = {**record, "target": {**record["target"], "roots": [
        {**r, "purposes": waiting[r["id"]]["previous"]} if r["id"] in waiting else r
        for r in roots if r["id"] not in waiting or waiting[r["id"]].get("previous")]}}
    kept_roots = [{**r, "purposes": narrowed[r["id"]]} if r["id"] in narrowed else r for r in roots if r["id"] not in rejected]
    # 이번에 다룬 루트만 맡던 기능이 어느 대상에도 남지 않으면 연결에서도 뺀다(대상 없는 계획은 확인을 막는다)
    touched = {p for r in roots if r["id"] in waiting for p in r.get("purposes", record["purposes"])}
    orphans = {p for p in touched if p in plans and not any(p in r.get("purposes", record["purposes"]) for r in kept_roots)}
    after_purposes = [p for p in record["purposes"] if p not in orphans]
    after = {**record, "purposes": after_purposes, "target": {**record["target"], "roots": kept_roots}}
    after_plans = {p: plan for p, plan in plans.items() if p not in orphans}
    inventory = after_plans.get("inventory")
    if rejected and inventory and (
            "inventory_types_by_target" in inventory or "inventory_schedule_by_target" in inventory):
        kept = {("organization:" + r["target"]["organization"].lower() if r["target"].get("organization")
                 else "enterprise:" + r["target"]["enterprise"].lower()) for r in after["target"]["roots"]}
        adjusted = dict(inventory)
        if "inventory_types_by_target" in inventory:
            selected = {key: types for key, types in inventory["inventory_types_by_target"].items() if key in kept}
            adjusted.update(inventory_types_by_target=selected,
                            inventory_types=list(dict.fromkeys(kind for types in selected.values() for kind in types)))
        if "inventory_schedule_by_target" in inventory:
            adjusted["inventory_schedule_by_target"] = {
                key: minutes for key, minutes in inventory["inventory_schedule_by_target"].items() if key in kept}
        after_plans["inventory"] = adjusted
    # 남은 대상 어디에도 적용되지 않는 계획 항목은 뺀다(조직 대상이 모두 빠지면 조직에만 있는 항목이 엔터프라이즈 대상의
    # 계획에 남지 않게). 값은 바꾸지 않는다: 켜지 않은 선택 읽기가 여기서 켜지지 않는다
    after_plans = {p: targets.fitted_plan(after, p, plan) for p, plan in after_plans.items()}
    after = {**after, "plans": after_plans}
    module = catalog.module("github")
    changed = bool(rejected or narrowed)
    held_targets = {key: value for key, value in {**(record["checks"].get("held_targets") or {}), **holds}.items()
                    if any(r["id"] == key for r in kept_roots)}
    with atomic(repo) as bound:
        saved = ProviderConnectionStore(bound).update(record["id"], record["revision"], ACTOR,
            target=after["target"], purposes=after_purposes,
            # 관리자가 꺼 둔 기능의 계획은 그대로 둔다
            plans={**{p: plan for p, plan in record["plans"].items() if p not in plans}, **after_plans},
            checks={**record["checks"], "held_targets": held_targets, **({"stale": True} if changed else {})})
        child_service.reconcile_targets(bound, settings, saved, children.described_children(module, before, plans),
                                   children.described_children(module, after, after_plans), ACTOR)
        _audit(bound, record["id"], ACTOR, "PROVIDER_CONNECTION_TARGETS_CHANGED")
        for login, result in moved.items():
            if result["state"] == "ACTIVE":
                _audit(bound, record["id"], ACTOR, "GITHUB_ENTERPRISE_ORG_ACTIVATED",
                       login + (" held:" + ",".join(sorted(holds[result["target_id"]])) if result.get("target_id") in holds else ""))
        if changed:
            # 대상이 바뀌어 지난 확인은 낡았다: 남은 대상·기능으로 다시 확인해 연동 현황이 확인 중에 머물지 않게 한다
            service.request_check(bound, record["id"], ACTOR, {"plans": active_plans(saved)})
        return _change(bound, record["id"], ACTOR, lambda s: {**s, "results": {**s["results"], **moved}})


def _settle(repo, settings, connection_id, now) -> None:
    """GitHub가 필요 없는 원본의 일: 느린 GitHub에 붙잡히지 않는다"""
    try:
        record = _record(repo, connection_id, stopping=True)
    except (GitHubEnterpriseError, onboarding_model.OnboardingError):
        logger.debug("_settle: handled with a fallback", exc_info=True, extra=STACK_ONLY)
        return  # 없어졌다: 그 조직들은 그대로 둔다
    state = _state(repo, record["id"])
    # 이전 버전의 자동 설치 상태를 끄고 아직 시작하지 않은 자동 요청을 취소한다.
    if state["auto"] or any(result.get("by") == ACTOR and result.get("state") in ("REQUESTED", "INSTALLING")
                            for result in state["results"].values()):
        state = _change(repo, record["id"], ACTOR, _auto_off)
        _audit(repo, record["id"], ACTOR, "GITHUB_ENTERPRISE_AUTO_INSTALL_OFF")
    # 멈춘 작업자가 남긴 점유는 대기열로 되돌린다 (바꿀 때도 같은 점유일 때만)
    stale = {login: result.get("claim") for login, result in state["results"].items()
             if result.get("state") == "INSTALLING" and result.get("at", "") < (now - LEASE).isoformat()}
    if stale:
        def requeue(s):
            back = [login for login, claim in stale.items() if (s["results"].get(login) or {}).get("claim") == claim
                    and s["results"][login].get("state") == "INSTALLING"]
            return {**s, "requested": list(dict.fromkeys([*s["requested"], *back])),
                    "results": {**s["results"], **{login: {**s["results"][login], "state": "REQUESTED"} for login in back}}} if back else s
        state = _change(repo, record["id"], ACTOR, requeue)
    if record["status"] == "DISABLED" or not _plans(record):
        # 멈춘 원본은 아무것도 설치하지 않는다. 멈춘 것을 처음 본 회차에 대기열과 자동 설치도 함께 멈추고,
        # 원본을 다시 켜도 멈춘 채로 둔다
        if state["auto"] or any(result.get("state") == "REQUESTED" for result in state["results"].values()):
            dropped: list[str] = []

            def stop(s):
                dropped[:] = [login for login, result in s["results"].items() if result.get("state") == "REQUESTED"]
                s = _auto_off(s)
                return {**s, "requested": [x for x in s["requested"] if x not in dropped],
                        "results": {key: value for key, value in s["results"].items() if key not in dropped}}

            state = _change(repo, record["id"], ACTOR, stop)
            if dropped:
                _audit_logins(repo, record["id"], ACTOR, "GITHUB_ENTERPRISE_STOPPED_WITH_SOURCE", dropped)
            else:
                _audit(repo, record["id"], ACTOR, "GITHUB_ENTERPRISE_STOPPED_WITH_SOURCE")
    elif record["status"] == "ACTIVE":
        state = _activate_roots(repo, settings, record, state)
    # 실패한 조직은 한 달, 최신 천 개까지 둔다. 잠금 아래에서 다시 고르므로 그사이 관리자가 다시 요청한 조직은 남는다.
    def prune(s):
        old = _old_failures(s, now)
        if not old:
            return s
        return {**s, "results": {key: value for key, value in s["results"].items() if key not in old}}

    if _old_failures(state, now):
        _change(repo, record["id"], ACTOR, prune)


def _old_failures(state, now) -> set[str]:
    """지울 실패 기록: FAILED_KEPT보다 오래됐거나 최신 MAX_QUEUED개 밖의 조직"""
    cutoff = (now - FAILED_KEPT).isoformat()
    failed = sorted((result.get("at", ""), login) for login, result in state["results"].items() if result.get("state") == "FAILED")
    return {login for at, login in failed if at < cutoff} | {login for _at, login in failed[:max(0, len(failed) - MAX_QUEUED)]}


def _claim(repo, connection_id, login, now) -> tuple[str, str, dict | None] | None:
    """대기열의 조직 하나와 선택한 수집 설정을 작업자가 가져간다."""
    token = uuid.uuid4().hex
    taken = {}

    def update(state):
        result = state["results"].get(login) or {}
        if login not in state["requested"] or result.get("state") != "REQUESTED":
            return state
        taken["by"] = result.get("by") or ACTOR
        taken["collection"] = result.get("collection")
        return {**state, "requested": [x for x in state["requested"] if x != login],
                "results": {**state["results"], login: {**result, "state": "INSTALLING", "claim": token, "at": now.isoformat()}}}

    _change(repo, connection_id, ACTOR, update)
    return (taken["by"], token, taken["collection"]) if taken else None


def _renew(repo, connection_id, login, claim, now) -> bool:
    """아직 이 작업자의 점유인지 확인하고, 그렇다면 무엇이든 만들기 전에 리스를 한 번 더 늘린다"""
    kept = {}

    def update(state):
        result = state["results"].get(login) or {}
        if result.get("claim") != claim or result.get("state") != "INSTALLING":
            return state
        kept["yes"] = True
        return {**state, "results": {**state["results"], login: {**result, "at": now.isoformat()}}}

    _change(repo, connection_id, ACTOR, update)
    return bool(kept)


def _listing(repo, record, token, http_client, state, now, deadline) -> list[str]:
    """엔터프라이즈에서 설치할 수 있는 조직(소문자), GitHub에는 10분에 한 번까지만 묻는다"""
    cached = state.get("listed") or {}
    if cached.get("at", "") > (now - LISTING).isoformat():
        return cached["logins"]
    logins = [login.lower() for login in _listed(record, token, http_client, deadline)]
    _change(repo, record["id"], ACTOR, lambda s: {**s, "listed": {"at": now.isoformat(), "logins": logins}})
    return logins


def _connect_one(repo, record, login, claim, where, listed, by, now, collection=None):
    """
    App이 설치된 조직 하나를 원본에 루트로 더한다(설치는 하지 않는다 — 운영자가 GitHub 화면에서)
    결과 상태(CONNECTED·CHECKING·FAILED·REQUESTED), 점유를 잃었으면 None
    """
    connected = _connected(repo, record).get(login)
    if connected is not None and (str(connected["id"]) != str(record["id"]) or login not in _held_logins(connected)):
        return {"state": "CONNECTED", "connection_id": str(connected["id"])}
    if login not in listed:
        # App이 이미 설치된 곳이라도 엔터프라이즈가 설치할 수 있다고 나열한 조직만
        return {"state": "FAILED", "code": "GITHUB_ORGANIZATION_NOT_IN_ENTERPRISE"}
    if where["organizations"].get(login) is None:
        return {"state": "FAILED", "code": "GITHUB_ORGANIZATION_APP_NOT_INSTALLED"}
    if not _renew(repo, record["id"], login, claim, now):
        return None  # 다른 작업자가 만료된 점유를 넘겨받았다
    try:
        result = _add_root(repo, record["id"], login, by, now, collection)
    except ProviderConnectionConflictError:
        logger.debug("_connect_one: handled with a fallback", exc_info=True, extra=STACK_ONLY)
        return {"state": "REQUESTED"}
    except (onboarding_model.OnboardingError, GitHubEnterpriseError) as exc:
        logger.debug("_connect_one: handled with a fallback", exc_info=True, extra=STACK_ONLY)
        if exc.code == "PROVIDER_CONNECTION_CHANGED":
            return {"state": "REQUESTED"}
        return {"state": "FAILED", "code": exc.code}
    if result["state"] == "CONNECTED":
        _audit(repo, record["id"], ACTOR, "GITHUB_ENTERPRISE_ORG_CONNECTED", f"{login} requested by {by}")
    return result


def _sweep_source(repo, settings, connection_id, http_client, now, deadline, full: bool) -> int:
    """
    활성 원본 하나의 GitHub 일
    ``full``이면 원본 몫의 예산을 다 받았으므로, 예산이 떨어진 것은 다른 원본이 시간을 쓴 탓이 아니라 GitHub가 너무 느린 것이다.
    """
    from cremore.engine.github.app_auth_engine import GitHubAuthError

    try:
        record, credential = _source(repo, settings, connection_id, active=True)
    except (GitHubEnterpriseError, onboarding_model.OnboardingError):
        logger.debug("_sweep_source: handled with a fallback", exc_info=True, extra=STACK_ONLY)
        return 0
    state = _state(repo, record["id"])
    if state["paused_until"] and state["paused_until"] > now.isoformat():
        credential.clear()
        return 0
    handled, token = 0, None
    try:
        if not state["requested"]:
            return 0
        app, where, token = _github(record, credential, http_client, deadline)
        if token is None or (app.get("owner_type") or "").casefold() != "enterprise":
            return 0
        refreshed = (state.get("listed") or {}).get("at", "") <= (now - LISTING).isoformat()  # 이번에 GitHub에서 읽는다
        listed = _listing(repo, record, token, http_client, state, now, deadline)
        batch = list(state["requested"])[:PER_TICK]
        if not refreshed and any(login not in listed or where["organizations"].get(login) for login in batch):
            # 다시 쓴 목록은 이 조직들에 대해 낡았을 수 있다(새 조직, 또는 App이 설치된 채 엔터프라이즈를 떠나 설치
            # 호출이 GitHub에 묻지 않는 조직). 무엇이든 점유하기 전에 다시 읽는다
            listed = _listing(repo, record, token, http_client, {**state, "listed": None}, now, deadline)
        for number, login in enumerate(batch):
            if number and time.monotonic() > deadline:
                break  # 목록 값은 이미 치렀다: 적어도 하나는 진행한다
            claimed = _claim(repo, record["id"], login, now)
            if claimed is None:
                continue  # 다른 작업자가 가졌거나 취소됐다
            by, claim, collection = claimed
            done = _connect_one(repo, record, login, claim, where, listed, by, now, collection)
            if done is None:
                continue
            if done["state"] == "FAILED":
                _audit(repo, record["id"], ACTOR, "GITHUB_ENTERPRISE_ORG_INSTALL_FAILED", f"{login} {done['code']}")
            done = {**done, "by": by, "at": now.isoformat(),
                    **({"collection": collection} if collection and done["state"] == "REQUESTED" else {})}

            def finish(s, login=login, done=done, claim=claim):
                out = dict(s)
                mine = s["results"].get(login) or {}
                # 아직 이 작업자의 점유이고, 리스가 끝나 대기열로 되돌아가지 않았을 때만
                if mine.get("claim") == claim and mine.get("state") == "INSTALLING":
                    out["results"] = {**s["results"], login: done}
                    if done["state"] == "REQUESTED":
                        out["requested"] = list(dict.fromkeys([*s["requested"], login]))
                return out

            state = _change(repo, record["id"], ACTOR, finish)
            handled += 1
    except GitHubAuthError as exc:
        code = _code(exc)
        if code == "GITHUB_TOO_SLOW" and not full:
            return handled  # 회차 늦게 시작했다: 다른 분에 먼저 간다
        logger.warning("GitHub enterprise installation of %s paused: %s", connection_id, code, exc_info=True, extra=STACK_ONLY)
        _change(repo, record["id"], ACTOR, lambda s: {**s, "paused_until": (now + PAUSE).isoformat(), "paused_code": code})
        return handled
    finally:
        credential.clear()
        _revoke(record, token, http_client)
    if state["paused_until"]:
        _change(repo, record["id"], ACTOR, lambda s: {**s, "paused_until": None, "paused_code": None})
    return handled


def sweep(repo, settings, http_client, *, now=None, budget=BUDGET_SECONDS) -> int:
    """
    유지 보수 회차 한 번 (작업자 하나가 한다)

    먼저 모든 원본의 GitHub가 필요 없는 일(_settle)을 하고, 그다음 GitHub의 일을 매분 다른 원본부터 원본마다 예산의 몫
    안에서 한다. 원본 하나의 실패가 다른 원본을 멈추지 않는다. 격리 배포에서는 이 작업자가 열 수 있는 봉인 그룹의 원본만
    맡고, 그룹마다 1분에 작업자 하나가 맡는다.

    Args:
        repo: 저장소
        settings: 설정
        http_client: GitHub 호출에 쓸 HTTP 클라이언트 생성기
        now: 지금 시각 (없으면 현재 UTC)
        budget: 이 회차에 GitHub 일에 쓸 초

    Returns:
        int: 이번에 처리한 조직 수 (다른 작업자가 이 분을 맡았으면 0)
    """
    now = now or _now()
    if not settings.isolated_deployment and not repo.claim_slot(SWEEP_KEY, int(now.timestamp()) // GITHUB_ENTERPRISE_SWEEP_SECONDS, ACTOR):
        return 0
    sources = [entry["key"][len(PREFIX):] for entry in repo.list_settings(PREFIX)]
    if settings.isolated_deployment:
        from cremore.engine.secretstore.isolation_key_engine import binding_for_record

        ring, groups, assigned = credential_sealing_keys(settings), {}, []
        for connection_id in sources:
            try:
                binding = binding_for_record(_record(repo, connection_id, stopping=True))
            except (GitHubEnterpriseError, onboarding_model.OnboardingError) as error:
                logger.debug("sweep: %s ignored", type(error).__name__, exc_info=True, extra=STACK_ONLY)
                continue
            if binding["purpose"] != "collector" or not ring.can_open(binding):
                continue
            group = ring.group_id(binding)
            if group not in groups:
                groups[group] = repo.claim_slot(SWEEP_KEY + ":" + group, int(now.timestamp()) // GITHUB_ENTERPRISE_SWEEP_SECONDS, ACTOR)
            if groups[group]:
                assigned.append(connection_id)
        sources = assigned
    # 1. 모든 원본의 GitHub가 필요 없는 일
    for connection_id in sources:
        try:
            _settle(repo, settings, connection_id, now)
        except Exception as exc:  # 원본 하나가 다른 원본을 멈추지 않는다
            logger.warning("GitHub enterprise upkeep of %s failed: %s", connection_id, type(exc).__name__, exc_info=True, extra=STACK_ONLY)
    # 2. GitHub의 일: 매분 다른 원본부터, 원본마다 예산의 몫 안에서
    deadline = time.monotonic() + budget
    start = (int(now.timestamp()) // GITHUB_ENTERPRISE_SWEEP_SECONDS) % max(len(sources), 1)
    handled = 0
    for connection_id in sources[start:] + sources[:start]:
        left = deadline - time.monotonic()
        if left < MIN_SOURCE_SECONDS:
            break
        try:
            if settings.isolated_deployment and _state(repo, connection_id).get("status_requested"):
                digest = onboarding_model.check_digest(connection_record(repo, connection_id))
                snapshot = _read_status(repo, settings, connection_id, http_client,
                                        time.monotonic() + min(left, SOURCE_SECONDS))
                # 소유자가 바뀌었으면 예전 자격증명·대상의 새로 고침을 물려받지 않는다
                if onboarding_model.check_digest(connection_record(repo, connection_id)) == digest:
                    _change(repo, connection_id, ACTOR, lambda s, digest=digest, snapshot=snapshot: {**s, "status_requested": False,
                        "status_snapshot": {"credential": digest, "at": now.isoformat(), "data": snapshot}})
            left = deadline - time.monotonic()
            if left < MIN_SOURCE_SECONDS:
                break
            handled += _sweep_source(repo, settings, connection_id, http_client, now,
                                     time.monotonic() + min(left, SOURCE_SECONDS), left >= SOURCE_SECONDS)
        except Exception as exc:  # 원본 하나가 다른 원본을 멈추지 않는다
            logger.warning("GitHub enterprise installation of %s failed: %s", connection_id, type(exc).__name__, exc_info=True, extra=STACK_ONLY)
    return handled
