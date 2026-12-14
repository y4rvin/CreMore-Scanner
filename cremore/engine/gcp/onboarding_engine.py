"""
연결 마법사의 Google Cloud(cremore.engine.onboarding): 프로젝트 하나의 서비스 계정·키 목록을 읽기만 하는 연결

1. 인증: 수집 전용 서비스 계정의 JSON 키 하나(역할 IAM 서비스 계정 뷰어 `roles/iam.serviceAccountViewer` — 계정·키 목록과 키의
   공개 인증서 읽기). 키 문서의 토큰 주소는 따르지 않고 Google 토큰 주소 하나에만 보낸다
2. 권한 확인: 그 프로젝트의 서비스 계정 목록과, 사용자 관리 키가 있는 계정을 찾을 때까지(첫 쪽 CHECK_ACCOUNTS개) 계정마다 키
   목록, 찾은 키 하나의 공개 인증서를 읽어 본다. 확인한 범위만 확인했다고 한다. 목록을 끝까지 읽었고 0개면
   (계정·사용자 관리 키가 없는 프로젝트) 기능은 빈 목록으로 돌고, 부를 대상이 없던 뒤 권한은 확인하지 못한 것으로 남긴다 — 권한이
   있다고 하지 않는다. 공개 인증서만 거절되면 키 정보는 읽고 공개키 지문만 빠진다(일부 충족)
3. 하위 수집: 발급 목록(gcp, key_inventory_sync) 하나. 키는 연결의 봉인 저장소에만 둔다
한계: 조직·폴더 아래 프로젝트를 스스로 찾지 않는다(프로젝트마다 연결 하나). 키 폐기·교체는 하지 않는다
"""

from __future__ import annotations

import json

from cremore.engine.gcp import api_key_restriction_engine as restriction
from cremore.engine.gcp import asset_inventory_engine as assets
from cremore.engine.gcp import key_inventory_sync as inventory
from cremore.engine.gcp.feature_contract_model import (
    CONTRACTS,  # noqa: F401 -- 연결 설정 카탈로그가 읽는다
)
from cremore.engine.gcp.service_account_engine import PROJECT, GcpError, TokenSource
from cremore.engine.gcp.service_account_engine import credential as parse_credential
from cremore.engine.gcp.x509_federation_engine import from_settings
from cremore.engine.onboarding.permission_probe_checker import item, json_body, probe

SCHEDULE_MINUTES = 60
# 조직 수집이 읽는 서비스 계정 수(수집 설정 max_targets가 받는 최대)
ORGANIZATION_MAX_TARGETS = 500
PERMISSIONS = ("iam.serviceAccounts.list", "iam.serviceAccountKeys.list", "iam.serviceAccountKeys.get")
# 찾은 Google API 키의 제한 읽기(API Keys API). 권한 확인은 같은 역할(API 키 뷰어)에 든 키 목록 한 쪽으로 본다
API_KEYS_PERMISSION = "apikeys.keys.lookup"
# 기본 인증·연결 대상을 뜻하는 권한(이것이 없으면 정상 연결로 보이지 않는다)
BASE_PERMISSIONS = ("iam.serviceAccounts.list", "cloudasset.assets.listResource")
# 부를 대상이 없어 확인하지 못한 권한의 detail(NOT_APPLICABLE과 함께 — 기능을 막지 않지만 확인했다고 하지 않는다).
# GCP_PUBLIC_KEY_NOT_SAMPLED: 확인한 계정에는 사용자 관리 키가 없었고 나머지 계정은 확인하지 않았다(범위를 다 보지 못했다)
# GCP_API_KEYS_NOT_SAMPLED: 조직 연결은 API 키를 읽어 볼 프로젝트를 정하지 않는다(찾은 키를 확인할 때 그 키의 프로젝트에서 쓴다)
NO_TARGET_DETAILS = frozenset({"GCP_NO_SERVICE_ACCOUNTS", "GCP_NO_USER_MANAGED_KEYS", "GCP_PUBLIC_KEY_NOT_SAMPLED",
                               "GCP_API_KEYS_NOT_SAMPLED"})
# 권한 확인이 키를 찾아 보는 서비스 계정 수(목록 첫 쪽 크기와 같다). 제품 정책이다 — 전수 권한 확인이나 검증용 키 만들기는 하지 않는다
CHECK_ACCOUNTS = 20
DESCRIPTORS = [{
    "provider": "gcp", "label": "Google Cloud", "label_ko": "Google Cloud", "category": "cloud",
    "editions": [{"id": "cloud", "label": "Google Cloud", "label_ko": "Google Cloud"}],
    "target": [{"name": "project_id", "kind": "id", "label": "Project ID", "label_ko": "프로젝트 ID", "hint": "acme-prod-1"},
               {"name": "organization_id", "kind": "id", "label": "Organization ID", "label_ko": "조직 ID"}],
    "auth_methods": [{"id": "x509", "label": "Server certificate federation", "label_ko": "서버 인증서 연합",
                      "renewal": "AUTOMATIC", "purposes": ["inventory"],
                      "auth_first": {"context": ["organization_id", "project_id"]}, "fields": []},
                     {"id": "service_account", "label": "Collection service account JSON key",
                      "label_ko": "수집 전용 서비스 계정 JSON 키", "renewal": "NONE", "purposes": ["inventory"],
                      "new_setup": False,
                      "auth_first": {"context": ["project_id"]},
                      "fields": [{"name": "service_account_json", "kind": "multiline", "secret": True,
                                  "label": "Service account JSON key", "label_ko": "서비스 계정 JSON 키"}]}],
    "purposes": {"inventory": {
        "permissions": [{"id": PERMISSIONS[0], "label": "List service accounts", "label_ko": "서비스 계정 목록 읽기",
                         "when": {"organization_id": [""]}},
                        {"id": PERMISSIONS[1], "label": "List service account keys", "label_ko": "서비스 계정 키 목록 읽기",
                         "when": {"organization_id": [""]}},
                        {"id": "cloudasset.assets.listResource", "label": "List organization key assets",
                         "label_ko": "조직의 키 자원 목록", "when": {"project_id": [""]}},
                        {"id": "logging.logEntries.list", "label": "Read key creation audit", "label_ko": "키 생성 감사 읽기",
                         "option": "creator", "partial": True},
                        # 없으면 키 정보는 읽고 공개키 지문만 빠진다(일부 충족)
                        {"id": PERMISSIONS[2], "label": "Read key metadata and public certificates",
                         "label_ko": "키 정보·공개 인증서 읽기", "when": {"organization_id": [""]}, "partial": True},
                        # 없으면 찾은 Google API 키는 키만으로 확인한다(일부 충족)
                        {"id": API_KEYS_PERMISSION, "label": "Read found API keys' restrictions",
                         "label_ko": "찾은 API 키의 허용 API·제한 읽기", "partial": True}],
        "plan": [{"name": "schedule_minutes", "kind": "number", "default": SCHEDULE_MINUTES, "min": 0, "max": 10080,
                  "label": "Collect every (minutes, 0 = on demand)", "label_ko": "수집 주기(분, 0이면 요청할 때만)"},
                 {"name": "creator", "kind": "bool", "default": False, "label": "Creator audit", "label_ko": "만든 사람"}],
        "types": [{"id": "service_account_key", "label": "Service account key", "label_ko": "서비스 계정 키",
                   "description": "User-managed and Google-managed keys with their public-key fingerprints; private keys are never read.",
                   "description_ko": "사용자 관리 키와 Google 관리 키, 사용자 관리 키의 공개키 지문입니다. 개인키는 읽지 않습니다.",
                   "permission": PERMISSIONS[1], "credential_type": "GCP_SERVICE_ACCOUNT_KEY",
                   "match": [{"provider": "gcp", "prefix": "serviceAccountKey:"}], "support": "YYNYNPYNY",
                   "reasons": {"created": ["유효 시작 시각이며 발급 시각과 구분합니다", "Validity start is not an issuance timestamp"],
                               "scopes": ["키 자체에는 권한이 없고 서비스 계정에 있습니다", "Permissions belong to the service account"],
                               "creator": ["만든 사람을 선택한 연결의 성공한 키 생성 감사만 읽습니다", "Creation audit is read only when selected"],
                               "last_used": ["키 목록은 마지막 사용 시각을 주지 않습니다", "Key inventory does not report last use"]}}],
    }},
}]


class OnboardingValueError(ValueError):
    """온보딩 입력을 받아들일 수 없음(오류 코드)"""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def target(provider, edition, values):
    """
    조직 번호 또는 프로젝트 ID 하나를 검사해 연결 대상으로 만듦

    Returns:
        dict: {"organization_id"} 또는 {"project_id"}
    """
    project = str(values.get("project_id") or "").strip()
    organization = str(values.get("organization_id") or "").strip()
    if organization:
        if edition != "cloud" or project or not assets.ORGANIZATION.fullmatch(organization):
            raise OnboardingValueError("GCP_ORGANIZATION_ID_INVALID")
        return {"organization_id": organization}
    if edition != "cloud" or not PROJECT.fullmatch(project):
        raise OnboardingValueError("GCP_PROJECT_ID_INVALID")
    return {"project_id": project}


# 인증 전에도 같은 대상 검사를 한다.
auth_context = target


def credential(provider, method, fields):
    """
    서비스 계정 JSON 키를 검사해 연결 자격증명으로 만듦(쓰는 칸만 남긴다)

    Returns:
        dict: {"credential": {"private_key": 키 문서}}, 틀리면 OnboardingValueError(GCP_SERVICE_ACCOUNT_JSON_INVALID 등)
    """
    if method == "x509":
        return {}
    if method != "service_account":
        raise OnboardingValueError("GCP_AUTH_METHOD_INVALID")
    try:
        data = parse_credential(str(fields.get("service_account_json", "")).strip())
    except GcpError as exc:
        raise OnboardingValueError(str(exc)) from None
    return {"credential": {"private_key": json.dumps(data)}}


def _headers(connection, secrets, context, client):
    if connection.get("auth_method") == "x509":
        token = from_settings(context.settings)
        principal = (connection.get("target", {}).get("auth") or {}).get("principal")
        if principal and token.principal != principal:
            raise GcpError("GCP_COLLECTOR_PRINCIPAL_CHANGED")
    else:
        token = TokenSource((secrets.get("credential") or {}).get("private_key"), client)
    return {"Authorization": "Bearer " + token(), "Accept": "application/json"}, token.principal


def _list(client, headers, path, params=None):
    return probe(client, "GET", inventory.IAM + path, headers=headers, params=params)


def _rows(result, name):
    body = json_body(result[2]) if result[0] == "GRANTED" else None
    rows = body.get(name) if isinstance(body, dict) else None
    return [row for row in rows if isinstance(row, dict)] if isinstance(rows, list) else []


def _assets(client, headers, organization):
    result = probe(client, "GET", f"{assets.ASSET_API}organizations/{organization}/assets",
                   headers=headers, params=assets.asset_params(1))
    if result[0] == "GRANTED":
        body = json_body(result[2])
        if not isinstance(body, dict) or not isinstance(body.get("assets", []), list):
            return "ERROR", "GCP_RESPONSE_INVALID", None
        for row in body.get("assets", []):
            assets.account_path(organization, row)
    return result


def _scope(target):
    from types import SimpleNamespace

    return (SimpleNamespace(kind="organization", id=target["organization_id"]) if target.get("organization_id")
            else SimpleNamespace(kind="project", id=target["project_id"]))


def _log_permission(connection, client, headers, scope):
    plan = (connection.get("checks", {}).get("requested_plans") or connection.get("plans") or {}).get("inventory") or {}
    if not plan.get("creator") or connection.get("auth_method") != "x509":
        return []
    answer = probe(client, "POST", assets.LOG_URL, headers=headers, json=assets.creator_query(scope))
    return [item("logging.logEntries.list", answer)]


def _api_keys_permission(client, headers, scope):
    """
    찾은 API 키의 제한 읽기: 프로젝트면 그 프로젝트의 API 키 목록 한 쪽(API 키 뷰어 역할에 lookup·get과 함께 든다)
    한계: 목록 권한으로 lookup 권한을 미루어 본다(역할을 나눠 준 회사는 다를 수 있다). 조직 연결은 부를 프로젝트를 몰라 확인 전으로 둔다
    """
    if scope.kind != "project":
        return {"permission": API_KEYS_PERMISSION, "status": "NOT_APPLICABLE", "detail": "GCP_API_KEYS_NOT_SAMPLED"}
    answer = item(API_KEYS_PERMISSION, probe(client, "GET", f"{restriction.API}projects/{scope.id}/locations/global/keys",
                                             headers=headers, params={"pageSize": 1}))
    if answer["status"] == "MISSING":
        answer["detail"] = "GCP_API_KEYS_READ_DENIED"
    return answer


def feature_plan(purpose, plan, options):
    """답의 만든 사람 선택을 수집 계획에도 적용한다."""
    if plan is not None and not isinstance(plan, dict):
        return plan
    return {**(plan or {}), "creator": (options.get("inventory") or {}).get("creator") is True}


def authenticate(connection, secrets, context):
    """
    수집 서비스 계정의 접근 토큰으로 조직 키 자원 또는 프로젝트 서비스 계정 목록을 한 번 읽음

    Returns:
        dict: {"status": "GRANTED", "subject": 서비스 계정 이메일}, 아니면 그 상태와 detail
    """
    client = context.http_client()
    try:
        headers, principal = _headers(connection, secrets, context, client)
        scope = _scope(connection["target"])
        called = (_assets(client, headers, scope.id) if scope.kind == "organization"
                  else _list(client, headers, f"projects/{scope.id}/serviceAccounts", {"pageSize": 1}))
        answer = item("authentication", called)
        if answer["status"] == "GRANTED":
            answer["subject"] = principal
            if connection.get("auth_method") == "x509":
                connection["target"].setdefault("auth", {})["principal"] = principal
        return answer
    except GcpError as exc:
        code = str(exc)
        return {"status": "MISSING" if code == "GCP_AUTHENTICATION_FAILED" else "ERROR",
                "detail": code}
    finally:
        client.close()


def discover(connection, secrets, context):
    """
    연결 대상 후보: 입력한 조직 또는 프로젝트 하나

    Returns:
        tuple: ([{"target", "label"}], "COMPLETE")
    """
    scope = _scope(connection["target"])
    return [{"target": {f"{scope.kind}_id": scope.id}, "label": scope.id}], "COMPLETE"


def _empty(result, name) -> bool:
    """목록을 끝까지 읽었고 0개인지(허용된 200, 객체 본문, 행 없음, 다음 쪽 없음). 읽지 못했거나 모양이 틀리면 False"""
    body = json_body(result[2]) if result[0] == "GRANTED" else None
    return (isinstance(body, dict) and body.get(name, []) == [] and not body.get("nextPageToken"))


def _after(permission, empty, detail) -> dict:
    """
    앞 목록 때문에 부르지 않은 권한: 앞 목록이 끝까지 0개면 부를 대상이 없음(NOT_APPLICABLE, detail), 아니면 앞 단계가 막혀
    확인 전(NOT_REPORTED NOT_CHECKED). 어느 쪽도 권한이 있다고 하지 않는다
    """
    return {"permission": permission, **({"status": "NOT_APPLICABLE", "detail": detail} if empty
                                         else {"status": "NOT_REPORTED", "detail": "NOT_CHECKED"})}


def check(connection, purpose, secrets, context):
    """
    권한 확인 세 항목: 서비스 계정 목록, 계정의 키 목록, 사용자 관리 키 하나의 공개 인증서(publicKeyType을 밝혀 공개키만
    묻는다 — 개인키는 만들 때만 받을 수 있어 읽지 않는다)

    수집과 같은 목록을 읽어 실제 대상에서 확인한다(따로 만든 권한 시뮬레이터나 검증용 키는 없다): 서비스 계정 목록의 첫 쪽
    (CHECK_ACCOUNTS개)을 차례로 보며 키 목록을 읽고, 사용자 관리 키가 있는 첫 계정의 첫 키로 공개 인증서를 묻는다. 첫 계정에 키가 없으면
    다음 계정을 본다(첫 계정 하나로 프로젝트 전체를 단정하지 않는다). 키 목록이 거절된 계정을 만나면 그 답을 남기고 멈춘다(확인한 대상의
    실제 거절이다). 키 목록의 GRANTED는 확인한 계정의 것이다 — 다른 계정의 거절은 수집이 그 목록만 빈틈으로 남긴다.
    목록을 끝까지 읽었고 0개면 뒤 항목은 부를 대상이 없어 확인하지 못한 것이다: NOT_APPLICABLE(GCP_NO_SERVICE_ACCOUNTS). 계정 목록을
    끝까지 다 확인했는데 사용자 관리 키가 없으면 공개 인증서 조회는 GCP_NO_USER_MANAGED_KEYS, 확인한 계정(첫 쪽·상한)에는 없고 확인하지
    않은 계정이 남았으면 GCP_PUBLIC_KEY_NOT_SAMPLED(둘 다 NO_TARGET_DETAILS — 기능을 막지 않고 그 권한을 확인했다고 하지 않는다).
    앞 목록을 읽지 못했거나 모양이 틀리면 뒤 항목은 NOT_REPORTED(NOT_CHECKED). 공개 인증서 조회의 거절은 MISSING
    GCP_PUBLIC_KEY_READ_DENIED(공개키 지문만 빠지는 일부 충족 — descriptor의 partial 권한)
    한계: 확인하는 계정은 첫 쪽의 CHECK_ACCOUNTS개까지다(그 밖의 계정은 미확인으로 남긴다)

    Returns:
        list[dict]: 권한 항목마다 {permission, status, detail?}
    """
    if purpose != "inventory":
        raise OnboardingValueError("GCP_PURPOSE_INVALID")
    scope = _scope(connection["target"])
    project = scope.id
    client = context.http_client()
    try:
        headers, _principal = _headers(connection, secrets, context, client)
        creator = _log_permission(connection, client, headers, scope)

        def done(items):
            # 찾은 API 키의 제한 읽기는 맨 뒤에(막지 않는 일부 충족 항목)
            return [*items, _api_keys_permission(client, headers, scope)]

        if scope.kind == "organization":
            listed = item("cloudasset.assets.listResource", _assets(client, headers, scope.id))
            # 응답이 틀려 확인이 실패했으면 그 줄만 둔다(목록을 읽다 실패한 예외 경로와 같은 모양)
            return [listed, *creator] if listed["status"] == "ERROR" else done([listed, *creator])
        listed = _list(client, headers, f"projects/{project}/serviceAccounts", {"pageSize": CHECK_ACCOUNTS})
        out = [item(PERMISSIONS[0], listed), *creator]
        accounts = _rows(listed, "accounts")
        if not accounts:
            empty = _empty(listed, "accounts")
            return done(out + [_after(p, empty, "GCP_NO_SERVICE_ACCOUNTS") for p in PERMISSIONS[1:]])
        body = json_body(listed[2])
        whole = isinstance(body, dict) and not body.get("nextPageToken") and len(accounts) <= CHECK_ACCOUNTS
        listing = None
        for row in accounts[:CHECK_ACCOUNTS]:
            acct = inventory.account(project, row)
            keys_result = _list(client, headers, acct["resource_name"] + "/keys")
            # 표본의 답은 확인한 그 계정의 것이다(subject) — 프로젝트 전체 계정의 권한 확인으로 보이지 않게
            listing = {**item(PERMISSIONS[1], keys_result), "subject": acct["service_account_email"]}
            keys = _rows(keys_result, "keys")
            if listing["status"] != "GRANTED" or not (keys or _empty(keys_result, "keys")):
                return done(out + [listing, _after(PERMISSIONS[2], False, "")])  # 거절·모양이 틀린 목록: 그 뒤는 확인 전
            users = [key for key in keys if key.get("keyType") == "USER_MANAGED"]
            if users:
                facts = inventory.key(acct, users[0])
                public = item(PERMISSIONS[2], _list(client, headers, facts["resource_name"],
                                                    {"publicKeyType": "TYPE_X509_PEM_FILE"}))
                if public["status"] == "MISSING":
                    public["detail"] = "GCP_PUBLIC_KEY_READ_DENIED"
                public["subject"] = acct["service_account_email"]
                return done(out + [listing, public])
            # 시스템 관리 키만 있어도 사용자 관리 키는 0개다(공개 인증서를 물을 키가 없다): 다음 계정을 본다
        return done(out + [listing, _after(PERMISSIONS[2], True, "GCP_NO_USER_MANAGED_KEYS" if whole else "GCP_PUBLIC_KEY_NOT_SAMPLED")])
    except GcpError as exc:
        code = str(exc)
        status = "MISSING" if code == "GCP_AUTHENTICATION_FAILED" else "ERROR"
        permissions = ("cloudasset.assets.listResource",) if scope.kind == "organization" else PERMISSIONS
        return [{"permission": p, "status": status, "detail": code} for p in permissions]
    finally:
        client.close()


def children(connection, purpose, plan):
    """
    SaaS·클라우드 연결이 만들 하위 수집: 그 프로젝트의 서비스 계정·키 목록 하나(키는 연결 자격의 private_key)

    Returns:
        list[dict]: 메타데이터 하위 수집 정의
    """
    if purpose != "inventory":
        raise OnboardingValueError("GCP_PURPOSE_INVALID")
    scope = _scope(connection["target"])
    federated = connection.get("auth_method") == "x509"
    principal = (connection["target"].get("auth") or {}).get("principal")
    return [{"kind": "metadata", "purpose": purpose,
             "spec": {"schema_version": 2, "name": "GCP · " + scope.id, "provider": "gcp", "origin": inventory.ORIGIN,
                      "edition": "cloud", "scopes": [{"kind": scope.kind, "id": scope.id}],
                      "auth_type": "gcp_x509" if federated else "gcp_service_account",
                      **({"principal_pin": principal} if federated and principal else {}),
                      "capabilities": ["inventory", "relations", "public_keys"],
                      # 한계: 조직은 서비스 계정이 수백 개일 수 있어 수집 설정이 받는 최대(500)까지 읽는다. 그보다 많으면 여전히 부분 결과다
                      # (다음 실행에서 이어 읽기는 아직 없다)
                      "options": {"mode": "inventory", **({"max_targets": ORGANIZATION_MAX_TARGETS} if scope.kind == "organization" else {}),
                                  **({"sources": ["creator"]} if federated and plan.get("creator") else {})},
                      "schedule_minutes": plan.get("schedule_minutes", SCHEDULE_MINUTES)},
             "secret_slots": {} if federated else {"private_key": "credential"}}]
