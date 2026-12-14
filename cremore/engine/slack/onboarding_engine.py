"""
연결 마법사의 Slack(cremore.engine.onboarding) — 요금제 free·pro·business_plus·enterprise

1. 자격(연동 계약 feature_contract_model): 연동 앱의 토큰 하나(인증 방식 app의 token — 봉인 역할 credential). Enterprise는 Org Owner가 한 번
   설치한 조직 앱의 사용자 토큰(발급 목록 수집 admin.apps:read·auditlogs:read)
2. 대상은 워크스페이스 하나(workspace — T로 시작하는 ID). 인증 뒤 찾는다: Enterprise 조직 앱은 앱을 넣은 워크스페이스 모두(auth.teams.list —
   워크스페이스를 더하면 다음 찾기에서 나온다), 그 밖은 토큰의 워크스페이스
3. 권한 확인은 워크스페이스마다: inventory(Enterprise)는 승인된 앱 목록·감사 로그 한 쪽
4. 하위 수집: 발급 목록 수집 slack(Enterprise — 앱 설치)

알림·대응 채널과 공개 채널 감시(노출 탐지)는 이 연결이 아니라 기존 Slack 설정(OAuth 설치·봇 토큰·알림 채널·감시 설정)이 그대로 맡는다 —
계약은 그 봇 권한만 적고 이 모듈의 용도에는 없다. 호출은 call_engine의 닫힌 목록으로만 보낸다.
"""

from __future__ import annotations

import logging
import re

from cremore.engine.slack import call_engine, feature_contract_model
from cremore.engine.slack.call_engine import ORIGIN, REFUSED, WORKSPACE
from cremore.utils.logger import STACK_ONLY
from cremore.utils.slack import SlackError

logger = logging.getLogger(__name__)

CONTRACTS = feature_contract_model.CONTRACTS
COLLECTION_DEFAULT_MINUTES = 1440  # 발급 목록 수집 주기 기본(하루에 한 번)
COLLECTION_MAX_MINUTES = 10080
_TOKEN = re.compile(r"(?:xoxe\.)?xox[bp]-[A-Za-z0-9-]{10,250}")
_CURSOR = re.compile(r"[\x21-\x7e]{1,4096}")
_EDITIONS = feature_contract_model.CONTRACTS[0]["editions"]
DESCRIPTORS = [{
    "provider": "slack",
    "label": "Slack", "label_ko": "Slack",
    "category": "saas",
    "editions": [{key: edition[key] for key in ("id", "label", "label_ko")} for edition in _EDITIONS],
    "target": [{"name": "workspace", "label": "Workspace ID", "label_ko": "워크스페이스 ID", "kind": "id", "required": True}],
    "purposes": {
        "inventory": {"editions": feature_contract_model.ENTERPRISE, "permissions": [
            {"id": "apps_read", "label": "List the apps approved on the workspace (admin.apps:read)",
             "label_ko": "워크스페이스에 승인된 앱 목록 읽기(admin.apps:read)"},
            {"id": "audit_logs_read", "label": "Read app installations in the audit logs (auditlogs:read)",
             "label_ko": "감사 로그의 앱 설치 읽기(auditlogs:read)", "partial": True}],
            "plan": [{"name": "schedule_minutes", "kind": "number", "label": "Collect every (minutes, 0 = on demand)",
                      "label_ko": "수집 주기(분, 0이면 요청할 때만)", "default": COLLECTION_DEFAULT_MINUTES, "min": 0,
                      "max": COLLECTION_MAX_MINUTES}],
            "types": [{
                "id": "app_installation", "label": "App installations", "label_ko": "앱 설치",
                "permission": "apps_read", "credential_type": "SLACK_APP_INSTALLATION",
                "support": "YYPNPPNNY",  # id name created expires scopes creator owner last_used state
                "reasons": {"created": ["감사 로그에서 설치를 찾았을 때만 있습니다", "Present only when the audit logs show the installation"],
                            "expires": ["앱 설치에는 만료가 없습니다", "App installations do not expire"],
                            "scopes": ["워크스페이스에 승인된 앱만 scope가 있습니다", "Present only for apps approved on the workspace"],
                            "creator": ["감사 로그의 설치한 사람입니다(주인이 아닙니다)",
                                        "The installer from the audit logs (not the owner)"],
                            "owner": ["Slack은 앱 설치의 주인을 알려 주지 않습니다", "Slack does not report an owner for an installation"],
                            "last_used": ["Slack은 앱 토큰의 마지막 사용을 알려 주지 않습니다", "Slack does not report the last use of app tokens"]},
                "match": [{"provider": "slack", "fact": "token_type", "in": ["app_installation"]}]}]},
    },
    "auth_methods": [
        {"id": "app", "label": "Connection app token (bot token; Enterprise: organization app user token)",
         "label_ko": "연동 앱 토큰(봇 토큰, Enterprise는 조직 앱 사용자 토큰)", "renewal": "NONE",
         "purposes": ["inventory"], "auth_first": {"context": []},
         "fields": [{"name": "token", "label": "Token", "label_ko": "토큰", "kind": "secret", "secret": True}]},
    ],
}]


class OnboardingValueError(ValueError):
    """온보딩 입력을 받아들일 수 없음(오류 코드)"""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _token(secrets) -> str:
    return (secrets.get("credential") or {}).get("token") or ""


def _answer(permission, call) -> tuple[dict, dict | None]:
    """
    호출 하나의 확인 항목과 응답: 성공은 GRANTED, 자격·권한이 없다는 답은 MISSING(detail = Slack 코드), 호출 제한·모르는 답은
    NOT_REPORTED, 장애는 ERROR

    Raises:
        SlackCallError: 목록 밖의 호출(코드의 잘못이라 삼키지 않는다)
    """
    try:
        return {"permission": permission, "status": "GRANTED"}, call()
    except SlackError as exc:
        logger.debug("_answer: handled exception", exc_info=True, extra=STACK_ONLY)
        status = "MISSING" if exc.code in REFUSED else "ERROR" if exc.code == "SLACK_UNAVAILABLE" else "NOT_REPORTED"
        return {"permission": permission, "status": status, "detail": exc.code}, None


def target(provider, edition, values):
    """
    연결 대상: 워크스페이스 ID 하나(T로 시작)

    Returns:
        dict: {"workspace": ID}, 틀리면 OnboardingValueError(SLACK_WORKSPACE_INVALID)

    Examples:
        ("slack", "pro", {"workspace": " t0123abcd "}) -> {"workspace": "T0123ABCD"}
    """
    workspace = str(values.get("workspace") or "").strip().upper()
    if not WORKSPACE.fullmatch(workspace):
        raise OnboardingValueError("SLACK_WORKSPACE_INVALID")
    return {"workspace": workspace}


def credential(provider, method, fields):
    """
    입력한 토큰을 검사해 연결 자격증명으로 만듦 (봇 토큰 xoxb- 또는 조직 앱 사용자 토큰 xoxp-)

    Returns:
        dict: {"credential": {"token"}}. 없으면 OnboardingValueError(SLACK_TOKEN_REQUIRED), 모양이 틀리면 SLACK_TOKEN_INVALID
    """
    value = str(fields.get("token") or "").strip()
    if not value:
        raise OnboardingValueError("SLACK_TOKEN_REQUIRED")
    if not _TOKEN.fullmatch(value):
        raise OnboardingValueError("SLACK_TOKEN_INVALID")
    return {"credential": {"token": value}}


def authenticate(connection, secrets, context):
    """
    토큰 자신만 확인(auth.test — 사람은 나열하지 않는다)

    Returns:
        dict: 인증 항목. subject는 Enterprise 조직 앱이면 조직 ID, 아니면 워크스페이스 ID
    """
    client = context.http_client()
    try:
        answer, body = _answer("authentication", lambda: call_engine.send(client, _token(secrets), "auth.test"))
    finally:
        client.close()
    if body is None:
        return answer
    subject = body.get("enterprise_id") if body.get("is_enterprise_install") else body.get("team_id")
    if not isinstance(subject, str) or not subject:
        return {"status": "ERROR", "detail": "MALFORMED_RESPONSE"}
    return {**answer, "subject": subject}


def discover(connection, secrets, context):
    """
    연결 대상 후보(워크스페이스)를 한 쪽씩 찾음: Enterprise 조직 앱은 앱을 넣은 워크스페이스(auth.teams.list — 100개씩 Slack 커서로),
    그 밖은 토큰의 워크스페이스(auth.test)

    Args:
        connection: 초안 연결 (edition, discovery_cursor는 Slack의 다음 쪽 커서)
        secrets: 풀린 자격증명
        context: 점검 맥락

    Returns:
        tuple: (대상 목록, 'COMPLETE' 또는 'PARTIAL', 다음 커서 또는 None)

    Raises:
        OnboardingValueError: SLACK_WORKSPACES_UNAVAILABLE(목록을 읽지 못함)·SLACK_WORKSPACES_INVALID·SLACK_NO_WORKSPACES
    """
    cursor = connection.get("discovery_cursor")
    if cursor is not None and not (isinstance(cursor, str) and _CURSOR.fullmatch(cursor)):
        raise OnboardingValueError("SLACK_WORKSPACES_INVALID")
    org = connection.get("edition") in feature_contract_model.ENTERPRISE
    client = context.http_client()
    try:
        method, data = ("auth.teams.list", {"limit": 100, **({"cursor": cursor} if cursor else {})}) if org else ("auth.test", None)
        _answer_item, body = _answer("workspaces", lambda: call_engine.send(client, _token(secrets), method, data))
    finally:
        client.close()
    if body is None:
        raise OnboardingValueError("SLACK_WORKSPACES_UNAVAILABLE")
    teams = body.get("teams") if org else [{"id": body.get("team_id"), "name": body.get("team")}]
    meta = body.get("response_metadata") if isinstance(body.get("response_metadata"), dict) else {}
    following = meta.get("next_cursor") or None
    if not isinstance(teams, list) or following is not None and not (isinstance(following, str) and _CURSOR.fullmatch(following)):
        raise OnboardingValueError("SLACK_WORKSPACES_INVALID")
    roots = [{"label": team["name"] if isinstance(team.get("name"), str) and team["name"] else team["id"],
              "target": {"workspace": team["id"]}}
             for team in teams if isinstance(team, dict) and isinstance(team.get("id"), str) and WORKSPACE.fullmatch(team["id"])]
    if not cursor and not roots:
        raise OnboardingValueError("SLACK_NO_WORKSPACES")
    return roots, "PARTIAL" if following else "COMPLETE", following


def check(connection, purpose, secrets, context):
    """
    워크스페이스 하나의 권한 확인: inventory는 승인된 앱 목록 한 줄(apps_read)과 감사 로그 한 줄(audit_logs_read — 없어도 돈다)

    Returns:
        list[dict]: 권한 확인 항목
    """
    if purpose != "inventory":
        raise OnboardingValueError("SLACK_PURPOSE_INVALID")
    token, workspace = _token(secrets), connection["target"]["workspace"]
    client = context.http_client()
    try:
        apps, _body = _answer("apps_read", lambda: call_engine.send(client, token, "admin.apps.approved.list",
                                                                     {"team_id": workspace, "limit": 1}))
        return [apps, _audit_check(client, token)]
    finally:
        client.close()


def _audit_check(client, token) -> dict:
    """감사 로그 한 줄(auditlogs:read): 200은 GRANTED, 401·403은 MISSING, 그 밖은 NOT_REPORTED, 전송 실패는 ERROR"""
    try:
        response = call_engine.audit(client, token, {"limit": 1})
    except call_engine.SlackCallError:
        raise
    except Exception as exc:  # 전송 실패는 코드로만 남긴다(문구에 주소가 실릴 수 있다)
        logger.debug("_audit_check: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return {"permission": "audit_logs_read", "status": "ERROR", "detail": "REQUEST_FAILED"}
    code = response.status_code
    return {"permission": "audit_logs_read", "status": "GRANTED" if code == 200 else "MISSING" if code in (401, 403) else "NOT_REPORTED",
            **({} if code == 200 else {"detail": f"HTTP_{code}"})}


def inventory_spec(connection, plan):
    """
    발급 목록 수집 설정(하위 수집): 워크스페이스의 앱 설치를 계획의 주기로

    Returns:
        dict: schema 2 수집 설정
    """
    workspace = connection["target"]["workspace"]
    return {"schema_version": 2, "provider": "slack", "name": f"Slack · {workspace} · apps", "origin": ORIGIN,
            "edition": "cloud", "scopes": [{"kind": "workspace", "id": workspace}], "capabilities": ["inventory"],
            "auth_type": "bearer", "options": {"mode": "inventory"},
            "schedule_minutes": plan.get("schedule_minutes", COLLECTION_DEFAULT_MINUTES)}


def children(connection, purpose, plan):
    """
    SaaS·클라우드 연결이 만들 하위 수집(워크스페이스마다): inventory는 발급 목록 수집 — 연동 앱 토큰(credential)

    Returns:
        list[dict]: 하위 수집 정의
    """
    if purpose == "inventory":
        return [{"kind": "metadata", "purpose": purpose, "spec": inventory_spec(connection, plan or {}),
                 "secret_slots": {"token": "credential"}}]
    raise OnboardingValueError("SLACK_PURPOSE_INVALID")
