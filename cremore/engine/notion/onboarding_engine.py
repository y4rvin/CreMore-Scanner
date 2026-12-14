"""
연결 마법사의 Notion(cremore.engine.onboarding) — 요금제 free·plus·business·enterprise

1. 자격(연동 계약 feature_contract_model): 내부 연결 토큰(봉인 역할 credential — 워크스페이스마다, 노출 탐지)과 조직 토큰(역할
   org_token — Enterprise만, Admin API의 개인 액세스 토큰 목록). 인증 방식은 integration 하나이고 두 토큰은 그 필드 둘이다(고른 기능이
   쓰는 것만 넣는다)
2. 대상은 워크스페이스 하나(workspace — Notion 워크스페이스 ID). 인증 뒤 찾는다: 내부 연결 토큰의 워크스페이스, 조직 토큰이 있으면
   조직의 워크스페이스 모두(workspace:read). 노출 탐지는 내부 연결 토큰의 워크스페이스에만 든다 — 내용을 읽는 토큰은 워크스페이스마다라
   다른 워크스페이스의 노출 탐지는 그 워크스페이스의 내부 연결로 연결을 하나 더 만든다
3. 권한 확인은 워크스페이스마다: exposure는 콘텐츠 읽기·공유된 페이지, inventory(Enterprise)는 개인 액세스 토큰 목록
4. 하위 수집: 콘텐츠 원천(내부 연결), 발급 목록 수집 notion(조직 토큰)

페이지는 내부 연결 토큰(Notion의 예전 이름 "internal integration")으로 스캔하고, 연결을 추가한 곳에서만 읽는다. 조직 토큰 호출은
call_engine의 닫힌 목록으로만 보낸다.
"""

from __future__ import annotations

import logging
import re

from cremore.config import NOTION_API_URL as ORIGIN
from cremore.config import NOTION_CONTENT_API_VERSION
from cremore.engine.notion import call_engine, feature_contract_model
from cremore.engine.onboarding.permission_probe_checker import item, json_body, probe
from cremore.engine.source import source_option_engine as source_option
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

CONTRACTS = feature_contract_model.CONTRACTS
CONTENT_VERSION = NOTION_CONTENT_API_VERSION
ENTERPRISE = "enterprise"
COLLECTION_DEFAULT_MINUTES = 1440  # 발급 목록 수집 주기 기본(하루에 한 번)
COLLECTION_MAX_MINUTES = 10080
_TOKEN = re.compile(r"[\x21-\x7e]{20,512}")
_WORKSPACE = re.compile(call_engine.UUID)
_CURSOR = re.compile(r"[\x21-\x7e]{1,4096}")
# 연결 확인이 공유된 페이지 수를 셀 때 넘기는 검색 쪽 수(쪽마다 100개 — 1,000개 넘으면 "1000+")
_SHARED_PAGES_MAX_REQUESTS = 10
_REFUSED = (401, 403, 404)  # 조직 밖의 워크스페이스(404)도 그 자격이 닿지 않는 것이다
_EDITIONS = feature_contract_model.CONTRACTS[0]["editions"]
_TOKEN_FIELD = {"name": "token", "label": "Internal connection token", "label_ko": "내부 연결 토큰", "kind": "secret", "secret": True,
                "optional": True}
_ORG_FIELD = {"name": "org_token", "label": "Organization token (Enterprise, Admin API)", "label_ko": "조직 토큰(Enterprise, Admin API)",
              "kind": "secret", "secret": True, "optional": True, "role": "org_token", "editions": [ENTERPRISE]}
_UNUSED = ["한 번도 쓰지 않았으면 비어 있고, 한 시간에 한 번까지만 바뀝니다", "Empty when never used; updated at most once an hour"]
DESCRIPTORS = [{
    "provider": "notion",
    "label": "Notion", "label_ko": "Notion",
    "category": "saas",
    "editions": [{key: edition[key] for key in ("id", "label", "label_ko")} for edition in _EDITIONS],
    "target": [{"name": "workspace", "label": "Workspace ID", "label_ko": "워크스페이스 ID", "kind": "id", "required": True}],
    "purposes": {
        "exposure": {"scans": [{"id": "pages", "label": "Pages and databases", "label_ko": "페이지·데이터베이스",
                               "description": "Pages and database entries shared with the connection.",
                               "description_ko": "연결에 공유된 페이지와 데이터베이스 항목입니다."}], "permissions": [
            {"id": "read_content", "label": "Read content capability", "label_ko": "콘텐츠 읽기 기능"},
            {"id": "pages_shared", "label": "Pages shared with the connection (••• → Add connections)",
             "label_ko": "연결에 공유된 페이지(••• → 연결 추가)"},
            # 막지 않는다: 켜면 페이지 댓글도 검사한다(page_collector_sync._comments)
            {"id": "read_comments", "label": "Read comments capability (comments are scanned too)",
             "label_ko": "댓글 읽기 기능(댓글도 검사)", "required": False}],
            # 연결 고급 설정(동시 읽기·속도 상한·파일 크기 상한) — 기본과 다른 칸만 콘텐츠 소스 options에
            "plan": source_option.plan_fields()},
        "inventory": {"editions": [ENTERPRISE], "permissions": [
            {"id": "personal_access_tokens_read", "label": "List personal access tokens (organization token "
                                                           "personal-access-token:read)",
             "label_ko": "개인 액세스 토큰 목록 읽기(조직 토큰 personal-access-token:read)"}],
            "plan": [{"name": "schedule_minutes", "kind": "number", "label": "Collect every (minutes, 0 = on demand)",
                      "label_ko": "수집 주기(분, 0이면 요청할 때만)", "default": COLLECTION_DEFAULT_MINUTES, "min": 0,
                      "max": COLLECTION_MAX_MINUTES}],
            "types": [{
                "id": "personal_access_token", "label": "Personal access tokens", "label_ko": "개인 액세스 토큰",
                "permission": "personal_access_tokens_read", "credential_type": "NOTION_PERSONAL_ACCESS_TOKEN",
                "support": "YPYPNYYPY",  # id name created expires scopes creator owner last_used state
                "reasons": {"name": ["이름이 없는 토큰은 비어 있습니다", "Empty for tokens without a name"],
                            "expires": ["만료일 없이 만든 토큰은 비어 있습니다", "Empty for tokens created without an expiry"],
                            "scopes": ["Notion 개인 액세스 토큰은 범위 없이 만든 사람으로 동작합니다",
                                       "Notion personal access tokens act as their creator, without scopes"],
                            "last_used": _UNUSED},
                "match": [{"provider": "notion", "fact": "token_type", "in": ["personal_access_token"]}]}]},
    },
    "auth_methods": [
        {"id": "integration", "label": "Internal connection token and organization token (Enterprise)",
         "label_ko": "내부 연결 토큰·조직 토큰(Enterprise)", "renewal": "NONE",
         "purposes": ["exposure", "inventory"], "fields": [_TOKEN_FIELD, _ORG_FIELD], "auth_first": {"context": []}},
    ],
}]


class OnboardingValueError(ValueError):
    """온보딩 입력을 받아들일 수 없음(오류 코드)"""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _prober(client, token):
    """
    토큰의 연결 limiter 뒤에서 ``probe``를 부르고 429/529는 Retry-After대로 다시 시도

    확인·로그인마다 limiter 하나를 써서, 그 probe들이 서로, 그리고 이 프로세스에서 같은 토큰을 스캔하는 작업과
    간격을 맞춘다.
    """
    from cremore.engine.notion.request_pacing_engine import connection_limiter, paced

    limiter = connection_limiter(token or "", ORIGIN)

    def ask(method, url, **kwargs):
        answers = []

        def send():
            answers.append(probe(client, method, url, **kwargs))
            return answers[-1][2]  # 응답, 전송 실패면 None

        paced(limiter, send)
        return answers[-1]

    return ask


def _ask(client, token, path, *, org, params=None) -> tuple:
    """
    닫힌 목록의 호출 하나의 (상태, 상세 코드, 응답): 200은 GRANTED, 401·403·404는 MISSING, 그 밖은 NOT_REPORTED, 전송 실패는 ERROR

    Raises:
        NotionCallError: 목록 밖의 호출(코드의 잘못이라 삼키지 않는다)
    """
    try:
        response = call_engine.send(client, token, path, org=org, params=params)
    except call_engine.NotionCallError:
        raise
    except Exception as exc:  # 전송 실패는 오류 문구가 아니라 코드로만 남긴다(문구에 주소가 실릴 수 있다)
        logger.debug("_ask: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return "ERROR", getattr(exc, "code", None) or "REQUEST_FAILED", None
    code = response.status_code
    if code == 200:
        return "GRANTED", None, response
    if code in _REFUSED:
        return "MISSING", f"HTTP_{code}", response
    return "NOT_REPORTED", f"HTTP_{code}", response


def _tokens(secrets) -> tuple[str, str]:
    """(내부 연결 토큰, 조직 토큰) — 없으면 빈 글자"""
    return ((secrets.get("credential") or {}).get("token") or "", (secrets.get("org_token") or {}).get("token") or "")


def target(provider, edition, values):
    """
    연결 대상: 워크스페이스 ID 하나(소문자, 줄표 있는 UUID — 줄표 없는 32자도 받는다)

    Args:
        provider: SaaS·클라우드
        edition: 판
        values: 입력 값 (workspace)

    Returns:
        dict: {"workspace": ID}, 틀리면 OnboardingValueError(NOTION_WORKSPACE_INVALID)

    Examples:
        ("notion", "free", {"workspace": "0A1B…(32자)"}) -> {"workspace": "0a1b…-…"}
    """
    raw = str(values.get("workspace") or "").strip().lower().replace("-", "")
    if not re.fullmatch(r"[0-9a-f]{32}", raw):
        raise OnboardingValueError("NOTION_WORKSPACE_INVALID")
    return {"workspace": f"{raw[:8]}-{raw[8:12]}-{raw[12:16]}-{raw[16:20]}-{raw[20:]}"}


def credential(provider, method, fields):
    """
    입력한 토큰을 검사해 연결 자격증명으로 만듦 (고른 기능이 쓰는 것만 온다 — 둘 가운데 하나는 있어야 한다)

    Args:
        provider: SaaS·클라우드
        method: 인증 방식 (integration)
        fields: 입력 필드 (token — 내부 연결, org_token — 조직 토큰)

    Returns:
        dict: {"credential": {"token"}}·{"org_token": {"token"}} 가운데 받은 것. 모양이 틀리면 OnboardingValueError
            (NOTION_TOKEN_INVALID·NOTION_ORG_TOKEN_INVALID), 둘 다 없으면 NOTION_TOKEN_REQUIRED
    """
    out = {}
    for name, role, code in (("token", "credential", "NOTION_TOKEN_INVALID"), ("org_token", "org_token", "NOTION_ORG_TOKEN_INVALID")):
        value = (fields.get(name) or "").strip()
        if value:
            if not _TOKEN.fullmatch(value):
                raise OnboardingValueError(code)
            out[role] = {"token": value}
    if not out:
        raise OnboardingValueError("NOTION_TOKEN_REQUIRED")
    return out


def authenticate(connection, secrets, context):
    """
    받은 토큰마다 신원만 확인: 내부 연결은 GET /v1/users/me(그 연결의 봇), 조직 토큰은 워크스페이스 목록 한 쪽(workspace:read)

    Args:
        connection: SaaS·클라우드 연결
        secrets: 연결 비밀 (credential.token·org_token.token 가운데 받은 것)
        context: 온보딩 맥락 (http_client)

    Returns:
        dict: 인증 항목. 둘 다 GRANTED여야 GRANTED이고 subject는 봇 사용자 id(조직 토큰만이면 "organization"). 응답 모양이 틀리면
            ERROR(MALFORMED_RESPONSE)
    """
    token, org = _tokens(secrets)
    if not token and not org:
        return {"status": "MISSING", "detail": "NOTION_TOKEN_REQUIRED"}
    client = context.http_client()
    try:
        answer = None
        if token:
            result = _prober(client, token)("GET", ORIGIN + "/v1/users/me", headers={
                "Authorization": "Bearer " + token, "Notion-Version": CONTENT_VERSION})
            answer = item("authentication", result)
            body = json_body(result[2])
            if result[0] == "GRANTED" and (not isinstance(body, dict) or body.get("object") != "user"
                                           or not isinstance(body.get("id"), str)):
                return {"status": "ERROR", "detail": "MALFORMED_RESPONSE"}
            if result[0] != "GRANTED":
                return answer
            answer["subject"] = body["id"]
        if org:
            result = _ask(client, org, "/v1/spaces", org=True, params={"page_size": 1})
            if result[0] != "GRANTED":
                return item("authentication", result)
            if not isinstance((json_body(result[2]) or {}).get("results"), list):
                return {"status": "ERROR", "detail": "MALFORMED_RESPONSE"}
            answer = answer or {"permission": "authentication", "status": "GRANTED", "subject": "organization"}
        return answer
    finally:
        client.close()


def _own_workspace(client, token) -> tuple[str, str]:
    """
    내부 연결 토큰의 워크스페이스 (GET /v1/users/me의 bot.workspace_id·workspace_name)

    Raises:
        OnboardingValueError: NOTION_CONNECTION_WORKSPACE_UNKNOWN(읽지 못했거나 워크스페이스가 없다)
    """
    result = _ask(client, token, "/v1/users/me", org=False)
    bot = (json_body(result[2]) or {}).get("bot") if result[0] == "GRANTED" else None
    workspace = bot.get("workspace_id") if isinstance(bot, dict) else None
    if not isinstance(workspace, str) or not _WORKSPACE.fullmatch(workspace):
        raise OnboardingValueError("NOTION_CONNECTION_WORKSPACE_UNKNOWN")
    name = bot.get("workspace_name")
    return workspace, name if isinstance(name, str) and name else workspace


def _root(workspace, label, purposes, own):
    """대상 하나: 노출 탐지는 내부 연결 토큰의 워크스페이스에만(맡을 기능이 없으면 None)"""
    served = [p for p in purposes if p != "exposure" or workspace == own]
    if not served:
        return None
    return {"label": label, "target": {"workspace": workspace}, **({"purposes": served} if served != list(purposes) else {})}


def discover(connection, secrets, context):
    """
    연결 대상 후보(워크스페이스)를 한 쪽씩 찾음: 내부 연결 토큰의 워크스페이스(첫 쪽), 조직 토큰이 있으면 조직의 워크스페이스
    (GET /admin/v1/spaces — 100개씩 Notion 커서로). 노출 탐지는 내부 연결 토큰의 워크스페이스에만 든다

    Args:
        connection: 초안 연결 (purposes, discovery_cursor는 Notion의 다음 쪽 커서)
        secrets: 풀린 자격증명
        context: 점검 맥락

    Returns:
        tuple: (대상 목록, 'COMPLETE' 또는 'PARTIAL', 다음 커서 또는 None)

    Raises:
        OnboardingValueError: NOTION_CONNECTION_WORKSPACE_UNKNOWN·NOTION_WORKSPACES_UNAVAILABLE(목록을 읽지 못함)·
            NOTION_WORKSPACES_INVALID·NOTION_NO_WORKSPACES(찾은 워크스페이스가 없다)
    """
    cursor = connection.get("discovery_cursor")
    if cursor is not None and not (isinstance(cursor, str) and _CURSOR.fullmatch(cursor)):
        raise OnboardingValueError("NOTION_WORKSPACES_INVALID")
    token, org = _tokens(secrets)
    purposes = list(connection.get("purposes") or [])
    client = context.http_client()
    try:
        own = _own_workspace(client, token) if token else None
        roots = [] if own is None or cursor else [_root(own[0], own[1], purposes, own[0])]
        if not org:
            return [root for root in roots if root], "COMPLETE", None
        result = _ask(client, org, "/v1/spaces", org=True, params={"page_size": 100, **({"start_cursor": cursor} if cursor else {})})
        if result[0] != "GRANTED":
            raise OnboardingValueError("NOTION_WORKSPACES_UNAVAILABLE")
        body = json_body(result[2])
        rows = body.get("results") if isinstance(body, dict) else None
        more = body.get("has_more") if isinstance(body, dict) else None
        following = body.get("next_cursor") if isinstance(body, dict) else None
        if (not isinstance(rows, list) or len(rows) > 100 or type(more) is not bool
                or more and not (isinstance(following, str) and _CURSOR.fullmatch(following))):
            raise OnboardingValueError("NOTION_WORKSPACES_INVALID")
        for row in rows:
            workspace = row.get("id") if isinstance(row, dict) else None
            if isinstance(workspace, str) and _WORKSPACE.fullmatch(workspace) and not (own and workspace == own[0] and not cursor):
                name = row.get("name")
                roots.append(_root(workspace, name if isinstance(name, str) and name else workspace, purposes, own and own[0]))
        roots = [root for root in roots if root]
        if not cursor and not roots:
            raise OnboardingValueError("NOTION_NO_WORKSPACES")
        return roots, "PARTIAL" if more else "COMPLETE", following if more else None
    finally:
        client.close()


def check(connection, purpose, secrets, context):
    """
    워크스페이스 하나의 권한 확인: exposure는 콘텐츠 읽기·공유된 페이지(검색 한 건), inventory는 개인 액세스 토큰 목록 한 쪽

    Args:
        connection: SaaS·클라우드 연결 (target.workspace, edition)
        purpose: 용도 (exposure·inventory)
        secrets: 연결 비밀
        context: 온보딩 맥락

    Returns:
        list[dict]: 권한 확인 항목
    """
    if purpose not in ("exposure", "inventory"):
        raise OnboardingValueError("NOTION_PURPOSE_INVALID")
    token, org = _tokens(secrets)
    if purpose == "exposure":
        return _exposure_check(token, context)
    if not org:
        return [{"permission": "personal_access_tokens_read", "status": "MISSING", "detail": "NOTION_ORG_TOKEN_REQUIRED"}]
    client = context.http_client()
    try:
        workspace = connection["target"]["workspace"]
        return [item("personal_access_tokens_read", _ask(client, org, f"/v1/spaces/{workspace}/personal_access_tokens", org=True,
                                                         params={"page_size": 1}))]
    finally:
        client.close()


def _exposure_check(token, context) -> list[dict]:
    """
    콘텐츠 읽기 권한과 공유된 페이지 수(검색 쪽을 넘기며 _SHARED_PAGES_MAX_REQUESTS쪽까지 — 넘으면 "1000+"를 답의 found
    shared_pages에). 내부 연결 토큰이 없으면 MISSING NOTION_INTERNAL_CONNECTION_REQUIRED

    부모 페이지에 연결을 넣으면 그 아래 페이지도 연결에 보인다(https://developers.notion.com/docs/authorization — "giving
    access to a parent page will provide access to all available child pages"). 그래서 0개면 맨 위 페이지에 한 번 넣으라고 안내한다.
    """
    if not token:
        return [{"permission": "read_content", "status": "MISSING", "detail": "NOTION_INTERNAL_CONNECTION_REQUIRED"},
                {"permission": "pages_shared", "status": "NOT_REPORTED", "detail": "NOTION_INTERNAL_CONNECTION_REQUIRED"}]
    client = context.http_client()
    try:
        ask = _prober(client, token)
        headers = {"Authorization": "Bearer " + token, "Notion-Version": CONTENT_VERSION}
        result = ask("POST", ORIGIN + "/v1/search", headers=headers, json={"page_size": 100})
        if result[0] != "GRANTED":
            return [item("read_content", result),
                    {"permission": "pages_shared", "status": "NOT_REPORTED", "detail": result[1]}]
        body, count, more = json_body(result[2]) or {}, 0, False
        for asked in range(1, _SHARED_PAGES_MAX_REQUESTS + 1):
            rows = body.get("results") if isinstance(body, dict) else None
            count += len(rows) if isinstance(rows, list) else 0
            following = body.get("next_cursor") if isinstance(body, dict) else None
            more = body.get("has_more") is True and isinstance(following, str) and bool(_CURSOR.fullmatch(following))
            if not more or asked == _SHARED_PAGES_MAX_REQUESTS:
                break
            page = ask("POST", ORIGIN + "/v1/search", headers=headers, json={"page_size": 100, "start_cursor": following})
            if page[0] != "GRANTED":
                break  # 센 데까지만 보인다("…+")
            body = json_body(page[2]) or {}
        if not count:
            return [item("read_content", result),
                    {"permission": "pages_shared", "status": "MISSING", "detail": "NO_PAGE_SHARED_WITH_INTEGRATION"}]
        return [item("read_content", result),
                {"permission": "pages_shared", "status": "GRANTED", "found": {"shared_pages": [f"{count}+" if more else str(count)]}},
                _comments_check(ask, headers, (json_body(result[2]) or {}).get("results") or [])]
    finally:
        client.close()


def _comments_check(ask, headers, rows) -> dict:
    """
    "댓글 읽기" 기능: 공유된 첫 페이지의 댓글 한 쪽(GET /v1/comments). 403이면 MISSING NOTION_COMMENTS_CAPABILITY_OFF(막지 않는
    항목 — 그때 수집은 댓글을 읽지 않는다). 근거: https://developers.notion.com/reference/list-comments(그 기능이 있어야 하고 없으면 403)
    """
    first = next((row.get("id") for row in rows if isinstance(row, dict) and isinstance(row.get("id"), str)), None)
    if not first:
        return {"permission": "read_comments", "status": "NOT_REPORTED", "detail": "NO_PAGE_SHARED_WITH_INTEGRATION"}
    answer = ask("GET", ORIGIN + "/v1/comments", headers=headers, params={"block_id": first, "page_size": 1})
    if answer[0] == "MISSING":
        return {"permission": "read_comments", "status": "MISSING", "detail": "NOTION_COMMENTS_CAPABILITY_OFF"}
    return item("read_comments", answer)


def inventory_spec(connection, plan):
    """
    발급 목록 수집 설정(하위 수집): 워크스페이스의 개인 액세스 토큰을 계획의 주기로

    Args:
        connection: SaaS·클라우드 연결 (target.workspace)
        plan: 계획 (schedule_minutes)

    Returns:
        dict: schema 2 수집 설정
    """
    workspace = connection["target"]["workspace"]
    return {"schema_version": 2, "provider": "notion", "name": f"Notion · {workspace} · tokens", "origin": ORIGIN,
            "edition": "cloud", "scopes": [{"kind": "workspace", "id": workspace}], "capabilities": ["inventory"],
            "auth_type": "bearer", "options": {"mode": "inventory"},
            "schedule_minutes": plan.get("schedule_minutes", COLLECTION_DEFAULT_MINUTES)}


def children(connection, purpose, plan):
    """
    SaaS·클라우드 연결이 만들 하위 수집(워크스페이스마다): exposure는 콘텐츠 원천(내부 연결 토큰), inventory는 발급 목록 수집(조직 토큰)

    Args:
        connection: SaaS·클라우드 연결
        purpose: 용도
        plan: 연결 계획

    Returns:
        list[dict]: 하위 수집 정의
    """
    if purpose == "exposure":
        workspace = (connection.get("target") or {}).get("workspace")
        options = source_option.options_from_plan(plan)
        return [{"kind": "content", "purpose": purpose, "source_type": "notion",
                 "name": f"Notion · {workspace}" if workspace else "Notion", "config": {"options": options} if options else {},
                 "secret_slots": {"secret_ref": "credential"}}]
    if purpose == "inventory":
        return [{"kind": "metadata", "purpose": purpose, "spec": inventory_spec(connection, plan),
                 "secret_slots": {"token": "org_token"}}]
    raise OnboardingValueError("NOTION_PURPOSE_INVALID")
