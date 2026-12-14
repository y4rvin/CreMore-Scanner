"""
연결 마법사의 Bitbucket(cremore.engine.onboarding) — 판 둘(Bitbucket Cloud·Bitbucket Data Center), 기능은 노출 탐지 하나

1. 대상: Cloud는 워크스페이스(bitbucket.org/<워크스페이스>의 이름), Data Center는 서버 주소(scheme 없이 적으면 https, 포트·하위 경로
   받음, 평문 http는 확인 칸 insecure_http). 인증 전에 받는다(auth_first)
2. 자격: 읽기 토큰 하나(봉인 역할 credential). Cloud는 워크스페이스·프로젝트·저장소 접근 토큰(Repository Read) 또는 API 토큰
   (read:repository:bitbucket), Data Center는 HTTP 접근 토큰(프로젝트·저장소 읽기)
3. 인증: 저장소 목록 한 쪽(Data Center는 먼저 /application-properties로 그 주소가 Bitbucket인지)
4. 권한 확인: read_repository(보이는 저장소가 있는가)와 history(막지 않음 — 첫 저장소의 git 프로토콜 v2)
5. 하위 수집: 콘텐츠 원천 bitbucket(판·워크스페이스 또는 서버 주소·연결 고급 설정)
"""

from __future__ import annotations

from urllib.parse import urlsplit

from cremore.engine.bitbucket.api_engine import (
    TOKEN,
    WORKSPACE,
    BitbucketCloudApi,
    BitbucketDataCenterApi,
)
from cremore.engine.collector.collector_base_engine import CollectorError
from cremore.engine.source.git_host_collector_sync import server_url
from cremore.engine.source.source_option_engine import options_from_plan, plan_fields
from cremore.utils.http_client import HTTPResponseTooLargeError

CLOUD, DATA_CENTER = "cloud", "data_center"
DESCRIPTORS = [{
    "provider": "bitbucket",
    "label": "Bitbucket", "label_ko": "Bitbucket",
    "category": "code",
    "editions": [{"id": CLOUD, "label": "Bitbucket Cloud", "label_ko": "Bitbucket Cloud"},
                 {"id": DATA_CENTER, "label": "Bitbucket Data Center (self-hosted)",
                  "label_ko": "Bitbucket Data Center(자체 운영)"}],
    "target": [
        {"name": "workspace", "label": "Workspace (bitbucket.org/<workspace>)", "label_ko": "워크스페이스(bitbucket.org/<워크스페이스>)",
         "kind": "text", "required": True, "editions": [CLOUD]},
        {"name": "url", "label": "Server address (https://bitbucket.example.com)",
         "label_ko": "서버 주소(https://bitbucket.example.com)", "kind": "text", "required": True, "editions": [DATA_CENTER]},
        {"name": "insecure_http", "label": "Read over an unencrypted connection (http://)",
         "label_ko": "암호화되지 않은 연결(http://)로 읽기", "kind": "bool", "editions": [DATA_CENTER],
         "description": "Only for a server without HTTPS. The token and files travel unencrypted.",
         "description_ko": "HTTPS가 없는 서버에만 씁니다. 토큰과 파일이 암호화되지 않은 채 오갑니다."}],
    "purposes": {
        "exposure": {
            "feature_label": "Find exposed credentials in repositories",
            "feature_label_ko": "저장소에서 노출된 키·토큰 찾기",
            "scans": [{"id": "files", "label": "Repository files", "label_ko": "저장소 파일",
                       "description": "Files of the chosen repositories at the latest commit, then each push.",
                       "description_ko": "고른 저장소의 최신 커밋 파일, 그 뒤로는 push마다 바뀐 파일을 읽습니다."},
                      {"id": "history", "label": "Earlier commits", "label_ko": "예전 커밋",
                       "description": "Every branch's earlier commits, read once from a downloaded copy.",
                       "description_ko": "브랜치마다 예전 커밋을 받은 사본에서 한 번 읽습니다."}],
            "permissions": [
                {"id": "read_repository", "label": "Read repositories (repository read)", "label_ko": "저장소 읽기"},
                {"id": "history", "label": "Download earlier commits (git protocol v2 — earlier commits are skipped without it)",
                 "label_ko": "예전 커밋 받기(git 프로토콜 v2 — 없으면 예전 커밋은 건너뜁니다)", "required": False}],
            "plan": [field for field in plan_fields() if field["name"] in ("requests_per_second", "max_file_mib")]}},
    "auth_methods": [
        {"id": "access_token", "label": "Access token", "label_ko": "접근 토큰", "renewal": "EXPIRES",
         "purposes": ["exposure"], "auth_first": {"context": ["workspace", "url", "insecure_http"]},
         "fields": [{"name": "token", "label": "Access token", "label_ko": "접근 토큰", "kind": "secret", "secret": True}]}],
}]


class OnboardingValueError(ValueError):
    """온보딩 입력을 받아들일 수 없음(오류 코드)"""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def target(provider, edition, values):
    """
    연결 대상: Cloud {workspace — 소문자}, Data Center {url — 정규화, insecure_http}

    Raises:
        OnboardingValueError: GIT_HOST_WORKSPACE_INVALID·GIT_HOST_URL_INVALID·GIT_HOST_PLAIN_HTTP_UNCONFIRMED

    Examples:
        ("bitbucket", "cloud", {"workspace": "Acme"}) -> {"workspace": "acme"}
        ("bitbucket", "data_center", {"url": "bb.corp:7990"}) -> {"url": "https://bb.corp:7990"}
    """
    if edition == CLOUD:
        workspace = str(values.get("workspace") or "").strip().lower().removeprefix("https://bitbucket.org/").strip("/")
        if not WORKSPACE.fullmatch(workspace):
            raise OnboardingValueError("GIT_HOST_WORKSPACE_INVALID")
        return {"workspace": workspace}
    try:
        url = server_url(values.get("url"), plain=values.get("insecure_http") is True)
    except ValueError as exc:
        raise OnboardingValueError(str(exc)) from None
    return {"url": url, **({"insecure_http": True} if url.startswith("http://") else {})}


def auth_context(provider, edition, values):
    """인증 전 맥락도 대상과 같다"""
    return target(provider, edition, values)


def credential(provider, method, fields):
    """
    읽기 토큰을 봉인할 자격으로({"credential": {"token"}})

    Raises:
        OnboardingValueError: GIT_HOST_TOKEN_INVALID(비었거나 공백·제어 문자가 있음)
    """
    token = str(fields.get("token") or "").strip()
    if not TOKEN.fullmatch(token):
        raise OnboardingValueError("GIT_HOST_TOKEN_INVALID")
    return {"credential": {"token": token}}


def _api(connection, secrets, context):
    token, given = (secrets.get("credential") or {}).get("token") or "", connection["target"]
    if given.get("workspace"):
        return BitbucketCloudApi(context.http_client(), given["workspace"], token)
    return BitbucketDataCenterApi(context.http_client(), given["url"], token)


def _refused(adapter) -> tuple[dict | None, list]:
    """그 주소가 Bitbucket인지(Data Center)와 저장소 목록 한 쪽: (MISSING 항목 또는 None, 첫 저장소들)"""
    if isinstance(adapter, BitbucketDataCenterApi):
        try:
            response = adapter.get("rest/api/latest/application-properties", auth=False)
        except HTTPResponseTooLargeError:
            response = None
        try:  # 답의 모양만 본다(요청 예산·세션 확인의 오류는 그대로 올린다)
            known = response is not None and response.status_code == 200 and \
                "bitbucket" in str(response.json().get("displayName") or "").lower()
        except (ValueError, AttributeError):
            known = False
        if not known:
            return {"status": "MISSING", "detail": "GIT_HOST_ADDRESS_WRONG"}, []
    try:
        rows, _complete = adapter.repositories(1)
    except CollectorError as exc:
        if exc.code in ("GIT_HOST_TOKEN_REJECTED", "GIT_HOST_SCOPE_MISSING", "GIT_HOST_WORKSPACE_NOT_FOUND"):
            return {"status": "MISSING", "detail": exc.code}, []
        raise
    return None, rows


def _unreached(exc: CollectorError) -> dict:
    """요청이 닿지 못한 까닭: 주소가 닿으면 안 되는 곳으로 풀리면 그 코드(주소를 고친다), 그 밖은 닿지 않음"""
    if exc.code == "GIT_HOST_ADDRESS_REFUSED":
        return {"status": "MISSING", "detail": exc.code}
    return {"status": "ERROR", "detail": "GIT_HOST_UNREACHABLE"}


def authenticate(connection, secrets, context):
    """
    저장소 목록 한 쪽만 읽어 봄

    Returns:
        dict: {"status": "GRANTED", "subject": 범위}, 거절·권한 없음·워크스페이스 없음·주소 틀림은 MISSING, 닿지 않으면 ERROR
    """
    adapter = _api(connection, secrets, context)
    try:
        refused, _rows = _refused(adapter)
    except CollectorError as exc:
        return _unreached(exc)
    finally:
        adapter.client.close()
    return refused or {"status": "GRANTED", "subject": _name(connection["target"])}


def _name(given: dict) -> str:
    if given.get("workspace"):
        return f"Bitbucket · {given['workspace']}"
    parts = urlsplit(str(given.get("url") or ""))
    return f"Bitbucket · {parts.netloc}{parts.path}"


def discover(connection, secrets, context):
    """
    연결 대상 후보: 입력한 워크스페이스·서버 하나

    Returns:
        tuple: ([{"target", "label"}], "COMPLETE")
    """
    given = connection["target"]
    keys = ("workspace", "url", "insecure_http")
    return [{"target": {k: given[k] for k in keys if given.get(k)}, "label": _name(given)}], "COMPLETE"


def check(connection, purpose, secrets, context):
    """
    노출 탐지 권한 확인: read_repository(보이는 저장소가 있는가)와 history(첫 저장소의 git 프로토콜 v2 — 막지 않음)

    Returns:
        list[dict]: 권한 확인 항목
    """
    from cremore.engine.collector import git_pack_engine as git_pack
    from cremore.engine.collector.clone_disk_engine import CloneUnavailableError

    adapter = _api(connection, secrets, context)
    try:
        refused, rows = _refused(adapter)
        if refused:
            return [{"permission": "read_repository", **refused}, {"permission": "history", **refused}]
        if not rows:
            return [{"permission": "read_repository", "status": "MISSING", "detail": "GIT_HOST_NO_REPOSITORIES"},
                    {"permission": "history", "status": "NOT_REPORTED"}]
        broader = False
        try:
            git_pack.ls_refs(adapter.client, adapter.git_url(rows[0]["full_name"]), adapter.git_auth())
            history = {"status": "GRANTED"}
            broader = git_pack.writable(adapter.client, adapter.git_url(rows[0]["full_name"]), adapter.git_auth()) is True
        except CloneUnavailableError as exc:
            history = ({"status": "MISSING", "detail": "GIT_HOST_GIT_DENIED"} if exc.detail in ("HTTP 401", "HTTP 403", "HTTP 404")
                       else {"status": "MISSING", "detail": "GIT_HOST_PROTOCOL_V2_MISSING"}
                       if exc.detail in ("PROTOCOL_VERSION", "PROTOCOL") else {"status": "ERROR", "detail": "GIT_HOST_UNREACHABLE"})
    except CollectorError as exc:
        row = _unreached(exc)
        return [{"permission": "read_repository", **row}, {"permission": "history", **row}]
    finally:
        adapter.client.close()
    read = {"permission": "read_repository", "status": "GRANTED",
            **({"detail": "GIT_HOST_TOKEN_BROADER_THAN_NEEDED"} if history["status"] == "GRANTED" and broader else {})}
    return [read, {"permission": "history", **history}]


def children(connection, purpose, plan):
    """
    하위 수집: 콘텐츠 원천 bitbucket 하나

    Returns:
        list[dict]: 하위 수집 정의
    """
    from cremore.engine.bitbucket.source_engine import SOURCE_TYPE

    given = connection.get("target") or {}
    options = options_from_plan(plan)
    if given.get("workspace"):
        config = {"edition": CLOUD, "workspace": given["workspace"]}
    else:
        config = {"edition": DATA_CENTER, "url": given.get("url"),
                  **({"insecure_http": True} if given.get("insecure_http") is True else {})}
    config |= {"options": options} if options else {}
    return [{"kind": "content", "purpose": "exposure", "source_type": SOURCE_TYPE, "name": _name(given), "config": config,
             "secret_slots": {"secret_ref": "credential"}}]
