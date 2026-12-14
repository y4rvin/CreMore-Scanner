"""
연결 마법사의 Gitea와 Forgejo(cremore.engine.onboarding) — 카드 둘(연결 종류 gitea·forgejo), 코드는 하나(같은 API).
자체 운영 서버 하나, 판 하나, 기능은 노출 탐지 하나. 연결·대상 이름은 고른 카드의 서비스 이름을 따른다

1. 대상: 서버 주소(url — scheme 없이 적으면 https, 포트·하위 경로 받음, 링크 로컬·메타데이터 주소는 거절, 평문 http는 확인 칸
   insecure_http를 체크한 연결만). 인증 전에 받는다(auth_first — 찾을 대상은 그 서버 하나)
2. 자격: 접근 토큰 하나(봉인 역할 credential). 권한은 저장소 읽기(read:repository)만
3. 인증: 서버 판(/api/v1/version — 그 주소가 Gitea·Forgejo인지)과 토큰으로 저장소 목록 한 쪽
4. 권한 확인: read_repository(토큰에 보이는 저장소가 있는가)와 history(막지 않음 — 저장소 하나의 git 능력 알림이 프로토콜 v2인가.
   아니면 예전 커밋 검사만 건너뛴다)
5. 하위 수집: 콘텐츠 원천 gitea(두 카드 모두 — 서버 주소·평문 확인·연결 고급 설정)
"""

from __future__ import annotations

from urllib.parse import urlsplit

from cremore.engine.collector.collector_base_engine import CollectorError
from cremore.engine.gitea.api_engine import TOKEN, GiteaApi
from cremore.engine.source.git_host_collector_sync import server_url
from cremore.engine.source.source_option_engine import options_from_plan, plan_fields

EDITION = "standard"
NAMES = {"gitea": "Gitea", "forgejo": "Forgejo"}


def _descriptor(provider: str) -> dict:
    """카드 하나(gitea·forgejo)의 연결 마법사 descriptor — 이름만 다르다"""
    name = NAMES[provider]
    return {
        "provider": provider,
        "label": name, "label_ko": name,
        "category": "code",
        "editions": [{"id": EDITION, "label": f"{name} (self-hosted)", "label_ko": f"{name}(자체 운영)"}],
        "target": [
            {"name": "url", "label": "Server address (https://git.example.com)", "label_ko": "서버 주소(https://git.example.com)",
             "kind": "text", "required": True},
            {"name": "insecure_http", "label": "Read over an unencrypted connection (http://)",
             "label_ko": "암호화되지 않은 연결(http://)로 읽기", "kind": "bool",
             "description": "Only for a server without HTTPS. The access token and files travel unencrypted.",
             "description_ko": "HTTPS가 없는 서버에만 씁니다. 접근 토큰과 파일이 암호화되지 않은 채 오갑니다."}],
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
                    {"id": "read_repository", "label": "Read repositories (read:repository)",
                     "label_ko": "저장소 읽기(read:repository)"},
                    {"id": "history", "label": "Download earlier commits (git protocol v2 — earlier commits are skipped without it)",
                     "label_ko": "예전 커밋 받기(git 프로토콜 v2 — 없으면 예전 커밋은 건너뜁니다)", "required": False}],
                "plan": [field for field in plan_fields() if field["name"] in ("requests_per_second", "max_file_mib")]}},
        "auth_methods": [
            {"id": "access_token", "label": "Access token", "label_ko": "접근 토큰", "renewal": "NONE",
             "purposes": ["exposure"], "auth_first": {"context": ["url", "insecure_http"]},
             "fields": [{"name": "token", "label": "Access token", "label_ko": "접근 토큰", "kind": "secret", "secret": True}]}],
    }


DESCRIPTORS = [_descriptor("gitea"), _descriptor("forgejo")]


class OnboardingValueError(ValueError):
    """온보딩 입력을 받아들일 수 없음(오류 코드)"""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def target(provider, edition, values):
    """
    연결 대상: 정규화한 서버 주소. 평문 http는 insecure_http 체크가 있어야 하고 대상에 insecure_http 참으로 남는다

    Raises:
        OnboardingValueError: GIT_HOST_URL_INVALID(주소)·GIT_HOST_PLAIN_HTTP_UNCONFIRMED(http인데 체크 없음)

    Examples:
        ("gitea", "standard", {"url": "git.corp:8443/gitea/"}) -> {"url": "https://git.corp:8443/gitea"}
        ("gitea", "standard", {"url": "git.lan:3000", "insecure_http": True}) -> {"url": "http://git.lan:3000", "insecure_http": True}
    """
    try:
        url = server_url(values.get("url"), plain=values.get("insecure_http") is True)
    except ValueError as exc:
        raise OnboardingValueError(str(exc)) from None
    return {"url": url, **({"insecure_http": True} if url.startswith("http://") else {})}


# 인증 전 맥락도 서버 주소(와 평문 확인)뿐이므로 target을 그대로 쓴다
auth_context = target


def credential(provider, method, fields):
    """
    접근 토큰을 봉인할 자격으로({"credential": {"token"}})

    Raises:
        OnboardingValueError: GIT_HOST_TOKEN_INVALID(비었거나 공백·제어 문자가 있음)
    """
    token = str(fields.get("token") or "").strip()
    if not TOKEN.fullmatch(token):
        raise OnboardingValueError("GIT_HOST_TOKEN_INVALID")
    return {"credential": {"token": token}}


def _api(connection, secrets, context) -> GiteaApi:
    return GiteaApi(context.http_client(), connection["target"]["url"], (secrets.get("credential") or {}).get("token") or "")


def _refused(adapter: GiteaApi) -> dict | None:
    """서버 판(그 주소가 Gitea·Forgejo인가)과 토큰의 저장소 목록 한 쪽: 되면 None, 아니면 MISSING 항목(닿지 않으면 CollectorError)"""
    if adapter.version() is None:  # 로그인해야 보이는 서버(REQUIRE_SIGNIN_VIEW)는 토큰을 붙여 다시 묻는다
        return {"status": "MISSING", "detail": "GIT_HOST_ADDRESS_WRONG"}
    status = adapter.get("api/v1/repos/search", {"limit": 1}).status_code
    if status == 401:
        return {"status": "MISSING", "detail": "GIT_HOST_TOKEN_REJECTED"}
    if status == 403:
        return {"status": "MISSING", "detail": "GIT_HOST_SCOPE_MISSING"}
    if status != 200:
        return {"status": "MISSING", "detail": "GIT_HOST_ADDRESS_WRONG"}
    return None


def _unreached(exc: CollectorError) -> dict:
    """요청이 닿지 못한 까닭: 주소가 닿으면 안 되는 곳으로 풀리면 그 코드(주소를 고친다), 그 밖은 닿지 않음"""
    if exc.code == "GIT_HOST_ADDRESS_REFUSED":
        return {"status": "MISSING", "detail": exc.code}
    return {"status": "ERROR", "detail": "GIT_HOST_UNREACHABLE"}


def authenticate(connection, secrets, context):
    """
    서버 판과 토큰의 저장소 목록 한 쪽만 읽어 봄

    Returns:
        dict: {"status": "GRANTED", "subject": 서버 주소}, 거절·범위 부족·주소 틀림은 MISSING, 닿지 않으면 ERROR와 그 코드
    """
    adapter = _api(connection, secrets, context)
    try:
        refused = _refused(adapter)
    except CollectorError as exc:
        return _unreached(exc)
    finally:
        adapter.client.close()
    return refused or {"status": "GRANTED", "subject": connection["target"]["url"]}


def _name(url: str, provider: str | None) -> str:
    """대상 이름: 고른 카드의 서비스 이름 · 서버 주소(https:// 없이)"""
    host = urlsplit(url).netloc + urlsplit(url).path
    label = NAMES.get(provider or "", NAMES["gitea"])
    return f"{label} · {host}" if host else label


def discover(connection, secrets, context):
    """
    연결 대상 후보: 입력한 서버 하나(이름은 고른 카드의 서비스 — Gitea 또는 Forgejo). 서버에 묻지 않는다(인증 확인이 이미 읽었다)

    Returns:
        tuple: ([{"target", "label"}], "COMPLETE")
    """
    given = connection["target"]
    selected = {"url": given["url"], **({"insecure_http": True} if given.get("insecure_http") is True else {})}
    return [{"target": selected, "label": _name(given["url"], connection.get("provider"))}], "COMPLETE"


def _protocol_v2(adapter: GiteaApi, repository: str) -> dict:
    """저장소 하나의 git 능력 알림이 프로토콜 v2인지(이력 받기에 필요)"""
    from cremore.engine.collector import git_pack_engine as git_pack
    from cremore.engine.collector.clone_disk_engine import CloneUnavailableError

    try:
        git_pack.ls_refs(adapter.client, adapter.git_url(repository), adapter.git_auth())
    except CloneUnavailableError as exc:
        if exc.detail in ("HTTP 401", "HTTP 403", "HTTP 404"):  # API는 읽히는데 git만 거절: git HTTP를 끈 서버·git 범위 없는 토큰
            return {"status": "MISSING", "detail": "GIT_HOST_GIT_DENIED"}
        if exc.detail in ("PROTOCOL_VERSION", "PROTOCOL"):
            return {"status": "MISSING", "detail": "GIT_HOST_PROTOCOL_V2_MISSING"}
        return {"status": "ERROR", "detail": "GIT_HOST_UNREACHABLE"}
    return {"status": "GRANTED"}


def _writable(adapter, repository: str) -> bool:
    """토큰이 그 저장소에 쓰기(push)도 되는지 — 쓰기 능력 알림을 읽기만 한다(git_pack_engine.writable). 모르면 거짓"""
    from cremore.engine.collector import git_pack_engine as git_pack

    return git_pack.writable(adapter.client, adapter.git_url(repository), adapter.git_auth()) is True


def check(connection, purpose, secrets, context):
    """
    노출 탐지 권한 확인: read_repository(토큰에 보이는 저장소가 있는가)와 history(첫 저장소의 git 프로토콜 v2 — 막지 않음)

    Returns:
        list[dict]: 권한 확인 항목
    """
    adapter = _api(connection, secrets, context)
    try:
        refused = _refused(adapter)
        if refused:
            return [{"permission": "read_repository", **refused}, {"permission": "history", **refused}]
        rows, _complete = adapter.repositories(1)
        if not rows:
            return [{"permission": "read_repository", "status": "MISSING", "detail": "GIT_HOST_NO_REPOSITORIES"},
                    {"permission": "history", "status": "NOT_REPORTED"}]
        history = _protocol_v2(adapter, rows[0]["full_name"])
        broader = _writable(adapter, rows[0]["full_name"])
    except CollectorError as exc:
        if exc.code in ("GIT_HOST_TOKEN_REJECTED", "GIT_HOST_SCOPE_MISSING"):
            row = {"status": "MISSING", "detail": exc.code}
            return [{"permission": "read_repository", **row}, {"permission": "history", **row}]
        row = _unreached(exc)
        return [{"permission": "read_repository", **row}, {"permission": "history", **row}]
    finally:
        adapter.client.close()
    read = {"permission": "read_repository", "status": "GRANTED",
            **({"detail": "GIT_HOST_TOKEN_BROADER_THAN_NEEDED"} if broader else {})}
    return [read, {"permission": "history", **history}]


def children(connection, purpose, plan):
    """
    하위 수집: 콘텐츠 원천 gitea 하나(Forgejo 카드도 — 이름만 Forgejo)

    Returns:
        list[dict]: 하위 수집 정의
    """
    from cremore.engine.gitea.source_engine import SOURCE_TYPE

    target_ = connection.get("target") or {}
    options = options_from_plan(plan)
    config = {"url": target_.get("url"), **({"insecure_http": True} if target_.get("insecure_http") is True else {}),
              **({"options": options} if options else {})}
    return [{"kind": "content", "purpose": "exposure", "source_type": SOURCE_TYPE,
             "name": _name(str(target_.get("url") or ""), connection.get("provider")), "config": config, "secret_slots": {"secret_ref": "credential"}}]
