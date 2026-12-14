"""
연결 마법사의 Jenkins(cremore.engine.onboarding) — 자체 운영 Jenkins 서버 하나, 판 하나, 기능은 노출 탐지 하나

1. 대상: 서버 주소(url — scheme 없이 적으면 https, 포트·하위 경로 받음, 링크 로컬·메타데이터 주소는 거절, 평문 http는 확인 칸
   insecure_http를 체크한 연결만). 인증 전에 받는다(auth_first — 찾을 대상은 그 서버 하나)
2. 자격: Jenkins 사용자와 그 사용자의 API 토큰(봉인 역할 credential — 두 칸을 함께 봉인한다). 요청마다 Basic으로 싣는다
   (https://www.jenkins.io/doc/book/system-administration/authenticating-scripted-clients/)
3. 인증: 토큰 주인(me/api/json)만 읽어 본다
4. 권한 확인: read_jobs(토큰 주인 me/api/json, 서버 맨 위 작업 한 쪽 — 보이는 작업이 없으면 MISSING)와 read_config(막지 않음 —
   작업 하나의 config.xml, 거절이면 작업 설정은 건너뛴다: Job/ExtendedRead — https://www.jenkins.io/blog/2020/05/25/read-only-jenkins-announcement/)
5. 하위 수집: 콘텐츠 원천 jenkins(서버 주소·평문 확인·연결 고급 설정·산출물 저장소 주소)
6. 산출물 저장소 주소(노출 탐지 계획 artifact_hosts — 선택, 연결 뒤에도 기능 설정에서 고친다): Artifact Manager on S3처럼 산출물
   받기를 서명한 임시 주소로 넘기는 저장소의 origin. 수집기는 여기 적은 곳으로만 따라가고, 송신 허용 목록에도 오른다
"""

from __future__ import annotations

from urllib.parse import quote

from cremore.engine.collector.collector_base_engine import CollectorError
from cremore.engine.jenkins import call_engine
from cremore.engine.jenkins.build_collector_sync import instance
from cremore.engine.source.source_option_engine import options_from_plan, plan_fields
from cremore.utils.http_client import HTTPResponseTooLargeError

EDITION = "standard"
# 권한 확인이 작업 설정을 읽어 볼 작업을 찾으며 내려가는 폴더 쪽 수 상한
_PROBE_PAGES = 10
# 권한 확인이 산출물 저장소 주소를 찾으려고 보는 맨 위 작업 수
_STORAGE_JOBS = 5
DESCRIPTORS = [{
    "provider": "jenkins",
    "label": "Jenkins", "label_ko": "Jenkins",
    "category": "code",
    "editions": [{"id": EDITION, "label": "Jenkins (self-hosted)", "label_ko": "Jenkins(자체 운영)"}],
    "target": [
        {"name": "url", "label": "Jenkins address (https://jenkins.example.com/jenkins)",
         "label_ko": "Jenkins 주소(https://jenkins.example.com/jenkins)", "kind": "text", "required": True},
        # 평문 http Jenkins: 관리자가 체크해야 http://로 읽는다(JENKINS_PLAIN_HTTP_UNCONFIRMED)
        {"name": "insecure_http", "label": "Read over an unencrypted connection (http://)",
         "label_ko": "암호화되지 않은 연결(http://)로 읽기", "kind": "bool",
         "description": "Only for a Jenkins without HTTPS. The API token and build logs travel unencrypted.",
         "description_ko": "HTTPS가 없는 Jenkins에만 씁니다. API 토큰과 빌드 로그가 암호화되지 않은 채 오갑니다."}],
    "purposes": {
        "exposure": {
            "feature_label": "Find exposed credentials in build logs and artifacts",
            "feature_label_ko": "빌드 로그·산출물에서 노출된 키·토큰 찾기",
            "scans": [{"id": "builds", "label": "Build logs and parameters", "label_ko": "빌드 로그·매개변수",
                       "description": "Every build left in the jobs you choose, then each new build.",
                       "description_ko": "고른 작업에 남은 빌드 전부, 그 뒤로는 새 빌드마다 읽습니다."},
                      {"id": "artifacts", "label": "Build artifacts", "label_ko": "빌드 산출물",
                       "description": ("Reads each artifact (APK, zip, executables and more) to the end. Skipped without Run/Artifacts; "
                                       "artifacts kept in external storage need its address."),
                       "description_ko": ("산출물(APK·zip·실행 파일 등)을 끝까지 읽습니다. Run/Artifacts 권한이 없으면 건너뛰고, "
                                          "외부 저장소에 둔 산출물은 그 저장소 주소를 적어야 읽습니다.")},
                      {"id": "job_config", "label": "Job settings (config.xml)", "label_ko": "작업 설정(config.xml)",
                       "description": "Skipped when the user cannot read job settings.",
                       "description_ko": "그 사용자가 작업 설정을 읽지 못하면 건너뜁니다."}],
            "permissions": [
                {"id": "read_jobs", "label": "Read jobs and builds (Overall/Read, Job/Read)",
                 "label_ko": "작업·빌드 읽기(Overall/Read·Job/Read)"},
                {"id": "read_config", "label": "Read job settings (Job/ExtendedRead — job settings are skipped without it)",
                 "label_ko": "작업 설정 읽기(Job/ExtendedRead — 없으면 작업 설정은 건너뜁니다)", "required": False}],
            "plan": [*(field for field in plan_fields() if field["name"] == "max_file_mib"),
                     # 산출물을 외부 저장소(Artifact Manager on S3 등)에 두는 Jenkins: 받기를 넘겨받을 저장소 주소(비면 그 산출물은 읽지 않음)
                     {"name": "artifact_hosts", "kind": "list", "item_kind": "host", "suggest_found": True,
                      "label": "Artifact storage addresses (only when Jenkins keeps build artifacts in S3 or similar)",
                      "label_ko": "산출물 저장소 주소(Jenkins가 빌드 산출물을 S3 등에 둘 때만)",
                      "hint": "my-bucket.s3.ap-northeast-2.amazonaws.com",
                      "description": ("Jenkins hands artifact downloads to these addresses with a temporary signed link. "
                                      "CreMore follows only the addresses listed here and does not send the Jenkins token there."),
                      "description_ko": ("Jenkins가 산출물 받기를 서명한 임시 주소로 넘기는 저장소입니다. 여기 적은 주소로만 따라가 "
                                         "받고, Jenkins 토큰은 그쪽에 보내지 않습니다.")}]}},
    "auth_methods": [
        {"id": "api_token", "label": "User and API token", "label_ko": "사용자·API 토큰", "renewal": "NONE",
         "purposes": ["exposure"], "auth_first": {"context": ["url", "insecure_http"]},
         "fields": [{"name": "user", "label": "Jenkins user", "label_ko": "Jenkins 사용자", "kind": "text"},
                    {"name": "token", "label": "API token", "label_ko": "API 토큰", "kind": "secret", "secret": True}]}],
}]


class OnboardingValueError(ValueError):
    """온보딩 입력을 받아들일 수 없음(오류 코드)"""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def target(provider, edition, values):
    """
    연결 대상: 정규화한 서버 주소. 평문 http는 insecure_http 체크가 있어야 하고(http:// 주소, 또는 scheme 없이 적은 주소에 체크)
    대상에 insecure_http 참으로 남는다

    Raises:
        OnboardingValueError: JENKINS_URL_INVALID(주소)·JENKINS_PLAIN_HTTP_UNCONFIRMED(http인데 체크 없음)

    Examples:
        ("jenkins", "standard", {"url": "ci.corp:8443/jenkins/"}) -> {"url": "https://ci.corp:8443/jenkins"}
        ("jenkins", "standard", {"url": "ci.lan:8080", "insecure_http": True}) -> {"url": "http://ci.lan:8080", "insecure_http": True}
    """
    try:
        url = call_engine.server_url(values.get("url"), plain=values.get("insecure_http") is True)
    except ValueError as exc:
        if str(exc) == "JENKINS_PLAIN_HTTP_UNCONFIRMED":
            raise OnboardingValueError("JENKINS_PLAIN_HTTP_UNCONFIRMED") from None
        raise OnboardingValueError("JENKINS_URL_INVALID") from None
    return {"url": url, **({"insecure_http": True} if url.startswith("http://") else {})}


def normalize_target_plan(roots, purpose, given):
    """
    노출 탐지 계획의 산출물 저장소 주소(artifact_hosts)를 정규화한 origin 목록으로(빈 줄은 빼고, 비면 칸을 지운다). 평문 http 저장소는
    평문 http를 확인한 연결(Jenkins 주소가 http)만

    Returns:
        tuple: (계획, {})

    Raises:
        OnboardingError: JENKINS_ARTIFACT_HOST_INVALID·JENKINS_PLAIN_HTTP_UNCONFIRMED
    """
    from cremore.engine.onboarding.onboarding_model import OnboardingError

    if "artifact_hosts" not in given:
        return given, {}
    raw = given["artifact_hosts"] or []
    if not isinstance(raw, list):
        raise OnboardingError("JENKINS_ARTIFACT_HOST_INVALID")
    plain = all(root["target"].get("insecure_http") is True for root in roots)
    try:
        hosts = call_engine.storage_origins([h for h in raw if not isinstance(h, str) or h.strip()], plain=plain)
    except ValueError as exc:
        raise OnboardingError(str(exc)) from None
    rest = {name: value for name, value in given.items() if name != "artifact_hosts"}
    return ({**rest, "artifact_hosts": hosts} if hosts else rest), {}


# 인증 전 맥락도 서버 주소(와 평문 확인)뿐이므로 target을 그대로 쓴다
auth_context = target


def credential(provider, method, fields):
    """
    사용자와 API 토큰을 봉인할 자격으로({"credential": {user, token}})

    Raises:
        OnboardingValueError: JENKINS_TOKEN_INVALID(비었거나 공백·제어 문자가 있음)
    """
    user, token = str(fields.get("user") or "").strip(), str(fields.get("token") or "").strip()
    if not call_engine.USER.fullmatch(user) or not call_engine.TOKEN.fullmatch(token):
        raise OnboardingValueError("JENKINS_TOKEN_INVALID")
    return {"credential": {"user": user, "token": token}}


def _signed_in(client, base, auth) -> dict | None:
    """토큰 주인 읽기(me/api/json): 되면 None, 거절이나 그 주소에 Jenkins API가 없으면 MISSING 항목(닿지 않으면 CollectorError)"""
    status = call_engine.get(client, base, "me/api/json", auth).status_code
    if status in (401, 403):
        return {"status": "MISSING", "detail": "JENKINS_TOKEN_REJECTED"}
    if status != 200:  # 404·다른 쪽으로 보내는 답: 그 주소에 Jenkins API가 없다
        return {"status": "MISSING", "detail": "JENKINS_ADDRESS_WRONG"}
    return None


def _auth(secrets) -> str:
    pair = secrets.get("credential") or {}
    return call_engine.authorization(pair.get("user") or "", pair.get("token") or "")


def authenticate(connection, secrets, context):
    """
    사용자·API 토큰으로 토큰 주인만 읽어 봄(작업은 권한 확인에서 본다)

    Returns:
        dict: {"status": "GRANTED", "subject": 서버 주소}, 거절·주소 틀림은 MISSING, 닿지 않으면 ERROR와 그 코드
    """
    base = connection["target"]["url"]
    client = context.http_client()
    try:
        refused = _signed_in(client, base, _auth(secrets))
    except CollectorError as exc:  # 주소가 닿으면 안 되는 곳으로 풀리면 그 코드(주소를 고친다)
        if exc.code == "JENKINS_ADDRESS_REFUSED":
            return {"status": "MISSING", "detail": exc.code}
        return {"status": "ERROR", "detail": "JENKINS_UNREACHABLE"}
    finally:
        client.close()
    return refused or {"status": "GRANTED", "subject": base}


def discover(connection, secrets, context):
    """
    연결 대상 후보: 입력한 서버 하나

    Returns:
        tuple: ([{"target", "label"}], "COMPLETE")
    """
    given = connection["target"]
    selected = {"url": given["url"], **({"insecure_http": True} if given.get("insecure_http") is True else {})}
    return [{"target": selected, "label": instance(given["url"])}], "COMPLETE"


def _first_job(client, base, auth):
    """작업 설정을 읽어 볼 작업 하나(맨 위부터 폴더로 내려가며 — 쪽 수 상한 안), 없으면 None"""
    folders = [[]]
    for _ in range(_PROBE_PAGES):
        if not folders:
            return None
        rel = folders.pop(0)
        for item in call_engine.page(client, base, call_engine.job_url(rel) + "api/json", auth, "jobs", "name,jobs[name]{0,1}") or []:
            if isinstance(item.get("name"), str) and item["name"]:
                if "jobs" not in item:
                    return rel + [item["name"]]
                folders.append(rel + [item["name"]])
    return None


def _storage_seen(client, base, auth, first) -> list[str]:
    """
    Jenkins가 산출물 받기를 넘기는 외부 저장소 origin: 맨 위 작업 몇 개(와 폴더에서 찾은 작업 하나)의 최근 빌드 가운데 산출물이 있는
    빌드 하나에서 산출물 하나의 첫 바이트를 물어 3xx의 Location으로(작업마다 요청 둘까지). 평문 http 저장소는 Jenkins 주소가 http일
    때만(아니면 적을 수 없다). 모르거나 실패하면 [] — 권한 확인을 막지 않는다

    Returns:
        list[str]: [origin] 또는 []
    """
    try:
        top = [[item["name"]] for item in call_engine.page(client, base, "api/json", auth, "jobs", "name,jobs[name]{0,1}") or []
               if isinstance(item.get("name"), str) and item["name"] and "jobs" not in item]
    except CollectorError:
        top = []
    for rel in [*top[:_STORAGE_JOBS], *([first] if first and first not in top[:_STORAGE_JOBS] else [])]:
        try:
            body = call_engine.get(client, base, call_engine.job_url(rel) + "api/json", auth,
                                   params={"tree": "builds[number,artifacts[relativePath]]{0,5}"}).json()
            build = next((b for b in body.get("builds") or [] if isinstance(b, dict) and type(b.get("number")) is int
                          and (b.get("artifacts") or [{}])[0].get("relativePath")), None)
            if build is None:
                continue
            names = build["artifacts"][0]["relativePath"].split("/")
            if any(name in ("", ".", "..") for name in names):
                continue
            relative = call_engine.job_url(rel) + f"{build['number']}/artifact/" + "/".join(quote(n, safe="") for n in names)
            response = call_engine.get(client, base, relative, auth, limit=1 << 20, headers={"Range": "bytes=0-0"})
        except (CollectorError, HTTPResponseTooLargeError, ValueError, AttributeError, TypeError, KeyError):
            continue
        origin = call_engine.origin_of(str(response.headers.get("location") or "")) if 300 <= response.status_code < 400 else None
        if origin and (origin.startswith("https://") or base.startswith("http://")):
            return [origin]
    return []


def check(connection, purpose, secrets, context):
    """
    노출 탐지 권한 확인: read_jobs(토큰 주인, 맨 위 작업 한 쪽)와 read_config(작업 하나의 config.xml — 막지 않음). Jenkins가 산출물을
    외부 저장소로 넘기면 그 주소를 read_jobs의 found.artifact_hosts로 알린다(화면이 '더하기' 제안으로 보인다 — 채우지 않는다)

    Returns:
        list[dict]: 권한 확인 항목
    """
    base, auth = connection["target"]["url"], _auth(secrets)
    client = context.http_client()
    try:
        refused = _signed_in(client, base, auth)
        if refused:
            return [{"permission": "read_jobs", **refused}, {"permission": "read_config", **refused}]
        if not call_engine.page(client, base, "api/json", auth, "jobs", "name"):
            return [{"permission": "read_jobs", "status": "MISSING", "detail": "JENKINS_NO_JOBS_VISIBLE"},
                    {"permission": "read_config", "status": "NOT_REPORTED"}]
        job = _first_job(client, base, auth)
        seen = _storage_seen(client, base, auth, job)
        rows = [{"permission": "read_jobs", "status": "GRANTED", **({"found": {"artifact_hosts": seen}} if seen else {})}]
        if job is None:
            return rows + [{"permission": "read_config", "status": "NOT_REPORTED"}]
        try:
            status = call_engine.get(client, base, call_engine.job_url(job) + "config.xml", auth).status_code
        except HTTPResponseTooLargeError:
            status = 200  # 상한보다 큰 설정도 읽을 수 있는 것이다
    except CollectorError as exc:
        if exc.code == "JENKINS_TOKEN_REJECTED":
            return [{"permission": "read_jobs", "status": "MISSING", "detail": "JENKINS_TOKEN_REJECTED"},
                    {"permission": "read_config", "status": "MISSING", "detail": "JENKINS_TOKEN_REJECTED"}]
        row = ({"status": "MISSING", "detail": exc.code} if exc.code == "JENKINS_ADDRESS_REFUSED"
               else {"status": "ERROR", "detail": "JENKINS_UNREACHABLE"})
        return [{"permission": "read_jobs", **row}, {"permission": "read_config", **row}]
    finally:
        client.close()
    if status in (401, 403):
        return rows + [{"permission": "read_config", "status": "MISSING", "detail": "JENKINS_CONFIG_READ_DENIED"}]
    return rows + [{"permission": "read_config", "status": "GRANTED" if status == 200 else "NOT_REPORTED"}]


def children(connection, purpose, plan):
    """
    하위 수집: 콘텐츠 원천 jenkins 하나

    Returns:
        list[dict]: 하위 수집 정의
    """
    from cremore.engine.jenkins.job_source_engine import SOURCE_TYPE

    target_ = connection.get("target") or {}
    options = options_from_plan(plan)
    config = {"url": target_.get("url"), **({"insecure_http": True} if target_.get("insecure_http") is True else {}),
              **({"options": options} if options else {}),
              **({"artifact_hosts": plan["artifact_hosts"]} if (plan or {}).get("artifact_hosts") else {})}
    name = instance(str(target_.get("url") or ""))
    return [{"kind": "content", "purpose": "exposure", "source_type": SOURCE_TYPE,
             "name": f"Jenkins · {name}" if name else "Jenkins", "config": config, "secret_slots": {"secret_ref": "credential"}}]
