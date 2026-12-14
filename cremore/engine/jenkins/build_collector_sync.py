"""
Jenkins 수집기: 승인된 작업·폴더의 빌드 로그(매개변수 값 포함)와 작업 설정(config.xml)

1. 작업 찾기: 루트가 폴더면(jobs 속성이 있다) 그 아래를 실행마다 걸어(새로 생긴 작업도 들어온다) 뺀 경로를 빼고, 작업이면 그 하나
2. 작업마다 config.xml 하나 — 권한(Job/ExtendedRead)이 없으면 건너뛰고 '읽지 못함'으로 센다
   (https://www.jenkins.io/blog/2020/05/25/read-only-jenkins-announcement/)
3. 빌드는 새것부터 allBuilds 쪽으로 지난번에 다 읽은 번호까지(처음 연결은 남은 빌드 전부, 그 뒤 새 빌드만). builds 속성은 최근
   100개뿐이라 allBuilds를 쓴다(https://github.com/jenkinsci/jenkins/blob/master/core/src/main/java/hudson/model/Job.java).
   아직 도는 빌드는 다음 실행에 읽는다
4. 빌드마다 매개변수(이름=값)와 로그(consoleText)를 따로 객체로 — 로그의 자격증명 가리기는 완전하지 않아 로그를 읽는다
   (https://www.jenkins.io/blog/2019/02/21/credentials-masking/)
5. 빌드 산출물마다 내용 대신 흘려 읽을 파일 객체(open_stream — 배포물 공통 입구가 크기와 상관없이 끝까지 읽는다). 받기는 Range로
   (Jenkins는 부분 응답을 준다 — https://issues.jenkins.io/browse/JENKINS-13125), 받지 않는 서버는 임시 디스크로. 판은 Jenkins 지문(MD5,
   https://www.jenkins.io/doc/book/using/fingerprints/ — 지문을 남긴 작업만)이 있으면 그것, 없으면 빌드 번호. 받기 전에 첫 바이트만
   물어 권한이 없으면(Run/Artifacts — https://www.jenkins.io/doc/book/managing/system-properties/#hudson-security-artifactspermission)
   '읽지 않음', 그사이 지운 것(404)은 범위 밖. 외부 저장소로 넘기는 것(Artifact Manager on S3 — 302와 Location의 서명한 임시 주소,
   유효 1시간: https://plugins.jenkins.io/artifact-manager-s3/)은 연결에 적은 산출물 저장소 주소(origin)로 가면 그 주소를 인증 머리
   없이 Range로 받고(서명한 주소만으로 받는다 — Jenkins 토큰은 보내지 않는다), 만료되면 Jenkins에 다시 물어 새 주소를 받는다.
   적지 않은 곳으로 가면 '읽지 않음'. 받기 주소는 서명이 든 임시 자격이라 상태·노출·기록 어디에도 남기지 않는다.
   시간 한도로 덜 읽은 산출물은 그 안 이어 읽을 자리를 상태에 남기고, 그 빌드는 '다 읽음'으로 넘기지 않는다(다음 실행이 그 빌드를
   다시 나열해 그 자리부터 잇는다)
6. 저장된 빌드 노출이 아직 있는지: 빌드는 지난번 번호 뒤만 읽으므로, 이번에 읽지 않은 빌드의 저장된 위치는 빌드 정보(번호·산출물
   경로만 — 매개변수·로그는 받지 않는다)로 가볍게 묻는다. 이번 실행이 나열한 작업의 빌드만 묻는다: 빌드의 권한은 작업의 권한이라
   (Run.getACL — https://github.com/jenkinsci/jenkins/blob/master/core/src/main/java/hudson/model/Run.java) 읽히는 작업의 빌드 404는
   그 빌드가 지워진 것이다(그 빌드의 매개변수·로그·산출물). 빌드가 있으면 산출물 목록(Run.getArtifacts — 권한을 보지 않는다)에 없는
   저장된 산출물이 지워진 것이다 — 목록이 비면 산출물 폴더가 404일 때만(외부 저장소에 닿지 않아도 목록은 빈다). 작업 자체가 404인
   것은 모른다: Jenkins는 읽기·찾기 권한이 없는 작업에도 404를 준다(AbstractFolder.getItem —
   https://github.com/jenkinsci/cloudbees-folder-plugin/blob/master/src/main/java/com/cloudbees/hudson/plugins/folder/AbstractFolder.java).
   401·403·한도·바쁜 서버·닿지 않음이면 남은 확인을 다음 검사로 미루고, 모르는 답은 그대로 둔다(거두지도, 읽지 못한 것으로 세지도
   않는다). 한 검사에 _CHECKS_PER_SCAN 빌드까지, 요청 예산이 _CHECK_RESERVE 넘게 남았을 때만 — 많으면 검사마다 이어서 돌아가며
   확인한다(진행 builds_checked는 durable_state — 읽기 실패가 있는 실행도 남긴다). 노출 하나 다시 검사도 그 빌드가 지워졌거나 산출물이
   목록에 없으면 같은 근거로 지워진 것으로 확인한다

노출 위치는 루트(고른 작업·폴더) 안의 상대 경로다: 작업 루트는 config.xml·<번호>/console·<번호>/artifact/<산출물 경로>, 폴더 루트는
<작업 경로>/config.xml처럼(범위의 paths·excluded_paths와 같은 꼴 — 작업 경로의 앞부분). 산출물 주소·목록·지문 칸은 Jenkins 소스의
Run.doArtifact·Run.getArtifacts·Run.getBuildFingerprints("fingerprint" — 지문 fileName은 경로 없는 이름, hash는 MD5)다
(https://github.com/jenkinsci/jenkins/blob/master/core/src/main/java/hudson/model/Run.java). Jenkins 자격증명 목록은 읽지 않는다
(call_engine.CALLS에 없다).
"""

from __future__ import annotations

import hashlib
from collections import Counter
from collections.abc import Iterator
from urllib.parse import quote

from cremore.engine.collector.collector_base_engine import (
    CollectedObject,
    CollectorError,
    path_under,
    run_stop,
    saved_artifact_cursor,
)
from cremore.engine.collector.range_stream_sync import open_http_artifact
from cremore.engine.detection.detection_model import ResourceRef
from cremore.engine.jenkins.call_engine import (
    JSON_LIMIT,
    PAGE,
    authorization,
    get,
    job_url,
    origin_of,
    page,
)
from cremore.utils.http_client import HTTPResponseTooLargeError

SOURCE_TYPE = "jenkins"
_BUILD_PARTS = ("parameters", "console")
_DETAIL_TREE = "actions[parameters[name,value]],artifacts[relativePath],fingerprint[fileName,hash]"
_PROBE_LIMIT = 1 << 20  # 첫 바이트 묻기: Range를 받지 않는 서버가 전체를 주면 이 상한에서 끊는다(읽을 수 있는 것)
# 한계: 저장된 빌드가 아직 있는지 한 검사에 이만큼(빌드 하나가 요청 하나 — 빈 산출물 목록이면 폴더 묻기 하나 더)만 묻는다 — 더 많으면
# 검사마다 이어서 돌아가며 확인한다. 요청 예산이 _CHECK_RESERVE 넘게 남았을 때만(확인 때문에 검사가 예산으로 멈추지 않게)
_CHECKS_PER_SCAN = 50
_CHECK_RESERVE = 100
# 한계: 빈 목록 + 폴더 200인 빌드에서 산출물 주소를 직접 묻는 수(빌드 하나에) — 넘으면 나머지는 다음 검사에서도 모름으로 남는다
_ARTIFACT_PROBES = 20
_BUSY = (429, 502, 503, 504)


def _number(text: str) -> int | None:
    """위치 칸의 빌드 번호(0으로 시작하지 않는 양의 십진수), 아니면 None"""
    return int(text) if text.isascii() and text.isdigit() and text[0] != "0" else None


def build_spots(location: str) -> list[tuple[tuple[str, ...], int, str]]:
    """
    저장된 위치가 가리킬 수 있는 빌드 안 자리 후보: (작업 경로, 빌드 번호, parameters·console·artifact/<산출물 경로>)

    작업 이름이 숫자·artifact면 위치 글자만으로 가를 수 없어 후보를 모두 낸다 — 실행이 나열한 작업과 맞는 후보만 쓴다(작업은 다른
    작업을 담지 않으므로, 서로 앞부분인 후보 경로 둘이 모두 작업일 수는 없다). config.xml·모양이 다른 위치는 후보가 없다

    Examples:
        "deploy/12/console" -> [(("deploy",), 12, "console")]
        "12/artifact/out/a.apk" -> [((), 12, "artifact/out/a.apk")]
    """
    parts = location.split("/")
    spots = []
    for i in range(len(parts) - 2):
        if (number := _number(parts[i])) and parts[i + 1] == "artifact" and all(parts[:i]) and all(parts[i + 2:]):
            spots.append((tuple(parts[:i]), number, "artifact/" + "/".join(parts[i + 2:])))
    if len(parts) >= 2 and (number := _number(parts[-2])) and parts[-1] in _BUILD_PARTS and all(parts[:-2]):
        spots.append((tuple(parts[:-2]), number, parts[-1]))
    return spots


def _unit_key(unit) -> str:
    """돌아가며 확인할 차례의 키: 빌드 하나(작업 경로 + 번호)의 SHA-256 — 작업 이름을 상태에 남기지 않는다"""
    rel, number = unit
    return hashlib.sha256("/".join((*rel, str(number))).encode()).hexdigest()


def instance(base: str) -> str:
    """노출 위치의 서버 이름(scheme 없이 — 호스트·포트·하위 경로)"""
    return base.split("://", 1)[-1]


def parameters_text(detail: dict) -> bytes:
    """빌드 매개변수를 '이름=값' 줄로(값이 없는 것·비밀 매개변수처럼 값을 주지 않은 것은 뺀다)"""
    lines = []
    for action in detail.get("actions") or []:
        for item in (action.get("parameters") or []) if isinstance(action, dict) else []:
            if isinstance(item, dict) and isinstance(item.get("name"), str) and isinstance(item.get("value"), (str, int, float, bool)):
                lines.append(f"{item['name']}={item['value']}")
    return "\n".join(lines).encode() if lines else b""


def _forbidden_at(value) -> bool:
    """루트 상태의 권한 없음 자리 꼴({job: [이름…], build: 번호, path: 산출물 경로 — 빈 칸·점 이름 없음})"""
    if not isinstance(value, dict) or set(value) != {"job", "build", "path"}:
        return False
    job, build, path = value["job"], value["build"], value["path"]
    return (isinstance(job, list) and all(isinstance(name, str) and name for name in job) and type(build) is int and build > 0
            and isinstance(path, str) and all(name not in ("", ".", "..") for name in path.split("/")))


def state_key(rel: list[str]) -> str:
    """
    루트 상태에서 작업 하나를 가리키는 키(상대 경로의 SHA-256 앞 12자)

    작업 이름(예: data·token)이 저장 금지 키와 겹치지 않고 상태가 작게 남는다. 한계: 루트 하나에 작업이 약 3천 개를 넘으면
    상태가 저장 상한(64 KiB)을 넘어 실행마다 남은 빌드를 모두 다시 읽는다 — 그때는 폴더를 나눠 고른다
    """
    return hashlib.sha256("/".join(rel).encode()).hexdigest()[:12]


class JenkinsCollector:
    """
    Jenkins 루트 하나의 수집기

    Args:
        client: httpx 호환 클라이언트(리다이렉트를 따르지 않는다)
        base: 정규화한 서버 주소(call_engine.server_url)
        user: Jenkins 사용자
        token: 그 사용자의 API 토큰
        root: {"path": [이름…](고른 작업·폴더), "paths": [상대 경로…](비면 전부), "excluded_paths": [상대 경로…],
            "exact_paths": [노출 위치…](노출 하나 다시 검사 — 그 위치만 읽는다)}
        max_object_bytes: 객체 크기 상한(넘으면 그 객체를 읽지 못한 것으로 센다)
        request_budget: 실행의 요청 예산
        provider_state: 지난번 루트 실행이 남긴 상태({"last_build": {state_key: 다 읽은 빌드 번호},
            "artifact_cursor": {state_key: [작업 키, 빌드 번호, 판, 항목 번호, 항목 안 오프셋]},
            "artifact_origins": [그 실행이 따라간 산출물 저장소 origin],
            "artifact_forbidden": {"job", "build", "path"}(받기 권한이 없어 지나간 최근 산출물) 또는 True(그 자리가 지워짐)})
        artifact_origins: 받기를 넘겨받아 따라갈 산출물 저장소 origin(call_engine.storage_origins — 비면 따라가지 않는다)
        watched_keys: 저장된 노출의 위치(이번에 읽지 않은 빌드의 것은 아직 있는지 묻는다)
        durable_state: 실행이 완전하지 않아도 남는 상태({"builds_checked": 마지막으로 물은 빌드의 _unit_key})
    """

    # 한계: 작업이 지워진 것(작업 404)은 지운 것으로 바꾸지 않는다 — 읽기 권한을 거둔 작업과 가를 수 없다(모듈 설명의 저장된 빌드 확인). 빌드·산출물은
    # _check_watched가 확인한다
    authoritative_listing = False

    def __init__(self, client, *, base, user, token, root, max_object_bytes, request_budget=None, provider_state=None,
                 artifact_origins=(), watched_keys=None, durable_state=None):
        self.client, self.base, self.auth = client, base, authorization(user, token)
        self.root, self.max_object_bytes, self.request_budget = root, max_object_bytes, request_budget
        self.origins = frozenset(artifact_origins)
        self.path = list(root["path"])
        self.failed_objects = 0
        # 읽지 않음: 작업 설정·산출물 읽기 권한 없음, 외부 저장소의 산출물 — 검사 기록에 사유별 수로 보인다
        self.unread = Counter()
        state = provider_state or {}
        # 저장소 주소를 새로 적으면 그동안 그 저장소의 산출물은 '읽지 않음'으로 지나갔고 빌드 번호는 앞으로 갔다: 다 읽은 빌드 번호를
        # 버려 남은 빌드를 한 번 다시 훑는다(로그·매개변수도 다시 받지만 찾은 노출은 같은 위치라 겹치지 않는다). 주소를 빼기만 하면 그대로
        self.reread = root.get("exact_paths") is None and bool(self.origins - set(state.get("artifact_origins") or []))
        self.last_build = {} if self.reread else dict(state.get("last_build") or {})
        # 산출물 받기 권한(Run/Artifacts)이 없어 지나간 산출물이 있었으면 가장 최근 것 하나의 자리({job, build, path} — 지워져 모르면
        # True). 권한이 생기면 그동안 지나간 옛 빌드를 한 번 다시 훑는다(collect·provider_state). 이번 실행의 같은 자리·받기 성공 여부
        saved = state.get("artifact_forbidden")
        self.forbidden = saved if saved is True or _forbidden_at(saved) else None
        self.forbidden_now, self.read_artifact = None, False
        # 앞 실행이 남긴 산출물 안 자리(읽기만), 이번 실행이 남길 자리(다시 나열해 다 읽으면 지운다 — 사라진 산출물의 자리도 남지 않는다)
        self.saved_cursors = dict(state.get("artifact_cursor") or {})
        self.cursors = {}
        # 저장된 빌드 노출: (작업 경로, 빌드 번호) -> [(위치, 빌드 안 자리)] — 정확한 위치를 다시 읽을 때는 그 위치만 본다
        self.spots: dict[tuple[tuple[str, ...], int], list[tuple[str, str]]] = {}
        for location in set(watched_keys or ()) if root.get("exact_paths") is None else ():
            for rel, number, part in build_spots(str(location)):
                self.spots.setdefault((rel, number), []).append((str(location), part))
        checked = (durable_state or {}).get("builds_checked")
        self.checked = checked if isinstance(checked, str) and len(checked) == 64 else None
        self.confirmed_missing_keys: set[str] = set()
        # 이번 실행이 읽은 빌드(있는 것이 보였으니 묻지 않는다)와, 나열했지만 그 뒤 404였던 작업(그 빌드는 묻지 않는다)
        self.read_builds: set[tuple[tuple[str, ...], int]] = set()
        self.lost_jobs: set[tuple[str, ...]] = set()

    @property
    def durable_state(self) -> dict:
        """실행이 완전하지 않아도 남길 상태: 저장된 빌드가 아직 있는지 마지막으로 물은 빌드(돌아가며 확인)"""
        return {"builds_checked": self.checked} if self.checked else {}

    @property
    def unread_reasons(self) -> dict:
        """읽지 못한 것의 사유 코드별 수(검사 기록 화면)"""
        return dict(self.unread)

    @property
    def provider_state(self) -> dict:
        """
        루트 상태에 남길 것: 작업마다 다 읽은 빌드 번호(덜 읽은 산출물이 있는 빌드는 그 앞까지), 산출물 안 이어 읽을 자리, 이번에 따라간
        산출물 저장소 origin(다음 실행이 새로 더한 주소를 알아본다)
        """
        done = dict(self.last_build)
        for job, number, *_ in self.cursors.values():
            if job in done:
                done[job] = min(done[job], number - 1)
        forbidden = self.forbidden_now or self.forbidden
        if self.forbidden is True and not self.forbidden_now and self.read_artifact:
            # 자리를 모르던 권한 없음 뒤에 산출물을 받았다: 권한이 생겼다 — 다음 실행이 남은 빌드를 한 번 다시 훑는다
            done, forbidden = {}, None
        return {"last_build": done, **({"artifact_cursor": dict(self.cursors)} if self.cursors else {}),
                **({"artifact_origins": sorted(self.origins)} if self.origins else {}),
                **({"artifact_forbidden": forbidden} if forbidden else {})}

    def _wanted(self, rel: list[str], folder: bool) -> bool:
        """상대 경로가 범위 안인지(뺀 경로와 그 아래는 밖, paths가 있으면 그 아래만 — 폴더는 그 위쪽도 걸어 내려간다)"""
        text, paths = "/".join(rel), self.root.get("paths") or []
        if path_under(text, self.root.get("excluded_paths") or []):
            return False
        return not paths or path_under(text, paths) or folder and any(path_under(p, [text]) for p in paths)

    def jobs(self) -> list[list[str]]:
        """루트 아래 작업의 상대 경로(루트가 작업이면 [[]], 폴더는 지금 아래를 걸어 — 새 작업 포함)"""
        found, folders = [], [[]]
        while folders:
            rel, start = folders.pop(), 0
            while True:
                # jobs 속성이 있는 항목이 폴더(다중 브랜치·조직 폴더 포함)다
                items = page(self.client, self.base, job_url(self.path + rel) + "api/json", self.auth, "jobs",
                             "name,jobs[name]{0,1}", start=start, budget=self.request_budget)
                if items is None:
                    if not rel:
                        return [[]]  # 고른 것이 작업이다
                    break
                for item in items:
                    name = item.get("name")
                    if not isinstance(name, str) or not name:
                        continue
                    child, folder = rel + [name], "jobs" in item
                    if self._wanted(child, folder):
                        (folders if folder else found).append(child)
                if len(items) < PAGE:
                    break
                start += PAGE
        return sorted(found)

    def collect(self) -> Iterator[CollectedObject]:
        """작업마다 작업 설정, 새 빌드마다 매개변수·로그·산출물(정확한 위치가 있으면 그것만)"""
        if self.root.get("exact_paths") is not None:
            for location in self.root["exact_paths"]:
                yield from self._exact(location)
            return
        if isinstance(self.forbidden, dict) and not self.reread:
            self._recheck_forbidden()
        jobs = self.jobs()
        for rel in jobs:
            yield from self._config(rel)
            yield from self._builds(rel)
        self._check_watched({tuple(rel) for rel in jobs} - self.lost_jobs)

    def _recheck_forbidden(self):
        """
        앞 실행이 권한 없음으로 지나간 산출물 하나를 다시 묻는다: 이제 받을 수 있으면(권한이 생김) 다 읽은 빌드 번호를 버려 남은 빌드를
        한 번 다시 훑고, 아직 401·403이면 그대로, 그사이 지워졌으면(404) 자리를 모르는 것으로 둔다(다음에 산출물을 받으면 그때 다시 훑음)
        """
        at = self.forbidden
        relative = job_url(self.path + at["job"]) + f"{at['build']}/artifact/" + "/".join(
            quote(name, safe="") for name in at["path"].split("/"))
        status, moved = self._probe(relative)
        if status in (200, 206, 416) or 300 <= status < 400 and self._followed(moved):
            self.reread, self.last_build, self.forbidden = True, {}, None
        elif status == 404:
            self.forbidden = True

    def _exact(self, location: str):
        """노출 위치 하나(<작업 경로>/config.xml·<작업 경로>/<번호>/parameters·…/console·…/<번호>/artifact/<경로>)만 다시 읽는다"""
        parts = location.split("/")
        # 산출물 경로는 아무 이름(config.xml·console 포함)으로 끝날 수 있어 먼저 본다
        at = next((i for i in range(len(parts) - 2) if parts[i].isdecimal() and parts[i + 1] == "artifact"), None)
        if at is not None:
            yield from self._build(parts[:at], int(parts[at]), ("artifact",), "/".join(parts[at + 2:]), location=location)
        elif parts[-1] == "config.xml":
            yield from self._config(parts[:-1])
        elif len(parts) >= 2 and parts[-2].isdecimal() and parts[-1] in _BUILD_PARTS:
            yield from self._build(parts[:-2], int(parts[-2]), (parts[-1],), location=location)

    def _ref(self, rel, location, revision, *, size=0):
        return ResourceRef(source_type=SOURCE_TYPE, resource="/".join(self.path), location="/".join([*rel, location]),
                           revision=revision, size=size,
                           # server_url: 원본 링크가 여는 서버 주소(scheme 포함 — http 서버는 링크를 만들지 않는다)
                           metadata={"source_instance": instance(self.base), "server_url": self.base})

    def _read(self, relative, params=None, limit=None):
        """객체 하나 읽기: 응답, 상한(없으면 객체 크기 상한)을 넘으면 읽지 못한 것으로 세고 None"""
        try:
            return get(self.client, self.base, relative, self.auth, limit=limit or self.max_object_bytes, budget=self.request_budget,
                       params=params)
        except HTTPResponseTooLargeError:
            self.failed_objects += 1
            return None

    def _config(self, rel):
        response = self._read(job_url(self.path + rel) + "config.xml")
        if response is None:
            return
        if response.status_code in (401, 403):
            self.unread["JENKINS_CONFIG_FORBIDDEN"] += 1  # 작업 설정 읽기 권한(Job/ExtendedRead)이 없다
            return
        if response.status_code != 200:
            if response.status_code == 404:
                self.lost_jobs.add(tuple(rel))  # 나열한 뒤 지웠거나 가려졌다: 그 빌드가 있는지는 묻지 않는다
            self.failed_objects += 1
            return
        yield CollectedObject(self._ref(rel, "config.xml", hashlib.sha256(response.content).hexdigest(),
                                      size=len(response.content)), response.content)

    def _new_builds(self, rel, last):
        """지난번 번호보다 새 빌드: (끝난 빌드 번호, 아직 도는 가장 작은 번호 또는 None, 가장 새 빌드 번호 또는 None)"""
        finished, running, start, newest = [], None, 0, None
        while True:
            items = page(self.client, self.base, job_url(self.path + rel) + "api/json", self.auth, "allBuilds",
                         "number,building", start=start, budget=self.request_budget) or []
            for item in items:
                number = item.get("number")
                if type(number) is not int:
                    continue
                newest = number if newest is None else newest
                if number <= last:
                    return finished, running, newest
                if item.get("building") is True:
                    running = number if running is None else min(running, number)
                else:
                    finished.append(number)
            if len(items) < PAGE:
                return finished, running, newest
            start += PAGE

    def _builds(self, rel):
        key = state_key(rel)
        last = int(self.last_build.get(key) or 0)
        try:
            finished, running, newest = self._new_builds(rel, last)
            if last and newest is not None and newest < last:
                # 가장 새 빌드가 다 읽은 번호보다 작다: 같은 이름으로 작업을 지웠다 다시 만들어 번호가 1부터 다시 시작했다(또는 최근
                # 빌드를 지웠다). 다 읽은 번호를 믿으면 새 작업의 빌드를 영영 읽지 않으니 처음부터 다시 읽는다(같은 위치는 결과가 같다)
                last = 0
                finished, running, _ = self._new_builds(rel, 0)
        except CollectorError as exc:
            if exc.code != "JENKINS_NOT_FOUND":  # 그사이 지운 작업은 빌드가 없다
                raise
            self.lost_jobs.add(tuple(rel))
            return
        for number in sorted(finished):
            self.read_builds.add((tuple(rel), number))
            yield from self._build(rel, number)
            # 빌드 하나를 다 내줄 때마다 나아간다: 실행이 다음 빌드에서 멈춰도 다 읽은 빌드는 다시 읽지 않는다
            if running is None or number < running:
                self.last_build[key] = number
        done = max([last, *finished])
        # 도는 빌드가 있으면 그 앞까지만 다 읽은 것으로(다음 실행이 그 빌드부터 다시 본다 — 겹친 것은 같은 위치라 결과가 같다)
        self.last_build[key] = max(last, min(done, running - 1)) if running is not None else done

    def _build(self, rel, number, wanted=(*_BUILD_PARTS, "artifact"), artifact=None, *, location=None):
        """
        빌드 하나의 매개변수·로그·산출물(artifact가 있으면 그 경로의 산출물만). location은 노출 하나 다시 검사의 위치 — 그 빌드가
        지워졌거나(작업은 있는데 빌드 404) 그 산출물이 목록에 없으면 지워진 것으로 확인한다(읽지 못한 것으로 세지 않는다)
        """
        prefix = job_url(self.path + rel) + f"{number}/"
        body = None
        if "parameters" in wanted or "artifact" in wanted:
            detail = self._read(prefix + "api/json", {"tree": _DETAIL_TREE}, JSON_LIMIT)
            if detail is not None and detail.status_code == 200:
                try:
                    body = detail.json()
                except ValueError:
                    body = {}
                body = body if isinstance(body, dict) else {}
                text = parameters_text(body) if "parameters" in wanted else b""
                if text:
                    yield CollectedObject(self._ref(rel, f"{number}/parameters", str(number), size=len(text)), text)
            elif detail is not None:
                if location is not None and detail.status_code == 404 and self._job_present(rel):
                    self.confirmed_missing_keys.add(location)
                    return
                self.failed_objects += 1
        if "console" in wanted:
            log = self._read(prefix + "consoleText")
            if log is not None and log.status_code == 200:
                yield CollectedObject(self._ref(rel, f"{number}/console", str(number), size=len(log.content)), log.content)
            elif log is not None:
                if location is not None and log.status_code == 404 and self._build_missing(rel, prefix):
                    self.confirmed_missing_keys.add(location)
                    return
                self.failed_objects += 1
        if body is not None and "artifact" in wanted:
            empty = None
            if artifact is None and not body.get("artifacts") and self.origins:
                empty = self._empty_listing(prefix)
            # 저장된 산출물 가운데 이 빌드의 목록에 없는 것(다시 검사는 그 위치 하나, 다시 훑는 실행은 그 빌드의 저장된 산출물)
            stored = ([(location, artifact)] if location is not None else
                      [(spot, part.removeprefix("artifact/")) for spot, part in self.spots.get((tuple(rel), number), ())
                       if part.startswith("artifact/")])
            if stored:
                self.confirmed_missing_keys |= self._artifacts_gone(prefix, body, stored, empty)
            yield from self._artifacts(rel, number, body, artifact)

    def _job_present(self, rel) -> bool:
        """작업이 있고 읽히는지(작업 정보 200 — 404는 없음과 권한 없음을 가를 수 없어 False)"""
        try:
            page(self.client, self.base, job_url(self.path + rel) + "api/json", self.auth, "jobs", "name",
                 budget=self.request_budget)
        except CollectorError as exc:
            if run_stop(exc):
                raise
            return False
        return True

    def _build_missing(self, rel, prefix) -> bool:
        """빌드가 지워졌는지: 빌드 정보가 404이고 작업은 읽힐 때만(빌드의 권한은 작업의 권한이다)"""
        response = self._read(prefix + "api/json", {"tree": "number"}, JSON_LIMIT)
        return response is not None and response.status_code == 404 and self._job_present(rel)

    def _status(self, relative) -> int:
        """내용을 쓰지 않는 GET 하나의 상태(상한을 넘는 응답은 있는 것 — 200)"""
        try:
            return get(self.client, self.base, relative, self.auth, limit=_PROBE_LIMIT, budget=self.request_budget).status_code
        except HTTPResponseTooLargeError:
            return 200

    def _artifacts_gone(self, prefix, body, stored, empty=None) -> set[str]:
        """
        저장된 산출물(위치, 산출물 경로) 가운데 빌드 정보의 산출물 목록에 없는 것의 위치

        목록이 비면 산출물 폴더(<번호>/artifact/)가 404일 때 모두 — 외부 저장소(Artifact Manager on S3)에 닿지 않으면 Jenkins는 목록을
        빈 채로 주고 폴더는 500을 준다(_empty_listing). 폴더가 200이면(보관 폴더는 남고 파일만 없다 — 로컬 Jenkins에서 파일을 지우면
        이렇다, 실제 Jenkins 2.541.3으로 확인) 그 산출물 주소를 직접 물어(첫 바이트만) 404인 것만. 목록의 모양을 모르면(목록
        없음·경로 없는 항목) 아무것도 지워진 것으로 보지 않는다. empty: 이미 물은 산출물 폴더의 상태
        """
        items = body.get("artifacts")
        if not isinstance(items, list) or any(
                not isinstance(item, dict) or not isinstance(item.get("relativePath"), str) for item in items):
            return set()
        listed = {item["relativePath"] for item in items}
        missing = {spot for spot, path in stored if path not in listed}
        if not missing or listed:
            return missing
        if empty is None:
            empty = self._status(prefix + "artifact/")
        if empty == 404:
            return missing
        if empty != 200:
            return set()
        gone = set()
        for spot, path in sorted(stored)[:_ARTIFACT_PROBES]:
            names = path.split("/")
            if spot not in missing or any(name in ("", ".", "..") for name in names):
                continue
            status, _moved = self._probe(prefix + "artifact/" + "/".join(quote(name, safe="") for name in names))
            if status == 404:
                gone.add(spot)
        return gone

    # 저장된 빌드가 아직 있는지

    def _check_watched(self, listed) -> None:
        """
        이번에 읽지 않은 저장된 빌드가 아직 있는지 묻고, 지워진 것의 위치만 confirmed_missing_keys에 넣는다

        이번 실행이 나열한 작업(listed)의 빌드만 묻는다 — 나열하지 못한 작업은 지워졌는지 권한을 거뒀는지 모른다. 빌드를 _unit_key
        차례로 놓고 앞 검사가 멈춘 다음부터 _CHECKS_PER_SCAN개 — 다음 검사가 이어서, 끝까지 물었으면 처음부터(한 검사 안에서는 되감지
        않는다). 권한 없음·한도·바쁜 서버·닿지 않음이면 남은 확인을 다음 검사로 미룬다. 실행 취소·예산 소진은 그대로 올린다
        """
        units = {unit: spots for unit, spots in self.spots.items() if unit[0] in listed and unit not in self.read_builds}
        if not units:
            return
        order = sorted(units, key=_unit_key)
        start = next((i for i, unit in enumerate(order) if self.checked and _unit_key(unit) > self.checked), 0)
        budget = self.request_budget
        for unit in order[start:start + _CHECKS_PER_SCAN]:
            if budget is not None and budget.limit - budget.used <= _CHECK_RESERVE:
                return
            try:
                gone = self._present(unit, units[unit])
            except CollectorError as exc:
                if run_stop(exc):
                    raise
                return  # 닿지 않음(JENKINS_UNREACHABLE 등): 남은 확인은 다음 검사로(이 검사는 실패로 세지 않는다)
            if gone is None:
                return
            self.checked = _unit_key(unit)
            self.confirmed_missing_keys |= gone

    def _present(self, unit, spots) -> set[str] | None:
        """
        빌드 하나의 저장된 위치 가운데 지워진 것: 빌드 정보(번호, 저장된 산출물이 있으면 산출물 경로만)를 묻는다

        Returns:
            빌드 404면 그 빌드의 저장된 위치 모두, 빌드가 있으면 목록에 없는 저장된 산출물, 모르는 답이면 빈 집합.
            권한 없음(401·403)·한도·바쁜 서버(429·502·503·504)면 None(남은 확인을 멈춘다)
        """
        rel, number = unit
        prefix = job_url(self.path + list(rel)) + f"{number}/"
        artifacts = [(spot, part.removeprefix("artifact/")) for spot, part in spots if part.startswith("artifact/")]
        try:
            response = get(self.client, self.base, prefix + "api/json", self.auth, budget=self.request_budget,
                           params={"tree": "number,artifacts[relativePath]" if artifacts else "number"})
        except HTTPResponseTooLargeError:
            return set()
        status = response.status_code
        if status == 404:
            return {spot for spot, _part in spots}
        if status in (401, 403) or status in _BUSY:
            return None
        try:
            body = response.json() if status == 200 else None
        except ValueError:
            body = None
        if not isinstance(body, dict) or body.get("number") != number or not artifacts:
            return set()
        return self._artifacts_gone(prefix, body, artifacts)

    def _empty_listing(self, prefix):
        """
        빌드 정보의 산출물 목록이 빌 때 산출물 폴더(<번호>/artifact/)를 한 번 묻는다. 외부 저장소(Artifact Manager on S3)에 닿지 않으면
        Jenkins는 목록을 빈 채로(200) 주고 폴더는 500을 준다(정말 없으면 404 — 로컬 Jenkins + SeaweedFS로 확인). 5xx는 읽기 실패로
        센다: 실패가 있는 실행은 루트 상태를 저장하지 않아 다음 실행이 그 빌드를 다시 본다(빈 목록을 믿으면 저장소가 돌아와도 그 빌드의
        산출물은 영영 읽지 않는다)

        한계: 산출물 저장소 주소를 적은 연결만 묻는다(빌드마다 요청 하나 — 로컬 디스크 목록은 이렇게 비지 않는다)

        Returns:
            산출물 폴더의 상태(상한을 넘으면 200 — 폴더가 있다)
        """
        response = self._read(prefix + "artifact/", limit=_PROBE_LIMIT)
        if response is not None and response.status_code >= 500:
            self.failed_objects += 1
        return 200 if response is None else response.status_code

    def _artifacts(self, rel, number, body, only=None):
        """빌드 산출물마다 흘려 읽을 객체 — 첫 바이트를 물어 권한 없음·외부 저장소는 읽지 않음으로 세고, 그사이 지운 것은 뺀다"""
        prints = {}
        for item in body.get("fingerprint") or []:
            if isinstance(item, dict) and isinstance(item.get("fileName"), str) and isinstance(item.get("hash"), str):
                prints.setdefault(item["fileName"], set()).add(item["hash"].lower())
        for item in body.get("artifacts") or []:
            path = item.get("relativePath") if isinstance(item, dict) else None
            names = path.split("/") if isinstance(path, str) else []
            # 빈 칸·점 이름은 주소가 빌드 밖을 가리킬 수 있어 읽지 않는다
            if not names or any(name in ("", ".", "..") for name in names) or only is not None and path != only:
                continue
            relative = job_url(self.path + rel) + f"{number}/artifact/" + "/".join(quote(name, safe="") for name in names)
            status, moved = self._probe(relative)
            # 지문은 경로 없는 이름으로 남는다: 같은 이름에 내용이 둘이면 어느 것인지 몰라 빌드 번호로
            hashes = prints.get(names[-1], ())
            revision = next(iter(hashes)) if len(hashes) == 1 else str(number)
            if status in (401, 403):
                self.unread["JENKINS_ARTIFACT_FORBIDDEN"] += 1
                self.forbidden_now = {"job": list(rel), "build": number, "path": path}  # 빌드는 오래된 것부터 — 끝에 남는 것이 최근
            elif 300 <= status < 400:
                if self._followed(moved):
                    self.read_artifact = True
                    yield self._artifact(rel, number, path, relative, revision, external=True)
                else:
                    self.unread["JENKINS_ARTIFACT_EXTERNAL"] += 1  # 적지 않은 저장소로 넘긴다
            elif status in (200, 206, 416):  # 416: 빈 파일
                self.read_artifact = True
                yield self._artifact(rel, number, path, relative, revision)
            elif status != 404:  # 그사이 지운 산출물은 범위 밖
                self.failed_objects += 1

    def _probe(self, relative) -> tuple[int, str]:
        """
        산출물의 첫 바이트만 묻는다: (상태 코드, 넘기는 주소 — 리다이렉트가 아니면 ""). Range를 받지 않는 서버가 전체를 주면 상한에서
        끊고 읽을 수 있는 것으로
        """
        try:
            response = get(self.client, self.base, relative, self.auth, limit=_PROBE_LIMIT, budget=self.request_budget,
                           headers={"Range": "bytes=0-0"})
        except HTTPResponseTooLargeError:
            return 200, ""
        return response.status_code, str(response.headers.get("location") or "")

    def _followed(self, url) -> bool:
        """넘기는 주소가 연결에 적은 산출물 저장소 origin이고, 그 이름이 닿아도 되는 주소로 풀리는지(scheme·호스트·포트가 같아야 —
        평문 http는 적은 것만, loopback·link-local·메타데이터로 풀리면 따라가지 않는다)"""
        from cremore.utils import network_addresses

        return bool(url) and origin_of(url) in self.origins and network_addresses.url_allowed(url)

    def _moved(self, relative) -> str:
        """Jenkins에 다시 물어 받은 새 받기 주소(만료된 임시 주소를 바꾼다). 넘기지 않거나 적지 않은 곳이면 읽기 실패"""
        status, moved = self._probe(relative)
        if not 300 <= status < 400 or not self._followed(moved):
            raise CollectorError("ARTIFACT_DOWNLOAD_FAILED", f"HTTP {status}")
        return moved

    def _artifact(self, rel, number, path, relative, revision, *, external=False):
        """
        산출물 하나: 내용 대신 seek 가능한 파일 객체를 여는 함수와 안 이어 읽을 자리(판이 같을 때만 앞 실행의 자리 — 노출 하나 다시
        검사는 처음부터). external이면 열 때 Jenkins에 받기 주소를 물어(나열과 읽기 사이에 만료될 수 있다) 그 주소를 인증 머리 없이
        받는다

        한계: Range 덩어리(8 MiB) 받기는 요청 예산에 세지 않는다 — 산출물은 크기와 상관없이 끝까지 읽는다
        """
        location = f"{number}/artifact/{path}"
        key, job = state_key([*rel, location]), state_key(rel)
        cursor = saved_artifact_cursor(self.saved_cursors.get(key) if self.root.get("exact_paths") is None else None,
                                       revision)

        def remember(at):
            if tuple(at) == (0, 0):
                self.cursors.pop(key, None)
            else:
                self.cursors[key] = [job, number, revision, *at]

        def opened():
            if external:
                return open_http_artifact(self.client, self._moved(relative), refresh=lambda: self._moved(relative))
            return open_http_artifact(self.client, f"{self.base}/{relative}", headers={"Authorization": self.auth})

        return CollectedObject(self._ref(rel, location, revision), None, open_stream=opened,
                               artifact_cursor=cursor, remember_cursor=remember)
