"""
GitHub Actions 실행 로그·산출물 읽기 (저장소 하나 — 저장소 수집기 GitHubCollector가 저장소 파일 뒤에 부른다)

1. 실행 나열: 처음 연결은 남은 실행 전부(거르지 않은 목록 — 쪽 넘김), 그 뒤는 지난번에 읽은 실행의 생성 시각부터(`created`
   범위). `created`로 거르면 한 번 검색에 1,000건까지라 넘으면 기간을 반으로 나눠 읽는다. 끝난 실행(status completed)만 읽고
   끝나지 않은 실행은 번호를 남겨 다음 검사가 그 번호로 다시 본다(35일이 지난 것은 버린다 — 실행 하나는 35일까지 돈다)
2. 실행마다 로그 zip: 받기 API가 302로 1분짜리 주소를 준다 — 허용 호스트일 때만 Range로 열고(만료되면 받기 API를 다시
   불러 새 주소), 파일 크기 상한 안의 파일을 하나씩 객체로 낸다(위치 /actions/runs/<실행 ID>/<로그 파일>)
3. 실행의 산출물마다 객체 하나: 내용 대신 open_stream(배포물 공통 입구가 크기와 상관없이 끝까지 읽는다 — 문서·압축·배포물
   추출), 위치 /actions/artifacts/<산출물 ID>/<이름>.zip, 판은 산출물 digest. 시간 한도로 멈춘 산출물은 그 안의 자리를
   진행 상태에 남기고 다음 검사가 그 산출물부터 잇는다
4. 보관 기간이 지나 지워진 것(목록의 expired, 받기 410·404)은 범위 밖이다 — 읽지 못한 것으로 세지 않는다
5. 저장된 Actions 노출이 아직 있는지: 새 실행은 커서 뒤만 읽으므로, 이번에 읽지 않은 저장된 위치는 따로 가볍게 묻는다(산출물은
   산출물 조회, 실행 로그는 받기 API의 302만 — 내용은 받지 않는다). 404·410·expired만 지워진 것으로 확인하고(노출을 거둔다),
   권한 없음·서버 오류·한도는 모름으로 둔다(거두지도, 읽지 못한 것으로 세지도 않는다). 한 검사에 _CHECKS_PER_SCAN 단위까지,
   요청 예산이 _CHECK_RESERVE 넘게 남았을 때만 — 많으면 검사마다 이어서 돌아가며 확인한다(durable_state의 actions_checked)

위치는 /로 시작해 저장소 파일(git 경로는 /로 시작할 수 없다)과 겹치지 않는다: 저장소 파일 나열이 이 위치의 노출을 거두지 않고,
이 읽기도 저장소 파일의 노출을 거두지 않는다. 진행(생성 시각 커서·끝나지 않은 실행·산출물 안 자리)은 수집기의 provider_state에
두어 탐지 정책이 바뀌면 루트 실행이 버린다(처음부터 다시 읽는다).

문서: https://docs.github.com/en/rest/actions/workflow-runs, https://docs.github.com/en/rest/actions/artifacts, 권한 Actions 읽기
https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps, 보관 기간
https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/enabling-features-for-your-repository/managing-github-actions-settings-for-a-repository,
35일 https://docs.github.com/en/actions/reference/limits
"""

from __future__ import annotations

import datetime as dt
import hashlib
import logging
import zipfile
from collections import Counter
from urllib.parse import urlsplit

from cremore.config import (
    GITHUB_ACTIONS_DOWNLOAD_HOSTS,
    GITHUB_ACTIONS_PENDING_RUNS,
    GITHUB_ACTIONS_RUN_MAX_AGE,
    GITHUB_ACTIONS_RUNS_PER_SCAN,
    GITHUB_API_URL,
)
from cremore.engine.collector.collector_base_engine import (
    RATE_LIMITED,
    UNAVAILABLE,
    CollectedObject,
    run_stop,
)
from cremore.engine.collector.range_stream_sync import open_http_artifact
from cremore.engine.detection.detection_model import ResourceRef
from cremore.engine.github.host_engine import endpoint
from cremore.engine.github.http_request_engine import bounded_request
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

PREFIX = "/actions/"
PERMISSION_MISSING = "GITHUB_ACTIONS_PERMISSION_MISSING"
HOST_NOT_ALLOWED = "GITHUB_ACTIONS_DOWNLOAD_HOST_NOT_ALLOWED"
_PAGE = 100
_SEARCH_LIMIT = 1000  # created로 거른 목록이 한 번 검색에 주는 수(문서)
_REDIRECT = (301, 302, 303, 307, 308)
_GONE = (404, 410)
_SECOND = dt.timedelta(seconds=1)
# 한계: 저장된 Actions 위치가 아직 있는지 한 검사에 이만큼(실행 하나·산출물 하나가 한 단위, 요청 하나)만 묻는다 — 더 많으면 검사마다
# 이어서 돌아가며 확인한다. 요청 예산이 _CHECK_RESERVE 넘게 남았을 때만(확인 때문에 검사가 예산으로 멈추지 않게)
_CHECKS_PER_SCAN = 50
_CHECK_RESERVE = 100
_DENIED = ("HTTP 401", "HTTP 403")


def is_actions(location: str) -> bool:
    """Actions 위치(/actions/…)인지 — 저장소 파일 경로는 /로 시작하지 않는다"""
    return location.startswith(PREFIX)


def _time(value):
    """GitHub 시각 글자(…Z)를 UTC 시각으로, 아니면 None"""
    try:
        parsed = dt.datetime.fromisoformat(str(value))
    except ValueError:
        return None
    return parsed.astimezone(dt.UTC) if parsed.tzinfo else None


def cursor_key(location: str) -> str:
    """진행 상태 artifact_cursor의 키: 산출물 위치의 SHA-256(위치 글자를 상태에 남기지 않는다)"""
    return hashlib.sha256(location.encode()).hexdigest()


def _units(locations) -> dict[str, set[str]]:
    """
    있는지 물을 단위: 실행 하나(runs/<ID> — 그 실행의 로그 위치들) 또는 산출물 하나(artifacts/<ID>)

    모양이 다른 위치(/actions/로 시작하지만 실행·산출물 ID가 없는 것)는 묻지 않는다 — 그대로 둔다
    """
    units: dict[str, set[str]] = {}
    for location in locations:
        parts = location.split("/")
        if len(parts) < 5 or parts[1] != "actions" or not (parts[3].isascii() and parts[3].isdigit()) or not parts[4]:
            continue
        if parts[2] == "runs":
            units.setdefault(f"runs/{int(parts[3])}", set()).add(location)
        elif parts[2] == "artifacts" and len(parts) == 5:
            units.setdefault(f"artifacts/{int(parts[3])}", set()).add(location)
    return units


def _stamp(moment) -> str:
    return moment.astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


class _Stop(Exception):
    """이 실행에서 Actions 읽기를 그만둔다(권한 없음·읽기 실패 — 까닭은 이미 셌다)"""


class _HostRefused(_Stop):
    """받기 주소가 허용 호스트가 아니다(HOST_NOT_ALLOWED로 셌다 — 그 로그·산출물만 건너뛴다)"""


class ActionsReader:
    """
    저장소 하나의 Actions 실행 로그·산출물을 객체로 낸다

    Args:
        collector: 그 저장소의 GitHubCollector(클라이언트·토큰·요청 예산·속도 조절·실패 세기를 함께 쓴다)
        state: 루트 진행 상태(provider_state — actions_after·actions_seen·actions_pending·actions_resume와 배포물 공통 모양의
            artifact_cursor {위치 지문: 안의 자리}). 고치지 않고 사본을 쓴다
    """

    def __init__(self, collector, state=None, durable=None):
        self.c = collector
        state = state or {}
        self.after = _time(state.get("actions_after"))
        # 커서 시각에 만든 실행 가운데 이미 읽은 것(created 범위는 그 시각을 다시 준다 — 다시 읽지 않는다)
        self.seen = {rid for rid in state.get("actions_seen") or [] if type(rid) is int}
        self.pending = [rid for rid in state.get("actions_pending") or [] if type(rid) is int]
        self.cursors = {key: tuple(value) for key, value in (state.get("artifact_cursor") or {}).items()
                        if isinstance(value, list) and len(value) == 2}
        # 안의 자리를 남긴 산출물 ID → 그 자리의 키(그 실행이 다시 나열되지 않아도 다음 검사가 그 산출물을 잇는다)
        self.resume = {int(aid): key for aid, key in (state.get("actions_resume") or {}).items()
                       if str(aid).isdecimal() and isinstance(key, str)}
        # 저장된 위치 확인을 어디까지 했는지(단위 이름의 SHA-256 — 위치 글자를 상태에 남기지 않는다). 진행 상태(provider_state)는
        # 읽기 실패가 하나라도 있으면 저장되지 않아, 실행이 완전하지 않아도 남는 durable_state에 둔다(늘 같은 단위만 묻지 않게)
        checked = (durable or {}).get("actions_checked")
        self.checked = checked if isinstance(checked, str) and len(checked) == 64 else None
        self.unread = Counter()
        self.skipped_oversize = 0
        self.confirmed_missing: set[str] = set()
        # 이번 실행에서 실행 목록을 받았는지(Actions가 없는 서버의 404 빈 목록이면 저장된 위치를 묻지 않는다)
        self.listed = False
        # 이번 실행에서 내준 실행·산출물(있는 것이 보였으니 묻지 않는다)
        self.read_units: set[str] = set()
        self.repo = f"/repos/{collector.owner}/{collector.repo}/actions"

    @property
    def state(self) -> dict:
        """다음 검사에 넘길 진행(작고 비밀이 없다)"""
        return {**({"actions_after": _stamp(self.after)} if self.after else {}),
                **({"actions_seen": sorted(self.seen)} if self.seen else {}),
                **({"actions_pending": self.pending} if self.pending else {}),
                **({"actions_resume": {str(aid): key for aid, key in sorted(self.resume.items())}} if self.resume else {}),
                # 지워진 산출물의 자리는 남기지 않는다(잇는 산출물의 자리만)
                **({"artifact_cursor": cursors} if (cursors := {k: list(v) for k, v in self.cursors.items()
                                                                if k in self.resume.values()}) else {})}

    @property
    def durable(self) -> dict:
        """실행이 완전하지 않아도 남길 상태: 저장된 위치를 마지막으로 물은 단위"""
        return {"actions_checked": self.checked} if self.checked else {}

    # 요청

    def _get(self, path):
        """API GET 하나: (JSON dict 또는 None, 상태 표지)"""
        return self.c._get_json(self.repo + path)

    def _allowed(self, url) -> bool:
        """받기 주소가 https이고 허용 호스트인지(github.com은 Actions 저장소, 그 밖은 연결한 서버 자신)"""
        parts = urlsplit(url)
        if parts.scheme != "https" or not parts.hostname:
            return False
        if self.c.base_url == GITHUB_API_URL:
            return parts.hostname in GITHUB_ACTIONS_DOWNLOAD_HOSTS and parts.port in (None, 443)
        own = {endpoint(host) for host in (self.c.github_host, urlsplit(self.c.base_url).netloc) if host}
        return (parts.hostname, parts.port or 443) in own

    def _location(self, path):
        """
        받기 API(302)의 받을 주소

        Returns:
            str | None: 주소. 지워진 것(404·410)이면 None

        Raises:
            _HostRefused: 허용 호스트가 아님(HOST_NOT_ALLOWED로 센다)
            _Stop: 그 밖의 실패(읽지 못한 것으로 센다)
        """
        from cremore.engine.github.repository_collector_sync import github_pacer

        url = self.c.base_url + self.repo + path
        try:
            response = bounded_request(self.c.client, "GET", url, headers=self.c._headers(), max_response_bytes=64 << 10,
                                       retry_429=True, before_attempt=self.c._request,
                                       pacer=github_pacer(url, self.c.token), follow_redirects=False)
        except Exception as exc:  # 주입된 클라이언트마다 예외 종류가 다르다
            if run_stop(exc) or getattr(exc, "code", None) in (RATE_LIMITED, UNAVAILABLE):
                raise
            logger.warning("ActionsReader._location: download unavailable", exc_info=True, extra=STACK_ONLY)
            self.c._failed()
            raise _Stop from None
        status = getattr(response, "status_code", 0)
        if status in _GONE:
            return None
        location = str((getattr(response, "headers", None) or {}).get("location") or "")
        if status not in _REDIRECT or not location:
            self.c._failed()
            raise _Stop
        if not self._allowed(location):
            # 한계: 문서에 없는 저장소 호스트(GHE.com·외부 저장소를 쓰는 Enterprise Server 등)로 가는 받기는 읽지 않는다
            self.unread[HOST_NOT_ALLOWED] += 1
            raise _HostRefused
        return location

    def _open(self, path, url):
        """받을 주소를 seek 가능한 읽개로(만료된 주소는 받기 API를 다시 불러 새로 받는다)"""
        def refresh():
            fresh = self._location(path)
            if fresh is None:
                raise _Stop
            return fresh
        return open_http_artifact(self.c.client, url, refresh=refresh)

    # 실행 나열

    def _page(self, query, page):
        """실행 목록 한 쪽: (실행들, total_count). 권한 없음(403)은 PERMISSION_MISSING, Actions가 없는 서버(404)는 빈 쪽"""
        body, label = self._get(f"/runs?per_page={_PAGE}&page={page}{query}")
        if body is None:
            if label == "HTTP 404" and page == 1:
                return [], 0
            if label == "HTTP 403":
                self.unread[PERMISSION_MISSING] += 1
                raise _Stop
            self.c._failed()
            raise _Stop
        runs, total = body.get("workflow_runs"), body.get("total_count")
        if not isinstance(runs, list) or type(total) is not int:
            self.c._failed()
            raise _Stop
        self.listed = True
        return [run for run in runs if isinstance(run, dict) and type(run.get("id")) is int
                and _time(run.get("created_at"))], total

    def _pages(self, query, found):
        """한 검색의 쪽을 끝까지 읽어 found(ID → 실행)에 모으고 total_count를 돌려준다"""
        page, seen = 1, 0
        while True:
            runs, total = self._page(query, page)
            if page == 1 and query and total > _SEARCH_LIMIT:
                return total
            found.update((run["id"], run) for run in runs)
            seen += len(runs)
            if len(runs) < _PAGE or seen >= total:
                return total
            page += 1

    def _window(self, start, end, found):
        """[start, end]에 만든 실행 — 한 검색이 1,000건을 넘으면 반으로 나눈다"""
        total = self._pages(f"&created={_stamp(start)}..{_stamp(end)}", found)
        if total <= _SEARCH_LIMIT:
            return
        if end - start <= _SECOND:
            self.c._failed()  # 1초에 1,000건 넘게 만든 실행: 그 초는 다 읽을 수 없다
            raise _Stop
        middle = start + (end - start) // 2
        middle -= dt.timedelta(microseconds=middle.microsecond)
        self._window(start, middle, found)
        self._window(middle + _SECOND, end, found)

    def _runs(self, now):
        """이번에 읽을 끝난 실행(오래된 것부터, 많아야 GITHUB_ACTIONS_RUNS_PER_SCAN개)과 다음 진행"""
        found: dict[int, dict] = {}
        if self.after is None:
            self._pages("", found)  # 거르지 않은 목록은 1,000건 한도가 없다
        else:
            self._window(self.after, now, found)
        for rid in self.pending:
            if rid in found:
                continue
            body, label = self._get(f"/runs/{rid}")
            if body is not None and type(body.get("id")) is int and _time(body.get("created_at")):
                found[rid] = body
            elif label not in ("HTTP 404", "HTTP 410"):
                self.c._failed()
                raise _Stop
        created = {rid: _time(run["created_at"]) for rid, run in found.items()}
        done = sorted((run for rid, run in found.items() if run.get("status") == "completed"
                       and not (rid in self.seen and created[rid] == self.after)),
                      key=lambda run: (created[run["id"]], run["id"]))
        waiting = [rid for rid, run in found.items() if run.get("status") != "completed"
                   and created[rid] >= now - GITHUB_ACTIONS_RUN_MAX_AGE]
        chosen = done[:GITHUB_ACTIONS_RUNS_PER_SCAN]
        # 한계: 실행을 오래된 것부터 한 번에 GITHUB_ACTIONS_RUNS_PER_SCAN개까지 — 더 많이 쌓인 저장소는 검사 주기마다 그만큼씩 따라잡는다
        if len(done) > len(chosen):
            after = created[chosen[-1]["id"]]
        else:
            after = max([created[run["id"]] for run in done] + ([self.after] if self.after else []), default=None)
        if len(waiting) > GITHUB_ACTIONS_PENDING_RUNS:
            # 끝나지 않은 실행이 너무 많다: 번호 대신 그 가운데 가장 이른 생성 시각부터 다시 나열한다
            after = min([created[rid] for rid in waiting] + ([after] if after else []))
            waiting = []
        seen = {run["id"] for run in chosen if created[run["id"]] == after} | (self.seen if after == self.after else set())
        return chosen, (after, seen, sorted(waiting))

    # 객체

    def _ref(self, location, revision, exposure, size=0, run_id=None):
        return ResourceRef(source_type="github", resource=f"{self.c.owner}/{self.c.repo}", location=location, size=size,
                           revision=revision, metadata={"exposure": exposure,
                                                        **({"github_host": self.c.github_host} if self.c.github_host else {}),
                                                        **({"actions_run_id": run_id} if run_id else {})})

    def _logs(self, rid, exposure, wanted=None):
        """실행 하나의 로그 zip 안 파일(wanted가 있으면 그 위치만 — 없는 것은 지워진 것으로)"""
        path = f"/runs/{rid}/logs"
        try:
            url = self._location(path)
        except _HostRefused:
            return
        if url is None:
            self.confirmed_missing.update(wanted or ())
            return
        try:
            stream = self._open(path, url)
        except _Stop:
            raise
        except Exception as exc:
            if run_stop(exc):
                raise
            logger.warning("ActionsReader._logs: log archive unavailable", exc_info=True, extra=STACK_ONLY)
            self.c._failed()
            raise _Stop from None
        seen = set()
        with stream:
            try:
                archive = zipfile.ZipFile(stream)
            except (zipfile.BadZipFile, OSError):
                logger.warning("ActionsReader._logs: log archive malformed", exc_info=True, extra=STACK_ONLY)
                self.c._failed()
                return
            with archive:
                for info in archive.infolist():
                    location = f"{PREFIX}runs/{rid}/{info.filename}"
                    if info.is_dir() or wanted is not None and location not in wanted:
                        continue
                    seen.add(location)
                    if info.file_size > self.c.max_object_bytes:
                        self.skipped_oversize += 1  # 파일 크기 상한을 넘은 로그 파일(읽기 실패가 아니다)
                        continue
                    try:
                        with archive.open(info) as member:
                            data = member.read(self.c.max_object_bytes + 1)
                    except Exception as exc:
                        if run_stop(exc):
                            raise
                        logger.warning("ActionsReader._logs: log file unreadable", exc_info=True, extra=STACK_ONLY)
                        self.c._failed()
                        continue
                    if len(data) > self.c.max_object_bytes:
                        self.skipped_oversize += 1
                        continue
                    yield CollectedObject(self._ref(location, hashlib.sha256(data).hexdigest(), exposure, len(data)), data)
        self.confirmed_missing.update(set(wanted or ()) - seen)

    def _artifact(self, item, exposure, run_id=None):
        """산출물 하나를 open_stream 객체로(지워진 것은 None). 실행 ID는 나열한 실행, 아니면 산출물의 workflow_run.id"""
        aid, name = item.get("id"), item.get("name")
        listed = (item.get("workflow_run") or {}).get("id") if isinstance(item.get("workflow_run"), dict) else None
        run_id = run_id if type(run_id) is int else listed if type(listed) is int else None
        if type(aid) is not int or not isinstance(name, str) or not name:
            self.c._failed()
            return None
        if item.get("expired") is True:
            return None
        path = f"/artifacts/{aid}/zip"
        try:
            url = self._location(path)
        except _HostRefused:
            return None
        if url is None:
            return None
        location = f"{PREFIX}artifacts/{aid}/{name}.zip"
        key = cursor_key(location)

        def remember(cursor):
            if tuple(cursor) == (0, 0):
                self.cursors.pop(key, None)
                self.resume.pop(aid, None)
            else:
                self.cursors[key] = tuple(cursor)
                self.resume[aid] = key

        revision = str(item.get("digest") or "") or f"artifact:{aid}"
        size = item.get("size_in_bytes") if type(item.get("size_in_bytes")) is int else 0
        return CollectedObject(self._ref(location, revision, exposure, size, run_id), None,
                               open_stream=lambda: self._open(path, url), artifact_cursor=self.cursors.get(key, (0, 0)),
                               remember_cursor=remember)

    def _run_artifacts(self, rid, exposure):
        page = 1
        while True:
            body, _label = self._get(f"/runs/{rid}/artifacts?per_page={_PAGE}&page={page}")
            items = body.get("artifacts") if body is not None else None
            if not isinstance(items, list):
                self.c._failed()
                raise _Stop
            for item in items:
                if isinstance(item, dict) and (obj := self._artifact(item, exposure, rid)) is not None:
                    yield obj
            if len(items) < _PAGE:
                return
            page += 1

    def _one_artifact(self, aid, exposure):
        """산출물 하나를 ID로(앞 검사가 멈춘 산출물 잇기·다시 검사) — 지워졌으면 None"""
        body, label = self._get(f"/artifacts/{aid}")
        if body is None:
            if label in ("HTTP 404", "HTTP 410"):
                return None
            self.c._failed()
            raise _Stop
        return self._artifact(body, exposure)

    def collect(self, exposure, exact=None):
        """
        새 실행의 로그·산출물(exact가 있으면 그 위치만 — 다시 검사)

        Args:
            exposure: 저장소 공개 여부(public·internal·unknown)
            exact: 다시 읽을 Actions 위치(없으면 새 실행)

        Returns:
            Iterator[CollectedObject]: 객체
        """
        scopes = getattr(self.c.token, "scopes", None)
        held = scopes() if callable(scopes) else ()
        if held and not any(scope.startswith("actions:") for scope in held):
            # App에 Actions 읽기 권한이 없다: 저장소 파일 검사는 그대로 두고 이것만 건너뛴다(조직이 다시 승인하면 읽는다)
            self.unread[PERMISSION_MISSING] += 1
            self.c._failed(len(exact or ()))
            return
        try:
            if exact is not None:
                yield from self._exact(exact, exposure)
                return
            now = dt.datetime.now(dt.UTC).replace(microsecond=0)
            chosen, progress = self._runs(now)
            resumed = set()
            for run in chosen:
                for obj in self._logs(run["id"], exposure):
                    self.read_units.add(f"runs/{run['id']}")
                    yield obj
                for obj in self._run_artifacts(run["id"], exposure):
                    resumed.add(int(obj.resource.location.split("/")[3]))
                    self.read_units.add(f"artifacts/{obj.resource.location.split('/')[3]}")
                    yield obj
            for aid in sorted(set(self.resume) - resumed):  # 앞 검사가 시간 한도로 멈춘 산출물
                obj = self._one_artifact(aid, exposure)
                if obj is None or obj.artifact_cursor == (0, 0):  # 지워졌거나 이미 끝까지 읽었다
                    self.resume.pop(aid, None)
                else:
                    self.read_units.add(f"artifacts/{aid}")
                    yield obj
            self.after, self.seen, self.pending = progress
        except _Stop:
            return
        if self.listed:
            self._check_watched()

    # 저장된 위치가 아직 있는지

    def _check_watched(self) -> None:
        """
        이번에 읽지 않은 저장된 Actions 위치가 GitHub에 아직 있는지 묻고, 지워진 것만 confirmed_missing에 넣는다

        단위(실행·산출물)를 이름의 SHA-256 차례로 놓고 앞 검사가 멈춘 다음부터 _CHECKS_PER_SCAN개 — 다음 검사가 이어서, 끝까지 물었으면
        처음부터 묻는다.
        권한 없음(401·403)·한도·서버 바쁨이면 남은 확인을 다음 검사로 미룬다. 모르는 응답은 그대로 둔다(거두지 않는다)
        """
        units = _units(set(getattr(self.c, "watched_actions", ()) or ()))
        for unit in self.read_units:
            units.pop(unit, None)
        if not units:
            return
        order = sorted(units, key=cursor_key)
        start = next((i for i, unit in enumerate(order) if self.checked and cursor_key(unit) > self.checked), 0)
        budget = getattr(self.c, "request_budget", None)
        # 한 검사 안에서는 되감지 않는다(끝까지 묻고 나면 다음 검사가 처음부터) — 방금 물은 것을 같은 검사에서 다시 묻지 않게
        for unit in order[start:start + _CHECKS_PER_SCAN]:
            if budget is not None and budget.limit - budget.used <= _CHECK_RESERVE:
                return
            try:
                answer = self._present(unit)
            except Exception as exc:  # 주입된 클라이언트마다 예외 종류가 다르다
                if run_stop(exc):
                    raise
                if getattr(exc, "code", None) not in (RATE_LIMITED, UNAVAILABLE):
                    logger.warning("ActionsReader._check_watched: presence check failed", exc_info=True, extra=STACK_ONLY)
                return  # 남은 확인은 다음 검사로(이 검사는 실패로 세지 않는다)
            if answer == "denied":
                return
            self.checked = cursor_key(unit)
            if answer == "gone":
                self.confirmed_missing.update(units[unit])

    def _present(self, unit) -> str:
        """
        단위 하나가 있는지: present·gone(404·410·expired)·unknown(그 밖)·denied(401·403)

        산출물은 산출물 조회(내용 없음), 실행은 로그 받기 API의 응답 상태만(302면 있음 — 주소를 따라가지 않는다. 410은 로그 만료,
        404는 실행 조회도 404·410일 때만 지워진 것)
        """
        kind, _, number = unit.partition("/")
        if kind == "artifacts":
            body, label = self._get(f"/artifacts/{number}")
            if body is None:
                return "gone" if label in ("HTTP 404", "HTTP 410") else "denied" if label in _DENIED else "unknown"
            if body.get("expired") is True:
                return "gone"
            return "present" if body.get("id") == int(number) else "unknown"
        from cremore.engine.github.repository_collector_sync import github_pacer

        url = self.c.base_url + self.repo + f"/runs/{number}/logs"
        try:
            response = bounded_request(self.c.client, "GET", url, headers=self.c._headers(), max_response_bytes=64 << 10,
                                       retry_429=True, before_attempt=self.c._request,
                                       pacer=github_pacer(url, self.c.token), follow_redirects=False)
        except Exception as exc:  # 주입된 클라이언트마다 예외 종류가 다르다
            if run_stop(exc) or getattr(exc, "code", None) in (RATE_LIMITED, UNAVAILABLE):
                raise
            return "unknown"
        status = getattr(response, "status_code", 0)
        if status == 410:
            return "gone"  # 로그가 보관 기간이 지나 지워졌다
        if status == 404:
            # 실행이 지워졌는지 실행 조회로 가린다(실행이 있는데 로그만 404면 다시 돌리는 중 같은 잠깐의 상태일 수 있다 — 모름)
            body, label = self._get(f"/runs/{number}")
            if body is None:
                return "gone" if label in ("HTTP 404", "HTTP 410") else "denied" if label in _DENIED else "unknown"
            return "unknown"
        if status in (401, 403):
            return "denied"
        return "present" if status in _REDIRECT or status == 200 else "unknown"

    def _exact(self, exact, exposure):
        """다시 검사: 실행 로그 위치는 그 실행의 zip에서, 산출물 위치는 그 산출물 — 지워졌으면 없음으로 확인한다"""
        runs: dict[int, set] = {}
        for location in sorted(exact):
            parts = location.split("/")
            if len(parts) >= 5 and parts[2] == "runs" and parts[3].isdecimal():
                runs.setdefault(int(parts[3]), set()).add(location)
            elif len(parts) == 5 and parts[2] == "artifacts" and parts[3].isdecimal():
                obj = self._one_artifact(int(parts[3]), exposure)
                if obj is None or obj.resource.location != location:
                    self.confirmed_missing.add(location)
                else:
                    yield obj
            else:
                self.confirmed_missing.add(location)
        for rid, wanted in runs.items():
            yield from self._logs(rid, exposure, wanted)
