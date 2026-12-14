"""
GitLab 프로젝트 저장소의 이력(예전 커밋) 수집기와 다시 검사한 이력 노출의 커밋이 아직 브랜치에 있는지 보기(수집용 토큰)

지운 파일이나 덮어쓴 판에만 남은 자격증명도 저장소를 읽을 수 있는 사람에게 노출이다. 브랜치의 커밋을 따라가며 커밋이 넣거나 바꾼
파일의 blob을 검사에 넘긴다. 이력은 크므로 실행마다 정해진 양만 읽고 진행을 돌려준다(루트 상태의 history — GitHub 이력과 같은 모양
done·walk·retry, 저장은 scan_root_service).

1. 프로젝트(공개 여부·기본 브랜치)와 걸을 ref head: 승인한 브랜치가 기본 브랜치가 아니면 그 브랜치만, 아니면 모든 브랜치와 모든
   태그(목록을 쪽마다 끝까지 — 기본 브랜치, 나머지 브랜치, 태그를 이름 차례로, 진행 상태 크기 상한 HISTORY_REFS_BYTES까지 — 넘는
   ref는 읽지 못한 것으로 센다). 걸은 범위(브랜치·태그 수, 상한을 넘었는가)는 history_scope로 결과에 남긴다
2. 지난 실행에서 읽지 못한 blob을 먼저 다시 읽음(정해진 횟수까지)
3. ref마다 커밋 목록을 쪽으로 걸음: 처음이면 head의 조상 전부, 전에 걸었으면 '<그때 head>..<지금 head>'(기본 브랜치가 아닌 ref의
   처음은 '<기본 브랜치의 걸은 head>..<head>'). 기준 커밋이 저장소에 없으면(공통 조상을 묻지 못함 — 정리된 강제 push) 처음부터 걷는다.
   여러 ref가 함께 가진 커밋은 한 번만 읽는다: 다 걸은 ref의 head를 가리키는 ref는 걷지 않고, 기본 브랜치가 아닌 ref에서 읽은 커밋은
   표지(진행의 seen — HISTORY_SEEN_COMMITS개)로 남겨 다른 ref가 나열해도 diff·파일 머리를 다시 읽지 않는다
4. 커밋의 diff에서 지우지 않은 승인 범위 안 경로마다 그 커밋의 파일 머리(HEAD)로 blob ID를 얻어 지연 읽기로 내보냄(같은 blob은
   내용 캐시가 다시 받지 않는다). 파일 머리의 정상 결과는 (정확한 커밋 SHA, 경로) → blob ID로 루트 상태(history_heads — 이 연결·이
   프로젝트의 루트)에 남겨 다음 실행에서 다시 묻지 않는다. 그 커밋의 diff를 지금 자격으로 읽고 승인 범위를 지금 본 뒤에만 찾는다 —
   커밋의 내용은 바뀌지 않으므로 탐지 정책이 바뀌어 이력을 처음부터 다시 걸어도 그대로 쓴다. 403·404·읽기 실패·브랜치 head는 남기지
   않는다(브랜치 이름이 같아도 새 커밋이면 새로 묻는다)

기본 브랜치가 아닌 브랜치에서 낸 blob이 그 브랜치의 지금 head에도 그대로 있으면(그 커밋이 head이거나 head의 파일 머리가 같은
blob) metadata history_branch에 브랜치 이름을 남긴다 — 화면이 "예전 커밋"이 아니라 "다른 브랜치의 지금 파일"로 보인다(_live).

이력 노출은 경로마다 하나다(판 표지 HISTORY_VERSION, 마지막으로 본 커밋·blob은 metadata의 commit_sha·history_ref). 이력 검사는
커밋이 사라졌다는 이유로 거두지 않는다. 그 경로를 다시 검사할 때(unreachable_commits) 그 커밋을 담은 브랜치·태그가 없으면 거두고 이력을
처음부터 다시 읽게 한다(scan_root_service._remove_history).

한계: Pipeline·Job 실행 기록과 브랜치·태그 어디에도 닿지 않는 커밋(머지 요청 ref 등)은 읽지 않는다. 표지에서 잊힌 커밋은 다른
ref가 다시 읽는다(내용은 캐시가 답한다). 함께 가진 커밋에는 먼저 걸은 브랜치의 이름만 history_branch로 남는다. 파일 머리를 읽지 못하면 그 커밋을 다음 실행에서 다시 읽고,
정한 횟수를 넘으면 그 경로는 읽지 못한 것으로만 센다(다시 읽을 목록에 넣지 않는다). GitLab에는 한도를 쓰지 않는 남은 한도 조회가 없어 지금 내용의 검사 몫을 따로 남기지 않는다(요청 예산·시간
예산만 본다).

문서: https://docs.gitlab.com/api/commits/, https://docs.gitlab.com/api/branches/, https://docs.gitlab.com/api/tags/,
https://docs.gitlab.com/api/repository_files/, https://docs.gitlab.com/api/repositories/
"""

from __future__ import annotations

import hashlib
import time
from collections.abc import Iterator
from urllib.parse import quote

from cremore.config import (
    HISTORY_HEAD_CACHE_BYTES,
    HISTORY_HEAD_CACHE_MAX,
    HISTORY_READ_ATTEMPTS,
    HISTORY_RETRY_BYTES,
    HISTORY_RETRY_LIMIT,
)
from cremore.engine.collector.collector_base_engine import (
    CollectedObject,
    CollectorError,
    history_refs,
    retry_list,
    seen_commits,
    seen_text,
)
from cremore.engine.detection.detection_model import ResourceRef
from cremore.engine.gitlab.project_collector_sync import _SHA, PAGE, GitLabCollector, _json

# 이력 노출의 판 표지 (지금 내용의 행은 빈 판이다)
HISTORY_VERSION = "history"
UNAVAILABLE = "GITLAB_HISTORY_UNAVAILABLE"
COMMITS_PER_RUN = 300  # 실행 하나가 걷는 커밋 상한
FILES_PER_COMMIT = 3000  # 커밋 하나에서 읽는 바뀐 파일 상한
# 걷기를 멈추고 남겨 두는 요청: 커밋 하나의 diff 쪽 읽기와 여유
_HEADROOM = FILES_PER_COMMIT // PAGE + 4


def _key(branch: str) -> str:
    # 브랜치 이름은 상태의 키가 되므로 그대로 쓰지 않는다(금지 키·길이)
    return hashlib.sha256(branch.encode()).hexdigest()[:16]


def _more(response, rows: list) -> bool:
    """다음 쪽이 있는지(x-next-page, 없으면 꽉 찬 쪽)"""
    following = response.headers.get("x-next-page")
    return bool(following.strip()) if following is not None else len(rows) >= PAGE


class GitLabHistoryCollector(GitLabCollector):
    """프로젝트 하나의 예전 커밋을 진행 상태에서 이어 읽는 수집기"""

    def __init__(self, client, *, history_state: dict | None = None, seconds: int | None = None,
                 head_cache: dict | None = None, **kwargs) -> None:
        """
        Args:
            history_state: 지난 실행이 돌려준 진행 ({"done": {ref 키: head}, "walk": 걷던 자리, "retry": 다시 읽을 blob,
                "seen": 기본 브랜치가 아닌 ref에서 읽은 커밋 표지}), 처음이면 None
            seconds: 실행의 시간 예산 (절반을 넘기면 새 커밋을 더 걷지 않는다)
            head_cache: 지난 실행들이 남긴 파일 머리 결과 ({"project": 프로젝트 ID, "entries": {"<커밋 SHA>:<경로>": blob ID}}) —
                다른 프로젝트의 것이면 쓰지 않는다
            그 밖: GitLabCollector와 같다 (ref는 승인한 브랜치)
        """
        super().__init__(client, **kwargs)
        cache = head_cache if isinstance(head_cache, dict) and head_cache.get("project") == self.project_id else {}
        entries = cache.get("entries") if isinstance(cache.get("entries"), dict) else {}
        self._blob_ids = {key: blob for key, blob in entries.items()
                       if isinstance(key, str) and isinstance(blob, str) and _SHA.fullmatch(blob)}
        state = history_state or {}
        self.done = dict(state.get("done") or {})
        self.walk = dict(state["walk"]) if isinstance(state.get("walk"), dict) else None
        self.retry = [list(item) for item in state.get("retry") or [] if isinstance(item, list) and len(item) == 4]
        self.marks = seen_commits(state.get("seen"))  # 기본 브랜치가 아닌 ref에서 읽은 커밋(SHA 앞 12자)
        self.seconds = seconds
        self.history_deferred = False  # GitLab에는 남은 한도로 미루는 일이 없다(scan_root_service가 읽는다)
        self._caught_up = False
        self._unread: list[list] = []
        self._pending = 0
        # 이 실행이 걸은 범위(결과·화면): 브랜치·태그 수, 상한을 넘어 뺀 ref가 있는가, 승인한 브랜치·커밋 하나만인가
        self.history_scope: dict | None = None
        # 걷는 브랜치 가운데 기본 브랜치가 아닌 것({브랜치 키: 이름} — 브랜치 목록을 걸을 때만, _live)
        self._branches: dict[str, str] = {}

    @property
    def history_caught_up(self) -> bool:
        """걸을 커밋도 다시 읽을 blob도 남지 않았는지 (지연 읽기가 끝난 뒤에 본다)"""
        return self._caught_up and not self.history_progress()["retry"]

    def history_progress(self) -> dict:
        """다음 실행이 이어 갈 진행 (다시 읽을 blob은 횟수·개수·크기 상한 안에서만)"""
        retry = retry_list(self.retry + self._unread, HISTORY_READ_ATTEMPTS, HISTORY_RETRY_LIMIT, HISTORY_RETRY_BYTES)
        marks = seen_text(self.marks)
        return {"done": self.done, "walk": self.walk, "retry": retry, **({"seen": marks} if marks else {})}

    def history_heads(self) -> dict:
        """
        다음 실행이 다시 쓸 파일 머리 결과 (진행과 따로 — 예산으로 멈춘 실행·탐지 정책이 바뀐 뒤에도 쓴다). 최근에 쓴 것부터
        HISTORY_HEAD_CACHE_MAX개·HISTORY_HEAD_CACHE_BYTES까지

        Returns:
            dict: {"project": 프로젝트 ID, "entries": {"<커밋 SHA>:<경로>": blob ID}}
        """
        kept, size = {}, 0
        for key in reversed(self._blob_ids):
            size += len(key.encode()) + len(self._blob_ids[key]) + 6
            if len(kept) >= HISTORY_HEAD_CACHE_MAX or size > HISTORY_HEAD_CACHE_BYTES:
                break
            kept[key] = self._blob_ids[key]
        return {"project": self.project_id, "entries": dict(reversed(kept.items()))}

    def _left(self) -> int:
        with self._lock:
            return self.request_budget.limit - self.request_budget.used - self._pending

    def _room(self, started: float, commits: int) -> bool:
        return (commits < COMMITS_PER_RUN and self._left() > _HEADROOM
                and (not self.seconds or time.monotonic() - started < self.seconds / 2))

    def collect(self) -> Iterator[CollectedObject]:
        """
        진행에서 이어 커밋을 걸으며 바뀐 blob을 검사할 객체로 내보냄

        Returns:
            Iterator[CollectedObject]: (경로, blob)마다 하나 (내용은 지연 읽기)
        """
        started = time.monotonic()
        # 1. 프로젝트와 걸을 브랜치
        response = self._get(f"/projects/{self.project_id}")
        if self._not_found(response):
            self._caught_up = True  # 다시 서두르지 않는다(이력 주기마다 다시 묻는다)
            return
        info = _json(response)
        if not isinstance(info, dict):
            raise self._read_error(UNAVAILABLE, "project")
        self._project(info)
        exposure = "public" if info.get("visibility") == "public" else "internal"
        default, heads = self._heads(str(info.get("default_branch") or ""))
        self.done = {k: v for k, v in self.done.items() if k in heads}  # 지워진 브랜치의 진행은 버린다
        if self.walk and self.walk.get("branch") not in heads:
            self.walk = None
        seen: set[tuple[str, str]] = set()
        # 2. 지난 실행에서 읽지 못한 blob
        while self.retry and self._room(started, 0):
            commit, path, blob, tries = self.retry.pop(0)
            if self._selected(path):
                seen.add((path, blob))
                yield self._history_object(exposure, commit, path, blob, tries)
        # 3. ref마다 커밋 걷기
        failed: set[str] = set()
        finished = set(self.done.values())  # 다 걸은 ref의 head(그 조상은 모두 읽었다)
        commits, stop = 0, False
        while not stop and self._room(started, commits):
            if self.walk is None:
                branch = next((k for k, sha in heads.items() if self.done.get(k) != sha and k not in failed), None)
                if branch is None:
                    break
                if branch != default and heads[branch] in finished:
                    self.done[branch] = heads[branch]  # 다 걸은 ref와 같은 커밋(태그가 브랜치 head에 있음 등): 걸을 것이 없다
                    continue
                base = self.done.get(branch) or (self.done.get(default, "") if branch != default else "")
                if base and not self._known(base, heads[branch]):
                    base = ""  # 기준 커밋이 저장소에 없다: 처음부터 걷는다(이미 검사한 blob은 캐시가 답한다)
                self.walk = {"branch": branch, "head": heads[branch], "base": base, "page": 1, "index": 0}
            page = self._page(self.walk)
            if page is None:
                if self._again("page_tries"):
                    break  # 다음 실행이 이 쪽을 다시 읽는다
                self._failed()  # 정한 횟수를 넘게 읽지 못했다: 이번 실행에서 이 브랜치는 그만 걷는다
                failed.add(self.walk["branch"])
                self.walk = None
                continue
            rows, more = page
            self.walk.pop("page_tries", None)
            for commit in rows[self.walk["index"]:]:
                if not self._room(started, commits):
                    stop = True
                    break
                mark = str(commit.get("id") or "")[:12] if isinstance(commit, dict) else ""
                if mark in self.marks:  # 앞 ref가 이미 읽은 커밋(기본 브랜치에 없는 것): diff·파일 머리를 다시 읽지 않는다
                    self.walk["index"] += 1
                    continue
                listed = self._changed(commit, commits, seen)
                if listed is None:  # 이번 실행에서 더 읽지 않는다: 그 커밋에서 다음 실행이 잇는다
                    stop = True
                    break
                sha, entries = listed
                for path, blob in entries:
                    seen.add((path, blob))
                    yield self._history_object(exposure, sha, path, blob, 0, branch=self._live(sha, path, blob))
                if self.walk["branch"] != default and _SHA.fullmatch(sha):
                    self.marks[sha[:12]] = None
                self.walk["index"] += 1
                self.walk.pop("tries", None)
                commits += 1
            else:
                if more:
                    self.walk.update(page=self.walk["page"] + 1, index=0)
                else:
                    self.done[self.walk["branch"]] = self.walk["head"]
                    finished.add(self.walk["head"])
                    self.walk = None
        self._caught_up = (self.walk is None and not failed and not self.retry
                           and all(self.done.get(k) == sha for k, sha in heads.items()))

    def _again(self, key: str = "tries") -> bool:
        """걷던 자리(key: 쪽은 page_tries, 커밋 diff는 tries)를 읽지 못했을 때 다음 실행에서 다시 읽을 차례인지"""
        tries = int(self.walk.get(key, 0)) + 1
        if tries < HISTORY_READ_ATTEMPTS:
            self.walk[key] = tries
            return True
        self.walk.pop(key, None)
        return False

    def _heads(self, default: str) -> tuple[str, dict]:
        """1. 걸을 ref head (기본 브랜치 키, {ref 키: head 커밋 SHA} 기본 브랜치·나머지 브랜치·태그 차례)"""
        approved = self.ref
        if approved and approved not in ("HEAD", default):
            self.history_scope = {"branches": 1, "tags": 0, "refs_over_limit": False,
                                  "selected": "commit" if _SHA.fullmatch(approved) else "branch"}
            if _SHA.fullmatch(approved):  # 관리자가 고른 커밋 하나의 조상만
                return _key(approved), {_key(approved): approved}
            sha = self._branch(approved)
            if sha is None:
                raise self._read_error(UNAVAILABLE, "branch")
            return _key(approved), {_key(approved): sha}
        names = self._refs("branches")
        if names is None:
            raise self._read_error(UNAVAILABLE, "branches")
        if default and default not in names and (sha := self._branch(default)):
            names[default] = sha  # 목록을 끝까지 읽지 못했어도 기본 브랜치는 기준이 되도록 따로 읽는다
        tags = self._refs("tags")
        if tags is None:
            self._failed()  # 태그 목록을 읽지 못했다: 이번에는 브랜치만 걷는다
        heads, self.history_scope = history_refs(names, tags or {}, default, _key)
        if self.history_scope["refs_over_limit"]:
            self._failed()  # 상한 밖 ref의 이력은 읽지 않았다
        self._branches = {_key(name): name for name in names if name != default and _key(name) in heads}
        return _key(default), heads

    def _refs(self, kind: str) -> dict[str, str] | None:
        """
        브랜치(kind branches)나 태그(tags) 목록 끝까지 — {이름: 커밋 SHA}(태그는 가리키는 커밋, 커밋이 아니면 뺀다).
        첫 쪽을 읽지 못하면 None, 뒤쪽을 읽지 못하면 읽은 데까지(읽지 못한 것으로 센다)
        """
        found: dict[str, str] = {}
        page = 1
        while True:
            response = self._get(f"/projects/{self.project_id}/repository/{kind}", {"per_page": PAGE, "page": page})
            rows = _json(response)
            if not isinstance(rows, list):
                if page == 1:
                    return None
                self._failed()
                return found
            for row in rows:
                name = row.get("name") if isinstance(row, dict) else None
                sha = (row.get("commit") or {}).get("id") if isinstance(row, dict) else None
                if isinstance(name, str) and isinstance(sha, str) and _SHA.fullmatch(sha):
                    found[name] = sha
            if not _more(response, rows):
                return found
            page += 1

    def _branch(self, name: str) -> str | None:
        """브랜치 하나의 head 커밋(읽지 못하면 None)"""
        data = _json(self._get(f"/projects/{self.project_id}/repository/branches/{quote(name, safe='')}"))
        sha = (data.get("commit") or {}).get("id") if isinstance(data, dict) else None
        return sha if isinstance(sha, str) and _SHA.fullmatch(sha) else None

    def _known(self, base: str, head: str) -> bool:
        """기준 커밋이 저장소에 있는지(공통 조상을 물어 200 — 모르는 커밋은 400)"""
        response = self._get(f"/projects/{self.project_id}/repository/merge_base", [("refs[]", base), ("refs[]", head)])
        return response is not None and response.status_code == 200

    def _page(self, walk: dict):
        """걷기의 한 쪽 (head에서 조상으로, 기준이 있으면 '<기준>..<head>' 범위) — (커밋들, 다음 쪽이 있는지) 또는 None"""
        ref = f"{walk['base']}..{walk['head']}" if walk["base"] else walk["head"]
        response = self._get(f"/projects/{self.project_id}/repository/commits",
                             {"ref_name": ref, "per_page": PAGE, "page": walk["page"]})
        rows = _json(response)
        return (rows, _more(response, rows)) if isinstance(rows, list) else None

    def _changed(self, commit: dict, commits: int, seen: set):
        """
        4. 커밋 하나가 넣거나 바꾼 승인 범위 안의 (경로, blob)

        Returns:
            tuple | None: (커밋 SHA, [(경로, blob)]), 이번 실행에서 이 커밋을 더 읽지 않으면 None (diff나 파일 머리를 못 읽어
            다시 읽을 차례이거나, 파일 머리와 blob을 읽을 요청 몫이 남지 않았다)
        """
        sha = str((commit or {}).get("id") or "") if isinstance(commit, dict) else ""
        if not _SHA.fullmatch(sha):
            return sha, []
        files: list = []
        for page in range(1, FILES_PER_COMMIT // PAGE + 1):
            response = self._get(f"/projects/{self.project_id}/repository/commits/{sha}/diff",
                                 {"per_page": PAGE, "page": page})
            batch = _json(response)
            if not isinstance(batch, list):
                if self._again():
                    return None
                self._failed()  # 정한 횟수를 넘게 읽지 못했다: 그 커밋은 읽지 못한 것으로 세고 넘어간다
                return sha, []
            files.extend(batch)
            if not _more(response, batch):
                break
        else:
            self._failed()  # 커밋 하나에서 읽는 파일 상한을 넘었다
        paths = list(dict.fromkeys(
            entry["new_path"] for entry in files
            if isinstance(entry, dict) and not entry.get("deleted_file") and entry.get("b_mode") != "160000"
            and isinstance(entry.get("new_path"), str) and entry["new_path"] and self._selected(entry["new_path"])))
        per_path = 3 if self._branches.get(self.walk["branch"]) else 2  # 다른 브랜치는 head의 파일 머리도 묻는다(_live)
        if commits and per_path * len(paths) + _HEADROOM >= self._left():
            return None  # 파일 머리와 blob을 다 읽을 몫이 없다: 예산으로 멈춰 진행을 잃기 전에 다음 실행에 맡긴다
        entries, retry = [], True
        for path in paths:
            blob = self._blob_id(sha, path)
            if blob is None:
                if retry and self._again():
                    return None  # 한도·일시 장애일 수 있다: 다음 실행이 이 커밋을 다시 읽는다(아직 아무것도 내지 않았다)
                retry = False  # 정한 횟수를 넘었다: 이 커밋에서 읽지 못한 경로는 읽지 못한 것으로 세고 넘어간다
                self._failed()
            elif (path, blob) not in seen:
                entries.append((path, blob))
        return sha, entries

    def _blob_id(self, commit: str, path: str) -> str | None:
        """그 커밋의 파일 머리(HEAD — 본문 없음)에서 blob ID. 지난 실행이 같은 (커밋, 경로)를 이미 읽었으면 다시 묻지 않는다(정상 결과만
        남긴다 — 부르는 쪽이 그 커밋의 diff를 지금 자격으로 읽고 승인 범위를 본 뒤다)"""
        key = f"{commit}:{path}"
        cached = self._blob_ids.pop(key, None)
        if cached is not None:
            self._blob_ids[key] = cached  # 최근에 쓴 것으로
            return cached
        encoded = quote(path, safe="").replace(".", "%2E")
        response = self._get(f"/projects/{self.project_id}/repository/files/{encoded}", {"ref": commit}, method="HEAD")
        blob = response.headers.get("x-gitlab-blob-id") if response is not None and response.status_code == 200 else None
        if isinstance(blob, str) and _SHA.fullmatch(blob):
            self._blob_ids[key] = blob
            return blob
        return None

    def _live(self, commit: str, path: str, blob: str) -> str:
        """
        기본 브랜치가 아닌 브랜치를 걷는 중이면 그 브랜치의 지금 head에 이 경로의 이 blob이 그대로 있는지: 있으면 브랜치 이름(그 커밋이
        head이거나 head의 파일 머리 blob ID가 같다 — 그 브랜치의 지금 파일이지 예전 커밋에만 남은 값이 아니다), 아니면 "".
        기본 브랜치의 지금 파일은 지금 내용 검사가 따로 본다

        한계: 걸을 때의 head 기준이다. 뒤에 그 브랜치에서 값을 지우거나 브랜치를 지워도 그 노출의 표시는 같은 위치를 다시 보기 전까지
        남는다(관측 메타데이터 history_branch는 그 칸을 내지 않는 관측이 지우지 않는다)
        """
        name = self._branches.get(self.walk["branch"]) if self.walk else None
        if not name:
            return ""
        head = self.walk["head"]
        return name if commit == head or self._blob_id(head, path) == blob else ""

    def _history_object(self, exposure: str, commit: str, path: str, blob: str, tries: int, *,
                        branch: str = "") -> CollectedObject:
        with self._lock:
            self._pending += 1
        ref = ResourceRef(source_type="gitlab", resource=self.project_path or self.project_id, location=path, revision=blob,
                          version_id=HISTORY_VERSION,
                          metadata={"exposure": exposure, "commit_sha": commit, "blob_sha": blob, "history": "commit",
                                    "history_ref": blob, **self._where(), **({"history_branch": branch} if branch else {})})
        obj = CollectedObject(ref, None)
        obj.loader = lambda: self._load(ref, commit, tries, obj)
        return obj

    def _load(self, ref: ResourceRef, commit: str, tries: int, obj: CollectedObject | None = None) -> bytes | None:
        with self._lock:
            self._pending -= 1
        data = self._blob(ref.revision, ref.location, commit, obj=obj)  # LFS 포인터면 그 커밋의 LFS 객체
        if data is None and obj is not None and obj.ranges is not None:
            # 크기 상한을 넘은 파일: 스캔이 흘려 받아 조각 검사한다(다시 읽을 목록에 넣지 않는다).
            # 한계: 그 흘려 받기가 끊기면 읽기 실패로만 센다(다음 실행이 다시 읽지 않는다)
            return None
        if data is None:
            with self._lock:
                self._unread.append([commit, ref.location, ref.revision, tries + 1])
        else:
            ref.size = len(data)  # 바이트 예산은 읽은 크기로 센다(목록이 크기를 주지 않는다)
        return data


def commit_reach(collector: GitLabCollector, commits) -> dict[str, bool | None]:
    """
    커밋마다 이력 검사가 걷는 브랜치·태그에 담겼는지 (참 담김, 거짓 어디에도 없음 — 이력을 다시 써 사라짐, None 모름)

    커밋마다 그 커밋을 담은 브랜치·태그(`commits/<SHA>/refs?type=all`)를 묻는다. 저장소가 그 커밋을 모르면(404) 또는 담은 ref가
    없으면 사라진 것이다. 관리자가 기본 브랜치가 아닌 브랜치를 승인했으면 그 브랜치가 목록에 있을 때만 담긴 것이고 없을 때만(다음
    쪽이 남았으면 모름) 사라진 것이다. 커밋을 승인했으면 그 커밋은 담기고 다른 커밋은 모른다(조상인지 묻지 않는다). 읽기 실패·예산·
    모르는 응답도 모름이다.

    Args:
        collector: 같은 프로젝트를 읽은 수집기 (클라이언트·토큰·ref·요청 예산을 함께 쓴다)
        commits: 확인할 커밋 SHA (SHA가 아닌 값은 보지 않는다)

    Returns:
        dict: SHA 모양인 커밋 → 참·거짓·None
    """
    wanted = sorted({c for c in commits if isinstance(c, str) and _SHA.fullmatch(c)})
    unknown = dict.fromkeys(wanted)
    if not wanted:
        return unknown
    try:
        info = _json(collector._get(f"/projects/{collector.project_id}"))
        if not isinstance(info, dict):
            return unknown
        approved = collector.ref
        single = approved not in ("", "HEAD", str(info.get("default_branch") or ""))
        if single and _SHA.fullmatch(approved):
            return {commit: True if commit == approved else None for commit in wanted}
        reach = dict(unknown)
        for commit in wanted:
            response = collector._get(f"/projects/{collector.project_id}/repository/commits/{commit}/refs",
                                      {"type": "branch" if single else "all", "per_page": PAGE})
            rows = _json(response)
            if response is not None and response.status_code == 404:
                reach[commit] = False  # 저장소가 그 커밋을 모른다
            elif isinstance(rows, list):
                names = {row.get("name") for row in rows if isinstance(row, dict)}
                if (approved in names) if single else names:
                    reach[commit] = True
                elif not _more(response, rows):
                    reach[commit] = False
        return reach
    except CollectorError:  # 예산·시간이 다했다: 이번에는 판단하지 않는다
        return unknown


def unreachable_commits(collector: GitLabCollector, commits) -> set[str]:
    """
    이력 검사가 걷는 브랜치·태그 어디에도 담기지 않은 커밋 (이력을 다시 써 사라진 커밋, commit_reach가 거짓인 것)

    하나라도 확실하지 않으면 닿는 것으로 본다: 잘못 거두지 않는다.

    Args:
        collector: 같은 프로젝트를 읽은 수집기 (클라이언트·토큰·ref·요청 예산을 함께 쓴다)
        commits: 확인할 커밋 SHA (SHA가 아닌 값은 보지 않는다)

    Returns:
        set[str]: 어느 걸을 브랜치에도 담기지 않은 커밋
    """
    return {commit for commit, reached in commit_reach(collector, commits).items() if reached is False}


class GitLabHistoryPathCollector(GitLabCollector):
    """
    예전 커밋에서 본 노출 하나를 사람이 다시 검사: 그 커밋의 정확한 경로만 읽어 이력 객체로 낸다

    읽기 전에 그 커밋이 이력 검사가 걷는 브랜치에 담겼는지 본다(commit_reach — ref는 승인한 브랜치 그대로). 없으면 읽지 않고(그
    경로의 이력 노출은 다시 검사 실행이 거둔다), 모르면 읽지 않고 GITLAB_HISTORY_UNAVAILABLE로 끝낸다. 낸 객체는 이력 검사가 낸
    것과 같은 모양이라(판 HISTORY_VERSION, history_ref = 그 blob) 같은 이력 노출 행에 맞는다.
    """

    def __init__(self, client, *, commit: str, **kwargs) -> None:
        """
        Args:
            commit: 그 노출을 본 커밋 SHA
            그 밖: GitLabCollector와 같다 (ref는 승인한 브랜치, exact_paths는 그 노출의 경로)
        """
        super().__init__(client, **kwargs)
        self.history_commit = commit
        #: 커밋이 걸을 브랜치에 담겼는지 (참 담김, 거짓 사라짐, None 모름·아직 보지 않음)
        self.history_reach: bool | None = None

    def collect(self) -> Iterator[CollectedObject]:
        """
        담긴 커밋이면 그 커밋의 정확 경로를 이력 객체로 내보냄

        Returns:
            Iterator[CollectedObject]: 경로마다 하나 (사라진 커밋이면 없음)
        """
        self.history_reach = commit_reach(self, [self.history_commit]).get(self.history_commit)
        if self.history_reach is False:
            return
        if self.history_reach is not True:
            raise CollectorError(UNAVAILABLE, "commit")
        yield from super().collect()

    def _entries(self) -> list[dict]:
        # 그 커밋의 트리를 읽는다. 승인한 브랜치(ref)는 그대로 둔다: 읽은 뒤 거둘지 볼 때도 같은 브랜치를 고른다
        approved, self.ref = self.ref, self.history_commit
        try:
            return super()._entries()
        finally:
            self.ref = approved

    def _object(self, path, sha, exposure, data, *, loader=None) -> CollectedObject:
        return CollectedObject(
            ResourceRef(source_type="gitlab", resource=self.project_path or self.project_id, location=path,
                        size=len(data) if data is not None else 0, revision=sha, version_id=HISTORY_VERSION,
                        metadata={"exposure": exposure, "commit_sha": self.commit_sha, "blob_sha": sha,
                                  "history": "commit", "history_ref": sha, **self._where()}),
            data, loader=loader)
