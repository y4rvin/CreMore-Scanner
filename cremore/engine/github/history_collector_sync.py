"""
GitHub 저장소 이력(예전 커밋) 수집기

지운 파일이나 덮어쓴 판에만 남은 자격증명도 저장소를 읽을 수 있는 사람에게 노출이다. 브랜치의 커밋을 따라가며 커밋이
넣거나 바꾼 blob을 검사에 넘긴다. 이력은 크므로 실행마다 정해진 양만 읽고 진행을 돌려준다(루트 상태의 history).

1. 시간당 한도·공개 여부·기본 브랜치와 걸을 ref head를 읽음
    1-1. 관리자가 기본 브랜치가 아닌 ref를 승인했으면 그 ref의 조상만, 아니면 모든 브랜치와 모든 태그(목록을 쪽마다 끝까지 —
         기본 브랜치, 나머지 브랜치, 태그를 이름 차례로, 진행 상태 크기 상한 HISTORY_REFS_BYTES까지. 넘는 ref는 읽지 못한 것으로
         센다). 걸은 범위는 history_scope로 결과에 남긴다
2. 지난 실행에서 읽지 못한 blob을 먼저 다시 읽음 (정해진 횟수까지)
3. ref마다 커밋을 걸음: 처음이면 head에서 모든 조상을, 전에 걸었으면 그때 head 이후(비교 API)만
    3-1. 기본 브랜치를 걸은 뒤 다른 ref는 기본 브랜치에 없는 커밋만 걷는다
    3-2. 여러 ref가 함께 가진 커밋은 한 번만 읽는다: 다 걸은 ref의 head를 가리키는 ref는 걷지 않고, 기본 브랜치가 아닌 ref에서
         읽은 커밋은 표지(진행의 seen — HISTORY_SEEN_COMMITS개)로 남겨 다른 ref가 나열해도 파일 목록을 다시 읽지 않는다
4. 커밋의 바뀐 파일 중 승인 범위 안의 blob을 지연 읽기로 내보냄 (같은 blob은 내용 캐시가 다시 받지 않는다)

이력 노출은 경로마다 하나다(판 표지 HISTORY_VERSION, 마지막으로 본 커밋·blob은 metadata의 commit_sha·history_ref).
이력 검사는 커밋이 사라졌다는 이유로 거두지 않는다. 그 경로를 다시 검사할 때(unreachable_commits) 그 커밋이 걸을 브랜치
어디에서도 닿지 않으면(이력을 다시 써 강제 push) 거두고 이력을 처음부터 다시 읽게 한다: 다른 커밋에 같은 값이 남았으면 다시
연다. 머지 커밋도 읽는다: GitHub는 첫 부모와의 차이를 주므로 합쳐진 브랜치의 blob은 캐시가 답하고, 충돌을 풀며 머지에서
새로 넣은 내용만 내려받는다. 사람이 이력 노출 하나를 다시 검사하면 GitHubHistoryPathCollector가 그 커밋이 닿을 때만 그 커밋의
그 경로를 읽는다(commit_reach).

한계: 브랜치·태그 어디에서도 닿지 않는 커밋(풀 요청 ref 등)은 읽지 않는다. 표지에서 잊힌 커밋은 다른 ref가 다시 읽는다(내용은
캐시가 답한다).

문서: https://docs.github.com/en/rest/commits/commits, .../branches/branches, .../repos/repos#list-repository-tags
"""

from __future__ import annotations

import hashlib
import threading
import time
from collections.abc import Iterator
from urllib.parse import quote

from cremore.config import (
    GITHUB_HISTORY_COMMITS_PER_RUN,
    GITHUB_HISTORY_MAX_FILES_PER_COMMIT,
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
from cremore.engine.github.repository_collector_sync import _SHA, GitHubCollector, fetch_json

# 이력 노출의 판 표지 (지금 내용의 행은 빈 판이다)
HISTORY_VERSION = "history"
_PAGE = 100
# 시간당 한도를 다시 확인하는 커밋 간격
_QUOTA_EVERY = 50
# 걷기를 멈추고 남겨 두는 요청: 커밋 하나의 파일 쪽 읽기와 여유
_HEADROOM = GITHUB_HISTORY_MAX_FILES_PER_COMMIT // _PAGE + 4
_GONE = ("HTTP 404", "HTTP 422")


def _key(branch: str) -> str:
    # 브랜치 이름은 상태의 키가 되므로 그대로 쓰지 않는다(금지 키·길이)
    return hashlib.sha256(branch.encode()).hexdigest()[:16]


class GitHubHistoryCollector(GitHubCollector):
    """저장소 하나의 예전 커밋을 진행 상태에서 이어 읽는 수집기"""

    def __init__(self, *args, history_state: dict | None = None, seconds: int | None = None, **kwargs) -> None:
        """
        Args:
            history_state: 지난 실행이 돌려준 진행 ({"done": {ref 키: head}, "walk": 걷던 자리, "retry": 다시 읽을
                blob, "seen": 기본 브랜치가 아닌 ref에서 읽은 커밋 표지}), 처음이면 None
            seconds: 실행의 시간 예산 (절반을 넘기면 새 커밋을 더 걷지 않는다)
            그 밖: GitHubCollector와 같다 (ref는 승인한 브랜치)
        """
        super().__init__(*args, **kwargs)
        state = history_state or {}
        self.done = dict(state.get("done") or {})
        self.walk = dict(state["walk"]) if isinstance(state.get("walk"), dict) else None
        self.retry = [list(item) for item in state.get("retry") or [] if isinstance(item, list) and len(item) == 4]
        self.marks = seen_commits(state.get("seen"))  # 기본 브랜치가 아닌 ref에서 읽은 커밋(SHA 앞 12자)
        self.seconds = seconds
        # 이 실행이 걸은 범위(결과·화면): 브랜치·태그 수, 상한을 넘어 뺀 ref가 있는가, 승인한 브랜치·커밋 하나만인가
        self.history_scope: dict | None = None
        # 한도가 모자라 아무것도 읽지 않은 실행은 진행·따라잡음을 바꾸지 않는다
        self.history_deferred = False
        self._caught_up = False
        self._unread: list[list] = []
        self._pending = 0
        self._lock_pending = threading.Lock()
        self._quota_at, self._quota = 0, True

    @property
    def history_caught_up(self) -> bool:
        """걸을 커밋도 다시 읽을 blob도 남지 않았는지 (지연 읽기가 끝난 뒤에 본다)"""
        return self._caught_up and not self.history_progress()["retry"]

    def history_progress(self) -> dict:
        """다음 실행이 이어 갈 진행 (다시 읽을 blob은 횟수·개수·크기 상한 안에서만)"""
        retry = retry_list(self.retry + self._unread, HISTORY_READ_ATTEMPTS, HISTORY_RETRY_LIMIT,
                           HISTORY_RETRY_BYTES)
        marks = seen_text(self.marks)
        return {"done": self.done, "walk": self.walk, "retry": retry, **({"seen": marks} if marks else {})}

    def _get(self, path: str):
        return fetch_json(self.client, self.base_url + path, self._headers(), before_attempt=self._request,
                          credential=self.token)

    def _left(self) -> int:
        # 한계: 캐시가 답한 지연 읽기는 요청을 쓰지 않는데도 남은 몫에서 빼 둔다(작은 예산에서 일찍 멈출 뿐이다)
        with self._lock_pending:
            return self.request_budget.limit - self.request_budget.used - self._pending

    def _room(self, started: float, commits: int) -> bool:
        if not (commits < GITHUB_HISTORY_COMMITS_PER_RUN and self._left() > _HEADROOM
                and (not self.seconds or time.monotonic() - started < self.seconds / 2)):
            return False
        if commits - self._quota_at >= _QUOTA_EVERY:
            self._quota_at, self._quota = commits, self._quota_ok()
        return self._quota

    def _quota_ok(self) -> bool:
        """GitHub 시간당 한도의 절반은 지금 내용의 검사에 남긴다 (/rate_limit은 한도를 쓰지 않는다)"""
        data, _ = self._get("/rate_limit")
        core = ((data or {}).get("resources") or {}).get("core") if isinstance(data, dict) else None
        if not isinstance(core, dict) or not core.get("limit"):
            return True  # 한도가 꺼진 Enterprise Server
        return int(core.get("remaining") or 0) * 2 >= int(core["limit"])

    def collect(self) -> Iterator[CollectedObject]:
        """
        진행에서 이어 커밋을 걸으며 바뀐 blob을 검사할 객체로 내보냄

        Returns:
            Iterator[CollectedObject]: 커밋과 경로마다 하나 (내용은 지연 읽기)
        """
        started = time.monotonic()
        # 1. 한도가 모자라면 아무것도 읽지 않고 다음 실행에 맡긴다
        if not self._quota_ok():
            self.history_deferred = True
            return
        info, label = self._get(f"/repos/{self.owner}/{self.repo}")
        if not isinstance(info, dict):
            raise CollectorError("GITHUB_HISTORY_UNAVAILABLE", label)
        exposure = "public" if info.get("private") is False else "internal"
        slug = f"{self.owner}/{self.repo}"
        default, heads = self._heads(str(info.get("default_branch") or ""))
        # 지워진 브랜치의 진행은 버린다
        self.done = {k: v for k, v in self.done.items() if k in heads}
        if self.walk and self.walk.get("branch") not in heads:
            self.walk = None
        seen: set[tuple[str, str]] = set()
        # 2. 지난 실행에서 읽지 못한 blob
        while self.retry and self._room(started, 0):
            commit, path, blob, tries = self.retry.pop(0)
            if self._selected(path):
                seen.add((path, blob))
                yield self._object(slug, exposure, commit, path, blob, tries)
        # 3. ref마다 커밋 걷기
        failed: set[str] = set()
        finished = set(self.done.values())  # 다 걸은 ref의 head(그 조상은 모두 읽었다)
        commits = 0
        stop = False
        while not stop and self._room(started, commits):
            if self.walk is None:
                branch = next((k for k, sha in heads.items() if self.done.get(k) != sha and k not in failed), None)
                if branch is None:
                    break
                if branch != default and heads[branch] in finished:
                    self.done[branch] = heads[branch]  # 다 걸은 ref와 같은 커밋(태그가 브랜치 head에 있음 등): 걸을 것이 없다
                    continue
                base = self.done.get(branch) or (self.done.get(default, "") if branch != default else "")
                self.walk = {"branch": branch, "head": heads[branch], "base": base, "page": 1, "index": 0}
            page, label = self._page(self.walk)
            if page is None:
                if label not in _GONE and self._again("page_tries"):
                    break  # 다음 실행이 이 쪽을 다시 읽는다
                if self.walk["base"]:
                    # 비교 기준 커밋이 없어졌거나(강제 push 뒤) 비교 응답을 끝내 읽지 못했다: 그 브랜치를 처음부터 걷는다
                    self.walk.update(base="", page=1, index=0)
                    continue
                self._failed()
                if label in _GONE:  # 걷던 head가 없어졌다: 다음 실행이 새 head로 처음부터 걷는다
                    failed.add(self.walk["branch"])
                    self.walk = None
                else:  # 이 쪽을 끝내 읽지 못했다: 읽지 못한 것으로 세고 다음 쪽으로
                    self.walk.update(page=self.walk["page"] + 1, index=0)
                continue
            self.walk.pop("page_tries", None)
            for commit in page[self.walk["index"]:]:
                if not self._room(started, commits):
                    stop = True
                    break
                mark = str((commit or {}).get("sha") or "")[:12] if isinstance(commit, dict) else ""
                if mark in self.marks:  # 앞 ref가 이미 읽은 커밋(기본 브랜치에 없는 것): 파일 목록을 다시 읽지 않는다
                    self.walk["index"] += 1
                    continue
                listed = self._changed(commit, commits, seen)
                if listed is None:  # 이번 실행에서 더 읽지 않는다: 그 커밋에서 다음 실행이 잇는다
                    stop = True
                    break
                sha, entries = listed
                for path, blob in entries:
                    if (path, blob) not in seen:
                        seen.add((path, blob))
                        yield self._object(slug, exposure, sha, path, blob, 0)
                if self.walk["branch"] != default and _SHA.fullmatch(sha):
                    self.marks[sha[:12]] = None
                self.walk["index"] += 1
                self.walk.pop("tries", None)
                commits += 1
            else:
                if len(page) < _PAGE:
                    self.done[self.walk["branch"]] = self.walk["head"]
                    finished.add(self.walk["head"])
                    self.walk = None
                else:
                    self.walk.update(page=self.walk["page"] + 1, index=0)
        self._caught_up = (self.walk is None and not failed and not self.retry
                           and all(self.done.get(k) == sha for k, sha in heads.items()))

    def _again(self, key: str = "tries") -> bool:
        """걷던 자리(key: 쪽은 page_tries, 커밋 파일 목록은 tries)를 읽지 못했을 때 다음 실행에서 다시 읽을 차례인지"""
        tries = int(self.walk.get(key, 0)) + 1
        if tries < HISTORY_READ_ATTEMPTS:
            self.walk[key] = tries
            return True
        self.walk.pop(key, None)
        return False

    def _heads(self, default_name: str) -> tuple[str, dict]:
        """1. 걸을 ref head (기본 브랜치 키, {ref 키: head 커밋 SHA} 기본 브랜치·나머지 브랜치·태그 차례)"""
        approved = (self.ref or "").removeprefix("refs/heads/")
        if approved and approved not in ("HEAD", default_name):
            # 관리자가 고른 브랜치(또는 커밋)의 이력만 읽는다
            self.history_scope = {"branches": 1, "tags": 0, "refs_over_limit": False,
                                  "selected": "commit" if _SHA.fullmatch(approved) else "branch"}
            if _SHA.fullmatch(approved):
                return _key(approved), {_key(approved): approved}
            data, label = self._get(f"/repos/{self.owner}/{self.repo}/branches/{quote(approved, safe='')}")
            sha = str(((data or {}).get("commit") or {}).get("sha") or "") if isinstance(data, dict) else ""
            if not _SHA.fullmatch(sha):
                raise CollectorError("GITHUB_HISTORY_UNAVAILABLE", label)
            return _key(approved), {_key(approved): sha}
        names, label = self._refs("branches")
        if names is None:
            raise CollectorError("GITHUB_HISTORY_UNAVAILABLE", label)
        if default_name and default_name not in names:
            # 목록을 끝까지 읽지 못했어도 기본 브랜치는 기준이 되도록 따로 읽는다
            data, _ = self._get(f"/repos/{self.owner}/{self.repo}/branches/{quote(default_name, safe='')}")
            sha = str(((data or {}).get("commit") or {}).get("sha") or "") if isinstance(data, dict) else ""
            if _SHA.fullmatch(sha):
                names[default_name] = sha
        tags, _ = self._refs("tags")
        if tags is None:
            self._failed()  # 태그 목록을 읽지 못했다: 이번에는 브랜치만 걷는다
        heads, self.history_scope = history_refs(names, tags or {}, default_name, _key)
        if self.history_scope["refs_over_limit"]:
            self._failed()  # 상한 밖 ref의 이력은 읽지 않았다
        return _key(default_name), heads

    def _refs(self, kind: str) -> tuple[dict[str, str] | None, str]:
        """
        브랜치(kind branches)나 태그(tags) 목록 끝까지 — ({이름: 커밋 SHA}, 첫 쪽을 읽지 못했으면 그 표시). 태그는 가리키는 커밋.
        첫 쪽을 읽지 못하면 None, 뒤쪽을 읽지 못하면 읽은 데까지(읽지 못한 것으로 센다)
        """
        found: dict[str, str] = {}
        page = 1
        while True:
            rows, label = self._get(f"/repos/{self.owner}/{self.repo}/{kind}?per_page={_PAGE}&page={page}")
            if not isinstance(rows, list):
                if page == 1:
                    return None, label
                self._failed()
                return found, ""
            for row in rows:
                sha = str(((row or {}).get("commit") or {}).get("sha") or "") if isinstance(row, dict) else ""
                if _SHA.fullmatch(sha):
                    found[str(row.get("name"))] = sha
            if len(rows) < _PAGE:
                return found, ""
            page += 1

    def _page(self, walk: dict):
        """걷기의 한 쪽 (비교 API는 오래된 것부터, 커밋 목록은 head에서 조상으로)"""
        if walk["base"]:
            data, label = self._get(f"/repos/{self.owner}/{self.repo}/compare/{walk['base']}...{walk['head']}"
                                    f"?per_page={_PAGE}&page={walk['page']}")
            commits = data.get("commits") if isinstance(data, dict) else None
        else:
            commits, label = self._get(f"/repos/{self.owner}/{self.repo}/commits?sha={walk['head']}"
                                       f"&per_page={_PAGE}&page={walk['page']}")
        return (commits, label) if isinstance(commits, list) else (None, label)

    def _changed(self, commit: dict, commits: int, seen: set):
        """
        4. 커밋 하나가 넣거나 바꾼 승인 범위 안의 (경로, blob)

        Returns:
            tuple | None: (커밋 SHA, [(경로, blob)]), 이번 실행에서 이 커밋을 더 읽지 않으면 None (목록을 못 읽어 다시
            읽을 차례이거나, 그 blob을 읽을 요청 몫이 남지 않았다)
        """
        sha = str((commit or {}).get("sha") or "")
        if not _SHA.fullmatch(sha):
            return sha, []
        files: list = []
        for page in range(1, GITHUB_HISTORY_MAX_FILES_PER_COMMIT // _PAGE + 1):
            data, _ = self._get(f"/repos/{self.owner}/{self.repo}/commits/{sha}?per_page={_PAGE}&page={page}")
            batch = data.get("files") if isinstance(data, dict) else None
            if not isinstance(batch, list):
                if self._again():
                    return None
                self._failed()  # 정한 횟수를 넘게 읽지 못했다: 그 커밋은 읽지 못한 것으로 세고 넘어간다
                return sha, []
            files.extend(batch)
            if len(batch) < _PAGE:
                break
        else:
            self._failed()  # GitHub가 주는 파일 수 상한을 넘은 커밋이다
        entries = [(str(entry.get("filename") or ""), str(entry.get("sha") or "")) for entry in files
                   if entry.get("status") != "removed"]
        # 승인 범위 안의 blob만. 이 실행에서 이미 낸 blob(머지 커밋이 다시 나열한 합쳐진 브랜치의 파일 등)은 요청 몫에 세지 않는다
        entries = [(path, blob) for path, blob in entries
                   if path and _SHA.fullmatch(blob) and self._selected(path) and (path, blob) not in seen]
        if commits and len(entries) + _HEADROOM >= self._left():
            return None  # 이 커밋의 blob을 다 읽을 몫이 없다: 예산으로 멈춰 진행을 잃기 전에 다음 실행에 맡긴다
        return sha, entries

    def _object(self, slug: str, exposure: str, commit: str, path: str, blob: str, tries: int) -> CollectedObject:
        with self._lock_pending:
            self._pending += 1
        ref = ResourceRef(source_type="github", resource=slug, location=path, revision=blob, version_id=HISTORY_VERSION,
                          metadata={"exposure": exposure, "commit_sha": commit, "blob_sha": blob, "history": "commit",
                                    "history_ref": blob,
                                    **({"github_host": self.github_host} if self.github_host else {})})
        obj = CollectedObject(ref, None)
        obj.loader = lambda: self._load(ref, commit, tries, obj)
        return obj

    def _load(self, ref: ResourceRef, commit: str, tries: int, obj: CollectedObject | None = None) -> bytes | None:
        with self._lock_pending:
            self._pending -= 1
        data = self._blob(ref.revision, obj=obj)
        if data is None and obj is not None and obj.ranges is not None:
            # 크기 상한을 넘은 파일: 스캔이 흘려 받아 조각 검사한다(다시 읽을 목록에 넣지 않는다).
            # 한계: 그 흘려 받기가 끊기면 읽기 실패로만 센다(다음 실행이 다시 읽지 않는다)
            return None
        if data is None:
            with self._lock_pending:
                self._unread.append([commit, ref.location, ref.revision, tries + 1])
        else:
            ref.size = len(data)  # 바이트 예산은 읽은 크기로 센다(목록이 크기를 주지 않는다)
        return data


def commit_reach(collector: GitHubCollector, commits) -> dict[str, bool | None]:
    """
    커밋마다 이력 검사가 걷는 브랜치·태그 head에서 닿는지 (참 닿음, 거짓 어디서도 닿지 않음 — 이력을 다시 써 사라짐, None 모름)

    ref는 이력 검사와 같게 고른다(승인한 다른 브랜치면 그 브랜치만, 아니면 모든 브랜치와 태그). 비교 API에서 head가 그 커밋과 같거나 앞서면
    (identical·ahead) 닿고, 뒤지거나 갈라졌거나(behind·diverged) 그 커밋을 모르면(404·422) 그 head에서는 닿지 않는다.
    확실하지 않은 답(읽기 실패·한도·예산·상한 밖 브랜치·모르는 응답)이 나오면 그 커밋은 더 묻지 않고 모름이다.

    Args:
        collector: 같은 저장소를 읽는 수집기 (클라이언트·토큰·ref·요청 예산을 함께 쓴다)
        commits: 확인할 커밋 SHA (SHA가 아닌 값은 보지 않는다)

    Returns:
        dict: SHA 모양인 커밋 → 참·거짓·None
    """
    wanted = sorted({c for c in commits if isinstance(c, str) and _SHA.fullmatch(c)})
    unknown = dict.fromkeys(wanted)
    if not wanted:
        return unknown
    checker = GitHubHistoryCollector(collector.client, collector.owner, collector.repo, ref=collector.ref,
                                     token=collector.token, base_url=collector.base_url,
                                     request_budget=collector.request_budget)
    slug = f"/repos/{checker.owner}/{checker.repo}"
    try:
        info, _ = checker._get(slug)
        if not isinstance(info, dict):
            return unknown
        _default, heads = checker._heads(str(info.get("default_branch") or ""))
        if checker.failed_objects or not heads:
            return unknown  # 상한 밖 브랜치가 있거나 브랜치 목록을 다 읽지 못했다
        reach = {}
        for commit in wanted:
            reach[commit] = False
            for head in heads.values():
                data, label = checker._get(f"{slug}/compare/{commit}...{head}?per_page=1")
                status = data.get("status") if isinstance(data, dict) else None
                if status not in ("behind", "diverged") and not (data is None and label in _GONE):
                    reach[commit] = True if status in ("identical", "ahead") else None
                    break
        return reach
    except CollectorError:  # 예산·한도·시간이 다했거나 브랜치를 읽지 못했다: 이번에는 판단하지 않는다
        return unknown


def unreachable_commits(collector: GitHubCollector, commits) -> set[str]:
    """
    이력 검사가 걷는 브랜치 head 어디에서도 닿지 않는 커밋 (이력을 다시 써 사라진 커밋, commit_reach가 거짓인 것)

    하나라도 확실하지 않으면 닿는 것으로 본다: 잘못 거두지 않는다.

    Args:
        collector: 같은 저장소를 읽는 수집기 (클라이언트·토큰·ref·요청 예산을 함께 쓴다)
        commits: 확인할 커밋 SHA (SHA가 아닌 값은 보지 않는다)

    Returns:
        set[str]: 어느 head에서도 닿지 않는 커밋
    """
    return {commit for commit, reached in commit_reach(collector, commits).items() if reached is False}


class GitHubHistoryPathCollector(GitHubCollector):
    """
    예전 커밋에서 본 노출 하나를 사람이 다시 검사: 그 커밋의 정확한 경로만 읽어 이력 객체로 낸다

    읽기 전에 그 커밋이 이력 검사가 걷는 브랜치에서 닿는지 본다(commit_reach — ref는 승인한 브랜치 그대로). 닿지 않으면 읽지
    않고(그 경로의 이력 노출은 다시 검사 실행이 거둔다), 확실하지 않으면 읽지 않고 GITHUB_HISTORY_UNAVAILABLE로 끝낸다. 낸
    객체는 이력 검사가 낸 것과 같은 모양이라(판 HISTORY_VERSION, history_ref = 그 blob) 같은 이력 노출 행에 맞는다.
    """

    def __init__(self, *args, commit: str, **kwargs) -> None:
        """
        Args:
            commit: 그 노출을 본 커밋 SHA
            그 밖: GitHubCollector와 같다 (ref는 승인한 브랜치, exact_paths는 그 노출의 경로)
        """
        super().__init__(*args, **kwargs)
        self.history_commit = commit
        #: 커밋이 걸을 브랜치에서 닿는지 (참 닿음, 거짓 사라짐, None 모름·아직 보지 않음)
        self.history_reach: bool | None = None

    def collect(self) -> Iterator[CollectedObject]:
        """
        닿는 커밋이면 그 커밋의 정확 경로를 이력 객체로 내보냄

        Returns:
            Iterator[CollectedObject]: 경로마다 하나 (사라진 커밋이면 없음)
        """
        self.history_reach = commit_reach(self, [self.history_commit]).get(self.history_commit)
        if self.history_reach is False:
            return
        if self.history_reach is not True:
            raise CollectorError("GITHUB_HISTORY_UNAVAILABLE", "commit")
        yield from super().collect()

    def _entries(self) -> list[dict]:
        # 그 커밋의 트리를 읽는다. 승인한 브랜치(ref)는 그대로 둔다: 읽은 뒤 거둘지 볼 때도 같은 브랜치를 고른다
        approved, self.ref = self.ref, self.history_commit
        try:
            return super()._entries()
        finally:
            self.ref = approved

    def _object(self, slug: str, path: str, sha: str, exposure: str, data: bytes | None,
                *, size: int = 0, loader=None) -> CollectedObject:
        ref = ResourceRef(source_type="github", resource=slug, location=path,
                          size=len(data) if data is not None else size, revision=sha, version_id=HISTORY_VERSION,
                          metadata={"exposure": exposure, "commit_sha": self.commit_sha, "blob_sha": sha,
                                    "history": "commit", "history_ref": sha,
                                    **({"github_host": self.github_host} if self.github_host else {})})
        return CollectedObject(ref, data, loader=loader)
