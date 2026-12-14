"""
GitLab 프로젝트 이력(예전 커밋)을 git pack으로 읽는 수집기 — GitHub 이력 pack과 같은 디스크·받기·걷기 규칙

1. 진행이 없는 루트(처음·탐지 정책이 바뀌어 처음부터)나 진행에 clone 칸이 있는 루트는 pack 방식이다. 이미 REST로 걷던 루트는
   REST 그대로 잇는다(설정 스위치 없음 — 걷던 진행을 버리지 않는다)
2. pack을 받기 전에 전용 볼륨(CloneDisk.volume)을 본다(없으면 받지 않고 이 실행부터 REST). 토큰은 종류·scope를 묻지 않고 받아
   본다 — 실제 GitLab(CE 19.6)은 read_api 수집 토큰과 read_api OAuth 접근 토큰에도 git 받기를 준다(문서 표에는 read_repository만
   있다). 거절이면 6의 물러남
3. 프로젝트·걸을 ref head·승인 범위 거르기는 REST 이력과 같다(_heads·_selected — 기본 브랜치, 나머지 브랜치, 태그를 이름 차례로 모두).
   받기는 그 head(태그는 가리키는 커밋)를 모두 want로 청하고, 걷기는 여러 ref가 함께 가진 커밋을 한 번만 걷는다(Rust 걷기의 걸은 커밋 표).
   git 주소는 연결 주소 + 프로젝트 경로 + .git(collect_call_engine.git_url), 인증은 HTTP Basic(사용자 이름 oauth2, 비밀번호 토큰),
   받기는 collector/git_pack_engine(프로토콜 v2, 요청마다 같은 GitLab 속도 조절기와 요청 예산)
4. Rust 걷기 줄을 REST 이력과 같은 객체(_history_object)로 낸다. 하위 모듈은 REST처럼 내지 않는다(diff의 b_mode 160000을
   거르는 것과 같다). 기본 브랜치가 아닌 브랜치를 걷다 낸 줄은 그 head 트리의 같은 경로가 같은 blob이면 history_branch(REST의
   _live와 같은 뜻 — 파일 머리 대신 pack의 트리). blob은 pack에서 지연 읽기, LFS 포인터면 REST 원본 파일 API(lfs=true)
5. 다 걸으면 진행 표지 done = 걸은 head(REST 이력이 따라잡은 뒤 남기는 모양): 다음 실행부터 REST가 새 커밋만 잇는다. 시간 예산
   절반(받기·인덱스 쓰기 시간을 넣어 센다)에 닿으면 걸은 줄 수와 pack 폴더를 clone 칸에 남긴다
6. 물러남(clone 칸을 지운 진행 — 다음 실행부터 REST): 볼륨 상한·빈 공간·크기·pack 한도(트리 폭탄 포함)·엔진 없음, git만
   거절(401·403·404)·서버가 v2를 쓰지 않음·SHA-256 저장소, 다시 받을 실패(받기·pack 검증)를 HISTORY_READ_ATTEMPTS번. 다른 받기·
   한도 응답(429·503)은 세지 않고 다음 실행에 다시 받는다. 까닭은 history_clone_code(서비스 이름 없는 GIT_HISTORY_* 코드)

한계: 걷는 순서가 REST와 하나 다르다 — 기본 브랜치가 아닌 브랜치의 커밋을 REST는 최근 것부터, pack은 오래된 것부터 걷는다(GitHub
비교 API 순서). 그 브랜치 안에서 같은 (경로, blob)을 두 커밋이 넣었으면(값을 바꿨다가 되돌림) 남는 커밋 SHA가 다를 수 있다(위치·blob·
탐지는 같다). REST가 커밋 하나에서 읽는 바뀐 파일 상한(3,000)은 pack에 없다(더 읽는다).

문서: https://docs.gitlab.com/security/tokens/access_token_scopes/, https://docs.gitlab.com/user/profile/personal_access_tokens/,
https://docs.gitlab.com/api/oauth2/, https://docs.gitlab.com/api/projects/, https://git-scm.com/docs/protocol-v2
"""

from __future__ import annotations

import base64
import logging
import time
from collections.abc import Iterator

from cremore.config import GITHUB_HISTORY_CLONE_DIR, GITLAB_USER_AGENT, HISTORY_READ_ATTEMPTS
from cremore.engine.collector import git_pack_engine as git_pack
from cremore.engine.collector.clone_disk_engine import (
    DISK_FULL,
    DISK_LOW,
    TOO_LARGE,
    CloneDisk,
    CloneUnavailableError,
    need_bytes,
)
from cremore.engine.collector.collector_base_engine import CollectedObject, check_request_guard
from cremore.engine.collector.git_pack_engine import (
    ENGINE_MISSING,
    FETCH_FAILED,
    PACK_INVALID,
    PACK_LIMIT,
    GitAuth,
)
from cremore.engine.gitlab import collect_call_engine as collect_call
from cremore.engine.gitlab import read_call_engine as read_call
from cremore.engine.gitlab.history_collector_sync import UNAVAILABLE, GitLabHistoryCollector
from cremore.engine.gitlab.project_collector_sync import _json, lfs_pointer
from cremore.engine.source.git_host_collector_sync import NO_VOLUME, history_code

logger = logging.getLogger(__name__)

NOT_LISTED = "GITLAB_COLLECT_CALL_NOT_LISTED"
_GUARD_ROWS = 1024  # 걷는 동안 취소·승인을 다시 보는 줄 간격
_GITLINK = 0o160000
# 곧바로 REST로 / 세어서 HISTORY_READ_ATTEMPTS번이면 REST로(그 밖은 세지 않고 다음 실행에 다시 받는다)
_FALL_BACK = frozenset({TOO_LARGE, DISK_LOW, DISK_FULL, PACK_LIMIT, ENGINE_MISSING, NOT_LISTED})
_COUNTED = frozenset({FETCH_FAILED, PACK_INVALID})
# 받기 실패 가운데 다시 받아도 같은 것: git만 거절(범위·git HTTP 꺼짐 — API는 읽힌다), 능력 알림이 확정한 v2 없음·SHA-256
_FINAL = frozenset({"HTTP 401", "HTTP 403", "HTTP 404", "PROTOCOL_VERSION", "OBJECT_FORMAT"})


def falls_back(code: str, detail: str, failures: int) -> bool:
    """
    이 실패 뒤 그 루트를 REST 이력으로 돌릴지(설정 스위치 없음)

    Args:
        code: CloneUnavailableError.code
        detail: CloneUnavailableError.detail(HTTP 상태·프로토콜 표시)
        failures: 이번을 넣어 센 받기 실패 수(FETCH_FAILED·PACK_INVALID만 센다)

    Returns:
        bool: True면 REST, False면 다음 이력 주기에 다시 받는다
    """
    return (code in _FALL_BACK or (code == FETCH_FAILED and detail in _FINAL)
            or (code in _COUNTED and failures >= HISTORY_READ_ATTEMPTS))


class GitLabHistoryPackCollector(GitLabHistoryCollector):
    """프로젝트 하나의 이력 수집기: 이력 진행이 없는 루트는 pack을 받아 로컬에서 걷고, 이미 REST로 걷던 루트는 REST 그대로"""

    def __init__(self, client, *, history_state: dict | None = None, disk: CloneDisk | None = None, **kwargs) -> None:
        """
        Args:
            history_state: 지난 실행이 돌려준 진행(clone 칸이 있으면 이어 걷기, 없고 진행이 있으면 REST)
            disk: pack 자리(없으면 작업자 볼륨 GITHUB_HISTORY_CLONE_DIR — GitHub·Gitea·Bitbucket 이력과 같은 자리·한도)
            그 밖: GitLabHistoryCollector와 같다
        """
        super().__init__(client, history_state=history_state, **kwargs)
        clone = (history_state or {}).get("clone")
        # None이면 REST(이미 REST로 걷던 진행을 버리지 않는다)
        self.clone = dict(clone) if isinstance(clone, dict) else None if history_state else {}
        self.disk = disk or CloneDisk(GITHUB_HISTORY_CLONE_DIR)
        self.history_clone_code: str | None = None
        self._pack = self._workspace = None
        self._keep = False

    def history_progress(self) -> dict:
        """REST 이력과 같은 진행(done·walk·retry)에 pack 방식이면 clone 칸"""
        progress = super().history_progress()
        if self.clone is not None:
            progress["clone"] = self.clone
        return progress

    def collect(self) -> Iterator[CollectedObject]:
        """
        pack 방식이면 pack을 걸으며, 아니면 REST로 바뀐 blob을 검사할 객체로 내보냄

        Returns:
            Iterator[CollectedObject]: (경로, blob)마다 하나(내용은 지연 읽기)
        """
        if self.clone is not None and not self.disk.volume():
            # 전용 볼륨이 없으면 받지 않는다(컨테이너 디스크가 차면 다른 서비스까지 멈춘다)
            logger.info("history pack not used: %s; this history scan walks the REST API", NO_VOLUME)
            self.clone, self.history_clone_code = None, NO_VOLUME
        if self.clone is None:
            yield from super().collect()
            return
        started = time.monotonic()
        response = self._get(f"/projects/{self.project_id}", {"statistics": "true"})
        if self._not_found(response):
            self._caught_up = True  # REST 이력과 같다(이력 주기마다 다시 묻는다)
            return
        info = _json(response)
        if not isinstance(info, dict):
            raise self._read_error(UNAVAILABLE, "project")
        self._project(info)
        exposure = "public" if info.get("visibility") == "public" else "internal"
        default, current = self._heads(str(info.get("default_branch") or ""))
        if not current:  # 브랜치가 없다(빈 저장소): 걸을 것이 없다
            self.clone, self._caught_up = None, True
            return
        try:
            heads, first, downloaded = self._open(info, default, current)
        except CloneUnavailableError as exc:
            check_request_guard()  # 취소·예산이 받기를 멈췄으면 받기 실패로 세지 않고 실행을 끝낸다
            self._unavailable(exc)
            return
        if downloaded and self._out_of_time(started):
            return  # 받기·인덱스 쓰기가 시간 예산 절반을 썼다: 받은 pack은 남기고 다음 실행이 걷는다
        walkable = git_pack.commit_heads(self._pack, heads)  # 커밋이 아닌 것을 가리키는 태그는 걷지 않는다
        keys, skip, walked = list(walkable), int(self.clone.get("cursor") or 0), 0
        try:
            rows = self._pack.walk(list(walkable.values()), first and keys[:1] == list(heads)[:1])
            for commit, path, blob, _size, mode in rows:
                walked += 1
                if walked % _GUARD_ROWS == 0:
                    check_request_guard()
                if walked <= skip:
                    continue  # 지난 실행이 이미 낸 줄
                if mode != _GITLINK and self._selected(path):
                    branch = self._head_has(keys[rows.head], heads, commit, path, blob)
                    yield self._history_object(exposure, commit, path, blob, 0, branch=branch)
                if self._out_of_time(started):  # 이어 걷는 실행도 줄 하나는 낸다
                    self.clone["cursor"] = walked
                    return
        except (ValueError, OSError) as exc:  # Rust 걷기의 고정 코드: 이 pack은 버린다
            self._keep = False
            self._unavailable(CloneUnavailableError(PACK_LIMIT if str(exc) == "GIT_PACK_LIMIT" else PACK_INVALID))
            return
        self.done, self.walk, self.clone, self._keep = dict(heads), None, None, False
        self._caught_up = all(self.done.get(k) == sha for k, sha in current.items())

    def _git_auth(self) -> GitAuth:
        """HTTP Basic(사용자 이름 oauth2 — 개인·그룹·프로젝트 토큰은 아무 이름이나 받는다), GitLab 속도 조절기, CreMore User-Agent.
        OAuth 접근 토큰(부르면 지금 값)은 요청마다 불러 갱신된 값을 싣는다"""
        token = self.token

        def header() -> str:
            value = token() if callable(token) else token
            return "Basic " + base64.b64encode(b"oauth2:" + value.encode()).decode()

        return GitAuth(header, self._pacer, agent=GITLAB_USER_AGENT)

    def _attempt(self) -> None:
        """git 요청 하나의 요청 예산(REST 읽기와 같은 예산·수)"""
        self.request_budget.consume()
        with self._lock:
            self.requests += 1

    def _open(self, info: dict, default: str, current: dict) -> tuple[dict, bool, bool]:
        """
        걸을 pack을 연다: 남긴 것을 다시 열거나(기록한 head) 지금 head로 받는다

        Returns:
            tuple: (걸을 head, 맨 앞이 기본 브랜치인지, 이번에 받았는지)

        Raises:
            CloneUnavailableError: 엔진 없음·주소 꼴 밖·디스크·받기·pack 검증의 고정 코드
        """
        pack_class = git_pack.git_pack_class()
        if pack_class is None or not hasattr(pack_class, "blob_at"):  # 다른 브랜치 head 표시를 못 하는 옛 wheel
            raise CloneUnavailableError(ENGINE_MISSING)
        self.disk.prepare()  # 이력 주기마다 정리(보관 시간이 지난 것·받다 만 것)
        workspace = self.disk.reopen(self.clone.get("pack")) if self.clone.get("heads") else None
        downloaded = workspace is None
        if downloaded:  # 처음이거나 남긴 pack이 없어졌다: 지금 head로 처음부터(이미 검사한 blob은 캐시가 답한다)
            heads, first = current, next(iter(current)) == default
            try:
                url = collect_call.git_url(self.base_url, info.get("path_with_namespace"))
            except read_call.ReadCallError:
                raise CloneUnavailableError(NOT_LISTED) from None
            size = (info.get("statistics") or {}).get("repository_size") if isinstance(info.get("statistics"), dict) else None
            need = need_bytes(size / 1024 if isinstance(size, int | float) else None)  # 바이트 → KiB
            workspace = git_pack.download(self.client, url, self._git_auth(), heads.values(), self.disk, need,
                                          index_pack=git_pack.index_pack_function(), filter_bytes=self.max_object_bytes,
                                          before_attempt=self._attempt, log=logger)
            self.clone = {"heads": heads, "default": first, "cursor": 0, "pack": workspace.id,
                          "failures": int(self.clone.get("failures") or 0)}
            self.retry = []  # 지난 걷기가 남긴 다시 읽을 줄은 처음부터 걷는 이번 걷기가 다시 만든다
        else:
            heads, first = dict(self.clone["heads"]), bool(self.clone.get("default"))
        self._workspace, self._keep = workspace, True
        try:
            self._pack = pack_class(str(workspace.pack), str(workspace.index))
        except (ValueError, OSError):
            self._keep = False
            raise CloneUnavailableError(PACK_INVALID) from None
        return heads, first, downloaded

    def _head_has(self, key: str, heads: dict, commit: str, path: str, blob: str) -> str:
        """
        기본 브랜치가 아닌 브랜치를 걷다 낸 줄이면 그 브랜치의 걸은 head 트리에 이 경로의 이 blob이 그대로 있는지: 있으면 브랜치 이름
        (그 커밋이 head이거나 head 트리의 그 경로가 같은 blob — REST의 _live와 같은 뜻), 아니면 ""
        """
        name = self._branches.get(key)
        if not name:
            return ""
        head = heads[key]
        if commit == head:
            return name
        try:
            return name if self._pack.blob_at(head, path) == blob else ""
        except (ValueError, OSError):  # 망가진 트리: 표시하지 않는다(이력 노출로 남는다)
            return ""

    def _unavailable(self, exc: CloneUnavailableError) -> None:
        """pack을 쓰지 못함: REST로 돌리거나(clone 칸을 지움), 다시 받을 실패를 세거나, 세지 않고 미룬다. 까닭을 history_clone_code에"""
        failures = int(self.clone.get("failures") or 0) + (exc.code in _COUNTED)
        self.history_clone_code = history_code(exc.code, exc.detail)
        if falls_back(exc.code, exc.detail, failures):
            self.clone = None
        elif exc.code in _COUNTED:
            self.clone = {"failures": failures}  # 남긴 pack도 버리고 다음 실행이 다시 받는다
        logger.info("history pack not used in this run: %s (%s)", self.history_clone_code,
                    "REST walk from the next run" if self.clone is None else "next run tries again")

    def _out_of_time(self, started: float) -> bool:
        """시간 예산의 절반을 썼는지(나머지 절반은 낸 객체의 검사·저장 몫 — REST 이력과 같은 규칙)"""
        return bool(self.seconds) and time.monotonic() - started >= self.seconds / 2

    def _blob(self, sha: str, path: str = "", commit: str = "", *, obj=None) -> bytes | None:
        """blob 하나: pack 방식이면 pack에서, LFS 포인터면 REST로 그 커밋의 LFS 객체. pack에 없으면(받기가 크기 상한을 넘는 blob을
        거른다 — blob:limit) REST로 읽는다: 상한을 넘는 파일은 obj에 흘려 받기 길을 달고(조각 검사), 그 밖은 읽거나 실패"""
        pack = self._pack
        if pack is None:
            return super()._blob(sha, path, commit, obj=obj)
        try:
            data = pack.read_blob(sha, self.max_object_bytes)
        except (ValueError, OSError):  # 망가진 객체: 읽지 못한 것으로 세고 다음 REST 실행이 다시 읽는다
            self._failed()
            return None
        if data is None:
            return super()._blob(sha, path, commit, obj=obj)
        pointer = lfs_pointer(data) if path else None
        return data if pointer is None else self._lfs(path, commit or self.commit_sha, *pointer, obj=obj)

    def close(self) -> None:
        """검사가 끝난 뒤: 연 pack을 놓고(Windows는 연 파일을 지우지 못한다) 폴더를 지우거나(다 걸음·망가짐) 남긴다"""
        self._pack = None
        workspace, self._workspace = self._workspace, None
        if workspace is not None:
            if self._keep:
                workspace.close()
            else:
                workspace.remove()
