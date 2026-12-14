"""
이력 전체 검사: GitHub 저장소의 git pack 받기와 받은 pack을 걷는 수집기

받기(프로토콜은 Gitea·Bitbucket과 함께 쓰는 collector/git_pack_engine)
1. 주소는 연결의 GitHub 웹 호스트에서 만든다
2. 인증은 설치 토큰(또는 PAT)을 HTTP Basic(사용자 이름 x-access-token)으로만 보낸다. 401·403이면 토큰을 새로 받아 한 번 더
   보낸다(새로 받을 수 있는 토큰 소스일 때)
3. 요청마다 GitHub 속도 조절기의 차례와 호출자의 요청 예산을 먼저 쓴다

실패는 고정 코드의 CloneUnavailableError다(falls_back이 그 루트를 API 방식으로 돌릴지 정한다). 실행을 끝내는
오류(예산·취소)는 그대로 올린다. 걷기는 GitHubHistoryCloneCollector가 맡는다.
"""

from __future__ import annotations

import base64
import logging
import time
from collections.abc import Callable, Iterable, Iterator
from urllib.parse import quote

from cremore.config import (
    COLLECTOR_MAX_OBJECT_BYTES,
    GITHUB_HISTORY_CLONE_DIR,
    HISTORY_READ_ATTEMPTS,
)
from cremore.engine.collector import git_pack_engine as git_pack
from cremore.engine.collector.clone_disk_engine import (
    DISK_FULL,
    DISK_LOW,
    TOO_LARGE,
    CloneDisk,
    CloneUnavailableError,
    Workspace,
    need_bytes,
)
from cremore.engine.collector.collector_base_engine import (
    CollectedObject,
    CollectorError,
    check_request_guard,
)
from cremore.engine.collector.git_pack_engine import (
    ENGINE_MISSING,
    FETCH_FAILED,
    PACK_INVALID,
    PACK_LIMIT,
    GitAuth,
)
from cremore.engine.github.app_auth_engine import GitHubToken, resolve_github_token
from cremore.engine.github.history_collector_sync import GitHubHistoryCollector
from cremore.engine.github.host_engine import web_base
from cremore.engine.github.repository_collector_sync import github_pacer
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

DENIED = "GITHUB_HISTORY_CLONE_DENIED"
NO_VOLUME = "GITHUB_HISTORY_CLONE_NO_VOLUME"
# 걷는 동안 취소·승인을 다시 보는 줄 간격(줄은 Rust가 빠르게 낸다)
_GUARD_ROWS = 1024
_GITLINK = 0o160000  # 하위 모듈 커밋 줄의 모드

# 다시 받아도 같은 실패라 곧바로 API 방식으로 / 세어서 HISTORY_READ_ATTEMPTS번이면 API 방식으로(그 밖은 세지 않고 미룸)
_FALL_BACK = frozenset({TOO_LARGE, DISK_LOW, DISK_FULL, PACK_LIMIT, ENGINE_MISSING})
_COUNTED = frozenset({FETCH_FAILED, PACK_INVALID})


def falls_back(code: str, failures: int) -> bool:
    """
    이 실패 뒤 그 루트를 API 이력 방식으로 돌릴지(설정 스위치 없음)

    Args:
        code: CloneUnavailableError.code
        failures: 이번을 넣어 센 받기 실패 수(FETCH_FAILED·PACK_INVALID만 센다)

    Returns:
        bool: True면 API 방식, False면 다음 이력 주기에 다시 받는다
    """
    return code in _FALL_BACK or (code in _COUNTED and failures >= HISTORY_READ_ATTEMPTS)


def repository_url(host: str | None, owner: str, repo: str) -> str:
    """
    git 저장소 주소(자격증명은 넣지 않는다)

    Args:
        host: 연결의 GitHub 호스트(없으면 github.com)
        owner: 저장소 소유자
        repo: 저장소 이름

    Returns:
        str: 'https://<웹 호스트>/<owner>/<repo>.git'
    """
    return f"{web_base(host)}/{quote(owner, safe='')}/{quote(repo, safe='')}.git"


def _auth(url: str, token: GitHubToken) -> GitAuth:
    """설치 토큰(또는 PAT)은 HTTP Basic(사용자 이름 x-access-token), 속도는 GitHub 속도 조절기, 새로 받을 수 있는 토큰이면 한 번 더"""

    def header() -> str | None:
        secret = resolve_github_token(token)
        return "Basic " + base64.b64encode(b"x-access-token:" + secret.encode()).decode() if secret else None

    expire = getattr(token, "expire", None)
    return GitAuth(header, github_pacer(url, token), expire if callable(expire) else None)


def ls_refs(client, url: str, token: GitHubToken, *, before_attempt: Callable[[], None] | None = None) -> dict[str, str]:
    """브랜치 head 목록(git_pack_engine.ls_refs — 토큰 문자열 또는 App 설치 토큰 소스)"""
    try:
        auth = _auth(url, token)
    except Exception as exc:  # 인증 준비 실패도 고정 코드로 바꾼다
        logger.warning("history pack ls-refs failed", exc_info=True, extra=STACK_ONLY)
        raise git_pack._fixed(exc) from None
    return git_pack.ls_refs(client, url, auth, before_attempt=before_attempt, log=logger)


def _index_pack():
    """wheel의 pack 검증·인덱스 함수(없으면 None — 그 루트는 API 방식으로 걷는다)"""
    return git_pack.index_pack_function()


def download(client, url: str, token: GitHubToken, wants: Iterable[str], disk: CloneDisk, need: int, *,
             filter_bytes: int = COLLECTOR_MAX_OBJECT_BYTES,
             before_attempt: Callable[[], None] | None = None) -> Workspace:
    """자리를 잡고 pack을 받아 검증·인덱스까지 마친 폴더(git_pack_engine.download — 토큰 문자열 또는 App 설치 토큰 소스)"""
    index_pack = _index_pack()
    if index_pack is None:  # 엔진이 없으면 인증 준비보다 먼저
        raise CloneUnavailableError(ENGINE_MISSING)
    try:
        auth = _auth(url, token)
    except Exception as exc:  # 인증 준비 실패도 고정 코드로 바꾼다(자리를 잡기 전이라 지울 폴더가 없다)
        logger.warning("history pack fetch failed", exc_info=True, extra=STACK_ONLY)
        raise git_pack._fixed(exc) from None
    return git_pack.download(client, url, auth, wants, disk, need, index_pack=index_pack,
                             filter_bytes=filter_bytes, before_attempt=before_attempt, log=logger)


def _git_pack():
    """wheel의 GitPack(없으면 None — 그 루트는 API 방식으로 걷는다)"""
    return git_pack.git_pack_class()


class GitHubHistoryCloneCollector(GitHubHistoryCollector):
    """
    저장소 하나의 이력 수집기: 이력 진행이 없는 루트는 pack을 받아 로컬에서 걷고, 이미 API로 걷던 루트는 API 방식 그대로

    1. 루트 진행이 없거나(처음·새 org·탐지 정책 바뀜) 진행에 clone 칸이 있으면 clone 방식이다(설정 스위치 없음)
    2. 저장소 정보·ref head(모든 브랜치와 태그)는 API 방식과 같은 REST(_heads), 승인 범위 거르기도 같은 _selected를 쓴다. 받기는
       그 head를 모두 want로 청하고, 걷기는 여러 ref가 함께 가진 커밋을 한 번만 걷는다(Rust 걷기의 걸은 커밋 표)
    3. 남겨 둔 pack이 있으면 다시 열고(기록한 head를 걷는다), 없으면 지금 head로 받는다
    4. Rust 걷기 줄을 API 방식과 같은 객체(_object)로 낸다. blob은 pack에서 지연 읽기(읽지 못하면 다시 읽을 목록)
    5. 다 걸으면 진행 표지 done = 걸은 head(API 수집기가 따라잡은 뒤 남기는 모양): 다음 실행부터 API 방식(compare)이 잇는다.
       시간 예산 절반(받기·인덱스 쓰기 시간을 넣어 센다)에 닿으면 걸은 줄 수와 pack 폴더를 clone 칸에 남긴다
    6. clone을 쓸 수 없으면(falls_back) clone 칸을 지운 진행을 남겨 다음 실행부터 그 루트를 API 방식으로 돌리고, 다시 받을
       실패는 그 수를 clone 칸에 센다. 토큰 거절(401·403)은 연결 오류로 올린다
    7. pack 자리가 전용 볼륨이 아니면(CloneDisk.volume) 받지 않고 이 실행부터 API 방식으로 걷는다(설정 스위치 없음)
    """

    def __init__(self, *args, history_state: dict | None = None, disk: CloneDisk | None = None, **kwargs) -> None:
        """
        Args:
            history_state: 지난 실행이 돌려준 진행 (clone 칸이 있으면 이어 걷기, 없고 진행이 있으면 API 방식)
            disk: pack 자리 (없으면 작업자 볼륨 GITHUB_HISTORY_CLONE_DIR)
            그 밖: GitHubHistoryCollector와 같다
        """
        super().__init__(*args, history_state=history_state, **kwargs)
        clone = (history_state or {}).get("clone")
        # None이면 API 방식(이미 API로 걷던 진행을 버리지 않는다)
        self.clone = dict(clone) if isinstance(clone, dict) else None if history_state else {}
        self.disk = disk or CloneDisk(GITHUB_HISTORY_CLONE_DIR)
        self.history_clone_code: str | None = None
        self._pack = self._workspace = None
        self._keep = False
        self._gitlinks: set[str] = set()  # 걸은 줄 가운데 하위 모듈 커밋(pack에 없어도 큰 blob이 아니다)

    def history_progress(self) -> dict:
        """API 방식과 같은 진행(done·walk·retry)에 clone 방식이면 clone 칸"""
        progress = super().history_progress()
        if self.clone is not None:
            progress["clone"] = self.clone
        return progress

    def collect(self) -> Iterator[CollectedObject]:
        """
        clone 방식이면 pack을 걸으며, 아니면 API 방식으로 바뀐 blob을 검사할 객체로 내보냄

        Returns:
            Iterator[CollectedObject]: (경로, blob)마다 하나 (내용은 지연 읽기)
        """
        if self.clone is not None and not self.disk.volume():
            # 전용 볼륨이 없다: 컨테이너 디스크에 받으면 노드·Docker 디스크가 차서 다른 서비스까지 멈출 수 있다
            logger.info("no dedicated history pack volume: this history scan walks the API")
            self.clone, self.history_clone_code = None, NO_VOLUME
        if self.clone is None:
            yield from super().collect()
            return
        started = time.monotonic()
        info, label = self._get(f"/repos/{self.owner}/{self.repo}")
        if not isinstance(info, dict):
            raise CollectorError("GITHUB_HISTORY_UNAVAILABLE", label)
        exposure = "public" if info.get("private") is False else "internal"
        default, current = self._heads(str(info.get("default_branch") or ""))
        if not current:  # 브랜치가 없다: 걸을 것이 없다(API 방식과 같다)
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
        slug, skip, walked = f"{self.owner}/{self.repo}", int(self.clone.get("cursor") or 0), 0
        try:
            walkable = git_pack.commit_heads(self._pack, heads)  # 커밋이 아닌 것을 가리키는 태그는 걷지 않는다
            first = first and list(walkable)[:1] == list(heads)[:1]
            for commit, path, blob, _size, mode in self._pack.walk(list(walkable.values()), first):
                walked += 1
                if walked % _GUARD_ROWS == 0:
                    check_request_guard()
                if walked <= skip:
                    continue  # 지난 실행이 이미 낸 줄
                if self._selected(path):
                    if mode == _GITLINK:
                        self._gitlinks.add(blob)
                    yield self._object(slug, exposure, commit, path, blob, 0)
                if self._out_of_time(started):  # 이어 걷는 실행도 줄 하나는 낸다
                    self.clone["cursor"] = walked
                    return
        except (ValueError, OSError) as exc:  # Rust 걷기의 고정 코드: 이 pack은 버린다
            self._keep = False
            self._unavailable(CloneUnavailableError(PACK_LIMIT if str(exc) == "GIT_PACK_LIMIT" else PACK_INVALID))
            return
        self.done, self.walk, self.clone, self._keep = dict(heads), None, None, False
        self._caught_up = all(self.done.get(k) == sha for k, sha in current.items())

    def _open(self, info: dict, default: str, current: dict) -> tuple[dict, bool, bool]:
        """
        걸을 pack을 연다: 남긴 것을 다시 열거나(기록한 head) 지금 head로 받는다

        Returns:
            tuple: (걸을 head, 맨 앞이 기본 브랜치인지, 이번에 받았는지)

        Raises:
            CloneUnavailableError: wheel 없음·디스크·받기·pack 검증의 고정 코드
        """
        git_pack = _git_pack()
        if git_pack is None:
            raise CloneUnavailableError(ENGINE_MISSING)
        disk = self.disk
        disk.prepare()  # 이력 주기마다 정리(보관 시간이 지난 것·받다 만 것)
        workspace = disk.reopen(self.clone.get("pack")) if self.clone.get("heads") else None
        downloaded = workspace is None
        if downloaded:  # 처음이거나 남긴 pack이 없어졌다: 지금 head로 처음부터(이미 검사한 blob은 캐시가 답한다)
            heads, first = current, next(iter(current)) == default
            workspace = download(self.client, repository_url(self.github_host, self.owner, self.repo), self.token,
                                 heads.values(), disk, need_bytes(info.get("size")),
                                 filter_bytes=self.max_object_bytes, before_attempt=self._request)
            self.clone = {"heads": heads, "default": first, "cursor": 0, "pack": workspace.id,
                          "failures": int(self.clone.get("failures") or 0)}
            self.retry = []  # 지난 걷기가 남긴 다시 읽을 줄은 처음부터 걷는 이번 걷기가 다시 만든다
        else:
            heads, first = dict(self.clone["heads"]), bool(self.clone.get("default"))
        self._workspace, self._keep = workspace, True
        try:
            self._pack = git_pack(str(workspace.pack), str(workspace.index))
        except (ValueError, OSError):
            self._keep = False
            raise CloneUnavailableError(PACK_INVALID) from None
        return heads, first, downloaded

    def _unavailable(self, exc: CloneUnavailableError) -> None:
        """clone을 쓰지 못함: API 방식으로 돌리거나(clone 칸을 지움), 다시 받을 실패를 세거나, 세지 않고 미룬다"""
        if exc.code == FETCH_FAILED and exc.detail in ("HTTP 401", "HTTP 403"):
            # 새로 받은 토큰도 거절됐다: 권한(콘텐츠: 읽기)·IP 허용 목록을 볼 연결 오류다
            raise CollectorError(DENIED, exc.detail) from None
        failures = int(self.clone.get("failures") or 0) + (exc.code in _COUNTED)
        self.history_clone_code = exc.code
        if falls_back(exc.code, failures):
            self.clone = None
        elif exc.code in _COUNTED:
            self.clone = {"failures": failures}  # 남긴 pack도 버리고 다음 실행이 다시 받는다
        logger.info("history pack not used in this run: %s (%s)", exc.code,
                    "API walk from the next run" if self.clone is None else "next run tries again")

    def _out_of_time(self, started: float) -> bool:
        """시간 예산의 절반을 썼는지(나머지 절반은 낸 객체의 검사·저장 몫 — API 방식과 같은 규칙)"""
        return bool(self.seconds) and time.monotonic() - started >= self.seconds / 2

    def _blob(self, sha: str, *, obj=None) -> bytes | None:
        """blob 하나: pack에서. pack에 없으면(받기가 크기 상한을 넘는 blob을 거른다 — blob:limit) obj에 blob API를 흘려 받는 길을
        단다(스캔이 글이면 조각 검사, 아니면 크기 초과)"""
        pack = self._pack
        if pack is None:
            return super()._blob(sha, obj=obj)
        try:
            data = pack.read_blob(sha, self.max_object_bytes)
        except (ValueError, OSError):  # 망가진 객체: 읽지 못한 것으로 세고 다음 API 실행이 다시 읽는다
            self._failed()
            return None
        if data is None and obj is not None and sha not in self._gitlinks:
            self._ranges(obj, sha)
        elif data is None:
            self._failed()
        return data

    def close(self) -> None:
        """검사가 끝난 뒤: 연 pack을 놓고(Windows는 연 파일을 지우지 못한다) 폴더를 지우거나(다 걸음·망가짐) 남긴다"""
        self._pack = None
        workspace, self._workspace = self._workspace, None
        if workspace is not None:
            if self._keep:
                workspace.close()
            else:
                workspace.remove()
