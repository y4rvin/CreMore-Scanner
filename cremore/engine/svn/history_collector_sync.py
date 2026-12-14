"""
Subversion 저장소의 예전 판(이력) 수집기: 1판부터 머리까지 판마다 내용이 바뀐 파일을 그 판으로 읽는다

지운 파일이나 덮어쓴 판에만 남은 자격증명도 저장소를 읽을 수 있는 사람에게 노출이다. svn 판은 다시 쓰이지 않으므로 걸은 판을 다시
걷지 않는다. 이력은 크므로 실행마다 정해진 양만 읽고 진행을 돌려준다(루트 상태의 history — 저장은 scan_root_service).

1. info로 저장소 루트·머리 판·UUID를 본다(설정 주소가 저장소 루트여야 한다). 처음이거나 UUID가 다르면(저장소를 바꿈) 또는 머리가
   진행보다 뒤면(되돌림) 1판부터
2. 지난 실행에서 읽지 못한 파일을 먼저 다시 읽음(정해진 횟수까지)
3. 판을 LOG_PAGE개씩 `svn log -v -q`로 읽어 판마다 읽을 파일을 고른다(_changed). 크기는 그 판의 깊이 empty 나열(대상마다 자기 판 —
   list_at), 내용은 묶음 읽기. 판 하나의 파일이 이번 실행의 남은 몫을 넘으면 앞부분만 읽고 그 판에서 이어 간다(skip)

이력 노출은 경로마다 하나다(판 표지 HISTORY_VERSION, 본 판은 revision·metadata history_ref). 원본 링크는 그 판으로 열린다.
이력 검사는 노출을 거두지 않는다.

한계: 이력 노출 하나의 다시 검사는 지금 파일을 읽는다(svn에는 다시 쓰인 커밋이 없어 unreachable_commits가 없다). 저장소 UUID가
바뀌어도 앞 저장소의 이력 노출은 그대로 둔다. 작성자 속성(svn:author)은 읽지 않는다(커밋한 사람 잇기는 발견 맥락이 한다).
"""

from __future__ import annotations

import time
from collections.abc import Iterator

from cremore.config import (
    HISTORY_READ_ATTEMPTS,
    HISTORY_RETRY_BYTES,
    HISTORY_RETRY_LIMIT,
    SVN_SKIP_SUFFIXES,
)
from cremore.engine.collector.collector_base_engine import (
    CollectedObject,
    CollectorError,
    path_under,
    retry_list,
)
from cremore.engine.detection.detection_model import ResourceRef
from cremore.engine.svn.repository_collector_sync import (
    FILE_SKIPPED_NAME,
    FILE_TOO_LARGE,
    SvnCollector,
    call,
    code_of,
)
from cremore.engine.svn.source_engine import scope_allows

# 이력 노출의 판 표지(지금 내용의 행은 빈 판이다)
HISTORY_VERSION = "history"
REVISIONS_PER_RUN = 500  # 실행 하나가 걷는 판 상한
FILES_PER_RUN = 20_000  # 실행 하나가 읽는 파일 상한
LOG_PAGE = 100  # 로그 한 번에 읽는 판 수
_HEADROOM = 4  # 걷기를 멈추고 남겨 두는 요청: 로그 한 쪽과 복사 디렉터리 펼치기 여유
FILES_PER_REQUEST = 250  # 남은 요청 하나로 읽는다고 어림하는 파일 수(크기 나열 하나 + 묶음 읽기 하나가 파일 수백 개)


class SvnHistoryCollector(SvnCollector):
    """Subversion 저장소 하나의 예전 판을 진행 상태에서 이어 읽는 수집기"""

    def __init__(self, session, *, history_state: dict | None = None, seconds: int | None = None,
                 revisions_per_run: int | None = None, files_per_run: int | None = None, **kwargs) -> None:
        """
        Args:
            session: svn 세션
            history_state: 지난 실행이 돌려준 진행 ({"uuid", "next": 다음에 볼 판, "skip": 그 판에서 이미 낸 파일 수,
                "retry": [[판, 경로, 크기, 시도 수], ...]}), 처음이면 None
            seconds: 실행의 시간 예산 (절반을 넘기면 판을 더 걷지 않는다)
            revisions_per_run·files_per_run: 실행 하나가 걷는 판·읽는 파일 상한(연결 설정 "예전 판 한 번에 읽는 양")
            그 밖: SvnCollector와 같다 (exact_paths는 쓰지 않는다)
        """
        super().__init__(session, **kwargs)
        self.revisions_per_run = revisions_per_run or REVISIONS_PER_RUN
        self.files_per_run = files_per_run or FILES_PER_RUN
        state = history_state if isinstance(history_state, dict) else {}
        self.uuid = str(state.get("uuid") or "")
        self.next = max(1, _positive(state.get("next"), 1))
        self.skip = _positive(state.get("skip"), 0)
        self.retry = [list(item) for item in state.get("retry") or []
                      if isinstance(item, list) and len(item) == 4 and isinstance(item[1], str)
                      and all(isinstance(value, int) and value >= 0 for value in (item[0], item[2], item[3]))]
        self.seconds = seconds
        self.history_deferred = False  # 남은 한도로 미루는 일이 없다(scan_root_service가 읽는다)
        self.history_scope = None  # 저장소 전체 이력(모든 경로·모든 판)
        self._caught_up = False
        self._unread: list[list] = []

    @property
    def history_caught_up(self) -> bool:
        """걸을 판도 다시 읽을 파일도 남지 않았는지"""
        return self._caught_up and not self.history_progress()["retry"]

    def history_progress(self) -> dict:
        """다음 실행이 이어 갈 진행 (다시 읽을 파일은 횟수·개수·크기 상한 안에서만)"""
        retry = retry_list(self.retry + self._unread, HISTORY_READ_ATTEMPTS, HISTORY_RETRY_LIMIT, HISTORY_RETRY_BYTES)
        return {"uuid": self.uuid, "next": self.next, "skip": self.skip, "retry": retry}

    def _left(self) -> int:
        return self.request_budget.limit - self.request_budget.used

    def _room(self, started: float, revisions: int, files: int) -> bool:
        return (revisions < self.revisions_per_run and files < self.files_per_run and self._left() > _HEADROOM
                and (not self.seconds or time.monotonic() - started < self.seconds / 2))

    def collect(self) -> Iterator[CollectedObject]:
        """
        진행에서 이어 판을 걸으며 내용이 바뀐 파일을 그 판으로 내보냄

        Returns:
            Iterator[CollectedObject]: (판, 경로)마다 하나
        """
        started = time.monotonic()
        # 1. 저장소와 머리
        url, root, uuid, head, _last, _date = call(self.session.info, self.url)
        self._spend()
        if root != self.url:
            raise CollectorError("SVN_NOT_REPOSITORY_ROOT")
        if url != self.url:
            raise CollectorError("SVN_URL_MISMATCH")
        head = int(head)
        if uuid != self.uuid or self.next > head + 1:
            self.uuid, self.next, self.skip, self.retry = uuid, 1, 0, []
        # 2. 지난 실행에서 읽지 못한 파일
        retry, self.retry = self.retry, []
        tries = {(path, rev): count for rev, path, size, count in retry}
        yield from self._read([(path, rev, size) for rev, path, size, _count in retry if self._selected(path)], tries)
        # 3. 판 걷기
        revisions = files = 0
        while self.next <= head and self._room(started, revisions, files):
            end = min(head, self.next + min(LOG_PAGE, self.revisions_per_run - revisions) - 1)
            entries = call(self.session.log, self.next, end, LOG_PAGE)
            self._spend()
            # 첫 걸음은 늘 간다(예산이 작아도 진행이 멈추지 않게)
            room = max(1 if not files else 0, min(self.files_per_run - files, (self._left() - _HEADROOM) * FILES_PER_REQUEST))
            chosen, after, cut = [], (end + 1, 0), False
            for rev, _author, _date, paths in entries:
                start = self.skip if rev == self.next else 0
                picked = self._changed(rev, paths)[start:]
                if len(picked) > room:
                    chosen += picked[:room]
                    after, cut = (rev, start + room), True
                    break
                chosen += picked
                room -= len(picked)
            yield from self._read(self._sized(chosen), {})
            revisions += after[0] - self.next
            files += len(chosen)
            self.next, self.skip = after
            if cut:
                break  # 판 하나의 앞부분만 읽었다: 다음 실행이 그 판에서 잇는다
        self._caught_up = self.next > head

    def _changed(self, rev: int, paths) -> list[tuple[str, int, int | None]]:
        """
        판 하나에서 읽을 파일 (경로, 판, 크기 또는 None) — 경로 차례

        Args:
            rev: 판
            paths: 그 판의 바뀐 경로 [(경로, 종류, 동작, 내용 바뀜, 복사 원본, 원본 판)]
        """
        picked: dict[str, int | None] = {}
        for path, kind, action, text_mods, source, _source_rev in paths:
            if kind == "dir":
                if action in ("A", "R") and source and self._overlaps(path) and not self._covers(source):
                    for row in call(self.session.list, [path], rev, True):
                        if row[1] == "file" and self._selected(row[0]):
                            picked[row[0]] = int(row[2] or 0)
                    self._spend()
                continue
            if not self._selected(path):
                continue
            if action in ("A", "R"):
                # 복사만 한 파일: 원본이 범위 안이면 원본의 판에서 이미 읽었다
                if source and not text_mods and self._selected(source):
                    continue
                picked.setdefault(path, None)
            elif action == "M" and (text_mods or not kind):
                picked.setdefault(path, None)
        return [(path, rev, picked[path]) for path in sorted(picked)]

    def _overlaps(self, directory: str) -> bool:
        """디렉터리가 승인 범위와 겹치는가"""
        included = not self.paths or path_under(directory, self.paths) or any(
            path_under(root, [directory]) for root in self.paths)
        return included and not path_under(directory, self.excluded_paths)

    def _covers(self, source: str) -> bool:
        """복사 원본 디렉터리가 모두 범위 안인가(원본 범위 안이고 그 아래에 제외 경로가 없음 — 그 내용은 이미 읽었다). 접근 규칙을
        따르면 아니다(원본의 못 읽은 경로가 복사본에서 읽힐 수 있다)"""
        return self.readable is None and scope_allows(source, self.paths, self.excluded_paths) and not any(
            path_under(excluded, [source]) for excluded in self.excluded_paths)

    def _sized(self, chosen: list) -> list[tuple[str, int, int]]:
        """크기를 모르는 파일은 그 판의 나열로 크기를 얻는다(파일이 아니거나 없으면 뺀다 — 종류를 모르는 옛 서버 줄)"""
        unknown = [(path, rev) for path, rev, size in chosen if size is None]
        sizes = dict(zip(unknown, self._list_at(unknown), strict=True)) if unknown else {}
        out = []
        for path, rev, size in chosen:
            if size is None:
                found = sizes[(path, rev)]
                if found is None:
                    continue
                size = found
            out.append((path, rev, size))
        return out

    def _list_at(self, items: list[tuple[str, int]]) -> list[int | None]:
        """대상마다 자기 판의 크기(파일이 아니거나 없으면 None). 경로 권한으로 막히면 하나씩 다시 묻고 막힌 것은 읽지 못한 것"""
        try:
            rows = call(self.session.list_at, items)
        except CollectorError as exc:
            if exc.code != "SVN_ACCESS_DENIED":
                raise
            rows = None
        self._spend()
        if rows is not None:
            return [_size(row) for row in rows]
        if len(items) == 1:
            self._failed()
            return [None]
        return [size for item in items for size in self._list_at([item])]

    def _read(self, files: list[tuple[str, int, int]], tries: dict) -> Iterator[CollectedObject]:
        """묶음 읽기로 그 판의 내용을 이력 객체로 내보낸다(받지 못한 파일은 다음 실행에 다시)"""
        if not files:
            return
        sizes = {(path, rev): size for path, rev, size in files}
        reader = call(self.session.read, files, self.max_object_bytes, list(SVN_SKIP_SUFFIXES))
        while True:
            try:
                path, rev, data, code = next(reader)
            except StopIteration:
                break
            except (OSError, ValueError) as exc:
                raise CollectorError(code_of(exc)) from None
            self._spend()
            if code == FILE_SKIPPED_NAME:
                self.skipped_media += 1
            elif code == FILE_TOO_LARGE:
                self.skipped_oversize += 1
            elif data is None:
                self._failed()
                self._unread.append([int(rev), path, sizes.get((path, rev), 0), tries.get((path, rev), 0) + 1])
            else:
                yield CollectedObject(
                    ResourceRef(source_type="svn", resource=self.url, location=path, size=len(data), revision=str(rev),
                                version_id=HISTORY_VERSION,
                                metadata={"exposure": "internal", "source_instance": self.instance, "history": "commit",
                                          "history_ref": str(rev)}),
                    data)


def _positive(value, default: int) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else default


def _size(row) -> int | None:
    """list_at 줄((종류, 크기) 또는 None)의 파일 크기"""
    if row is None or row[0] != "file":
        return None
    return int(row[1] or 0)
