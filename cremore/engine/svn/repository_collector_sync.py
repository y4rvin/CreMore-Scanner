"""
Subversion 저장소 하나의 파일을 머리 판 하나에 고정해 읽는 수집기와 범위 화면의 저장소 항목

1. info로 저장소 루트·머리 판을 확인하고(설정 주소가 저장소 루트여야 한다) 그 판(peg)에 고정한다
2. 나열에서 승인 범위의 파일을 고른다 — GitLab 수집기의 _selected와 같은 뜻(path_under, 한글 NFC·NFD는 같게 —
   source_engine.scope_allows). 전체 읽기는 Rust가 `list -R`을 흘려 받아 작업 폴더의 임시 파일에 경로 순서로 두고(spool) 덩어리씩
   준다 — 파일 수가 수백만이어도 메모리가 일정하다. 정확 경로 재검사는 그 경로들만 깊이 empty로 나열한다
3. Rust 묶음 읽기로 내용을 받아 객체로 내보낸다(READ_CHUNK개씩, 나열과 차례로). 받지 못한 파일은 읽지 못한 것으로, 크기가 상한을
   넘는 파일은 받지 않고 크기 초과 수로(skipped_oversize), 이름이 미디어(이미지·소리·영상)인 파일은 받지 않고 건너뛴 수로 센다(형식
   판정이 어차피 미디어로 건너뛰는 확장자만). 둘 다 루트 coverage를 완전하지 않게 한다

나열을 끝까지 했으면 그 나열(listed_paths — 전체 읽기는 경로 지문 집합, 파일당 8바이트)이 지운 파일을 확인한다: 정확 경로
재검사에서 나열에 없는 경로는 없음으로(confirmed_missing_keys — 읽기 실패가 아니다), 승인 범위 전체를 읽은 실행은 나열에 없는
경로의 노출을 거둔다(소스 모듈의 CONFIRMS_REMOVALS). 나열은 객체를 내보내기 전에 정한다.

한계: 나열이 파일 1억 개(끝없는 출력만 막는 상한)를 넘으면 읽지 못한 것으로 세고 목록을 완전하다고 하지 않는다.
한계: 요청 예산은 svn 프로세스를 띄운 뒤에 그 수만큼 쓴다(동시 묶음 수만큼 넘칠 수 있다).
한계: 서버 리다이렉트는 svn이 따라간다. 다른 주소로 옮겨졌으면 처음 info에서 멈추지만 그때 이미 옮긴 곳이 인증을 요구해 암호가 갔을
수 있다(회사 서버·TLS 검증이라 받는다).
"""

from __future__ import annotations

import logging
import re
import shlex
from collections.abc import Iterator
from urllib.parse import unquote, urlsplit

from cremore.config import SVN_SKIP_SUFFIXES
from cremore.engine.collector.collector_base_engine import (
    CollectedObject,
    CollectorError,
    RequestBudget,
)
from cremore.engine.detection.detection_model import ResourceRef
from cremore.engine.scanning.resource_model import resource
from cremore.engine.svn.source_engine import canonical_url, instance, scope_allows

logger = logging.getLogger(__name__)

RESOURCE_TYPE = "SVN_REPOSITORY"
SPOOL_TAKE = 10_000  # 나열 임시 파일에서 한 번에 받는 파일 수
# 묶음 읽기 한 번에 넘기는 파일 수(묶음 500개 × 동시 2 × 4 — 묶음 사이에 쉬는 동시 실행이 적게)
READ_CHUNK = 4_000
FILE_SKIPPED_NAME = "SVN_FILE_SKIPPED_NAME"
FILE_TOO_LARGE = "SVN_FILE_TOO_LARGE"
STANDARD_NAMES = ("trunk", "branches", "tags")


_REVISION = re.compile(r"-r\s*(\d+)$|-r$")


def _tokens(line: str) -> list[str]:
    """정의 한 줄의 낱말(따옴표·역슬래시로 공백을 품은 로컬 경로)"""
    try:
        return shlex.split(line, comments=False, posix=True)
    except ValueError:
        return []


def _resolve(reference: str, directory_url: str, root_url: str) -> str | None:
    """정의의 주소를 절대 주소로(`^/` 저장소 루트, `../` 정의 디렉터리, `//` 같은 scheme, `/` 같은 서버). 모르면 None"""
    parts = urlsplit(root_url)
    if "://" in reference:
        absolute = reference
    elif reference.startswith("^/"):
        absolute = root_url.rstrip("/") + "/" + reference[2:]
    elif reference.startswith("../"):
        absolute = directory_url.rstrip("/") + "/" + reference
    elif reference.startswith("//"):
        absolute = f"{parts.scheme}:{reference}"
    elif reference.startswith("/"):
        absolute = f"{parts.scheme}://{parts.netloc}{reference}"
    else:
        return None
    split = urlsplit(absolute)
    segments: list[str] = []
    for segment in unquote(split.path).split("/"):
        if segment == "..":
            if not segments:
                return None
            segments.pop()
        elif segment not in ("", "."):
            segments.append(segment)
    return f"{split.scheme}://{split.netloc}/" + "/".join(segments)


def external_definitions(text: str, directory_url: str, root_url: str) -> list[tuple[str, str, int | None]]:
    """
    `svn:externals` 정의 글 → [(로컬 경로, 절대 주소, 판 또는 None)]. 새 꼴 `[-r N] URL[@PEG] 로컬`과 옛 꼴 `로컬 [-r N] 절대URL`을 읽고,
    주석(#)·빈 줄·모르는 줄은 건너뛴다. 판은 `-r`이 먼저, 없으면 `@PEG`, 둘 다 없으면 None(외부 저장소의 머리)

    Examples:
        external_definitions("^/libs/common common", "https://s/svn/game/trunk", "https://s/svn/game")
        -> [("common", "https://s/svn/game/libs/common", None)]
    """
    out = []
    for line in text.splitlines():
        words = _tokens(line.strip())
        if not words or words[0].startswith("#"):
            continue
        revision = None
        joined = " ".join(words)
        for index, word in enumerate(words):
            if word == "-r" and index + 1 < len(words) and words[index + 1].isdecimal():
                revision = int(words[index + 1])
                words = words[:index] + words[index + 2:]
                break
            if (found := _REVISION.fullmatch(word)) and found.group(1):
                revision = int(found.group(1))
                words = words[:index] + words[index + 1:]
                break
        if len(words) != 2:
            logger.debug("svn:externals line skipped (%d words): %s", len(words), joined[:80])
            continue
        first, second = words
        new_form = "://" in first or first.startswith(("^/", "../", "//", "/"))
        reference, local = (first, second) if new_form else (second, first)
        peg = None
        if "@" in reference.rsplit("/", 1)[-1]:
            reference, _, tail = reference.rpartition("@")
            peg = int(tail) if tail.isdecimal() else None
        url = _resolve(reference, directory_url, root_url)
        local = local.strip("/")
        if url is None or not local or any(part in ("", ".", "..") for part in local.split("/")):
            continue
        out.append((local, url, revision if revision is not None else peg))
    return out


def code_of(exc) -> str:
    """Rust 세션 오류(OSError·ValueError의 고정 코드)"""
    text = str(exc)
    return text if text.startswith("SVN_") and " " not in text else "SVN_FAILED"


def call(function, *args):
    """세션 호출 하나(Rust 오류는 같은 코드의 CollectorError — 범위를 보지 못한 실행을 깨끗한 완료로 남기지 않는다)"""
    try:
        return function(*args)
    except (OSError, ValueError) as exc:
        raise CollectorError(code_of(exc)) from None


class _Listed:
    """저장소 나열(Rust 경로 지문 집합)과 따라간 외부 정의의 파일(가상 경로)을 함께 보는 나열"""

    def __init__(self, paths, extra: set[str]):
        self.paths, self.extra = paths, extra

    def __contains__(self, path) -> bool:
        return path in self.extra or path in self.paths

    def __len__(self) -> int:
        return len(self.paths) + len(self.extra)


def _join(directory: str, name: str) -> str:
    return f"{directory}/{name}" if directory and name else directory or name


class SvnCollector:
    """Subversion 저장소 하나의 파일을 머리 판에 고정해 읽는 수집기"""

    counts_read_failures = True
    read_concurrency = 1  # 동시 읽기는 Rust 묶음 읽기 안에서 한다

    def __init__(self, session, *, url: str, instance: str, paths=None, excluded_paths=None, exact_paths=None,
                 max_object_bytes: int, request_budget: RequestBudget | None = None, start_after: str = "",
                 failed_keys=None, read_chunk: int = 0, open_external=None, readable=None) -> None:
        """
        Args:
            readable: 있으면 이 판정이 읽을 수 있다고 한 경로만 읽는다(file://의 svnserve 접근 규칙 — session_engine.file_access)
            open_external: 있으면 svn:externals를 따라간다 — 외부 주소의 세션을 여는 함수(같은 연결 자격). 같은 서버
                (scheme://host:port)의 정의만, 위치는 정의가 걸린 디렉터리 아래 가상 경로(<디렉터리>/<로컬 경로>/<경로>)
            start_after: 이어 하는 실행의 커서(이 경로 뒤부터 읽는다 — 앞의 실행이 경로 순서로 커밋한 곳). 그 앞(포함)은
                지난 실행에서 읽지 못한 경로(failed_keys)만 한 번 다시 읽는다
            failed_keys: 지난 실행에서 읽지 못한 경로
            read_chunk: 묶음 읽기 한 번에 넘기는 파일 수(묶음 파일 수 × 동시 수 × 4 — 작으면 READ_CHUNK)
            그 밖: 저장소 주소·서버·승인 범위·정확 경로·객체 크기 상한·요청 예산
        """
        if max_object_bytes <= 0:
            raise ValueError("max_object_bytes must be positive")
        self.read_chunk = max(READ_CHUNK, read_chunk)
        self.session, self.url, self.instance = session, url, instance
        self.paths, self.excluded_paths = list(paths or []), list(excluded_paths or [])
        self.exact_paths = set(exact_paths) if exact_paths is not None else None
        self.max_object_bytes = max_object_bytes
        self.request_budget = request_budget or RequestBudget()
        self.failed_objects = self.skipped_media = self.skipped_oversize = self.peg = 0
        self.authoritative_listing = self.listing_complete = False
        self.listed_paths: set[str] = set()
        self.confirmed_missing_keys: set[str] = set()
        self.start_after = start_after
        self.retry_keys = frozenset(failed_keys or [])
        # 이 실행에서 읽지 못한 경로(이어 하는 실행이 다시 읽는다 — 읽으면 진행 기록이 지운다). 작업이 커서 앞의 실패를 이미
        # 다시 읽었으면 retry_before_start가 거짓이다(진행 서비스가 정한다)
        self.failed_keys: set[str] = set(self.retry_keys)
        self.retry_before_start = True
        self._spent: dict[int, int] = {}  # 세션마다 이미 예산에 센 svn 수
        self.open_external = open_external
        self.readable = readable
        # 따라간 외부 정의 수, 다른 서버라 따라가지 않은 정의 수
        self.externals_read = self.skipped_externals = 0

    def _failed(self, count: int = 1, path: str | None = None) -> None:
        self.failed_objects += count
        if path is not None:
            self.failed_keys.add(path)
        if count:
            logger.warning("Subversion collection could not read %d object(s)", count)

    def _resumed_past(self, path: str) -> bool:
        """이어 하는 실행이 읽지 않을 경로인지(커서 앞이고 다시 읽을 실패가 아니다)"""
        return bool(self.start_after) and path <= self.start_after and not (
            self.retry_before_start and path in self.retry_keys)

    def _spend(self, session=None) -> None:
        """세션이 새로 띄운 svn 수만큼 요청 예산을 쓴다(외부 정의의 세션도 따로 센다)"""
        session = session or self.session
        used, spent = int(session.processes), self._spent.get(id(session), 0)
        for _ in range(used - spent):
            self.request_budget.consume()
        self._spent[id(session)] = max(spent, used)

    def _selected(self, path: str) -> bool:
        if not scope_allows(path, self.paths, self.excluded_paths) or (self.readable and not self.readable(path)):
            return False
        return self.exact_paths is None or path in self.exact_paths

    def _rows(self, session, targets: list[str], peg: int) -> tuple[list, bool]:
        """정확 경로의 나열 줄과 완전한지. 권한 없는 경로가 섞이면 하나씩 다시 나열한다(그 경로는 모른다)"""
        if not targets:
            return [], True
        try:
            listing = call(session.list, targets, peg, False)
            return list(listing), bool(listing.complete)
        except CollectorError as exc:
            if exc.code != "SVN_ACCESS_DENIED" or len(targets) < 2:
                raise
        rows = []
        for path in targets:
            try:
                rows += list(call(session.list, [path], peg, False))
            except CollectorError as exc:
                if exc.code != "SVN_ACCESS_DENIED":
                    raise
            self._spend(session)
        return rows, False

    def _externals(self) -> list[tuple[str, str, int | None]]:
        """
        이 판의 svn:externals 정의 가운데 따라갈 것 [(가상 디렉터리, 외부 주소, 판 또는 None)] — 같은 서버(scheme://host:port)만
        (다른 서버는 자격이 다르다 — skipped_externals로 센다), 승인 범위 밖 디렉터리는 뺀다. 가상 디렉터리 차례
        """
        rows = call(self.session.externals, self.peg)
        self._spend()
        found = []
        for directory, text in rows:
            for local, url, peg in external_definitions(text, _join(self.url, directory) if directory else self.url, self.url):
                virtual = _join(directory, local)
                try:
                    url = canonical_url(url)
                    same = instance(url) == self.instance
                except ValueError:
                    same = False
                if not same:
                    self.skipped_externals += 1
                    continue
                reaches = scope_allows(virtual, self.paths, self.excluded_paths) or (
                    any(path.startswith(virtual + "/") for path in self.paths)
                    and scope_allows(virtual, [], self.excluded_paths))
                if reaches:
                    found.append((virtual, url, peg))
        return sorted(found)

    def _external(self, url: str, peg):
        """외부 주소의 세션과 읽을 판(정의의 판, 없으면 그 저장소의 머리). 열지 못하면 (None, 0)"""
        try:
            session = self.open_external(url)
        except CollectorError:
            logger.warning("svn:externals session could not be opened")
            return None, 0
        try:
            _url, _root, _uuid, head, *_ = call(session.info, url)
        except CollectorError:
            self._spend(session)
            session.close()
            return None, 0
        self._spend(session)
        return session, int(peg or head)

    def collect(self) -> Iterator[CollectedObject]:
        """
        승인 범위 안의 파일을 검사할 객체로 내보냄. svn:externals를 따라가면 저장소 파일 뒤에 외부 정의의 파일을 가상 경로로
        내보낸다(이어 하는 실행도 외부 정의는 처음부터 — 경로 커서는 저장소 파일의 차례다)

        Returns:
            Iterator[CollectedObject]: 파일마다 하나 (전체 읽기는 경로 순서)
        """
        url, root, _uuid, head, _last, _date = call(self.session.info, self.url)
        self._spend()
        if root != self.url:
            raise CollectorError("SVN_NOT_REPOSITORY_ROOT")
        if url != self.url:
            raise CollectorError("SVN_URL_MISMATCH")
        self.peg = int(head)
        if self.exact_paths is not None:
            yield from self._collect_exact()
            return
        # 전체 나열은 Rust가 임시 파일로 흘려 받아 경로 순서로 준다: 메모리는 파일 수와 무관하다
        spool = call(self.session.spool, self.paths or [""], self.peg)
        self._spend()
        try:
            complete = bool(spool.complete)
            if not complete:
                self._failed()
            # 나열은 내보내기 전에 정한다: 도중에 멈춘 실행(예산·시간)도 읽지 않은 경로를 지워진 것으로 보지 않는다. 외부
            # 정의를 따라가면 그 파일까지 다 나열한 뒤에야 지움을 확인한다
            self.listed_paths, self.listing_complete = spool.paths(), complete
            authoritative = complete and not self.paths and not self.excluded_paths
            self.authoritative_listing = authoritative and self.open_external is None
            files = []
            while rows := call(spool.take, SPOOL_TAKE):
                for path, size in rows:
                    if self._selected(path) and not self._resumed_past(path):
                        files.append((path, self.peg, int(size)))
                if len(files) >= self.read_chunk:
                    yield from self._fetch(files)
                    files = []
            yield from self._fetch(files)
        finally:
            spool.close()
        if self.open_external is None:
            return
        extra: set[str] = set()
        self.listed_paths = _Listed(self.listed_paths, extra)
        done = True
        for virtual, url, peg in self._externals():
            done = (yield from self._read_external(virtual, url, peg, extra)) and done
        self.listing_complete = self.listing_complete and done
        self.authoritative_listing = authoritative and done

    def _read_external(self, virtual: str, url: str, peg, listed: set[str]):
        """외부 정의 하나: 그 주소 아래 파일 전부를 그 판으로 나열해(가상 경로를 listed에 더한다) 읽는다. 다 나열했으면 True"""
        session, at = self._external(url, peg)
        if session is None:
            self._failed()
            return False
        try:
            spool = call(session.spool, [""], at)
            self._spend(session)
            try:
                complete = bool(spool.complete)
                files, places = [], {}
                while rows := call(spool.take, SPOOL_TAKE):
                    for path, size in rows:
                        place = _join(virtual, path)
                        listed.add(place)
                        if self._selected(place):
                            files.append((path, at, int(size)))
                            places[path] = place
                    if len(files) >= self.read_chunk:
                        yield from self._fetch(files, session, places, url)
                        files, places = [], {}
                yield from self._fetch(files, session, places, url)
            finally:
                spool.close()
        except CollectorError as exc:
            if not exc.code.startswith("SVN_"):
                raise
            logger.warning("svn:externals definition could not be read: %s", exc.code)
            self._failed()
            return False
        finally:
            session.close()
        self.externals_read += 1
        if not complete:
            self._failed()
        return complete

    def _collect_exact(self) -> Iterator[CollectedObject]:
        """정확 경로 다시 검사: 그 경로들만 깊이 empty로 나열해 읽는다(나열에 없는 경로는 지워진 것). 외부 정의를 따라가면
        그 가상 디렉터리 아래 경로는 외부 주소에서 나열한다"""
        externals = self._externals() if self.open_external is not None else []
        owned: dict[str, list[str]] = {}
        for path in self.exact_paths:
            home = max((v for v, _url, _peg in externals if path == v or path.startswith(v + "/")), key=len, default=None)
            if home is not None:
                owned.setdefault(home, []).append(path)
        mine = sorted(path for path in self.exact_paths - {p for group in owned.values() for p in group} if self._selected(path))
        rows, complete = self._rows(self.session, mine, self.peg)
        self._spend()
        found, reads = set(), [(self.session, [], None, None)]
        for path, kind, size, *_ in rows:
            if kind == "file" and self._selected(path):
                found.add(path)
                reads[0][1].append((path, self.peg, int(size or 0)))
        for virtual, url, peg in externals:
            targets = sorted(p for p in owned.get(virtual, []) if self._selected(p))
            if not targets:
                continue
            session, at = self._external(url, peg)
            if session is None:
                complete = False
                continue
            relative = {p[len(virtual) + 1:] if p != virtual else "": p for p in targets}
            try:
                listed, whole = self._rows(session, sorted(relative), at)
                self._spend(session)
            except CollectorError as exc:
                if not exc.code.startswith("SVN_"):
                    raise
                session.close()
                complete = False
                continue
            complete = complete and whole
            places = {}
            for path, kind, size, *_ in listed:
                if kind == "file" and path in relative:
                    found.add(relative[path])
                    places[path] = relative[path]
            reads.append((session, [(path, at, int(size or 0)) for path, kind, size, *_ in listed if path in places], places, url))
        if not complete:
            self._failed()
        self.listed_paths, self.listing_complete = found, complete
        missing = {path for path in self.exact_paths - found if self._selected(path)}
        if complete:  # 지워진 것이 확인된 경로는 읽기 실패가 아니다
            self.confirmed_missing_keys = missing
        else:
            self._failed(len(missing))
        try:
            for session, files, places, base in reads:
                yield from self._fetch(files, session, places, base)
        finally:
            for session, *_ in reads[1:]:
                session.close()

    def _fetch(self, files: list, session=None, places=None, base: str | None = None) -> Iterator[CollectedObject]:
        """묶음 읽기 한 번(Rust가 묶음을 동시에 받는다)으로 파일들을 객체로 내보낸다. 외부 정의의 파일은 places의 가상 경로로,
        원본은 외부 주소(external_url — 원본 링크가 연다)"""
        if not files:
            return
        session = session or self.session
        reader = call(session.read, files, self.max_object_bytes, list(SVN_SKIP_SUFFIXES))
        while True:
            try:
                path, peg, data, code = next(reader)
            except StopIteration:
                break
            except (OSError, ValueError) as exc:
                raise CollectorError(code_of(exc)) from None
            self._spend(session)
            place = places[path] if places else path
            if code == FILE_SKIPPED_NAME:
                self.skipped_media += 1
            elif code == FILE_TOO_LARGE:
                self.skipped_oversize += 1
            elif data is None:
                self._failed(path=place)
            else:
                metadata = {"exposure": "internal", "source_instance": self.instance}
                if base is not None:
                    metadata["external_url"] = _join(base, path)
                yield CollectedObject(
                    ResourceRef(source_type="svn", resource=self.url, location=place, size=len(data),
                                revision=str(peg), metadata=metadata),
                    data)

    def close(self) -> None:
        """svn 세션을 닫는다(설정 폴더를 지운다)"""
        self.session.close()


def top_names(session, head: int) -> set[str]:
    """맨 위의 trunk·branches·tags 가운데 있는 것(정확 경로 나열 한 번 — 없는 이름은 missing으로 온다)"""
    listing = call(session.list, list(STANDARD_NAMES), int(head), False)
    list(listing)
    return set(STANDARD_NAMES) - set(listing.missing)


def layout(names: set[str]) -> str | None:
    """표준 구조(맨 위에 trunk와 branches)면 'standard'"""
    return "standard" if {"trunk", "branches"} <= names else None


def catalog_resources(session, url: str, instance: str, kind, cid, now) -> tuple[list[dict], str]:
    """
    범위 화면의 저장소 항목 하나(표준 구조면 layout 'standard' — 범위 기본값이 tags를 뺀다)

    Returns:
        tuple: ([리소스], 'COMPLETE')
    """
    _, root, _uuid, head, _last, date = call(session.info, url)
    if root != url:
        raise CollectorError("SVN_NOT_REPOSITORY_ROOT")
    return [resource(kind, cid, RESOURCE_TYPE, url, url, url, instance, now=now, last_edited_at=date or None,
                     layout=layout(top_names(session, head)))], "COMPLETE"
