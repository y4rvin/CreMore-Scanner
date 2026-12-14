"""
이력 전체 검사가 받는 git pack의 작업자 디스크 자리

1. 볼륨 아래 작업자 전용 폴더(0700)를 두고 저장소마다 임의 ID 폴더 하나를 쓴다(저장소 이름은 경로에 쓰지 않는다)
2. 받기 전: 어림 필요량이 저장소 상한·볼륨 상한·남길 빈 공간 안이고 동시 자리(잠금 파일)가 남을 때만 자리를 내준다
    2-1. 자리가 모자라면 쓰지 않는(잠기지 않은) 폴더를 오래된 것부터 지운다
3. 예약 바이트는 자리 잠금 파일에 적는다. 실행이 끝나거나 죽으면 잠금이 풀려 예약도 사라진다
4. 받는 동안: 받은 바이트 상한과 남길 빈 공간
5. 정리: 잠기지 않은 받다 만 폴더와 보관 시간이 지난 폴더를 지운다(작업자 시작 때·이력 주기마다)
6. 전용 볼륨: 자리가 이 프로세스의 마운트 지점일 때만 쓴다(volume). 컨테이너 디스크에 받으면 노드·Docker 디스크가 차서
   다른 서비스까지 멈출 수 있어, 볼륨이 없으면 수집기가 그 이력 검사를 API 방식으로 돌린다

한계: 파일 삭제는 덮어쓰기를 보장하지 않는다(볼륨이 있는 디스크의 암호화가 근거다).
"""

from __future__ import annotations

import logging
import os
import re
import secrets
import shutil
import time
from pathlib import Path

from cremore.config import (
    GITHUB_HISTORY_CLONE_FREE_BYTES,
    GITHUB_HISTORY_CLONE_KEEP_SECONDS,
    GITHUB_HISTORY_CLONE_MAX_BYTES,
    GITHUB_HISTORY_CLONE_REPO_MAX_BYTES,
)
from cremore.engine.collector.collector_base_engine import CollectorError

logger = logging.getLogger(__name__)

TOO_LARGE = "GITHUB_HISTORY_CLONE_TOO_LARGE"
DISK_LOW = "GITHUB_HISTORY_CLONE_DISK_LOW"
DISK_FULL = "GITHUB_HISTORY_CLONE_DISK_FULL"
SLOT_BUSY = "GITHUB_HISTORY_CLONE_SLOT_BUSY"

# 받는 동안 남은 공간·취소를 다시 보는 간격이자 필요량의 바닥(API size는 늦게 갱신되어 0일 수 있다)
CHECK_BYTES = 64 << 20
# 필요량 = size × 이 계수(pack + 인덱스 + 여유), 받는 중 상한 = 필요량 × _OVERRUN. 재지 않은 어림값이다
_SIZE_FACTOR = 1.3
_OVERRUN = 1.5
_ID = re.compile(r"[0-9a-f]{32}\Z")
_LOCK, _PACK, _INDEX, _PART = "lock", "pack", "pack.idx", "pack.part"
# Windows(개발 PC 시험)는 잠근 바이트를 다른 핸들이 읽지 못하므로 내용 뒤의 한 바이트를 잠근다
_LOCK_AT = 1 << 30
_BINARY = getattr(os, "O_BINARY", 0)


class CloneUnavailableError(CollectorError):
    """pack 받기를 시작하지 못했거나 멈춤(code는 고정 코드, detail은 HTTP 상태·예외 종류 이름 같은 고정 표시)"""


def mount_points() -> set[str]:
    """
    이 프로세스에서 보이는 마운트 지점(/proc/self/mountinfo의 다섯째 칸)

    한계: 공백 등이 이스케이프된 마운트 지점은 이스케이프된 채로 비교한다(볼륨 자리는 고정 ASCII 경로다).

    Returns:
        set[str]: 마운트 지점들. 리눅스가 아니거나 읽지 못하면 빈 집합(전용 볼륨 없음으로 본다)
    """
    try:
        with open("/proc/self/mountinfo", encoding="utf-8", errors="replace") as lines:
            return {fields[4] for fields in (line.split(" ") for line in lines) if len(fields) > 4}
    except OSError:
        return set()


def need_bytes(size_kib) -> int:
    """
    받기 전에 잡을 자리

    Args:
        size_kib: GitHub REST 저장소 정보의 size(KiB 어림)

    Returns:
        int: 바이트 수(바닥 CHECK_BYTES)
    """
    try:
        size = max(0, int(size_kib))
    except (TypeError, ValueError):
        size = 0
    return max(CHECK_BYTES, int(size * 1024 * _SIZE_FACTOR))


def _lock(path: Path) -> int | None:
    """잠금 파일을 열어 기다리지 않고 배타 잠금. 못 잡으면 None (프로세스가 죽으면 OS가 푼다)"""
    fd = os.open(path, os.O_RDWR | os.O_CREAT | _BINARY, 0o600)
    try:
        if os.name == "nt":
            import msvcrt

            os.lseek(fd, _LOCK_AT, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        return None
    return fd


def _unlock(fd: int | None) -> None:
    if fd is None:
        return
    try:
        if os.name == "nt":  # Windows는 닫을 때 잠금을 늦게 풀 수 있어 먼저 푼다
            import msvcrt

            os.lseek(fd, _LOCK_AT, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    finally:
        os.close(fd)


class Workspace:
    """저장소 하나의 pack 폴더. 잠금을 쥔 동안 정리가 지우지 않는다"""

    def __init__(self, disk: CloneDisk, folder_id: str, lock: int, slot: int | None = None, need: int = 0) -> None:
        self.id = folder_id
        self.path = disk.packs / folder_id
        self.pack, self.index, self.part = self.path / _PACK, self.path / _INDEX, self.path / _PART
        # 받는 중 바이트 상한(size가 틀렸을 때)
        self.limit = min(int(need * _OVERRUN), disk.repo_max_bytes)
        self._disk, self._lock, self._slot = disk, lock, slot

    def room(self) -> bool:
        """남길 빈 공간이 아직 남았는지(받는 동안 CHECK_BYTES마다)"""
        return self._disk.room()

    def fetched(self) -> None:
        """받기가 끝남: 동시 자리와 예약을 돌려준다(받은 파일은 이제 쓰는 양으로 센다)"""
        _unlock(self._slot)
        self._slot = None

    def close(self) -> None:
        """폴더를 남기고 잠금을 푼다(걷기가 도중에 멈춤 — 보관 시간 안에 다음 실행이 reopen)"""
        self.fetched()
        try:
            os.utime(self.path / _LOCK)
        except OSError:
            logger.debug("Workspace.close: lock time not updated", exc_info=True)
        _unlock(self._lock)
        self._lock = None

    def remove(self) -> None:
        """폴더를 지운다(다 걸었거나 받기가 실패함)"""
        self.fetched()
        _unlock(self._lock)  # Windows는 열린 파일을 지우지 못한다
        self._lock = None
        shutil.rmtree(self.path, ignore_errors=True)


class CloneDisk:
    """작업자 볼륨 하나의 pack 자리"""

    def __init__(self, root, *, max_bytes: int = GITHUB_HISTORY_CLONE_MAX_BYTES,
                 repo_max_bytes: int = GITHUB_HISTORY_CLONE_REPO_MAX_BYTES,
                 free_bytes: int = GITHUB_HISTORY_CLONE_FREE_BYTES, slots: int | None = None,
                 keep_seconds: int = GITHUB_HISTORY_CLONE_KEEP_SECONDS, usage=shutil.disk_usage,
                 clock=time.time, mounts=mount_points) -> None:
        """
        Args:
            root: 볼륨 자리(이미지가 1777로 만들어 둔 곳). 그 아래 작업자 폴더 packs/를 쓴다
            max_bytes: 볼륨 상한
            repo_max_bytes: 저장소 하나 상한
            free_bytes: 남길 빈 공간(볼륨 크기의 10%가 더 크면 그것)
            slots: 동시 받기 수(없으면 작업자 검사 실행기 수 — WORKER_CONCURRENCY, 비우면 CPU·메모리 자동 값. 이력 실행이
                실행기 수만큼 나란히 돌므로 자리가 그보다 적으면 남는 실행이 받기를 시작하지 못하고 다음 이력 주기로 밀린다)
            keep_seconds: 멈춘 pack을 남겨 두는 시간
            usage: shutil.disk_usage와 같은 함수(total·free) — 시험이 바꾼다
            clock: 벽시계(초)
            mounts: mount_points와 같은 함수(마운트 지점 집합) — 시험이 바꾼다
        """
        self.packs = Path(root) / "packs"
        if slots is None:
            from cremore.config import Settings

            slots = Settings().effective_worker_concurrency
        self.max_bytes, self.repo_max_bytes, self.free_bytes = max_bytes, repo_max_bytes, free_bytes
        self.slots, self.keep_seconds, self.usage, self.clock = slots, keep_seconds, usage, clock
        self.mounts = mounts

    def volume(self) -> bool:
        """자리(root)가 전용 볼륨인지: 이 프로세스의 마운트 지점이어야 한다(컨테이너 디스크에는 받지 않는다)"""
        return str(self.packs.parent) in self.mounts()

    def prepare(self) -> int:
        """
        작업자 폴더를 0700으로 맞추고 정리

        Returns:
            int: 지운 폴더 수
        """
        try:
            self.packs.mkdir(mode=0o700, exist_ok=True)
            self.packs.chmod(0o700)
        except OSError as exc:  # 볼륨이 없거나 쓸 수 없다: 그 루트는 API 방식으로 걷는다
            raise CloneUnavailableError(DISK_LOW, type(exc).__name__) from None
        return self.cleanup()

    def room(self, need: int = 0, reserved: int = 0) -> bool:
        """need 바이트를 더 써도 남길 빈 공간(free_bytes와 볼륨 10% 중 큰 것)이 남는지"""
        usage = self.usage(self.packs)
        return usage.free - reserved - need >= max(self.free_bytes, usage.total // 10)

    def describe(self) -> tuple[bool, str]:
        """
        설치 진단 한 줄(prepare 뒤): 전용 볼륨이 붙었는지와 남은 공간. 경로는 넣지 않는다

        한계: 볼륨이 있는 디스크의 암호화 여부는 컨테이너 안에서 알 수 없어 보지 않는다.

        Returns:
            tuple: (전용 볼륨이 있고 받기 전에 남길 빈 공간이 있는지, 로그 한 줄)
        """
        usage, mounted = self.usage(self.packs), self.volume()
        usable = mounted and self.room()
        place = "volume mounted" if mounted else "no dedicated volume mounted"
        return usable, (f"history pack space: {place}, {usage.free / 2**30:.1f} of {usage.total / 2**30:.1f} GiB free"
                        + ("" if usable else "; history scans walk the API"))

    def reserve(self, need: int) -> Workspace:
        """
        받기 전 자리 잡기: 동시 자리 하나와 저장소 폴더 하나(잠금을 쥔 채)

        Args:
            need: 어림 필요량(need_bytes)

        Returns:
            Workspace: 받기가 끝나면 fetched, 다 쓰면 close 또는 remove

        Raises:
            CloneUnavailableError: TOO_LARGE·SLOT_BUSY·DISK_LOW
        """
        if need > self.repo_max_bytes:
            raise CloneUnavailableError(TOO_LARGE)
        try:
            mine, slot = self._slot()
        except OSError as exc:  # prepare 전이거나 볼륨을 쓸 수 없다
            raise CloneUnavailableError(DISK_LOW, type(exc).__name__) from None
        try:
            # 한계: 확인과 예약 쓰기 사이의 경합은 막지 않는다 — 넘친 만큼은 받는 동안의 빈 공간 확인이 멈춘다
            # (호스트 전체 잠금 하나로 막을 수 있다)
            self._make_room(need, mine)
            os.ftruncate(slot, 0)
            os.lseek(slot, 0, os.SEEK_SET)
            os.write(slot, str(need).encode())
            folder_id = secrets.token_hex(16)
            (self.packs / folder_id).mkdir(mode=0o700)
            return Workspace(self, folder_id, _lock(self.packs / folder_id / _LOCK), slot, need)
        except CloneUnavailableError:
            _unlock(slot)
            raise
        except OSError as exc:
            _unlock(slot)
            raise CloneUnavailableError(DISK_LOW, type(exc).__name__) from None

    def reopen(self, folder_id: str) -> Workspace | None:
        """
        남겨 둔 pack 폴더를 다시 잡음(도중에 멈춘 걷기를 잇는다)

        Args:
            folder_id: 진행 표지에 적은 폴더 ID

        Returns:
            Workspace | None: 없거나 받다 만 것이거나 다른 실행이 쥐고 있으면 None
        """
        if not isinstance(folder_id, str) or not _ID.fullmatch(folder_id):
            return None
        try:
            lock = _lock(self.packs / folder_id / _LOCK)
        except OSError:  # 폴더가 없다(정리가 지웠다)
            return None
        if lock is None:
            return None
        workspace = Workspace(self, folder_id, lock)
        if not (workspace.pack.is_file() and workspace.index.is_file()):
            _unlock(lock)
            return None
        os.utime(self.packs / folder_id / _LOCK)
        return workspace

    def cleanup(self) -> int:
        """
        잠기지 않은 폴더 중 받다 만 것(pack이 없음)과 보관 시간이 지난 것을 지움

        Returns:
            int: 지운 폴더 수
        """
        now = self.clock()
        removed = 0
        for used_at, folder_id in self._folders():
            if self._remove_unlocked(folder_id, lambda w, used_at=used_at: (
                    now - used_at > self.keep_seconds or not (w.pack.is_file() and w.index.is_file()))):
                removed += 1
        if removed:
            logger.info("history pack cleanup removed %d folder(s)", removed)
        return removed

    def _slot(self) -> tuple[int, int]:
        for index in range(self.slots):
            fd = _lock(self.packs / f"slot-{index}.lock")
            if fd is not None:
                return index, fd
        raise CloneUnavailableError(SLOT_BUSY)

    def _reserved(self, mine: int) -> int:
        """다른 실행이 쥔 자리에 적힌 예약 합(잠기지 않은 자리 파일의 옛 값은 세지 않는다)"""
        total = 0
        for index in range(self.slots):
            path = self.packs / f"slot-{index}.lock"
            if index == mine or not path.exists():
                continue
            probe = _lock(path)
            if probe is not None:  # 아무도 쥐지 않았다
                _unlock(probe)
                continue
            try:
                total += int(path.read_bytes()[:32] or b"0")
            except (OSError, ValueError):
                logger.debug("CloneDisk._reserved: unreadable slot counted as zero", exc_info=True)
        return total

    def _used(self) -> int:
        """저장소 폴더들이 쓰는 바이트(자리 잠금 파일은 세지 않는다)"""
        total = 0
        for _used_at, folder_id in self._folders():
            for folder, _dirs, files in os.walk(self.packs / folder_id):
                for name in files:
                    try:
                        total += os.path.getsize(os.path.join(folder, name))
                    except OSError:  # 다른 실행이 막 지웠다
                        continue
        return total

    def _make_room(self, need: int, mine: int) -> None:
        def fits() -> bool:
            reserved = self._reserved(mine)
            return self._used() + reserved + need <= self.max_bytes and self.room(need, reserved)

        if fits():
            return
        for _used_at, folder_id in self._folders():  # 오래된 것부터
            if self._remove_unlocked(folder_id, lambda _w: True) and fits():
                return
        raise CloneUnavailableError(DISK_LOW)

    def _folders(self) -> list[tuple[float, str]]:
        """(마지막 사용 시각, ID) 오래된 것부터. 이 모듈이 만든 이름 꼴만 본다(디스크의 lost+found 같은 것은 건드리지 않는다)"""
        out = []
        try:
            entries = list(os.scandir(self.packs))
        except OSError:
            return []
        for entry in entries:
            if entry.is_dir(follow_symlinks=False) and _ID.fullmatch(entry.name):
                try:
                    used_at = os.stat(os.path.join(entry.path, _LOCK)).st_mtime
                except OSError:
                    used_at = 0.0
                out.append((used_at, entry.name))
        return sorted(out)

    def _remove_unlocked(self, folder_id: str, condition) -> bool:
        try:
            lock = _lock(self.packs / folder_id / _LOCK)
        except OSError:  # 다른 실행이 막 지웠다
            return False
        if lock is None:  # 다른 실행이 쓰는 중
            return False
        workspace = Workspace(self, folder_id, lock)
        if not condition(workspace):
            _unlock(lock)
            return False
        workspace.remove()
        return True
