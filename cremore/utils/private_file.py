"""
권한을 좁힌 파일·폴더 (설치 키 파일과 그 백업)

1. 파일은 만들 때부터 0600으로 열어 잠깐이라도 다른 사용자가 읽을 틈을 두지 않는다
2. 이미 있던 파일도 권한을 0600으로 다시 맞춘다
3. 주인을 컨테이너가 도는 사용자로 바꾼다. 바꿀 수 없는 곳(Windows Docker Desktop의 마운트)이면 그대로 둔다
"""

from __future__ import annotations

import hashlib
import logging
import os
import tempfile
from contextlib import contextmanager
from pathlib import Path

from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)


def read_bounded(path: Path, limit: int) -> bytes:
    """파일을 제한보다 한 바이트 더 읽어 호출자가 초과를 판별하게 한다.

    Args:
        path: 읽을 파일 경로.
        limit: 호출자가 허용하는 최대 바이트 수.

    Returns:
        bytes: 최대 limit + 1 바이트.
    """
    with open(path, "rb") as stream:
        return stream.read(limit + 1)


@contextmanager
def exclusive_text_output(path: Path):
    """생성 순간부터 소유자만 읽고 쓰는 UTF-8 출력 스트림을 연다.

    Args:
        path: 새 파일 경로. 기존 파일과 심볼릭 링크는 거절한다.

    Yields:
        TextIO: LF 줄바꿈을 사용하는 출력 스트림.
    """
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        stream = os.fdopen(fd, "w", encoding="utf-8", newline="\n")
    except BaseException:
        os.close(fd)
        raise
    with stream:
        yield stream


def sha256_file(path: Path) -> str:
    """기록을 마친 파일의 SHA-256을 계산한다.

    Args:
        path: 읽을 파일 경로.

    Returns:
        str: 파일 바이트의 16진수 SHA-256.
    """
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def create_private_directory(path: Path) -> None:
    """기존 경로를 허용하지 않고 0700 디렉터리를 만든다.

    Args:
        path: 새 디렉터리 경로. 부모는 이미 있어야 한다.

    Returns:
        None: 생성 완료. 기존 경로와 심볼릭 링크는 오류로 거절한다.
    """
    Path(path).mkdir(mode=0o700, parents=False, exist_ok=False)


def write_exclusive(path: Path, text: str) -> None:
    """기존 파일과 심볼릭 링크를 덮어쓰지 않고 비공개 파일을 만든다.

    Args:
        path: 새 파일 경로.
        text: UTF-8, LF로 기록할 내용.

    Returns:
        None: 디스크 동기화까지 완료한다. 이미 있으면 오류를 올린다.
    """
    with exclusive_text_output(path) as stream:
        stream.write(text)
        stream.flush()
        os.fsync(stream.fileno())


def write_atomic(path: Path, text: str, encoding: str = "ascii") -> None:
    """읽는 쪽이 반쪽 내용을 보지 않도록 비공개 임시 파일을 원자적으로 교체한다.

    Args:
        path: 대상 경로. 없는 부모 디렉터리는 만든다.
        text: 기록할 내용.
        encoding: 문자 인코딩.

    Returns:
        None: 교체까지 완료한다. 실패하면 기존 파일을 유지하고 오류를 올린다.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(prefix="." + path.name + ".", dir=path.parent)
    try:
        with os.fdopen(handle, "w", encoding=encoding) as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError as exc:
            logger.debug("temporary file cleanup failed: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        raise


def touch(path: Path) -> None:
    """내용을 바꾸지 않고 파일을 만들거나 수정 시각을 갱신한다.

    Args:
        path: 갱신할 파일 경로.

    Returns:
        None: 실패 정책은 생존 신호를 관리하는 호출자가 정한다.
    """
    with open(path, "a"):
        os.utime(path, None)


def give_to(path: Path, uid: int, gid: int) -> None:
    """
    파일·폴더의 주인을 바꿈 (바꿀 수 없으면 그대로 둔다)

    Args:
        path: 파일이나 폴더
        uid: 새 주인 사용자 ID
        gid: 새 주인 그룹 ID

    Returns:
        None: 지원하지 않는 파일시스템이면 기존 소유자를 유지한다.
    """
    if not hasattr(os, "chown"):  # Windows(개발 PC의 시험): 주인이라는 개념이 없다
        return
    try:
        os.chown(path, uid, gid)
    except OSError as exc:  # Windows Docker Desktop의 마운트는 주인을 바꿀 수 없고, 그래도 컨테이너가 읽는다
        logger.debug("give_to: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)


def write_private(path: Path, text: str, uid: int, gid: int) -> None:
    """
    0600으로 쓰고 그 사용자에게 줌

    Args:
        path: 쓸 파일
        text: 내용 (UTF-8, 줄바꿈은 LF)
        uid: 주인 사용자 ID
        gid: 주인 그룹 ID

    Returns:
        None: 내용을 쓰고 권한과 소유자를 적용한다.
    """
    # 1. 만들 때부터 0600
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as file:
        file.write(text)
    # 2. 이미 있던 파일
    path.chmod(0o600)
    # 3. 주인
    give_to(path, uid, gid)


def private_folder(path: Path, uid: int, gid: int, *, parents: bool = False) -> None:
    """
    0700 폴더를 만들고(이미 있으면 권한만 맞추고) 그 사용자에게 줌

    Args:
        path: 폴더
        uid: 주인 사용자 ID
        gid: 주인 그룹 ID
        parents: 없는 상위 폴더도 만들지

    Returns:
        None: 디렉터리를 준비하고 권한과 소유자를 적용한다.
    """
    path.mkdir(mode=0o700, parents=parents, exist_ok=True)
    path.chmod(0o700)
    give_to(path, uid, gid)
