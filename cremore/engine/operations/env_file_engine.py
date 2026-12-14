"""
설치의 env 파일 글(``.env``·``.env.public``) 다루기

1. 설치 파일을 UTF-8로 읽는다. 없는 키 파일은 빈 값으로 다룬다.
2. ``이름=값`` 줄만 보고 주석·빈 줄·순서는 그대로 둔다.
3. 설치 순서와 충돌 처리는 서비스가, 비공개 파일 쓰기는 utils가 담당한다.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path

from cremore.config import ENV_FILE, SETUP_EXAMPLE_ENV_FILE

# ``이름=값`` 한 줄 (이름은 대문자·숫자·밑줄)
ENV_LINE = re.compile(r"^\s*([A-Z][A-Z0-9_]*)\s*=(.*)$")


def read_text(path: Path) -> str:
    """설정 또는 백업할 키 파일을 읽는다.

    Args:
        path: 읽을 파일 경로.

    Returns:
        str: UTF-8 원문. 파일 오류는 호출자에게 전달한다.
    """
    return path.read_text(encoding="utf-8")


def read_key(path: Path) -> str:
    """키 파일의 앞뒤 공백을 제거해 읽는다.

    Args:
        path: 키 파일 경로.

    Returns:
        str: 키 값. 일반 파일이 아니거나 없으면 빈 문자열.
    """
    return read_text(path).strip() if path.is_file() else ""


def initial_text(project: Path) -> str:
    """기존 설정을 우선 읽고 없으면 예제 설정으로 시작한다.

    Args:
        project: 설치 폴더.

    Returns:
        str: .env 또는 .env.example의 원문. 둘 다 없으면 빈 문자열.
    """
    env = project / ENV_FILE
    if env.exists():
        return read_text(env)
    example = project / SETUP_EXAMPLE_ENV_FILE
    return read_text(example) if example.exists() else ""


def values(text: str) -> dict[str, str]:
    """
    env 파일 글의 값 (따옴표는 벗긴다)

    Args:
        text: env 파일 내용

    Returns:
        dict[str, str]: 이름 -> 값 (주석 줄은 빠진다)

    Examples:
        values("A=1\\nB='x'\\n# C=2\\n") -> {"A": "1", "B": "x"}
    """
    found = {}
    for line in text.splitlines():
        match = ENV_LINE.match(line)
        if match:
            found[match.group(1)] = match.group(2).strip().strip("\"'")
    return found


def drop(text: str, names: set[str]) -> str:
    """
    env 파일 글에서 그 이름의 줄을 지움 (주석은 그대로)

    Args:
        text: env 파일 내용
        names: 지울 이름

    Returns:
        str: 새 내용 (끝에 줄바꿈 하나)

    Examples:
        drop("A=1\\nB=2\\n", {"A"}) -> "B=2\\n"
    """
    lines = [line for line in text.splitlines() if not ((m := ENV_LINE.match(line)) and m.group(1) in names)]
    return "\n".join(lines) + "\n"


def put(text: str, changes: dict[str, str]) -> str:
    """
    env 파일 글에 값을 씀 (있는 줄은 바꾸고, 없으면 주석 예시 줄 바로 아래에, 그것도 없으면 끝에)

    Args:
        text: 파일 내용
        changes: 이름 -> ``.env`` 한 줄의 값(따옴표까지 정한 것)

    Returns:
        str: 새 내용 (끝에 줄바꿈 하나)

    Examples:
        put("A=1\\n# B=2\\n", {"A": "3", "B": "4"}) -> "A=3\\n# B=2\\nB=4\\n"
    """
    lines, left = text.splitlines(), dict(changes)
    for index, line in enumerate(lines):
        match = ENV_LINE.match(line)
        if match and match.group(1) in changes:
            lines[index] = f"{match.group(1)}={changes[match.group(1)]}"
            left.pop(match.group(1), None)
    for name, value in left.items():
        example = next((i for i, line in enumerate(lines) if re.match(rf"^#\s*{name}=", line)), None)
        if example is None:
            lines.append(f"{name}={value}")
        else:
            lines.insert(example + 1, f"{name}={value}")
    return "\n".join(lines) + "\n"


def fill(text: str, makers: dict[str, Callable[[], str]]) -> tuple[str, list[str]]:
    """
    env 파일 글에서 비어 있거나 없는 키를 채움 (값이 있는 키는 그대로)

    Args:
        text: 파일 내용
        makers: 키 -> 값을 만드는 함수

    Returns:
        tuple[str, list[str]]: 새 내용과 채운 키 이름

    Examples:
        fill("A=\\nB=x\\n", {"A": lambda: "1", "B": lambda: "2"}) -> ("A=1\\nB=x\\n", ["A"])
    """
    lines, seen, added = text.splitlines(), set(), []
    for index, line in enumerate(lines):
        match = ENV_LINE.match(line)
        if not match or match.group(1) not in makers:
            continue
        name = match.group(1)
        seen.add(name)
        if not match.group(2).strip().strip("\"'"):
            lines[index] = f"{name}={makers[name]()}"
            added.append(name)
    for name, make in makers.items():
        if name not in seen:
            lines.append(f"{name}={make()}")
            added.append(name)
    return "\n".join(lines) + "\n", added
