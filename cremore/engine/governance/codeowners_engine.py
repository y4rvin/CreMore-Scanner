"""
GitHub가 읽는 방식대로 CODEOWNERS를 해석해 경로의 소유자를 정함(입출력 없는 순수 코드)

1. parse: 줄마다 패턴·소유자·구역을 읽어 Rule 목록으로 만든다(주석·형식이 틀린 줄은 건너뛴다)
2. owners_for: 경로에 맞는 규칙 중 구역마다 마지막 규칙의 소유자를 모은다

경로에 맞는 마지막 패턴이 소유자를 정하고, 맞는 패턴에 소유자가 없으면 그 경로는 소유자가 없다. 파일에
``[Section]`` 블록(선택 구역은 ``^[Section]``)이 있으면 따른다: 구역마다 마지막으로 맞는 항목을 쓰고, 소유자가 없는
항목은 그 구역의 기본 소유자를 받는다. 패턴은 gitignore를 따른다: 앞의 ``/``와 중간의 ``/``는 저장소 루트에
고정하고, 끝의 ``/``는 디렉터리와 그 아래 전부를 뜻하며, ``*``·``?``는 ``/``를 넘지 않고 ``**``는 넘는다.
소유자는 ``@user``, ``@org/team``, ``@@role``, 이메일 주소다. ``#``은 주석을 시작하고 ``\\ ``·``\\#``은 공백과 #을
이스케이프한다.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

MAX_BYTES = 3 * 1024 * 1024  # GitHub는 이보다 큰 파일을 무시한다
MAX_RULES = 10000
_OWNER = re.compile(r"@@[A-Za-z_]{1,40}|@[A-Za-z0-9_.-]{1,100}(?:/[A-Za-z0-9_.-]{1,100}){0,20}|[^@\s]{1,200}@[^@\s]{1,200}\.[^@\s]{1,40}")
_SECTION = re.compile(r"\^?\[([^\]]{1,200})\](?:\[\d{1,4}\])?(?:\s+(.*))?")


@dataclass(frozen=True)
class Rule:
    """CODEOWNERS 항목 하나: 패턴·소유자·줄 번호·구역과 컴파일한 정규식"""

    pattern: str
    owners: tuple[str, ...]
    line: int
    section: str
    regex: re.Pattern


def _tokens(line: str) -> list[str]:
    """공백으로 나누되 ``\\ ``·``\\#``은 글자 그대로 두고, 이스케이프하지 않은 ``#``에서 줄을 끝냄"""
    out, current, escaped = [], "", False
    for char in line:
        if escaped:
            current, escaped = current + char, False
        elif char == "\\":
            escaped = True
        elif char == "#":
            break
        elif char.isspace():
            if current:
                out.append(current)
            current = ""
        else:
            current += char
    if current:
        out.append(current)
    return out


def _regex(pattern: str) -> re.Pattern | None:
    """gitignore 패턴을 경로 전체에 맞출 정규식으로 바꿈(빈 패턴이면 None)"""
    directory = pattern.endswith("/")
    body = pattern.rstrip("/")
    if not body or body == "/":
        return None
    anchored = body.startswith("/") or "/" in body.strip("/")
    body = body.lstrip("/")
    out, index = "", 0
    while index < len(body):
        if body.startswith("**/", index):
            out, index = out + "(?:.*/)?", index + 3
        elif body.startswith("/**", index) and index + 3 == len(body):
            out, index = out + "/.*", index + 3
        elif body.startswith("**", index):
            out, index = out + ".*", index + 2
        elif body[index] == "*":
            out, index = out + "[^/]*", index + 1
        elif body[index] == "?":
            out, index = out + "[^/]", index + 1
        else:
            out, index = out + re.escape(body[index]), index + 1
    prefix = "" if anchored else "(?:.*/)?"
    # 디렉터리 패턴은 그 아래 전부를 가진다. 다른 패턴도 같은 이름의 디렉터리를 뜻하지만, GitHub 문서대로
    # "dir/*"는 dir 바로 아래 파일만 뜻한다.
    suffix = "/.*" if directory else "" if body.endswith("/*") else "(?:/.*)?"
    return re.compile(prefix + out + suffix)


def owner_kind(owner: str) -> str:
    """
    소유자 표기의 종류

    Args:
        owner: CODEOWNERS 소유자 (예: '@org/team')

    Returns:
        str: role(@@role)·team(@org/team)·account(@user)·email

    Examples:
        "@octocat" -> "account"
        "@acme/security" -> "team"
    """
    if owner.startswith("@@"):
        return "role"
    if owner.startswith("@"):
        return "team" if "/" in owner else "account"
    return "email"


def parse(text: str) -> list[Rule]:
    """
    파일의 규칙을 순서대로 읽음(주석·빈 줄·형식이 틀린 줄은 건너뛴다)

    Args:
        text: CODEOWNERS 내용 (MAX_BYTES까지만 읽고 규칙은 MAX_RULES개까지)

    Returns:
        list[Rule]: 규칙 목록
    """
    rules, section, defaults = [], "", ()
    for number, raw in enumerate(text[:MAX_BYTES].splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        header = _SECTION.fullmatch(line)
        if header:
            section = header.group(1).strip().lower()
            defaults = tuple(token for token in _tokens(header.group(2) or "") if _OWNER.fullmatch(token))
            continue
        tokens = _tokens(line)
        if not tokens:
            continue
        pattern, owners = tokens[0], tuple(token for token in tokens[1:] if _OWNER.fullmatch(token))
        regex = _regex(pattern)
        if regex is None:
            continue
        rules.append(Rule(pattern, owners or (defaults if section else ()), number, section, regex))
        if len(rules) >= MAX_RULES:
            break
    return rules


def owners_for(rules: list[Rule], path: str) -> list[dict]:
    """
    경로의 소유자: 구역마다 마지막으로 맞는 규칙의 소유자(대소문자를 무시해 중복을 뺀다)

    Args:
        rules: parse()의 규칙
        path: 저장소 안 경로 (예: 'src/app.py')

    Returns:
        list[dict]: [{owner, kind, line, section, pattern}], 맞는 규칙이 없으면 []
    """
    path = path.lstrip("/")
    last: dict[str, Rule] = {}
    for rule in rules:
        if rule.regex.fullmatch(path):
            last[rule.section] = rule
    out, seen = [], set()
    for rule in sorted(last.values(), key=lambda rule: rule.line):
        for owner in rule.owners:
            if owner.lower() not in seen:
                seen.add(owner.lower())
                out.append({"owner": owner, "kind": owner_kind(owner), "line": rule.line, "section": rule.section,
                            "pattern": rule.pattern})
    return out
