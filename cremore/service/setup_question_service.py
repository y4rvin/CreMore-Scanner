"""
setup 질문 (터미널에서 cremore-setup을 돌릴 때만, cremore.service.setup_service가 부른다)

1. 서버 역할마다 물을 것이 다르다: 한 대(역할 없음)·관리(management). 한 대·관리는 콘솔·API를 열 주소
   (CREMORE_BIND_ADDRESS, IP 하나 — 0.0.0.0·::는 다시 묻는다)를 묻는다
2. ``.env``에 이미 값이 있으면 먼저 "지금 값을 그대로 둘까요?"를 묻는다. 그대로 두면 비어 있는 꼭 필요한 값만 묻고,
   아니면 하나씩 지금 값을 보이며 다시 묻는다(Enter는 지금 값). 말없이 덮어쓰지 않는다
3. 한 일과 화면에는 이름만 남기고 값은 남기지 않는다

답의 검사와 정리는 answer()가 한다. 터미널 입출력은 cremore.main_setup이 하고 여기서는 받은 답만 다룬다.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Callable
from pathlib import Path
from urllib.parse import urlsplit

# (이름, 보일 말, 비밀인지) -> 답(Enter면 빈 문자열)
Ask = Callable[[str, str, bool], str]

ROLES = ("", "management")

YES = {"y": "y", "yes": "y", "n": "n", "no": "n", "예": "y", "네": "y", "아니오": "n", "아니요": "n"}
QUESTIONS = ("keep",)


def _check(name: str, value: str) -> str | None:
    """틀렸으면 이유, 맞으면 None"""
    if name in QUESTIONS:
        return None if value.lower() in YES else "answer y or n"
    if name == "CREMORE_BIND_ADDRESS":
        return bind_problem(value)
    checks: dict[str, tuple[Callable[[str], bool], str]] = {
        "CREMORE_DATABASE_URL": (lambda v: v.startswith("postgresql+psycopg://") and ":" not in urlsplit(v).netloc.split("@")[0]
                                 and "@" in v, "postgresql+psycopg://cremore@<host>:5432/cremore without a password"),
    }
    if name not in checks:
        return None
    ok, need = checks[name]
    return None if ok(value) else f"{name}: {need}"


def bind_problem(value: str) -> str | None:
    """콘솔·API를 열 주소의 문제(IP 하나가 아니거나 0.0.0.0·::이면 이유, 맞으면 None). 문구에 값을 넣지 않는다"""
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return "CREMORE_BIND_ADDRESS: one IP address of this server"
    return "CREMORE_BIND_ADDRESS cannot be 0.0.0.0 or ::; use one internal IP" if address.is_unspecified else None


def answer(name: str, raw: str) -> str:
    """
    사람이 넣은 답을 검사해 정리한 원문으로 (따옴표는 붙이지 않는다)

    Args:
        name: 질문 이름(.env 이름, 또는 소문자 질문 이름)
        raw: 넣은 값

    Returns:
        str: 정리한 값. 예/아니오는 y·n

    Raises:
        ValueError: 줄바꿈이 있거나(다른 설정 끼워 넣기) .env 값에 작은따옴표가 있거나 모양이 틀릴 때. 문구에 값을 넣지 않는다

    Examples:
        answer("keep", "Yes") -> "y"
        answer("CREMORE_BIND_ADDRESS", " 127.0.0.1 ") -> "127.0.0.1"
    """
    value = raw.strip()
    if "\n" in value or "\r" in value or "\x00" in value:
        raise ValueError(f"{name} cannot contain a line break")
    if "'" in value:
        raise ValueError(f"{name} cannot contain a single quote")
    if problem := _check(name, value):
        raise ValueError(problem)
    return YES[value.lower()] if name in QUESTIONS else value


class Flow:
    """
    한 서버의 질문 흐름. 답은 env(.env에 쓸 원문)로 모은다

    Args:
        ask: 질문 함수
        current: 지금 .env 값
        keep: 이미 있는 값을 그대로 둘지
        secrets: secrets/ 폴더
    """

    def __init__(self, ask: Ask, current: dict[str, str], keep: bool, secrets: Path) -> None:
        self.ask, self.current, self.keep, self.secrets = ask, current, keep, secrets
        self.env: dict[str, str] = {}
        self.notes: list[str] = []

    def has(self, name: str) -> str:
        """이번 답이 있으면 그것, 없으면 지금 .env 값"""
        return self.env.get(name) or self.current.get(name, "")

    def _raw(self, name: str, label: str, secret: bool) -> str:
        raw = self.ask(name, label, secret)
        try:
            return answer(name, raw) if raw.strip() else ""
        except ValueError as exc:
            from cremore.service.setup_service import SetupError

            raise SetupError(str(exc)) from None

    def value(self, name: str, label: str, *, default: str = "", store: bool = True) -> str:
        """
        값 하나. 그대로 두기로 했고 값이 있으면 묻지 않는다. Enter는 지금 값(없으면 기본값, 그것도 없으면 비움).
        비워 두어도 되는 값은 부르는 쪽이 처음 켤 때(또는 다시 고를 때)만 부른다

        Args:
            store: .env에 쓸지 (계산에만 쓰는 답은 False)
        """
        old = self.current.get(name, "")
        if self.keep and old:
            return old
        shown = old or default
        hint = f" [{shown}]" if shown else "" if "Enter" in label else " (Enter to skip)"
        raw = self._raw(name, label + hint, False)
        chosen = raw or shown
        if store and chosen and chosen != old:
            self.env[name] = chosen
        return chosen

def plan(role: str, current: dict[str, str], ask: Ask, secrets: Path) -> Flow:
    """
    역할에 맞는 질문을 묻고 답을 모은다

    Args:
        role: "" 한 대 | management
        current: 지금 .env 값
        ask: 질문 함수
        secrets: secrets/ 폴더

    Returns:
        Flow: 모은 답(.env 값·알릴 말)
    """
    names = [name for name in ROLE_NAMES[role] if current.get(name)]
    keep = True
    if names:
        shown = ", ".join(f"{name}={current[name]}" for name in names)
        raw = ask("keep", f"Keep the settings already in .env? {shown} [Y/n]", False)
        keep = not raw.strip() or answer("keep", raw) == "y"
    flow = Flow(ask, current, keep, secrets)
    if role in ("", "management"):
        flow.value("CREMORE_BIND_ADDRESS", "Address to open the console and API on (Enter: this server only; "
                   "to use them from other PCs, this server's internal IP)", default="127.0.0.1")
    if role == "management":
        flow.value("CREMORE_DATABASE_URL", "Database on the data server (postgresql+psycopg://cremore@<data server>:5432/cremore, "
                   "no password)")
        return flow
    return flow


# 역할마다 이 흐름이 다루는 .env 이름("그대로 둘까요"에 보이는 것)
ROLE_NAMES = {
    "": ("CREMORE_BIND_ADDRESS",),
    "management": ("CREMORE_BIND_ADDRESS", "CREMORE_DATABASE_URL"),
}
