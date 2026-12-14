"""
정규식 백엔드

엔진은 믿을 수 없는 내용을 많은 정규식에 돌리므로, 병적인 입력에도 선형 시간을 보장하는 RE2(``google-re2``)를 먼저
쓴다. RE2가 설치되지 않았으면 표준 라이브러리 ``re``로 대신하며, 내장 카탈로그는 두 엔진이 모두 받는 정규식(역참조·
전후방 탐색 없음)만 일부러 써서 동작이 같다.
"""

from __future__ import annotations

import logging
import re as _stdlib_re
from typing import Any, Protocol

logger = logging.getLogger(__name__)

try:
    import re2 as _backend  # type: ignore

    USING_RE2 = True
except Exception as exc:  # 네이티브 확장 초기화는 ImportError 말고도 실패할 수 있다
    logger.debug("<module>: %s handled with a fallback", type(exc).__name__, exc_info=True)
    _backend = _stdlib_re  # type: ignore
    USING_RE2 = False

# RE2 기본 메모리 한도(8MiB)로는 명령이 10만 개를 넘는 프로그램의 DFA를 만들지 못하고, 그때 RE2는 훨씬 느린 NFA로 검색한다
# (CloudFront 서명 쿠키·URL 패턴). 그런 패턴에만 한도를 올린다. 한도는 상한이라 실제로는 쓴 만큼만 잡힌다
_LARGE_PROGRAM = 100_000
_LARGE_PROGRAM_MAX_MEM = 64 << 20


class Match(Protocol):
    """
    컴파일한 정규식의 일치 결과가 가진 것

    group(g): 그룹 g(번호 또는 이름, 기본 0은 전체)의 일치한 내용, 일치하지 않은 그룹이면 None
    start(g) / end(g): 그룹 g의 시작과 끝 오프셋 (bytes 입력이므로 바이트 단위)
    """

    def group(self, g: int | str = 0, /) -> str | None:
        """일치 그룹의 내용을 반환하는 백엔드 계약.

        Args:
            g: 그룹 번호 또는 이름. 0은 전체 일치.

        Returns:
            str | None: 그룹 내용. 일치하지 않은 선택 그룹이면 None.
        """
        ...

    def start(self, g: int | str = 0, /) -> int:
        """일치 그룹의 시작 위치를 반환하는 백엔드 계약.

        Args:
            g: 그룹 번호 또는 이름. 0은 전체 일치.

        Returns:
            int: 입력에서 그룹이 시작하는 오프셋.
        """
        ...

    def end(self, g: int | str = 0, /) -> int:
        """일치 그룹의 끝 위치를 반환하는 백엔드 계약.

        Args:
            g: 그룹 번호 또는 이름. 0은 전체 일치.

        Returns:
            int: 입력에서 그룹 마지막 문자 바로 다음 오프셋.
        """
        ...


class Pattern:
    """
    컴파일한 정규식에서 엔진에 필요한 것만 드러내는 얇은 감싸개

    Args:
        compiled: re2·re로 컴파일한 bytes 패턴
    """

    __slots__ = ("_group_index", "_re")

    def __init__(self, compiled: Any) -> None:
        self._re = compiled
        self._group_index: dict[str, int] = {}
        groupindex = getattr(compiled, "groupindex", {}) or {}
        for name, index in dict(groupindex).items():
            # bytes 패턴이면 google-re2는 그룹 이름을 bytes로, 표준 라이브러리는 str로 알리므로 두 백엔드가
            # ``group_index("secret")``를 같게 풀도록 맞춘다.
            key = name.decode("utf-8") if isinstance(name, (bytes, bytearray)) else str(name)
            self._group_index[key] = int(index)

    def finditer(self, data: bytes, *, resume_group: int | None = None) -> Any:
        """
        일치를 차례로 내줌

        Args:
            data: 대상 바이트
            resume_group: 이 그룹의 끝에서 다음 검색을 이어 감 (없으면 보통의 finditer)

        Returns:
            Iterator: 일치 객체
        """
        if resume_group is None:
            yield from self._re.finditer(data)
            return
        # 탐지 규칙이 뒤 구분자까지 먹을 수 있다. 비밀의 끝에서 이어 가야 다음 후보가 그 구분자를 시작으로 다시 쓸
        # 수 있다.
        position = 0
        while position <= len(data):
            match = self._re.search(data, position)
            if match is None:
                return
            yield match
            position = max(position + 1, match.start() + 1, match.end(resume_group))

    def search(self, data: bytes) -> Any:
        """
        첫 일치

        Args:
            data: 대상 바이트

        Returns:
            일치 객체, 없으면 None
        """
        return self._re.search(data)

    def num_groups(self) -> int:
        """
        하위 그룹 수

        Returns:
            int: 패턴에 든 하위 그룹의 수
        """
        # re2와 re 모두 ``groups``로 하위 그룹 수를 알린다
        return int(getattr(self._re, "groups", 0))

    def group_names(self) -> dict[str, int]:
        """
        이름 있는 그룹 전부

        Returns:
            dict[str, int]: 이름 → 1부터 센 번호
        """
        return dict(self._group_index)

    def group_index(self, name: str) -> int:
        """
        이름 있는 그룹의 1부터 센 번호

        Args:
            name: 그룹 이름

        Returns:
            int: 번호, 없으면 -1
        """
        return self._group_index.get(name, -1)


def compile_bytes(expr: str) -> Pattern:
    """
    ``bytes`` 입력에 맞출 패턴을 컴파일

    bytes 패턴을 주면 두 백엔드 모두 bytes로 동작하므로 엔진의 줄·구간 오프셋이 바이트 단위로 정확하다.

    Args:
        expr: 정규식 (UTF-8로 인코딩한다)

    Returns:
        Pattern: 컴파일한 패턴
    """

    raw = expr.encode("utf-8")
    compiled = _backend.compile(raw)
    if USING_RE2 and compiled.programsize > _LARGE_PROGRAM:
        options = _backend.Options()  # 기본 옵션과 같고 메모리 한도만 다르다
        options.max_mem = _LARGE_PROGRAM_MAX_MEM
        compiled = _backend.compile(raw, options)
    return Pattern(compiled)
