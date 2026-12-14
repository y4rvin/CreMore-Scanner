"""사람이 나중에 읽는 기록에 들어가는 일반 텍스트 검사: 숨기거나 깨뜨리거나 순서를 바꾸는 글자를 막는다"""

from __future__ import annotations

import unicodedata

_UNSAFE_CATEGORIES = ("Cc", "Cf", "Zl", "Zp", "Cs")
# 아무것도 그리지 않는 글자(한글 채움 문자, 빈 점자 패턴): 이것으로 된 이름은 빈 이름처럼 읽힌다
_BLANK_LETTERS = frozenset(map(chr, (0x115F, 0x1160, 0x3164, 0xFFA0, 0x2800)))


def unsafe_text(value: str, *, newlines: bool = False) -> bool:
    """
    저장하는 이름·메모가 받지 않는 글자가 있는지

    제어 문자(C0·C1), 서식·양방향 문자, 줄·문단 구분자, 짝 없는 서로게이트, 아무것도 그리지 않는 글자를 본다.

    Args:
        value: 검사할 텍스트
        newlines: True면 여러 줄 메모를 위해 줄바꿈은 허용한다

    Returns:
        bool: 그런 글자가 있으면 True

    Examples:
        "팀 메모" -> False
        "a\\u202eb" -> True
    """
    return any((unicodedata.category(char) in _UNSAFE_CATEGORIES and not (newlines and char == "\n"))
               or char in _BLANK_LETTERS for char in value)
