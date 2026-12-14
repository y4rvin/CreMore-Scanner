"""
오탐 억제

알고리즘 검사(Shannon 엔트로피, 반복·연속 문자열, 사전 모양)와, 문서·시험 예제에 나오는 자리표시자·예시 값을 직접 고른
짧은 목록을 함께 쓴다. 목록은 우리가 늘려 가며, 복사한 말뭉치가 아니라 뻔한 값에서 시작했다.
"""

from __future__ import annotations

import itertools
import re
from dataclasses import dataclass

from cremore.engine.detection.value_checker import shannon_entropy

# 엔진에 돌려주는 신호. 신호만으로 결과를 조용히 버리지 않으며, 억제할지 표시만 할지는 정책이 정한다
SIGNAL_LOW_ENTROPY = "low_entropy"
SIGNAL_WORDLIST = "wordlist"
SIGNAL_UNIFORM = "uniform"
SIGNAL_SEQUENTIAL = "sequential"

# SaaS·클라우드 문서·README·시험 예제에서 본 자리표시자·예시 토큰. 소문자로 두고 대소문자 없이 비교한다. 복사하지 않고 직접 썼다.
# 엔진 detection_digest의 일부이므로 고치면 스캔한 루트를 다시 훑는다
PLACEHOLDER_SUBSTRINGS = (
    "example",
    "placeholder",
    "changeme",
    "replace-with",
    "replace-me",
    "your-",
    "yourkey",
    "yoursecret",
    "dummy",
    "sample",
    "test-key",
    "testkey",
    "notreal",
    "fake",
    "redacted",
    "xxxxxxxx",
    "000000000000",
    "111111111111",
    "aaaaaaaaaaaa",
    "abcdefghijkl",
    "deadbeef",
    "1234567890",
    "lorem",
    "ipsum",
)

# 표준 UUID: ID로는 흔하지만 그것만으로 실제 비밀인 일은 드물다
_UUID = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)


def _is_uniform(value: str) -> bool:
    """값이 한 문자 반복이거나 아주 적은 종류의 문자로만 이뤄졌으면 True (서로 다른 문자 수 ≤ 길이/12)"""

    return len(set(value)) <= max(1, len(value) // 12)


def _is_sequential(value: str) -> bool:
    """코드 포인트가 1씩 오르거나 내리는 구간이 8자 이상이면 True"""

    if len(value) < 8:
        return False
    runs = 1
    best = 1
    step = 0
    for a, b in itertools.pairwise(value):
        delta = ord(b) - ord(a)
        if delta in (1, -1) and (step == 0 or delta == step):
            runs += 1
            step = delta
            best = max(best, runs)
        else:
            runs = 1
            step = 0
    return best >= 8


@dataclass(frozen=True)
class FPPolicy:
    """
    오탐 처리 설정

    ``entropy``는 비밀이 가져야 할 문자당 최소 비트 수다. ``retain``이면 신호가 붙은 결과를 버리지 않고 신호를 표시해
    남긴다. 경계에 있는 일치를 조용히 잃지 않고 분석가가 검토하게 하기 위해서다.
    """

    entropy: float = 3.0
    retain: bool = True

    def signal(self, value: str) -> str:
        """
        ``value``의 가장 강한 오탐 신호

        아래 순서로 보고 먼저 걸리는 신호 하나만 돌려준다.
        1. 자리표시자 목록·UUID (wordlist)
        2. 한 문자 반복이거나 아주 적은 종류의 문자 (uniform)
        3. 코드 포인트가 연속하는 문자 (sequential)
        4. 문자당 엔트로피가 기준보다 낮음 (low_entropy)

        Args:
            value: 탐지한 비밀 값 (메모리 안에서만 본다)

        Returns:
            str: wordlist·uniform·sequential·low_entropy 중 하나, 신호가 없으면 ""

        Examples:
            "your-api-key-here" -> "wordlist"
        """

        # 1. 자리표시자 목록·UUID
        lowered = value.lower()
        for needle in PLACEHOLDER_SUBSTRINGS:
            if needle in lowered:
                return SIGNAL_WORDLIST
        if _UUID.match(value):
            return SIGNAL_WORDLIST
        # 2. 한 문자 반복
        if _is_uniform(value):
            return SIGNAL_UNIFORM
        # 3. 연속 문자
        if _is_sequential(value):
            return SIGNAL_SEQUENTIAL
        # 4. 낮은 엔트로피
        if self.entropy > 0 and shannon_entropy(value) < self.entropy:
            return SIGNAL_LOW_ENTROPY
        return ""
