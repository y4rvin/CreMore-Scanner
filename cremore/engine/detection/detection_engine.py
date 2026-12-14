"""
기본 탐지 엔진

콘텐츠 한 단위마다 다음을 한다.

1. 디코딩한 보기를 만든다 (base64·UTF-16·이스케이프·HTML 엔티티·Docker auth, kubeconfig 개인키, AppSync 이벤트 헤더)
2. 원본과 모든 보기를 키워드로 후보 탐지기에 나눠, 비용이 입력 크기가 아니라 키워드 밀도에 비례하게 한다
3. 후보마다 비밀 표현식을 맞춘 뒤 제한된 창 안에서 required·negative 표현식을 확인한다
    3-1. AWS 키 쌍은 ASIA 쌍을 STS 세션 토큰과 묶고, ID와 비밀이 서로 하나씩만 묶인 쌍만 남긴다
4. 일치한 줄을 가리고, 재료의 지문을 내고, 오탐 억제를 적용한다 (검증을 켰으면 SaaS·클라우드에 확인한다)
5. (탐지기, 지문)으로 결과의 중복을 없앤다

원문 콘텐츠는 이 경계를 넘지 않고 :class:`SanitizedDetection`만 나간다.
"""

from __future__ import annotations

import functools
import hashlib
import json
import logging
import re
import time
from bisect import bisect_left, bisect_right
from dataclasses import asdict, dataclass, field, replace

from cremore.config import VERIFICATION_RECHECK_MAX_KEYS, VERIFICATION_RECHECK_SECONDS
from cremore.engine.detection import config_literal_engine as config_literals
from cremore.engine.detection import decoder_engine as _decoders
from cremore.engine.detection import false_positive_checker as _falsepositives
from cremore.engine.detection import fingerprint_engine as _fp
from cremore.engine.detection import gitleaks_rule_engine as catalog_rules
from cremore.engine.detection import idpw_candidate_engine as idpw_candidates
from cremore.engine.detection import keystore_container_engine as keystore_container
from cremore.engine.detection import kubeconfig_view_engine as kubeconfig
from cremore.engine.detection import literal_context_engine as literal_context
from cremore.engine.detection import public_client_key_engine as public_client_key
from cremore.engine.detection import python_literal_engine as python_literals
from cremore.engine.detection import verifier_engine as _verify
from cremore.engine.detection.coordinate_engine import display as display_coordinate
from cremore.engine.detection.detection_model import (
    Definition,
    DetectorInput,
    PatternRole,
    ResourceRef,
    SanitizedDetection,
)
from cremore.engine.detection.false_positive_checker import FPPolicy
from cremore.engine.detection.korean_platform_rule_engine import (
    IDENTIFIER_RULES as KOREAN_IDENTIFIERS,
)
from cremore.engine.detection.pair_context_engine import WIDE_LIMIT, value_label
from cremore.engine.detection.pair_context_engine import WINDOW as PAIR_WINDOW
from cremore.engine.detection.provider_detector_engine import (
    EXTRA_VIEWS,
    ISSUER_FACTS,
    ISSUER_MERGES,
    SHADOWS,
    VERIFY_CONTEXTS,
    aws_sts_session,
    github_passive,
)
from cremore.engine.detection.provider_verifier_engine import load_default_verifiers
from cremore.engine.detection.rule_catalog_engine import SURROGATE_ID, builtin_definitions
from cremore.engine.detection.rule_filter_engine import (
    annotate_evidence,
    compile_filter,
    is_secret_reference,
    secret_references,
)
from cremore.engine.detection.safe_text_checker import (
    safe_evidence_text,
    safe_fact_value,
)
from cremore.engine.detection.verifier_engine import VerificationState, VerifierConfig
from cremore.utils.logger import STACK_ONLY
from cremore.utils.regex import USING_RE2, Pattern, compile_bytes

logger = logging.getLogger(__name__)

# 내용이 압축·인코딩된 형식의 시작 바이트. 원본 바이트에 텍스트 패턴을 돌려도 자격증명을 제대로 찾지 못하고 잡음만
# 맞춘다. 압축 파일·PDF는 지원하지 않는 형식으로 건너뛰어 스캔 제외로 보고하며, 그 인코딩 뒤의 내용은 검사하지 않는다.
# 두 목록 모두 detection_digest에 들어간다: 어떤 형식을 더 스캔하지 않게 되면 스캔 캐시가 그 객체의 예전 탐지를
# 되살리면 안 된다
UNSUPPORTED_MAGIC = (
    b"PK\x03\x04", b"PK\x05\x06",     # zip (Office 문서 포함)
    b"\x1f\x8b",                      # gzip
    b"BZh",                           # bzip2
    b"\xfd7zXZ\x00",                  # xz
    b"7z\xbc\xaf\x27\x1c",            # 7-zip
    b"Rar!",                          # rar
    b"%PDF-",                         # pdf
)
# 래스터 이미지도 지금의 텍스트 스캔 대상이 아니다(압축한 픽셀 데이터). 압축 파일·PDF와 따로 센다
IMAGE_MAGIC = (
    b"\x89PNG\r\n\x1a\n",             # png
    b"\xff\xd8\xff",                  # jpeg
    b"GIF87a", b"GIF89a",             # gif
)

_DEFAULT_SPAN = 512
_MULTIPART_SPAN = 1024
# 문맥 검증 함수에 넘기는, 같은 줄에서 비밀 앞에 있는 텍스트의 길이
_CONTEXT_BYTES = 256
# 검증 함수 본문은 detection_digest에 이름으로만 들어가므로, 검증 함수의 의미가 바뀌면 이 값을 올린다
# (3: 일반 대입 문맥 규칙)
ENGINE_EPOCH = 45  # 45: 흔한 YAML(43)·흔한 파일 형식(44)을 합침. 44(흔한 파일 형식): 구조를 다 읽지 못한 설정 파일의 정규식 대입 후보, 머리글자 이름표, MSBuild·NuGet XML, 이스케이프된 JSON 안 JSON 보기·이름·값 객체, SQL·명령 줄·redis·Gradle 비밀번호, TS 타입 붙은 대입, Cargo 토큰, Java 키 저장소 경로, 저장소 문서의 한글 이름표, 16 MiB 넘는 텍스트를 조각으로 끝까지, NDJSON·이어 붙인 JSON. 43: YAML 여러 문서·태그·한 줄 흐름·같은 들여쓰기 목록을 구조로 읽음, CloudFormation 매개변수 기본값·한글 비밀번호 이름표·환경 목록 *_TOKEN·*_KEY 이름, 자리표시 후보는 예산 밖(객체마다 10만 개), YAML STS 세 요소 묶기, Secret data base64 글자 결과를 푼 값에 흡수. 42: 같은 SaaS·클라우드의 내장 규칙이 같은 자리에서 더 길게 잡은 값의 앞 조각(gitleaks GitLab 개인 액세스 토큰 20자 등)을 뺌. 41:Python 문자열 글 속 대입·줄 끝 주석을 찾고 코드 낱말·f-string 보간을 뺌, YAML 값 글 속 대입·Secret data base64·숫자 비밀번호·*_ssh/become_pass·api_token, 시크릿 이름표 문구를 뺌, Rust 코드 참조·kubectl --from-file 경로를 뺌, URI 괄호 자리 표시, TOML 따옴표 셋 값 자리. 40: 일반 키 후보가 URL 쿼리의 & 앞에서 끝남, Google OAuth 접근 토큰(ya29.)·Laravel APP_KEY 규칙, Authorization 헤더의 이스케이프·JSON 목록·해시·CGI 이름 모양과 Bearer 값 끝의 점, URL 쿼리의 목록 넘김 토큰 이름 거르기. 39: 국내 플랫폼 식별자·공개키 분류와 문맥 값 검증. 38: 같은 *key 이름에 UUID 다섯 개 넘게 붙은 레코드 표를 일반 키 후보에서 뺌, 연결 주소 쿼리의 password=, URL 쿼리 값의 퍼센트 인코딩 패딩, HTML 개체 보기의 일반 키 후보에도 원본 판정, 멱등키 이름, 문자열 안의 이름 뒤 코드 값, HTML 개체 보기의 비밀번호·시크릿 후보도 원본 판정, XAML 지시어·태그 확장, .proto 번호, C/C++의 맨 이름 참조. 37: 셸·compose 기본값 안의 연결 주소, 따옴표로 시작하는 "Basic <base64>". 36: PuTTY 개인 키·Rails 마스터 키 규칙, PHP define() 비밀번호·시크릿. 35: 스크립트(JS·TS·Vue·Svelte·PHP)의 문자열 밖 이름·언어 예약어·설정 키 경로·해시 칸·셸 :? 문구·글자만인 STS 토큰을 뺌. 34: 번역 폴더 문구·코드의 맨 이름 참조·환경 변수 이름 문자열·JSON 포인터·잠금 파일을 비밀번호·시크릿 후보에서 뺌. 33: 형식 없는 후보의 자리 표시 값 표시(dummy_value). 32: 잠금 파일·gettext 목록·범위 연산자·상수 이름·urn 참조를 뺌, wrong/incorrect를 다시 받음, sourcegraph 40자리 문맥. 31: 문구 파일의 낱말 값을 비밀번호·시크릿 후보에서 뺌($PWD 포함). 30: 연결 URI·대입 모양·값 없는 표기. 29: 같은 객체의 AWS 키와 값이 같은 '키 ID만'·일반 비밀 결과를 접음. 28: 개인 키 가린 값을 PEM 본문으로. 27: 같은 자리 서비스 규칙이 일반 결과를 밀어냄·공개용 키 표시. 26: PEM 몸통 확인

_AWS_PAIR = "aws-access-key-pair-v1"
_GENERIC_API_KEY = "gitleaks-generic-api-key-v1"
_RAW_JUDGED = frozenset({_GENERIC_API_KEY, literal_context.PASSWORD, literal_context.SECRET})
_AWS_PARTS = {"aws-access-key-id-v1": "IDENTIFIER_ONLY", "aws-secret-access-key-v1": "SECRET_ONLY",
              "aws-session-token-v1": "SESSION_TOKEN_ONLY"}
# 기록 단계 판정(최대 수명)이 값 앞 이름표를 조건으로 보는 규칙(이름표만 남긴다 — 값이 아니다)
_LABELED_RULES = frozenset({"aws-session-token-v1", "gitleaks-coinbase-access-token-v1"})
_ASIA_KEY = re.compile(rb"(?<![A-Z0-9])ASIA[A-Z0-9]{16}(?![A-Z0-9])")
_DEPLOY_USER = re.compile(rb"(?<![A-Za-z0-9.-])gitlab\+deploy-token-([1-9][0-9]{0,11})(?![A-Za-z0-9.-])")
# 비밀이 아닌 식별자만 잡는 규칙: 결과 개수 상한에 닿으면 비밀 값 결과에 자리를 내준다
IDENTIFIER_ONLY_RULES = (frozenset(rule for rule, kind in _AWS_PARTS.items() if kind == "IDENTIFIER_ONLY")
                         | catalog_rules.IDENTIFIER_RULES | KOREAN_IDENTIFIERS)
_AWS_TOKEN_CHARS = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789/+=_-")
# AWS secret access key는 base64 40자이고 자기 이름표가 없어서, 파일이 붙인 어떤 이름 아래에도 같은 바이트로 나타난다
_AWS_SECRET_CHARS = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789/+=")

# float 합이 보정 합(Neumaier)인지(CPython 3.12부터). 엔트로피를 기준값과 견주는 끝자리를 네이티브 쪽이 같게 더한다
_COMPENSATED_SUM = sum([1e100, 1.0, -1e100]) == 1.0

# 오탐 정책이 일치에 신호를 붙이면 신뢰도를 한 단계 내린다
_LOWER_CONFIDENCE = {"high": "medium", "medium": "low", "low": "low"}

# 형식 없는 ID·비밀번호 후보 룰의 유형은 가린 힌트를 앞뒤 글자 없이 전부 가린다(비밀번호 일부도 흘리지 않는다). 기존
# 유형(DATABASE_PASSWORD 등)은 그대로 둬 기본 출력이 바뀌지 않는다
_FULLY_MASKED_TYPES = frozenset({"GENERIC_PASSWORD", "DOCUMENT_PASSWORD", "DB_CONNECTION_STRING"})


#: 이보다 큰 콘텐츠(추출한 텍스트)는 겹치는 조각으로 나눠 끝까지 본다(DetectionEngine._scan_chunks)
CHUNK_BYTES = 16 * 1024 * 1024
#: 조각씩 받아 검사할 때 한 객체에서 보는 최대 바이트(넘는 부분은 INPUT_LIMIT — 크기 초과)
STREAM_LIMIT_BYTES = 1024 * 1024 * 1024


class _KeywordRouter:
    """
    소문자로 바꾼 보기에 어떤 카탈로그 키워드가 있는지 대안(alternation) 검색 한 번으로 찾음

    키워드마다 ``in``으로 확인하면 키워드 수만큼(약 천 번) 보기를 훑는다. 여기서는 긴 키워드부터 늘어놓은 대안 하나를
    일치 시작 위치의 한 바이트 뒤에서 다시 찾으므로, 키워드가 시작하는 모든 위치가 거기서 시작하는 가장 긴 키워드로
    보고된다. 같은 위치에서 시작하는 다른 키워드는 그 접두사이고 그 안에 든 키워드는 부분 문자열이라 둘 다
    ``contained``로 찾는다. 그래서 결과 집합은 어떤 입력에서도 키워드별 ``in`` 검사와 같고, 탐지기 순서와 detection
    digest는 이것에 좌우되지 않는다.
    """

    # 일치마다 Python 호출 비용이 든다. DENSE_BYTES마다 일치가 하나보다 촘촘한 구간에서는 키워드별 ``in`` 검사보다
    # 느려지므로(측정한 손익분기점) 그런 보기는 그 단순 검사로 마친다. 답은 똑같다.
    # 키워드 413개에서 손익분기는 일치 하나에 약 30바이트였다(압축한 JSON은 약 15바이트). 그보다 조금 촘촘할 때부터 바꾼다
    DENSE_MATCHES = 4096
    DENSE_BYTES = 24

    def __init__(self, keywords):
        ordered = sorted(set(keywords), key=lambda value: (-len(value), value))
        # 빈 키워드는 모든 보기에 있다. 대안 검색은 빈 문자열과 일치하면 안 된다
        self.always = frozenset(keyword for keyword in ordered if not keyword)
        self._ordered = tuple(keyword for keyword in ordered if keyword)
        self._members = frozenset(self._ordered)
        # 키워드를 처음 찾았을 때 채운다: 운영자 규칙이 긴 키워드를 많이 더할 수 있고 대부분은 한 번도 나오지 않는다
        self._contained: dict[bytes, frozenset[bytes]] = {}
        # Latin-1이면 NUL과 0x7f 초과 바이트를 포함해 패턴의 모든 바이트가 리터럴 문자 하나가 된다
        self._pattern = None
        if self._ordered and USING_RE2:
            import re as _re

            import re2

            options = re2.Options()
            options.encoding = re2.Options.Encoding.LATIN1
            options.max_mem = 64 << 20
            self._pattern = re2.compile(b"|".join(_re.escape(keyword) for keyword in self._ordered), options)

    def contained(self, keyword: bytes) -> frozenset[bytes]:
        """``keyword`` 안에 통째로 든 키워드 (자기 접두사 포함)

        Args:
            keyword: 더 작은 등록 키워드가 들어 있는지 확인할 바이트열.

        Returns:
            frozenset[bytes]: keyword보다 짧고 그 안에 포함된 등록 키워드 집합.
        """
        parts = self._contained.get(keyword)
        if parts is None:
            parts = self._contained[keyword] = frozenset(
                part for size in range(1, len(keyword)) for start in range(len(keyword) - size + 1)
                if (part := keyword[start:start + size]) in self._members)
        return parts

    def present(self, lowered: bytes) -> set[bytes]:
        """소문자로 바꾼 보기에 든 키워드 집합 (키워드별 ``in`` 검사와 같은 결과)

        Args:
            lowered: 소문자로 정규화한 탐지 보기 바이트열.

        Returns:
            set[bytes]: 보기에 존재하는 등록 키워드 집합. 빈 키워드도 항상 포함한다.
        """
        if self._pattern is None:  # 표준 라이브러리는 대안마다 역추적하므로 거기서는 단순 검사가 더 빠르다
            return {keyword for keyword in self._ordered if keyword in lowered} | set(self.always)
        found: set[bytes] = set(self.always)
        search = self._pattern.search
        position = stretch = matches = 0
        while (match := search(lowered, position)) is not None:
            found.add(match.group())
            position = match.start() + 1
            matches += 1
            if matches % self.DENSE_MATCHES == 0:
                if position - stretch < self.DENSE_MATCHES * self.DENSE_BYTES:
                    found.update(keyword for keyword in self._ordered if keyword not in found and keyword in lowered)
                    break
                stretch = position
        for keyword in list(found):
            if keyword:
                found |= self.contained(keyword)
        return found


@functools.cache
def _native_scan():
    """네이티브 검사 모듈(cremore_scan). 불러오지 못하면 None이고 프로세스에서 한 번만 기록한다"""
    try:
        import cremore_scan
    except ImportError:
        logger.warning("DETECTION_SCAN_ENGINE_FALLBACK")
        return None
    if not hasattr(cremore_scan, "mapped_text_views"):
        logger.warning("DETECTION_SCAN_ENGINE_FALLBACK")
        return None
    return cremore_scan


class _RustKeywordRouter:
    """키워드 거르기를 네이티브 모듈로 한다. ``present``는 :class:`_KeywordRouter`와 같은 집합을 돌려준다"""

    def __init__(self, native, keywords):
        unique = set(keywords)
        self.always = frozenset(keyword for keyword in unique if not keyword)
        self._ordered = tuple(sorted(keyword for keyword in unique if keyword))
        self._set = native.KeywordSet(list(self._ordered))

    def present(self, lowered: bytes) -> set[bytes]:
        """소문자로 바꾼 보기에 든 키워드 집합 (키워드별 ``in`` 검사와 같은 결과, 빈 키워드 포함)

        Args:
            lowered: 소문자로 정규화한 탐지 보기 바이트열.

        Returns:
            set[bytes]: 보기에 존재하는 등록 키워드 집합.
        """
        return {self._ordered[index] for index in self._set.present(lowered)} | self.always


def _keyword_router(keywords, native):
    """키워드 거르기: 네이티브 모듈이 있으면 그것으로, 없으면 Python 구현으로"""
    if native is not None:
        return _RustKeywordRouter(native, keywords)
    return _KeywordRouter(keywords)


class _NativeMatch:
    """네이티브 정규식 일치 하나. 엔진이 쓰는 RE2 일치 객체의 start·end·group만 같은 뜻으로 낸다"""

    __slots__ = ("_spans", "_view")

    def __init__(self, view: bytes, spans) -> None:
        self._view = view
        self._spans = spans  # 그룹마다 (시작, 끝)을 이어 놓은 것, 일치하지 않은 그룹은 -1

    def start(self, group: int = 0) -> int:
        """그룹 시작 위치(일치하지 않은 그룹이면 -1)"""
        return self._spans[2 * group]

    def end(self, group: int = 0) -> int:
        """그룹 끝 위치(일치하지 않은 그룹이면 -1)"""
        return self._spans[2 * group + 1]

    def span(self, group: int = 0) -> tuple[int, int]:
        """Expose the same byte-range interface as the Python regex engine."""
        return self.start(group), self.end(group)

    def group(self, group: int = 0) -> bytes | None:
        """그룹 바이트(일치하지 않은 그룹이면 None)"""
        start = self._spans[2 * group]
        return None if start < 0 else self._view[start:self._spans[2 * group + 1]]


# 프로세스에서 이미 기록한 (규칙, 이유): 규칙이 바뀔 때마다 엔진을 다시 만들어도 같은 줄을 되풀이하지 않는다
_FALLBACK_LOGGED: set[tuple[str, str]] = set()


class _NativeRules:
    """규칙 정규식(주 표현식 일치·필요·제외 표현식·후보 예산)을 네이티브 모듈로 돌린다.

    규칙마다 RE2와 같은 뜻으로 옮길 수 있는지 네이티브 모듈이 판정하고, 옮기지 못한 규칙은 그 규칙만 RE2로 돈다
    (``spec.native_index``가 -1, 이유는 ``DETECTION_RULE_REGEX_FALLBACK`` 로그). 결과는 RE2 경로와 같다.
    네이티브 모듈은 규칙을 처음 쓸 때 컴파일하므로, 컴파일해야 아는 이유(크기 상한)는 그때 나오고 그 규칙은 그 보기부터
    RE2로 돈다(예산은 아직 쓰지 않았다).
    """

    # 예산이 없는 호출(견주기 시험의 정규식 단계)에 주는 상한
    _UNLIMITED = 1 << 62

    def __init__(self, native, specs: list[_CompiledSpec]) -> None:
        def pattern(compiled: _CompiledPattern) -> tuple:
            return compiled.expr, compiled.pattern.num_groups(), compiled.pattern.group_names()

        self._scanner = native.RuleScanner([
            ([(*pattern(p), p.secret_group) for p in spec.primary], [pattern(p) for p in spec.required],
             [pattern(p) for p in spec.negative], spec.span)
            for spec in specs])
        for index, spec in enumerate(specs):
            spec.native_index = index
        self._demote(specs)

    def _demote(self, specs: list[_CompiledSpec]) -> bool:
        """네이티브 모듈이 넘긴 규칙을 RE2 경로로 돌림(이유는 규칙마다 한 번 기록). 넘긴 규칙이 있었는지"""
        demoted = False
        for spec in specs:
            reason = self._scanner.fallback(spec.native_index) if spec.native_index >= 0 else None
            if not reason:
                continue
            spec.native_index, demoted = -1, True
            if (spec.catalog.id, reason) not in _FALLBACK_LOGGED:
                _FALLBACK_LOGGED.add((spec.catalog.id, reason))
                logger.info("DETECTION_RULE_REGEX_FALLBACK rule=%s reason=%s", spec.catalog.id, reason)
        return demoted

    def matches(self, specs: list[_CompiledSpec], view: bytes, budget: _CandidateBudget | None):
        """규칙들의 주 표현식 일치(규칙마다 [(주 표현식, 일치)])와 예산이 바닥났는지. 보기를 RE2로 돌려야 하면 None"""
        if budget is None:
            limits = (self._UNLIMITED, self._UNLIMITED, self._UNLIMITED, 0)
        else:
            limits = (budget.count, budget.size, budget.max_match, budget.templates)
        indexes = [spec.native_index for spec in specs]
        if min(indexes) < 0:  # 다른 스레드가 방금 RE2 경로로 돌린 규칙이 끼었다
            return None
        try:
            found = self._scanner.matches(indexes, view, *limits)
        except ValueError:  # 처음 쓴 규칙이 컴파일되지 않았다: 그 규칙은 이제 RE2로, 이 보기는 통째로 RE2로
            if not self._demote(specs):
                raise
            return None
        if found is None:
            return None
        rules, count, size, templates, exhausted = found
        if budget is not None:
            budget.count, budget.size, budget.templates = count, size, templates
        return ([[(spec.primary[number], _NativeMatch(view, spans)) for number, spans in rows]
                 for spec, rows in zip(specs, rules)], exhausted)

    def accept(self, spec: _CompiledSpec, view: bytes, secret: bytes, start: int, end: int) -> bool | None:
        """제외·필요 표현식 판정. RE2가 판정해야 하면 None"""
        return self._scanner.accept(spec.native_index, view, secret, start, end)


_AWS_RESULTS = ("AWS_ACCESS_KEY", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY")


def _fold_aws(results: list, key: bytes | None) -> list:
    """
    같은 객체의 AWS 결과(키 쌍·키 ID·비밀 키)와 값이 같은 다른 결과를 그 AWS 결과로 접음

    키 ID 값이 같은 '키 ID만' 결과(가져온 규칙)와, 비밀 값 바이트가 같은 결과(일반 비밀 후보 등 — AWS 비밀 구성요소
    지문이 같다)를 뺀다. 같은 키가 목록에 여러 자격증명으로 세어지지 않게 한다. 노출 위치는 객체
    단위라 그 객체는 AWS 결과의 위치로 남고, 놓치는 키는 없다(값이 모두 같을 때만 뺀다)

    Args:
        results: 한 객체의 탐지 결과
        key: 지문 키

    Returns:
        list: 접은 결과
    """
    ids = {_fp.fingerprint(d.identifier.encode(), key=key) for d in results
           if d.credential_type in _AWS_RESULTS[:2] and d.identifier}
    secrets = {d.extra_safe_data.get("aws_secret_component_fingerprint") for d in results
               if d.credential_type in ("AWS_ACCESS_KEY", "AWS_SECRET_ACCESS_KEY")} - {None}
    if not ids and not secrets:
        return results
    return [d for d in results if d.credential_type in _AWS_RESULTS or not (
        (d.extra_safe_data.get("evidence_kind") == "identifier_only" and d.fingerprint in ids)
        or d.extra_safe_data.get("aws_secret_component_fingerprint") in secrets)]


class DetectionResults(list):
    """list 호환 결과와 끝까지 스캔했는지 여부 (complete: 탐지·후보 한도에 닿으면 False)"""

    def __init__(self, values=(), *, complete=True, reasons=(), references=()):
        super().__init__(values)
        self.complete = complete
        self.reasons = tuple(sorted(set(reasons)))
        self.references = tuple(references)


#: 객체 하나에서 후보 예산을 쓰지 않는 자리표시 후보 수(그 뒤의 자리표시는 예산을 쓴다)
TEMPLATE_CANDIDATES = 100_000
_TEMPLATE_NAME = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.")


def template_reference(value: bytes) -> bool:
    """값 전체가 이름 하나를 가리키는 자리표시인지: ``${NAME}``·``$(NAME)``·``{{ .Values.x }}``·``${{ secrets.X }}``
    (기본값·파이프가 든 꼴은 아니다). 같은 판정을 Rust ``rules::template_reference``가 한다"""
    for head, tail in ((b"${{", b"}}"), (b"{{", b"}}"), (b"${", b"}"), (b"$(", b")")):
        if value.startswith(head) and value.endswith(tail) and len(value) > len(head) + len(tail):
            inner = value[len(head):len(value) - len(tail)].strip(b" \t")
            return bool(inner) and all(byte in _TEMPLATE_NAME for byte in inner)
    return False


class _CandidateLimitError(Exception):
    """후보 처리 예산이 바닥남 (그 객체는 미완료로 남는다)"""


@dataclass
class _CandidateBudget:
    """객체 하나의 후보 예산 (개수·총 바이트·일치 하나의 최대 바이트, 자리표시 후보 몫)"""

    count: int
    size: int
    max_match: int
    decoded_views: int = 256
    decoded_bytes: int = 32 * 1024 * 1024
    decode_seconds: float = 2.0
    templates: int | None = None  # None이면 만들 때 TEMPLATE_CANDIDATES

    def __post_init__(self):
        if self.templates is None:
            self.templates = TEMPLATE_CANDIDATES

    def consume(self, match, secret: bytes = b"") -> None:
        """정규식 일치 범위 하나가 사용할 후보 개수와 바이트를 예약한다. 비밀 값 전체가 자리표시면 자리표시 몫을 먼저 쓴다.

        Args:
            match: start와 end로 후보 범위를 제공하는 정규식 일치 객체.
            secret: 그 일치의 비밀 그룹 값.

        Returns:
            None: 예산을 차감한다. 범위가 남은 한도를 넘으면 _CandidateLimitError.
        """
        if self.templates > 0 and template_reference(secret):
            self.templates -= 1
            return
        self.reserve(match.end() - match.start())

    def reserve(self, size: int) -> None:
        """size 바이트 후보 하나를 예산에서 뺌 (넘치면 _CandidateLimitError)

        Args:
            size: 후보 하나가 사용할 바이트 수.
        """
        if self.count <= 0 or size > self.size or size > self.max_match:
            raise _CandidateLimitError
        self.count -= 1
        self.size -= size


@dataclass(frozen=True)
class _CompiledPattern:
    """컴파일한 표현식과 역할·그룹 번호"""

    pattern: Pattern
    role: PatternRole
    secret_group: int  # 0 = 일치 전체, 1 이상 = 이름·위치 그룹
    identifier_group: int  # 없으면 -1
    fingerprint_groups: tuple[int, ...]
    expr: str = ""  # 원래 표현식(네이티브 정규식으로 옮길 때)


@dataclass
class _CompiledSpec:
    """컴파일한 탐지기 (역할별 표현식 목록)"""

    catalog: object  # CatalogEntry
    keywords: tuple[bytes, ...]
    span: int
    detector_name: str
    confidence: str = "high"
    validate: object | None = None  # Callable[[bytes], bool] | None
    context_validate: object | None = None  # Callable[[bytes, bytes], bool] | None
    sources: frozenset[str] = frozenset()  # 비어 있으면 모든 source_type
    normalize: object | None = None  # Callable[[bytes], bytes] | None (지문·검증 전 비밀 정규화)
    issuer_facts: tuple = ()  # 등록된 SaaS·클라우드 발급자 비교 함수 (종류의 것 먼저, 규칙 ID의 것 다음)
    primary: list[_CompiledPattern] = field(default_factory=list)
    required: list[_CompiledPattern] = field(default_factory=list)
    negative: list[_CompiledPattern] = field(default_factory=list)
    native_index: int = -1  # 네이티브 정규식 규칙 번호, -1이면 RE2로 돈다
    match_filter: object | None = None


@dataclass(frozen=True)
class EngineConfig:
    """탐지 엔진 설정 (오탐 정책·지문 키·한도·검증, 한도는 모두 양수여야 한다)"""

    fp_policy: FPPolicy = field(default_factory=FPPolicy)
    fingerprint_key: bytes | None = None
    max_detections: int = 1000
    max_candidates: int = 10000
    max_candidate_bytes: int = 1024 * 1024
    max_match_bytes: int = 64 * 1024
    max_context_bytes: int = 1024
    #: 검증은 기본으로 꺼져 있다. 켜면 후보를 SaaS·클라우드에 보낸다
    verify: VerifierConfig = field(default_factory=VerifierConfig)
    #: 검증기에 주입하는 선택적 HTTP 클라이언트(httpx.Client), 시험용
    http_client: object | None = None
    #: 후보 찾기 엔진(설정 DETECTION_SCAN_ENGINE). 결과가 같으므로 detection_digest에 들어가지 않는다
    scan_engine: str = "python"
    max_decoded_views: int = 256
    max_decoded_bytes: int = 32 * 1024 * 1024
    max_decode_seconds: float = 2.0
    # An immutable, installation-scoped snapshot. Never learn across scan calls.
    known_password_fingerprints: frozenset[str] = field(default_factory=frozenset, repr=False)

    def __post_init__(self):
        if any(value <= 0 for value in (self.max_detections, self.max_candidates,
                                       self.max_candidate_bytes, self.max_match_bytes, self.max_context_bytes,
                                       self.max_decoded_views, self.max_decoded_bytes, self.max_decode_seconds)):
            raise ValueError("DETECTION_LIMITS_MUST_BE_POSITIVE")
        if self.scan_engine not in ("python", "rust"):
            raise ValueError("DETECTION_SCAN_ENGINE_INVALID")
        known = frozenset(self.known_password_fingerprints)
        if len(known) > python_literals.MAX_KNOWN_PASSWORDS or any(
                not isinstance(value, str) or len(value) != 64
                or any(char not in '0123456789abcdef' for char in value) for value in known):
            raise ValueError("INVALID_KNOWN_PASSWORD_FINGERPRINTS")
        if known and (not self.fingerprint_key or len(self.fingerprint_key) < 32):
            raise ValueError("KNOWN_PASSWORD_MATCHING_REQUIRES_HMAC_KEY")
        object.__setattr__(self, 'known_password_fingerprints', known)


class _DeferredPattern:
    """네이티브 모듈이 읽은 그룹 모양만 들고 있다가 RE2 경로가 처음 쓸 때 컴파일하는 RE2 표현식.

    rust 엔진에서 규칙 정규식은 네이티브 모듈이 돌고, RE2는 그 모듈이 판정을 넘긴 보기·비밀에서만 돈다. RE2를 엔진마다
    미리 컴파일하면(작업자는 실행 프로세스마다 엔진을 만든다) 쓰지 않는 RE2가 프로세스마다 남는다.
    """

    __slots__ = ("_compiled", "_expr", "_groups", "_names")

    def __init__(self, expr: str, groups: int, names: dict[str, int]) -> None:
        self._expr = expr
        self._groups = groups
        self._names = dict(names)
        self._compiled: Pattern | None = None

    def _pattern(self) -> Pattern:
        # 스레드 둘이 함께 처음 쓰면 둘 다 컴파일하고 하나가 남는다(같은 표현식이라 결과가 같다)
        compiled = self._compiled
        if compiled is None:
            compiled = compile_bytes(self._expr)
            # 그룹 번호는 이 모양으로 정했다: RE2가 다르게 세면 RE2 경로의 결과가 달라진다
            if compiled.num_groups() != self._groups or compiled.group_names() != self._names:
                raise ValueError("RE2 and the native parser disagree on capture groups")
            self._compiled = compiled
        return compiled

    @property
    def _re(self):
        return self._pattern()._re

    def finditer(self, data: bytes, *, resume_group: int | None = None):
        """:meth:`Pattern.finditer`와 같다"""
        return self._pattern().finditer(data, resume_group=resume_group)

    def search(self, data: bytes):
        """:meth:`Pattern.search`와 같다"""
        return self._pattern().search(data)

    def num_groups(self) -> int:
        """하위 그룹 수(컴파일하지 않는다)"""
        return self._groups

    def group_names(self) -> dict[str, int]:
        """이름 있는 그룹 전부(컴파일하지 않는다)"""
        return dict(self._names)

    def group_index(self, name: str) -> int:
        """이름 있는 그룹의 번호, 없으면 -1(컴파일하지 않는다)"""
        return self._names.get(name, -1)


def _compile_pattern(det_id: str, p, shape_of=None) -> _CompiledPattern:
    """PatternDef를 컴파일하고 비밀·식별자·지문 그룹 번호를 정함 (없는 그룹 이름이면 ValueError).

    shape_of(네이티브 모듈의 그룹 모양 읽기)가 모양을 주면 RE2는 컴파일하지 않는다(:class:`_DeferredPattern`)"""
    shape = shape_of(p.expr) if shape_of is not None else None
    compiled = _DeferredPattern(p.expr, *shape) if shape is not None else compile_bytes(p.expr)
    secret_group = 0
    identifier_group = -1
    fingerprint_groups: list[int] = []
    if p.secret_group:
        idx = compiled.group_index(p.secret_group)
        if idx < 1:
            raise ValueError(f"detector {det_id}: no secret group '{p.secret_group}'")
        secret_group = idx
        if p.identifier_group:
            iidx = compiled.group_index(p.identifier_group)
            if iidx < 1:
                raise ValueError(f"detector {det_id}: no identifier group '{p.identifier_group}'")
            identifier_group = iidx
        for name in p.fingerprint_groups:
            gidx = compiled.group_index(name)
            if gidx < 1:
                raise ValueError(f"detector {det_id}: no fingerprint group '{name}'")
            fingerprint_groups.append(gidx)
    elif p.secret_group_index is not None:
        if not 0 <= p.secret_group_index <= compiled.num_groups():
            raise ValueError(f"detector {det_id}: invalid secret capture index")
        secret_group = p.secret_group_index
    elif compiled.num_groups() >= 1 and not p.whole_match:
        secret_group = 1
    return _CompiledPattern(
        pattern=compiled,
        role=p.role,
        secret_group=secret_group,
        identifier_group=identifier_group,
        fingerprint_groups=tuple(fingerprint_groups),
        expr=p.expr,
    )


def _compile(definition: Definition, shape_of=None) -> _CompiledSpec:
    """Definition을 역할별로 나눠 컴파일 (required가 있는 탐지기는 창을 _MULTIPART_SPAN 이상으로).
    shape_of가 있으면 RE2는 RE2 경로가 쓸 때 컴파일한다(네이티브 모듈이 규칙 정규식을 돌 때)"""
    span = definition.span or _DEFAULT_SPAN
    spec = _CompiledSpec(
        catalog=definition.catalog,
        keywords=tuple(k.lower().encode("utf-8") for k in definition.catalog.keywords),
        span=span,
        detector_name=definition.detector_name or definition.catalog.id,
        confidence=getattr(definition.catalog, "confidence", "high"),
        validate=definition.validate,
        context_validate=definition.context_validate,
        sources=frozenset(definition.sources),
        normalize=definition.normalize,
        match_filter=compile_filter(definition.match_policy),
        issuer_facts=(ISSUER_FACTS.get(definition.catalog.credential_type, ())
                      + ISSUER_FACTS.get(definition.catalog.id, ())),
    )
    for p in definition.patterns:
        cp = _compile_pattern(definition.catalog.id, p, shape_of)
        if p.role == PatternRole.SECRET:
            spec.primary.append(cp)
        elif p.role in (PatternRole.IDENTIFIER, PatternRole.REQUIRED):
            spec.required.append(cp)
        elif p.role == PatternRole.NEGATIVE:
            spec.negative.append(cp)
    if not spec.primary:
        raise ValueError(f"detector {definition.catalog.id} has no secret expression")
    if spec.required and spec.span < _MULTIPART_SPAN:
        spec.span = _MULTIPART_SPAN
    return spec


class ChunkedScan:
    """
    큰 텍스트를 조각씩 받아 바로 검사(DetectionEngine.chunk_scan·scan_file·_scan_chunks가 쓴다)

    받은 바이트를 CHUNK_BYTES 조각으로 모아, 조각이 차면 검사하고 다음 조각과 겹칠 부분만 남긴다 — 메모리는 조각 하나와
    겹침(2·``max_match_bytes``)과 넘겨받은 바이트 정도로 일정하다. 조각은 줄 처음에서 시작해(h 안에 줄바꿈이 있으면) 줄
    끝에서 끝나고 앞 조각과 2·h 이상 겹친다(h = ``max_match_bytes``). 조각 i는 다음 조각 시작 + h 앞에서 시작하는 결과만
    갖는다 — 그 결과는 길이가 h 이하라 조각 i 안에서 끝나고, 다음 조각의 결과는 앞에 h 이상의 문맥을 본다. 그래서 겹침
    구간의 같은 키는 한 번만 나오고, 자리·줄은 객체 기준이다. 맨 앞 UTF-8 BOM은 추출과 같게 뗀다.

    한계: 받은 바이트를 그대로 본다(UTF-16·옛 인코딩은 풀지 않는다 — 그런 객체는 추출 길로), 조각을 넘는 짝(AWS 키 ID와
    비밀)·파일 전체 문맥은 조각 안에서만 본다

    Examples:
        scan = engine.chunk_scan(resource)
        for body in range_bodies:   # 순서대로, 아무 크기
            scan.feed(body)
            if not scan.remaining:
                break
        result = scan.finish(total=object_size)   # 상한을 넘은 객체면 INPUT_LIMIT
    """

    def __init__(self, engine, resource, *, verify=None, verify_config=None, limit=STREAM_LIMIT_BYTES):
        self._engine = engine
        self._item = DetectorInput(b"", resource, verify=verify, verify_config=verify_config)
        self._limit, self.received = limit, 0
        self._buffer = bytearray()
        self._offset = self._lines = 0  # 버퍼 첫 바이트의 객체 안 자리, 그 앞의 줄 수
        self._result, self._references, self._reasons, self._complete, self._seen = [], [], set(), True, set()
        self._scanned = False

    @property
    def remaining(self) -> int:
        """더 받을 수 있는 바이트(0이면 상한에 닿았다)"""
        return max(0, self._limit - self.received)

    def feed(self, data) -> None:
        """다음 바이트를 넘긴다(앞 조각에 이어서). 상한을 넘는 부분은 버리고 INPUT_LIMIT로 남긴다"""
        take = bytes(data[:self.remaining])
        if len(take) < len(data):
            self._reasons.add("INPUT_LIMIT")
            self._complete = False
        if not self.received and not self._buffer and take.startswith(b"\xef\xbb\xbf"):
            take = take[3:]
            self.received += 3
        self.received += len(take)
        self._buffer += take
        while len(self._buffer) > CHUNK_BYTES:
            self._step(final=False)

    def finish(self, total: int | None = None) -> DetectionResults:
        """남은 바이트를 검사하고 결과를 돌려준다. total(객체 전체 크기)이 받은 것보다 크면 INPUT_LIMIT"""
        while len(self._buffer) > CHUNK_BYTES:
            self._step(final=False)
        if self._buffer or not self._scanned:
            self._step(final=True)
        if total is not None and total > self.received:
            self._reasons.add("INPUT_LIMIT")
            self._complete = False
        return DetectionResults(self._result, complete=self._complete, reasons=self._reasons,
                                references=self._references)

    def _step(self, final):
        half = self._engine.config.max_match_bytes
        data = bytes(self._buffer)
        end = len(data) if final else CHUNK_BYTES
        if not final and (newline := data.rfind(b"\n", end - half, end)) >= 0:
            end = newline + 1  # 조각도 줄 끝에서 끝낸다(줄마다 읽는 구조 해석이 조각 끝의 반쪽 줄을 보지 않게)
        if final:
            following = boundary = end
        else:
            newline = data.rfind(b"\n", max(1, end - 3 * half), end - 2 * half)
            following = newline + 1 if newline >= 0 else end - 2 * half
            boundary = following + half
        low = half if self._offset else 0
        hits = self._engine._scan_item(replace(self._item, data=data[:end]), None)
        self._scanned = True
        start = self._offset
        for hit in hits:
            if hit.start_byte is not None:
                if not low <= hit.start_byte < boundary:
                    continue
                hit.start_byte += start
                hit.end_byte += start
                if hit.line_number is not None:
                    hit.line_number += self._lines
            identity = (hit.extra_safe_data.get("catalog_id"), hit.fingerprint, hit.start_byte, hit.end_byte)
            if identity in self._seen:
                continue
            self._seen.add(identity)
            self._result.append(hit)
        for reference in hits.references:
            if low <= reference["start_byte"] < boundary:
                self._references.append({**reference, "start_byte": reference["start_byte"] + start,
                                         "end_byte": reference["end_byte"] + start})
        self._complete = self._complete and hits.complete
        self._reasons.update(hits.reasons)
        if final:
            self._buffer.clear()
            return
        self._lines += data.count(b"\n", 0, following)
        self._offset += following
        del self._buffer[:following]


class DetectionEngine:
    """출처가 표시된 고정 탐지기 카탈로그로 스캔하는 엔진"""

    def __init__(
        self,
        config: EngineConfig | None = None,
        definitions: list[Definition] | None = None,
    ) -> None:
        """
        탐지기를 컴파일하고 detection_digest를 계산

        Args:
            config: 엔진 설정 (없으면 기본값)
            definitions: 쓸 탐지 정의 (None이면 기본으로 켜진 내장 탐지기)
        """
        self.config = config or EngineConfig()
        defs = definitions if definitions is not None else [d for d in builtin_definitions() if d.catalog.default_enabled]
        self.definitions = defs  # 같은 탐지기로 다른 엔진(배포물은 Rust)을 만들 때
        native = _native_scan() if self.config.scan_engine == "rust" else None
        # 네이티브 모듈이 맡는 것: 텍스트 디코더 보기, 규칙 정규식. 정규식은 기준이 RE2라 RE2가 있을 때만 옮긴다.
        # 그때 그룹 번호는 네이티브 모듈이 읽은 그룹 모양으로 정하고, RE2는 네이티브로 돌지 못하는 규칙만 미리 컴파일한다
        native_regex = native is not None and USING_RE2
        shape_of = getattr(native, "pattern_shape", None) if native_regex else None
        self._specs = [_compile(d, shape_of) for d in defs]
        self._router = _keyword_router([keyword for spec in self._specs for keyword in spec.keywords], native)
        # 키워드 → 그 키워드를 가진 탐지기 번호: 보기마다 탐지기 전부를 훑지 않고 나온 키워드의 탐지기만 모은다
        self._unkeyed = tuple(index for index, spec in enumerate(self._specs) if not spec.keywords)
        self._by_keyword: dict[bytes, list[int]] = {}
        for index, spec in enumerate(self._specs):
            for keyword in dict.fromkeys(spec.keywords):
                self._by_keyword.setdefault(keyword, []).append(index)
        self._text_views = native.mapped_text_views if native is not None else None
        self._native_rules = _NativeRules(native, self._specs) if native_regex else None
        for spec in self._specs:
            if spec.native_index < 0:  # RE2로만 도는 규칙: RE2 컴파일 오류는 지금처럼 엔진을 만들 때 난다
                for p in spec.primary + spec.required + spec.negative:
                    if isinstance(p.pattern, _DeferredPattern):
                        p.pattern._pattern()
        # 결과의 값(지문·오탐 신호·힌트·가린 줄·AWS 키 조각의 경계와 쌍)도 네이티브 모듈이 만든다(같은 값)
        self._native = native
        policy = self.config.fp_policy
        self._results = native.ResultMaker(
            self.config.fingerprint_key, policy.entropy, policy.retain, list(_falsepositives.PLACEHOLDER_SUBSTRINGS),
            _COMPENSATED_SUM) if native is not None else None
        detection_definitions = []
        for definition in defs:
            value = asdict(definition)
            value["catalog"] = {k: v for k, v in value["catalog"].items() if k in (
                "id", "provider", "credential_type", "keywords", "confidence")}
            # 소스 한정·정규화가 없는 탐지기는 이 필드가 생기기 전과 같은 정체성을 유지한다
            if not value["sources"]:
                del value["sources"]
            if value.get("normalize") is None:
                value.pop("normalize", None)
            if value.get("match_policy") is None:
                value.pop("match_policy", None)
            detection_definitions.append(value)
        # 이 digest는 수동 탐지만 나타내고 점수·실시간 검증은 담지 않는다. 디코더·일치·가림의 의미가 바뀌면
        # ENGINE_EPOCH를 올린다
        identity = {
            "engine_epoch": ENGINE_EPOCH,
            "definitions": detection_definitions,
            "fp_policy": asdict(self.config.fp_policy),
            "placeholder_substrings": list(_falsepositives.PLACEHOLDER_SUBSTRINGS),
            "limit": self.config.max_detections,
            "candidate_limits": (self.config.max_candidates, self.config.max_candidate_bytes,
                                 self.config.max_match_bytes, self.config.max_context_bytes),
            "decode_limits": (self.config.max_decoded_views, self.config.max_decoded_bytes,
                              self.config.max_decode_seconds),
            "unsupported_magic": [magic.hex() for magic in UNSUPPORTED_MAGIC],
            "image_magic": [magic.hex() for magic in IMAGE_MAGIC],
            "fingerprint_key_epoch": hashlib.sha256(self.config.fingerprint_key or b"").hexdigest(),
        }
        self.detection_digest = hashlib.sha256(json.dumps(
            identity, sort_keys=True, separators=(",", ":"),
            default=lambda value: f"{value.__module__}.{value.__qualname__}",
        ).encode()).hexdigest()
        # Inventory changes invalidate content caches, not the value/HMAC contract.
        self.scan_digest = self.detection_digest
        if self.config.known_password_fingerprints and any(
                spec.catalog.id == python_literals.PASSWORD_RULE_ID for spec in self._specs):
            self.scan_digest = hashlib.sha256(json.dumps([
                self.detection_digest, sorted(self.config.known_password_fingerprints),
            ], separators=(',', ':')).encode()).hexdigest()
        if self.config.verify.enabled:
            load_default_verifiers()
        # (탐지기 ID, 지문) -> (기억한 monotonic 시각, 결과): 다시 확인 주기를 쓰는 검증기만(recheck)
        self._recent_verifications: dict[tuple[str, str], tuple[float, object]] = {}

    def catalog(self) -> list[object]:
        """
        이 엔진이 쓰는 탐지기의 카탈로그 항목

        Returns:
            list[object]: CatalogEntry 목록 (엔진 순서)
        """
        return [s.catalog for s in self._specs]

    def scan(self, item: DetectorInput) -> list[SanitizedDetection]:
        """Return one bounded result set, with explicit truncation evidence."""
        return self._scan_item(item, self.config.max_detections)

    def scan_all(self, item: DetectorInput) -> DetectionResults:
        """Batch collection: retain all results within the existing candidate budgets.

        Candidate count/bytes, decoder and parser limits still apply. This is a
        bounded per-object operation, not an unlimited or streaming parser.
        """
        return self._scan_item(item, None)

    def scan_pages(self, item: DetectorInput):
        """Page finalized, sanitized results without rescanning or splitting syntax.

        Finalization needs the whole bounded candidate set for shadow/dedup rules.
        Pages report the coverage of that scan, including an empty final result.
        """
        result = self.scan_all(item)
        for start in range(0, max(1, len(result)), self.config.max_detections):
            yield DetectionResults(result[start:start + self.config.max_detections],
                complete=result.complete, reasons=result.reasons,
                references=result.references if start == 0 else ())

    def _scan_item(self, item, result_limit):
        if not item.segments and len(item.data) > CHUNK_BYTES:
            return self._scan_chunks(item, result_limit)
        budget = _CandidateBudget(self.config.max_candidates, self.config.max_candidate_bytes,
                                  self.config.max_match_bytes, self.config.max_decoded_views,
                                  self.config.max_decoded_bytes, self.config.max_decode_seconds)
        identifier_budget = _CandidateBudget(self.config.max_candidates, self.config.max_candidate_bytes,
                                             self.config.max_match_bytes)
        if not item.segments:
            return self._scan_single(item, budget, identifier_budget, result_limit, self.config.max_candidates)
        result, references, reasons, complete = [], [], set(), True
        previous = 0
        for start, end, member in item.segments:
            if not (0 <= previous <= start <= end <= len(item.data)):
                return DetectionResults(result, complete=False,
                    reasons=reasons | {'INVALID_EXTRACTION_SEGMENT'}, references=references)
            previous = end
            resource = replace(item.resource, location=member or item.resource.location)
            hits = self._scan_single(DetectorInput(item.data[start:end], resource,
                verify=item.verify, verify_config=item.verify_config), budget, identifier_budget, result_limit,
                self.config.max_candidates - len(references))
            for reference in hits.references:
                references.append({**reference, 'source_member': display_coordinate(member),
                    'start_byte': reference['start_byte'] + start, 'end_byte': reference['end_byte'] + start})
            complete = complete and hits.complete
            reasons.update(hits.reasons)
            for hit in hits:
                if result_limit is not None and len(result) >= result_limit:
                    return DetectionResults(result, complete=False,
                        reasons=reasons | {'DETECTION_LIMIT'}, references=references)
                hit.source_member = display_coordinate(member)
                if hit.start_byte is not None:
                    hit.start_byte += start
                    hit.end_byte += start
                hit.span_kind = 'extracted-' + hit.span_kind
                result.append(hit)
        return DetectionResults(result, complete=complete, reasons=reasons, references=references)

    def _scan_chunks(self, item, result_limit):
        """CHUNK_BYTES보다 큰 콘텐츠: 이미 메모리에 있는 것도 ChunkedScan에 조각씩 넘긴다(한 길)"""
        scan = ChunkedScan(self, item.resource, verify=item.verify, verify_config=item.verify_config, limit=len(item.data))
        view = memoryview(item.data)
        for start in range(0, len(item.data), CHUNK_BYTES):
            scan.feed(view[start:start + CHUNK_BYTES])
        result = scan.finish()
        if result_limit is not None and len(result) > result_limit:
            return DetectionResults(result[:result_limit], complete=False, reasons=set(result.reasons) | {"DETECTION_LIMIT"},
                                    references=result.references)
        return result

    def chunk_scan(self, resource: ResourceRef, *, verify=None, verify_config=None,
                   limit: int = STREAM_LIMIT_BYTES) -> ChunkedScan:
        """
        큰 텍스트 객체를 조각씩 받아 바로 검사할 준비(S3 범위 GET 등 — 객체를 통째로 메모리에 올리지 않는다)

        Args:
            resource: 객체의 출처·위치
            verify: None이면 엔진 기본값, False면 수동 스캔만
            verify_config: 스캔별 검증 설정
            limit: 볼 최대 바이트(넘는 부분은 INPUT_LIMIT — 크기 초과)

        Returns:
            ChunkedScan: ``feed(바이트)``를 차례로 부르고 ``finish(전체 크기)``로 결과를 받는다
        """
        return ChunkedScan(self, resource, verify=verify, verify_config=verify_config, limit=limit)

    def scan_file(self, path, resource: ResourceRef, *, verify=None, verify_config=None,
                  limit: int = STREAM_LIMIT_BYTES) -> DetectionResults:
        """
        로컬 텍스트 파일을 CHUNK_BYTES씩 읽으며 검사(메모리는 조각 크기 + 겹침 정도)

        Args:
            path: 파일 경로
            resource: 파일의 출처·위치
            verify: None이면 엔진 기본값, False면 수동 스캔만
            verify_config: 스캔별 검증 설정
            limit: 볼 최대 바이트(넘는 부분은 INPUT_LIMIT — 크기 초과, 더 읽지 않는다)

        Returns:
            DetectionResults: 파일 전체를 한 번에 본 것과 같은 결과(자리·줄은 파일 기준)
        """
        scan = self.chunk_scan(resource, verify=verify, verify_config=verify_config, limit=limit)
        with open(path, "rb") as handle:
            while scan.remaining and (piece := handle.read(min(CHUNK_BYTES, scan.remaining))):
                scan.feed(piece)
            more = handle.read(1)
        return scan.finish(total=scan.received + len(more))

    def _scan_single(self, item, budget, identifier_budget, result_limit, reference_limit):
        """
        콘텐츠 한 단위를 스캔

        Args:
            item: 스캔할 콘텐츠와 출처·검증 설정

        Returns:
            list[SanitizedDetection]: 실제로는 DetectionResults (한도에 닿아 일부만 스캔했으면 complete=False),
            원문 비밀은 들어 있지 않다
        """
        data = item.data
        findings = {}
        occurrence_index = {}
        reasons = set()
        references, references_complete = secret_references(data, self.config.fingerprint_key,
                                                            reference_limit)
        if not references_complete:
            reasons.add('REFERENCE_LIMIT')
        password_spec = next((spec for spec in self._specs
                              if spec.catalog.id == python_literals.PASSWORD_RULE_ID), None)
        literals = (python_literals.password_literals(
            data, item.resource.location, key=self.config.fingerprint_key,
            known_fingerprints=self.config.known_password_fingerprints)
            if password_spec is not None else python_literals.LiteralResult([]))
        specs_by_id = {spec.catalog.id: spec for spec in self._specs}
        analysis = literal_context.analyze(data, item.resource.location, specs_by_id, literals.unit)
        configured = config_literals.config_literals(data, item.resource.location, enabled=specs_by_id)
        structured = [(password_spec, literal) for literal in literals.candidates]
        structured.extend((specs_by_id[literal.catalog_id], literal) for literal in configured.candidates)
        structured.extend((specs_by_id[literal.catalog_id], literal) for literal in analysis.candidates)
        literal_lines = {literal.line for _, literal in structured}
        for _, literal in structured:
            if literal.start is not None and literal.end is not None:
                first = data.count(b'\n', 0, literal.start) + 1
                last = data.count(b'\n', 0, literal.end) + 1
                literal_lines.update(range(first, last + 1))
        config_spans = {}
        for literal in configured.candidates:
            config_spans.setdefault(literal.catalog_id, []).append((literal.start, literal.end))
        issuer_contexts = {}
        vconfig = item.verify_config or self.config.verify
        verify = vconfig.enabled and item.verify is not False
        # kubeconfig는 클라이언트 키를 여러 줄 base64로 두므로, 이 보기로 PEM 규칙에 키 전체를 준다
        kubeconfig_complete = True
        try:
            kubeconfig_contexts = kubeconfig.contexts(
                data, key=self.config.fingerprint_key, reserve=budget.reserve)
            kubeconfig_views = kubeconfig.private_key_views(data, reserve=budget.reserve)
        except _CandidateLimitError:
            # 예산을 넘은 것은 kubeconfig 보강뿐이다. 다른 규칙은 모두 객체를 계속 스캔한다
            logger.debug("scan: operation could not complete", exc_info=True, extra=STACK_ONLY)
            kubeconfig_contexts, kubeconfig_views, kubeconfig_complete = {}, [], False

        source_location = item.resource.location

        def finished(complete):
            """Merge provider context and redact every recognized structural literal."""
            for identity, detection in findings.items():
                catalog_id, fingerprint = identity[:2]
                if not detection.decoder_type and detection.line_number in literal_lines:
                    detection.redacted_line = '[Credential literal redacted]'
                merge = ISSUER_MERGES.get(catalog_id)
                if merge and "issuer_comparison" in detection.extra_safe_data:
                    name, combine = merge
                    detection.extra_safe_data["issuer_comparison"][name] = combine(
                        issuer_contexts.get((name, fingerprint), []), complete=complete)
                if detection.credential_type == "PRIVATE_KEY" and fingerprint in kubeconfig_contexts:
                    private = detection.extra_safe_data.get("issuer_comparison")
                    if private is not None:
                        private["kubeconfig"] = kubeconfig_contexts[fingerprint]
            hidden = []
            for detection in findings.values():
                if (shadow := SHADOWS.get(detection.credential_type)) is not None:
                    hidden.append((shadow[0], detection, {detection.fingerprint,
                        detection.extra_safe_data.pop("shadow_fingerprint", None)}))
            output = [item for item in findings.values() if not any(
                item.credential_type == kind and item.fingerprint in aliases
                and item.start_byte is not None and other.start_byte is not None
                and other.start_byte <= item.start_byte and item.end_byte <= other.end_byte
                for kind, other, aliases in hidden)]
            output = catalog_rules.prefer_existing(output)
            output = catalog_rules.drop_prefix_fragments(output)
            output = catalog_rules.absorb_encoded_text(output)
            output = _fold_aws(output, self.config.fingerprint_key)
            for detection in output:
                detection.extra_safe_data['detection_reasons'] = sorted(reasons)
                annotate_evidence(detection, source_location)
                public_client_key.annotate(detection, data, source_location)
                idpw_candidates.annotate_dummy_value(detection, data)
            return DetectionResults(output, complete=complete and references_complete,
                                    reasons=reasons, references=references)
        if verify and not self.config.verify.enabled:
            load_default_verifiers()
        verify_cache: dict[tuple[str, str], object] = {}
        capped = False
        # 출처·경로 조건은 객체마다 같으므로 보기마다 다시 보지 않는다. 경로 조건은 규칙마다 정규식 여러 개라
        # 키워드가 나온 탐지기만, 필터마다 한 번 본다
        path_ok: dict[object, bool] = {}

        def path_allowed(match_filter) -> bool:
            if match_filter is None:
                return True
            allowed = path_ok.get(match_filter)
            if allowed is None:
                allowed = path_ok[match_filter] = match_filter.path_matches(item.resource.location)
            return allowed

        def file_ok(index: int) -> bool:
            spec = self._specs[index]
            return (not spec.sources or item.resource.source_type in spec.sources) and path_allowed(spec.match_filter)
        # Filename-only evidence never fingerprints file contents or claims a usable key.
        for spec in self._specs:
            if spec.match_filter and spec.match_filter.path_only and path_allowed(spec.match_filter):
                fp = _fp.fingerprint(b'file-candidate\0' + item.resource.location.encode(),
                                     key=self.config.fingerprint_key)
                findings[(spec.catalog.id, fp, None, None)] = SanitizedDetection(
                    detector_name=spec.detector_name, credential_type=spec.catalog.credential_type,
                    fingerprint=fp, provider=spec.catalog.provider, confidence='low',
                    material_kind='FILE_CANDIDATE', span_kind='path',
                    extra_safe_data={'catalog_id': spec.catalog.id, 'evidence_kind': 'file_path_only'})
        complete = kubeconfig_complete and literals.complete and configured.complete and analysis.complete
        reasons.update(analysis.reasons)
        if not literals.complete:
            reasons.add('PYTHON_LITERAL_INCOMPLETE')
        if not configured.complete:
            reasons.add('CONFIG_LITERAL_INCOMPLETE')
        if not kubeconfig_complete:
            reasons.add('KUBECONFIG_CANDIDATE_LIMIT')
        # 호스트 범위 검증기(GitHub)에는 콘텐츠가 어느 호스트에서 왔는지 알려 준다
        verify_context = {"github_host": (item.resource.metadata or {}).get("github_host", ""),
                          "source_type": item.resource.source_type,
                          "source_instance": (item.resource.metadata or {}).get("source_instance", "")}

        # 1. 원본을 먼저, 그다음 디코딩한 보기. 원본에서 본 결과가 디코더로 드러난 같은 결과보다 앞선다
        sources = [(data, '', None)]
        sources.extend((pem, 'kubeconfig:inline', None) for pem in kubeconfig_views)
        decode_start = time.monotonic()
        decoded = _decoders.decoded_views(data, text_views=self._text_views, max_views=budget.decoded_views,
            max_bytes=budget.decoded_bytes, seconds=budget.decode_seconds)
        budget.decoded_views -= len(decoded)
        budget.decoded_bytes -= sum(len(view.data) for view in decoded)
        budget.decode_seconds -= time.monotonic() - decode_start
        complete = complete and decoded.complete
        reasons.update(decoded.reasons)
        # 이스케이프된 JSON 안 JSON 보기는 코드 밖(로그·JSON·HAR·문서)에서만: 코드의 문자열은 언어 해석이 이미 본다
        escaped_json = literal_context.escaped_json_view(item.resource.location)
        for view in decoded:
            if escaped_json or "json-escape" not in view.decoder:
                sources.append((view.data, view.decoder, view.mapping))
        for rule_id, (view_name, views) in EXTRA_VIEWS.items():
            if any(spec.catalog.id == rule_id for spec in self._specs):
                sources.extend((view, view_name, None) for view in views(data))

        for view_bytes, decoder, mapping in sources:
            budget_exhausted = False
            # 2. 키워드가 나온 탐지기만 돌린다
            lowered = view_bytes.lower()
            present = self._router.present(lowered)
            active_specs = self._active_specs(present, file_ok)
            # 3. 후보 일치: 같은 후보 집합을 가림·쌍 모호성 판정·출력에 함께 쓴다
            matches = {spec.catalog.id: [] for spec in active_specs}
            # Identifiers have a separate budget so they cannot starve actual secret matches.
            for group, group_budget in (
                    ([spec for spec in active_specs if spec.catalog.id not in IDENTIFIER_ONLY_RULES], budget),
                    ([spec for spec in active_specs if spec.catalog.id in IDENTIFIER_ONLY_RULES], identifier_budget)):
                try:
                    for spec, *candidate in self._view_candidates(group, view_bytes, group_budget):
                        primary, match, _secret = candidate
                        start, end = match.span(primary.secret_group)
                        # 경로 조건은 위 file_ok에서 이미 통과했다
                        if spec.match_filter and not spec.match_filter.accepts(
                                view_bytes, match, _secret, item.resource.location, path_checked=True):
                            continue
                        if not decoder and not literal_context.candidate_allowed(analysis,
                                spec.catalog.id, start, end, data, item.resource.location):
                            continue
                        # 파일 어딘가의 ``&amp;`` 하나로 생긴 HTML 개체 보기가 원본에서 거른 일반 키·비밀번호·시크릿 후보를
                        # 다시 내지 않게, 값이 원본의 같은 자리와 바이트 그대로 같으면 원본의 이름·값 모양 거르기를 따른다
                        if decoder and mapping and spec.catalog.id in _RAW_JUDGED:
                            raw_start, raw_end, raw_kind = mapping.project(start, end)
                            if (raw_kind == 'exact' and raw_start is not None
                                    and data[raw_start:raw_end] == view_bytes[start:end]
                                    and literal_context.candidate_filtered(analysis, spec.catalog.id, raw_start,
                                                                           raw_end, data, item.resource.location)):
                                continue
                        # 디코딩한 보기(HTML 엔티티 등)에서도 문구 파일의 번역문은 후보가 아니다
                        if decoder and literal_context.message_value(analysis, spec.catalog.id, view_bytes, start, end):
                            continue
                        if not decoder and any(left <= start and end <= right
                                for left, right in config_spans.get(spec.catalog.id, ())):
                            continue
                        matches[spec.catalog.id].append(tuple(candidate))
                except _CandidateLimitError:
                    logger.debug("scan: operation could not complete", exc_info=True, extra=STACK_ONLY)
                    complete = False
                    if group_budget is budget:
                        budget_exhausted = True
                    reasons.add('CANDIDATE_LIMIT')
            redaction_matches = dict(matches)
            # 3-1. AWS 키 쌍: ASIA 쌍은 STS 세션 토큰과 묶고, ID와 비밀이 서로 하나씩만 묶인 쌍만 남긴다
            pairs = matches.get(_AWS_PAIR, [])
            session_evidence, complete_tokens = {}, {}
            pair_spec = next((spec for spec in active_specs if spec.catalog.id == _AWS_PAIR), None)
            if not budget_exhausted and pair_spec and b"asia" in lowered:
                structural, session_evidence, complete_tokens = aws_sts_session.bind_sessions(view_bytes, [
                    (match.start(primary.identifier_group), match.start(primary.secret_group),
                     _group_bytes(match, primary.identifier_group), secret) for primary, match, secret in pairs],
                    key=self.config.fingerprint_key, validate_secret=pair_spec.validate)
                pair_spans = {(m.start(p.identifier_group), m.start(p.secret_group)) for p, m, _ in pairs}
                pairs = pairs + [(pair_spec.primary[0], match, match.secret.value) for match in structural
                                 if (match.identifier.start, match.secret.start) not in pair_spans]
                redaction_matches[_AWS_PAIR] = pairs
            links = [((m.start(p.identifier_group), m.end(p.identifier_group)),
                      (m.start(p.secret_group), m.end(p.secret_group))) for p, m, _secret in pairs]
            keep = (self._native.unique_pairs if self._native is not None else _unique_pairs)(links) if links else []
            pairs = [row for row, kept in zip(pairs, keep) if kept]
            matches[_AWS_PAIR] = pairs
            paired_spans = {
                "aws-access-key-id-v1": {(m.start(p.identifier_group), m.end(p.identifier_group)) for p, m, _ in pairs},
                "aws-secret-access-key-v1": {(m.start(p.secret_group), m.end(p.secret_group)) for p, m, _ in pairs},
                "aws-session-token-v1": set(complete_tokens.values()),
            }
            # 4. 가림·지문·오탐 억제: 돌려주는 줄은 그 물리적 줄의 모든 자격증명 후보를 가려야 한다(출력 개수 한도를
            # 넘은 일치 포함)
            redacted_lines = self._redacted_lines(view_bytes, active_specs, redaction_matches, complete=complete) if decoder == "" else {}
            if decoder == "" and (kubeconfig_contexts or _decoders.decode_docker_auth(view_bytes)):
                redacted_lines = {position: (line, "[Credential material redacted]")
                                  for position, (line, _text) in redacted_lines.items()}
            for spec in active_specs:
                for det in self._scan_spec(
                    spec, view_bytes, decoder, verify, verify_cache, redacted_lines, verify_context, vconfig,
                    matches=matches[spec.catalog.id], skip_spans=paired_spans.get(spec.catalog.id, set()),
                    session_evidence=session_evidence, session_tokens=complete_tokens,
                ):
                    # 한 세션으로 묶인 세션 토큰 자리의 다른 규칙 결과(일반 API 키 등)도 그 키 쌍에 흡수한다
                    if spec.catalog.id != _AWS_PAIR and det.start_byte is not None and any(
                            left <= det.start_byte and det.end_byte <= right for left, right in complete_tokens.values()):
                        continue
                    local_span = (det.start_byte, det.end_byte)
                    if decoder:
                        det.extra_safe_data.update(decoded_start_byte=local_span[0], decoded_end_byte=local_span[1],
                            decoded_line_number=view_bytes.count(b'\n', 0, local_span[0]) + 1)
                        if mapping:
                            det.start_byte, det.end_byte, det.span_kind = mapping.project(*local_span)
                        else:
                            det.start_byte, det.end_byte, det.span_kind = None, None, 'unmapped'
                        det.line_number = (data.count(b'\n', 0, det.start_byte) + 1
                                           if det.start_byte is not None else None)
                        # A language parser already resolved this field. Generic
                        # decoding must not reinterpret a raw string or escaped spelling.
                        if spec.catalog.id in (literal_context.PASSWORD, literal_context.SECRET) and any(
                                det.start_byte is not None and literal.start is not None
                                and det.start_byte < literal.end and literal.start < det.end_byte
                                for _, literal in structured):
                            continue
                    key = (spec.catalog.id, det.fingerprint, det.start_byte, det.end_byte)
                    if det.start_byte is None:
                        key += (decoder, *local_span)
                    elif det.span_kind == 'encoded' and 'base64:' in decoder:
                        # Distinct values/occurrences within one encoded block may
                        # have the same covering original span.
                        key += local_span
                    if merge := ISSUER_MERGES.get(spec.catalog.id):
                        context = (det.extra_safe_data.get("issuer_comparison") or {}).get(merge[0])
                        if context:
                            issuer_contexts.setdefault((merge[0], det.fingerprint), []).append(context)
                    # 5. (탐지기, 지문)으로 중복 제거. 개수 상한에 닿아도 남은 규칙은 끝까지 돌고 저장만 자른다:
                    # 식별자만인 결과(AWS 키 ID)는 뒤에 나온 비밀 값 결과에 자리를 내준다
                    if key in findings:
                        continue
                    position = catalog_rules.occurrence_key(det)
                    here = [k for k in occurrence_index.get(position, ()) if k in findings]
                    if catalog_rules.displaces_generic(det, [findings[k] for k in here]):
                        # 같은 자리의 gitleaks 일반 규칙 결과를 서비스 규칙 결과로 바꾼다(자리 수는 그대로)
                        for k in here:
                            if catalog_rules.generic_rule(k[0]):
                                del findings[k]
                    elif catalog_rules.duplicate_import(det, [findings[k] for k in here]):
                        continue
                    if result_limit is None or len(findings) < result_limit:
                        findings[key] = det
                        occurrence_index.setdefault(position, []).append(key)
                        continue
                    if not capped:
                        capped = True
                        reasons.add('DETECTION_LIMIT')
                        logger.warning("DETECTION_LIMIT_REACHED limit=%d", result_limit)
                    victim = next((k for k in reversed(findings) if k[0] in IDENTIFIER_ONLY_RULES), None)
                    if victim is None:  # 남은 결과가 모두 비밀 값이면 더 바뀔 것이 없다
                        return finished(False)
                    if spec.catalog.id not in IDENTIFIER_ONLY_RULES:
                        del findings[victim]
                        findings[key] = det
                        occurrence_index.setdefault(position, []).append(key)
            if budget_exhausted:
                break
        if structured:
            for literal_spec, literal in structured:
                try:
                    budget.reserve(len(literal.value))
                except _CandidateLimitError:
                    reasons.add('CANDIDATE_LIMIT')
                    return finished(False)
                signal = self.config.fp_policy.signal(literal.value.decode('utf-8'))
                if signal and not self.config.fp_policy.retain:
                    continue
                value_fingerprint = _fp.fingerprint(literal.value, key=self.config.fingerprint_key)
                start, end = getattr(literal, 'start', None), getattr(literal, 'end', None)
                if isinstance(literal, config_literals.ConfigLiteral) and start is not None and data[start:start+1] in (b'"', b"'") and data[end-1:end] == data[start:start+1]:
                    start, end = start + 1, end - 1
                identity = (literal_spec.catalog.id, value_fingerprint, start, end)
                if identity in findings:
                    continue
                if result_limit is not None and len(findings) >= result_limit:
                    capped = True
                    reasons.add('DETECTION_LIMIT')
                    victim = next((k for k in reversed(findings) if k[0] in IDENTIFIER_ONLY_RULES), None)
                    if victim is None:
                        return finished(False)
                    del findings[victim]
                extra = {'catalog_id': literal_spec.catalog.id, 'literal_basis': literal.basis}
                extra['index_eligible'] = bool(getattr(literal, 'index_eligible', False)
                    or literal.basis == 'SMTP_CONFIG_PASSWORD')
                extra['index_policy'] = literal_context.INDEX_POLICY
                if signal:
                    extra['fp_signal'] = signal
                if self.config.fingerprint_key and len(self.config.fingerprint_key) >= 32:
                    extra['issuer_comparison'] = {
                        'key_id': hashlib.sha256(self.config.fingerprint_key).hexdigest()}
                    # 정규식 길의 값 꺼내기와 같다: AWS 비밀 키 모양 그대로인 값은 구성요소 지문을 남겨 같은 바이트의 AWS 키와 잇는다
                    if len(literal.value) == 40 and not set(literal.value) - _AWS_SECRET_CHARS:
                        extra['aws_secret_component_fingerprint'] = _fp.fingerprint(
                            b"AWS_SECRET_ACCESS_KEY\x00" + literal.value, key=self.config.fingerprint_key)
                findings[identity] = SanitizedDetection(
                    detector_name=literal_spec.detector_name,
                    credential_type=literal_spec.catalog.credential_type,
                    fingerprint=value_fingerprint, provider=literal_spec.catalog.provider,
                    identifier_hint='•' * _fp.MASK_WIDTH, line_number=literal.line,
                    redacted_line='[Credential literal redacted]',
                    # Authorization: Basic 뒤의 base64가 user:password로 풀린 것은 대입 이름표 추정이 아니라 구조 근거다
                    confidence='medium' if literal.basis == 'HTTP_BASIC_PASSWORD' and not signal else 'low',
                    extra_safe_data=extra, start_byte=start, end_byte=end,
                    span_kind=getattr(literal, 'span_kind', 'exact'),
                )
        return finished(complete and not capped)

    def _active_specs(self, present, file_ok) -> list[_CompiledSpec]:
        """키워드가 없거나 그 키워드 하나라도 ``present``에 나온 탐지기 가운데 객체 조건(``file_ok(번호)``)을 통과한 것,
        탐지기 순서대로. 객체 조건은 키워드로 고른 탐지기만 본다"""
        chosen = set(self._unkeyed)
        for keyword in present:
            chosen.update(self._by_keyword.get(keyword, ()))
        return [self._specs[index] for index in sorted(chosen) if file_ok(index)]

    def _verify(self, spec: _CompiledSpec, secret: str, identifier: str, fp: str, cache: dict, context: dict | None = None, vconfig: VerifierConfig | None = None):
        """자격증명을 (탐지기, 지문)마다 한 번만 검증하고 결과(사실 포함)를 돌려줌"""

        key = (spec.catalog.id, fp)
        if key in cache:
            return cache[key]
        vc = vconfig or self.config.verify
        lookup = vc.issuer_lookup
        verifier = _verify.verifier_for(spec.catalog.id)
        recheck = getattr(verifier, "recheck", False)
        billable = getattr(verifier, "billable", False)
        # 서비스 단위로 센다: 같은 스캔에서 같은 키를 두 탐지기(내장·gitleaks)가 잡아도 한 번만 부른다(다시 확인 주기는
        # recheck 검증기만)
        recent_key = ("service", getattr(verifier, "service", ""), fp)
        recent = self._recent_verifications.get(recent_key) if recheck else None
        if verifier is None:
            result = _verify.VerificationResult(VerificationState.UNSUPPORTED)
        elif getattr(verifier, "intrusive", False) and not vc.intrusive:
            # 확인이 곧 로그인·데이터 읽기·토큰 발급인 확인은 관리자가 켰을 때만(기본 꺼짐)
            result = _verify.VerificationResult(VerificationState.NOT_ATTEMPTED, error_code="INTRUSIVE_CHECK_OFF")
        elif billable and (not vc.billable or vc.billable_checked is None):
            # 과금되는 확인 호출이 꺼졌거나, 키마다 한 번을 지킬 저장소 확인이 없다: 부르지 않는다
            result = _verify.VerificationResult(VerificationState.NOT_ATTEMPTED, error_code="BILLABLE_CHECK_OFF")
        elif recent_key in cache:
            # 같은 콘텐츠의 다른 탐지기: 같은 결과(부른 호스트 포함 — 남는 탐지가 감사 행을 남긴다). recheck가 아닌
            # 검증기는 발급자 조회 앞의 결과라 아래에서 제 종류로 조회한다
            result = replace(cache[recent_key], facts=dict(cache[recent_key].facts))
        elif recent is not None and (recent[1].facts.get("billable")
                                     or time.monotonic() - recent[0] < VERIFICATION_RECHECK_SECONDS):
            # 다시 확인 주기 안이거나 과금 호출을 한 키: 다시 부르지 않는다(부른 호스트는 비워 감사 행이 다시 생기지 않게 한다)
            result = replace(recent[1], facts=dict(recent[1].facts), called_host="")
        elif billable and vc.billable_checked(spec.catalog.credential_type, fp):
            # 이 키로 과금 호출을 이미 했다(작업자를 다시 띄웠어도 저장소에 남아 있다). '시도 안 함'은 저장된 결과를 덮지 않는다
            result = _verify.VerificationResult(VerificationState.NOT_ATTEMPTED, error_code="BILLABLE_CHECK_DONE")
        else:
            result = verifier.verify(
                secret=secret,
                identifier=identifier,
                config=vc,
                client=self.config.http_client,
                context=context,
            )
            if billable and result.called_host:
                # 요청을 보냈으면 결과와 상관없이 과금 호출 한 번으로 남긴다(노출 메타데이터 verification_billable)
                result.facts["billable"] = "1"
            if recheck:
                # 다시 확인 주기를 쓰는 검증기는 발급자 조회도 실제로 부를 때만 하고, 합친 결과를 기억한다
                result = self._identify(lookup, spec, secret, context, result)
            cache[recent_key] = replace(result, facts=dict(result.facts))
            # 결론이 난 결과만 기억한다. 결론 없음(한도·연결 실패)은 다음 스캔에 다시 부른다 — 과금 호출은 결과와 상관없이 기억한다
            if recheck and (result.state not in (VerificationState.NOT_ATTEMPTED, VerificationState.INDETERMINATE)
                            or result.facts.get("billable")):
                if len(self._recent_verifications) >= VERIFICATION_RECHECK_MAX_KEYS:
                    # 한계: 가득 차면 가장 먼저 넣은 것부터 버린다(그 키는 다음 스캔에 다시 부른다)
                    self._recent_verifications.pop(next(iter(self._recent_verifications)))
                self._recent_verifications[recent_key] = (time.monotonic(), replace(result, facts=dict(result.facts)))
        if not recheck:
            result = self._identify(lookup, spec, secret, context, result)
        cache[key] = result
        return result

    def finish_verification(self, detections, deferred: dict, vconfig: VerifierConfig | None = None) -> list[SanitizedDetection]:
        """
        스캔이 미룬 확인(VerifierConfig.deferred)을 지금 해 탐지에 적는다 — 스캔 중 확인과 같은 검증기·결과 칸·신뢰도

        Args:
            detections: 미룬 스캔의 탐지 (저장할 것만 거른 것도 된다)
            deferred: (탐지기 ID, 지문) -> (비밀, 식별자, 문맥)
            vconfig: 검증 설정 (없으면 엔진 기본, 꺼져 있으면 스캔 중처럼 적지 않는다)

        Returns:
            list[SanitizedDetection]: 확인 결과를 적은 탐지 (미룬 것이 아닌 탐지는 그대로)
        """
        config = vconfig or self.config.verify
        if not config.enabled:
            return list(detections)
        load_default_verifiers()
        specs, cache, out = {spec.catalog.id: spec for spec in self._specs}, {}, []
        for det in detections:
            key = (det.extra_safe_data.get("catalog_id"), det.fingerprint)
            if key not in deferred or key[0] not in specs:
                out.append(det)
                continue
            secret, identifier, context = deferred[key]
            result = self._verify(specs[key[0]], secret, identifier, det.fingerprint, cache, context, config)
            extra = dict(det.extra_safe_data)
            verified = _record_verification(extra, result, secret)
            out.append(replace(det, extra_safe_data=extra, engine_verified=verified,
                               confidence="high" if verified is True else det.confidence))
        return out
    @staticmethod
    def _identify(lookup, spec, secret, context, result):
        """발급자 조회의 사실을 검증 결과에 더함 (조회는 식별만 하며 자격증명이 인증된다고 주장하지 않는다)"""
        if lookup is None:
            return result
        identified = lookup(credential_type=spec.catalog.credential_type, secret=secret, context=context or {})
        if identified is None:
            return result
        # 검증기가 판정하지 못했으면(지원 안 함·결론 없음) 조회의 결과를 쓴다 — 예: SSH 질의가 받아 주지 않은
        # GitHub App 개인 키도 App 조회로 유효가 된다
        if (result.state in (VerificationState.UNSUPPORTED, VerificationState.INDETERMINATE)
                and identified.state == VerificationState.VERIFIED):
            identified.called_host = ",".join(host for host in (result.called_host, identified.called_host) if host)
            return identified
        if result.state == VerificationState.UNSUPPORTED:
            return identified
        result.facts.update(identified.facts)
        # 조회가 부른 호스트도 감사에 남긴다
        result.called_host = ",".join(host for host in (result.called_host, identified.called_host) if host)
        return result

    def _match_verify_context(self, view, base_context, position, session_tokens):
        """
        COMPLETE 일치 하나에 묶인 STS 세션 토큰을 잠깐 검증 문맥에 붙임

        ``session_tokens``는 COMPLETE 결합의 (ID 시작, 비밀 시작)을 토큰 구간에 대응시킨다. 원문 토큰은 secret access
        key와 똑같이 검증기에 넘기려고만 보기에서 잘라 내며, extra_safe_data·탐지 결과·로그·지문에 절대 쓰지 않는다.
        """
        span = (session_tokens or {}).get(position)
        if span is None:
            return base_context
        return {**(base_context or {}), "aws_session_token": view[span[0]:span[1]].decode("ascii", "ignore")}

    def _sources(self, data: bytes, kubeconfig_views) -> list[tuple[bytes, str]]:
        """검사할 보기 (바이트, 디코더): 원본을 먼저, 그다음 kubeconfig PEM, 디코딩한 보기, 규칙 전용 보기.
        원본에서 본 결과가 디코더로 드러난 같은 결과보다 앞선다"""
        sources: list[tuple[bytes, str]] = [(data, "")]
        sources.extend((pem, "kubeconfig:inline") for pem in kubeconfig_views)
        for view in _decoders.decoded_views(data, text_views=self._text_views):
            sources.append((view.data, view.decoder))
        for rule_id, (view_name, views) in EXTRA_VIEWS.items():
            if any(spec.catalog.id == rule_id for spec in self._specs):
                sources.extend((view, view_name) for view in views(data))
        return sources

    def _view_candidates(self, specs: list[_CompiledSpec], view: bytes, budget: _CandidateBudget | None):
        """키워드가 고른 탐지기들의 후보를 탐지기 순서대로 냄 (spec, primary, match, secret). 예산이 바닥나면 그 자리에서
        _CandidateLimitError"""
        for spec, raw, native in self._raw_matches(specs, view, budget):
            for primary, match, secret in self._candidate_matches(spec, view, raw=raw, native=native):
                yield spec, primary, match, secret

    def _raw_matches(self, specs: list[_CompiledSpec], view: bytes, budget: _CandidateBudget | None):
        """탐지기마다 (spec, 주 표현식 일치들 [(primary, match)], 네이티브 여부). 예산은 탐지기·주 표현식·일치 순서로
        쓰고, 바닥나면 그 앞까지의 일치를 낸 뒤 _CandidateLimitError (RE2 경로와 같은 자리)"""
        native = self._native_rules
        position = 0
        while position < len(specs):
            if native is None or specs[position].native_index < 0:
                yield specs[position], self._python_raw(specs[position], view, budget), False
                position += 1
                continue
            # 이어진 네이티브 탐지기는 한 번에 부른다
            batch = []
            while position < len(specs) and specs[position].native_index >= 0:
                batch.append(specs[position])
                position += 1
            found = native.matches(batch, view, budget)
            if found is None:  # RE2와 Rust가 다르게 읽는 바이트가 든 보기: 이 보기는 끝까지 RE2로
                native = None
                for spec in batch:
                    yield spec, self._python_raw(spec, view, budget), False
                continue
            rows, exhausted = found
            for spec, raw in zip(batch, rows):
                yield spec, raw, True
            if exhausted:
                raise _CandidateLimitError

    @staticmethod
    def _python_raw(spec: _CompiledSpec, view: bytes, budget: _CandidateBudget | None):
        """RE2 경로의 주 표현식 일치 (primary, match). 일치마다 예산을 쓴다"""
        for primary in spec.primary:
            for match in primary.pattern.finditer(view, resume_group=primary.secret_group):
                if budget is not None:
                    budget.consume(match, _group_bytes(match, primary.secret_group))
                yield primary, match

    def _accepted(self, spec: _CompiledSpec, view: bytes, secret: bytes, start: int, end: int, native: bool) -> bool:
        """제외 표현식이 비밀 전체와 일치하지 않고, 필요 표현식이 모두 비밀 둘레 창에 있다"""
        if not spec.required and not spec.negative:
            return True
        if native and (verdict := self._native_rules.accept(spec, view, secret, start, end)) is not None:
            return verdict
        if self._negated(spec, secret):
            return False
        window = view[max(0, start - spec.span) : end + spec.span]
        return all(req.pattern.search(window) for req in spec.required)

    def _candidate_matches(self, spec: _CompiledSpec, view: bytes, budget: _CandidateBudget | None = None, *,
                           raw=None, native: bool = False):
        """탐지기 하나의 구조상 올바른 비밀 일치를 차례로 냄 (primary, match, secret). raw를 주면 그 일치들을 거른다"""
        for primary, match in (self._python_raw(spec, view, budget) if raw is None else raw):
            secret = _group_bytes(match, primary.secret_group)
            if not secret:
                continue
            # 지문·검증 전에 비밀을 정규화한다(퍼센트 디코딩·ODBC 따옴표/중괄호 해제 등). 가린 줄은 아래에서 원본
            # 구간(match 위치)을 그대로 가리므로, 정규화한 값은 지문·검증·힌트에만 쓰인다. 지문이 정규화값을 쓰도록
            # 정규화 룰은 fingerprint_groups를 비워 둔다(_fingerprint_material이 넘겨받은 secret을 그대로 쓴다).
            if spec.normalize is not None:
                secret = spec.normalize(secret)
                if not secret:
                    continue
            if spec.validate is not None and not spec.validate(secret):
                continue
            start, end = match.start(primary.secret_group), match.end(primary.secret_group)
            if spec.catalog.id == _AWS_PAIR or spec.catalog.id in _AWS_PARTS:
                spans = [(start, end)]
                if primary.identifier_group > 0:
                    spans.append((match.start(primary.identifier_group), match.end(primary.identifier_group)))
                pair = spec.catalog.id == _AWS_PAIR
                verdict = self._native.aws_shape_ok(view, spans, pair, secret) if self._native is not None else None
                if not (_aws_shape_ok(view, spans, pair, secret) if verdict is None else verdict):
                    continue
            # 탐지와 줄 가림이 모두 디코딩한 보기에서 여기를 지나므로 늘 같은 판단을 한다
            if spec.context_validate is not None:
                line_start = view.rfind(b"\n", 0, start) + 1
                if not spec.context_validate(view[max(line_start, start - _CONTEXT_BYTES):start], secret):
                    continue
            if self._accepted(spec, view, secret, start, end, native):
                yield primary, match, secret

    def _redacted_lines(self, view: bytes, specs: list[_CompiledSpec], matches, *, complete=True):
        """후보 위치 -> (줄 번호, 가린 증거 줄)"""
        # 객체의 모든 물리적 줄이 아니라 후보 위치만 색인한다. 여러 줄에 걸친 구간은 겹치는 증거 창을 한 번에 가린다
        spans, whole_lines, positions = [], [], set()
        for spec in specs:
            for primary, match, _secret in matches[spec.catalog.id]:
                start, end = match.start(primary.secret_group), match.end(primary.secret_group)
                positions.add(start)
                spans.append((start, end))
                if spec.catalog.id == _AWS_PAIR or spec.catalog.id in _AWS_PARTS:
                    whole_lines.append((start, end))
        if self._native is not None:
            evidence = {}
            for start, line_no, text, check in self._native.redacted_lines(
                    view, spans, whole_lines, self.config.max_context_bytes, complete):
                evidence[start] = (line_no, "[Credential material redacted]"
                                   if check and safe_evidence_text(text) is None else text)
            return evidence
        spans = _merged_spans(spans)
        whole_lines = _merged_spans(whole_lines)
        starts, ends = [s for s, _ in spans], [e for _, e in spans]
        whole_starts, whole_ends = [s for s, _ in whole_lines], [e for _, e in whole_lines]
        evidence = {}
        previous, line_no, line_start, line_end = 0, 1, 0, -1
        for start in sorted(positions):
            line_no += view.count(b"\n", previous, start)
            if start > line_end:
                line_start = view.rfind(b"\n", previous, start) + 1
                line_end = view.find(b"\n", start)
                if line_end < 0:
                    line_end = len(view)
            previous = start
            if not complete:
                text = "[Evidence omitted: detection limit reached]"
            elif bisect_left(whole_starts, line_end) > bisect_right(whole_ends, line_start):
                text = "[Credential material redacted]"
            else:
                left = max(line_start, start - self.config.max_context_bytes // 4)
                right = min(line_end, left + self.config.max_context_bytes)
                first, last = bisect_right(ends, left), bisect_left(starts, right)
                local_spans = [(max(s, left) - left, min(e, right) - left) for s, e in spans[first:last]]
                text = ("…" if left > line_start else "") + _fp.redact_line(view[left:right], local_spans)
                if right < line_end:
                    text += "…"
                if safe_evidence_text(text) is None:
                    text = "[Credential material redacted]"
            evidence[start] = (line_no, text)
        return evidence

    def _scan_spec(
        self,
        spec: _CompiledSpec,
        view: bytes,
        decoder: str,
        verify: bool = False,
        verify_cache: dict | None = None,
        redacted_lines: dict[int, str] | None = None,
        verify_context: dict | None = None,
        vconfig: VerifierConfig | None = None,
        *,
        matches=None,
        skip_spans=frozenset(),
        session_evidence=None,
        session_tokens=None,
    ):
        """탐지기 하나의 후보를 가린 탐지 결과로 만듦 (지문·발급자 대조 사실·오탐 신호·선택적 검증)"""
        for primary, m, secret_bytes in matches if matches is not None else self._candidate_matches(spec, view):
            if is_secret_reference(secret_bytes):
                continue
            if spec.catalog.id == "aws-session-token-v1" and len(secret_bytes) > aws_sts_session.MAX_TOKEN_BYTES:
                continue  # 가림은 잘린 토큰이 아니라 이름표가 붙은 후보 전체를 계속 본다
            start, end = m.start(primary.secret_group), m.end(primary.secret_group)
            if (start, end) in skip_spans:
                continue
            passive = None
            if spec.catalog.id in github_passive.RULES:
                if not self.config.fingerprint_key or len(self.config.fingerprint_key) < 32:
                    continue
                passive = github_passive.material(spec.catalog.id, secret_bytes)
                if passive is None:
                    continue
                secret_bytes = passive[0]

            secret_str = secret_bytes.decode("utf-8", "replace")
            values = (self._python_values if self._results is None else self._native_values)(
                spec, primary, m, secret_bytes, secret_str, passive is not None)
            if values is None:  # 오탐 신호가 붙었고 정책이 그런 결과를 남기지 않는다
                continue
            identifier, fp, signal, hint, raw_fp, aws_id_fp, aws_secret_fp = values
            if spec.catalog.credential_type == "PRIVATE_KEY" and not passive:
                # PEM 머리·꼬리(-----BEGIN …-----)는 모든 키가 같아 그대로 가리면 "----••••----"가 된다. 본문 앞뒤로 가린다
                armor = secret_str.split("-----")
                body = armor[2] if len(armor) >= 4 else secret_str
                hint = _fp.mask_hint("".join(body.replace("\\n", " ").replace("\\r", " ").split()))
            extra = {"catalog_id": spec.catalog.id}
            if spec.catalog.id in _LABELED_RULES:
                # 기록 단계 판정(최대 수명)의 조건: 값 앞 이름표, AWS 세션 토큰이면 같은 파일의 ASIA 키 ID
                extra.update(value_label(view, start, end, ""))
                if spec.catalog.id == "aws-session-token-v1" and _ASIA_KEY.search(view, 0, WIDE_LIMIT):
                    extra["aws_session_key_in_file"] = True
            if spec.catalog.credential_type == "GITLAB_DEPLOY_TOKEN":
                # 기록 단계 판정: 값 앞뒤의 기본 배포 토큰 사용자 이름(gitlab+deploy-token-<ID>)이 하나면 그 토큰 ID(값이 아니다)
                ids = {m.group(1) for m in _DEPLOY_USER.finditer(view, max(0, start - PAIR_WINDOW), end + PAIR_WINDOW)}
                if len(ids) == 1:
                    extra["gitlab_deploy_token_id"] = ids.pop().decode()
            if spec.catalog.id == keystore_container.RULE_ID:
                extra['container_contents'] = keystore_container.classify(secret_bytes)
            if spec.catalog.id.startswith(catalog_rules.PREFIX):
                extra['upstream_rule_id'] = spec.catalog.id[len(catalog_rules.PREFIX):-3]
                if spec.catalog.id in catalog_rules.IDENTIFIER_RULES:
                    extra['evidence_kind'] = 'identifier_only'
            if raw_fp is not None:
                extra["raw_value_fingerprint"] = raw_fp
            if (shadow := SHADOWS.get(spec.catalog.credential_type)) is not None:
                # 결과를 닫을 때 빼는 임시 칸(지문만)
                extra["shadow_fingerprint"] = shadow[1](secret_bytes, self.config.fingerprint_key)
            if passive is not None:
                extra.update(passive[1])
            session_position = None
            if spec.catalog.id == _AWS_PAIR and identifier.startswith("ASIA"):
                session_position = (m.start(primary.identifier_group), start)
                extra.update((session_evidence or {}).get(session_position, {"aws_session_material": "UNBOUND"}))
            keyed = bool(self.config.fingerprint_key) and len(self.config.fingerprint_key) >= 32
            if keyed:
                extra["issuer_comparison"] = {"key_id": hashlib.sha256(self.config.fingerprint_key).hexdigest()}
                # SaaS·클라우드가 등록한 발급자 비교 재료(토큰 지문·서명 키 ID·서비스 신원 등)
                whole = _group_bytes(m, 0) if spec.issuer_facts else b""
                for add_facts in spec.issuer_facts:
                    add_facts(extra["issuer_comparison"], secret_bytes, whole, self.config.fingerprint_key)
            # PEM·OpenSSH·OpenPGP 개인키는 SaaS·클라우드 형식이 아니라 공유 형식이라 여기서 읽는다
            if keyed and spec.catalog.credential_type == "PRIVATE_KEY":
                from cremore.engine.detection import openpgp_engine as openpgp
                from cremore.engine.detection.public_key_engine import (
                    encrypted_openssh_public_reference,
                    private_key_links,
                )

                if secret_str.strip().startswith("-----BEGIN " + openpgp.SECRET_ARMOR):
                    links, references = openpgp.private_key_evidence(secret_str)
                    extra["issuer_comparison"].update(links=links, references=references)
                else:
                    extra["issuer_comparison"]["links"] = private_key_links(secret_str)
                    if not extra["issuer_comparison"]["links"]:
                        reference = encrypted_openssh_public_reference(secret_str)
                        extra["issuer_comparison"]["references"] = [
                            ["public:" + kind + ":" + reference[field], reference["basis"]]
                            for field, kind in (("spki_sha256", "spki-sha256"), ("ssh_sha256", "ssh-sha256"))
                            if reference.get(field)]
            if aws_id_fp is not None:
                extra["aws_id_component_fingerprint"] = aws_id_fp
            if aws_secret_fp is not None:
                extra["aws_secret_component_fingerprint"] = aws_secret_fp
            if spec.catalog.id in _AWS_PARTS:
                extra["aws_material_kind"] = _AWS_PARTS[spec.catalog.id]
            if signal:
                extra["fp_signal"] = signal

            engine_verified: bool | None = None
            # 가상 키는 SaaS·클라우드 검증기·발급자 조회에 닿지 않는다(PKCS#12 키 묶음은 로컬에서 인증서 만료만 본다)
            if verify and passive is None and spec.catalog.id != SURROGATE_ID:
                match_context = self._match_verify_context(view, verify_context, session_position, session_tokens)
                if add_context := VERIFY_CONTEXTS.get(spec.catalog.credential_type):
                    match_context = {**(match_context or {}), **add_context(view, start, end, secret_str)}
                deferred = (vconfig or self.config.verify).deferred
                if deferred is not None and _verify.verifier_for(spec.catalog.id) is not None:
                    # 확인은 다른 프로세스가 finish_verification으로 한다. 같은 지문은 처음 본 문맥으로 한 번(_verify 캐시와 같다)
                    deferred.setdefault((spec.catalog.id, fp), (secret_str, identifier, match_context))
                else:
                    result = self._verify(spec, secret_str, identifier, fp, verify_cache if verify_cache is not None else {}, match_context, vconfig)
                    engine_verified = _record_verification(extra, result, secret_str)

            # 신뢰도: 기본은 탐지기의 수동 등급. 오탐 정책이 신호를 붙인 일치(자리표시자·낮은 엔트로피)는 한 단계
            # 내리고, SaaS·클라우드가 검증한 일치는 그 결과를 따른다
            confidence = spec.confidence
            if signal:
                confidence = _LOWER_CONFIDENCE.get(confidence, "low")
            if engine_verified is True:
                confidence = "high"

            line_no, redacted_line = (redacted_lines or {}).get(start, (None, ""))
            det = SanitizedDetection(
                detector_name=spec.detector_name,
                credential_type=spec.catalog.credential_type,
                provider=spec.catalog.provider,
                fingerprint=fp,
                identifier=identifier,
                identifier_hint=hint,
                line_number=line_no if decoder == "" else None,
                redacted_line=redacted_line if decoder == "" else "",
                confidence=confidence,
                engine_verified=engine_verified,
                decoder_type=decoder,
                material_kind=('IDENTIFIER_ONLY' if spec.catalog.id in IDENTIFIER_ONLY_RULES else
                               'CONTAINER_CANDIDATE' if spec.catalog.id == keystore_container.RULE_ID else ''),
                extra_safe_data=extra,
                start_byte=start, end_byte=end,
            )
            yield det

    def _python_values(self, spec: _CompiledSpec, primary: _CompiledPattern, m, secret_bytes: bytes, secret_str: str,
                       passive: bool):
        """후보 하나의 결과 값 (식별자, 지문, 오탐 신호, 힌트, 원본 표기 지문, AWS ID·비밀 구성요소 지문).
        오탐 신호가 붙었는데 정책이 남기지 않으면 None"""
        key = self.config.fingerprint_key
        identifier = ""
        if primary.identifier_group > 0:
            identifier = _group_str(m, primary.identifier_group)
            # 식별자 그룹이 곧 비밀 그룹인 규칙은 일부러 공개 ID(예: AWS ID만)와 일치한다. 그 밖에는 비밀의 16자
            # 조각이 식별자에 들어 있어도 비운다: 접두사를 뗀 식별자가 비밀 본문을 흘리면 안 된다
            if (identifier and primary.identifier_group != primary.secret_group
                    and (identifier in secret_str
                         or any(secret_str[i:i + 16] in identifier for i in range(max(1, len(secret_str) - 15))))):
                identifier = ""

        material = secret_bytes if passive else self._fingerprint_material(m, primary, secret_bytes)
        if spec.catalog.id in _AWS_PARTS:
            # 일부만 관측한 값은 완전한 자격증명과 같은 신원(지문)을 갖지 않는다
            material = spec.catalog.credential_type.encode() + b"\x00" + material

        signal = self.config.fp_policy.signal(secret_str)
        if signal and not self.config.fp_policy.retain:
            return None

        raw_fp = None
        if spec.normalize is not None:
            # 정규화가 값을 바꿨으면(퍼센트 디코딩 등) 원본 표기의 지문도 남긴다. 같은 누출을 원본 표기로 지문 내는
            # 다른 룰(예: Slack DATABASE_PASSWORD)과 prefer_specific_detections가 한 자격증명으로 합치게 하려는 것이다
            raw = _group_bytes(m, primary.secret_group)
            if raw and raw != secret_bytes:
                raw_fp = _fp.fingerprint(raw, key=key)
        keyed = bool(key) and len(key) >= 32
        aws_id_fp = aws_secret_fp = None
        if spec.catalog.id == _AWS_PAIR and keyed:
            # 구성요소 지문이 같으면 평문을 보관하거나 후보 조합을 SaaS·클라우드에 시도하지 않고도 저장된 관측을 연결할 수 있다
            aws_id_fp = _fp.fingerprint(b"AWS_ACCESS_KEY_ID\x00" + identifier.encode(), key=key)
            aws_secret_fp = _fp.fingerprint(b"AWS_SECRET_ACCESS_KEY\x00" + secret_bytes, key=key)
        elif keyed and len(secret_bytes) == 40 and not set(secret_bytes) - _AWS_SECRET_CHARS:
            # 정확히 이 모양의 값은 이 카탈로그가 AWS로 읽지 않는 이름 아래 저장된 AWS 비밀일 수 있다. 구성요소
            # 해시를 남겨 두면 나중에 바이트가 같을 때 완전한 쌍과 연결된다. 결과의 유형을 바꾸거나 신뢰도를
            # 올리지는 않는다: 모든 바이트가 같을 때만 연결된다
            aws_secret_fp = _fp.fingerprint(b"AWS_SECRET_ACCESS_KEY\x00" + secret_bytes, key=key)
        hint = (("•" * _fp.MASK_WIDTH) if passive or spec.catalog.credential_type in _FULLY_MASKED_TYPES
                else _fp.mask_hint(identifier or secret_str, prefix=4, suffix=4))
        return identifier, _fp.fingerprint(material, key=key), signal, hint, raw_fp, aws_id_fp, aws_secret_fp

    def _native_values(self, spec: _CompiledSpec, primary: _CompiledPattern, m, secret_bytes: bytes, _secret_str: str,
                       passive: bool):
        """:meth:`_python_values`와 같은 값을 네이티브 모듈로"""
        return self._results.values(
            secret_bytes,
            _group_bytes(m, primary.identifier_group) if primary.identifier_group > 0 else b"",
            primary.identifier_group == primary.secret_group,
            [_group_bytes(m, g) for g in primary.fingerprint_groups] if primary.fingerprint_groups and not passive else None,
            spec.catalog.credential_type.encode() if spec.catalog.id in _AWS_PARTS else None,
            _group_bytes(m, primary.secret_group) if spec.normalize is not None else None,
            spec.catalog.id == _AWS_PAIR,
            passive or spec.catalog.credential_type in _FULLY_MASKED_TYPES)

    def _negated(self, spec: _CompiledSpec, secret: bytes) -> bool:
        """비밀 전체와 처음부터 끝까지 일치하는 negative 표현식이 있으면 True"""
        for neg in spec.negative:
            m = neg.pattern.search(secret)
            if m and m.start() == 0 and m.end() == len(secret):
                return True
        return False

    @staticmethod
    def _fingerprint_material(m, primary: _CompiledPattern, secret: bytes) -> bytes:
        """지문 재료: fingerprint_groups가 있으면 그 그룹들을 NUL로 이은 값, 없으면 비밀"""
        if primary.fingerprint_groups:
            parts = [_group_bytes(m, g) for g in primary.fingerprint_groups]
            return b"\x00".join(p for p in parts if p)
        return secret


def _record_verification(extra: dict, result, secret: str) -> bool | None:
    """
    확인 결과를 탐지의 비밀 아닌 칸에 적는다 (스캔 중 확인과 finish_verification이 같은 칸을 쓴다)

    Args:
        extra: 탐지의 extra_safe_data (바꾼다)
        result: VerificationResult
        secret: 확인한 비밀 (사실 문자열에 섞였는지만 메모리에서 본다)

    Returns:
        bool | None: engine_verified 값 (확인됨 True, 거절·만료 False, 그 밖은 None)
    """
    extra["verification_state"] = result.state.value
    extra["verification_checked_at"] = result.checked_at.isoformat()
    for name, value in result.facts.items():
        if value and safe_fact_value(name, value, secrets=(secret,)) is not None:
            extra[f"verification_{name}"] = value
    if result.error_code:
        extra["verification_error"] = result.error_code
    if result.called_host:
        # 감사 기록용(노출 메타데이터에는 저장하지 않는다)
        extra["verification_called_host"] = result.called_host
    if result.state == VerificationState.VERIFIED:
        return True
    if result.state in (VerificationState.REJECTED, VerificationState.EXPIRED):
        return False
    return None


def _group_bytes(m, group: int) -> bytes:
    """그룹 바이트 (그룹 번호가 음수거나 그룹이 일치하지 않았으면 b"")"""
    if group < 0:
        return b""
    value = m.group(group)
    if value is None:
        return b""
    return value if isinstance(value, bytes) else value.encode("utf-8")


def _group_str(m, group: int) -> str:
    b = _group_bytes(m, group)
    return b.decode("utf-8", "replace")


def _aws_shape_ok(view: bytes, spans: list[tuple[int, int]], pair: bool, secret: bytes) -> bool:
    """AWS 키 조각 후보의 경계: [(비밀 구간), (식별자 구간)] 앞뒤에 토큰 문자가 붙지 않고, 쌍이면 ID·비밀 거리 512바이트
    이하, 비밀이 16진수만이 아니며, 여러 줄에 걸치면 두 줄의 들여쓰기가 같다"""
    if any((s and view[s - 1] != ord("=") and view[s - 1] in _AWS_TOKEN_CHARS) or
           (e < len(view) and view[e] in _AWS_TOKEN_CHARS) for s, e in spans):
        return False
    if pair:
        (start, end), (id_start, id_end) = spans[0], spans[1]
        if max(start - id_end, id_start - end) > 512:
            return False
        # 16진수 해시만으로는 비밀 키 쌍의 문맥이 되지 않는다
        if all(c in b"0123456789abcdefABCDEF" for c in secret):
            return False
        if view.count(b"\n", min(start, id_start), max(start, id_start)):
            prefixes = [view[view.rfind(b"\n", 0, s) + 1:s] for s in (start, id_start)]
            indents = [len(p) - len(p.lstrip(b" \t")) for p in prefixes]
            if indents[0] != indents[1]:
                return False
    return True


def _unique_pairs(pairs: list[tuple[tuple[int, int], tuple[int, int]]]) -> list[bool]:
    """AWS 쌍 후보 [(ID 구간, 비밀 구간)] 가운데 ID와 비밀이 서로 하나씩만 묶인 것(같은 순서의 참·거짓)"""
    id_links, secret_links = {}, {}
    for id_span, secret_span in pairs:
        id_links.setdefault(id_span, set()).add(secret_span)
        secret_links.setdefault(secret_span, set()).add(id_span)
    return [len(id_links[id_span]) == 1 and len(secret_links[secret_span]) == 1 for id_span, secret_span in pairs]


def _merged_spans(spans):
    """겹치거나 맞닿은 (시작, 끝) 구간을 합침"""
    merged = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged
