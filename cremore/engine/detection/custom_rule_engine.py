"""
운영자가 만든 정규식 규칙을 탐지 엔진 정의로 바꿈

사용자 규칙은 운영자가 대시보드에서 넣는 SECRET 표현식 하나다. 내장 카탈로그와 함께 돌지만 일치 결과는 합성 SaaS·클라우드
``custom``, 규칙에서 나온 자격증명 유형, 운영자가 정한 심각도로 보고하며 SaaS·클라우드가 검증한 자격증명으로 보고하지 않는다.
패턴은 RE2 안전(전후방 탐색·역참조 없음)·길이 제한·사소한 입력과 일치하지 않음을 검사해, 부주의한 규칙 하나가
설치 전체를 결과로 뒤덮지 못하게 한다.
"""

from __future__ import annotations

import hashlib
import logging
import re as _re
from dataclasses import dataclass

from cremore.engine.detection.detection_engine import DetectionEngine, EngineConfig
from cremore.engine.detection.detection_model import (
    CatalogEntry,
    Definition,
    DetectorInput,
    PatternDef,
    PatternRole,
    ResourceRef,
)
from cremore.engine.detection.false_positive_checker import FPPolicy
from cremore.utils.logger import STACK_ONLY
from cremore.utils.regex import USING_RE2, compile_bytes

logger = logging.getLogger(__name__)

MAX_PATTERN_LENGTH = 1000
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
# 등급을 고정하지 않고 회사의 위험도 기준(요소 넷·점수·조건 규칙)으로 정하는 규칙의 severity 값
AUTO = "AUTO"
# 규칙이 고를 수 있는 자격증명 유형(위험도 요소 — risk_score_engine.CONDITIONS의 식별자만 뺀 여덟, 비면 자체 서비스)
RULE_KINDS = ("cloud", "source", "private_key", "database", "payment", "custom", "saas", "other")
# 규칙이 찾는 값의 종류(내장 탐지기·운영자 규칙 공통): 규칙 목록의 유형 열
CATEGORIES = ("token", "apikey", "secret", "account", "privkey", "conn", "webhook", "other")
_UNSAFE = _re.compile(r"\(\?[=!<]|\(\?P=|\\[1-9]")

# google-re2는 필수 의존성이고, 선형 시간 일치 덕분에 운영자가 만든 패턴을 믿을 수 없는 콘텐츠에 돌려도 안전하다.
# 확장 모듈을 불러오지 못하면 표준 라이브러리로 대체되는데, 거기서는 (a+)+b 같은 패턴이 worker를 멈출 수 있다.
# 내장 탐지기는 검토를 거쳤지만 운영자 패턴은 아니므로, 그 보장이 조용히 깨진 채 역추적 엔진에서 돌리지 않고 거절한다.
_NO_RE2 = "the regex engine that bounds matching time is unavailable; custom rules are refused"
_TRIVIAL = (b"", b" ", b"\n", b"x", b"=", b"://", b"the quick brown fox")
_MARKER = "CREMORE_SYNTHETIC_A1B2C3D4"
_MARKER_2 = "CREMORE_SYNTHETIC_E5F6G7H8"

# 대시보드에서 운영자가 기대 결과를 저장할 수 있는 합성 예제. 표지는 모두 합성값이고 실제 자격증명 모양은 없다
FIXTURES: dict[str, str] = {
    "SYNTHETIC_TOKEN": f"token = {_MARKER}\n",
    "SYNTHETIC_ID_ONLY": f"client_id = {_MARKER}\n",
    "DUPLICATE_LOCATIONS": f"token = {_MARKER}\n# elsewhere\ntoken = {_MARKER}\n",
    "STRUCTURED_MULTIPLE": f'{{"token": "{_MARKER}", "secret": "{_MARKER_2}"}}\n',
    "EXCLUDED_CONTEXT": f"example token = {_MARKER}  # test fixture, sample only\n",
    "NEUTRAL_TEXT": "The quick brown fox jumps over the lazy dog. Release notes v1.2.3.\n",
}
FIXTURE_DEFAULT_EXPECTED = {fid: fid not in ("SYNTHETIC_ID_ONLY", "NEUTRAL_TEXT") for fid in FIXTURES}


class RuleError(ValueError):
    """규칙이 안전하지 않거나 탐지기로 쓸 수 없음"""


def custom_credential_type(identity: str) -> str:
    """
    바뀌지 않는 규칙 신원(또는 굳어진 예전 이름 별칭)을 자격증명 유형 코드로 바꿈

    규칙 이름을 고쳐도 탐지 결과의 유형이 갈라지지 않도록 이름이 아니라 신원의 해시로 만든다.

    Args:
        identity: 규칙 신원 (규칙 UUID 문자열, 예전 규칙은 이름)

    Returns:
        str: "CUSTOM_RULE_" 뒤에 신원 SHA-256을 대문자 16진수로 붙인 코드
    """
    return "CUSTOM_RULE_" + hashlib.sha256(identity.encode("utf-8")).hexdigest().upper()


def rule_credential_type(rule) -> str:
    """
    규칙이 탐지 결과에 남기는 자격증명 유형 코드

    저장해 둔 별칭이 있으면 그대로 쓰고, 새 규칙은 UUID에서 신원을 만든다(UUID가 없으면 이름).

    Args:
        rule: 사용자 규칙

    Returns:
        str: 자격증명 유형 코드
    """
    return rule.credential_type or custom_credential_type(str(rule.id) if rule.id else rule.name)


def rule_detection_policy(rule) -> dict:
    """
    운영자 규칙이 탐지·보존하는 근거를 바꾸는 필드

    Args:
        rule: 사용자 규칙

    Returns:
        dict: pattern·keywords·scope_sources·include_globs·exclude_globs·exclude_words 값
    """
    return {key: getattr(rule, key) for key in (
        "pattern", "keywords", "scope_sources", "include_globs", "exclude_globs", "exclude_words")}


def validate_rule(rule) -> None:
    """
    규칙이 컴파일하고 실행해도 안전한지 검사

    Args:
        rule: 사용자 규칙

    Raises:
        RuleError: 이름·유형·심각도·분류·키워드·범위 목록·예제 기대값·패턴 중 하나라도 맞지 않을 때
    """

    name = (rule.name or "").strip()
    if not name or len(name) > 128:
        raise RuleError("name is required (at most 128 characters)")
    if rule.rule_type != "regex":
        raise RuleError("rule_type must be 'regex'")
    if rule.severity not in (*SEVERITIES, AUTO):
        raise RuleError(f"severity must be one of {', '.join((*SEVERITIES, AUTO))}")
    if rule.credential_kind is not None and rule.credential_kind not in RULE_KINDS:
        raise RuleError(f"credential_kind must be one of {', '.join(RULE_KINDS)}")
    if rule.verification is not None:
        from cremore.engine.detection.custom_rule_verifier_engine import validate

        try:
            rule.verification = validate(rule.verification)
        except ValueError as exc:
            raise RuleError(str(exc)) from None
    if rule.category is not None and rule.category not in CATEGORIES:
        raise RuleError(f"category must be one of {', '.join(CATEGORIES)}")
    if len(rule.keywords) > 32 or any(not isinstance(k, str) or not k.strip() or len(k) > 64 for k in rule.keywords):
        raise RuleError("keywords must be up to 32 non-empty strings")
    for field in ("scope_sources", "include_globs", "exclude_globs", "exclude_words", "provider_candidates",
                  "content_kinds"):
        values = getattr(rule, field)
        if len(values) > 32 or any(not isinstance(v, str) or len(v) > 256 for v in values):
            raise RuleError(f"{field} must be up to 32 strings")
    # 허용 source는 복사한 목록이 아니라 콘텐츠 source registry에서 읽는다(목록·메시지는 같다). 탐지 엔진을 import할 때
    # SaaS·클라우드 source 모듈을 끌어오지 않도록 여기서 import한다(규칙을 검증하는 API는 어차피 그 모듈을 불러온다).
    from cremore.engine.source.source_contract_model import SOURCE_TYPES

    allowed = (*SOURCE_TYPES, "inline")
    if any(s not in allowed for s in rule.scope_sources):
        raise RuleError(f"scope_sources may only contain {', '.join(allowed)}")
    for fixture in rule.fixture_tests:
        if (not isinstance(fixture, dict) or not isinstance(fixture.get("id"), str)
                or fixture["id"] not in FIXTURES or not isinstance(fixture.get("expected"), bool)):
            raise RuleError("fixture_tests entries must be {id: <known fixture>, expected: bool}")
    _validate_pattern(rule.pattern)
    if rule.purpose == "public_id":
        import hashlib

        from cremore.engine.log_source.log_fields_engine import public_rule

        try:
            public_rule({"purpose": "public_id", "pattern": rule.pattern,
                         "digest": "sha256:" + hashlib.sha256(rule.pattern.encode()).hexdigest()})
        except ValueError:
            raise RuleError("public_id rules require exactly one capture group") from None


def _validate_pattern(expr: str) -> None:
    """
    운영자 정규식 패턴이 안전한지 검사

    1. 비어 있지 않은 문자열인지 확인
    2. 선형 시간 일치를 보장하는 RE2 엔진이 있는지 확인 (없으면 거절)
    3. 길이 제한 확인
    4. 전후방 탐색·역참조를 쓰지 않는지 확인
    5. 컴파일되는지 확인
    6. 사소한 입력(빈 문자열 포함)과 일치하지 않는지 확인

    Args:
        expr: 정규식 패턴

    Raises:
        RuleError: 패턴이 비었거나 위 검사 중 하나에 걸릴 때
    """
    # 1. 비어 있지 않은 문자열인지
    if not isinstance(expr, str) or not expr.strip():
        raise RuleError("pattern is required")
    # 2. RE2가 없으면 역추적 엔진에서 운영자 패턴을 돌리게 되므로 거절
    if not USING_RE2:
        raise RuleError(_NO_RE2)
    # 3. 길이 제한
    if len(expr) > MAX_PATTERN_LENGTH:
        raise RuleError(f"pattern must be at most {MAX_PATTERN_LENGTH} characters")
    # 4. 전후방 탐색·역참조
    if _UNSAFE.search(expr):
        raise RuleError("pattern must not use lookaround or backreferences (RE2-safe expressions only)")
    # 5. 컴파일
    try:
        compiled = compile_bytes(expr)
    except Exception as exc:  # re·re2가 각자의 오류 형식을 던진다
        logger.debug("validate_pattern: operation could not complete", exc_info=True, extra=STACK_ONLY)
        raise RuleError(f"pattern does not compile: {type(exc).__name__}") from exc
    # 6. 사소한 입력과의 일치
    for noise in _TRIVIAL:
        m = compiled.search(noise)
        if m is not None and (m.end() - m.start()) > 0:
            raise RuleError("pattern matches trivial input; it would flag almost anything")
        if m is not None and noise == b"":
            raise RuleError("pattern matches the empty string")


def rule_definition(rule) -> Definition:
    """
    검사를 마친 규칙을 컴파일할 수 있는 탐지 정의로 바꿈

    Args:
        rule: validate_rule을 통과한 사용자 규칙

    Returns:
        Definition: custom SaaS·클라우드·낮은 신뢰도의 카탈로그 항목과 SECRET 패턴 하나
    """

    if rule.purpose != "secret":
        raise RuleError("public_id rules are not secret detection definitions")
    compiled = compile_bytes(rule.pattern)
    named_secret = compiled.group_index("secret") >= 1
    pattern = PatternDef(
        expr=rule.pattern,
        role=PatternRole.SECRET,
        secret_group="secret" if named_secret else "",
        # 이름 있는 그룹도 위치 그룹도 없으면 일치 전체가 값이다
        whole_match=not named_secret and compiled.num_groups() == 0,
    )
    return Definition(
        catalog=CatalogEntry(
            id=f"custom-{rule.id}" if rule.id else f"custom-{custom_credential_type(rule.name)[-12:]}",
            name=rule.name,
            provider="custom",
            credential_type=rule_credential_type(rule),
            description=rule.description or "Operator-authored rule.",
            keywords=tuple(k.lower() for k in rule.keywords),
            match_strategy="operator rule",
            source_url="",
            provenance="operator",
            custom=True,
            confidence="low",
        ),
        patterns=(pattern,),
        detector_name=f"CustomRule:{rule.name}",
    )


def excluded_by_words(rule, line: str) -> bool:
    """
    줄에 규칙의 제외 단어가 있는지 확인 (대소문자 무시)

    Args:
        rule: 사용자 규칙
        line: 가린 줄

    Returns:
        bool: 제외 단어가 하나라도 있으면 True
    """
    lowered = (line or "").lower()
    return any(w and w.lower() in lowered for w in rule.exclude_words)


@dataclass(frozen=True)
class RuleTestResult:
    """규칙 샘플 시험 결과"""

    matched: bool


def evaluate_rule_sample(rule, sample: str) -> RuleTestResult:
    """
    규칙 하나만 샘플에 돌려 봄

    오탐 신호가 있는 결과도 남겨(retain=True) 운영자가 패턴 자체의 동작을 보게 하고, 제외 단어는 그대로 적용한다.

    Args:
        rule: 사용자 규칙 (여기서 다시 검사한다)
        sample: 시험할 텍스트

    Returns:
        RuleTestResult: 제외 단어에 걸리지 않은 일치가 하나라도 있으면 matched=True
    """

    validate_rule(rule)
    if rule.purpose == "public_id":
        return RuleTestResult(matched=bool(compile_bytes(rule.pattern).search(sample.encode("utf-8"))))
    engine = DetectionEngine(EngineConfig(fp_policy=FPPolicy(retain=True)), definitions=[rule_definition(rule)])
    detections = engine.scan(DetectorInput(data=sample.encode("utf-8"), resource=ResourceRef(source_type="inline")))
    matched = any(not excluded_by_words(rule, d.redacted_line) for d in detections)
    return RuleTestResult(matched=matched)
