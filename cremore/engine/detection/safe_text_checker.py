"""
SaaS·클라우드 사실 문자열의 길이 제한과 비밀 선별 (검증·엔진 재귀 없이)

원본과 제한된 디코딩 보기를 훑어 알려진 비밀·연동 서비스 토큰·카탈로그 SECRET 모양이 하나라도 보이면 문자열을 통째로
뺀다. 자격증명을 잘라서 남기는 일은 없다.
"""

from __future__ import annotations

import logging
import re
from functools import lru_cache
from urllib.parse import unquote

from cremore.engine.detection.detection_model import PatternRole
from cremore.engine.detection.docker_auth_engine import decode_docker_auth
from cremore.engine.detection.rule_catalog_engine import builtin_definitions
from cremore.engine.detection.slack_message_rule_engine import slack_message_definitions
from cremore.engine.detection.slack_rule_engine import slack_definitions
from cremore.engine.detection.text_decoder_engine import TEXT_DECODERS, decoded_views
from cremore.utils.logger import STACK_ONLY
from cremore.utils.regex import compile_bytes

logger = logging.getLogger(__name__)

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
# 넓은 대체 패턴: 카탈로그의 완전한 일치로 가릴 수 없는 일부·초과 길이의 활성 계열과 폐기된 브라우저 세션 자격증명도 잡는다
_SLACK_SENSITIVE = re.compile(rb"(?:xoxe[-.]|xwfp-|xox[cd]-)[A-Za-z0-9%+/=-]{10,}")
# Slack·Notion·Okta·Vault는 이 제품이 직접 연동하는 서비스라 그 토큰이 SaaS·클라우드 응답이나
# 증거 줄에 섞일 수 있다. 탐지 결과는 만들지 않고, 사실·증거 문자열에서만 걸러낸다.
_INTEGRATION_SECRETS = re.compile(
    rb"(?:xox[baprs]-[A-Za-z0-9-]{10,}|xapp-\d-[A-Z0-9]+-\d+-[a-f0-9]{64}"
    rb"|hooks\.slack(?:-gov)?\.com/(?:services|triggers|workflows|commands)/[A-Za-z0-9_/-]{16,}"
    rb"|ntn_[A-Za-z0-9]{40,48}|secret_[A-Za-z0-9]{43}"
    rb"|[Ss][Ss][Ww][Ss][ \t]+00[A-Za-z0-9_-]{20,}"
    rb"|hv[sbr]\.[A-Za-z0-9_-]{24,})")
MAX_FACT_LENGTH = 2048
_MAX_VIEWS = 16
_MAX_DEPTH = 3


@lru_cache(maxsize=1)
def _fact_patterns():
    """내장 탐지기별 (키워드, 경계를 뗀 SECRET 표현식, IDENTIFIER·REQUIRED 표현식) 묶음 (한 번만 컴파일)"""
    return tuple((tuple(k.lower().encode() for k in definition.catalog.keywords),
                  tuple(compile_bytes(_fact_expression(p.expr)) for p in definition.patterns if p.role == PatternRole.SECRET),
                  tuple(compile_bytes(p.expr) for p in definition.patterns
                        if p.role in (PatternRole.IDENTIFIER, PatternRole.REQUIRED)))
                 # 룰 OFF는 본문 탐지를 끌 뿐 표시 이름 등에 비밀을 저장할 권한이 아니다.
                 for definition in builtin_definitions() + slack_definitions() + slack_message_definitions()
                 # 형식 없는 ID·비밀번호 후보 룰(idpw-*)은 사실 선별에서 모두 뺀다. 이 룰들은 검증 함수(복잡도·코드
                 # 참조·예시 거르기)에 기대는데 사실 선별은 정규식만 돌려 넓은 이름표가 제목·이름을 비밀로 오인해
                 # 가리기 때문이다. 기본 설치의 사실 선별 동작을 이 룰 도입 전과 똑같이 유지한다.
                 # 경로 조건이 있는 규칙(config/master.key의 32자 hex)은 그 파일 안에서만 비밀 모양이다
                 if not definition.catalog.id.startswith("idpw-")
                 and not (definition.match_policy or {}).get("path"))


def _fact_expression(expr):
    # 콘텐츠 경계 조건은 소스 코드의 오탐을 피하려는 것이다. 메타데이터 필드는 이름표가 가장자리에 붙었다는 이유만으로
    # 토큰을 남길 수 없으므로 경계를 뗀다
    for boundary in ("[^A-Za-z0-9_-]", "[^A-Za-z0-9_~.-]", "[^A-Za-z0-9_.~-]",
                     "[^A-Za-z0-9._~+/=-]"):
        expr = expr.removeprefix("(?:^|" + boundary + ")").removesuffix("(?:$|" + boundary + ")")
    return expr


def safe_fact_text(value: object, *, secrets: tuple[str, ...] = ()) -> str | None:
    """
    짧은 사실 문자열을 통째로 남기거나 뺌 (자격증명을 잘라 남기지 않는다)

    필드 이름이 허용된 것이어도 SaaS·클라우드 응답은 믿을 수 없다. 원본과 제한된 디코딩 보기에서 알려진 인증 재료와 카탈로그
    모양을 걸러낸다. 검증·저장·원문 로그는 없다.

    Args:
        value: SaaS·클라우드 응답 등에서 온 값
        secrets: 이 값에 들어 있으면 안 되는 비밀 원문 (메모리 안에서 비교만 한다)

    Returns:
        str | None: 안전하면 value 그대로, 문자열이 아니거나 길이·제어 문자·비밀 검사에 걸리면 None
    """
    return _safe_text(value, secrets, _fact_patterns())


def safe_fact_value(name: str, value: object, *, secrets: tuple[str, ...] = ()) -> str | None:
    """
    검증 사실 하나를 남기거나 뺌 — 권한 목록(scopes)은 쉼표로 나눈 항목마다 본다

    "api, read_repository"처럼 짧은 권한 이름을 쉼표로 이은 글은 이름표·구분자·값 모양의 규칙에 통째로 걸릴 수 있다. 항목이
    모두 안전하면 목록을 그대로 남긴다(항목 하나라도 걸리면 뺀다).

    Args:
        name: 사실 이름
        value: 값
        secrets: 이 값에 들어 있으면 안 되는 비밀 원문

    Returns:
        str | None: 안전하면 value 그대로, 아니면 None
    """
    if name == "scopes" and isinstance(value, str) and "," in value and len(value) <= MAX_FACT_LENGTH:
        items = [item.strip() for item in value.split(",")]
        return value if all(item and safe_fact_text(item, secrets=secrets) is not None for item in items) else None
    return safe_fact_text(value, secrets=secrets)


def safe_evidence_text(value: str) -> str | None:
    """
    탐지기가 문맥으로 가린 뒤의 증거 문자열에서 민감한 대체 계열만 걸러냄

    활성 카탈로그 일치는 이미 코드 문맥 규칙으로 가려졌다. 메타데이터용 패턴을 다시 적용하면 정상 소스 코드까지 숨긴다.

    Args:
        value: 가린 증거 줄

    Returns:
        str | None: 안전하면 value 그대로, 아니면 None
    """
    return _safe_text(value, (), ())


def _safe_text(value, secrets, patterns):
    """원본과 디코딩 보기(최대 16개·깊이 3)를 훑어 안전하면 value, 비밀이 보이거나 한도를 넘으면 None"""
    if not isinstance(value, str) or len(value) > MAX_FACT_LENGTH or _CONTROL.search(value):
        return None
    try:
        pending = [(value.encode("utf-8"), 0)]
        known = tuple(s.encode("utf-8") for s in secrets if s)
    except UnicodeError as exc:
        logger.debug("_safe_text: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return None
    seen = set()
    while pending:
        view, depth = pending.pop()
        if view in seen:
            continue
        if len(seen) >= _MAX_VIEWS or len(view) > MAX_FACT_LENGTH * 4:
            return None
        seen.add(view)
        if any(secret in view for secret in known):
            return None
        if _SLACK_SENSITIVE.search(view) or _INTEGRATION_SECRETS.search(view):
            return None
        lowered = view.lower()
        for keywords, candidates, required in patterns:
            if keywords and not any(k in lowered for k in keywords):
                continue
            if any(pattern.search(view) for pattern in candidates) and all(p.search(view) for p in required):
                return None
        views = decoded_views(view, decoders=(*TEXT_DECODERS, _docker_view),
                              max_views=_MAX_VIEWS, max_bytes=MAX_FACT_LENGTH * 4)
        if not views.complete:
            return None
        decoded = [item.data for item in views]
        decoded.append(unquote(view.decode("utf-8", "replace")).encode("utf-8"))
        for child in decoded:
            if child not in seen:
                if depth >= _MAX_DEPTH:
                    return None
                pending.append((child, depth + 1))
    return value


def _docker_view(data):
    """같은 사실 검사를 Docker registry에 주입해 모듈 간 역참조를 없앤다."""
    return decode_docker_auth(data, registry_filter=safe_fact_text)
