"""
콘텐츠 디코더 (공개 인코딩 명세로 만듦)

자격증명은 base64 덩어리, UTF-16 파일, JSON ``\\uXXXX`` 문자열, HTML 엔티티로 이스케이프한 텍스트, Docker 설정의 auth
값처럼 인코딩한 포장 안에 커밋되는 일이 많다. 디코더마다 입력의 *디코딩한 보기*를 0개 이상 만들고, 엔진은 원본 바이트와
모든 보기를 스캔해 결과마다 그것을 드러낸 디코더를 표시한다.

구현은 각 인코딩의 공개 명세(RFC 4648 base64, Unicode UTF-16 인코딩 형식, JSON 문자열 이스케이프, HTML5의 이름·숫자
문자 참조)를 보고 Python 표준 라이브러리로 만들었다. Docker auth 해석은 docker_auth_engine에 있다.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import hashlib
import html
import logging
import re
import time
from dataclasses import dataclass, field, replace
from itertools import chain

from cremore.engine.detection.source_mapping_engine import SourceMap, substitute
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

# 디코딩할 만한 base64 구간의 최소 길이. 짧은 구간은 거의 늘 평범한 단어라 디코딩해도 일만 늘고 오탐을 부른다
_MIN_B64_RUN = 24
_MAX_B64_RUN = 8192

# 표준·URL 안전 base64 문자 집합 (RFC 4648 §4·§5)
_B64_RUN = re.compile(rb"[A-Za-z0-9+/]{%d,%d}={0,2}" % (_MIN_B64_RUN, _MAX_B64_RUN))
_B64URL_RUN = re.compile(rb"[A-Za-z0-9_-]{%d,%d}={0,2}" % (_MIN_B64_RUN, _MAX_B64_RUN))
# 줄 하나(끝의 줄바꿈 포함). 내용 끝에서는 빈 줄 하나를 더 낸다
_LINE = re.compile(rb"[^\n]*(?:\n|$)")
# 텍스트로 세는 바이트: 탭·LF·CR과 출력 가능한 ASCII(32~126)
_PRINTABLE = bytes([9, 10, 13, *range(32, 127)])

# JSON·Java·Python 형식의 ``\uXXXX``(와 ``\xXX``) 이스케이프
_UNICODE_ESCAPE = re.compile(rb"\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}")

# HTML 숫자·이름 문자 참조
_HTML_ENTITY = re.compile(rb"&(#\d+|#[xX][0-9a-fA-F]+|[A-Za-z][A-Za-z0-9]+);")


@dataclass(frozen=True)
class DecodedView:
    """입력을 디코딩한 결과와 그것을 만든 디코더"""

    data: bytes = field(repr=False)
    decoder: str
    mapping: SourceMap | None = None


def _mostly_text(data: bytes) -> bool:
    """
    바이트가 자격증명을 담을 만한 텍스트로 보이면 True (출력 가능 바이트 85% 이상)

    디코딩 결과가 대부분 제어 바이트면 거의 늘 가짜 base64 구간(평범한 글이 우연히 그 문자 집합 안에 있음)이므로 버린다.
    """

    if not data:
        return False
    printable = len(data) - len(data.translate(None, _PRINTABLE))  # 출력 가능 바이트를 지우고 남은 수를 뺀다
    return printable / len(data) >= 0.85


def _wrapped_base64(data: bytes, alphabet: bytes):
    """
    관례대로 64·76열로 줄바꿈한 base64 덩어리를 한도 안에서 겹치는 창으로 내보냄

    이웃한 줄 전체만 이어 붙인다. 이름표·빈 줄·패딩·짧은 마지막 줄·폭이 바뀌는 줄은 덩어리를 끝내므로, 따로 놓인 필드가
    하나로 이어지지 않는다. 덩어리는 패딩 없는 64·76자 줄에서만 시작하고 덩어리 밖의 줄은 상태를 바꾸지 않으므로, 그런 줄을
    정규식 한 번으로 찾아 거기서부터만 줄을 하나씩 본다. 결과는 모든 줄을 차례로 보는 것과 같다.
    """
    line_pattern = re.compile(b"[" + alphabet + b"]+={0,2}")
    start_pattern = re.compile(rb"(?m)^(?:[" + alphabet + rb"]{76}|[" + alphabet + rb"]{64})\r?$")
    position = 0
    while (start := start_pattern.search(data, position)) is not None:
        lines = []
        size = 0
        width = 0
        for match in _LINE.finditer(data, start.start()):
            line = match.group(0).removesuffix(b"\n").removesuffix(b"\r")
            valid = len(line) <= 76 and bool(line_pattern.fullmatch(line))
            if lines and valid and len(line) <= width:
                if size + len(line) > _MAX_B64_RUN:
                    yield b"".join(x[0] for x in lines), lines[0][1], lines[-1][2]
                    lines = lines[-2:]
                    size = sum(len(x[0]) for x in lines)
                lines.append((line, match.start(), match.start() + len(line)))
                size += len(line)
                if len(line) < width or line.endswith(b"="):
                    yield b"".join(x[0] for x in lines), lines[0][1], lines[-1][2]
                    lines, size, width = [], 0, 0
            else:
                if len(lines) > 1:
                    yield b"".join(x[0] for x in lines), lines[0][1], lines[-1][2]
                if valid and len(line) in (64, 76) and not line.endswith(b"="):
                    lines, size, width = [(line, match.start(), match.start() + len(line))], len(line), len(line)
                else:
                    lines, size, width = [], 0, 0
            if not lines:  # 덩어리가 끝났다. 다음 시작 줄은 이 줄 뒤에서 찾는다
                position = match.end()
                break
        else:
            if len(lines) > 1:
                yield b"".join(x[0] for x in lines), lines[0][1], lines[-1][2]
            return


def decode_base64(data: bytes):
    """Yield independent standard/URL-safe chunks with encoded source ranges.

    Never join unrelated chunks into one detector input. This iterator lets the
    caller stop decoding at an aggregate byte/view/time budget.
    """

    for alphabet, run, urlsafe in (
        ("std", _B64_RUN, False),
        ("url", _B64URL_RUN, True),
    ):
        chunks = chain(((m.group(0), m.start(), m.end()) for m in run.finditer(data)),
                       _wrapped_base64(data, b"A-Za-z0-9_-" if urlsafe else b"A-Za-z0-9+/"))
        for chunk, start, end in chunks:
            # 채움 문자를 뺀 길이가 4의 배수가 아닌 구간은 올바른 base64가 아니다. 채움 문자를 붙여 앞쪽 바이트라도 디코딩한다
            body = chunk.rstrip(b"=")
            pad = (-len(body)) % 4
            candidate = body + (b"=" * pad)
            try:
                if urlsafe:
                    decoded = base64.urlsafe_b64decode(candidate)
                else:
                    decoded = base64.b64decode(candidate, validate=True)
            except (binascii.Error, ValueError) as exc:
                logger.debug("decode_base64: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
                continue
            if _mostly_text(decoded):
                # Separate chunks must never form a fabricated key/secret pair.
                yield DecodedView(decoded, f"base64:{alphabet}",
                    SourceMap(((0, len(decoded), start, end, False),)))


def decode_utf16(data: bytes) -> list[DecodedView]:
    """
    UTF-16 콘텐츠를 UTF-8로 바꿔 ASCII 자격증명을 찾을 수 있게 함

    실제로 UTF-16으로 보이는 콘텐츠만 디코딩한다: 바이트 순서 표시(BOM)가 있거나, UTF-16 속 ASCII 텍스트처럼 NUL 바이트가
    촘촘히(앞 2048바이트의 30% 이상) 끼어 있을 때.

    Args:
        data: 스캔할 바이트

    Returns:
        list[DecodedView]: "utf16" 보기 하나, UTF-16으로 보이지 않거나 디코딩에 실패하면 빈 목록
    """

    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        try:
            text = data.decode('utf-16')
            return [_utf16_view(text, 2)]
        except UnicodeError as exc:
            logger.debug("decode_utf16: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            return []
    # BOM 없음: UTF-16으로 저장한 ASCII 텍스트의 NUL 교차 모양을 찾는다
    sample = data[:2048]
    if len(sample) < 8:
        return []
    nul = sample.count(0)
    if nul / len(sample) < 0.30:
        return []
    for enc in ("utf-16-le", "utf-16-be"):
        try:
            decoded = data.decode(enc)
        except UnicodeError as exc:
            logger.debug("decode_utf16: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            continue
        encoded = decoded.encode("utf-8", "ignore")
        if _mostly_text(encoded):
            return [_utf16_view(decoded, 0)]
    return []


def _utf16_view(text, bom):
    runs, source, output = [], bom, 0
    for character in text:
        out_size = len(character.encode('utf-8'))
        in_size = 2 if ord(character) < 0x10000 else 4
        linear = 2 if out_size == 1 else False
        if linear and runs and runs[-1][4] == 2:
            left, _, origin, _, _ = runs[-1]
            runs[-1] = (left, output + out_size, origin, source + in_size, 2)
        else:
            runs.append((output, output + out_size, source, source + in_size, linear))
        source += in_size
        output += out_size
        if len(runs) > 10000:
            raise ValueError('DECODE_TRANSFORM_LIMIT')
    return DecodedView(text.encode('utf-8'), 'utf16', SourceMap(tuple(runs)))


def decode_unicode_escape(data: bytes) -> list[DecodedView]:
    """
    ``\\uXXXX``·``\\xXX`` 이스케이프를 풂 (JSON·Java·Python 문자열 형식)

    Args:
        data: 스캔할 바이트

    Returns:
        list[DecodedView]: "unicode-escape" 보기 하나, 이스케이프가 없거나 바뀐 것이 없으면 빈 목록

    Examples:
        b"\\u0041BC" -> b"ABC"
    """

    if not _UNICODE_ESCAPE.search(data):
        return []

    def repl(m: re.Match[bytes]) -> bytes:
        token = m.group(0)
        try:
            code = int(token[2:], 16)  # noqa: FURB166 -- 리터럴 \u·\x 이스케이프 표지를 떼는 것이며 숫자 0x 접두사가 아니다
            return chr(code).encode("utf-8", "ignore")
        except ValueError as exc:
            logger.debug("decode_unicode_escape: %s handled with a fallback", type(exc).__name__, exc_info=True,
                         extra=STACK_ONLY)
            return token

    decoded, mapping = substitute(data, _UNICODE_ESCAPE, repl)
    if decoded == data:
        return []
    return [DecodedView(decoded, "unicode-escape", mapping)]


def decode_html_entities(data: bytes) -> list[DecodedView]:
    """
    HTML 숫자·이름 문자 참조를 풂 (HTML5 명세)

    Args:
        data: 스캔할 바이트

    Returns:
        list[DecodedView]: "html-entity" 보기 하나, 참조가 없거나 바뀐 것이 없으면 빈 목록

    Examples:
        b"a&amp;b" -> b"a&b"
    """

    if not _HTML_ENTITY.search(data):
        return []
    try:
        decoded, mapping = substitute(data, _HTML_ENTITY,
            lambda match: html.unescape(match.group().decode('ascii')).encode('utf-8'))
    except UnicodeError as exc:
        logger.debug("decode_html_entities: %s handled with a fallback", type(exc).__name__, exc_info=True,
                     extra=STACK_ONLY)
        return []
    if decoded == data:
        return []
    return [DecodedView(decoded, "html-entity", mapping)]




#: 스캔하는 덩어리마다 이 순서로 적용하는 디코더
TEXT_DECODERS = (
    decode_base64,
    decode_utf16,
    decode_unicode_escape,
    decode_html_entities,
)


class DecodedViews(list):
    complete = True
    reasons = ()


def decoded_views(data: bytes, max_depth: int = 2, *, decoders=TEXT_DECODERS,
                  max_views=256, max_bytes=32 * 1024 * 1024, seconds=2.0) -> list[DecodedView]:
    """
    ``data``의 디코딩한 보기를 ``max_depth`` 겹까지 모두 만듦

    깊이를 제한해 조작한 입력(base64의 base64의 …)이 끝없는 작업을 일으키지 못하게 하면서도 흔한 한 겹·두 겹 포장은
    잡는다. 값과 원본 구간이 모두 같은 보기는 다시 넣지 않는다. 같은 값의 서로 다른 원본 위치는 보존한다.

    Args:
        data: 원본 바이트
        max_depth: 최대 중첩 깊이
        decoders: 적용할 순수 디코더 목록. 기본값은 공개 텍스트 인코딩이다.

    Returns:
        list[DecodedView]: 원본·서로와 겹치지 않는 모든 보기, 없으면 빈 목록
    """

    views = DecodedViews()
    seen = set()
    frontier = [(DecodedView(data, ''), 0)]
    deadline, total = time.monotonic() + seconds, 0

    def partial(reason):
        views.complete = False
        views.reasons = (reason,)
        return views

    while frontier:
        current, depth = frontier.pop()
        if depth >= max_depth:
            continue
        for decoder in decoders:
            if time.monotonic() >= deadline:
                return partial('DECODE_TIME_LIMIT')
            try:
                for view in decoder(current.data):
                    if time.monotonic() >= deadline:
                        return partial('DECODE_TIME_LIMIT')
                    if not view.data or view.data == current.data:
                        continue
                    mapping = view.mapping
                    if depth:
                        mapping = replace(mapping, parent=current.mapping) if mapping and current.mapping else None
                    origin = mapping.project(0, len(view.data)) if mapping else (None, None, 'unmapped')
                    identity = (hashlib.sha256(view.data).digest(), origin)
                    if identity in seen:
                        continue
                    if len(views) >= max_views or total + len(view.data) > max_bytes:
                        return partial('DECODE_OUTPUT_LIMIT')
                    seen.add(identity)
                    total += len(view.data)
                    view = replace(view, mapping=mapping,
                        decoder=current.decoder + '>' + view.decoder if depth else view.decoder)
                    views.append(view)
                    frontier.append((view, depth + 1))
            except ValueError as exc:
                if str(exc) != 'DECODE_TRANSFORM_LIMIT':
                    raise
                return partial('DECODE_TRANSFORM_LIMIT')
    return views
