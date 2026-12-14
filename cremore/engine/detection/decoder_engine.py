"""콘텐츠 디코더의 조립 경계.

1. 공개 텍스트 인코딩을 정해진 순서로 푼다.
2. Docker 자격증명 보기에는 SaaS·클라우드 사실 문자열 검사를 주입한다.
3. 중첩 깊이와 중복 제거는 순수 디코더에 맡긴다.
"""

import re

from cremore.engine.detection.docker_auth_engine import decode_docker_auth as _docker
from cremore.engine.detection.safe_text_checker import safe_fact_text
from cremore.engine.detection.source_mapping_engine import SourceMap, substitute
from cremore.engine.detection.text_decoder_engine import (
    TEXT_DECODERS,
    DecodedView,
)
from cremore.engine.detection.text_decoder_engine import (
    decoded_views as _decoded_views,
)


def decode_docker_auth(data: bytes) -> list[DecodedView]:
    """registry에 비밀이 남지 않게 검사하며 Docker 보기를 만든다.

    Args:
        data: 스캔할 원본 바이트.

    Returns:
        list[DecodedView]: Docker 자격증명 보기.
    """
    return _docker(data, registry_filter=safe_fact_text)


# JSON 문자열에 넣은 JSON(로그 본문·HAR postData·Postman 본문 ``{\\"password\\":\\"…\\"}``)의 이스케이프
_JSON_ESCAPE = re.compile(rb'\\(["\\/])')
_JSON_ESCAPED_KEY = re.compile(rb'\\"[ \t]*:')
#: 한계: 이스케이프가 이보다 많은 보기는 풀지 않는다(풀지 않은 보기는 정규식만 본다 — 덜 검사로 두지 않는다)
JSON_ESCAPE_LIMIT = 10000


def decode_json_escapes(data: bytes) -> list[DecodedView]:
    """
    JSON 문자열 안 JSON의 ``\\"``·``\\\\``·``\\/``를 푼 보기. ``\\":`` 꼴(이스케이프된 JSON 키)이 있을 때만

    Args:
        data: 스캔할 바이트

    Returns:
        list[DecodedView]: "json-escape" 보기 하나, 없거나 너무 많으면 빈 목록

    Examples:
        b'"{\\"password\\":\\"x\\"}"' -> b'"{"password":"x"}"'
    """
    if not _JSON_ESCAPED_KEY.search(data) or len(_JSON_ESCAPE.findall(data)) > JSON_ESCAPE_LIMIT:
        return []
    decoded, mapping = substitute(data, _JSON_ESCAPE, lambda match: match.group(1))
    return [DecodedView(decoded, "json-escape", mapping)] if decoded != data else []


DECODERS = (*TEXT_DECODERS, decode_docker_auth, decode_json_escapes)


def decoded_views(data: bytes, max_depth: int = 2, *, text_views=None, **limits) -> list[DecodedView]:
    """원본과 겹치지 않는 텍스트·Docker 보기를 정해진 깊이까지 만든다.

    Args:
        data: 원본 바이트.
        max_depth: 최대 중첩 깊이.
        text_views: Lazy native decoder callable yielding (decoder, bytes, source-map runs).
            없으면 Python 디코더. 순서·깊이·중복 제거는 어느 쪽이든 여기서 같게 한다.

    Returns:
        list[DecodedView]: 기존 디코더 순서의 보기.
    """
    if text_views is None:
        return _decoded_views(data, max_depth, decoders=DECODERS, **limits)

    def native_text(current: bytes):
        return (DecodedView(view, decoder, SourceMap(tuple(runs)))
                for decoder, view, runs in text_views(current))

    return _decoded_views(data, max_depth, decoders=(native_text, decode_docker_auth, decode_json_escapes), **limits)
