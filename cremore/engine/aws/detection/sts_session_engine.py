"""
탐지 경계 안에서 외부 호출 없이 크기 한도 안으로 하는 STS 구성요소(키 ID·비밀 키·세션 토큰) 결합

같은 맥락으로 보는 것은 한 JSON 객체의 직접 필드나 이어진 env·프로필·YAML 대입 줄뿐이다. 돌려주는 근거에는 세션
토큰이 아니라 keyed 지문만 담긴다.

1. 맥락 찾기: JSON이면 객체마다 직접 필드, 아니면 들여쓰기가 같은 연속 대입 줄
2. 맥락마다(대입은 ``=``와 YAML ``key: 값`` 둘 다) 키 ID·비밀 키·세션 토큰이 정확히 하나씩이고 형식이 맞으면 COMPLETE로 묶는다(키가 있으면 세션 지문)
3. 모든 ASIA 쌍에 근거를 단다: COMPLETE, AMBIGUOUS(한 맥락에 같은 종류가 여럿), UNBOUND
4. 같은 키 쌍이 위치마다 다른 결과·토큰이면 모두 AMBIGUOUS로 내린다
"""
from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass

from cremore.engine.detection.fingerprint_engine import fingerprint
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

MAX_BINDING_BYTES = 1024 * 1024
MAX_CONTEXT_BYTES = 16384
MAX_TOKEN_BYTES = 4096
# RE2는 반복 횟수를 1000으로 제한하므로 바이트 한도(MAX_TOKEN_BYTES)는 일치한 뒤에 확인한다
TOKEN_PATTERN = r"[A-Za-z0-9/+=]{16,}"
_TOKEN = re.compile(TOKEN_PATTERN.encode())
_ID = re.compile(rb"ASIA[A-Z0-9]{16}")
_SECRET = re.compile(rb"[A-Za-z0-9/+=]{40}")
_JSON_TOKENS = re.compile(rb'"(?:[^"\\]|\\.)*"|[{}\[\]:,]')
# 대입: ``KEY=값``(env·프로필) 또는 YAML ``key: 값``(콜론 뒤 공백)
_ASSIGNMENT = re.compile(rb'''[ \t]*(?:export[ \t]+)?(?P<label>[A-Za-z_][A-Za-z0-9_-]*)[ \t]*(?:=|:(?=[ \t]))[ \t]*(?:"(?P<double>[A-Za-z0-9/+=]+)"|'(?P<single>[A-Za-z0-9/+=]+)'|(?P<bare>[A-Za-z0-9/+=]+))''')


def _kind(label):
    """필드·변수 이름의 종류: 'id'·'secret'·'token', 자격증명 이름이 아니면 None"""
    label = label.lower().replace("_", "").replace("-", "")
    return {"awsaccesskeyid": "id", "accesskeyid": "id", "awssecretaccesskey": "secret",
            "secretaccesskey": "secret", "awssessiontoken": "token", "sessiontoken": "token"}.get(label)


@dataclass(frozen=True)
class _Field:
    """맥락 안의 자격증명 필드 하나(종류·값·원문 위치)"""

    kind: str
    value: bytes
    start: int
    end: int


@dataclass(frozen=True)
class BoundPair:
    """re.Match처럼 쓸 수 있는 직접 필드 쌍(원본 값은 engine 밖으로 나가지 않는다)"""
    identifier: _Field
    secret: _Field

    def group(self, number):
        """
        re.Match.group처럼 그룹 값

        Args:
            number: 1이면 키 ID, 그 밖이면 비밀 키

        Returns:
            bytes: 필드 값
        """
        return (self.identifier if number == 1 else self.secret).value

    def start(self, number):
        """
        re.Match.start처럼 그룹 시작 위치

        Args:
            number: 1이면 키 ID, 그 밖이면 비밀 키

        Returns:
            int: 원문의 시작 위치
        """
        return (self.identifier if number == 1 else self.secret).start

    def end(self, number):
        """
        re.Match.end처럼 그룹 끝 위치

        Args:
            number: 1이면 키 ID, 그 밖이면 비밀 키

        Returns:
            int: 원문의 끝 위치
        """
        return (self.identifier if number == 1 else self.secret).end


def _json_contexts(data):
    """JSON 객체마다 (시작, 끝, 직접 자격증명 필드)(크기 한도 안의 객체만, JSON이 아니면 빈 목록)"""
    try:
        json.loads(data)
    except (ValueError, RecursionError):
        logger.debug("_json_contexts: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return []
    stack, contexts = [], []
    for match in _JSON_TOKENS.finditer(data):
        token = match.group()
        if token in (b"{", b"["):
            if stack:
                stack[-1]["state"] = "done"
            stack.append({"object": token == b"{", "start": match.start(), "state": "key", "key": "", "fields": []})
        elif token in (b"}", b"]"):
            node = stack.pop()
            if node["object"] and match.end() - node["start"] <= MAX_CONTEXT_BYTES:
                contexts.append((node["start"], match.end(), node["fields"]))
        elif stack and stack[-1]["object"]:
            node = stack[-1]
            if token == b",":
                node["state"] = "key"
            elif token == b":":
                node["state"] = "value"
                kind = _kind(node["key"])
                if kind:
                    node["fields"].append(_Field(kind, b"", match.end(), match.end()))
            elif token.startswith(b'"'):
                if node["state"] == "key":
                    node["key"] = json.loads(token)
                    node["state"] = "colon"
                elif node["state"] == "value":
                    if _kind(node["key"]):
                        node["fields"][-1] = _Field(
                            _kind(node["key"]), json.loads(token).encode("utf-8", "surrogatepass"),
                            match.start() + 1, match.end() - 1)
                    node["state"] = "done"
    return contexts


def _assignment_contexts(data):
    """들여쓰기가 같은 연속 대입 줄 묶음마다 (시작, 끝, 자격증명 필드)(자격증명이 아닌 줄에서 묶음이 끊긴다)"""
    contexts, fields = [], []
    start, offset, indent = 0, 0, None

    def flush(end):
        nonlocal fields, indent
        if fields and end - start <= MAX_CONTEXT_BYTES:
            contexts.append((start, end, fields))
        fields, indent = [], None

    for line in data.splitlines(keepends=True):
        body = line.rstrip(b"\r\n")
        indentation = len(body) - len(body.lstrip(b" \t"))
        parsed, position = [], 0
        while position < len(body):
            match = _ASSIGNMENT.match(body, position)
            if match is None:
                break
            kind = _kind(match.group("label").decode("ascii"))
            if kind is None:
                break
            group = next(name for name in ("double", "single", "bare") if match.group(name) is not None)
            parsed.append(_Field(kind, match.group(group), offset + match.start(group), offset + match.end(group)))
            position = match.end()
            if position < len(body) and body[position:position + 1] not in (b" ", b"\t"):
                break
            if not body[position:].strip() or body[position:].lstrip().startswith(b"#"):
                position = len(body)
        if position != len(body) or not parsed:
            flush(offset)
        else:
            if fields and (indent != indentation or offset + len(body) - start > MAX_CONTEXT_BYTES):
                flush(offset)
            if not fields:
                start, indent = offset, indentation
            fields.extend(parsed)
        offset += len(line)
    flush(offset)
    return contexts


def bind_sessions(data, pairs, *, key, validate_secret):
    """
    구조로 묶은 추가 쌍, 안전한 근거, COMPLETE 결합의 토큰 위치를 ``(id 시작, secret 시작)`` 키로 돌려줌

    토큰 위치 맵은 COMPLETE 결합만 담는다. 호출자는 ``data``에서 원본 토큰을 잘라 가리거나, 사용자가 켠 검증에서
    확인 요청을 서명하는 데 쓴다. 반복된 모호한 재료는 다른 위치의 토큰을 물려받지 못한다. 돌려주는 ``evidence``에는
    원본 토큰이 없고 keyed 지문만 있다.

    Args:
        data: 스캔한 원문 (1MiB를 넘으면 결합하지 않는다)
        pairs: 탐지기가 찾은 쌍 목록, 항목은 (id 시작, secret 시작, id 바이트, secret 바이트)
        key: 세션 지문 키 (32바이트 미만이면 지문 없이 결합만 한다)
        validate_secret: 비밀 키 확인 함수 (None이면 생략)

    Returns:
        tuple: (추가 BoundPair 목록,
            위치 -> 근거 {'aws_session_material': COMPLETE|AMBIGUOUS|UNBOUND[, 'aws_session_fingerprint']},
            위치 -> COMPLETE 결합 토큰의 (시작, 끝))
    """
    if len(data) > MAX_BINDING_BYTES:
        return [], {}, {}
    # 1. 맥락 찾기 (JSON처럼 시작해도 JSON 맥락이 없고 첫 줄이 [프로필] 머리글이면 대입 줄로 읽는다)
    structured = data.lstrip().startswith((b"{", b"["))
    contexts = _json_contexts(data) if structured else _assignment_contexts(data)
    if structured and not contexts and re.fullmatch(rb"\[[A-Za-z0-9_+,.@ /-]{1,256}\]", data.lstrip().splitlines()[0].strip()):
        contexts = _assignment_contexts(data)
    additional = []
    complete = {}
    token_spans = {}
    token_values = {}
    # 2. 세 요소가 하나씩인 맥락만 COMPLETE로 묶기
    for start, end, fields in contexts:
        grouped = {kind: [field for field in fields if field.kind == kind] for kind in ("id", "secret", "token")}
        if not all(len(grouped[kind]) == 1 for kind in grouped):
            continue
        identifier, secret, token = (grouped[kind][0] for kind in ("id", "secret", "token"))
        if (not _ID.fullmatch(identifier.value) or not _SECRET.fullmatch(secret.value)
                or len(token.value) > MAX_TOKEN_BYTES or not _TOKEN.fullmatch(token.value)
                or (validate_secret is not None and not validate_secret(secret.value))
                or all(char in b"0123456789abcdefABCDEF" for char in secret.value)):
            continue
        pair = BoundPair(identifier, secret)
        additional.append(pair)
        position = (identifier.start, secret.start)
        complete[position] = {"aws_session_material": "COMPLETE"}
        if key and len(key) >= 32:
            complete[position]["aws_session_fingerprint"] = fingerprint(
                b"AWS_STS_SESSION_V1\x00" + identifier.value + b"\x00" + secret.value + b"\x00" + token.value, key=key)
        token_spans[position] = (token.start, token.end)
        token_values[position] = token.value
    # 3. 모든 ASIA 쌍의 근거
    all_pairs = list(pairs) + [(pair.identifier.start, pair.secret.start, pair.identifier.value, pair.secret.value) for pair in additional]
    evidence, material_positions = {}, {}
    for id_start, secret_start, identifier, secret in all_pairs:
        if not identifier.startswith(b"ASIA"):
            continue
        position = (id_start, secret_start)
        metadata = complete.get(position)
        if metadata is None:
            ambiguous = any(start <= id_start < end and start <= secret_start < end
                            and any(sum(field.kind == kind for field in fields) > 1 for kind in ("id", "secret", "token"))
                            for start, end, fields in contexts)
            metadata = {"aws_session_material": "AMBIGUOUS" if ambiguous else "UNBOUND"}
        evidence[position] = metadata
        material_positions.setdefault((identifier, secret), set()).add(position)
    # 4. 같은 키 쌍의 결과가 위치마다 다르면 모두 AMBIGUOUS
    for positions in material_positions.values():
        signatures = {(evidence[position]["aws_session_material"], token_values.get(position))
                      for position in positions}
        if len(signatures) > 1:
            for position in positions:
                evidence[position] = {"aws_session_material": "AMBIGUOUS"}
    complete_tokens = {position: span for position, span in token_spans.items()
                       if evidence[position]["aws_session_material"] == "COMPLETE"}
    return additional, evidence, complete_tokens
