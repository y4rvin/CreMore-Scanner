"""
kubeconfig 문맥의 오프라인 해석 (클라이언트가 아니다: 경로·플러그인·서버는 쓰지 않고 그대로 둔다)

저장해도 안전한 것은 ``contexts`` 결과뿐이다. ``parse_kubeconfig``는 비밀이 든 일시적인 문서를 돌려준다. YAML은 제한된
구조의 부분 집합만 읽는다: 앵커·태그·병합 키·JSON이 아닌 흐름 컬렉션·여러 줄 따옴표 스칼라는 추측하지 않고 거절한다.
일반 PRIVATE_KEY 탐지는 이 선택적 문맥 해석과 무관하게 돈다.

엔진은 문맥을 해석할 때마다 후보 개수·바이트 예산을 먼저 잡고, 직접 부르는 쪽은 이 모듈의 구조 한도로 제한된다.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import logging
import re

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, rsa

from cremore.engine.detection.fingerprint_engine import fingerprint
from cremore.engine.detection.public_key_engine import MAX_KEY_BYTES, private_public_key
from cremore.engine.detection.safe_text_checker import safe_fact_text
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

MAX_CONTEXT_BYTES = 1024 * 1024
MAX_LINES = 8192
MAX_NODES = 4096
MAX_DEPTH = 16
MAX_ENTRIES = 128
_PAIR = re.compile(r'''^("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[A-Za-z0-9_.-]+):(?:[ ]+(.*)|$)''')
# 일반 설정 YAML의 이름표: 위 꼴에 더해 경로·공백·기호가 든 평문 이름(OpenAPI ``/api/v1/x:``, 주석 키 ``a.io/b:``)
_PLAIN_PAIR = re.compile(r'''^("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[A-Za-z0-9_.-]+|[^\s"'#:\[\]{},&*!|>%@`?-](?:[^:#\r\n]*[^\s:#])?):(?:[ ]+(.*)|$)''')
_BLOCK = re.compile(r"[|>](?:[1-9][+-]?|[+-][1-9]?|)")
# 태그 붙은 블록 문자열(``!vault |`` — Ansible 암호문, ``!Sub |`` — CloudFormation): 일반 설정 YAML에서 값은 해석하지 않는다
_TAGGED_BLOCK = re.compile(r"![^\s]*[ \t]+([|>](?:[1-9][+-]?|[+-][1-9]?|))")
# 문서 경계 줄(``---``·``...``): 여러 문서 YAML(Kubernetes 매니페스트·Spring 프로필)은 문서마다 따로 읽는다
_DOCUMENT_MARK = re.compile(r"^(?:---|\.\.\.)[ \t]*(?:#[^\r\n]*)?\r?$", re.MULTILINE)
_ERRORS = (ValueError, TypeError, UnicodeError, RecursionError, OverflowError,
           UnsupportedAlgorithm, InvalidSignature, x509.ExtensionNotFound, x509.DuplicateExtension)


def _unique(pairs):
    """중복 키와 병합 키(<<)를 거절하는 object_pairs_hook"""
    result = {}
    for key, value in pairs:
        if key in result or key == "<<":
            raise ValueError("AKS_KUBECONFIG_DUPLICATE_FIELD")
        result[key] = value
    return result


def _comment(text):
    """따옴표 밖에 있는 줄 끝 # 주석을 뗌 (닫히지 않은 따옴표는 ValueError)"""
    quote = None
    escape = False
    for index, char in enumerate(text):
        if escape:
            escape = False
        elif quote == '"' and char == "\\":
            escape = True
        elif quote:
            if char == quote:
                quote = None
        elif char in "\"'":
            quote = char
        elif char == "#" and (not index or text[index - 1].isspace()):
            return text[:index].rstrip()
    if quote:
        raise ValueError
    return text.rstrip()


def _scalar(text, *, plain_words=False):
    """제한된 YAML 스칼라 하나를 값으로 (JSON 흐름·작은따옴표·null·bool·숫자·평문, 그 밖은 ValueError)

    plain_words: 일반 설정 YAML. yes·no·on·off를 그 글자 그대로 읽는다(GitHub Actions의 ``on:`` 등), 태그 붙은 값
        (``!Ref X``·``!reference [...]``)과 JSON이 아닌 한 줄 흐름 컬렉션(``[main]``·``{a: b}``)은 해석하지 않고 null로,
        평문 안의 ``&&``·``!=``(GitHub Actions 식)는 글자로 읽는다. kubeconfig는 기본값대로 모두 거절한다
    """
    if not text:
        return None
    if plain_words and text[0] == "!":
        return None
    if text.startswith(('"', "[", "{")):
        try:
            return json.loads(text, object_pairs_hook=_unique)
        except json.JSONDecodeError:
            if plain_words and text[0] in "[{" and _flow_closed(text):
                return None
            raise
    if text.startswith("'"):
        if not re.fullmatch(r"'(?:[^']|'')*'", text):
            raise ValueError
        return text[1:-1].replace("''", "'")
    if (text[0] in "&*!%@`|>" or (not plain_words and re.search(r"(?:^|\s)[&*!]", text))
            or ": " in text or text in {"---", "...", "<<"}):
        raise ValueError
    if text in {"null", "Null", "NULL", "~"}:
        return None
    if text.lower() in {"true", "false"}:
        return text.lower() == "true"
    if text.lower() in {"yes", "no", "on", "off"}:
        if plain_words:
            # 자격증명 이름도 값도 아니라 어느 판으로 읽든 찾는 것이 같다
            return text
        raise ValueError  # YAML 1.1과 1.2의 해석이 달라 이름을 다른 값으로 바꿔 읽지 않는다
    if re.fullmatch(r"[-+]?\d+(?:\.\d+)?", text):
        return float(text) if "." in text else int(text)
    return text


def _flow_closed(text):
    """한 줄 흐름 컬렉션의 괄호가 그 줄 안에서 닫히는지(따옴표 안은 빼고 센다)"""
    depth, quote = 0, None
    for index, char in enumerate(text):
        if quote:
            if char == quote:
                quote = None
        elif char in "\"'":
            quote = char
        elif char in "[{":
            depth += 1
        elif char in "]}":
            depth -= 1
            if depth == 0:
                return index == len(text) - 1
            if depth < 0:
                return False
    return False


def documents(text):
    """여러 문서 YAML의 문서마다 (시작, 끝) 글자 자리. 경계 줄과 내용 없는(빈 줄·주석뿐인) 문서는 뺀다"""
    spans, begin = [], 0
    for mark in _DOCUMENT_MARK.finditer(text):
        spans.append((begin, mark.start()))
        begin = mark.end()
    spans.append((begin, len(text)))
    return [(left, right) for left, right in spans
            if any(line.strip() and not line.lstrip().startswith("#") for line in text[left:right].splitlines())]


def _yaml(text, *, allow_numeric_keys=False):
    """제한된 YAML 부분 집합을 dict·list로 해석 (블록 스칼라는 JSON 문자열로 바꿔 읽고, 그 밖의 형식은 ValueError)

    allow_numeric_keys: 일반 설정 YAML — 숫자 키를 받고 yes·no·on·off를 글자 그대로 읽는다(_scalar의 plain_words)
    """
    plain = allow_numeric_keys
    pairs = _PLAIN_PAIR if plain else _PAIR
    lines = text.splitlines()
    if len(lines) > MAX_LINES:
        raise ValueError
    tokens = []
    index = 0
    while index < len(lines):
        line = lines[index]
        index += 1
        indent = len(line) - len(line.lstrip(" "))
        if "\t" in line[:len(line) - len(line.lstrip())]:
            raise ValueError
        body = _comment(line[indent:])
        if not body:
            continue
        if body == "---" and not tokens:
            continue
        sequence = body == "-" or body.startswith("- ")
        content = body[2:].lstrip() if sequence else body
        level = indent + 2 if sequence else indent
        pair = pairs.fullmatch(content)
        marker = pair.group(2) if pair else None
        tagged = _TAGGED_BLOCK.fullmatch(marker) if marker and plain else None
        if tagged:
            marker = tagged.group(1)
        if marker and _BLOCK.fullmatch(marker):
            start = index
            while index < len(lines) and (not lines[index].strip() or
                    len(lines[index]) - len(lines[index].lstrip(" ")) > level):
                index += 1
            raw = lines[start:index]
            explicit = next((int(c) for c in marker if c.isdigit()), None)
            block_indent = level + explicit if explicit else next(
                (len(value) - len(value.lstrip(" ")) for value in raw if value.strip()), level + 1)
            if any(value.strip() and len(value) - len(value.lstrip(" ")) < block_indent for value in raw):
                raise ValueError
            parts = [value[block_indent:] if value.strip() else "" for value in raw]
            value = ""
            for n, part in enumerate(parts):
                value += part
                folded = (marker[0] == ">" and part and not part.startswith(" ")
                          and n + 1 < len(parts) and parts[n + 1] and not parts[n + 1].startswith(" "))
                value += " " if folded else "\n"
            if "-" in marker:
                value = value.rstrip("\n")
            elif "+" not in marker:
                value = value.rstrip("\n") + ("\n" if parts else "")
            content = pair.group(1) + ": " + ("null" if tagged else json.dumps(value))
        if sequence:
            tokens.append((indent, "-"))
            if content:
                tokens.append((level, content))
        else:
            tokens.append((indent, content))
    if not tokens or len(tokens) > MAX_NODES:
        raise ValueError
    position = 0

    def node(indent, depth):
        nonlocal position
        if depth > MAX_DEPTH or position >= len(tokens) or tokens[position][0] != indent:
            raise ValueError
        is_list = tokens[position][1] == "-"
        if not is_list and not pairs.fullmatch(tokens[position][1]):
            value = _scalar(tokens[position][1], plain_words=plain)
            position += 1
            return value
        result = [] if is_list else {}
        while position < len(tokens) and tokens[position][0] == indent:
            body = tokens[position][1]
            if is_list:
                if body != "-":
                    break
                position += 1
                value = node(tokens[position][0], depth + 1) if position < len(tokens) and tokens[position][0] > indent else None
                result.append(value)
            else:
                pair = pairs.fullmatch(body)
                if not pair:
                    break
                name = _scalar(pair.group(1), plain_words=plain)
                # General application YAML may contain numeric tenant keys.
                # Kubeconfig callers keep the original string-only default.
                valid_key = isinstance(name, str) or (allow_numeric_keys and type(name) in (int, float))
                if not valid_key or name in result or name == "<<":
                    raise ValueError
                position += 1
                tail = pair.group(2)
                if tail:
                    value = _scalar(tail, plain_words=plain)
                elif position < len(tokens) and (tokens[position][0] > indent or
                        tokens[position] == (indent, "-")):
                    value = node(tokens[position][0], depth + 1)
                else:
                    value = None
                result[name] = value
        return result

    result = node(tokens[0][0], 0)
    if position != len(tokens):
        raise ValueError
    return result


def _parse_kubeconfig(data):
    """
    kubeconfig를 일시적인 문서로 해석 (I/O·오류 문구·YAML 실행 없음)

    결과에는 비밀이 들어 있으므로 저장하지 않는다. kind: Config·apiVersion: v1이어야 하고 users·clusters·contexts 항목의
    이름이 겹치지 않아야 한다.

    Args:
        data: kubeconfig 바이트 또는 문자열 (최대 1 MiB)

    Returns:
        dict: 해석한 문서, 형식·크기·깊이·노드 수 한도에 걸리면 {}
    """
    if not isinstance(data, (bytes, str)) or not 1 <= len(data) <= MAX_CONTEXT_BYTES:
        return {}
    try:
        text = data.decode("utf-8-sig") if isinstance(data, bytes) else data.lstrip("\ufeff")
        if len(text.encode("utf-8")) > MAX_CONTEXT_BYTES or "\x00" in text:
            return {}
        parsed = json.loads(text, object_pairs_hook=_unique) if text.lstrip().startswith("{") else _yaml(text)
        pending = [(parsed, 0)]
        count = 0
        while pending:
            value, depth = pending.pop()
            count += 1
            if depth > MAX_DEPTH or count > MAX_NODES:
                return {}
            if isinstance(value, dict):
                pending.extend((item, depth + 1) for item in value.values())
            elif isinstance(value, list):
                pending.extend((item, depth + 1) for item in value)
        if not isinstance(parsed, dict) or parsed.get("kind") != "Config" or parsed.get("apiVersion") != "v1":
            return {}
        for collection, field in (("users", "user"), ("clusters", "cluster"), ("contexts", "context")):
            entries = parsed.get(collection)
            if entries is None:
                entries = []
            if not isinstance(entries, list) or len(entries) > MAX_ENTRIES:
                return {}
            names = set()
            for entry in entries:
                if (not isinstance(entry, dict) or not isinstance(entry.get("name"), str)
                        or not entry["name"] or entry["name"] in names or not isinstance(entry.get(field), dict)):
                    return {}
                names.add(entry["name"])
        return parsed
    except _ERRORS as exc:
        logger.debug("parse_kubeconfig: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return {}


def _pem(value):
    """PEM 값을 앞뒤 공백을 뗀 ASCII 바이트로 (비었거나 MAX_KEY_BYTES를 넘으면 ValueError)"""
    if not isinstance(value, (bytes, str)) or not 1 <= len(value) <= MAX_KEY_BYTES:
        raise ValueError
    value = value.encode("ascii") if isinstance(value, str) else value
    return value.strip()


def _certificate(value):
    """PEM 인증서 하나를 읽음 (형식이 정확히 맞지 않으면 ValueError)"""
    raw = _pem(value)
    if not re.fullmatch(rb"-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----", raw):
        raise ValueError
    return x509.load_pem_x509_certificate(raw)


def _spki(public):
    """공개키 SubjectPublicKeyInfo DER의 SHA-256"""
    return hashlib.sha256(public.public_bytes(serialization.Encoding.DER,
                                              serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()


def _certificate_facts(cert):
    """인증서의 공개 사실: SPKI SHA-256과 인증서 SHA-256"""
    return {"spki_sha256": _spki(cert.public_key()),
            "client_certificate_sha256": cert.fingerprint(hashes.SHA256()).hex()}


def _proof(private_key, client_cert):
    """개인키가 클라이언트 인증서의 공개키와 짝인지 증명 (맞으면 (개인키 PEM, 인증서), 아니면 ValueError)"""
    raw = _pem(private_key)
    if not re.fullmatch(rb"-----BEGIN ((?:RSA |EC |DSA |)PRIVATE KEY)-----\s+[A-Za-z0-9+/=\r\n]+-----END \1-----", raw):
        raise ValueError
    # RSA 구성요소 검증(소수 판정 등)은 크기를 확인한 뒤로 미룬다
    key = serialization.load_pem_private_key(raw, password=None, unsafe_skip_rsa_key_validation=True)
    if isinstance(key, rsa.RSAPrivateKey) and key.key_size > 8192:
        raise ValueError
    if isinstance(key, dsa.DSAPrivateKey):
        if key.key_size > 3072:
            raise ValueError
        numbers = key.private_numbers()
        params = numbers.public_numbers.parameter_numbers
        if pow(params.g, numbers.x, params.p) != numbers.public_numbers.y:
            raise ValueError
        public = numbers.private_key().public_key()
    else:
        public = private_public_key(key)
    cert = _certificate(client_cert)
    if _spki(public) != _spki(cert.public_key()):
        raise ValueError
    return raw, cert


def _inline(value):
    """base64 client-*-data 값을 PEM 바이트로 (공백은 무시)"""
    if not isinstance(value, str) or not 1 <= len(value) <= MAX_KEY_BYTES * 2:
        raise ValueError
    raw = base64.b64decode("".join(value.split()), validate=True)
    return _pem(raw)


def _inline_key_document(data, *, reserve=None):
    """인라인 클라이언트 키(client-key-data)를 담은 문서만 해석 (엔진이 스캔하는 모든 항목에 부른다)"""
    # shortcut: JSON·YAML 이스케이프로 쓴 키 이름은 해석하지 않는다. kubectl은 이름을 그대로 쓴다
    marker = b"client-key-data" if isinstance(data, bytes) else "client-key-data"
    if not isinstance(data, (bytes, str)) or marker not in data:
        return {}
    if reserve is not None:
        reserve(len(data) if isinstance(data, bytes) else len(data.encode("utf-8")))
    return _parse_kubeconfig(data)


def private_key_views(data, *, reserve=None):
    """
    엔진에 넘길 일시적인 PEM 전체 보기 (이 바이트는 절대 저장하지 않는다)

    일반 base64 디코딩은 독립된 덩어리를 줄바꿈으로 이어, YAML 블록 문자열 입력에서 PEM 표지를 쪼개거나 지문을 바꿀 수
    있다. 그래서 client-key-data를 따로 풀어 키 전체를 보기 하나로 준다.

    Args:
        data: 스캔할 바이트 또는 문자열
        reserve: 엔진의 후보 예산 함수 (없으면 예산 없이)

    Returns:
        list[bytes]: 겹치지 않는 PEM 개인키 바이트, 없으면 빈 목록
    """
    parsed = _inline_key_document(data, reserve=reserve)
    views = []
    for row in parsed.get("users") or []:
        try:
            raw = _inline(row["user"].get("client-key-data"))
            if raw not in views:
                views.append(raw)
        except (*_ERRORS, binascii.Error) as exc:
            logger.debug("private_key_views: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            continue
    return views


def contexts(data, *, key=None, reserve=None):
    """
    엔진의 PEM 지문을 개인키로 증명한 안전한 kubeconfig 문맥에 대응시킴

    개인키가 클라이언트 인증서의 공개키와 짝일 때만 문맥을 만든다. 이름표(user·context·cluster)와 인증서 subject는
    safe_fact_text를 통과할 때만 넣는다.

    Args:
        data: 스캔할 바이트 또는 문자열
        key: 설치 지문 키 (엔진 지문과 같은 키)
        reserve: 엔진의 후보 예산 함수

    Returns:
        dict: 개인키 지문 -> 문맥 목록(spki_sha256·client_certificate_sha256·basis와 선택적 subject·user·context·cluster,
        지문당 최대 128개), 해당 문서가 아니면 빈 dict
    """
    parsed = _inline_key_document(data, reserve=reserve)
    if not parsed:
        return {}
    clusters = {row["name"] for row in parsed.get("clusters") or []}
    bindings = {}
    for row in parsed.get("contexts") or []:
        context = row["context"]
        if isinstance(context.get("user"), str) and isinstance(context.get("cluster"), str) and context["cluster"] in clusters:
            bindings.setdefault(context["user"], []).append((row["name"], context["cluster"]))
    result = {}
    for row in parsed.get("users") or []:
        try:
            user = row["user"]
            private_key, certificate = _inline(user.get("client-key-data")), _inline(user.get("client-certificate-data"))
            raw, cert = _proof(private_key, certificate)
            secret_text = raw.decode("ascii")
            secrets = (secret_text, user["client-key-data"], user["client-certificate-data"],
                       *secret_text.splitlines()[1:-1], *certificate.decode("ascii").splitlines()[1:-1],
                       *(value for name, value in user.items() if name in {"token", "password"} and isinstance(value, str)))
            facts = {**_certificate_facts(cert), "basis": "KUBECONFIG_PRIVATE_KEY_CERTIFICATE"}
            subject = safe_fact_text(cert.subject.rfc4514_string(), secrets=secrets)
            if subject:
                facts["subject"] = subject
            entries = result.setdefault(fingerprint(raw, key=key), [])
            for context, cluster in bindings.get(row["name"], [(None, None)]):
                labels = {name: clean for name, value in (("user", row["name"]), ("context", context), ("cluster", cluster))
                          if (clean := safe_fact_text(value, secrets=secrets))}
                entries.append({**facts, **labels})
                if len(entries) >= MAX_ENTRIES:
                    del entries[MAX_ENTRIES:]
                    break
        except (*_ERRORS, binascii.Error) as exc:
            logger.debug("contexts: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            continue
    return result
