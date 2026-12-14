"""Bounded, offline credential extraction using sibling configuration fields.

No global secret-length threshold is lowered. Only SMTP password scalars and
explicit Naver client-ID/secret pairs receive these additional structural rules.
Values are transient and must be sanitized by the detection engine.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from cremore.engine.detection import kubeconfig_view_engine as yaml_subset
from cremore.engine.detection.idpw_candidate_engine import _config_value_ok, _value_ok

PASSWORD_RULE_ID = 'idpw-password-assignment-v1'
SECRET_RULE_ID = 'idpw-secret-assignment-v1'
MAX_BYTES = 256 * 1024
MAX_TOKENS = 20000
MAX_DEPTH = 32
MAX_CANDIDATES = 4096
_JSON_TOKEN = re.compile(r'"(?:[^"\\]|\\.)*"|[{}\[\]]')
_HOST = re.compile(r'(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z0-9-]{2,63}\Z')
_PLACEHOLDER = re.compile(r'(?:sample|example|dummy|test|placeholder|changeme)[_0-9-]*\Z', re.IGNORECASE)
_NAVER_ID = re.compile(r'[A-Za-z0-9_-]{12,128}\Z')
_NAVER_SECRET = re.compile(r'[A-Za-z0-9_-]{8,128}\Z')


@dataclass(frozen=True)
class ConfigLiteral:
    value: bytes = field(repr=False)
    line: int
    basis: str
    catalog_id: str
    start: int
    end: int


@dataclass
class ConfigResult:
    candidates: list[ConfigLiteral]
    complete: bool = True


def _smtp_password(mapping):
    if not isinstance(mapping, dict):
        return None
    host, port = mapping.get('host'), mapping.get('port')
    username, password = mapping.get('username'), mapping.get('password')
    if (not isinstance(host, str) or not _HOST.fullmatch(host)
            or type(port) is not int or port not in (25, 465, 587, 2525)
            or not isinstance(username, str) or any(c.isspace() for c in username)
            or not _value_ok(username.encode('utf-8'), lo=1, hi=256, label_words=False)
            or not isinstance(password, str) or ' ' not in password
            or password != password.strip() or any(c.isspace() and c != ' ' for c in password)):
        return None
    value = password.encode('utf-8')
    if (not _config_value_ok(value) or len(password.replace(' ', '')) < 12
            or set(password) <= set('*•xX. ')):
        return None
    return value


def _smtp_yaml(text, offset):
    # Reuse the existing strict, non-constructing YAML subset parser. Unsupported
    # aliases and duplicate fields are never guessed; each document of a stream is read alone.
    result = []
    for begin, end in yaml_subset.documents(text):
        result += _smtp_document(text[begin:end], offset + len(text[:begin].encode('utf-8')), text.count('\n', 0, begin))
    return result


def _smtp_document(text, offset, line_base):
    parsed = yaml_subset._yaml(text, allow_numeric_keys=True)
    stack = []
    result = []
    for line, source_line in enumerate(text.splitlines(keepends=True), line_base + 1):
        line_start = offset
        offset += len(source_line.encode('utf-8'))
        raw = source_line.rstrip('\r\n')
        indent = len(raw) - len(raw.lstrip(' '))
        body = yaml_subset._comment(raw[indent:])
        if not body:
            continue
        while stack and stack[-1][0] >= indent:
            stack.pop()
        pair = yaml_subset._PLAIN_PAIR.fullmatch(body)
        if pair is None:
            stack.append((indent, None))
            continue
        name = yaml_subset._scalar(pair.group(1), plain_words=True)
        path = [key for _, key in stack]
        parent = parsed
        for key in path:
            parent = parent.get(key) if isinstance(parent, dict) and key is not None else None
        if (name == 'password' and path and path[-1] in ('mail', 'smtp')
                and pair.group(2) and isinstance(parent, dict)):
            value = _smtp_password(parent)
            scalar = yaml_subset._scalar(pair.group(2), plain_words=True)
            if value is not None and scalar == parent.get('password'):
                start = line_start + len(raw[:indent + pair.start(2)].encode('utf-8'))
                end = line_start + len(raw[:indent + pair.end(2)].encode('utf-8'))
                result.append(ConfigLiteral(value, line, 'SMTP_CONFIG_PASSWORD', PASSWORD_RULE_ID, start, end))
        # Retain scalar ancestors too: text inside a block scalar cannot acquire
        # the sibling context of a real configuration object elsewhere.
        stack.append((indent, name))
        if len(result) > MAX_CANDIDATES:
            raise ValueError('CONFIG_LITERAL_LIMIT')
    return result


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('DUPLICATE_JSON_FIELD')
        result[key] = value
    return result


def _naver_pair(fields):
    identifier = fields.get('NaverClientID')
    secret = fields.get('NaverClientSecret')
    if identifier is None or secret is None:
        return None
    identity = identifier[0]
    value, line, start, end = secret
    if (not _NAVER_ID.fullmatch(identity) or not _NAVER_SECRET.fullmatch(value)
            or _PLACEHOLDER.fullmatch(identity) or _PLACEHOLDER.fullmatch(value)
            or not _value_ok(value.encode('utf-8'), lo=8, hi=128)
            or not (any(c.isalpha() for c in value) and any(c.isdigit() for c in value))):
        return None
    return ConfigLiteral(value.encode('utf-8'), line, 'NAVER_CLIENT_SECRET_PAIR', SECRET_RULE_ID, start, end)


def _naver_json(text, offset):
    # Validate the entire JSON first; token positions below only recover exact
    # sibling string fields and line numbers, not a second permissive grammar.
    json.loads(text, object_pairs_hook=_unique)
    stack = []
    result = []
    line = 1
    previous_end = 0
    for count, token in enumerate(_JSON_TOKEN.finditer(text), 1):
        if count > MAX_TOKENS:
            raise ValueError('CONFIG_TOKEN_LIMIT')
        line += text.count('\n', previous_end, token.start())
        offset += len(text[previous_end:token.start()].encode('utf-8'))
        start = offset
        offset += len(token.group().encode('utf-8'))
        previous_end = token.end()
        value = token.group()
        if value in ('{', '['):
            if stack:
                stack[-1]['pending'] = None
            stack.append({'kind': value, 'fields': {}, 'pending': None})
            if len(stack) > MAX_DEPTH:
                raise ValueError('CONFIG_DEPTH_LIMIT')
        elif value in ('}', ']'):
            frame = stack.pop()
            if frame['kind'] == '{':
                candidate = _naver_pair(frame['fields'])
                if candidate is not None:
                    result.append(candidate)
        elif stack and stack[-1]['kind'] == '{':
            frame = stack[-1]
            decoded = json.loads(value)
            pending = frame['pending']
            if pending and text[pending[1]:token.start()].strip() == ':':
                if pending[0] in ('NaverClientID', 'NaverClientSecret'):
                    frame['fields'][pending[0]] = (decoded, line, start, offset)
                frame['pending'] = None
            else:
                frame['pending'] = (decoded, token.end())
        if len(result) > MAX_CANDIDATES:
            raise ValueError('CONFIG_LITERAL_LIMIT')
    return result


def config_literals(data, filename, *, enabled):
    suffix = PurePosixPath(filename.split('?', 1)[0].split('#', 1)[0]).suffix.lower()
    smtp = suffix in ('.yaml', '.yml') and PASSWORD_RULE_ID in enabled
    naver = suffix == '.json' and SECRET_RULE_ID in enabled
    if not (smtp or naver):
        return ConfigResult([])
    # Unrelated configuration need not pay for structural parsing or acquire a
    # new incomplete status from a parser whose specific context is absent.
    if smtp and not (b'password' in data and (b'mail' in data or b'smtp' in data)):
        return ConfigResult([])
    if naver and not (b'NaverClient' in data or b'\\u' in data):
        return ConfigResult([])
    if len(data) > MAX_BYTES:
        return ConfigResult([], False)
    try:
        text = data.decode('utf-8-sig')
        offset = 3 if data.startswith(b'\xef\xbb\xbf') else 0
        return ConfigResult(_smtp_yaml(text, offset) if smtp else _naver_json(text, offset))
    except (ValueError, TypeError, UnicodeError, RecursionError, MemoryError, OverflowError):
        return ConfigResult([], False)
