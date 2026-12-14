"""Bounded lexical/structural credential extraction; never execute target code.

Values exist only in this transient boundary. Positions are UTF-8 byte offsets.
Syntax evidence is not proof that a credential is issued, valid, or used at runtime.
"""

from __future__ import annotations

import ast
import base64
import binascii
import csv
import html
import itertools
import json
import re
import tomllib
import unicodedata
from array import array
from bisect import bisect_left, bisect_right
from dataclasses import dataclass, field, replace
from pathlib import PurePosixPath

from cremore.engine.detection import kubeconfig_view_engine as yaml_subset
from cremore.engine.detection.auth_material_engine import HEADER_PREFIX
from cremore.engine.detection.false_positive_checker import _is_sequential
from cremore.engine.detection.idpw_candidate_engine import (
    _value_ok,
    credential_words,
    is_ui_credential_field,
)

PASSWORD = 'idpw-password-assignment-v1'
SECRET = 'idpw-secret-assignment-v1'
MAX_BYTES = 256 * 1024
MAX_LEXICAL_BYTES = 2 * 1024 * 1024
MAX_NODES = 20000
MAX_DEPTH = 32
MAX_CANDIDATES = 4096
INDEX_POLICY = 'authentication-context-v1'
_STR = r'''"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|`(?:\\.|[^`\\\r\n])*`'''
_JS_KINDS = frozenset({'.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.html', '.htm'})
# 문자열·주석 밖의 낱말이 참조(변수·상수·형식)인 언어. GraphQL도 값 자리의 맨 낱말은 형식·열거 이름이다
_CODE_KINDS = frozenset({'.cs', '.java', '.go', '.rb', '.kt', '.scala', '.graphql', '.gql',
                         '.c', '.h', '.cc', '.cpp', '.cxx', '.hh', '.hpp', '.rs'})
# 같은 규칙을 스크립트에도. 컴포넌트·PHP 파일은 ``<script>``·``<?php`` 블록만 코드로 보고 바깥 마크업의 글은 건드리지 않는다.
# HTML은 본문이 글이라 넣지 않는다.
_SCRIPT_KINDS = frozenset({'.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.vue', '.svelte', '.php'})
# 스크립트는 정규식 리터럴(``/"/``)이 따옴표를 열어 뒤의 문자열·코드를 뒤집지 않게 그것도 글로 친다
_SCRIPT_TOKEN = re.compile(
    rb'[=(:,!&|?;{}\[]\s*/(?![/*])(?:\\.|\[(?:\\.|[^\]\\\r\n])*\]|[^/\\\r\n\[])+/'
    rb'|//[^\r\n]*|/\*[\s\S]*?(?:\*/|\Z)|\#[^\r\n]*'
    rb'|`(?:\\[\s\S]|[^`\\])*(?:`|\Z)'
    rb'|"(?:\\[\s\S]|[^"\\])*(?:"|\Z)|\x27(?:\\[\s\S]|[^\x27\\])*(?:\x27|\Z)')
_SCRIPT_BLOCK = {
    '.vue': re.compile(rb'<script\b[^>]*>([\s\S]*?)(?:</script\s*>|\Z)', re.IGNORECASE),
    '.svelte': re.compile(rb'<script\b[^>]*>([\s\S]*?)(?:</script\s*>|\Z)', re.IGNORECASE),
    '.php': re.compile(rb'<\?(?:php\b|=)?([\s\S]*?)(?:\?>|\Z)'),
}
_NONCODE_TOKEN = re.compile(
    rb'//[^\r\n]*|/\*[\s\S]*?(?:\*/|\Z)|\#[^\r\n]*'
    rb'|"""[\s\S]*?(?:"""|\Z)|\x27\x27\x27[\s\S]*?(?:\x27\x27\x27|\Z)'
    rb'|@"(?:""|[^"])*(?:"|\Z)|`[^`]*(?:`|\Z)'
    rb'|"(?:\\[\s\S]|[^"\\])*(?:"|\Z)|\x27(?:\\[\s\S]|[^\x27\\])*(?:\x27|\Z)')
# Rust: 줄 주석, 블록 주석의 시작(블록 주석은 겹칠 수 있어 _noncode_ranges가 짝을 센다), 날 문자열(``r#"…"#``·``br"…"``),
# 문자열·바이트 문자열·C 문자열, 문자 리터럴(``'é'``처럼 UTF-8 여러 바이트인 글자, ``'\u{1F600}'``). 수명 표기(``'a``)는
# 닫는 따옴표가 없으니 글자가 아니다
_RUST_TOKEN = re.compile(
    rb'//[^\r\n]*|/\*'
    rb'|(?<![A-Za-z0-9_])[bc]?r(#*)"[\s\S]*?(?:"\1|\Z)'
    rb'|(?:(?<![A-Za-z0-9_])[bc])?"(?:\\[\s\S]|[^"\\])*(?:"|\Z)'
    rb'|(?:(?<![A-Za-z0-9_])b)?\x27(?:[^\x27\\\r\n\x80-\xff]|[\xc2-\xf4][\x80-\xbf]{1,3}'
    rb'|\\(?:[nrt\\0\x27"]|x[0-9A-Fa-f]{2}|u\{[0-9A-Fa-f_]{1,8}\}))\x27')
_RUST_BLOCK = re.compile(rb'/\*|\*/')
_JS_TOKEN = re.compile(
    r'(?P<comment>//[^\r\n]*|/\*[\s\S]*?(?:\*/|\Z))'
    r'|(?P<regex>(?<=[=(:,])\s*/(?:\\[^\r\n]|\[(?:\\.|[^\]\\\r\n])*\]|[^/\\[\r\n])+/[a-z]*)'
    rf'|(?P<string>{_STR})'
    r'|(?<![\w$.-])(?P<key>[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*[:=](?!=|>)')
_JSON_TOKEN = re.compile(r'"(?:[^"\\]|\\.)*"|[{}\[\]]')
_ASSIGN = re.compile(r'''(?<![\w.-])(?P<key>[A-Za-z_][A-Za-z0-9_.-]*)["']?\s*[:=]\s*(?P<tail>[^\r\n]*)''')
_TS_TYPED = re.compile(r'[A-Za-z_$][\w$.]*(?:<[^<>=\r\n]{0,64}>)?(?:\[\])*'
                       r'(?:[ \t]*\|[ \t]*[A-Za-z_$][\w$.]*(?:\[\])*)*[ \t]*=(?![=>])[ \t]*')
_ENV_ITEM = re.compile(r'''["']?([A-Za-z_][A-Za-z0-9_]*)=([^\s"']+)["']?''')
_DEFAULT = re.compile(r'\$\{[A-Za-z_][A-Za-z0-9_]*(?::?-|:)([^${}\r\n]+)\}\Z')
# Authorization 헤더 값, 또는 따옴표로 시작하는 ``"Basic <base64>`` 문자열(``expectedAuthorization = "Basic …"``·
# ``eq('Basic …')``). 어느 쪽이든 base64가 ``user:password``로 풀려야 후보가 된다 — 풀리는 것 자체가 구조 근거다.
_BASIC = re.compile((r'''(?:''' + HEADER_PREFIX + r'''|["'`])(?i:Basic)[ \t]+([A-Za-z0-9+/]{8,4096}={0,2})(?:$|[^A-Za-z0-9+/=])''').encode())


class _TextIndex:
    """Sparse character-to-byte offsets and newline positions for one input."""

    def __init__(self, text, data):
        self.characters, self.deltas = array('I'), array('I')
        delta = 0
        for match in re.finditer(r'[^\x00-\x7f]', text):
            delta += len(match[0].encode('utf-8')) - 1
            self.characters.append(match.start())
            self.deltas.append(delta)
        self.newlines = array('I', (match.start() for match in re.finditer(b'\n', data)))

    def offset(self, position):
        index = bisect_left(self.characters, position)
        return position + (self.deltas[index - 1] if index else 0)

    def line(self, position):
        return bisect_left(self.newlines, position) + 1


def _naver_context(fields, path=()):
    names = {re.sub('[^a-z0-9]', '', str(k).lower()): v for k, v in fields.items()}
    named = names.get('naverclientid')
    contextual = any(re.sub('[^a-z0-9]', '', str(p).lower()) in
                     {'naver', 'naverauth', 'naveroauth', 'naverlogin'} for p in path)
    identifier = named if named is not None else names.get('clientid') if contextual else None
    return (isinstance(identifier, str) and bool(re.fullmatch(r'[A-Za-z0-9_-]{12,128}', identifier))
            and _value_ok(identifier.encode(), lo=12, hi=128, label_words=False)
            and not re.fullmatch(r'(?:sample|example|dummy|test|placeholder|changeme)[_0-9-]*', identifier, re.IGNORECASE))


def _auth_context(fields):
    names = {str(k).lower(): v for k, v in fields.items()}
    username = names.get('user', names.get('username'))
    endpoint = next((names[k] for k in ('host', 'server', 'url', 'dsn') if k in names), None)
    return (isinstance(username, str) and isinstance(endpoint, str)
            and _value_ok(username.encode(), lo=1, hi=256, label_words=False)
            and not endpoint.startswith(('$', '{{'))
            and (bool(re.match(r'(?:jdbc:)?[A-Za-z][A-Za-z0-9+.-]*://', endpoint))
                 or bool(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.:-]{2,253}', endpoint))))


@dataclass(frozen=True)
class Literal:
    value: bytes = field(repr=False)
    line: int
    basis: str
    catalog_id: str
    start: int
    end: int
    index_eligible: bool = False
    span_kind: str = 'exact'


@dataclass
class Analysis:
    candidates: list[Literal] = field(default_factory=list)
    complete: bool = True
    reasons: set[str] = field(default_factory=set)
    strict_assignments: bool = False
    python_strings: list[tuple[int, int]] | None = None
    # Python 원문의 글자 구간(문자열·바이트·f-string의 글자 조각, 따옴표 포함)의 시작과 그때까지의 가장 먼 끝.
    # 그 밖(주석 빼고)은 코드다
    python_text: tuple[list[int], list[int]] | None = field(default=None, repr=False)
    # 줄을 품은 Python 문자열의 안쪽 구간(겹치지 않음): 문자열 글 속 대입(``"password=…"``)을 읽는 곳
    python_embedded: list[tuple[int, int]] = field(default_factory=list, repr=False)
    python_spans: object = field(default=None, repr=False)  # 위 둘을 처음 물을 때 만드는 함수
    python_lines: array | None = field(default=None, repr=False)
    python_comments: dict[int, int] = field(default_factory=dict, repr=False)
    structured_spans: tuple[list[int], list[int]] | None = field(default=None, repr=False)
    # 해석한 YAML의 값 자리(``키: 값``의 값·블록 문자열·목록 항목 글). 그 글 속의 대입은 일반 글처럼 후보다
    yaml_values: object = field(default_factory=list, repr=False)  # 바이트 자리 목록, 또는 그것을 처음 물을 때 만드는 함수
    comment_ranges: list[tuple[int, int]] = field(default_factory=list)
    noncode_ranges: list[tuple[int, int]] | None = None
    # 어휘 구간은 처음 쓸 때 만든다(코드 참조 거르기가 묻지 않는 파일은 훑지 않는다)
    noncode_kind: str | None = None
    kubectl: bool | None = None
    kubectl_command: tuple | None = field(default=None, repr=False)  # 마지막으로 읽은 셸 명령 (시작, 끝, 경로 자리들)
    text_index: _TextIndex | None = field(default=None, repr=False)
    # The file reads as a table of user-facing text (a locale or message file), whether or not it parsed.
    message_file: bool = False
    # A gettext catalog (.po, .pot, compiled .mo): the format holds interface text only.
    translation_catalog: bool = False
    # *key field name -> distinct UUID values assigned to it in this file (filled on first use)
    uuid_key_values: dict[str, int] = field(default_factory=dict, repr=False)


def _noncode_ranges(data, kind):
    """Conservative lexical regions for a reference filter, not a language parser."""
    if (kind not in _CODE_KINDS and kind not in _SCRIPT_KINDS) or len(data) > MAX_LEXICAL_BYTES:
        return None
    if kind == '.rs':
        ranges, cursor = [], 0
        while (token := _RUST_TOKEN.search(data, cursor)) is not None:
            start, end = token.span()
            if token[0] == b'/*':
                depth, end = 1, len(data)
                for mark in _RUST_BLOCK.finditer(data, token.end()):
                    depth += 1 if mark[0] == b'/*' else -1
                    if not depth:
                        end = mark.end()
                        break
            if len(ranges) >= MAX_NODES:
                return None
            ranges.append((start, end))
            cursor = end
        return ranges
    # Do not classify Ruby heredoc/percent-literal contents as executable code.
    if kind == '.rb' and re.search(rb'<<[-~]?|%[qQwW]', data):
        return None
    if kind == '.php' and b'<<<' in data:  # heredoc·nowdoc 본문은 글이다
        return None
    lexer = _SCRIPT_TOKEN if kind in _SCRIPT_KINDS else _NONCODE_TOKEN
    block = _SCRIPT_BLOCK.get(kind)
    spans = [m.span(1) for m in block.finditer(data)] if block else [(0, len(data))]
    ranges, cursor = [], 0
    for left, right in spans:
        if left > cursor:
            ranges.append((cursor, left))  # 블록 밖 마크업
        for token in lexer.finditer(data, left, right):
            if len(ranges) >= MAX_NODES:
                return None
            ranges.append(token.span())
        cursor = right
    if block and cursor < len(data):
        ranges.append((cursor, len(data)))
    return ranges


def _noncode(analysis, data):
    if analysis.noncode_kind is not None:
        analysis.noncode_ranges = _noncode_ranges(data, analysis.noncode_kind)
        analysis.noncode_kind = None
    return analysis.noncode_ranges


def _outside_noncode(analysis, data, start, end):
    ranges = _noncode(analysis, data)
    if ranges is None:
        return False
    index = bisect_right(ranges, (start, MAX_LEXICAL_BYTES + 1)) - 1
    return index < 0 or ranges[index][1] <= start


def _span_index(spans):
    """Sorted span starts and, for each, the farthest end so far: containment by bisect even when spans nest."""
    spans = sorted(spans)
    return [left for left, _ in spans], list(itertools.accumulate((right for _, right in spans), max))


def _contained(index, start, end):
    starts, reach = index
    position = bisect_right(starts, start) - 1
    return position >= 0 and reach[position] >= end


def _python_spans(analysis):
    if analysis.python_spans is not None:
        analysis.python_text, analysis.python_embedded = analysis.python_spans()
        analysis.python_spans = None
    return analysis.python_text


def _line_starts(analysis, data):
    """Where each Python physical line starts (after ``\\r\\n``, ``\\r`` or ``\\n``, as the tokenizer counts lines)."""
    if analysis.python_lines is None:
        analysis.python_lines = array('I', itertools.accumulate(map(len, data.splitlines(keepends=True)), initial=0))
    return analysis.python_lines


def _python_comment(analysis, data, start):
    """Whether ``start`` follows a ``#`` on its line that no string literal holds: the rest of that line is a comment."""
    starts = _line_starts(analysis, data)
    line = bisect_right(starts, start) - 1
    comment = analysis.python_comments.get(line)
    if comment is None:
        # 가까운 ``#``이 글자 밖이면 바로 주석이다(``#``이 든 문자열이 많은 긴 줄을 처음부터 훑지 않는다)
        near = data.rfind(b'#', max(starts[line], start - 256), start)
        if near >= 0 and not _contained(_python_spans(analysis), near, near + 1):
            return True
        left = starts[line]
        right = starts[line + 1] if line + 1 < len(starts) else len(data)
        comment = data.find(b'#', left, right)
        while comment >= 0 and _contained(_python_spans(analysis), comment, comment + 1):
            comment = data.find(b'#', comment + 1, right)
        analysis.python_comments[line] = comment
    return 0 <= comment < start


def _python_text(analysis, data, start, end):
    return _contained(_python_spans(analysis), start, end) or _python_comment(analysis, data, start)


# 문자열 글 속 대입의 줄 머리: 선택한 ``export ``·``- ``, 앞선 ``이름=값`` 짝(libpq DSN ``host=db user=app ``,
# ``user=a&``·``user=a;``), 그리고 이름과 대입 기호. 줄 머리부터 값까지가 이 모양 전체여야 한다
_EMBEDDED_ASSIGNMENT = re.compile(
    rb'''[ \t]*(?:export[ \t]+|-[ \t]+)?(?:[A-Za-z_][\w.-]*=[^\s=;&'"]*(?:[ \t]+|[ \t]*[;&][ \t]*))*'''
    rb'''(?P<key>[A-Za-z_][\w.-]*(?:->[A-Za-z_]\w*)*)["']?(?P<gap>[ \t]*)(?::=|[:=])[ \t]*(?P<quote>["']?)''')
_EMBEDDED_LINE = 512
_EMBEDDED_REST = 256
_CODE_NAME = re.compile(rb'[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*')
_NEXT_PAIR = re.compile(rb'[A-Za-z_][\w.-]*[ \t]*[:=]')


def _python_embedded(analysis, data, start, end):
    """
    A password or secret written inside a Python string as configuration text: ``"password=…"``,
    ``"host=db user=app password=…"`` (libpq), a config block in a triple-quoted string.

    The key and the value are both inside one string, the line inside the string starts with that assignment, and what
    follows the value is the end of the line, a separator or the next ``name=``. Code inside a string
    (``"m_config.password = m_storeProxyPassword;"``) and prose after a label (docstrings) are not values.
    """
    value = data[start:end]
    # 이스케이프가 든 값은 원문 바이트가 실제 값과 다르다(지문이 틀린다)
    if b'\\' in value:
        return False
    strings = analysis.python_embedded
    index = bisect_right(strings, (start, len(data) + 1)) - 1
    if index < 0 or strings[index][1] < end:
        return False
    left, right = strings[index]
    stop = min(right, end + _EMBEDDED_REST)
    newline = data.find(b'\n', end, stop)
    tail = data[end:stop if newline < 0 else newline]
    rest = tail.strip()
    if rest and rest[:1] not in b';&,#"\'\\' and not _NEXT_PAIR.match(rest):
        return False  # 값 뒤가 글이다(``password: hashed password string``)
    if analysis.structured_spans is None:
        analysis.structured_spans = _span_index((c.start, c.end) for c in analysis.candidates)
    if _contained(analysis.structured_spans, start, end):
        return False  # 구조 분석이 이 문자열 전체를 값으로 이미 냈다
    starts = _line_starts(analysis, data)
    line = max(left, starts[bisect_right(starts, start) - 1], start - _EMBEDDED_LINE - 1)
    # 한 줄 문자열의 줄바꿈 이스케이프(``'DB_HOST=db\nDB_PASSWORD="…"'``)도 줄 머리로 본다
    escape = max(data.rfind(b'\\n', line, start), data.rfind(b'\\r', line, start))
    if escape >= 0:
        line = escape + 2
    if line < start - _EMBEDDED_LINE:
        return False
    shape = _EMBEDDED_ASSIGNMENT.fullmatch(data, line, start)
    if shape is None:
        return False
    key = shape['key'].decode('ascii')
    if not shape['quote']:
        code = _CODE_NAME.fullmatch(value) or value.isdigit()
        statement = bool(shape['gap'])
        # 문자열 안의 코드 문장: ``m_config.password = m_storeProxyPassword;``·``USER_CHANGE_PASSWORD = 15004;``
        if code and statement and (rest[:1] == b';' or ('.' in key or '->' in key)):
            return False
    # 화면 문구: ``changePassword: Choose your password``
    line_text = (value + tail).decode('utf-8', 'replace')
    return not (is_ui_credential_field(key) and _message_text(line_text.strip().strip('"\'')))


_PROSE = re.compile(rb"[A-Za-z][A-Za-z'-]*[ \t]+[A-Za-z]")


def _yaml_embedded(analysis, data, start, end):
    """
    A password or secret assigned inside a parsed YAML value's own text: a command in a CI ``script:``/``run:``
    (``mysql --password=…``), a config file in a block scalar (``app.ini: |``), JVM options or a DSN in a string.

    The YAML key itself is read by the structure; here the name and the assignment sign must both be inside the value
    (not just an opening quote), the value must not be one the structure already reported, and the words after it must
    not be prose (``description: The password: must be changed often``).
    """
    if callable(analysis.yaml_values):
        analysis.yaml_values = analysis.yaml_values()
    values = analysis.yaml_values
    index = bisect_right(values, (start, len(data) + 1)) - 1
    if index < 0 or values[index][1] < end:
        return False
    left, right = values[index]
    lead = data[max(left, start - 64):start]
    if b'=' not in lead and b':' not in lead:
        return False  # 값 글이 바로 이 값이다(``password: "…"``): 구조 해석이 맡는다
    if analysis.structured_spans is None:
        analysis.structured_spans = _span_index((c.start, c.end) for c in analysis.candidates)
    if _contained(analysis.structured_spans, start, end):
        return False
    stop = min(right, end + _EMBEDDED_REST)
    newline = data.find(b'\n', end, stop)
    rest = data[end:stop if newline < 0 else newline].strip()
    return not _PROSE.match(rest)


_KUBECTL_BYTES = 16384


def _continued(data, newline):
    """Whether the physical line ending at ``newline`` ends in an unescaped ``\\`` (a shell line continuation)."""
    previous = newline - (newline > 0 and data[newline - 1] == 13)
    backslash = previous
    while backslash and data[backslash - 1] == 92:
        backslash -= 1
    return (previous - backslash) % 2 == 1


def _kubectl_command(data, line):
    """(start, end) of the shell command the physical line at ``line`` belongs to (``\\`` continuations joined)."""
    left = line
    while left and _continued(data, left - 1):
        left = data.rfind(b'\n', 0, left - 1) + 1
    right = data.find(b'\n', line)
    while right >= 0 and _continued(data, right):
        right = data.find(b'\n', right + 1)
    return left, len(data) if right < 0 else right


def _kubectl_paths(data, left, right):
    """The PATH spans of a plain ``kubectl create secret generic NAME --from-file=KEY=PATH …`` command, else ()."""
    if right - left > _KUBECTL_BYTES:
        return ()
    first = left
    while first < right:
        if data[first] in b' \t\r\n':
            first += 1
        elif data.startswith(b'\\\r\n', first):
            first += 3
        elif data.startswith(b'\\\n', first):
            first += 2
        else:
            break
    after = first + len(b'kubectl')
    if (not data.startswith(b'kubectl', first) or after < len(data)
            and data[after] not in b' \t\r\n' and not data.startswith((b'\\\n', b'\\\r\n'), after)):
        return ()
    command = data[left:right].replace(b'\\\r\n', b'   ').replace(b'\\\n', b'  ')
    if any(char in command for char in b'"\'`$\\;&|<>()#\v\f'):
        return ()
    tokens = list(re.finditer(rb'[^ \t\r\n]+', command))
    words = [token[0] for token in tokens]
    if not words or words[0] != b'kubectl':
        return ()
    index = 1
    if words[index:index + 1] in ([b'-n'], [b'--namespace']):
        index += 2
    elif words[index:index + 1] and words[index].startswith(b'--namespace='):
        index += 1
    if words[index:index + 3] != [b'create', b'secret', b'generic'] or len(words) < index + 4:
        return ()
    index += 4  # 자원 이름이 generic 뒤에 온다
    paths = []
    # 파일·글자 인자가 아닌 낱말이 나오면 그 뒤는 보지 않는다
    while index < len(words):
        token, word = tokens[index], words[index]
        if word in (b'--from-file', b'--from-literal'):
            is_file = word == b'--from-file'
            index += 1
            if index == len(words):
                break
            token, word = tokens[index], words[index]
            value_start = token.start()
        elif word.startswith((b'--from-file=', b'--from-literal=')):
            is_file = word.startswith(b'--from-file=')
            flag, word = word.split(b'=', 1)
            value_start = token.start() + len(flag) + 1
        else:
            break
        key, separator, path = word.partition(b'=')
        if is_file and separator and key and path:
            paths.append((left + value_start + len(key) + 1, left + token.end()))
        index += 1
    return tuple(paths)


def _kubectl_file_reference(analysis, data, start, end):
    """
    Whether [start, end) is the path of a ``kubectl create secret generic … --from-file=KEY=PATH`` argument.

    The secret is the file's content; PATH only says where it is. 한계: ``--from-file``이 값과 같은 줄에 있고 명령이
    _KUBECTL_BYTES 안일 때만 본다(넘으면 거르지 않는다). 따옴표·변수 확장·셸 연산자가 든 명령은 셸을 해석하지
    않으므로 후보로 남긴다. 후보는 앞에서부터 오므로 마지막으로 읽은 명령의 범위와 경로 자리를 다시 쓴다.
    """
    left = data.rfind(b'\n', 0, start) + 1
    if data.find(b'--from-file', left, start) < 0:
        return False
    if analysis.kubectl_command is None or not analysis.kubectl_command[0] <= left <= analysis.kubectl_command[1]:
        command = _kubectl_command(data, left)
        analysis.kubectl_command = (*command, _kubectl_paths(data, *command))
    return any(begin <= start and end <= finish for begin, finish in analysis.kubectl_command[2])


def interpretation_key(filename):
    """All filename-dependent scanner semantics must participate in cache keys."""
    name = PurePosixPath(filename.split('?', 1)[0].split('#', 1)[0].replace('\\', '/')).name.lower()
    if name in ('.npmrc', '.pypirc', '.netrc') or name.startswith('.env'):
        return name
    if name == '_netrc':  # the Windows spelling of the same file
        return '.netrc'
    if name in ('.pgpass', 'pgpass', 'pgpass.conf'):
        return '.pgpass'
    if name == 'credentials.toml' and '/.cargo/' in '/' + filename.replace('\\', '/').lower():
        return '.cargo-credentials'
    return PurePosixPath(name).suffix.lower() or 'text'


def escaped_json_view(filename):
    """이스케이프된 JSON 안 JSON 보기(``json-escape``)를 볼 파일인지: 언어 해석이 문자열을 맡는 코드 파일은 아니다"""
    return interpretation_key(filename) not in (_CODE_KINDS | _SCRIPT_KINDS | _JS_KINDS | {'.py', '.pyw'})


def role(name):
    # 머리글자로 시작하는 낱말도 나눈다(``DBPassword``·``SMTPPassword``·``AWSSecretKey`` → db_password …)
    words = credential_words(re.sub(r'([A-Z]+)([A-Z][a-z])', r'\1_\2', str(name))).lstrip('_')
    if is_ui_credential_field(name):
        return None
    if re.search(r'(?:^|_)(?:password|passwd|pwd|passphrase)[0-9]{0,2}\Z', words):
        return PASSWORD
    # 한글 이름표: 이름 끝의 ``비밀번호``·``암호``(``관리자_암호`` — ``암호화``는 아니다)
    if re.search(r'(?:비밀번호|암호)\Z', words):
        return PASSWORD
    # 정규식 이름표와 같게 이름 끝의 ``<접두어>_pass``(``ansible_ssh_pass``·``ansible_become_pass``)
    if re.search(r'(?:^|_)(?:db|smtp|mail|sftp|ftp|ssh|ldap|redis|mysql|pg|postgres|mongo|admin|root|user|app|api|vpn|wifi|proxy|rabbitmq|amqp|kafka|es|elastic|become)_pass\Z', words):
        return PASSWORD
    if re.search(r'(?:^|_)(?:client_secret|api_secret|secret_access_key|secret_key|api_key|api_token|access_token|refresh_token|auth_token|_auth_token|signing_secret|webhook_secret|session_secret|shared_secret|consumer_secret|token_secret)\Z', words):
        return SECRET
    return None


# 공백으로 나뉜 낱말만인 값(``"SENDBIRD_API_TOKEN": "Sendbird Platform API token"``)은 키·토큰이 아니라 이름표다.
# 비밀번호는 낱말 문구(패스프레이즈)일 수 있어 보지 않는다
_SECRET_LABEL = re.compile(rb"[A-Za-z][A-Za-z0-9.'-]*(?:[ \t]+[A-Za-z][A-Za-z0-9.'-]*)+")


def value_ok(value, catalog_id, *, short=False):
    low = 4 if catalog_id == PASSWORD else (8 if short else 12)
    if catalog_id == SECRET and _SECRET_LABEL.fullmatch(value):
        return False
    return _value_ok(value, lo=low, hi=128, allow_digests=True)


def _translation_label(name, value, siblings):
    """Require both a recognizable label and UI sibling fields, never a path alone."""
    if not isinstance(value, str) or value.strip().lower() not in ('password', '비밀번호', '패스워드'):
        return False
    if not isinstance(name, str) or not role(name):
        return False
    prefix, separator, _ = name.rpartition('.')
    return (bool(separator) and name + '.placeholder' in siblings
            and any(prefix + '.' + key in siblings for key in ('submit', 'title', 'subtitle', 'error')))


_TWO_WORDS = re.compile(r"[^\W\d_]\s+[^\W\d_]")


def _message_table(values):
    """A table of user-facing text: at least eight strings and half of them read as phrases."""
    strings = [value for value in values if isinstance(value, str) and value.strip()]
    if len(strings) < 8:
        return False
    phrases = sum(1 for value in strings if _TWO_WORDS.search(value) or not value.isascii())
    return phrases * 2 >= len(strings)


_MESSAGE_KINDS = frozenset({'.yml', '.yaml', '.json', '.properties', '.ini'})
_MESSAGE_LINE = re.compile(rb'''^[ \t-]*["']?[^\r\n"':=#]{1,200}["']?[ \t]*[:=][ \t]*(\S[^\r\n]*)$''', re.MULTILINE)
_MESSAGE_SCAN_BYTES = 256 * 1024


_INLINE_COMMENT = re.compile(r'\s+#.*\Z')
_CREDENTIAL_WORD = re.compile(rb'(?i)passw|passphrase|pwd|secret')


def _scalar_text(raw):
    """The text of one key-value line's value: no trailing comment, surrounding quotes, comma or spaces."""
    text = _INLINE_COMMENT.sub('', raw.strip()).rstrip(',').strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in '"\'':
        text = text[1:-1]
    return text


def _message_file(data, kind):
    """
    Whether a key-value file is mostly phrases: a locale or message table rather than configuration.

    Looks at the lines themselves, so it also answers for files the structured parser rejected or that are over the
    parser's size limit. At least twenty values, six in ten of them phrases (two words, or non-ASCII letters).
    """
    # 비밀번호·시크릿 낱말이 없는 파일은 거를 후보도 없다
    if kind not in _MESSAGE_KINDS or not _CREDENTIAL_WORD.search(data):
        return False
    values = [_scalar_text(match[1].decode('utf-8', 'replace'))
              for match in _MESSAGE_LINE.finditer(data[:_MESSAGE_SCAN_BYTES])]
    values = [value for value in values if value and value not in ('{', '[', '|', '>', '|-', '>-')]
    if len(values) < 20:
        return False
    phrases = sum(1 for value in values if _TWO_WORDS.search(value) or not value.isascii())
    return phrases * 10 >= len(values) * 6


_MESSAGE_PUNCTUATION = frozenset(" '’.,:;!?…()/-\t")
# 번역 폴더와 XLIFF: 파일 모양(번역 모듈 ``.ts``·``.js``, 한 낱말 값이 많은 ``.yml``)과 상관없이 값이 사람에게 보이는 문구다
_LOCALE_PATH = re.compile(r'(?:^|/)(?:locales?|l10n|i18n|lang|langs|languages|translations?|intl)/|\.(?:xlf|xliff)\Z',
                          re.IGNORECASE)


def _locale_path(filename):
    return bool(_LOCALE_PATH.search(filename.split('?', 1)[0].replace('\\', '/')))


def _message_text(value):
    """
    Words only, in any script: a label such as "Passwort" or "Show Password", never an ASCII digit run or symbol.

    Letters and their combining marks (Devanagari, Arabic vowel signs) count as words, and so does punctuation
    outside ASCII (``？``, ``。``). A value of three or more words is prose whatever else it holds
    ("Must be at least 8 characters").
    """
    if not isinstance(value, str):
        return False
    text = value.strip()
    if not text:
        return False
    if len(text.split()) >= 3:
        return True
    letters = False
    for char in text:
        category = unicodedata.category(char)
        if category[0] == 'L':
            letters = True
        elif (category[0] == 'M' or category == 'Cf' or char in _MESSAGE_PUNCTUATION
              or (category[0] == 'P' and not char.isascii())):
            continue
        else:
            return False
    return letters


def message_value(analysis, catalog_id, view, start, end):
    """
    Whether a password or secret candidate in a message file is the start of a translated phrase.

    The rule regex captures only the first word of an unquoted phrase (``field_new_password: Nova palavra-chave``
    gives ``Nova``), so this reads the rest of the line. ``view`` is the bytes the offsets refer to: the file, or a
    decoded view of it.
    """
    if catalog_id not in (PASSWORD, SECRET):
        return False
    if analysis.translation_catalog:
        return True
    if not analysis.message_file:
        return False
    line_end = view.find(b'\n', end)
    line_end = len(view) if line_end < 0 else line_end
    quote = view[start - 1:start] if start else b''
    # 따옴표 값은 닫는 따옴표까지만 본다. 번역 폴더의 코드 파일에서 뒤따르는 코드를 문구로 읽지 않게
    close = view.find(quote, end - 1, line_end) if quote in (b'"', b"'") else -1
    rest = view[start:close if close >= 0 else line_end].decode('utf-8', 'replace')
    # the capture starts inside any opening quote, so only a closing quote and comma remain to drop
    return _message_text(_INLINE_COMMENT.sub('', rest).strip().rstrip(',').rstrip('"\'').strip())


def _add(result, data, text, value, start, end, catalog_id, basis, *, seed=False, short=False, kind='exact'):
    if not isinstance(value, str) or not catalog_id:
        return
    try:
        raw = value.encode('utf-8')
    except UnicodeEncodeError:
        return
    if not value_ok(raw, catalog_id, short=short):
        return
    if short and (not re.fullmatch(r'[A-Za-z0-9_-]{8,128}', value) or len(set(value)) <= 2
                  or re.fullmatch(r'(?:sample|example|dummy|test|placeholder|changeme)[_0-9-]*', value, re.IGNORECASE)):
        return
    if len(result.candidates) >= MAX_CANDIDATES:
        raise ValueError('LITERAL_CANDIDATE_LIMIT')
    if result.text_index is None:
        result.text_index = _TextIndex(text, data)
    left, right = result.text_index.offset(start), result.text_index.offset(end)
    result.candidates.append(Literal(raw, result.text_index.line(left), basis,
        catalog_id, left, right, seed and catalog_id == PASSWORD, kind))


def _unquote(token):
    if token[:1] == '"':
        try:
            return json.loads(token)
        except ValueError:
            return ast.literal_eval(token)
    if token[:1] == "'":
        return ast.literal_eval(token)
    if token[:1] == '`' and token[-1:] == '`' and '${' not in token:
        return token[1:-1] if '\\' not in token else None
    return None


def _python(result, data, text, unit=None):
    from cremore.engine.detection.python_literal_engine import ParsedUnit

    source = text.lstrip('\ufeff')
    # 비밀번호 리터럴 단계가 같은 원문을 같은 한도로 이미 파싱했으면 그 결과를 쓴다
    if unit is None or unit.limit != MAX_NODES or unit.source != source:
        unit = ParsedUnit(source, MAX_NODES)
    if unit.truncated:
        raise ValueError('PYTHON_NODE_LIMIT')
    nodes, parents = unit.nodes, unit.parents
    result.strict_assignments = True
    functions = unit.environment_functions()
    lines = data.splitlines(keepends=True)
    offsets, offset = [], 3 if data.startswith(b'\xef\xbb\xbf') else 0
    if offset:
        lines[0] = lines[0][3:]
    for line in lines:
        offsets.append(offset)
        offset += len(line)

    def span(node, interior=False):
        start = offsets[node.lineno - 1] + node.col_offset
        end = offsets[node.end_lineno - 1] + node.end_col_offset
        raw = data[start:end]
        match = re.match(rb'''[rRuUbB]*(\"\"\"|''' + b"'''" + rb'''|["'])''', raw)
        if interior and match and raw.endswith(match[1]):
            start += match.end()
            end -= len(match[1])
        return start, end

    by_type = unit.by_type
    result.python_strings = [span(n, True) for n in by_type.get(ast.Constant, ()) if isinstance(n.value, str)]

    def text_spans():
        # 문자열(f-string 글자 조각 포함 — Python 3.11은 조각에 f-string 전체 자리를 주므로 그때는 전체가 글자다)과 바이트의
        # 안쪽 자리. 그 밖은 코드·주석이다
        spans = sorted([*result.python_strings,
                        *(span(n, True) for n in by_type.get(ast.Constant, ()) if isinstance(n.value, bytes))])
        return _span_index(spans), spans
    # 글자 구간은 후보가 물을 때 만든다(후보 없는 파일은 한 번 더 훑지 않는다)
    result.python_spans = text_spans
    definitions, counts = {}, {}
    blocked = {n.arg for n in by_type.get(ast.arg, ())}
    # 이름이 한 번만 정의됐을 때만 그 정의를 쓰므로, 종류별로 따로 돌아도 고르는 정의는 같다
    for n in by_type.get(ast.Assign, ()):
        for target in n.targets:
            if isinstance(target, ast.Name):
                counts[target.id] = counts.get(target.id, 0) + 1
                definitions[target.id] = n.value
    for n in by_type.get(ast.AnnAssign, ()):
        # 값 없는 표기(``password: str`` — dataclass·pydantic 칸)는 정의가 아니다
        if isinstance(n.target, ast.Name) and n.value is not None:
            counts[n.target.id] = counts.get(n.target.id, 0) + 1
            definitions[n.target.id] = n.value
    for kind in (ast.AugAssign, ast.NamedExpr):
        for n in by_type.get(kind, ()):
            if isinstance(n.target, ast.Name):
                blocked.add(n.target.id)

    def literal(node, seen=()):
        if node is None or len(seen) > 8:
            return None
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value if len(node.value) <= 4096 else None
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left, right = literal(node.left, (*seen, '+')), literal(node.right, (*seen, '+'))
            return left + right if left is not None and right is not None and len(left) + len(right) <= 4096 else None
        if (isinstance(node, ast.Name) and node.id not in seen and node.id not in blocked
                and counts.get(node.id) == 1 and definitions[node.id].lineno < node.lineno):
            return literal(definitions[node.id], (*seen, node.id))
        return None

    def emit(node, name, seed=False):
        catalog_id = role(name)
        if not catalog_id:
            return
        value = literal(node)
        basis = 'AUTH_CALL_PASSWORD' if seed else 'PYTHON_CREDENTIAL_LITERAL'
        target = node
        if isinstance(node, ast.Call):
            from cremore.engine.detection.python_literal_engine import _name
            if _name(node.func) not in functions or not node.args:
                return
            label = literal(node.args[0])
            if not label or role(label) != catalog_id:
                return
            target = (node.args[1] if len(node.args) == 2 and not node.keywords else
                      node.keywords[0].value if len(node.args) == 1 and len(node.keywords) == 1
                      and node.keywords[0].arg == 'default' else None)
            value = literal(target)
            basis = 'PYTHON_ENV_DEFAULT'
            seed = True
        if value is None or not value_ok(value.encode('utf-8', 'surrogatepass'), catalog_id):
            return
        try:
            raw = value.encode('utf-8')
        except UnicodeEncodeError:
            return
        start, end = span(target, isinstance(target, ast.Constant))
        result.candidates.append(Literal(raw, target.lineno, basis, catalog_id, start, end,
            seed and catalog_id == PASSWORD, 'exact' if isinstance(target, ast.Constant) else 'expression'))

    for node in nodes:
        if len(result.candidates) > MAX_CANDIDATES:
            raise ValueError('LITERAL_CANDIDATE_LIMIT')
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                emit(node.value, getattr(target, 'id', getattr(target, 'attr', '')))
        elif isinstance(node, ast.keyword):
            parent = parents.get(node)
            function = getattr(parent, 'func', None)
            name = getattr(function, 'attr', getattr(function, 'id', ''))
            emit(node.value, node.arg or '', name in ('connect', 'login', 'authenticate', 'bind', 'simple_bind_s'))
        elif isinstance(node, ast.arguments):
            positional = [*node.posonlyargs, *node.args]
            for argument, default in zip(positional[len(positional) - len(node.defaults):], node.defaults):
                emit(default, argument.arg)
            for argument, default in zip(node.kwonlyargs, node.kw_defaults):
                if default is not None:
                    emit(default, argument.arg)
        elif isinstance(node, ast.Dict):
            keys = {k.value for k in node.keys if isinstance(k, ast.Constant) and isinstance(k.value, str)}
            auth = bool(keys & {'host', 'server'}) and bool(keys & {'user', 'username'})
            for key, value in zip(node.keys, node.values):
                if isinstance(key, ast.Constant) and isinstance(key.value, str):
                    emit(value, key.value, auth)


# 한 문서로 읽히지 않는 JSON 파일 표시: 구조로 읽은 문서만 후보를 내고 나머지는 정규식이 본다 — 덜 검사가 아니다
FORMAT_MISMATCH = 'LITERAL_FORMAT_MISMATCH'
MAX_DOCUMENTS = 1000000  # 한 파일(조각)의 JSON 문서(줄) 수 상한
# role()·이름·값 객체·Docker auths가 이름표로 보는 낱말(모두 이 가운데 하나를 품는다)
_DOCUMENT_LABEL = re.compile(r'(?i)pass|pwd|secret|key|token|auth|"value"|비밀번호|암호')
_JSON_KINDS = frozenset({'.json', '.jsonl', '.ndjson'})


def _json_lines(data):
    """첫 줄이 그 자체로 JSON 객체인 큰 파일(NDJSON·JSON Lines 로그): 파일 크기 대신 문서마다 한도를 본다"""
    first = data[:data.find(b'\n')] if b'\n' in data else b''
    if not first.strip().startswith(b'{') or len(first) > MAX_BYTES:
        return False
    try:
        return isinstance(json.loads(first), dict)
    except (ValueError, UnicodeError, RecursionError):
        return False


def _json_documents(result, data, text, *, whole=True):
    """JSON 파일 하나: 한 문서, 아니면 줄마다·이어 붙인 문서마다(NDJSON·JSON Lines·로그 묶음).

    문서로 읽히지 않는 부분은 다음 줄부터 다시 읽고, 그런 부분이 있으면 ``FORMAT_MISMATCH``를 남기고 그 파일의 정규식
    후보를 막지 않는다. 한도(``CONFIG_*_LIMIT``)는 예외 그대로 덜 검사다.
    """
    if whole:
        try:
            _json(result, data, text)
            return
        except json.JSONDecodeError:
            pass
    decoder, position, documents, broken = json.JSONDecoder(object_pairs_hook=yaml_subset._unique), 0, 0, False
    while True:
        while position < len(text) and text[position] in ' \t\r\n\ufeff':
            position += 1
        if position >= len(text):
            break
        try:
            _, stop = decoder.raw_decode(text, position)
        except json.JSONDecodeError:
            broken = True
            newline = text.find('\n', position)
            if newline < 0:
                break
            position = newline + 1
            continue
        documents += 1
        if documents > MAX_DOCUMENTS:
            raise ValueError('CONFIG_TOKEN_LIMIT')
        if stop - position > MAX_BYTES:
            raise ValueError('LITERAL_INPUT_LIMIT')
        # 이름표 낱말이 없는 문서(대부분의 로그 줄)는 구조 후보를 낼 수 없다 — 걷지 않고 읽은 것으로만 센다
        if _DOCUMENT_LABEL.search(text, position, stop):
            _json(result, data, text, position, stop)
        result.strict_assignments = True
        position = stop
    if broken or not documents:
        result.reasons.add(FORMAT_MISMATCH)
        result.strict_assignments = False


def _json(result, data, text, begin=0, stop=None):
    stop = len(text) if stop is None else stop
    document = json.loads(text[begin:stop].lstrip('\ufeff'), object_pairs_hook=yaml_subset._unique)
    dependency_manifest = isinstance(document, dict) and (
        'lockfileVersion' in document or {'name', 'version', 'dependencies'} <= document.keys())
    result.strict_assignments = True
    stack = []
    for count, token in enumerate(_JSON_TOKEN.finditer(text, begin, stop)):
        if count >= MAX_NODES:
            raise ValueError('CONFIG_TOKEN_LIMIT')
        raw = token.group()
        if raw in ('{', '['):
            path = (stack[-1]['path'] + ((stack[-1]['pending'][0],) if stack[-1]['pending'] else ())
                    if stack else ())
            if stack:
                stack[-1]['pending'] = None
            stack.append({'kind': raw, 'path': path, 'fields': {}, 'pending': None})
            if len(stack) > MAX_DEPTH:
                raise ValueError('CONFIG_DEPTH_LIMIT')
        elif raw in ('}', ']'):
            frame = stack.pop()
            fields = frame['fields']
            field_values = {k: v[0] for k, v in fields.items()}
            auth = _auth_context(field_values)
            naver = _naver_context({k: v[0] for k, v in fields.items()}, frame['path'])
            dependency_values = dependency_manifest and frame['path'][-1:] in (
                ('dependencies',), ('devDependencies',), ('peerDependencies',), ('optionalDependencies',), ('requires',))
            # A consistent translation-key map contains labels, not auth config.
            translation_values = len(fields) >= 5 and sum(k.startswith('t-') for k in fields) >= len(fields) * .8
            messages = _message_table(field_values.values())
            for name, (value, start, end) in fields.items():
                if dependency_values or translation_values or _translation_label(name, value, field_values):
                    continue
                if messages and _message_text(value):
                    continue
                catalog_id = role(name)
                if name.lower() == 'pass' and auth:
                    catalog_id = PASSWORD
                # 이름·값 객체: ``{"name": "DB_PASSWORD", "value": …}``·Postman ``{"key": "x-api-key", "value": …}``
                label = field_values.get('name', field_values.get('key'))
                if name == 'value' and isinstance(label, str):
                    catalog_id = role(label)
                short = naver and name.lower().replace('_', '').replace('-', '').endswith('clientsecret')
                if frame['path'][:1] == ('auths',) and len(frame['path']) == 2:
                    if name == 'auth':
                        try:
                            plain = base64.b64decode(value, validate=True).decode('utf-8')
                            user, separator, password = plain.partition(':')
                        except (ValueError, UnicodeError, binascii.Error):
                            continue
                        if separator and user:
                            _add(result, data, text, password, start, end, PASSWORD, 'DOCKER_AUTH_PASSWORD', seed=True, kind='encoded')
                        continue
                    if name in ('identitytoken', 'registrytoken'):
                        catalog_id = SECRET
                _add(result, data, text, value, start, end, catalog_id,
                    'NAVER_CLIENT_SECRET_PAIR' if short else 'CONFIG_AUTH_PASSWORD' if auth else 'JSON_CREDENTIAL_LITERAL',
                    seed=auth, short=short)
        elif stack and stack[-1]['kind'] == '{':
            frame = stack[-1]
            value = json.loads(raw)
            pending = frame['pending']
            if pending and text[pending[1]:token.start()].strip() == ':':
                frame['fields'][pending[0]] = (value, token.start() + 1, token.end() - 1)
                frame['pending'] = None
            else:
                frame['pending'] = (value, token.end())


def _yaml_config(result, data, text):
    result.strict_assignments = True
    values, failure = [], None
    # 여러 문서(``---``로 나뉜 Kubernetes 매니페스트·Spring 프로필)는 문서마다 따로 읽는다. 읽지 못한 문서가 있어도 다른
    # 문서의 후보는 남기고, 끝에 그 오류로 파일 전체를 덜 읽음으로 알린다(정규식 후보는 막지 않는다)
    for begin, end in yaml_subset.documents(text):
        try:
            _yaml_document(result, data, text, begin, end, values)
        except (ValueError, TypeError, KeyError, IndexError, RecursionError) as exc:
            failure = failure or exc
    result.yaml_values = values
    if values and len(text) != len(data):
        def byte_values():  # 글자 자리를 바이트 자리로(후보가 물을 때만)
            if result.text_index is None:
                result.text_index = _TextIndex(text, data)
            return [(result.text_index.offset(left), result.text_index.offset(right)) for left, right in values]
        result.yaml_values = byte_values
    if failure is not None:
        raise failure


def _yaml_document(result, data, text, begin, stop, values):
    """YAML 문서 하나(text[begin:stop])의 자격증명 이름표 값을 후보로, 값 자리를 values에 더한다"""
    chunk = text[begin:stop]
    parsed = yaml_subset._yaml(chunk.lstrip('\ufeff'), allow_numeric_keys=True)
    secret_data = isinstance(parsed, dict) and parsed.get('kind') == 'Secret' and isinstance(parsed.get('data'), dict)
    stack, indices, groups = [], {}, {}
    lines = chunk.splitlines(keepends=True)
    offsets, offset = [], begin
    for line in lines:
        offsets.append(offset)
        offset += len(line)

    def lookup(path):
        value = parsed
        for key in path:
            value = value[key]
        return value

    skip = -1
    for number, line in enumerate(lines):
        if number < skip:
            continue
        raw = line.rstrip('\r\n')
        indent = len(raw) - len(raw.lstrip(' '))
        body = yaml_subset._comment(raw[indent:].lstrip('\ufeff'))
        if not body or body == '---':
            continue
        sequence = body == '-' or body.startswith('- ')
        # 목록이 이름표와 같은 들여쓰기에 오는 꼴(``steps:`` 다음 줄 ``- uses: …``)에서는 그 이름표가 목록의 부모다
        while stack and (stack[-1][0] > indent or stack[-1][0] == indent and not (
                sequence and stack[-1][2] and isinstance(lookup(stack[-1][1]), list))):
            stack.pop()
        path = stack[-1][1] if stack else ()
        if sequence:
            index = indices.get((path, indent), -1) + 1
            indices[path, indent] = index
            path += (index,)
            stack.append((indent, path, False))
            body = body[2:].lstrip()
            indent += 2
            if not body:
                continue
        pair = yaml_subset._PLAIN_PAIR.fullmatch(body)
        if not pair:
            # Compose·Kubernetes의 환경 목록: ``- POSTGRES_PASSWORD=value`` (따옴표로 감싼 항목 포함)
            item = _ENV_ITEM.fullmatch(body) if sequence else None
            if sequence:
                values.append((offsets[number] + raw.find(body), offsets[number] + raw.find(body) + len(body)))
            if item:
                begin = offsets[number] + raw.find(body) + item.start(2)
                _add(result, data, text, item[2], begin, begin + len(item[2]), role(item[1]), 'YAML_ENV_ASSIGNMENT')
            continue
        name = yaml_subset._scalar(pair[1], plain_words=True)
        value = lookup((*path, name))
        tail = pair[2] or ''
        if not tail:
            stack.append((indent, (*path, name), True))
            continue
        start = offsets[number] + raw.find(body) + pair.start(2)
        end, span_kind = start + len(tail), 'exact'
        block = yaml_subset._BLOCK.fullmatch(tail) or yaml_subset._TAGGED_BLOCK.fullmatch(tail)
        if block:
            skip = number + 1
            while skip < len(lines) and (not lines[skip].strip() or
                    len(lines[skip]) - len(lines[skip].lstrip(' ')) > indent):
                skip += 1
            end = offsets[skip] if skip < len(offsets) else stop
            span_kind = 'expression'
        values.append((start, end))
        if not block and tail[:1] in ('"', "'") and tail[-1:] == tail[:1]:
            start, end = start + 1, end - 1
        basis = 'YAML_CREDENTIAL_LITERAL'
        # 숫자로 읽히는 비밀번호(``password: 84726153``)는 적힌 글자 그대로 본다
        if isinstance(value, int) and not isinstance(value, bool) and re.fullmatch('[0-9]+', tail):
            value = tail
        # Kubernetes Secret의 ``data:`` 값은 비밀의 base64다: 풀어 낸 값이 그 비밀이다
        if secret_data and path == ('data',) and isinstance(value, str) and role(name):
            try:
                value, span_kind, basis = (base64.b64decode(value, validate=True).decode('utf-8'), 'encoded',
                                           'KUBERNETES_SECRET_DATA')
            except (ValueError, UnicodeError, binascii.Error):
                pass
        if isinstance(value, str) and (default := _DEFAULT.fullmatch(value)):
            value = default[1]
            start += max(0, text[start:end].find(value))
            end = start + len(value)
            basis = 'ENVIRONMENT_LITERAL_DEFAULT'
        groups.setdefault(path, []).append((name, value, start, end, span_kind, basis))
    for path, fields in groups.items():
        sibling = lookup(path)
        auth = _auth_context(sibling) if isinstance(sibling, dict) else False
        naver = _naver_context(sibling, path) if isinstance(sibling, dict) else False
        for name, value, start, end, kind, basis in fields:
            short = naver and re.sub('[^a-z0-9]', '', str(name).lower()).endswith('clientsecret')
            if name == 'value':
                field_role = role(sibling.get('name', '')) or _env_secret_name(sibling.get('name', ''))
            elif name == 'Default' and len(path) == 2 and path[0] == 'Parameters':
                # CloudFormation 매개변수 기본값: 이름표는 매개변수 이름(``DBPassword`` — 머리글자 낱말도 나눈다)
                field_role = role(re.sub(r'([A-Z]+)([A-Z][a-z])', r'\1_\2', str(path[1])))
            else:
                field_role = role(name)
            if str(name).lower() == 'pass' and auth:
                field_role = PASSWORD
            _add(result, data, text, value, start, end, field_role,
                 'NAVER_CLIENT_SECRET_PAIR' if short else 'CONFIG_AUTH_PASSWORD' if auth else basis,
                 seed=auth, short=short, kind=kind)


def _env_secret_name(name):
    """환경 목록 이름·값 꼴(``- name: SENTRY_TOKEN`` 다음 줄 ``value:``)의 ``*_TOKEN``·``*_KEY`` 이름이면 SECRET(구조 후보라 낮은 확신).
    공개 키 이름(``STRIPE_PUBLISHABLE_KEY``·``*_PUBLIC_KEY``)은 아니다"""
    words = credential_words(name)
    if re.search(r'_(?:token|key)\Z', words) and not re.search(r'(?:^|_)(?:public|publishable)_', words):
        return SECRET
    return None


def _line_config(result, data, text, kind, *, cargo=False):
    if kind == '.toml':
        tomllib.loads(text)
    # 셸 스크립트의 대입은 줄 머리에만 있지 않다(``docker run -e DB_PASSWORD="…"``·``mysql --password=…``).
    # 줄 머리 대입은 여기서 읽고, 나머지는 정규식 규칙에 맡긴다.
    result.strict_assignments = kind not in ('.sh', '.bash')
    offset = 0
    groups, section = {}, ()
    for number, line in enumerate(text.splitlines(keepends=True)):
        if number >= MAX_NODES:
            raise ValueError('CONFIG_LINE_LIMIT')
        raw = line.rstrip('\r\n')
        if raw.lstrip().startswith('[') and raw.rstrip().endswith(']'):
            section = (raw.strip(), number if raw.lstrip().startswith('[[') else '')
            offset += len(line)
            continue
        if raw.lstrip().startswith(('#', ';', '//')) and kind != '.npmrc':
            offset += len(line)
            continue
        if kind == '.npmrc':
            match = re.fullmatch(r'\s*//[A-Za-z0-9.:-]+/[^\s]*:(?:_authToken)\s*=\s*(\S+)\s*', raw)
            if match:
                _add(result, data, text, match[1], offset + match.start(1), offset + match.end(1), SECRET, 'NPM_REGISTRY_TOKEN')
                offset += len(line)
                continue
        match = _ASSIGN.search(raw)
        if not match or raw[:match.start()].strip('\ufeff \t') not in ('', '-', 'export'):
            offset += len(line)
            continue
        name, tail = match['key'], match['tail']
        catalog_id = SECRET if cargo and name == 'token' else role(name)
        if kind == '.toml':
            value = tomllib.loads('value=' + tail)['value']
        elif tail.startswith(('"', "'")):
            token = re.match(_STR, tail)
            if not token:
                raise ValueError('CONFIG_STRING_SYNTAX')
            value = _unquote(token.group())
            tail = token.group()
        else:
            tail = re.split(r'\s+[;#]', tail, 1)[0].rstrip()
            value = tail
            if kind == '.properties':
                if len(value) - len(value.rstrip('\\')) & 1:
                    raise ValueError('PROPERTIES_CONTINUATION_UNSUPPORTED')
                value = re.sub(r'\\u([0-9a-fA-F]{4})|\\(.)',
                    lambda m: chr(int(m[1], 16)) if m[1] else
                    {'t': '\t', 'r': '\r', 'n': '\n', 'f': '\f'}.get(m[2], m[2]), value)
        start, end = offset + match.start('tail'), offset + match.start('tail') + len(tail)
        basis = 'CONFIG_CREDENTIAL_LITERAL'
        if isinstance(value, str) and (default := _DEFAULT.fullmatch(value)):
            value = default[1]
            begin = tail.find(default[1])
            start += max(0, begin)
            end = start + len(value)
            basis = 'ENVIRONMENT_LITERAL_DEFAULT'
        elif tail[:1] in ('"', "'") and tail[-1:] == tail[:1]:
            # TOML 여러 줄 문자열 꼴을 한 줄에 쓴 값(``password = '''…'''``)은 따옴표 셋을 벗긴다
            width = 3 if kind == '.toml' and len(tail) >= 6 and tail[:3] == tail[:1] * 3 == tail[-3:] else 1
            start += width
            end -= width
        if cargo and name == 'token' and isinstance(value, str) and value.startswith('Bearer '):
            value, start = value[7:], start + 7  # 대체 레지스트리 토큰은 ``Bearer <토큰>`` 꼴일 수 있다
        groups.setdefault(section, []).append((name, value, start, end, catalog_id, basis))
        offset += len(line)
    for fields in groups.values():
        field_values = {x[0]: x[1] for x in fields}
        auth = _auth_context(field_values)
        naver = _naver_context({x[0]: x[1] for x in fields})
        messages = _message_table([x[1] for x in fields])
        for name, value, start, end, catalog_id, basis in fields:
            if name.lower() == 'pass' and auth:
                catalog_id = PASSWORD
            if _translation_label(name, value, field_values) or (messages and _message_text(value)):
                continue
            short = naver and name.lower().replace('_', '').endswith('clientsecret')
            _add(result, data, text, value, start, end, catalog_id,
                'NAVER_CLIENT_SECRET_PAIR' if short else 'CONFIG_AUTH_PASSWORD' if auth else basis,
                seed=auth, short=short)


def _javascript(result, data, text):
    result.strict_assignments = True
    count = 0
    comment_char_end = comment_byte_end = 0
    # Visit lexical boundaries instead of consuming the rest of a minified line.
    # Quoted prose/comments cannot introduce a second assignment within a value.
    for match in _JS_TOKEN.finditer(text):
        if match['comment'] is not None:
            gap = text[comment_char_end:match.start()]
            left = comment_byte_end + len(gap.encode('utf-8'))
            right = left + len(match.group().encode('utf-8'))
            if result.comment_ranges and not gap.strip():
                result.comment_ranges[-1] = (result.comment_ranges[-1][0], right)
            else:
                if len(result.comment_ranges) >= MAX_NODES:
                    raise ValueError('JAVASCRIPT_TOKEN_LIMIT')
                result.comment_ranges.append((left, right))
            comment_char_end, comment_byte_end = match.end(), right
            continue
        if match['regex'] is not None:
            continue
        position = match.end()
        name = match['key']
        if match['string'] is not None:
            delimiter = re.match(r'\s*:', text[position:position + 1024])
            if delimiter is None:
                continue
            name = _unquote(match['string'])
            position += delimiter.end()
        catalog_id = role(name)
        if not catalog_id:
            continue
        count += 1
        if count > MAX_NODES:
            raise ValueError('JAVASCRIPT_TOKEN_LIMIT')
        while position < len(text) and text[position].isspace():
            position += 1
        # Values are at most 128 bytes and concatenation is bounded. Avoid
        # copying the remainder of a multi-megabyte bundle for every candidate.
        tail = text[position:position + 16384]
        if match['key'] is not None and match.group().endswith(':') and (typed := _TS_TYPED.match(tail)):
            # TypeScript 타입 붙은 선언(``const dbPassword: string = "…"``): 타입 뒤 ``=`` 다음이 값
            position += typed.end()
            tail = tail[typed.end():]
        prefix = re.match(r'process\.env\.(\w+)\s*(?:\|\||\?\?)\s*', tail)
        if prefix and role(prefix[1]) != catalog_id:
            continue
        offset = prefix.end() if prefix else 0
        token = re.match(_STR, tail[offset:])
        if token:
            value = _unquote(token.group())
            end_position = offset + token.end()
            for _ in range(8):
                plus = re.match(r'\s*\+\s*', tail[end_position:])
                if plus is None:
                    break
                following = re.match(_STR, tail[end_position + plus.end():])
                piece = _unquote(following.group()) if following else None
                if value is None or piece is None or len(value) + len(piece) > 4096:
                    value = None
                    break
                value += piece
                end_position += plus.end() + following.end()
            remainder = tail[end_position:].lstrip(' \t')
            if (remainder and remainder[0] not in ';,})]\r\n'
                    and not remainder.startswith(('//', '/*'))):
                continue
            start = position + offset + token.start() + 1
            end = position + end_position - 1
            _add(result, data, text, value, start, end, catalog_id,
                'JAVASCRIPT_ENV_DEFAULT' if prefix else 'JAVASCRIPT_CREDENTIAL_LITERAL',
                kind='expression' if end_position != offset + token.end() else 'exact')


def _xml(result, data, text):
    from defusedxml import ElementTree
    from defusedxml.common import DefusedXmlException

    try:
        ElementTree.fromstring(text)
    except (ElementTree.ParseError, DefusedXmlException) as exc:
        raise ValueError('XML_LITERAL_SYNTAX') from exc
    result.strict_assignments = True
    for match in re.finditer(r'<([A-Za-z_:][\w:.-]*)\b[^<>]*>([^<>]*)</\1\s*>', text):
        _add(result, data, text, html.unescape(match[2]), match.start(2), match.end(2),
             role(match[1].split(':')[-1]), 'XML_AUTH_FIELD')
    for match in re.finditer(r'<[A-Za-z_:][\w:.-]*\b([^<>]*)/?>', text):
        attributes = {m[1]: (html.unescape(m[3]), match.start(1) + m.start(3), match.start(1) + m.end(3))
            for m in re.finditer(r'''([\w.:-]+)\s*=\s*(["'])(.*?)\2''', match[1])}
        # <add key="DbPassword" value="..."/>, <option name="password" value="..."/>
        name = attributes.get('key', attributes.get('name'))
        value = attributes.get('value')
        if name and value:
            _add(result, data, text, *value, role(name[0]), 'XML_AUTH_ATTRIBUTE')
        # <connection user="svc" password="..."/>
        for attribute, found in attributes.items():
            if attribute not in ('key', 'name', 'value'):
                _add(result, data, text, *found, role(attribute.split(':')[-1]), 'XML_AUTH_ATTRIBUTE')
    if '<FileZilla3' in text:
        # FileZilla site files keep the password in <Pass>, base64-encoded since 3.26.
        for match in re.finditer(r'<Pass\b([^<>]*)>([^<>]*)</Pass\s*>', text):
            value, kind = html.unescape(match[2]), 'exact'
            if re.search(r'''\bencoding\s*=\s*["']base64["']''', match[1]):
                try:
                    value, kind = base64.b64decode(value, validate=True).decode('utf-8'), 'encoded'
                except (ValueError, UnicodeError):
                    continue
            _add(result, data, text, value, match.start(2), match.end(2), PASSWORD, 'FILEZILLA_PASSWORD',
                 seed=True, kind=kind)


_NETRC_TOKEN = re.compile(r'''"(?:[^"\\\n]|\\.)*"|\S+''')


def _netrc(result, data, text):
    """machine <host> login <user> password <value>, on one line or spread over several."""
    result.strict_assignments = True
    tokens = []
    offset = 0
    for line in text.splitlines(keepends=True):
        if line.lstrip().startswith('#'):
            offset += len(line)
            continue
        if line.split()[:1] == ['macdef']:  # a macro body runs to the next blank line and holds commands
            break
        tokens.extend((m.group(), offset + m.start(), offset + m.end()) for m in _NETRC_TOKEN.finditer(line))
        offset += len(line)
        if len(tokens) > MAX_NODES:
            raise ValueError('CONFIG_LINE_LIMIT')
    for (word, _, _), (value, start, end) in itertools.pairwise(tokens):
        if word != 'password':
            continue
        if len(value) >= 2 and value[0] == value[-1] == '"':
            value, start, end = value[1:-1].replace('\\"', '"').replace('\\\\', '\\'), start + 1, end - 1
        _add(result, data, text, value, start, end, PASSWORD, 'NETRC_PASSWORD', seed=True)


def _pgpass(result, data, text):
    """hostname:port:database:username:password, with \\: and \\\\ escapes inside a field."""
    result.strict_assignments = True
    offset = 0
    for number, line in enumerate(text.splitlines(keepends=True)):
        if number >= MAX_NODES:
            raise ValueError('CONFIG_LINE_LIMIT')
        raw = line.rstrip('\r\n')
        fields = [m for m in re.finditer(r'(?:[^:\\]|\\.)*', raw) if m.end() > m.start() or m.start() == 0
                  or raw[m.start() - 1] == ':']
        if not raw.lstrip().startswith('#') and len(fields) == 5:
            field = fields[4]
            _add(result, data, text, re.sub(r'\\(.)', r'\1', field.group()), offset + field.start(),
                 offset + field.end(), PASSWORD, 'PGPASS_PASSWORD', seed=True)
        offset += len(line)


# XML로 읽는 파일: MSBuild 프로젝트·속성(.csproj·.props·.targets·게시 프로필 .pubxml)과 NuGet 꾸러미 설명도 XML이다
_XML_KINDS = frozenset({'.xml', '.config', '.pom', '.csproj', '.vbproj', '.fsproj', '.props', '.targets', '.pubxml',
                        '.nuspec'})


# 줄 단위로 읽는 종류: MAX_BYTES보다 크면 줄에서 나눈 조각마다 같은 해석을 해 합친다(덜 검사로 두지 않는다)
_LINE_KINDS = frozenset({'text', '.txt', '.log', '.out', '.csv', '.tsv', '.md', '.markdown', '.properties', '.ini',
                         '.cfg', '.cnf', '.conf', '.npmrc', '.sh', '.bash'})


def _line_kind(kind):
    return kind in _LINE_KINDS or kind.startswith('.env')


def _analyze_pieces(data, filename, enabled, base):
    """MAX_BYTES 안의 줄 묶음마다 analyze를 돌려 후보의 자리·줄을 파일 기준으로 옮겨 합친다(조각 경계의 줄은 한 쪽에만).

    한계: 절(``[section]``)·형제 칸으로 보는 문맥은 조각 안에서만, 한 줄이 MAX_BYTES를 넘으면 그 줄은 잘린 채 읽는다
    """
    header = _csv_header(data, interpretation_key(filename))
    start = lines = 0
    strict = True
    while start < len(data):
        stop = min(len(data), start + MAX_BYTES)
        if stop < len(data) and (newline := data.rfind(b'\n', start, stop)) >= 0:
            stop = newline + 1
        piece = analyze(data[start:stop], filename, enabled, csv_header=header if start else None)
        for literal in piece.candidates:
            if len(base.candidates) >= MAX_CANDIDATES:
                base.complete = False
                base.reasons.add('LITERAL_CANDIDATE_LIMIT')
                break
            base.candidates.append(replace(literal, start=literal.start + start, end=literal.end + start,
                                           line=literal.line + lines))
        base.complete = base.complete and piece.complete
        base.reasons |= piece.reasons
        strict = strict and piece.strict_assignments
        lines += data.count(b'\n', start, stop)
        start = stop
    base.strict_assignments = strict
    return base


def _csv_header(data, kind):
    if kind not in ('.csv', '.tsv'):
        return None
    first = data[:data.find(b'\n')] if b'\n' in data else data
    try:
        return next(csv.reader([first.decode('utf-8-sig')], delimiter='\t' if kind == '.tsv' else ','), [])
    except (UnicodeError, csv.Error):
        return None


def _csv(result, data, text, kind, header=None):
    """CSV·TSV 표: 머리글이 이름표(``password``·``api_key`` …)인 칸의 값. 조각이면 파일 첫 줄의 머리글을 받는다"""
    delimiter = '\t' if kind == '.tsv' else ','
    lines = text.splitlines(keepends=True)
    offset = 0
    if header is None:
        if not lines:
            return
        header = next(csv.reader([lines[0].lstrip('\ufeff')], delimiter=delimiter), [])
        offset, lines = len(lines[0]), lines[1:]
    roles = {index: catalog_id for index, name in enumerate(header) if (catalog_id := role(name.strip()))}
    if not roles:
        return
    for line in lines:
        cursor = 0
        for index, cell in enumerate(next(csv.reader([line], delimiter=delimiter), [])):
            position = line.find(cell, cursor) if cell else -1
            if position < 0:
                continue
            cursor = position + len(cell)
            if index in roles:
                _add(result, data, text, cell, offset + position, offset + cursor, roles[index], 'CSV_COLUMN')
        offset += len(line)


def analyze(data, filename, enabled, python_unit=None, *, csv_header=None):
    result = Analysis()
    kind = interpretation_key(filename)
    # Cargo 레지스트리 토큰 파일(``~/.cargo/credentials.toml``)은 TOML이고 ``token``이 시크릿이다
    cargo = kind == '.cargo-credentials'
    if cargo:
        kind = '.toml'
    result.translation_catalog = kind in ('.po', '.pot', '.mo')
    if {PASSWORD, SECRET, 'gitleaks-generic-api-key-v1'} & set(enabled):
        result.noncode_kind = kind
    if not ({PASSWORD, SECRET} & set(enabled)):
        return result
    if kind in ('.css', '.scss', '.less'):
        return Analysis(strict_assignments=True)
    message_file = _message_file(data, kind) or _locale_path(filename)
    result.message_file = message_file
    # AST/config parsers keep the small allocation ceiling. The lexical path
    # builds no AST and remains bounded by input bytes, tokens and candidates.
    json_kind = kind in _JSON_KINDS or kind in ('.yaml', '.yml') and data.lstrip(b'\xef\xbb\xbf \t\r\n')[:1] == b'{'
    lines = json_kind and len(data) > MAX_BYTES and _json_lines(data)
    if not json_kind and len(data) > MAX_BYTES and _line_kind(kind):
        return _analyze_pieces(data, filename, enabled, result)
    if not lines and len(data) > (MAX_LEXICAL_BYTES if kind in _JS_KINDS else MAX_BYTES):
        return Analysis(complete=False, reasons={'LITERAL_INPUT_LIMIT'}, message_file=message_file,
                        translation_catalog=result.translation_catalog)
    try:
        text = data.decode('utf-8')
        if kind in ('.py', '.pyw'):
            _python(result, data, text, python_unit)
        elif kind in ('.csv', '.tsv'):
            _csv(result, data, text, kind, csv_header)
        elif json_kind:
            # JSON 모양의 .yaml(JSON 줄 묶음)도 JSON으로 읽는다. 큰 NDJSON은 문서(줄)마다
            _json_documents(result, data, text, whole=not lines)
        elif kind in ('.yaml', '.yml'):
            _yaml_config(result, data, text)
        elif kind in ('.toml', '.ini', '.cfg', '.cnf', '.properties', '.npmrc', '.env', '.sh', '.bash') or kind.startswith('.env'):
            _line_config(result, data, text, kind, cargo=cargo)
        elif kind == '.netrc':
            _netrc(result, data, text)
        elif kind == '.pgpass':
            _pgpass(result, data, text)
        elif kind in _JS_KINDS:
            _javascript(result, data, text)
        elif kind in _XML_KINDS and text.lstrip().startswith('<'):
            _xml(result, data, text)
        elif kind in ('.css', '.scss', '.less'):
            result.strict_assignments = True
    except (ValueError, SyntaxError, TypeError, KeyError, IndexError, UnicodeError, RecursionError, MemoryError, OverflowError) as exc:
        result.complete = False
        # 구조를 끝까지 읽지 못한 파일(TOML로 읽히지 않는 ``.toml``, 끝까지 못 읽은 YAML, 다른 줄에 ``\`` 줄 이음이 있는
        # ``.properties``, 여러 줄 따옴표 값이 있는 ``.env``, 깨진 XML·.netrc …)은 구조를 고집하지 않는다. 그러지 않으면
        # 읽다 만 후보도 정규식 후보도 없이 깨끗한 파일로 남는다
        result.strict_assignments = False
        reason = str(exc) if isinstance(exc, ValueError) and re.fullmatch(r'[A-Z_]{1,64}', str(exc)) else 'LITERAL_SYNTAX_UNSUPPORTED'
        result.reasons.add(reason)
    if PASSWORD in enabled:
        for match in _BASIC.finditer(data):
            if len(result.candidates) >= MAX_CANDIDATES:
                result.complete = False
                result.reasons.add('LITERAL_CANDIDATE_LIMIT')
                break
            try:
                user, separator, password = base64.b64decode(match[1], validate=True).decode('utf-8').partition(':')
            except (ValueError, UnicodeError, binascii.Error):
                continue
            if separator and user and value_ok(password.encode(), PASSWORD):
                result.candidates.append(Literal(password.encode(), data.count(b'\n', 0, match.start(1)) + 1,
                    'HTTP_BASIC_PASSWORD', PASSWORD, match.start(1), match.end(1), True, 'encoded'))
    result.candidates = [c for c in result.candidates if c.catalog_id in enabled]
    if message_file:
        # 문구 파일의 낱말 값은 번역문이다(``new_password: Kata laluan baru``). 숫자·기호가 든 값은 남는다.
        result.candidates = [c for c in result.candidates
                             if c.span_kind != 'exact' or not _message_text(c.value.decode('utf-8', 'replace'))]
    return result


_COUNTING_RUN = re.compile(rb'(?i)abcdef[0-9]{4}|[0-9]{4}abcdef|0123456|1234567|abcdefg')
_HEX_BYTES = re.compile(rb'(?:[0-9a-fA-F]{2}){8,}')
_IDENTIFIER_FIELD = re.compile(r'(?:[a-z0-9]I[dD]|[_-][iI][dD])\Z')
_PATH_FIELD = re.compile(rb'''["'][^"'\s]*/[^"'\s/]*\.[A-Za-z0-9]{1,5}["']\s*[:=]\s*["']?\Z''')


def _counting_value(value):
    """Test-vector filler, not key material: 000102..., 00112233..., abcdef0123456789, 12345678."""
    if _COUNTING_RUN.search(value) or _is_sequential(value.decode('latin-1')):
        return True
    if not _HEX_BYTES.fullmatch(value):
        return False
    raw = bytes.fromhex(value.decode('ascii'))
    steps = {}
    for left, right in itertools.pairwise(raw):
        step = (right - left) % 256
        steps[step] = steps.get(step, 0) + 1
    step = max(steps, key=steps.get)
    return step != 0 and steps[step] * 5 >= (len(raw) - 1) * 4


_LOCK_FILE = re.compile(r'(?:\.lock|\.lockb|\.sum|-lock\.(?:json|ya?ml))\Z', re.IGNORECASE)


_HASH_FIELD = re.compile(r'(?i)(?:hash|sha1|sha224|sha256|sha384|sha512|md5|digest|checksum|fingerprint)\Z')


def _generic_key_allowed(prefix, field, value, filename=''):
    """Reject generic key candidates whose value counts up or whose field names an identifier or a file."""
    # 잠금 파일(yarn.lock·Cargo.lock·go.sum·i18n.lock …)의 값은 도구가 적어 둔 체크섬이다
    if _LOCK_FILE.search(filename.split('?', 1)[0]):
        return False
    if _counting_value(value):
        return False
    name = field[1].decode('ascii') if field else ''
    # token_sha256·KEY_FINGERPRINT·checksum: 값이 무엇의 해시·지문이다(비밀이 아니라 그것을 확인하는 값).
    # passwordHash·passwordDigest는 비밀번호에서 나온 값이라(깨질 수 있다) 남긴다
    if _HASH_FIELD.search(name) and not re.search(r'(?i)pass(?:word|wd)?|pwd', name):
        return False
    # idempotency_key·Idempotency-Key: 같은 요청을 두 번 처리하지 않으려고 호출자가 만드는 요청 번호다
    if re.search(r'(?i)idempoten', name):
        return False
    # URL 쿼리의 $skiptoken·pageToken·NextToken·continuationToken·$deltatoken·redir_token: 서버가 준 목록 넘김·
    # 동기화·되돌리기 위치다. 다음 요청에 그대로 돌려줄 뿐 그것만으로 무엇에 접근할 권한이 없다. 쿼리 안(`?`·`&`·`$`
    # 바로 뒤)의 이름만 본다. JSON·코드의 같은 이름(`"nextToken": …`)은 남긴다
    if (field and re.search(rb'(?:[?&$]|%24)\Z', prefix[:field.start(1)])
            and re.search(r'(?i)(?:skip|page|next|continuation|cursor|delta|sync|redir(?:ect)?)[_.-]?token', name)):
        return False
    # clientId, KeyMaterialId and x-amz-apigw-id name a resource. secret_id is itself a credential.
    if _IDENTIFIER_FIELD.search(name) and 'secret' not in name.lower():
        return False
    # {"lib/puppet/type/apt_key.rb": "<md5>"}: a checksum table keyed by file path.
    return not _PATH_FIELD.search(prefix)


_UUID_VALUE = re.compile(rb'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z')
_KEY_CREDENTIAL_WORD = re.compile(r'api|secret|access|auth|token|private|licen[cs]e|client|master|sign|crypt|session|pass|cred')
# 같은 *key 이름에 서로 다른 UUID가 이만큼 붙은 파일은 레코드 표다
RECORD_KEY_MIN = 5


def _record_key_table(analysis, data, name, value):
    """
    UUID 값이 레코드 표의 식별자인지: 이 파일이 같은 *key 이름(contentKey·key·Key)에 서로 다른 UUID를 RECORD_KEY_MIN개 이상 준다

    CMS 픽스처·목업 데이터처럼 문서·항목마다 UUID 키를 단 표의 값이다. 같은 이름의 진짜 키가 한 파일에 다섯 개 넘게
    서로 다른 값으로 들어 있는 일은 드물다. 이름에 자격증명 낱말(api·secret·access·license …)이 있으면 보지 않는다.

    Args:
        analysis: 이 파일의 분석 결과(이름별 개수를 담아 둔다)
        data: 파일 전체 바이트
        name: 값 앞의 필드 이름
        value: 후보 값

    Returns:
        bool: 레코드 표의 UUID이면 True
    """
    if not _UUID_VALUE.match(value):
        return False
    words = [word for word in credential_words(name).split('_') if word]
    if not words or words[-1] != 'key' or any(_KEY_CREDENTIAL_WORD.search(word) for word in words[:-1]):
        return False
    if name not in analysis.uuid_key_values:
        pattern = (rb'(?<![A-Za-z0-9_])' + re.escape(name.encode('ascii')) + rb'''["']?\s*(?::=|[:=])\s*["']?('''
                   + _UUID_VALUE.pattern[:-2] + rb')')
        analysis.uuid_key_values[name] = len({m[1].lower() for m in re.finditer(pattern, data)})
    return analysis.uuid_key_values[name] >= RECORD_KEY_MIN


# XAML 지시어 이름(``x:Key="EmptyShelf.200"``)과 태그 확장 값(``Password="{x:Bind ViewModel.Password}"``)
_XAML_DIRECTIVE = re.compile(rb'''(?<![\w:])x:(?:Key|Name|Uid|Class)\s*=\s*["']\Z''')
_XAML_MARKUP = re.compile(rb'\{(?:x:)?(?:Bind|Binding|StaticResource|DynamicResource|ThemeResource|TemplateBinding'
                          rb'|CustomResource|RelativeSource)\b')


def candidate_filtered(analysis, catalog_id, start, end, data, filename=''):
    """
    이 자리의 값이 이름·값 모양으로 보아 자격증명이 아닌지(UI 이름표, 코드 참조, 문자열 안 이름, 잠금 파일, XAML 이름 …)

    ``candidate_allowed``의 앞부분이다. 구조 분석기가 대입을 맡는 형식에서 정규식 후보를 미루는 판정은 넣지 않는다 —
    HTML 개체 보기는 원본에서 이것만 따른다(개체로 감싼 값은 구조 분석기가 보지 못한다).
    """
    if catalog_id in (PASSWORD, SECRET, 'gitleaks-generic-api-key-v1'):
        # 해석된 Python에서 문자열·주석 밖은 코드다. 숫자가 아닌 코드 낱말(이름·속성·키워드 인자 ``key=keys``·
        # f-string 보간 ``{VALUE}``·타입 ``bytes``)은 값이 아니라 참조다. 숫자(``0x2b7e…``)는 남긴다
        if (analysis.python_strings is not None and not data[start:start + 1].isdigit()
                and not _python_text(analysis, data, start, end)):
            return True
        # ``kubectl create secret generic … --from-file=POSTGRES_PASSWORD=secrets/POSTGRES_PASSWORD``: 값은 파일 경로다
        if catalog_id in (PASSWORD, SECRET) and analysis.python_strings is None:
            if analysis.kubectl is None:
                analysis.kubectl = b'kubectl' in data
            if (analysis.kubectl and _kubectl_file_reference(analysis, data, start, end)
                    and (_noncode(analysis, data) is None or _outside_noncode(analysis, data, start, end))):
                return True
        prefix = data[max(0, start - 512):start]
        if _XAML_DIRECTIVE.search(prefix) or _XAML_MARKUP.match(data, start):
            return True
        # .proto의 ``이름 = 번호;``는 필드·열거 번호다(USER_CHANGE_PASSWORD = 15004)
        if interpretation_key(filename) == '.proto' and data[start:end].isdigit():
            return True
        field = re.search(rb'''([A-Za-z_][A-Za-z0-9_.-]*)["']?\s*(?::=|[:=])\s*["']?\Z''', prefix)
        # Names such as changeToken and invalid_service_token can hold real
        # test credentials. UI name evidence must be accompanied by message text.
        if (field and is_ui_credential_field(field[1].decode('ascii'))
                and any(char in b' \t\r\n' for char in data[start:end])):
            return True
        if (interpretation_key(filename) in (_CODE_KINDS | _SCRIPT_KINDS) and prefix[-1:] not in (b'"', b"'")
                and re.fullmatch(rb'[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*', data[start:end])
                and _outside_noncode(analysis, data, start, end)):
            return True
        # sb.append("    password: ").append(toIndentedString(password)): 이름은 문자열 안의 글자이고,
        # 값은 그 문자열이 닫힌 뒤의 코드다(생성된 toString·직렬화 코드)
        if (catalog_id in (PASSWORD, SECRET) and field and _noncode(analysis, data) is not None
                and _outside_noncode(analysis, data, start, end)
                and not _outside_noncode(analysis, data, start - len(prefix) + field.start(1), end)):
            return True
        # 잠금 파일의 이름표는 꾸러미 이름이고 값은 판 범위다(``"@inquirer/password": "^4.0.23"``)
        if catalog_id in (PASSWORD, SECRET) and _LOCK_FILE.search(filename.split('?', 1)[0]):
            return True
        if catalog_id == 'gitleaks-generic-api-key-v1' and not _generic_key_allowed(
                prefix, field, data[start:end], filename):
            return True
        if (catalog_id == 'gitleaks-generic-api-key-v1' and field
                and _record_key_table(analysis, data, field[1].decode('ascii'), data[start:end])):
            return True
    return False


def candidate_allowed(analysis, catalog_id, start, end, data, filename=''):
    if candidate_filtered(analysis, catalog_id, start, end, data, filename):
        return False
    if message_value(analysis, catalog_id, data, start, end):
        return False
    if catalog_id in (PASSWORD, SECRET) and analysis.strict_assignments:
        # Comments may contain independent literals; they do not become index seeds.
        index = bisect_right(analysis.comment_ranges, (start, len(data) + 1)) - 1
        if index >= 0 and end <= analysis.comment_ranges[index][1]:
            return True
        prefix = data[data.rfind(b'\n', 0, start) + 1:start].lstrip()
        if prefix.startswith(b'#'):
            return True
        if analysis.yaml_values:
            return _yaml_embedded(analysis, data, start, end)
        # Python: 문자열 글 속 대입(``"password=…"``), 문자열 밖이면 줄 끝 주석(``connect(host)  # password=…``)
        if analysis.python_strings is None:
            return False
        if _contained(_python_spans(analysis), start, end):
            return _python_embedded(analysis, data, start, end)
        return _python_comment(analysis, data, start)
    if catalog_id.startswith('idpw-connection-') and analysis.python_strings is not None:
        return any(left <= start and end <= right for left, right in analysis.python_strings)
    return True
