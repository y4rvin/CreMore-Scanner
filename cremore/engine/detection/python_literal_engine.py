"""Bounded, non-executing Python literal extraction for password candidates.

This is not taint analysis. Environment defaults require an imported os API and
password labels. Other literals require an exact match against a caller-scoped
HMAC index. No target code, imports, callbacks, or live credentials are executed.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from cremore.engine.detection.fingerprint_engine import fingerprint
from cremore.engine.detection.idpw_candidate_engine import _config_value_ok

PASSWORD_RULE_ID = "idpw-password-assignment-v1"
MAX_SOURCE_BYTES = 256 * 1024
MAX_AST_NODES = 20000
MAX_LITERAL_CANDIDATES = 4096
MAX_KNOWN_PASSWORDS = 50000
_LABEL = re.compile(r"(?:^|_)(?:password|passwd|pwd|pass|passphrase)\Z", re.IGNORECASE)
_HEREDOC = re.compile(
    r"^[ \t]*python(?:3(?:\.\d+)?)?[ \t]+-[ \t]+<<(?P<q>['\"])"
    r"(?P<delimiter>[A-Za-z_][A-Za-z0-9_]{0,31})(?P=q)[ \t]*$")


@dataclass(frozen=True)
class PasswordLiteral:
    """Transient value; callers must sanitize before storing or returning it."""

    value: bytes = field(repr=False)
    line: int
    basis: str
    start: int | None = None
    end: int | None = None
    index_eligible: bool = False
    span_kind: str = 'exact'


class ParsedUnit:
    """One parsed source: nodes in ast.walk order, each node's parent, and whether the node limit cut the walk."""

    __slots__ = ('_functions', 'by_type', 'limit', 'nodes', 'parents', 'source', 'truncated')

    def __init__(self, source, limit):
        self.source = source
        self.limit = limit
        self.nodes = nodes = [ast.parse(source)]
        self.parents = parents = {}
        # 종류별 노드(순회 순서 그대로). 한 종류만 보는 단계가 전체 노드를 다시 훑지 않게 한다
        self.by_type = by_type = {type(nodes[0]): [nodes[0]]}
        self.truncated = limit < 1
        self._functions = None
        base = ast.AST
        for node in nodes:  # appending while iterating visits breadth first, the order ast.walk yields
            # Same children in the same order as ast.iter_child_nodes, without its two generator layers.
            for name in node._fields:
                value = getattr(node, name, None)
                for child in value if type(value) is list else (value,):
                    if isinstance(child, base):
                        if len(nodes) >= limit:
                            self.truncated = True
                            return
                        parents[child] = node
                        nodes.append(child)
                        kind = type(child)
                        if kind in by_type:
                            by_type[kind].append(child)
                        else:
                            by_type[kind] = [child]

    def environment_functions(self):
        if self._functions is None:
            self._functions = _environment_functions(self.by_type)
        return self._functions


@dataclass
class LiteralResult:
    candidates: list[PasswordLiteral]
    complete: bool = True
    # Whole-file parse kept so the literal-context pass does not parse and walk the same source again.
    unit: ParsedUnit | None = field(default=None, repr=False, compare=False)


def _name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _name(node.value)
        return f"{parent}.{node.attr}" if parent else ""
    return ""


def _environment_functions(by_type):
    """Resolve explicit os imports, rejecting aliases rebound anywhere in a unit."""
    aliases = {}
    blocked = set()
    for node in by_type.get(ast.Import, ()):
        for alias in node.names:
            if alias.name == 'os':
                aliases[alias.asname or 'os'] = 'os'
            else:
                blocked.add(alias.asname or alias.name.split('.')[0])
    for node in by_type.get(ast.ImportFrom, ()):
        if node.module == 'os' and not node.level:
            for alias in node.names:
                if alias.name in ('getenv', 'environ'):
                    aliases[alias.asname or alias.name] = 'os.' + alias.name
        else:
            if any(alias.name == '*' for alias in node.names):
                return set()
            blocked.update(alias.asname or alias.name for alias in node.names)
    for node in by_type.get(ast.Name, ()):
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            blocked.add(node.id)
    for node in by_type.get(ast.arg, ()):
        blocked.add(node.arg)
    for kind in (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef):
        for node in by_type.get(kind, ()):
            blocked.add(node.name)
    for node in by_type.get(ast.Attribute, ()):
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            blocked.add(_name(node).split('.')[0])
    functions = set()
    for alias, target in aliases.items():
        if alias in blocked:
            continue
        if target == 'os':
            functions.update((alias + '.getenv', alias + '.environ.get'))
        elif target == 'os.getenv':
            functions.add(alias)
        else:
            functions.add(alias + '.get')
    return functions


def _password_context(call, parents):
    parent = parents.get(call)
    if isinstance(parent, ast.keyword):
        return bool(parent.arg and _LABEL.search(parent.arg))
    if isinstance(parent, (ast.Assign, ast.AnnAssign)):
        targets = parent.targets if isinstance(parent, ast.Assign) else [parent.target]
        return any(_LABEL.search(_name(target).split('.')[-1]) for target in targets)
    if isinstance(parent, ast.Dict):
        return any(value is call and isinstance(key, ast.Constant)
                   and isinstance(key.value, str) and _LABEL.search(key.value)
                   for key, value in zip(parent.keys, parent.values))
    return False


def _defaults(nodes, parents, functions):
    output = set()
    for node in nodes:
        if not isinstance(node, ast.Call) or _name(node.func) not in functions:
            continue
        if not node.args or not isinstance(node.args[0], ast.Constant):
            continue
        label = node.args[0].value
        if not isinstance(label, str) or not _LABEL.search(label) or not _password_context(node, parents):
            continue
        default = node.args[1] if len(node.args) == 2 and not node.keywords else None
        if len(node.args) == 1 and len(node.keywords) == 1 and node.keywords[0].arg == 'default':
            default = node.keywords[0].value
        if isinstance(default, ast.Constant) and isinstance(default.value, str):
            try:
                value = default.value.encode('utf-8')
            except UnicodeEncodeError:
                continue
            if _config_value_ok(value):
                output.add(default)
    return output


def _units(text, suffix):
    if suffix in ('.py', '.pyw'):
        return [(text, 0)], True
    lines = text.splitlines()
    output = []
    index = 0
    while index < len(lines):
        match = _HEREDOC.fullmatch(lines[index])
        if not match:
            index += 1
            continue
        start = index + 1
        end = start
        while end < len(lines) and lines[end] != match['delimiter']:
            end += 1
        if end == len(lines):
            return output, False
        output.append(('\n'.join(lines[start:end]), start))
        index = end + 1
    return output, True


def password_literals(data, filename, *, key, known_fingerprints=frozenset()):
    """Return bounded literal candidates with original line numbers, never eval."""
    suffix = PurePosixPath(filename.split('?', 1)[0].split('#', 1)[0]).suffix.lower()
    if suffix not in ('.py', '.pyw', '.sh', '.bash'):
        return LiteralResult([])
    if len(data) > MAX_SOURCE_BYTES:
        return LiteralResult([], False)
    try:
        text = data.decode('utf-8-sig')
    except UnicodeDecodeError:
        return LiteralResult([], False)
    units, complete = _units(text, suffix)
    output = []
    node_count = literal_count = 0
    shared = None
    for index, (source, line_offset) in enumerate(units):
        try:
            unit = ParsedUnit(source, MAX_AST_NODES - node_count)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            complete = False
            continue
        if suffix in ('.py', '.pyw'):
            shared = unit
        if unit.truncated:
            return LiteralResult(output, False, shared)
        nodes, parents = unit.nodes, unit.parents
        node_count += len(nodes)
        functions = unit.environment_functions()
        # Candidates come only from os environment defaults (needs os functions) or the known-value index (needs a
        # key and fingerprints). Without both, the loop below can only count string constants toward
        # MAX_LITERAL_CANDIDATES; in the last unit, with no more nodes than that limit, it cannot reach it either.
        if (not functions and not (key and known_fingerprints) and index == len(units) - 1
                and literal_count + len(nodes) <= MAX_LITERAL_CANDIDATES):
            continue
        defaults = _defaults(nodes, parents, functions)
        for node in unit.by_type.get(ast.Constant, ()):
            if not isinstance(node.value, str):
                continue
            # Constants inside f-strings are fragments, not whole runtime values.
            if isinstance(parents.get(node), ast.JoinedStr):
                continue
            if not 6 <= len(node.value) <= 128:
                continue
            literal_count += 1
            if literal_count > MAX_LITERAL_CANDIDATES:
                return LiteralResult(output, False, shared)
            try:
                value = node.value.encode('utf-8')
            except UnicodeEncodeError:
                continue
            if node in defaults:
                basis = 'PYTHON_ENV_DEFAULT'
            elif key and known_fingerprints and fingerprint(value, key=key) in known_fingerprints:
                basis = 'KNOWN_PASSWORD_LITERAL'
            else:
                continue
            lines = data.splitlines(keepends=True)
            start = sum(map(len, lines[:node.lineno + line_offset - 1])) + node.col_offset
            end = sum(map(len, lines[:node.end_lineno + line_offset - 1])) + node.end_col_offset
            if data.startswith(b'\xef\xbb\xbf') and node.lineno + line_offset == 1:
                start += 3
                if node.end_lineno + line_offset == 1:
                    end += 3
            token = data[start:end]
            quoted = re.match(rb'''[rRuU]*(\"\"\"|''' + b"'''" + rb'''|["'])''', token)
            if quoted and token.endswith(quoted[1]):
                start += quoted.end()
                end -= len(quoted[1])
            output.append(PasswordLiteral(value, node.lineno + line_offset, basis, start, end,
                basis == 'PYTHON_ENV_DEFAULT'))
    return LiteralResult(output, complete, shared)
