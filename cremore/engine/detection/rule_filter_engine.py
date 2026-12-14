"""Passive match filters shared by the Python and Rust candidate paths."""

import json
import re
from functools import lru_cache

from cremore.engine.detection.value_checker import shannon_entropy
from cremore.utils.regex import compile_bytes

_JS_ASSIGNMENT = compile_bytes(
    r'^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+\s*=\s*(?:void|undefined|null|true|false)$')
_VAULT_REFERENCE = re.compile(
    rb'vault:(?:[A-Za-z0-9_.-]{1,256}/){1,32}[A-Za-z0-9_.-]{1,256}#[A-Za-z0-9_.-]{1,128}(?:#[0-9]{1,10})?')


def is_secret_reference(value):
    """Recognize the Bank-Vaults reference grammar, not a Vault login token."""
    return bool(_VAULT_REFERENCE.fullmatch(value))


def secret_references(data, key, limit):
    """Retain value-free reference coordinates outside secret exposure findings."""
    from cremore.engine.detection.fingerprint_engine import fingerprint

    result = []
    line, previous = 1, 0
    for match in _VAULT_REFERENCE.finditer(data):
        if match.start() and data[match.start() - 1] not in b'\t\r\n =:\"\'':
            continue
        if match.end() < len(data) and data[match.end()] not in b'\t\r\n \"\',;}])':
            continue
        if len(result) >= limit:
            return result, False
        line += data.count(b'\n', previous, match.start())
        previous = match.start()
        result.append({'kind': 'vault_reference', 'fingerprint': fingerprint(match[0], key=key),
            'start_byte': match.start(), 'end_byte': match.end(),
            'line_number': line})
    return result, True


class MatchFilter:
    """Compile trusted declarative rules once; never contact an issuer."""

    def __init__(self, policy):
        self.path = compile_bytes(policy['path']) if policy.get('path') else None
        self.path_only = bool(policy.get('path_only'))
        self.entropy = float(policy.get('entropy', 0))
        self.reject_js_assignment = bool(policy.get('reject_js_assignment'))
        self.allowlists = tuple((
            row.get('condition', 'OR').upper(), row.get('regexTarget', 'secret'),
            tuple(compile_bytes(expr) for expr in row.get('paths', ())),
            tuple(compile_bytes(expr) for expr in row.get('regexes', ())),
            tuple(word.lower().encode() for word in row.get('stopwords', ())),
        ) for row in policy.get('allowlists', ()))

    def path_matches(self, path):
        path = path.replace('\\', '/').encode()
        if self.path is not None and not self.path.search(path):
            return False
        return not any(condition == 'OR' and any(p.search(path) for p in paths)
                       for condition, _, paths, _, _ in self.allowlists)

    def accepts(self, view, match, secret, path, *, path_checked=False):
        # path_checked: the caller already applied path_matches to this path (once per scanned object)
        if not path_checked and not self.path_matches(path):
            return False
        if self.entropy and shannon_entropy(secret) <= self.entropy:
            return False
        start, end = match.start(), match.end()
        if self.reject_js_assignment and path.lower().endswith(('.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx')):
            offset = view.find(secret, start, end)
            if (offset >= 0 and (not offset or view[offset - 1] not in b'\'"`')
                    and _JS_ASSIGNMENT.search(secret)):
                return False
        line_end = view.find(b'\n', end)
        line = view[view.rfind(b'\n', 0, start) + 1:line_end if line_end >= 0 else len(view)]
        normalized_path = path.replace('\\', '/').encode()
        for condition, target, paths, regexes, stopwords in self.allowlists:
            value = view[start:end] if target == 'match' else line if target == 'line' else secret
            checks = []
            if paths:
                checks.append(any(p.search(normalized_path) for p in paths))
            if regexes:
                checks.append(any(p.search(value) for p in regexes))
            if stopwords:
                checks.append(any(word in secret.lower() for word in stopwords))
            if checks and (all(checks) if condition == 'AND' else any(checks)):
                return False
        return True


@lru_cache(maxsize=512)
def _compiled(serialized):
    return MatchFilter(json.loads(serialized))


def compile_filter(policy):
    return _compiled(json.dumps(policy, sort_keys=True)) if policy else None


def annotate_evidence(detection, path):
    """Keep passive evidence, review context and live validity independent."""
    extra = detection.extra_safe_data
    if detection.material_kind == 'FILE_CANDIDATE':
        kind = 'file_path_only'
    elif detection.material_kind == 'CONTAINER_CANDIDATE':
        kind = 'container_structure'
    elif detection.material_kind == 'IDENTIFIER_ONLY':
        kind = 'identifier_only'
    elif extra.get('literal_basis') == 'KNOWN_PASSWORD_LITERAL':
        kind = 'known_value_match'
    elif extra.get('literal_basis'):
        kind = 'structured_literal'
    else:
        kind = 'format_match'
    extra['evidence_kind'] = kind
    # Passive cache entries must not acquire live-verification metadata.
    # Consumers already interpret an absent state as not_attempted.
    # A path is weak context, never permission to discard a real production key.
    parts = (path + '/' + detection.source_member).replace('\\', '/').lower().split('/')
    markers = {'test', 'tests', '__tests__', 'fixture', 'fixtures', 'example',
               'examples', 'sample', 'samples', 'demo', 'demos'}
    if any(p in markers or re.search(r'(?:^|[_.-])(?:test|spec|example|sample|demo)[_.-]', p)
           for p in parts):
        extra['review_context'] = 'test_or_example_path'
