"""Adapt pinned MIT Gitleaks rule data; see gitleaks_LICENSE.txt for attribution.

This is passive syntax/entropy discovery, not credential verification. Public
identifiers and file-presence candidates are explicitly distinguished.
"""
import re
import tomllib
from functools import lru_cache
from pathlib import Path

from cremore.engine.detection.detection_model import CatalogEntry, Definition, PatternDef
from cremore.engine.detection.value_checker import pem_body_is_key_material

VERSION = '8.30.1'
PREFIX = 'gitleaks-'
SOURCE = f'https://github.com/gitleaks/gitleaks/blob/v{VERSION}/config/gitleaks.toml'
IDENTIFIERS = frozenset({
    'adobe-client-id', 'alibaba-access-key-id', 'asana-client-id', 'bitbucket-client-id',
    'discord-client-id', 'linkedin-client-id', 'looker-client-id', 'messagebird-client-id',
    'plaid-client-id', 'sendbird-access-id', 'sumologic-access-id', 'yandex-aws-access-token',
    'aws-access-token', 'flutterwave-public-key', 'lob-pub-api-key', 'mailgun-pub-key',
})
IDENTIFIER_RULES = frozenset(f'{PREFIX}{name}-v1' for name in IDENTIFIERS)
GENERIC_RULES = frozenset({'generic-api-key', 'jwt', 'jwt-base64', 'curl-auth-header',
                          'curl-auth-user', 'private-key', 'kubernetes-secret-yaml'})
_PROVIDERS = {'1password': 'onepassword', 'hashicorp': 'hashicorp', 'new': 'newrelic',
              'microsoft': 'microsoft', 'private': 'generic', 'curl': 'generic',
              'generic': 'generic', 'jwt': 'generic', 'pkcs12': 'generic'}
# Nested groups in these upstream expressions are incidental, not credential material.
_WHOLE = frozenset({'jwt-base64', 'microsoft-teams-webhook'})
_ALTERNATIVES = {'atlassian-api-token': (1, 2), 'curl-auth-header': tuple(range(1, 9)),
                 'kubernetes-secret-yaml': (1, 2)}
_HEADER_FALLBACK = 'http-bearer-token-v1'
# URL 쿼리에 든 base64 값은 끝 패딩이 퍼센트 인코딩돼 있다(``?token=…wA%3D%3D``). 원래 값 문자에 ``%``가 없어 일치가
# 패딩 앞에서 끊기고 끝 경계에 걸려 통째로 빠졌다. 패딩만 더 받고 지문은 ``=``로 되돌린 값으로 낸다.
_GENERIC_VALUE = r'([\w.=-]{10,150}|'
_GENERIC_VALUE_PADDED = r'([\w.=-]{10,150}(?:%3[Dd]){0,3}|'
_ENCODED_PADDING = re.compile(rb'(?:%3[Dd])+\Z')
# URL 쿼리 값은 다음 인자 앞의 `&`에서 끝난다(`?api_key=…&agency=CT`). 원래 끝 경계(공백·따옴표·`;`·줄 끝)에 `&`가 없어
# 뒤에 인자가 더 있는 쿼리 값은 통째로 빠졌다. 값 글자에는 `&`가 없으니 경계만 넓힌다
_GENERIC_END = r'''(?:[\x60'"\s;]|\\[nr]|$)'''
_GENERIC_END_QUERY = r'''(?:[\x60'"\s;&]|\\[nr]|$)'''


def _decode_padding(secret):
    """끝의 퍼센트 인코딩 패딩(``%3D``)을 ``=``로 되돌린다. 패딩이 없으면 그대로."""
    return _ENCODED_PADDING.sub(lambda m: b'=' * (len(m[0]) // 3), secret)


@lru_cache(maxsize=1)
def snapshot():
    return tomllib.loads(Path(__file__).with_name('gitleaks_rules.toml').read_text('utf-8'))


# 규칙 설명은 문장이다("Detected a Generic API Key, potentially exposing ..."). 화면 이름은 그 앞 명사구만 쓰고(고유 이름의 대소문자를
# 지킨다), 그 모양이 아니면 규칙 ID를 단어마다 대문자로 쓴다
_LEAD = re.compile(r"^(?:Detected|Discovered|Identified|Uncovered|Found)\s+(?:an?\s+|the\s+)?(?:potential\s+|possible\s+)?", re.IGNORECASE)
_TAIL = re.compile(r"(?:[,.;]|\s+(?:which|that|posing|potentially|risking|exposing|allowing|compromising|could|might|may|enabling|"
                   r"leading|threatening|giving|granting)\b).*$", re.IGNORECASE)
_UPPER = frozenset({"ad", "api", "aws", "ci", "cd", "gcp", "id", "jwt", "pat", "pgp", "sdk", "ssh", "url", "yaml"})
NAME_MAX = 40
_BRANDS = {"github": "GitHub", "gitlab": "GitLab", "openai": "OpenAI", "pypi": "PyPI", "npm": "npm"}


def short_name(rule_id: str, description: str) -> str:
    """
    규칙 하나의 화면 이름(목록·필터의 유형 이름)

    Args:
        rule_id: gitleaks 규칙 ID(예 generic-api-key)
        description: gitleaks 규칙 설명 문장

    Returns:
        str: 설명의 앞 명사구가 규칙 ID의 첫 낱말을 담고 NAME_MAX자 안이면 그것, 아니면 규칙 ID를 단어마다 대문자로
    """
    if _LEAD.match(description):
        text = _TAIL.sub("", _LEAD.sub("", description.strip())).strip()
        if 3 <= len(text) <= NAME_MAX and rule_id.split("-")[0].lower() in text.lower().replace(" ", ""):
            return text[:1].upper() + text[1:]
    return id_name(rule_id)


def id_name(rule_id: str) -> str:
    """규칙 ID를 단어마다 대문자로(약어는 모두 대문자) — 설명에서 이름을 얻지 못했거나 이름이 다른 규칙과 겹칠 때"""
    return " ".join(_BRANDS.get(word) or (word.upper() if word in _UPPER else word[:1].upper() + word[1:]) for word in rule_id.split("-"))


def definitions():
    """Return 221 content detectors and one explicitly unverified path candidate."""
    data = snapshot()
    result = []
    # 다른 규칙과 같은 이름이 되면(예 Heroku 두 판) 규칙 ID 이름으로 — 유형 필터에서 서로 구분된다
    found = [short_name(row['id'], row['description']) for row in data['rules']]
    names = {row['id']: id_name(row['id']) if found.count(text) > 1 else text for row, text in zip(data['rules'], found)}
    for row in data['rules']:
        name = row['id']
        provider = _PROVIDERS.get(name.split('-')[0], name.split('-')[0])
        kind = name.replace('-', '_').upper()
        path_only = 'regex' not in row
        if name in IDENTIFIERS:
            kind += '_IDENTIFIER'
        if path_only:
            kind = 'KEYSTORE_FILE_CANDIDATE'
        # Go/RE2's POSIX alnum is ASCII. The explicit equivalent also avoids a
        # deliberate Rust fallback and is understood by Python's test generator.
        expression = row.get('regex', r'\b\B').replace('[[:alnum:]]', '[A-Za-z0-9]')
        if name == 'generic-api-key':
            if _GENERIC_VALUE not in expression or not expression.endswith(_GENERIC_END):
                raise ValueError('generic-api-key value group changed upstream')
            expression = expression.replace(_GENERIC_VALUE, _GENERIC_VALUE_PADDED, 1)
            expression = expression[:-len(_GENERIC_END)] + _GENERIC_END_QUERY
        indices = _ALTERNATIVES.get(name, (row.get('secretGroup'),))
        result.append(Definition(
            catalog=CatalogEntry(
                id=f'{PREFIX}{name}-v1', name=names[name], provider=provider,
                credential_type=kind, description='Passive candidate; issuer validity is not checked.',
                keywords=tuple(row.get('keywords', ())),
                source_url=SOURCE, provenance='gitleaks-mit-8.30.1',
                match_strategy='regex, entropy, path and allowlist filters', confidence='low' if (
                    path_only or name in IDENTIFIERS or name in GENERIC_RULES) else 'medium',
            ),
            detector_name='CreMoreCatalog' + ''.join(word.title() for word in name.split('-')),
            # 머리줄·꼬리줄만 적은 코드를 기본 개인 키 규칙과 같은 기준으로 뺀다
            validate=pem_body_is_key_material if name == 'private-key' else None,
            context_validate=_sourcegraph_context if name == 'sourcegraph-access-token' else None,
            normalize=_decode_padding if name == 'generic-api-key' else None,
            patterns=tuple(PatternDef(expr=expression, secret_group_index=index,
                                      whole_match=name in _WHOLE) for index in indices),
            match_policy={'entropy': row.get('entropy', 0), 'path': row.get('path', ''),
                          'path_only': path_only,
                          'reject_js_assignment': name == 'generic-api-key',
                          'allowlists': [data['allowlist'], *row.get('allowlists', ())]},
        ))
    return result


def _sourcegraph_context(before, secret):
    """앞머리 ``sgp_`` 없는 40자리 16진수는 git 커밋 해시와 같은 모양이라, 같은 줄 앞에 sourcegraph가 있을 때만 받는다."""
    return secret.lower().startswith(b'sgp_') or b'sourcegraph' in before.lower()


def _overlapping_occurrence(item, other):
    if (item.start_byte is None or other.start_byte is None
            or item.span_kind != other.span_kind):
        return False
    first, second = item.extra_safe_data, other.extra_safe_data
    # Multiple secrets in one base64 block have the same covering source
    # span. Compare positions inside the same decoded view as well.
    if (first.get('decoded_start_byte') is not None and second.get('decoded_start_byte') is not None
            and (item.decoder_type != other.decoder_type
                 or first['decoded_start_byte'] >= second['decoded_end_byte']
                 or second['decoded_start_byte'] >= first['decoded_end_byte'])):
        return False
    return item.start_byte < other.end_byte and other.start_byte < item.end_byte


def prefer_existing(detections):
    """Collapse overlapping imported/header fallbacks; retain separate occurrences."""
    def rank(item):
        rule = item.extra_safe_data.get('catalog_id', '')
        if rule == _HEADER_FALLBACK:
            return 4
        if not rule.startswith(PREFIX):
            return 2 if rule.startswith('idpw-') else 0
        return 3 if rule[len(PREFIX):-3] in GENERIC_RULES else 1

    grouped = {}
    for item in detections:
        grouped.setdefault((item.fingerprint, item.source_member), []).append(item)
    result = []
    for items in grouped.values():
        kept = []
        for item in sorted(items, key=rank):
            rule = item.extra_safe_data.get('catalog_id', '')
            fallback = rule.startswith((PREFIX, 'idpw-')) or rule == _HEADER_FALLBACK
            duplicate = any(
                rule != other.extra_safe_data.get('catalog_id', '')
                and
                (fallback or other.extra_safe_data.get('catalog_id', '').startswith(PREFIX))
                and _overlapping_occurrence(item, other)
                for other in kept)
            if not duplicate:
                kept.append(item)
        result.extend(kept)
    # Explicit structural decoders can identify the same encoded field as a
    # password. A generic opaque API-key guess must not duplicate that evidence.
    structured = {(d.source_member, d.start_byte, d.end_byte) for d in detections
                  if d.extra_safe_data.get('literal_basis') and d.span_kind == 'encoded'}
    retained = {id(item) for item in result if not (
        item.extra_safe_data.get('catalog_id') == PREFIX + 'generic-api-key-v1'
        and (item.source_member, item.start_byte, item.end_byte) in structured)}
    headers = {(d.source_member, d.decoder_type, d.end_byte): d for d in result
               if d.extra_safe_data.get('catalog_id') == _HEADER_FALLBACK
               and d.start_byte is not None and d.span_kind == 'exact'}
    for item in result:
        header = headers.get((item.source_member, item.decoder_type, item.end_byte))
        # A parsed token field may include the literal "Bearer " prefix. Keep
        # the explicit header's token fingerprint, not a second prefix+token.
        if (header is not None and item.credential_type == 'GENERIC_SECRET'
                and item.extra_safe_data.get('literal_basis') and item.span_kind == 'exact'
                and item.start_byte is not None and 7 <= header.start_byte - item.start_byte <= 8):
            retained.discard(id(item))
    containers = [d for d in detections if d.material_kind == 'CONTAINER_CANDIDATE'
                  and d.start_byte is not None and d.span_kind == 'exact']
    curl_passwords = [d for d in detections if d.extra_safe_data.get('catalog_id') == 'idpw-curl-user-v1'
                      and d.start_byte is not None and d.span_kind == 'exact']
    # The upstream Kubernetes expression captures "field: base64", so its
    # fingerprint differs from the parsed container within that exact field.
    for item in result:
        # The imported rule fingerprints user:password together. The opt-in
        # parser fingerprints only the password at that same exact occurrence.
        if (item.extra_safe_data.get('catalog_id') == PREFIX + 'curl-auth-user-v1'
                and item.start_byte is not None and item.span_kind == 'exact'
                and any(item.source_member == other.source_member and item.decoder_type == other.decoder_type
                        and item.start_byte <= other.start_byte and other.end_byte <= item.end_byte
                        for other in curl_passwords)):
            retained.discard(id(item))
        if (item.extra_safe_data.get('catalog_id') == PREFIX + 'kubernetes-secret-yaml-v1'
                and item.start_byte is not None and item.span_kind == 'exact'
                and any(item.source_member == other.source_member
                        and item.start_byte <= other.start_byte <= item.start_byte + 256
                        and other.end_byte <= item.end_byte <= other.end_byte + 1 for other in containers)):
            retained.discard(id(item))
    return [item for item in detections if id(item) in retained]


def _anchor(item):
    """결과 자리의 (시작 묶음, 끝): 디코딩한 보기면 같은 원본 구간 안에서 디코딩한 자리로 견준다"""
    extra = item.extra_safe_data
    if extra.get('decoded_start_byte') is None:
        return (item.source_member, item.span_kind, item.decoder_type, item.start_byte), item.end_byte
    return ((item.source_member, item.span_kind, item.decoder_type, item.start_byte, item.end_byte,
             extra['decoded_start_byte']), extra['decoded_end_byte'])


def drop_prefix_fragments(detections):
    """
    같은 SaaS·클라우드의 내장 규칙이 같은 자리에서 시작해 더 길게 잡은 값이 있으면, 그 앞부분만 잡은 서비스 gitleaks 결과를 뺀다

    gitleaks의 고정 길이 규칙(GitLab 개인 액세스 토큰 `glpat-` + 20자)은 더 긴 새 형식 토큰(`glpat-` + 본문 + `.01.` + 9자)의
    앞 조각을 따로 잡는다. 그 조각은 실제로 없는 값이라 따로 세면 가짜 자격증명이 하나 더 생긴다. 긴 값을 잡은 규칙이 없으면
    (꺼 두었으면) 조각을 그대로 둔다 — 그 값의 탐지가 사라지지 않는다. 일반 규칙·식별자 규칙 결과는 건드리지 않는다

    Args:
        detections: 한 객체의 결과

    Returns:
        list: 조각을 뺀 결과(순서 그대로)
    """
    whole = {}
    for item in detections:
        rule = item.extra_safe_data.get('catalog_id', '')
        if item.start_byte is not None and item.provider and not rule.startswith((PREFIX, 'idpw-')):
            start, end = _anchor(item)
            key = (item.provider, start)
            whole[key] = max(whole.get(key, end), end)

    def fragment(item):
        if item.start_byte is None or not specific_rule(item.extra_safe_data.get('catalog_id', '')):
            return False
        start, end = _anchor(item)
        return whole.get((item.provider, start), end) > end

    return [item for item in detections if not fragment(item)]


#: base64 글자째 잡는 gitleaks 일반 규칙 — 같은 자리에서 푼 값을 찾았으면 그 값에 흡수한다
_ENCODED_TEXT_RULES = frozenset({PREFIX + 'generic-api-key-v1', PREFIX + 'kubernetes-secret-yaml-v1'})


def absorb_encoded_text(detections):
    """
    Kubernetes Secret ``data:``처럼 base64로 적은 값을 푼 값으로 찾았으면, 같은 자리의 base64 글자를 잡은 gitleaks 일반
    결과(일반 API 키·Kubernetes Secret YAML)를 뺀다 — 같은 비밀이 글자·푼 값으로 두 번 세어지지 않게

    푼 값 결과(디코딩한 보기의 탐지, 구조 후보 ``KUBERNETES_SECRET_DATA`` — 둘 다 ``span_kind`` ``encoded``)의 원문 자리가
    일반 결과의 자리 안에 있을 때만 뺀다(일반 API 키는 자리가 같을 때). 풀지 못했거나 푼 값을 찾지 못했으면 그대로 둔다

    Args:
        detections: 한 객체의 결과

    Returns:
        list: 흡수한 결과를 뺀 목록(순서 그대로)
    """
    decoded = [(item.start_byte, item.end_byte) for item in detections
               if item.span_kind == 'encoded' and item.start_byte is not None]
    if not decoded:
        return detections

    def absorbed(item):
        rule = item.extra_safe_data.get('catalog_id', '')
        if rule not in _ENCODED_TEXT_RULES or item.decoder_type or item.start_byte is None:
            return False
        if rule == PREFIX + 'generic-api-key-v1':
            return (item.start_byte, item.end_byte) in decoded
        return any(item.start_byte <= start and end <= item.end_byte for start, end in decoded)

    return [item for item in detections if not absorbed(item)]


def occurrence_key(item):
    """Only exact same-view occurrences may share a pre-limit deduplication slot."""
    return (item.start_byte, item.end_byte, item.decoder_type,
            item.extra_safe_data.get('decoded_start_byte'), item.extra_safe_data.get('decoded_end_byte'))


def duplicate_import(item, existing):
    """An imported fallback cannot displace a richer existing occurrence."""
    return (item.start_byte is not None
            and item.extra_safe_data.get('catalog_id', '').startswith(PREFIX)
            and any(not other.extra_safe_data.get('catalog_id', '').startswith('idpw-')
                    for other in existing))


def generic_rule(catalog_id: str) -> bool:
    """gitleaks 일반 규칙(일반 API 키·JWT·curl 머리글 등, GENERIC_RULES)인지"""
    return catalog_id.startswith(PREFIX) and catalog_id[len(PREFIX):-3] in GENERIC_RULES


def specific_rule(catalog_id: str) -> bool:
    """서비스 하나를 가리키는 gitleaks 규칙(일반 규칙·식별자 규칙이 아님)인지"""
    return catalog_id.startswith(PREFIX) and not generic_rule(catalog_id) and catalog_id not in IDENTIFIER_RULES


def replaced_rule(catalog_id: str) -> bool:
    """같은 자리에서 서비스 gitleaks 규칙의 결과에 자리를 내주는 일반 결과의 규칙(gitleaks 일반 규칙·후보 규칙 idpw-)인지"""
    return generic_rule(catalog_id) or catalog_id.startswith('idpw-')


@lru_cache(maxsize=1)
def _generic_types() -> tuple[frozenset[str], frozenset[str]]:
    """(일반 결과의 규칙 — replaced_rule — 이 내는 종류, 그중 같은 값의 서비스 종류에 모으는 종류)

    모으지 않는 것: 다른 내장 규칙도 내는 종류(개인 키)와 비밀번호 후보(GENERIC_PASSWORD — 설치의 알려진 비밀번호 목록이 이
    종류의 지문으로 만들어져, 모으면 다른 자리의 알려진 비밀번호 탐지가 준다)
    """
    from cremore.engine.detection.rule_catalog_engine import builtin_definitions

    rules = {}
    for definition in builtin_definitions():
        rules.setdefault(definition.catalog.credential_type, set()).add(replaced_rule(definition.catalog.id))
    produced = frozenset(kind for kind, replaced in rules.items() if True in replaced)
    return produced, frozenset(kind for kind in produced if rules[kind] == {True}) - {'GENERIC_PASSWORD'}


def credential_kind(credential_type: str, provider: str | None) -> str:
    """
    같은 값의 자격증명을 한 행으로 모을 때 이 종류의 갈래

    Args:
        credential_type: 자격증명 종류
        provider: SaaS·클라우드

    Returns:
        str: 'generic'(일반 결과의 종류), 'service'(SaaS·클라우드 하나의 비밀 — 식별자·사용자 규칙·가상 키가 아님),
        ''(모으지 않는 종류)
    """
    produced, gathered = _generic_types()
    if credential_type in gathered:
        return 'generic'
    if (credential_type in produced or provider in (None, '', 'generic', 'custom', 'cremore')
            or credential_type.endswith('_IDENTIFIER')):
        return ''
    return 'service'


def displaces_generic(item, existing) -> bool:
    """
    같은 자리를 먼저 잡은 gitleaks 일반 규칙 결과를 이 결과가 밀어내는지

    규칙은 이름 순으로 돌아 일반 API 키 규칙이 이름이 뒤인 서비스 규칙(X·Perplexity 등)보다 먼저 같은 자리를 잡는다.
    자리 수는 그대로 두고 종류만 더 구체적인 서비스 규칙으로 바꾼다(끝의 prefer_existing이 같은 자리의 후보 규칙 결과도
    서비스 규칙에 양보시킨다).

    Args:
        item: 새 결과
        existing: 같은 자리(occurrence_key)에 이미 남긴 결과

    Returns:
        bool: item이 서비스 gitleaks 규칙이고, 그 자리의 결과가 후보 규칙(idpw-) 말고는 모두 gitleaks 일반 규칙일 때 True
    """
    others = [other.extra_safe_data.get('catalog_id', '') for other in existing]
    others = [rule for rule in others if not rule.startswith('idpw-')]
    return (item.start_byte is not None and specific_rule(item.extra_safe_data.get('catalog_id', ''))
            and bool(others) and all(generic_rule(rule) for rule in others))
