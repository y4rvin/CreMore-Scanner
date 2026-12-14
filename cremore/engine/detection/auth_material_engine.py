"""Bounded passive authentication syntax; never authenticate or execute input."""

import base64
import binascii
import json
import re

# 같은 헤더가 글로 옮겨지는 모양: 헤더 줄(`Authorization: …`), CGI·Django META 이름(`HTTP_AUTHORIZATION = '…'`),
# Ruby·PHP 해시(`"Authorization"=>"…"`), 값이 목록인 JSON(`"Authorization":["…"]`), 로그 안에 이스케이프된 문자열(`\"…\"`)
HEADER_PREFIX = (
    r'''(?:^|[^A-Za-z0-9_-])(?:HTTP_)?(?i:(?:proxy[-_])?authorization)'''
    r'''(?:\\?["']?[ \t]*(?:=>|[:=])[ \t]*\[?[ \t]*\\?["']?|\\?["'][ \t]*,[ \t]*\\?["'])''')
BEARER_PREFIX = (
    r'''(?:''' + HEADER_PREFIX + r'''|(?:^|[^A-Za-z0-9_-])'''
    r'''(?i:(?:oauth|access|auth|bearer|auth_bearer)[_-]token)["']?[ \t]*[:=][ \t]*["']?)''')


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('DUPLICATE_JSON_MEMBER')
        result[key] = value
    return result


def _decode(part):
    return base64.b64decode(part + b'=' * (-len(part) % 4), altchars=b'-_', validate=True)


def jwt_structure(value):
    """Check compact JWT structure only, without time, issuer or signature trust."""
    if len(value) > 8192 or value.count(b'.') != 2:
        return False
    header_part, payload_part, signature_part = value.split(b'.')
    try:
        header = json.loads(_decode(header_part), object_pairs_hook=_object)
        payload = json.loads(_decode(payload_part), object_pairs_hook=_object)
        signature = _decode(signature_part)
    except (ValueError, UnicodeError, binascii.Error, RecursionError):
        return False
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return False
    algorithm = header.get('alg')
    if (not isinstance(algorithm, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', algorithm)
            or header.get('b64') is False):
        return False
    # Empty signatures are only structurally consistent with unsecured JWTs.
    # The bound below is a candidate policy, not cryptographic verification.
    return not signature if algorithm == 'none' else len(signature) >= 16
