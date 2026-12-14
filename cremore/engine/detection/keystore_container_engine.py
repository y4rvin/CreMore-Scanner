"""Bounded PKCS#12 structure inspection; detection never decrypts or attempts a password.

RFC 7292 PFX/AuthenticatedSafe/SafeBag structures distinguish visible key bags
from opaque encrypted content. An encrypted safe is not proof of a private key.
The found-key check (signed_value_verifier_engine.Pkcs12CertificateExpiry) opens
a container only with an empty or same-file password, in a time-limited child
process, to read the key certificate's notAfter.
"""

import base64
import binascii

from cremore.engine.detection.public_key_engine import MAX_KEY_BYTES, _der_parts, _sequence

RULE_ID = 'pkcs12-embedded-container-v1'
_DATA = bytes.fromhex('2a864886f70d010701')
_ENCRYPTED = bytes.fromhex('2a864886f70d010706')
_KEY_BAG = bytes.fromhex('2a864886f70d010c0a0101')
_SHROUDED_BAG = bytes.fromhex('2a864886f70d010c0a0102')


def _one(data):
    fields = _der_parts(data)
    if len(fields) != 1:
        raise ValueError
    return fields[0]


def _content_info(field):
    fields = _sequence(field)
    if len(fields) != 2 or fields[0][0] != 6 or fields[1][0] != 160:
        raise ValueError
    return fields[0][1], _one(fields[1][1])


def classify(value):
    """Return a fixed evidence label; malformed or clear cert-only PFX returns None."""
    if len(value) > MAX_KEY_BYTES:
        return None
    try:
        raw = base64.b64decode(value, validate=True)
        fields = _sequence(_one(raw))
        if len(fields) not in (2, 3) or fields[0] != (2, b'\x03'):
            return None
        kind, content = _content_info(fields[1])
        if kind != _DATA or content[0] != 4:
            return None
        # MacData is structural only: no MAC/KDF work on untrusted input.
        if len(fields) == 3 and fields[2][0] != 48:
            return None
        evidence = set()
        for info in _sequence(_one(content[1])):
            kind, safe = _content_info(info)
            if kind == _ENCRYPTED:
                encrypted = _sequence(safe)
                if len(encrypted) not in (2, 3) or encrypted[0] != (2, b'\x00'):
                    return None
                encrypted_info = _sequence(encrypted[1])
                if (len(encrypted_info) != 3 or encrypted_info[0] != (6, _DATA)
                        or encrypted_info[1][0] != 48 or encrypted_info[2][0] != 128
                        or not encrypted_info[2][1]):
                    return None
                evidence.add('encrypted_contents_unknown')
                continue
            if kind != _DATA or safe[0] != 4:
                return None
            for bag in _sequence(_one(safe[1])):
                parts = _sequence(bag)
                if len(parts) not in (2, 3) or parts[0][0] != 6 or parts[1][0] != 160:
                    return None
                if parts[0][1] in (_KEY_BAG, _SHROUDED_BAG):
                    body = _sequence(_one(parts[1][1]))
                    if parts[0][1] == _KEY_BAG:
                        if len(body) < 3 or body[0][0] != 2 or body[1][0] != 48 or body[2][0] != 4:
                            return None
                        evidence.add('private_key_bag')
                    else:
                        if len(body) != 2 or body[0][0] != 48 or body[1][0] != 4:
                            return None
                        evidence.add('encrypted_private_key_bag')
        for label in ('private_key_bag', 'encrypted_private_key_bag', 'encrypted_contents_unknown'):
            if label in evidence:
                return label
    except (ValueError, IndexError, binascii.Error):
        return None
    return None


def valid_container(value):
    return classify(value) is not None
