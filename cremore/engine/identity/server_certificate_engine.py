"""
서버 기본 신원 인증서(수집 쪽) 읽기와 판정. 밖으로는 공개 정보(주체·SAN·발급자·기간·지문)만 낸다 — 개인키·PEM 본문은 없다

1. load: 인증서·키 파일을 쓸 때마다 다시 읽는다(갱신 도구가 바꾼 파일을 다시 시작하지 않고 다음 사용 때 읽는다). 키는 다른 사용자가
   읽을 수 없어야 하고 인증서와 짝이어야 한다
2. judge: 인증서 칸과 고정 코드 — 남은 기간이 유효 기간의 1/3보다 적으면 갱신 임박, 지나면 만료. AWS Roles Anywhere·GCP X.509
   연합이 함께 받는 조건(끝 개체, RSA 2048 이상·EC P-256·P-384, SHA-256 이상 서명, digitalSignature, clientAuth)을 본다
"""

from __future__ import annotations

import datetime as dt
import hashlib
import os
import stat
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

RENEWALS = ("cert_manager", "company_pki", "manual")
ROLE_CN_PREFIX = {"collector": "cremore-collector."}
FILE_MAX = 64 << 10
# 코드마다 항목 상태
STATES = {"SERVER_CERT_UNREADABLE": "FAIL", "SERVER_CERT_KEY_MISMATCH": "FAIL", "SERVER_CERT_KEY_EXPOSED": "FAIL",
          "SERVER_CERT_KEY_UNSUPPORTED": "FAIL", "SERVER_CERT_UNSUITABLE": "FAIL", "SERVER_CERT_EXPIRED": "FAIL",
          "SERVER_CERT_RENEW_SOON": "WARN", "SERVER_CERT_SUBJECT_UNEXPECTED": "WARN", "SERVER_CERT_VALID": "OK"}


def _read(path) -> bytes:
    with open(path, "rb") as handle:
        raw = handle.read(FILE_MAX + 1)
    if len(raw) > FILE_MAX:
        raise ValueError("too large")
    return raw


def load(cert_path, key_path) -> tuple[x509.Certificate | None, str | None]:
    """
    인증서와 키를 지금 파일에서 읽는다

    Args:
        cert_path: 인증서 PEM(첫 인증서가 끝 개체, 뒤는 중간 CA)
        key_path: 개인키 PEM(PKCS#8·PKCS#1·SEC1, 암호 없음)

    Returns:
        tuple: (인증서 또는 None, 문제 코드 또는 None) — SERVER_CERT_UNREADABLE·SERVER_CERT_KEY_EXPOSED·SERVER_CERT_KEY_MISMATCH
    """
    try:
        cert = x509.load_pem_x509_certificate(_read(cert_path))
    except (OSError, ValueError):
        return None, "SERVER_CERT_UNREADABLE"
    try:
        info = Path(key_path).stat()
        if not stat.S_ISREG(info.st_mode):
            return cert, "SERVER_CERT_UNREADABLE"
        if os.name == "posix" and info.st_mode & 0o007:
            return cert, "SERVER_CERT_KEY_EXPOSED"
        key = serialization.load_pem_private_key(_read(key_path), password=None)
    except (OSError, ValueError, TypeError):
        return cert, "SERVER_CERT_UNREADABLE"
    spki = (serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    if key.public_key().public_bytes(*spki) != cert.public_key().public_bytes(*spki):
        return cert, "SERVER_CERT_KEY_MISMATCH"
    return cert, None


def _names(cert, kind):
    try:
        return [str(v) for v in cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(kind)]
    except x509.ExtensionNotFound:
        return []


def fields(cert, *, role, instance_id=None, renewal="manual") -> dict:
    """인증서 칸(공개 정보만): 주체·SAN·발급자·일련번호·기간·DER 지문·공개키 지문·갱신 방식"""
    spki = cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return {"role": role, "instance_id": instance_id, "subject": cert.subject.rfc4514_string(),
            "san_uris": _names(cert, x509.UniformResourceIdentifier), "san_dns": _names(cert, x509.DNSName),
            "issuer": cert.issuer.rfc4514_string(), "serial": format(cert.serial_number, "x"),
            "not_before": cert.not_valid_before_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "not_after": cert.not_valid_after_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "fingerprint_sha256": cert.fingerprint(hashes.SHA256()).hex(), "spki_sha256": hashlib.sha256(spki).hexdigest(),
            "renewal": renewal if renewal in RENEWALS else "manual"}


def problems(cert) -> list[str]:
    """두 클라우드가 받는 조건에서 어긋난 것(비면 맞다)"""
    out = []
    try:
        if cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            out.append("ca_certificate")
    except x509.ExtensionNotFound:
        pass
    key = cert.public_key()
    if not (isinstance(key, rsa.RSAPublicKey) and key.key_size >= 2048
            or isinstance(key, ec.EllipticCurvePublicKey) and key.curve.name in ("secp256r1", "secp384r1")):
        out.append("key_type")
    if not isinstance(cert.signature_hash_algorithm, hashes.SHA256 | hashes.SHA384 | hashes.SHA512):
        out.append("signature_hash")
    try:
        if not cert.extensions.get_extension_for_class(x509.KeyUsage).value.digital_signature:
            out.append("digital_signature")
    except x509.ExtensionNotFound:
        out.append("digital_signature")
    try:
        if ExtendedKeyUsageOID.CLIENT_AUTH not in cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value:
            out.append("client_auth")
    except x509.ExtensionNotFound:
        out.append("client_auth")
    return out


def judge(cert, *, role, problem=None, expected_cn="", now=None) -> str:
    """
    인증서 하나의 코드

    Args:
        cert: 인증서(None이면 읽지 못함)
        role: collector
        problem: 읽을 때 본 문제 코드(load)
        expected_cn: 회사 규칙의 CN(비면 cremore-<역할>.으로 시작해야 한다)
        now: 기준 시각(시험용)

    Returns:
        str: STATES의 코드
    """
    if cert is None:
        return problem or "SERVER_CERT_UNREADABLE"
    if problem:
        return problem
    now = now or dt.datetime.now(dt.UTC)
    start, end = cert.not_valid_before_utc, cert.not_valid_after_utc
    if problems(cert) or now < start:
        return "SERVER_CERT_UNSUITABLE"
    if now >= end:
        return "SERVER_CERT_EXPIRED"
    if end - now < (end - start) / 3:
        return "SERVER_CERT_RENEW_SOON"
    names = [a.value for a in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
    if not names or not (names[0] == expected_cn if expected_cn else str(names[0]).startswith(ROLE_CN_PREFIX[role])):
        return "SERVER_CERT_SUBJECT_UNEXPECTED"
    return "SERVER_CERT_VALID"
