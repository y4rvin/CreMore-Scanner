"""
Microsoft Entra 앱 등록의 인증서 자격 — Entra 키 목록·감사와 Teams 읽기가 쓴다

1. make_certificate: 앱 등록에 올릴 RSA 2048 키와 자체 서명 인증서
2. bundle·signing_material: 봉인할 값 하나(개인 키 PEM + 인증서 PEM)와 그것을 서명 재료로 읽기(RSA·짝 확인)
3. client_assertion: 토큰 요청의 client assertion(PS256, 머리 x5t#S256과 x5t)
   (https://learn.microsoft.com/en-us/entra/identity-platform/certificate-credentials)
"""

from __future__ import annotations

import base64
import hashlib
import logging
import re
import time
import uuid

from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

_PEM = re.compile(r"-----BEGIN ([A-Z ]{1,40})-----[A-Za-z0-9+/=\s]{1,16384}-----END \1-----")


def _b64(data: bytes) -> str:
    """패딩 없는 base64url"""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def bundle(private_key: str, certificate: str) -> str:
    """
    봉인할 값 하나: 개인 키 PEM 뒤에 인증서 PEM(연결 비밀 칸 private_key에 함께 둔다 — 인증서는 비밀이 아니지만 키와 짝이다)

    Returns:
        str: 두 PEM 블록
    """
    return private_key.strip() + "\n" + certificate.strip() + "\n"


def make_certificate(days: int, common_name: str, now=None) -> tuple[str, str, dict]:
    """
    앱 등록에 올릴 RSA 2048 키와 자체 서명 인증서를 만듦

    Args:
        days: 수명(일)
        common_name: 인증서 주체 이름(앱 등록 화면에 보인다)
        now: 지금 시각(시험용)

    Returns:
        tuple: (개인 키 PEM, 인증서 PEM, 보여 줘도 되는 것 {certificate, thumbprint(SHA-1 16진 — 앱 등록 화면이 보이는 값), expires_at})
    """
    import datetime as dt

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    now = now or dt.datetime.now(dt.UTC)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=days)).sign(key, hashes.SHA256()))
    private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption()).decode()
    public = cert.public_bytes(serialization.Encoding.PEM).decode()
    thumbprint = cert.fingerprint(hashes.SHA1()).hex().upper()  # 앱 등록 화면이 보이는 지문(SHA-1)과 견주는 값, 서명에 쓰지 않는다
    return private, public, {"certificate": public, "thumbprint": thumbprint, "expires_at": cert.not_valid_after_utc.isoformat()}


def signing_material(value, code: str):
    """
    봉인한 값(개인 키 PEM + 인증서 PEM)을 서명 재료로 읽음: 인증서가 RSA이고 개인 키와 짝이 맞아야 한다

    Args:
        value: bundle()이 만든 글
        code: 쓸 수 없을 때 ValueError에 담을 부르는 쪽의 고정 코드

    Returns:
        tuple: (개인 키, x5t#S256, x5t)

    Raises:
        ValueError: code
    """
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    blocks = ({match.group(1): match.group(0) for match in _PEM.finditer(value or "")}
              if isinstance(value, str) and len(value) <= 65536 else {})
    keys = [blocks[name] for name in ("PRIVATE KEY", "RSA PRIVATE KEY") if name in blocks]
    if len(keys) != 1 or "CERTIFICATE" not in blocks:
        raise ValueError(code)
    try:
        key = serialization.load_pem_private_key(keys[0].encode(), password=None)
        cert = x509.load_pem_x509_certificate(blocks["CERTIFICATE"].encode())
    except Exception as exc:  # 키 해석 오류 문구에 키가 실릴 수 있다
        logger.debug("signing_material: %s handled", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        raise ValueError(code) from None
    public = cert.public_key()
    if (not isinstance(key, rsa.RSAPrivateKey) or not isinstance(public, rsa.RSAPublicKey)
            or key.public_key().public_numbers() != public.public_numbers()):
        raise ValueError(code)
    der = cert.public_bytes(serialization.Encoding.DER)
    # x5t(SHA-1)는 인증서를 가리키는 이름일 뿐 서명·검증에 쓰지 않는다
    return key, _b64(hashlib.sha256(der).digest()), _b64(hashlib.sha1(der).digest())


def client_assertion(token_url: str, client_id: str, value, code: str, seconds: int) -> str:
    """
    인증서 개인 키로 서명한 client assertion

    Args:
        token_url: 토큰 주소(aud)
        client_id: 앱 등록의 클라이언트 ID(iss·sub)
        value: bundle()이 만든 글
        code: 키·인증서를 쓸 수 없을 때의 ValueError 코드
        seconds: assertion 수명(초)

    Returns:
        str: 서명한 JWT
    """
    import jwt

    key, s256, sha1 = signing_material(value, code)
    now = int(time.time())
    return jwt.encode({"aud": token_url, "iss": client_id, "sub": client_id, "jti": str(uuid.uuid4()),
                       "nbf": now, "iat": now, "exp": now + seconds},
                      key, algorithm="PS256", headers={"x5t#S256": s256, "x5t": sha1})
