"""
회사 CA 묶음(CREMORE_EXTRA_CA_FILE)을 이 프로세스가 여는 HTTPS의 신뢰에 더한다

공용 신뢰 목록(SSL_CERT_FILE, 없으면 certifi)과 회사 CA를 한 파일로 합쳐 임시 폴더에 두고 SSL_CERT_FILE·REQUESTS_CA_BUNDLE·
AWS_CA_BUNDLE이 그 파일을 가리키게 한다 — httpx·urllib·ssl 기본 문맥·boto3가 그 변수를 읽는다. 모든 진입점이 먼저 불러오는
cremore.config가 한 번 부른다. 파일을 읽지 못하거나 인증서가 없으면 아무것도 바꾸지 않는다(설치 진단 internal_ca가 알린다).
합친 파일 이름은 내용의 해시라 같은 묶음이면 자식 프로세스가 다시 만들지 않는다.
"""

from __future__ import annotations

import hashlib
import os
import tempfile
from pathlib import Path

PREFIX = "cremore-ca-"
FILE_MAX = 1 << 20  # 회사 CA 묶음 상한(1 MiB)


def certificates(path) -> list[bytes] | None:
    """
    묶음 파일의 인증서(PEM, 다시 쓴 모양). PEM 묶음이 아니면 DER 인증서 하나로 읽는다(Windows 인증서 내보내기의 기본 .cer)

    Returns:
        list[bytes] | None: 인증서 PEM 목록. 빈 파일이면 []. 읽지 못하거나 인증서가 아닌 내용이면 None
    """
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    try:
        with open(path, "rb") as handle:
            raw = handle.read(FILE_MAX + 1)
    except OSError:
        return None
    if len(raw) > FILE_MAX:
        return None
    if not raw.strip():
        return []
    try:
        loaded = x509.load_pem_x509_certificates(raw) if b"-----BEGIN" in raw else [x509.load_der_x509_certificate(raw)]
        return [cert.public_bytes(serialization.Encoding.PEM) for cert in loaded]
    except ValueError:
        return None


def apply(environ=os.environ) -> str | None:
    """
    회사 CA를 더한 묶음 파일을 만들고 신뢰 변수를 그 파일로 바꾼다

    Args:
        environ: 환경 변수(시험용)

    Returns:
        str | None: 합친 묶음 경로. 바꾸지 않았으면 None
    """
    added = certificates(environ["CREMORE_EXTRA_CA_FILE"]) if environ.get("CREMORE_EXTRA_CA_FILE") else None
    if not added:
        return None
    base = environ.get("SSL_CERT_FILE", "")
    if Path(base).name.startswith(PREFIX):  # 부모 프로세스가 이미 합쳤다
        return base
    if not base or not os.path.isfile(base):
        import certifi

        base = certifi.where()
    try:
        data = Path(base).read_bytes().rstrip(b"\n") + b"\n" + b"".join(added)
        target = Path(tempfile.gettempdir()) / f"{PREFIX}{hashlib.sha256(data).hexdigest()[:16]}.pem"
        if not target.is_file():
            fd, temporary = tempfile.mkstemp(prefix=PREFIX, dir=target.parent)
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
            os.chmod(temporary, 0o644)
            os.replace(temporary, target)
    except OSError:
        return None
    for name in ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "AWS_CA_BUNDLE"):
        environ[name] = str(target)
    return str(target)
