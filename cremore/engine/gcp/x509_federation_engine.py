"""
GCP Workload Identity Federation(X.509 인증서 출처): 서버 인증서로 수집 서비스 계정의 접근 토큰 받기

1. 연합 토큰: mTLS STS(sts.mtls.googleapis.com)에 서버 인증서로 TLS를 열고, 인증서 사슬(DER base64의 JSON 배열)을 subject_token으로
   토큰 교환한다. GCP는 워크로드 ID 풀의 신원 공급자(provider)에 등록한 회사 CA로 인증서를 확인한다
2. 서비스 계정 가장: 그 연합 토큰으로 iamcredentials의 generateAccessToken을 불러 짧은 접근 토큰을 받는다
3. 인증서·키는 토큰을 받을 때마다 파일에서 다시 읽는다(갱신한 파일을 다시 시작하지 않고 쓴다). 오류는 고정 코드(GcpError)만
"""

from __future__ import annotations

import base64
import json
import re
import ssl
import time

import httpx

from cremore.engine.gcp.service_account_engine import EMAIL, SCOPE, GcpError
from cremore.utils.http_client import HTTPResponseTooLargeError, bounded_request

STS_URL = "https://sts.mtls.googleapis.com/v1/token"
IAM_URL = "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/{}:generateAccessToken"
AUDIENCE = re.compile(r"//iam\.googleapis\.com/projects/[0-9]{1,20}/locations/global/workloadIdentityPools/"
                      r"[a-z0-9-]{4,32}/providers/[a-z0-9-]{4,32}")
PEM_CERT = re.compile(rb"-----BEGIN CERTIFICATE-----\r?\n(.+?)-----END CERTIFICATE-----", re.DOTALL)
FILE_MAX = 64 << 10


def from_settings(settings):
    """설치가 승인한 서버 인증서와 수집 서비스 계정만 사용한다."""
    cert = getattr(settings, "server_identity_cert_file", "")
    key = getattr(settings, "server_identity_key_file", "")
    if not cert or not key:
        raise GcpError("GCP_X509_FEDERATION_UNSET")
    return X509TokenSource(audience=getattr(settings, "gcp_x509_audience", ""),
                           service_account=getattr(settings, "gcp_x509_service_account", ""),
                           cert_path=cert, key_path=key)


def chain_token(cert_path) -> str:
    """인증서 파일의 사슬(끝 개체가 먼저)을 STS subject_token 모양(DER base64의 JSON 배열)으로"""
    with open(cert_path, "rb") as handle:
        raw = handle.read(FILE_MAX + 1)
    blocks = [base64.b64encode(base64.b64decode(b"".join(m[1].split()))).decode("ascii") for m in PEM_CERT.finditer(raw)]
    if len(raw) > FILE_MAX or not blocks:
        raise ValueError("no certificate")
    return json.dumps(blocks)


def _client(cert_path, key_path) -> httpx.Client:
    """서버 인증서로 클라이언트 인증하는 HTTP 클라이언트(회사 송신 프록시 env를 따른다)"""
    context = ssl.create_default_context()
    context.load_cert_chain(cert_path, key_path)
    return httpx.Client(verify=context, timeout=20)


class X509TokenSource:
    """서버 인증서 → 연합 토큰 → 서비스 계정 접근 토큰. 만료 1분 전까지 다시 쓴다"""

    def __init__(self, *, audience, service_account, cert_path, key_path, client_factory=_client):
        """
        Args:
            audience: 워크로드 ID 풀 신원 공급자 이름(//iam.googleapis.com/projects/<번호>/locations/global/workloadIdentityPools/<풀>/providers/<이름>)
            service_account: 가장할 수집 서비스 계정 이메일
            cert_path: 서버 인증서 PEM(사슬 포함 가능)
            key_path: 개인키 PEM
            client_factory: (cert_path, key_path) → httpx.Client (시험용)
        """
        if not AUDIENCE.fullmatch(str(audience or "")) or not EMAIL.fullmatch(str(service_account or "")):
            raise GcpError("GCP_X509_FEDERATION_UNSET")
        self.audience, self.principal = audience, service_account
        self.cert_path, self.key_path, self.client_factory = cert_path, key_path, client_factory
        self.token, self.until = "", 0

    def _post(self, client, url, **kwargs):
        try:
            response = bounded_request(client, "POST", url, timeout=20, follow_redirects=False, max_response_bytes=65536, **kwargs)
        except (httpx.HTTPError, HTTPResponseTooLargeError, ValueError):
            raise GcpError("GCP_X509_FEDERATION_UNAVAILABLE") from None
        if response.status_code == 429 or response.status_code >= 500:
            raise GcpError("GCP_X509_FEDERATION_UNAVAILABLE")
        return response

    def __call__(self) -> str:
        """
        서비스 계정 접근 토큰

        Returns:
            str: Bearer 토큰. 받지 못하면 GcpError(GCP_X509_CERTIFICATE_UNREADABLE·GCP_X509_FEDERATION_REFUSED·
                GCP_X509_IMPERSONATION_REFUSED·GCP_X509_FEDERATION_UNAVAILABLE·GCP_X509_RESPONSE_INVALID)
        """
        if self.token and time.time() < self.until:
            return self.token
        try:
            subject = chain_token(self.cert_path)
            client = self.client_factory(self.cert_path, self.key_path)
        except (OSError, ValueError, ssl.SSLError):
            raise GcpError("GCP_X509_CERTIFICATE_UNREADABLE") from None
        with client:
            sts = self._post(client, STS_URL, data={
                "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange", "audience": self.audience, "scope": SCOPE,
                "requested_token_type": "urn:ietf:params:oauth:token-type:access_token",
                "subject_token_type": "urn:ietf:params:oauth:token-type:mtls", "subject_token": subject})
            if sts.status_code != 200:
                raise GcpError("GCP_X509_FEDERATION_REFUSED")
            federated = _token(sts, "access_token")
            iam = self._post(client, IAM_URL.format(self.principal), headers={"Authorization": f"Bearer {federated}"},
                             json={"scope": [SCOPE], "lifetime": "3600s"})
            if iam.status_code != 200:
                raise GcpError("GCP_X509_IMPERSONATION_REFUSED")
            token = _token(iam, "accessToken")
        self.token, self.until = token, time.time() + 3000
        return token


def _token(response, name) -> str:
    try:
        token = response.json()[name]
        if not isinstance(token, str) or not 1 <= len(token) <= 16384 or not token.isascii() or any(c.isspace() for c in token):
            raise ValueError
        return token
    except (ValueError, TypeError, KeyError):
        raise GcpError("GCP_X509_RESPONSE_INVALID") from None
