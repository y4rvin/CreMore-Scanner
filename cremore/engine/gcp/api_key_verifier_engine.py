"""
Google API 키 확인 (Firebase 설정 키 포함)

키를 리퍼러·Android·iOS 머리글 없이 서버에서 Gemini 모델 목록(``models.list``, 한 개만)에 보낸다. 모델 목록은 토큰을
쓰지 않는 조회이고 응답은 공개 모델 정보뿐이다.

1. 200이면 유효하고, 서버에서 앱·웹사이트·IP 제한 없이 받아 줬고, 이 키로 Gemini를 부를 수 있다
2. 오류면 ErrorInfo.reason으로 읽는다: API_KEY_INVALID는 무효(만료 포함), 리퍼러·IP·Android·iOS 차단은 그 제한이 걸린
   유효한 키, API_KEY_SERVICE_BLOCKED는 API 제한으로 Gemini만 막힌 유효한 키, SERVICE_DISABLED는 그 프로젝트에 Gemini가
   꺼진 유효한 키다(metadata.consumer가 프로젝트 번호)
한계: "제한 없음"은 우리 서버에서 받아 줬다는 관측이다. IP 제한이 이 서버 IP를 허용했어도 같게 보인다. 허용 API 전체
목록은 키 자신으로는 알 수 없다 — 회사 GCP 연결이 있으면 작업자가 API Keys API로 읽어 이 사실을 바꾼다(api_key_restriction_engine)

문서: https://raw.githubusercontent.com/googleapis/googleapis/master/google/api/error_reason.proto,
https://aistudio.google.com/api-reference/models/list-models
"""

from __future__ import annotations

import hashlib
import re
import time
import urllib.parse

import jwt
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from cremore.engine.detection.service_check_engine import (
    MAX_LIST_ITEMS,
    Reply,
    Request,
    ServiceCheck,
    ServiceVerifier,
    register_checks,
    result,
)
from cremore.engine.detection.verifier_engine import VerificationState, register, verifier_for
from cremore.engine.gcp import api_key_restriction_engine as restriction

HOST = "generativelanguage.googleapis.com"
GEMINI_SCOPE = HOST
_URL = f"https://{HOST}/v1beta/models?pageSize=1"
_KEY = re.compile(r"AIza[0-9A-Za-z_-]{35}")
_PROJECT = re.compile(r"projects/[0-9]{1,20}")
_APP_BLOCKED = {
    "API_KEY_HTTP_REFERRER_BLOCKED": "referrer",
    "API_KEY_IP_ADDRESS_BLOCKED": "ip",
    "API_KEY_ANDROID_APP_BLOCKED": "android_app",
    "API_KEY_IOS_APP_BLOCKED": "ios_app",
}


def _request(secret: str, _context: dict, _config):
    """Gemini 모델 목록 요청 (키는 쿼리가 아니라 x-goog-api-key 머리글에)"""
    if not _KEY.fullmatch(secret):
        return result(VerificationState.UNSUPPORTED, "GOOGLE_API_KEY_FORMAT")
    return Request("GET", _URL, {"x-goog-api-key": secret})


def _error_info(data) -> tuple[str, str]:
    """오류 본문의 (ErrorInfo.reason, metadata.consumer 프로젝트)"""
    error = data.get("error") if isinstance(data, dict) else None
    details = error.get("details") if isinstance(error, dict) else None
    for detail in details if isinstance(details, list) else []:
        if isinstance(detail, dict) and str(detail.get("@type", "")).endswith("google.rpc.ErrorInfo"):
            reason = detail.get("reason")
            metadata = detail.get("metadata")
            consumer = metadata.get("consumer") if isinstance(metadata, dict) else ""
            return (reason if isinstance(reason, str) and reason.isupper() else "",
                    consumer if isinstance(consumer, str) and _PROJECT.fullmatch(consumer) else "")
    return "", ""


def _read(reply: Reply):
    """응답을 상태·제한·프로젝트 사실로"""
    if reply.status == 200:
        return result(VerificationState.VERIFIED, restriction="none_observed", scopes=GEMINI_SCOPE, owner_kind="gcp_api_key")
    reason, project = _error_info(reply.data)
    if reason == "API_KEY_INVALID":
        return result(VerificationState.REJECTED, reason)
    if reason in _APP_BLOCKED:
        return result(VerificationState.RESTRICTED, reason, restriction=_APP_BLOCKED[reason], owner_id=project,
                      owner_kind="gcp_project" if project else "")
    if reason == "API_KEY_SERVICE_BLOCKED":
        return result(VerificationState.VERIFIED, reason, restriction="api", owner_id=project,
                      owner_kind="gcp_project" if project else "")
    if reason in ("SERVICE_DISABLED", "BILLING_DISABLED"):
        return result(VerificationState.VERIFIED, reason, owner_id=project, owner_kind="gcp_project" if project else "")
    if reason in ("RATE_LIMIT_EXCEEDED", "RESOURCE_QUOTA_EXCEEDED"):
        return result(VerificationState.INDETERMINATE, "PROVIDER_RATE_LIMITED")
    return result(VerificationState.INDETERMINATE, reason or f"HTTP_{reply.status}")


# 허용 주소에는 회사 GCP 연결로 제한 전체를 읽는 API Keys API도 싣는다(api_key_restriction_engine)
CHECKS = (ServiceCheck("google", ("gcp-api-key-v1", "gitleaks-gcp-api-key-v1", "slack-message-google-key-v1"),
                       (HOST, restriction.HOST),
                       _request, _read, "https://aistudio.google.com/api-reference/models/list-models"),)


TOKEN_URL = "https://oauth2.googleapis.com/token"
_SA_EMAIL = re.compile(r"[a-z0-9-]{1,63}@[a-z0-9-]{1,63}\.iam\.gserviceaccount\.com|[a-z0-9-]{1,63}@[a-z0-9.-]{1,253}\.gserviceaccount\.com")


def _service_account_request(secret: str, context: dict, _config):
    """
    서비스 계정 키(PEM)로 서명한 JWT를 토큰 주소에 한 번 보낸다(받은 접근 토큰은 읽지 않고 버린다). 계정 이메일은 같은
    JSON의 client_email(키 옆의 짝)

    문서: https://developers.google.com/identity/protocols/oauth2/service-account#authorizingrequests
    """
    email = context.get("gcp_client_email") or ""
    if not _SA_EMAIL.fullmatch(email) or "PRIVATE KEY" not in secret:
        return result(VerificationState.UNSUPPORTED, "PAIR_NOT_FOUND")
    now = int(time.time())
    try:
        assertion = jwt.encode({"iss": email, "scope": "https://www.googleapis.com/auth/cloud-platform.read-only",
                                "aud": TOKEN_URL, "iat": now, "exp": now + 300}, secret.replace("\\n", "\n"), algorithm="RS256")
    except (ValueError, TypeError, jwt.PyJWTError):
        return result(VerificationState.UNSUPPORTED, "KEY_FORMAT")
    body = urllib.parse.urlencode({"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": assertion})
    return Request("POST", TOKEN_URL, {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
                   body.encode())


def _service_account_read(reply: Reply):
    """200 유효(토큰은 버린다), 400 invalid_grant(지운 키·서명 불일치·없는 계정) 무효"""
    if reply.status == 200:
        return result(VerificationState.VERIFIED, owner_id=reply.context.get("gcp_client_email", ""),
                      owner_kind="gcp_service_account")
    error = reply.data.get("error") if isinstance(reply.data, dict) else None
    if reply.status in (400, 401) and error == "invalid_grant":
        return result(VerificationState.REJECTED, "invalid_grant")
    return result(VerificationState.INDETERMINATE, f"HTTP_{reply.status}")


# 서비스 계정 키(JSON의 private_key)로 서명한 JWT를 받는 쪽은 이 주소의 공개 인증서로 확인한다(Cloud Endpoints 문서) — 인증 없이
# 받는 공개 자료이고 키는 보내지 않는다
CERTS_URL = "https://www.googleapis.com/robot/v1/metadata/x509/"
CERTS_DOC = "https://cloud.google.com/endpoints/docs/openapi/service-account-authentication"
_KEY_ID = re.compile(r"[0-9a-f]{40}")


def _spki_digest(key) -> str:
    """공개 키(SubjectPublicKeyInfo DER)의 SHA-256"""
    return hashlib.sha256(key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()


def _cert_request(secret: str, context: dict, _config):
    """
    서비스 계정의 공개 인증서 목록 한 번(인증 없음). 개인 키에서 만든 공개 키 지문만 검증 문맥에 둔다(키는 보내지 않는다).
    계정 이메일은 같은 JSON의 client_email(키 옆의 짝)
    """
    email = context.get("gcp_client_email") or ""
    if not _SA_EMAIL.fullmatch(email):
        return result(VerificationState.UNSUPPORTED, "PAIR_NOT_FOUND")
    try:
        key = serialization.load_pem_private_key(secret.replace("\\n", "\n").encode(), password=None)
    except (ValueError, TypeError):
        return result(VerificationState.UNSUPPORTED, "KEY_FORMAT")
    context["gcp_public_key_sha256"] = _spki_digest(key.public_key())
    return Request("GET", CERTS_URL + urllib.parse.quote(email, safe="@"), {"Accept": "application/json"})


def _cert_read(reply: Reply):
    """
    게시된 인증서({키 ID: PEM}) 가운데 공개 키가 개인 키와 같은 것이 있으면 유효(지금 서명 확인에 쓰이는 키), 없으면 결론 없음

    한계: 사용 중지한 키가 이 목록에서 빠지는지, 지운 키가 언제 빠지는지는 문서에 없다 — 없다는 것을 무효로 보지 않는다(새로 만든
    키가 캐시 때문에 아직 없을 수도 있다). 키 ID(private_key_id)는 글에 적힌 값이라 쓰지 않고 공개 키로 맞춘다
    """
    if reply.status != 200 or not isinstance(reply.data, dict):
        return result(VerificationState.INDETERMINATE, f"HTTP_{reply.status}")
    want = reply.context.get("gcp_public_key_sha256")
    for kid, pem in list(reply.data.items())[:MAX_LIST_ITEMS]:
        try:
            same = isinstance(pem, str) and _spki_digest(x509.load_pem_x509_certificate(pem.encode()).public_key()) == want
        except ValueError:
            continue
        if same:
            return result(VerificationState.VERIFIED, owner_id=reply.context.get("gcp_client_email", ""),
                          owner_kind="gcp_service_account", token_id=kid if _KEY_ID.fullmatch(str(kid)) else "")
    return result(VerificationState.INDETERMINATE, "SIGNING_KEY_NOT_PUBLISHED")


# 켬(공개 자료 대조) — 검증기는 아래 CertThenToken으로 등록한다
CERT_CHECK = ServiceCheck("google", (), ("www.googleapis.com",), _cert_request, _cert_read, CERTS_DOC)
CHECKS = (*CHECKS, CERT_CHECK)


class CertThenToken:
    """
    서비스 계정 키: 공개 인증서 대조(켬, 호출에 키를 싣지 않는다)가 유효를 주지 못하면 '로그인해서 확인'이 켜졌을 때만 토큰 발급
    확인(then — 기본 꺼짐, invalid_grant 무효)으로 잇는다
    """

    service, recheck, billable, intrusive = "google", True, False, False

    def __init__(self, cert, then) -> None:
        self.cert, self.then = cert, then

    def verify(self, *, secret: str, identifier: str, config, client=None, context=None):
        found = self.cert.verify(secret=secret, identifier=identifier, config=config, client=client, context=context)
        if found.state == VerificationState.VERIFIED or not config.intrusive or self.then is None:
            return found
        return self.then.verify(secret=secret, identifier=identifier, config=config, client=client, context=context)


# 기본 꺼짐: 확인이 곧 15분짜리 접근 토큰 발급이다(옛 키는 그대로 쓰인다)
INTRUSIVE_CHECKS = (ServiceCheck("google", ("gcp-service-account-key-json-v1",), ("oauth2.googleapis.com",),
                                 _service_account_request, _service_account_read,
                                 "https://developers.google.com/identity/protocols/oauth2/service-account",
                                 intrusive="서비스 계정으로 접근 토큰을 하나 발급받는다(쓰지 않고 버린다)"),)


def register_all() -> None:
    """Google API 키·서비스 계정 키 탐지기에 검증기를 등록(서비스 계정 키는 공개 인증서 대조 뒤 기본 꺼진 토큰 발급)"""
    register_checks(CHECKS + INTRUSIVE_CHECKS)
    rule = INTRUSIVE_CHECKS[0].detector_ids[0]
    register(rule, CertThenToken(ServiceVerifier(CERT_CHECK), verifier_for(rule)))
