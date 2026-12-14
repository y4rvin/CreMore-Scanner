"""
서명된 값(서명 URL·쿠키·인증 토큰·JWT)의 확인 — 값에 적힌 만료를 먼저 읽고, 지났으면 부르지 않는다

- AWS 서명 값(S3·RDS·EKS·CloudFront): 서명 시각·수명(또는 만료 시각)이 값 안에 있다. 지났으면 만료로 끝낸다. 지나지 않은 S3
  서명 URL은 '로그인해서 확인'이 켜졌을 때만 1바이트를 받아 본다(그 밖은 결론 없음 — 부를 곳이 없거나 쓰기일 수 있다).
- JWT: ``exp``가 지났으면 만료. 비대칭 서명(RS·PS·ES·EdDSA)이고 발급자(``iss``)가 공개 키 주소를 문서로 알린 곳이면 그
  공개 키 목록(JWKS)을 받아 서명을 로컬에서 확인한다(토큰은 보내지 않는다). 서명이 맞으면 '서명 유효'(폐기 여부는 모른다).
  Supabase 옛 키(``iss: supabase``)는 그 프로젝트의 공개 인증 설정을 키로 읽어 본다.
- PyPI 토큰: 매커룬의 Expiration caveat가 지났으면 만료(부르지 않는다), 아니면 '로그인해서 확인'이 켜졌을 때만 업로드 주소에
  파일 없는 폼을 보낸다(saas_verifier_engine). AWS SSO refresh 토큰: 같은 캐시 객체의 클라이언트 등록 만료가 지났으면
  무효(부르지 않는다).
- PKCS#12 키 묶음: 빈 비밀번호와 같은 파일의 비밀번호 이름표 값으로만 로컬에서 열어 키 인증서의 notAfter를 본다(시간 상한이 있는
  자식 프로세스, 네트워크 없음).

키 값은 결과·로그·오류에 넣지 않는다.
"""

from __future__ import annotations

import base64
import json
import logging
import math
import os
import re
import subprocess
import sys
import urllib.parse
from collections.abc import Callable
from datetime import UTC, datetime

import jwt

from cremore.engine.detection import keystore_container_engine as keystore_container
from cremore.engine.detection.service_check_engine import (
    MAX_RESPONSE_BYTES,
    Reply,
    Request,
    ServiceCheck,
    ServiceVerifier,
    iso_time,
    result,
)
from cremore.engine.detection.verifier_engine import (
    VerificationResult,
    VerificationState,
    VerifierConfig,
    register,
    verifier_for,
)
from cremore.utils.http_client import bounded_request, create_client
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

VERIFIED, REJECTED, EXPIRED = VerificationState.VERIFIED, VerificationState.REJECTED, VerificationState.EXPIRED
INDETERMINATE, UNSUPPORTED = VerificationState.INDETERMINATE, VerificationState.UNSUPPORTED
# EKS 토큰은 서명 뒤 15분까지 받는다(aws-iam-authenticator) — 너그럽게 15분
EKS_LIFETIME = 15 * 60


def _query(value: str) -> dict[str, str]:
    return dict(urllib.parse.parse_qsl(value.partition("?")[2].split("#")[0]))


def _amz_expiry(query: dict[str, str]) -> float | None:
    """SigV4 쿼리 서명의 만료 시각(X-Amz-Date + X-Amz-Expires)"""
    try:
        signed = datetime.strptime(query.get("X-Amz-Date", ""), "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)
        return signed.timestamp() + int(query.get("X-Amz-Expires", ""))
    except ValueError:
        return None


def s3_expiry(value: str) -> float | None:
    return _amz_expiry(_query(value))


def rds_expiry(value: str) -> float | None:
    return _amz_expiry(_query(value))


def eks_expiry(value: str) -> float | None:
    """k8s-aws-v1. 뒤는 STS 서명 URL의 base64url(채움 없음)"""
    body = value.removeprefix("k8s-aws-v1.")
    try:
        url = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)).decode("ascii")
        signed = datetime.strptime(_query(url).get("X-Amz-Date", ""), "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)
    except ValueError:
        return None
    return signed.timestamp() + EKS_LIFETIME


def _cloudfront_policy_expiry(policy: str) -> float | None:
    """사용자 정의 정책(CloudFront식 base64: + = / 대신 - _ ~)의 DateLessThan"""
    raw = policy.translate(str.maketrans("-_~", "+=/"))
    try:
        data = json.loads(base64.b64decode(raw + "=" * (-len(raw) % 4)))
        return float(data["Statement"][0]["Condition"]["DateLessThan"]["AWS:EpochTime"])
    except (ValueError, KeyError, IndexError, TypeError):
        return None


def cloudfront_url_expiry(value: str) -> float | None:
    query = _query(value)
    if query.get("Expires", "").isdigit():
        return float(query["Expires"])
    return _cloudfront_policy_expiry(query["Policy"]) if "Policy" in query else None


def cloudfront_cookie_expiry(value: str) -> float | None:
    found = re.search(r"CloudFront-Expires=([0-9]{1,19})", value)
    if found:
        return float(found.group(1))
    found = re.search(r"CloudFront-Policy=([A-Za-z0-9~_-]+)", value)
    return _cloudfront_policy_expiry(found.group(1)) if found else None


# --- 만료 전 서명 값의 확인 호출
# EKS 토큰: k8s-aws-v1. 뒤는 STS GetCallerIdentity 사전 서명 URL이고 서명된 머리글 x-k8s-aws-id(클러스터 이름)와 함께 STS에 GET하면
# 그 신원이 온다(aws-iam-authenticator가 하는 일). 호스트는 STS(sts.amazonaws.com·sts.<지역>.amazonaws.com)만
# 근거: https://raw.githubusercontent.com/kubernetes-sigs/aws-iam-authenticator/master/README.md,
# https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html
_STS_HOST = re.compile(r"sts(?:\.[a-z0-9-]{1,32})?\.amazonaws\.com(?:\.cn)?")
_EKS_CLUSTER_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,99}")


def _eks_request(secret: str, context: dict, _config):
    """토큰 안의 STS 서명 URL에 같은 파일의 클러스터 이름을 x-k8s-aws-id로 실어 GET (STS 호스트·GetCallerIdentity가 아니면 부르지 않는다)"""
    body = secret.removeprefix("k8s-aws-v1.")
    try:
        url = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)).decode("ascii")
        parts = urllib.parse.urlsplit(url)
        port = parts.port
    except ValueError:
        return result(UNSUPPORTED, "KEY_FORMAT")
    if (parts.scheme != "https" or port or parts.username or not _STS_HOST.fullmatch(parts.hostname or "")
            or parts.path not in ("", "/") or _query(url).get("Action") != "GetCallerIdentity"):
        return result(UNSUPPORTED, "KEY_FORMAT")
    cluster = context.get("eks_cluster") or ""
    if not _EKS_CLUSTER_NAME.fullmatch(cluster):
        return result(UNSUPPORTED, "PAIR_NOT_FOUND")
    return Request("GET", url, {"x-k8s-aws-id": cluster})


def _eks_read(reply: Reply):
    """GetCallerIdentityResponse 유효, InvalidClientTokenId 무효, ExpiredToken·만료 글 만료, 서명 불일치(클러스터 이름이 틀렸을 수 있다)·그 밖 결론 없음"""
    if reply.status == 200 and "<GetCallerIdentityResponse" in reply.text:
        return result(VERIFIED, owner_kind="aws_eks_token")
    if "<Code>InvalidClientTokenId</Code>" in reply.text:
        return result(REJECTED, "InvalidClientTokenId")
    if "<Code>ExpiredToken</Code>" in reply.text or "Request has expired" in reply.text:
        return result(EXPIRED, "REQUEST_EXPIRED")
    return result(INDETERMINATE, f"HTTP_{reply.status}")


EKS_STS = ServiceCheck("aws_eks", (), (), _eks_request, _eks_read,
                       "https://raw.githubusercontent.com/kubernetes-sigs/aws-iam-authenticator/master/README.md")

# CloudFront 서명 URL·쿠키: 만료 전이면 '로그인해서 확인'일 때만 비공개 내용 첫 1바이트(Range 0-0)를 받는다(버린다). 호스트는
# CloudFront 배포 도메인(<배포>.cloudfront.net)이거나 회사가 등록한 허용 주소일 때만. 쿠키는 사용자 정의 정책의 Resource 주소로
# (와일드카드면 그 앞까지) — 정책이 없는(고정 정책) 쿠키는 주소를 몰라 부르지 않는다. 403은 WAF·지역 제한·원본 거절과 구별이 안 돼
# 유효만. 근거: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/private-content-signed-urls.html,
# https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/private-content-signed-cookies.html
_CLOUDFRONT_HOST = re.compile(r"[a-z0-9]{1,64}\.cloudfront\.net")
_CLOUDFRONT_COOKIE = re.compile(r"CloudFront-(Policy|Signature|Key-Pair-Id)=([A-Za-z0-9~_-]{1,8192})")


def _cloudfront_target(url: str, config: VerifierConfig) -> bool:
    parts = urllib.parse.urlsplit(url)
    try:
        netloc = f"{parts.hostname}:{parts.port}" if parts.port else (parts.hostname or "")
    except ValueError:
        return False
    return (parts.scheme == "https" and not parts.username
            and (_CLOUDFRONT_HOST.fullmatch(parts.hostname or "") is not None
                 or (parts.hostname or "") in config.allowed_hosts or netloc in config.allowed_hosts))


def _cloudfront_url_request(secret: str, _context: dict, config: VerifierConfig):
    if not _cloudfront_target(secret, config):
        return result(UNSUPPORTED, "HOST_NOT_ALLOWED")
    return Request("GET", secret, {"Range": "bytes=0-0"})


def _cloudfront_cookie_request(secret: str, _context: dict, config: VerifierConfig):
    values = dict(_CLOUDFRONT_COOKIE.findall(secret))
    if set(values) != {"Policy", "Signature", "Key-Pair-Id"}:
        return result(UNSUPPORTED, "KEY_FORMAT")
    raw = values["Policy"].translate(str.maketrans("-_~", "+=/"))
    try:
        resource = json.loads(base64.b64decode(raw + "=" * (-len(raw) % 4)))["Statement"][0]["Resource"]
    except (ValueError, KeyError, IndexError, TypeError):
        return result(UNSUPPORTED, "KEY_FORMAT")
    url = resource.split("*", 1)[0] if isinstance(resource, str) else ""
    if not _cloudfront_target(url, config):
        return result(UNSUPPORTED, "HOST_NOT_ALLOWED")
    cookie = "; ".join(f"CloudFront-{name}={value}" for name, value in values.items())
    return Request("GET", url, {"Range": "bytes=0-0", "Cookie": cookie})


def _cloudfront_read(reply: Reply):
    if reply.status in (200, 206):
        return result(VERIFIED, owner_kind="aws_cloudfront_signed")
    return result(INDETERMINATE, f"HTTP_{reply.status}")


_ONE_BYTE = "비공개 내용 첫 1바이트를 받는다(버린다)"
CLOUDFRONT_URL = ServiceCheck("aws_cloudfront", (), (), _cloudfront_url_request, _cloudfront_read,
                              "https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/private-content-signed-urls.html",
                              intrusive=_ONE_BYTE)
CLOUDFRONT_COOKIE = ServiceCheck("aws_cloudfront", (), (), _cloudfront_cookie_request, _cloudfront_read,
                                 "https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/private-content-signed-cookies.html",
                                 intrusive=_ONE_BYTE)


# --- PyPI 토큰(매커룬 v2): 값 안의 Expiration caveat. 사용자 토큰에는 만료가 없다(신뢰 게시 토큰에만 넣는다)
# 근거: https://github.com/pypi/warehouse/blob/main/warehouse/macaroons/services.py (pypi- 접두, base64url, 패킷 읽기),
# https://github.com/pypi/warehouse/blob/main/warehouse/macaroons/caveats/__init__.py (Expiration = 태그 0),
# https://github.com/pypi/warehouse/blob/main/warehouse/macaroons/caveats/_legacy.py (옛 {"exp","nbf"}),
# https://github.com/rescrv/libmacaroons/blob/master/doc/format.txt (v2: 판 바이트 2, 패킷 = 종류·길이(LEB128)·내용, 0은 절의 끝)
_MACAROON_MAX = 16 * 1024


def _uvarint(data: bytes, index: int) -> tuple[int, int]:
    """LEB128 정수와 다음 위치 (3바이트를 넘거나 끊기면 ValueError — Warehouse와 같은 상한)"""
    value = 0
    for shift in (0, 7, 14):
        byte = data[index] if index < len(data) else None
        if byte is None:
            raise ValueError("varint cut short")
        index += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, index
    raise ValueError("varint too long")


def _caveat_expiry(payload: bytes) -> float:
    """caveat 하나의 만료 시각: [0, expires_at, not_before] 또는 옛 {"exp", "nbf"}, 다른 caveat는 inf"""
    try:
        caveat = json.loads(payload)
    except ValueError:
        return math.inf
    if isinstance(caveat, list) and len(caveat) == 3 and caveat[0] == 0:
        at = caveat[1]
    elif isinstance(caveat, dict) and set(caveat) == {"exp", "nbf"}:
        at = caveat["exp"]
    else:
        return math.inf
    return float(at) if isinstance(at, int) and not isinstance(at, bool) else math.inf


def pypi_expiry(value: str) -> float | None:
    """
    PyPI 토큰의 가장 이른 Expiration (caveat가 없으면 inf — 만료 없음)

    Args:
        value: pypi-로 시작하는 토큰

    Returns:
        float | None: 만료 시각(초), 매커룬 v2로 읽을 수 없으면 None
    """
    body = "".join(value.removeprefix("pypi-").split()) if value.startswith("pypi-") else ""
    body = body[:-1] if len(body) % 4 == 1 else body
    try:
        data = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    except ValueError:
        return None
    if not data or len(data) > _MACAROON_MAX or data[0] != 2:
        return None
    ends, index, section = math.inf, 1, 0
    try:
        while index < len(data):
            kind, index = _uvarint(data, index)
            if kind == 0:
                section += 1
                continue
            if kind == 6:
                break
            length, index = _uvarint(data, index)
            if index + length > len(data):
                return None
            if kind == 2 and section >= 1:
                ends = min(ends, _caveat_expiry(data[index:index + length]))
            index += length
    except ValueError:
        return None
    return ends


class ContextExpiry:
    """
    같은 객체에 적힌 만료(검증 문맥 key, ISO 8601)가 지났으면 부르지 않고 state(code). 아니면 then(있으면 — 그 검증기의 기본
    꺼짐 여부도 여기서 지킨다), then이 없으면 결론 없음(만료 칸이 없으면 PAIR_NOT_FOUND)

    엔진은 기본 꺼짐 검증기를 부르지 않으므로, 만료 판정이 늘 돌도록 이 검증기 자체는 기본 꺼짐이 아니다.
    """

    billable, intrusive = False, False

    def __init__(self, service: str, key: str, state: VerificationState = EXPIRED, code: str = "TOKEN_PAST_EXPIRY",
                 then=None) -> None:
        self.service, self.key, self.state, self.code, self.then = service, key, state, code, then
        self.recheck = then is not None

    def verify(self, *, secret: str, identifier: str, config: VerifierConfig, client=None, context=None) -> VerificationResult:
        if not config.enabled:
            return VerificationResult(VerificationState.NOT_ATTEMPTED)
        ends = iso_time(str((context or {}).get(self.key) or ""))
        if ends and datetime.fromisoformat(ends) <= datetime.now(UTC):
            return result(self.state, self.code)
        if self.then is None:
            return result(INDETERMINATE, "NOT_EXPIRED" if ends else "PAIR_NOT_FOUND")
        if getattr(self.then, "intrusive", False) and not config.intrusive:
            return result(VerificationState.NOT_ATTEMPTED, "INTRUSIVE_CHECK_OFF")
        return self.then.verify(secret=secret, identifier=identifier, config=config, client=client, context=context)


class SsoRegistrationExpiry(ContextExpiry):
    """
    AWS SSO refresh 토큰·client secret: 같은 캐시 객체의 registrationExpiresAt(클라이언트 등록 만료)이 지났으면 부르지 않고 무효,
    아니면 then(client secret의 가짜 코드 확인), 없으면 결론 없음

    등록이 끝나면 clientSecret이 무효라 그 refresh 토큰도 쓸 수 없다. 교환(CreateToken)은 토큰을 발급하므로 하지 않는다.
    근거: https://docs.aws.amazon.com/singlesignon/latest/OIDCAPIReference/API_RegisterClient.html (clientSecretExpiresAt),
    https://docs.aws.amazon.com/singlesignon/latest/OIDCAPIReference/API_CreateToken.html (expired clientSecret → invalid_client),
    https://github.com/boto/botocore/blob/develop/botocore/tokens.py
    """

    def __init__(self, then=None) -> None:
        super().__init__("aws_sso", "sso_registration_expires_at", REJECTED, "SSO_REGISTRATION_EXPIRED", then)


class ExpiryFirst:
    """
    값의 만료를 먼저 본다: 지났으면 부르지 않고 만료, 아니면 then(있으면 — 그 검증기의 기본 꺼짐 여부도 여기서 지킨다), 없으면 결론 없음

    엔진은 기본 꺼짐 검증기를 부르지 않으므로, 만료 판정이 늘 돌도록 이 검증기 자체는 기본 꺼짐이 아니다.
    """

    recheck, billable, intrusive = True, False, False

    def __init__(self, service: str, expiry: Callable[[str], float | None], then=None) -> None:
        self.service, self.expiry, self.then = service, expiry, then

    def verify(self, *, secret: str, identifier: str, config: VerifierConfig, client=None, context=None) -> VerificationResult:
        if not config.enabled:
            return VerificationResult(VerificationState.NOT_ATTEMPTED)
        ends = self.expiry(secret)
        if ends is None:
            return result(UNSUPPORTED, "KEY_FORMAT")
        if ends < datetime.now(UTC).timestamp():
            return result(EXPIRED, "TOKEN_PAST_EXPIRY")
        if self.then is None:
            return result(INDETERMINATE, "NOT_EXPIRED")
        if getattr(self.then, "intrusive", False) and not config.intrusive:
            return result(VerificationState.NOT_ATTEMPTED, "INTRUSIVE_CHECK_OFF")
        return self.then.verify(secret=secret, identifier=identifier, config=config, client=client, context=context)


# --- Fly.io 매커룬 토큰(fm1r_·fm1a_·fm2_ 뒤 표준 base64): MessagePack 배열 [nonce, location, caveats, tail], caveats는
# [종류, 본문, 종류, 본문, …]. ValidityWindow는 종류 4(caveat.go의 iota 순서), 본문 [not_before, not_after](Unix 초)이고
# 지금이 not_after 뒤면 그 매커룬은 어떤 접근에도 거절된다(caveats.go ValidityWindow.Prohibits)
# 근거: https://raw.githubusercontent.com/superfly/macaroon/main/format.go, https://raw.githubusercontent.com/superfly/macaroon/main/macaroon.go,
# https://raw.githubusercontent.com/superfly/macaroon/main/caveat_set.go, https://raw.githubusercontent.com/superfly/macaroon/main/caveat.go,
# https://raw.githubusercontent.com/superfly/macaroon/main/caveats.go
_FLY_TOKEN = re.compile(r"(?:fm1[ar]|fm2)_([A-Za-z0-9+/]{100,4000}={0,3})")
_FLY_VALIDITY_WINDOW = 4
_MSGPACK_WIDTH = {0xC4: 1, 0xC5: 2, 0xC6: 4, 0xD9: 1, 0xDA: 2, 0xDB: 4, 0xCC: 1, 0xCD: 2, 0xCE: 4, 0xCF: 8,
                  0xD0: 1, 0xD1: 2, 0xD2: 4, 0xD3: 8, 0xDC: 2, 0xDD: 4, 0xDE: 2, 0xDF: 4}


def _msgpack(data: bytes, at: int, depth: int = 0):
    """
    MessagePack 값 하나와 다음 위치 (정수·문자열·바이트·불·nil·배열 — 맵은 건너뛰고 None, 실수·확장 형식·깊이 8 넘음·끊김은
    ValueError). 길이는 남은 바이트로 먼저 막아 믿을 수 없는 길이로 메모리를 잡지 않는다
    """
    if depth > 8 or at >= len(data):
        raise ValueError("msgpack")
    head, at = data[at], at + 1
    if head <= 0x7F or head >= 0xE0:
        return head - 0x100 if head >= 0xE0 else head, at
    if head in (0xC0, 0xC2, 0xC3):
        return {0xC0: None, 0xC2: False, 0xC3: True}[head], at
    if 0xA0 <= head <= 0xBF or 0x80 <= head <= 0x9F:
        number = head & (0x1F if head >= 0xA0 else 0x0F)
    elif (width := _MSGPACK_WIDTH.get(head)) and at + width <= len(data):
        number, at = int.from_bytes(data[at:at + width], "big", signed=0xD0 <= head <= 0xD3), at + width
        if 0xCC <= head <= 0xD3:
            return number, at
    else:
        raise ValueError("msgpack")
    if head in (0xC4, 0xC5, 0xC6, 0xD9, 0xDA, 0xDB) or 0xA0 <= head <= 0xBF:
        if at + number > len(data):
            raise ValueError("msgpack")
        return data[at:at + number], at + number
    is_map = head in (0xDE, 0xDF) or 0x80 <= head <= 0x8F
    count = number * 2 if is_map else number
    if count > len(data) - at:
        raise ValueError("msgpack")
    items = []
    for _ in range(count):
        item, at = _msgpack(data, at, depth + 1)
        items.append(item)
    return None if is_map else items, at


def fly_expiry(value: str) -> float:
    """
    Fly.io 매커룬 토큰의 가장 이른 ValidityWindow.not_after (맨 위 caveat만 — IfPresent 안의 것은 조건부라 보지 않는다)

    Args:
        value: fm1r_·fm1a_·fm2_로 시작하는 매커룬 하나

    Returns:
        float: 만료 시각(초), 만료 caveat가 없거나 읽지 못하거나 옛 OAuth 토큰(fo1_)이면 inf(확인 호출로 잇는다)
    """
    found = _FLY_TOKEN.fullmatch(value)
    try:
        macaroon = _msgpack(base64.b64decode(found.group(1), validate=True), 0)[0] if found else None
    except ValueError:
        return math.inf
    caveats = macaroon[2] if isinstance(macaroon, list) and len(macaroon) >= 4 else None
    if not isinstance(caveats, list) or len(caveats) % 2:
        return math.inf
    ends = math.inf
    for kind, body in zip(caveats[::2], caveats[1::2], strict=True):
        if (kind == _FLY_VALIDITY_WINDOW and isinstance(body, list) and len(body) == 2
                and all(isinstance(v, int) and not isinstance(v, bool) for v in body)):
            ends = min(ends, float(body[1]))
    return ends


# --- JWT
# 공개 키 목록 주소를 문서로 알린 발급자: (iss 모양, JWKS 주소를 만드는 함수, 서명 불일치를 무효로 볼 수 있나, 근거)
# Microsoft는 Graph용 접근 토큰을 서명 확인할 수 없게 만든다(문서) — 불일치를 무효로 보지 않는다
_ISSUERS: tuple[tuple[re.Pattern[str], Callable[[re.Match], str], bool], ...] = (
    (re.compile(r"https://accounts\.google\.com|accounts\.google\.com"),
     lambda m: "https://www.googleapis.com/oauth2/v3/certs", True),
    (re.compile(r"https://securetoken\.google\.com/[a-z0-9-]{4,40}"),
     lambda m: "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com", True),
    (re.compile(r"https://login\.microsoftonline\.com/([0-9a-f-]{36})/v2\.0"),
     lambda m: f"https://login.microsoftonline.com/{m.group(1)}/discovery/v2.0/keys", False),
    (re.compile(r"https://sts\.windows\.net/([0-9a-f-]{36})/"),
     lambda m: f"https://login.microsoftonline.com/{m.group(1)}/discovery/keys", False),
    (re.compile(r"https://([a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63})?\.auth0\.com)/"),
     lambda m: f"https://{m.group(1)}/.well-known/jwks.json", True),
    (re.compile(r"https://([a-z0-9-]{1,63}\.(?:okta|oktapreview)\.com)(/oauth2/[A-Za-z0-9]{1,64})?"),
     lambda m: f"https://{m.group(1)}{m.group(2) or '/oauth2'}/v1/keys", True),
    (re.compile(r"https://(cognito-idp\.[a-z0-9-]{4,20}\.amazonaws\.com/[a-z0-9-]{4,20}_[A-Za-z0-9]{1,32})"),
     lambda m: f"https://{m.group(1)}/.well-known/jwks.json", True),
    (re.compile(r"https://token\.actions\.githubusercontent\.com"),
     lambda m: "https://token.actions.githubusercontent.com/.well-known/jwks", True),
    # GitLab CI ID 토큰(gitlab.com 발급 — 회사가 등록한 GitLab 발급은 JwtCheck._company_gitlab)
    (re.compile(r"https://gitlab\.com|gitlab\.com"), lambda m: "https://gitlab.com/oauth/discovery/keys", True),
    # Supabase 비대칭 서명 키(iss https://<프로젝트 ref>.supabase.co/auth/v1, 공개 키는 그 프로젝트의 JWKS)
    (re.compile(r"https://([a-z0-9]{20})\.supabase\.co/auth/v1"),
     lambda m: f"https://{m.group(1)}.supabase.co/auth/v1/.well-known/jwks.json", True),
)
JWT_DOCS = (
    "https://developers.google.com/identity/openid-connect/openid-connect#validatinganidtoken",
    "https://firebase.google.com/docs/auth/admin/verify-id-tokens",
    "https://learn.microsoft.com/en-us/entra/identity-platform/access-tokens#validate-tokens",
    "https://auth0.com/docs/secure/tokens/json-web-tokens/json-web-key-sets",
    "https://developer.okta.com/docs/guides/validate-access-tokens/",
    "https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-using-tokens-verifying-a-jwt.html",
    "https://docs.github.com/en/actions/concepts/security/openid-connect",
    "https://docs.gitlab.com/ci/secrets/id_token_authentication/",
    "https://supabase.com/docs/guides/api/api-keys",
    "https://supabase.com/docs/guides/auth/signing-keys",
    "https://supabase.com/docs/guides/auth/jwt-fields",
)
_ASYMMETRIC = {"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"}
_SUPABASE_REF = re.compile(r"[a-z0-9]{20}")


# GitLab CI/CD 작업 토큰 JWT 형식: 접두 glcbt- 뒤가 JWT이고 exp(작업 시간 한도 + 5분)를 싣는다. 서명 키(작업 토큰 서명 키)는
# 공개 키 목록(/oauth/discovery/keys — OIDC·CI ID 토큰 키만)에 없어 서명은 보지 않는다
# 근거: https://docs.gitlab.com/ci/jobs/ci_job_token/, https://gitlab.com/gitlab-org/gitlab/-/raw/master/lib/ci/job_token/jwt.rb,
# https://gitlab.com/gitlab-org/gitlab/-/raw/master/lib/authn/tokens/jwt.rb, https://gitlab.com/gitlab-org/gitlab/-/raw/master/app/controllers/jwks_controller.rb
JOB_TOKEN_PREFIX = "glcbt-"


def _jwt_text(secret: str) -> str | None:
    """JWT 규칙 값(그대로, GitLab 작업 토큰 접두 뒤, 또는 base64로 한 번 감싼 것)에서 압축 JWT"""
    value = secret.strip().replace("\\", "").removeprefix(JOB_TOKEN_PREFIX)
    if value.count(".") == 2 and value.startswith("ey"):
        return value
    try:
        inner = base64.b64decode(re.sub(r"\s", "", value) + "=" * (-len(value) % 4)).decode("ascii").strip()
    except ValueError:
        return None
    return inner if inner.count(".") == 2 and inner.startswith("ey") else None


class JwtCheck:
    """JWT: 만료(값) → Supabase 옛 키(키로 공개 인증 설정 읽기) → 알려진 발급자의 공개 키로 서명 확인(토큰은 보내지 않음)"""

    service, recheck, billable, intrusive = "jwt", True, False, False

    def verify(self, *, secret: str, identifier: str, config: VerifierConfig, client=None, context=None) -> VerificationResult:
        if not config.enabled:
            return VerificationResult(VerificationState.NOT_ATTEMPTED)
        token = _jwt_text(secret)
        try:
            header = jwt.get_unverified_header(token) if token else None
            claims = jwt.decode(token, options={"verify_signature": False}) if token else None
        except jwt.PyJWTError:
            header = claims = None
        if not isinstance(header, dict) or not isinstance(claims, dict):
            return result(UNSUPPORTED, "KEY_FORMAT")
        exp = claims.get("exp")
        if isinstance(exp, int | float) and exp < datetime.now(UTC).timestamp():
            return result(EXPIRED, "TOKEN_PAST_EXPIRY")
        if secret.strip().startswith(JOB_TOKEN_PREFIX):
            return result(INDETERMINATE, "NOT_EXPIRED")
        issuer = claims.get("iss") if isinstance(claims.get("iss"), str) else ""
        if issuer == "supabase" and isinstance(claims.get("ref"), str) and _SUPABASE_REF.fullmatch(claims["ref"]):
            made = Request("GET", f"https://{claims['ref']}.supabase.co/auth/v1/settings", {"apikey": token, "Accept": "application/json"})
            return self._call(made, config, client, self._supabase_read)
        alg = header.get("alg")
        if alg not in _ASYMMETRIC:
            return result(UNSUPPORTED, "SYMMETRIC_SIGNATURE" if isinstance(alg, str) and alg.startswith("HS") else "KEY_FORMAT")
        for pattern, jwks_url, strict in _ISSUERS:
            found = pattern.fullmatch(issuer)
            if found:
                made = Request("GET", jwks_url(found), {"Accept": "application/json"})
                return self._call(made, config, client, lambda status, data, strict=strict: self._signature(token, header, alg, status, data, strict))
        if gitlab := self._company_gitlab(issuer, config):
            made = Request("GET", f"https://{gitlab}/oauth/discovery/keys", {"Accept": "application/json"})
            return self._call(made, config, client, lambda status, data: self._signature(token, header, alg, status, data, True))
        return result(UNSUPPORTED, "ISSUER_UNKNOWN")

    @staticmethod
    def _company_gitlab(issuer: str, config: VerifierConfig) -> str:
        """발급자가 회사가 등록한 GitLab(설치 주소 그대로 — CI_SERVER_URL)이면 그 주소, 아니면 '' (검사한 값 속 다른 주소로 보내지 않는다)"""
        return next((host for host in config.known_gitlab_hosts
                     if host and host != "gitlab.com" and issuer.rstrip("/") == f"https://{host}"), "")

    @staticmethod
    def _supabase_read(status: int, _data) -> VerificationResult:
        if status == 200:
            return result(VERIFIED, owner_kind="supabase_api_key")
        if status == 401:
            return result(REJECTED, "HTTP_401")
        return result(INDETERMINATE, f"HTTP_{status}")

    @staticmethod
    def _signature(token: str, header: dict, alg: str, status: int, data, strict: bool) -> VerificationResult:
        if status != 200 or not isinstance(data, dict) or not isinstance(data.get("keys"), list):
            return result(INDETERMINATE, f"HTTP_{status}")
        kid = header.get("kid")
        keys = [key for key in data["keys"] if isinstance(key, dict) and (kid is None or key.get("kid") == kid)]
        if not keys:
            # 키가 목록에서 빠졌다: 교체된 키의 토큰일 수 있지만 다른 발급 주소일 수도 있다
            return result(INDETERMINATE, "SIGNING_KEY_NOT_PUBLISHED")
        for key in keys:
            try:
                jwt.decode(token, jwt.PyJWK(key, algorithm=alg).key, algorithms=[alg],
                           options={"verify_aud": False, "verify_iss": False, "verify_exp": True, "verify_nbf": False})
            except jwt.ExpiredSignatureError:
                return result(EXPIRED, "TOKEN_PAST_EXPIRY")
            except jwt.InvalidSignatureError:
                continue
            except jwt.PyJWTError:
                return result(INDETERMINATE, "JWKS_UNREADABLE")
            return result(VERIFIED, owner_kind="jwt_signature")
        return result(REJECTED, "SIGNATURE_MISMATCH") if strict else result(INDETERMINATE, "SIGNATURE_MISMATCH")

    @staticmethod
    def _call(made: Request, config: VerifierConfig, client, read) -> VerificationResult:
        host = (urllib.parse.urlsplit(made.url).hostname or "").lower()
        owns = client is None
        client = client or create_client(timeout=config.timeout, follow_redirects=False)
        try:
            response = bounded_request(client, made.method, made.url, headers=made.headers, max_response_bytes=MAX_RESPONSE_BYTES)
            try:
                data = response.json()
            except ValueError:
                data = None
            found = read(response.status_code, data)
        except Exception as exc:  # 전송 실패는 무효의 증거가 아니다
            logger.debug("JwtCheck: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            found = result(INDETERMINATE, "PROVIDER_UNREACHABLE")
        finally:
            if owns:
                client.close()
        found.called_host = host
        return found


# --- age 비밀 키: Bech32(BIP-173, 상수 1) 체크섬. age는 데이터 길이 한도만 없앤 같은 Bech32를 쓴다(C2SP age.md)
_BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_GEN = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)


def bech32_ok(text: str) -> bool:
    """
    Bech32 문자열의 체크섬이 맞는지 (대소문자를 섞으면 거짓)

    Args:
        text: HRP + "1" + 데이터·체크섬

    Returns:
        bool: 맞으면 참
    """
    if text not in (text.lower(), text.upper()):
        return False
    hrp, _, data = text.lower().rpartition("1")
    if not hrp or len(data) < 6 or any(c not in _BECH32 for c in data):
        return False
    check = 1
    for value in [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + [_BECH32.index(c) for c in data]:
        top = check >> 25
        check = (check & 0x1FFFFFF) << 5 ^ value
        for bit, generator in enumerate(_BECH32_GEN):
            if top >> bit & 1:
                check ^= generator
    return check == 1


class AgeKeyChecksum:
    """age 비밀 키: 체크섬이 틀리면 age가 만든 키가 아니어서 무효, 맞으면 결론 없음(확인할 서버가 없다 — 만료·폐기도 없다)"""

    service, recheck, billable, intrusive = "age", False, False, False

    def verify(self, *, secret: str, identifier: str, config: VerifierConfig, client=None, context=None):
        if not config.enabled:
            return VerificationResult(VerificationState.NOT_ATTEMPTED)
        if not secret.upper().startswith("AGE-SECRET-KEY-1"):
            return result(UNSUPPORTED, "KEY_FORMAT")
        return result(INDETERMINATE, "CHECKSUM_OK") if bech32_ok(secret) else result(REJECTED, "CHECKSUM_MISMATCH")


# --- PKCS#12 키 묶음(RFC 7292): 여는 일 자체가 믿을 수 없는 입력의 KDF다. MAC·PBE 반복 횟수는 파일이 정하고, 암호화된 safe 안의
# 키 가방 반복 횟수는 풀기 전에는 보이지 않아 미리 걸러 낼 수 없다 — 그래서 시간 상한이 있는 별도 파이썬 프로세스에서 연다(넘으면
# 죽인다. OpenSSL 파서가 죽어도 스캐너는 살아 있다). https://www.rfc-editor.org/rfc/rfc7292
PKCS12_OPEN_SECONDS = 5.0
_PKCS12_OPEN = """
import base64, json, sys
from cryptography.hazmat.primitives.serialization import pkcs12
job = json.load(sys.stdin)
data = base64.b64decode(job["container"])
for password in job["passwords"]:
    try:
        key, cert, _ = pkcs12.load_key_and_certificates(data, password.encode() or None)
    except Exception:
        continue
    ends = cert.not_valid_after_utc.timestamp() if key is not None and cert is not None else None
    print(json.dumps({"opened": True, "not_after": ends}))
    break
else:
    print(json.dumps({"opened": False}))
"""


class Pkcs12CertificateExpiry:
    """
    PKCS#12 키 묶음: 빈 비밀번호와 같은 파일의 비밀번호 이름표 값(문맥 ``pkcs12_passwords``)으로만 — 사전 대입·추측 없이, 후보는
    모두 셋까지 — 로컬에서 열어, 키 인증서의 notAfter가 지났으면 만료, 아니면 결론 없음(유효 기간 안이라는 것은 키가 쓰인다는
    증거가 아니다). 못 열면 UNSUPPORTED. OCSP 등 네트워크는 쓰지 않는다. 비밀번호·키 바이트는 자식의 표준 입력으로만 넘기고
    결과·로그·오류에 남기지 않는다

    한계: 열 때마다 파이썬 하나를 띄운다(기동 비용) — 묶음이 많은 저장소에서 느려지면 상주 자식으로 바꾼다
    """

    service, recheck, billable, intrusive = "pkcs12", False, False, False

    def verify(self, *, secret: str, identifier: str, config: VerifierConfig, client=None, context=None) -> VerificationResult:
        if not config.enabled:
            return VerificationResult(VerificationState.NOT_ATTEMPTED)
        # 크기 상한(MAX_KEY_BYTES)을 넘거나 PFX 구조가 아니면 열지 않는다
        if keystore_container.classify(secret) is None:
            return result(UNSUPPORTED, "KEY_FORMAT")
        found = [value for value in (context or {}).get("pkcs12_passwords") or () if isinstance(value, str)]
        job = json.dumps({"container": secret, "passwords": ["", *found][:3]}).encode()
        try:
            done = subprocess.run([sys.executable, "-I", "-B", "-c", _PKCS12_OPEN], input=job, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, timeout=PKCS12_OPEN_SECONDS, check=False,
                                  # 수집기 자격증명·프록시·DB 주소를 자식에 넘기지 않는다
                                  env={k: os.environ[k] for k in ("SystemRoot", "WINDIR") if k in os.environ}
                                  if os.name == "nt" else {},
                                  creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0)
        except subprocess.TimeoutExpired:
            return result(UNSUPPORTED, "CONTAINER_OPEN_TIMEOUT")
        except OSError as exc:
            logger.debug("Pkcs12CertificateExpiry: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            return result(UNSUPPORTED, "CONTAINER_OPEN_FAILED")
        try:
            opened = json.loads(done.stdout)
        except ValueError:
            opened = None
        if done.returncode != 0 or not isinstance(opened, dict):
            return result(UNSUPPORTED, "CONTAINER_OPEN_FAILED")
        if opened.get("opened") is not True:
            return result(UNSUPPORTED, "PASSWORD_UNKNOWN")
        ends = opened.get("not_after")
        if not isinstance(ends, int | float) or isinstance(ends, bool):
            return result(INDETERMINATE, "NO_KEY_CERTIFICATE")
        if ends <= datetime.now(UTC).timestamp():
            return result(EXPIRED, "CERTIFICATE_EXPIRED")
        return result(INDETERMINATE, "NOT_EXPIRED")


def register_all() -> None:
    """서명 값·JWT·PKCS#12 검증기 등록 (S3 서명 URL·PyPI 토큰은 SaaS 검증기 다음에 불러야 그 확인을 잇는다)"""
    s3 = verifier_for("aws-s3-presigned-url-v1")
    if s3 is not None and not isinstance(s3, ExpiryFirst):
        register("aws-s3-presigned-url-v1", ExpiryFirst("aws_s3", s3_expiry, s3))
    from cremore.engine.detection.company_host_verifier_engine import (
        CURL_HEAD,
        JwtOrCompanyHead,
        RdsIamLogin,
    )

    # 만료 전이면: RDS 토큰은 그 DB에 로그인(기본 꺼짐), EKS 토큰은 STS 신원 조회(켬 — 같은 파일의 클러스터 이름이 있을 때만),
    # CloudFront는 1바이트(기본 꺼짐)
    register("aws-rds-iam-auth-token-v1", ExpiryFirst("aws_rds", rds_expiry, RdsIamLogin()))
    register("aws-eks-auth-token-v1", ExpiryFirst("aws_eks", eks_expiry, ServiceVerifier(EKS_STS)))
    register("aws-cloudfront-signed-url-v1", ExpiryFirst("aws_cloudfront", cloudfront_url_expiry, ServiceVerifier(CLOUDFRONT_URL)))
    register("aws-cloudfront-signed-cookie-v1", ExpiryFirst("aws_cloudfront", cloudfront_cookie_expiry,
                                                            ServiceVerifier(CLOUDFRONT_COOKIE)))
    check = JwtCheck()
    for detector_id in ("gitleaks-jwt-v1", "gitleaks-jwt-base64-v1", "jwt-structured-token-v1"):
        register(detector_id, check)
    # curl 머리글·Bearer 값: JWT면 JWT 확인, 아니면 같은 curl 명령의 회사 주소에 HEAD(기본 꺼짐)
    for detector_id in ("gitleaks-curl-auth-header-v1", "http-bearer-token-v1", "slack-message-bearer-v1"):
        register(detector_id, JwtOrCompanyHead(check, ServiceVerifier(CURL_HEAD)))
    register("gitleaks-age-secret-key-v1", AgeKeyChecksum())
    # PyPI: 만료가 지나지 않았으면 업로드 주소 확인(기본 꺼짐 — SaaS 검증기)으로 잇는다
    pypi = verifier_for("gitleaks-pypi-upload-token-v1")
    if not isinstance(pypi, ExpiryFirst):
        register("gitleaks-pypi-upload-token-v1", ExpiryFirst("pypi", pypi_expiry, pypi))
    register("aws-sso-refresh-token-v1", SsoRegistrationExpiry())
    register(keystore_container.RULE_ID, Pkcs12CertificateExpiry())
    # 값·같은 객체의 만료를 먼저 보고, 지나지 않았으면 지금의 확인(기본 꺼짐이면 그 스위치)으로 잇는다
    _expiry_first("aws-sso-client-secret-v1", SsoRegistrationExpiry)
    _expiry_first("aws-sso-access-token-v1", lambda then: ContextExpiry("aws_sso", "aws_sso_expires_at", then=then))
    _expiry_first("cafe24-access-token-context-v1", lambda then: ContextExpiry("cafe24", "cafe24_expires_at", then=then))
    _expiry_first("gitleaks-flyio-access-token-v1", lambda then: ExpiryFirst("flyio", fly_expiry, then))


def _expiry_first(detector_id: str, wrap) -> None:
    """이미 등록된 검증기 앞에 만료 판정을 세운다 (여러 번 불러도 두 번 감싸지 않는다)"""
    current = verifier_for(detector_id)
    if current is not None and not isinstance(current, ExpiryFirst | ContextExpiry):
        register(detector_id, wrap(current))


__all__ = ("AgeKeyChecksum", "ContextExpiry", "ExpiryFirst", "JwtCheck", "Pkcs12CertificateExpiry", "SsoRegistrationExpiry",
           "fly_expiry", "pypi_expiry", "register_all")
