"""
AWS Signature Version 4 서명(AWS 공개 명세로 구현)

문서화된 SigV4 알고리즘으로 구현했다:
https://docs.aws.amazon.com/IAM/latest/UserGuide/create-signed-request.html

GetCallerIdentity 확인에 필요한 것만 구현한다: form 본문과 표준 host·x-amz-date·content-type 헤더를 쓰는 서명 POST.

1. 정규 요청(canonical request): 메서드·경로·쿼리·서명 헤더·본문 해시
2. 서명할 문자열: 알고리즘·시각·범위(날짜/리전/서비스/aws4_request)·정규 요청 해시
3. 날짜·리전·서비스로 파생한 서명 키로 HMAC-SHA256 서명
4. Authorization 헤더와 보낼 헤더 조립
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import hmac
from dataclasses import dataclass

_ALGORITHM = "AWS4-HMAC-SHA256"


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _hmac(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _signing_key(secret: str, datestamp: str, region: str, service: str) -> bytes:
    """SigV4 서명 키 파생: 'AWS4'+비밀 키 -> 날짜 -> 리전 -> 서비스 -> 'aws4_request'"""
    k_date = _hmac(("AWS4" + secret).encode("utf-8"), datestamp)
    k_region = _hmac(k_date, region)
    k_service = _hmac(k_region, service)
    return _hmac(k_service, "aws4_request")


@dataclass(frozen=True)
class SignedRequest:
    """서명한 요청(URL·헤더·본문)"""

    url: str
    headers: dict[str, str]
    body: bytes


def sign(
    *,
    access_key_id: str,
    secret_access_key: str,
    region: str,
    service: str,
    host: str,
    body: bytes,
    content_type: str = "application/x-www-form-urlencoded; charset=utf-8",
    session_token: str = "",
    now: _dt.datetime | None = None,
) -> SignedRequest:
    """
    ``host``의 ``/``로 보낼 POST를 서명

    Args:
        access_key_id: 액세스 키 ID
        secret_access_key: 비밀 액세스 키 (서명에만 쓰고 결과에 담지 않는다)
        region: 리전 (예: 'us-east-1')
        service: 서비스 이름 (예: 'sts')
        host: 호스트 (예: 'sts.amazonaws.com')
        body: form 본문
        content_type: Content-Type 헤더
        session_token: 임시 자격증명의 세션 토큰 (있으면 서명 헤더에 넣는다)
        now: 서명 시각 (없으면 지금)

    Returns:
        SignedRequest: 서명한 URL·헤더·본문
    """

    moment = (now or _dt.datetime.now(_dt.UTC)).astimezone(_dt.UTC)
    amz_date = moment.strftime("%Y%m%dT%H%M%SZ")
    datestamp = moment.strftime("%Y%m%d")

    # 1. 정규 요청
    canonical_uri = "/"
    canonical_querystring = ""
    payload_hash = _sha256_hex(body)

    # 서명 헤더는 명세가 요구하는 소문자 정렬 순서로 둔다
    headers_to_sign: dict[str, str] = {
        "content-type": content_type,
        "host": host,
        "x-amz-date": amz_date,
    }
    if session_token:
        headers_to_sign["x-amz-security-token"] = session_token

    signed_headers = ";".join(sorted(headers_to_sign))
    canonical_headers = "".join(
        f"{name}:{headers_to_sign[name].strip()}\n" for name in sorted(headers_to_sign)
    )

    canonical_request = "\n".join(  # noqa: FLY002 -- 서명 검토가 쉽도록 AWS 정규 요청 필드 순서를 드러내 둔다
        [
            "POST",
            canonical_uri,
            canonical_querystring,
            canonical_headers,
            signed_headers,
            payload_hash,
        ]
    )

    # 2. 서명할 문자열
    scope = f"{datestamp}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join(
        [_ALGORITHM, amz_date, scope, _sha256_hex(canonical_request.encode("utf-8"))]
    )

    # 3. 파생 서명 키로 서명
    signature = hmac.new(
        _signing_key(secret_access_key, datestamp, region, service),
        string_to_sign.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()

    # 4. Authorization 헤더와 보낼 헤더
    authorization = (
        f"{_ALGORITHM} Credential={access_key_id}/{scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )

    out_headers = {
        "Content-Type": content_type,
        "X-Amz-Date": amz_date,
        "Authorization": authorization,
    }
    if session_token:
        out_headers["X-Amz-Security-Token"] = session_token

    return SignedRequest(url=f"https://{host}/", headers=out_headers, body=body)
