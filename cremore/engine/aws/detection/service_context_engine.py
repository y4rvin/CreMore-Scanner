"""외부 호출 없이 읽는 AWS 서비스 맥락(토큰 발급·교환·네트워크 접근을 하지 않는다)"""
from __future__ import annotations

import base64
import binascii
import json
import logging
import re

from cremore.engine.detection.pair_context_engine import flat_object, unique_object
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

MAX_TOKEN_BYTES = 8192
# RE2는 중첩 반복 횟수를 1000으로 제한하므로 고정 크기 조각을 이어 파서의 전체 길이 한도를 유지한다
TOKEN = (r"[A-Za-z0-9_~.+/=-]{16}" + r"(?:[A-Za-z0-9_~.+/=-]{1000})?" * 8
         + r"[A-Za-z0-9_~.+/=-]{0,999}")
REGION = r"(?:us|eu|ap|sa|ca|me|af|il|mx|cn)-(?:gov-)?[a-z]{2,16}-[0-9]"
START_URL = r"https://[a-z0-9-]{1,63}\.awsapps\.com/start"
SSO_CONTEXT = (rf'''(?:["']?(?:startUrl|sso_start_url)["']?\s{{0,16}}[:=]\s{{0,16}}["']?{START_URL}(?:["'\s,}}]|$)'''
               rf'''|https://(?:oidc\.{REGION}\.amazonaws\.com(?:\.cn)?|identitycenter\.amazonaws\.com)/[A-Za-z0-9/_-]{{0,128}}(?:["'\s,}}]|$))''')
COGNITO_CONTEXT = (rf'''(?:https://cognito-idp\.{REGION}\.amazonaws\.com(?:\.cn)?/{REGION}_[A-Za-z0-9]{{1,55}}'''
                   rf'''|https://[a-z0-9-]{{1,63}}\.auth\.{REGION}\.amazoncognito\.com/oauth2/token'''
                   rf'''|["']?(?:userPoolId|user_pool_id)["']?\s{{0,16}}[:=]\s{{0,16}}["']?{REGION}_[A-Za-z0-9]{{1,55}})'''
                   r'''(?:$|["'\s,}])''')


def literal_token(secret: bytes) -> bool:
    """
    자리표시자가 아닌 실제 토큰 모양인지

    Args:
        secret: 토큰 바이트

    Returns:
        bool: 16~8192바이트의 토큰 문자로만 되어 있고 placeholder·changeme 같은 자리표시자가 없으면 True
    """
    if not 16 <= len(secret) <= MAX_TOKEN_BYTES:
        return False
    lowered = secret.lower()
    return (not any(part in lowered for part in (b"placeholder", b"your_token", b"your-token", b"changeme"))
            and re.fullmatch(rb"[A-Za-z0-9_~.+/=-]+", secret) is not None)




def sso_context(view: bytes, start: int, end: int, secret: str) -> dict[str, str]:
    """
    이 토큰 위치를 감싸는 중첩 없는 크기 제한 SSO 캐시 객체 하나에서만 시작 URL·리전을 묶음

    Args:
        view: 스캔한 원문
        start: 토큰 시작 위치
        end: 토큰 끝 위치
        secret: 토큰 문자열 (객체의 accessToken과 같아야 한다)

    Returns:
        dict[str, str]: aws_sso_start_url·aws_sso_region, 묶을 수 없으면 빈 dict
    """
    value = flat_object(view, start, end, 2048, MAX_TOKEN_BYTES + 4096)
    if value is None or value.get("accessToken") != secret:
        return {}
    url, region, ends = value.get("startUrl"), value.get("region"), value.get("expiresAt")
    found = {"aws_sso_start_url": url, "aws_sso_region": region} if _valid_sso_scope(url, region) else {}
    # 같은 객체의 접근 토큰 만료(CachedSsoToken.expiresAt): 지났으면 검증기가 부르지 않고 만료로 본다
    if isinstance(ends, str) and len(ends) <= 64:
        found["aws_sso_expires_at"] = ends
    return found


def sso_refresh_context(view: bytes, start: int, end: int, secret: str) -> dict[str, str]:
    """
    이 refresh 토큰을 감싸는 SSO 캐시 객체(refreshToken이 이 값)의 클라이언트 등록 만료 시각

    캐시 객체에는 accessToken·clientSecret도 함께 있어 sso_context보다 넓게(토큰 세 개 길이) 찾는다.
    근거: https://github.com/boto/botocore/blob/develop/botocore/tokens.py (registrationExpiresAt이 지났으면 갱신하지 않는다)

    Returns:
        dict[str, str]: sso_registration_expires_at, 묶을 수 없으면 빈 dict
    """
    return _registration_expiry(view, start, end, secret, "refreshToken")


def sso_client_context(view: bytes, start: int, end: int, secret: str) -> dict[str, str]:
    """
    이 client secret을 감싸는 SSO 캐시 객체(clientSecret이 이 값)의 클라이언트 등록 만료 시각

    근거: https://docs.aws.amazon.com/singlesignon/latest/OIDCAPIReference/API_RegisterClient.html (clientSecretExpiresAt),
    https://github.com/boto/botocore/blob/develop/botocore/tokens.py (registrationExpiresAt)

    Returns:
        dict[str, str]: sso_registration_expires_at, 묶을 수 없으면 빈 dict
    """
    return _registration_expiry(view, start, end, secret, "clientSecret")


def _registration_expiry(view: bytes, start: int, end: int, secret: str, field: str) -> dict[str, str]:
    """field가 이 값인 SSO 캐시 객체의 registrationExpiresAt (accessToken·clientSecret·refreshToken이 함께 있어 토큰 세 개 길이로 찾는다)"""
    value = flat_object(view, start, end, 3 * MAX_TOKEN_BYTES, 3 * MAX_TOKEN_BYTES + 4096)
    if value is None or value.get(field) != secret:
        return {}
    at = value.get("registrationExpiresAt")
    return {"sso_registration_expires_at": at} if isinstance(at, str) and len(at) <= 64 else {}




def _valid_sso_scope(url, region) -> bool:
    """
    IAM Identity Center 시작 URL과 리전 형식인지

    Args:
        url: 시작 URL (예: 'https://example.awsapps.com/start')
        region: 리전 (예: 'us-east-1')

    Returns:
        bool: 둘 다 형식이 맞으면 True
    """
    return (isinstance(url, str) and isinstance(region, str)
            and re.fullmatch(START_URL, url) is not None and re.fullmatch(REGION, region) is not None)


_AI_WINDOW = 1024
# Bedrock·Claude Platform on AWS 엔드포인트 주소, 또는 AWS_REGION·AWS_DEFAULT_REGION·region_name 이름표
_AI_REGION = (
    re.compile(rf"(?:bedrock(?:-runtime)?|aws-external-anthropic)\.({REGION})\.(?:amazonaws\.com|api\.aws)".encode()),
    re.compile(rf'''(?i:aws_(?:default_)?region|region_name)["'`]?[ \t]{{0,8}}[:=][ \t]{{0,8}}["'`]?({REGION})(?![a-z0-9-])'''
               .encode()),
)
_WORKSPACE = re.compile(rb"(?<![A-Za-z0-9_])(wrkspc_[A-Za-z0-9]{1,64})(?![A-Za-z0-9_])")


def ai_key_context(view: bytes, start: int, end: int, _secret: str) -> dict[str, str]:
    """
    Bedrock·Claude Platform on AWS 키 앞뒤 1 KiB에서 읽은 지역과 Claude 워크스페이스 ID (키 확인이 부를 곳을 정한다)

    Args:
        view: 스캔한 원문
        start: 키 시작 위치
        end: 키 끝 위치
        _secret: 키 (쓰지 않는다)

    Returns:
        dict[str, str]: aws_region·anthropic_workspace 중 찾은 것
    """
    around = view[max(0, start - _AI_WINDOW):start] + b" " + view[end:end + _AI_WINDOW]
    found = {}
    for pattern in _AI_REGION:
        if match := pattern.search(around):
            found["aws_region"] = match.group(1).decode("ascii")
            break
    if match := _WORKSPACE.search(around):
        found["anthropic_workspace"] = match.group(1).decode("ascii")
    return found


def _cloudfront_signature(secret: bytes) -> bool:
    """URL·쿠키 검증기의 이름은 유지하고 같은 서명 문법 해석만 공유한다."""
    from cremore.engine.aws.detection.cloudfront_signature_engine import parse

    return parse(secret.decode("ascii", "ignore")) is not None


def cloudfront_url(secret: bytes) -> bool:
    """
    CloudFront 서명 URL로 해석되는지

    Args:
        secret: 탐지된 값

    Returns:
        bool: cloudfront_signature_engine.parse가 해석하면 True
    """
    return _cloudfront_signature(secret)


def cloudfront_cookie(secret: bytes) -> bool:
    """
    CloudFront 서명 쿠키로 해석되는지

    Args:
        secret: 탐지된 값

    Returns:
        bool: cloudfront_signature_engine.parse가 해석하면 True
    """
    return _cloudfront_signature(secret)


def event_header_views(data: bytes):
    """
    AppSync Events의 문서화된 header- 하위 프로토콜만 고정 작업 한도 안에서 디코딩

    Args:
        data: 스캔한 원문

    Returns:
        Iterator[bytes]: host·x-api-key만 담은 디코딩 JSON (앞의 32개 일치까지만 본다)
    """
    if b"header-" not in data:  # 아래 정규식은 이 글자 없이 일치하지 않는다. 대부분의 내용을 정규식 없이 건너뛴다
        return
    pattern = rb"(?:^|[^A-Za-z0-9_-])header-([A-Za-z0-9_-]{24,2048})(?:$|[^A-Za-z0-9_=-])"
    for index, match in enumerate(re.finditer(pattern, data)):
        if index >= 32:
            return
        encoded = match[1]
        try:
            decoded = base64.b64decode(encoded + b"=" * (-len(encoded) % 4), altchars=b"-_", validate=True)
            document = json.loads(decoded, object_pairs_hook=unique_object)
        except (ValueError, UnicodeError, binascii.Error) as exc:
            logger.debug("event_header_views: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            continue
        if (isinstance(document, dict) and set(document) == {"host", "x-api-key"}
                and isinstance(document["host"], str) and isinstance(document["x-api-key"], str)
                and re.fullmatch(rf"[a-z0-9]{{1,64}}\.appsync-api\.{REGION}\.amazonaws\.com(?:\.cn)?",
                                 document["host"])
                and literal_token(document["x-api-key"].encode())):
            yield decoded
