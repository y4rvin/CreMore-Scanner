"""
탐지기 카탈로그

기존 탐지기는 해당 SaaS·클라우드 공개 문서를 근거로 만들었고, 추가 MIT 카탈로그는 Gitleaks 8.30.1 출처와 라이선스를 보존한다(``source_url``·``provenance``). 패턴은 RE2 안전 구성(역참조·전후방 탐색
없음)만 써서 두 정규식 백엔드 모두에서 돌고, 엔진이 기대는 선형 시간 보장을 똑같이 갖는다.

내장 탐지기는 AWS·GitHub 자격증명을 다루고, SaaS·클라우드 모듈이 통째로 내는 GitLab·GCP 규칙을 끝에 붙인다(등록 표
provider_detector_engine.RULE_DEFINITIONS). PEM 개인키 블록은 GitHub 자격증명으로 보고한다(GitHub App 키와 SSH 키가
PEM 블록이다). 그 밖은 운영자가 만든 사용자 규칙이다(cremore.engine.detection.custom_rule_engine).
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import replace
from itertools import permutations

from cremore.engine.detection.detection_model import (
    CatalogEntry,
    Definition,
    PatternDef,
    PatternRole,
)
from cremore.engine.detection.provider_detector_engine import github_passive
from cremore.engine.detection.value_checker import min_entropy, pem_body_is_key_material
from cremore.engine.proxy import proxy_token_engine

SURROGATE_ID = "cremore-surrogate-key-v1"
# 엔진에는 남아 다른 규칙과의 겨루기·가리기를 그대로 하지만, 결과는 저장 직전에 버리고 규칙 목록에도 보이지 않는 규칙
HIDDEN_RULE_IDS = frozenset({SURROGATE_ID})
# 토큰에 속하지 않는 문자와 일치하는 바이트 클래스. 접두사 토큰을 이것으로 고정해 더 긴 주변 식별자가 토큰을 삼키지
# 못하게 한다
_BOUNDARY = r"[^A-Za-z0-9_-]"
AWS_ACCESS_KEY_ID_PATTERN = r"(?:AKIA|ASIA)[A-Z0-9]{16}"


def prefix_detector(
    det_id: str,
    name: str,
    provider: str,
    credential_type: str,
    keywords: tuple[str, ...],
    token_pattern: str,
    source_url: str,
    description: str = "",
    confidence: str = "high",
    validate: object | None = None,
    default_enabled: bool = True,
) -> Definition:
    """
    SaaS·클라우드가 문서화한 접두사 토큰 하나를 찾는 탐지기

    토큰을 토큰 아닌 경계 사이에 고정해, 더 긴 문자열의 조각이 아니라 토큰 전체를 잡는다.

    Args:
        det_id: 탐지기 ID (예: 'github-token-v1')
        name: 표시 이름
        provider: SaaS·클라우드 (예: 'github')
        credential_type: 자격증명 유형 (예: 'GITHUB_TOKEN')
        keywords: 이 탐지기를 깨우는 키워드
        token_pattern: 토큰 정규식 (경계는 붙이지 않는다)
        source_url: 근거 문서 URL
        description: 설명 (없으면 기본 문구)
        confidence: 수동 일치의 신뢰도 (high·medium·low)
        validate: 일치한 바이트에 적용할 선택적 판정 함수
        default_enabled: 기본으로 켤지

    Returns:
        Definition: 지문 그룹이 secret인 SECRET 패턴 하나짜리 정의
    """

    expr = rf"(?:^|{_BOUNDARY})(?P<secret>{token_pattern})(?:$|{_BOUNDARY})"
    return Definition(
        catalog=CatalogEntry(
            id=det_id,
            name=name,
            provider=provider,
            credential_type=credential_type,
            description=description or "A provider-documented credential with a bounded token format.",
            keywords=keywords,
            match_strategy="documented prefix and bounded format",
            source_url=source_url,
            confidence=confidence,
            default_enabled=default_enabled,
        ),
        validate=validate,
        detector_name="CreMoreNative" + _compact(name),
        patterns=(
            PatternDef(
                role=PatternRole.SECRET,
                expr=expr,
                secret_group="secret",
                fingerprint_groups=("secret",),
            ),
        ),
    )


def _service_credential_json(service: str) -> tuple[str, ...]:
    """서비스 필드 세 개(ServiceName·ServiceUserName·ServicePassword)를 제한된 평평한 JSON 객체 하나 안에 묶음 (모든 순서)"""
    fields = (
        rf'"ServiceName"\s{{0,32}}:\s{{0,32}}"{re.escape(service)}\.amazonaws\.com"',
        r'"ServiceUserName"\s{0,32}:\s{0,32}"[A-Za-z0-9_+=,.@-]{1,128}-at-[0-9]{12}"',
        r'"ServicePassword"\s{0,32}:\s{0,32}"(?P<secret>[A-Za-z0-9/+=]{20,256})"',
    )
    gap = r"[^{}]{0,256}"
    return tuple(r"\{" + gap + gap.join(order) + gap + r"\}" for order in permutations(fields))


def regex_detector(
    det_id: str,
    name: str,
    provider: str,
    credential_type: str,
    keywords: tuple[str, ...],
    expr: str,
    source_url: str,
    description: str = "",
    match_strategy: str = "documented format",
    secret_group: str = "secret",
    span: int = 0,
    confidence: str = "high",
    validate: object | None = None,
    default_enabled: bool = True,
) -> Definition:
    """
    표현식이 비밀 그룹 이름을 가진 단일 비밀 탐지기

    Args:
        det_id: 탐지기 ID
        name: 표시 이름
        provider: SaaS·클라우드
        credential_type: 자격증명 유형
        keywords: 이 탐지기를 깨우는 키워드
        expr: 정규식 (secret_group 이름의 그룹을 가진다)
        source_url: 근거 문서 URL
        description: 설명 (없으면 기본 문구)
        match_strategy: 일치 방식 설명
        secret_group: 비밀 그룹 이름
        span: required 표현식을 찾는 창 크기 (0이면 기본값)
        confidence: 수동 일치의 신뢰도
        validate: 일치한 바이트에 적용할 선택적 판정 함수
        default_enabled: 기본으로 켤지

    Returns:
        Definition: SECRET 패턴 하나짜리 정의
    """

    return Definition(
        catalog=CatalogEntry(
            id=det_id,
            name=name,
            provider=provider,
            credential_type=credential_type,
            description=description or "A provider-documented credential format.",
            keywords=keywords,
            match_strategy=match_strategy,
            source_url=source_url,
            confidence=confidence,
            default_enabled=default_enabled,
        ),
        detector_name="CreMoreNative" + _compact(name),
        span=span,
        validate=validate,
        patterns=(
            PatternDef(
                role=PatternRole.SECRET,
                expr=expr,
                secret_group=secret_group,
                fingerprint_groups=(secret_group,),
            ),
        ),
    )


# 어떤 파일 형식에서든 리터럴이 아니라 분명히 코드 참조인 앞부분. 일부러 짧게 둔다: .env 파일의 따옴표 없는
# ``alpha.beta.gamma`` 같은 점 찍힌 값은 아주 평범한 비밀번호이므로, 점이 있다는 것만으로 코드로 보지 않는다.
# 애매하면 값을 남긴다
_CODE_ROOTS = ("process.env", "os.environ", "system.getenv", "self.", "this.",
               "props.", "proptypes.")


def _session_token_value(data: bytes) -> bool:
    """대소문자가 섞인 글자만의 값은 STS 토큰이 아니라 코드 이름이다(``sessionToken = createSessionToken(…)``).

    한 가지 대소문자만인 값(난독화한 시험 값 등)과 STS 토큰 머리(``FwoGZXIvYXdz…``·``IQoJb3JpZ2lu…``)가 든 값은 그대로 둔다."""
    if b"YXdz" in data or b"b3JpZ2lu" in data:
        return True
    return not (data.isalpha() and not data.isupper() and not data.islower())


def _generic_value_is_literal(data: bytes) -> bool:
    """
    비밀 자체일 수 없는 값만 거절

    따옴표 여부와 상관없이 두 모양은 뺀다. 둘 다 실행할 때 다른 곳에서 값이 정해지기 때문이다: 치환(``${DB_PASSWORD}``,
    ``{{ vault_pw }}``, ``%(password)s``)과 알려진 코드 객체에서 시작하는 참조(``process.env.DB_PASS``,
    ``self.password_value``, ``PropTypes.string``).

    그 밖은 약하거나 반복되거나 코드처럼 보이는 리터럴까지 모두 남긴다. ``"aaaabbbb"``와 ``"getPassword()"``도
    리터럴이고, .env 파일의 맨 ``alpha.beta.gamma``도 비밀번호다.
    """

    text = data.decode("utf-8", "replace").strip()
    from cremore.engine.detection.rule_filter_engine import is_secret_reference

    if is_secret_reference(data.strip()):
        return False
    if text.startswith("$") or "${" in text or "{{" in text or "%(" in text:
        return False
    lowered = text.lower()
    return not any(lowered.startswith(root) for root in _CODE_ROOTS)


def _compact(value: str) -> str:
    return "".join(ch for ch in value if ch.isalnum())


def _context_assignment(label: str) -> str:
    # 이 길이 한도는 후보 예산이지 SaaS·클라우드 토큰 형식을 주장하는 것이 아니다. 실제 대입과 값 구분자가 있어야 하므로
    # 이름표 뒷부분만 일치하거나, 다음 줄의 값을 빌려 오거나, 긴 토큰이 잘린 채 받아들여지지 않는다
    return (rf'''(?:^|[^A-Za-z0-9_])(?i:{label})["']?[ \t]*[:=][ \t]*["']?'''
            r'''(?P<secret>[A-Za-z0-9_~.+/=-]{20,1000})(?:$|["'\s,;}\]])''')


def _endpoint_bearer_patterns(endpoint: str) -> tuple[str, str]:
    # 같은 명령·요청 줄의 명시적 엔드포인트에 헤더를 묶는다. 근처의 일반 호스트 이름이나 관련 없는 앞선 요청으로는 부족하다
    bearer = (r'''(?:^|[^A-Za-z0-9_-])(?i:authorization)["']?[ \t]*:[ \t]*["']?(?i:bearer)[ \t]+'''
              r'''(?P<secret>[A-Za-z0-9_~.+/=-]{20,1000})(?:$|["'\s,;}\]])''')
    gap = r"[^\r\n;]{0,256}?"
    return (endpoint + gap + bearer, bearer + gap + endpoint)


def _context_credential(
    det_id: str, name: str, provider: str, credential_type: str,
    keywords: tuple[str, ...], patterns: tuple[str, ...], source_url: str,
    description: str,
    *, default_enabled: bool = True,
) -> Definition:
    """명시적 대입이나 같은 줄 서비스 엔드포인트 문맥으로 찾는 medium 신뢰도 탐지기 (치환·코드 참조 값은 거절)"""
    return Definition(
        catalog=CatalogEntry(
            id=det_id, name=name, provider=provider, credential_type=credential_type,
            keywords=keywords, source_url=source_url, confidence="medium",
            description=description,
            default_enabled=default_enabled,
            match_strategy="bounded explicit assignment or same-line service endpoint context",
        ),
        detector_name="CreMoreNative" + _compact(name),
        validate=_generic_value_is_literal,
        patterns=tuple(PatternDef(expr=expr, secret_group="secret",
                                  fingerprint_groups=("secret",)) for expr in patterns),
    )


def _reviewed_context_credentials() -> list[Definition]:
    """불투명한 자격증명: 문맥을 보고하며, 바이트만으로 고유한 발급자를 추정하지 않는다"""
    oauth_secret = _context_assignment(r"client[_-]?secret")
    github_oauth_endpoint = r'''https://github\.com/login/oauth/access_token(?:$|[ \t"'])'''
    return [
        _context_credential(
            "aws-codecommit-password-v1", "AWS CodeCommit Git password candidate", "aws",
            "AWS_CODECOMMIT_PASSWORD", ("codecommit",), (
                _context_assignment(r"(?:aws[_-]?)?codecommit[_-]?(?:git[_-]?)?password"),
                (r'''https://[A-Za-z0-9_+=,.@%-]{1,128}-at-[0-9]{12}:'''
                r'''(?P<secret>[A-Za-z0-9_~.+/=-]{20,256})@git-codecommit\.'''
                r'''[a-z]{2}(?:-[a-z]+){1,2}-[0-9]\.amazonaws\.com(?:\.cn)?/v1/repos/'''),
                *_service_credential_json("codecommit"),
            ), "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_ssh-keys.html",
            "A password assigned to CodeCommit or sent with a service username to its Git endpoint; "
            "context is not proof of issuance or current access.",
        ),
        _context_credential(
            "github-client-secret-v1", "GitHub OAuth or GitHub App client secret candidate", "github",
            "GITHUB_CLIENT_SECRET", ("github",), (
                _context_assignment(r"github[_-]?(?:(?:oauth[_-]?)?app[_-]?|oauth[_-]?)?client[_-]?secret"),
                github_oauth_endpoint + r"[^\r\n;]{0,256}?" + oauth_secret,
                oauth_secret + r"[^\r\n;]{0,256}?" + github_oauth_endpoint,
            ), "https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps",
            "A client_secret literal in a GitHub-specific assignment or OAuth token request. "
            "GitHub documents a string, not a fixed length or alphabet; the candidate bounds are scanning limits. "
            "Context does not distinguish OAuth Apps from GitHub Apps or identify an issued secret.",
        ),
    ]


def _aws_service_token_validator(name: str):
    """sigv4_token_checker의 이름 붙은 검사를 쓰는 검증 함수 (모듈은 처음 검사할 때 import)"""
    def check(secret: bytes) -> bool:
        from cremore.engine.detection.provider_detector_engine import aws_sigv4 as sigv4

        return bool(getattr(sigv4, name)(secret))

    return check


def _aws_public_ecr_patterns() -> tuple[str, str]:
    """Public ECR 엔드포인트와 같은 줄의 Bearer 헤더를 양쪽 순서로 묶는 패턴"""
    endpoint = (r'''(?:^|[^A-Za-z0-9_/:.@-])https://public\.ecr\.aws/'''
                r'''[A-Za-z0-9_./:@%-]{0,256}(?:$|[ \t"'])''')
    bearer = (r'''(?:^|[^A-Za-z0-9_-])(?i:authorization)["']?[ \t]{0,32}:[ \t]{0,32}'''
              r'''["']?(?i:bearer)[ \t]{1,32}(?P<secret>'''
              + _aws_bounded_run(r"[A-Za-z0-9+/]", 16, 16384)
              + r'''={0,2})(?:$|[ \t"'<>])''')
    return tuple((first + r"[^\r\n;]{0,256}?" + second).replace(
        r"[^\r\n;]{0,256}?(?:^|[^A-Za-z0-9_-])",
        r"(?:[^\r\n;]{0,255}[^A-Za-z0-9_\r\n;-])?",
    ).replace(
        r"[^\r\n;]{0,256}?(?:^|[^A-Za-z0-9_/:.@-])",
        r"(?:[^\r\n;]{0,255}[^A-Za-z0-9_/:.@\r\n;-])?",
    ) for first, second in ((endpoint, bearer), (bearer, endpoint)))


def _aws_bounded_run(chars: str, minimum: int, maximum: int) -> str:
    # RE2는 횟수 반복을 횟수마다 명령 하나로 펼친다: 16,384 한도면 규칙마다 약 20만 개 명령과 그만큼의 DFA 메모리가
    # 든다. aws-bedrock-short-term-api-key-v1처럼 여기서는 반복을 짧고 선형으로 두고, 규칙마다 검증 함수가 잡힌 길이에
    # ``maximum``을 적용한다
    del maximum
    return chars + "{" + str(minimum) + "}" + chars + "*"


def _aws_service_context_definitions() -> list[Definition]:
    """AWS 서비스 문맥 탐지기 (CodeArtifact·SSO·Cognito·AppSync Event·CloudFront 서명 URL·서명 쿠키)"""
    from cremore.engine.detection.provider_detector_engine import aws_service_context as aws

    assignment = r'''["']?[ \t]{0,32}[:=][ \t]{0,32}["']?'''
    token = rf"(?P<secret>{aws.TOKEN})"
    end = r'''(?:$|["'\s,;}\]])'''
    gap = r"[^{}]{0,512}?"
    domain = (rf"[a-z0-9_-]{{1,63}}-[0-9]{{12}}\.d\.codeartifact\.{aws.REGION}"
              r"\.(?:amazonaws\.com(?:\.cn)?|on\.aws)")
    result = [replace(regex_detector(
        "aws-codeartifact-auth-token-v1", "AWS CodeArtifact authorization token", "aws",
        "AWS_CODEARTIFACT_AUTH_TOKEN", ("codeartifact",),
        "", "https://docs.aws.amazon.com/codeartifact/latest/ug/npm-auth.html",
        description="Explicit literal or official npm/pip endpoint context; opaque grammar is inferred, not validity.",
        confidence="medium", validate=aws.literal_token,
    ), patterns=tuple(PatternDef(expr=expr, secret_group="secret", fingerprint_groups=("secret",)) for expr in (
        rf"(?:^|[^A-Za-z0-9_])CODEARTIFACT_AUTH_TOKEN{assignment}{token}{end}",
        rf"//{domain}/npm/[A-Za-z0-9_.-]{{1,100}}/:_authToken{assignment}{token}{end}",
        rf"https://aws:{token}@{domain}/pypi/[A-Za-z0-9_.-]{{1,100}}/simple/(?:$|[\"'\s])",
    )))]
    for suffix, label, kind in (
        ("access-token", "accessToken|access_token", "ACCESS_TOKEN"),
        ("refresh-token", "refreshToken|refresh_token", "REFRESH_TOKEN"),
        ("client-secret", "clientSecret|client_secret", "CLIENT_SECRET"),
        ("authorization-code", "authorizationCode|authorization_code|code", "AUTHORIZATION_CODE"),
        ("device-code", "deviceCode|device_code", "DEVICE_CODE"),
    ):
        field = rf'''(?:^|[^A-Za-z0-9_])(?:{label}){assignment}{token}{end}'''
        expressions = tuple(first + gap + second for first, second in (
            (aws.SSO_CONTEXT, field), (field, aws.SSO_CONTEXT)))
        expressions += (r"(?:^|[^A-Za-z0-9_])(?:~[/\\])?\.aws[/\\]sso[/\\]cache[/\\]"
                        r"[a-zA-Z0-9_.-]{1,128}[^{}]{0,256}\{[^{}]{0,512}" + field,)
        result.append(replace(regex_detector(
            "aws-sso-" + suffix + "-v1", "AWS SSO " + suffix.replace("-", " "), "aws", "AWS_SSO_" + kind,
            ("starturl", "sso_start_url", ".aws", "oidc.", "identitycenter."),
            "", "https://docs.aws.amazon.com/singlesignon/latest/OIDCAPIReference/API_CreateToken.html",
            description="Bounded explicit SSO cache/issuer context; no refresh, code exchange, or idToken support.",
            confidence="medium", validate=aws.literal_token,
        ), patterns=tuple(PatternDef(expr=expr, secret_group="secret", fingerprint_groups=("secret",))
                          for expr in expressions)))
    for suffix, label, kind in (
        ("refresh-token", r"(?i:refresh[_-]?token)", "AWS_COGNITO_REFRESH_TOKEN"),
        ("device-password", r"(?i:(?:random[_-]?)?device[_-]?(?:password|secret))", "AWS_COGNITO_DEVICE_PASSWORD"),
    ):
        field = rf'''(?:^|[^A-Za-z0-9_]){label}{assignment}{token}{end}'''
        result.append(replace(regex_detector(
            "aws-cognito-" + suffix + "-v1", kind.replace("_", " "), "aws", kind,
            ("cognito", "userpoolid", "user_pool_id"), "",
            "https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-device-tracking.html",
            description="Explicit secret label bound to a pool/token endpoint; DeviceKey alone is not a secret.",
            confidence="medium", validate=aws.literal_token,
        ), patterns=tuple(PatternDef(expr=first + gap + second, secret_group="secret", fingerprint_groups=("secret",))
                          for first, second in ((aws.COGNITO_CONTEXT, field), (field, aws.COGNITO_CONTEXT)))))
    endpoint = (rf'''(?:https://[a-z0-9]{{1,64}}\.appsync-api\.{aws.REGION}\.amazonaws\.com(?:\.cn)?/event'''
                rf'''|wss://[a-z0-9]{{1,64}}\.appsync-realtime-api\.{aws.REGION}\.amazonaws\.com(?:\.cn)?/event/realtime)'''
                r'''(?:$|[ \t\r\n"'])''')
    header_field = rf'''(?i:x-api-key){assignment}(?P<secret>[A-Za-z0-9_~.+/=-]{{20,256}}){end}'''
    header = r"(?:^|[^A-Za-z0-9_-])" + header_field
    host = rf'''"host"\s{{0,16}}:\s{{0,16}}"[a-z0-9]{{1,64}}\.appsync-api\.{aws.REGION}\.amazonaws\.com(?:\.cn)?"'''
    between = r"[\s\S]{0,512}?"
    expressions = (endpoint + r"(?:[ \t\r\n]{0,512}|[\s\S]{0,511}[^A-Za-z0-9_-])" + header_field,
                   header + between + endpoint, host + between + header, header + between + host)
    result.append(replace(regex_detector(
        "aws-appsync-event-api-key-v1", "AWS AppSync API key Event context", "aws", "AWS_APPSYNC_API_KEY",
        ("appsync-api.", "appsync-realtime-api."), "",
        "https://docs.aws.amazon.com/appsync/latest/eventapi/event-api-websocket-protocol.html",
        description="Official Event HTTP/WSS endpoint or WebSocket authorization host; no outbound request.",
        confidence="medium", validate=aws.literal_token,
    ), detector_name="CreMoreNativeAWSAppSyncAPIKeyEventContext", patterns=tuple(
        PatternDef(expr=expr, secret_group="secret", fingerprint_groups=("secret",)) for expr in expressions)))
    url_char = r"[A-Za-z0-9._~:/?#\[\]@!$&()*+,;=%-]"
    url_tail = rf"(?:{url_char}{{1000}})?" * 16 + rf"{url_char}{{0,999}}"
    result.append(regex_detector(
        "aws-cloudfront-signed-url-v1", "AWS CloudFront signed URL", "aws", "AWS_CLOUDFRONT_SIGNED_URL",
        ("key-pair-id",), rf"(?:^|[^A-Za-z0-9_/:.-])(?P<secret>https?://{url_char}{{16}}{url_tail})(?:$|[\s\"'<>])",
        "https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/private-content-signed-urls.html",
        description="Full signed URL masked; public key ID is not exact issuance evidence.",
        validate=aws.cloudfront_url,
    ))
    cookie = (r"CloudFront-(?:Expires=[0-9]{1,19}|Signature=[A-Za-z0-9~_-]{1,684}"
              r"|Key-Pair-Id=[A-Za-z0-9]{1,128}|Hash-Algorithm=SHA(?:1|256))")
    separator = r"[;\r\n][\s\S]{0,512}?"
    cookie_next = separator + cookie
    policy = ("CloudFront-Policy=[A-Za-z0-9~_-]" + r"(?:[A-Za-z0-9~_-]{1000})?" * 16
              + r"[A-Za-z0-9~_-]{0,999}")
    # 패턴마다 큰 Policy를 하나만 두어 RE2의 컴파일 프로그램 크기 한도를 피한다
    cookies = (cookie + cookie_next + cookie_next + rf"(?:{cookie_next})?",
               policy + cookie_next + cookie_next + rf"(?:{cookie_next})?",
               cookie + separator + policy + cookie_next + rf"(?:{cookie_next})?",
               cookie + cookie_next + separator + policy + rf"(?:{cookie_next})?",
               cookie + cookie_next + cookie_next + separator + policy)
    result.append(replace(regex_detector(
        "aws-cloudfront-signed-cookie-v1", "AWS CloudFront signed cookie", "aws", "AWS_CLOUDFRONT_SIGNED_COOKIE",
        ("cloudfront-",), "",
        "https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/private-content-signed-cookies.html",
        description="Full signed cookie bundle masked; canned signature verification additionally needs the exact resource.",
        validate=aws.cloudfront_cookie,
    ), patterns=tuple(PatternDef(
            expr=rf'''(?P<secret>(?:https?://{url_char}{{1,1000}}[ \t]{{0,16}}\r?\n)?(?:Set-Cookie:[ \t]{{0,16}})?{fields})(?:$|[;"'\s])''',
            secret_group="secret", fingerprint_groups=("secret",)) for fields in cookies)))
    return result


def _protocol_value(value):
    """Length and entropy are local candidate policy, not provider validity."""
    return _generic_value_is_literal(value) and min_entropy(3.0)(value)


def _google_access_token(value):
    """접두어 뒤 토큰 글자가 40자 이상이고 한 글자 반복이 아닐 때. 실제 토큰은 100자를 넘고 문서 예시는 줄여 쓴다."""
    body = value[5:].replace(b".", b"")
    return len(body) >= 40 and min_entropy(3.0)(body)


def _laravel_app_key(value):
    """AES-128·256 키 길이(16·32바이트)로 풀리는 base64일 때"""
    try:
        return len(base64.b64decode(value, validate=True)) in (16, 32) and min_entropy(3.0)(value)
    except (binascii.Error, ValueError):
        return False


def _protocol_credentials():
    from cremore.engine.detection.auth_material_engine import BEARER_PREFIX, jwt_structure
    from cremore.engine.detection.keystore_container_engine import RULE_ID, valid_container

    return [
        regex_detector('http-bearer-token-v1', 'HTTP Bearer token', 'generic', 'HTTP_BEARER_TOKEN',
            ('authorization', 'oauth_token', 'access_token', 'auth_token', 'bearer_token',
             'oauth-token', 'access-token', 'auth-token', 'bearer-token'),
            # 끝의 점은 토큰이 아니라 문장 끝이나 말줄임(`…abc....`)이다
            BEARER_PREFIX + r'''(?i:bearer)[ \t]+'''
            r'''(?P<secret>[A-Za-z0-9_~.+/-]{19,999}[A-Za-z0-9_~+/-]={0,2})\.{0,64}(?:$|["'`\s,;})\]\\])''',
            'https://www.rfc-editor.org/rfc/rfc6750#section-2.1',
            description='An explicit Bearer header, quoted header setter or named bearer-token assignment. '
                        'Passive evidence, not proof of live access.',
            confidence='medium', validate=_protocol_value),
        # Google OAuth 2.0 접근 토큰은 ya29 와 점으로 시작한다(서비스 계정 토큰은 그 뒤 첫 조각이 c 한 글자). 한 시간짜리지만
        # 그동안은 그 계정 권한 그대로다. 점으로 나뉜 조각만 받아서 문서의 말줄임(접두어 뒤 a0 와 점 셋)은 조각 앞에서
        # 끊기고 짧은 것은 길이에서 빠진다
        regex_detector('google-oauth-access-token-v1', 'Google OAuth access token', 'gcp', 'GOOGLE_OAUTH_ACCESS_TOKEN',
            ('ya29.',),
            r'''(?:^|[^A-Za-z0-9_.-])(?P<secret>ya29\.[A-Za-z0-9_-]{1,1000}(?:\.[A-Za-z0-9_-]{2,1000})?)'''
            r'''(?:$|[^A-Za-z0-9_-])''',
            'https://developers.google.com/identity/protocols/oauth2',
            description='A Google OAuth 2.0 access token (ya29. prefix) of at least 40 token characters. Short-lived; '
                        'checked once with Google tokeninfo when found-key checks are on.',
            confidence='medium', validate=_google_access_token),
        # Laravel 앱 키는 `php artisan key:generate`가 .env의 APP_KEY에 쓰는 base64:<16·32바이트> 값이다. 쿠키·세션
        # 암호화와 서명 키라 새면 세션 위조로 이어진다
        regex_detector('laravel-app-key-v1', 'Laravel application key', 'generic', 'LARAVEL_APP_KEY',
            ('base64:',),
            r'''(?:(?:^|[^A-Za-z0-9_])APP_KEY["']?[ \t]*[:=][ \t]*["']?|Application key \[)'''
            r'''base64:(?P<secret>[A-Za-z0-9+/]{22,44}={0,2})(?:$|[^A-Za-z0-9+/=])''',
            'https://laravel.com/docs/encryption#configuration',
            description='The base64: value that key:generate writes to APP_KEY (16 or 32 bytes for the AES-128/256 '
                        'ciphers Laravel supports).',
            confidence='medium', validate=_laravel_app_key),
        regex_detector('jwt-structured-token-v1', 'Structurally recognized JWT', 'generic', 'JWT_TOKEN',
            ('ey',),
            r'''(?:^|[^A-Za-z0-9_.-])(?P<secret>ey[A-Za-z0-9_-]{6,1000}\.'''
            r'''[A-Za-z0-9_-]{2,1000}\.[A-Za-z0-9_-]{0,1000})(?:$|[^A-Za-z0-9_.-])''',
            'https://www.rfc-editor.org/rfc/rfc7519',
            description='Bounded compact JWT with JSON header and claims; member order and JSON whitespace '
                        'are not fixed. Local structure only; no signature or validity check.',
            confidence='medium', validate=jwt_structure),
        regex_detector('datadog-api-key-context-v1', 'Datadog API key context', 'datadog', 'DATADOG_API_KEY',
            ('dd_api_key', 'dd-api-key', 'datadog_api_key', 'datadog-api-key'),
            r'''(?:^|[^A-Za-z0-9_-])(?i:(?:dd|datadog)[_-]api[_-]key)["']?\]?[ \t]*(?:=>|=|:)[ \t]*["']?'''
            r'''(?P<secret>[A-Za-z0-9]{32})(?:$|[^A-Za-z0-9_-])''',
            'https://docs.datadoghq.com/account_management/api-app-keys/',
            description='Explicit API-key field with the 32-character length checked by the official Datadog '
                        'forwarder. Alphanumeric/entropy bounds are local policy; application keys are distinct. '
                        'No issuer request or proof of validity.',
            confidence='medium', validate=_protocol_value),
        regex_detector('discord-webhook-token-v1', 'Discord webhook token', 'discord', 'DISCORD_WEBHOOK_TOKEN',
            ('/api/webhooks/',),
            r'''(?:^|[^A-Za-z0-9_./-])https://(?:(?:canary|ptb)\.)?discord(?:app)?\.com/api/webhooks/[0-9]{17,20}/'''
            r'''(?P<secret>[A-Za-z0-9_-]{50,128})(?:$|["'\s?#,;}\]])''',
            'https://docs.discord.com/developers/resources/webhook',
            description='A token in a Discord webhook execution URL. Bounded local shape policy; no API request.',
            confidence='medium', validate=_protocol_value),
        regex_detector(RULE_ID, 'Embedded PKCS12 container', 'generic', 'KEYSTORE_CONTENT_CANDIDATE', (),
            r'''(?:^|[^A-Za-z0-9+/])(?P<secret>MI[A-Za-z0-9+/]+={0,2})(?:$|[^A-Za-z0-9+/=])''',
            'https://www.rfc-editor.org/rfc/rfc7292',
            description='Base64 PKCS12 with visible key bags or opaque encrypted safes; no decryption or validity claim.',
            confidence='low', validate=valid_container),
    ]


# 이름(머리글·환경 변수·SDK 칸)과 값 사이: 따옴표·닫는 대괄호·대입 기호·쉼표(setRequestHeader("이름", "값"))만
_NAME_GAP = r'''["']?\]?[ \t]{0,16}(?:=>|[:=,])[ \t]{0,16}["']?'''
_VALUE_END = r'''(?:$|["'`\s,;&#<>})\]])'''
_NAME_LEFT = r"(?:^|[^A-Za-z0-9_-])"
_LOCAL_POLICY = " The value bounds are local policy; no API request."


def _after_name(names: str, value: str) -> str:
    """서비스 문서가 밝힌 이름(대소문자 무시) 바로 뒤의 값"""
    return rf"{_NAME_LEFT}(?i:{names}){_NAME_GAP}(?P<secret>{value}){_VALUE_END}"


def _client_call(cls: str, value: str) -> str:
    """공식 SDK 생성자의 키 칸: Python ``Cls(api_key="값")``, JS ``new Cls({ apiKey: "값" })``"""
    return (rf'''{cls}\([ \t]{{0,16}}(?:api_key[ \t]{{0,16}}=|\{{\s{{0,64}}apiKey[ \t]{{0,16}}:)[ \t]{{0,16}}'''
            rf'''["'](?P<secret>{value})["']''')


def _query(host: str, names: str, value: str) -> str:
    """그 서비스 API 주소(하위 도메인 포함)의 쿼리 이름 바로 뒤 값"""
    return (rf'''(?i:https?://[A-Za-z0-9.-]{{0,64}}{host})/[^\s"'<>?#]{{0,300}}\?(?:[^\s"'<>#]{{0,512}}&)?'''
            rf'''(?i:{names})=(?P<secret>{value}){_VALUE_END}''')


def _near(endpoint: str, field: str) -> tuple[str, str]:
    """서비스 주소와 머리글 값을 512자 안에서 양쪽 순서로 묶음(주소와 머리글이 다른 줄에 있는 코드)"""
    gap = r"[\s\S]{0,512}?"
    return endpoint + gap + field, field + gap + endpoint


def _context_value(value: bytes) -> bool:
    """이름 뒤 값: 치환·코드 참조가 아니고 문자당 3비트 이상(채움·자리표시 거절, 기준은 자체 정책)"""
    return _generic_value_is_literal(value) and min_entropy(3.0)(value)


def _short_context_value(value: bytes) -> bool:
    """8~16자 값(Client ID·Secret): 같은 글자가 두세 번 나오는 일이 흔해 기준을 2.5비트로 낮춘다(자체 정책)"""
    return _generic_value_is_literal(value) and min_entropy(2.5)(value)


def _azure_maps_value(value: bytes) -> bool:
    """32자리 16진수는 같은 subscription-key 이름표를 쓰는 Azure AI 서비스 규칙의 몫이다(한 키를 두 종류로 내지 않는다)"""
    return not re.fullmatch(rb"[0-9A-Fa-f]{32}", value) and _context_value(value)


def _named_rule(det_id, name, provider, credential_type, keywords, patterns, source_url, description,
                confidence="medium", validate=_context_value):
    """문서가 밝힌 이름 바로 뒤 값만 잡는 규칙 하나(자리마다 패턴 하나)"""
    rule = regex_detector(det_id, name, provider, credential_type, keywords, "", source_url,
                          description=description + _LOCAL_POLICY, confidence=confidence, validate=validate,
                          match_strategy="documented header, environment variable, query or SDK field name "
                                         "and bounded value")
    return replace(rule, patterns=tuple(PatternDef(expr=expr, secret_group="secret", fingerprint_groups=("secret",))
                                        for expr in patterns))


def _app_service_context_credentials():
    """
    값 모양을 서비스 문서가 밝히지 않은 앱·게임 서비스 키: 문서(또는 공식 SDK README·공식 예제)가 밝힌 머리글·환경 변수·
    쿼리·SDK 칸 이름 바로 뒤 값만. 공식 예시에 보이는 앞머리(gsk_·xai-·sk-·AKID·bce-v3/ALTAK-)는 문맥과 함께 요구한다

    Returns:
        list[Definition]: 서비스마다 문맥 규칙(이름·근거 URL은 규칙마다 적는다)
    """
    alnum = r"[A-Za-z0-9]{20,128}"
    token = r"[A-Za-z0-9_-]{20,128}"
    maps_key = r"[A-Za-z0-9_-]{32,128}"
    kakao_key = r"[A-Za-z0-9]{20,64}"
    bearer = rf'''{_NAME_LEFT}(?i:authorization){_NAME_GAP}(?i:bearer)[ \t]{{1,16}}(?P<secret>{token}){_VALUE_END}'''
    return [
        _named_rule(
            "playfab-secret-key-context-v1", "PlayFab title secret key", "playfab", "PLAYFAB_SECRET_KEY",
            ("x-secretkey", "developersecretkey", "pf_secret"),
            (_after_name(r"X-SecretKey|DeveloperSecretKey|PF_SECRET", alnum),),
            "https://learn.microsoft.com/en-us/rest/api/playfab/admin/authentication/createplayersharedsecret",
            "A value right after the documented X-SecretKey header, the SDK DeveloperSecretKey setting or the "
            "PF_SECRET variable of the official multiplayer sample."),
        _named_rule(
            "steam-web-api-key-context-v1", "Steam Web API key", "steam", "STEAM_WEB_API_KEY",
            ("steampowered.com", "steam-api.com", "x-webapi-key"),
            (_query(r"(?:api\.steampowered\.com|partner\.steam-api\.com)", "key", r"[A-Za-z0-9]{32}"),
             _after_name("x-webapi-key", r"[A-Za-z0-9]{32}")),
            "https://partner.steamgames.com/doc/webapi_overview/auth",
            "A key in the key query of a Steam Web API URL or after the x-webapi-key header; the docs show a "
            "32-character placeholder."),
        _named_rule(
            "epic-eos-client-secret-context-v1", "Epic Online Services client secret", "epic_games",
            "EPIC_EOS_CLIENT_SECRET", ("onlineservices.eos",),
            ((r'''\[OnlineServices\.EOS\][^\[]{0,512}?\n[ \t]{0,16}ClientSecret[ \t]{0,16}=[ \t]{0,16}"?'''
              r'''(?P<secret>[A-Za-z0-9+/=_-]{16,128})"?(?:$|[\s";])'''),),
            "https://dev.epicgames.com/documentation/en-us/unreal-engine/enable-and-configure-online-services-eos-in-unreal-engine",
            "A ClientSecret in the [OnlineServices.EOS] section of an Unreal Engine config. Game-client policy "
            "credentials ship in builds by design and trusted-server ones must not; the text cannot tell them apart."),
        _named_rule(
            "agora-app-certificate-context-v1", "Agora App Certificate", "agora", "AGORA_APP_CERTIFICATE",
            ("agora_app_certificate",), (_after_name("AGORA_APP_CERTIFICATE", r"[0-9A-Fa-f]{32}"),),
            "https://github.com/AgoraIO/Tools/tree/master/DynamicKey/AgoraDynamicKey",
            "A 32-hex App Certificate after the AGORA_APP_CERTIFICATE variable of the official token samples "
            "(their code checks 32 hex)."),
        _named_rule(
            "agora-customer-secret-context-v1", "Agora RESTful customer secret", "agora", "AGORA_CUSTOMER_SECRET",
            ("agora_customer_secret",), (_after_name("AGORA_CUSTOMER_SECRET", r"[A-Za-z0-9]{16,128}"),),
            "https://docs.agora.io/en/api-reference/api-ref/conversational-ai/authentication.md",
            "A customer secret after the AGORA_CUSTOMER_SECRET variable of the official REST examples."),
        _named_rule(
            "appsflyer-s2s-key-context-v1", "AppsFlyer S2S key", "appsflyer", "APPSFLYER_S2S_KEY",
            ("api3.appsflyer.com",),
            _near(r"(?i:https://api3\.appsflyer\.com/inappevent/)",
                  _after_name("authentication", r"[A-Za-z0-9_.-]{16,256}")),
            "https://dev.appsflyer.com/hc/reference/s2s-events-api3-post",
            "A value after the authentication header within 512 characters of the S2S events endpoint."),
        _named_rule(
            "braze-rest-api-key-context-v1", "Braze REST API key", "braze", "BRAZE_REST_API_KEY",
            (".braze.com", ".braze.eu"),
            _near(r"(?i:https://rest\.[a-z]{2,4}-[0-9]{2}\.braze\.(?:com|eu))", bearer),
            "https://www.braze.com/docs/api/basics",
            "A Bearer value within 512 characters of a Braze REST endpoint. SDK keys are public by design and "
            "not matched."),
        _named_rule(
            "naver-cloud-api-key-context-v1", "NAVER Cloud API Gateway key", "naver_cloud", "NAVER_CLOUD_API_KEY",
            ("x-ncp-apigw-api-key",), (_after_name("X-NCP-APIGW-API-KEY", r"[A-Za-z0-9]{16,128}"),),
            "https://api.ncloud-docs.com/docs/ai-naver-papagonmt-translation",
            "A Client Secret after the X-NCP-APIGW-API-KEY header or query (Papago, Maps); the -ID name carries "
            "the Client ID and is not matched."),
        _named_rule(
            "naver-developers-client-secret-context-v1", "NAVER Developers client secret", "naver",
            "NAVER_CLIENT_SECRET", ("x-naver-client-secret",),
            (_after_name("X-Naver-Client-Secret", r"[A-Za-z0-9_-]{8,128}"),),
            "https://github.com/naver/naver-openapi-guide/blob/master/ko/papago-apis/papago-nmt-api-reference.md",
            "A client secret after the X-Naver-Client-Secret header of the NAVER Developers APIs.",
            validate=_short_context_value),
        _named_rule(
            "naver-maps-client-id-context-v1", "NAVER Maps client ID", "naver_cloud", "NAVER_MAPS_CLIENT_ID",
            ("oapi.map.naver.com", "ncp_key_id", "nmfncpkeyid"),
            (_query(r"oapi\.map\.naver\.com", "ncpKeyId|ncpClientId|govClientId|finClientId", r"[A-Za-z0-9]{8,64}"),
             r'''com\.naver\.maps\.map\.NCP_KEY_ID"[ \t\r\n]{1,64}android:value="(?P<secret>[A-Za-z0-9]{8,64})"''',
             r'''<key>NMFNcpKeyId</key>[ \t\r\n]{0,64}<string>(?P<secret>[A-Za-z0-9]{8,64})</string>'''),
            "https://navermaps.github.io/maps.js.ncp/docs/tutorial-2-Getting-Started.html",
            "A Maps Client ID in the maps.js script URL, the Android manifest or the iOS Info.plist; it is placed "
            "in apps and web pages and bound to registered URLs or app IDs.",
            confidence="low", validate=_short_context_value),
        _named_rule(
            "mistral-api-key-context-v1", "Mistral AI API key", "mistral", "MISTRAL_API_KEY", ("mistral",),
            (_after_name("MISTRAL_API_KEY", alnum), _client_call("Mistral", alnum)),
            "https://docs.mistral.ai/getting-started/quickstarts/developer/first-api-request",
            "A key after the MISTRAL_API_KEY variable or in the Mistral client api_key/apiKey argument."),
        _named_rule(
            "groq-api-key-context-v1", "Groq API key", "groq", "GROQ_API_KEY", ("gsk_",),
            (_after_name("GROQ_API_KEY", r"gsk_[A-Za-z0-9]{20,128}"),
             _client_call("Groq", r"gsk_[A-Za-z0-9]{20,128}")),
            "https://console.groq.com/docs/quickstart",
            "A gsk_ key (prefix from an official configuration example) after the GROQ_API_KEY variable or in the "
            "Groq client argument."),
        _named_rule(
            "xai-api-key-context-v1", "xAI API key", "xai", "XAI_API_KEY", ("xai-",),
            (_after_name("XAI_API_KEY", r"xai-[A-Za-z0-9]{20,200}"),),
            "https://docs.x.ai/docs/tutorial",
            "An xai- key (prefix from the redacted example in the management API docs) after the XAI_API_KEY "
            "variable."),
        _named_rule(
            "deepseek-api-key-context-v1", "DeepSeek API key", "deepseek", "DEEPSEEK_API_KEY",
            ("deepseek_api_key",), (_after_name("DEEPSEEK_API_KEY", token),),
            "https://api-docs.deepseek.com/",
            "A key after the DEEPSEEK_API_KEY variable."),
        _named_rule(
            "elevenlabs-api-key-context-v1", "ElevenLabs API key", "elevenlabs", "ELEVENLABS_API_KEY",
            ("xi-api-key", "elevenlabs"),
            (_after_name("xi-api-key|ELEVENLABS_API_KEY", token), _client_call("ElevenLabs(?:Client)?", token)),
            "https://elevenlabs.io/docs/api-reference/authentication",
            "A key after the xi-api-key header, the ELEVENLABS_API_KEY variable or in the ElevenLabs client "
            "argument."),
        _named_rule(
            "assemblyai-api-key-context-v1", "AssemblyAI API key", "assemblyai", "ASSEMBLYAI_API_KEY",
            ("assemblyai", "aai.settings"),
            (_after_name(r"ASSEMBLYAI_API_KEY|aai\.settings\.api_key", alnum),),
            "https://github.com/AssemblyAI/assemblyai-python-sdk",
            "A key after the ASSEMBLYAI_API_KEY variable or the aai.settings.api_key setting."),
        _named_rule(
            "deepgram-api-key-context-v1", "Deepgram API key", "deepgram", "DEEPGRAM_API_KEY", ("deepgram",),
            (_after_name("DEEPGRAM_API_KEY", alnum), _client_call("DeepgramClient", alnum)),
            "https://github.com/deepgram/deepgram-python-sdk",
            "A key after the DEEPGRAM_API_KEY variable or in the DeepgramClient api_key argument."),
        _named_rule(
            "stability-api-key-context-v1", "Stability AI API key", "stability", "STABILITY_API_KEY", ("stability",),
            (_after_name("STABILITY_API_KEY|STABILITY_KEY", r"sk-[A-Za-z0-9]{20,128}"),),
            "https://docs.stability.ai/api-reference",
            "An sk- key (prefix from the official OpenAPI example) after the STABILITY_API_KEY or legacy "
            "STABILITY_KEY variable."),
        _named_rule(
            "baidu-ai-secret-key-context-v1", "Baidu AI Cloud secret key", "baidu", "BAIDU_AI_SECRET_KEY",
            ("aip.baidubce.com", "qianfan_"),
            (_query(r"aip\.baidubce\.com", "client_secret", r"[A-Za-z0-9]{16,64}"),
             _after_name("QIANFAN_SECRET_KEY|QIANFAN_SK", r"[A-Za-z0-9]{16,128}")),
            "https://ai.baidu.com/ai-doc/REFERENCE/Ck3dwjhhu",
            "A Secret Key in the client_secret query of the AI token endpoint or after the QIANFAN_SECRET_KEY or "
            "QIANFAN_SK variables of the official SDK."),
        _named_rule(
            "baidu-qianfan-api-key-context-v1", "Baidu Qianfan API key", "baidu", "BAIDU_QIANFAN_API_KEY",
            ("bce-v3/altak-",),
            ((rf'''{_NAME_LEFT}(?i:bearer)[ \t]{{1,16}}'''
              rf'''(?P<secret>bce-v3/ALTAK-[A-Za-z0-9]{{10,64}}/[A-Za-z0-9]{{20,128}}){_VALUE_END}'''),),
            "https://cloud.baidu.com/doc/qianfan-api/s/ym9chdsy5",
            "A bce-v3/ALTAK- key (prefix from the official docs) after Bearer."),
        _named_rule(
            "tencent-cloud-secret-key-context-v1", "Tencent Cloud SecretKey", "tencent_cloud",
            "TENCENT_CLOUD_SECRET_KEY", ("tencentcloud_secret_key", "akid"),
            (_after_name("TENCENTCLOUD_SECRET_KEY", r"[A-Za-z0-9]{32}"),
             (r'''Credential\([ \t]{0,16}["']AKID[A-Za-z0-9]{10,64}["'][ \t]{0,16},[ \t]{0,16}["']'''
              r'''(?P<secret>[A-Za-z0-9]{32})["']''')),
            "https://github.com/TencentCloud/tencentcloud-sdk-go",
            "A 32-character SecretKey after the TENCENTCLOUD_SECRET_KEY variable or next to an AKID SecretId in "
            "an SDK Credential call (the AKID prefix and 32 characters come from the official docs)."),
        _named_rule(
            "azure-maps-subscription-key-context-v1", "Azure Maps subscription key", "azure",
            "AZURE_MAPS_SUBSCRIPTION_KEY", ("atlas.microsoft.com", "maps_subscription_key", "subscriptionkey"),
            (_query(r"atlas\.microsoft\.com", "subscription-key", maps_key),
             _after_name("MAPS_SUBSCRIPTION_KEY", maps_key),
             (rf'''authType["']?[ \t]{{0,16}}:[ \t]{{0,16}}["']subscriptionKey["'][ \t]{{0,16}},\s{{0,64}}'''
              rf'''subscriptionKey["']?[ \t]{{0,16}}:[ \t]{{0,16}}["'](?P<secret>{maps_key})["']''')),
            "https://learn.microsoft.com/en-us/azure/azure-maps/azure-maps-authentication",
            "A shared key in the subscription-key query of an Azure Maps URL, after the MAPS_SUBSCRIPTION_KEY "
            "variable or next to authType subscriptionKey in the Web SDK. 32-hex values after the same label belong "
            "to the Azure AI services rule.", validate=_azure_maps_value),
        _named_rule(
            "here-api-key-context-v1", "HERE API key", "here", "HERE_API_KEY",
            ("hereapi.com", "here_api_key", "h.service.platform"),
            (_query(r"hereapi\.com", "apiKey", token), _after_name("HERE_API_KEY", token),
             (rf'''H\.service\.Platform\([ \t]{{0,16}}\{{\s{{0,64}}(?i:apikey)["']?[ \t]{{0,16}}:[ \t]{{0,16}}'''
              rf'''["'](?P<secret>{token})["']''')),
            "https://docs.here.com/identity-and-access-management/docs/plat-using-apikeys",
            "A key in the apiKey query of a HERE API URL, after the HERE_API_KEY variable or in the Maps API for "
            "JavaScript platform setting."),
        _named_rule(
            "tomtom-api-key-context-v1", "TomTom API key", "tomtom", "TOMTOM_API_KEY", ("tomtom",),
            (_query(r"api\.tomtom\.com", "key", alnum), _after_name("TomTom-Api-Key|TOMTOM_API_KEY", alnum),
             (rf'''TomTomConfig\.instance\.put\([ \t]{{0,16}}\{{\s{{0,64}}apiKey["']?[ \t]{{0,16}}:[ \t]{{0,16}}'''
              rf'''["'](?P<secret>{alnum})["']''')),
            "https://docs.tomtom.com/maps-sdk-js/guides/security/where-your-api-key-runs",
            "A key in the key query of a TomTom API URL, after the TomTom-Api-Key header or TOMTOM_API_KEY "
            "variable, or in the Maps SDK for JavaScript config."),
        _named_rule(
            "kakao-api-key-context-v1", "Kakao REST API or admin key", "kakao", "KAKAO_API_KEY", ("kakaoak",),
            (rf"{_NAME_LEFT}(?i:kakaoak)[ \t]{{1,16}}(?P<secret>{kakao_key}){_VALUE_END}",),
            "https://developers.kakao.com/docs/ko/kakaologin/rest-api",
            "A key after the documented KakaoAK authorization scheme; REST API keys and admin keys use the same "
            "header and are not told apart."),
        _named_rule(
            "kakao-app-key-context-v1", "Kakao JavaScript or native app key", "kakao", "KAKAO_APP_KEY", ("kakao",),
            (rf'''Kakao\.init\([ \t]{{0,16}}["'](?P<secret>{kakao_key})["']''',
             rf'''KakaoSdk\.init\([ \t]{{0,16}}[A-Za-z_.]{{1,64}}[ \t]{{0,16}},[ \t]{{0,16}}["'](?P<secret>{kakao_key})["']''',
             rf'''KakaoSDK\.initSDK\([ \t]{{0,16}}appKey[ \t]{{0,16}}:[ \t]{{0,16}}["'](?P<secret>{kakao_key})["']''',
             rf'''{_NAME_LEFT}(?:nativeAppKey|javaScriptAppKey)[ \t]{{0,16}}:[ \t]{{0,16}}["'](?P<secret>{kakao_key})["']''',
             r'''(?:^|[^A-Za-z0-9_])kakao(?P<secret>[0-9a-fA-F]{32})(?:$|[:"'<\s/])'''),
            "https://developers.kakao.com/docs/ko/android/getting-started",
            "A JavaScript or native app key in an SDK init call or the kakao{key} URL scheme; it is placed in apps "
            "and web pages and bound to registered domains or app IDs.",
            confidence="low"),
    ]


def _app_service_credentials():
    """
    앱·게임에 하드코딩되기 쉬운 서비스 키

    1. 그 서비스 문서가 형식(앞머리·뒷머리·길이)을 밝힌 것: Replicate API 토큰, OneSignal 앱 API 키, DeepL 인증 키(머리글 문맥)
    2. 형식을 밝히지 않은 것: 문서가 밝힌 이름 바로 뒤 값만(_app_service_context_credentials)

    Returns:
        list[Definition]: 1의 규칙 3개 뒤에 2의 문맥 규칙
    """
    return [
        prefix_detector(
            "replicate-api-token-v1", "Replicate API token", "replicate", "REPLICATE_API_TOKEN", ("r8_",),
            r"r8_[A-Za-z0-9]{37}",
            "https://replicate.com/docs/topics/security/api-tokens",
            description="A 40-character Replicate API token that starts with r8_ (documented). "
                        "The alphanumeric body is local policy; no API request.",
        ),
        prefix_detector(
            "onesignal-api-key-v1", "OneSignal app API key", "onesignal", "ONESIGNAL_API_KEY", ("os_v2_app_",),
            r"os_v2_app_[A-Za-z0-9]{20,200}",
            "https://documentation.onesignal.com/docs/keys-and-ids",
            description="A OneSignal app API key; the os_v2_app_ prefix is documented, the bounded alphanumeric "
                        "body is local policy. Legacy REST API keys have no documented shape and are not matched.",
            confidence="medium",
        ),
        regex_detector(
            "deepl-api-key-context-v1", "DeepL API key", "deepl", "DEEPL_API_KEY", ("deepl-auth-key",),
            r'''(?:^|[^A-Za-z0-9_-])(?i:deepl-auth-key)[ \t]+(?P<secret>[A-Za-z0-9-]{20,80}(?::fx)?)'''
            r'''(?:$|["'`\s,;})\]])''',
            "https://developers.deepl.com/docs/getting-started/auth",
            description="A key right after the documented DeepL-Auth-Key authorization scheme; free keys end in :fx "
                        "(documented). The key body bounds are local policy; no API request.",
            match_strategy="documented authorization scheme and bounded value",
            confidence="medium", validate=_protocol_value,
        ),
        *_app_service_context_credentials(),
    ]

def builtin_definitions() -> list[Definition]:
    """
    내장 탐지기 목록 (엔진이 시도하는 순서)

    Returns:
        list[Definition]: AWS 키·GitHub·개인키·AWS 서비스·문맥 탐지기, 형식 없는 후보, GitLab·GCP
    """

    d: list[Definition] = []
    from cremore.engine.detection.provider_detector_engine import aws_sts_session

    # ------------------------------------------------------------------ AWS 키
    # 붙어 있는 리터럴 필드·값만 쌍으로 묶고 사이에 낀 임의의 텍스트는 넘지 않는다. 이 문법·범위 밖의 부분은 아래에서
    # 따로 관측한다
    aws_id = rf"(?P<id>{AWS_ACCESS_KEY_ID_PATTERN})"
    aws_secret = r"(?P<secret>[A-Za-z0-9/+=]{40})"
    aws_join = r'''["']?(?:[ \t]+|[ \t]*,[ \t]*(?:\r?\n[ \t]*)?|[ \t]*\r?\n[ \t]*)["']?'''
    secret_label = r"(?:aws[_-]?)?secret[_-]?access[_-]?key"
    id_label = r"(?:aws[_-]?)?access[_-]?key[_-]?id"
    secret_assignment = rf'''(?i:{secret_label})["']?[ \t]*[:=][ \t]*["']?'''
    id_assignment = rf'''(?i:{id_label})["']?[ \t]*[:=][ \t]*["']?'''
    # 이어진 둘째 줄의 셸 대입 앞말: export·set·setx·env, PowerShell $env:, set -x 로그의 "+ " (CI 스크립트·빌드 로그의 흔한 꼴 —
    # 없으면 같은 키가 키 ID·비밀 키 둘로 나뉘어 쌍으로 확인할 수 없었다)
    shell_prefix = r"(?:\+[ \t]+)?(?:(?i:export|set|setx|env)[ \t]+|\$(?i:env):)?"
    d.append(
        Definition(
            catalog=CatalogEntry(
                id="aws-access-key-pair-v1",
                name="AWS access key pair",
                provider="aws",
                credential_type="AWS_ACCESS_KEY",
                description="Adjacent AWS key fields or literals; unpaired parts are reported separately.",
                keywords=("akia", "asia", "aws_secret_access_key", "aws_access_key_id"),
                match_strategy="adjacent multipart assignment with exact token boundaries",
                source_url="https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html#identifiers-unique-ids",
            ),
            detector_name="CreMoreNativeAWSAccessKey",
            span=1024,
            # 40자 비밀은 base64 모양이라 우연히 맞기 쉽다. 실제 무작위성을 요구해 엔트로피 낮은 채움 값은 거절한다
            validate=min_entropy(3.0),
            patterns=(
                PatternDef(
                    role=PatternRole.SECRET,
                    expr=rf"{aws_id}(?:{aws_join})(?:{shell_prefix}{secret_assignment})?{aws_secret}",
                    secret_group="secret",
                    identifier_group="id",
                    fingerprint_groups=("id", "secret"),
                ),
                PatternDef(
                    role=PatternRole.SECRET,
                    expr=rf"{aws_secret}(?:{aws_join})(?:{shell_prefix}{id_assignment})?{aws_id}",
                    secret_group="secret",
                    identifier_group="id",
                    fingerprint_groups=("id", "secret"),
                ),
            ),
        )
    )
    d.extend([
        Definition(
            catalog=CatalogEntry(
                id="aws-access-key-id-v1", name="AWS access key identifier only", provider="aws",
                credential_type="AWS_ACCESS_KEY_ID", keywords=("akia", "asia"),
                description="An identifier observation, not proof of secret exposure or usability.",
                match_strategy="exact identifier boundaries; paired occurrences excluded",
                source_url="https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html",
            ),
            detector_name="CreMoreNativeAWSAccessKeyID",
            patterns=(PatternDef(expr=aws_id, secret_group="id", identifier_group="id",
                                 fingerprint_groups=("id",)),),
        ),
        Definition(
            catalog=CatalogEntry(
                id="aws-secret-access-key-v1", name="AWS secret access key only", provider="aws",
                credential_type="AWS_SECRET_ACCESS_KEY", keywords=("secret",), confidence="medium",
                description="A labelled secret component without an established access-key pair.",
                match_strategy="AWS secret field with exact value boundaries; paired occurrences excluded",
                source_url="https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html",
            ),
            detector_name="CreMoreNativeAWSSecretAccessKey",
            patterns=(PatternDef(expr=rf"(?:^|[^A-Za-z0-9_]){secret_assignment}{aws_secret}",
                                 secret_group="secret", fingerprint_groups=("secret",)),),
        ),
        Definition(
            catalog=CatalogEntry(
                id="aws-session-token-v1", name="AWS session token component", provider="aws",
                credential_type="AWS_SESSION_TOKEN", keywords=("session",), confidence="medium",
                description="A labelled STS token component; a token alone does not establish a usable session.",
                match_strategy="bounded labelled token; complete same-input session components linked separately",
                source_url="https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_use-resources.html",
            ),
            detector_name="CreMoreNativeAWSSessionToken",
            validate=_session_token_value,
            patterns=(PatternDef(expr=rf'''(?:^|[^A-Za-z0-9_])(?i:(?:aws[_-]?)?session[_-]?token)["']?[ \t]*[:=][ \t]*["']?(?P<secret>{aws_sts_session.TOKEN_PATTERN})''',
                                 secret_group="secret", fingerprint_groups=("secret",)),),
        ),
    ])
    d += [
        # -------------------------------------------------------------- GitHub
        prefix_detector(
            "github-token-v1", "GitHub token", "github", "GITHUB_TOKEN",
            ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"),
            r"(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59})",
            "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/about-authentication-to-github#githubs-token-formats",
        ),
        prefix_detector(
            "github-installation-token-stateless-v1", "GitHub App installation token (stateless)", "github",
            "GITHUB_TOKEN", ("ghs_",),
            r"ghs_[1-9][0-9]{0,19}_eyJ[A-Za-z0-9_-]{10,1000}\.eyJ[A-Za-z0-9_-]{10,1000}\.[A-Za-z0-9_-]{10,1000}",
            "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/about-authentication-to-github#githubs-token-formats",
            description="A GitHub App installation token in the stateless ghs_APPID_JWT format GitHub mints since "
                        "2026-04-27 on GitHub.com and GHE.com, Actions GITHUB_TOKEN included (about 520 characters, "
                        "two dots). The APPID is only what the token text says; the GitHub-signed JWT is not validated.",
        ),
        prefix_detector(
            "github-refresh-token-long-v1", "GitHub refresh token (long form)", "github", "GITHUB_TOKEN",
            ("ghr_",), r"ghr_[A-Za-z0-9]{37,255}",
            "https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps#expiring-access-tokens",
            description="A ghr_ refresh token longer than 36 characters, as in GitHub's expiring OAuth token example "
                        "(76 characters after the prefix). GitHub documents the ghr_ prefix only; the length and "
                        "alphabet bounds are inferred from that example and are a scanning limit.",
            confidence="medium",
        ),
        regex_detector(
            github_passive.WEBHOOK, "GitHub webhook secret", "github", "GITHUB_WEBHOOK_SECRET",
            ("github",), github_passive.WEBHOOK_PATTERN,
            "https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries",
            description="Operator-chosen webhook secret in explicit GitHub configuration, not an API bearer token.",
            confidence="medium", validate=github_passive.webhook_valid,
        ),
        regex_detector(
            github_passive.REGISTRATION, "GitHub runner registration token", "github",
            "GITHUB_RUNNER_REGISTRATION_TOKEN", ("config.sh", "config.cmd"), github_passive.RUNNER_PATTERN,
            "https://docs.github.com/en/rest/actions/self-hosted-runners",
            description="Passive GitHub runner config command; registration context is not proof of issuance or expiry.",
            confidence="medium", validate=github_passive.registration,
        ),
        regex_detector(
            github_passive.REMOVAL, "GitHub runner removal token", "github",
            "GITHUB_RUNNER_REMOVAL_TOKEN", ("config.sh", "config.cmd"), github_passive.RUNNER_PATTERN,
            "https://docs.github.com/en/rest/actions/self-hosted-runners",
            description="Passive GitHub runner config remove command; never creates or consumes a removal token.",
            confidence="medium", validate=github_passive.removal,
        ),
        regex_detector(
            github_passive.MANAGEMENT, "GitHub GHES management password", "github",
            "GITHUB_GHES_MANAGEMENT_PASSWORD", ("curl",), github_passive.MANAGEMENT_PATTERN,
            "https://docs.github.com/en/enterprise-server@3.22/rest/enterprise-admin/manage-ghes",
            description="Basic password in an explicit TLS 8443 /manage command; vault equality only, no verification.",
            confidence="medium", validate=github_passive.management_valid,
        ),
        # PEM 개인키는 어느 서비스 것인지 키만으로 알 수 없어 일반(generic)으로 보고한다(가져온 gitleaks private-key와 같다).
        # GitHub App 키인지는 찾은 곳이 GitHub일 때 그 App으로 확인해 따로 잇는다(issuer_lookup_service._github_app)
        regex_detector(
            "private-key-v1", "Private key", "generic", "PRIVATE_KEY",
            ("-----begin", "private key"),
            r"(?P<secret>-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----[\s\S]{50,}?-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----)",
            "https://www.rfc-editor.org/rfc/rfc7468",
            description="A PEM-encoded private key block (RSA/EC/DSA/OpenSSH/PGP/encrypted) whose body is "
                        "mostly base64 text. Code that only mentions the BEGIN and END lines is not a key.",
            span=8192, validate=pem_body_is_key_material,
        ),
        # PuTTY 개인 키 파일(.ppk 2·3판). 머리줄부터 Private-Lines 블록 끝까지 — 암호화한 파일도 PEM처럼 알린다
        regex_detector(
            "putty-private-key-v1", "PuTTY private key", "generic", "PUTTY_PRIVATE_KEY",
            ("putty-user-key-file-",),
            r"(?P<secret>PuTTY-User-Key-File-[23]: [^\r\n]{1,64}\r?\n(?:[^\r\n]*\r?\n){0,40}?"
            r"Private-Lines: [0-9]{1,3}\r?\n(?:[A-Za-z0-9+/=]+\r?\n){1,100})",
            "https://the.earth.li/~sgtatham/putty/0.83/htmldoc/AppendixC.html",
            description="A PuTTY .ppk private key file (format 2 or 3) from the header line through its "
                        "Private-Lines base64 block, encrypted or not.",
            span=8192,
        ),
        # Rails 암호화 자격증명 키: config/master.key·config/credentials/<환경>.key 파일 하나가 32자 hex 한 줄이다.
        # 모양만으로는 평범한 hex라 그 경로의 파일 전체가 그 값일 때만 알린다
        replace(regex_detector(
            "rails-master-key-v1", "Rails master key", "generic", "RAILS_MASTER_KEY",
            (),
            r"\A(?P<secret>[0-9a-f]{32})[ \t]*(?:\r?\n)?\z",
            "https://guides.rubyonrails.org/security.html#custom-credentials",
            description="The 32-hex key that decrypts Rails encrypted credentials, as the whole content of "
                        "config/master.key or config/credentials/<environment>.key.",
        ), match_policy={"path": r"(?:\A|/)config/(?:master|credentials/[A-Za-z0-9_-]{1,64})\.key\z"}),
    ]
    d.extend([
        # ------------------------------------------------------- AWS 서비스
        regex_detector(
            "aws-bedrock-api-key-v1", "AWS Bedrock long-term API key", "aws", "AWS_BEDROCK_API_KEY",
            ("absk",),
            r"(?:^|[^A-Za-z0-9_+/-])(?P<secret>ABSKQmVkcm9ja0FQSUtleS[A-Za-z0-9+/]{1,1000}={0,2})"
            r"(?:$|[^A-Za-z0-9_+/=-])",
            "https://aws.amazon.com/blogs/security/securing-amazon-bedrock-api-keys-best-practices-for-implementation-and-management/",
            description="The AWS-documented long-term Bedrock key prefix, with a bounded base64 body. "
                        "This passive observation does not establish validity or permissions.",
        ),
        regex_detector(
            "aws-bedrock-short-term-api-key-v1", "AWS Bedrock short-term API key", "aws",
            "AWS_BEDROCK_SHORT_TERM_API_KEY", ("bedrock-api-key-",),
            r"(?:^|[^A-Za-z0-9_+/-])(?P<secret>bedrock-api-key-[A-Za-z0-9+/]{80}[A-Za-z0-9+/]*={0,2})"
            r"(?:$|[^A-Za-z0-9_+/=-])",
            "https://github.com/aws/aws-bedrock-token-generator-python/blob/main/aws_bedrock_token_generator/token_generator.py",
            description="A bounded base64-encoded SigV4 bearer token. Offline signer context is not signature verification.",
            validate=lambda secret: len(secret) <= 16384,
        ),
        _context_credential(
            "aws-keyspaces-password-v1", "AWS Keyspaces service password candidate", "aws",
            "AWS_KEYSPACES_PASSWORD", ("cassandra.amazonaws.com",),
            _service_credential_json("cassandra"),
            "https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateServiceSpecificCredential.html",
            "Explicit Amazon Keyspaces service credential response context; a username is not password-generation identity.",
        ),
        _context_credential(
            "aws-ivs-stream-key-v1", "AWS IVS stream key", "aws", "AWS_IVS_STREAM_KEY",
            ("stream", "live-video.net"), (
                (r'''(?:^|[^A-Za-z0-9_-])(?i:(?:aws[_-]?)?ivs[_-]?stream[_-]?key)["']?[ \t]{0,32}[:=][ \t]{0,32}["']?'''
                 r'''(?P<secret>[A-Za-z0-9_~.+/=-]{20,256})(?:$|["'\s,;}\]])'''),
                (r'''(?:^|[^A-Za-z0-9_-])(?i:stream[_-]?key)["']?[ \t]{0,32}[:=][ \t]{0,32}["']?'''
                 r'''(?P<secret>sk_[a-z]{2,8}-[a-z0-9-]{1,24}-[0-9]_[A-Za-z0-9_-]{16,192})(?:$|["'\s,;}\]])'''),
                (r'''(?:^|[^A-Za-z0-9_/:.-])rtmps://[a-z0-9]{1,64}\.global-contribute\.live-video\.net(?::443)?/app/'''
                 r'''(?P<secret>[A-Za-z0-9_~.+/=-]{20,256})(?:$|[?"'\s,;}\]])'''),
            ), "https://docs.aws.amazon.com/ivs/latest/LowLatencyUserGuide/streaming-config.html",
            "An IVS-labelled stream key, an example-shaped key in a stream-key assignment, or a native RTMPS ingest URL. "
            "AWS documents the URL and sk_ by example; bounded value grammar is inferred, not proof of validity. "
            "Only the stream key is fingerprinted; no stream is uploaded.",
        ),
        *[
            _context_credential(
                det_id, name, "aws", credential_type, (keyword,), tuple(
                    (first + r"[^\r\n;]{0,256}?" + second).replace(
                        r"[^\r\n;]{0,256}?(?:^|[^A-Za-z0-9_-])",
                        r"(?:[^\r\n;]{0,255}[^A-Za-z0-9_\r\n;-])?")
                    for first, second in (
                        (endpoint, header), (header, endpoint),
                    )
                ), source_url, description,
            )
            for det_id, name, credential_type, keyword, endpoint, header, source_url, description in [
                (
                    "aws-api-gateway-api-key-v1", "AWS API Gateway API key", "AWS_API_GATEWAY_API_KEY",
                    "execute-api.",
                    r'''https://[a-z0-9]{1,64}\.execute-api\.[a-z0-9-]{1,32}\.amazonaws\.com(?:\.cn)?(?:$|[/ \t"'])''',
                    (r'''(?:^|[^A-Za-z0-9_-])(?i:x-api-key)["']?[ \t]{0,32}:[ \t]{0,32}["']?'''
                     r'''(?P<secret>[A-Za-z0-9]{20,128})(?:$|["'\s,;}\]])'''),
                    "https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-api-key-source.html",
                    ("AWS documents X-API-Key and alphanumeric 20–128-character keys (api-gateway-api-usage-plans.html). "
                     "Same-line endpoint binding is inferred context; detection is not validity."),
                ),
                (
                    "aws-appsync-api-key-v1", "AWS AppSync API key", "AWS_APPSYNC_API_KEY", "appsync-api.",
                    r'''https://[a-z0-9]{1,64}\.appsync-api\.[a-z0-9-]{1,32}\.amazonaws\.com(?:\.cn)?/graphql(?:$|[ \t"'])''',
                    (r'''(?:^|[^A-Za-z0-9_-])(?i:x-api-key)["']?[ \t]{0,32}:[ \t]{0,32}["']?'''
                     r'''(?P<secret>[A-Za-z0-9_~.+/=-]{20,256})(?:$|["'\s,;}\]])'''),
                    "https://docs.aws.amazon.com/appsync/latest/devguide/security-authz.html",
                    ("AWS documents x-api-key, not the key format; da2- is only an example. "
                     "The body grammar and same-line binding are inferred; detection is not validity."),
                ),
            ]
        ],
        regex_detector(
            "aws-cognito-client-secret-v1", "AWS Cognito client secret", "aws", "AWS_COGNITO_CLIENT_SECRET",
            ("cognito",),
            r'''(?:^|[^A-Za-z0-9_-])(?i:cognito[_-]?(?:user[_-]?pool[_-]?)?(?:app[_-]?)?client[_-]?secret)'''
            r'''["']?[ \t]{0,32}[:=][ \t]{0,32}["']?(?P<secret>[A-Za-z0-9_+]{24,64})(?:$|["'\s,;}\]])''',
            "https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_UserPoolClientType.html",
            description="AWS documents 24–64 characters with pattern [\\w+]+; the explicit config label is inferred context. "
                        "Detection is not validity.",
            confidence="medium", validate=_generic_value_is_literal,
        ),
        regex_detector(
            "aws-location-api-key-v1", "AWS Location API key candidate", "aws", "AWS_LOCATION_API_KEY",
            ("v1.public.",),
            r"(?:^|[^A-Za-z0-9_.-])(?P<secret>v1\.public\."
            + _aws_bounded_run(r"[A-Za-z0-9_-]", 20, 2048)
            + r"(?:\.[A-Za-z0-9_-]{1,512})?)(?:$|[^A-Za-z0-9_.-])",
            "https://docs.aws.amazon.com/location/latest/developerguide/using-apikeys.html",
            description="AWS documents v1.public. by example, not the body grammar; the base64url bounds are inferred. "
                        "Other PASETO v1.public tokens share this shape; detection is not validity or unique issuer proof.",
            confidence="medium", validate=lambda secret: (
                20 <= len(secret[10:].partition(b".")[0]) <= 2048 and len(secret[10:].partition(b".")[2]) <= 512),
        ),
        *[
            _context_credential(
                det_id, name, "aws", credential_type, (keyword,),
                tuple(expr.replace("[ \\t]*", "[ \\t]{0,32}").replace("[ \\t]+", "[ \\t]{1,32}")
                      .replace(r"[^\r\n;]{0,256}?(?:^|[^A-Za-z0-9_-])",
                               r"(?:[^\r\n;]{0,255}[^A-Za-z0-9_\r\n;-])?")
                      for expr in _endpoint_bearer_patterns(endpoint)),
                source_url, description,
            )
            for det_id, name, credential_type, keyword, endpoint, source_url, description in [
                (
                    "aws-cloudwatch-metrics-api-key-v1", "AWS CloudWatch metrics API key", "AWS_CLOUDWATCH_API_KEY",
                    "monitoring.",
                    r'''https://monitoring\.[a-z0-9-]{1,32}\.amazonaws\.com(?:\.cn)?/v1/metrics(?:$|[ \t"'])''',
                    "https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch-OTLP-MetricsBearerTokenAuth.html",
                    ("AWS documents endpoint bearer authentication, not key string format. "
                     "The bounded body grammar is inferred; detection is not validity."),
                ),
                (
                    "aws-cloudwatch-logs-api-key-v1", "AWS CloudWatch logs API key", "AWS_CLOUDWATCH_LOGS_API_KEY",
                    "logs.",
                    r'''https://logs\.[a-z0-9-]{1,32}\.amazonaws\.com(?:\.cn)?/(?:services/collector/event|v1/logs|ingest/bulk|ingest/json)(?:$|[ \t"'])''',
                    "https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_HTTP_Endpoints.html",
                    ("AWS documents Authorization: Bearer; ACWL occurs only in examples and is not required. "
                     "Key string format is undocumented, body bounds inferred; detection is not validity."),
                ),
            ]
        ],
        replace(_context_credential(
            "aws-claude-platform-api-key-v1", "AWS Claude Platform API key", "aws", "AWS_CLAUDE_PLATFORM_API_KEY",
            ("anthropic",),
            tuple(expr.replace("[ \\t]*", "[ \\t]{0,32}").replace("[ \\t]+", "[ \\t]{1,32}")
                  .replace(r"[^\r\n;]{0,256}?(?:^|[^A-Za-z0-9_-])",
                           r"(?:[^\r\n;]{0,255}[^A-Za-z0-9_\r\n;-])?") for expr in (
                _context_assignment(r"anthropic[_-]aws[_-]api[_-]key"),
                *_endpoint_bearer_patterns(
                    r'''https://aws-external-anthropic\.[a-z0-9-]{1,32}\.api\.aws(?:$|[/ \t"'])'''),
            )),
            "https://docs.aws.amazon.com/claude-platform/latest/userguide/authentication.html",
            "AWS documents ANTHROPIC_AWS_API_KEY and regional endpoint bearer authentication, not a stable long-term key shape. "
            "Body grammar is inferred; short-term prefixed keys are excluded. Detection is not validity.",
        ), validate=lambda secret: _generic_value_is_literal(secret)
                   and not secret.startswith(b"aws-external-anthropic-api-key-")),
        regex_detector(
            "aws-claude-platform-short-term-api-key-v1", "AWS Claude Platform short-term API key", "aws",
            "AWS_CLAUDE_PLATFORM_SHORT_TERM_API_KEY", ("aws-external-anthropic-api-key-",),
            r"(?:^|[^A-Za-z0-9_+/-])(?P<secret>aws-external-anthropic-api-key-"
            + _aws_bounded_run(r"[A-Za-z0-9+/]", 80, 16355) + r"={0,2})(?:$|[^A-Za-z0-9_+/=-])",
            "https://github.com/aws/token-generator-for-aws-external-anthropic-python/blob/main/token_generator_for_aws_external_anthropic/token_generator.py",
            description="The AWS-owned generator documents this prefix and base64 SigV4 envelope with a maximum 12-hour lifetime. "
                        "Structural detection and the claimed signer are not validity or signature verification.",
            validate=_aws_service_token_validator("claude_signer"),
        ),
        Definition(
            catalog=CatalogEntry(
                id="aws-ses-smtp-password-v1", name="AWS SES SMTP credentials", provider="aws",
                credential_type="AWS_SES_SMTP_CREDENTIAL", keywords=("smtp",), confidence="medium",
                source_url="https://docs.aws.amazon.com/ses/latest/dg/smtp-credentials.html",
                description="AWS documents an access-key-ID SMTP username and base64 of version 0x04 plus a 32-byte signature. "
                            "That is 44 unpadded characters; assignment/JSON binding is inferred context, not validity.",
                match_strategy="bounded adjacent SMTP assignments or flat JSON object",
            ),
            detector_name="CreMoreNativeAWSSESSMTPCredentials",
            validate=_aws_service_token_validator("is_ses_smtp_password"),
            patterns=tuple(
                PatternDef(expr=expr, secret_group="secret", identifier_group="identifier",
                           fingerprint_groups=("secret",))
                for user, password in [(
                    r"(?i:(?:aws[_-]?)?(?:ses[_-]?)?smtp[_-]?(?:user(?:name)?|login))",
                    r"(?i:(?:aws[_-]?)?(?:ses[_-]?)?smtp[_-]?pass(?:word)?)",
                )]
                for identifier, secret in [(r"(?P<identifier>AKIA[A-Z0-9]{16})", r"(?P<secret>[A-Za-z0-9+/]{44})")]
                for user_field, pass_field, prefix, gap, suffix in [
                    (
                        r'''[ \t]{0,32}(?:export[ \t]{1,32})?''' + user
                        + r'''["']?[ \t]{0,32}[:=][ \t]{0,32}["']?''' + identifier + r'''["']?[ \t]{0,32}''',
                        r'''[ \t]{0,32}(?:export[ \t]{1,32})?''' + password
                        + r'''["']?[ \t]{0,32}[:=][ \t]{0,32}["']?''' + secret + r'''["']?[ \t]{0,32}''',
                        r"(?:^|\r?\n)", r"\r?\n", r"(?:\r?\n|$)",
                    ),
                    (
                        '"' + user + r'"\s{0,32}:\s{0,32}"' + identifier + '"',
                        '"' + password + r'"\s{0,32}:\s{0,32}"' + secret + '"',
                        r"\{[^{}]{0,256}", r"[^{}]{0,256}", r"[^{}]{0,256}\}",
                    ),
                ]
                for first, second in ((user_field, pass_field), (pass_field, user_field))
                for expr in (prefix + first + gap + second + suffix,)
            ),
        ),
        regex_detector(
            "aws-rds-iam-auth-token-v1", "AWS RDS IAM authentication token", "aws", "AWS_RDS_AUTH_TOKEN",
            ("action=connect",),
            r'''(?:^|[^A-Za-z0-9_./:@-])(?P<secret>[A-Za-z0-9.-]{1,253}:[0-9]{1,5}/\?Action=connect&DBUser='''
            + _aws_bounded_run(r'''[^\s"'<>]''', 1, 8192) + r''')(?:$|[\s"'<>])''',
            "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/UsingWithRDS.IAMDBAuth.html",
            description="AWS documents SigV4 database auth tokens and a 15-minute lifetime; CLI examples show host:port/?Action=connect. "
                        "Bounded offline structure detection does not establish validity or verify the claimed signer.",
            confidence="medium", validate=_aws_service_token_validator("rds_signer"),
        ),
        regex_detector(
            "aws-s3-presigned-url-v1", "AWS S3 presigned URL", "aws", "AWS_S3_PRESIGNED_URL",
            ("x-amz-credential",),
            r'''(?:^|[^A-Za-z0-9_/:.-])(?P<secret>https://[a-z0-9.-]{1,253}\.amazonaws\.com(?:\.cn)?/'''
            + _aws_bounded_run(r'''[^\s"'<>]''', 1, 8192) + r''')(?:$|[\s"'<>])''',
            "https://docs.aws.amazon.com/AmazonS3/latest/API/sigv4-query-string-auth.html",
            description="AWS documents SigV4 query authentication, a 604800-second maximum lifetime and bearer-token semantics. "
                        "The s3 host label is required; offline detection is not validity or signature verification.",
            confidence="medium", validate=_aws_service_token_validator("s3_signer"),
        ),
        regex_detector(
            "aws-eks-auth-token-v1", "AWS EKS authentication token", "aws", "AWS_EKS_AUTH_TOKEN",
            ("k8s-aws-v1.",),
            r"(?:^|[^A-Za-z0-9_.-])(?P<secret>k8s-aws-v1\."
            + _aws_bounded_run(r"[A-Za-z0-9_-]", 100, 8192) + r")(?:$|[^A-Za-z0-9_.=-])",
            "https://docs.aws.amazon.com/cli/latest/reference/eks/get-token.html",
            description="AWS CLI examples document k8s-aws-v1.; AWS CLI get_token.py emits unpadded base64url of a 60-second STS "
                        "GetCallerIdentity request signing x-k8s-aws-id. Offline detection is not validity or signature verification.",
            confidence="medium", validate=_aws_service_token_validator("eks_signer"),
        ),
        regex_detector(
            "aws-ecr-docker-auth-v1", "AWS ECR Docker authorization token", "aws", "AWS_ECR_AUTHORIZATION_TOKEN",
            (".dkr.ecr",),
            r'"(?:https://)?[0-9]{12}\.dkr\.ecr(?:-fips)?\.[a-z0-9-]{1,32}\.amazonaws\.com(?:\.cn)?"'
            r'\s{0,32}:\s{0,32}\{[^{}]{0,256}"auth"\s{0,32}:\s{0,32}"(?P<secret>'
            + _aws_bounded_run(r"[A-Za-z0-9+/]", 16, 16384) + r'={0,2})"',
            "https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_AuthorizationData.html",
            description="AWS documents base64 user:password and AWS as the ECR username. "
                        "Docker registry context is inferred binding; the password grammar is undocumented and detection is not validity.",
            confidence="medium", validate=_aws_service_token_validator("is_ecr_authorization_token"),
        ),
        replace(_context_credential(
            "aws-ecr-public-auth-v1", "AWS ECR Public authorization token", "aws",
            "AWS_ECR_PUBLIC_AUTHORIZATION_TOKEN", ("public.ecr.aws",),
            _aws_public_ecr_patterns(),
            "https://docs.aws.amazon.com/AmazonECR/latest/public/public-registry-auth.html",
            "An existing Bearer token bound to the explicit Public ECR endpoint on the same line. "
            "Offline base64 AWS:password validation does not prove an issuer or authentication.",
        ), validate=_aws_service_token_validator("is_ecr_authorization_token")),
        *_aws_service_context_definitions(),
    ])
    # 가상 키: 형식 + CRC만, 검증기·발급자 조회 없음(detection_engine이 SURROGATE_ID를 건너뛴다)
    d.append(Definition(
        catalog=CatalogEntry(
            id=SURROGATE_ID, name="CreMore virtual key", provider="cremore",
            credential_type="CREMORE_SURROGATE_KEY", keywords=("crm_",),
            match_strategy="documented prefix, copy id and CRC32 suffix",
            confidence="high", default_enabled=True,
        ),
        patterns=(PatternDef(
            role=PatternRole.SECRET,
            expr=r"(?:^|[^A-Za-z0-9_-])(?P<secret>crm_(?P<copy_id>[0-9A-Za-z]{8})[0-9A-Za-z]{18,152})"
                 r"(?:$|[^A-Za-z0-9_-])",
            secret_group="secret", identifier_group="copy_id", fingerprint_groups=("secret",),
        ),),
        validate=proxy_token_engine.crc_valid,
        detector_name="CreMoreNativeSurrogateKey",
    ))
    d.extend(_reviewed_context_credentials())
    d.extend(_protocol_credentials())
    d.extend(_app_service_credentials())
    # Generic credential candidates participate in standard scanning.
    # Import locally because the candidate module uses helpers from this module.
    from cremore.engine.detection.idpw_candidate_engine import idpw_candidate_definitions
    from cremore.engine.detection.provider_detector_engine import RULE_DEFINITIONS

    d.extend(idpw_candidate_definitions())
    for provider_definitions in RULE_DEFINITIONS:
        d.extend(provider_definitions())
    from cremore.engine.detection.slack_message_rule_engine import shared_provider_definitions

    d.extend(shared_provider_definitions())
    from cremore.engine.detection.gitleaks_rule_engine import definitions as imported_definitions

    d.extend(imported_definitions())
    from cremore.engine.detection.korean_platform_rule_engine import definitions, extend_existing

    return extend_existing(d) + definitions()


def reviewed_semantics() -> dict:
    """검토한 자격증명 수명 주기 의미를 읽는다.

    Returns:
        dict: credential_semantics.json의 revision·types·rules.
    """
    import json
    from pathlib import Path

    return json.loads(Path(__file__).with_name("credential_semantics.json").read_text(encoding="utf-8"))
