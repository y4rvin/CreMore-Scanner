"""국내 플랫폼의 명시적 설정·인증 문맥을 공통 카탈로그에 등록한다.

접두사·변수·공식 API 문맥은 분류 근거이고, 값의 8~512자·엔트로피 한도는
로컬 검사 정책이다. 키의 유효성·권한·고정 길이를 추정하거나 외부로 요청하지 않는다.
"""

from __future__ import annotations

from dataclasses import replace
from itertools import permutations

from cremore.engine.detection.detection_model import PatternDef

IDENTIFIER_RULES = frozenset({
    'toss-payments-client-key-v1', 'ncp-iam-access-key-context-v1',
    'naver-developers-client-id-context-v1', 'portone-v1-api-key-context-v1',
    'solapi-api-key-context-v1', 'channel-talk-access-key-context-v1',
})
IDENTIFIER_TYPES = frozenset({
    'TOSS_PAYMENTS_CLIENT_KEY', 'NCP_IAM_ACCESS_KEY_ID', 'NAVER_CLIENT_ID',
    'PORTONE_V1_API_KEY', 'SOLAPI_API_KEY', 'CHANNEL_TALK_ACCESS_KEY',
})
PUBLIC_CLIENT_TYPES = frozenset({'TOSS_PAYMENTS_CLIENT_KEY', 'KAKAO_APP_KEY', 'NAVER_MAPS_CLIENT_ID'})

# 길이가 문서화되지 않은 값의 검사 예산. 뒤 경계도 요구해 긴 값을 잘라 보고하지 않는다.
_VALUE = r'[A-Za-z0-9_~.+/=-]{8,512}'
_NCP_VALUE = r'ncp_iam_[A-Za-z0-9_+/=-]{8,256}'
_END = r'''(?:$|["'`\s,;&#<>})\]])'''
_GAP = r'[\s\S]{0,256}?'
_NHN = r'(?i:https?://(?:[A-Za-z0-9-]+\.){1,4}(?:cloud\.toast\.com|nhncloudservice\.com)/)'
_CHANNEL = r'(?i:https?://api\.channel\.io/)'
_CAFE = r'(?i:https?://[A-Za-z0-9-]{1,100}\.cafe24api\.com/api/v2/)'
_CAFE_TOKEN = _CAFE + r'oauth/token(?:$|[?\s"\x27])'
_SOLAPI = r'(?i:https?://api\.(?:solapi|coolsms)\.com/)'
_SENDBIRD = r'(?i:https?://api-[A-Za-z0-9-]{1,100}\.sendbird\.com/v3/)'


def _literal(value: bytes) -> bool:
    """자리표시·치환·마스킹을 거르고 이름표가 있는 짧은 키도 받는다."""
    from cremore.engine.detection.rule_catalog_engine import _context_value, _short_context_value

    lower = value.lower()
    if any(marker in lower for marker in (b'your_', b'replace_me', b'placeholder', b'insert_here')):
        return False
    return (_short_context_value if len(value) <= 16 else _context_value)(value)


def _pair(endpoint: str, own: str, other: str) -> tuple[str, ...]:
    """호스트와 두 헤더가 같은 제한된 문맥에 있어야 한다(세 요소의 순서 무관)."""
    # 앞 패턴이 줄바꿈을 경계로 소비해도 다음 줄 머리의 헤더를 놓치지 않는다.
    return tuple(_GAP.join(parts) for parts in permutations((endpoint, f'(?m:{own})', f'(?m:{other})')))


def definitions():
    """기본 활성화·모든 소스용 정의. REST 조회·발송·검증은 하지 않는다."""
    from cremore.engine.detection.rule_catalog_engine import _after_name, _named_rule, _near

    def field(name, value=_VALUE):
        return _after_name(name, value)

    def other(name):
        return field(name).replace('(?P<secret>', '(?:')

    def argument(name):
        return r'\b' + field(name).removeprefix(r'(?:^|[^A-Za-z0-9_-])')

    def add(rid, name, provider, kind, keywords, patterns, url, description, confidence='medium'):
        definition = _named_rule(rid + '-v1', name, provider, kind, keywords, tuple(patterns), url,
                                 description, confidence=confidence, validate=_literal)
        return replace(definition, catalog=replace(definition.catalog, match_strategy=
            'documented auth prefix/header/API context or explicitly provider-scoped configuration; '
            'configuration aliases and value bounds are local detection policy'))

    toss_url = 'https://docs.tosspayments.com/reference/using-api/api-keys'
    ncp_url = 'https://api.ncloud-docs.com/docs/en/management-subaccount-createaccesskey'
    nhn_url = 'https://docs.nhncloud.com/ko/nhncloud/ko/public-api/appkey/'
    portone_url = 'https://developers.portone.io/opi/ko/extra/subscription/integration?v=v2'
    portone_v1_url = ('https://github.com/portone-io/developers.portone.io/blob/main/'
                      'src/routes/%28root%29/opi/ko/extra/identity-verification/v1/credit-auth/4.mdx')
    solapi_url = 'https://solapi.com/developers/api/authentication-api-key'
    channel_url = 'https://developers.channel.io/en/articles/20516f31'
    cafe_url = 'https://apidocs.cafe24.com/docs/guide/oauth2-authentication'
    solapi_sdk = r'SolapiMessageService\([^)]{0,256}?'
    positional = rf'''SolapiMessageService\(\s{{0,16}}["']{_VALUE}["']\s{{0,16}},\s{{0,16}}["']'''
    pair_id, pair_secret = other('imp_key'), other('imp_secret')
    result = [
        add('toss-payments-secret-key', 'Toss Payments secret key', 'tosspayments',
            'TOSS_PAYMENTS_SECRET_KEY', ('live_sk_', 'test_sk_', 'live_gsk_', 'test_gsk_'),
            (rf'''(?:^|[^A-Za-z0-9_~.+/-])(?P<secret>(?:live|test)_(?:sk|gsk)_[A-Za-z0-9]{{8,512}}){_END}''',),
            toss_url, 'Server secret key, including test and payment-widget gsk variants. '
            'The documented prefix distinguishes secrets from client keys; length is not a provider specification.'),
        add('toss-payments-client-key', 'Toss Payments public client key', 'tosspayments',
            'TOSS_PAYMENTS_CLIENT_KEY', ('live_ck_', 'test_ck_', 'live_gck_', 'test_gck_'),
            (rf'''(?:^|[^A-Za-z0-9_~.+/-])(?P<secret>(?:live|test)_(?:ck|gck)_[A-Za-z0-9]{{8,512}}){_END}''',),
            toss_url, 'Public SDK client key, not a server secret. Retained as identifier evidence.', 'low'),
        add('ncp-iam-access-key-context', 'NCP IAM access key ID', 'naver_cloud', 'NCP_IAM_ACCESS_KEY_ID',
            ('ncp', 'ncloud', 'accesskey'),
            (field(r'(?:NCP|NCLOUD)_?(?:IAM_?)?ACCESS_?KEY(?:_?ID)?'),
             field('accessKey', _NCP_VALUE), field('X-NCP-IAM-ACCESS-KEY')),
            ncp_url, 'Access-key identifier only. The ncp_iam_ prefix by itself cannot distinguish a secret.'),
        add('ncp-iam-secret-key-context', 'NCP IAM secret key', 'naver_cloud', 'NCP_IAM_SECRET_KEY',
            ('ncp', 'ncloud', 'keysecret'),
            (field(r'(?:NCP|NCLOUD)_?(?:IAM_?)?(?:SECRET_?KEY|KEY_?SECRET)'), field('keySecret', _NCP_VALUE)),
            ncp_url, 'IAM keySecret or explicitly NCP-scoped configuration. Request signature-v2 is not a secret key.'),
        add('nhn-cloud-appkey-context', 'NHN Cloud service Appkey', 'nhn_cloud', 'NHN_CLOUD_APPKEY',
            ('x-tc-app-key', 'appkeys', 'nhn'),
            (field('X-TC-APP-KEY'), field(r'NHN_?(?:CLOUD_?)?APP_?KEY'),
             _NHN + r'''[^\s"'<>]{0,256}/(?i:appkeys)/(?P<secret>[A-Za-z0-9_-]{8,512})(?:/|[?\s"']|$)'''),
            nhn_url, 'Service-authentication Appkey. This credential is not classified as a public client identifier.'),
        add('nhn-cloud-secret-key-context', 'NHN Cloud service SecretKey', 'nhn_cloud', 'NHN_CLOUD_SECRET_KEY',
            ('x-secret-key', 'nhn'),
            (field(r'NHN_?(?:CLOUD_?)?SECRET_?KEY'), *_near(_NHN, field('X-SECRET-KEY'))),
            nhn_url, 'SecretKey after an NHN configuration name or X-SECRET-KEY near an official NHN API host.'),
        add('portone-api-secret-context', 'PortOne V2 API secret', 'portone', 'PORTONE_API_SECRET',
            ('portone',),
            (field('PORTONE_API_SECRET'),
             rf'''(?i:Authorization)["']?[ \t]{{0,16}}[:=][ \t]{{0,16}}["']?(?i:PortOne)[ \t]{{1,16}}(?P<secret>{_VALUE}){_END}''',
             rf'''PortOneClient\(\s{{0,16}}{argument('secret')}'''),
            portone_url, 'V2 API secret in the documented PortOne authorization scheme or explicit server configuration.'),
        add('portone-webhook-secret-context', 'PortOne webhook secret', 'portone', 'PORTONE_WEBHOOK_SECRET',
            ('portone',), (field('PORTONE_WEBHOOK_SECRET'),),
            'https://developers.portone.io/opi/ko/integration/webhook/readme-v2?v=v2',
            'Explicitly PortOne-scoped webhook secret. An unscoped whsec_ prefix is not enough to identify PortOne.'),
        add('portone-v1-api-key-context', 'PortOne V1 API key ID', 'portone', 'PORTONE_V1_API_KEY',
            ('imp_key',), _near(pair_secret, field('imp_key')),
            portone_v1_url,
            'V1 imp_key identifier with an imp_secret in the same bounded configuration.'),
        add('portone-v1-secret-context', 'PortOne V1 API secret', 'portone', 'PORTONE_V1_API_SECRET',
            ('imp_secret',), _near(pair_id, field('imp_secret')),
            portone_v1_url,
            'V1 imp_secret paired with imp_key; browser storeId/channelKey are not matched.'),
        add('solapi-api-key-context', 'SOLAPI API key ID', 'solapi', 'SOLAPI_API_KEY',
            ('solapi', 'coolsms'),
            (field(r'(?:SOLAPI|COOLSMS)_?API_?KEY'),
             rf'''SolapiMessageService\(\s{{0,16}}["'](?P<secret>{_VALUE})["']''',
             solapi_sdk + argument('api_key'), *_near(_SOLAPI, field('apiKey'))),
            solapi_url, 'Identifier half of SOLAPI credentials or the officially compatible CoolSMS SDK configuration.'),
        add('solapi-api-secret-context', 'SOLAPI API secret', 'solapi', 'SOLAPI_API_SECRET',
            ('solapi', 'coolsms'),
            (field(r'(?:SOLAPI|COOLSMS)_?API_?SECRET'),
             positional + rf'''(?P<secret>{_VALUE})["']''', solapi_sdk + argument('api_secret')),
            solapi_url, 'Secret used to calculate HMAC. The date/salt/signature header values are not long-term API secrets.'),
        add('channel-talk-access-key-context', 'Channel Talk access key ID', 'channel_talk', 'CHANNEL_TALK_ACCESS_KEY',
            ('channel', 'x-access-key'),
            (field(r'CHANNEL_?(?:TALK_?)?ACCESS_?KEY'),
             *_pair(_CHANNEL, field('x-access-key'), other('x-access-secret'))),
            channel_url, 'Access-key identifier in explicit configuration or the official API host with both auth headers.'),
        add('channel-talk-access-secret-context', 'Channel Talk access secret', 'channel_talk', 'CHANNEL_TALK_ACCESS_SECRET',
            ('channel', 'x-access-secret'),
            (field(r'CHANNEL_?(?:TALK_?)?ACCESS_?SECRET'),
             *_pair(_CHANNEL, field('x-access-secret'), other('x-access-key'))),
            channel_url, 'Secret half of the Channel Talk auth pair; unrelated x-access-secret headers are not sufficient.'),
        add('naver-developers-client-id-context', 'NAVER Developers client ID', 'naver', 'NAVER_CLIENT_ID',
            ('naver',), (field(r'NAVER_?(?:DEVELOPERS_?)?CLIENT_?ID'), field('X-Naver-Client-Id')),
            'https://developers.naver.com/docs/serviceapi/search/web/web.md',
            'Client identifier only; the client secret is a separate credential.'),
        add('kakao-admin-key-context', 'Kakao admin key', 'kakao', 'KAKAO_ADMIN_KEY', ('kakao',),
            (field(r'KAKAO_?ADMIN_?KEY'),),
            'https://developers.kakao.com/docs/en/getting-started/security-guideline',
            'Explicit admin-key configuration. KakaoAK without this evidence stays REST-or-admin ambiguous.'),
        add('kakao-oauth-client-secret-context', 'Kakao OAuth client secret', 'kakao', 'KAKAO_OAUTH_CLIENT_SECRET',
            ('kakao',), (field(r'KAKAO_?(?:OAUTH_?)?CLIENT_?SECRET'),
                         *_near(r'(?i:https?://kauth\.kakao\.com/oauth/token)(?:$|[?\s"\x27])', field('client_secret'))),
            'https://developers.kakao.com/docs/en/kakaologin/rest-api',
            'OAuth client_secret in explicitly Kakao-scoped configuration or the Kakao token endpoint context.'),
        add('cafe24-client-secret-context', 'Cafe24 OAuth client secret', 'cafe24', 'CAFE24_CLIENT_SECRET',
            ('cafe24',), (field(r'CAFE24_?CLIENT_?SECRET'), *_near(_CAFE_TOKEN, field('client_secret'))),
            cafe_url, 'OAuth client_secret literal; Basic credentials need separate decoded-pair evidence and are not guessed.'),
        add('cafe24-access-token-context', 'Cafe24 OAuth access token', 'cafe24', 'CAFE24_ACCESS_TOKEN',
            ('cafe24',), (field(r'CAFE24_?ACCESS_?TOKEN'), *_near(_CAFE_TOKEN, field('access_token')),
                         *_near(_CAFE + r'admin/',
                             rf'''(?i:Authorization)["']?[ \t]{{0,16}}[:=][ \t]{{0,16}}["']?(?i:Bearer)[ \t]{{1,16}}(?P<secret>{_VALUE}){_END}''')),
            cafe_url, 'OAuth access_token or Admin API Bearer. Client IDs and other providers are not inferred.'),
        add('cafe24-refresh-token-context', 'Cafe24 OAuth refresh token', 'cafe24', 'CAFE24_REFRESH_TOKEN',
            ('cafe24',), (field(r'CAFE24_?REFRESH_?TOKEN'), *_near(_CAFE_TOKEN, field('refresh_token'))),
            cafe_url, 'OAuth refresh_token in a Cafe24 token request/response or explicitly scoped configuration.'),
        add('sendbird-api-token-context', 'Sendbird Platform API token', 'sendbird', 'SENDBIRD_API_TOKEN',
            ('sendbird', 'api-token'), _near(_SENDBIRD, field('Api-Token')),
            'https://docs.sendbird.com/docs/chat/platform-api/v3/prepare-to-use-api',
            'Server Platform API token near api-{app_id}.sendbird.com/v3. Existing Gitleaks access-id/token rules remain.'),
    ]
    return result


def extend_existing(definitions):
    """기존 카탈로그 ID·스위치·기본 상태를 보존하며 명시적 설정 이름을 추가한다."""
    from cremore.engine.detection.rule_catalog_engine import _after_name

    extensions = {
        'naver-cloud-api-key-context-v1': (
            ('ncp', 'naver'), (_after_name(r'(?:NCP_APIGW_API_KEY|NAVER_CLOUD_API_KEY)', _VALUE),),
            'https://api.ncloud-docs.com/docs/en/ai-naver-mapsgeocoding-geocode',
            'API Gateway Client Secret, distinct from NCP IAM keySecret.'),
        'naver-developers-client-secret-context-v1': (
            ('naver',), (_after_name(r'NAVER_?(?:DEVELOPERS_?)?CLIENT_?SECRET', _VALUE),),
            'https://developers.naver.com/docs/serviceapi/search/web/web.md',
            'NAVER Developers client secret in headers and explicit environment/JSON/YAML fields.'),
        'naver-maps-client-id-context-v1': (
            ('naver_maps',), (_after_name('NAVER_MAPS_CLIENT_ID', _VALUE),), None,
            'Maps Client ID in documented SDK positions or explicitly scoped configuration; public-client evidence.'),
        'kakao-api-key-context-v1': (
            ('kakao',), (_after_name(r'KAKAO_?(?:REST_?(?:API_?)?KEY|API_?KEY)', _VALUE),), None,
            'REST API key or ambiguous KakaoAK value. The scheme alone does not prove admin privileges.'),
        'kakao-app-key-context-v1': (
            ('kakao',), (_after_name(r'KAKAO_?(?:JAVASCRIPT|JS|NATIVE|APP)_?KEY', _VALUE),), None,
            'JavaScript/native SDK app key or explicit configuration; not an admin key or OAuth client secret.'),
    }
    result = []
    for definition in definitions:
        if (extension := extensions.get(definition.catalog.id)) is None:
            result.append(definition)
            continue
        keywords, patterns, url, description = extension
        catalog = replace(definition.catalog,
            keywords=tuple(dict.fromkeys((*definition.catalog.keywords, *keywords))),
            source_url=url or definition.catalog.source_url,
            description=definition.catalog.description + ' ' + description)
        # 기존 짧은 NAVER Client Secret/ID의 엔트로피 정책도 그대로 유지한다.
        result.append(replace(definition, catalog=catalog,
            patterns=(*definition.patterns, *(PatternDef(expr=expr, secret_group='secret',
                fingerprint_groups=('secret',)) for expr in patterns))))
    return result
