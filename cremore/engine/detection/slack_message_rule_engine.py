"""이전 단독 Slack 스캐너에서 이식한 실시간 전용 후보 룰.

1. 공통 엔진이 이미 다루는 AWS·GitHub·개인키는 중복 정의하지 않는다.
2. SaaS·클라우드 접두사·명시적 문맥을 유한 길이의 RE2 호환 정의로 만든다.
3. 일반 JWT·Bearer·대입 및 구형 Slack 계열은 기본 OFF로 제공한다.
4. 일반 후보가 동일한 값을 구체적인 룰과 중복 보고하지 않게 한다.

공식 문서는 자격증명의 용도·위험을 뒷받침하며 모든 정규식 길이·문자 집합을 보장하지 않는다.
발급 여부·서명·권한·현재 유효성은 검증하지 않는다. 일반 소스 스캐너에는 주입하지 않는다.
"""

from dataclasses import replace

from cremore.config import (
    SLACK_MESSAGE_CANDIDATE_MAX_LENGTH,
    SLACK_MESSAGE_PLACEHOLDER_VALUES,
    SLACK_MESSAGE_RULE_DOCS,
)
from cremore.engine.detection.rule_catalog_engine import regex_detector

_BOUNDARY = r"[^A-Za-z0-9_.~-]"
_GENERIC_PRIORITY = {
    # 숫자가 작을수록 구체적(남긴다). 같은 비밀번호 지문을 여러 룰이 잡으면 가장 작은 순위만 자격증명이 된다.
    # 연결 문자열 후보(비밀번호만 잡으므로 slack-message-database-password-v1·대입 룰과 지문이 같다)는 비밀번호 대입보다
    # 구체적이고, slack 전용 DATABASE_PASSWORD 룰(순위 0)보다는 일반적이다.
    "slack-message-jwt-v1": 1,
    "idpw-connection-uri-v1": 1,
    "idpw-connection-jdbc-v1": 1,
    "idpw-connection-keyvalue-v1": 1,
    "slack-message-bearer-v1": 2,
    "slack-message-assignment-v1": 3,
    # 일반 대입·문서 후보는 가장 일반적이라 구체적 근거가 있으면 빠진다. slack-message-assignment-v1(3)이 같은 값을
    # 잡으면 그쪽이 남아 한 누출당 자격증명 하나가 된다.
    "idpw-password-assignment-v1": 4,
    "idpw-secret-assignment-v1": 4,
    "idpw-document-credential-v1": 4,
    "idpw-login-call-v1": 4,
}


def _literal(value: bytes) -> bool:
    """정해진 예시 값·환경변수·코드 참조를 비밀 리터럴로 수집하지 않는다."""
    text = value.decode("utf-8", "replace").strip()
    lowered = text.lower()
    return (lowered not in SLACK_MESSAGE_PLACEHOLDER_VALUES
            and not text.startswith(("$", "<", "{{", "%("))
            and not lowered.startswith(("process.env", "os.environ", "system.getenv", "self.", "this.")))


def _session_value(value: bytes) -> bool:
    """세션 토큰 후보의 예시 값을 뺀다. 실제 값에는 숫자가 있지만 xoxc-your-token-here 같은 설명에는 없다."""
    return _literal(value) and any(48 <= byte <= 57 for byte in value)


def _openai_value(value: bytes) -> bool:
    """The shared sk- prefix is insufficient to classify Anthropic credentials."""
    return not value.startswith(b"sk-ant-")


def _candidate(detector_id, name, provider, kind, keywords, pattern, *, group="secret",
               confidence="medium", enabled=True, literal=False, docs=None, validate=None):
    definition = regex_detector(
        detector_id, "Slack 메시지 · " + name, provider, kind, keywords, pattern,
        SLACK_MESSAGE_RULE_DOCS[docs or provider],
        description=("Slack 실시간 전용 후보 룰. 이전 스캐너의 형식을 길이·문자 경계로 제한했습니다. "
                     "공식 문서가 이 정규식의 모든 형식을 보장하지 않으며 발급·유효성·권한은 검증하지 않습니다. "
                     + ("오탐 가능성이 있어 기본 OFF입니다. " if not enabled else "")
                     + ("예시 값·환경변수·코드 참조는 제외합니다." if literal else "")),
        match_strategy="bounded legacy Slack heuristic", secret_group=group,
        confidence=confidence, default_enabled=enabled, validate=validate or (_literal if literal else None))
    # 휴리스틱을 공식 SaaS·클라우드 형식 검증으로 오인하지 않게 근거 종류도 구분한다.
    return replace(definition, catalog=replace(definition.catalog, provenance="legacy-slack-heuristic"))


def _random_token_part(secret: bytes) -> bool:
    """
    ``<봇 ID>:<토큰>``의 토큰 쪽이 무작위 문자열인지 본다

    발급된 토큰은 대문자·소문자가 섞인다(숫자는 없을 수도 있다). ``027400017018:labeling-job-algorithm-specification``처럼
    숫자 뒤에 소문자 낱말로 된 이름이 오는 것(AWS ARN의 계정·리소스, ``포트:경로``)은 토큰이 아니다.
    """
    part = secret.partition(b":")[2]
    return any(65 <= byte <= 90 for byte in part) and any(97 <= byte <= 122 for byte in part)


def _prefixed(detector_id, name, provider, kind, keywords, token, **kwargs):
    return _candidate(detector_id, name, provider, kind, keywords,
                      rf"(?:^|{_BOUNDARY})(?P<secret>{token})(?:$|{_BOUNDARY})", **kwargs)


def slack_message_definitions():
    """이전 스캐너에서 빠져 있던 후보를 공통 엔진의 정의로 반환한다.

    Returns:
        list[Definition]: Slack 실시간에만 주입할 후보 14개. 운영 설정 스위치는 실행기가 적용한다.
    """
    limit = SLACK_MESSAGE_CANDIDATE_MAX_LENGTH
    return [
        _prefixed("slack-workflow-token-v1", "Workflow token 후보", "slack", "SLACK_WORKFLOW_TOKEN",
                  ("xwfp-",), r"xwfp-[A-Za-z0-9-]{10,400}", confidence="high"),
        _prefixed("slack-legacy-token-v1", "Legacy token 후보", "slack", "SLACK_LEGACY_TOKEN",
                  ("xoxa-", "xoxr-", "xoxs-"),
                  r"xox[ars]-[A-Za-z0-9-]{10,400}", enabled=False),
        # 공식 문서에 없는 브라우저 세션 값이다. 접두만으로 드물게 맞고 새면 사람 세션을 그대로 쓸 수 있어 켜 둔다. xoxd는 쿠키 값이라 URL 인코딩이 섞인다.
        _prefixed("slack-session-token-v1", "Browser session token 후보", "slack", "SLACK_SESSION_TOKEN",
                  ("xoxc-", "xoxd-"),
                  r"(?:xoxc-[A-Za-z0-9-]{10,400}|xoxd-[A-Za-z0-9%+/=-]{10,400})", validate=_session_value),
        _prefixed("slack-message-openai-key-v1", "OpenAI API key 후보", "openai", "OPENAI_API_KEY",
                  ("sk-",), rf"sk-(?:proj-)?[A-Za-z0-9_-]{{20,{limit}}}", validate=_openai_value),
        _prefixed("slack-message-google-key-v1", "Google API key 후보", "google", "GOOGLE_API_KEY",
                  ("AIza",), r"AIza[0-9A-Za-z_-]{35}", confidence="high"),
        _prefixed("slack-message-gitlab-token-v1", "GitLab token 후보", "gitlab", "GITLAB_TOKEN",
                  ("glpat-",), rf"glpat-[A-Za-z0-9_-]{{20,{limit}}}", confidence="high"),
        _prefixed("slack-message-npm-token-v1", "npm token 후보", "npm", "NPM_TOKEN",
                  ("npm_",), rf"npm_[A-Za-z0-9]{{30,{limit}}}", confidence="high"),
        _prefixed("slack-message-stripe-key-v1", "Stripe secret/restricted key 후보", "stripe", "STRIPE_API_KEY",
                  ("sk_live_", "sk_test_", "rk_live_", "rk_test_"),
                  rf"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{{16,{limit}}}", confidence="high"),
        _prefixed("slack-message-sendgrid-key-v1", "SendGrid API key 후보", "sendgrid", "SENDGRID_API_KEY",
                  ("SG.",), rf"SG\.[A-Za-z0-9_-]{{20,{limit}}}\.[A-Za-z0-9_-]{{20,{limit}}}",
                  confidence="high"),
        _prefixed("slack-message-telegram-token-v1", "Telegram bot token 후보", "telegram", "TELEGRAM_BOT_TOKEN",
                  (":",), rf"[0-9]{{8,16}}:[A-Za-z0-9_-]{{30,{limit}}}", validate=_random_token_part),
        _prefixed("slack-message-jwt-v1", "JWT 후보", "generic", "JWT", ("eyJ",),
                  rf"eyJ[A-Za-z0-9_-]{{8,{limit}}}\.[A-Za-z0-9_-]{{8,{limit}}}\.[A-Za-z0-9_-]{{8,{limit}}}",
                  enabled=False, docs="jwt"),
        _candidate("slack-message-bearer-v1", "Bearer token 후보", "generic", "BEARER_TOKEN", ("bearer",),
                   rf"(?:^|[^A-Za-z0-9_-])(?i:Bearer)[ \t]{{1,32}}"
                   rf"(?P<secret>[A-Za-z0-9._~+/-]{{20,{limit}}}={{0,2}})(?:$|[^A-Za-z0-9._~+/=-])",
                   enabled=False, literal=True, docs="bearer"),
        _candidate("slack-message-assignment-v1", "Credential assignment 후보", "generic", "GENERIC_SECRET",
                   ("password", "passwd", "pwd", "secret", "key", "token"),
                   r'''(?:^|[^A-Za-z0-9_])(?i:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|'''
                   r'''refresh[_-]?token|(?:slack[_-]?)?(?:signing|client)[_-]?secret|'''
                   r'''(?:slack[_-]?)?(?:app|bot|user)[_-]?token)["']?[ \t]{0,32}[:=][ \t]{0,32}["']?'''
                   rf'''(?P<secret>[^\s,;"'<>\x60]{{8,{limit}}})(?:$|[\s,;"'<>\x60])''',
                   enabled=False, literal=True),
        _candidate("slack-message-database-password-v1", "Database URI password 후보", "database", "DATABASE_PASSWORD",
                   ("postgres://", "postgresql://", "mysql://", "mongodb://", "mongodb+srv://", "redis://"),
                   r'''(?:^|[^A-Za-z0-9_])(?i:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://'''
                   r'''[^\s:@/"'<>]{1,256}:'''
                   rf'''(?P<secret>[^\s@/"'<>]{{1,{limit}}})@[^\s/"'<>]{{1,{limit}}}''', literal=True),
    ]


def prefer_specific_detections(detections):
    """같은 값의 SaaS·클라우드 룰·JWT·Bearer·일반 대입 중 구체적인 근거를 남긴다.

    Args:
        detections: 공통 엔진의 정제 결과. 원문이나 비밀 위치를 다시 읽지 않는다.

    Returns:
        list: 동일 지문인 일반 후보만 억제한 결과. 기존 공통·사용자 룰끼리는 합치지 않는다.
    """
    def rank(item):
        return _GENERIC_PRIORITY.get(item.extra_safe_data.get("catalog_id"), 0)

    by_fingerprint = {}
    for item in detections:
        by_fingerprint.setdefault(item.fingerprint, []).append(item)

    def overlaps(left, right):
        if left.source_member != right.source_member:
            return False
        if 'base64:' in left.decoder_type and 'base64:' in right.decoder_type:
            if left.decoder_type != right.decoder_type:
                return False
            a, b = left.extra_safe_data, right.extra_safe_data
            if a.get('decoded_start_byte') is not None and b.get('decoded_start_byte') is not None:
                return (left.start_byte == right.start_byte and left.end_byte == right.end_byte
                        and a['decoded_start_byte'] < b['decoded_end_byte']
                        and b['decoded_start_byte'] < a['decoded_end_byte'])
        if left.start_byte is not None and right.start_byte is not None:
            return left.start_byte < right.end_byte and right.start_byte < left.end_byte
        # Legacy cache records have no spans. Never merge separate known lines.
        return left.line_number == right.line_number and left.decoder_type == right.decoder_type

    def kept(item):
        if any(overlaps(item, other) and rank(other) < rank(item)
               for other in by_fingerprint[item.fingerprint]):
            return False
        # 정규화한 값(퍼센트 디코딩 등)으로 지문을 낸 후보는, 원본 표기(raw_value_fingerprint)로 지문을 낸 더 구체적인
        # 룰(예: Slack DATABASE_PASSWORD)이 같은 누출을 잡았으면 양보한다. 이 별칭은 한 방향이다: 후보가 양보할 때만 쓰고
        # 다른 탐지를 지우는 데는 쓰지 않는다(같은 객체에 원본 표기와 똑같은 다른 리터럴이 있어도 지우지 않는다).
        # 기본 룰에는 이 키가 없어 기본 결과는 바뀌지 않는다.
        alias = item.extra_safe_data.get("raw_value_fingerprint")
        return not alias or not any(overlaps(item, other) and rank(other) < rank(item)
                                    for other in by_fingerprint.get(alias, ()))

    return [item for item in detections if kept(item)]


def shared_provider_definitions():
    """Reuse provider-shaped rules across sources; chat heuristics remain scoped."""
    from cremore.engine.detection.slack_rule_engine import slack_definitions

    excluded = {'slack-message-google-key-v1', 'slack-message-gitlab-token-v1', 'slack-message-jwt-v1',
                'slack-message-bearer-v1', 'slack-message-assignment-v1',
                'slack-message-database-password-v1'}
    definitions = slack_definitions() + [d for d in slack_message_definitions()
                                        if d.catalog.id not in excluded]
    return [replace(d, sources=(), detector_name=d.detector_name.replace('Slack메시지', ''), catalog=replace(d.catalog,
        name=d.catalog.name.removeprefix('Slack 메시지 · '),
        description=d.catalog.description.replace('Slack 실시간 전용 후보 룰.',
            'Source-independent provider-shaped candidate rule.')))
        for d in definitions]
