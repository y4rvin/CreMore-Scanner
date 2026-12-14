"""Bounded generic credential candidates included in the standard scanner.

The rules identify password/secret literals without retrieving vault values or
performing remote validation. Findings remain low-confidence candidates; source
restrictions, reference rejection and masking still apply.

네 묶음:

1. 연결 문자열 속 비밀번호 (URI userinfo·JDBC·ODBC/ADO.NET key-value). secret 그룹은 **비밀번호만** 잡아 지문·가린
   힌트가 비밀번호에 걸린다. URI·JDBC 쿼리의 퍼센트 인코딩과 ODBC의 따옴표/중괄호 이스케이프는 ``Definition.normalize``로
   디코딩해 지문이 금고의 평문 값과 같아진다. ODBC는 비밀번호 키가 ``;``/``{``/따옴표에 붙고 **같은 줄 앞이나 뒤**에
   서버 키가 있는 진짜 연결 문자열만 잡는다(임의 ``k=v`` 줄·여러 줄은 제외).
2. 설정·코드의 비밀번호·시크릿 대입 (``password=``·``*_PASSWORD``·``*_PASS``·``client_secret`` 등, Kubernetes env 포함).
   ``;``-구분 연결 문자열 안의 ``password=``는 위 연결 문자열 룰에 양보한다(한 누출당 자격증명 하나).
3. 위치 인자 로그인 호출 ``login("svc", "pw")`` (별도 룰 ``idpw-login-call-v1``, 두 번째 인자가 비밀번호).
4. 문서·메시지의 한국어 이름표 비밀번호 (``비밀번호: …``). notion·s3·slack·inline 소스에만 돌도록 Definition에서 막는다.

정규식은 RE2/stdlib-bytes 양쪽에서 돌도록 역참조·전후방 탐색을 쓰지 않고, 한국어 이름표는 리터럴 대안으로만 쓴다
(``[가-힣]`` 문자 클래스 금지).
"""

from __future__ import annotations

import re
from dataclasses import replace
from urllib.parse import unquote_to_bytes

from cremore.engine.detection.detection_model import (
    CatalogEntry,
    Definition,
    PatternDef,
)
from cremore.engine.detection.rule_catalog_engine import (
    _compact,
    _generic_value_is_literal,
)

# 모든 idpw 후보 룰은 safe_text_checker의 사실 선별에서 뺀다(id 접두사 idpw-). 이 룰은 검증 함수에 기대는데 사실 선별은
# 정규식만 돌려 넓은 이름표가 제목·이름을 비밀로 오인해 가리기 때문이다.
IDPW_CANDIDATE_PROVENANCE = "generic-idpw-candidate"

_SOURCE_DOC = "https://cwe.mitre.org/data/definitions/798.html"
_SOURCE_URI = "https://www.rfc-editor.org/rfc/rfc3986#section-3.2.1"
_SOURCE_JDBC = "https://learn.microsoft.com/en-us/sql/connect/jdbc/building-the-connection-url"
_SOURCE_ODBC = "https://learn.microsoft.com/en-us/dotnet/framework/data/adonet/connection-strings"

# 값 자체가 아니라 다른 곳에서 정해지는 참조·치환은 _generic_value_is_literal이 거른다. 여기서는 그 밖의 자리표시자·
# 예시 값과 가림 표기, 해시·UUID 다이제스트를 후보 단계에서 바로 뺀다.
_EXAMPLE_VALUES = frozenset({
    "password", "passwd", "pass", "secret", "changeme", "change-me", "example", "test",
    "testing", "dummy", "sample", "placeholder", "xxx", "none", "null", "nil", "todo", "redacted",
    "your_password", "your-password", "yourpassword", "admin", "root", "default", "foobar", "undefined",
    "true", "false",
    # 자격증명 종류 이름 그 자체(``Basic`` 헤더를 푼 ``secret:token``·``password = "token"``) — password·secret과 같은 자리
    "token",
})
# 설치 템플릿·배치 파일·문서의 자리표시자: ``###ORACLE_PWD###``·``%MYSQL_PASSWORD%``·``[omitted]``.
_TEMPLATE_PLACEHOLDER = re.compile(
    r"#{2,}[A-Za-z_][A-Za-z0-9_]*#{2,}\Z|%[A-Z][A-Z0-9_]*%\Z|(?i:\[(?:omitted|redacted|hidden|masked|removed|filtered)\])\Z")
# 값이 자기 이름표를 그대로 적은 것(``client_secret = "client-secret"``·``"new-password"``·``"my_secret_key"``): 구분자나
# 대소문자 경계로 나눈 낱말이 둘 이상이고 모두 아래 낱말이며 숫자·기호가 없다. 한 낱말로 붙여 쓴 약한 비밀번호
# (``mypassword``)와 숫자·기호가 든 값(``password123``·``Password1!``)은 실제로 쓰는 비밀번호라 둔다.
_LABEL_WORDS = frozenset({
    "password", "passwd", "pwd", "pass", "passphrase", "secret", "key", "token", "api", "client", "access", "auth",
    "refresh", "id", "user", "username", "email", "my", "your", "the", "a", "new", "old", "current", "test", "example",
    "sample", "dummy", "fake", "wrong", "invalid", "incorrect", "bad", "valid", "correct", "value", "here", "some",
    "removed", "redacted", "hidden", "not", "so", "db", "database",
})
_LABEL_SPLIT = re.compile(r"[-_. ]+|(?<=[a-z])(?=[A-Z])")
_HEX_DIGEST = re.compile(r"[0-9a-fA-F]{32,}\Z")
_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z")
# 알고리즘·암호 방식 이름(AES-256·SHA-256·bcrypt). 따옴표 없는 값·문서 값에만 적용한다(따옴표 리터럴 "Rsa20241"은 둔다).
_CIPHER_NAME = re.compile(
    r"(?i)(?:aes|sha|sha1|sha256|sha512|sha3|rsa|dsa|ecdsa|ed25519|des|3des|md5|hmac|pbkdf2"
    r"|bcrypt|scrypt|argon2|rc4|tls|ssl|gcm|cbc|ctr|base64|hex|utf-?8|pem|der|jwt)[-_]?[0-9]*\Z")
# 리터럴이 아니라 코드 참조/타입인 따옴표 없는 값. 점 표기는 소문자로 시작하는 코드 변수(args.password·req.body.password·
# settings.X)만 거르고 대문자로 시작하는 평범한 비밀번호(Welcome.Home)는 둔다. snake 변수는 두 낱말(new_password·
# db_password)만 거르고 세 낱말 이상 패스프레이즈(correct_horse_battery)는 둔다.
_DOTTED_REF = re.compile(r"[a-z_][A-Za-z_]*(?:\.[A-Za-z_]+)+\Z")
_SNAKE_VAR = re.compile(r"[a-z]+_[a-z]+\Z")
# 따옴표 없는 값이 리터럴일 수 없는 코드 문법: 16진 상수(열거·오류 코드 ``ERROR_WRONG_PASSWORD = 0x52B``), 참조·역참조·
# 포인터 타입(``pwd: &str``·``= *passwd``), 출력 형식 지정자(``"password=%s\n"``).
_HEX_LITERAL = re.compile(r"0[xX][0-9a-fA-F]+[uUlL]*\Z")
_POINTER_REF = re.compile(r"[&*][A-Za-z_][A-Za-z0-9_.]*\Z")
_FORMAT_VERB = re.compile(r"%[-+0-9.]*[sdvqx](?:\\[nrt])*\Z")
# 비밀번호를 담는 변수 이름: camelCase가 Password로 끝나거나(dbPassword·keyStorePassword) snake가 _password로 끝난다
# (root_user_password). 소문자·밑줄로 시작하는 것만 본다(Welcome_Password 같은 값은 둔다).
_CREDENTIAL_VARIABLE = re.compile(
    r"[a-z_][A-Za-z0-9]*(?:Password|Passwd|Pwd|Passphrase)[0-9]*\Z"
    r"|[a-z_][a-z0-9_]*_(?:password|passwd|pwd|passphrase)[0-9]*\Z")
# 대문자 상수·환경 변수 이름(``password: REDIS_PASSWORD``)
_CREDENTIAL_CONSTANT = re.compile(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*_(?:PASSWORD|PASSWD|PWD|PASSPHRASE|SECRET|TOKEN|KEY)\Z")
_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
# 값 바로 앞의 대입 대상: ``this.password = ``·``self->pwd = ``(멤버에 변수를 넣는 대입), 그리고 키 이름 자체.
_MEMBER_ASSIGN = re.compile(rb"(?:^|[^A-Za-z0-9_])(?:this|self)(?:\.|->)[A-Za-z_][A-Za-z0-9_]*[ \t]*=[ \t]*\Z")
# 낱말 머리(앞이 영숫자·밑줄이 아닌 자리)에서만 시작한다. 앞의 숫자는 건너뛰므로 잡는 이름은 예전 ``search``와 같고,
# 긴 낱말에서 시작 자리마다 끝까지 다시 훑지 않는다(64 KiB 한 낱말에서 이차 시간)
_ASSIGN_KEY = re.compile(rb"(?<![A-Za-z0-9_])[0-9]*([A-Za-z_][A-Za-z0-9_]*)[\"']?[ \t]*[:=][ \t]*\Z")
_TYPE_WORDS = frozenset({
    "string", "str", "number", "int", "integer", "long", "float", "double", "boolean", "bool",
    "any", "unknown", "object", "null", "none", "undefined", "nil", "true", "false", "date", "buffer",
})
# 값 자리에 오는 언어 예약어(``password: await hash(…)``·``= async () =>``·``= function (…)``)
_CODE_WORDS = frozenset({"async", "await", "function", "static", "new", "yield", "typeof", "lambda", "fn", "func"})
# 설정 키 경로를 담은 문자열(``'OPENAI_API_KEY': 'audio.tts.openai.api_key'``·``"mealie.access_token"``): 소문자 낱말을 점으로
# 이었고 마지막 마디가 이어 붙인 자격증명 이름이다(``api_key``·``access_token``). 끝이 낱말 하나인 값
# (``default.encryption.password``)은 설정 파일의 실제 기본값일 수 있어 두고 자리 표시 표시에 맡긴다
# 앞 칸은 낱말이다. Google OAuth 토큰처럼 숫자 섞인 앞 칸(접두사)은 키 경로로 보지 않는다
_CONFIG_KEY_PATH = re.compile(r"[a-z][a-z_-]*(?:\.[a-z][a-z_-]*)*\.[a-z][a-z0-9_-]*\Z")
_CREDENTIAL_TAIL = re.compile(r"[a-z0-9]+[_-](?:[a-z0-9]+[_-])*(?:password|passwd|pwd|passphrase|secret|token|key)\Z")
# 자연어 낱말(공백 또는 영문/한글 단어 하나). 로그인 호출의 UI 문구·i18n 키를 비밀번호로 오인하지 않으려는 것.
_NATURAL_WORD = re.compile(r"(?i)[a-z][a-z'-]*\Z")
# 로그인 호출 두 번째 인자의 비밀번호 아닌 모양: 소문자 식별자(-·_·. 로 이은 낱말·번호: replica-2·client-01·on_clicked·
# auth.subtitle), 대문자 snake 상수(CHANGE_ME), 이메일, Rails 라우트 액션(UsersController#login).
_LOWER_IDENT = re.compile(r"[a-z][a-z0-9]*(?:[-_.][a-z0-9]+)+\Z")
_UPPER_SNAKE = re.compile(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\Z")
_EMAIL = re.compile(r"[^@\s]+@[^@\s]+\.[A-Za-z]{2,}\Z")
_ROUTE_ACTION = re.compile(r"[A-Z][A-Za-z0-9]*#[a-z_]+\Z")
_ANONYMOUS_USER = re.compile(rb"(?i)[\"'](?:anonymous|ftp)[\"']")
# 로그인 호출 두 번째 인자에 흔한 인증 방식·SaaS·클라우드 이름(OAuth2·SAML2.0·OIDC·Google…). 끝의 버전 숫자는 떼고 비교한다.
_AUTH_TOKENS = frozenset({
    "oauth", "saml", "oidc", "openid", "openidconnect", "ldap", "ldaps", "kerberos", "ntlm", "sso", "jwt", "basic",
    "bearer", "digest", "google", "github", "gitlab", "microsoft", "okta", "azure", "azuread", "aad", "auth0",
    "keycloak", "cognito", "facebook", "apple", "twitter", "slack",
})
_VERSION_SUFFIX = re.compile(r"[-_. ]*v?[0-9][0-9.]*\Z", re.IGNORECASE)
# "대문자 낱말 + 숫자"(Welcome1·Summer2·Demo1234)는 사람이 고르는 대표적인 약한 비밀번호라 거르지 않는다. 그래서
# Version2·TenantA1 같은 값은 드물게 후보로 남는다(약한 비밀번호를 놓치는 쪽이 더 나쁘다).
# 대입처럼 보이지만 아닌 두 문맥.
# ``${DB_PASSWORD:-기본값}``의 ``DB_PASSWORD:``는 대입이 아니라 셸 매개변수 확장이다(기본값은 구조 해석이 읽는다).
_PARAMETER_EXPANSION = re.compile(rb"\$\{[A-Za-z_][A-Za-z0-9_]*:\Z")
# ``-v "$PWD":/app``·``${PWD}:/work``의 ``PWD``는 셸의 현재 폴더 변수다
_SHELL_PWD = re.compile(rb"\$\{?PWD\}?[\"']?[ \t]*[:=][ \t]*[\"']?\Z")
_SECRETS_MANAGER_ARN = re.compile(rb"arn:aws[a-z-]*:secretsmanager:[a-z0-9-]+:\d{12}:secret:\Z")
_COLON_LABEL_LITERAL = re.compile(rb"(?:\A|[^\w\\])([\"']):[A-Za-z_-]+:\1\Z")
# ``;``/``{``/따옴표/줄 시작에 붙은 서버·드라이버 키 (진짜 연결 문자열의 표시, 같은 줄에서만 본다).
_CONN_SERVER_KEY = re.compile(
    rb"(?i)(?:^|[;{]|[\"'])[ \t]*(?:server|data[ \t]*source|datasource|host|address"
    rb"|network[ \t]*address|dsn|driver)[ \t]*=")
# 비밀번호 키가 ``;``에 붙어(앞 텍스트 끝) 있으면 ``;``-구분 연결 문자열이다.
_PW_SEMI_ADJACENT = re.compile(rb"(?i);[ \t]*(?:password|pwd)[ \t]{0,16}=[ \t]{0,16}[\"']?\Z")
_UI_ROLE = re.compile(
    r'(?:^|_)(?:require|required|validate|validation|confirm|confirmation|has|use|enable|disable|reset|forgot'
    r'|change|length|minimum|maximum|policy|label|input|field|error|incorrect|invalid|wrong|mismatch|remove'
    r'|add|cancel|mandatory|enter|repeat|retype|prompt|message|hint|tooltip|placeholder)(?:_|$)')


def credential_words(name):
    """Normalize field words without depending on file paths or language text."""
    return re.sub(r'[.-]', '_', re.sub(r'([a-z0-9])([A-Z])', r'\1_\2', str(name))).lower()


def is_ui_credential_field(name):
    return bool(_UI_ROLE.search(credential_words(name)))


def _percent_decode(secret: bytes) -> bytes:
    """URI userinfo·JDBC 쿼리의 퍼센트 인코딩 비밀번호를 디코딩한다(``Zq8%40pLm2`` -> ``Zq8@pLm2``).

    잘못된 ``%`` 이스케이프는 그대로 두므로 퍼센트가 없는 값은 바뀌지 않는다.
    """
    return unquote_to_bytes(secret.decode("utf-8", "replace"))


def _odbc_unescape(secret: bytes) -> bytes:
    """ODBC/ADO.NET 값의 따옴표(``"..."``·``""`` 이스케이프)·중괄호(``{...}``·``}}`` 이스케이프)를 벗겨 실제 비밀번호를 낸다.

    형식이 깨진 값(홀따옴표·홀중괄호가 남는 값, 빈 값)은 b""를 돌려 건너뛴다. Jinja ``{{..}}`` 템플릿은 중괄호 패턴이
    받지 않으므로 여기 오지 않는다.
    """
    text = secret.decode("utf-8", "replace")
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        inner = text[1:-1]
        if '"' in inner.replace('""', ''):  # 짝 없는 따옴표가 남으면 형식 오류
            return b""
        return inner.replace('""', '"').encode("utf-8")
    if len(text) >= 2 and text[0] == "{" and text[-1] == "}":
        inner = text[1:-1]
        if "}" in inner.replace("}}", ""):  # 짝 없는 중괄호가 남으면 형식 오류
            return b""
        return inner.replace("}}", "}").encode("utf-8")
    return secret


def _looks_like_code_ref(text: str) -> bool:
    """따옴표 없는 값이 리터럴이 아니라 코드 참조·타입·YAML 태그면 True."""
    if text.startswith("!"):  # YAML 태그 (!vault 등)
        return True
    if text.lower() in _TYPE_WORDS or text in _CODE_WORDS:
        return True
    return bool(_DOTTED_REF.fullmatch(text) or _SNAKE_VAR.fullmatch(text))


# 가짜 값 표시(탐지·신뢰도·위험도는 바꾸지 않는다). 아래 _names_itself가 빼는 것보다
# 넓은 모양이라 실제 값도 섞인다(``dev-pass``·``secret_squirrel``) — 그래서 빼지 않고 표시만 한다.
DUMMY_VALUE = "dummy_value"
DUMMY_LABEL_WORDS = "label_words"
DUMMY_PLACEHOLDER_WORD = "placeholder_word"
_DUMMY_WORDS = re.compile(r"[A-Za-z]+(?:[-_ .][A-Za-z]+)+\Z")
_DUMMY_MARKER = re.compile(r"(?i)mock|fake|dummy|example|sample|placeholder|redacted|notreal|replace")


def dummy_value(text: str) -> str | None:
    """
    값이 자리 표시로 보이는 이유 코드

    낱말을 구분자로 이은 값(``stale-secret-should-not-be-sent``·``oidc client secret``)은 ``label_words``,
    mock·fake·example 같은 말이 든 값(``mock-anthropic-api-key``)은 ``placeholder_word``. 숫자만 섞여도 앞의 것은 아니다.

    Args:
        text: 후보 값

    Returns:
        str | None: 이유 코드, 자리 표시로 보이지 않으면 None
    """
    value = text.strip()
    if _DUMMY_WORDS.fullmatch(value):
        return DUMMY_LABEL_WORDS
    if _DUMMY_MARKER.search(value):
        return DUMMY_PLACEHOLDER_WORD
    return None


def annotate_dummy_value(detection, data: bytes) -> None:
    """
    형식 없는 후보(idpw-*)의 값이 자리 표시로 보이면 `extra_safe_data["dummy_value"]`에 이유 코드를 남김

    원문에서 찾은 값만 본다(디코딩한 값·식은 보지 않는다). 값 자체는 남기지 않는다.

    Args:
        detection: 다듬은 탐지 결과 하나 (start_byte·end_byte는 data 안의 위치)
        data: 그 결과를 찾은 입력 바이트
    """
    start, end = detection.start_byte, detection.end_byte
    if (not str(detection.extra_safe_data.get("catalog_id") or "").startswith("idpw-")
            or detection.span_kind != "exact" or detection.decoder_type
            or start is None or end is None or not 0 <= start < end <= len(data)):
        return
    reason = dummy_value(data[start:end].decode("utf-8", "replace"))
    if reason:
        detection.extra_safe_data[DUMMY_VALUE] = reason


def _names_itself(text: str) -> bool:
    """값이 자격증명이 아니라 이름표·설명 낱말만으로 된 것이면 True."""
    if not text.isascii() or any(not (c.isalpha() or c in "-_. ") for c in text):
        return False
    words = [word.lower() for word in _LABEL_SPLIT.split(text) if word]
    return len(words) >= 2 and all(word in _LABEL_WORDS for word in words)


def _value_ok(secret: bytes, *, lo: int, hi: int, allow_digests=False, label_words=True) -> bool:
    """후보 값으로 남길지: 길이, 치환·코드 참조, 자리표시자·예시, 가림 표기, 해시·UUID를 거른다.

    label_words: 이름표 낱말만으로 된 값(``"client-secret"``)도 거른다 — 비밀 값에만. 사용자 이름·식별자 같은 전제 조건은
    ``"test-user"``처럼 낱말로 된 것이 흔해 False로 부른다."""
    text = secret.decode("utf-8", "replace").strip()
    if not lo <= len(text) <= hi:
        return False
    if not _generic_value_is_literal(secret):  # ${..} {{..}} %(..)s $-접두 process.env/os.environ/self./this.
        return False
    lowered = text.lower()
    if lowered.startswith(("getenv", "os.getenv", "env[", "env(")):
        return False
    if text.startswith("<") and text.endswith(">"):  # <your-password>
        return False
    if set(text) <= {"*", "•", "x", "X", "."}:  # ***·••••·xxxx 같은 가림 표기
        return False
    if _TEMPLATE_PLACEHOLDER.match(text):
        return False
    if lowered in _EXAMPLE_VALUES or (label_words and _names_itself(text)):
        return False
    if lowered.startswith("urn:"):  # 다른 곳의 비밀을 가리키는 이름(``urn:k8s:secret:redis:password``)
        return False
    if text.startswith("#/"):  # JSON 포인터(``"password": "#/components/schemas/…"``)
        return False
    if label_words and _CREDENTIAL_CONSTANT.match(text):  # 환경 변수 이름을 담은 문자열(``SMTP_PASSWORD = 'SMTP_PASSWORD'``)
        return False
    if label_words and _CONFIG_KEY_PATH.match(text) and _CREDENTIAL_TAIL.fullmatch(text.rsplit(".", 1)[1]):
        return False
    if text.startswith("?") and " " in text:  # ``${PG_PASS:?database password required}``의 오류 문구
        return False
    return allow_digests or not (_HEX_DIGEST.match(text) or _UUID.match(text))


def _config_value_ok(secret: bytes) -> bool:
    """Explicit password fields admit short literals; generic secrets do not."""
    return _value_ok(secret, lo=4, hi=128)


def _secret_value_ok(secret: bytes) -> bool:
    """설정·코드 시크릿 값 (12~128자)."""
    return _value_ok(secret, lo=12, hi=128)


def _document_value_ok(secret: bytes) -> bool:
    """문서·메시지 비밀번호 값 (6~64자, 문자 종류 둘 이상, 암호 이름 제외)."""
    if not _value_ok(secret, lo=6, hi=64):
        return False
    text = secret.decode("utf-8", "replace").strip()
    if _CIPHER_NAME.match(text):  # 문서 값은 따옴표가 없어 암호 방식 이름(AES-256)을 바로 거른다
        return False
    return _char_classes(text) >= 2


_REPOSITORY_SOURCES = ("github", "gitlab", "svn", "gitea", "bitbucket")
_TEXT_PATH = r"(?i)\.(?:txt|md|markdown)$"


def _cli_value_ok(secret: bytes) -> bool:
    """명령·SQL·설정 지시어의 비밀번호 값: 4~128자, 공백·자리표시·변수·바인드 표지(?·%s·:name)·해시(*…)·보간({…}) 아님"""
    if not _value_ok(secret, lo=4, hi=128):
        return False
    text = secret.decode("utf-8", "replace")
    return not (any(c.isspace() for c in text) or text.startswith(("*", "%", ":", "?", "<", "$"))
                or "{" in text or "}" in text)


def _login_value_ok(secret: bytes) -> bool:
    """위치 인자 로그인 호출의 두 번째 인자가 비밀번호 리터럴로 보이는지.

    6~128자·공백 없음·문자 종류 둘 이상이어야 하고, 위치 인자 두 개짜리 호출에 흔한 비밀번호 아닌 값을 거른다: 자연어
    낱말(UI·i18n 문구), 암호 이름, 코드 참조·식별자(on_clicked·replica-2·client-01·auth.subtitle·CHANGE_ME), 주소·경로·
    키=값(``://``·``/``·``=``), 라우트 액션(UsersController#login), 이메일(익명 FTP의 guest@example.com), 인증 방식·
    SaaS·클라우드 이름(OAuth2·SAML2.0·Google). Welcome1·Summer2·Demo1234 같은 약한 비밀번호와 테스트 비밀번호는 실제로
    하드코딩된 비밀번호라 남긴다.
    """
    if not _value_ok(secret, lo=6, hi=128):
        return False
    text = secret.decode("utf-8", "replace")
    if any(c.isspace() for c in text) or "=" in text or "/" in text:
        return False
    if (_NATURAL_WORD.match(text) or _CIPHER_NAME.match(text) or _looks_like_code_ref(text)
            or _LOWER_IDENT.match(text) or _UPPER_SNAKE.match(text) or _EMAIL.match(text) or _ROUTE_ACTION.match(text)
            or _VERSION_SUFFIX.sub("", text).lower() in _AUTH_TOKENS):
        return False
    return _char_classes(text) >= 2


def _jdbc_context(before: bytes, secret: bytes) -> bool:
    """JDBC 비밀번호는 같은 줄(before는 줄 경계로 잘린 비밀 앞 최대 256바이트)에 jdbc: 가 있어야 한다."""
    del secret
    return b"jdbc:" in before.lower()


def _login_context(before: bytes, secret: bytes) -> bool:
    """익명 로그인(첫 인자가 anonymous/ftp, 비밀번호 자리에 이메일을 넣는 관례)은 비밀번호가 아니다."""
    del secret
    return _ANONYMOUS_USER.search(before) is None


def _conn_value_ok(secret: bytes) -> bool:
    """연결 문자열에서 뽑은 (정규화된) 비밀번호 값 (4~256자, 템플릿·예시·코드 참조 제외)."""
    text = secret.decode("utf-8", "replace").strip()
    if not _value_ok(secret, lo=4, hi=256, allow_digests=True):
        return False
    return text.lower() not in _EXAMPLE_VALUES and not _looks_like_code_ref(text)


# URI userinfo의 비밀번호 자리에 온, 값이 아닌 것: 대문자 이름(``POSTGRES_PASSWORD``·``APITOKEN`` — 환경 변수·자리 이름),
# 가린 표기(``-redacted-``·``p*****``), 서식 자리(``{password}``·``%s``), 셸 변수(PowerShell ``\`$Token``).
_URI_UPPER_NAME = re.compile(r"[A-Z][A-Z_]{3,}\Z")
# ``$``로 시작하는 값과 ``${``는 _generic_value_is_literal이 거른다. 값 가운데의 ``$``는 글자다(``vh$$k5dv``).
# 서식 자리(``%s``)는 값의 맨 앞에 있을 때만 본다 — 가운데의 ``%s``는 글자다(``pa%ss``).
_URI_NOT_A_VALUE = re.compile(r"\*{3}|\{[A-Za-z_][A-Za-z0-9_.]*\}|\A%[sdv]|\A`\$|(?i:redacted|omitted|masked)")
# 사용자 자리가 IPv4 주소(``http://127.0.0.1:8080#…@`` — 호스트:포트를 잘못 읽음)이거나 문법 설명의 선택 표기
# (``protocol://username[:password]@host``)
_URI_NOT_USERINFO = re.compile(rb"://[0-9]{1,3}(?:\.[0-9]{1,3}){3}:\Z|\[:\Z")


def _uri_value_ok(secret: bytes) -> bool:
    """URI userinfo에서 뽑은 (퍼센트 디코딩한) 비밀번호 값 (4~256자).

    userinfo 자리는 문법상 값이므로 대입 규칙의 코드 참조 판정(``!``로 시작·snake 두 낱말)은 쓰지 않는다 —
    ``postgresql://api:!Mdt1hjRu!@db``·``postgres://ns_user:ns_pass1@db``는 비밀번호다. 점으로 이은 참조와 타입 낱말,
    자리 이름·가린 표기·서식 자리만 뺀다.
    """
    text = secret.decode("utf-8", "replace").strip()
    if not _value_ok(secret, lo=4, hi=256, allow_digests=True):
        return False
    # 문법 설명의 괄호 자리(``scheme://user:(password)@host``)
    if text[:1] == "(" and text[-1:] == ")" and text[1:-1].lower() in _LABEL_WORDS:
        return False
    if _URI_UPPER_NAME.match(text) or _URI_NOT_A_VALUE.search(text):
        return False
    return text.lower() not in _TYPE_WORDS and not _DOTTED_REF.fullmatch(text)


def _uri_context(before: bytes, secret: bytes) -> bool:
    """사용자 자리가 IPv4 주소이거나 ``[:password]`` 같은 문법 설명이면 userinfo가 아니다."""
    del secret
    return _URI_NOT_USERINFO.search(before) is None


def _char_classes(text: str) -> int:
    """값에 섞인 문자 종류 수 (소문자·대문자·숫자·그 밖)."""
    return sum((
        any(c.islower() for c in text), any(c.isupper() for c in text),
        any(c.isdigit() for c in text), any(not c.isalnum() for c in text),
    ))


def _assignment_context(before: bytes, secret: bytes) -> bool:
    """대입이 아닌 문맥·연결 문자열 안이거나, 따옴표 없는 코드 참조/타입/암호 이름 값이면 거부."""
    if (_SECRETS_MANAGER_ARN.search(before) or _COLON_LABEL_LITERAL.search(before)
            or _PARAMETER_EXPANSION.search(before) or _SHELL_PWD.search(before)):
        return False
    # 진짜 ;-구분 연결 문자열(비밀번호가 ;에 붙고 서버 키가 같은 줄에 있음)이나 JDBC URL은 연결 문자열 룰이 맡는다.
    if b"jdbc:" in before.lower() or (_PW_SEMI_ADJACENT.search(before) and _CONN_SERVER_KEY.search(before)):
        return False
    # 따옴표로 연 값은 리터럴로 본다(코드·암호 이름처럼 보여도 둔다). 따옴표 없는 값만 코드 참조·타입·암호 이름을 거른다.
    if before[-1:] in (b'"', b"'"):
        return True
    text = secret.decode("utf-8", "replace").strip()
    return not (_looks_like_code_ref(text) or _CIPHER_NAME.match(text) or _bare_code_syntax(before, text))


def _bare_code_syntax(before: bytes, text: str) -> bool:
    """따옴표 없는 값이 문법상 리터럴이 아니면 True: 상수·타입 표기·형식 지정자·비교식·변수 넘기기."""
    if _HEX_LITERAL.match(text) or _POINTER_REF.match(text) or _FORMAT_VERB.match(text):
        return True
    if text.startswith("="):  # ``"password"==value`` 비교의 둘째 ``=``
        return True
    if text.startswith(":"):  # ``Password::MD5``(범위 연산자)·``password: :unset``(Ruby 심벌)
        return True
    if _CREDENTIAL_CONSTANT.match(text):
        return True
    if text[-1:] in ("?", "!") and text[:-1].lower() in _TYPE_WORDS:  # ``password: String?``·``String!``
        return True
    if not _IDENTIFIER.match(text):
        return False
    if _CREDENTIAL_VARIABLE.match(text) or _MEMBER_ASSIGN.search(before):
        return True
    key = _ASSIGN_KEY.search(before)
    return bool(key) and key[1].decode("ascii").lower() == text.lower()  # ``dbPass: dbPass`` 같은 이름 넘기기


def _assignment_patterns(label: str, lo: int, hi: int, value_class: str) -> tuple[str, ...]:
    """이름표 대입의 따옴표·따옴표 없는 값 패턴. 이름표 앞 경계를 요구하지 않아 ``DB_PASSWORD=``도 잡는다.

    ``label``은 대소문자 규칙을 스스로 정한다(대부분 ``(?i:…)``, 환경 변수식 ``[A-Z0-9]+_PASS``는 대소문자 구분).
    빈 대입(``PASSWORD=``)이 다음 줄을 값으로 삼지 못하도록 따옴표 없는 값은 같은 줄에서 실제 구분자나 입력 끝에서 끝난다.
    """
    # 대입 기호: ``=``·``:``. 따옴표 값에는 Go의 ``:=``도 받는다(``password := "…"``). 따옴표 없는 ``:=`` 뒤는
    # 식이다(Helm 템플릿의 ``$password := include "…"``·``.Values.auth.password``). 비교(``==``)와 ``=>``(PHP·Ruby
    # 배열 — 번역 배열 ``'password' => 'heslo'``가 설정 배열과 같은 모양)는 받지 않는다.
    assign = rf"(?:{label})[\"']?[ \t]{{0,32}}[:=][ \t]{{0,32}}"
    quoted = rf"(?:{label})[\"']?[ \t]{{0,32}}(?::=|[:=])[ \t]{{0,32}}"
    return (
        rf'{quoted}"(?P<secret>[^"\r\n]{{{lo},{hi}}})"',
        rf"{quoted}'(?P<secret>[^'\r\n]{{{lo},{hi}}})'",
        rf"{assign}(?P<secret>{value_class}{{{lo},{hi}}})(?:[\s,;)}}\]\"']|$)",
    )


def _define_patterns(name: str, lo: int, hi: int) -> tuple[str, ...]:
    """PHP ``define('NAME', 'value')``의 따옴표 값 패턴(큰따옴표·작은따옴표)."""
    head = rf"""(?:^|[^A-Za-z0-9_>:$])(?i:define)[ \t]{{0,8}}\([ \t]{{0,8}}["'](?:{name})["'][ \t]{{0,32}},[ \t]{{0,32}}"""
    return (
        head + rf'"(?P<secret>[^"\r\n]{{{lo},{hi}}})"',
        head + rf"'(?P<secret>[^'\r\n]{{{lo},{hi}}})'",
    )


def _candidate(det_id, name, credential_type, keywords, patterns, source_url, description, *,
               validate, context_validate=None, sources=(), normalize=None) -> Definition:
    """Build a default-enabled, low-confidence generic candidate definition.

    normalize가 있으면 지문·검증 전에 비밀을 정규화한다. 그 경우 fingerprint_groups를 비워 둬야 엔진이 정규화한 값으로
    지문을 낸다(채워 두면 _fingerprint_material이 match에서 원본 그룹을 다시 읽어 정규화가 무시된다).
    """
    groups = () if normalize is not None else ("secret",)
    pattern_defs = tuple(PatternDef(expr=expr, secret_group="secret", fingerprint_groups=groups)
                         for expr in patterns)
    return Definition(
        catalog=CatalogEntry(
            id=det_id, name=name, provider="generic", credential_type=credential_type,
            description=description, keywords=keywords, confidence="low", default_enabled=True,
            match_strategy="bounded ID/password candidate",
            source_url=source_url, provenance=IDPW_CANDIDATE_PROVENANCE,
        ),
        detector_name="CreMoreCandidate" + _compact(name),
        validate=validate, context_validate=context_validate, sources=tuple(sources), normalize=normalize,
        patterns=pattern_defs,
    )


# 연결 문자열 비밀번호 값: 따옴표("" 이스케이프)·중괄호(}} 이스케이프)로 감싼 값, 또는 구분자 없는 맨 값. 중괄호 값은
# 첫 글자가 중괄호가 아니어야 해서 Jinja ``{{..}}`` 템플릿은 받지 않는다.
_PW_VALUE = (r'''(?P<secret>"(?:[^"\r\n]|"")*"|\{[^{}\r\n](?:[^}\r\n]|\}\})*\}|[^;"'{}<>\s,)]{4,256})''')
# 비밀번호 키 두 형태. MID: 같은 줄 중간(;·{·따옴표 뒤) — 서버 키가 앞에 있을 때 쓴다(줄을 넘지 않는다). START: 줄
# 시작·줄바꿈·;·{·따옴표 뒤 — 서버 키가 뒤에 있어 비밀번호가 문자열 맨 앞에 올 수 있을 때 쓴다.
_PW_KV_MID = r'''(?:[;{]|["'][ \t]{0,8})(?i:password|pwd)[ \t]{0,16}=[ \t]{0,16}''' + _PW_VALUE
_PW_KV_START = r'''(?:^|[\r\n;{]|["'][ \t]{0,8})(?i:password|pwd)[ \t]{0,16}=[ \t]{0,16}''' + _PW_VALUE
# 서버·드라이버 키 (앞 경계 없이 키·값만). ;·줄 시작·따옴표 뒤에 붙는 형태는 호출부에서 경계를 붙인다.
_SERVER_SUFFIX = (r'''(?i:server|data[ \t]*source|datasource|host|address'''
                  r'''|network[ \t]*address|dsn|driver)[ \t]{0,16}=''')
_SERVER_KEY = r'''(?:^|[;{]|["'])[ \t]*''' + _SERVER_SUFFIX


def idpw_candidate_definitions() -> list[Definition]:
    """Return standard generic candidates, fingerprinting only the secret value."""
    out: list[Definition] = []

    # Recognize only a bounded curl command prefix. Arguments with a value,
    # quoted request bodies and command separators are not skipped as flags.
    curl_prefix = (r'''(?:^|[^A-Za-z0-9_])curl(?:\.exe)?[ \t]+'''
                   r'''(?:(?:-[sSLkfvigNI]{1,12}|--(?:silent|show-error|location|fail|insecure|verbose'''
                   r'''|include|head|globoff|no-buffer|compressed|http1\.1|http2|ipv4|ipv6))[ \t]+){0,16}'''
                   r'''(?:-[uU][ \t]*|--(?:proxy-)?user(?:[ \t]+|=))''')
    curl_user = r'''[^\s:"'`$\\;|&<>]{1,128}:'''
    curl_values = (
        r'''"''' + curl_user + r'''(?P<secret>[^"\r\n$`\\]{4,256})"''',
        "'" + curl_user + r'''(?P<secret>[^'\r\n$`\\]{4,256})''' + "'",
        curl_user + r'''(?P<secret>[^\s"'`$\\;|&<>()]{4,256})(?:$|[\s"'`)])''',
    )
    out.append(_candidate(
        'idpw-curl-user-v1', 'Curl user argument password candidate', 'GENERIC_PASSWORD',
        ('curl',), tuple(curl_prefix + value for value in curl_values),
        'https://curl.se/docs/manpage.html#-u',
        'A bounded curl user or proxy-user argument, quoted or unquoted. Only the password is fingerprinted. '
        'No execution, expansion or remote validation. Included in standard scanning.',
        validate=_conn_value_ok))

    # 1. 연결 문자열 — secret 그룹 = 비밀번호만, 퍼센트/이스케이프는 정규화해 지문 ------------------
    # URI userinfo: scheme://user:(password)@host. 앞 경계에서 ':'를 빼 ``jdbc:mysql://`` 의 scheme 를 삼키지 않는다.
    # scheme은 목록이 아니라 RFC 3986 문법으로 받는다(nats·mqtt·mysql+pymysql·odbc+db2 …). 사용자 이름은 비어도 된다
    # (``redis://:password@host``). 셸·compose의 기본값 ``${DB_URL:-postgres://…}``(``:-``·``-``·``:=``·``=``)도 앞 경계다 —
    # 경계에서 ``-``를 빼 두어 기본값 안의 주소가 통째로 빠졌었다.
    uri = (r"(?:^|[^A-Za-z0-9_:/@.+-]|\$\{[A-Za-z_][A-Za-z0-9_]{0,64}:?[-=])[A-Za-z][A-Za-z0-9+.-]{1,30}://[^\s:@/\"'<>]{0,128}:"
           r"(?P<secret>[^\s@/\"'<>]{4,256})@[A-Za-z0-9_.-]{1,256}")
    # 쿼리의 password=(``postgresql://app@db/app?password=…&sslmode=require``). 드라이버들이 userinfo 대신 받는 자리다.
    # jdbc: 접두가 붙은 주소는 앞 경계(``:`` 제외)에 걸려 여기서 잡히지 않고 JDBC 룰이 맡는다. 값은 ``\``·백틱·괄호에서
    # 끊는다(JSON 안 문자열의 ``\"``, 문서의 `` `…` ``, 글 속 ``(예: https://…?pwd=456)``).
    uri_query = (r"(?:^|[^A-Za-z0-9_:/@.+-]|\$\{[A-Za-z_][A-Za-z0-9_]{0,64}:?[-=])[A-Za-z][A-Za-z0-9+.-]{1,30}://"
                 r"[^\s\"'<>?#]{1,256}\?(?:[^\s\"'<>#]{0,512}?&)?(?i:password|passwd|pwd)="
                 r"(?P<secret>[^&#\s\"'<>\\`(){}\[\]]{4,256})")
    out.append(_candidate(
        "idpw-connection-uri-v1", "Connection URI with embedded password", "DB_CONNECTION_STRING",
        ("://",),
        (uri, uri_query), _SOURCE_URI,
        "A connection URI of any scheme with an inline password in its userinfo (scheme://user:password@host, the "
        "user may be empty) or in a password/passwd/pwd query parameter. Low-confidence candidate rule. Only the "
        "password is fingerprinted (percent-decoded so it "
        "matches a vault value) and fully masked; the scheme, user and host are not. Rejects template slots, "
        "upper-case placeholder names, masked values, dotted references and an IPv4 address in the user position.",
        validate=_uri_value_ok, normalize=_percent_decode, context_validate=_uri_context))
    # JDBC: 쿼리/속성의 password= (여러 개면 각각 보고), oracle thin 의 user/(password)@, userinfo user:(password)@.
    # 쿼리 password= 는 jdbc 접두사를 패턴에 넣지 않아 URL 안의 password= 가 둘 이상이면 각 값이 개별 후보가 된다.
    # 대신 _jdbc_context 가 같은 줄의 비밀 앞에 jdbc: 가 있는지 본다(다른 줄·주석의 jdbc: 로는 안 된다).
    jdbc_query = r"[?;&](?i:password|pwd)=(?P<secret>[^&;\s\"'<>{}]{4,256})"
    jdbc_oracle = r"jdbc:oracle:thin:[^/\s\"'<>@]{1,128}/(?P<secret>[^@\s\"'<>{}]{4,256})@"
    jdbc_userinfo = r"jdbc:[A-Za-z][A-Za-z0-9]{0,20}://[^/\s\"'<>@:]{1,128}:(?P<secret>[^@\s\"'<>{}]{4,256})@"
    out.append(_candidate(
        "idpw-connection-jdbc-v1", "JDBC connection string with password", "DB_CONNECTION_STRING",
        ("jdbc",), (jdbc_query, jdbc_oracle, jdbc_userinfo), _SOURCE_JDBC,
        "A JDBC connection string (mysql/postgres/mariadb/oracle:thin/sqlserver) with one or more embedded passwords. "
        "Low-confidence candidate rule. Each password= value is reported as its own credential; only the password is "
        "fingerprinted (percent-decoded) and fully masked; the driver never connects.",
        validate=_conn_value_ok, normalize=_percent_decode, context_validate=_jdbc_context))
    # ODBC/ADO.NET: 비밀번호 값(따옴표·중괄호 포함 전체)을 잡고, 같은 줄 앞이나 뒤에 서버 키가 있어야 한다.
    kv_before = _SERVER_KEY + r"[^\r\n]{0,300}?" + _PW_KV_MID
    kv_after = _PW_KV_START + r"[^\r\n]{0,300}?;[ \t]*" + _SERVER_SUFFIX
    out.append(_candidate(
        "idpw-connection-keyvalue-v1", "ODBC/ADO.NET connection string with password", "DB_CONNECTION_STRING",
        ("password", "pwd"), (kv_before, kv_after), _SOURCE_ODBC,
        "An ODBC/ADO.NET connection string: a password/pwd value whose key follows ';'/'{'/a quote, with a server/driver "
        "key on the same line before or after it. Low-confidence candidate rule. The whole value (incl. quotes/braces) "
        "is masked in the redacted line, unescaped for the fingerprint; a bare password= line without a same-line server "
        "key is left to the password rule.",
        validate=_conn_value_ok, normalize=_odbc_unescape))

    # 2. 설정·코드의 비밀번호·시크릿 대입 ----------------------------------
    # bare 값에 '$'를 허용한다(값 가운데의 '$'는 리터럴; ${..}·$접두는 _generic_value_is_literal 이 거른다).
    bare = r"[^\s'\"`<>(){}\[\],;]"
    # 라벨: password/passwd/pwd (글루 *_PASSWORD 포함) + ``_PASS`` 접미. ``_PASS`` 는 접속 대상이 분명한 알려진 접두어
    # (DB_PASS·SMTP_PASS·VPN_PASS…, 대소문자 무관)일 때만 받는다. SHADOW_PASS·RENDER_PASS·FIRST_PASS·BOARDING_PASS 같은
    # 상수와 render_pass·hall_pass, compass/bypass 는 잡지 않는다. 접두어 앞에 영숫자가 오면 받지 않아 notes_pass 가
    # es_pass 로 잡히지 않는다(라우팅 키워드는 ``_pass``).
    pass_prefix = (r"db|smtp|ldap|ftp|sftp|ssh|mail|redis|mysql|pg|postgres|mongo|admin|root|user|app|api"
                   r"|vpn|wifi|proxy|rabbitmq|amqp|kafka|es|elastic|become")
    # 번호가 붙은 이름표(``password1``·``new_password2`` — 가입·변경 양식의 두 칸)도 받는다.
    password_label = (rf"(?i:password|passwd|pwd|passphrase)[0-9]{{0,2}}"
                      rf"|(?:^|[^A-Za-z0-9])(?i:(?:{pass_prefix})_pass)")
    password_patterns = _assignment_patterns(password_label, 4, 128, bare)
    # PHP 상수 정의 ``define('DB_PASSWORD', 'admin')``(WordPress wp-config 등). 쉼표 뒤 값은 ``define(`` 안에서만 받는다 —
    # 번역 호출 ``__('Password', 'textdomain')``도 같은 모양이다.
    define_password = _define_patterns(r"[A-Z0-9_]*(?:PASSWORD|PASSWD|PWD|PASSPHRASE|_PASS)", 4, 128)
    # Kubernetes env: ``- name: X_PASSWORD`` 다음 줄 ``value: "..."`` (따옴표 값만 받는다).
    k8s = (r'''(?i:name)["']?[ \t]{0,32}:[ \t]{0,32}["']?[A-Za-z0-9_.-]{0,60}(?i:password|passwd|pwd)["']?'''
           r'''[ \t]{0,32}\r?\n[ \t]{0,48}(?i:value)["']?[ \t]{0,32}:[ \t]{0,32}["'](?P<secret>[^"'\r\n]{6,128})["']''')
    out.append(_candidate(
        "idpw-password-assignment-v1", "Hardcoded password candidate", "GENERIC_PASSWORD",
        ("password", "passwd", "pwd", "passphrase", "_pass"), (*password_patterns, k8s, *define_password), _SOURCE_DOC,
        "A value assigned to a password/passwd/pwd/*_PASS/*_PASSWORD key in config, code, .env/yaml/json/ini/toml or a "
        "Kubernetes env entry. Low-confidence candidate rule. Rejects env/template references, code references/type "
        "names/cipher names in unquoted values, unquoted code syntax (hex constants, pointer and nullable type "
        "annotations, format verbs, comparisons, credential variable names), template placeholders, obvious "
        "examples, hashes/UUIDs, ';'-separated "
        "connection-string contexts, and values outside 4-128 characters. Explicit passphrase fields are supported. Python files and quoted Python shell "
        "heredocs also support bounded os environment-default extraction and exact known-password HMAC matches. "
        "SMTP YAML password scalars with spaces also require sibling host, port and username fields. "
        "These observations do not prove live validity or runtime use.",
        validate=_config_value_ok, context_validate=_assignment_context))
    secret_value = r"[^\s'\"`<>(){}\[\],;]"
    secret_patterns = _assignment_patterns(
        r"(?i:secret[_-]?access[_-]?key|client[_-]?secret|api[_-]?secret|secret[_-]?key)", 12, 128, secret_value)
    # PHP 상수: 이름에 SECRET이 든 것과 WordPress 인증 키·솔트(AUTH_KEY·NONCE_SALT …, wp-config 형식)
    define_secret = _define_patterns(
        r"[A-Z0-9_]*SECRET[A-Z0-9_]*|(?:SECURE_)?AUTH_(?:KEY|SALT)|LOGGED_IN_(?:KEY|SALT)|NONCE_(?:KEY|SALT)", 12, 128)
    out.append(_candidate(
        "idpw-secret-assignment-v1", "Hardcoded secret candidate", "GENERIC_SECRET",
        ("secret", "auth_key", "auth_salt", "logged_in_", "nonce_"), (*secret_patterns, *define_secret), _SOURCE_DOC,
        "A value assigned to a secret_key/client_secret/api_secret/secret_access_key key. Low-confidence candidate rule. "
        "A more specific provider rule matching the same value wins. Rejects references, code refs, placeholders, hashes "
        "and values outside 12-128 characters. Explicit NaverClientID/NaverClientSecret sibling string fields "
        "in valid JSON additionally permit context-bound 8-128 character alphanumeric secret candidates.",
        validate=_secret_value_ok, context_validate=_assignment_context))

    # 3. 위치 인자 로그인 호출: login/authenticate/sign_in("svc", "pw") 와 LDAP bind("cn=…", "pw") 의 두 번째 따옴표 인자 ----
    # connect·auth 는 이벤트·시그널·라우터·소켓 호출(connect("clicked", "on_clicked"))과 겹쳐 오탐이 많아 뺀다. bind 는 첫 인자가
    # LDAP DN(cn=·uid=·ou=·dc=·o=·mail=)일 때만 받는다. 사용자 이름은 지문·식별자에 넣지 않는다(두 번째 인자만 secret).
    # ``.login`` 같은 메서드 호출을 받도록 앞에 '.'을 허용하되, relogin 처럼 이름 앞이 영숫자면 거른다.
    user_arg = r'''["'][^"'\r\n]{1,64}["']'''
    pw_arg = r'''["'](?P<secret>[^"'\r\n]{6,128})["']'''
    login_call = (r'''(?:^|[^A-Za-z0-9_])(?i:login|authenticate|sign[_-]?in)\([ \t]*''' + user_arg
                  + r"[ \t]*,[ \t]*" + pw_arg)
    ldap_bind = (r'''(?:^|[^A-Za-z0-9_])(?i:bind|bind_s|simple_bind|simple_bind_s)\([ \t]*["']'''
                 r'''(?i:cn|uid|ou|dc|o|mail)=[^"'\r\n]{1,128}["'][ \t]*,[ \t]*''' + pw_arg)
    out.append(_candidate(
        "idpw-login-call-v1", "Positional login call password candidate", "GENERIC_PASSWORD",
        ("login", "authenticate", "signin", "sign_in", "bind"), (login_call, ldap_bind), _SOURCE_DOC,
        "A positional login/authenticate/sign_in call, or an LDAP bind with a DN, whose second string literal is the "
        "password, e.g. login(\"svc\", \"...\"). Low-confidence candidate rule. The username (first argument) is not "
        "fingerprinted. Rejects UI strings and i18n (whitespace or a natural-language word), identifiers and code "
        "references, URLs/paths/key=value, route actions, e-mail addresses and anonymous logins, cipher names, "
        "placeholders, examples, hashes and values outside 6-128 characters.",
        validate=_login_value_ok, context_validate=_login_context))

    # 4. 문서·메시지의 한국어 이름표 비밀번호 (영어 password:/pwd: 는 위 설정 룰이 모든 소스에서 맡는다) -----------
    # '암호'는 암호화 방식 이름(암호: AES-256)과 겹쳐 라벨에서 뺀다.
    label = r"비밀번호|패스워드|비번"
    doc_patterns = (
        rf'''(?:{label})[ \t]{{0,16}}[:=][ \t]{{0,16}}["']?(?P<secret>[^\s"'<>]{{6,64}})(?:$|["'\s<>])''',
    )
    out.append(_candidate(
        "idpw-document-credential-v1", "Document/message password candidate (Korean label)", "DOCUMENT_PASSWORD",
        ("비밀번호", "패스워드", "비번"), doc_patterns, _SOURCE_DOC,
        "A Korean password label (비밀번호/패스워드/비번) followed by a value in a document or chat message. Candidate rule, off "
        "by default, and limited to notion/s3/slack/inline sources. The value has no whitespace, is 6-64 characters, mixes "
        "at least two character kinds, and is not a placeholder, example, hash, cipher name or reference. (English "
        "password/pwd labels are handled by the config password rule on all sources.)",
        validate=_document_value_ok, sources=("notion", "s3", "slack", "inline")))
    # 4-1. 저장소 문서(.txt·.md)의 같은 한글 이름표 — 위 규칙과 소스가 겹치지 않는다
    out.append(replace(_candidate(
        "idpw-document-credential-file-v1", "Repository text password candidate (Korean label)", "DOCUMENT_PASSWORD",
        ("비밀번호", "패스워드", "비번"), doc_patterns, _SOURCE_DOC,
        "The Korean password label rule above for plain-text and Markdown files in code repositories. Candidate rule, "
        "limited to repository sources and .txt/.md paths, same value checks.",
        validate=_document_value_ok, sources=_REPOSITORY_SOURCES), match_policy={"path": _TEXT_PATH}))

    # 5. 명령·설정 파일의 비밀번호 자리 -------------------------------------------------------------------------------
    quoted = r"""(?P<secret>[^'\r\n]{4,128})"""
    sql = (r"(?i)\b(?:(?:create|alter)[ \t]+user|grant)\b[^;\r\n]{0,300}?\bidentified[ \t]+(?:with[ \t]+\w+[ \t]+)?by[ \t]+'"
           + quoted + "'",
           r"(?i)\b(?:create|alter)[ \t]+(?:user|role)\b[^;\r\n]{0,200}?\bpassword[ \t]+'" + quoted + "'")
    out.append(_candidate(
        "idpw-sql-password-v1", "SQL user password literal", "GENERIC_PASSWORD", ("identified", "password"), sql,
        "https://dev.mysql.com/doc/refman/8.4/en/create-user.html",
        "A quoted password in SQL account statements: MySQL/MariaDB IDENTIFIED [WITH plugin] BY '...', PostgreSQL "
        "CREATE/ALTER USER|ROLE ... [WITH] PASSWORD '...'. Low-confidence candidate; placeholders, bind markers and "
        "hashes are rejected.", validate=_cli_value_ok))
    word = r"""(?P<secret>[^\s'"$;|&<>`]{4,128})"""
    bare = r"""["']?""" + word + r"""["']?"""
    cli = (r"(?:^|[\s;&|(`])(?:mysql|mysqldump|mysqladmin|mysqlimport|mariadb|mariadb-dump)[ \t][^\r\n|;&]{0,200}?"
           r"[ \t]-p" + word,
           r"\b(?:docker|podman|nerdctl|buildah|skopeo|oras)[ \t]+login\b[^\r\n|;&]{0,200}?[ \t](?:-p|--password)[ \t=]" + bare,
           r"\bsshpass[ \t]+-p[ \t]*" + bare)
    out.append(_candidate(
        "idpw-cli-password-v1", "Command-line password argument", "GENERIC_PASSWORD",
        ("mysql", "mariadb", "login", "sshpass"), cli, "https://dev.mysql.com/doc/refman/8.4/en/connecting.html",
        "A literal password on a command line: mysql-family -p<password> (attached), docker/podman login -p|--password "
        "<password>, sshpass -p <password>. Shell variables and prompts (-p alone) are not candidates.",
        validate=_cli_value_ok))
    redis = (r"(?m)^[ \t]*(?:requirepass|masterauth)[ \t]+" + bare + r"[ \t]*\r?$",
             r"(?i)\bconfig[ \t]+set[ \t]+(?:requirepass|masterauth)[ \t]+" + bare)
    out.append(_candidate(
        "idpw-redis-password-v1", "Redis configuration password", "GENERIC_PASSWORD", ("requirepass", "masterauth"),
        redis, "https://redis.io/docs/latest/operate/oss_and_stack/management/config-file/",
        "requirepass/masterauth directives in redis.conf, or CONFIG SET of the same, with a literal value.",
        validate=_cli_value_ok))
    gradle_name = r"(?m)^[ \t]*(?:password|storePassword|keyPassword)[ \t]+"
    gradle = (gradle_name + r"'(?P<secret>[^'\r\n$]{4,128})'[ \t]*\r?$",
              gradle_name + r'"(?P<secret>[^"\r\n$]{4,128})"[ \t]*\r?$')
    out.append(replace(_candidate(
        "idpw-gradle-password-v1", "Gradle Groovy DSL password", "GENERIC_PASSWORD", ("password",), gradle,
        "https://docs.gradle.org/current/userguide/declaring_repositories.html",
        "Groovy DSL method-call form password '...' / storePassword \"...\" / keyPassword in .gradle files "
        "(repository credentials, Android signingConfigs). Kotlin DSL uses = and is covered by the assignment rule.",
        validate=_cli_value_ok), match_policy={"path": r"(?i)\.gradle$"}))
    # 6. 경로만으로 아는 Java 키 저장소(내용은 열지 않는다 — PKCS#12 경로 규칙과 같다)
    out.append(Definition(
        catalog=CatalogEntry(
            id="java-keystore-file-v1", name="Java keystore file", provider="generic",
            credential_type="KEYSTORE_FILE_CANDIDATE",
            description="A Java/Bouncy Castle keystore file (.jks, .keystore, .bks) found by path; contents are not opened.",
            keywords=(), confidence="low", default_enabled=True, match_strategy="file path",
            source_url="https://docs.oracle.com/en/java/javase/21/docs/specs/man/keytool.html",
            provenance=IDPW_CANDIDATE_PROVENANCE),
        detector_name="CreMoreCandidateJavaKeystoreFile",
        patterns=(PatternDef(expr=r"\b\B", secret_group_index=0),),
        match_policy={"path": r"(?i)(?:^|/)[^/]+\.(?:jks|keystore|bks)$", "path_only": True}))
    return out
