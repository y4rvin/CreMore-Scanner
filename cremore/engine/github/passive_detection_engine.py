"""
크기 제한 안에서 오프라인으로 하는 GitHub 문맥 파싱 (인증하지 않고 발급을 추정하지 않는다)

webhook secret 설정, 러너 등록·제거 명령(config.sh·config.cmd), GHES 관리 콘솔 curl 명령에서 비밀 값만 꺼낸다.
"""

from __future__ import annotations

import base64
import binascii
import json
import logging
import re
from urllib.parse import urlsplit

from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

WEBHOOK = "github-webhook-secret-context-v1"
REGISTRATION = "github-runner-registration-context-v1"
REMOVAL = "github-runner-removal-context-v1"
MANAGEMENT = "github-ghes-management-password-context-v1"
RULES = frozenset({WEBHOOK, REGISTRATION, REMOVAL, MANAGEMENT})

# 따옴표 안의 공백·문장부호도 값이다. SaaS·클라우드가 정한 토큰 문자 집합이 아니다
LITERAL = r'''(?:"(?:[^"\\\r\n]|\\[^\r\n]){1,1000}"|'[^'\r\n]{1,1000}'|[^\s"'`,;{}\[\]\\]{1,1000})'''
WEBHOOK_PATTERN = (
    r'''(?:^|[^A-Za-z0-9_.-])(?i:github[_-](?:app[_-])?webhook[_-]secret)["']?[ \t]{0,16}[:=][ \t]{0,16}'''
    + r"(?P<secret>" + LITERAL + r''')(?:$|[\s,;}\]])'''
)
RUNNER_PATTERN = (
    r'''(?:^|[ \t;|&])(?P<secret>(?:\./|\.\\)?config\.(?:sh|cmd)[ \t][^\r\n;|&]{1,1000})(?:$|[\r\n;|&])'''
)
MANAGEMENT_PATTERN = (
    r'''(?:^|[ \t;|&])(?P<secret>curl(?:\.exe)?[ \t][^\r\n;|&]{1,1000})(?:$|[\r\n;|&])'''
)
_WORD = re.compile(r'''"(?:[^"\\\r\n]|\\[^\r\n]){0,1000}"|'[^'\r\n]{0,1000}'|[^\s"']{1,1000}''')
_NAME = re.compile(r"[A-Za-z0-9_.@-]{1,128}\Z")
_PATH = re.compile(r"/[A-Za-z0-9_.-]{1,100}(?:/[A-Za-z0-9_.-]{1,100})?/?\Z")


def literal(raw: bytes) -> bytes | None:
    """
    가린 값·설정 참조 값을 거른 리터럴 값 (엔트로피나 길이를 요구하지 않는다)

    Args:
        raw: 매칭된 값 바이트 (따옴표 포함 가능)

    Returns:
        bytes | None: 값, 가린 값·참조·제어 문자가 있으면 None

    Examples:
        b'"s3cr3t"' -> b's3cr3t'
        b'"${WEBHOOK_SECRET}"' -> None
    """
    try:
        text = raw.decode("utf-8")
        if text.startswith('"'):
            text = json.loads(text)
        elif text.startswith("'"):
            if not text.endswith("'"):
                return None
            text = text[1:-1]
        return _value(text)
    except (ValueError, UnicodeError):
        logger.debug("literal: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return None


def _value(text: str) -> bytes | None:
    """값 텍스트 확인 (빈 값·가림 표시·변수 참조·제어 문자면 None)"""
    if not isinstance(text, str) or not text or len(text.encode()) > 1000:
        return None
    if (not text.strip() or set(text) <= {"*", "•"} or "****" in text or "••••" in text
            or text.startswith(("$", "{{", "<")) or re.fullmatch(r"%[A-Za-z0-9_]{1,128}%", text)
            or text.lower().startswith(("process.env", "os.environ", "self.", "this."))
            or any(ord(c) < 32 for c in text)):
        return None
    return text.encode("utf-8")


def _words(raw: bytes) -> list[str] | None:
    """셸 명령 한 줄을 낱말로 (따옴표를 벗기고, 형식이 이상하면 None)"""
    if len(raw) > 1100:
        return None
    try:
        text = raw.decode("utf-8")
        words, end = [], 0
        for match in _WORD.finditer(text):
            if text[end:match.start()].strip() or (end and match.start() == end):
                return None
            word = match.group()
            words.append(word[1:-1] if word.startswith(('"', "'")) else word)
            end = match.end()
        return words if not text[end:].strip() and len(words) <= 100 else None
    except UnicodeError:
        logger.debug("_words: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return None


def _option(words: list[str], *names: str) -> str | None:
    """옵션 값 하나 (옵션이 정확히 한 번 나와야 한다)"""
    found = []
    for index, word in enumerate(words):
        if word in names:
            if index + 1 >= len(words) or words[index + 1].startswith("--"):
                return None
            found.append(words[index + 1])
        elif any(word.startswith(name + "=") for name in names):
            found.append(word.split("=", 1)[1])
    return found[0] if len(found) == 1 else None


def runner(raw: bytes, *, remove: bool) -> bytes | None:
    """
    러너 config 명령에서 --token 값을 꺼냄

    --url은 github.com 또는 ghe.com의 https 조직·저장소 경로여야 한다.

    Args:
        raw: 매칭된 명령 바이트
        remove: 제거 명령(config.sh remove)인지

    Returns:
        bytes | None: 토큰 값, 형식이 아니면 None
    """
    words = _words(raw)
    if not words or words[0] not in {"./config.sh", "config.sh", ".\\config.cmd", "config.cmd"}:
        return None
    action = len(words) > 1 and words[1] == "remove"
    if action != remove or ("remove" in words[2:]):
        return None
    target, token = _option(words, "--url"), _option(words, "--token")
    if not target or not token:
        return None
    try:
        url = urlsplit(target)
        cloud_host = url.hostname == "github.com" or re.fullmatch(
            r"[a-z0-9][a-z0-9-]{0,62}\.ghe\.com", url.hostname or "")
        if (url.scheme != "https" or not cloud_host or url.port not in (None, 443)
                or url.username or url.password or url.query or url.fragment or not _PATH.fullmatch(url.path)):
            return None
    except ValueError:
        logger.debug("runner: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return None
    return _value(token)


def registration(raw: bytes) -> bool:
    """
    러너 등록 명령으로 읽히는지

    Args:
        raw: 매칭된 명령 바이트

    Returns:
        bool: --url·--token이 형식에 맞는 등록 명령이면 True
    """
    return runner(raw, remove=False) is not None


def removal(raw: bytes) -> bool:
    """
    러너 제거 명령으로 읽히는지

    Args:
        raw: 매칭된 명령 바이트

    Returns:
        bool: --url·--token이 형식에 맞는 제거(remove) 명령이면 True
    """
    return runner(raw, remove=True) is not None


def management(raw: bytes) -> tuple[bytes, str] | None:
    """
    GHES 관리 콘솔(포트 8443, /manage) curl 명령에서 비밀번호를 꺼냄

    -u/--user 또는 Authorization: Basic 헤더 가운데 하나만 받는다.

    Args:
        raw: 매칭된 명령 바이트

    Returns:
        tuple | None: (비밀번호, 'root'(api_key 사용자) 또는 'named_user'), 형식이 아니면 None
    """
    words = _words(raw)
    if not words or words[0] not in {"curl", "curl.exe"}:
        return None
    urls = [word for word in words if word.startswith(("https://", "http://"))]
    if len(urls) != 1:
        return None
    try:
        url = urlsplit(urls[0])
        if (url.scheme != "https" or url.port != 8443 or not url.hostname or url.username or url.password
                or url.fragment or not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", url.hostname)
                or not (url.path == "/manage" or url.path.startswith("/manage/"))):
            return None
    except ValueError:
        logger.debug("management: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return None
    pair = _option(words, "-u", "--user")
    headers = [words[i + 1] for i, word in enumerate(words[:-1]) if word in {"-H", "--header"}
               and words[i + 1].lower().startswith("authorization:")]
    if headers:
        if any(word in {"-u", "--user"} or word.startswith("--user=") for word in words) or len(headers) != 1:
            return None
        match = re.fullmatch(r"(?i:Authorization:[ \t]{0,8}Basic)[ \t]{1,8}([A-Za-z0-9+/]{4,1000}={0,2})", headers[0])
        if not match:
            return None
        try:
            pair = base64.b64decode(match[1], validate=True).decode("utf-8")
        except (ValueError, UnicodeError, binascii.Error):
            logger.debug("management: operation could not complete", exc_info=True, extra=STACK_ONLY)
            return None
    if not pair or ":" not in pair:
        return None
    username, password = pair.split(":", 1)
    value = _value(password)
    if not _NAME.fullmatch(username) or value is None:
        return None
    return value, "root" if username == "api_key" else "named_user"


def management_valid(raw: bytes) -> bool:
    """
    GHES 관리 콘솔 비밀번호가 담긴 명령으로 읽히는지

    Args:
        raw: 매칭된 명령 바이트

    Returns:
        bool: management가 비밀번호를 꺼낼 수 있으면 True
    """
    return management(raw) is not None


def webhook_valid(raw: bytes) -> bool:
    """
    webhook secret 리터럴 값으로 읽히는지

    Args:
        raw: 매칭된 값 바이트 (따옴표 포함 가능)

    Returns:
        bool: 가린 값·변수 참조가 아닌 리터럴이면 True
    """
    return literal(raw) is not None


def material(rule: str, raw: bytes) -> tuple[bytes, dict[str, str]] | None:
    """
    탐지 규칙별로 대조할 비밀 값과 문맥 fact를 꺼냄

    Args:
        rule: 탐지 규칙 ID (RULES 중 하나)
        raw: 매칭된 바이트

    Returns:
        tuple | None: (값, 문맥 fact), 꺼내지 못하면 None
    """
    if rule == WEBHOOK:
        value = literal(raw)
        return (value, {}) if value is not None else None
    if rule in {REGISTRATION, REMOVAL}:
        remove = rule == REMOVAL
        value = runner(raw, remove=remove)
        return (value, {"github_runner_action": "removal" if remove else "registration"}) if value else None
    if rule == MANAGEMENT:
        result = management(raw)
        return (result[0], {"github_management_principal": result[1]}) if result else None
    return None


_INSTALLATION_APP_ID = re.compile(r"[1-9][0-9]{0,19}")

def installation_token_app_id(token):
    """
    ghs_APPID_JWT 토큰에 적힌 APPID (JWT 자체는 읽지 않는다)

    GitHub는 이 JWT를 클라이언트 앱이 검증할 수 없고 검증해서도 안 된다고 한다. 그래서 APPID는 토큰 글자가 말하는
    값일 뿐이며, 토큰이 주장하는 App이지 검증된 발급자가 아니다.

    Args:
        token: 발견한 토큰 (메모리에서만 다룬다)

    Returns:
        str | None: APPID, 형식이 아니면 None
    """
    if not isinstance(token, str) or not token.startswith("ghs_"):
        return None
    app_id, _, rest = token[4:].partition("_")
    return app_id if _INSTALLATION_APP_ID.fullmatch(app_id) and rest.count(".") == 2 else None


def installation_issuer_facts(facts: dict, secret: bytes, match: bytes, key: bytes) -> None:
    """
    ghs_APPID_JWT 설치 토큰이 주장하는 App ID를 facts에 더함 (형식이 아니면 그대로 둔다)

    Args:
        facts: 탐지 결과의 issuer_comparison
        secret: 발견한 토큰 바이트
        match: 탐지기가 잡은 전체 일치 (쓰지 않는다)
        key: 설치 지문 키 (쓰지 않는다)
    """
    if app_id := installation_token_app_id(secret.decode("utf-8", "replace")):
        facts["github_installation_app_id"] = app_id
