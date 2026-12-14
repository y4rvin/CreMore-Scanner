"""
CreMore가 직접 보내는 소유자 연락의 설정: 회사 SMTP 릴레이 메일과 Slack 봇 메시지(관리자가 대시보드에서 설정)

릴레이 비밀번호와 봇 토큰은 설치 설정에 봉인해 두고 발송할 때(릴레이는 재사용 검사 때도) 연다. 메시지는 관리자가 허용한 곳으로만 간다: 허용
도메인의 메일 주소(Slack DM은 그 주소로 사람을 찾는다)와 관리자가 등록한 Slack 채널. 메시지는 한 줄 제목과 일반
텍스트이고 자격증명 탐지기가 비밀로 읽는 내용은 담지 않으며, 한 사람이 한 시간에 보낼 수 있는 받는 사람은
``HOURLY_RECIPIENTS``명까지다. 발송하는 service는 발송·실패마다 채널·템플릿·개수와 받는 사람·텍스트의 키 digest를
감사 기록으로 남기고(메시지를 가진 조사자가 CreMore에서 왔는지 확인할 수 있다), 텍스트와 주소 자체는 남기지 않는다.
사람들이 콘솔을 여는 주소는 설치의 PUBLIC_HOST에서 만들며(cremore.config.public_host), CreMore가 보내는 메시지의 링크는
이 주소로 시작한다. 봇은 CreMore의
탐지 알림(cremore/service/alert_delivery_service.py)도 contact_delivery_engine의 ``post_slack``으로 등록 채널에 올린다.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import ipaddress
import json
import logging
import re
from urllib.parse import urlsplit

from cremore.config import CONTACT_HOURLY_RECIPIENTS, public_host
from cremore.engine.secretstore.sealing_engine import SealedSecretError, seal_fields, unseal
from cremore.engine.secretstore.sealing_key_engine import sealing_keys
from cremore.utils.failure import FailureReason
from cremore.utils.logger import STACK_ONLY
from cremore.utils.text import unsafe_text

logger = logging.getLogger(__name__)

SETTING_KEY = "contact_delivery"
BUDGET_PREFIX = "contact_budget:"
LOCK_KEY = "contact-delivery:lock"
CHANNELS = ("mail", "slack")
SECURITY = ("starttls", "tls", "none")  # "none": TLS 없는 내부 릴레이, 회사의 선택
MAX_RECIPIENTS = 20
MAX_DOMAINS = MAX_SLACK_CHANNELS = 50
HOURLY_RECIPIENTS = CONTACT_HOURLY_RECIPIENTS  # 채널과 상관없이 한 사람당
# 봇에 필요한 권한: 글 올리기(chat:write), DM 열기(im:write), 메일로 사람 찾기(users:read.email), 담당자 연락을 채널로
# 보내기 전 채널의 공개·공유 여부 읽기(channels:read, groups:read). 마지막 둘이 없어도 DM은 되고 채널 알림만
# 멈춘다(SLACK_SCOPE_MISSING).
SLACK_SCOPES = ("chat:write", "im:write", "users:read.email", "channels:read", "groups:read")

_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_DOMAIN = re.compile(rf"(?=.{{1,253}}\Z){_LABEL}(?:\.{_LABEL})+")
_HOST = re.compile(rf"(?=.{{1,253}}\Z){_LABEL}(?:\.{_LABEL})*")
_LOCAL = re.compile(r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*")
_SLACK_TOKEN = re.compile(r"(?:xoxb-|xoxe\.xoxb-)[A-Za-z0-9-]{10,250}")
SLACK_USER = re.compile(r"[UW][A-Z0-9]{8,12}")
_SLACK_CHANNEL = re.compile(r"[CG][A-Z0-9]{8,12}|#[a-z0-9][a-z0-9._-]{0,79}")


class ContactError(Exception):
    """연락 설정·발송 오류: 오류 코드, 응답할 실패 분류, Slack이 요구한 대기(초)"""

    def __init__(self, code: str, reason: FailureReason = FailureReason.INVALID, retry_after: int | None = None) -> None:
        super().__init__(code)
        # retry_after: Slack의 429가 알려 준 대기 초(알려 줬을 때만)
        self.code, self.reason, self.retry_after = code, reason, retry_after


def _address(value) -> str:
    """일반 메일 주소 하나, 도메인은 소문자로"""
    if not isinstance(value, str) or len(value) > 254 or unsafe_text(value):
        raise ContactError("CONTACT_ADDRESS_INVALID")
    local, at, domain = value.strip().rpartition("@")
    domain = domain.lower()
    if not at or len(local) > 64 or not _LOCAL.fullmatch(local) or not _DOMAIN.fullmatch(domain):
        raise ContactError("CONTACT_ADDRESS_INVALID")
    return f"{local}@{domain}"


def address(value) -> str:
    """
    CreMore가 보내는 형식의 일반 메일 주소 하나(아니면 ContactError): ASCII, 도메인은 소문자

    Args:
        value: 메일 주소

    Returns:
        str: 정규화한 주소

    Examples:
        "Kim@Example.COM" -> "Kim@example.com"
    """
    return _address(value)


def saved_setup(repo) -> dict:
    """
    저장된 연락 설정(봉인된 비밀 포함)

    Args:
        repo: 저장소

    Returns:
        dict: 저장된 값, 없으면 {}
    """
    value = (repo.get_setting(SETTING_KEY) or {}).get("value")
    return value if isinstance(value, dict) else {}


def public(repo) -> dict:
    """
    관리자에게 보이는 설정: 비밀번호·토큰은 보이지 않고 저장 여부만 알린다

    Args:
        repo: 저장소

    Returns:
        dict: mail·slack·allowed_domains·console_url·slack_scopes·hourly_recipients
    """
    saved = saved_setup(repo)
    mail, slack = saved.get("mail"), saved.get("slack")
    return {
        "mail": {**{key: mail.get(key) for key in ("host", "port", "security", "username", "from_address", "from_name")},
                 "password_saved": bool(mail.get("sealed"))} if mail else None,
        "slack": {"token_saved": True, "allowed_channels": list(slack.get("allowed_channels") or [])} if slack else None,
        "allowed_domains": list(saved.get("allowed_domains") or []),
        "console_url": console_address(),
        "slack_scopes": list(SLACK_SCOPES),
        "hourly_recipients": HOURLY_RECIPIENTS,
    }


def channels(repo) -> dict:
    """
    연락 창에 필요한 것: CreMore가 직접 보내는 채널과 보낼 수 있는 곳

    Args:
        repo: 저장소

    Returns:
        dict: mail·slack(설정 여부)·allowed_domains·allowed_channels·console_url
    """
    saved = saved_setup(repo)
    return {"mail": bool(saved.get("mail")), "slack": bool(saved.get("slack")),
            "allowed_domains": list(saved.get("allowed_domains") or []),
            "allowed_channels": list((saved.get("slack") or {}).get("allowed_channels") or []),
            "console_url": console_address()}


def prepare(repo, settings, body) -> tuple[dict, dict, str]:
    """
    새 설정을 검사하고 비밀을 봉인함(설정 잠금 밖에서 — 봉인 키 읽기는 KMS를 부를 수 있다). 빈 비밀은 그 비밀이 아직 맞는
    경우에만 저장된 것을 유지한다

    Args:
        repo: 저장소
        settings: 설정 (봉인 키)
        body: 새 설정 (mail·slack·allowed_domains, 콘솔 주소는 PUBLIC_HOST에서 오므로 받지 않는다)

    Returns:
        tuple: (읽었던 저장 값, 저장할 새 값, 감사 메모: 비밀을 뺀 값과 늘고 준 도메인·채널, 880자를 넘으면 남은 변경 개수).
            호출자는 설정 잠금 안에서 저장 값이 읽었던 그대로인지 확인하고 새 값과 감사를 함께 쓴다
    """
    if not isinstance(body, dict):
        raise ContactError("CONTACT_SETTINGS_INVALID")
    saved = saved_setup(repo)
    domains = _names(body.get("allowed_domains", []), MAX_DOMAINS, "CONTACT_DOMAINS_INVALID",
                     lambda item: item.strip().lower(), _DOMAIN.fullmatch)
    try:
        mail, mail_secret = _mail_setup(body.get("mail"), saved.get("mail"), settings)
        slack, slack_secret = _slack_setup(body.get("slack"), saved.get("slack"), settings)
    except ContactError:
        raise
    except Exception as exc:  # 키 저장소(KMS 등)가 응답하지 않음: 500이 아니라 나중에 다시 시도하게 한다
        logger.warning("save: key store unavailable: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        raise ContactError("CONTACT_SECRET_UNAVAILABLE", FailureReason.UNAVAILABLE) from None
    if mail and not domains:
        raise ContactError("CONTACT_DOMAINS_REQUIRED")  # 메일은 관리자가 허용한 도메인으로만 간다
    # 감사 기록을 읽는 사람이 넓어진 설정을 알아보는 데 필요한 것: 비밀을 뺀 모든 값
    before_domains, before_channels = set(saved.get("allowed_domains") or []), set((saved.get("slack") or {}).get("allowed_channels") or [])
    channels_now = set((slack or {}).get("allowed_channels") or [])
    parts = [f"mail={mail['host']}:{mail['port']}/{mail['security']} from={mail['from_address']}" if mail else "mail=off",
             f"slack={'on' if slack else 'off'}", f"mail_secret={mail_secret}", f"slack_secret={slack_secret}",
             *(f"+{item}" for item in sorted(set(domains) - before_domains)),
             *(f"-{item}" for item in sorted(before_domains - set(domains))),
             *(f"+{item}" for item in sorted(channels_now - before_channels)),
             *(f"-{item}" for item in sorted(before_channels - channels_now))]
    note, left = "", len(parts)
    for part in parts:
        if len(note) + len(part) > 880:
            break  # 긴 목록은 보이지 않은 변경 개수로 끝난다
        note, left = f"{note} {part}".lstrip(), left - 1
    return saved, {"mail": mail, "slack": slack, "allowed_domains": domains}, note + (f" (+{left} more)" if left else "")


def _console_url(value) -> str | None:
    """콘솔 주소를 ``scheme://host[:port]``로 정규화(http·https는 회사의 선택), 비었으면 None"""
    if value is None or value == "":
        return None
    if not isinstance(value, str) or len(value) > 200 or unsafe_text(value):
        raise ContactError("CONTACT_CONSOLE_URL_INVALID")
    try:
        parts = urlsplit(value.strip())
        port = parts.port
    except ValueError:
        logger.debug("_console_url: handled exception", exc_info=True, extra=STACK_ONLY)
        raise ContactError("CONTACT_CONSOLE_URL_INVALID") from None
    host = parts.hostname or ""
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if (parts.scheme not in ("http", "https") or parts.username is not None or parts.password is not None
            or parts.path not in ("", "/") or parts.query or parts.fragment or value.strip().endswith(("?", "#"))
            or not (literal or _HOST.fullmatch(host))):
        raise ContactError("CONTACT_CONSOLE_URL_INVALID")
    name = f"[{host}]" if literal and literal.version == 6 else host
    return f"{parts.scheme}://{name}" + (f":{port}" if port is not None else "")


def console_address() -> str | None:
    """
    CreMore가 보내는 모든 링크가 시작하는 콘솔 주소(https://<PUBLIC_HOST>)

    Returns:
        str | None: 콘솔 주소, 혼자 쓰는 설치(PUBLIC_HOST 없음)이거나 형식이 틀린 값이면 None

    Examples:
        PUBLIC_HOST=cremore.example.com -> "https://cremore.example.com"
    """
    host = public_host()
    try:
        return _console_url(f"https://{host}") if host else None
    except ContactError as exc:
        logger.debug("console_address: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return None


def _names(value, limit: int, code: str, clean, valid) -> list[str]:
    """문자열 목록을 정리해 정렬·중복 제거하고 검사(어기면 ContactError(code))"""
    if not isinstance(value, list) or len(value) > limit or any(not isinstance(item, str) for item in value):
        raise ContactError(code)
    out = sorted({clean(item) for item in value})
    if any(not valid(item) for item in out):
        raise ContactError(code)
    return out


def mail_configuration(value) -> dict:
    """
    저장·발송이 함께 쓰는 SMTP 설정 검사와 정규화(비밀은 다루지 않는다)

    Args:
        value: 관리자가 입력했거나 저장소에서 읽은 메일 설정.

    Returns:
        dict: 검사를 마친 SMTP 필드, 잘못되면 ContactError.
    """
    if not isinstance(value, dict):
        raise ContactError("CONTACT_MAIL_INVALID")
    host, port, security = value.get("host"), value.get("port", 587), value.get("security", "starttls")
    username, name = value.get("username") or "", value.get("from_name") or ""
    if (not isinstance(host, str) or not _HOST.fullmatch(host.strip().lower()) or type(port) is not int
            or not 1 <= port <= 65535 or security not in SECURITY
            # smtplib는 계정과 비밀번호를 ASCII로만 보낸다
            or not isinstance(username, str) or len(username) > 256 or not username.isascii() or unsafe_text(username)
            or not isinstance(name, str) or len(name) > 100 or unsafe_text(name)):
        raise ContactError("CONTACT_MAIL_INVALID")
    host, sender = host.strip().lower(), _address(value.get("from_address"))
    return {"host": host, "port": port, "security": security, "username": username, "from_address": sender,
            "from_name": name.strip()}


def _mail_authority(value: dict) -> str:
    """
    검사한 SMTP 설정의 인증 주체(저장 키·채널도 묶는다)

    Args:
        value: mail_configuration으로 검사한 SMTP 설정.

    Returns:
        str: 암호문 안에 넣고 비교할 정규 JSON 문자열.
    """
    return json.dumps({"setting": SETTING_KEY, "channel": "mail",
                       **{key: value[key] for key in ("host", "port", "security", "username")}},
                      sort_keys=True, separators=(",", ":"))


def opened_mail(settings, value) -> dict:
    """
    SMTP 설정을 다시 검사하고 같은 인증 주체에 봉인된 비밀번호만 연다

    1. 설정을 검사한다. 계정 없는 내부 릴레이는 비밀을 열지 않는다.
    2. 인증 주체와 비밀번호를 함께 검사한다. 주체를 기록하지 않은 예전 비밀은 다시 입력해야 한다.
    3. 실패는 기존 연락 오류로 바꾸고 복호화한 묶음은 항상 비운다.

    Args:
        settings: 제어 봉인 키를 제공하는 설치 설정.
        value: 저장된 SMTP 설정(봉인된 비밀번호 포함).

    Returns:
        dict: password 필드, 계정이 없으면 빈 사전. 열 수 없으면 ContactError.
    """
    cfg = mail_configuration(value)
    if not cfg["username"]:
        return {}
    secret = {}
    try:
        secret = unseal(sealing_keys(settings), value.get("sealed"))
        password = secret.get("password")
        if (secret.get("smtp_authority") != _mail_authority(cfg)
                or not isinstance(password, str) or not password or len(password) > 1024
                or not password.isascii() or unsafe_text(password)):
            raise SealedSecretError("CONTACT_MAIL_AUTHORITY_MISMATCH")
        return {"password": password}
    except SealedSecretError:
        logger.warning("opened_mail: sealed secret cannot be opened", exc_info=True, extra=STACK_ONLY)
        raise ContactError("CONTACT_SECRET_UNAVAILABLE", FailureReason.CONFLICT) from None
    except Exception as exc:
        logger.warning("opened_mail: key store unavailable: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        raise ContactError("CONTACT_SECRET_UNAVAILABLE", FailureReason.UNAVAILABLE) from None
    finally:
        secret.clear()


def _mail_setup(value, before, settings) -> tuple[dict | None, str]:
    """메일 설정을 검사하고 비밀번호를 봉인. (설정, 비밀 처리: none·replaced·kept)"""
    if value is None:
        return None, "none"
    cfg = mail_configuration(value)
    username, password = cfg["username"], value.get("password") or ""
    if (not isinstance(password, str) or len(password) > 1024 or not password.isascii() or unsafe_text(password)):
        raise ContactError("CONTACT_MAIL_INVALID")
    sealed, kept = None, "none"
    if username and password:
        sealed = seal_fields(sealing_keys(settings), {"password": password, "smtp_authority": _mail_authority(cfg)})
        kept = "replaced"
    elif username:
        # 인접 필드와 암호문 안의 주체를 모두 검사한다. 예전 비밀에 현재 DB 값을 조용히 묶으면 이미 바뀐 목적지를
        # 승인하게 되므로, 주체 없는 비밀도 새 비밀번호를 요구한다.
        if not isinstance(before, dict) or not before.get("sealed"):
            raise ContactError("CONTACT_MAIL_PASSWORD_REQUIRED")
        try:
            if _mail_authority(mail_configuration(before)) != _mail_authority(cfg):
                raise ContactError("CONTACT_MAIL_PASSWORD_REQUIRED")
            opened_mail(settings, {**cfg, "sealed": before["sealed"]}).clear()
        except ContactError as exc:
            logger.debug("_mail_setup: retained password rejected", exc_info=True, extra=STACK_ONLY)
            if exc.reason != FailureReason.UNAVAILABLE:
                raise ContactError("CONTACT_MAIL_PASSWORD_REQUIRED") from None
            raise
        sealed, kept = before["sealed"], "kept"
    return {**cfg, "sealed": sealed}, kept


def _slack_setup(value, before, settings) -> tuple[dict | None, str]:
    """Slack 설정을 검사하고 봇 토큰을 봉인. (설정, 비밀 처리: none·replaced·kept)"""
    if value is None:
        return None, "none"
    if not isinstance(value, dict):
        raise ContactError("CONTACT_SLACK_INVALID")
    listed = _names(value.get("allowed_channels", []), MAX_SLACK_CHANNELS, "CONTACT_SLACK_CHANNELS_INVALID",
                    lambda item: item.strip(), _SLACK_CHANNEL.fullmatch)
    token = value.get("token")
    if token:
        if not isinstance(token, str) or not _SLACK_TOKEN.fullmatch(token):
            raise ContactError("CONTACT_SLACK_TOKEN_INVALID")  # 일반/회전형 봇 토큰만 받는다
        return {"sealed": seal_fields(sealing_keys(settings), {"token": token}), "allowed_channels": listed}, "replaced"
    if before and before.get("sealed"):
        return {**before, "sealed": before["sealed"], "allowed_channels": listed}, "kept"
    raise ContactError("CONTACT_SLACK_TOKEN_REQUIRED")


def recipients(channel: str, to, domains, slack_channels=()) -> list[str]:
    """
    보낼 받는 사람 목록: 허용 도메인의 메일 주소, Slack이면 사용자 ID와 등록한 채널도

    Args:
        channel: "mail" 또는 "slack"
        to: 받는 사람 목록 (1~MAX_RECIPIENTS개)
        domains: 허용 도메인
        slack_channels: 등록한 Slack 채널

    Returns:
        list[str]: 정규화하고 중복을 뺀 받는 사람, 허용되지 않은 곳이 있으면 ContactError
    """
    if not isinstance(to, list) or not 1 <= len(to) <= MAX_RECIPIENTS:
        raise ContactError("CONTACT_RECIPIENTS_INVALID")
    out = []
    for item in to:
        if channel == "slack" and isinstance(item, str) and not unsafe_text(item) and SLACK_USER.fullmatch(item.strip()):
            target = item.strip()
        elif channel == "slack" and isinstance(item, str) and _SLACK_CHANNEL.fullmatch(item.strip()):
            target = item.strip()
            if target not in slack_channels:
                raise ContactError("CONTACT_RECIPIENT_NOT_ALLOWED")
        else:
            target = _address(item)
            if target.rpartition("@")[2] not in domains:
                raise ContactError("CONTACT_RECIPIENT_NOT_ALLOWED")
        if target not in out:
            out.append(target)
    return out


def reserve(repo, actor: str, count: int, now: _dt.datetime) -> None:
    """
    받는 사람 ``count``명을 이 사람의 이번 시간 예산에서 쓰거나 거절(CONTACT_RATE_LIMITED)

    릴레이와 봇은 회사의 것이라 한 사람이 보내는 양을 제한한다.

    Args:
        repo: 저장소
        actor: 보내는 사람
        count: 받는 사람 수
        now: 현재 시각
    """
    from cremore.engine.store.settings_store import locked_settings

    if repo.get_setting(LOCK_KEY) is None:
        repo.claim_slot(LOCK_KEY, 0, "system:contact")  # 없을 때만 넣는다: 동시에 처음 쓰는 쪽들도 뒤에는 모두 이 행을 찾는다
    key = BUDGET_PREFIX + hashlib.sha256(actor.encode("utf-8")).hexdigest()[:32]
    hour = now.astimezone(_dt.UTC).strftime("%Y-%m-%dT%H")
    with locked_settings(repo, setting_key=LOCK_KEY) as bound:
        value = (bound.get_setting(key) or {}).get("value") or {}
        sent = int(value.get("sent", 0)) if value.get("hour") == hour else 0
        if sent + count > HOURLY_RECIPIENTS:
            logger.warning("[!] contact send refused: CONTACT_RATE_LIMITED")
            raise ContactError("CONTACT_RATE_LIMITED", FailureReason.RATE_LIMITED)
        bound.put_setting(key, {"hour": hour, "sent": sent + count}, "system:contact")
