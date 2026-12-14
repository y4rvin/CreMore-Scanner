"""
연락 발송: 저장된 SMTP 릴레이·Slack 봇으로 메일과 메시지를 보낸다

1. message: 제목·본문이 일반 텍스트이고 탐지기가 자격증명으로 읽는 내용이 없는지 검사한다
2. send: 저장된 채널 설정으로 메일 또는 Slack 메시지를 보낸다
    2-1. 봉인된 비밀(릴레이 비밀번호·봇 토큰)을 연다
    2-2. 메일은 SMTP 릴레이로, Slack은 받는 사람마다 메시지를 보낸다
    2-3. 호출이 끝나면 연 비밀을 지운다

릴레이 비밀번호와 봇 토큰은 보내는 호출 동안만 열고 끝나면 지운다.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import smtplib
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager

from cremore.config import CONTACT_SEND_BUDGET_SECONDS as SEND_SECONDS
from cremore.engine.alert import provider_channel_engine as channel_providers
from cremore.engine.governance.contact_setting_store import (
    CHANNELS,
    SLACK_USER,
    ContactError,
    mail_configuration,
    opened_mail,
    saved_setup,
)
from cremore.engine.secretstore.sealing_engine import SealedSecretError, unseal
from cremore.engine.secretstore.sealing_key_engine import sealing_keys
from cremore.utils.failure import FailureReason
from cremore.utils.logger import STACK_ONLY
from cremore.utils.mailer import Mailer, MailError
from cremore.utils.slack import Slack, SlackError
from cremore.utils.text import unsafe_text

logger = logging.getLogger(__name__)

SUBJECT_MAX = 200


BODY_MAX = 4000


_DIGEST_CONTEXT = b"cremore-contact-digest-v1"


def message(channel: str, subject, body, contains_credential: Callable[[str], bool]) -> tuple[str, str]:
    """
    보낼 제목(메일)과 본문: 일반 텍스트, 길이 제한, 탐지기가 비밀로 읽는 내용 없음

    Args:
        channel: "mail" 또는 "slack" (slack이면 제목을 쓰지 않는다)
        subject: 메일 제목 (한 줄, SUBJECT_MAX자 이하)
        body: 본문 (BODY_MAX자 이하)
        contains_credential: 텍스트에 자격증명이 있는지 보는 함수

    Returns:
        tuple[str, str]: (제목, 본문), 맞지 않으면 ContactError
    """
    if not isinstance(body, str) or not body.strip() or len(body) > BODY_MAX or unsafe_text(body.replace("\t", " "), newlines=True):
        raise ContactError("CONTACT_MESSAGE_INVALID")
    if channel == "mail":
        # "=?": 인코딩된 단어. 메일 클라이언트는 이 검사를 지나 디코딩한 글자를 보여 준다
        if (not isinstance(subject, str) or not subject.strip() or len(subject) > SUBJECT_MAX or unsafe_text(subject)
                or "=?" in subject):
            raise ContactError("CONTACT_SUBJECT_INVALID")
        subject = subject.strip()
    else:
        subject = ""
    if contains_credential(f"{subject}\n{body}"):
        raise ContactError("TEXT_CONTAINS_CREDENTIAL")
    return subject, body.strip()


def fingerprints(settings, to: list[str], subject: str, body: str) -> tuple[str, str]:
    """
    감사 기록용 받는 사람·텍스트의 키 digest

    조사자가 가진 메시지가 CreMore에서 왔는지 확인할 수 있게 하되, 받는 사람과 텍스트는 드러내지 않는다.

    Args:
        settings: 설정 (지문 키)
        to: 받는 사람
        subject: 제목
        body: 본문

    Returns:
        tuple[str, str]: (받는 사람 digest, 텍스트 digest), 각각 16진수 16자
    """
    key = hmac.new(settings.fingerprint_key_bytes, _DIGEST_CONTEXT, hashlib.sha256).digest()

    def mark(text: str) -> str:
        return hmac.new(key, text.encode("utf-8"), hashlib.sha256).hexdigest()[:16]

    return mark("\n".join(sorted(to))), mark(f"{subject}\n{body}")


def send(repo, settings, channel: str, to: list[str], subject: str, body: str, *, smtp=None, smtp_ssl=None,
         http_client_factory=None, slack_blocks: list[dict] | None = None) -> dict:
    """
    검사를 마친 ``to``·``subject``·``body``(``recipients``·``message`` 참고)를 보냄

    비밀은 여기서 열고 호출이 끝나면 지운다.

    Args:
        repo: 저장소
        settings: 설정 (봉인 키)
        channel: "mail" 또는 "slack"
        to: 받는 사람
        subject: 제목
        body: 본문
        slack_blocks: Slack이면 함께 보낼 Block Kit 블록 (없으면 글만 보낸다)
        smtp, smtp_ssl, http_client_factory: smtplib·httpx 대신 쓸 연결 생성기 (없으면 기본)

    Returns:
        dict: {"delivered": [...], "failed": [{"to", "code"}]}
    """
    cfg = saved_setup(repo).get(channel) if channel in CHANNELS else None
    if not cfg:
        raise ContactError("CONTACT_CHANNEL_NOT_SET_UP", FailureReason.CONFLICT)
    # 2-1. 봉인된 비밀을 이 호출 동안만 연다
    if channel == "mail":
        cfg = {**mail_configuration(cfg), "sealed": cfg.get("sealed")}
        secret = opened_mail(settings, cfg)
    else:
        secret = opened(settings, cfg)
    try:
        # 2-2. 채널에 맞는 방법으로 보낸다
        if channel == "mail":
            try:
                return Mailer.send(cfg, secret.get("password", ""), to, subject, body, smtp or smtplib.SMTP,
                                   smtp_ssl or smtplib.SMTP_SSL)
            except MailError as exc:
                logger.debug("send: handled exception", exc_info=True, extra=STACK_ONLY)
                raise ContactError(exc.code, exc.reason) from None
        with Slack.client(http_client_factory) as client:
            return _send_slack(client, secret.get("token", ""), to, body, time.monotonic() + SEND_SECONDS,
                               blocks=slack_blocks)
    finally:
        # 2-3. 성공·실패와 상관없이 연 비밀을 지운다
        secret.clear()


@contextmanager
def slack_session(repo, settings, *, http_client_factory=None) -> Iterator[Callable[..., dict]]:
    """
    저장된 봇을 한 번 열어 Web API 호출 몇 번에 씀

    토큰은 여기서 열고 블록이 끝나면 지운다.

    Args:
        repo: 저장소
        settings: 설정 (봉인 키)
        http_client_factory: httpx 대신 쓸 클라이언트 생성기 (없으면 기본)

    Returns:
        Iterator[Callable]: ``call(method, data=None, json=None)``, Slack 응답을 돌려주거나 고정 코드의 ContactError를
            올린다(봇에 없는 권한은 ``SLACK_SCOPE_MISSING``)
    """
    cfg = saved_setup(repo).get("slack")
    if not cfg:
        raise ContactError("CONTACT_CHANNEL_NOT_SET_UP", FailureReason.CONFLICT)
    secret = opened(settings, cfg)
    try:
        with Slack.client(http_client_factory) as client:
            def call(method: str, *, data=None, json=None) -> dict:
                try:
                    return _slack(client, secret.get("token", ""), method, data=data, json=json)
                except ContactError as exc:
                    logger.debug("slack_session: handled exception", exc_info=True, extra=STACK_ONLY)
                    if exc.code == "SLACK_MISSING_SCOPE":
                        raise ContactError("SLACK_SCOPE_MISSING", FailureReason.CONFLICT) from None
                    raise

            yield call
    finally:
        secret.clear()


def post_slack(repo, settings, channel: str, message: dict, *, http_client_factory=None) -> None:
    """
    준비한 메시지 하나를 관리자가 등록한 채널에 저장된 봇으로 올림

    메시지는 ``text``와 Block Kit ``blocks``다(탐지 알림, cremore/service/alert_delivery_service.py). 오류는 ``send``와
    같은 ContactError이고 429에는 Slack의 Retry-After가 실린다. 토큰은 여기서 열고 호출이 끝나면 지운다.

    Args:
        repo: 저장소
        settings: 설정 (봉인 키)
        channel: 등록된 채널
        message: 보낼 메시지
        http_client_factory: httpx 대신 쓸 클라이언트 생성기 (없으면 기본)
    """
    cfg = saved_setup(repo).get("slack")
    if not cfg:
        raise ContactError("CONTACT_CHANNEL_NOT_SET_UP", FailureReason.CONFLICT)
    if channel not in (cfg.get("allowed_channels") or ()):
        raise ContactError("CONTACT_RECIPIENT_NOT_ALLOWED")
    secret = opened(settings, cfg)
    try:
        with Slack.client(http_client_factory) as client:
            current = _slack(client, secret.get("token", ""), "conversations.info", data={"channel": channel})
            info = current.get("channel") or {}
            if info.get("id") != channel or info.get("is_member") is not True or info.get("is_archived"):
                raise ContactError("SLACK_NOT_IN_CHANNEL", FailureReason.CONFLICT)
            _slack(client, secret.get("token", ""), "chat.postMessage", json={**message, "channel": channel})
    finally:
        secret.clear()


def opened(settings, cfg) -> dict:
    """채널 설정의 봉인된 비밀을 엶(열 수 없으면 409, 키 저장소가 응답하지 않으면 503 ContactError)

    Args:
        settings: 제어 봉인 키를 제공하는 설치 설정.
        cfg: 봉인한 연락 채널 자격증명 설정.

    Returns:
        dict: 발송에 필요한 복호화 필드. 원문은 응답·로그에 노출하지 않는다.
    """
    try:
        secret = unseal(sealing_keys(settings), cfg["sealed"]) if cfg.get("sealed") else {}
    except SealedSecretError as exc:
        logger.warning("opened: sealed secret cannot be opened: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        raise ContactError("CONTACT_SECRET_UNAVAILABLE", FailureReason.CONFLICT) from None
    except Exception as exc:  # 키 저장소(KMS 등)가 응답하지 않음: 500이 아니라 나중에 다시 시도하게 한다
        logger.warning("opened: key store unavailable: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        raise ContactError("CONTACT_SECRET_UNAVAILABLE", FailureReason.UNAVAILABLE) from None
    if "token" in secret:
        saved_app = channel_providers.slack_environment().saved_app

        try:
            saved_app(settings, cfg)
        except ContactError:
            secret.clear()
            raise
    return secret


def _slack(client, token: str, method: str, *, data=None, json=None) -> dict:
    """Slack 호출 한 번, 실패는 같은 코드의 ContactError로 바꾼다"""
    try:
        return Slack.call(client, token, method, data=data, json=json)
    except SlackError as exc:
        logger.debug("_slack: handled exception", exc_info=True, extra=STACK_ONLY)
        raise ContactError(exc.code, exc.reason, exc.retry_after) from None


def _id(payload: dict, field: str) -> str | None:
    """응답의 ``field``.id 문자열, 없으면 None"""
    entry = payload.get(field)
    value = entry.get("id") if isinstance(entry, dict) else None
    return value if isinstance(value, str) and value else None


# 봇이 아예 보낼 수 없음: 다른 받는 사람에게도 보내지지 않는다
_SLACK_FATAL = ("SLACK_INVALID_AUTH", "SLACK_NOT_AUTHED", "SLACK_TOKEN_REVOKED", "SLACK_ACCOUNT_INACTIVE",
                "SLACK_MISSING_SCOPE", "SLACK_UNAVAILABLE", "SLACK_RATE_LIMITED")


def _send_slack(client, token: str, to: list[str], text: str, deadline: float, *, blocks=None) -> dict:
    """받는 사람마다 Slack 메시지를 보냄(메일 주소·사용자 ID는 DM, 채널은 그 채널). 마감이 지나면 나머지는 시간 초과로 남긴다"""
    text = Slack.escape(text)  # 텍스트로 보낸다: 링크·멘션·<!channel>이 되지 않는다
    delivered: list[str] = []
    failed: list[dict] = []
    for index, target in enumerate(to):
        if time.monotonic() > deadline:
            if not delivered:
                raise ContactError("CONTACT_TIMED_OUT", FailureReason.UPSTREAM)
            failed.extend({"to": rest, "code": "CONTACT_TIMED_OUT"} for rest in to[index:])
            break
        try:
            channel = target
            if "@" in target or SLACK_USER.fullmatch(target):
                user = (_id(_slack(client, token, "users.lookupByEmail", data={"email": target}), "user")
                        if "@" in target else target)
                channel = _id(_slack(client, token, "conversations.open", json={"users": user}), "channel") if user else None
                if channel is None:
                    raise ContactError("SLACK_USER_NOT_FOUND", FailureReason.UPSTREAM)
            payload = {"channel": channel, "text": text, "link_names": False,
                       "unfurl_links": False, "unfurl_media": False}
            if blocks is not None:
                payload.update(blocks=blocks, mrkdwn=False, parse="none")
            _slack(client, token, "chat.postMessage", json=payload)
            delivered.append(target)
        except ContactError as exc:
            logger.debug("_send_slack: handled exception", exc_info=True, extra=STACK_ONLY)
            if exc.code not in _SLACK_FATAL:
                failed.append({"to": target, "code": exc.code})
                continue
            if not delivered:
                raise  # 아무것도 나가지 않았다
            # 일부는 나갔다: 그대로 알리고 나머지는 실패로 남긴다
            failed.extend({"to": rest, "code": exc.code} for rest in to[index:])
            break
    return {"delivered": delivered, "failed": failed}
