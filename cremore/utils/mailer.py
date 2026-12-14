"""
SMTP 메일 발송

1. 머리글 줄바꿈을 거절하는 기본 정책으로 메시지를 만듦
2. 보안 방식(tls·starttls·none)대로 연결하고 계정이 있으면 로그인
3. 받지 않은 수신자를 구분해 돌려줌. SMTP 오류 문구에는 계정이 실릴 수 있어 고정 코드만 전한다
"""

from __future__ import annotations

import logging
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import formataddr

from cremore.config import CONTACT_CALL_TIMEOUT_SECONDS
from cremore.utils.failure import FailureReason
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)


class MailError(Exception):
    """
    SMTP 발송 실패를 고정 코드·실패 분류로 전한다.

    Args:
        code: 고정 오류 코드 (예: 'SMTP_AUTH_FAILED')
        reason: 이 오류를 응답으로 바꿀 때 쓸 실패 분류 코드
    """

    def __init__(self, code: str, reason: FailureReason = FailureReason.UPSTREAM) -> None:
        super().__init__(code)
        self.code, self.reason = code, reason


class Mailer:
    """SMTP 발송 도우미"""

    @staticmethod
    def send(server_config: dict, password: str, to: list[str], subject: str, body: str,
             smtp=smtplib.SMTP, smtp_ssl=smtplib.SMTP_SSL) -> dict:
        """
        메일 한 통을 여러 수신자에게 보냄

        Args:
            server_config: host·port·security(tls|starttls|none)·from_address·from_name·username
            password: SMTP 계정 비밀번호(없으면 빈 문자열, 호출 동안만 메모리에 있다)
            to: 수신자 주소
            subject: 제목
            body: 본문
            smtp: smtplib.SMTP 대신 주입할 연결 생성기
            smtp_ssl: smtplib.SMTP_SSL 대신 주입할 연결 생성기

        Returns:
            dict: {"delivered": [주소], "failed": [{"to": 주소, "code": "SMTP_RECIPIENT_REFUSED"}]}
        """
        # 1. 메시지를 만든다
        mail = EmailMessage()  # 기본 정책은 머리글의 줄바꿈을 거절한다
        mail["From"] = (formataddr((server_config["from_name"], server_config["from_address"]))
                        if server_config.get("from_name") else server_config["from_address"])
        mail["To"] = ", ".join(to)
        mail["Subject"] = subject
        mail.set_content(body)
        context = ssl.create_default_context()
        stage = "connect"
        # 2. 보안 방식대로 연결하고 계정이 있으면 로그인한 뒤 보낸다
        try:
            server = (smtp_ssl(server_config["host"], server_config["port"], timeout=CONTACT_CALL_TIMEOUT_SECONDS,
                               context=context) if server_config["security"] == "tls"
                      else smtp(server_config["host"], server_config["port"], timeout=CONTACT_CALL_TIMEOUT_SECONDS))
            with server:
                if server_config["security"] == "starttls":
                    stage = "starttls"
                    server.starttls(context=context)
                if server_config.get("username"):
                    stage = "login"
                    server.login(server_config["username"], password)
                stage = "send"
                refused = server.send_message(mail) or {}
        except smtplib.SMTPAuthenticationError as exc:
            logger.warning("Mailer.send: %s at the %s stage", type(exc).__name__, stage, exc_info=True, extra=STACK_ONLY)
            raise MailError("SMTP_AUTH_FAILED") from None
        except smtplib.SMTPRecipientsRefused as exc:
            logger.warning("Mailer.send: %s at the %s stage", type(exc).__name__, stage, exc_info=True, extra=STACK_ONLY)
            raise MailError("SMTP_RECIPIENTS_REFUSED") from None
        except smtplib.SMTPNotSupportedError as exc:
            logger.warning("Mailer.send: %s at the %s stage", type(exc).__name__, stage, exc_info=True, extra=STACK_ONLY)
            raise MailError("SMTP_STARTTLS_UNSUPPORTED" if stage == "starttls" else "SMTP_AUTH_UNSUPPORTED") from None
        except UnicodeError as exc:  # ASCII만 받기 전에 저장된 계정·비밀번호
            logger.warning("Mailer.send: %s at the %s stage", type(exc).__name__, stage, exc_info=True, extra=STACK_ONLY)
            raise MailError("SMTP_AUTH_FAILED") from None
        except (smtplib.SMTPException, OSError) as exc:  # 연결·TLS·중계 오류(문구에 계정이 실릴 수 있다)
            logger.warning("Mailer.send: %s at the %s stage", type(exc).__name__, stage, exc_info=True, extra=STACK_ONLY)
            raise MailError("SMTP_UNAVAILABLE") from None
        # 3. 받지 않은 수신자를 구분해 돌려준다
        return {"delivered": [address for address in to if address not in refused],
                "failed": [{"to": address, "code": "SMTP_RECIPIENT_REFUSED"} for address in to if address in refused]}
