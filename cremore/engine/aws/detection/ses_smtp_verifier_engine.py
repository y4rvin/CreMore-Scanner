"""
AWS SES SMTP 자격(SMTP 사용자 이름 + 비밀번호) 확인 — 기본 꺼짐('로그인해서 확인'을 켰을 때만)

SES SMTP 엔드포인트(``email-smtp.<지역>.amazonaws.com:587``)에 STARTTLS로 접속해 ``AUTH LOGIN``까지만 하고 끊는다(메일은
보내지 않는다). SMTP 비밀번호는 지역마다 따로 만들어지므로(공식) 지역은 키 옆에 적힌 SES SMTP 호스트에서만 읽고, 사용자
이름(SMTP 사용자 이름 — IAM 키 ID)도 키 옆의 짝이다. 둘 다 없으면 부르지 않는다.

1. 235(인증 성공)는 유효, 535(인증 실패)는 무효, 그 밖(연결 실패·시간 초과·다른 응답)은 결론 없음
2. 호스트는 ``email-smtp.<지역>.amazonaws.com``(지역 이름 모양만) — 검사한 내용의 다른 주소로는 보내지 않는다

문서: https://docs.aws.amazon.com/ses/latest/dg/smtp-credentials.html,
https://docs.aws.amazon.com/ses/latest/dg/smtp-connect.html
"""

from __future__ import annotations

import logging
import re
import smtplib
import ssl

from cremore.engine.detection.service_check_engine import result
from cremore.engine.detection.verifier_engine import (
    VerificationResult,
    VerificationState,
    VerifierConfig,
    register,
)
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

PORT = 587
DETECTOR_ID = "aws-ses-smtp-password-v1"
_REGION = re.compile(r"[a-z]{2}(?:-gov)?-[a-z]+-[0-9]")
_USER = re.compile(r"AKIA[A-Z0-9]{16}")
_PASSWORD = re.compile(r"B[A-Za-z0-9+/]{43}")


def smtp_host(context: dict) -> str:
    """키 옆에 적힌 SES SMTP 호스트(지역 이름 모양일 때만), 없으면 ''"""
    found = re.fullmatch(r"email-smtp\.([a-z0-9-]{6,24})\.amazonaws\.com", context.get("ses_smtp_host") or "")
    return found.group(0) if found and _REGION.fullmatch(found.group(1)) else ""


class SesSmtpVerifier:
    """SES SMTP 로그인만 하는 검증기 (확인이 곧 로그인이라 기본 꺼짐)"""

    service = "aws_ses"
    recheck = True
    billable = False
    intrusive = True

    def verify(self, *, secret: str, identifier: str, config: VerifierConfig, client: object | None = None,
               context: dict | None = None, connect=smtplib.SMTP) -> VerificationResult:
        """
        SMTP 사용자 이름(짝)과 비밀번호로 AUTH LOGIN 한 번

        Args:
            secret: SMTP 비밀번호 (메모리에서만 쓴다)
            identifier: 쓰지 않는다
            config: 검증 설정 (enabled·timeout)
            client: 쓰지 않는다(HTTP가 아니다)
            context: 짝 ses_smtp_user·ses_smtp_host
            connect: SMTP 연결 만들기 (시험용)

        Returns:
            VerificationResult: 상태, 부른 호스트
        """
        if not config.enabled:
            return VerificationResult(VerificationState.NOT_ATTEMPTED)
        ctx = context or {}
        user, host = ctx.get("ses_smtp_user") or "", smtp_host(ctx)
        if not _PASSWORD.fullmatch(secret):
            return result(VerificationState.UNSUPPORTED, "KEY_FORMAT")
        if not _USER.fullmatch(user) or not host:
            return result(VerificationState.UNSUPPORTED, "PAIR_NOT_FOUND")
        found = self._login(connect, host, user, secret, config.timeout)
        found.called_host = host
        return found

    @staticmethod
    def _login(connect, host: str, user: str, password: str, timeout: float) -> VerificationResult:
        try:
            with connect(host, PORT, timeout=timeout) as smtp:
                smtp.starttls(context=ssl.create_default_context())
                smtp.login(user, password)
        except smtplib.SMTPAuthenticationError:
            return result(VerificationState.REJECTED, "SMTP_535")
        except Exception as exc:  # 연결·TLS 실패는 무효의 증거가 아니다. 비밀번호가 실린 오류를 드러내지 않는다
            logger.debug("SesSmtpVerifier: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            return result(VerificationState.INDETERMINATE, "PROVIDER_UNREACHABLE")
        return result(VerificationState.VERIFIED, owner_kind="aws_ses_smtp_user")


def register_all() -> None:
    """SES SMTP 자격 탐지기에 검증기를 등록(기본 꺼짐)"""
    register(DETECTOR_ID, SesSmtpVerifier())
