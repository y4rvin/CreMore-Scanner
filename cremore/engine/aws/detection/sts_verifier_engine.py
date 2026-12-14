"""
AWS 액세스 키 검증기

발견한 키로 실제 ``sts:GetCallerIdentity`` 요청을 SigV4로 서명하고 SaaS·클라우드의 응답을 읽는다. GetCallerIdentity는
안전한 확인 요청이다. 파라미터가 없고 아무것도 바꾸지 않으며 유효한 신원 말고는 권한이 필요 없어, 동작하는 키는
자신의 ARN을 돌려받고 무효한 키는 거절된다.

1. 키 쌍 형식 확인: 장기 ``AKIA`` 쌍은 키 ID와 비밀 키로 확인한다
2. 임시 ``ASIA`` 자격증명은 세 요소가 묶였을 때만 인증되므로, 탐지 경계가 세션 토큰(검증 맥락의
   ``aws_session_token``)을 넘겼을 때만 서명한 ``x-amz-security-token`` 헤더로 확인한다. 키 ID와 비밀 키만 있으면
   ``unsupported``로 둔다
3. 서명한 GetCallerIdentity를 보내고 응답을 읽는다

성공은 그 세션이 지금 인증된다는 것만 증명하며 무엇을 할 수 있는지는 증명하지 않는다(GetCallerIdentity는 권한이
필요 없고, 명시적으로 거부해도 신원을 돌려준다).

문서: https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html
"""

from __future__ import annotations

import json
import logging
import re

from defusedxml import ElementTree
from defusedxml.common import DefusedXmlException

from cremore.config import (
    AWS_STS_VERIFIER_HOST,
    AWS_STS_VERIFIER_REGION,
)
from cremore.engine.aws.detection.sigv4_signer_engine import sign
from cremore.engine.detection.verifier_engine import (
    VerificationResult,
    VerificationState,
    VerifierConfig,
    register,
)
from cremore.utils.http_client import bounded_request
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

_STS_HOST = AWS_STS_VERIFIER_HOST
_STS_REGION = AWS_STS_VERIFIER_REGION
_STS_BODY = b"Action=GetCallerIdentity&Version=2011-06-15"

# 액세스 키 ID는 문서상 (AKIA|ASIA) + base32 16자, 비밀 액세스 키는 base64 40자다. 두 값이 모두 있을 때만 확인한다
_AKID = re.compile(r"^(?:AKIA|ASIA)[A-Z0-9]{16}$")
_SECRET = re.compile(r"^[A-Za-z0-9/+=]{40}$")
# 묶인 STS 세션 토큰은 탐지 경계에서 길이를 제한한 불투명한 base64류 값이다. 서명한 요청 헤더가 되므로 여기서 다시
# 확인한다: 제어 문자나 헤더 구분자가 있으면 안 된다
_SESSION_TOKEN = re.compile(r"^[A-Za-z0-9/+=]{16,8192}$")

# "이 자격증명은 무효"를 뜻하는 STS 오류 코드(확실한 거절). 일시적·모호한 상황은 폐기로 읽으면 안 된다
_REJECTION_CODES = {"InvalidClientTokenId", "AuthFailure"}
# 세션 토큰이 만료되면 AWS가 그 원인을 알려 준다: 거절이 아니라 자격증명이 끝난 것이다
_EXPIRED_CODES = {"ExpiredToken", "ExpiredTokenException"}


def _session_token(context: dict | None) -> str:
    """검증 맥락에서 꺼내 확인한 묶인 세션 토큰, 없거나 형식이 아니면 ``""``"""
    token = (context or {}).get("aws_session_token", "")
    if isinstance(token, bytes):
        token = token.decode("ascii", "ignore")
    if isinstance(token, str) and "\\" in token:
        # 결합 위치는 가리기용이라 JSON 이스케이프를 그대로 담는다. 서명에는 디코딩한 값이 필요하다
        try:
            token = json.loads('"' + token + '"')
        except ValueError:
            logger.debug("_session_token: operation could not complete", exc_info=True, extra=STACK_ONLY)
            return ""
    return token if isinstance(token, str) and _SESSION_TOKEN.fullmatch(token) else ""


def _local(tag: str) -> str:
    """XML 태그에서 네임스페이스를 뗀 이름"""
    return tag.rsplit("}", 1)[-1]


class AWSAccessKeyVerifier:
    """발견한 AWS 액세스 키를 GetCallerIdentity로 확인하는 검증기"""

    # 관리자가 확인할 서비스를 고르는 단위
    service = "aws"

    def verify(
        self,
        *,
        secret: str,
        identifier: str,
        config: VerifierConfig,
        client: object | None = None,
        context: dict | None = None,
    ) -> VerificationResult:
        """
        발견한 키 쌍이 지금 인증되는지 확인

        Args:
            secret: 비밀 액세스 키
            identifier: 액세스 키 ID (AKIA… 또는 ASIA…)
            config: 검증 설정 (꺼져 있으면 시도하지 않음)
            client: HTTP client (없으면 이 호출에서 만들고 닫음)
            context: 검증 맥락 (ASIA 키는 aws_session_token이 있어야 함)

        Returns:
            VerificationResult: NOT_ATTEMPTED, UNSUPPORTED(키 쌍 불완전·세션 토큰 없음), VERIFIED(arn·account·user_id),
                REJECTED, EXPIRED, INDETERMINATE
        """
        if not config.enabled:
            return VerificationResult(VerificationState.NOT_ATTEMPTED)
        # 1. 키 쌍 형식
        if not (_AKID.fullmatch(identifier) and _SECRET.fullmatch(secret)):
            return VerificationResult(
                VerificationState.UNSUPPORTED, error_code="AWS_KEY_PAIR_INCOMPLETE"
            )
        session_token = ""
        if identifier.startswith("ASIA"):
            # 2. 임시 자격증명은 세 요소가 묶였을 때만 인증된다. 세션 토큰이 없으면 키 ID와 비밀 키만으로는
            # 유효성을 정할 수 없으므로, 확인할 수 없는 요청을 보내지 않고 조용히 둔다
            session_token = _session_token(context)
            if not session_token:
                return VerificationResult(
                    VerificationState.UNSUPPORTED, error_code="AWS_STS_SESSION_TOKEN_NOT_BOUND"
                )
        # 3. GetCallerIdentity 확인
        return self._probe(identifier, secret, session_token, config, client)

    def _probe(
        self, identifier: str, secret: str, session_token: str, config: VerifierConfig, client: object | None
    ) -> VerificationResult:
        """GetCallerIdentity 확인 요청을 서명해 보내고 응답을 읽음"""

        signed = sign(
            access_key_id=identifier,
            secret_access_key=secret,
            region=_STS_REGION,
            service="sts",
            host=_STS_HOST,
            body=_STS_BODY,
            session_token=session_token,
        )

        owns_client = client is None
        if client is None:
            import httpx

            client = httpx.Client(timeout=config.timeout)
        try:
            resp = bounded_request(
                client, "POST", signed.url, headers=signed.headers, content=signed.body
            )
        except Exception as exc:  # 전송 실패는 자격증명이 무효라는 증거가 아니다. 요청의 비밀을 드러내지 않는다
            logger.debug("AWSAccessKeyVerifier._probe: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            return VerificationResult(
                VerificationState.INDETERMINATE, error_code="AWS_STS_UNREACHABLE", called_host=_STS_HOST
            )
        finally:
            if owns_client:
                try:
                    client.close()
                except Exception as exc:  # 최선 노력의 close가 결과를 바꾸거나 자격증명이 실린 오류를 남기면 안 된다
                    logger.debug("AWSAccessKeyVerifier._probe: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)

        result = self._interpret(resp.status_code, resp.text)
        result.called_host = _STS_HOST
        return result

    @staticmethod
    def _interpret(status: int, text: str) -> VerificationResult:
        """STS 응답 XML을 검증 결과로 읽음(사실은 256자 이하의 출력 가능한 값만, 오류 코드는 형식이 맞을 때만).
        엔티티·외부 참조가 든 응답은 읽지 않는다"""
        try:
            root = ElementTree.fromstring(text, forbid_dtd=True)
        except (ElementTree.ParseError, DefusedXmlException):
            logger.debug("_interpret: operation could not complete", exc_info=True, extra=STACK_ONLY)
            return VerificationResult(
                VerificationState.INDETERMINATE, error_code="AWS_STS_UNPARSEABLE"
            )
        tags = {_local(el.tag): (el.text or "").strip() for el in root.iter()}
        if status == 200 and "Arn" in tags:
            return VerificationResult(
                VerificationState.VERIFIED,
                facts={
                    name: value for name, tag in (("arn", "Arn"), ("account", "Account"), ("user_id", "UserId"))
                    if (value := tags.get(tag, "")) and len(value) <= 256 and value.isprintable()
                },
            )
        code = tags.get("Code", "")
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,79}", code):
            code = ""
        if code in _REJECTION_CODES:
            return VerificationResult(VerificationState.REJECTED, error_code=code)
        if code in _EXPIRED_CODES:
            return VerificationResult(VerificationState.EXPIRED, error_code=code)
        return VerificationResult(
            VerificationState.INDETERMINATE, error_code=code or f"HTTP_{status}"
        )


def register_all() -> None:
    """AWS 액세스 키 쌍 규칙(aws-access-key-pair-v1)에 이 검증기를 등록"""
    register("aws-access-key-pair-v1", AWSAccessKeyVerifier())
