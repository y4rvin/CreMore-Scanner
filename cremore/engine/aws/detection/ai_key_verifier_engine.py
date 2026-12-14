"""
찾은 Bedrock API 키·Claude Platform on AWS API 키 확인 (요청 한 번, 둘 다 무과금 호출)

1. 지역: 단기 키는 키 안의 서명 지역(만료가 지났으면 부르지 않고 만료), 장기 키는 키 옆에 적힌 지역(엔드포인트 주소·
   AWS_REGION). 단기 키는 만든 지역에서만 쓰인다(공식) — 다른 지역에 보내 무효로 오판하지 않게 지역을 모르면 부르지 않는다
2. Bedrock은 모델 목록(ListFoundationModels, 출력 종류 EMBEDDING만), Claude Platform on AWS는 토큰 세기(count_tokens —
   공식 "free to use"). Claude Platform on AWS는 모든 요청에 워크스페이스 ID가 필요해 키 옆에 그 ID가 있을 때만 부른다
3. 무효 키의 응답은 Bedrock 문서에 없어 200만 유효로 보고 나머지는 결론 없음이다
한계: Claude Platform on AWS는 지역별 호스트를 미리 다 알 수 없어 송신 허용 목록에 싣지 않는다

근거: https://docs.aws.amazon.com/bedrock/latest/userguide/api-keys.html,
https://docs.aws.amazon.com/bedrock/latest/APIReference/API_ListFoundationModels.html,
https://docs.aws.amazon.com/claude-platform/latest/userguide/authentication.html,
https://platform.claude.com/docs/build-with-claude/token-counting
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime

from cremore.engine.aws.detection import (
    bedrock_token_engine,
    service_context_engine,
    sigv4_token_checker,
)
from cremore.engine.detection.service_check_engine import (
    Reply,
    Request,
    ServiceCheck,
    by_status,
    json_value,
    register_checks,
    result,
)
from cremore.engine.detection.verifier_engine import VerificationResult, VerificationState

UNSUPPORTED, INDETERMINATE = VerificationState.UNSUPPORTED, VerificationState.INDETERMINATE
# Bedrock API 키를 받는 지역(공식 목록)
BEDROCK_REGIONS = (
    "ap-northeast-1", "ap-northeast-2", "ap-northeast-3", "ap-south-1", "ap-south-2", "ap-southeast-1", "ap-southeast-2",
    "ca-central-1", "eu-central-1", "eu-central-2", "eu-north-1", "eu-south-1", "eu-south-2", "eu-west-1", "eu-west-2",
    "eu-west-3", "sa-east-1", "us-east-1", "us-gov-east-1", "us-gov-west-1", "us-west-2",
)
_BEDROCK_SHORT = b"bedrock-api-key-"
_CLAUDE_SHORT = b"aws-external-anthropic-api-key-"
# 토큰 세기에 쓰는 모델(세기만 하고 생성하지 않는다)
COUNT_MODEL = "claude-haiku-4-5-20251001"


def _region(secret: str, context: dict, prefix: bytes, signer) -> str | VerificationResult:
    """단기 키(prefix)는 서명 지역, 장기 키는 키 옆의 지역. 부를 수 없으면 결과"""
    if secret.encode().startswith(prefix):
        scope = sigv4_token_checker.token_scope(secret.encode(), prefix) if signer(secret.encode()) else None
        if scope is None:
            return result(UNSUPPORTED, "KEY_FORMAT")
        # 만료(서명 시각 + X-Amz-Expires)가 지난 사전 서명 키는 받지 않는다(공식: 단기 키는 최대 12시간·세션이 끝나면 만료)
        if scope[1] <= datetime.now(UTC):
            return result(VerificationState.EXPIRED, "TOKEN_PAST_EXPIRY")
        return scope[0]
    region = context.get("aws_region", "")
    return region if re.fullmatch(service_context_engine.REGION, region) else result(UNSUPPORTED, "AWS_REGION_UNKNOWN")


def _bedrock_request(secret: str, context: dict, _config):
    region = _region(secret, context, _BEDROCK_SHORT, bedrock_token_engine.signing_key_id)
    if not isinstance(region, str):
        return region
    if region not in BEDROCK_REGIONS:
        return result(UNSUPPORTED, "AWS_REGION_UNKNOWN")
    return Request("GET", f"https://bedrock.{region}.amazonaws.com/foundation-models?byOutputModality=EMBEDDING",
                   {"Authorization": "Bearer " + secret, "Accept": "application/json"})


def _claude_request(secret: str, context: dict, _config):
    region = _region(secret, context, _CLAUDE_SHORT, sigv4_token_checker.claude_signer)
    if not isinstance(region, str):
        return region
    workspace = context.get("anthropic_workspace", "")
    if not workspace:
        return result(UNSUPPORTED, "ANTHROPIC_WORKSPACE_UNKNOWN")
    body = json.dumps({"model": COUNT_MODEL, "messages": [{"role": "user", "content": "."}]}).encode()
    return Request("POST", f"https://aws-external-anthropic.{region}.api.aws/v1/messages/count_tokens",
                   {"Authorization": "Bearer " + secret, "anthropic-version": "2023-06-01",
                    "anthropic-workspace-id": workspace, "Content-Type": "application/json", "Accept": "application/json"}, body)


def _claude_read(reply: Reply):
    """200 유효, 401 authentication_error 무효, 403 permission_error는 인증은 됐지만 그 작업 권한이 없음"""
    kind = json_value(reply.data, "error.type")
    if reply.status == 403 and kind == "permission_error":
        return result(VerificationState.RESTRICTED, "ANTHROPIC_PERMISSION_ERROR", owner_kind="aws_claude_platform_key")
    reject = (401,) if kind == "authentication_error" else ()
    return by_status(reply, {"workspace": reply.context.get("anthropic_workspace", "")}, reject=reject,
                     owner_kind="aws_claude_platform_key")


CHECKS = (
    ServiceCheck("aws_bedrock", ("aws-bedrock-api-key-v1", "aws-bedrock-short-term-api-key-v1",
                                 "gitleaks-aws-amazon-bedrock-api-key-long-lived-v1"),
                 tuple(f"bedrock.{region}.amazonaws.com" for region in BEDROCK_REGIONS), _bedrock_request,
                 lambda reply: by_status(reply, {}, reject=(), owner_kind="aws_bedrock_api_key"),
                 "https://docs.aws.amazon.com/bedrock/latest/APIReference/API_ListFoundationModels.html"),
    ServiceCheck("aws_claude_platform", ("aws-claude-platform-api-key-v1", "aws-claude-platform-short-term-api-key-v1"), (),
                 _claude_request, _claude_read,
                 "https://docs.aws.amazon.com/claude-platform/latest/userguide/iam-actions.html"),
)


def register_all() -> None:
    """Bedrock·Claude Platform on AWS 키 탐지기에 검증기를 등록"""
    register_checks(CHECKS)
