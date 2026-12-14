"""설정된 스캐너 자격증명으로 하는 AWS 연결 신원 확인"""
from __future__ import annotations

import logging

from cremore.engine.collector.credential_result_model import (
    ACTIVE,
    INDETERMINATE,
    REJECTED,
    CredentialCheck,
)
from cremore.utils.failure import error_code
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)


def check_s3(sts_client, s3_client, bucket: str) -> CredentialCheck:
    """
    스캐너 자신의 AWS 신원이 확인되고 그 신원으로 버킷이 보이는지 점검

    Args:
        sts_client: STS client
        s3_client: S3 client
        bucket: 버킷 이름 (비어 있으면 신원만 확인)

    Returns:
        CredentialCheck: ACTIVE(신원 확인·버킷 보임), REJECTED(토큰 무효·만료·거절, 버킷 403),
            INDETERMINATE(그 밖의 실패), 신원 ARN과 오류 코드
    """

    try:
        identity = sts_client.get_caller_identity()
    except Exception as exc:  # SaaS·클라우드 실패는 안전한 상태·코드로만 돌려주고, 자격증명이 실릴 수 있는 예외 문구는 쓰지 않는다
        logger.debug("check_s3: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        label = error_code(exc)
        return CredentialCheck(REJECTED if label in ("InvalidClientTokenId", "ExpiredToken", "AccessDenied")
                               else INDETERMINATE, error=label)
    owner = str((identity or {}).get("Arn", ""))
    if not bucket:
        return CredentialCheck(ACTIVE, owner=owner)
    try:
        s3_client.head_bucket(Bucket=bucket)
    except Exception as exc:  # SaaS·클라우드 실패는 안전한 상태·코드로만 돌려주고, 자격증명이 실릴 수 있는 예외 문구는 쓰지 않는다
        logger.debug("check_s3: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        label = error_code(exc)
        # 403/AccessDenied: 신원은 동작하지만 버킷을 볼 수 없다
        return CredentialCheck(REJECTED if label in ("403", "AccessDenied", "Forbidden") else INDETERMINATE,
                               owner=owner, error=label)
    return CredentialCheck(ACTIVE, owner=owner, scopes=(f"s3:HeadBucket:{bucket}",))
