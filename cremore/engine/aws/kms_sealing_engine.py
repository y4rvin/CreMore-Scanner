"""
이 디스크가 아니라 AWS KMS가 쥐는 봉인 마스터 키

환경에 두는 것은 KMS 암호문이다: 고객 마스터 키(CMK)로 암호화한 32바이트 데이터 키. ``.env``나 DB 사본만으로는 쓸모가
없다. 암호문을 마스터 키로 되돌리려면 그 CMK에 대한 ``kms:Decrypt``가 필요한데, 이 권한은 옆에 둔 파일이 아니라 이
프로세스가 이미 쓰는 워크로드 신원(EC2 인스턴스 프로필, ECS 작업 역할, EKS IRSA, 운영자의 ``aws sso login`` 세션)에만
준다.

평문 키가 KMS 밖에 한 번도 생기지 않게 만드는 방법::

    aws kms generate-data-key-without-plaintext \
      --key-id <cmk> --key-spec AES_256 --query CiphertextBlob --output text

그 값은 ``SEALING_KEY_CIPHERTEXT``에, CMK는 ``SEALING_KMS_KEY_ID``에 둔다. 어느 키를 기대하는지 암호문에 맡기지 않고
CMK를 명시하므로, 다른 CMK로 암호화한 덩어리로 바꿔치기하면 조용히 열리지 않고 KMS가 거절한다.

교체하려면 새로 만들고 이전 암호문을 ``SEALING_KEY_CIPHERTEXT_PREVIOUS``로 옮긴다. 이전 키는 저장된 자격증명을 열기만
하고 새로 봉인하지 않는다. 각 ``sealed:v2:`` 참조에 든 키 식별자가 이를 가능하게 한다
(:mod:`cremore.engine.secretstore.sealing_engine` 참고).
"""

from __future__ import annotations

import base64
import binascii
import logging
import re

from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

MIN_KEY_BYTES = 32
_KEY_ARN_REGION = re.compile(r"^arn:aws[a-z0-9-]*:kms:([a-z0-9-]+):")


class SealingKmsError(ValueError):
    """KMS에서 봉인 마스터 키를 되찾지 못함"""


def decode(ciphertext: str) -> bytes:
    """
    저장된 암호문을 바이트로(AWS를 부르지 않고 확인)

    Args:
        ciphertext: base64 CiphertextBlob

    Returns:
        bytes: 암호문

    Raises:
        SealingKmsError: base64가 아닐 때
    """
    try:
        return base64.b64decode(ciphertext.strip(), validate=True)
    except (binascii.Error, ValueError) as exc:
        logger.debug("decode: operation could not complete", exc_info=True, extra=STACK_ONLY)
        raise SealingKmsError(
            "SEALING_KEY_CIPHERTEXT_MALFORMED: expected the base64 CiphertextBlob "
            "that kms generate-data-key-without-plaintext prints") from exc


def region_of(key_id: str, fallback: str | None = None) -> str | None:
    """
    키 ARN이 가리키는 리전

    Args:
        key_id: KMS 키 ARN·키 ID·별칭
        fallback: ARN이 아닐 때 돌려줄 값

    Returns:
        str | None: 리전, 키 ID만 있거나 별칭이면 fallback

    Examples:
        'arn:aws:kms:ap-northeast-2:123456789012:key/…' -> 'ap-northeast-2'
        'alias/cremore' -> fallback
    """
    match = _KEY_ARN_REGION.match(key_id or "")
    return match[1] if match else fallback


def master(ciphertext: str, key_id: str, region: str | None = None, client=None) -> bytes:
    """
    저장된 암호문 하나를 KMS로 마스터 키로 되돌림

    자격증명을 봉인하거나 작업자가 시작할 때 부르며 스캔마다 부르지 않으므로 캐시하지 않는다: 가끔 하는 호출보다
    오래된 마스터 키가 더 따지기 어렵다.

    Args:
        ciphertext: base64 CiphertextBlob (SEALING_KEY_CIPHERTEXT)
        key_id: 기대하는 CMK (SEALING_KMS_KEY_ID)
        region: KMS 리전 (없으면 키 ARN의 리전)
        client: KMS client (없으면 기본 boto3 세션으로 만든다)

    Returns:
        bytes: 마스터 키 (32바이트 이상)

    Raises:
        SealingKmsError: 암호문 형식이 잘못됐거나, 키 ID가 없거나, 복호화가 실패하거나, 쓸 수 없는 키가 돌아왔을 때
    """
    from cremore.engine.aws.readonly_operation_checker import (
        KMS_SEALING_OPERATIONS,
        readonly_client,
    )
    from cremore.utils.failure import error_code

    blob = decode(ciphertext)
    if not key_id.strip():
        raise SealingKmsError("SEALING_KMS_KEY_ID is required to open SEALING_KEY_CIPHERTEXT")
    if client is None:
        import boto3

        client = boto3.Session().client("kms", region_name=region or region_of(key_id))
    # 봉인 키 해제는 Decrypt만 허용하는 전용 경계다. 일반 스캐너의 KMS 읽기는 복호화할 수 없다.
    client = readonly_client(client, "kms", KMS_SEALING_OPERATIONS)
    try:
        result = client.decrypt(CiphertextBlob=blob, KeyId=key_id.strip())
    except Exception as exc:
        logger.warning("master: operation could not complete", exc_info=True, extra=STACK_ONLY)
        raise SealingKmsError(f"SEALING_KMS_DECRYPT_FAILED: {error_code(exc)}") from None
    plaintext = result.get("Plaintext") if isinstance(result, dict) else None
    if not isinstance(plaintext, bytes | bytearray) or len(plaintext) < MIN_KEY_BYTES:
        # CMK가 데이터 키가 아닌 것을 열었다. 저장된 모든 자격증명을 짧거나 빈 마스터 키로 봉인하느니 거절한다
        raise SealingKmsError(
            f"SEALING_KMS_RETURNED_UNUSABLE_KEY: at least {MIN_KEY_BYTES} bytes are required")
    return bytes(plaintext)
