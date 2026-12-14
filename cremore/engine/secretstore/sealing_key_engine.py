"""
봉인 키 고리 만들기

연결 자격증명을 봉인·개봉할 키를 설정에서 해석한다(config는 engine을 import하지 않으므로 여기서 한다).
1. 격리 배포면 수신자 공개키/개인키 파일, 아니면 마스터 키 고리
2. 마스터 키 고리: KMS 보관 > 암호 문구 > 디스크 키 > 지문 키 순으로 현재 키를 고르고 나머지는 열기 전용
3. 시작 검사: 봉인 설정 형식 확인(AWS 호출 없음)
"""

from __future__ import annotations

from cremore.config import key_bytes


def _typed_master(settings, value: str) -> bytes | None:
    """입력한 암호 문구에서 만든 마스터 키, 입력이 없으면 None"""
    if not value.strip():
        return None
    from cremore.engine.secretstore.passphrase_engine import master

    return master(value, settings.fingerprint_key_bytes, getattr(settings, "sealing_passphrase_salt", ""))


def _kms_master(settings, ciphertext: str) -> bytes | None:
    """KMS가 보관한 마스터 키 하나, 이 설치가 KMS에 두지 않으면 None"""
    if not ciphertext.strip():
        return None
    from cremore.engine.secretstore.provider_backend_engine import aws_kms

    kms = aws_kms()
    return kms.master(ciphertext, settings.sealing_kms_key_id,
                      kms.region_of(settings.sealing_kms_key_id, settings.aws_region))


def sealing_keys(settings):
    """
    새 자격증명을 봉인할 키와, 저장된 자격증명을 열 수 있는 모든 키

    디스크가 아닌 곳(KMS)에 둔 마스터 키가 디스크 키보다 우선한다: 키를 밖으로 옮긴 설치가 옮기기 전 사본으로
    조용히 돌아가면 안 되기 때문이다. 밀려난 키도 열기용으로 남는다. KMS는 시작이 아니라 여기서 부르므로
    KMS가 잠시 닿지 않아도 프로세스는 뜬다.

    Args:
        settings: cremore.config.Settings

    Returns:
        SealingKeys: 격리 배포면 제어 키(CONTROL_SEALING_KEY), 아니면 마스터 키 고리
    """
    from cremore.engine.secretstore.sealing_engine import SealingKeys

    # 1. 격리 배포
    if settings.isolated_deployment:
        return control_sealing_keys(settings)

    # 2. 마스터 키 고리
    legacy = settings.fingerprint_key_bytes
    in_kms = _kms_master(settings, settings.sealing_key_ciphertext)
    # 출처 우선순위를 지킨다. 암호 문구도 설정된 비밀 재료이며 그 출처가 남아 있는지는 설정으로 알 수 없다.
    typed = _typed_master(settings, settings.sealing_passphrase)
    on_disk = key_bytes(settings.sealing_key, "SEALING_KEY")
    current = in_kms or typed or on_disk or legacy
    # 설정된 키는 밀려나도 모두 고리에 남긴다. 아니면 키를 옮기는 순간 그 전에 봉인한 자격증명이 모두 고아가 된다.
    previous = tuple(key for key in (
        on_disk, in_kms, typed,
        *(_typed_master(settings, part) for part in settings.sealing_passphrase_previous.split(",")),
        *(_kms_master(settings, part) for part in settings.sealing_key_ciphertext_previous.split(",")),
        *(key_bytes(part, "SEALING_KEY_PREVIOUS") for part in settings.sealing_key_previous.split(",")),
        # 안전망: 회전한 이전 지문 키도 열기 전용 legacy 키로 둔다
        *getattr(settings, "fingerprint_keys_previous", []),
    ) if key)
    return SealingKeys(current, legacy, previous)


def credential_sealing_keys(settings):
    """
    연결 자격증명용 키

    Args:
        settings: cremore.config.Settings

    Returns:
        SealingKeys | RecipientKeys: 격리 배포면 수신자 키 파일, 아니면 sealing_keys(settings)
    """
    if not settings.isolated_deployment:
        return sealing_keys(settings)
    from cremore.engine.secretstore.recipient_key_engine import RecipientKeys

    return RecipientKeys.from_files(settings.sealing_public_keys_file, settings.sealing_private_keys_file)


def control_sealing_keys(settings):
    """
    제어 프로세스가 봉인하는 설정(알림 webhook·앱 키 등)용 키

    Args:
        settings: cremore.config.Settings

    Returns:
        SealingKeys: 격리 배포면 CONTROL_SEALING_KEY, 아니면 sealing_keys(settings)
    """
    from cremore.engine.secretstore.sealing_engine import SealingKeys

    if not settings.isolated_deployment:
        return sealing_keys(settings)
    return SealingKeys(key_bytes(settings.control_sealing_key, "CONTROL_SEALING_KEY"), previous=tuple(
        key_bytes(part, "CONTROL_SEALING_KEY_PREVIOUS")
        for part in getattr(settings, "control_sealing_key_previous", "").split(",") if part.strip()))


def validate_sealing(settings) -> None:
    """
    봉인 설정의 형식을 시작할 때 확인(AWS를 부르지 않음)

    Args:
        settings: cremore.config.Settings
    """
    from cremore.engine.secretstore.provider_backend_engine import aws_kms

    kms = aws_kms()
    # 3. 시작 검사
    key_bytes(settings.control_sealing_key, "CONTROL_SEALING_KEY")
    if settings.isolated_deployment:
        if not settings.sealing_public_keys_file.strip():
            raise ValueError("ISOLATED_DEPLOYMENT requires SEALING_PUBLIC_KEYS_FILE")
        if any(value.strip() for value in (settings.sealing_key, settings.sealing_key_previous,
                settings.sealing_passphrase, settings.sealing_passphrase_previous, settings.sealing_key_ciphertext,
                settings.sealing_key_ciphertext_previous)):
            raise ValueError("ISOLATED_DEPLOYMENT cannot retain legacy sealing keys; migrate offline first")

    key_bytes(settings.sealing_key, "SEALING_KEY")
    for part in settings.sealing_key_previous.split(","):
        key_bytes(part, "SEALING_KEY_PREVIOUS")
    held = [settings.sealing_key_ciphertext, *settings.sealing_key_ciphertext_previous.split(",")]
    stored = [part for part in held if part.strip()]
    if stored and not settings.sealing_kms_key_id.strip():
        raise ValueError("SEALING_KEY_CIPHERTEXT requires SEALING_KMS_KEY_ID naming the CMK that opens it")
    for part in stored:
        kms.decode(part)
    # 너무 짧은 암호 문구는 시작할 때 거절한다. 그때는 더 긴 문구를 입력할 사람이 아직 자리에 있다.
    from cremore.engine.secretstore.passphrase_engine import MIN_LENGTH

    for name, value in (("SEALING_PASSPHRASE", settings.sealing_passphrase),
                        *(("SEALING_PASSPHRASE_PREVIOUS", part)
                          for part in settings.sealing_passphrase_previous.split(","))):
        if value.strip() and len(value.strip()) < MIN_LENGTH:
            raise ValueError(f"{name} must be at least {MIN_LENGTH} characters")
