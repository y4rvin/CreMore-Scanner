"""
시작 설정 검사 (engine이 해석해야 하는 값)

config.get_settings가 형식·안전 조건을 본 뒤 진입점이 이어서 부른다.
1. 봉인 키 설정 형식
2. SQS 트리거 고정값(프로필 UUID·큐 URL)
3. S3 Inventory 보고서 고정값
"""

from __future__ import annotations


def check(settings) -> None:
    """
    잘못된 고정값을 트리거가 쓰기 전에, 시작할 때 거절

    대시보드에서 넣는 값은 저장할 때 검사하고, 다 묶이지 않은 트리거는 실패가 아니라 꺼짐으로 읽는다.

    Args:
        settings: cremore.config.Settings
    """
    from cremore.engine.alert.provider_channel_engine import slack_environment
    from cremore.engine.governance.contact_setting_store import ContactError
    from cremore.engine.scanning import inventory_manifest_store as inventory_manifests
    from cremore.engine.secretstore.sealing_key_engine import validate_sealing
    validate_slack_environment = slack_environment().validate

    # 1. 봉인 키 설정 형식
    validate_sealing(settings)
    # 2. S3 Inventory 보고서 고정값
    inventory_manifests.pinned(settings)
    try:
        validate_slack_environment(settings)
    except ContactError as exc:
        raise ValueError(exc.code) from None
