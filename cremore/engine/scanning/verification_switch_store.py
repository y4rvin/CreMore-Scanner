"""
발견한 자격증명의 SaaS·클라우드 검증 대시보드 스위치

검증은 기본으로 켜져 있다. 설치 설정의 ``CREDENTIAL_VERIFICATION_MODE=disabled``는 꺼진 채로 고정하고, 그 밖에는
관리자가 대시보드에서 켜고 끄며 스캔마다 시작할 때 지금 값을 읽는다.
"""

from __future__ import annotations

import logging
import re

from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

KEY = "credential_verification"
# 무료 확인 호출이 없는 서비스의 과금되는 확인 호출(키마다 한 번) 스위치. 없으면 켜짐
BILLABLE_KEY = "credential_verification_billable"
# 확인이 곧 로그인·데이터 읽기·토큰 발급인 확인(되돌릴 수 없는 부작용은 없는 것만) 스위치. 없으면 꺼짐
INTRUSIVE_KEY = "credential_verification_intrusive"
# 회사가 등록한 주소(호스트[:포트]): 검사한 내용 속 주소(자체 설치 서비스·DB)로 키를 보낼 때 이 목록 안만. 없으면 빈 목록
ALLOWED_HOSTS_KEY = "credential_verification_allowed_hosts"
ALLOWED_HOST = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?)*(?::[0-9]{1,5})?")
MAX_ALLOWED_HOSTS = 100


def allowed_hosts(repo) -> frozenset[str]:
    """
    회사가 등록한 확인 허용 주소 (호스트 또는 호스트:포트, 소문자 — 모양이 틀린 값은 뺀다)

    Args:
        repo: 저장소

    Returns:
        frozenset[str]: 허용 주소
    """
    value = ((repo.get_setting(ALLOWED_HOSTS_KEY) or {}).get("value") or {}).get("hosts") or []
    return frozenset(item for item in value if isinstance(item, str) and ALLOWED_HOST.fullmatch(item))


def switch(repo, key: str = KEY) -> dict:
    """
    검증 스위치 (저장한 값이 없으면 켜짐, INTRUSIVE_KEY만 꺼짐)

    Args:
        repo: 저장소
        key: 설정 키 (KEY·BILLABLE_KEY·INTRUSIVE_KEY)

    Returns:
        dict: enabled·updated_by·updated_at
    """
    record = repo.get_setting(key)
    value = (record or {}).get("value") or {}
    return {
        # 꺼짐이 기본인 스위치는 참일 때만 켜짐, 나머지는 거짓일 때만 꺼짐
        "enabled": value.get("enabled") is True if key == INTRUSIVE_KEY else value.get("enabled", True) is not False,
        "updated_by": (record or {}).get("updated_by") or None,
        "updated_at": (record or {}).get("updated_at"),
    }


def billable_checked(repo):
    """
    이 키로 과금 확인 호출을 이미 했는지 보는 함수 (노출 메타데이터 verification_billable — 작업자를 다시 띄워도 남는다)

    Args:
        repo: 저장소

    Returns:
        Callable[[str, str], bool]: (자격증명 종류, 지문) → 이미 했으면 True. 저장소를 읽지 못하면 True(부르지 않는다)

    한계: 표시는 스캔 저장 때 남는다. 부른 뒤 저장 전에 작업자가 멈추면 다음 작업자가 한 번 더 부를 수 있다
    """
    def checked(credential_type: str, fingerprint: str) -> bool:
        try:
            credential = repo.get_credential_by_fingerprint(fingerprint, credential_type)
            return credential is not None and any(
                (meta := exposure.metadata or {}).get("verification_billable")
                or (meta.get("verification_last_confirmed") or {}).get("verification_billable")
                for exposure in repo.exposures_for_credential(credential.id))
        except Exception as exc:  # 확인하지 못하면 한 번 더 과금될 수 있으니 부르지 않는 쪽으로
            logger.warning("billable_checked: %s, billable check skipped", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            return True
    return checked


def effective(settings, repo) -> bool:
    """
    검증이 지금 실제로 켜졌는지 (설치가 허용하고 스위치가 켜졌을 때)

    Args:
        settings: 설정 (verification_enabled)
        repo: 저장소

    Returns:
        bool: 켜졌으면 True
    """
    return bool(settings.verification_enabled) and switch(repo)["enabled"]
