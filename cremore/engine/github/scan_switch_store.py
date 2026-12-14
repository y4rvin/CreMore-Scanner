"""
발견 토큰을 다른 서버로 보내는 다른 호스트 재시도의 대시보드 스위치

거절된 GitHub 토큰을 등록한 다른 호스트에서 다시 시도하므로 기본으로 꺼져 있고, 관리자가 설치마다 대시보드에서
켠다. 설치의 ``CREDENTIAL_VERIFICATION_MODE=disabled``가 발견 토큰을 쓰는 일 전체와 함께 잠근다. 스캔은 검증과
똑같이 시작할 때 지금 스위치를 읽는다.

검증한 토큰이 닿는 범위를 읽는 호출(capability probe)은 검증의 일부라 스위치가 없다.
"""

from __future__ import annotations

import logging
from dataclasses import replace

from cremore.engine.github.host_engine import normalize_host
from cremore.engine.scanning import verification_switch_store as verification_switch
from cremore.utils.logger import STACK_ONLY

CROSS_HOST_KEY = "cross_host_verification"
logger = logging.getLogger(__name__)


def known_hosts(repo) -> tuple[str, ...]:
    """등록한 GitHub 연결의 호스트만 생성 순서대로 중복 없이 반환한다.

    Args:
        repo: SaaS·클라우드 연결 저장소

    Returns:
        tuple[str, ...]: 발견 토큰의 전송을 허용한 Enterprise 호스트
    """
    from cremore.engine.onboarding.connection_store import ProviderConnectionStore

    out: list[str] = []
    for record in ProviderConnectionStore(repo).list():
        if record.get("provider") != "github":
            continue
        try:
            host = normalize_host((record.get("target") or {}).get("host"))
        except ValueError as exc:
            logger.debug("known_hosts: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            continue
        if host and host not in out:
            out.append(host)
    return tuple(out)


def _switch(repo, key: str) -> dict:
    """설정 행의 스위치 값과 바꾼 사람·시각 (기본 꺼짐)"""
    record = repo.get_setting(key)
    value = (record or {}).get("value") or {}
    return {"enabled": value.get("enabled", False) is True,
            "updated_by": (record or {}).get("updated_by") or None,
            "updated_at": (record or {}).get("updated_at")}


def cross_host_switch(repo) -> dict:
    """
    cross_host 스위치

    Args:
        repo: 저장소

    Returns:
        dict: enabled·updated_by·updated_at
    """
    return _switch(repo, CROSS_HOST_KEY)


def _cross_host_effective(settings, repo) -> bool:
    """
    cross_host가 지금 실제로 켜졌는지 (설치가 검증을 허용하고 스위치가 켜졌을 때)

    Args:
        settings: 설정 (verification_enabled)
        repo: 저장소

    Returns:
        bool: 켜졌으면 True
    """
    return bool(settings.verification_enabled) and cross_host_switch(repo)["enabled"]


def verify_config_for(base, settings, repo):
    """
    지금 스위치를 반영한 스캔별 ``base``(VerifierConfig) 사본

    닿는 범위 확인(검증한 토큰에만), 교차 호스트 스위치, 아는 GitHub 호스트, 과금 확인 호출 스위치와 그 키마다 한 번 확인을
    넣는다.

    Args:
        base: 기본 검증 설정
        settings: 설정
        repo: 저장소

    Returns:
        VerifierConfig: 스캔에 쓸 검증 설정
    """
    return replace(base, probe_capabilities=True,
                   cross_host=_cross_host_effective(settings, repo),
                   known_github_hosts=known_hosts(repo),
                   known_gitlab_hosts=_gitlab_hosts(repo),
                   billable=verification_switch.switch(repo, verification_switch.BILLABLE_KEY)["enabled"],
                   billable_checked=verification_switch.billable_checked(repo),
                   intrusive=verification_switch.switch(repo, verification_switch.INTRUSIVE_KEY)["enabled"],
                   allowed_hosts=verification_switch.allowed_hosts(repo))


def _gitlab_hosts(repo) -> tuple[str, ...]:
    """등록한 GitLab 연결의 호스트(비면 gitlab.com, 소문자, 중복 없이) — GitLab 토큰 검증이 보낼 곳을 정한다"""
    from cremore.engine.onboarding.connection_store import ProviderConnectionStore

    out: list[str] = []
    for record in ProviderConnectionStore(repo).list():
        if record.get("provider") == "gitlab":
            host = str((record.get("target") or {}).get("host") or "gitlab.com").strip().lower()
            if host not in out:
                out.append(host)
    return tuple(out)
