"""
대시보드에서 설정하는 AWS Organizations 계정 발견

``cremore/engine/aws/sso_setting_store.py``와 같은 이유로 둔다: 설치를 운영하는 사람이 그 배포를 바꿀 수 있는 사람이
아닌 경우가 많다. 여기 값은 모두 관리자가 AWS에서 옮겨 적는 값(StackSet의 공유 ExternalId, 대상 OU, 건드리지 않을
계정)이라 환경 변수가 아니라 ``installation_settings``에 둔다.

환경 변수로 잠그거나 고정하는 값은 없다. ExternalId는 관리자가 넣지 않았으면 StackSet 명령을 만들 때
CreMore가 만든다(``cremore.service.aws_account_service.organization_onboarding``). 가져온 계정은 늘 접근을 확인한다.

공유 ExternalId는 비밀이 아니다: 각 계정 행과 CloudFormation 빠른 생성 링크에 이미 보이는 confused-deputy
식별자라 여기 저장해도 새 취급 요건이 생기지 않는다.

그래도 발견은 ExternalId 없이 돌 수 없다. 다른 ExternalId로 역할을 배포한 계정을 등록하면 위임받을 수 없으므로
``effective``가 ExternalId를 요구한다. ``reconcile_org_accounts``가 늘 가졌던 것과 같은 방어다.
"""

from __future__ import annotations

import logging
import re

from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

KEY = "aws_org_discovery"
# AWS 문서의 Organizations ID 형식. 그 밖의 값은 API로 보내거나 저장하지 않고 버린다
OU_ID = re.compile(r"^ou-[0-9a-z]{4,32}-[0-9a-z]{8,32}$|^r-[0-9a-z]{4,32}$")
ACCOUNT_ID = re.compile(r"^\d{12}$")
# StackSet이 모든 구성원 역할의 신뢰 정책에 넣은 값
EXTERNAL_ID = re.compile(r"^[A-Za-z0-9+=,.@:/_-]{2,1224}$")
REGION = re.compile(r"^[a-z]{2,4}(?:-[a-z]+)+-[0-9]+$")
CONTEXT_FIELDS = ("control_tower_enabled", "control_tower_region", "lifecycle_queue_url",
                  "lifecycle_queue_acknowledged")


def normalize_context(body, current=None):
    """
    Control Tower 맥락 설정 정리: 선택적 홈 리전과 따로 확인(acknowledge)한 이벤트 대기열

    Args:
        body: 바꿀 값 (control_tower_enabled·control_tower_region·lifecycle_queue_url·lifecycle_queue_acknowledged)
        current: 지금 값 (body가 덮어쓴다)

    Returns:
        dict: 정리한 CONTEXT_FIELDS

    Raises:
        ValueError: 값이 bool이 아니거나, 리전 형식이 아니거나, 켰는데 홈 리전이 없거나, 대기열 URL이 홈 리전의 SQS가
            아닐 때
    """
    from cremore.engine.scanning.trigger_setting_store import queue_url
    out = {"control_tower_enabled": False, "control_tower_region": "", "lifecycle_queue_url": "",
           "lifecycle_queue_acknowledged": False, **(current or {}),
           **{key: body[key] for key in CONTEXT_FIELDS if key in body}}
    for key in ("control_tower_enabled", "lifecycle_queue_acknowledged"):
        if type(out[key]) is not bool:
            raise ValueError("AWS_CONTROL_TOWER_INVALID_SETTING")
    region = out["control_tower_region"]
    if not isinstance(region, str) or (region and not REGION.fullmatch(region)):
        raise ValueError("AWS_CONTROL_TOWER_INVALID_REGION")
    if out["control_tower_enabled"] and not region:
        raise ValueError("AWS_CONTROL_TOWER_HOME_REGION_REQUIRED")
    out["lifecycle_queue_url"] = queue_url(out["lifecycle_queue_url"])
    if out["lifecycle_queue_url"]:
        from urllib.parse import urlsplit
        host = urlsplit(out["lifecycle_queue_url"]).hostname
        if not region or host != f"sqs.{region}.amazonaws.com" + (".cn" if region.startswith("cn-") else ""):
            raise ValueError("AWS_CONTROL_TOWER_QUEUE_REGION_MISMATCH")
    return {key: out[key] for key in CONTEXT_FIELDS}


def _stored(repo) -> tuple[dict, dict]:
    """저장된 설정 값과 그 기록 전체 (둘 다 없으면 빈 dict)"""
    record = repo.get_setting(KEY) or {}
    return (record.get("value") or {}), record


def stored(repo) -> dict:
    """
    저장된 설정 문서(호출자가 필드 하나를 바꿔 다시 쓸 수 있게)

    Args:
        repo: 저장소

    Returns:
        dict: 저장된 값, 없으면 빈 dict
    """
    return _stored(repo)[0]


def _csv(value: str, pattern: re.Pattern) -> list[str]:
    """쉼표 목록에서 형식이 맞는 값만 중복 없이 정렬"""
    return sorted({item.strip() for item in value.split(",") if pattern.fullmatch(item.strip())})


def _listed(value, pattern: re.Pattern) -> list[str]:
    """목록이나 쉼표 문자열에서 형식이 맞는 값만 중복 없이 정렬"""
    if isinstance(value, str):
        return _csv(value, pattern)
    if isinstance(value, list):
        return sorted({str(item).strip() for item in value if pattern.fullmatch(str(item).strip())})
    return []


def config(settings, repo) -> dict:
    """
    유효 설정

    Args:
        settings: 설정
        repo: 저장소

    Returns:
        dict: Control Tower 맥락, enabled, external_id·ou_ids·excludes, updated_by·updated_at
    """
    stored, record = _stored(repo)
    stored_external = str(stored.get("external_id") or "").strip()
    try:
        context = normalize_context(stored)
    except ValueError:
        logger.debug("config: operation could not complete", exc_info=True, extra=STACK_ONLY)
        context = normalize_context({})
    return {
        **context,
        # 자동 등록은 범위를 넓히는 일이라 관리자가 켠다
        "enabled": stored.get("enabled", False) is True,
        "external_id": (stored_external if EXTERNAL_ID.fullmatch(stored_external) else None) or None,
        "ou_ids": _listed(stored.get("ou_ids"), OU_ID),
        "excludes": _listed(stored.get("excludes"), ACCOUNT_ID),
        "updated_by": record.get("updated_by") or None,
        "updated_at": record.get("updated_at"),
    }


def effective(settings, repo) -> bool:
    """
    지금 sweep을 돌릴지

    Args:
        settings: 설정
        repo: 저장소

    Returns:
        bool: 켜져 있고 역할을 위임받을 ExternalId가 있으면 True
    """
    current = config(settings, repo)
    return bool(current["enabled"] and current["external_id"])
