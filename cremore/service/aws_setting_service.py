"""
AWS 설치 설정: 읽기 전용 조사 스위치, IAM Identity Center, Organizations 탐색, 자격증명 인벤토리 자동 수집

1. 보기: 지금 적용되는 값과 환경이 잠근 것, 마지막으로 바꾼 사람·시각
2. 저장: 입력 검사 → 환경 잠금 확인 → 바뀐 필드만 감사 기록과 함께 저장 (settings_service.save_settings)
3. Organizations 설정이 바뀌면 제외된 계정의 로컬 사용을 바로 막고 다시 탐색하도록 요청한다
"""

from __future__ import annotations

import logging

from cremore.config import AWS_ORG_DISCOVERY_INTERVAL_MINUTES
from cremore.engine.aws import organization_setting_store as aws_org_settings
from cremore.engine.aws import sso_assignment_engine as aws_sso
from cremore.engine.aws import sso_setting_store as aws_sso_settings
from cremore.engine.scanning import trigger_setting_store as trigger_settings
from cremore.service.service_error import ServiceError
from cremore.service.settings_service import changed_fields, save_settings
from cremore.utils.failure import FailureReason
from cremore.utils.logger import log_safe
from cremore.utils.time_format import isoformat as _iso

logger = logging.getLogger(__name__)


def identity_center_view(repo, settings) -> dict:
    """
    IAM Identity Center의 권한 세트

    Args:
        repo: Repository
        settings: cremore.config.Settings

    Returns:
        dict: 권한 세트와 마지막으로 바꾼 사람·시각
    """
    chosen = aws_sso_settings.permission_set(settings, repo)
    return {
        "permission_set": chosen["name"],
        "permission_set_updated_by": chosen["updated_by"] if chosen["updated_by"] else None,
        "permission_set_updated_at": _iso(chosen["updated_at"]) if chosen["updated_at"] else None,
    }


def save_identity_center(repo, settings, body: dict, actor: str) -> dict:
    """
    권한 세트 고르기

    Args:
        repo: Repository
        settings: cremore.config.Settings
        body: 바꿀 필드 permission_set
        actor: 바꾼 사람

    Returns:
        dict: 저장 뒤의 identity_center_view
    """
    body = body or {}
    chosen = aws_sso_settings.permission_set(settings, repo)
    name = chosen["name"]
    changes = {}
    if "permission_set" in body:
        value = body.get("permission_set")
        if value in (None, ""):
            name = ""
        else:
            if not isinstance(value, str):
                raise ServiceError(FailureReason.INVALID, "permission_set must be an IAM Identity Center permission set name")
            name = value.strip()
            if not aws_sso.PERMISSION_SET.fullmatch(name):
                raise ServiceError(FailureReason.INVALID, "permission_set must be an IAM Identity Center permission set name")
        changes[aws_sso_settings.PERMISSION_SET_KEY] = {"permission_set": name}
    asked = {"permission_set": name} if "permission_set" in body else {}
    noted = changed_fields({"permission_set": chosen["name"]}, asked, asked)
    # 2. 바뀐 필드만 감사 기록과 함께 저장
    save_settings(repo, changes, actor, "aws_identity_center", noted,
                  owners={"permission_set": aws_sso_settings.PERMISSION_SET_KEY})
    if "permission_set" in noted:
        logger.info("AWS Identity Center permission set set to %s by %s", log_safe(name or "(cleared)"), log_safe(actor))
    return identity_center_view(repo, settings)


def organizations_view(repo, settings) -> dict:
    """
    Organizations 탐색 설정 (StackSet의 공유 ExternalId, OU 범위, 제외 계정, Control Tower 정보)

    Args:
        repo: Repository
        settings: cremore.config.Settings

    Returns:
        dict: 설정 값, 지금 탐색하는지(effective), 주기, 마지막으로 바꾼 사람·시각
    """
    current = aws_org_settings.config(settings, repo)
    return {
        **{k: current[k] for k in ("enabled", "external_id", "ou_ids", "excludes", *aws_org_settings.CONTEXT_FIELDS)},
        "effective": aws_org_settings.effective(settings, repo),
        "interval_minutes": AWS_ORG_DISCOVERY_INTERVAL_MINUTES,
        "updated_by": current["updated_by"] if current["updated_by"] else None,
        "updated_at": _iso(current["updated_at"]) if current["updated_at"] else None,
    }


def save_organizations(repo, settings, body: dict, actor: str) -> dict:
    """
    StackSet의 공유 ExternalId, OU 범위, 탐색 스위치 저장

    무엇이든 바뀌었으면 제외된 조직 계정(OU 범위가 바뀌었으면 조직 계정 전부)을 배포 범위에서 빼고 다시 탐색하도록
    요청한다.

    Args:
        repo: Repository
        settings: cremore.config.Settings
        body: external_id·ou_ids·excludes·enabled·Control Tower 필드 중 바꿀 것
        actor: 바꾼 사람

    Returns:
        dict: 저장 뒤의 organizations_view
    """
    body = body or {}
    base = {aws_org_settings.KEY: repo.get_setting(aws_org_settings.KEY)}
    current = aws_org_settings.config(settings, repo)
    value = dict(aws_org_settings.stored(repo))

    if any(key in body for key in aws_org_settings.CONTEXT_FIELDS):
        try:
            context = aws_org_settings.normalize_context(body, value)
        except ValueError:
            raise ServiceError(FailureReason.INVALID, "AWS_CONTROL_TOWER_INVALID_SETTINGS") from None
        if (context["control_tower_enabled"] and context["lifecycle_queue_acknowledged"] and context["lifecycle_queue_url"]
                and context["lifecycle_queue_url"] == trigger_settings.stored(repo)["sqs_queue_url"]):
            raise ServiceError(FailureReason.CONFLICT, "AWS_CONTROL_TOWER_SEPARATE_QUEUE_REQUIRED")
        value.update(context)

    if "external_id" in body:
        given = str(body.get("external_id") or "").strip()
        if given and not aws_org_settings.EXTERNAL_ID.fullmatch(given):
            raise ServiceError(FailureReason.INVALID, "external_id must be the StackSet's shared STS ExternalId")
        value["external_id"] = given
    for field, pattern, what in (
            ("ou_ids", aws_org_settings.OU_ID, "organizational unit ids"),
            ("excludes", aws_org_settings.ACCOUNT_ID, "12-digit AWS account ids")):
        if field not in body:
            continue
        given = body.get(field) or []
        if not isinstance(given, list) or len(given) > 500:
            raise ServiceError(FailureReason.INVALID, f"{field} must be a list of at most 500 {what}")
        cleaned = [str(item).strip() for item in given]
        if any(not pattern.fullmatch(item) for item in cleaned):
            raise ServiceError(FailureReason.INVALID, f"{field} must contain only {what}")
        value[field] = sorted(set(cleaned))
    if "enabled" in body:
        given = body.get("enabled")
        if not isinstance(given, bool):
            raise ServiceError(FailureReason.INVALID, "enabled must be true or false")
        value["enabled"] = given
    value.pop("auto_validate", None)  # 가져온 계정은 늘 확인한다
    if value.get("enabled") and not value.get("external_id"):
        # 다른 ExternalId로 배포된 역할은 맡을 수 없으므로, ExternalId 없는 스윕은 쓸 수 없는 레코드만 등록한다
        raise ServiceError(FailureReason.CONFLICT, "EXTERNAL_ID_NOT_SET: the StackSet's shared ExternalId is needed before the sweep "
                                "can register accounts it could actually assume")
    # 2. 바뀐 필드만 감사 기록과 함께 저장
    if not save_settings(repo, {aws_org_settings.KEY: value}, actor, aws_org_settings.KEY,
                         changed_fields(current, value, [name for name in body if name in value]),
                         plain=("control_tower_region",), base=base):
        return organizations_view(repo, settings)  # 바뀐 것이 없다: 거둘 범위도 깨울 스윕도 없다
    # 3. 제외된 계정의 로컬 사용을 막고 다시 탐색하도록 요청
    from cremore.engine.aws.control_tower_sync import request_rediscovery
    # 제외는 로컬 사용을 바로 거둔다. OU를 좁히면 요청한 완전한 스윕이 새 소속을 증명할 때까지 보수적으로 막는다
    effective = aws_org_settings.config(settings, repo)
    scope_changed = current["ou_ids"] != effective["ou_ids"]
    for account in repo.list_aws_accounts():
        if account.source == "ORGANIZATION" and (account.account_id in effective["excludes"]
                                                   or (scope_changed and effective["ou_ids"])):
            repo.update_aws_account(account.id, in_deployment_scope=False)
    request_rediscovery(repo)
    logger.info("AWS organization discovery updated by %s (enabled=%s)", log_safe(actor), bool(value.get("enabled")))
    return organizations_view(repo, settings)
