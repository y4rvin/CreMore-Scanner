"""
관리자가 정하는 설치 설정과 환경이 잠근 것

1. 저장 공통: 바뀐 필드를 가진 설정만 감사 기록과 한 트랜잭션에 저장하고, 다른 저장이 앞섰으면 거절한다
2. 이 설치가 자기 디스크에 두는 자격증명 (읽기만)
3. 발견 자격증명 검증·권한 탐색·다른 호스트 검증 스위치 (환경이 잠그면 켤 수 없다)
4. 스캔 설정: S3 Inventory 보고서 연결, 스캔 트리거, 설치 파일 크기 상한
"""

from __future__ import annotations

import logging

from cremore.config import (
    SCAN_SCOPE_SETTING_PAGE_SIZE,
    SCAN_SCOPE_SETTING_PROFILE_LIMIT,
)
from cremore.engine.github import scan_switch_store as scan_switches
from cremore.engine.scanning import inventory_manifest_store as inventory_manifests
from cremore.engine.scanning import trigger_setting_store as trigger_settings
from cremore.engine.scanning import verification_switch_store as verification_switch
from cremore.engine.source.collector_builder_engine import (
    MAX_OBJECT_MIB_CHOICES,
    MAX_OBJECT_MIB_KEY,
    installation_mib,
)
from cremore.engine.store.installation_settings_engine import (
    locked_installation_settings,
    setting_changed,
)
from cremore.service.service_error import ServiceError, parse_uuid
from cremore.utils.failure import FailureReason
from cremore.utils.logger import log_safe
from cremore.utils.time_format import isoformat as _iso

logger = logging.getLogger(__name__)


def changed_fields(before: dict, after: dict, names) -> dict:
    """
    요청이 값을 바꾸는 필드만 (값이 없는 문자열은 빈 문자열로 본다): 감사 기록이 이름을 남기는 필드

    Args:
        before: 지금 저장된(또는 적용 중인) 값
        after: 요청이 저장할 값
        names: 살펴볼 필드 이름

    Returns:
        dict: 바뀌는 필드 이름 -> 새 값
    """
    def plain(value):
        """
        값이 없는 문자열(None)을 빈 문자열로 맞춰 비교한다

        Args:
            value: 비교할 필드 값

        Returns:
            str | 값: 값이 없으면 빈 문자열, 아니면 value 그대로
        """
        return "" if value is None else value
    return {name: after[name] for name in names if name in after and plain(after[name]) != plain(before.get(name))}


def save_settings(repo, values: dict[str, dict], actor: str, what: str, changes: dict, plain: tuple[str, ...] = (),
                  owners: dict[str, str] | None = None, base: dict | None = None) -> bool:
    """
    관리자의 설정과 그 변경을 적은 감사 기록을 한 트랜잭션에 저장 (change_note)

    바뀌는 것만 저장한다: 바뀌는 필드가 없으면 아무것도, 여러 설정 중에는 바뀌는 필드를 가진 설정만(owners가 필드마다
    그 설정을 알려 준다). 그래서 무엇이 바뀌었는지 적은 기록 없이 "마지막으로 바꾼 사람"이 움직이지 않는다.
    base는 여러 필드를 가진 설정마다 요청이 읽고 그 위에 값을 만든 행이다. 그 뒤 다른 관리자의 저장이 앞섰으면 그것을
    덮어쓰지 않고 거절한다(시각이 아니라 저장된 값을 비교한다: 한 시각에 두 저장이 들어갈 수 있다).

    Args:
        repo: Repository
        values: 설정 키 -> 저장할 값
        actor: 저장한 사람
        what: 감사 기록에 적을 설정 이름
        changes: 바뀌는 필드 (changed_fields)
        plain: 닫힌 값으로 검사해 고른 그대로 보여 줄 필드
        owners: 필드 이름 -> 그 필드를 가진 설정 키
        base: 설정 키 -> 요청이 읽은 행

    Returns:
        bool: 무엇이든 저장했으면 True
    """
    if owners is not None:
        values = {key: value for key, value in values.items() if key in {owners[name] for name in changes}}
    if not values or not changes:
        return False
    with locked_installation_settings(repo) as bound:
        for key, row in (base or {}).items():
            if key in values and (bound.get_setting(key) or {}).get("value") != (row or {}).get("value"):
                raise ServiceError(FailureReason.CONFLICT, "SETTING_CHANGED_MEANWHILE: another admin saved this setting first; reload it "
                                        "and save again")
        bound.put_settings(values, actor)
        setting_changed(bound, actor, what, changes, plain)
    return True


def local_credentials(settings) -> dict:
    """
    이 설치가 자기 디스크에 두는 자격증명 (값은 없이 설정 여부만)

    Args:
        settings: 프로세스가 시작할 때 읽은 cremore.config.Settings

    Returns:
        dict: 자격증명마다 어디에 있는지와 교체할 수 있는지
    """
    from cremore.engine.secretstore.credential_source_engine import local_credentials as kept_here

    return kept_here(settings)


def verification_view(repo, settings) -> dict:
    """
    발견 자격증명 검증 스위치

    Args:
        repo: Repository
        settings: cremore.config.Settings

    Returns:
        dict: 적용 여부, 스위치, 설치가 허용하는지, 마지막으로 바꾼 사람·시각
    """
    current = verification_switch.switch(repo)
    return {
        "enabled": bool(settings.verification_enabled) and current["enabled"],
        "switch": current["enabled"],
        "installation_allows": bool(settings.verification_enabled),
        "updated_by": current["updated_by"],
        "updated_at": _iso(current["updated_at"]) if current["updated_at"] else None,
        # 무료 확인 호출이 없는 서비스의 과금되는 확인 호출(키마다 한 번, 기본 켬)
        "billable": verification_switch.switch(repo, verification_switch.BILLABLE_KEY)["enabled"],
        # 확인이 곧 로그인·데이터 읽기·토큰 발급인 확인(기본 꺼짐)
        "intrusive": verification_switch.switch(repo, verification_switch.INTRUSIVE_KEY)["enabled"],
        # 회사가 등록한 확인 허용 주소(자체 설치 서비스·DB — 검사한 내용 속 주소로 보낼 때 이 안만)
        "allowed_hosts": sorted(verification_switch.allowed_hosts(repo)),
    }


def save_verification(repo, settings, body: dict, actor: str) -> dict:
    """
    발견 자격증명 검증 켜기·끄기 (CREDENTIAL_VERIFICATION_MODE=disabled면 켤 수 없다)

    Args:
        repo: Repository
        settings: cremore.config.Settings
        body: {"enabled": true|false}, {"billable": true|false}, {"intrusive": true|false}, {"allowed_hosts": [...]} 중 하나 이상
        actor: 바꾼 사람

    Returns:
        dict: 저장 뒤의 verification_view
    """
    body = body or {}
    billable = body.get("billable")
    if "billable" in body and not isinstance(billable, bool):
        raise ServiceError(FailureReason.INVALID, "billable must be true or false")
    if "allowed_hosts" in body:
        _save_allowed_hosts(repo, body["allowed_hosts"], actor)
    for name, key in (("billable", verification_switch.BILLABLE_KEY), ("intrusive", verification_switch.INTRUSIVE_KEY)):
        if name in body:
            value = body[name]
            if not isinstance(value, bool):
                raise ServiceError(FailureReason.INVALID, f"{name} must be true or false")
            save_settings(repo, {key: {"enabled": value}}, actor, key,
                          changed_fields(verification_switch.switch(repo, key), {"enabled": value}, ["enabled"]))
    if "enabled" not in body and any(name in body for name in ("billable", "intrusive", "allowed_hosts")):
        return verification_view(repo, settings)
    enabled = body.get("enabled")
    if not isinstance(enabled, bool):
        raise ServiceError(FailureReason.INVALID, "enabled must be true or false")
    if enabled and not settings.verification_enabled:
        raise ServiceError(FailureReason.CONFLICT, "VERIFICATION_LOCKED: CREDENTIAL_VERIFICATION_MODE=disabled locks verification off "
                                "for this installation")
    save_settings(repo, {verification_switch.KEY: {"enabled": enabled}}, actor, verification_switch.KEY,
                  changed_fields(verification_switch.switch(repo), {"enabled": enabled}, ["enabled"]))
    logger.info("credential verification switched %s by %s", "on" if enabled else "off", log_safe(actor))
    return verification_view(repo, settings)


def _save_allowed_hosts(repo, hosts, actor: str) -> None:
    """확인 허용 주소 저장 (호스트[:포트] 모양만, 소문자, 중복 없이, 바뀌었을 때만 감사와 함께)"""
    if not isinstance(hosts, list) or len(hosts) > verification_switch.MAX_ALLOWED_HOSTS:
        raise ServiceError(FailureReason.INVALID, "allowed_hosts must be a list of at most 100 host[:port] values")
    cleaned = []
    for item in hosts:
        value = item.strip().lower() if isinstance(item, str) else ""
        if not verification_switch.ALLOWED_HOST.fullmatch(value):
            raise ServiceError(FailureReason.INVALID, "allowed_hosts: each value must be a host or host:port (no scheme, path or wildcard)")
        if value not in cleaned:
            cleaned.append(value)
    key = verification_switch.ALLOWED_HOSTS_KEY
    before = sorted(verification_switch.allowed_hosts(repo))
    if before == sorted(cleaned):
        return
    save_settings(repo, {key: {"hosts": cleaned}}, actor, key, changed_fields({"hosts": before}, {"hosts": sorted(cleaned)}, ["hosts"]))
    logger.info("verification allowed hosts changed by %s (%d)", log_safe(actor), len(cleaned))


def _scan_toggle_view(repo, key: str, allowed: bool, switch_fn) -> dict:
    """검증한 토큰을 더 보내는 스캔 스위치 하나 (검증이 켜져 있어야 한다)"""
    current = switch_fn(repo)
    return {
        "enabled": bool(allowed) and current["enabled"],
        "switch": current["enabled"],
        "installation_allows": bool(allowed),
        "requires_verification": True,
        "updated_by": current["updated_by"],
        "updated_at": _iso(current["updated_at"]) if current["updated_at"] else None,
    }


def _save_scan_toggle(repo, key: str, allowed: bool, lock_msg: str, body: dict, actor: str, switch_fn) -> dict:
    """스캔 스위치 하나 저장, 설치가 허용하지 않으면 켤 수 없다 (lock_msg)"""
    enabled = (body or {}).get("enabled")
    if not isinstance(enabled, bool):
        raise ServiceError(FailureReason.INVALID, "enabled must be true or false")
    if enabled and not allowed:
        raise ServiceError(FailureReason.CONFLICT, lock_msg)
    save_settings(repo, {key: {"enabled": enabled}}, actor, key,
                  changed_fields(switch_fn(repo), {"enabled": enabled}, ["enabled"]))
    logger.info("scan toggle %s switched %s by %s", key, "on" if enabled else "off", log_safe(actor))
    return _scan_toggle_view(repo, key, allowed, switch_fn)


def cross_host_view(repo, settings) -> dict:
    """
    다른 호스트 검증 스위치 (거절된 GitHub 토큰을 등록한 다른 호스트에서 다시 확인)

    Args:
        repo: Repository
        settings: cremore.config.Settings

    Returns:
        dict: 적용 여부, 스위치, 설치 허용, 검증 필요, 마지막으로 바꾼 사람·시각
    """
    return _scan_toggle_view(repo, scan_switches.CROSS_HOST_KEY, settings.verification_enabled,
                             scan_switches.cross_host_switch)


def save_cross_host(repo, settings, body: dict, actor: str) -> dict:
    """
    다른 호스트 검증 켜기·끄기

    Args:
        repo: Repository
        settings: cremore.config.Settings
        body: {"enabled": true|false}
        actor: 바꾼 사람

    Returns:
        dict: 저장 뒤의 cross_host_view
    """
    return _save_scan_toggle(repo, scan_switches.CROSS_HOST_KEY, settings.verification_enabled,
                             "VERIFICATION_LOCKED: CREDENTIAL_VERIFICATION_MODE=disabled locks found-token checks off "
                             "for this installation",
                             body, actor, scan_switches.cross_host_switch)


def inventory_manifests_view(repo, settings) -> dict:
    """
    버킷마다 읽을 S3 Inventory 보고서 연결

    Args:
        repo: Repository
        settings: cremore.config.Settings

    Returns:
        dict: 적용 중인 연결, 설정이 고정했는지, 마지막으로 바꾼 사람·시각
    """
    current = inventory_manifests.config(settings, repo)
    return {**current, "updated_by": current["updated_by"],
            "updated_at": _iso(current["updated_at"])}


def save_inventory_manifests(repo, settings, body: dict, actor: str) -> dict:
    """
    연결의 버킷을 AWS가 쓰는 S3 Inventory 보고서에 잇는다 (이미 있는 보고서의 위치만 기록)

    Args:
        repo: Repository
        settings: cremore.config.Settings
        body: {"bindings": {"<connection>/<bucket>": {manifest_bucket, manifest_key}}}
        actor: 바꾼 사람

    Returns:
        dict: 저장 뒤의 inventory_manifests_view
    """
    given = (body or {}).get("bindings")
    if given is None:
        raise ServiceError(FailureReason.INVALID, "MANIFEST_BINDINGS_REQUIRED: send {bindings: {\"<connection>/<bucket>\": "
                                "{manifest_bucket, manifest_key}}}")
    if inventory_manifests.pinned(settings) is not None:
        raise ServiceError(FailureReason.CONFLICT, "MANIFEST_BINDINGS_PINNED: SCAN_INVENTORY_MANIFESTS pins these bindings "
                                "for this installation")
    try:
        normalized = inventory_manifests.normalize(given)
    except inventory_manifests.ManifestBindingError as exc:
        raise ServiceError(FailureReason.INVALID, str(exc)) from None
    for identity in normalized:
        connection_id, _, _bucket = identity.partition("/")
        owner = parse_uuid(connection_id, "connection_id")
        # 스캔은 작업의 연결로 이 보고서 연결을 찾는다: 콘텐츠 소스의 것, 또는 AWS 연동이 버킷에 닿는 AWS 계정의 것
        # (cremore/service/scan_runtime_service.py)
        if repo.get_connection(owner) is None and repo.get_aws_account(owner) is None:
            raise ServiceError(FailureReason.CONFLICT, "MANIFEST_CONNECTION_UNKNOWN: bind a bucket of a registered connection or AWS account")
    save_settings(repo, {inventory_manifests.KEY: {"bindings": normalized}}, actor, inventory_manifests.KEY,
                  changed_fields(inventory_manifests.config(settings, repo), {"bindings": normalized}, ["bindings"]))
    logger.info("inventory manifest bindings set by %s (%d)", log_safe(actor), len(normalized))
    return inventory_manifests_view(repo, settings)


def _profile_options(repo, rows) -> list[dict]:
    names = {str(c.id): c.name for c in repo.list_connections()}
    names.update({str(a.id): a.name for a in repo.list_aws_accounts()})
    return [{"id": str(p.id), "name": p.name, "version": p.version, "connection": names.get(str(p.connection_id), ""),
             "schedule_minutes": p.schedule_minutes} for p in rows]


def bindable_profile_page(repo, cursor, selected, limit=SCAN_SCOPE_SETTING_PAGE_SIZE) -> dict:
    """승인된 프로필 한 페이지와 페이지 밖에 있어도 현재 묶인 프로필의 실제 상태를 반환한다."""
    rows, following = repo.list_scope_profiles_page(cursor=str(cursor) if cursor else None, limit=limit,
                                                   bindable_only=True)
    bound = repo.get_scope_profile(selected) if selected else None
    bindable = bound is not None and bound.approved_at and bound.event_mode == "ENABLED"
    options = _profile_options(repo, [*rows, bound] if bindable else rows)
    return {"items": options[:len(rows)], "next_cursor": following, "selected": options[-1] if bindable else None}


def bindable_profiles(repo) -> list[dict]:
    """
    트리거를 묶을 수 있는 승인된 범위 프로필 (PUT이 받는 것과 같은 목록, 최대 200개)

    Args:
        repo: Repository

    Returns:
        list[dict]: 프로필 ID·이름·판·대상 연결 이름·일정
    """
    return bindable_profile_page(repo, None, None, SCAN_SCOPE_SETTING_PROFILE_LIMIT)["items"]


def triggers_view(repo, settings) -> dict:
    """
    스캔 트리거: 고정된 일정·변경 피드 주기와 큐마다의 상태

    Args:
        repo: Repository
        settings: cremore.config.Settings

    Returns:
        dict: 일정·변경 피드·큐마다의 상태와 마지막으로 바꾼 사람·시각
    """
    view = trigger_settings.config(repo)
    return {**view, "updated_by": view["updated_by"],
            "updated_at": _iso(view["updated_at"])}


def save_scan_triggers(repo, settings, body: dict, actor: str) -> dict:
    """
    고객 큐 켜기·끄기와 승인된 범위 프로필에 묶기

    승인되지 않은 프로필은 거절하고 바뀐 필드만 저장한다.

    Args:
        repo: Repository
        settings: cremore.config.Settings
        body: trigger_setting_store.FIELDS 중 바꿀 필드
        actor: 바꾼 사람

    Returns:
        dict: 저장 뒤의 triggers_view
    """
    body = body or {}
    base = {trigger_settings.KEY: repo.get_setting(trigger_settings.KEY)}
    try:
        given = trigger_settings.normalize(body)
    except trigger_settings.TriggerSettingError as exc:
        raise ServiceError(FailureReason.INVALID, str(exc)) from None
    for kind in trigger_settings.QUEUES:
        if given.get(f"{kind}_profile_id"):
            bound = repo.get_scope_profile(parse_uuid(given[f"{kind}_profile_id"], f"{kind}_profile_id"))
            if bound is None or not getattr(bound, "approved_at", None):
                raise ServiceError(FailureReason.CONFLICT, "TRIGGER_PROFILE_NOT_APPROVED: bind an approved scope profile")
    save_settings(repo, {trigger_settings.KEY: trigger_settings.merged(repo, given)}, actor, trigger_settings.KEY,
                  changed_fields(trigger_settings.stored(repo), given, given), base=base)
    current = triggers_view(repo, settings)
    logger.info("scan triggers set by %s: sqs=%s", log_safe(actor), current["sqs"]["enabled"])
    return current


def collector_limit_view(repo) -> dict:
    """
    설치 파일 크기 상한: 고른 값과 고를 수 있는 값, 마지막으로 바꾼 사람·시각

    Args:
        repo: Repository

    Returns:
        dict: max_object_mib·choices·updated_by·updated_at
    """
    record = repo.get_setting(MAX_OBJECT_MIB_KEY) or {}
    return {"max_object_mib": installation_mib(repo), "choices": list(MAX_OBJECT_MIB_CHOICES),
            "updated_by": record["updated_by"] if record.get("updated_by") else None,
            "updated_at": _iso(record["updated_at"]) if record.get("updated_at") else None}


def save_collector_limit(repo, body: dict, actor: str) -> dict:
    """
    설치 파일 크기 상한 바꾸기(다시 시작 없이 다음에 만드는 수집기부터)

    Args:
        repo: Repository
        body: {"max_object_mib": 50 | 100 | 256}
        actor: 바꾼 사람

    Returns:
        dict: 저장 뒤의 collector_limit_view
    """
    body = body or {}
    given = body.get("max_object_mib")
    if set(body) - {"max_object_mib"} or type(given) is not int or given not in MAX_OBJECT_MIB_CHOICES:
        raise ServiceError(FailureReason.INVALID, "max_object_mib must be one of " + ", ".join(map(str, MAX_OBJECT_MIB_CHOICES)))
    base = {MAX_OBJECT_MIB_KEY: repo.get_setting(MAX_OBJECT_MIB_KEY)}
    save_settings(repo, {MAX_OBJECT_MIB_KEY: {"mib": given}}, actor, MAX_OBJECT_MIB_KEY,
                  changed_fields({"mib": installation_mib(repo)}, {"mib": given}, ["mib"]), base=base)
    logger.info("collector file size limit set to %s MiB by %s", log_safe(given), log_safe(actor))
    return collector_limit_view(repo)
