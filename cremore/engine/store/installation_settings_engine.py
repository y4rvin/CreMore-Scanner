"""설치 설정 저장의 공통 잠금과 추가 전용 감사 행"""

import uuid

_SETTING_TARGET = uuid.uuid5(uuid.NAMESPACE_URL, "cremore:installation_setting")


def change_note(what: str, changes: dict, plain: tuple[str, ...] = ()) -> str:
    """
    관리자 설정 변경의 감사 메모(어느 필드가 바뀌었는지만, 주소·식별자를 읽을 수 있는 값은 남기지 않는다)

    스위치는 on/off, 숫자는 그대로, 목록·맵은 크기, 문자열은 set/cleared로 쓴다. plain에 든 필드는 정해진 값으로
    검사된 것이라 고른 값을 그대로 보인다(선택값은 그 값, 그런 값의 맵은 key:value 쌍).

    Args:
        what: 바꾼 설정 이름 (예: 'scan_schedules')
        changes: {필드: 새 값}
        plain: 값을 그대로 보여도 되는 필드 이름

    Returns:
        str: 500자 이하 메모

    Examples:
        ('alerts', {'enabled': True, 'webhook': 'https://...'}) -> 'alerts enabled=on webhook=set'
    """
    def shown(name, value) -> str:
        if isinstance(value, bool):
            return "on" if value else "off"
        if isinstance(value, int | float):
            return str(value)
        if isinstance(value, dict) and name in plain:
            return ",".join(f"{key}:{item}" for key, item in sorted(value.items())) or "0"
        if isinstance(value, list | dict):
            return str(len(value))
        if name in plain and value:
            return str(value)
        return "set" if value else "cleared"
    return " ".join([what, *(f"{name}={shown(name, value)}" for name, value in changes.items())])[:500]


SETTINGS_LOCK = "installation-settings:lock"


def locked_installation_settings(repo):
    """
    관리자 설정 저장이 모두 잡는 하나의 잠금

    언제나 있는 행을 잠그므로 한 설정의 첫 저장 두 개도 서로 기다린다(PostgreSQL에서 아직 저장되지 않은 설정의
    행 잠금은 아무것도 잠그지 않는다).

    Args:
        repo: 저장소

    Returns:
        locked_settings 문맥 관리자
    """
    from cremore.engine.store.settings_store import locked_settings

    if repo.get_setting(SETTINGS_LOCK) is None:
        repo.claim_slot(SETTINGS_LOCK, 0, "system:settings")  # 없을 때만 넣는다: 동시에 처음 쓰는 쪽들도 모두 이 행을 찾는다
    return locked_settings(repo, setting_key=SETTINGS_LOCK)


def setting_changed(bound, actor: str, what: str, changes: dict, plain: tuple[str, ...] = ()) -> None:
    """
    관리자 설정 변경의 감사 행을 변경을 저장하는 같은 트랜잭션에 남김

    Args:
        bound: 설정 잠금 트랜잭션에 묶인 저장소
        actor: 바꾼 관리자
        what: 바꾼 설정 이름
        changes: {필드: 새 값}
        plain: 값을 그대로 보여도 되는 필드 이름 (change_note 참고)
    """
    from cremore.engine.model.domain_model import FindingEvent

    bound.record_finding_event(FindingEvent(target_type="installation_setting", target_id=_SETTING_TARGET, actor=actor,
                                            event_type="INSTALLATION_SETTING_CHANGED",
                                            note=change_note(what, changes, plain)))
