"""
CreMore가 직접 보내는 담당자 연락(메일·Slack)의 설정과 시험 발송

1. 연락 발송 설정: 중계 서버 비밀번호와 봇 토큰은 설정 잠금 밖에서 봉인하고 돌려주지 않는다. 설정과 감사 기록은 한
   트랜잭션에 함께 남긴다
2. 시험 발송: 한 채널로 한 사람에게 짧은 메시지 한 통을 보내고 결과를 감사 기록에 남긴다
"""

from __future__ import annotations

import datetime as _dt
import uuid

from cremore.service.service_error import ServiceError
from cremore.utils.failure import FailureReason

_CONTACT_TARGET = uuid.uuid5(uuid.NAMESPACE_URL, "cremore:contact_delivery")

# --- CreMore가 직접 보내는 담당자 연락 (cremore/engine/governance/contact_setting_store.py) -----------------------------
# 중계 서버 비밀번호와 봇 토큰은 받자마자 봉인하고 절대 돌려주지 않는다. 저장과 시험은 감사 기록에 남긴다.


def _contact_audit(repo, actor: str, event_type: str, note: str) -> None:
    """연락 발송 설정의 저장·시험 감사 기록 한 줄"""
    from cremore.engine.model.domain_model import FindingEvent

    repo.record_finding_event(FindingEvent(target_type="contact_delivery", target_id=_CONTACT_TARGET, actor=actor,
                                           event_type=event_type, note=note))


def contact_delivery_view(repo, settings) -> dict:
    """
    연락 발송 설정 (비밀번호와 토큰은 저장 여부만)

    Args:
        repo: Repository
        settings: cremore.config.Settings

    Returns:
        dict: 메일·Slack 설정과 허용 도메인
    """
    from cremore.engine.governance import contact_setting_store as contact

    return contact.public(repo)


def save_contact_delivery(repo, settings, body: dict, actor: str) -> dict:
    """
    연락 발송 설정 바꾸기 (빈 비밀은 아직 적용되는 저장된 것을 그대로 둔다)

    Args:
        repo: Repository
        settings: cremore.config.Settings
        body: mail·slack·allowed_domains (콘솔 주소는 PUBLIC_HOST)
        actor: 저장한 사람

    Returns:
        dict: 저장 뒤의 연락 발송 설정
    """
    from cremore.engine.governance import contact_setting_store as contact
    from cremore.engine.store.installation_settings_engine import locked_installation_settings

    try:
        saved, value, note = contact.prepare(repo, settings, body)
        # 알림 설정의 콘솔 주소 변경과 같은 설정 잠금: 이 저장이 설정(유지할 비밀 포함)을 읽은 뒤 다른 관리자가 먼저
        # 저장했으면 덮어쓰지 않는다. 감사·SIEM 내보내기를 쓰지 못하면 설정과 새로 봉인한 비밀도 남지 않는다.
        with locked_installation_settings(repo) as bound:
            if contact.saved_setup(bound) != saved:
                raise contact.ContactError("SETTING_CHANGED_MEANWHILE", FailureReason.CONFLICT)
            bound.put_setting(contact.SETTING_KEY, value, actor)
            _contact_audit(bound, actor, "CONTACT_DELIVERY_SAVED", note)
            view = contact.public(bound)
    except contact.ContactError as exc:
        raise ServiceError(exc.reason, exc.code) from None
    return view


def send_test_message(repo, settings, body: dict, actor: str) -> dict:
    """
    한 채널로 한 사람에게 짧은 시험 메시지 (관리자가 설정이 동작하는지 본다)

    보내지 못한 시험(중계 서버나 Slack의 거절, 시간당 한도)도 감사 기록에 남긴다.

    Args:
        repo: Repository
        settings: cremore.config.Settings
        body: {"channel": "mail"|"slack", "to": 받는 사람}
        actor: 시험한 사람

    Returns:
        dict: {"delivered": [...], "failed": [{"to", "code"}]}
    """
    from cremore.engine.governance import contact_delivery_engine as contact_delivery
    from cremore.engine.governance import contact_setting_store as contact

    channel = body.get("channel") if isinstance(body, dict) else None
    if channel not in contact.CHANNELS:
        raise ServiceError(FailureReason.INVALID, "CONTACT_CHANNEL_INVALID")
    try:
        ready = contact.channels(repo)
        to = contact.recipients(channel, [body.get("to")], ready["allowed_domains"], ready["allowed_channels"])
        contact.reserve(repo, actor, len(to), _dt.datetime.now(_dt.UTC))
        sent = contact_delivery.send(repo, settings, channel, to, "CreMore contact test",
                            "CreMore 연락 발송 시험입니다. A CreMore contact test.")
    except contact.ContactError as exc:
        if exc.reason in (FailureReason.RATE_LIMITED, FailureReason.UPSTREAM):  # 보내지 못함: 중계 서버나 Slack의 거절, 또는 시간당 한도
            _contact_audit(repo, actor, "CONTACT_DELIVERY_TESTED", f"{channel} failed={exc.code}")
        raise ServiceError(exc.reason, exc.code) from None
    _contact_audit(repo, actor, "CONTACT_DELIVERY_TESTED", f"{channel} delivered={len(sent['delivered'])}"
                   + "".join(f" failed={item['code']}" for item in sent["failed"]))
    return sent
