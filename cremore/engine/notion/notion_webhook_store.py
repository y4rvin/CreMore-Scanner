"""
Notion 웹훅 구독 설정과 감사 기록의 저장 계약.

1. rows는 내부 구독 설정을 읽고 public은 봉인 토큰을 제외한 표시 필드만 돌려준다.
2. save와 audit는 서비스가 연 잠금·트랜잭션 안에서 설정과 감사 행을 기록한다.
3. 상태 전이·서명 검사·이벤트 등록 순서는 notion_hook_service가 담당한다.
"""

import uuid

from cremore.engine.model.domain_model import FindingEvent
from cremore.engine.notion import webhook_checker as provider

KEY = "notion_webhooks"
LOCK = "notion_webhooks:lock"
Error = provider.WebhookError


def rows(repo):
    """저장된 Notion 구독 설정의 복사본을 읽는다.

    Args:
        repo: 구독 설정을 읽을 저장소.

    Returns:
        dict: 구독 ID별 내부 설정; 봉인 토큰을 포함하므로 공개 응답에 직접 쓰지 않는다.
    """
    return dict((repo.get_setting(KEY) or {}).get("value") or {})


def save(repo, rows, actor):
    """구독 설정 전체를 같은 저장소 트랜잭션에 기록한다.

    Args:
        repo: 호출자의 잠금에 묶인 저장소.
        rows: 수정한 구독 ID별 설정.
        actor: 변경 주체.

    Returns:
        None: 설정을 저장하며 커밋은 바깥 트랜잭션이 담당한다.
    """
    repo.put_setting(KEY, rows, actor)


def audit(repo, identity, actor, action):
    """구독 변경을 기존 감사 사건 계약으로 기록한다.

    Args:
        repo: 설정 쓰기와 트랜잭션을 공유하는 저장소.
        identity: 구독 UUID 문자열.
        actor: 변경 주체.
        action: 구독 생성·확인·해제 사건 이름.

    Returns:
        None: 감사 행을 현재 트랜잭션에 추가한다.
    """
    repo.record_finding_event(FindingEvent(target_type="notion_webhook", target_id=uuid.UUID(identity),
        actor=actor, event_type=action))


def public(repo):
    """
    웹훅 구독 목록의 공개 모양 (봉인한 토큰은 없다)

    Args:
        repo: 저장소

    Returns:
        list[dict]: id·profile_id·state·expires_at·probe·last_received_at
    """
    return [{k: row.get(k) for k in ("id", "profile_id", "state", "expires_at", "probe", "last_received_at")}
            for row in rows(repo).values()]
