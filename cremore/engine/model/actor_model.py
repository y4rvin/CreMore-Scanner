"""행위자 식별: 사람 요청의 고정 수행자와 감사 기록에 남기는 행위자 참조"""

from __future__ import annotations

import logging
import uuid

from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

# 사람이 보낸 모든 요청의 수행자(로그인이 없다 — 콘솔·CLI 모두 이 값, 화면은 "보안 담당자"로 보인다)
LOCAL_ACTOR = "operator"
ACTOR_NAMESPACE = uuid.UUID("6ba7b811-9dad-11d1-80b4-00c04fd430c8")


def actor_uuid(actor: str) -> uuid.UUID:
    """
    행위자 id의 고정 UUID 참조(감사 기록은 참조만 저장한다)

    Args:
        actor: 행위자 id (UUID 문자열이면 그대로 쓴다)

    Returns:
        uuid.UUID: UUID면 그 값, 아니면 uuid5

    Examples:
        "00000000-0000-0000-0000-000000000001" -> UUID('00000000-0000-0000-0000-000000000001')
    """

    try:
        return uuid.UUID(str(actor))
    except (ValueError, AttributeError, TypeError):
        logger.debug("actor_uuid: handled exception", exc_info=True, extra=STACK_ONLY)
        return uuid.uuid5(ACTOR_NAMESPACE, f"cremore:actor:{actor}")
