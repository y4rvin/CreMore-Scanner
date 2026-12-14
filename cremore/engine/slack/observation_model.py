"""Slack 탐지와 결과 반영 사이의 내부 모델.

1. 이벤트의 위치·버전만 복사하고 메시지 본문은 전달하지 않는다.
2. 정제된 탐지와 완전성·정책 스냅샷을 결과 반영 서비스에 전달한다.
"""

from __future__ import annotations

from dataclasses import dataclass

from cremore.engine.detection.detection_model import ResourceRef, SanitizedDetection
from cremore.engine.slack.message_engine import Message, identity, part_key


@dataclass(frozen=True)
class SlackMessageRef:
    """원문 없이 결과·영수증·경고를 연결하는 메시지 좌표."""

    event_id: str
    team_id: str
    channel_id: str
    message_ts: str
    thread_ts: str
    revision: int
    author_id: str
    deleted: bool
    config_version: int
    part: str = ""  # "" = 본문, "file:<파일 ID>" = 올린 파일
    backfill: bool = False  # 다시 읽은 지난 메시지(경고 댓글을 달지 않는다)

    @classmethod
    def from_message(cls, message: Message) -> SlackMessageRef:
        """메모리 메시지에서 본문을 제외한 고정 필드만 가져온다.

        Args:
            message: 수신 정책을 통과한 메모리 메시지.

        Returns:
            SlackMessageRef: 원문·이전 본문·첨부 파일을 포함하지 않는 좌표.
        """
        return cls(message.event_id, message.team_id, message.channel_id, message.message_ts,
                   message.thread_ts, message.revision, message.author_id, message.deleted,
                   message.config_version, message.part, message.backfill)

    @property
    def key(self) -> str:
        """
        기존 DB 메시지 키와 동일한 식별자를 반환한다(파일 부분은 그 파일 ID를 더한다).

        Returns:
            str: 워크스페이스·채널·메시지 타임스탬프(·부분)로 만든 SHA-256 16진수.
        """
        return part_key(self.team_id, self.channel_id, self.message_ts, self.part)

    @property
    def receipt(self) -> str:
        """영수증 키: 본문은 예전 그대로(이벤트 ID), 파일 부분은 그 행마다(한 이벤트가 파일 여럿·메시지 여럿을 건드린다)"""
        return identity(self.team_id, self.event_id, *((self.key,) if self.part else ()))


@dataclass(frozen=True, repr=False)
class SlackObservation:
    """정제된 내부 관측. 지문을 포함하므로 일반 API·로그로 직렬화하지 않는다."""

    message: SlackMessageRef
    resource: ResourceRef
    detections: tuple[SanitizedDetection, ...]
    complete: bool
    disabled_detector_ids: frozenset[str]
