"""Slack 메시지 검사와 정제.

1. 공통 탐지 정책을 갱신하고 현재 본문만 메모리에서 검사한다.
2. 작성자 표시 이름을 보완하고 원문 없는 내부 관측을 만든다.
3. 결과 DB 쓰기·댓글 발송은 각각의 서비스에 남긴다.
"""

import time

from cremore.config import (
    SLACK_DLP_AUTHOR_CACHE_SECONDS,
    SLACK_DLP_AUTHOR_CACHE_SIZE,
    SLACK_DLP_MAX_DETECTIONS,
    SLACK_DLP_SCAN_OVERLAP_BYTES,
    SLACK_DLP_SCAN_WINDOW_BYTES,
    SLACK_DLP_SCOPE_CACHE_SECONDS,
)
from cremore.engine.detection.detection_engine import IDENTIFIER_ONLY_RULES
from cremore.engine.detection.detection_model import DetectorInput, ResourceRef
from cremore.engine.extraction import extract
from cremore.engine.slack import message_api_engine
from cremore.engine.slack.observation_model import SlackMessageRef, SlackObservation


class SlackDetectionService:
    """탐지와 표시 이름 보완을 조합하며 결과 저장·Slack 발송은 하지 않는다."""

    def __init__(self, repo, settings, orchestrator, *, http_client_factory=None):
        self.repo, self.settings, self.orchestrator = repo, settings, orchestrator
        self.http_client_factory = http_client_factory
        self.names = {}
        self._scopes = None

    def author_name(self, author_id):
        """엔진이 조회한 표시 이름을 기존 메모리 캐시 정책으로 재사용한다.

        Args:
            author_id: 메시지 작성자 ID.

        Returns:
            str: 표시 이름, 조회 실패 시 ID, 작성자가 없으면 기존 bot 표기.
        """
        if not author_id:
            return "bot"
        previous = self.names.get(author_id)
        if previous and previous[0] > time.monotonic():
            return previous[1]
        name = message_api_engine.author_name(self.repo, self.settings, author_id,
                                              http_client_factory=self.http_client_factory)
        if len(self.names) >= SLACK_DLP_AUTHOR_CACHE_SIZE:
            self.names.clear()
        self.names[author_id] = (time.monotonic() + SLACK_DLP_AUTHOR_CACHE_SECONDS, name)
        return name

    def scopes(self):
        """봇 토큰의 권한(SLACK_DLP_SCOPE_CACHE_SECONDS 동안 다시 묻지 않는다 — 다시 설치하면 그 뒤에 새 권한을 본다)"""
        if self._scopes is None or self._scopes[0] <= time.monotonic():
            found = message_api_engine.granted_scopes(self.repo, self.settings, http_client_factory=self.http_client_factory)
            self._scopes = (time.monotonic() + SLACK_DLP_SCOPE_CACHE_SECONDS, found)
        return self._scopes[1]

    def file_info(self, file_id):
        """이벤트가 덜 실은 파일 객체를 files.info로 다시 읽는다"""
        return message_api_engine.file_info(self.repo, self.settings, file_id, http_client_factory=self.http_client_factory)

    def download(self, url, limit):
        """봇 토큰으로 Slack 파일을 받는다(받지 못하면 None)"""
        return message_api_engine.download_file(self.repo, self.settings, url, limit,
                                                http_client_factory=self.http_client_factory)

    @staticmethod
    def resource(message, channel_name):
        """메시지(부분)의 결과 좌표: 파일 부분은 위치 끝에 #file/<파일 ID>를 붙여 본문 노출과 따로 둔다"""
        location = message.message_ts + ("#file/" + message.part.removeprefix("file:") if message.part else "")
        return ResourceRef(source_type="slack", resource=f"{message.team_id}/{message.channel_id}",
                           location=location, revision=str(message.revision), metadata={
            "source_instance": message.team_id, "exposure": "internal", "slack_team_id": message.team_id,
            "slack_channel_id": message.channel_id, "slack_channel_name": channel_name,
            "slack_user_id": message.author_id, "slack_message_ts": message.message_ts,
            "slack_thread_ts": message.thread_ts})

    def inspect(self, message, channel, data=None):
        """본문(또는 파일 부분이면 받은 파일 내용)을 검사하고 결과 반영에 필요한 정제 관측만 반환한다.

        Args:
            message: 감시 범위·시각 정책을 통과한 메모리 메시지(파일 부분이면 part가 있다).
            channel: 현재 승인된 채널 메타데이터.
            data: 파일 부분이면 받은 파일 바이트(문서 추출로 글자를 꺼내 검사한다).

        Returns:
            SlackObservation: 본문 없는 좌표·정제 탐지·검사 완전성·룰 스냅샷.
        """
        # 1. 같은 DB 위치·수정 버전 규약으로 공통 탐지 정책을 적용한다.
        resource = self.resource(message, channel["name"])
        self.orchestrator.refresh_rules()
        # 2. 원문은 공통 탐지 엔진의 메모리 입력으로만 전달한다. 긴 본문은 겹치는 창으로 나눠 검사한다. 파일은 다른 수집원과
        # 같은 문서 추출을 거친다(추출하지 못한 형식·한도는 일부만 검사로 남는다).
        if message.deleted:
            detections, complete = [], True
        elif data is not None:
            extracted = extract(data, filename=message.part.removeprefix("file:"))
            found = self.orchestrator.engine.scan(DetectorInput(extracted.data, resource, verify=False,
                                                                segments=extracted.segments))
            detections, complete = list(found), extracted.complete and getattr(found, "complete", True)
        else:
            detections, complete = self._scan_windows(message.text.encode("utf-8"), resource)
        author_name = self.author_name(message.author_id) if detections else message.author_id
        resource.metadata["slack_user_name"] = author_name
        # 3. 다른 미탐 비밀이나 주변 대화를 원문 문맥으로 저장하지 않는다.
        for detection in detections:
            detection.redacted_line = "[Slack message: credential redacted]"
        return SlackObservation(SlackMessageRef.from_message(message), resource, tuple(detections),
                                complete, self.orchestrator.disabled_detector_ids)

    def _scan_windows(self, data, resource):
        """본문을 SLACK_DLP_SCAN_WINDOW_BYTES 창으로, SLACK_DLP_SCAN_OVERLAP_BYTES씩 겹쳐 검사하고 결과를 합친다.

        한계: 겹침보다 긴 비밀이 창 경계에 걸리면 놓칠 수 있다. 창 수는 본문 상한(SLACK_DLP_MAX_TEXT_BYTES)으로 정해진다.

        Args:
            data: UTF-8 본문.
            resource: 결과 좌표.

        Returns:
            tuple: (탐지 결과 목록, 끝까지 검사했는지). 어느 창이든 일부만 검사했거나 합친 결과가 개수 상한을 넘으면
                끝까지 검사하지 않은 것이다(식별자만인 결과부터 버린다).
        """
        step = SLACK_DLP_SCAN_WINDOW_BYTES - SLACK_DLP_SCAN_OVERLAP_BYTES
        found, complete = {}, True
        for start in range(0, max(len(data) - SLACK_DLP_SCAN_OVERLAP_BYTES, 1), step):
            part = self.orchestrator.engine.scan(DetectorInput(
                data=data[start:start + SLACK_DLP_SCAN_WINDOW_BYTES], resource=resource, verify=False))
            complete = complete and getattr(part, "complete", True)
            for detection in part:
                found.setdefault((detection.extra_safe_data.get("catalog_id"), detection.fingerprint), detection)
        detections = list(found.values())
        if len(detections) > SLACK_DLP_MAX_DETECTIONS:
            detections = sorted(detections, key=lambda d: d.extra_safe_data.get("catalog_id") in IDENTIFIER_ONLY_RULES)
            detections, complete = detections[:SLACK_DLP_MAX_DETECTIONS], False
        return detections, complete
