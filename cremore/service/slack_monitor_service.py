"""Slack DLP의 기존 호출 창구와 서비스 조립.

1. 수신 이후의 감시 세대·기한을 확인한다.
2. 탐지 서비스의 원문 없는 관측을 결과 반영 서비스에 전달한다.
3. 경고 발송은 별도 서비스에 위임하고 기존 API·DB 계약을 유지한다.
"""

import logging
import uuid
from dataclasses import replace

from cremore.config import (
    SLACK_DLP_EVENT_MAX_AGE_SECONDS,
    SLACK_DLP_MAX_DETECTIONS,
)
from cremore.engine.detection.detection_engine import EngineConfig
from cremore.engine.detection.slack_message_rule_engine import slack_message_definitions
from cremore.engine.detection.slack_rule_engine import slack_definitions
from cremore.engine.detection.verifier_engine import VerifierConfig
from cremore.engine.governance import contact_setting_store as contact
from cremore.engine.model.domain_model import FindingEvent
from cremore.engine.slack import monitor_setting_engine as setup
from cremore.engine.slack.message_engine import Message, file_meta, utcnow
from cremore.engine.slack.message_store import MessageStore
from cremore.engine.slack.monitor_policy_engine import active
from cremore.engine.source.collector_builder_engine import installation_mib
from cremore.service.scan_orchestration_service import ScanOrchestrationService
from cremore.service.service_error import ServiceError
from cremore.service.slack_detection_service import SlackDetectionService
from cremore.service.slack_finding_service import SlackFindingService
from cremore.service.slack_warning_delivery_service import SlackWarningDeliveryService
from cremore.utils.logger import STACK_ONLY
from cremore.utils.slack import SlackError

logger = logging.getLogger(__name__)
# 감시가 남기는 감사 행의 대상(실행기와 같은 값)
AUDIT_TARGET = uuid.uuid5(uuid.NAMESPACE_URL, "cremore:slack_dlp")


def view(repo, settings=None):
    """기존 감시 공개 응답을 반환한다.

    Args:
        repo: 설치 저장소.

    Returns:
        dict: 비밀이 없는 기존 설정·실행 상태·최근 결과.
    """
    return setup.public(repo, settings)


def save(repo, settings, body, actor, **kwargs):
    """감시 설정 엔진의 오류를 기존 서비스 오류로 전달한다.

    Args:
        repo: 설치 저장소.
        settings: 설치 설정.
        body: 기존 API 요청 본문.
        actor: 감사 기록의 변경자.
        **kwargs: 합성 시험용 연동 생성기.

    Returns:
        dict: 저장 후 기존 공개 응답.
    """
    try:
        return _save_settings(repo, settings, body, actor, **kwargs)
    except (contact.ContactError, SlackError) as exc:
        raise ServiceError(exc.reason, exc.code) from None


class SlackMonitorService:
    """기존 실행기에 탐지·결과 반영·전달 서비스를 조립하는 모듈형 호출 창구."""

    def __init__(self, repo, settings, *, http_client_factory=None, count=None):
        self.repo, self.settings = repo, settings
        self.count = count or (lambda _key: None)  # 실행기의 사유별 계수(파일 결과)
        self.store = MessageStore(repo)
        config = EngineConfig(fingerprint_key=settings.fingerprint_key_bytes,
                              verify=VerifierConfig(enabled=False),
                              max_detections=SLACK_DLP_MAX_DETECTIONS,
                              scan_engine=settings.detection_scan_engine)
        self.orchestrator = ScanOrchestrationService(
            repo, config=config, rule_provider=repo.list_rules,
            extra_definitions=slack_definitions() + slack_message_definitions())
        self.detector = SlackDetectionService(
            repo, settings, self.orchestrator, http_client_factory=http_client_factory)
        self.findings = SlackFindingService(repo, self.orchestrator)
        self.delivery = SlackWarningDeliveryService(
            repo, settings, http_client_factory=http_client_factory)

    @property
    def next_post(self):
        """기존 실행기·합성 시험의 발송 속도 제한 인터페이스를 유지한다.

        Returns:
            float: 다음 게시를 시작해도 되는 단조 시계 시각.
        """
        return self.delivery.next_post

    @next_post.setter
    def next_post(self, value):
        """발송 속도 제한 시각을 지정한다 (합성 시험이 대기를 건너뛸 때 쓴다).

        Args:
            value: 다음 게시를 시작해도 되는 단조 시계 시각.
        """
        self.delivery.next_post = value

    def author_name(self, author_id):
        """기존 작성자 조회 호출을 탐지 메타데이터 서비스에 위임한다.

        Args:
            author_id: Slack 작성자 ID.

        Returns:
            str: 안전한 표시 이름 또는 기존 ID 대체값.
        """
        return self.detector.author_name(author_id)

    def process(self, message):
        """감시 중인 메시지의 검사와 정제 결과 반영을 순서대로 실행한다.

        Args:
            message: 수신 정책을 통과한 메모리 메시지.

        Returns:
            str: 기존 처리 코드. 저장 직전의 OFF·룰 재검사는 결과 서비스가 수행한다.
        """
        if (not message.backfill and utcnow().timestamp() * 1_000_000 - message.revision
                > SLACK_DLP_EVENT_MAX_AGE_SECONDS * 1_000_000):
            return "processing_expired"  # 다시 읽은 지난 메시지는 나이를 보지 않는다(그 구간을 다시 읽으려는 것이다)
        config = setup.config(self.repo)
        if message.part:  # 파일을 지웠다(file_deleted — 채널 없이 파일 ID만): 그 파일을 실은 메시지마다
            # 조직 설치는 워크스페이스를 가리지 않는다(그 파일을 다른 워크스페이스 채널에 올렸을 수 있다)
            team = None if config.get("enterprise_id") else message.team_id
            return self._remove_files(message, self.store.file_rows(team, part=message.part)) or "untracked_delete"
        if not active(self.repo, config, message.config_version, message.channel_id):
            return "cancelled"
        channel = config["channels"].get(message.channel_id)
        if not channel:
            return "cancelled"
        code = self.findings.persist(self.detector.inspect(message, channel))
        if message.deleted:  # 메시지를 지우면 그 메시지에 올린 파일의 노출도 지운 것으로
            self._remove_files(message, self.store.file_rows(
                message.team_id, channel_id=message.channel_id, message_ts=message.message_ts))
        for file in message.files:
            self.count(self._file(message, channel, file))
        return code

    def _file(self, message, channel, file):
        """
        올린 파일 하나: 본문과 따로(행 ID·노출 위치가 다르다) 받아 문서 추출로 검사한다

        1. 같은 판을 이미 검사했으면 다시 받지 않는다(메시지를 고쳐도 파일 행은 그대로 — 파일 노출이 남는다)
        2. 봇에 files:read가 없거나, Slack 밖 파일이거나, 지웠거나, 설치 파일 크기 상한을 넘으면 받지 않고 기록만
        3. 받아서 검사·저장

        Returns:
            str: 사유별 계수 이름(file_detected·file_clean·file_partial·file_unchanged·files_scope_required 등)
        """
        if file["partial"] and "files:read" in self.detector.scopes():
            file = file_meta(self.detector.file_info(file["id"])) or file
        part = replace(message, part="file:" + file["id"], revision=max(file["version"], 1), text="", files=())
        old = self.store.get(part.key)
        if old and part.revision <= old["revision"]:
            return "file_unchanged"
        limit = installation_mib(self.repo) * 1024 * 1024
        if "files:read" not in self.detector.scopes():
            return self._not_scanned(message, file, "SLACK_DLP_FILES_SCOPE_REQUIRED", "files_scope_required")
        if file["external"] or file["gone"] or not file["url"]:
            return self._not_scanned(message, file, "SLACK_DLP_FILE_NOT_HOSTED", "file_not_hosted")
        if file["size"] > limit:
            return self._not_scanned(message, file, "INPUT_LIMIT", "file_too_large")
        data = self.detector.download(file["url"], limit)
        if data is None:
            return self._not_scanned(message, file, "SLACK_DLP_FILE_UNREADABLE", "file_unreadable")
        return "file_" + self.findings.persist(self.detector.inspect(part, channel, data))

    def _not_scanned(self, message, file, code, key):
        """받지 못한 파일을 경고 로그·감사에 남긴다(본문은 그대로 검사했다 — 파일 내용·이름은 남기지 않는다)"""
        note = f"channel={message.channel_id} ts={message.message_ts} file={file['id']} reason={code}"
        logger.warning("SLACK_DLP_MESSAGE_NOT_SCANNED %s", note, extra=STACK_ONLY)
        self.repo.record_finding_event(FindingEvent(target_type="slack_dlp", target_id=AUDIT_TARGET,
            actor="system:slack-dlp", event_type="SLACK_DLP_MESSAGE_NOT_SCANNED", note=note))
        return key

    def _remove_files(self, message, rows):
        """
        지운 메시지·지운 파일의 파일 부분 행마다 노출을 지운 것으로 기록한다

        Returns:
            str | None: 마지막 행의 처리 코드, 행이 없으면 None
        """
        code = None
        for row in rows:
            ref = Message(message.event_id, row["team_id"], row["channel_id"], row["message_ts"], row["thread_ts"],
                          message.revision, "", "", True, message.config_version, part=row["part"])
            code = self.findings.persist(self.detector.inspect(ref, {"name": row["channel_name"]}))
        return code

    def deliver_one(self):
        """탐지와 독립적인 경고 작업 하나를 기존 반환 코드로 처리한다.

        Returns:
            str | None: sent·retry·failed·cancelled 코드. 처리할 작업이 없으면 None.
        """
        return self.delivery.deliver_one()


def _save_settings(repo, settings, body, actor, *, http_client_factory=None):
    """검증·외부 확인·세대 계산 뒤 원래 잠금 안에서 설정과 취소를 함께 저장한다."""
    before, value, now, only_off, channel_only, ids, unchanged = setup.prepare_change(repo, body)
    if unchanged:
        return setup.public(repo, settings)
    only_removals = channel_only and set(ids) <= set(before["channels"])
    if only_removals:  # 뺀 채널과 남은 채널의 지난 기간 바꾸기는 Slack에 다시 묻지 않는다
        value["channels"] = {cid: dict(before["channels"][cid]) for cid in ids}
        setup.apply_backfill(before, value, body.get("backfill_days"))
    elif not only_off:
        setup.prepare_connection_settings(repo, settings, body, before, value, ids)
        setup.check_channels(repo, settings, before, value, ids, now, http_client_factory)
        setup.apply_backfill(before, value, body.get("backfill_days"))  # 새 채널은 지난 30일(기본)을 다시 읽는다
    setup.advance_policy(before, value, now, channel_only=channel_only)
    setup.commit_settings(repo, before, value, actor, body, channel_only=channel_only)
    return setup.public(repo, settings)
