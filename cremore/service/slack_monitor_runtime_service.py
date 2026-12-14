"""HTTP 수신 뒤 제한된 메모리 큐에서 탐지·스레드 경고를 처리한다.

1. 수신(receive): 서명이 확인된 이벤트 중 감시 대상만 제한된 메모리 큐에 넣는다.
2. 소비(consume): 별도 스레드가 큐에서 꺼내 검사·기록하고, 대기 중인 스레드 경고를 보낸다.
3. 다시 읽기(backfill): 끊긴 구간(재시작·큐 가득 참·늦은 이벤트·처리 실패)과 채널을 넣을 때의 지난 기간을 따로 스레드가
   conversations.history로 다시 읽어 같은 처리에 넣는다(cremore.service.slack_backfill_service).
4. 유지(run): 단일 수신 소유권을 잡고 상태를 주기로 저장하며, 종료하면 스레드를 멈춘다.

200 응답 후 프로세스가 죽으면 메모리의 미처리 본문은 잃지만, 다시 선 수신기가 그 구간을 다시 읽는다. 수신 프로세스는
설치당 하나만 실행한다.
"""

from __future__ import annotations

import datetime as dt
import logging
import queue
import threading
import time
from collections import Counter

from cremore.config import (
    SLACK_DLP_PRUNE_INTERVAL_SECONDS,
    SLACK_DLP_QUEUE_POLL_SECONDS,
    SLACK_DLP_QUEUE_SIZE,
    SLACK_DLP_RUNTIME_POLL_SECONDS,
    SLACK_DLP_SHUTDOWN_WAIT_SECONDS,
)
from cremore.engine.governance.contact_setting_store import ContactError
from cremore.engine.model.domain_model import FindingEvent
from cremore.engine.slack import monitor_setting_engine as setup
from cremore.engine.slack import runtime_lease_engine
from cremore.engine.slack.bolt_event_engine import BoltEventDispatcher
from cremore.engine.slack.gap_store import GapStore
from cremore.engine.slack.message_engine import eligible, time_value, utcnow
from cremore.engine.slack.message_store import MessageStore
from cremore.service.slack_backfill_service import SlackBackfillService, plan_backfills
from cremore.service.slack_monitor_service import AUDIT_TARGET as _AUDIT_TARGET
from cremore.service.slack_monitor_service import SlackMonitorService, active
from cremore.service.slack_public_protection_service import SlackPublicProtectionService
from cremore.utils.failure import FailureReason
from cremore.utils.logger import STACK_ONLY, request_scope

logger = logging.getLogger(__name__)


def _slack_ts(iso):
    """ISO 시각을 Slack ts 글자(초.마이크로초)로"""
    return f"{dt.datetime.fromisoformat(iso).timestamp():.6f}"


class SlackMonitorRuntime:
    """HTTP 연결과 독립적으로 탐지·전송 작업을 조합한다."""

    def __init__(self, repo, settings):
        self.repo, self.settings = repo, settings
        self.events = BoltEventDispatcher(settings)
        self.queue = queue.Queue(maxsize=SLACK_DLP_QUEUE_SIZE)
        self.stop = threading.Event()
        self.started = threading.Event()
        self.accepting = False
        self.startup_error = False
        self.counter_lock = threading.Lock()
        self.counts = Counter()
        self.current = {"enabled": False}
        self.status = {"state": "off"}
        self.gaps, self.queue_full_since, self.planned_version = GapStore(repo), None, None
        previous, config = setup.runtime_value(repo), setup.config(repo)
        if previous.get("heartbeat_at") and config["enabled"] and config.get("team_id"):
            # 수신기가 멈췄던 구간(마지막 생존 신호 ~ 지금)은 감시하는 채널 모두를 다시 읽는다
            self.gaps.record(config["team_id"], "", _slack_ts(previous["heartbeat_at"]), _slack_ts(utcnow().isoformat()),
                             "restart")

    def count(self, key):
        """본문이 없는 사유별 계수만 누적한다.

        Args:
            key: 계수 이름 (예: received, queued, queue_full).
        """
        with self.counter_lock:
            self.counts[key] += 1

    def receive(self, payload, config=None):
        """서명이 확인된 이벤트를 큐에 넣는다. 가득 찼으면 ACK 대신 503으로 재시도를 요청한다.

        Args:
            payload: 서명을 확인한 이벤트 본문.
            config: 이미 읽은 감시 설정 (없으면 저장소에서 읽는다).

        Returns:
            str: 처리 결과 코드 (queued 또는 대상이 아닌 사유). 수신기가 멈췄거나 큐가 가득 차면 ContactError(503).
        """
        current = setup.config(self.repo) if config is None else config
        self.count("received")
        self.status["last_event_at"] = utcnow().isoformat()
        try:
            message, reason = eligible(payload, current)
        except (ValueError, TypeError, AttributeError, OverflowError):
            logger.debug("receive: handled with a fallback", exc_info=True, extra=STACK_ONLY)
            message, reason = None, "invalid"
        if not message:
            self.count(reason)
            if reason == "body_limit":
                self.not_scanned(payload)
            if reason == "late_or_future":
                self.late(payload)
            return reason
        if not self.accepting or self.stop.is_set():
            raise ContactError("SLACK_EVENTS_RECEIVER_UNAVAILABLE", FailureReason.UNAVAILABLE)
        try:
            self.queue.put_nowait(message)
        except queue.Full:
            self.count("queue_full")
            # 큐가 가득 찬 첫 순간부터 다음에 받을 때까지를 구간으로(Slack이 다시 보내지만 끝내 잃을 수 있다)
            self.queue_full_since = self.queue_full_since or message.message_ts or _slack_ts(utcnow().isoformat())
            raise ContactError("SLACK_EVENTS_QUEUE_FULL", FailureReason.UNAVAILABLE, 1) from None
        if self.queue_full_since:
            since, self.queue_full_since = self.queue_full_since, None
            self.gaps.record(message.team_id, "", since, _slack_ts(utcnow().isoformat()), "queue_full")
        self.count("queued")
        return "queued"

    def late(self, payload):
        """너무 늦게 온 이벤트(감시 채널의 지난 메시지)를 버리지 않고 그 채널·ts 한 칸으로 남긴다(앞으로 올 시각은 남기지 않는다)"""
        event = payload["event"]
        inner = event.get("message") if event.get("subtype") == "message_changed" else event
        ts = inner.get("ts") if isinstance(inner, dict) else None
        stamp = time_value(ts)
        if stamp is not None and stamp < utcnow().timestamp() * 1_000_000:
            self.gaps.record(payload["team_id"], event["channel"], ts, ts, "late_event")

    def not_scanned(self, payload):
        """본문 상한(SLACK_DLP_MAX_TEXT_BYTES)을 넘었거나 텍스트가 아니어서 검사하지 못한 감시 대상 메시지를 경고 로그와
        감사에 남긴다(본문은 남기지 않는다). 상한 안의 긴 본문은 큐에 넣고 창으로 나눠 검사한다.

        한계: 상한을 넘는 본문은 검사하지 않는다. 그 메시지에 든 비밀은 찾지 못한 채 남고, 이 기록과 콘솔의
        "검사 누락 가능" 경고(사유별 계수 body_limit)로만 드러난다.

        Args:
            payload: eligible이 채널·작성 시각까지 확인한 이벤트 본문.
        """
        event = payload["event"]
        inner = event.get("message") if event.get("subtype") == "message_changed" else event
        note = f"channel={event['channel']} ts={inner.get('ts')}"
        logger.warning("SLACK_DLP_MESSAGE_NOT_SCANNED %s", note, extra=STACK_ONLY)
        self.repo.record_finding_event(FindingEvent(target_type="slack_dlp", target_id=_AUDIT_TARGET,
            actor="system:slack-dlp", event_type="SLACK_DLP_MESSAGE_NOT_SCANNED", note=note))

    def consume(self):
        """수신 응답과 별도로 검사·기록·재시도한다. 처리 직전 현재 OFF·세대를 다시 검사한다."""
        service = SlackMonitorService(self.repo, self.settings, count=self.count)
        while not self.stop.is_set():
            try:
                message = self.queue.get(timeout=SLACK_DLP_QUEUE_POLL_SECONDS)
            except queue.Empty:
                message = None
            if message:
                try:
                    with request_scope():
                        code = service.process(message)
                        self.count(code)
                    if code == "processing_expired":  # 큐에서 너무 오래 기다린 메시지는 다시 읽는다
                        self._failed(message)
                    self.status["last_processed_at"] = utcnow().isoformat()
                except Exception as exc:
                    logger.warning("Slack DLP processing failed: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
                    self.count("processing_failed")
                    self.status["last_error"] = "SLACK_DLP_PROCESSING_FAILED"
                    self._failed(message)
                finally:
                    del message
            # 수신 설정 오류·봇 연결 불일치 상태에서는 예전 대기 댓글도 발송하지 않는다.
            if not self.current.get("enabled") or self.status.get("state") != "listening":
                continue
            try:
                outcome = service.deliver_one()
                if outcome:
                    self.count("warning_" + outcome)
                    if outcome == "sent":
                        self.status["last_warning_at"] = utcnow().isoformat()
            except Exception as exc:
                logger.warning("Slack DLP delivery failed: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
                self.status["last_error"] = "SLACK_DLP_DELIVERY_FAILED"
                self.stop.wait(SLACK_DLP_RUNTIME_POLL_SECONDS)

    def _failed(self, message):
        """처리하지 못한 메시지 하나를 그 채널·ts 한 칸으로 남긴다(다시 읽기 스레드가 읽는다)"""
        if message.channel_id and message.message_ts and not message.backfill:
            try:
                self.gaps.record(message.team_id, message.channel_id, message.message_ts, message.message_ts,
                                 "processing_failed")
            except Exception as exc:  # noqa: BLE001 -- 구간 기록 실패가 소비 스레드를 멈추지 않게 한다
                logger.warning("Slack DLP gap record failed: %s", type(exc).__name__, extra=STACK_ONLY)

    def backfill(self):
        """
        끊긴 구간·지난 기간 다시 읽기(따로 스레드): 받는 중일 때만 열린 구간을 하나씩 읽는다. 설정 세대가 바뀌면 채널마다 고른
        지난 기간을 구간으로 연다. 한도 응답은 Retry-After만큼 기다린다.
        """
        service = SlackBackfillService(self.repo, self.settings, SlackMonitorService(self.repo, self.settings, count=self.count))
        while not self.stop.is_set():
            wait = SLACK_DLP_RUNTIME_POLL_SECONDS
            try:
                if self.current.get("enabled") and self.status.get("state") == "listening":
                    if self.planned_version != self.current.get("version"):
                        plan_backfills(self.gaps, self.current)
                        self.planned_version = self.current.get("version")
                    step = service.step()
                    wait = SLACK_DLP_RUNTIME_POLL_SECONDS if step is None else step
            except Exception as exc:  # noqa: BLE001 -- 다시 읽기 실패가 메시지 수신을 종료하지 않게 한다
                logger.warning("Slack DLP backfill failed: %s", type(exc).__name__, extra=STACK_ONLY)
            if wait:
                self.stop.wait(wait)

    def flush(self):
        """고정 상태·계수만 저장한다."""
        with self.counter_lock:
            counts = dict(self.counts)
        setup.save_runtime(self.repo, {**self.status, "heartbeat_at": utcnow().isoformat(),
            "counts": counts, "queue_size": self.queue.qsize(), "config_version": self.current.get("version", 0)})

    def provision(self):
        """설치 승인 뒤 공개 채널 참여를 별도 스레드에서 진행한다. ACK·생존 신호를 막지 않는다."""
        service = SlackPublicProtectionService(self.repo, self.settings)
        while not self.stop.is_set():
            try:
                service.step()
            except Exception as exc:  # noqa: BLE001 -- 별도 작업 실패가 메시지 수신을 종료하지 않게 한다.
                logger.warning("Slack public channel setup failed: %s", type(exc).__name__, extra=STACK_ONLY)
            self.stop.wait(SLACK_DLP_RUNTIME_POLL_SECONDS)

    def run(self):
        """단일 수신 소유권을 유지하고 HTTP 앱 수명에 맞춰 소비기를 종료한다."""
        consumer = provisioner = None
        try:
            with runtime_lease_engine.acquire(self.repo) as lease:
                self.current = setup.config(self.repo)
                self.status["receiver_started_at"] = utcnow().isoformat()
                consumer = threading.Thread(target=self.consume, name="slack-dlp-process", daemon=True)
                consumer.start()
                provisioner = threading.Thread(target=self.provision, name="slack-public-protection", daemon=True)
                provisioner.start()
                reader = threading.Thread(target=self.backfill, name="slack-dlp-backfill", daemon=True)
                reader.start()
                self.accepting = True
                self.started.set()
                last_prune = 0.0
                try:
                    while not self.stop.is_set():
                        lease.ping()
                        self.current = setup.config(self.repo)
                        if not consumer.is_alive():
                            raise RuntimeError("SLACK_DLP_CONSUMER_STOPPED")
                        if not provisioner.is_alive():
                            raise RuntimeError("SLACK_PUBLIC_PROTECTION_STOPPED")
                        if not reader.is_alive():
                            raise RuntimeError("SLACK_DLP_BACKFILL_STOPPED")
                        if not self.current["enabled"]:
                            self.status.update(state="off", last_error=None)
                        elif not active(self.repo, self.current, self.current["version"]):
                            self.status.update(state="error", last_error="SLACK_DLP_CONNECTION_CHANGED")
                        else:
                            try:
                                matches = setup.receiver_config(self.repo, self.settings)["receiver_app_matches"]
                            except ContactError as exc:
                                self.status.update(state="error", last_error=exc.code)
                            else:
                                self.status.update(state="listening" if matches else "error",
                                    last_error=None if matches else "SLACK_DLP_APP_MISMATCH")
                        # 설정 변경 때 새 세대 큐까지 비우지 않는다. service가 이전 세대만 취소한다.
                        if time.monotonic() - last_prune > SLACK_DLP_PRUNE_INTERVAL_SECONDS:
                            MessageStore(self.repo).prune(utcnow())
                            self.gaps.prune(utcnow())
                            last_prune = time.monotonic()
                        self.flush()
                        self.stop.wait(SLACK_DLP_RUNTIME_POLL_SECONDS)
                finally:
                    self.accepting = False
                    self.stop.set()
                    consumer.join(timeout=SLACK_DLP_SHUTDOWN_WAIT_SECONDS)
                    provisioner.join(timeout=SLACK_DLP_SHUTDOWN_WAIT_SECONDS)
                    reader.join(timeout=SLACK_DLP_SHUTDOWN_WAIT_SECONDS)
                    self.status.update(state="stopped", disconnected_at=utcnow().isoformat())
                    self.flush()
        except Exception as exc:
            self.accepting = False
            self.startup_error = True
            self.stop.set()
            logger.exception("Slack HTTP receiver stopped: %s", type(exc).__name__, extra=STACK_ONLY)
        finally:
            self.started.set()
