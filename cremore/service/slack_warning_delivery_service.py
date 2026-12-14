"""Slack 경고 작업의 전달.

1. 감시 세대·대상·활성 룰을 발송 직전 확인한다.
2. 기존 카드·Web API 엔진으로 게시하거나 기존 댓글을 갱신한다.
3. 같은 DB 작업에 성공·실패·429 재시도 상태를 기록한다.
"""

import logging

from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

import datetime as dt
import time
import uuid

from cremore.config import (
    SLACK_DLP_MAX_ATTEMPTS,
    SLACK_DLP_MAX_RETRY_DELAY_SECONDS,
    SLACK_DLP_PERMANENT_ERRORS,
    SLACK_DLP_POST_PACING_SECONDS,
    SLACK_DLP_RETRY_BACKOFF_BASE,
)
from cremore.engine.detection import rule_switch_store as switches
from cremore.engine.governance import contact_setting_store as contact
from cremore.engine.slack import message_api_engine
from cremore.engine.slack import monitor_setting_engine as setup
from cremore.engine.slack.message_engine import identity, utcnow
from cremore.engine.slack.message_store import MessageStore
from cremore.engine.slack.monitor_policy_engine import active
from cremore.engine.store.installation_settings_engine import locked_installation_settings
from cremore.utils.slack import SlackError


class SlackWarningDeliveryService:
    """댓글 작업만 처리하며 탐지·Finding 변경을 수행하지 않는다."""

    def __init__(self, repo, settings, *, http_client_factory=None):
        self.repo, self.settings = repo, settings
        self.http_client_factory = http_client_factory
        self.next_post = 0.0

    def _warning_for_rules(self, bound, store, row):
        """대기 중 룰을 껐으면 해당 유형을 댓글에서 빼고 남은 근거의 서명을 계산한다.

        Args:
            bound: 설정 잠금에 묶인 저장소.
            store: 같은 트랜잭션의 메시지 저장소.
            row: 이미 정제해 저장한 경고 작업.

        Returns:
            dict: 현재 켜진 룰의 댓글 작업. detections가 비면 발송을 취소한다.
        """
        disabled = switches.disabled(bound)
        evidence = store.rule_evidence(row["exposure_ids"])
        if not any(item["detector_id"] in disabled for item in evidence):
            return row
        allowed = {item["credential_id"] for item in evidence if item["detector_id"] not in disabled}
        # partial 결과에서 단지 보존한 이전 노출은 현재 메시지의 댓글 근거로 되살리지 않는다.
        observed = {(item["provider"], item["credential_type"], item["masked_value"]) for item in row["detections"]}
        summaries, materials, finding_ids = [], [], []
        for finding_id in row["finding_ids"]:
            finding = bound.get_finding(uuid.UUID(finding_id))
            if not finding or str(finding.credential_id) not in allowed:
                continue
            credential = bound.get_credential(finding.credential_id)
            if (credential.provider, credential.credential_type, credential.identifier_hint) not in observed:
                continue
            summaries.append({"provider": credential.provider, "credential_type": credential.credential_type,
                              "masked_value": credential.identifier_hint, "severity": finding.severity,
                              "verification": "not_attempted"})
            materials.append(credential.credential_type + ":" + credential.fingerprint + ":" + finding.severity)
            finding_ids.append(finding_id)
        return {**row, "detections": summaries, "finding_ids": finding_ids,
                "signature": identity(*sorted(materials)) if summaries else ""}

    def deliver_one(self):
        """탐지 결과 커밋과 발송을 분리하고 OFF 완료 뒤 새 댓글이 시작되지 않게 한다.

        Returns:
            str | None: 기존 sent·retry·failed·cancelled 코드. 실행할 작업이 없으면 None.
        """
        if time.monotonic() < self.next_post:
            return None
        now = utcnow()
        with locked_installation_settings(self.repo) as bound:
            store = MessageStore(bound)
            row = store.pending(now)
            if not row:
                return None
            # 1. 발송 직전에 감시 세대·대상·활성 룰을 확인한다.
            config = setup.config(bound)
            if not active(bound, config, row["config_version"], row["channel_id"]) or not config["warnings_enabled"]:
                store.put({"id": row["id"], "warning_state": "cancelled"})
                return "cancelled"
            warning = self._warning_for_rules(bound, store, row)
            if not warning["detections"]:
                store.put({"id": row["id"], "warning_state": "cancelled"})
                return "cancelled"
            self.next_post = time.monotonic() + SLACK_DLP_POST_PACING_SECONDS
            # 2. 카드·Web API 엔진으로 게시하거나 기존 댓글을 갱신한다.
            try:
                warning_ts = message_api_engine.deliver_warning(bound, self.settings, warning,
                                                               http_client_factory=self.http_client_factory)
                # 3. 성공·실패·429 재시도 상태를 같은 DB 작업에 기록한다.
                store.put({"id": row["id"], "warning_state": "sent", "warning_ts": warning_ts,
                           "warning_signature": warning["signature"], "warning_error": None,
                           "warning_attempts": row["warning_attempts"] + 1})
                return "sent"
            except (contact.ContactError, SlackError) as exc:
                logger.debug("deliver_one: handled with a fallback", exc_info=True, extra=STACK_ONLY)
                attempts = row["warning_attempts"] + 1
                permanent = exc.code in SLACK_DLP_PERMANENT_ERRORS
                delay = min(SLACK_DLP_MAX_RETRY_DELAY_SECONDS,
                            max(exc.retry_after or 0, SLACK_DLP_RETRY_BACKOFF_BASE ** attempts))
                self.next_post = time.monotonic() + max(SLACK_DLP_POST_PACING_SECONDS, exc.retry_after or 0)
                state = "failed" if permanent or attempts >= SLACK_DLP_MAX_ATTEMPTS else "retry"
                store.put({"id": row["id"], "warning_state": state, "warning_error": exc.code,
                           "warning_attempts": attempts, "warning_due_at": now + dt.timedelta(seconds=delay)})
                return state
