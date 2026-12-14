"""Slack 관측을 기존 업무 원장에 반영.

1. 정제 관측의 감시 세대·룰·수정 버전을 트랜잭션 안에서 재확인한다.
2. 영수증·credential/exposure/Finding·댓글 작업을 함께 기록한다.
3. 현재 본문의 완전한 검사·명시적 삭제에만 이전 노출을 제거한다.
"""

import uuid

from cremore.engine.detection import rule_switch_store as switches
from cremore.engine.detection.slack_message_rule_engine import prefer_specific_detections
from cremore.engine.slack import monitor_setting_engine as setup
from cremore.engine.slack.message_engine import identity, utcnow
from cremore.engine.slack.message_store import MessageStore
from cremore.engine.slack.monitor_policy_engine import active
from cremore.engine.store.installation_settings_engine import locked_installation_settings


def warning_state(summaries, current, signature, warning_signature, *, backfill=False):
    """
    결과 행의 경고 댓글 상태: 찾은 것이 없으면 none, 경고를 껐거나 다시 읽은 지난 메시지면 suppressed(
    지난 메시지에 댓글이 갑자기 붙지 않게, 탐지 결과·노출만), 같은 내용을 이미 보냈으면 sent, 아니면 pending
    """
    if not summaries:
        return "none"
    if not current["warnings_enabled"] or backfill:
        return "suppressed"
    return "sent" if signature == warning_signature else "pending"


class SlackFindingService:
    """기존 DB 트랜잭션을 소유하며 원문 검사·외부 Slack 호출은 하지 않는다."""

    def __init__(self, repo, orchestrator):
        self.repo, self.orchestrator = repo, orchestrator

    def persist(self, observation):
        """정제된 관측을 기존 DB 형식과 트랜잭션 경계로 저장한다.

        Args:
            observation: 탐지 서비스가 만든 본문 없는 내부 관측.

        Returns:
            str: 기존 detected·clean·partial·deleted·duplicate·cancelled 처리 코드.
        """
        message, resource = observation.message, observation.resource
        detections, complete = observation.detections, observation.complete
        author_name = resource.metadata["slack_user_name"]
        now = utcnow()
        # 1. 설정 잠금 안에서 영수증·노출·Finding·경고 작업의 원자성을 유지한다.
        with locked_installation_settings(self.repo) as bound:
            current = setup.config(bound)
            if not active(bound, current, message.config_version, message.channel_id):
                return "cancelled"
            store = MessageStore(bound)
            if not store.receipt(message.receipt, now):
                return "duplicate"
            old = store.get(message.key)
            if old and message.revision <= old["revision"]:
                return "stale_revision"
            if message.deleted and not old:
                return "untracked_delete"
            # 검사 도중 OFF를 저장했어도 이후 결과를 새로 기록하거나 댓글로 보내지 않는다.
            disabled = switches.disabled(bound)
            detections = [item for item in detections if item.extra_safe_data.get("catalog_id") not in disabled]
            # 검사 도중 구체적인 룰이 꺼졌다면 여전히 활성인 일반 근거는 남긴다.
            detections = prefer_specific_detections(detections)
            skipped = disabled | observation.disabled_detector_ids
            if old and not message.deleted and skipped:
                complete = complete and not any(item["detector_id"] in skipped
                    for item in store.rule_evidence(old["exposure_ids"]))
            # 2. 정제 관측만 반영하며 원문 검사·외부 API 호출은 하지 않는다.
            result = self.orchestrator.using(bound).scan_resource(b"", resource, detections=detections, verify=False)
            summaries, materials = [], []
            for finding in result.findings:
                credential = bound.get_credential(finding.credential_id)
                summaries.append({"provider": credential.provider, "credential_type": credential.credential_type,
                                  "masked_value": credential.identifier_hint, "severity": finding.severity,
                                  "verification": "not_attempted"})
                materials.append(credential.credential_type + ":" + credential.fingerprint + ":" + finding.severity)
            signature = identity(*sorted(materials)) if summaries else ""
            # 3. 수정·삭제로 실제 관측이 사라졌을 때만 해당 메시지의 이전 노출을 정리한다.
            if old and complete:
                keep = {str(item) for item in result.exposure_ids}
                for exposure_id in old["exposure_ids"]:
                    if exposure_id not in keep:
                        bound.mark_exposure_removed(uuid.UUID(exposure_id))
                for finding_id in old["finding_ids"]:
                    finding = bound.get_finding(uuid.UUID(finding_id))
                    if finding:
                        bound.repair_finding_rollup(finding.credential_id)
            warning_signature = (old or {}).get("warning_signature", "")
            warning_ts = (old or {}).get("warning_ts")
            state = warning_state(summaries, current, signature, warning_signature, backfill=message.backfill)
            if not summaries and complete:
                warning_signature = ""  # 제거 후 같은 값이 다시 나타나면 기존 경고를 갱신할 수 있게 한다.
            store.put({"id": message.key, "team_id": message.team_id, "channel_id": message.channel_id,
                       "channel_name": resource.metadata["slack_channel_name"], "message_ts": message.message_ts,
                       "part": message.part,
                       "thread_ts": (old or {}).get("thread_ts", message.thread_ts), "revision": message.revision,
                       "author_id": message.author_id or (old or {}).get("author_id", ""),
                       "author_name": author_name or (old or {}).get("author_name", ""),
                       "config_version": message.config_version,
                       "detections": (old or {}).get("detections", []) if message.deleted else summaries,
                       "exposure_ids": ([str(item) for item in result.exposure_ids] +
                           [item for item in (old or {}).get("exposure_ids", [])
                            if not complete and item not in {str(e) for e in result.exposure_ids}]),
                       "finding_ids": sorted({str(item.id) for item in result.findings} | (
                           set((old or {}).get("finding_ids", [])) if message.deleted or not complete else set())),
                       "signature": signature,
                       "warning_signature": warning_signature, "warning_ts": warning_ts,
                       "warning_state": state, "warning_attempts": 0, "warning_error": None,
                       "warning_due_at": now, "state": "deleted" if message.deleted else (
                           "partial" if not complete else "detected" if summaries else "clean"), "updated_at": now})
        return "detected" if summaries else "deleted" if message.deleted else "clean" if complete else "partial"
