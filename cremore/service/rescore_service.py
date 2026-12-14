"""
저장된 가린 근거로 위험을 다시 평가한다 (자격증명을 내려받거나 검증하지 않는다)

1. 평가 다이제스트(위험 정책·회사 위험도 기준·규칙)와 커서는 설치 전체에 하나이며 저장된다. 다이제스트가 바뀌면 처음부터
   다시 돈다
2. 묶음 하나는 노출 ``batch_size``개까지와 발견 요약·감사 행을 한 트랜잭션에서 고친다. 작업자는 주기마다 ``run``으로 시간
   예산만큼 묶음을 이어 돈다

노출은 목록·상세와 같은 규칙(지금 근거와 지금 기준)으로 매기고, 근거가 빠진 노출(과거 사실 없음, 공개 범위 모름, 증명되지
않은 권한 계정)은 다시 스캔이 필요하다고 명시한다. 위험도 기준·정책 판 때문에 바뀐 발견 등급은 SIEM에 ``RESCORE`` 갱신으로
나가고 Slack·웹훅 개별 알림은 보내지 않는다. 규칙 심각도를 바꿔 오른 등급은 예전처럼 ``ROLLUP``이라 알림이 나간다.
"""

from __future__ import annotations

import logging
import time

logger = logging.getLogger(__name__)

from cremore.config import (
    RESCORE_DEFAULT_BATCH_SIZE,
    RESCORE_MAX_BATCH_SIZE,
    RESCORE_RUN_SECONDS,
)
from cremore.engine.detection.custom_rule_engine import AUTO, rule_detection_policy
from cremore.engine.detection.detection_model import ResourceRef, SanitizedDetection
from cremore.engine.model.domain_model import FindingEvent
from cremore.engine.risk import risk_score_engine as risk
from cremore.engine.risk.risk_criteria_store import criteria as risk_criteria
from cremore.engine.risk.verification_record_engine import latest_verification
from cremore.engine.store.rescore_store import RescoreStore
from cremore.engine.store.scan_store import stable_digest
from cremore.engine.store.transaction import bind_repository
from cremore.service.finding_evidence_service import (
    KNOWN_PUBLICNESS,
    location_count,
    stored_assessment,
)


def _evidence(exposure, credential):
    """저장된 노출과 자격증명으로 사용자 규칙 판정에 쓸 탐지·리소스 모양을 다시 만든다 (SanitizedDetection, ResourceRef)"""
    metadata = exposure.metadata or {}
    resource = ResourceRef(source_type=exposure.source_type, resource=exposure.resource_name,
        location=exposure.location, metadata={"exposure": metadata.get("exposure", "unknown")})
    det = SanitizedDetection(detector_name=metadata.get("detector_name", ""),
        credential_type=credential.credential_type, fingerprint=credential.fingerprint,
        provider=credential.provider or "", confidence=metadata.get("detection_confidence", "high"),
        redacted_line=exposure.redacted_line or "", extra_safe_data=metadata)
    return det, resource


class RescoreService:
    """설치 전체의 위험 다시 평가 (작업자가 주기마다 run을 한 번 부른다)"""

    def __init__(self, orchestrator):
        self.orchestrator = orchestrator
        self.store = RescoreStore(orchestrator.repo)

    def evaluation_digest(self, conn=None, criteria=None):
        """
        지금 평가 기준의 다이제스트: 위험 정책 판, 회사의 위험도 기준, 규칙의 심각도·탐지 정책

        이 값이 바뀌면 다시 평가를 처음부터 한다.

        Args:
            conn: 같은 트랜잭션에서 위험도 기준을 읽을 연결 (없으면 따로 읽는다)
            criteria: 이미 읽은 위험도 기준 (없으면 지금 값을 읽는다)

        Returns:
            str: 안정 다이제스트
        """
        orch = self.orchestrator
        criteria = criteria or risk_criteria(bind_repository(orch.repo, conn) if conn is not None else orch.repo)
        # privilege_provenance: 계정이 기록되지 않은 평가를 한 번 다시 본다
        # occurrence_basis 2: 발생 수는 연결마다의 행이 아니라 서로 다른 물리적 위치를, 지워진 위치는 빼고 센다(목록과 같다)
        return stable_digest({"version": 1, "risk_policy": risk.POLICY_VERSION, "privilege_provenance": 1,
            "risk_criteria": risk.criteria_value(criteria),
            "occurrence_basis": 2, "verification_basis": 3,
            "rules": {key: {"severity": r.severity, "detection": rule_detection_policy(r),
                            "kind": r.credential_kind or "custom"} for key, r in orch.rules.items()}})

    def _score(self, orch, credential, exposure, occurrences, verification, criteria):
        """노출 하나를 저장된 근거로 다시 등급을 매겨 심각도를 저장한다. 다시 스캔이 필요한 이유(없으면 빈 문자열)"""
        det, resource = _evidence(exposure, credential)
        metadata = exposure.metadata or {}
        catalog_id = metadata.get("catalog_id", "")
        reason = ""
        severity = exposure.severity
        rule = orch.rules.get(catalog_id) if catalog_id.startswith("custom-") else None
        if not catalog_id:
            reason = "MISSING_CATALOG_ID"
        elif catalog_id.startswith("custom-"):
            if rule is None:
                reason = "RULE_NOT_ACTIVE"
            elif metadata.get("rule_detection_digest") != stable_digest(rule_detection_policy(rule)):
                reason = "RULE_DETECTION_CHANGED"
            elif not orch.rule_applies(rule, resource, det):
                reason = "RULE_NOT_APPLICABLE"
            elif rule.severity == AUTO:
                # 위험도 기준으로 매기는 규칙: 규칙의 지금 유형을 저장된 사실에 맞춰 둔다(목록·상세도 같은 유형으로 매긴다)
                exposure = self._rule_kind(orch, exposure, rule.credential_kind or "custom")
                _, reason, _, severity = stored_assessment(exposure, credential, occurrences, verification=verification,
                                                          criteria=criteria)
            else:
                severity = rule.severity
        else:
            # 목록·상세와 같은 규칙: 지금 근거와 기준으로 매기고, 근거가 빠졌으면(공개 범위 모름·어긋남, 증명되지 않은 권한
            # 계정) 다시 검사가 필요하다고 남긴다
            _, reason, _, severity = stored_assessment(exposure, credential, occurrences, verification=verification,
                                                      criteria=criteria)
        if rule is not None and rule.severity != AUTO and metadata.get("exposure") not in KNOWN_PUBLICNESS:
            reason = reason or "MISSING_PUBLICNESS"
            severity = exposure.severity
        rescore = {"status": "NEEDS_RESCAN" if reason else "SCORED_STORED_EVIDENCE",
                   "needs_rescan": bool(reason), "reason": reason,
                   "evidence_as_of": exposure.last_seen_at.isoformat() if exposure.last_seen_at else None}
        marker = {"rule_severity": rule.severity} if rule is not None else {}
        orch.repo.set_exposure_severity(exposure.id, severity, metadata={"rescore": rescore, **marker})
        return reason

    @staticmethod
    def _rule_kind(orch, exposure, kind: str):
        """AUTO 규칙 노출의 저장된 위험 사실 유형을 규칙의 지금 유형으로(다르면 저장도 고친다). 사실이 없으면 그대로"""
        facts = (exposure.metadata or {}).get("risk_facts")
        if not isinstance(facts, dict) or facts.get("credential_kind") == kind:
            return exposure
        facts = {**facts, "credential_kind": kind}
        orch.repo.set_exposure_severity(exposure.id, exposure.severity, metadata={"risk_facts": facts})
        return exposure.model_copy(update={"metadata": {**exposure.metadata, "risk_facts": facts}})

    def rescore_credential(self, credential_id, verification, criteria) -> bool:
        """
        자격증명 하나의 노출을 지금 판정(verification)으로 다시 매기고 발견 요약을 고친다(한 트랜잭션)

        Args:
            credential_id: 자격증명 ID
            verification: 목록·상세와 같은 판정(Observation)
            criteria: 위험도 기준

        Returns:
            bool: 발견이 있어 다시 매겼으면 참
        """
        from cremore.engine.store.transaction import atomic

        repo = self.orchestrator.repo
        finding, credential = repo.get_finding_for_credential(credential_id), repo.get_credential(credential_id)
        if finding is None or credential is None:
            return False
        with atomic(repo) as bound:
            orch = self.orchestrator.using(bound)
            exposures = bound.exposures_for_credential(credential_id)
            occurrences = location_count(exposures)
            for exposure in exposures:
                self._score(orch, credential, exposure, occurrences, verification, criteria)
            updated = bound.repair_finding_rollup(credential_id, change="RESCORE", actor="system:rescore") or finding
            bound.record_finding_event(FindingEvent(finding_id=finding.id, actor="system:rescore",
                event_type="RISK_REEVALUATED", from_status=finding.workflow_status, to_status=updated.workflow_status,
                note=f"ISSUER_LIST processed={len(exposures)}"))
        return True

    def run(self, seconds=RESCORE_RUN_SECONDS, *, clock=time.monotonic, stop=None):
        """
        작업자 주기 한 번: 다 돌거나 시간 예산이 다하거나 다른 작업자가 돌고 있거나 멈추라고 할 때까지 묶음을 이어 돈다

        묶음 하나는 발견 하나(의 노출 batch_size개까지)라, 주기마다 묶음 하나씩이면 발견이 많은 설치에서 기준·정책 판을 바꾼
        뒤 따라잡는 데 오래 걸렸다. 규칙은 이 주기에 한 번만 다시 읽는다.

        Args:
            seconds: 시간 예산(초). 예산이 지나도 돌던 묶음은 끝낸다
            clock: 단조 시계(시험이 바꾼다)
            stop: 작업자가 멈추는 중이면 참을 돌려주는 함수(묶음 사이에 본다)

        Returns:
            dict: batches·processed·needs_rescan 합, done(모두 끝났는지), busy(다른 작업자가 돌고 있어 넘겼는지)
        """
        end, total = clock() + seconds, {"batches": 0, "processed": 0, "needs_rescan": 0}
        self.orchestrator.refresh_rules()
        while True:
            result = self.run_batch(refresh=False)
            if result["busy"]:
                return {**total, "done": False, "busy": True}
            total = {key: total[key] + (1 if key == "batches" else result[key]) for key in total}
            if result["done"] or clock() >= end or (stop is not None and stop()):
                return {**total, "done": result["done"], "busy": False}

    def run_batch(self, batch_size=RESCORE_DEFAULT_BATCH_SIZE, *, refresh=True):
        """
        다시 평가 묶음 하나 (발견 하나의 노출 batch_size개까지)

        Args:
            batch_size: 묶음 크기 (1~1000)
            refresh: 규칙을 다시 읽을지 (run은 주기 처음에 한 번 읽는다)

        Returns:
            dict: processed·needs_rescan 수, done(모두 끝났는지), busy(다른 작업자가 checkpoint를 잡고 있어 넘겼는지), digest
        """
        if isinstance(batch_size, bool) or not isinstance(batch_size, int) or not 1 <= batch_size <= RESCORE_MAX_BATCH_SIZE:
            raise ValueError("RESCORE_BATCH_SIZE_MUST_BE_1_TO_1000")
        if refresh:
            self.orchestrator.refresh_rules()
        # 기준은 한 번 읽어 다이제스트와 등급에 같은 값을 쓴다(그사이 바뀌면 다음 묶음이 처음부터 다시 돈다)
        criteria = risk_criteria(self.orchestrator.repo)
        digest = self.evaluation_digest(criteria=criteria)
        result = {"processed": 0, "needs_rescan": 0, "done": False, "busy": False, "digest": digest}
        # 1. 저장된 커서를 평가 다이제스트로 확인하고 다음 발견을 고른다 (기준이 바뀌었으면 처음부터 돈다)
        with self.store.transaction(digest) as held:
            if held is None:  # 다른 작업자가 돌고 있다: 기다리지 않고 이 주기를 넘긴다
                return {**result, "busy": True}
            repo, state, conn = held
            if state.get("done"):
                return {**result, "done": True}
            finding = self.store.finding(conn, state)
            if finding is None:
                if state.get("finding_id"):
                    after = state["finding_id"]
                    state.clear()
                    state["after_finding"] = after
                else:
                    state["done"] = result["done"] = True
                return result
            orch = self.orchestrator.using(repo)
            credential = repo.get_credential(finding.credential_id)
            if not state.get("finding_id"):
                state["finding_id"] = str(finding.id)
            # 2. 노출 묶음을 저장된 근거로 다시 등급을 매기고 발견 요약·감사 행을 고친다
            rows = self.store.page(conn, finding.credential_id, state.get("after_exposure"), batch_size + 1)
            exposures = repo.exposures_for_credential(finding.credential_id)
            occurrences = location_count(exposures)  # 목록·상세·스캔과 같은 위치 수
            # 목록·상세와 같은 판정: 연동 목록 대조가 이긴 유효성·발급 목록의 더 넓은 권한(목록 계산 결과의 캐시에서), 아니면 검사 때 확인 + 최대 수명
            from cremore.service.credential_record_service import listed_verification

            verification = listed_verification(self.orchestrator.repo, None, self.orchestrator, finding.credential_id,
                                               latest_verification(exposures, credential))
            batch = rows[:batch_size]
            updated = finding
            # 사용자 규칙의 노출을 먼저 매겨 집계한다: 관리자가 규칙 심각도를 바꿔 바뀐 몫만 ROLLUP(예전처럼 오른 등급을 알린다).
            # 그 뒤 위험 정책 판·회사 기준으로 매긴 나머지의 변화는 새 노출이 아니다 — SIEM RESCORE 갱신, Slack·웹훅 알림 없음
            ruled = {e.id for e in batch if str((e.metadata or {}).get("catalog_id") or "").startswith("custom-")
                     and getattr(orch.rules.get((e.metadata or {}).get("catalog_id")), "severity", None) != AUTO}
            for group, change in (([e for e in batch if e.id in ruled], "ROLLUP"),
                                  ([e for e in batch if e.id not in ruled], "RESCORE")):
                for exposure in group:
                    reason = self._score(orch, credential, exposure, occurrences, verification, criteria)
                    result["processed"] += 1
                    result["needs_rescan"] += bool(reason)
                if group or change == "RESCORE":
                    updated = repo.repair_finding_rollup(finding.credential_id, change=change,
                                                         actor="system:rescore") or updated
            if batch:
                state["after_exposure"] = str(batch[-1].id)
            if rows:
                repo.record_finding_event(FindingEvent(finding_id=finding.id, actor="system:rescore",
                    event_type="RISK_REEVALUATED", from_status=finding.workflow_status,
                    to_status=updated.workflow_status,
                    note=f"STORED_EVIDENCE_ONLY processed={result['processed']} needs_rescan={result['needs_rescan']}"))
            # 3. 발견의 마지막 묶음이면 다음 발견으로 넘어간다
            if len(rows) <= batch_size:
                after = str(finding.id)
                state.clear()
                state["after_finding"] = after
        return result


def rescore_listed(orchestrator, collection: str) -> int:
    """
    연동 목록 수집이 끝난 뒤 그 수집이 채우는 목록이 판정하는 자격증명만 저장 심각도를 다시 매긴다

    목록·상세는 요청마다 지금 판정을 계산하지만 저장 심각도(발견 목록·알림·SIEM)는 다시 매길 때만 바뀐다. 평가 기준이 바뀌지
    않으면 전체 다시 매기기는 돌지 않으므로, 목록 판정이 바뀌는 때(수집이 끝난 때)에 그 목록에 이어진 자격증명만 고친다.

    한계: 이 수집으로 목록 판정이 아예 사라진 자격증명(목록에서 이어짐이 끊긴 것)은 고르지 못한다 — 다음 전체 다시 매기기 몫이다

    Args:
        orchestrator: 스캔 orchestrator(작업자의 것)
        collection: 끝난 수집 종류(credential_record_service.COLLECTION_LISTS의 키 — aws_iam·gitlab·github_secret_scanning)

    Returns:
        int: 다시 매긴 발견 수(목록을 채우지 않는 수집이면 0)
    """
    import uuid

    from cremore.service import credential_record_service as records

    lists = records.COLLECTION_LISTS.get(collection)
    if not lists:
        return 0
    # 이 프로세스의 목록 계산 캐시가 수집 전 것이면 바뀐 판정을 못 본다
    records.invalidate()
    service = RescoreService(orchestrator)
    criteria = risk_criteria(orchestrator.repo)
    count = 0
    for credential_id, observed in records.listed_observations(orchestrator.repo, None, orchestrator).items():
        if observed.listed.get("issuer_list") in lists:
            count += service.rescore_credential(uuid.UUID(credential_id), observed, criteria)
    return count


def after_collection(worker, collection: str) -> None:
    """
    수집 작업이 끝난 뒤 rescore_listed를 부른다. 실패해도 수집 결과는 그대로 두고(다음 수집·전체 다시 매기기가 고친다) 기록만 남긴다

    Args:
        worker: 작업자(orchestrator)
        collection: 끝난 수집 종류
    """
    try:
        rescore_listed(worker.orchestrator, collection)
    except Exception as exc:  # 다시 매기기 실패가 끝난 수집을 실패로 바꾸면 안 된다
        logger.warning("rescore after collection failed: %s", type(exc).__name__, exc_info=True)
