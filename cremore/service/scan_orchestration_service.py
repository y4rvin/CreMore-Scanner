"""
스캔 조율: 탐지 → 점수 → 저장

탐지 엔진을 위험 모델과 저장소에 잇는다. 가린 탐지마다
1. 자격증명 신원을 넣거나 갱신하고
2. 노출을 그 위치에 기록한 뒤(중복은 합친다) 위험 모델로 점수를 매기고
3. 자격증명을 지금까지 본 가장 높은 심각도의 발견으로 묶는다

어디서나 지문으로 중복을 없애므로 같은 콘텐츠를 다시 스캔하면 새로 만들지 않고 갱신한다.

운영자 규칙(``CustomRule``)은 내장 카탈로그와 함께 돈다. 켜진 규칙 집합이 바뀌면 엔진을 다시 만들고, 규칙의 범위 거르기는
리소스마다 적용하며, 그 일치는 근거 기반 점수가 아니라 운영자가 정한 심각도를 단다.

연결의 *완전한* 다시 스캔은 더는 보지 못한 노출을 거둔다(``reconcile_connection``). 거둔 노출이 다시 나타나면 그 발견을
다시 연다. 부분·실패 실행은 아무것도 거두지 않는다.
"""

from __future__ import annotations

import fnmatch
import hashlib
import logging
import time
import uuid
from collections.abc import Callable
from copy import copy
from dataclasses import asdict, dataclass, field, replace
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from cremore.engine.detection import gitleaks_rule_engine as catalog_rules
from cremore.engine.detection.custom_rule_engine import (
    AUTO,
    excluded_by_words,
    rule_definition,
    rule_detection_policy,
)
from cremore.engine.detection.detection_engine import DetectionEngine, EngineConfig
from cremore.engine.detection.detection_model import DetectorInput, ResourceRef, SanitizedDetection
from cremore.engine.detection.rule_catalog_engine import HIDDEN_RULE_IDS, builtin_definitions
from cremore.engine.extraction import cache_digest
from cremore.engine.model.detection_mapping_engine import (
    credential_from_detection,
    exposure_from_detection,
)
from cremore.engine.model.domain_model import FindingEvent
from cremore.engine.risk.risk_criteria_store import criteria as risk_criteria
from cremore.engine.risk.risk_score_engine import (
    EXPOSURE_UNKNOWN,
    ORGANIZATION_VISIBILITY,
    ROOT_OWNER_KINDS,
    UNKNOWN,
    AWSPrivilegeSignal,
    DetectionFacts,
    ExposureFacts,
    Facts,
    Verification,
    assess,
)
from cremore.engine.risk.verification_record_engine import RISK_STATUS, latest_verification
from cremore.engine.store.scan_store import stable_digest
from cremore.utils.logger import STACK_ONLY

if TYPE_CHECKING:
    from cremore.engine.store.repository import Repository

logger = logging.getLogger(__name__)

# 찾은 키로 발급 서비스에 확인 요청을 실제로 보냈다는 감사 사건(audit_chain_engine.COLLECTOR_EVENTS에도 있다)
VERIFICATION_CALLED_EVENT = "CREDENTIAL_VERIFICATION_CALLED"

# 주체 ARN을 받아 AWS 권한 신호(IAM 잠재 권한)를 돌려주고, 없으면 None.
# 스캔 경로가 AWS 발견을 보강할 수 있게 주입한다
PotentialAccessProvider = Callable[[str], "AWSPrivilegeSignal | None"]
# 운영자 규칙(켜졌든 아니든)을 돌려준다. 오케스트레이터는 켜진 것만 엔진에 컴파일해 둔다
RuleProvider = Callable[[], list]

REMOVED_BY_RESCAN = "REMOVED_BY_RESCAN"


def scan_start(repo, scan_id=None):
    """
    스캔 시작 시각 (스캔은 그 뒤에 도착한 담당자의 답을 확인할 수 없다)

    Args:
        repo: 저장소
        scan_id: 스캔 작업 ID (없거나 작업이 없으면 지금)

    Returns:
        datetime: 작업의 시작 시각, 시작 전이면 만든 시각
    """
    job = repo.get_job(scan_id) if scan_id is not None else None
    return (job.started_at or job.created_at) if job is not None else datetime.now(UTC)


def _one_location(resource) -> bool:
    """맞출 노출이 (리소스 이름, 위치) 하나로만 찾아지는지 (Notion 페이지·page_id·collector epoch로 거르는 것은 아니다)"""
    return (resource.source_type != "notion" and resource.metadata.get("page_id") is None
            and resource.metadata.get("collector_epoch") is None)


@dataclass
class ScanResourceResult:
    """리소스 하나를 스캔한 결과: 탐지·자격증명·노출 수, 건드린 발견, 노출 ID, 끝까지 읽었는지, 걸린 시간"""

    detections: int = 0
    credentials: int = 0
    exposures: int = 0
    findings: list = field(default_factory=list)
    exposure_ids: list = field(default_factory=list)
    complete: bool = True
    timings: dict = field(default_factory=dict)


class ScanOrchestrationService:
    """
    탐지 엔진·위험 모델·저장소를 잇는 스캔 조율

    1. 규칙: refresh_rules가 켜진 운영자 규칙과 꺼진 내장 탐지기에 맞춰 엔진을 다시 만든다
    2. 스캔: scan_resource가 탐지를 자격증명·노출·발견으로 저장한다
    3. 정리: reconcile_connection·reconcile_resource가 끝까지 읽은 범위에서 보지 못한 노출을 거둔다
    """

    def __init__(self, repo: Repository, engine: DetectionEngine | None = None,
                 config: EngineConfig | None = None,
                 potential_access_provider: PotentialAccessProvider | None = None,
                 rule_provider: RuleProvider | None = None,
                 extra_definitions=()) -> None:
        """
        스캔 조율 만들기

        Args:
            repo: 저장소
            engine: 탐지 엔진 (없으면 config로 만든다)
            config: 엔진 설정 (지문 키·검증)
            potential_access_provider: 주체 ARN -> AWS 권한 신호 (없으면 보강하지 않는다)
            rule_provider: 운영자 규칙 목록을 돌려주는 함수 (없으면 운영자 규칙을 쓰지 않는다)
            extra_definitions: 이 실행 역할에만 추가할 내장 룰 (설치의 ON/OFF를 함께 따른다)
        """
        self.repo = repo
        self.config = config or EngineConfig()
        self.extra_definitions = tuple(extra_definitions)
        from cremore.engine.detection import rule_switch_store as switches

        # 전용 수신기는 첫 refresh 전에도 저장한 OFF를 우회하지 않는다. 공통 생성자의 DB 접근은 늘리지 않는다.
        disabled = switches.disabled(repo) if self.extra_definitions else frozenset()
        definitions = ([d for d in [*builtin_definitions(), *self.extra_definitions] if d.catalog.id not in disabled]
                       if self.extra_definitions else None)
        if definitions is not None:
            unique = {}
            for definition in definitions:
                unique.setdefault(definition.catalog.id, definition)
            definitions = list(unique.values())
        self.engine = engine or DetectionEngine(self.config, definitions=definitions)
        self.potential_access_provider = potential_access_provider
        self.rule_provider = rule_provider
        self.rules: dict[str, object] = {}  # 카탈로그 ID -> CustomRule
        self._rule_signature: tuple | None = None
        # 관리자가 끈 내장 탐지기 (cremore.engine.detection.rule_switch_store)
        self._disabled_builtins: frozenset[str] = disabled

    @property
    def disabled_detector_ids(self) -> frozenset[str]:
        """
        현재 컴파일한 정책이 제외한 내장 룰 ID. 미탐을 제거 근거로 쓰지 않을 때 참조한다.

        Returns:
            frozenset[str]: 관리자가 끈 내장 탐지기의 카탈로그 ID
        """
        return self._disabled_builtins

    def using(self, repo):
        """
        컴파일한 엔진은 그대로 두고 저장을 fencing된 트랜잭션 하나에 묶는다

        Args:
            repo: 트랜잭션에 묶인 저장소

        Returns:
            ScanOrchestrationService: 같은 저장소면 자기 자신, 아니면 그 저장소를 쓰는 사본
        """
        if repo is self.repo:
            return self
        bound = copy(self)
        bound.repo = repo
        return bound

    @property
    def detection_policy_digest(self):
        """
        탐지 정책 다이제스트: 엔진 출력 캐시 판과 운영자 규칙의 탐지 정책

        Returns:
            str: 안정 다이제스트 (규칙이나 엔진 판이 바뀌면 달라진다)
        """
        # 경로·맥락 거르기는 일치를 버리므로 넓히면 다시 훑어야 한다. 거르기 전 엔진 출력 캐시는 무효로 만들지 않는다
        from cremore.engine.notion.content_engine import CONTENT_POLICY_VERSION

        return stable_digest([cache_digest(self.engine.scan_digest), CONTENT_POLICY_VERSION, {
            name: rule_detection_policy(rule) for name, rule in self.rules.items()}])

    @property
    def coverage_policy_digest(self):
        """
        지문 계약의 정책 (cremore.engine.coverage.coverage_model.Contract): 노출의 값을 발급 목록의 값과 비교할 수 있는 조건

        문서 추출은 무엇을 찾는지를 정할 뿐 찾은 값의 지문을 정하지 않으므로 detection_policy_digest와 달리 이 값은 바꾸지
        않는다. 고객 쪽 수집기도 같은 값을 계산한다.

        Returns:
            str: 안정 다이제스트
        """
        return stable_digest([self.engine.detection_digest, {
            name: rule_detection_policy(rule) for name, rule in self.rules.items()}])

    @property
    def detection_evidence(self):
        """
        실행 때 기록하는 탐지 근거: 탐지 정책 다이제스트·엔진 이름·판 (나중 릴리스는 예전 실행을 알아볼 수 없다)

        Returns:
            dict: detection_policy_digest·engine_name·engine_version
        """
        from cremore.config import DETECTION_ENGINE_NAME as NAME
        from cremore.config import DETECTION_ENGINE_VERSION as VERSION

        return {"detection_policy_digest": self.detection_policy_digest,
                "engine_name": NAME, "engine_version": VERSION}


    # --- 운영자 규칙 -----------------------------------------------------

    def refresh_rules(self) -> int:
        """
        켜진 운영자 규칙이나 관리자가 끈 내장 탐지기가 바뀌었으면 엔진을 다시 컴파일한다

        Unchanged rules avoid compilation. Enabled password rules also refresh a bounded HMAC index.

        Returns:
            int: 지금 컴파일된 운영자 규칙 수 (규칙 제공자가 없으면 0)
        """

        if self.rule_provider is None:
            return 0
        from cremore.engine.detection import rule_switch_store as switches

        rules = [r for r in self.rule_provider() if r.enabled and r.purpose == "secret"]
        disabled = switches.disabled(self.repo)
        known = self.config.known_password_fingerprints
        if ('idpw-password-assignment-v1' not in disabled
                and self.config.fingerprint_key and len(self.config.fingerprint_key) >= 32):
            from cremore.engine.detection.known_password_store import load_snapshot

            known = known | load_snapshot(self.repo, hashlib.sha256(self.config.fingerprint_key).hexdigest())
        signature = (tuple(sorted((str(r.id), r.revision) for r in rules)),
                     tuple(sorted(disabled)), tuple(sorted(known)))
        if signature == self._rule_signature:
            return len(self.rules)
        definitions, index = [], {}
        for rule in rules:
            try:
                definition = rule_definition(rule)
            except Exception as exc:  # 저장된 잘못된 규칙 하나가 모든 스캔 작업자를 죽이면 안 된다
                logger.warning("custom rule %s skipped: %s", rule.id, type(exc).__name__, exc_info=True, extra=STACK_ONLY)
                continue
            definitions.append(definition)
            index[definition.catalog.id] = rule
        builtins = [definition for definition in builtin_definitions() if definition.catalog.id not in disabled]
        builtin_ids = {definition.catalog.id for definition in builtins}
        extras = [definition for definition in self.extra_definitions
                  if definition.catalog.id not in disabled and definition.catalog.id not in builtin_ids]
        self.engine = DetectionEngine(replace(self.config, known_password_fingerprints=known),
                                      definitions=builtins + definitions + extras)
        self.rules, self._rule_signature, self._disabled_builtins = index, signature, disabled
        # 사내 룰마다 등록한 확인 요청을 검증기로(지운 규칙·확인 요청을 뺀 규칙의 것은 거둔다)
        from cremore.engine.detection.custom_rule_verifier_engine import sync

        sync(index)
        return len(index)

    @staticmethod
    def rule_applies(rule, resource: ResourceRef, det: SanitizedDetection) -> bool:
        """
        운영자 규칙의 범위(소스·포함·제외 glob·제외 낱말)가 이 탐지에 맞는지

        Args:
            rule: 소스·경로 포함/제외·제외 낱말을 선언한 운영자 규칙.
            resource: 탐지가 나온 소스 종류와 위치.
            det: 제외 낱말을 검사할 가려진 탐지 결과.

        Returns:
            bool: 소스와 포함 경로가 맞고 제외 경로·낱말에 걸리지 않으면 True.
        """
        if rule.scope_sources and resource.source_type not in rule.scope_sources:
            return False
        location = resource.location or ""
        if rule.include_globs and not any(fnmatch.fnmatch(location, g) for g in rule.include_globs):
            return False
        if any(fnmatch.fnmatch(location, g) for g in rule.exclude_globs):
            return False
        return not excluded_by_words(rule, det.redacted_line)

    def kept_detections(self, detections, resource: ResourceRef) -> list[SanitizedDetection]:
        """
        저장할 탐지만 남긴다(DB를 읽지도 쓰지도 않는다): 같은 값은 구체적 근거만, 운영자 규칙은 범위 안의 것만, 숨긴 규칙 결과는 뺀다

        같은 값을 구체적 룰과 일반 후보 룰이 함께 잡으면 구체적 근거만 자격증명이 되게 한다(Slack 경로와 같은 규칙).
        숨긴 규칙(HIDDEN_RULE_IDS)의 결과는 그 겨루기를 지난 뒤에 뺀다 — 그 결과가 같은 값의 일반 결과를 누른 채로 남아야 다른
        탐지 결과가 그대로다. 저장·응답으로 가는 모든 길이 이 함수를 지난다.
        두 번 거쳐도 결과가 같다 — 저장을 맡은 작업자가 이 결과를 받아 scan_resource에서 다시 거친다.

        Args:
            detections: 엔진의 탐지 결과
            resource: 탐지가 나온 소스 종류와 위치

        Returns:
            list[SanitizedDetection]: 저장할 탐지 (엔진 순서)
        """
        from cremore.engine.detection.slack_message_rule_engine import prefer_specific_detections

        kept = [det for det in prefer_specific_detections(detections)
                if not self.rules.get(det.extra_safe_data.get('catalog_id', ''))
                or self.rule_applies(self.rules[det.extra_safe_data['catalog_id']], resource, det)]
        return [det for det in kept if det.extra_safe_data.get('catalog_id', '') not in HIDDEN_RULE_IDS]

    # --- 스캔 -----------------------------------------------------------

    def scan_resource(
        self,
        data: bytes,
        resource: ResourceRef,
        *,
        source_connection_id: uuid.UUID | None = None,
        scan_id: uuid.UUID | None = None,
        verify: bool | None = None,
        verify_config=None,
        detections: list[SanitizedDetection] | None = None,
        scan_started_at: datetime | None = None,
    ) -> ScanResourceResult:
        """
        리소스 하나를 스캔해 탐지를 자격증명·노출·발견으로 저장한다

        Args:
            data: 리소스 내용
            resource: 리소스 위치·메타데이터
            source_connection_id: 소스 연결 ID
            scan_id: 스캔 작업 ID
            verify: 검증 여부 (None이면 엔진 설정을 따른다)
            verify_config: 이 스캔의 검증 설정
            detections: 이미 얻은 탐지 (캐시에서, 있으면 엔진을 돌리지 않는다)
            scan_started_at: 스캔 시작 시각 (없으면 작업에서 읽는다)

        Returns:
            ScanResourceResult: 탐지·자격증명·노출 수와 건드린 발견
        """
        scan_started_at = scan_started_at or scan_start(self.repo, scan_id)
        start = time.monotonic()
        if detections is None:
            detections = self.engine.scan_all(DetectorInput(data=data, resource=resource, verify=verify, verify_config=verify_config))
        engine_seconds = time.monotonic() - start
        # DetectionResults.complete는 거르기가 떨어뜨리므로 먼저 보존한다. Slack 경로·탐지 저장 작업은 이미 거친 목록을
        # 넘기므로 여기서 한 번 더 돌려도 결과가 같다(멱등).
        complete = getattr(detections, "complete", True)
        detections = self.kept_detections(detections, resource)
        from cremore.engine.model.detection_occurrence_engine import aggregate_occurrences

        result = ScanResourceResult(detections=len(detections), complete=complete)
        # 같은 값의 일반 종류 결과는 이 리소스의 서비스 종류 결과에 모은다(자리는 그 결과의 occurrences에 남는다)
        detections = aggregate_occurrences(detections, catalog_rules.credential_kind)
        persisted_at = time.monotonic()
        touched_findings: dict[uuid.UUID, object] = {}
        coverage_policy = self.coverage_policy_digest
        # 회사의 위험도 기준은 리소스 하나에 한 번 읽는다(사내 규칙 결과만이면 읽지 않는다).
        # 한계: 기준을 바꾸는 순간 돌던 스캔이 옛 기준으로 쓴 행은 다시 평가가 그 발견을 이미 지났으면 다음 기준 변경까지 남는다
        criteria = None

        for det in detections:
            rule = self.rules.get(det.extra_safe_data.get("catalog_id", "")) if self.rules else None
            if rule is not None and not self.rule_applies(rule, resource, det):
                result.detections -= 1
                continue
            # 사본: 캐시한 거르기 전 출력은 경로 규칙과 상관없이 남아야 한다
            det = copy(det)
            det.extra_safe_data = dict(det.extra_safe_data)
            det.extra_safe_data["coverage_engine_digest"] = self.engine.detection_digest
            det.extra_safe_data["coverage_policy_digest"] = coverage_policy
            if rule is not None:
                det.extra_safe_data["rule_detection_digest"] = stable_digest(rule_detection_policy(rule))
            # 1. 자격증명 신원 넣기·갱신. 같은 값의 일반 종류와 서비스 종류는 한 행에 모은다(일반 종류 행만 있으면 그 행의
            # 종류를 바꿔 발견·노출·처리 이력을 잇는다)
            credential = self.repo.gather_credential(credential_from_detection(det), exposure_from_detection(
                det, resource, uuid.UUID(int=0), source_connection_id=source_connection_id, scan_id=scan_id),
                catalog_rules.credential_kind)
            result.credentials += 1

            # 2. 노출을 먼저 기록하고(중복은 합친다) 서로 다른 위치를 센다. 같은 위치를 다시 스캔해도 발생 수가 부풀지 않는다
            exposure = self.repo.upsert_exposure(
                exposure_from_detection(
                    det, resource, credential.id,
                    source_connection_id=source_connection_id,
                    scan_id=scan_id,
                )
            )
            result.exposures += 1
            result.exposure_ids.append(exposure.id)

            if rule is not None and rule.severity != AUTO:
                # 운영자 규칙이 고정한 등급은 선언이지 근거가 아니다(AUTO 규칙만 위험도 기준으로 매긴다)
                level = rule.severity
                self.repo.set_exposure_severity(exposure.id, level, metadata={"rule_severity": level})
            else:
                # 저장된 확인은 수동 스캔에도 원래 시각 그대로 남는다. 대시보드가 쓰는 같은 저장 근거로 등급을 매긴다.
                # 위치 수는 목록·다시 평가와 같은 식(지금 남은 서로 다른 위치 — 같은 위치를 다시 스캔해도 늘지 않는다)
                from cremore.service.finding_evidence_service import location_count

                exposures = self.repo.exposures_for_credential(credential.id)
                facts = self._facts(det, resource, location_count(exposures))
                if rule is not None:  # 위험도 기준으로 매기는 운영자 규칙: 규칙이 정한 유형(없으면 자체 서비스)
                    facts = replace(facts, credential_kind=rule.credential_kind or "custom")
                verification = latest_verification(exposures, credential)
                facts = verification.apply(facts, credential=credential)
                criteria = criteria or risk_criteria(self.repo)
                level = assess(facts, det.fingerprint, criteria).level
                safe_facts = asdict(facts)
                if facts.verification.aws_privilege is not None:
                    safe_facts["verification"]["aws_privilege"]["allowed_risks"] = sorted(facts.verification.aws_privilege.allowed_risks)
                self.repo.set_exposure_severity(exposure.id, level,
                    metadata={**exposure.metadata, "risk_facts": safe_facts, **({"rule_severity": AUTO} if rule else {})})

            # 3. 발견은 자격증명의 노출 중 가장 높은 심각도를 갖고 그 노출을 가리킨다
            finding = self.repo.get_finding_for_credential(credential.id)
            if finding is None:
                best = self._best_exposure(credential.id)
                finding = self.repo.upsert_finding(credential.id, best[1], best[0])
            finding = self.repo.repair_finding_rollup(credential.id) or finding
            touched_findings[credential.id] = finding
            # 4. 이번 스캔이 찾은 키로 서비스에 실제로 요청을 보냈으면 감사 행 하나(키 값·응답은 넣지 않는다)
            if (called := det.extra_safe_data.get("verification_called_host")) and finding is not None:
                self.repo.record_finding_event(FindingEvent(
                    finding_id=finding.id, actor="scanner", event_type=VERIFICATION_CALLED_EVENT,
                    note=f"host={called} detector={det.extra_safe_data.get('catalog_id', '')} "
                         f"result={det.extra_safe_data.get('verification_state', '')}"
                         + (" billable=1" if det.extra_safe_data.get("verification_billable") else "")
                         # 사내 룰의 확인 요청은 규칙 이름도(키 값은 없다)
                         + (f" rule={rule.name}" if rule is not None else "")))

        result.findings = list(touched_findings.values())
        if result.detections:
            # 위치·값은 남기지 않는다: 개수와 출처 종류만
            logger.warning("[!] %d credential detection(s), %d finding(s) (source %s, scan %s)",
                           result.detections, len(result.findings), resource.source_type, scan_id)
        result.timings = {"engine_seconds": engine_seconds,
                          "persistence_seconds": time.monotonic() - persisted_at}
        return result

    def reconcile_connection(self, connection_id: uuid.UUID, seen_exposure_ids, *, seen_locations=None,
                             scan_id=None, scan_started_at=None) -> int:
        """
        연결의 *완전한* 실행 뒤 그 실행이 보지 못한 노출을 거둔다

        위치 제거는 자격증명 폐기가 아니다. 예전 중단으로 어긋난 것을 포함해 관련 발견 요약을 모두 고친다.

        Args:
            connection_id: 소스 연결 ID
            seen_exposure_ids: 이 실행이 본 노출 ID
            seen_locations: 이 실행이 다 읽은 (소스 종류, 리소스, 위치) 집합
            scan_id: 스캔 작업 ID
            scan_started_at: 스캔 시작 시각

        Returns:
            int: REMOVED로 표시한 노출 수
        """

        seen = set(seen_exposure_ids)
        removed = 0
        credentials: set[uuid.UUID] = set()
        from cremore.engine.detection.coordinate_engine import for_scan

        for exposure in self.repo.exposures_for_connection(connection_id):
            exposure = for_scan(self.repo, exposure)
            if exposure.metadata.get("history"):
                # 지금 내용의 실행은 이력(예전 커밋·버전)에 남은 노출의 근거가 아니다 (커밋이 브랜치에서 사라진 이력 노출은
                # 그 경로를 다시 검사할 때 RootScanExecution이 거둔다)
                continue
            credentials.add(exposure.credential_id)
            if exposure.id not in seen:
                if seen_locations is not None and (exposure.source_type, exposure.resource_name, exposure.location) in seen_locations:
                    # 있는 객체는 이 실행에서 지금 켜진 탐지기가 아니라 그 완전한 내용으로 맞춘다
                    continue
                if exposure.status != "REMOVED":
                    self.repo.mark_exposure_removed(exposure.id)
                    removed += 1
        for credential_id in credentials:
            self.repo.repair_finding_rollup(credential_id)
        return removed

    def reconcile_resources(self, connection_id, items, *, scan_id=None, scan_started_at=None):
        """
        한 트랜잭션에 묶어 저장하는 객체들을 목록 순서대로 reconcile_resource와 같게 맞춘다(노출 조회만 묶는다)

        1. 위치마다의 노출 조회를 한 번에 읽는다(page_id·collector epoch로 거르는 리소스와 Notion 페이지는 하나씩)
        2. 객체마다 reconcile_resource에 그 행을 준다. 앞 객체가 노출을 거둔 위치가 뒤에 다시 나오면 그 위치는 다시
           조회한다(앞 객체의 쓰기를 본다). 다른 위치의 노출은 거두기가 바꾸지 않는다

        이 묶음의 검사 저장(scan_resource)은 부르기 전에 끝나 있어야 한다(하나씩 맞출 때도 그 뒤에 조회했다).

        Args:
            connection_id: 소스 연결 ID (없으면 아무것도 하지 않는다)
            items: (끝까지 읽은 리소스, 그 객체에서 본 노출 ID, 비교할 수 있게 끝까지 읽었는지) 목록, 목록 순서대로
            scan_id: 스캔 작업 ID
            scan_started_at: 스캔 시작 시각

        Returns:
            int: REMOVED로 표시한 노출 수
        """
        if connection_id is None:
            return 0
        query = getattr(self.repo, "exposures_for_resources", None)
        places: dict[str, dict] = {}
        for resource, _seen, complete in items:
            if complete and query is not None and _one_location(resource):
                places.setdefault(resource.source_type, {})[(resource.resource or resource.location, resource.location)] = None
        rows = {(source_type, *place): found for source_type, wanted in places.items()
                for place, found in query(connection_id, source_type, list(wanted)).items()}
        removed, changed = 0, set()
        for resource, seen, complete in items:
            key = (resource.source_type, resource.resource or resource.location, resource.location)
            count = self.reconcile_resource(connection_id, resource, seen, complete=complete, scan_id=scan_id,
                                            scan_started_at=scan_started_at,
                                            rows=None if key in changed else rows.get(key))
            if count:
                changed.add(key)
            removed += count
        return removed

    def reconcile_resource(self, connection_id, resource, seen_exposure_ids, *, complete=True,
                           scan_id=None, scan_started_at=None, rows=None):
        """
        비교할 수 있게 끝까지 읽은 객체 하나에서 예전 일치가 없어졌음을 반영한다 (그런 객체만 없음을 증명한다)

        꺼진 내장 탐지기나 꺼졌거나 좁아진 운영자 규칙의 노출은 제거 근거로 보지 않는다. 지금 내용을 읽은 것은 이력
        (예전 커밋·버전)에서 본 노출의 근거가 아니다. 이력 노출은 경로마다 하나라, 이력 객체(resource.metadata의
        history)는 그 노출이 마지막으로 가리킨 바로 그 판(history_ref: blob·S3 버전)일 때만 맞춘다(같은 내용을 지금
        규칙으로 다시 읽어 더 맞지 않으면 거둔다). GitHub 경로를 다시 검사해 그 커밋이 브랜치에서 사라졌음을 확인한 이력
        노출은 여기가 아니라 RootScanExecution이 거둔다.

        Args:
            connection_id: 소스 연결 ID (없으면 아무것도 하지 않는다)
            resource: 끝까지 읽은 리소스
            seen_exposure_ids: 이 객체에서 본 노출 ID
            complete: 객체를 끝까지 읽었는지 (아니면 아무것도 하지 않는다)
            scan_id: 스캔 작업 ID
            scan_started_at: 스캔 시작 시각
            rows: 이 위치의 노출을 미리 읽은 것 (reconcile_resources가 묶어 읽음, 없으면 여기서 조회)

        Returns:
            int: REMOVED로 표시한 노출 수
        """
        if not complete or connection_id is None:
            return 0
        seen = set(seen_exposure_ids)
        affected = set()
        removed = 0
        query = getattr(self.repo, "exposures_for_resource", None)
        if rows is not None and _one_location(resource):
            rows = list(rows)  # 묶어 읽은 그 위치의 행(한 위치 조회와 같다)
        elif resource.source_type == "notion" and resource.metadata.get("page_id"):
            # 페이지의 제목과 URL slug는 콘텐츠 신원과 상관없이 바뀔 수 있다. 색인된 페이지 루트가 그 예전 위치들을 지킨다
            rows = self.repo.exposures_for_root(connection_id, resource.source_type,
                resource.resource or resource.location, page_id=resource.metadata["page_id"])
        else:
            rows = query(connection_id, resource.source_type, resource.resource or resource.location,
                         resource.location, page_id=resource.metadata.get("page_id"),
                         epoch=resource.metadata.get("collector_epoch")) if query else self.repo.exposures_for_connection(connection_id)
        for exposure in rows:
            if exposure.source_type != resource.source_type:
                continue
            if resource.source_type == "notion":
                epoch = resource.metadata.get("collector_epoch")
                # 같은 페이지의 본문과 첨부(notion_part)는 서로의 노출을 거두지 않는다(본문은 칸이 없다 — 예전 노출과 같다)
                if (not epoch or exposure.metadata.get("collector_epoch") != epoch
                        or exposure.metadata.get("page_id") != resource.metadata.get("page_id")
                        or exposure.metadata.get("notion_part") != resource.metadata.get("notion_part")):
                    continue
            elif (exposure.resource_name != (resource.resource or resource.location)
                  or exposure.location != resource.location):
                continue
            if bool(exposure.metadata.get("history")) != bool(resource.metadata.get("history")) or (
                    resource.metadata.get("history")
                    and exposure.metadata.get("history_ref") != resource.metadata.get("history_ref")):
                continue
            catalog_id = exposure.metadata.get("catalog_id", "")
            if catalog_id in self._disabled_builtins:
                continue  # 꺼진 탐지기는 제거의 근거가 아니다
            if (exposure.id not in seen
                    and exposure.metadata.get('literal_basis') == 'KNOWN_PASSWORD_LITERAL'):
                previous = self.repo.get_credential(exposure.credential_id)
                if (previous is None or previous.fingerprint
                        not in self.engine.config.known_password_fingerprints):
                    # A narrower inventory cannot prove that an earlier copy was removed.
                    continue
            if catalog_id.startswith("custom-"):
                rule = self.rules.get(catalog_id)
                if (rule is None or exposure.metadata.get("rule_detection_digest") !=
                        stable_digest(rule_detection_policy(rule))):
                    # 꺼졌거나 좁아진 탐지기는 제거의 근거가 아니다
                    continue
            affected.add(exposure.credential_id)
            if exposure.id not in seen and exposure.status != "REMOVED":
                self.repo.mark_exposure_removed(exposure.id)
                removed += 1
        for credential_id in affected:
            self.repo.repair_finding_rollup(credential_id)
        return removed


    def _best_exposure(self, credential_id: uuid.UUID) -> tuple[str, uuid.UUID | None]:
        """자격증명의 가장 심각한 노출 (심각도, 노출 ID), 지금 대표 노출을 우선한다"""
        finding = self.repo.get_finding_for_credential(credential_id)
        return self.repo.best_exposure_for_credential(
            credential_id, preferred_id=finding.primary_exposure_id if finding else None)

    def _facts(self, det: SanitizedDetection, resource: ResourceRef, occurrences: int) -> Facts:
        """탐지와 리소스로 위험 모델의 입력(Facts)을 만든다"""
        extra = det.extra_safe_data
        status = RISK_STATUS.get(extra.get("verification_state", "not_attempted"), UNKNOWN)
        scopes = tuple(
            s.strip() for s in extra.get("verification_scopes", "").split(",") if s.strip()
        )
        arn = extra.get("verification_arn", "")
        # AWS 루트 ARN, 또는 확인 응답이 루트 계정이라고 알린 주인 종류(Alibaba IdentityType Account)
        owner_kind = "root" if arn.endswith(":root") or extra.get("verification_owner_kind") in ROOT_OWNER_KINDS else ""

        # AWS 주체면 제공자가 연결돼 있을 때 엄선한 IAM 잠재 권한 평가로 권한 축을 보강한다
        aws_privilege = None
        if det.provider == "aws" and arn and self.potential_access_provider is not None:
            aws_privilege = self.potential_access_provider(arn)

        exposure_level = resource.metadata.get("exposure", EXPOSURE_UNKNOWN)
        return Facts(
            provider=det.provider,
            credential_type=det.credential_type,
            verification=Verification(
                status=status,
                owner_kind=owner_kind,
                scopes=scopes,
                aws_privilege=aws_privilege,
                restriction=extra.get("verification_restriction", ""),
            ),
            exposure=ExposureFacts(level=exposure_level, occurrences=occurrences,
                                   organization=str(resource.metadata.get("visibility") or "").lower()
                                   in ORGANIZATION_VISIBILITY),
            detection=DetectionFacts(
                location_mapped=det.line_number is not None,
                # 스스로 정체를 밝히는 형식이 아닌 일치는 SaaS·클라우드가 확인할 때까지 신뢰도 낮은 근거로 본다
                low_confidence_detector=det.confidence != "high",
            ),
        )
