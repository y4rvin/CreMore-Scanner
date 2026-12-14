"""
배지와 위험 점수가 함께 쓰는, 시각이 있는 저장된 검증 결과(SaaS·클라우드를 호출하지 않는다)

1. 노출마다 저장된 검증을 읽어 시각이 붙은 후보로 모은다
2. 근거가 약한 결과(묶이지 않은 STS 두 요소의 거절, 시각을 모르는 확인)는 결론 없음으로 낮춘다
3. 가장 최근 후보를 고른다(시각을 모르거나 같은 시각에 결과가 다르면 결론 없음)
4. 기록된 만료 시각이 지났으면 만료로 본다
5. 처음 본 시각 + 공식 최대 수명이 지났으면 만료로 본다(MAX_LIFETIME — 탐지만 쓰는 설치·확인을 끈 설치에서도)
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta

from cremore.engine.risk import risk_score_engine as risk
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

RISK_STATUS = {
    "verified": risk.VALID, "restricted": risk.RESTRICTED, "rejected": risk.INVALID,
    "expired": risk.EXPIRED, "indeterminate": risk.UNKNOWN,
    "not_attempted": risk.NOT_ATTEMPTED, "disabled": risk.NOT_ATTEMPTED,
    "unsupported": risk.NOT_ATTEMPTED, "excluded": risk.NOT_ATTEMPTED,
}

# SaaS·클라우드 스스로 자격증명이 만료됐다고 알리는 검증 오류 코드(AWS STS)
PROVIDER_EXPIRED_CODES = frozenset({"ExpiredToken", "ExpiredTokenException"})
# 거절(rejected) 가운데 서비스가 꺼짐·폐기·삭제·끝난 서비스를 명시했거나 값의 체크섬이 틀린 것(형식 오류) — 위험도에서
# 인증 실패가 아니라 비활성(risk.REVOKED): Slack token_revoked·account_inactive, EasyPost APIKEY.INACTIVE, GitLab 폐기,
# 끝난 서비스, RubyGems 삭제, GitLab 라우팅 토큰·age 키의 체크섬, 회사 서버가 비활성이라고 답한 사내 키
ENDED_CODES = frozenset({"token_revoked", "account_inactive", "APIKEY.INACTIVE", "GITLAB_TOKEN_REVOKED",
                         "SERVICE_RETIRED", "RUBYGEMS_KEY_DELETED", "CHECKSUM_MISMATCH", "COMPANY_REPORTED_INACTIVE"})


@dataclass(frozen=True)
class Lifetime:
    """
    서비스 공식 문서가 정한 토큰의 가장 긴 수명과 그 근거 주소

    when이 있으면 그 조건이 맞는 노출에만 쓴다: GHS(값이 ghs_로 시작), AWS(값 앞 이름표에 aws가 있거나 같은 파일에 ASIA 키 ID),
    ACCESS(값 앞 이름표에 access가 있고 refresh는 없음)
    """

    seconds: int
    urls: tuple[str, ...]
    when: str = ""


_HOUR, _DAY = 3600, 86400
_RUNNER = ("https://docs.github.com/en/rest/actions/self-hosted-runners",)  # "The token expires after one hour."
# 앱 설치 토큰("will expire after 1 hour")과 Actions GITHUB_TOKEN("can only be refreshed for up to 24 hours")이 같은
# ghs_ 앞머리라 긴 쪽을 쓴다
_GHS = ("https://docs.github.com/en/actions/concepts/security/github_token",
        ("https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/"
         "generating-an-installation-access-token-for-a-github-app"))
# "refresh_token_expires_in … will always be 15897600 (6 months)"
_GHR = (("https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/"
         "refreshing-user-access-tokens"),)
# GetSessionToken "up to a maximum of 129,600 seconds (36 hours)"
_STS = ("https://docs.aws.amazon.com/STS/latest/APIReference/API_GetSessionToken.html",)
# 처음 본 시각 + 이 수명이 지났으면 만료로 본다(기록 단계 판정 — 서비스를 부르지 않는다)
MAX_LIFETIME = {
    "github-runner-registration-context-v1": Lifetime(_HOUR, _RUNNER),
    "github-runner-removal-context-v1": Lifetime(_HOUR, _RUNNER),
    "github-token-v1": Lifetime(24 * _HOUR, _GHS, "GHS"),
    "gitleaks-github-app-token-v1": Lifetime(24 * _HOUR, _GHS, "GHS"),
    "github-installation-token-stateless-v1": Lifetime(24 * _HOUR, _GHS),
    "github-refresh-token-long-v1": Lifetime(15_897_600, _GHR),
    "gitleaks-github-refresh-token-v1": Lifetime(15_897_600, _GHR),
    "aws-session-token-v1": Lifetime(36 * _HOUR, _STS, "AWS"),
    # durationSeconds는 12시간까지지만 0이면 "the same expiration of the user's role's temporary credentials"라
    # 임시 자격의 최대(36시간)를 쓴다
    "aws-codeartifact-auth-token-v1": Lifetime(36 * _HOUR, (
        "https://docs.aws.amazon.com/codeartifact/latest/APIReference/API_GetAuthorizationToken.html", *_STS)),
    # "is valid for 12 hours"
    "aws-ecr-public-auth-v1": Lifetime(12 * _HOUR, (
        "https://docs.aws.amazon.com/AmazonECR/latest/public/public-registry-auth.html",)),
    # "Refresh Token 유효 기간: 2주"
    "cafe24-refresh-token-context-v1": Lifetime(14 * _DAY, ("https://apidocs.cafe24.com/docs/guide/oauth2-authentication",)),
    # "the access token expires in one hour"
    "gitleaks-coinbase-access-token-v1": Lifetime(_HOUR, (
        "https://docs.cdp.coinbase.com/coinbase-app/oauth2-integration/access-and-refresh-tokens",), "ACCESS"),
    # "Token expiration is 1 to 365 days."
    "gitleaks-atlassian-api-token-v1": Lifetime(365 * _DAY, (
        "https://support.atlassian.com/atlassian-account/docs/manage-api-tokens-for-your-atlassian-account/",)),
    # 옛 작업 토큰은 "rejected after the job finishes", 작업 시간 한도는 "less than one month"
    "gitlab-legacy-ci-job-token-v1": Lifetime(31 * _DAY, ("https://docs.gitlab.com/ci/jobs/ci_job_token/",
                                                          "https://docs.gitlab.com/ci/pipelines/settings/")),
}
# 근거 시각의 종류(가장 이른 것을 쓴다): 노출을 처음 본 때, Slack 메시지(고친 메시지면 고친 때), 파일을 마지막으로 바꾼 때
# (S3 GET이 알린 LastModified), 저장소 마지막 푸시(커밋을 고정한 뒤에 읽은 GitHub pushed_at)
EVIDENCE_TIMES = ("FIRST_SEEN", "SLACK_MESSAGE", "FILE_MODIFIED", "REPOSITORY_PUSH")
_ASIA = "aws_session_key_in_file"


def _applies(lifetime, exposure, credential) -> bool:
    """수명 조건이 이 노출에 맞는지"""
    label = str((exposure.metadata or {}).get("value_label") or "")
    if lifetime.when == "GHS":
        return str(getattr(credential, "identifier_hint", "") or "").startswith("ghs_")
    if lifetime.when == "AWS":
        return "aws" in label or (exposure.metadata or {}).get(_ASIA) is True
    if lifetime.when == "ACCESS":
        return "access" in label and "refresh" not in label
    return True


def _evidence_times(exposure):
    """노출 하나의 근거 시각들 [(종류, UTC 시각)] — 토큰은 이 시각들보다 먼저 만들어졌다"""
    meta = exposure.metadata or {}
    found = [("FIRST_SEEN", timestamp(getattr(exposure, "first_seen_at", None)))]
    if getattr(exposure, "source_type", "") == "slack" and str(meta.get("revision") or "").isdigit():
        # 메시지 판(마이크로초): 고친 메시지는 고친 시각이라 그때 넣은 값도 이보다 늦지 않다
        found.append(("SLACK_MESSAGE", datetime.fromtimestamp(int(meta["revision"]) / 1_000_000, UTC)))
    found += [("FILE_MODIFIED", timestamp(meta.get("source_last_modified"))),
              ("REPOSITORY_PUSH", timestamp(meta.get("pushed_at")))]
    return [(kind, at) for kind, at in found if at is not None]


@dataclass(frozen=True)
class LifetimeExpiry:
    """최대 수명으로 본 만료: 가장 이른 근거 시각·그 종류·수명(초)·만료된 때"""

    evidence_at: datetime
    evidence: str
    seconds: int
    expired_at: datetime

    def view(self) -> dict:
        """화면·응답에 싣는 모양"""
        return {"evidence_at": self.evidence_at.isoformat(), "evidence": self.evidence,
                "max_lifetime_seconds": self.seconds, "expired_at": self.expired_at.isoformat()}


def max_lifetime_expiry(exposures, credential=None, *, now=None) -> LifetimeExpiry | None:
    """
    처음 본 시각 + 공식 최대 수명이 지났으면 그 근거 (만료만 판정한다 — 활성은 만들지 않는다)

    노출 하나라도 MAX_LIFETIME의 룰이고 조건이 맞으면 그 자격증명(같은 값)에 수명을 쓴다. 근거 시각은 그 자격증명의 모든
    노출에서 가장 이른 것이다(같은 값이니 같은 토큰). 서비스를 부르지 않는다.

    Args:
        exposures: 자격증명의 노출 행
        credential: 자격증명 (ghs_ 조건은 힌트 앞머리로 본다)
        now: 기준 시각 (없으면 지금)

    Returns:
        LifetimeExpiry | None: 가장 이른 근거 시각 + 수명 < 지금이면 그 근거, 아니면 None
    """
    exposures = list(exposures)
    seconds = max((lifetime.seconds for exposure in exposures
                   if (lifetime := MAX_LIFETIME.get(str((exposure.metadata or {}).get("catalog_id") or "")))
                   and _applies(lifetime, exposure, credential)), default=None)
    times = [item for exposure in exposures for item in _evidence_times(exposure)]
    if seconds is None or not times:
        return None
    evidence, earliest = min(times, key=lambda item: item[1])
    expired_at = earliest + timedelta(seconds=seconds)
    if expired_at >= (timestamp(now) or datetime.now(UTC)):
        return None
    return LifetimeExpiry(earliest, evidence, seconds, expired_at)


def timestamp(value):
    """
    ISO 문자열이나 datetime을 UTC datetime으로(시간대가 없으면 UTC로 본다)

    Args:
        value: 시각

    Returns:
        datetime | None: UTC 시각, 읽을 수 없으면 None
    """
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value)
        except ValueError:
            logger.debug("timestamp: handled exception", exc_info=True, extra=STACK_ONLY)
            return None
    if not isinstance(value, datetime):
        return None
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


@dataclass(frozen=True)
class Observation:
    """저장된 검증 하나: 상태·확인 시각·사유·메타데이터와 마지막으로 확정된 결과"""

    state: str = "not_attempted"
    checked_at: datetime | None = None
    reason: str = ""
    metadata: dict = field(default_factory=dict)
    last_confirmed: dict = field(default_factory=dict)
    state_at_check: str | None = None
    # 기록 단계 판정이 결과를 바꿨으면 그 근거(MAX_LIFETIME·ISSUER_LIST)와 화면에 싣는 근거(시각·수명, 목록 이름·마지막으로 본 때)
    basis: str = ""
    lifetime: dict = field(default_factory=dict)
    listed: dict = field(default_factory=dict)

    @property
    def risk_status(self):
        """
        위험 모델의 검증 상태

        결론 없는 최근 시도는 마지막 확정 결과를 과거 근거(HISTORICAL_*)로 남긴다.

        Returns:
            str: risk_score_engine의 검증 상태(valid·restricted·invalid·revoked·expired·unknown·not_attempted·historical_*)
        """
        if self.state in {"indeterminate", "unsupported"} and self.reason != "ACTIVE_VERIFICATION_TIME_ORDER_UNKNOWN":
            prior = self.last_confirmed.get("verification_state")
            if prior in {"verified", "restricted"}:
                return risk.HISTORICAL_VALID if prior == "verified" else risk.HISTORICAL_RESTRICTED
        if self.state == "rejected" and (self.basis == "ISSUER_LIST"
                                         or self.metadata.get("verification_error") in ENDED_CODES):
            # 연동 목록의 비활성·사라짐과 서비스가 폐기를 명시한 거절은 인증 실패가 아니라 비활성이다
            return risk.REVOKED
        return RISK_STATUS.get(self.state, risk.UNKNOWN)

    def with_scopes(self, scopes):
        """
        권한 목록만 다른 근거(발급 목록이 알린 더 넓은 권한)로 바꾼 관측 — apply가 읽는 verification_scopes를 바꾼다

        Args:
            scopes: 권한 이름들

        Returns:
            Observation: 바꾼 관측
        """
        names = {"verification_scopes": ",".join(scopes), "verification_scopes_basis": "INVENTORY"}
        return replace(self, metadata={**self.metadata, **names},
                       last_confirmed={**self.last_confirmed, **names} if self.last_confirmed else self.last_confirmed)

    def apply(self, facts, *, credential=None):
        """
        위험 사실에 이 검증을 반영하되 권한 근거는 그 근거를 만든 확인과 함께 둠

        Args:
            facts: 위험 입력 사실
            credential: 자격증명 (AWS면 저장된 잠재 권한 평가를 붙인다)

        Returns:
            Facts: 검증 상태와 권한 근거를 반영한 사실
        """
        meta = self.last_confirmed if self.risk_status in {risk.HISTORICAL_VALID, risk.HISTORICAL_RESTRICTED} else self.metadata
        verification = facts.verification
        try:
            saved = risk.facts_from_snapshot(meta["risk_facts"])
            if saved.provider == facts.provider and saved.credential_type == facts.credential_type:
                verification = saved.verification
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            # 예전 관측에는 낱개의 안전한 SaaS·클라우드 사실만 있을 수 있다
            logger.debug("Observation.apply: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        if scopes := meta.get("verification_scopes"):
            verification = replace(verification, scopes=tuple(s.strip() for s in str(scopes).split(",") if s.strip()))
        if restriction := meta.get("verification_restriction"):
            verification = replace(verification, restriction=str(restriction))
        if credential is not None and facts.provider == credential.provider == "aws":
            from cremore.engine.risk.provider_evidence_engine import aws_permission_evidence

            evidence = aws_permission_evidence()
            permission_snapshot, saved_risk_signal = evidence.permission_snapshot, evidence.saved_risk_signal

            snapshot = credential.usage_snapshot or {}
            potential = permission_snapshot(snapshot, credential.principal_arn).get("potential_access") or {}
            evaluated = timestamp(potential.get("evaluated_at"))
            # 사용 조회는 인증과 별개다. 더 새로운 실패·부분 시뮬레이션이 있으면 예전 성공 결과를 현재 것처럼
            # 계속 보여 줄 수 없다.
            if evaluated and (self.checked_at is None or evaluated >= self.checked_at):
                verification = replace(verification, aws_privilege=saved_risk_signal(
                    potential, snapshot["collected_account_id"]))
        return replace(facts, verification=replace(verification, status=self.risk_status))


def latest_verification(exposures, credential=None, *, now=None) -> Observation:
    """
    노출들에 저장된 검증 중 가장 최근 결과

    같은 시각에 결과가 다르거나 시각을 모르는 결과가 섞이면 결론 없음(indeterminate)으로 둔다. 기록된 만료 시각이
    지났으면 만료, 자격증명이 이미 끝난 상태로 기록됐는데 유효로 나오면 결론 없음이다.

    Args:
        exposures: 자격증명의 노출 행
        credential: 자격증명 (ASIA 키 판정·기록된 상태 확인에 쓴다)
        now: 기준 시각 (없으면 지금)

    Returns:
        Observation: 최근 검증, 없으면 시도 안 함(not_attempted)
    """
    exposures = list(exposures)
    now = timestamp(now) or datetime.now(UTC)
    return _with_max_lifetime(_latest(exposures, credential, now), exposures, credential, now)


def _with_max_lifetime(observation, exposures, credential, now) -> Observation:
    """
    처음 본 시각 + 공식 최대 수명이 지났으면 만료로 바꾼다 (만료로만 바꾼다)

    확인 시각이 늦은 쪽을 믿는다: 수명이 끝난 뒤에 받은 활성 답은 그대로 둔다(표가 그 토큰에 맞지 않는다는 뜻).
    """
    if observation.state == "expired":
        return observation
    found = max_lifetime_expiry(exposures, credential, now=now)
    if found is None or (observation.state in ("verified", "restricted") and observation.checked_at is not None
                         and observation.checked_at >= found.expired_at):
        return observation
    return replace(observation, state="expired", reason="MAX_LIFETIME_PASSED", basis="MAX_LIFETIME",
                   lifetime=found.view(),
                   state_at_check=observation.state if observation.state in ("verified", "restricted")
                   else observation.state_at_check)


def _latest(exposures, credential, now) -> Observation:
    """latest_verification의 본체"""
    candidates = []
    confirmed = []
    # 1. 노출마다 저장된 검증을 후보로 모은다
    for exposure in exposures:
        meta = exposure.metadata or {}
        snapshot = meta.get("risk_facts") or {}
        stored = snapshot.get("verification", {}) if isinstance(snapshot, dict) else {}
        status = stored.get("status") if isinstance(stored, dict) else None
        state = meta.get("verification_state") or {
            risk.VALID: "verified", risk.RESTRICTED: "restricted", risk.INVALID: "rejected",
            risk.UNKNOWN: "indeterminate", risk.EXPIRED: "expired",
        }.get(status, "not_attempted")
        if state in ("not_attempted", "disabled"):
            continue
        at = timestamp(meta.get("verification_checked_at"))
        order_at = at or timestamp(exposure.last_seen_at)
        observation = Observation(state, at, reason="VERIFICATION_EXCLUDED" if state == "excluded" else "", metadata=meta)
        # 2. 근거가 약한 결과는 결론 없음으로 낮춘다
        # 예전 내장 확인은 ASIA 자격증명에 두 요소만 보냈으므로 그 거절은 폐기 증거가 아니다. 묶인 COMPLETE 세
        # 요소는 실제 GetCallerIdentity 확인(id + secret + 세션 토큰)이라 그 거절은 그대로 두고, 묶이지 않은 두
        # 요소만 낮춘다.
        native_sts = (str(getattr(credential, "identifier", "") or getattr(credential, "identifier_hint", "")).startswith("ASIA")
                      and (meta.get("catalog_id") == "aws-access-key-pair-v1"
                           or meta.get("detector_name") == "CreMoreNativeAWSAccessKey"))
        if (native_sts and meta.get("aws_session_material") != "COMPLETE" and state == "rejected"
                and meta.get("verification_error") in {"InvalidClientTokenId", "AuthFailure"}):
            observation = replace(observation, state="indeterminate", reason="AWS_STS_SESSION_TOKEN_NOT_BOUND")
        elif meta.get("verification_state") == "expired" or (
                state == "rejected" and meta.get("verification_error") in PROVIDER_EXPIRED_CODES):
            # SaaS·클라우드가 원인을 알렸다: 자격증명이 만료됐다. 검증기는 만료로 기록하고, 그 전에 저장된
            # 결과(rejected + ExpiredToken)도 같게 읽는다.
            observation = replace(observation, state="expired", reason="PROVIDER_REPORTED_EXPIRED")
        if ("verification_checked_at" in meta and at is None) or (at is not None and at > now):
            observation = replace(observation, state="indeterminate", checked_at=None,
                                  reason="ACTIVE_VERIFICATION_TIME_ORDER_UNKNOWN")
        elif at is None:
            observation = replace(observation, reason="ACTIVE_VERIFICATION_CHECK_TIME_NOT_RECORDED")
        prior = meta.get("verification_last_confirmed")
        if isinstance(prior, dict) and not (native_sts and prior.get("verification_state") == "rejected"
                                           and prior.get("verification_error") in {"InvalidClientTokenId", "AuthFailure"}):
            confirmed.append((timestamp(prior.get("verification_checked_at")) or order_at, prior))
        if observation.state in {"verified", "restricted", "rejected", "expired"}:
            confirmed.append((order_at, meta))
        candidates.append((order_at, observation))
    # 3. 가장 최근 후보를 고른다
    if not candidates:
        return Observation()
    if any(at is None for at, _ in candidates):
        return Observation("indeterminate", reason="ACTIVE_VERIFICATION_TIME_ORDER_UNKNOWN")
    latest_at = max(at for at, _ in candidates)
    latest = [value for at, value in candidates if at == latest_at]
    if len({(value.state, value.reason) for value in latest}) != 1:
        return Observation("indeterminate", latest_at, "ACTIVE_VERIFICATION_SAME_TIME_CONFLICT")
    observation = latest[0]
    if confirmed:
        observation = replace(observation, last_confirmed=max(confirmed, key=lambda item: item[0] or datetime.min.replace(tzinfo=UTC))[1])
    # 4. 기록된 만료 시각이 지났으면 만료로 본다
    if observation.state in {"indeterminate", "unsupported"}:
        expiry = timestamp(observation.last_confirmed.get("verification_expires_at"))
        if expiry is not None and expiry <= now:
            return replace(observation, state="expired", reason="RECORDED_PROVIDER_EXPIRATION_ELAPSED",
                           state_at_check=observation.state)
    if observation.state in ("verified", "restricted"):
        expirations = [timestamp(value.metadata.get("verification_expires_at")) for value in latest]
        expiry = min((at for at in expirations if at is not None), default=None)
        if expiry is not None and expiry <= now:
            return replace(observation, state="expired", reason="RECORDED_PROVIDER_EXPIRATION_ELAPSED",
                           state_at_check=observation.state)
        if str(getattr(credential, "credential_status", "")).upper() in {"INACTIVE", "REVOKED", "EXPIRED"}:
            return replace(observation, state="indeterminate",
                           reason="ACTIVE_VERIFICATION_TERMINAL_RECORD_CONFLICT")
    return observation
