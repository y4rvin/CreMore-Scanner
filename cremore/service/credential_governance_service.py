"""
대시보드의 자격증명별 거버넌스 투영 (저장된 근거만으로)

1. 검증 사실: 위치들의 가장 최근 검증 결과. 조각뿐인 AWS 값은 같은 조각을 담은 완전한 쌍의 성공만 이어받는다
2. 소유자·업무 담당자·사용 사실: 소유 계정 IAM에서 읽은 소유자는 검증이 아니라고 적고, 사용은 소유 계정에서 돈 것이
   증명된 조회만 쓴다
3. 자료 완전성(조각뿐인 AWS 값, ASIA 세션 자료), 마지막으로 확인된 검증, 만료
4. 유형 능력과 함께 투영 하나로 묶는다

콘솔은 검증·소유·사용을 ``governance.metadata`` 사실에서 읽는다(``cremore/service/credential_record_service.py``를
거쳐). 이 투영이 없으면 스캔 중 SaaS·클라우드가 활성이라고 확인한 자격증명도 모두 "검증 근거 없음"으로 보였다.

여기서는 SaaS·클라우드를 부르지 않는다. 사실마다 출처와 관측 시각을 적는다. 검증 결과는 확인한 시점의 결과일 뿐 지금 쓸 수
있다는 증거가 아니다.
"""

from __future__ import annotations

import datetime as _dt
import hashlib

from cremore.engine.aws.account_session_engine import account_of_arn
from cremore.engine.risk.verification_record_engine import (
    PROVIDER_EXPIRED_CODES,
    latest_verification,
    timestamp,
)
from cremore.service.usage_source_service import owner_usage_snapshot

_AT_CHECK_TIME = "ACTIVE_VERIFICATION_OUTCOME_AT_CHECK_TIME_NOT_CURRENT_USABILITY"
_SAFE_DETAIL = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.:-")
_PARTIAL_AWS = {"AWS_ACCESS_KEY_ID": "AWS_IDENTIFIER_ONLY", "AWS_SECRET_ACCESS_KEY": "AWS_SECRET_ONLY",
                "AWS_SESSION_TOKEN": "AWS_SESSION_TOKEN_ONLY"}
_LINKED_PAIR = "LINKED_PAIR_ACTIVE_VERIFICATION"
_IAM_OWNER_LOOKUP = "IAM_OWNER_LOOKUP"


def _iso(value) -> str | None:
    """시간대가 있는 ISO 문자열 (datetime이 아니면 None)"""
    if not isinstance(value, _dt.datetime):
        return None
    return (value if value.tzinfo else value.replace(tzinfo=_dt.UTC)).isoformat()


def _fact(key, value, *, source="", availability="AVAILABLE", observed_at=None, reason="", detail="") -> dict:
    """거버넌스 사실 하나 (신뢰도는 매기지 않는다)"""
    return {"key": key, "value": value, "source": source, "source_detail": detail, "confidence": None,
            "confidence_basis": "NOT_SCORED", "observed_at": observed_at, "availability": availability, "reason": reason}


def _safe(code) -> str:
    """응답에 실어도 되는 짧은 코드만 (허용 글자 밖이 섞이면 빈 글)"""
    code = str(code or "")[:64]
    return code if code and set(code) <= _SAFE_DETAIL else ""


def later_issuer_end(checked_at, evidence):
    """
    검증 시각 뒤에 발급처가 바로 이 자격증명이 끝났다고 명시한 가장 새 근거 (목록에 없음은 근거로 쓰지 않는다)

    값·식별자 근거이면서 최신·완전한 관측의 REVOKED·DELETED 상태만 쓴다. 개인키·공개키 일치 근거
    (PRIVATE_KEY_PUBLIC_KEY·CUSTOMER_VERIFIED_PRIVATE_KEY)는 쓰지 않는다.

    Args:
        checked_at: 검증 시각 (datetime 또는 ISO 문자열)
        evidence: 발급 목록 근거 행 (evidence·match_basis·current_evidence·complete_evidence·state·provider_time)

    Returns:
        dict | None: 가장 새 끝남 근거, 없거나 검증 시각을 모르면 None
    """
    checked = timestamp(checked_at)
    if checked is None:
        return None
    candidates = [(at, item) for item in evidence
                  if item.get("evidence") in {"VALUE", "IDENTIFIER"}
                  and item.get("match_basis") not in {"PRIVATE_KEY_PUBLIC_KEY", "CUSTOMER_VERIFIED_PRIVATE_KEY"}
                  and item.get("current_evidence") and item.get("complete_evidence")
                  and item.get("state") in {"REVOKED", "DELETED"}
                  and (at := timestamp(item.get("provider_time"))) is not None and at > checked]
    return max(candidates, key=lambda item: item[0])[1] if candidates else None


def apply_later_issuer_evidence(governance, evidence):
    """
    검증 뒤에 발급처가 끝났다고 알렸으면 그 진술을 먼저 보인다 (검증 시점의 사실은 previous_verification으로 남긴다)

    Args:
        governance: credential_governance의 투영 (metadata를 제자리에서 바꾼다)
        evidence: 발급 목록 근거 행
    """
    for index, fact in enumerate(governance.get("metadata", [])):
        if fact["key"] != "verification" or fact["value"] != "VERIFIED_ACTIVE":
            continue
        ended = later_issuer_end(fact.get("observed_at"), evidence)
        if ended:
            governance["metadata"][index] = {
                **_fact("verification", "ISSUER_REPORTED_" + ended["state"], source="ISSUER_REPORTED",
                        observed_at=_iso(timestamp(ended["provider_time"])),
                        reason="ISSUER_REPORTED_ENDED_AFTER_VERIFICATION"),
                "previous_verification": fact, "issuer_state": ended["state"],
                "issuer_source": ended.get("source"), "match_basis": ended.get("match_basis")}
        break


def _linked_pair_verification(component) -> dict | None:
    """
    바로 이 조각을 담은 완전한 쌍이 검증 시점에 인증됐으면 그 결과, 아니면 None

    ``component_evidence``는 키를 건 조각 일치로 부분 관측을 완전한 쌍에 잇는다. 그래서 이어진 쌍은 바로 이 바이트를
    담고 있다. 성공만 이어받는다: 인증은 짝맞춤과 키를 함께 증명한다. 거절은 죽은 조각과 실제 키였던 적이 없는 인접
    기반 짝을 구별하지 못하므로, 거절된 연결은 여기서 NOT_VERIFIABLE로 남는다.
    """
    positives = [link for link in (component or {}).get("links") or []
                 if link.get("verification_state") in ("verified", "restricted")]
    if not positives:
        return None
    dated = [(at, link) for link in positives if (at := timestamp(link.get("verification_checked_at")))]
    at, link = max(dated, key=lambda row: row[0]) if dated else (None, positives[0])
    return _fact("verification", "VERIFIED_ACTIVE", source=_LINKED_PAIR, observed_at=_iso(at),
                 reason=_AT_CHECK_TIME if at else "ACTIVE_VERIFICATION_CHECK_TIME_NOT_RECORDED",
                 detail="RESTRICTED" if link.get("verification_state") == "restricted" else "")


def _verification_fact(exposures, credential=None, *, observation=None, component=None) -> dict:
    """
    이 자격증명의 위치들에서 기록된 가장 최근 검증 결과를 사실 하나로

    Args:
        exposures: 노출 목록
        credential: 자격증명 (조각뿐인 AWS 값인지 본다)
        observation: 이미 구한 latest_verification 결과 (없으면 여기서 구한다)
        component: component_evidence 결과 (이 조각을 담은 완전한 쌍)

    Returns:
        dict: verification 사실 (VERIFIED_ACTIVE·VERIFIED_INACTIVE·VERIFIED_EXPIRED·NOT_SUPPORTED·NOT_REQUESTED·
            INCONCLUSIVE). 처음 본 시각 + 최대 수명으로 본 만료는 근거 MAX_LIFETIME과 lifetime(근거 시각·수명)
    """
    observation = observation or latest_verification(exposures, credential)
    if observation.basis == "ISSUER_LIST":
        # 연동 목록 대조가 검사 때 확인보다 늦어 이긴 판정(credential_record_service.listed_observations) — 목록·상세·저장 심각도가 같다
        value = {"verified": "VERIFIED_ACTIVE", "expired": "VERIFIED_EXPIRED"}.get(observation.state, "VERIFIED_INACTIVE")
        return _fact("verification", value, source="ISSUER_LIST", observed_at=_iso(observation.checked_at),
                     reason=observation.reason) | observation.listed
    lifetime = (_fact("verification", "VERIFIED_EXPIRED", source="MAX_LIFETIME",
                      observed_at=observation.lifetime["expired_at"], reason=observation.reason)
                | {"lifetime": observation.lifetime}) if observation.basis == "MAX_LIFETIME" else None
    if reason := _PARTIAL_AWS.get(getattr(credential, "credential_type", "")):
        # ID나 비밀 하나만으로는 검증할 수 없지만, 바로 이 조각으로 만든 완전한 쌍에 이미 SaaS·클라우드 답이 있을 수 있다.
        # 최대 수명이 끝난 뒤의 쌍 확인이 아니면 수명 판정이 이긴다(확인 시각이 늦은 쪽)
        linked = _linked_pair_verification(component)
        if lifetime and not (linked and (at := timestamp(linked["observed_at"])) is not None
                             and at >= timestamp(lifetime["observed_at"])):
            return lifetime
        return linked or _fact(
            "verification", "NOT_SUPPORTED", source="DISCOVERY_SOURCE", availability="NOT_VERIFIABLE",
            reason=reason)
    if lifetime:
        return lifetime
    state = observation.state
    if state in ("not_attempted", "disabled"):
        return _fact("verification", "NOT_REQUESTED", availability="UNKNOWN", reason="NOT_REQUESTED")
    if state == "excluded":
        return _fact("verification", "NOT_REQUESTED", source="ADMIN_POLICY", availability="UNKNOWN",
                     reason="VERIFICATION_EXCLUDED")
    observed = _iso(observation.checked_at)
    detail = _safe(observation.metadata.get("verification_error"))
    if state in ("verified", "restricted"):
        return _fact("verification", "VERIFIED_ACTIVE", source="ACTIVE_VERIFICATION", observed_at=observed,
                     reason=observation.reason or _AT_CHECK_TIME, detail="RESTRICTED" if state == "restricted" else "")
    if state == "rejected":
        return _fact("verification", "VERIFIED_INACTIVE", source="ACTIVE_VERIFICATION", observed_at=observed,
                     reason=observation.reason or _AT_CHECK_TIME, detail=detail)
    if state == "expired":
        return _fact("verification", "VERIFIED_EXPIRED", source="ACTIVE_VERIFICATION", observed_at=observed,
                     reason=observation.reason, detail=detail)
    if state == "unsupported":
        return _fact("verification", "NOT_SUPPORTED", source="ACTIVE_VERIFICATION", availability="NOT_SUPPORTED",
                     observed_at=observed, reason=detail or "NOT_SUPPORTED")
    return _fact("verification", "INCONCLUSIVE", source="ACTIVE_VERIFICATION", availability="UNKNOWN",
                 observed_at=observed, reason=observation.reason or "ACTIVE_VERIFICATION_INCONCLUSIVE", detail=detail)


def _owner_facts(cred, verification: dict, observation) -> list[dict]:
    """SaaS·클라우드 소유자 사실 (주체 ARN, 알 수 있으면 종류와 계정)"""
    arn = cred.principal_arn
    if not arn:
        ran_here = verification.get("source") == "ACTIVE_VERIFICATION"
        reason = "NOT_RETURNED" if ran_here and verification["value"].startswith("VERIFIED_") else "NOT_COLLECTED"
        return [_fact("provider_owner", None, availability="UNKNOWN", reason=reason)]
    # 소유 계정의 IAM에서 읽은 소유자는 이 자격증명의 SaaS·클라우드 검증이 아니다. 검증이라고 하면 증명한 것보다 부풀리게 된다
    if getattr(cred, "principal_arn_source", "") in {_IAM_OWNER_LOOKUP, "IAM_INVENTORY"}:
        source, reason = cred.principal_arn_source, "OWNER_ACCOUNT_IAM_RECORD_NOT_CREDENTIAL_VERIFICATION"
        snapshot = cred.usage_snapshot or {}
        observed = ((snapshot.get("owner_lookup") or {}).get("observed_at") if source == "IAM_INVENTORY"
                    else snapshot.get("collected_at"))
    else:
        source, reason = "ACTIVE_VERIFICATION", _AT_CHECK_TIME
        owner_evidence = next((meta for meta in (observation.metadata, observation.last_confirmed)
                               if meta.get("verification_arn") == arn), {})
        observed = _iso(timestamp(owner_evidence.get("verification_checked_at")))
    kind = "IAM_USER" if ":user/" in arn else "IAM_ROLE_SESSION" if ":assumed-role/" in arn else "ROOT" if arn.endswith(":root") else ""
    facts = [_fact("provider_owner", arn, source=source, observed_at=observed, reason=reason)]
    if kind:
        facts.append(_fact("provider_owner_kind", kind, source=source, observed_at=observed))
    if account := account_of_arn(arn):
        facts.append(_fact("provider_account_id", account, source=source, observed_at=observed))
    return facts


def _usage_facts(cred) -> list[dict]:
    """마지막 사용 사실 (IAM GetAccessKeyLastUsed, 알 수 있으면 서비스·리전)"""
    snapshot = owner_usage_snapshot(cred)
    if snapshot is None:
        # 소유 계정에서 돌았다고 증명되지 않은 조회는 사용 근거가 아니다
        return [_fact("last_used_at", None, availability="NOT_COLLECTED", reason="NOT_COLLECTED")]
    last = snapshot.get("last_used") or {}
    observed = last.get("observed_at")
    available = last.get("status") == "AVAILABLE" and last.get("at") and observed
    no_information = last.get("status") == "NO_INFORMATION" and observed
    reason = last.get("status") if last.get("status") in {
        "NO_INFORMATION", "DENIED", "FAILED", "NOT_REQUESTED",
    } else "NOT_COLLECTED"
    facts = [_fact("last_used_at", last["at"] if available else None, source="PROVIDER_NATIVE", observed_at=observed,
                   availability="AVAILABLE" if available else "NOT_OBSERVED" if no_information else "NOT_COLLECTED",
                   reason="" if available else reason, detail="IAM_GET_ACCESS_KEY_LAST_USED")]
    if available:
        for key in ("service", "region"):
            if last.get(key):
                facts.append(_fact("last_used_" + key, last[key], source="PROVIDER_NATIVE", observed_at=observed))
    return facts


def _capability(support: str, reason: str) -> dict:
    return {"documented_support": support, "reason": reason}


def _type_capability(cred) -> dict:
    """자격증명 유형이 문서상 무엇을 지원하는지 (검증·만료·마지막 사용·소유자·마지막 행위자·갱신)"""
    aws_key = (cred.provider or "") == "aws" and cred.credential_type == "AWS_ACCESS_KEY"
    if aws_key:
        caps = {
            "verification": _capability("SUPPORTED", "STS_GET_CALLER_IDENTITY"),
            "expiration": _capability("NOT_SUPPORTED", "NO_PROVIDER_MANAGED_EXPIRATION"),
            "last_used": _capability("CONDITIONAL", "OWNER_ACCOUNT_CONNECTION_REQUIRED"),
            "provider_owner": _capability("SUPPORTED", "STS_GET_CALLER_IDENTITY"),
            "last_actor": _capability("CONDITIONAL", "OWNER_ACCOUNT_CONNECTION_REQUIRED"),
            "refresh": _capability("NOT_APPLICABLE", "LONG_LIVED_KEY"),
        }
        if (cred.identifier or cred.identifier_hint or "").startswith("ASIA"):
            caps.update(
                verification=_capability("CONDITIONAL", "AWS_STS_COMPLETE_SESSION_AND_VERIFICATION_ENABLED_REQUIRED"),
                expiration=_capability("CONDITIONAL", "PROVIDER_EXPIRATION_EVIDENCE_REQUIRED"),
                last_used=_capability("CONDITIONAL", "BOUNDED_CLOUDTRAIL_HISTORY"),
                provider_owner=_capability("CONDITIONAL", "SAVED_SESSION_EVIDENCE_REQUIRED"),
                refresh=_capability("NOT_SUPPORTED", "NEW_STS_SESSION_REQUIRED"),
            )
    else:
        caps = {name: _capability("UNKNOWN", "NOT_DOCUMENTED_HERE") for name in (
            "verification", "expiration", "last_used", "provider_owner", "last_actor", "refresh")}
        if reason := _PARTIAL_AWS.get(cred.credential_type):
            for name in ("verification", "refresh"):
                caps[name] = _capability("NOT_SUPPORTED", reason)
            # 식별자는 검증에 필요한 비밀 없이도 소유 계정 인벤토리와 이어질 수 있다
            if cred.credential_type == "AWS_ACCESS_KEY_ID" and not (
                    cred.identifier or cred.identifier_hint or "").startswith("ASIA"):
                caps.update(last_used=_capability("CONDITIONAL", "OWNER_ACCOUNT_CONNECTION_REQUIRED"),
                            provider_owner=_capability("CONDITIONAL", "OWNER_ACCOUNT_CONNECTION_REQUIRED"))
    return {"credential_type": cred.credential_type, "provider": cred.provider or "",
            "connection_required": aws_key, **{f"supports_{name}": value for name, value in caps.items()}}


def credential_governance(cred, exposures, *, observation=None, component=None) -> dict:
    """
    자격증명 하나의 거버넌스 투영 (모듈 설명의 1~4단계)

    Args:
        cred: 자격증명
        exposures: 그 자격증명의 노출 목록
        observation: 이미 구한 latest_verification 결과 (없으면 여기서 구한다)
        component: component_evidence 결과

    Returns:
        dict: 판(revision)·유형·SaaS·클라우드·metadata 사실 목록·유형 능력·화면 힌트·한계
    """
    # 1. 검증 사실
    observation = observation or latest_verification(exposures, cred)
    verification = _verification_fact(exposures, cred, observation=observation, component=component)
    # 2. 소유자·업무 담당자·사용 사실
    business = ([_fact("business_owner", cred.business_owner, source="ADMIN_CONFIGURED")] if cred.business_owner
                else [_fact("business_owner", None, availability="UNKNOWN", reason="BUSINESS_OWNER_NOT_ASSIGNED")])
    metadata = [verification, *_owner_facts(cred, verification, observation), *business, *_usage_facts(cred)]
    # 3. 자료 완전성, 마지막으로 확인된 검증, 만료
    if reason := _PARTIAL_AWS.get(cred.credential_type):
        metadata.insert(1, _fact("material_completeness", reason, source="DISCOVERY_SOURCE",
                                 observed_at=_iso(max((at for e in exposures if (at := timestamp(e.last_seen_at))), default=None)),
                                 reason=reason))
    elif cred.provider == "aws" and cred.credential_type == "AWS_ACCESS_KEY" and (cred.identifier or "").startswith("ASIA"):
        current = [e for e in exposures if e.status not in ("REMOVED", "FALSE_POSITIVE")]
        states = {value if (value := e.metadata.get("aws_session_material")) in ("COMPLETE", "UNBOUND", "AMBIGUOUS")
                  else "UNKNOWN" for e in current}
        material = ("AMBIGUOUS" if "AMBIGUOUS" in states else "COMPLETE" if states == {"COMPLETE"}
                    else "UNBOUND" if states == {"UNBOUND"} else "MIXED" if "COMPLETE" in states else "UNKNOWN")
        reason = "AWS_STS_MATERIAL_" + material
        metadata.insert(1, _fact("material_completeness", reason, source="DISCOVERY_SOURCE", reason=reason,
                                 availability="UNKNOWN" if material == "UNKNOWN" else "AVAILABLE",
                                 observed_at=_iso(max((at for e in current if (at := timestamp(e.last_seen_at))), default=None))))
    previous = observation.last_confirmed
    if previous:
        prior = previous.get("verification_state")
        if prior == "rejected" and previous.get("verification_error") in PROVIDER_EXPIRED_CODES:
            prior = "expired"  # 검증기가 만료를 기록하기 전에 저장된 값: latest_verification이 읽는 대로 읽는다
        metadata.append(_fact("last_confirmed_verification",
            {"rejected": "VERIFIED_INACTIVE", "expired": "VERIFIED_EXPIRED"}.get(prior, "VERIFIED_ACTIVE"),
            source="ACTIVE_VERIFICATION", observed_at=_iso(timestamp(previous.get("verification_checked_at"))),
            reason=_AT_CHECK_TIME))
    if expiry_at := timestamp(observation.metadata.get("verification_expires_at") or previous.get("verification_expires_at")):
        metadata.append(_fact("expires_at", expiry_at.isoformat(), source="ACTIVE_VERIFICATION",
                              observed_at=_iso(observation.checked_at)))
    # 4. 유형 능력과 함께 묶는다
    aws_key = (cred.provider or "") == "aws" and cred.credential_type == "AWS_ACCESS_KEY"
    revision = hashlib.sha256(repr((str(cred.id), str(cred.updated_at), verification["value"],
                                    verification["observed_at"])).encode()).hexdigest()[:16]
    return {
        "revision": revision,
        "credential_id": str(cred.id),
        "credential_type": cred.credential_type,
        "classification_status": "DETECTED",
        "classification_basis": "DETECTOR_RULE",
        "provider": cred.provider or "",
        "metadata": metadata,
        "type_capability": _type_capability(cred),
        "panel_hints": ["PROVIDER_IDENTITY", "USAGE", *(["AWS_ACTIVITY"] if aws_key else [])],
        "discovery_coverage": "SUPPLIED_EXPOSURES_ONLY",
        "limitations": [_AT_CHECK_TIME, "OBSERVATION_IS_NOT_COMPLETE_PROVIDER_COVERAGE"],
    }
