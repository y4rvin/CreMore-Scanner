"""
GitHub secret scanning 알림 값과 노출 자격증명의 비공개 값 지문 대조

값 지문이 같다는 것은 알림과의 관계만 입증하며, 자격증명 발급의 근거가 아니다.
"""

import logging
import re

from cremore.engine.coverage.coverage_model import SCHEME
from cremore.engine.coverage.vault_hasher_engine import hash_value
from cremore.engine.github.host_engine import web_base
from cremore.engine.github.metadata.digest_evidence_engine import context_key
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

PRIVATE_FIELD = "_value_fingerprints"
_CONTRACT = ("key_id", "engine_digest", "policy_digest")
_REPOSITORY = re.compile(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}")
_NUMBER = re.compile(r"[1-9][0-9]{0,19}")


def value_evidence(context):
    """
    알림 값 대조 결과를 담을 비공개 근거의 빈 틀

    대조 맥락의 지문 키·digest를 확인하고, engine_digest가 지금 탐지 엔진의 detection_digest와 다르면
    ValueError(GITHUB_COMPARISON_CONTEXT_REQUIRED)를 올린다.

    Args:
        context: 값 대조 맥락 (engine·key_id·engine_digest·policy_digest)

    Returns:
        dict: scheme·material_kind·key_id·engine_digest·policy_digest와 빈 rows
    """
    context_key(context)
    if context["engine_digest"] != context["engine"].detection_digest:
        raise ValueError("GITHUB_COMPARISON_CONTEXT_REQUIRED")
    return {"scheme": SCHEME, "material_kind": "credential",
            **{name: context[name] for name in _CONTRACT}, "rows": []}


def value_rows(raw, alert, context):
    """
    알림 하나의 secret 값을 설치 키로 지문화한 행

    길이 제한 안의 문자열 값만 해시하며, 반환값에는 SaaS·클라우드 해시가 들어가지 않는다.

    Args:
        raw: GitHub 알림 원본 (secret 값은 메모리에서만 다룬다)
        alert: 메타데이터로 줄인 알림 (repository·number)
        context: value_evidence로 확인한 값 대조 맥락

    Returns:
        list[dict]: repository·number·credential_type·fingerprint 행, 값이 없거나 형식이 맞지 않으면 빈 목록
    """
    value = raw.get("secret")
    repository, number = alert["repository"], alert["number"]
    if (not isinstance(value, str) or not 1 <= len(value) <= 16384
            or not _REPOSITORY.fullmatch(repository) or not _NUMBER.fullmatch(str(number))):
        return []
    try:
        observations = hash_value(context["engine"], value.encode("utf-8"),
                                  {"reference": "github-secret-scanning-alert"}, max_bytes=16384)
    except UnicodeEncodeError:
        logger.debug("value_rows: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return []
    return [{"repository": repository, "number": number, "credential_type": item.credential_type,
             "fingerprint": item.fingerprint}
            for item in observations if item.evidence == "VALUE" and item.fingerprint]


def related_alerts(credential, exposure, connections, *, key_id, engine_digest, policy_digest):
    """
    노출 자격증명과 값 지문이 같은 GitHub secret scanning 알림을 related_sources 후보로 찾음

    노출의 대조 계약(key_id·engine_digest·policy_digest)과 연결에 저장된 비공개 근거의 계약이 모두 같을 때만 비교하며,
    결과는 후보(relation=candidate)일 뿐이다.

    Args:
        credential: 노출된 자격증명 (fingerprint·credential_type)
        exposure: 그 자격증명의 노출 (metadata의 issuer_comparison·coverage digest)
        connections: 설치의 연결 목록 (GitHub 연결만 본다)
        key_id: 설치 지문 키 ID
        engine_digest: 탐지 엔진 digest
        policy_digest: 대조 정책 digest

    Returns:
        list[dict]: 연결·저장소·알림 번호마다 하나인 후보(경보의 validity와 모은 시각 observed_at 포함), 계약이 맞지 않으면
            빈 목록
    """
    metadata = exposure.metadata or {}
    contract = {"key_id": key_id, "engine_digest": engine_digest, "policy_digest": policy_digest}
    if (not all(contract.values()) or (metadata.get("issuer_comparison") or {}).get("key_id") != key_id
            or metadata.get("coverage_engine_digest") != engine_digest
            or metadata.get("coverage_policy_digest") != policy_digest or not credential.fingerprint):
        return []
    output, seen = [], set()
    for connection in connections:
        if connection.provider != "github":
            continue
        report = connection.secret_scanning or {}
        private = report.get(PRIVATE_FIELD) or {}
        if (private.get("scheme") != SCHEME or private.get("material_kind") != "credential"
                or any(private.get(name) != value for name, value in contract.items())):
            continue
        # 경보마다 GitHub가 판정한 유효성(active·inactive·unknown — 기록 단계 판정이 쓴다)과 그것을 모은 시각
        validity = {(alert.get("repository"), str(alert.get("number"))): alert.get("validity")
                    for alert in report.get("alerts") or [] if isinstance(alert, dict)}
        for row in private.get("rows") or []:
            if (row.get("fingerprint") != credential.fingerprint
                    or row.get("credential_type") not in (credential.credential_type, "OPAQUE_VALUE")
                    or (row.get("credential_type") == "OPAQUE_VALUE" and credential.credential_type.startswith("AWS_"))):
                continue
            repository, number = row.get("repository"), str(row.get("number") or "")
            if (not isinstance(repository, str) or not _REPOSITORY.fullmatch(repository)
                    or not _NUMBER.fullmatch(number)):
                continue
            identity = str(connection.id), repository, number
            if identity in seen:
                continue
            seen.add(identity)
            origin = web_base(connection.config.get("github_host"))
            output.append({"provider": "github", "connection_id": str(connection.id),
                           "source": "secret_scanning_alert", "repository": repository, "alert_number": number,
                           "object_id": f"{repository}#{number}", "origin": origin,
                           "match_basis": "SECRET_SCANNING_VALUE", "relation": "candidate",
                           "url": f"{origin}/{repository}/security/secret-scanning/{number}",
                           "validity": validity.get((repository, number)) or "unknown",
                           "observed_at": report.get("collected_at")})
    return output
