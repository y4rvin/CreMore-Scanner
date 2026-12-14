"""schema 2 발급 목록과 노출 값·발급처 digest를 비교한다.

발급 행의 현재성·발급처 상태와 노출 여부를 반환하며 가짜 노출 finding은 만들지 않는다.
지문 키와 엔진·정책 계약이 같은 근거만 노출과 비교한다.
"""

from cremore.engine.coverage import provider_correlation_engine as provider_modules
from cremore.engine.coverage.coverage_model import SCHEME
from cremore.engine.coverage.metadata_correlation_engine import current_issuer_observation
from cremore.engine.coverage.metadata_store import MetadataStore

GITHUB_SCHEME = provider_modules.github_token_digest().SCHEME


def issuance_rows(repo, contract, *, key_id, now,
                  exposed_values, exposed_digests, limit, inventory=None):
    """schema 2 발급 자격증명마다 현재 수집 근거와 노출 여부를 반환한다.

    inventory가 있으면 같은 요청에서 읽은 전체 발급 목록과 연결 정보를 재사용한다.
    limit은 발급 목록 조회 상한이며 이를 넘으면 잘림을 알린다.
    """
    store = MetadataStore(repo)
    if inventory is None:
        entities, truncated = store.issuer_items(limit=max(0, limit), credentials_only=True)
        connections = {row["id"]: row for row in store.list_connections()}
    else:
        all_entities, connections = inventory
        entities, truncated = all_entities[:max(0, limit)], len(all_entities) > max(0, limit)
    rows = []
    for entity in entities:
        observation = entity["summary"]
        match = observation.get("value_match") or {}
        run = entity["observation_run"] or {}
        connection = connections.get(run.get("connection_id"))
        spec = connection["spec"] if connection else {}
        reasons = {reason for collection in entity["collections"] for reason in collection["reasons"]}
        fresh = current_issuer_observation(entity, connection, now=now)
        if not fresh:
            reasons.add("ISSUER_OBSERVATION_NOT_CURRENT")
        credential_type = match.get("credential_type") or "ISSUED_CREDENTIAL"
        identifier = entity["object_id"]
        exposed = False
        compatible = (bool(key_id) and match.get("key_id") == key_id
                      and match.get("material_kind") == "credential"
                      and all(match.get(name) == contract[name] for name in ("engine_digest", "policy_digest")))
        if match.get("evidence") == "PROVIDER_DIGEST" and entity["provider"] == "github" and match.get("scheme") == GITHUB_SCHEME and compatible:
            exposed = match["fingerprint"] in exposed_digests
        elif match.get("evidence") == "VALUE" and match.get("scheme") == SCHEME and compatible:
            value_key = (credential_type, match["fingerprint"])
            exposed = value_key in exposed_values
        else:
            reasons.add("ISSUER_COMPARISON_EVIDENCE_UNAVAILABLE")
            if match and not compatible:
                reasons.add("VALUE_FINGERPRINT_CONTRACT_MISMATCH")
        if not exposed:
            reasons.update({"NO_EXPOSURE_OBSERVED", "EXPOSURE_COLLECTION_NOT_PROVEN_COMPLETE"})
        issued = {"reference": identifier, "provider": entity["provider"], "origin": entity["origin"],
                  "tenant": entity["tenant"], "tenant_confirmed": entity["tenant_confirmed"],
                  "connection_id": str(run.get("connection_id", "")), "connection_name": spec.get("name", ""),
                  "run_id": str(run.get("id", "")), "observed_at": entity["observed_at"],
                  "state": observation.get("provider_state", "UNKNOWN"), "current_evidence": fresh}
        rows.append({"origin": "ISSUANCE", "entity_id": str(entity["id"]), "credential_type": credential_type,
                     "identifier": identifier, "issued": issued, "exposed": exposed, "reasons": sorted(reasons)})
    return rows, truncated
