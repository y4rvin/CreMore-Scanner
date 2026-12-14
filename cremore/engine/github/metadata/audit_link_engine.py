"""
감사 이벤트를 그 이벤트가 가리키는 자격증명과 정확한 식별자로만 이음

fine-grained PAT ID, SSH·deploy key 지문, SSO 승인의 OAuth credential ID는 이벤트가 다루는 자격증명을 가리키고,
관리형 토큰의 설치 키 해시는 SSO 승인의 대상을 가리킨다. 이름·소유자·제목·시각·일반 token_id로는 잇지 않는다.
GitHub 자신의 항목만 잇는다. 설치 키로 만든 토큰 활동 요약은 native export에 넣지 않는다(어느 토큰이 쓰였는지는
finding 화면이 보여 준다).

여러 소스(Enterprise 발급 목록, 조직의 SSO·fine-grained PAT 목록)가 본 자격증명 하나는 후보 하나다. 종류와 GitHub ID,
또는 지문으로 묶는다. 둘 이상의 자격증명에 맞거나 이번 실행이 본 어느 자격증명에도 맞지 않는 참조는, 사유와 함께
이벤트를 잇지 않은 채 둔다. 연결이 없다고 이벤트가 없는 것이 아니고, 이벤트가 없다고 쓰지 않은 것도 아니다.
설치 키 해시는 여기서 비교만 하고 돌려주지 않는다.
"""

from __future__ import annotations

import json

from cremore.config import (
    GITHUB_AUDIT_LINK_LIMIT,
    GITHUB_AUDIT_LINK_MAX_BYTES,
)
from cremore.engine.coverage.coverage_error import CoverageError
from cremore.engine.github.metadata.normalization_engine import (
    INVENTORY_ID_TYPES,
    fingerprint_key,
    record_values,
)

FG_ACTIONS = frozenset({"personal_access_token.access_granted", "personal_access_token.access_revoked",
                        "personal_access_token.request_created"})
SSO_ACTIONS = frozenset({"org_credential_authorization.grant", "org_credential_authorization.deauthorize",
                         "org_credential_authorization.revoke"})
KEY_ACTIONS = frozenset({"public_key.create", "public_key.delete", "public_key.update", "public_key.verify",
                         "public_key.unverify", "public_key.verification_failure",
                         "public_key.unverification_failure"})
# SAML SSO 목록은 자격증명 종류를 낱말로 적는다
SSO_TYPES = {"personal access token": "classic_pat", "OAuth app token": "oauth_app_user_token",
             "GitHub app token": "github_app_user_token", "SSH key": "ssh_key"}
OAUTH_TYPES = frozenset({"oauth_app_user_token", "github_app_user_token"})


def _id(value):
    """공백 없는 출력 가능 ID 문자열 (256자 이하, 아니면 None)"""
    if isinstance(value, bool) or not isinstance(value, int | str):
        return None
    text = str(value)
    return text if 0 < len(text) <= 256 and text.isprintable() and not any(ch.isspace() for ch in text) else None


def _digest(record):
    """PROVIDER_DIGEST 근거의 지문 (없으면 None)"""
    match = record.get("value_match") or {}
    return match.get("fingerprint") if match.get("evidence") == "PROVIDER_DIGEST" else None


def _credential(record):
    """관측한 자격증명의 (키, 자격증명 종류, 별칭 목록), 자격증명이 아니면 None"""
    object_id = (record.get("identity") or {}).get("object_id") or ""
    values = record_values(record)
    prefix = object_id.split(":", 1)[0]
    if prefix == "deployKey":
        repository = values.get("repository")
        name = repository.get("full_name") if isinstance(repository, dict) else repository
        fingerprint = fingerprint_key(values.get("fingerprint"))
        if not (isinstance(name, str) and "/" in name and fingerprint):
            return None
        where = name.lower() + ":" + fingerprint
        return "deploy_key:" + where, "deploy_key", [("deploy_fingerprint", where)]
    if prefix == "inventory":
        kind, credential = values.get("credential_type"), _id(values.get("credential_id"))
    elif prefix == "sso":
        kind, credential = SSO_TYPES.get(values.get("credential_type")), _id(values.get("authorized_credential_id"))
    elif prefix == "fgpat":
        kind, credential = "fine_grained_pat", _id(values.get("token_id"))
    else:
        return None
    fingerprint = fingerprint_key(values.get("fingerprint"))
    aliases = []
    if kind == "ssh_key" and fingerprint:
        key = "ssh_key:fingerprint:" + fingerprint
        aliases.append(("ssh_fingerprint", fingerprint))
    elif kind in INVENTORY_ID_TYPES and credential:
        key = f"{kind}:id:{credential}"
        if kind == "fine_grained_pat":
            aliases.append(("fine_grained_pat_id", credential))
        if kind in OAUTH_TYPES:
            aliases.append(("oauth_credential_token_id", credential))
    else:
        return None
    digest = _digest(record) if prefix == "inventory" else None
    if digest:
        aliases.append(("token_hash", digest))
    return key, kind, aliases


def _references(record):
    """이벤트가 가리키는 (관계, 별칭, 값, 근거) 목록, 정확히 가리키는 것이 없으면 빈 목록"""
    action = record.get("event_type") or ""
    values = record_values(record)
    refs = []
    if action in FG_ACTIONS and _id(values.get("user_programmatic_access_id")):
        refs.append(("target", "fine_grained_pat_id", _id(values["user_programmatic_access_id"]),
                     "documented_fine_grained_pat_target_id"))
    elif action in SSO_ACTIONS:
        token = _id(values.get("token_id"))
        if values.get("oauth_credential_type") == "OauthAccess" and token:
            # GitHub는 OAuth·App 사용자 토큰의 credential_id가 감사 로그 token_id와 같다고 문서화한다.
            # 둘은 한 이름공간을 쓰므로 겹치면 모호한 채로 둔다.
            refs.append(("associated", "oauth_credential_token_id", token, "documented_credential_id_token_id"))
        digest, fingerprint = _digest(record), fingerprint_key(values.get("fingerprint"))
        if digest:
            refs.append(("target", "token_hash", digest, "exact_managed_credential_hash"))
        elif fingerprint:
            refs.append(("target", "ssh_fingerprint", fingerprint, "exact_sso_target_fingerprint"))
    elif action in KEY_ACTIONS:
        fingerprint = fingerprint_key(values.get("fingerprint"))
        repository = values.get("repo") or values.get("repository")
        if fingerprint and isinstance(repository, str) and "/" in repository:
            # deploy key와 사용자 SSH 키를 섞지 않는다
            refs.append(("target", "deploy_fingerprint", repository.lower() + ":" + fingerprint,
                         "exact_repository_and_target_fingerprint"))
        elif fingerprint and not values.get("repo_id") and not values.get("repository_id"):
            refs.append(("target", "ssh_fingerprint", fingerprint, "exact_user_key_target_fingerprint"))
    return refs


RELATIONS = ("target", "associated", "unmatched")
# 자격증명 키를 만들 수 있는 관측. 나머지는 잇기 전에 건너뛴다
CREDENTIAL_PREFIXES = ("inventory:", "sso:", "fgpat:", "deployKey:")
# _credential과 _references가 읽는 fact. 들어오는 기록은 이것만 남긴다
JOIN_FACTS = frozenset({"credential_type", "credential_id", "authorized_credential_id", "token_id", "fingerprint",
                        "repository", "repo", "repo_id", "repository_id", "user_programmatic_access_id",
                        "oauth_credential_type"})
# 화면은 실행 전체를 다시 계산한다. 이보다 많으면 기록 페이지로 읽는다
AUDIT_LINK_LIMIT = GITHUB_AUDIT_LINK_LIMIT
# 이벤트 수만이 아니라 펼친 행에 되풀이되는 엔티티 참조까지 센다.
# 너무 큰 화면은 바뀌지 않는 실행·기록 페이지로 볼 수 있다.
AUDIT_LINK_BYTES = GITHUB_AUDIT_LINK_MAX_BYTES


def link_inputs(records):
    """
    SaaS·클라우드 이벤트와 자격증명 관측을, 잇기에 필요한 부분만 남겨 모음

    기록을 한 번만 훑는다. 화면이 다룰 수 있는 것보다 항목이 많은 실행은 거절한다
    (CoverageError GITHUB_AUDIT_LINKS_LIMIT_USE_RECORD_PAGES).

    Args:
        records: 실행의 정규화 기록

    Returns:
        list[dict]: 줄인 기록
    """
    kept, events, size = [], 0, 0
    for record in records:
        kind = record.get("record_type")
        object_id = (record.get("identity") or {}).get("object_id") or ""
        if kind == "provider_event":
            events += 1
            if events > AUDIT_LINK_LIMIT:
                raise CoverageError("GITHUB_AUDIT_LINKS_LIMIT_USE_RECORD_PAGES")
        elif not (kind == "entity_observation" and object_id.startswith(CREDENTIAL_PREFIXES)):
            continue
        match = record.get("value_match") or {}
        item = {"record_type": kind, "event_type": record.get("event_type"), "event_id": record.get("event_id"),
                "occurred_at": record.get("occurred_at"), "identity": {"object_id": object_id},
                "value_match": {key: match.get(key) for key in ("evidence", "fingerprint")} if match else None,
                "facts": [fact for fact in record.get("facts") or [] if fact.get("name") in JOIN_FACTS]}
        size += len(json.dumps(item, ensure_ascii=True))
        if size > AUDIT_LINK_BYTES:
            raise CoverageError("GITHUB_AUDIT_LINKS_LIMIT_USE_RECORD_PAGES")
        kept.append(item)
    return kept


def audit_link_rows(result):
    """
    이벤트와 그 자격증명마다 한 행, 이어서 잇지 못한 이벤트마다 한 행 (오래된 것부터)

    Args:
        result: audit_links 결과

    Returns:
        list[dict]: 화면 행
    """
    rows, size = [], 2

    def charge(value):
        nonlocal size
        size += value
        if size > AUDIT_LINK_BYTES:
            raise CoverageError("GITHUB_AUDIT_LINKS_LIMIT_USE_RECORD_PAGES")

    for link in result["links"]:
        # 문자열을 따로 재서, 예산을 계산하느라 이미 너무 큰 직렬화 목록이나 되풀이된 이벤트 응답을 만들지 않게 한다
        entities_size = 2 + sum(len(json.dumps(value, ensure_ascii=True)) + 2 for value in link["entities"])
        for event in link["events"]:
            row = {**event, "credential": link["credential"], "credential_type": link["credential_type"]}
            charge(len(json.dumps(row, ensure_ascii=True)) + entities_size + 16)
            rows.append({**row, "entities": link["entities"]})
    for event in result["unmatched"]:
        row = {**event, "relation": "unmatched"}
        charge(len(json.dumps(row, ensure_ascii=True)) + 2)
        rows.append(row)
    return sorted(rows, key=lambda row: (row.get("occurred_at") or "", row.get("event_id") or "",
                                         row.get("credential") or ""))


def select_rows(rows, *, relation=None, credential_type=None):
    """
    관계·자격증명 종류로 행을 거름

    자격증명 종류로 거르면 이은 행만 남는다. 잇지 못한 이벤트에는 맞춰 볼 자격증명이 없다.

    Args:
        rows: audit_link_rows 결과
        relation: target·associated·unmatched 중 하나 (없으면 전부)
        credential_type: 자격증명 종류 (없으면 전부)

    Returns:
        list[dict]: 거른 행
    """
    return [row for row in rows if (not relation or row["relation"] == relation)
            and (not credential_type or row.get("credential_type") == credential_type)]


def audit_links(records):
    """
    자격증명마다의 연결과, 정확한 식별자로 자리를 찾지 못한 모든 이벤트

    Args:
        records: link_inputs가 줄인 기록

    Returns:
        dict: links·unmatched·counts(events·linked·unmatched)
    """
    credentials, aliases = {}, {}
    for record in records:
        if record.get("record_type") != "entity_observation":
            continue
        found = _credential(record)
        if found is None:
            continue
        key, kind, names = found
        entry = credentials.setdefault(key, {"credential": key, "credential_type": kind,
                                             "entities": set(), "events": []})
        entry["entities"].add(record["identity"]["object_id"])
        for alias in names:
            aliases.setdefault(alias, set()).add(key)
    events = {}
    for record in records:
        if (record.get("record_type") == "provider_event" and record.get("event_type") != "token_activity"
                and record.get("event_id") not in events):
            events[record.get("event_id")] = record
    unmatched, linked = [], 0
    for event_id, record in sorted(events.items(), key=lambda item: (item[1].get("occurred_at") or "", item[0] or "")):
        refs = _references(record)
        matches, ambiguous = [], False
        for relation, alias, value, basis in refs:
            candidates = aliases.get((alias, value), set())
            if len(candidates) == 1:
                link = (next(iter(candidates)), relation, basis)
                if link not in matches:
                    matches.append(link)
            elif candidates:
                ambiguous = True
        summary = {"event_id": event_id, "action": record.get("event_type"), "occurred_at": record.get("occurred_at")}
        if matches:
            linked += 1
            for key, relation, basis in matches:
                credentials[key]["events"].append({**summary, "relation": relation, "basis": basis})
        else:
            unmatched.append({**summary, "reason": ("no_exact_reference" if not refs else "ambiguous_reference"
                                                    if ambiguous else "no_observed_credential")})
    links = [{"credential": key, "credential_type": entry["credential_type"], "entities": sorted(entry["entities"]),
              "events": entry["events"]}
             for key, entry in sorted(credentials.items()) if entry["events"]]
    return {"links": links, "unmatched": unmatched,
            "counts": {"events": linked + len(unmatched), "linked": linked, "unmatched": len(unmatched)}}
