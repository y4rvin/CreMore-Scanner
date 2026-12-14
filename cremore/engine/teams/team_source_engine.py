"""
Microsoft Teams 콘텐츠 소스 모듈: 고른 팀의 채널 메시지·답글·카드 첨부를 앱 등록(인증서)으로 검사(범위 목록·수집기 조립·자격증명 확인)

리소스는 팀 하나(TEAMS_TEAM — ID는 팀의 그룹 ID), 위치는 테넌트로 나눈다. 1:1·그룹 채팅과 파일 첨부 내용은 읽지 않는다.
"""

from __future__ import annotations

import re

from cremore.engine.source.source_contract_model import SOURCE_CONTRACTS
from cremore.engine.source.source_option_engine import object_bytes, read_options
from cremore.engine.teams.graph_call_engine import GUID

_CONTRACT = SOURCE_CONTRACTS["teams"]

PROVIDER = _CONTRACT.provider
SOURCE_TYPE = _CONTRACT.source_type
JOB_KINDS = _CONTRACT.job_kinds
RESOURCE_TYPES = _CONTRACT.resource_types
SCOPE_KIND = _CONTRACT.scope_kind
FILTERS = ()
CAPABILITY_ORDER = 7
TOKEN_AUTH = _CONTRACT.token_auth
CAPABILITY = {"id": "teams", "name": "Microsoft Teams", "command": "teams", "kind": "BATCH",
    "description": "Channel messages, replies and card attachments of the Microsoft Teams teams you choose (app registration certificate).",
    "credential_env": [], "external_credential_env": [], "profile_runnable": False, "requires_compatibility": False}
REVOCATION_GUIDANCE = (
    ("Stopping use here does not remove the certificate from the app registration. Delete it under the app registration's "
     "Certificates & secrets in the Microsoft Entra admin center, and remove the CreMore app from the teams."),
    "https://learn.microsoft.com/en-us/entra/identity-platform/how-to-add-credentials")
_CONFIG_KEYS = {"tenant", "team_ids", "options"}
MAX_TEAM_IDS = 500
# 팀 링크(Teams › 팀 › ••• › 팀 링크 받기)의 groupId가 Graph의 팀 ID다
_GROUP_ID = re.compile(r"[?&]groupId=([0-9a-fA-F-]{36})(?:&|$)")


def team_ids(values) -> list[str]:
    """
    적은 팀 ID 목록을 소문자 GUID로(팀 링크를 붙여 넣으면 그 groupId)

    Raises:
        ValueError: TEAMS_TEAM_ID_INVALID

    Examples:
        ["https://teams.microsoft.com/l/team/19%3a…/conversations?groupId=AAAA…&tenantId=…"] -> ["aaaa…"]
    """
    out = []
    for value in values or []:
        text = str(value).strip()
        found = _GROUP_ID.search(text) if text.startswith("https://") else None
        team = (found.group(1) if found else text).lower()
        if not GUID.fullmatch(team):
            raise ValueError("TEAMS_TEAM_ID_INVALID")
        out.append(team)
    if len(out) > MAX_TEAM_IDS:
        raise ValueError("TEAMS_TEAM_ID_INVALID")
    return list(dict.fromkeys(out))


def validate_config(cfg):
    """
    소스 설정 확인(tenant — 소문자 GUID, team_ids — 팀 목록을 읽지 못할 때 적은 팀, options — 연결 고급 설정). 틀리면 ValueError

    Returns:
        dict: 그 설정
    """
    tenant = cfg.get("tenant")
    if (set(cfg) - _CONFIG_KEYS or not isinstance(tenant, str) or not GUID.fullmatch(tenant) or tenant != tenant.lower()
            or ("team_ids" in cfg and (not isinstance(cfg["team_ids"], list) or team_ids(cfg["team_ids"]) != cfg["team_ids"]))):
        raise ValueError("teams connection requires a normalized 'tenant'")
    read_options(cfg.get("options"))
    return cfg


def job_payload(cfg):
    """검사 작업 payload: 테넌트·적은 팀·연결 고급 설정"""
    return {"tenant": cfg["tenant"], **({"team_ids": cfg["team_ids"]} if cfg.get("team_ids") else {}),
            **({"options": cfg["options"]} if cfg.get("options") else {})}


def job_kind(cfg):
    """작업 종류(늘 'teams')"""
    return "teams"


def scope_ref(cfg):
    """설정의 범위 문자열(테넌트 ID)"""
    return str(cfg.get("tenant") or "")


def onboarding_coordinate(cfg):
    """연결 설정이 다시 만들 때 같은 소스로 보는 좌표: 테넌트만(적은 팀·고급 설정을 바꿔도 같은 소스)"""
    return {"tenant": cfg.get("tenant")}


def build_collector(job, payload, *, s3_client_factory=None, http_client_factory=None, max_object_bytes=None):
    """범위 없는 옛 작업은 받지 않는다(늘 CollectorError SCOPE_APPROVAL_REQUIRED) — 범위 승인 작업은 build_root가 만든다"""
    from cremore.engine.collector.collector_base_engine import CollectorError

    raise CollectorError("SCOPE_APPROVAL_REQUIRED")


def _token(client, payload, budget=None):
    from cremore.engine.teams.graph_call_engine import GraphToken

    return GraphToken(client, tenant=payload.get("tenant"), client_id=payload.get("client_id"),
                      private_key=payload.get("private_key"), budget=budget)


def build_root(job, payload, root, *, s3_client_factory=None, http_client_factory=None,
               max_object_bytes=None, request_budget=None):
    """
    승인한 팀 하나의 수집기(범위의 paths·excluded_paths — 채널 ID, 노출 하나 다시 검사의 위치, 루트 상태의 다 읽은 시각, 저장된 노출
    위치와 그것이 아직 있는지 돌아가며 물은 자리·앞 실행의 표준 채널)

    Args:
        job: 검사 작업
        payload: 자격증명이 풀린 작업 payload (tenant·client_id·private_key·options)
        root: 범위 루트 (provider_resource_id = 팀 ID)
        http_client_factory: HTTP 클라이언트를 만드는 함수 (필수)
        max_object_bytes: 객체 크기 상한
        request_budget: 함께 쓰는 요청 예산

    Returns:
        TeamsCollector: 수집기
    """
    from cremore.engine.source.collector_builder_engine import object_limit
    from cremore.engine.teams.channel_collector_sync import TeamsCollector

    if http_client_factory is None:
        raise ValueError("scope job with a Teams root requires an http client factory")
    exact = {"exact_paths": root["exact_paths"]} if root.get("exact_paths") is not None else {}
    return TeamsCollector(
        http_client_factory(), tenant=payload.get("tenant"), client_id=payload.get("client_id"),
        private_key=payload.get("private_key"),
        root={"team": root["provider_resource_id"], "paths": root.get("paths") or [],
              "excluded_paths": root.get("excluded_paths") or [], **exact},
        max_object_bytes=object_bytes(object_limit(max_object_bytes), payload.get("options")),
        request_budget=request_budget, provider_state=root.get("provider_state"), watched_keys=root.get("watched_keys"),
        durable_state=root.get("durable_state"))


def list_resources(payload, kind, cid, *, s3_client=None, http_client=None, now, request_budget):
    """
    범위 화면의 팀 목록: 팀 목록 권한(Team.ReadBasic.All)이 있으면 테넌트의 팀 전부, 그 밖은 적은 팀(team_ids)마다 그 팀.
    앱을 넣지 않아 이름을 읽지 못한 팀은 ID를 이름으로 둔다(검사가 '앱이 이 팀을 읽지 못함'으로 알린다). reference가 있으면
    그 하나만(이미 승인한 팀 확인)

    Returns:
        tuple: (항목 목록, 'COMPLETE' 또는 요청 예산에 걸렸거나 하나만 확인하면 'PARTIAL')
    """
    from cremore.engine.collector.collector_base_engine import CollectorError, RequestBudgetExceeded
    from cremore.engine.scanning.resource_model import resource
    from cremore.engine.teams import graph_call_engine as graph

    if http_client is None:
        raise CollectorError("NEEDS_CONFIGURATION", "no HTTP client")
    client, tenant = http_client(), str(payload.get("tenant") or "")
    token = _token(client, payload, request_budget)

    def item(team, name=None):
        return resource(kind, cid, "TEAMS_TEAM", team, name or team, f"{tenant}/{team}", tenant, now=now)

    def one(team):
        """팀 하나(404면 None — 앱이 없어 거절되면 ID만)"""
        response = graph.get(client, token, f"/v1.0/teams/{team}", params={"$select": "id,displayName"}, budget=request_budget)
        if response.status_code == 404:
            return None
        try:
            body = response.json() if response.status_code == 200 else {}
        except ValueError:
            body = {}
        name = body.get("displayName") if isinstance(body, dict) and isinstance(body.get("displayName"), str) else None
        return item(team, name)

    if payload.get("reference"):
        found = one(str(payload["reference"]).lower()) if GUID.fullmatch(str(payload["reference"])) else None
        return ([found] if found else []), "PARTIAL"
    out, complete = {}, "COMPLETE"
    try:
        try:
            for team in graph.pages(client, token, "/v1.0/teams", params={"$select": "id,displayName"}, budget=request_budget):
                if isinstance(team.get("id"), str) and GUID.fullmatch(team["id"]):
                    out[team["id"].lower()] = item(team["id"].lower(), team.get("displayName"))
        except CollectorError as exc:
            if exc.code != "TEAMS_ACCESS_DENIED":  # 팀 목록 권한이 없으면 적은 팀만
                raise
        for team in team_ids(payload.get("team_ids")):
            if team not in out:
                found = one(team)
                if found is None:
                    complete = "PARTIAL"
                else:
                    out[team] = found
    except RequestBudgetExceeded:
        return list(out.values()), "PARTIAL"
    return list(out.values()), complete


def check_credential(payload, *, http_client_factory=None, s3_client_factory=None, sts_client_factory=None):
    """
    연결 자격증명 확인: 앱 등록으로 Graph 토큰을 받아 본다

    Returns:
        CredentialCheck: ACTIVE(테넌트), REJECTED(로그인 거절·인증서를 쓸 수 없음) 또는 INDETERMINATE
    """
    from cremore.engine.collector.collector_base_engine import CollectorError
    from cremore.engine.collector.credential_result_model import (
        ACTIVE,
        INDETERMINATE,
        REJECTED,
        CredentialCheck,
    )

    client = http_client_factory()
    try:
        _token(client, payload).header()
    except CollectorError as exc:
        return CredentialCheck(REJECTED if exc.code in ("TEAMS_TOKEN_REFUSED", "TEAMS_CERTIFICATE_INVALID") else INDETERMINATE,
                               error=exc.code)
    finally:
        client.close()
    return CredentialCheck(ACTIVE, owner=str(payload.get("tenant") or ""))
