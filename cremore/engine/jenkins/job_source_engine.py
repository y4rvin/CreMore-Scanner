"""
Jenkins 콘텐츠 소스 모듈: 고른 작업·폴더의 빌드 로그·매개변수·산출물·작업 설정을 사용자 + API 토큰으로 검사(범위 목록·수집기 조립·자격증명 확인)

리소스는 작업·폴더 하나(JENKINS_JOB — ID는 Jenkins 전체 이름 "팀/배포", 폴더는 folder=True), 위치는 서버 주소로 나눈다.
"""

from __future__ import annotations

from cremore.engine.jenkins import call_engine
from cremore.engine.jenkins.build_collector_sync import instance
from cremore.engine.source.source_contract_model import SOURCE_CONTRACTS
from cremore.engine.source.source_option_engine import object_bytes, read_options

_CONTRACT = SOURCE_CONTRACTS["jenkins"]

PROVIDER = _CONTRACT.provider
SOURCE_TYPE = _CONTRACT.source_type
JOB_KINDS = _CONTRACT.job_kinds
RESOURCE_TYPES = _CONTRACT.resource_types
SCOPE_KIND = _CONTRACT.scope_kind
FILTERS = ("parent_id",)
CAPABILITY_ORDER = 6
TOKEN_AUTH = _CONTRACT.token_auth
CAPABILITY = {"id": "jenkins", "name": "Jenkins", "command": "jenkins", "kind": "BATCH",
    "description": ("Build logs, build parameters, build artifacts and job settings of the Jenkins jobs and folders you choose "
                    "(user API token)."),
    "credential_env": [], "external_credential_env": [], "profile_runnable": False, "requires_compatibility": False}
REVOCATION_GUIDANCE = (
    ("Stopping use here does not revoke the API token at Jenkins. Revoke it under that user's Security › API Token "
     "in Jenkins."),
    "https://www.jenkins.io/doc/book/system-administration/authenticating-scripted-clients/")
_CONFIG_KEYS = {"url", "insecure_http", "options", "artifact_hosts"}


def _base(cfg) -> str:
    """정규화한 서버 주소(평문 http는 확인한 연결만)"""
    return call_engine.server_url(cfg.get("url"), plain=cfg.get("insecure_http") is True)


def _origins(cfg) -> list[str]:
    """산출물 저장소 origin(정규화한 것 — 평문 http는 확인한 연결만)"""
    return call_engine.storage_origins(cfg.get("artifact_hosts"), plain=cfg.get("insecure_http") is True)


def validate_config(cfg):
    """
    소스 설정 확인(url — 정규화한 서버 주소, http 주소는 insecure_http(참만), options — 연결 고급 설정, artifact_hosts — 정규화한
    산출물 저장소 origin 목록). 틀리면 ValueError

    Returns:
        dict: 그 설정
    """
    if set(cfg) - _CONFIG_KEYS or cfg.get("insecure_http", True) is not True or _base(cfg) != cfg.get("url"):
        raise ValueError("jenkins connection requires a normalized 'url'")
    if "artifact_hosts" in cfg and (not cfg["artifact_hosts"] or _origins(cfg) != cfg["artifact_hosts"]):
        raise ValueError("jenkins artifact_hosts must be normalized origins")
    read_options(cfg.get("options"))
    return cfg


def job_payload(cfg):
    """검사 작업 payload: 서버 주소·평문 확인·연결 고급 설정·산출물 저장소 origin"""
    return {"url": cfg["url"], **({"insecure_http": True} if cfg.get("insecure_http") is True else {}),
            **({"options": cfg["options"]} if cfg.get("options") else {}),
            **({"artifact_hosts": cfg["artifact_hosts"]} if cfg.get("artifact_hosts") else {})}


def job_kind(cfg):
    """작업 종류(늘 'jenkins')"""
    return "jenkins"


def scope_ref(cfg):
    """설정의 범위 문자열(서버 주소 — scheme 없이)"""
    return instance(str(cfg.get("url") or ""))


def onboarding_coordinate(cfg):
    """연결 설정이 다시 만들 때 같은 소스로 보는 좌표: 서버 주소만(고급 설정을 바꿔도 같은 소스)"""
    return {"url": cfg.get("url")}


def build_collector(job, payload, *, s3_client_factory=None, http_client_factory=None, max_object_bytes=None):
    """범위 없는 옛 작업은 받지 않는다(늘 CollectorError SCOPE_APPROVAL_REQUIRED) — 범위 승인 작업은 build_root가 만든다"""
    from cremore.engine.collector.collector_base_engine import CollectorError

    raise CollectorError("SCOPE_APPROVAL_REQUIRED")


def _path(name) -> list[str]:
    """Jenkins 전체 이름("팀/배포")을 이름 목록으로(빈 이름 칸이 있으면 범위 밖)"""
    from cremore.engine.collector.collector_base_engine import CollectorError

    parts = str(name or "").split("/")
    if not all(parts):
        raise CollectorError("OUT_OF_CONNECTION_SCOPE", "job")
    return parts


def build_root(job, payload, root, *, s3_client_factory=None, http_client_factory=None,
               max_object_bytes=None, request_budget=None):
    """
    승인한 작업·폴더 하나의 수집기(범위의 paths·excluded_paths — 폴더 안 작업 경로, 정확한 위치, 루트 상태의 다 읽은 빌드 번호,
    저장된 노출 위치와 그것이 아직 있는지 돌아가며 물은 자리)

    Args:
        job: 검사 작업
        payload: 자격증명이 풀린 작업 payload (url·insecure_http·user·token·options·artifact_hosts)
        root: 범위 루트 (provider_resource_id = Jenkins 전체 이름)
        http_client_factory: HTTP 클라이언트를 만드는 함수 (필수)
        max_object_bytes: 객체 크기 상한
        request_budget: 함께 쓰는 요청 예산

    Returns:
        JenkinsCollector: 수집기
    """
    from cremore.engine.jenkins.build_collector_sync import JenkinsCollector
    from cremore.engine.source.collector_builder_engine import object_limit

    if http_client_factory is None:
        raise ValueError("scope job with a Jenkins root requires an http client factory")
    exact = {"exact_paths": root["exact_paths"]} if root.get("exact_paths") is not None else {}
    return JenkinsCollector(
        http_client_factory(), base=_base(payload), user=payload.get("user", ""), token=payload.get("token", ""),
        root={"path": _path(root["provider_resource_id"]), "paths": root.get("paths") or [],
              "excluded_paths": root.get("excluded_paths") or [], **exact},
        max_object_bytes=object_bytes(object_limit(max_object_bytes), payload.get("options")),
        request_budget=request_budget, provider_state=root.get("provider_state"), artifact_origins=_origins(payload),
        watched_keys=root.get("watched_keys"), durable_state=root.get("durable_state"))


def list_resources(payload, kind, cid, *, s3_client=None, http_client=None, now, request_budget):
    """
    범위 화면의 작업·폴더 나무(서버 맨 위부터 폴더마다 걸어 — 항목의 parent_id는 위 폴더의 전체 이름). reference가 있으면
    그 하나만(이미 승인한 작업·폴더 확인)

    Returns:
        tuple: (항목 목록, 'COMPLETE' 또는 요청 예산에 걸렸거나 하나만 확인하면 'PARTIAL')
    """
    from cremore.engine.collector.collector_base_engine import CollectorError, RequestBudgetExceeded
    from cremore.engine.scanning.resource_model import resource

    if http_client is None:
        raise CollectorError("NEEDS_CONFIGURATION", "no HTTP client")
    client, base = http_client(), _base(payload)
    auth, where = call_engine.authorization(payload.get("user", ""), payload.get("token", "")), instance(base)

    def item(rel, folder):
        # 작업을 담는 것(폴더·다중 브랜치·조직 폴더 — 답에 jobs가 있다)은 folder로 적는다: 고르는 것은 그대로, 화면의 수는 작업만 센다
        name = "/".join(rel)
        return resource(kind, cid, "JENKINS_JOB", name, rel[-1], f"{where}/{name}", where, now=now,
                        parent_id="/".join(rel[:-1]) or None, folder=True if folder else None)

    def children(rel, start):
        return call_engine.page(client, base, call_engine.job_url(rel) + "api/json", auth, "jobs", "name,jobs[name]{0,1}",
                                start=start, budget=request_budget)

    if payload.get("reference"):
        rel = _path(payload["reference"])
        try:
            jobs = children(rel, 0)
        except CollectorError as exc:
            if exc.code != "JENKINS_NOT_FOUND":
                raise
            return [], "PARTIAL"
        return [item(rel, jobs is not None)], "PARTIAL"
    out, folders = [], [[]]
    try:
        while folders:
            rel, start = folders.pop(), 0
            while True:
                items = children(rel, start) or []
                for entry in items:
                    if isinstance(entry.get("name"), str) and entry["name"]:
                        out.append(item(rel + [entry["name"]], "jobs" in entry))
                        if "jobs" in entry:
                            folders.append(rel + [entry["name"]])
                if len(items) < call_engine.PAGE:
                    break
                start += call_engine.PAGE
    except RequestBudgetExceeded:
        return out, "PARTIAL"
    return out, "COMPLETE"


def check_credential(payload, *, http_client_factory=None, s3_client_factory=None, sts_client_factory=None):
    """
    연결 자격증명 확인: 토큰 주인(me/api/json)

    Returns:
        CredentialCheck: ACTIVE(서버 주소), REJECTED(401·403) 또는 INDETERMINATE
    """
    from cremore.engine.collector.collector_base_engine import CollectorError
    from cremore.engine.collector.credential_result_model import (
        ACTIVE,
        INDETERMINATE,
        REJECTED,
        CredentialCheck,
    )

    client, base = http_client_factory(), _base(payload)
    try:
        response = call_engine.get(client, base, "me/api/json",
                                   call_engine.authorization(payload.get("user", ""), payload.get("token", "")))
    except CollectorError as exc:
        return CredentialCheck(INDETERMINATE, error=exc.code)
    finally:
        client.close()
    if response.status_code == 200:
        return CredentialCheck(ACTIVE, owner=instance(base))
    if response.status_code in (401, 403):
        return CredentialCheck(REJECTED, error=f"HTTP {response.status_code}")
    return CredentialCheck(INDETERMINATE, error=f"HTTP {response.status_code}")
