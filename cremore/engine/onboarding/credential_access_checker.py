"""
worker의 비밀 읽기를 지금 SaaS·클라우드 연결이 소유한 하위 레코드에 묶음

envelope 헤더는 권한 근거로 절대 쓰지 않는다. 기존 자격증명이 어디로 갈 수 있는지는 SaaS·클라우드 소유 연결과 그 하위 레코드
선언이 정한다. 클라우드 IAM과 따로 마운트한 수신자 키가 바깥 경계로 남는다.
"""

from __future__ import annotations

import logging
import uuid

from cremore.engine.secretstore.secret_resolver_engine import SecretRefError
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)


def _refs(value):
    """요청·spec에서 비밀 참조를 꺼냄 (secret_refs, 없으면 secret_ref 하나)"""
    if value is None:
        return {}
    if hasattr(value, "model_dump"):
        value = value.model_dump()
    return value.get("secret_refs") or ({"secret_ref": value["secret_ref"]} if value.get("secret_ref") else {})


def lookup_approval(repo, row, kind):
    """
    ``row``를 소유한 SaaS·클라우드 연결의 현재 승인 (그 레코드가 맡는 용도의 활성 계획)

    소유 연결이 ACTIVE이고 SaaS·클라우드가 같으며, 용도의 계획이 켜져 있고, 연결 행이 하나뿐이고, 비밀 참조가 소유 연결의 것과
    같을 때만 승인으로 본다.

    Args:
        repo: 저장소
        row: metadata·coverage 연결 행 (id·spec)
        kind: "metadata" 또는 "coverage"

    Returns:
        tuple | None: (소유 연결 ID, revision, 용도, 비밀 칸 쌍), 승인이 없으면 None
    """
    from cremore.engine.onboarding.connection_store import ProviderConnectionStore, active_plans

    owners = ProviderConnectionStore(repo)
    parent = owners.parent_of(kind, row["id"])
    owner = owners.get(parent) if parent else None
    aws_inventory = kind == "coverage" and row["spec"].get("provider") == "aws_iam"
    if (not owner or owner["status"] != "ACTIVE"
            or owner["provider"] != ("aws" if aws_inventory else row["spec"].get("provider"))):
        return None
    plans = active_plans(owner)
    purpose = "inventory"
    if purpose not in owner.get("purposes", []) or purpose not in plans:
        return None
    links = [link for link in owners.children(parent)
             if link["kind"] == kind and str(link["child_id"]) == str(row["id"]) and link["purpose"] == purpose]
    if len(links) != 1:
        return None
    slots = links[0].get("secret_slots") or {}
    expected = {slot: owner["secret_refs"][role] for slot, role in slots.items() if role in owner.get("secret_refs", {})}
    if expected != row["spec"].get("secret_refs", {}):
        return None
    # 부모의 교체·재승인(revision)과 relink(소유 연결 ID)는 모두 진행 중인 조회를 무효로 만든다
    return str(owner["id"]), owner["revision"], purpose, tuple(sorted(slots.items()))


def resolver_for_child(repo, kind, child_id, resolver, *, payload=None, spec=None, settings=None, job_kind=None):
    """
    복호화하기 전에 자격증명 소유와 나가는 좌표를 확인하고, 소유 연결에 묶인 resolver를 돌려줌 (확인은 child_binding)

    Args:
        repo: 저장소
        kind: 하위 레코드 종류 (content·metadata·coverage)
        child_id: 하위 레코드 ID
        resolver: 비밀 resolver
        payload: 작업 payload (spec이 없을 때 참조를 읽는다)
        spec: 연결 spec
        settings: 설정 (isolated_deployment)
        job_kind: 작업 종류

    Returns:
        소유 연결에 묶인 resolver, 확인이 필요 없으면 받은 resolver 그대로
    """
    binding = child_binding(repo, kind, child_id, payload=payload, spec=spec, settings=settings, job_kind=job_kind)
    if binding is None:
        return resolver
    if resolver is None:
        raise SecretRefError("CREDENTIAL_OWNER_REQUIRED")
    return resolver.bound(binding)


def child_binding(repo, kind, child_id, *, payload=None, spec=None, settings=None, job_kind=None):
    """
    복호화하기 전에 자격증명 소유와 나가는 좌표를 확인하고, 봉투를 열 때 쓸 소유 연결의 binding을 돌려줌

    예전 호출자는 기존 resolver 계약을 그대로 쓴다. 격리 배포의 reader나 v3 envelope는 SaaS·클라우드 연결의 하위 레코드가 있고
    현재 참조가 같아야 한다. 이 확인은 SaaS·클라우드에 요청하지 않는다.

    1. 비밀 참조가 없거나, 격리 배포가 아니고 v3 참조도 없으면 None(묶지 않는다)
    2. 소유 연결이 ACTIVE이고, 연결 행이 하나이고, 용도가 켜져 있고, 참조가 소유 연결의 현재 참조와 같은지 확인
    3. 나가는 좌표가 선언한 대상과 같은지 확인
        3-1. 콘텐츠: 저장한 source의 설정·작업 종류·엔드포인트가 선언·요청과 모두 맞아야 한다
        3-2. metadata·coverage: SaaS·클라우드·엔드포인트·인증 등 좌표가 선언한 spec 중 하나와 같아야 한다

    Args:
        repo: 저장소
        kind: 하위 레코드 종류 (content·metadata·coverage)
        child_id: 하위 레코드 ID
        payload: 작업 payload (spec이 없을 때 참조를 읽는다)
        spec: 연결 spec
        settings: 설정 (isolated_deployment)
        job_kind: 작업 종류

    Returns:
        dict | None: 소유 연결의 binding, 확인이 필요 없으면 None

    Raises:
        SecretRefError: CREDENTIAL_OWNER_REQUIRED·CREDENTIAL_OWNER_UNAVAILABLE·CREDENTIAL_PURPOSE_DISABLED·
            CREDENTIAL_REFERENCE_CHANGED·CREDENTIAL_SOURCE_DISABLED·CREDENTIAL_SOURCE_TYPE_CHANGED·
            CREDENTIAL_AUTHORITY_CHANGED·CREDENTIAL_OWNER_INVALID
    """
    supplied = spec.model_dump() if hasattr(spec, "model_dump") else spec or payload or {}
    supplied_refs = _refs(supplied)
    # 1. 인라인·workload identity 작업은 저장한 연결 자격증명을 열지 않는다. 그 범위·계정 권한은 기존 worker 가드가 맡는다
    if not supplied_refs:
        return None
    strict = bool(getattr(settings, "isolated_deployment", False))
    if not strict and not any(isinstance(ref, str) and ref.startswith("sealed:v3:")
                              for ref in supplied_refs.values()):
        return None
    if not child_id:
        raise SecretRefError("CREDENTIAL_OWNER_REQUIRED")

    from cremore.engine.onboarding import child_record_engine as children
    from cremore.engine.onboarding import connection_catalog_engine as catalog
    from cremore.engine.onboarding import target_engine as targets
    from cremore.engine.onboarding.connection_store import ProviderConnectionStore, active_plans
    from cremore.engine.secretstore.isolation_key_engine import binding_for_record

    # 2. 소유 연결·연결 행·용도·현재 참조
    store = ProviderConnectionStore(repo)
    parent_id = store.parent_of(kind, child_id)
    owner = store.get(parent_id) if parent_id else None
    if owner is None or owner["status"] != "ACTIVE":
        raise SecretRefError("CREDENTIAL_OWNER_UNAVAILABLE")
    links = [link for link in store.children(parent_id)
             if link["kind"] == kind and str(link["child_id"]) == str(child_id)]
    if len(links) != 1:
        raise SecretRefError("CREDENTIAL_OWNER_REQUIRED")
    link = links[0]
    plans = active_plans(owner)
    if link["purpose"] not in plans:
        raise SecretRefError("CREDENTIAL_PURPOSE_DISABLED")
    expected_refs = {slot: owner["secret_refs"][role] for slot, role in (link.get("secret_slots") or {}).items()
                     if role in owner.get("secret_refs", {})}
    if supplied_refs != expected_refs or not children.points_at_credential(repo, owner, link):
        raise SecretRefError("CREDENTIAL_REFERENCE_CHANGED")
    # 3. 나가는 좌표가 소유 연결이 선언한 대상과 같아야 한다
    try:
        candidates = targets.described(catalog.module(owner["provider"]), owner, link["purpose"],
                                       plans[link["purpose"]])
        if kind == "content":
            # 3-1. 콘텐츠 source
            from cremore.engine.model.domain_model import Connection
            from cremore.engine.source.connection_checker import (
                job_payload_for,
                validate_connection,
            )
            from cremore.engine.source.source_registry_engine import BY_SOURCE, PROVIDERS

            source = repo.get_connection(uuid.UUID(str(child_id)))
            if source is None or source.status == "DISABLED":
                raise SecretRefError("CREDENTIAL_SOURCE_DISABLED")
            source_module = PROVIDERS[source.provider]
            if (supplied.get("provider", source.provider) != source.provider
                    or supplied.get("source_type", source_module.SOURCE_TYPE) != source_module.SOURCE_TYPE):
                raise SecretRefError("CREDENTIAL_SOURCE_TYPE_CHANGED")
            generic = {"scope", "credential-check", "catalog-refresh"}
            if source.provider == "github":
                generic.add("github-secret-scanning")
            if job_kind is not None and job_kind not in generic | set(source_module.JOB_KINDS):
                raise SecretRefError("CREDENTIAL_SOURCE_TYPE_CHANGED")
            # 선언한 source 설정값은 모두 저장한 source·나가는 payload와 같아야 한다. 루트 선택은 payload에 필드를
            # 더할 수 있지만 인증 권한을 바꿀 수는 없다
            candidates = [c for c in candidates if c.get("kind") == kind
                          and BY_SOURCE[c["source_type"]].PROVIDER == source.provider]
            configs = []
            for candidate in candidates:
                declared = Connection(provider=source.provider, name=source.name,
                                      config=dict(candidate.get("config") or {}))
                validate_connection(declared)
                configs.append(declared.config)
            if source.config not in configs:
                raise SecretRefError("CREDENTIAL_AUTHORITY_CHANGED")
            expected_payload = job_payload_for(source)
            # 범위 루트는 리소스 선택만 바꾸고 엔드포인트·로그인 힌트는 바꾸지 않는다. 저장한 source에 없는 새
            # 엔드포인트도 거절한다
            for key in ("base_url", "host", "origin", "endpoint", "tenant", "tenant_id", "realm",
                        "workspace", "organization", "domain", "api_url", "server_url", "auth_kind",
                        "account", "app_organization", "auth_type", "username", "github_host", "edition"):
                if supplied.get(key) != expected_payload.get(key):
                    raise SecretRefError("CREDENTIAL_AUTHORITY_CHANGED")
        else:
            # 3-2. metadata·coverage 연결
            from cremore.engine.coverage.coverage_model import ConnectionSpec
            from cremore.engine.coverage.metadata_model import MetadataConnectionSpec

            model = MetadataConnectionSpec if kind == "metadata" else ConnectionSpec
            names = ("provider", "origin", "endpoint", "tenant", "auth_type")
            normalized = [model.model_validate({**c["spec"], "secret_refs": expected_refs}).model_dump()
                          for c in candidates if c.get("kind") == kind]
            if not any(all(supplied.get(k) == candidate.get(k) for k in names)
                       and (supplied.get("options") or {}).get("api_path") == (candidate.get("options") or {}).get("api_path")
                       for candidate in normalized):
                raise SecretRefError("CREDENTIAL_AUTHORITY_CHANGED")
        return binding_for_record(owner)
    except SecretRefError:
        raise
    except (ValueError, TypeError, KeyError, AttributeError):
        logger.debug("child_binding: handled exception", exc_info=True, extra=STACK_ONLY)
        raise SecretRefError("CREDENTIAL_OWNER_INVALID") from None
