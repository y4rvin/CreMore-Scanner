"""
SaaS·클라우드 연결 마법사: 무엇을, 어떻게, 권한 확인, 범위와 첫 실행

1. 무엇을: SaaS·클라우드, 판(edition), 용도(``exposure``·``inventory``·``identity``)
2. 어떻게: SaaS·클라우드가 권하는 순서의 인증 방식, 연결이 가리키는 곳(``target``), 자격증명
    2-1. 비밀 필드는 받자마자 모든 용도가 함께 쓰는 봉투 하나에 봉인한다
    2-2. CreMore가 직접 만드는 자격증명(Okta 서비스 앱의 키)은 여기서 만들어 바로 봉인하고 공개 부분만 평문으로
         둔다(``target.generated``)
    2-3. 확인 전에 있어야 하는 기록(AWS 계정과 그 ExternalId)도 여기서 만든다
3. 확인: 작업자가 용도마다 그 용도에 필요한 권한을 자격증명이 가졌는지 SaaS·클라우드에 묻는다(``provider-check`` 작업).
   결과는 연결에 저장하며 비밀이나 응답 본문은 들어가지 않는다
4. 범위와 첫 실행: ``activate``가 용도마다 실행에 쓰는 기록을 이미 그것을 돌리는 저장소에 만들고, 그 일정이 첫
   실행을 만든다 (콘텐츠 범위는 그 뒤 기존 카탈로그·범위 화면에서 고르고 승인한다)

자격증명을 바꾸면 가진 기록을 모두 새 봉투로 다시 가리키고 새 확인을 요청한다. 끄면 가진 기록을 모두 멈춘다.
"""

from __future__ import annotations

import datetime as dt
import inspect
import logging
import uuid

from cremore.config import ONBOARDING_CHECK_WRITE_ATTEMPTS
from cremore.engine.onboarding import child_record_engine as children
from cremore.engine.onboarding import connection_catalog_engine as catalog
from cremore.engine.onboarding import target_engine as targets
from cremore.engine.onboarding.child_record_engine import children_of, described_children
from cremore.engine.onboarding.connection_record_engine import connection_record
from cremore.engine.onboarding.connection_store import (
    ProviderConnectionConflictError,
    ProviderConnectionStore,
    active_plans,
)
from cremore.engine.onboarding.onboarding_model import (
    DISPLAY_TEXT,
    OnboardingError,
    by_method,
    check_digest,
    refuse_plain_http,
    validated_fields,
)
from cremore.engine.secretstore.sealing_key_engine import credential_sealing_keys
from cremore.engine.store.transaction import atomic
from cremore.service import onboarding_child_service as child_service
from cremore.utils.failure import FailureReason
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

CHECK_JOB = "provider-check"


def _store(repo):
    return ProviderConnectionStore(repo)


def audit(repo, connection_id, actor, action, note=None):
    """
    SaaS·클라우드 연결 하나의 사건을 감사 기록에 남긴다

    Args:
        repo: 감사 사건을 기록할 저장소.
        connection_id: 사건이 속한 SaaS·클라우드 연결 ID.
        actor: 변경을 요청한 사용자 또는 시스템 주체.
        action: 감사 사건의 고정 유형 코드.
        note: 사건에 덧붙일 설명. 없으면 별도 설명을 저장하지 않는다.
    """
    from cremore.engine.model.domain_model import FindingEvent

    repo.record_finding_event(FindingEvent(target_type="provider_connection", target_id=uuid.UUID(str(connection_id)),
                                           actor=actor, event_type=action, note=note))


def credential(settings, provider, method, given, target=None, *, purposes=()):
    """
    ``method``의 필드로 ``({역할: 봉인값}, 만든 자격증명의 공개 부분 또는 None)``

    Args:
        settings: 비밀 봉인과 격리 배포 설정.
        provider: 자격증명을 만들거나 해석할 SaaS·클라우드 ID.
        method: 자격증명 필드와 생성 방식을 선언한 인증 방식.
        given: 사용자가 입력한 필드 이름과 문자열 값.
        target: 격리 자격증명에 묶을 SaaS·클라우드 대상. 없으면 빈 대상이다.
        purposes: 자격증명 사용을 허용할 용도 목록.

    Returns:
        tuple: (역할별 봉인 자격증명, 생성한 자격증명의 공개 정보 또는 None).
            자격증명 필드가 없는 인증 방식이면 ({}, None)을 반환한다.
    """
    from cremore.engine.secretstore.isolation_key_engine import credential_binding

    binding = credential_binding(provider, target or {}, purposes=purposes, auth_method=method["id"]) \
        if settings.isolated_deployment else None

    fields = given if isinstance(given, dict) else {}
    declared = {field["name"]: field for field in method.get("fields") or []}
    if set(fields) - set(declared):
        raise OnboardingError("CREDENTIAL_FIELD_UNKNOWN")
    for name, field in declared.items():
        if not field.get("optional") and not fields.get(name):
            raise OnboardingError(f"CREDENTIAL_FIELD_REQUIRED:{name}")
    if any(not isinstance(value, str) or len(value) > 65536 for value in fields.values()):
        raise OnboardingError("CREDENTIAL_FIELD_INVALID")
    if not declared:
        return {}, None
    generated = None
    try:
        if method.get("generated"):
            # 이 자격증명(키 쌍)은 CreMore가 만든다. 보이는 것은 공개 부분뿐이다
            envelopes, generated = catalog.module(provider).generate(provider, method["id"], dict(fields),
                                                                     dict(target or {}))
        else:
            # 칸의 뜻이 대상에 따라 달라지는 SaaS·클라우드(예: svn+ssh 주소는 SSH 키·SSH 암호로만)는 대상도 받는다
            make = catalog.module(provider).credential
            extra = {"target": dict(target or {})} if "target" in inspect.signature(make).parameters else {}
            envelopes = make(provider, method["id"], dict(fields), **extra)
    except ValueError as exc:
        raise OnboardingError(getattr(exc, "code", None) or str(exc).split(":")[0] or "CREDENTIAL_INVALID") from None
    return _seal(settings, binding, envelopes), generated


def _seal(settings, binding, envelopes):
    """역할마다 봉투를 봉인하고 원본 봉투는 비운다"""
    from cremore.engine.secretstore.sealing_engine import SealedSecretError, seal_fields

    try:
        return {role: seal_fields(credential_sealing_keys(settings), envelope, binding=binding)
                for role, envelope in (envelopes or {}).items()}
    except SealedSecretError:  # 값을 싣지 않는 고정 코드
        raise OnboardingError("CREDENTIAL_INVALID") from None
    finally:
        for envelope in (envelopes or {}).values():
            envelope.clear()


def _supplement(settings, record, method, given, target):
    """
    연결이 이미 쓰는 인증 방식의 선택 필드만 따로 왔을 때(GitHub App의 감사 로그 토큰) 저장된 자격증명 옆에 둘
    ``{역할: 봉인값}``. 자격증명 자체를 바꾸는 경우면 None
    """
    from cremore.engine.secretstore.isolation_key_engine import credential_binding

    given = given if isinstance(given, dict) else {}
    declared = {field["name"]: field for field in method.get("fields") or []}
    if (method["id"] != record["auth_method"] or "credential" not in record["secret_refs"] or not given
            or all(field.get("optional") for field in declared.values())
            or any(not declared.get(name, {}).get("optional") or declared[name].get("public") for name in given)):
        return None
    supplement = getattr(catalog.module(record["provider"]), "supplement", None)
    if not callable(supplement):
        return None
    if any(not isinstance(value, str) or len(value) > 65536 for value in given.values()):
        raise OnboardingError("CREDENTIAL_FIELD_INVALID")
    try:
        envelopes = supplement(record["provider"], method["id"], dict(given))
    except ValueError as exc:
        raise OnboardingError(getattr(exc, "code", None) or str(exc).split(":")[0] or "CREDENTIAL_INVALID") from None
    if not envelopes:
        return None
    binding = credential_binding(record["provider"], target, purposes=record["purposes"], auth_method=method["id"]) \
        if settings.isolated_deployment else None
    return _seal(settings, binding, envelopes)


def _own_roles(method) -> dict:
    """인증 방식의 선택 칸 가운데 주 자격 밖에 따로 봉인하는 칸 -> 그 역할(서술자 칸의 ``role``)"""
    return {field["name"]: field["role"] for field in method.get("fields") or [] if field.get("role")}


def unused_credential_fields(provider, edition, method_id, features, options, secret_refs) -> list[str]:
    """
    기능을 빼 남은 기능 어느 것도 쓰지 않게 된 선택 비밀 칸(저장할 때 지운다)

    연동 계약이 기능에 묶은 인증 방식 칸 가운데 자기 역할(``role``)로 저장돼 있고, 남은 기능(``features`` — 켠 것과 잠긴 것)이
    쓰지 않는 것이다. 주 자격(앱 ID·개인 키 등 ``credential``)과 계약이 기능에 묶지 않은 칸은 지우지 않는다. 기능을 잠깐 끈 것
    (``disabled_purposes`` — 계획이 남는다)은 여기에 오지 않는다.

    Args:
        provider: SaaS·클라우드 ID
        edition: 판 ID
        method_id: 연결의 인증 방식 ID
        features: 남은 기능 ID 목록
        options: {기능 ID: {선택 이름: bool}}
        secret_refs: 지금 저장된 역할

    Returns:
        list[str]: 지울 칸 이름(이름순). 계약이 받지 않는 기능 묶음이면 빈 목록
    """
    from cremore.engine.onboarding import feature_contract_engine as contracts

    method = next((m for m in catalog.descriptor(provider)["auth_methods"] if m["id"] == method_id), {})
    roles = _own_roles(method)
    if not roles or not features:
        return []
    try:
        contract = contracts.contract(provider)
        used = contracts.used_fields(contract, edition, list(features), options)
    except contracts.ContractError:
        return []
    kept = {roles[name] for name in used if name in roles}
    mentioned = contracts.mentioned_fields(contract)
    return sorted(name for name, role in roles.items()
                  if name in mentioned and role in (secret_refs or {}) and role not in kept)


def _ready(repo, settings, module, candidate):
    """이 설치가 아직 받을 수 없는 연결이면 아무것도 저장하기 전에 SaaS·클라우드가 거절한다 (409)"""
    ready = getattr(module, "ready", None)
    if callable(ready):
        try:
            for root in targets.records_of(candidate):
                ready(repo, settings, root)
        except ValueError as exc:
            raise OnboardingError(getattr(exc, "code", None) or "PROVIDER_NOT_READY", FailureReason.CONFLICT) from None


def public_fields(method, given) -> dict:
    """
    인증 방식이 ``public``으로 표시한 자격증명 필드(계정 이메일). 자기 설정에 그 값을 쓰는 기록을 위해 평문으로도 둔다

    Args:
        method: 공개해도 되는 필드에 public 표지가 있는 인증 방식 선언.
        given: 사용자가 입력한 자격증명 필드. 사전이 아니면 빈 입력으로 취급한다.

    Returns:
        dict: 공개 표지가 있고 비어 있지 않은 필드의 이름과 검증·공백 제거한 값.
    """
    given = given if isinstance(given, dict) else {}
    out = {}
    for field in method.get("fields") or []:
        value = given.get(field["name"])
        if field.get("public") and isinstance(value, str) and value.strip():
            if not DISPLAY_TEXT.fullmatch(value.strip()):
                raise OnboardingError(f"CREDENTIAL_FIELD_INVALID:{field['name']}")
            out[field["name"]] = value.strip()
    return out


def auth_method(provider, purposes, method_id, edition=None, *, new_setup=False):
    """
    용도·판에 맞는 인증 방식 (새 설정이면 새 연결에 더는 쓰지 않는 판·방식을 409로 거절한다)

    Args:
        provider: 인증 방식을 조회할 SaaS·클라우드 ID.
        purposes: 연결에 사용할 용도 목록.
        method_id: 선택한 인증 방식 ID.
        edition: SaaS·클라우드 제품 판. 없으면 공통 방식에서 찾는다.
        new_setup: 새 연결에서 폐기된 제품 판과 인증 방식도 거절할지 여부.

    Returns:
        dict: SaaS·클라우드·용도·제품 판에 사용할 수 있는 인증 방식 선언.

    Raises:
        OnboardingError: 해당 용도에 쓸 수 없거나 새 연결에서 폐기된 방식일 때.
    """
    if new_setup and any(e["id"] == edition and e.get("new_setup") is False
                         for e in catalog.descriptor(provider)["editions"]):
        raise OnboardingError("EDITION_RETIRED_FOR_NEW_CONNECTIONS", FailureReason.CONFLICT)
    method = next((m for m in catalog.methods_for(provider, purposes, edition) if m["id"] == method_id), None)
    if method is None:
        raise OnboardingError("AUTH_METHOD_NOT_FOR_PURPOSES")
    if new_setup and catalog.retired(method):
        raise OnboardingError("AUTH_METHOD_RETIRED_FOR_NEW_CONNECTIONS", FailureReason.CONFLICT)
    return method


def validated_purposes(descriptor, given):
    """
    SaaS·클라우드가 지원하는 용도 목록인지 검사해 중복 없이 돌려준다

    Args:
        descriptor: SaaS·클라우드가 지원하는 purposes 선언.
        given: 사용자가 선택한 비어 있지 않은 용도 목록.

    Returns:
        list[str]: 지원 여부를 확인한 용도. 처음 나온 순서를 유지하며 중복을 제거한다.

    Raises:
        OnboardingError: 목록이 비었거나 지원하지 않는 용도를 포함할 때.
    """
    if (not isinstance(given, list) or not given
            or any(not isinstance(p, str) or p not in descriptor["purposes"] for p in given)):
        raise OnboardingError("PURPOSES_INVALID")
    return list(dict.fromkeys(given))


def create(repo, settings, body, actor) -> dict:
    """
    1·2단계: 봉인한 자격증명을 가진 DRAFT SaaS·클라우드 연결을 만든다

    SaaS·클라우드의 대상 검사와 준비 여부를 통과해야 한다. SaaS·클라우드가 확인 전에 필요한 기록(prepare)도 같은
    트랜잭션에서 만든다.

    Args:
        repo: 저장소
        settings: 설정 (봉인 키)
        body: provider·edition·purposes·auth_method·target·credential·name
        actor: 만든 관리자

    Returns:
        dict: 만든 연결의 view
    """
    body = body if isinstance(body, dict) else {}
    provider = body.get("provider")
    try:
        descriptor = catalog.descriptor(provider)
    except catalog.CatalogError:
        raise OnboardingError("PROVIDER_UNKNOWN") from None
    edition = body.get("edition") or descriptor["editions"][0]["id"]
    if edition not in [item["id"] for item in descriptor["editions"]]:
        raise OnboardingError("EDITION_UNKNOWN")
    purposes = validated_purposes(descriptor, body.get("purposes"))
    method = auth_method(provider, purposes, body.get("auth_method"), edition, new_setup=True)
    target = validated_fields(descriptor.get("target") or [], body.get("target") or {}, edition)
    refuse_plain_http(settings, target)
    module = catalog.module(provider)
    validate_target = getattr(module, "target", None)
    if callable(validate_target):
        try:
            target = by_method(validate_target, provider, edition, target, method=method["id"])
        except ValueError as exc:
            raise OnboardingError(getattr(exc, "code", None) or str(exc).split(":")[0] or "TARGET_INVALID") from None
    name = body.get("name") or _default_name(descriptor, edition, target)
    if not isinstance(name, str) or not DISPLAY_TEXT.fullmatch(str(name).strip()[:120] or "x"):
        raise OnboardingError("NAME_INVALID")
    secret_refs, generated = credential(settings, provider, method, body.get("credential"), target, purposes=purposes)
    public = public_fields(method, body.get("credential"))
    if public:
        target = {**target, "auth": public}
    if generated:
        target = {**target, "generated": generated}
    candidate = {"provider": provider, "edition": edition, "name": str(name).strip()[:120], "target": target,
                 "auth_method": method["id"], "secret_refs": secret_refs, "purposes": purposes}
    _ready(repo, settings, module, candidate)
    prepare = getattr(module, "prepare", None)
    try:
        with atomic(repo) as bound:
            record = _store(bound).create(candidate, actor)
            audit(bound, record["id"], actor, "PROVIDER_CONNECTION_CREATED", provider)
            if callable(prepare):
                for purpose, child in children_of(prepare(record)):
                    child_service.create(bound, settings, record, purpose, child, actor)  # view가 아니라 기록
    except child_service.ChildError as exc:
        raise OnboardingError(exc.code, exc.reason) from None
    return view(repo, _store(repo).get(record["id"]))


def _default_name(descriptor, edition, target) -> str:
    """대상이 처음 가리키는 값으로 지은 기본 이름 (예: "GitHub · acme", "Amazon Web Services · 222222222222 +1")"""
    for value in target.values():
        if isinstance(value, str) and value:
            return f"{descriptor['label']} · {value}"[:120]
        if isinstance(value, list) and value:
            more = f" +{len(value) - 1}" if len(value) > 1 else ""
            return f"{descriptor['label']} · {value[0]}{more}"[:120]
    label = next((item["label"] for item in descriptor["editions"] if item["id"] == edition), edition)
    return f"{descriptor['label']} · {label}"[:120]


def request_check(repo, connection_id, actor, body=None) -> dict:
    """
    3단계: 모든 용도의 권한 확인을 작업자에게 맡긴다

    Args:
        repo: 저장소
        connection_id: SaaS·클라우드 연결 ID
        actor: 요청한 사람
        body: plans(용도 -> 확인할 계획, 없으면 저장된 계획)·expected_revision

    Returns:
        dict: 연결의 view (같은 내용의 확인이 진행 중이면 새 작업을 넣지 않는다)
    """
    with atomic(repo) as bound:
        return _request_check(bound, connection_id, actor, body)


def _request_check(repo, connection_id, actor, body=None) -> dict:
    """request_check의 본체 (트랜잭션 안에서 부른다)"""
    from cremore.engine.model.domain_model import ScanJob

    record = connection_record(repo, connection_id)
    if record["status"] == "DISABLED":
        raise OnboardingError("PROVIDER_CONNECTION_DISABLED", FailureReason.CONFLICT)
    if not record["purposes"]:
        # 인증만 하는 소유자는 확인할 수집 권한이 없다. 콘텐츠를 더하면 묶인 온보딩 세션으로 다시 인증한다
        raise OnboardingError("PURPOSES_INVALID")
    candidate = candidate_record(record)
    plans = _check_plans(candidate or record, body)
    expected = _expected(body or {}, record)
    if expected != record["revision"]:
        raise OnboardingError("PROVIDER_CONNECTION_CHANGED", FailureReason.CONFLICT)
    if candidate is not None:
        # 자격 교체 후보가 있으면 확인은 그 후보를 본다(지금 자격의 확인 결과는 그대로다 — 교체는 후보가 통과한 뒤)
        return _request_candidate_check(repo, record, candidate, plans, actor)
    if plans != (record.get("checks") or {}).get("requested_plans"):
        record = {**record, "checks": {**record["checks"], "requested_plans": plans, "stale": True}}
    running = _running_check(repo, record)
    if running is not None:
        return view(repo, record)
    job = repo.enqueue_job(ScanJob(kind=CHECK_JOB, payload={"provider_connection_id": str(record["id"]),
                                                             "digest": check_digest(record)}))
    checks = {**record["checks"], "job_id": str(job.id), "requested_at": job.created_at.isoformat()}
    status = "CHECKING" if record["status"] in ("DRAFT", "CHECKED", "CHECKING") else record["status"]
    record = _store(repo).update(record["id"], record["revision"], actor, checks=checks, status=status)
    audit(repo, record["id"], actor, "PROVIDER_CONNECTION_CHECK_REQUESTED", str(job.id))
    return view(repo, record)


def _check_plans(record, body=None) -> dict:
    """
    확인을 요청할 계획: 본문의 plans, 없으면 켠 계획과 아직 켜지 않은 기능의 앞서 요청한 옵션(정규화한 것)

    아직 켜지 않은 기능은 앞서 확인을 요청한 옵션으로 다시 확인한다. 기본값으로 되돌리면 관리자가 고른 옵션(예: 감사 로그를
    며칠 치 읽을지)이 인증정보만 바꿔도 사라져 같은 확인이 다른 답을 낸다. 앞서 요청한 옵션이 지금 대상에 맞지 않게 됐으면(대상이 바뀜)
    기본값으로 확인한다
    """
    given = (body or {}).get("plans")
    if given is None:
        given = dict(record.get("plans") or {})
        asked = (record.get("checks") or {}).get("requested_plans") or {}
        for purpose in record["purposes"]:
            for options in ([asked[purpose], {}] if asked.get(purpose) else [{}]):
                if purpose in given:
                    break
                try:
                    given[purpose] = targets.normalize_plan(record, purpose, options)
                except OnboardingError as exc:
                    # 고르지 않은 선택이 있다: 접근은 살펴보되 활성화를 허락하지는 않는다
                    logger.debug("_check_plans: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
    if not isinstance(given, dict) or set(given) - set(record["purposes"]):
        raise OnboardingError("PURPOSES_INVALID")
    return {purpose: targets.normalize_plan(record, purpose, plan) for purpose, plan in given.items()}


def _base(record) -> str:
    """자격 교체 후보가 바꿀 지금 자격·인증 방식·대상의 지문(후보를 만든 뒤 다른 저장이 이것을 바꿨으면 그 후보로 덮어쓰지 않는다)"""
    import hashlib
    import json

    subject = [record["secret_refs"], record["auth_method"], record["target"]]
    return hashlib.sha256(json.dumps(subject, sort_keys=True, default=str).encode()).hexdigest()


def candidate_record(record) -> dict | None:
    """
    자격 교체 후보(checks.candidate)를 입힌 연결: 후보의 자격·인증 방식·대상과 후보 확인의 칸(요청한 계획·작업·결과). 후보가 없으면 None

    Args:
        record: SaaS·클라우드 연결 기록

    Returns:
        dict | None: 후보 확인이 보는 연결 (checks에 candidate 칸은 없다)
    """
    candidate = (record.get("checks") or {}).get("candidate")
    if not isinstance(candidate, dict):
        return None
    checks = {key: value for key, value in (record.get("checks") or {}).items()
              if key not in ("candidate", "results", "checked_at", "error", "digest", "job_id", "requested_at", "stale")}
    checks.update({key: candidate[key] for key in ("requested_plans", "job_id", "requested_at", "results", "checked_at", "error",
                                                  "digest") if key in candidate})
    if record.get("plans"):
        checks["reapply_plans"] = True  # 바꾸면 새 자격의 역할로 하위 기록의 설정을 다시 적용한다
    return {**record, "secret_refs": candidate["secret_refs"], "auth_method": candidate["auth_method"],
            "target": candidate["target"], "checks": checks}


def checked_record(record, job_id, payload) -> dict | None:
    """
    확인 작업이 볼 연결: 자격 교체 후보의 확인(payload candidate)이면 그 후보를 입힌 연결, 아니면 연결 그대로. 연결이 없거나 멈췄거나,
    그 작업이 지금 확인이 아니거나, 요청할 때의 다이제스트와 다르면 None(낡은 확인 — 더 새 자격을 열지 않는다)

    Args:
        record: 저장된 연결 기록 (없으면 None)
        job_id: 확인 작업 ID
        payload: 작업 payload (digest·candidate)

    Returns:
        dict | None: 확인할 연결
    """
    if record is None or record["status"] == "DISABLED":
        return None
    wanted = payload.get("candidate")
    if wanted:
        candidate = (record.get("checks") or {}).get("candidate") or {}
        if candidate.get("id") != wanted or candidate.get("job_id") != str(job_id):
            return None
        record = candidate_record(record)
    elif (record.get("checks") or {}).get("job_id") != str(job_id):
        return None
    return record if check_digest(record) == payload.get("digest") else None


def _request_candidate_check(repo, record, candidate, plans, actor) -> dict:
    """자격 교체 후보의 확인을 맡긴다(같은 내용의 확인이 도는 중이면 새로 넣지 않는다). 지금 자격·그 확인 결과는 그대로다"""
    from cremore.engine.model.domain_model import ScanJob

    proposal = record["checks"]["candidate"]
    candidate = {**candidate, "checks": {**candidate["checks"], "requested_plans": plans}}
    digest = check_digest(candidate)
    job = repo.get_job(uuid.UUID(proposal["job_id"])) if proposal.get("job_id") else None
    if (proposal.get("state") == "CHECKING" and job is not None and job.status in ("QUEUED", "RUNNING")
            and job.payload.get("digest") == digest):
        return view(repo, record)
    job = repo.enqueue_job(ScanJob(kind=CHECK_JOB, payload={"provider_connection_id": str(record["id"]), "candidate": proposal["id"],
                                                             "digest": digest}))
    proposal = {**{key: value for key, value in proposal.items() if key not in ("results", "checked_at", "error", "digest", "problem")},
                "state": "CHECKING", "job_id": str(job.id), "requested_at": job.created_at.isoformat(), "requested_plans": plans}
    record = _store(repo).update(record["id"], record["revision"], actor, checks={**record["checks"], "candidate": proposal})
    audit(repo, record["id"], actor, "PROVIDER_CONNECTION_CHECK_REQUESTED", str(job.id))
    return view(repo, record)


def _candidate_problem(current, checked, proposal, error) -> str | None:
    """
    후보로 바꿔도 되는가 — 안 되면 그 까닭 코드(바꾸지 않는다), 되면 None

    1. 자격을 열지 못했거나 확인이 실패했다(error)
    2. 후보를 만든 뒤 다른 저장이 지금 자격·인증 방식·대상을 바꿨다(PROVIDER_CONNECTION_CHANGED — 낡은 결과로 덮어쓰지 않는다)
    3. 지금 켠 기능 가운데 후보로 통과하지 못한 것이 있다(blockers — 계획·판·근거의 나이까지 공통 관문)
    4. 확인한 기능 어디서든 기본 인증·연결 대상(SaaS·클라우드 모듈의 BASE_PERMISSIONS)이 확인되지 않았다 — 보류 기능만 쓰는 역할도
       자격 자체와 연결 대상은 바꾸기 전에 확인한다(그 기능의 나머지 권한은 실제로 켤 때 본다)
    """
    from cremore.engine.onboarding.permission_requirement_engine import blockers

    if error:
        return error
    if proposal.get("base") != _base(current):
        return "PROVIDER_CONNECTION_CHANGED"
    plans = {purpose: targets.normalize_plan(current, purpose, plan) for purpose, plan in active_plans(current).items()}
    failed = blockers(checked, plans)
    if failed:
        return failed[0].get("detail") or failed[0].get("status") or "REQUIRED_PERMISSIONS_NOT_GRANTED"
    base = getattr(catalog.module(current["provider"]), "BASE_PERMISSIONS", ())
    for result in ((checked.get("checks") or {}).get("results") or {}).values():
        for item in (result or {}).get("items") or []:
            if item.get("permission") in base and item.get("status") != "GRANTED":
                return item.get("detail") or "AUTHENTICATION_NOT_CONFIRMED"
    return None


def _settle_candidate(repo, record_id, candidate_id, digest, results, error, job_id, facts) -> bool | None:
    """
    자격 교체 후보의 확인 결과: 통과하면 후보를 지금 자격으로 바꾸고(같은 트랜잭션에서 하위 기록을 새 자격으로 다시 가리킨다) True,
    통과하지 못하면 지금 자격은 그대로 두고 후보에 결과·까닭을 남겨(REJECTED — 다시 확인하거나 새로 넣을 수 있다) False, 낡은 확인이면 None
    """
    store = ProviderConnectionStore(repo)
    for _attempt in range(ONBOARDING_CHECK_WRITE_ATTEMPTS):
        current = store.get(record_id)
        overlay = checked_record(current, job_id, {"candidate": candidate_id, "digest": digest})
        current_job = repo.get_job(job_id) if job_id is not None else None
        if overlay is None or (current_job and current_job.status in {"CANCELLED", "CANCELLING"}):
            return None
        proposal = current["checks"]["candidate"]
        now = dt.datetime.now(dt.UTC).isoformat()
        checks = {**overlay["checks"], "results": results, "digest": digest, "stale": False, "checked_at": now, "error": error,
                  **(facts or {})}
        problem = _candidate_problem(current, {**overlay, "checks": checks}, proposal, error)
        try:
            with atomic(repo) as bound:
                if problem:
                    rest = {key: value for key, value in current["checks"].items() if key != "candidate"}
                    kept = {**proposal, "state": "REJECTED", "problem": problem, "results": results, "error": error,
                            "checked_at": now, "digest": digest}
                    _store(bound).update(current["id"], current["revision"], "worker", checks={**rest, "candidate": kept})
                    audit(bound, current["id"], "worker", "PROVIDER_CONNECTION_CREDENTIAL_REJECTED", problem)
                    return False
                if proposal.get("full"):
                    checks["renewal"] = None  # 예전 자격의 갱신 상태는 새 자격에 대해 아무것도 말하지 않는다
                actor = proposal.get("requested_by") or "worker"
                saved = _store(bound).update(current["id"], current["revision"], actor, secret_refs=proposal["secret_refs"],
                                             auth_method=proposal["auth_method"], target=proposal["target"], checks=checks)
                failed = child_service.repoint(bound, saved, actor)
                audit(bound, saved["id"], actor, "PROVIDER_CONNECTION_CREDENTIAL_CHANGED",
                      (proposal.get("note") or proposal["auth_method"]) + (f" not_updated={len(failed)}" if failed else ""))
                return True
        except ProviderConnectionConflictError as exc:
            logger.debug("_settle_candidate: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            continue
    return None


def _running_check(repo, record):
    """같은 내용(digest)으로 진행 중인 확인 작업 (없으면 None)"""
    job_id = (record.get("checks") or {}).get("job_id")
    if not job_id:
        return None
    job = repo.get_job(uuid.UUID(job_id))
    return job if (job is not None and job.status in ("QUEUED", "RUNNING")
                   and job.payload.get("digest") == check_digest(record)) else None


def _pinned_roots(module, record, purposes):
    """
    기능을 더할 때의 대상: 새 기능을 맡을 수 없는 대상은 맡을 수 있는 기능에 묶어 둔다

    자기 기능 목록이 없는 대상은 연결의 기능을 모두 이어받는다. SaaS·클라우드가 그 대상이 맡을 수 없다고 한 기능
    (root_purposes)이 있으면 그 대상에 맡을 수 있는 기능만 적어, 나머지 대상에만 새 기능이 간다.

    Args:
        module: SaaS·클라우드 onboarding 모듈
        record: SaaS·클라우드 연결 레코드
        purposes: 바꿀 기능 목록

    Returns:
        dict: 대상(바뀐 것이 없으면 record의 대상 그대로)
    """
    narrow = getattr(module, "root_purposes", None)
    target = record["target"]
    if not callable(narrow) or target.get("version") != 2:
        return target
    context = {key: value for key, value in target.items() if key not in ("version", "roots")}
    held = (record.get("checks") or {}).get("held_targets") or {}
    roots = []
    for root in target["roots"]:
        if "purposes" in root:
            # 권한이 모자라 이 대상에서 보류했던 기능을 연결에 다시 더하면 그 대상에 다시 건다(확인을 통과해야 켜진다)
            back = [p for p in purposes if p not in record["purposes"] and p in (held.get(root["id"]) or {})]
            roots.append({**root, "purposes": [*root["purposes"], *back]} if back else root)
            continue
        kept = narrow({**context, **root["target"]}, purposes)
        roots.append({**root, "purposes": kept} if kept and kept != purposes else root)
    return {**target, "roots": roots} if roots != target["roots"] else target


def update_purposes(repo, settings, connection_id, body, actor) -> dict:
    """
    이 신원으로 확인할 기능(용도)을 고친다. 활성 계획과 그 기록은 계속 돈다

    활성 용도는 뺄 수 없다. 용도가 바뀌면 지난 확인은 낡은 것이 된다.

    Args:
        repo: 저장소
        settings: 설정
        connection_id: SaaS·클라우드 연결 ID
        body: purposes·expected_revision
        actor: 바꾼 관리자

    Returns:
        dict: 연결의 view
    """
    record = connection_record(repo, connection_id)
    if record["status"] == "DISABLED":
        raise OnboardingError("PROVIDER_CONNECTION_DISABLED", FailureReason.CONFLICT)
    body = body if isinstance(body, dict) else {}
    expected = _expected(body, record)
    if expected != record["revision"]:
        raise OnboardingError("PROVIDER_CONNECTION_CHANGED", FailureReason.CONFLICT)
    purposes = validated_purposes(catalog.descriptor(record["provider"]), body.get("purposes"))
    if set(record["plans"]) - set(purposes):
        raise OnboardingError("ACTIVE_PURPOSE_CANNOT_BE_REMOVED", FailureReason.CONFLICT)
    auth_method(record["provider"], purposes, record["auth_method"], record["edition"])
    module = catalog.module(record["provider"])
    target = _pinned_roots(module, record, purposes)
    candidate = {**record, "purposes": purposes, "target": target}
    try:
        orphaned = any(not targets.records_of(candidate, purpose) for purpose in set(purposes) - set(record["purposes"]))
    except ValueError as exc:
        raise OnboardingError(getattr(exc, "code", None) or "PROVIDER_NOT_READY", FailureReason.CONFLICT) from None
    if orphaned:
        # 더한 기능을 맡을 대상이 없다(예: 엔터프라이즈만 연결한 연동에 조직 기능을 더함)
        raise OnboardingError("ONBOARDING_EACH_FEATURE_NEEDS_TARGET", FailureReason.CONFLICT)
    _ready(repo, settings, module, candidate)
    if set(purposes) == set(record["purposes"]):
        return view(repo, record)
    # 다시 더한 기능은 연결이 다시 확인한다: 대상마다 남겨 둔 지난 보류 까닭은 지운다
    added = set(purposes) - set(record["purposes"])
    held_targets = {key: left for key, reasons in (record["checks"].get("held_targets") or {}).items()
                    if (left := {p: reason for p, reason in reasons.items() if p not in added})}
    try:
        with atomic(repo) as bound:
            record = _store(bound).update(record["id"], expected, actor, purposes=purposes,
                **({"target": target} if target != record["target"] else {}),
                status="ACTIVE" if record["plans"] else "DRAFT",
                checks={**record["checks"], "stale": True, "job_id": None, "requested_at": None,
                        **({"held_targets": held_targets} if "held_targets" in record["checks"] else {})})
            audit(bound, record["id"], actor, "PROVIDER_CONNECTION_PURPOSES_CHANGED", ",".join(purposes))
    except ProviderConnectionConflictError as exc:
        raise OnboardingError(str(exc), FailureReason.CONFLICT) from None
    return view(repo, record)


def activate(repo, settings, connection_id, body, actor) -> dict:
    """
    4단계: 고른 용도마다 실행에 쓰는 기록을 만든다. 그 뒤 일정이 첫 실행을 만든다

    확인이 최신이어야 하고 이미 활성인 용도는 다시 켤 수 없다. 모든 용도의 기록을 한 트랜잭션에서 만들거나 하나도
    만들지 않는다.

    Args:
        repo: 저장소
        settings: 설정
        connection_id: SaaS·클라우드 연결 ID
        body: validated_purposes(용도 -> 계획)
        actor: 켠 관리자

    Returns:
        dict: 연결의 view와 created(만든 기록)
    """
    record = connection_record(repo, connection_id)
    if record["status"] not in ("CHECKED", "ACTIVE"):
        raise OnboardingError("PROVIDER_CONNECTION_NOT_CHECKED", FailureReason.CONFLICT)
    checks = record["checks"] or {}
    if checks.get("stale") or (checks.get("digest") and checks["digest"] != check_digest(record)):
        raise OnboardingError("PROVIDER_CONNECTION_NOT_CHECKED", FailureReason.CONFLICT)
    plans = (body or {}).get("purposes") if isinstance(body, dict) else None
    if not isinstance(plans, dict) or not plans or set(plans) - set(record["purposes"]):
        raise OnboardingError("PURPOSES_INVALID")
    active = set(record.get("plans") or {})
    for purpose in plans:
        if purpose in active:
            raise OnboardingError(f"PURPOSE_ALREADY_ACTIVE:{purpose}", FailureReason.CONFLICT)
    plans = {purpose: targets.normalize_plan(record, purpose, plan) for purpose, plan in plans.items()}
    from cremore.engine.onboarding.permission_requirement_engine import require

    require(record, plans)
    module = catalog.module(record["provider"])
    created, saved = [], {}
    # 모든 용도의 기록을 만들거나 하나도 만들지 않는다: 다시 시도가 앞 시도의 반쪽을 만나지 않는다
    try:
        with atomic(repo) as bound:
            before = described_children(module, record, active_plans(record))
            for purpose, plan in plans.items():
                # 용도마다 이 호출에서 앞서 켠 용도와 이 호출이 요청한 모든 계획을 본다
                # (기록 하나가 두 용도를 맡을 수 있다)
                current = {**record, "plans": {**active_plans(record), **saved}, "activating": plans}
                described = targets.described(module, current, purpose, plan)
                for child_purpose, child in children_of(described):
                    if child["kind"] not in ("metadata", "coverage"):
                        created.extend(child_service.create(bound, settings, record, child_purpose, child, actor))
                saved[purpose] = plan
            after = described_children(module, record, {**active_plans(record), **saved})
            reconciled = child_service.update(bound, settings, record, before, after, actor)
            created.extend(item for item in reconciled if "enabled" not in item)
            record = _store(bound).update(record["id"], record["revision"], actor, status="ACTIVE",
                                          plans={**(record.get("plans") or {}), **saved})
            audit(bound, record["id"], actor, "PROVIDER_CONNECTION_ACTIVATED", ",".join(sorted(plans)))
    except child_service.ChildError as exc:
        raise OnboardingError(exc.code, exc.reason) from None
    except ProviderConnectionConflictError as exc:
        raise OnboardingError(str(exc), FailureReason.CONFLICT) from None
    except ValueError as exc:
        raise OnboardingError(getattr(exc, "code", None) or str(exc).split(":")[0] or "PLAN_INVALID") from None
    return {**view(repo, record), "created": created}


def update_plan(repo, settings, connection_id, purpose, body, actor) -> dict:
    """
    활성 용도의 계획(종류·옵션·일정)을 바꾼다. 그 수집은 다음 실행부터 따른다

    줄이기만 하는 변경이 아니면 권한 근거가 있어야 한다.

    Args:
        repo: 저장소
        settings: 설정
        connection_id: SaaS·클라우드 연결 ID
        purpose: 바꿀 용도
        body: plan·expected_revision
        actor: 바꾼 관리자

    Returns:
        dict: 연결의 view와 changed(바뀐 기록, 계획이 같으면 빈 목록)
    """
    record = connection_record(repo, connection_id)
    if record["status"] != "ACTIVE":
        raise OnboardingError("PROVIDER_CONNECTION_NOT_ACTIVE", FailureReason.CONFLICT)
    plans = record.get("plans") or {}
    if purpose not in plans:
        raise OnboardingError(f"PURPOSE_NOT_ACTIVE:{purpose}", FailureReason.CONFLICT)
    body = body if isinstance(body, dict) else {}
    if not isinstance(body.get("plan"), dict):
        # plan 없이 온 본문을 빈 계획으로 읽으면 기본값으로 되돌리는 변경이 되어 권한 근거 부족으로 답하게 된다
        raise OnboardingError("PLAN_INVALID")
    expected = _expected(body, record)
    plan = targets.normalize_plan(record, purpose, body.get("plan"))
    if expected != record["revision"]:
        raise OnboardingError("PROVIDER_CONNECTION_CHANGED", FailureReason.CONFLICT)
    if plan == plans[purpose]:
        return {**view(repo, record), "changed": []}
    from cremore.engine.onboarding.permission_requirement_engine import reductions_only, require

    if not reductions_only(plans[purpose], plan, record=record, purpose=purpose):
        require(record, {purpose: plan})
    changed_plans = {**plans, purpose: plan}
    module = catalog.module(record["provider"])
    try:
        before = described_children(module, record, active_plans(record))
        after = described_children(module, record, active_plans({**record, "plans": changed_plans}))
        with atomic(repo) as bound:
            record = _store(bound).update(record["id"], expected, actor, plans=changed_plans)
            changed = child_service.update(bound, settings, record, before, after, actor)
            audit(bound, record["id"], actor, "PROVIDER_CONNECTION_PLAN_CHANGED", purpose)
    except child_service.ChildError as exc:
        raise OnboardingError(exc.code, exc.reason) from None
    except ProviderConnectionConflictError as exc:
        raise OnboardingError(str(exc), FailureReason.CONFLICT) from None
    except ValueError as exc:
        raise OnboardingError(getattr(exc, "code", None) or str(exc).split(":")[0] or "PLAN_INVALID") from None
    return {**view(repo, record), "changed": changed}


def reapply_migrated_plans(repo, settings, connection_id, actor="migration") -> list[dict] | None:
    """
    권한 확인 뒤 옮긴 계획이나 자격증명에서 나온 기능을 저장된 하위 기록에 다시 적용한다

    접근이 모자라면 None이고, 표시(reapply_plans)는 다음 관리자 재확인까지 남는다.

    Args:
        repo: 저장소
        settings: 설정
        connection_id: SaaS·클라우드 연결 ID
        actor: 적용한 주체 (기본 migration)

    Returns:
        list[dict] | None: 바뀐 기록, 적용할 것이 없거나 접근이 모자라거나 실패하면 None
    """
    from cremore.engine.onboarding.permission_requirement_engine import blockers

    record = connection_record(repo, connection_id)
    checks = record.get("checks") or {}
    if not checks.get("reapply_plans") or record["status"] != "ACTIVE":
        return None
    try:
        # 근거는 모든 확인 요청이 만드는 것과 같은 정규화한 계획으로 확인한다
        plans = {purpose: targets.normalize_plan(record, purpose, plan) for purpose, plan in active_plans(record).items()}
        if blockers(record, plans):
            return None
        with atomic(repo) as bound:
            changed = child_service.update(bound, settings, record, None, described_children(catalog.module(record["provider"]), record, plans), actor)
            _store(bound).update(record["id"], record["revision"], actor,
                                 checks={key: value for key, value in checks.items() if key != "reapply_plans"})
            audit(bound, record["id"], actor, "PROVIDER_CONNECTION_PLAN_REAPPLIED", str(len(changed)))
    except (child_service.ChildError, ProviderConnectionConflictError, ValueError) as exc:
        # 수집은 그대로 계속 돌고, 표시는 남아 다음 확인이 다시 시도한다
        logger.debug("reapply_migrated_plans: handled with a fallback", exc_info=True, extra=STACK_ONLY)
        audit(repo, record["id"], actor, "PROVIDER_CONNECTION_PLAN_REAPPLY_FAILED",
               getattr(exc, "code", None) or str(exc).split(":")[0] or "PLAN_INVALID")
        return None
    return changed


def hold(repo, settings, connection_id, purposes, actor) -> dict:
    """
    준비되지 않은 핵심 기능을 보류로 둔다: 연결이 그 기능의 권한을 계속 확인하고, 확인되면 작업자가 켠다(resume_held)

    기능을 연결의 확인 대상(purposes)에 더하고 보류 표시(checks.held_purposes)를 남긴 뒤 확인을 요청한다. 계획이 없으니
    수집은 만들지 않는다. 이 설치·대상이 받을 수 없는 기능(맡을 대상 없음)과 관리자가 꺼 둔 기능은
    건너뛴다.

    Args:
        repo: 저장소
        settings: 설정
        connection_id: SaaS·클라우드 연결 ID
        purposes: 보류할 기능
        actor: 요청한 사람

    Returns:
        dict: 연결의 view
    """
    from cremore.engine.onboarding.permission_requirement_engine import core_purposes

    record = connection_record(repo, connection_id)
    wanted = [purpose for purpose in dict.fromkeys(purposes) if purpose in core_purposes(record)
              and purpose not in record["plans"] and purpose not in (record.get("disabled_purposes") or [])]
    kept = []
    for purpose in wanted:
        if purpose not in record["purposes"]:
            try:
                update_purposes(repo, settings, record["id"], {"purposes": [*record["purposes"], purpose],
                                                              "expected_revision": record["revision"]}, actor)
            except OnboardingError as exc:
                logger.debug("hold: %s not held (%s)", purpose, exc.code, exc_info=True, extra=STACK_ONLY)
                continue
            record = connection_record(repo, connection_id)
        kept.append(purpose)
    held = sorted(({*(record["checks"].get("held_purposes") or []), *kept}) - set(record["plans"]))
    if held != (record["checks"].get("held_purposes") or []):
        record = _store(repo).update(record["id"], record["revision"], actor, checks={**record["checks"], "held_purposes": held})
    return request_check(repo, record["id"], actor) if kept else view(repo, record)


def resume_held(repo, settings, connection_id, actor="system:held-feature") -> list[str]:
    """
    권한 확인 뒤, 보류한 핵심 기능 가운데 필요한 권한이 모두 확인된 것을 켠다

    확인을 요청한 옵션 그대로 켠다(다른 원천·옵션으로 바꾸지 않는다). 아직 모자란 기능과 관리자가 꺼 둔 기능은 그대로 둔다.

    Args:
        repo: 저장소
        settings: 설정
        connection_id: SaaS·클라우드 연결 ID
        actor: 켠 주체

    Returns:
        list[str]: 이번에 켠 기능
    """
    from cremore.engine.onboarding.permission_requirement_engine import blockers

    record = connection_record(repo, connection_id)
    held = list(record["checks"].get("held_purposes") or [])
    if not held or record["status"] != "ACTIVE":
        return []
    started = []
    for purpose in held:
        plan = (record["checks"].get("requested_plans") or {}).get(purpose)
        if (purpose in record["plans"] or purpose not in record["purposes"] or plan is None
                or purpose in (record.get("disabled_purposes") or [])):
            continue
        failed = blockers(record, {purpose: plan})
        if failed:
            if _hold_failing_targets(repo, record, purpose, failed, actor):
                return started  # 대상이 바뀌어 다시 확인을 요청했다: 그 답이 오면 나머지 대상에서 켠다
            continue
        try:
            activate(repo, settings, record["id"], {"purposes": {purpose: plan}}, actor)
        except OnboardingError as exc:  # 수집은 그대로 돌고, 보류 표시가 남아 다음 확인이 다시 시도한다
            logger.debug("resume_held: %s stays held (%s)", purpose, exc.code, exc_info=True, extra=STACK_ONLY)
            continue
        started.append(purpose)
        record = connection_record(repo, connection_id)
    left = [purpose for purpose in held if purpose not in record["plans"] and purpose in record["purposes"]]
    if left != held:
        try:
            _store(repo).update(record["id"], record["revision"], actor, checks={**record["checks"], "held_purposes": left})
        except ProviderConnectionConflictError:  # 표시는 다음 확인이 정리한다
            logger.debug("resume_held: handled with a fallback", exc_info=True, extra=STACK_ONLY)
    return started


def _hold_failing_targets(repo, record, purpose, failed, actor) -> bool:
    """
    대상이 여럿인 연결에서 보류한 기능의 권한이 일부 대상에서만 모자랄 때, 그 대상에서만 보류로 돌리고 다시 확인을 요청한다

    확인된 대상이 하나도 없거나, 대상을 가리키지 않는 답이 있거나, 그 기능만 맡는 대상이 있으면 아무것도 바꾸지 않는다
    (기능 전체가 보류로 남는다).

    Returns:
        bool: 대상을 고쳐 다시 확인을 요청했으면 True
    """
    roots = record["target"].get("roots") if record["target"].get("version") == 2 else None
    failing = {item.get("target_id") for item in failed}
    serving = [root for root in targets.records_of(record, purpose)] if roots else []
    if not roots or None in failing or not any(root["target_id"] not in failing for root in serving):
        return False
    narrowed = {root["target_id"]: [p for p in root["purposes"] if p != purpose] for root in serving
                if root["target_id"] in failing}
    if not all(narrowed.values()):
        return False
    reasons = {target_id: next({key: item[key] for key in ("permission", "status", "detail") if item.get(key)}
                               for item in failed if item.get("target_id") == target_id) for target_id in narrowed}
    held_targets = dict(record["checks"].get("held_targets") or {})
    for target_id, reason in reasons.items():
        held_targets[target_id] = {**held_targets.get(target_id, {}), purpose: reason}
    try:
        with atomic(repo) as bound:
            _store(bound).update(record["id"], record["revision"], actor,
                target={**record["target"], "roots": [{**root, "purposes": narrowed[root["id"]]} if root["id"] in narrowed else root
                                                      for root in roots]},
                checks={**record["checks"], "held_targets": held_targets, "stale": True})
            audit(bound, record["id"], actor, "PROVIDER_CONNECTION_TARGETS_CHANGED", f"held {purpose}")
            request_check(bound, record["id"], actor)
    except (ProviderConnectionConflictError, OnboardingError):
        logger.debug("_hold_failing_targets: handled with a fallback", exc_info=True, extra=STACK_ONLY)
        return False
    return True


def replace_targets(repo, settings, record, candidate, plans, actor, *, reduction=False, allow_removal=False, drop=()):
    """
    자격증명 소유자 하나가 이력을 지킨 채 고른 루트를 원자적으로 바꾼다

    활성이 아닌 연결은 지원하지 않는다. AWS는 기능 선택 세션(allow_removal)에서 계정이 그대로일 때만 — 기능·계획만
    바꾼다(계정 등록·이동은 조직 배포 쪽 일이다). 권한을 확인한 기능 선택 세션에서 활성 기능·대상을 뺄 수 있다.

    Args:
        repo: 저장소
        settings: 설정
        record: 지금 연결 기록
        candidate: 새 대상을 가진 후보 기록
        plans: 용도 -> 계획
        actor: 바꾼 관리자
        reduction: 루트를 빼기만 하는지 (확인을 낡은 것으로 표시한다)
        allow_removal: 기능 선택 편집 세션에서 확인한 계획과 대상만 남기는지
        drop: 뺀 기능만 쓰던 선택 비밀 칸 이름(unused_credential_fields) — 그 역할을 지우고 감사에 칸 이름만 남긴다

    Returns:
        dict: 연결의 view와 changed(바뀐 기록)
    """
    if record["status"] != "ACTIVE" or record["provider"] == "aws" and not (allow_removal and _same_roots(record, candidate)):
        raise OnboardingError("TARGET_EDIT_NOT_SUPPORTED", FailureReason.CONFLICT)
    # 뺀 기능만 쓰던 선택 역할: 고치는 세션(후보)에는 처음부터 없다(그 세션의 확인·수집 기록 계산에도 없다). 연결에서도 지운다
    dropped = own_roles_of(record, drop)
    if not allow_removal and set(active_plans(record)) - set(plans):
        raise OnboardingError("TARGET_EDIT_KEEP_FEATURES", FailureReason.CONFLICT)
    disabled = set((candidate if allow_removal else record).get("disabled_purposes") or [])
    if reduction:
        # 남은 대상 어디도 맡지 않게 된 기능은 연결에서 내려놓는다(대상 없는 계획은 다음 확인을
        # ONBOARDING_EACH_FEATURE_NEEDS_TARGET으로 막는다). 그 기능은 '해당 없음'으로 보이고, 조직을 다시 연결하면 함께 계획된다
        plans = {p: plan for p, plan in plans.items() if p in disabled or targets.records_of(candidate, p)}
    selected_plans = {p: plan for p, plan in plans.items() if p not in disabled}
    if not reduction:
        from cremore.engine.onboarding.permission_requirement_engine import require

        require(candidate, selected_plans)
    if not allow_removal:
        candidate, plans = _retain_paused_targets(record, candidate, selected_plans)
    module = catalog.module(record["provider"])
    before = described_children(module, record, active_plans(record))
    after = described_children(module, candidate, selected_plans)
    # 고치는 세션에서 더한 자격(supplement): 그 세션이 새 후보로 지금 수집하는 기능을 모두 다시 확인했다(위 require가 그 근거다)
    secret_refs = candidate.get("secret_refs", record["secret_refs"])
    if dropped:
        secret_refs = {role: ref for role, ref in {**record["secret_refs"], **secret_refs}.items() if role not in dropped}
    added = sorted(role for role in secret_refs if secret_refs[role] != record["secret_refs"].get(role))
    try:
        with atomic(repo) as bound:
            saved = _store(bound).update(record["id"], record["revision"], actor, target=candidate["target"],
                name=candidate.get("name", record["name"]), plans=plans, purposes=list(plans),
                **({"disabled_purposes": sorted(disabled)} if allow_removal else {}),
                **({"secret_refs": secret_refs} if added or dropped else {}),
                checks={**candidate["checks"], **({"stale": True} if reduction else {}),
                        **({"reapply_plans": True} if added else {})})
            changed = child_service.reconcile_targets(bound, settings, saved, before, after, actor)
            failed = credential_supplemented(bound, saved, added, actor)
            credential_dropped(bound, saved, drop if dropped else (), actor)
            audit(bound, record["id"], actor, "PROVIDER_CONNECTION_TARGETS_CHANGED")
            return {**view(bound, saved), "changed": changed, **({"not_updated": failed} if failed else {})}
    except child_service.ChildError as exc:
        raise OnboardingError(exc.code, exc.reason) from None


def _same_roots(record, candidate) -> bool:
    """두 기록이 같은 대상(루트)을 가졌는지 — 인증·생성 값은 빼고 대상 ID로 견준다"""
    def ids(source):
        return {targets.target_id({k: v for k, v in root["target"].items() if k not in {"auth", "generated"}})
                for root in targets.records_of(source)}

    return ids(record) == ids(candidate)


def _retain_paused_targets(record, candidate, plans):
    """
    바뀌지 않은 멈춘 대상과 새로 확인한 활성 선택을 합친다

    대상 하나가 명시적 루트로 바뀌면 대상 ID가 바뀔 수 있다. 이미 확인한 활성 루트의 답만 같은 뜻의 새 ID로 옮긴다.
    """
    disabled = set(record.get("disabled_purposes") or []) & set(record["plans"])
    if not disabled:
        return candidate, plans
    roots, remap = {}, {}
    for source, purposes in ((record, disabled), (candidate, set(plans))):
        for root in targets.records_of(source):
            chosen = [p for p in root["purposes"] if p in purposes]
            if not chosen:
                continue
            target = {k: v for k, v in root["target"].items() if k not in {"auth", "generated"}}
            rid = targets.target_id(target)
            entry = roots.setdefault(rid, {"id": rid, "target": target, "purposes": []})
            entry["purposes"] = list(dict.fromkeys([*entry["purposes"], *chosen]))
            if source is candidate:
                remap[root.get("target_id")] = rid
    if not roots or len(roots) > 100:
        raise OnboardingError("ONBOARDING_TARGETS_INVALID")
    merged_plans = {**{p: plan for p, plan in record["plans"].items() if p in disabled}, **plans}
    target = {k: v for k, v in record["target"].items() if k in {"auth", "generated"}}
    target.update(version=2, roots=list(roots.values()))
    checks = dict(candidate.get("checks") or {})
    checks["results"] = {purpose: {**result, "items": [
        {**item, "target_id": remap[item.get("target_id")]} if item.get("target_id") in remap else dict(item)
        for item in result.get("items") or []]}
        for purpose, result in checks.get("results", {}).items() if purpose in plans}
    merged = {**candidate, "target": target, "purposes": list(merged_plans), "plans": merged_plans,
              "disabled_purposes": sorted(disabled), "checks": checks}
    if checks.get("digest"):
        checks["digest"] = check_digest(merged)
    return merged, merged_plans


def remove_targets(repo, settings, connection_id, body, actor):
    """
    고른 루트를 뺀다 (SaaS·클라우드 접근이 필요 없고 루트를 더하지 않는다)

    Args:
        repo: 저장소
        settings: 설정
        connection_id: SaaS·클라우드 연결 ID
        body: target_ids(남길 루트 ID)·expected_revision
        actor: 바꾼 관리자

    Returns:
        dict: replace_targets와 같다
    """
    record = connection_record(repo, connection_id)
    if _expected(body, record) != record["revision"]:
        raise OnboardingError("PROVIDER_CONNECTION_CHANGED", FailureReason.CONFLICT)
    roots = record["target"].get("roots") if record["target"].get("version") == 2 else None
    ids = body.get("target_ids")
    if (not roots or not isinstance(ids, list) or not ids or any(not isinstance(i, str) for i in ids)
            or len(ids) != len(set(ids)) or set(ids) - {r["id"] for r in roots}):
        raise OnboardingError("ONBOARDING_TARGETS_INVALID")
    candidate = {**record, "target": {**record["target"], "roots": [r for r in roots if r["id"] in ids]}}
    if "held_targets" in record["checks"]:  # 뺀 대상의 기능별 보류 까닭은 남기지 않는다(없는 대상의 조치를 보이지 않게)
        candidate["checks"] = {**record["checks"], "held_targets": {
            key: reasons for key, reasons in record["checks"]["held_targets"].items() if key in ids}}
    plans = dict(record["plans"])
    inventory = plans.get("inventory")
    if record["provider"] == "github" and inventory and (
            "inventory_types_by_target" in inventory or "inventory_schedule_by_target" in inventory):
        kept = {("organization:" + r["target"]["organization"].lower() if r["target"].get("organization")
                 else "enterprise:" + r["target"]["enterprise"].lower()) for r in candidate["target"]["roots"]}
        adjusted = dict(inventory)
        if "inventory_types_by_target" in inventory:
            selected = {key: types for key, types in inventory["inventory_types_by_target"].items() if key in kept}
            adjusted.update(inventory_types_by_target=selected,
                            inventory_types=list(dict.fromkeys(kind for types in selected.values() for kind in types)))
        if "inventory_schedule_by_target" in inventory:
            adjusted["inventory_schedule_by_target"] = {
                key: minutes for key, minutes in inventory["inventory_schedule_by_target"].items() if key in kept}
        plans["inventory"] = adjusted
    # 남은 대상 어디에도 적용되지 않는 계획 항목은 뺀다(조직 대상을 모두 빼면 조직에만 있는 항목이 남아 다음 확인을 막는다).
    # 값은 바꾸지 않는다: 꺼져 있던 선택 읽기가 여기서 켜지지 않는다
    plans = {purpose: targets.fitted_plan(candidate, purpose, plan) for purpose, plan in plans.items()}
    return replace_targets(repo, settings, record, candidate, plans, actor, reduction=True)


def set_credential(repo, settings, connection_id, body, actor) -> dict:
    """
    모든 용도의 새 자격증명: 가진 기록을 다시 가리키고 수집 목적이 있으면 확인을 넣는다

    지금 쓰는 인증 방식의 선택 필드만 따로 오면(GitHub App의 감사 로그 토큰) 그 역할만 옆에 더하거나 바꾼다. ``clear``의 칸(자기
    역할이 있는 선택 칸)은 그 역할을 지운다. 같은 방식의 주 자격을 바꿔도 주지 않은 선택 역할은 그대로 둔다(지우려면 ``clear``).
    수집 중이거나 하위 기록이 있는 연결(쓰이는 연결)은 바로 바꾸지 않는다: 새 자격을 후보(checks.candidate)로 두고 그 후보로 권한
    확인을 맡긴다(_propose). 확인이 지금 켠 기능을 모두 통과하고 확인한 기능 어디서든 기본 인증·연결 대상이 확인되면 작업자가 후보로
    바꾼다(_settle_candidate). 통과하지 못하면 지금 자격은 그대로다. 아직 쓰이지 않는 연결은 지금처럼 바꾼 뒤 확인한다.

    Args:
        repo: 저장소
        settings: 설정 (봉인 키)
        connection_id: SaaS·클라우드 연결 ID
        body: auth_method(없으면 지금 것)·credential·expected_revision
        actor: 바꾼 관리자

    Returns:
        dict: 자격증명 저장(또는 후보 확인 요청) 뒤의 view와 not_updated(다시 가리키지 못한 기록 — 후보면 빈 목록)
    """
    record = connection_record(repo, connection_id)
    body = body if isinstance(body, dict) else {}
    method_id = body.get("auth_method") or record["auth_method"]
    method = auth_method(record["provider"], record["purposes"], method_id, record["edition"],
                     new_setup=method_id != record["auth_method"])
    if method.get("oauth") or method_id != record["auth_method"] and auth_method(
            record["provider"], record["purposes"], record["auth_method"], record["edition"]).get("oauth"):
        # 승인 창으로 받은 토큰(GitLab OAuth 앱)은 이 경로로 바꾸지 않는다: 작업자가 쓸 때 갱신하는 토큰 쌍을 덮어쓰거나, API가
        # 확인할 수 없는 새 앱 Secret만 남긴다. 연결 창에서 다시 연결한다(새 Secret은 그 창에서 — oauth-start의 credential)
        raise OnboardingError("OAUTH_RECONNECT_REQUIRED", FailureReason.CONFLICT)
    # Replacing a secret within the same method must retain its public login settings.
    # Dropping even an empty auth object makes an in-use connection look like its
    # authentication settings changed and incorrectly rejects token rotation.
    target = {key: value for key, value in record["target"].items()
              if key != "generated" and (key != "auth" or method_id == record["auth_method"])}
    clear = _clear(body, method, method_id == record["auth_method"])
    # 지운 칸의 역할(값 없이 이름만 감사에 남긴다). 같은 방식이면 주지 않은 다른 선택 역할은 그대로 둔다
    kept = {role: ref for role, ref in record["secret_refs"].items()
            if role not in {_own_roles(method)[name] for name in clear}} if method_id == record["auth_method"] else {}
    given = {name: value for name, value in body.get("credential").items() if value} \
        if isinstance(body.get("credential"), dict) else {}
    sealed = _supplement(settings, record, method, given, target) if given else ({} if clear else None)
    if sealed is not None:
        # 주 자격증명과 그 갱신 상태는 그대로 둔다
        secret_refs, target = {**kept, **sealed}, record["target"]
        _ready(repo, settings, catalog.module(record["provider"]), {**record, "secret_refs": secret_refs})
        checks = {**(record["checks"] or {}), "stale": True}
        note = " ".join([method["id"], *([f"+{','.join(sorted(sealed))}"] if sealed else []),
                         *([f"-{','.join(clear)}"] if clear else [])])
    else:
        made, generated = credential(settings, record["provider"], method, given, target, purposes=record["purposes"])
        secret_refs = {**kept, **made}
        public = public_fields(method, given)
        if public:
            target["auth"] = public
        note = " ".join([method["id"], *([f"-{','.join(clear)}"] if clear else [])])
        if generated:
            # 키나 인증서를 다시 만들어도 예전 것은 SaaS·클라우드에 등록된 채 거기서 지울 때까지 유효하다. 마법사가 무엇을
            # 지울지 알릴 수 있게 그 공개 이름을 두고 둘 다 감사 기록에 남긴다
            before = _made_name(record["target"].get("generated"))
            if before and method["id"] == record["auth_method"]:
                generated = {**generated, "previous": before}
            after = _made_name(generated)
            if after:
                note = f"{method['id']} {next(iter((before or {}).values()), '-')}->{next(iter(after.values()))}"
            target["generated"] = generated
        if ((method["id"] != record["auth_method"] or target.get("auth") != record["target"].get("auth"))
                and _store(repo).children(record["id"])):
            # 기록이 무엇을 위해 만들어졌는지(접근 방식·로그인 역할·인증 종류)는 기록이 생기면 고정된다.
            # 이 연결을 끈 뒤 새 연결이 넘겨받는다
            raise OnboardingError("AUTH_SETTINGS_FIXED_WHILE_IN_USE", FailureReason.CONFLICT)
        # 예전 자격증명의 갱신(인증서·토큰 교체) 상태는 이 자격증명에 대해 아무것도 말하지 않는다
        checks = {**(record["checks"] or {}), "stale": True, "renewal": None}
    if record.get("plans"):
        # 새 자격증명 역할은 저장된 계획이 그대로여도 SaaS·클라우드에서 나온 설정을 바꿀 수 있다
        checks["reapply_plans"] = True
    if record["purposes"] and (record.get("plans") or _store(repo).children(record["id"])):
        # 쓰이는 연결: 지금 자격을 그대로 두고 새 자격을 후보로 확인한 뒤에만 바꾼다(고치는 세션의 저장과 같은 조건 — 바로 덮어쓰지 않는다)
        return _propose(repo, record, body, actor, secret_refs=secret_refs, auth_method=method["id"], target=target,
                        note=note, full=sealed is None)
    try:
        with atomic(repo) as bound:
            record = _store(bound).update(record["id"], _expected(body, record), actor, secret_refs=secret_refs,
                                         auth_method=method["id"], target=target, checks=checks)
            failed = child_service.repoint(bound, record, actor)
            audit(bound, record["id"], actor, "PROVIDER_CONNECTION_CREDENTIAL_CHANGED", note)
    except ProviderConnectionConflictError as exc:
        raise OnboardingError(str(exc), FailureReason.CONFLICT) from None
    # 인증만 저장한 연결에는 검사할 수집 권한이 없다. 다음 인증·설치 확인은 해당 설정 화면에서 한다.
    view_ = request_check(repo, record["id"], actor) if record["purposes"] else view(repo, record)
    return {**view_, "not_updated": failed}


def _clear(body, method, same_method) -> list[str]:
    """
    인증 갱신 본문의 ``clear``: 지울 선택 칸 이름(이름순). 지금 방식의 자기 역할(``role``)이 있는 선택 칸만 받고(아니면
    CREDENTIAL_FIELD_UNKNOWN), 같은 칸에 새 값을 함께 주면 CREDENTIAL_FIELD_INVALID
    """
    clear = body.get("clear") or []
    if not isinstance(clear, list) or any(not isinstance(name, str) for name in clear):
        raise OnboardingError("CREDENTIAL_FIELD_INVALID")
    if clear and (not same_method or set(clear) - set(_own_roles(method))):
        raise OnboardingError("CREDENTIAL_FIELD_UNKNOWN")
    given = body.get("credential") if isinstance(body.get("credential"), dict) else {}
    if any(given.get(name) for name in clear):
        raise OnboardingError("CREDENTIAL_FIELD_INVALID")
    return sorted(set(clear))


def _propose(repo, record, body, actor, *, secret_refs, auth_method, target, note, full) -> dict:
    """
    쓰이는 연결의 새 자격을 후보로 둔다(지금 자격·하위 기록·확인 결과는 그대로): 후보 checks.candidate(봉인한 참조 — 보기에는 역할
    이름만)와 그 후보의 권한 확인 작업. 앞 후보가 있으면 새 후보가 대신한다. 감사 PROVIDER_CONNECTION_CREDENTIAL_PROPOSED(역할·방식만)
    """
    proposal = {"id": str(uuid.uuid4()), "secret_refs": secret_refs, "auth_method": auth_method, "target": target, "note": note,
                "full": full, "base": _base(record), "requested_by": actor, "state": "CHECKING"}
    try:
        with atomic(repo) as bound:
            saved = _store(bound).update(record["id"], _expected(body, record), actor,
                                         checks={**(record["checks"] or {}), "candidate": proposal})
            audit(bound, saved["id"], actor, "PROVIDER_CONNECTION_CREDENTIAL_PROPOSED", note)
            shown = _request_candidate_check(bound, saved, candidate_record(saved), _check_plans(candidate_record(saved)), actor)
    except ProviderConnectionConflictError as exc:
        raise OnboardingError(str(exc), FailureReason.CONFLICT) from None
    return {**shown, "not_updated": []}


def credential_supplemented(repo, record, roles, actor) -> list[str]:
    """
    고치는 세션에서 더한 자격 역할(roles)을 연결에 옮긴 뒤(같은 트랜잭션): 가진 기록을 새 자격으로 다시 가리키고 감사에 역할
    이름만 남긴다(값·봉인 참조는 남기지 않는다)

    Args:
        repo: 연결을 저장한 트랜잭션의 저장소
        record: 저장한 연결 기록
        roles: 옮긴 역할 (없으면 아무것도 하지 않는다)
        actor: 저장한 관리자

    Returns:
        list[str]: 다시 가리키지 못한 기록 ID
    """
    if not roles:
        return []
    failed = child_service.repoint(repo, record, actor)
    audit(repo, record["id"], actor, "PROVIDER_CONNECTION_CREDENTIAL_CHANGED", f"{record['auth_method']} +{','.join(sorted(roles))}")
    return failed


def own_roles_of(record, names) -> set[str]:
    """연결의 인증 방식에서 칸 이름들이 따로 봉인되는 역할 가운데 지금 저장된 것"""
    if not names:
        return set()
    method = next((m for m in catalog.descriptor(record["provider"])["auth_methods"] if m["id"] == record["auth_method"]), {})
    roles = _own_roles(method)
    return {roles[name] for name in names or () if name in roles} & set(record["secret_refs"])


def credential_dropped(repo, record, names, actor) -> None:
    """기능을 빼 지운 선택 비밀 칸: 감사에 칸 이름만 남긴다(값·봉인 참조는 남기지 않는다). 없으면 아무것도 하지 않는다"""
    if names:
        audit(repo, record["id"], actor, "PROVIDER_CONNECTION_CREDENTIAL_CHANGED", f"{record['auth_method']} -{','.join(sorted(names))}")


def _made_name(generated) -> dict | None:
    """CreMore가 만든 자격증명의 공개 이름: 키의 ``kid``나 인증서의 thumbprint (없으면 None)"""
    for name in ("kid", "thumbprint"):
        value = (generated or {}).get(name)
        if isinstance(value, str) and value:
            return {name: value}
    return None


def _expected(body, record):
    """본문의 expected_revision (없으면 지금 판, 정수가 아니면 거절)"""
    expected = body.get("expected_revision")
    if expected is None:
        return record["revision"]
    if type(expected) is not int:
        raise OnboardingError("EXPECTED_REVISION_INVALID")
    return expected


def rename(repo, connection_id, body, actor) -> dict:
    """
    SaaS·클라우드 연결 이름 바꾸기

    Args:
        repo: 저장소
        connection_id: SaaS·클라우드 연결 ID
        body: name·expected_revision
        actor: 바꾼 관리자

    Returns:
        dict: 연결의 view
    """
    record = connection_record(repo, connection_id)
    name = (body or {}).get("name") if isinstance(body, dict) else None
    if not isinstance(name, str) or not DISPLAY_TEXT.fullmatch(name.strip() or "\x00"):
        raise OnboardingError("NAME_INVALID")
    try:
        record = _store(repo).update(record["id"], _expected(body, record), actor, name=name.strip())
    except ProviderConnectionConflictError as exc:
        raise OnboardingError(str(exc), FailureReason.CONFLICT) from None
    return view(repo, record)


def set_enabled(repo, connection_id, enabled: bool, actor) -> dict:
    """
    SaaS·클라우드 연결과 가진 기록을 모두 켜거나 끈다

    다시 켜면 계획이 있으면 ACTIVE, 확인 결과가 있으면 CHECKED, 아니면 DRAFT가 된다.

    Args:
        repo: 저장소
        connection_id: SaaS·클라우드 연결 ID
        enabled: 켤지
        actor: 바꾼 관리자

    Returns:
        dict: 연결의 view와 not_updated(바꾸지 못한 기록), 이미 켜져 있으면 view만
    """
    record = connection_record(repo, connection_id)
    if enabled:
        wanted = "ACTIVE" if record.get("plans") else "CHECKED" if (
            (record["checks"] or {}).get("results") or (record["checks"] or {}).get("authentication_only")) else "DRAFT"
    else:
        wanted = "DISABLED"
    if enabled and record["status"] != "DISABLED":
        return view(repo, record)
    with atomic(repo) as bound:
        # 부모 판을 먼저 확보해야 삭제와 겹친 요청이 하위 수집만 다시 켜지 않는다.
        record = _store(bound).update(record["id"], record["revision"], actor, status=wanted)
        failed = child_service.set_enabled(bound, record, enabled, actor)
        audit(bound, record["id"], actor, "PROVIDER_CONNECTION_ENABLED" if enabled else "PROVIDER_CONNECTION_DISABLED")
    return {**view(repo, record), "not_updated": failed}


def delete(repo, connection_id, actor) -> None:
    """
    수집을 중지하고 인증 정보·연결을 삭제한다. 탐지·감사 기록은 보존한다.

    하위 수집 연결(metadata·coverage)마다 같은 트랜잭션에 metadata-purge:<수집 연결 ID> 표식을 남긴다 — 그 수집 기록은
    작업자의 수집 기록 정리(retention_service.prune_metadata)가 지운다.

    Args:
        repo: 저장소
        connection_id: SaaS·클라우드 연결 ID
        actor: 지운 관리자
    """
    from cremore.engine.onboarding.session_store import SessionStore
    from cremore.service.retention_service import PURGE_PREFIX

    record = connection_record(repo, connection_id)
    try:
        with atomic(repo) as bound:
            record = _store(bound).update(record["id"], record["revision"], actor, status="DISABLED")
            SessionStore(bound).cancel_for_connection(record["id"])
            child_service.disconnect(bound, record, actor)
            requested = dt.datetime.now(dt.UTC).isoformat()
            for link in _store(bound).children(record["id"]):
                if link["kind"] in ("metadata", "coverage"):
                    bound.put_setting(PURGE_PREFIX + link["child_id"], {
                        "provider_connection_id": str(record["id"]), "requested_at": requested}, actor)
            _store(bound).delete(record["id"], record["revision"])
            audit(bound, record["id"], actor, "PROVIDER_CONNECTION_DELETED")
    except (ProviderConnectionConflictError, children.ChildError) as exc:
        raise OnboardingError(str(exc), FailureReason.CONFLICT) from None


def _iso(value):
    return value.isoformat() if hasattr(value, "isoformat") else value


def view(repo, record, *, expand=True) -> dict:
    """
    API가 보이는 연결 모양: 비밀 참조는 없이 어떤 역할이 자격증명을 가졌는지만

    작업이 끝났는데 답을 저장하지 않은 확인은 실패한 확인으로 읽는다.

    Args:
        repo: 저장소
        record: 연결 기록
        expand: 하위 기록을 자세히 풀지 (False면 식별 정보와 수집 표시용 요약만)

    Returns:
        dict: 연결의 공개 모양
    """
    from cremore.engine.onboarding.permission_requirement_engine import blockers, readiness

    descriptor = catalog.descriptor(record["provider"])
    method = next((m for m in descriptor["auth_methods"] if m["id"] == record["auth_method"]), {})
    store = _store(repo)
    child_views = ([children.describe(repo, link) for link in store.children(record["id"])]
                   if expand else store.child_summaries(record["id"]))
    checks = dict(record.get("checks") or {})
    status = record["status"]
    if status == "CHECKING" and checks.get("job_id"):
        status, checks = _ended_check(repo, record, checks)
    # 답을 기다리는 확인이 있을 때만 작업을 읽는다(확인 중과 확인 실패를 가른다)
    waiting = bool(checks.get("job_id")) and (bool(checks.get("stale")) or not checks.get("checked_at")
                                              or (checks.get("requested_at") or "") > checks["checked_at"])
    readiness_now = readiness(record, checking=waiting and _running_check(repo, record) is not None)
    # 자격 교체 후보가 있으면 확인 칸은 그 후보의 확인을 보인다(지금 자격의 준비 상태·대상은 그대로). 봉인한 참조는 보이지 않는다
    proposal = checks.get("candidate") if isinstance(checks.get("candidate"), dict) else None
    shown = candidate_record(record) if proposal else record
    if proposal:
        checks = dict(shown["checks"])
        ended = proposal.get("state") == "CHECKING" and proposal.get("job_id") and not proposal.get("checked_at")
        job = repo.get_job(uuid.UUID(proposal["job_id"])) if ended else None
        if ended and (job is None or job.status not in ("QUEUED", "RUNNING")):
            proposal = {**proposal, "state": "REJECTED", "problem": "PROVIDER_CHECK_ENDED_WITHOUT_RESULT"}
            checks.update(error="PROVIDER_CHECK_ENDED_WITHOUT_RESULT", checked_at=checks.get("requested_at"))
    return {
        "id": str(record["id"]), "provider": record["provider"], "edition": record["edition"],
        "name": record["name"], "status": status, "revision": record["revision"],
        "purposes": list(record["purposes"]),
        "feature_enabled": {purpose: purpose in active_plans(record) for purpose in record.get("plans") or {}},
        # 핵심 기능마다 준비 상태와 까닭(연동 현황과 마법사의 마지막 화면이 그대로 보인다)
        "readiness": readiness_now,
        "target": {**record["target"], **({"generated": shown["target"]["generated"]}
                                          if proposal and shown["target"].get("generated") else {})},
        "plans": {purpose: dict(plan) for purpose, plan in (record.get("plans") or {}).items()},
        "auth_method": record["auth_method"], "renewal": method.get("renewal"),
        "credential": {"roles": sorted(record["secret_refs"])},
        "checks": {"results": checks.get("results") or {}, "checked_at": checks.get("checked_at"),
                   "authentication_only": checks.get("authentication_only") is True and not record["plans"],
                   "blockers": blockers(shown, checks.get("requested_plans") or record.get("plans") or {}),
                   "requested_plans": checks.get("requested_plans") or {},
                   # 보류한 핵심 기능, 대상(조직)마다 보류한 기능과 그 까닭 {대상 ID: {기능: 답}}
                   "held_purposes": list(checks.get("held_purposes") or []),
                   "held_targets": dict(checks.get("held_targets") or {}),
                   "requested_at": checks.get("requested_at"), "job_id": checks.get("job_id"),
                   "stale": bool(checks.get("stale")) or (bool(checks.get("digest"))
                                                           and checks.get("digest") != check_digest(shown)),
                   "error": checks.get("error"),
                   # 작업자가 스스로 갱신하는 자격증명이면 마지막 갱신 시도의 결과 (keep은 빼고 보인다)
                   "renewal": {key: value for key, value in (checks.get("renewal") or {}).items() if key != "keep"}
                   or None},
        # 자격 교체 후보(쓰이는 연결의 PUT …/credential): 확인 중·거절(까닭)과 후보가 가진 역할 이름만
        "credential_candidate": {"state": proposal.get("state"), "roles": sorted(proposal.get("secret_refs") or {}),
                                 "auth_method": proposal.get("auth_method"), "requested_at": proposal.get("requested_at"),
                                 "checked_at": proposal.get("checked_at"), "problem": proposal.get("problem")}
        if proposal else None,
        "children": child_views,
        "created_by": record["created_by"], "created_at": _iso(record["created_at"]),
        "updated_by": record["updated_by"], "updated_at": _iso(record["updated_at"]),
    }


def _ended_check(repo, record, checks):
    """
    작업이 답을 저장하지 않고 끝난 확인(실패·철회·유실)은 자격증명을 열지 못한 확인이 저장되는 방식처럼 실패한
    확인으로 읽는다. 영원히 확인 중으로 두지 않는다
    """
    from cremore.engine.model.domain_model import ACTIVE_JOB_STATUSES
    from cremore.engine.onboarding.permission_check_engine import evaluate
    from cremore.engine.scanning.scope_engine import job_error_code

    job = repo.get_job(uuid.UUID(checks["job_id"]))
    if job is not None and job.status in ACTIVE_JOB_STATUSES:
        return "CHECKING", checks
    error = (job_error_code(job) if job is not None else None) or "PROVIDER_CHECK_ENDED_WITHOUT_RESULT"
    try:
        results = evaluate(record, None, None, error=error)
    except Exception as exc:  # 권한 목록을 만들 수 없었다: 확인이 끝났다는 것만 알린다
        logger.debug("_ended_check: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        results = {}
    ended = job.finished_at if job is not None and job.finished_at else None
    return "CHECKED", {**checks, "results": results, "error": error, "stale": False, "digest": check_digest(record),
                       "checked_at": ended.isoformat() if ended else checks.get("requested_at")}


def list_views(repo) -> list[dict]:
    """
    카탈로그에 있는 SaaS·클라우드의 연결 목록 (하위 기록은 수집 표시용 요약만 읽는다)

    Args:
        repo: 저장소

    Returns:
        list[dict]: 연결마다 view(expand=False)
    """
    records = _store(repo).list()
    return [view(repo, record, expand=False) for record in records if record["provider"] in catalog.providers()]


def store_check_results(repo, record, digest, results, error, *, job_id=None, facts=None, candidate=None):
    """
    연결이 아직 확인한 그대로이면 권한 확인 결과를 저장한다 (판 충돌은 세 번까지 다시 시도)

    작업자의 확인 실행기가 쓴다. 이 확인을 요청한 뒤 연결·다이제스트·작업이
    바뀌었으면 저장하지 않는다(낡은 결과). 자격 교체 후보의 확인(candidate — 작업 payload의 후보 ID)이면 그 결과로 후보를 바꾸거나
    거절한다(_settle_candidate — 바꿨을 때만 True).

    Args:
        repo: 저장소 (임대를 확인한 트랜잭션)
        record: 확인한 SaaS·클라우드 연결 (id)
        digest: 확인을 요청할 때의 다이제스트
        results: 목적마다 권한 답
        error: 자격증명을 열지 못한 코드 (없으면 None)
        job_id: 확인 작업 ID
        facts: 결과 곁에 둘 사실(GitHub App 연결의 github_app — 그 확인이 읽은 App 정보, 읽지 못했으면 None), 없으면 앞의 것을 그대로 둔다

    Returns:
        bool | None: 저장했으면 True
    """
    if candidate:
        return _settle_candidate(repo, record["id"], candidate, digest, results, error, job_id, facts)
    store = ProviderConnectionStore(repo)
    for _attempt in range(ONBOARDING_CHECK_WRITE_ATTEMPTS):
        current = store.get(record["id"])
        current_job = repo.get_job(job_id) if job_id is not None else None
        if (current is None or current["status"] == "DISABLED" or check_digest(current) != digest
                or (job_id is not None and (current.get("checks") or {}).get("job_id") != str(job_id))
                or (current_job and current_job.status in {"CANCELLED", "CANCELLING"})):
            return  # 이 확인을 요청한 뒤 연결이 바뀌었다
        before = current["checks"] or {}
        checks = {**before, "results": results, "digest": digest, "stale": False,
                  "checked_at": dt.datetime.now(dt.UTC).isoformat(), "error": error, **(facts or {})}
        status = "CHECKED" if current["status"] in ("DRAFT", "CHECKING", "CHECKED") else current["status"]
        try:
            store.update(current["id"], current["revision"], "worker", checks=checks, status=status)
            return True
        except ProviderConnectionConflictError as exc:
            logger.debug("store_check_results: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            continue  # 그사이 이름 등이 바뀌었다: 다이제스트는 그대로라 다시 시도한다
