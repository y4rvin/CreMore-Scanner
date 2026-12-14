"""
인증부터 하는 연결 마법사 세션: 수집을 만들기 전에 인증하고, 메타데이터를 나열하고, 선택을 승인한다

1. 만들기(create)·편집(edit): API가 자격증명을 봉인하고 인증 작업을 넣는다. 편집은 기존 연결의 봉투를 다시 쓴다
2. 인증(authenticate)·발견(discover)·확인(inspect): 상태를 저장하고 작업자 작업을 넣는다
3. 작업자 실행(run): 요청 수·시간 상한 안에서 SaaS·클라우드 모듈이 인증·발견·권한 확인·리소스 목록을 한다
4. 리소스 선택(select): 확인을 통과한 계획과 목록에 있는 리소스만 받는다
5. 완료(complete): 한 트랜잭션에서 SaaS·클라우드 연결을 만들거나 바꾸고, 노출 수집의 선택을 범위 프로필로 승인한다
6. 취소(cancel)·만료(expire)

SaaS·클라우드를 인증하거나 리소스를 나열하는 것은 작업자뿐이다. 요청한 사람·브라우저에 묶인 초안이 자격증명 봉투를
가지고 있다가, 원자적인 완료 한 번이 그것을 SaaS·클라우드 연결로 넘긴다.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import logging
import re
import time
import uuid
from contextlib import ExitStack, nullcontext
from copy import deepcopy

from cremore.config import (
    ONBOARDING_CHECK_YIELD_SECONDS,
    ONBOARDING_DEFAULT_MAX_SCHEDULE_MINUTES,
    ONBOARDING_EXPIRY_MARGIN_SECONDS,
    ONBOARDING_JOB_MAX_REQUESTS,
    ONBOARDING_JOB_MAX_SECONDS,
    ONBOARDING_LISTING_MAX_REQUESTS,
    ONBOARDING_MAX_CHECK_TARGETS,
    ONBOARDING_MAX_RESOURCES,
    ONBOARDING_MAX_TARGETS,
    ONBOARDING_SECONDS_PER_EXTRA_REQUEST,
    ONBOARDING_SELECTION_MAX_BYTES,
    ONBOARDING_SELECTION_MAX_REQUESTS,
    ONBOARDING_SELECTION_MAX_SECONDS,
    SCAN_FULL_MAX_MINUTES,
    SCAN_FULL_MIN_MINUTES,
    SCAN_SCHEDULE_MAX_MINUTES,
    SCAN_SCHEDULE_MIN_MINUTES,
)
from cremore.config import ONBOARDING_SESSION_TTL as TTL
from cremore.engine.gitlab.onboarding_engine import OAUTH_METHOD
from cremore.engine.onboarding import connection_catalog_engine as catalog
from cremore.engine.onboarding import feature_contract_engine as contracts
from cremore.engine.onboarding import onboarding_model
from cremore.engine.onboarding import permission_check_engine as check
from cremore.engine.onboarding import permission_requirement_engine as permissions
from cremore.engine.onboarding import target_engine as targets
from cremore.engine.onboarding.connection_record_engine import connection_record
from cremore.engine.onboarding.connection_store import (
    ProviderConnectionConflictError,
    ProviderConnectionStore,
    active_plans,
)
from cremore.engine.onboarding.session_store import SessionStore
from cremore.engine.source.source_contract_model import S3_LIKE_RESOURCE_TYPES
from cremore.engine.store.task_store import LeaseLostError
from cremore.engine.store.transaction import atomic
from cremore.service import onboarding_child_service as child_service
from cremore.service import onboarding_service as service
from cremore.utils.failure import FailureReason
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

# 끝난 세션 상태
TERMINAL = {"CANCELLED", "EXPIRED", "COMPLETED"}
# 브라우저 키 모양 (해시로만 저장한다)
_BROWSER = re.compile(r"[A-Za-z0-9_-]{43,128}")


def _now():
    return dt.datetime.now(dt.UTC)


def _binding(key):
    """브라우저 키의 SHA-256 (모양이 틀리면 ONBOARDING_BROWSER_REQUIRED)"""
    if not isinstance(key, str) or not _BROWSER.fullmatch(key):
        raise onboarding_model.OnboardingError("ONBOARDING_BROWSER_REQUIRED")
    return hashlib.sha256(key.encode()).hexdigest()


def _get(repo, sid, actor, body, *, terminal=False, lock=False):
    """요청한 사람·브라우저의 세션 (다르면 404, 만료됐으면 EXPIRED로 끝내고 terminal이 아니면 409)"""
    try:
        row = SessionStore(repo).get(sid, lock=lock)
    except (ValueError, TypeError):
        logger.debug("_get: handled with a fallback", exc_info=True, extra=STACK_ONLY)
        row = None
    binding = _binding(body.get("browser_key"))
    if row is None or row["actor"] != actor or not hmac.compare_digest(row["binding_hash"], binding):
        raise onboarding_model.OnboardingError("ONBOARDING_SESSION_NOT_FOUND", FailureReason.NOT_FOUND)
    if row["data"].get("provider") and row["data"]["provider"] not in catalog.providers():
        raise onboarding_model.OnboardingError("PROVIDER_UNKNOWN")
    if row["expires_at"] <= _now() and row["data"]["state"] not in TERMINAL:
        # 진행 저장은 판을 올리지 않고 수명을 늘린다. 읽은 뒤 갱신됐다면 낡은 만료 시각으로 끝내지 않는다.
        with atomic(repo) as bound:
            row = SessionStore(bound).get(row["id"], lock=True)
            if row["expires_at"] <= _now() and row["data"]["state"] not in TERMINAL:
                _end(bound, row, "EXPIRED")
                row = SessionStore(bound).get(row["id"])
        if row["data"]["state"] == "EXPIRED" and not terminal:
            raise onboarding_model.OnboardingError("ONBOARDING_SESSION_EXPIRED", FailureReason.CONFLICT)
    if not terminal and row["data"]["state"] in TERMINAL:
        raise onboarding_model.OnboardingError("ONBOARDING_SESSION_CLOSED", FailureReason.CONFLICT)
    return row


def _expected(row, body):
    """요청의 expected_revision이 세션 판과 같은지 (다르면 409)"""
    if type(body.get("expected_revision")) is not int or body["expected_revision"] != row["revision"]:
        raise onboarding_model.OnboardingError("ONBOARDING_SESSION_CHANGED", FailureReason.CONFLICT)


def public(row):
    """
    세션의 공개 모양 (자격증명은 칸 이름만, 인증 칸은 공개해도 되는 것만)

    Args:
        row: 세션 행

    Returns:
        dict: ID·판·만료·상태·인증 결과·대상·계획·확인 결과·막힘 사유 등
    """
    data = row["data"]
    generated = data.get("target", {}).get("generated")
    # 끝난 세션은 데이터가 상태 하나만 남는다(_end) — SaaS·클라우드 이름이 없을 수 있다
    if data.get("provider") == "aws" and generated:
        from cremore.engine.aws.onboarding_role_checker import deployment_view

        generated = deployment_view(data)
    return {"id": str(row["id"]), "revision": row["revision"], "expires_at": row["expires_at"].isoformat(),
            **{k: data[k] for k in ("provider", "edition", "auth_method", "state", "authentication", "roots",
                                   "completeness", "plans", "selected_targets", "resources", "selected_resources",
                                   "error", "connection_id", "job_id", "snapshot_id", "purposes",
                                   "selected_roots", "editing", "name", "previous_plans", "previous_target_ids", "discovery_notice",
                                   "held_purposes") if k in data},
            "context": {k: v for k, v in data.get("target", {}).items() if k not in {"auth", "generated"}},
            "checks": {k: v for k, v in data.get("checks", {}).items() if k in {"results", "requested_plans", "checked_at", "stale"}},
            "public_auth": {k: v for k, v in data.get("target", {}).get("auth", {}).items()
                            if k in {"client_id", "email", "role", "application_id"}},
            "blockers": permissions.blockers(_candidate(data), data["plans"]) if data.get("checks") else [],
            "features": data.get("features"), "feature_options": data.get("feature_options"),
            "feature_results": _feature_results(data),
            "generated": generated,
            # 저장된 연결처럼 칸 이름만 보인다. 봉인한 참조는 보이지 않는다
            "credential": {"roles": sorted(data.get("secret_refs") or {})},
            # 기능을 고치는 세션: 뺀 기능만 쓰던 선택 비밀 칸(저장할 때 지운다 — 화면이 저장 전에 알린다)
            "credential_drop": _dropped(data),
            "feature_enabled": {purpose: purpose not in (data.get("disabled_purposes") or [])
                                for purpose in dict.fromkeys([*data.get("purposes", []), *data.get("disabled_purposes", [])])},
            "has_more": bool(data.get("discovery_cursor")),
            # 편집하는 연결이 수집하는데 이 목록에 없는 대상 수: 목록에 나올 때까지 inspect가 거절한다
            "previous_unlisted": max(0, len(data.get("previous_targets") or []) - len(data["previous_target_ids"]))
            if data.get("editing") and "previous_target_ids" in data else 0}


def _dropped(data) -> list[str]:
    """기능을 고치는 세션(feature_edit)이 연결에서 지울 선택 비밀 칸 이름(세션을 만들 때 정한다 — edit). 다른 세션은 빈 목록"""
    return list(data.get("credential_drop") or []) if data.get("feature_edit") else []


def _session_features(data) -> list[str]:
    """세션의 기능: 기능으로 만든 세션은 저장한 것(체크한 것과 잠긴 것), 아니면 고른 용도에서"""
    return data.get("features") or [contracts.LEGACY_FEATURES[p] for p in data.get("purposes") or []
                                    if p in contracts.LEGACY_FEATURES]


def _features(provider, edition, body):
    """
    기능으로 만드는 세션: 체크를 권한 계산과 같은 규칙으로 검사하고, 그 기능들이 쓰는 [연동] 칸들의 인증 방식 하나와 그 칸 값을
    인증 방식 필드로 정한다(화면이 인증 방식을 고르지 않는다)

    Returns:
        tuple: (기능 — 체크한 것과 잠긴 것, 지원 안 함·체크하지 않은 기본 켬은 뺀다; {기능: 선택}; 인증 방식 ID; 인증 방식 필드 값)
    """
    if body.get("auth_method") is not None:
        raise onboarding_model.OnboardingError("FEATURE_AUTH_METHOD_FIXED")
    try:
        contract = contracts.contract(provider)
        result = contracts.requirements(contract, edition, body.get("features"), body.get("feature_options"))
        method, fields = contracts.credential_fields(contract, edition, body.get("features"), body.get("feature_options"),
                                                     body.get("credential"))
    except contracts.ContractError as exc:
        code = str(exc)
        raise onboarding_model.OnboardingError(
            code, FailureReason.CONFLICT if code == "FEATURE_CREDENTIALS_SPLIT" else FailureReason.INVALID) from None
    kept = [row for row in result["features"] if row["state"] in contracts.ON]
    # 대체 자격도 고른 기능을 모두 지원해야 한다. 키 봉인 전에 같은 인증 방식 경계를 적용한다.
    purposes = [p for p in contracts.legacy_purposes([row["id"] for row in kept]) if p in catalog.descriptor(provider)["purposes"]]
    service.auth_method(provider, purposes, method, edition)
    return [row["id"] for row in kept], {row["id"]: row["options"] for row in kept}, method, fields


def _feature_results(data) -> list[dict]:
    """
    권한 확인 결과를 기능마다 (통과·부족·지원 안 함·확인 전). 막는 답은 대상·계획을 아는 권한 확인(blockers)의 것이고,
    이 세션이 확인하지 않은 기능(보류)은 확인 전이다. 확인 전이거나 끝난 세션은 []
    """
    features = _session_features(data) if data.get("checks") and data.get("provider") else []
    if not features:
        return []
    candidate = _candidate(data)
    blocking = permissions.blockers(candidate, data["plans"])
    partial = [] if any("purpose" not in item for item in blocking) else permissions.partial_answers(candidate, data["plans"])

    owned, checked = contracts.answer_features(catalog.descriptor(data["provider"]), data["plans"])
    effective = getattr(catalog.module(data["provider"]), "permission_plan", None)
    for root in targets.records_of(candidate) if data.get("selected_targets") else []:
        plans = {purpose: effective(root, purpose, plan) if callable(effective) else plan
                 for purpose, plan in data["plans"].items() if purpose in root["purposes"]}
        root_owned, root_checked = contracts.answer_features(catalog.descriptor(data["provider"]), plans)
        owned.update(root_owned)
        checked.update(root_checked)

    def tagged(items):
        return [{**item, "feature": owned.get((item["purpose"], item.get("permission")))
                 or contracts.LEGACY_FEATURES.get(item["purpose"])} if "purpose" in item else item for item in items]

    try:
        return contracts.feature_results(contracts.contract(data["provider"]), data["edition"], features,
                                         data.get("feature_options"), tagged(blocking), tagged(partial), checked,
                                         getattr(catalog.module(data["provider"]), "UNSUPPORTED_DETAILS", ()))
    except contracts.ContractError:
        logger.debug("_feature_results: handled with a fallback", exc_info=True, extra=STACK_ONLY)
        return []


def read(repo, sid, body, actor):
    """
    세션 하나 읽기 (끝난 세션도 읽는다)

    Args:
        repo: Repository
        sid: 세션 ID
        body: {"browser_key": 세션을 만든 브라우저의 키}
        actor: 요청한 관리자 (세션을 만든 사람이어야 한다)

    Returns:
        dict: 세션의 공개 모양
    """
    return public(_get(repo, sid, actor, body, terminal=True))


def draft(repo, sid, body, actor):
    """
    진행 중인 세션이 가리키는 연결의 모양 (아직 저장하지 않은 연결의 변경 알림 주소를 켤 때 — 끝난 세션은 받지 않는다)

    Args:
        repo: Repository
        sid: 세션 ID
        body: {"browser_key": 세션을 만든 브라우저의 키}
        actor: 요청한 관리자 (세션을 만든 사람이어야 한다)

    Returns:
        dict: {"provider", "auth_method", "target": 인증 문맥과 연결 확인이 남긴 값(auth)}
    """
    data = _get(repo, sid, actor, body)["data"]
    return {"provider": data.get("provider"), "auth_method": data.get("auth_method"), "target": data.get("target") or {}}


def _audit(repo, row, event, note=None):
    from cremore.engine.model.domain_model import FindingEvent

    repo.record_finding_event(FindingEvent(target_type="onboarding_session", target_id=row["id"],
                                         actor=row["actor"], event_type=event, note=note))


def create(repo, settings, body, actor):
    """
    인증부터 하는 연결 초안을 만든다

    자격증명은 받자마자 봉인한다. CreMore가 만드는 자격증명(예: Okta 서비스 앱의 키)이면 공개 부분만 보이고
    운영자가 등록할 때까지 SETUP_REQUIRED로 두며, 아니면 바로 인증 작업을 넣는다.

    Args:
        repo: Repository
        settings: 설정
        body: provider·edition·auth_method·context·credential·browser_key
        actor: 요청한 관리자

    Returns:
        dict: 세션의 공개 모양
    """
    descriptor = catalog.descriptor(body.get("provider"))
    edition = body.get("edition") or descriptor["editions"][0]["id"]
    if edition not in {item["id"] for item in descriptor["editions"]}:
        raise onboarding_model.OnboardingError("EDITION_UNKNOWN")
    features, feature_options, method_id = None, None, body.get("auth_method")
    if body.get("features") is not None:
        features, feature_options, method_id, fields = _features(descriptor["provider"], edition, body)
        body = {**body, "credential": fields}
    method = service.auth_method(descriptor["provider"], [], method_id, edition, new_setup=True)
    support = method.get("auth_first")
    if not isinstance(support, dict):
        raise onboarding_model.OnboardingError("AUTH_FIRST_NOT_SUPPORTED", FailureReason.CONFLICT)
    fields = [f for f in descriptor.get("target") or [] if f["name"] in support.get("context", [])]
    context = onboarding_model.validated_fields(fields, body.get("context") or {}, edition)
    onboarding_model.refuse_plain_http(settings, context)
    normalize = getattr(catalog.module(descriptor["provider"]), "auth_context", None)
    if callable(normalize):
        context = onboarding_model.by_method(normalize, descriptor["provider"], edition, context, method=method["id"])
    refs, generated = service.credential(settings, descriptor["provider"], method, body.get("credential"), context,
                                         purposes=[])
    context.update({"auth": service.public_fields(method, body.get("credential"))})
    if generated:
        context["generated"] = generated
    binding = _binding(body.get("browser_key"))
    with atomic(repo) as bound:
        row = SessionStore(bound).create(actor, binding,
            {"provider": descriptor["provider"], "edition": edition, "auth_method": method["id"], "target": context,
             "secret_refs": refs,
             "purposes": [], "plans": {}, "state": "NEW",
             **({"features": features, "feature_options": feature_options} if features is not None else {})}, _now() + TTL)
        if generated or method.get("oauth"):
            # OAuth 앱은 승인(oauth-start → GitLab → oauth-complete)이 끝나야 인증 작업을 넣는다
            row = SessionStore(bound).save(row, {**row["data"], "state": "SETUP_REQUIRED"})
        else:
            row = _queue(bound, row, "authenticate")
        _audit(bound, row, "ONBOARDING_AUTHENTICATION_REQUESTED")
    return public(row)


def authenticate(repo, sid, body, actor):
    """
    인증을 다시 하도록 작업을 넣는다 (이전의 인증·목록·계획·확인은 지운다)

    Args:
        repo: Repository
        sid: 세션 ID
        body: browser_key·expected_revision
        actor: 요청한 관리자

    Returns:
        dict: 세션의 공개 모양
    """
    with atomic(repo) as bound:
        row = _get(bound, sid, actor, body)
        _expected(row, body)
        if row["data"]["state"] not in {"SETUP_REQUIRED", "AUTH_FAILED", "FAILED", "AUTHENTICATED"} or _unapproved(row["data"]):
            raise onboarding_model.OnboardingError("ONBOARDING_AUTHENTICATION_UNAVAILABLE", FailureReason.CONFLICT)
        row = SessionStore(bound).save(row, {**row["data"], "authentication": {},
            "plans": {}, "purposes": [], "held_purposes": [],
            "checks": {}, "roots": [], "resources": [], "selected_targets": [], "selected_resources": [], "snapshot_id": None})
        return public(_queue(bound, row, "authenticate"))


def _unapproved(data) -> bool:
    """GitLab OAuth 새 연결인데 아직 승인·교환한 토큰 쌍이 없다(인증 작업을 넣을 수 없다 — 고치는 세션은 연결의 토큰을 쓴다)"""
    return (data.get("auth_method") == OAUTH_METHOD and not data.get("editing")
            and "credential" not in (data.get("secret_refs") or {}) and not data.get("oauth_code"))


def _sealed_for_session(settings, data, fields) -> str:
    """세션의 인증 대상에 묶어 봉인(격리 설치면 수신자 공개 키로 — API는 봉인만 하고 열지 못한다)"""
    from cremore.engine.secretstore.isolation_key_engine import credential_binding, seal_credential
    from cremore.engine.secretstore.sealing_engine import SealedSecretError

    binding = credential_binding(data["provider"], data["target"], auth_method=data["auth_method"]) \
        if getattr(settings, "isolated_deployment", False) else None
    try:
        return seal_credential(settings, fields, binding)
    except SealedSecretError:
        raise onboarding_model.OnboardingError("CREDENTIAL_INVALID") from None


def oauth_start(repo, settings, sid, body, actor):
    """
    GitLab OAuth 승인 주소를 만든다(state·PKCE). 다시 부르면 앞 값은 무효

    state는 SHA-256만, PKCE 검증값은 봉인해 세션에 둔다. 응답의 authorize_url에만 state 원문이 실린다. GitLab에는 나가지 않는다.
    credential {"secret"}가 오면 세션의 앱 Secret을 그 값으로 바꾼다(GitLab에서 Secret을 새로 만든 뒤 다시 연결).

    Args:
        repo: Repository
        settings: 설정 (콘솔 주소·봉인 키)
        sid: 세션 ID
        body: browser_key·expected_revision, 선택 credential {"secret"}
        actor: 요청한 관리자

    Returns:
        dict: 세션의 공개 모양 + oauth {authorize_url, expires_at}
    """
    from cremore.config import console_origin
    from cremore.engine.gitlab import address_engine as address
    from cremore.engine.gitlab import oauth_engine as oauth
    from cremore.engine.gitlab.onboarding_engine import OAUTH_RETURN_PATH

    with atomic(repo) as bound:
        row = _get(bound, sid, actor, body, lock=True)
        _expected(row, body)
        data = row["data"]
        application_id = (data.get("target", {}).get("auth") or {}).get("application_id")
        if (data["state"] not in {"SETUP_REQUIRED", "AUTH_FAILED", "FAILED", "AUTHENTICATED"}
                or data.get("auth_method") != OAUTH_METHOD or not application_id):
            raise onboarding_model.OnboardingError("ONBOARDING_AUTHENTICATION_UNAVAILABLE", FailureReason.CONFLICT)
        given = body.get("credential")
        if given is not None:
            # GitLab에서 앱 Secret을 새로 만들었으면 이 승인부터 새 Secret을 쓴다. 저장하면 연결의 앱 Secret도 바뀌고 하위 수집이
            # 새 봉투를 다시 가리킨다(Application ID는 그대로 — 다른 앱이면 새 연결)
            if not isinstance(given, dict) or set(given) != {"secret"}:
                raise onboarding_model.OnboardingError("CREDENTIAL_FIELD_UNKNOWN")
            method = service.auth_method(data["provider"], [], OAUTH_METHOD, data["edition"])
            context = {k: v for k, v in data["target"].items() if k not in {"auth", "generated"}}
            refs, _ = service.credential(settings, data["provider"], method, {"application_id": application_id, **given},
                                         context, purposes=[])
            data = {**data, "secret_refs": {**data["secret_refs"], **refs},
                    "supplemented": sorted({*(data.get("supplemented") or []), *refs})}
        state, verifier = oauth.new_state(), oauth.new_verifier()
        redirect = console_origin(settings) + OAUTH_RETURN_PATH
        url = oauth.authorize_url(address.origin(data["target"]), application_id, redirect, state, oauth.challenge(verifier))
        data = {k: v for k, v in data.items() if k != "oauth_code"}
        row = SessionStore(bound).save(row, {**data, "oauth_state_digest": "sha256:" + hashlib.sha256(state.encode()).hexdigest(),
                                            "oauth_verifier": _sealed_for_session(settings, data, {"verifier": verifier}),
                                            "oauth_redirect_uri": redirect})
        return {**public(row), "oauth": {"authorize_url": url, "expires_at": row["expires_at"].isoformat()}}


_OAUTH_STATE = re.compile(r"[A-Za-z0-9_-]{43}")
_OAUTH_CODE = re.compile(r"[\x21-\x7e]{1,512}")


def oauth_complete(repo, settings, sid, body, actor):
    """
    GitLab이 돌려준 코드를 받아 교환할 인증 작업을 넣는다(교환은 작업자 — 격리 설치는 수집기 역할 — 가 한다)

    state SHA-256을 세션 값과 상수 시간으로 견준다. 맞든 틀리든 state는 한 번만 쓴다(state가 틀리거나 코드 꼴이 틀리면 저장한
    state·검증값을 지우고 거절).
    코드는 봉인해 세션에 두고 인증 작업(authenticate)을 넣는다. 교환 결과(GITLAB_OAUTH_CODE_REJECTED 등)는 세션의 error로 보인다.

    Args:
        repo: Repository
        settings: 설정 (봉인 키)
        sid: 세션 ID
        body: browser_key·expected_revision·code·state
        actor: 요청한 관리자

    Returns:
        dict: 세션의 공개 모양 (WORKING)
    """
    refused = None
    with atomic(repo) as bound:
        row = _get(bound, sid, actor, body, lock=True)
        _expected(row, body)
        data = row["data"]
        if data.get("auth_method") != OAUTH_METHOD:
            raise onboarding_model.OnboardingError("ONBOARDING_AUTHENTICATION_UNAVAILABLE", FailureReason.CONFLICT)
        state, code, digest = body.get("state"), body.get("code"), data.get("oauth_state_digest")
        stale = (not isinstance(state, str) or not _OAUTH_STATE.fullmatch(state) or not isinstance(digest, str)
                 or not hmac.compare_digest(digest, "sha256:" + hashlib.sha256(state.encode()).hexdigest())
                 or not data.get("oauth_verifier"))
        if stale or not isinstance(code, str) or not _OAUTH_CODE.fullmatch(code):
            # 맞든 틀리든 state는 한 번만 쓴다: 흐름을 지우고(커밋) 거절한다
            refused = "GITLAB_OAUTH_STATE_INVALID" if stale else "GITLAB_OAUTH_CODE_REJECTED"
            SessionStore(bound).save(row, {k: v for k, v in data.items()
                                           if k not in {"oauth_state_digest", "oauth_verifier", "oauth_redirect_uri", "oauth_code"}})
        else:
            row = SessionStore(bound).save(row, {**{k: v for k, v in data.items() if k != "oauth_state_digest"},
                                                "oauth_code": _sealed_for_session(settings, data, {"code": code})})
            row = _queue(bound, row, "authenticate")
            _audit(bound, row, "ONBOARDING_AUTHENTICATION_REQUESTED")
            return public(row)
    raise onboarding_model.OnboardingError(refused)


def supplement(repo, settings, sid, body, actor):
    """
    인증한 세션에 추가 자격증명을 더한다 (예: 자동으로 만든 App 옆에 엔터프라이즈 감사 로그를 읽는 관리자 classic PAT — owner_token 칸)

    인증 방식이 선언한 선택 비밀 칸만 받고 주 자격증명은 바꾸지 않는다. 값은 받자마자 처음 만든 자격증명과 같은 방식으로
    봉인해 세션의 봉투 옆에 둔다(읽기 응답에는 역할 이름만 나간다). 자격증명이 바뀌었으므로 권한 근거와 고른 리소스는 지운다:
    같은 대상·계획으로 다시 확인해야 한다. 끝난 세션(409), 다른 사람·다른 브라우저의 세션(404), 판이 다른 요청(409),
    요청이 가리키는 대상이 이 세션의 대상과 다른 요청(409)에는 아무것도 저장하지 않는다.

    저장된 연결을 고치는 세션도 받는다: 값은 이 세션(후보)에만 있고 연결의 자격증명은 그대로다. 그 후보로 다시 확인한 세션을
    저장할 때(complete — 지금 수집하는 기능을 모두 새 후보로 다시 확인해 통과해야 한다) 더한 역할만 연결에 옮긴다. 확인이 실패하거나
    세션을 닫으면 연결의 자격증명은 바뀌지 않는다(지금 쓰는 정상 자격을 먼저 지우지 않는다).

    Args:
        repo: Repository
        settings: 설정 (봉인 키)
        sid: 세션 ID
        body: browser_key·expected_revision·context(이 세션의 대상 — 응답의 context 그대로)·credential(칸 이름 -> 값)
        actor: 요청한 관리자

    Returns:
        dict: 세션의 공개 모양
    """
    with atomic(repo) as bound:
        row = _get(bound, sid, actor, body, lock=True)
        _expected(row, body)
        data = row["data"]
        if data["state"] == "WORKING" or data.get("authentication", {}).get("status") != "GRANTED":
            raise onboarding_model.OnboardingError("AUTHENTICATION_REQUIRED", FailureReason.CONFLICT)
        context = {k: v for k, v in data["target"].items() if k not in {"auth", "generated"}}
        if body.get("context") != context:
            # 다른 대상을 보고 넣은 값이 이 세션에 들어가지 않게 한다
            raise onboarding_model.OnboardingError("ONBOARDING_SESSION_TARGET_MISMATCH", FailureReason.CONFLICT)
        method = service.auth_method(data["provider"], data.get("purposes") or [], data["auth_method"], data["edition"])
        given = {name: value for name, value in (body.get("credential") or {}).items()
                 if value} if isinstance(body.get("credential"), dict) else {}
        usable = {field["name"] for field in method.get("fields") or []
                  if not field.get("editions") or data["edition"] in field["editions"]}
        if data.get("features") and set(given) - usable:
            # 기능으로 만든 세션의 화면은 계약의 칸 필드(예: admin_token)로 보낸다: 그 칸이 채우는 인증 방식 필드로 옮긴다
            try:
                _, mapped = contracts.credential_fields(contracts.contract(data["provider"]), data["edition"], data["features"],
                                                        data.get("feature_options"), {k: v for k, v in given.items() if k not in usable})
            except contracts.ContractError:
                mapped = None
            if mapped:
                given = {**{k: v for k, v in given.items() if k in usable}, **mapped}
        sealed = service._supplement(settings, {**data, "purposes": []}, method, given, context) \
            if given and set(given) <= usable else None
        if not sealed:
            raise onboarding_model.OnboardingError("CREDENTIAL_FIELD_UNKNOWN")
        data = {**data, "secret_refs": {**data["secret_refs"], **sealed}, "checks": {}, "resources": [],
                "selected_resources": [], "selected_roots": [], "snapshot_id": None,
                "supplemented": sorted({*(data.get("supplemented") or []), *sealed}),
                "state": "LISTED" if data.get("roots") else "AUTHENTICATED"}
        if data.get("selected_targets"):
            # 저장할 때 거절될 조합(대상에 엔터프라이즈가 없는 엔터프라이즈 관리자 토큰·감사 로그 토큰 등)은 받기 전에 알린다
            ready = getattr(catalog.module(data["provider"]), "ready", None)
            if callable(ready):
                for root in targets.records_of(_candidate(data)):
                    ready(bound, settings, root)
        row = SessionStore(bound).save(row, data)
        _audit(bound, row, "ONBOARDING_CREDENTIAL_SUPPLEMENTED", note=",".join(sorted(sealed)))
        return public(row)


def edit(repo, settings, connection_id, body, actor):
    """
    저장된 연결의 대상을 고치는 세션을 만든다

    그 연결의 봉투를 그대로 다시 쓴다. API는 봉투를 열지 않고 다른 소유자를 만들지 않는다. 켜져 있지 않은 연결(인증만
    한 연결은 제외)은 이 방법으로 고치지 못한다. AWS 연결은 기능만 고치는 세션(features)으로만 연다 — 저장할 때 계정이
    그대로여야 한다(replace_targets).

    Args:
        repo: Repository
        settings: 설정
        connection_id: SaaS·클라우드 연결 ID
        body: expected_revision·browser_key
        actor: 요청한 관리자

    Returns:
        dict: 세션의 공개 모양
    """
    with atomic(repo) as bound:
        # 삭제와 겹쳐 부모가 사라진 뒤에도 인증정보 복사본을 가진 세션이 생기지 않게 한다.
        record = connection_record(bound, connection_id, lock=True)
        if body.get("expected_revision") != record["revision"]:
            raise onboarding_model.OnboardingError("PROVIDER_CONNECTION_CHANGED", FailureReason.CONFLICT)
        method = service.auth_method(record["provider"], record["purposes"], record["auth_method"], record["edition"])
        authentication_only = record.get("checks", {}).get("authentication_only") is True and not record["plans"]
        feature_edit = "features" in body
        # AWS는 기능 선택만 고친다(노출 탐지·EC2 서버 검사 켜기 — 막혀 있어 기존 AWS 연결에 켤 길이 없었다)
        aws_targets = record["provider"] == "aws" and not feature_edit
        if ((aws_targets or record["status"] != "ACTIVE") and not authentication_only
                or record["status"] == "DISABLED" or not method.get("auth_first")):
            raise onboarding_model.OnboardingError("TARGET_EDIT_NOT_SUPPORTED", FailureReason.CONFLICT)
        plans = active_plans(record)
        if not plans and not authentication_only:
            raise onboarding_model.OnboardingError("TARGET_EDIT_NO_ACTIVE_FEATURES", FailureReason.CONFLICT)
        features, options, chosen = None, None, list(plans)
        if feature_edit:
            features, options, _, _ = _features(record["provider"], record["edition"], body)
            chosen = [p for p in contracts.legacy_purposes(features) if p in catalog.descriptor(record["provider"])["purposes"]]
            service.auth_method(record["provider"], chosen, record["auth_method"], record["edition"])
        fields = set(method["auth_first"]["context"]) | {"auth", "generated"}
        context = {k: v for k, v in targets.records_of(record)[0]["target"].items() if k in fields}
        profiles = {}
        for link in ProviderConnectionStore(bound).children(record["id"]):
            # AWS 계정의 범위도 판을 기억한다(저장 때 SCOPE_VERSION_CONFLICT 대조 — 범위가 있는 AWS 계정은 늘 충돌했다)
            owner = {"content": "source", "aws_account": "aws"}.get(link["kind"])
            if owner:
                profiles[link["child_id"]] = {str(p.id): p.version for p in bound.list_scope_profiles(owner, uuid.UUID(link["child_id"]))}
        # GitLab OAuth 연결의 토큰 쌍은 작업자가 쓸 때 갱신해 바뀐다: 사본을 두지 않고 앱 Secret 역할로 연결의 지금 토큰을 쓴다
        # (다시 연결하면 이 세션이 새 쌍을 교환해 갖는다 — gitlab_oauth_service)
        # 기능을 빼는 세션: 남은 기능이 쓰지 않게 된 선택 비밀(감사 로그 토큰 등)은 이 세션에 옮기지 않고 저장할 때 연결에서도
        # 지운다(쓰지 않는 비밀은 남기지 않는다). 기능을 잠깐 끈 것(disabled_purposes)은 계획이 남으므로 여기 오지 않는다
        drop = service.unused_credential_fields(record["provider"], record["edition"], record["auth_method"], features, options,
                                                record["secret_refs"]) if feature_edit else []
        dropped = {field["role"] for field in method.get("fields") or [] if field["name"] in drop}
        refs = {role: ref for role, ref in record["secret_refs"].items()
                if not (record["auth_method"] == OAUTH_METHOD and role == "credential") and role not in dropped}
        row = SessionStore(bound).create(actor, _binding(body.get("browser_key")), {
            **{k: record[k] for k in ("provider", "edition", "auth_method", "name")}, "secret_refs": refs,
            "target": context, "purposes": chosen, "plans": {}, "state": "NEW",
            "disabled_purposes": [] if feature_edit else list(record.get("disabled_purposes") or []),
            **({"features": features, "feature_options": options, "feature_edit": True, "credential_drop": drop} if feature_edit else {}),
            "editing": str(record["id"]), "owner_revision": record["revision"], "profile_versions": profiles,
            "previous_plans": plans, "previous_targets": [{k: v for k, v in root["target"].items()
                if k not in {"auth", "generated"}} for root in targets.records_of(record)
                if authentication_only or set(root["purposes"]) & (set(chosen) if feature_edit else set(plans))],
            "previous_scopes": _previous_scopes(record, plans)}, _now() + TTL)
        row = _queue(bound, row, "authenticate")
        _audit(bound, row, "ONBOARDING_TARGET_EDIT_REQUESTED")
        return public(row)


def _previous_scopes(record, plans):
    """연결이 돌고 있는 기능 일부에만 쓰는 대상(콘텐츠 카드가 더한 스캔 위치 등).
    목록에 그냥 다시 나와도 돌고 있는 다른 기능이 그 대상으로 넓어지지 않게 기억해 둔다"""
    out = []
    for root in targets.records_of(record):
        served = [p for p in root["purposes"] if p in plans]
        if served and set(plans) - set(served):
            out.append({"target": {k: v for k, v in root["target"].items() if k not in {"auth", "generated"}}, "purposes": served})
    return out


def _rescoped(data, roots):
    """다시 목록에 나온 대상은 쓰던 돌고 있는 기능만 둔다. 아직 돌지 않는 기능은 다른 목록 대상처럼 닿는다.
    기능이 하나도 남지 않은 대상은 내놓지 않는다"""
    scopes = data.get("previous_scopes") or []
    running = set(data.get("previous_plans") or {})
    out = []
    for root in roots:
        served = next((s["purposes"] for s in scopes if s["target"] == root["target"]), None)
        if served is not None:
            keep = [p for p in root.get("purposes", data["purposes"]) if p in served or p not in running]
            if not keep:
                continue
            root = {**root, "purposes": keep}
        out.append(root)
    return out


def _queue(repo, row, action):
    """세션을 WORKING으로 두고 작업자 작업을 넣는다 (payload의 판은 이 저장 뒤의 판)"""
    from cremore.engine.model.domain_model import ScanJob

    data = {**row["data"], "state": "WORKING", "error": None}
    row = SessionStore(repo).save(row, data)
    job = repo.enqueue_job(ScanJob(kind=service.CHECK_JOB,
        payload={"onboarding_session_id": str(row["id"]), "revision": row["revision"] + 1, "action": action}))
    return SessionStore(repo).save(row, {**row["data"], "job_id": str(job.id)})


def discover(repo, sid, body, actor):
    """
    인증된 자격증명으로 대상을 찾는 작업을 넣는다 (more=true면 다음 쪽)

    Args:
        repo: Repository
        sid: 세션 ID
        body: browser_key·expected_revision·purposes, 또는 more
        actor: 요청한 관리자

    Returns:
        dict: 세션의 공개 모양
    """
    with atomic(repo) as bound:
        row = _get(bound, sid, actor, body)
        _expected(row, body)
        if row["data"].get("authentication", {}).get("status") != "GRANTED":
            raise onboarding_model.OnboardingError("AUTHENTICATION_REQUIRED", FailureReason.CONFLICT)
        if body.get("more") is True:
            if row["data"]["state"] not in {"LISTED", "CHECKED", "SELECTED"} or not row["data"].get("discovery_cursor"):
                raise onboarding_model.OnboardingError("ONBOARDING_PAGE_UNAVAILABLE", FailureReason.CONFLICT)
            row = SessionStore(bound).save(row, {**row["data"], "checks": {}, "resources": [],
                "selected_targets": [], "selected_resources": [], "selected_roots": [], "snapshot_id": None})
            return public(_queue(bound, row, "discover"))
        given = body.get("purposes")
        if row["data"].get("features"):
            # 기능으로 만든 세션은 체크한 기능(과 잠긴 기능)에서 옛 용도를 만든다
            given = [p for p in contracts.legacy_purposes(row["data"]["features"])
                     if p in catalog.descriptor(row["data"]["provider"])["purposes"]] or None
        purposes = _checked_purposes(row["data"], given)
        data = {**row["data"], "purposes": purposes, "held_purposes": [], "plans": {}, "checks": {}, "resources": [],
                "selected_targets": [], "selected_resources": [], "snapshot_id": None,
                "roots": [], "discovery_cursor": None}
        row = SessionStore(bound).save(row, data)
        return public(_queue(bound, row, "discover"))


def _checked_purposes(data, given):
    """발견이 기능 묶음을 정할 때와 확인이 좁힐 때 지킬 규칙 (멈춘 기능은 못 고르고, 편집은 돌던 기능을 빼지 못한다)

    노출 탐지와 함께 켤 수 있는 발급 목록 수집은 기본 꺼짐이다 — 노출 탐지만 고른 묶음도 받는다
    """
    purposes = service.validated_purposes(catalog.descriptor(data["provider"]), given)
    if set(purposes) & set(data.get("disabled_purposes") or []):
        raise onboarding_model.OnboardingError("TARGET_EDIT_PAUSED_FEATURE", FailureReason.CONFLICT)
    if data.get("editing") and not data.get("feature_edit") and set(data["previous_plans"]) - set(purposes):
        raise onboarding_model.OnboardingError("TARGET_EDIT_KEEP_FEATURES", FailureReason.CONFLICT)
    service.auth_method(data["provider"], purposes, data["auth_method"], data["edition"])
    return purposes


def inspect(repo, sid, body, actor):
    """
    고른 대상과 계획으로 권한 확인(노출 수집이면 리소스 목록까지) 작업을 넣는다

    권한이 통과한 기능만으로 계속하려고 계획에서 뺀 기능은 보류(held_purposes)로 남는다.

    Args:
        repo: Repository
        sid: 세션 ID
        body: browser_key·expected_revision·target_ids(ONBOARDING_MAX_CHECK_TARGETS개까지)·plans, 선택적으로 target_purposes
        actor: 요청한 관리자

    Returns:
        dict: 세션의 공개 모양
    """
    with atomic(repo) as bound:
        row = _get(bound, sid, actor, body)
        _expected(row, body)
        data = row["data"]
        if (data["state"] not in {"LISTED", "CHECKED", "SELECTED", "FAILED"}
                or data.get("authentication", {}).get("status") != "GRANTED"):
            raise onboarding_model.OnboardingError("ONBOARDING_TARGETS_REQUIRED", FailureReason.CONFLICT)
        ids = body.get("target_ids")
        roots = {root["id"]: root for root in data.get("roots", [])}
        if (not isinstance(ids, list) or not ids or len(ids) > ONBOARDING_MAX_CHECK_TARGETS
                or any(not isinstance(i, str) or i not in roots for i in ids)
                or len(set(ids)) != len(ids)):
            raise onboarding_model.OnboardingError("ONBOARDING_TARGETS_INVALID")
        # 연결이 수집하는 대상이 이 목록에 없다고(다음 쪽, 멈춘 설치) 사라졌다는 증거는 아니지만, 완료하면 대상이 바뀌어
        # 빠진다: 목록에 나오게 하거나 명시적으로 지워야 한다
        if data.get("editing") and len(data.get("previous_target_ids") or []) < len(data.get("previous_targets") or []):
            raise onboarding_model.OnboardingError("ONBOARDING_EXISTING_TARGET_NOT_LISTED", FailureReason.CONFLICT)
        given = body.get("plans")
        if not isinstance(given, dict) or not given or set(given) - set(data["purposes"]):
            raise onboarding_model.OnboardingError("PURPOSES_INVALID")
        dropped = sorted(set(data["purposes"]) - set(given))
        if dropped:
            # 권한이 통과한 기능으로만 계속하면 기능을 빼기만 한다: 좁힌 묶음도 발견 규칙을 모두 지키고, 대상마다 남은
            # 기능만 두며, select·complete가 다시 모두를 요구한다
            narrowed = _checked_purposes(data, sorted(given))
            kept = {}
            for key, root in roots.items():
                if "purposes" in root:
                    root = {**root, "purposes": [p for p in root["purposes"] if p in narrowed]}
                    if not root["purposes"]:
                        continue
                kept[key] = root
            if any(i not in kept for i in ids):
                raise onboarding_model.OnboardingError("ONBOARDING_TARGETS_INVALID")
            roots = kept
            data = {**data, "purposes": narrowed, "roots": list(kept.values()),
                    "held_purposes": sorted({*(data.get("held_purposes") or []), *dropped})}
        if "target_purposes" in body:
            roots, data = _scoped(data, roots, ids, body["target_purposes"])
        candidate = _candidate({**data, "selected_targets": sorted(ids)})
        feature_plan = getattr(catalog.module(data["provider"]), "feature_plan", None)
        if data.get("features") and callable(feature_plan):
            given = {p: feature_plan(p, v, data["feature_options"]) for p, v in given.items()}
        plans = {p: targets.normalize_plan(candidate, p, v) for p, v in given.items()}
        for purpose, plan in plans.items():
            allowed_options = {}
            for root in (roots[i] for i in ids if purpose in roots[i].get("purposes", data["purposes"])):
                for name, allowed in root.get("plan_options", {}).items():
                    allowed_options.setdefault(name, set()).update(allowed)
            for name, allowed in allowed_options.items():
                if set(plan.get(name) or []) - allowed:
                    raise onboarding_model.OnboardingError("ONBOARDING_OPTION_NOT_LISTED")
        data = {**data, "selected_targets": sorted(ids), "plans": plans, "checks": {},
                "resources": [], "selected_resources": [], "snapshot_id": None}
        row = SessionStore(bound).save(row, data)
        if dropped:
            _audit(bound, row, "ONBOARDING_PURPOSES_NARROWED", note="held:" + ",".join(dropped))
        return public(_queue(bound, row, "inspect"))


def _scoped(data, roots, ids, given):
    """고른 대상을 기능 일부로 좁힌다(콘텐츠 카드가 계정의 다른 기능을 넓히지 않고 스캔 위치만 더할 때처럼).
    편집하는 연결이 이미 쓰는 대상은 쓰던 돌고 있는 기능을 모두 지키고, 기능마다 고른 대상이 하나는 남아야 한다"""
    if not isinstance(given, dict) or set(given) - set(ids):
        raise onboarding_model.OnboardingError("ONBOARDING_TARGETS_INVALID")
    previous = set(data.get("previous_target_ids") or [])
    running = set(data.get("previous_plans") or {})
    roots = dict(roots)
    for key, chosen in given.items():
        serves = roots[key].get("purposes", data["purposes"])
        if (not isinstance(chosen, list) or not chosen or not all(isinstance(p, str) for p in chosen)
                or len(set(chosen)) != len(chosen) or set(chosen) - set(serves)
                or (not data.get("feature_edit") and key in previous and set(serves) & running - set(chosen))):
            raise onboarding_model.OnboardingError("ONBOARDING_TARGETS_INVALID")
        roots[key] = {**roots[key], "purposes": [p for p in serves if p in chosen]}
    if any(not any(p in roots[i].get("purposes", data["purposes"]) for i in ids) for p in data["purposes"]):
        raise onboarding_model.OnboardingError("ONBOARDING_TARGETS_INVALID")
    return roots, {**data, "roots": list(roots.values())}


def select(repo, sid, body, actor):
    """
    노출 수집이 스캔할 리소스를 고른다 (권한 확인을 통과한 계획과 목록에 있는 리소스만)

    Args:
        repo: Repository
        sid: 세션 ID
        body: browser_key·expected_revision·resource_ids·snapshot_id, 선택적으로 selected_roots
        actor: 요청한 관리자

    Returns:
        dict: 세션의 공개 모양 (SELECTED)
    """
    with atomic(repo) as bound:
        row = _get(bound, sid, actor, body)
        _expected(row, body)
        if row["data"]["state"] not in {"CHECKED", "SELECTED"}:
            raise onboarding_model.OnboardingError("PERMISSION_CHECK_REQUIRED", FailureReason.CONFLICT)
        candidate = _candidate(row["data"])
        permissions.require(candidate, row["data"]["plans"])
        ids = body.get("resource_ids", [])
        from cremore.engine.scanning import scope_engine as scope

        listed = row["data"].get("resources", [])
        known = {r["id"]: r for r in listed if scope.selectable(r)}
        if (not isinstance(ids, list) or len(ids) > ONBOARDING_MAX_RESOURCES or any(not isinstance(i, str) or i not in known for i in ids)
                or len(set(ids)) != len(ids) or ("exposure" in candidate["purposes"] and not ids)):
            raise onboarding_model.OnboardingError("ONBOARDING_RESOURCES_INVALID")
        if body.get("snapshot_id") != row["data"].get("snapshot_id"):
            raise onboarding_model.OnboardingError("ONBOARDING_SNAPSHOT_CHANGED", FailureReason.CONFLICT)
        roots = body.get("selected_roots", [
            {"resource_id": i, "all_current_objects": known[i]["resource_type"] in S3_LIKE_RESOURCE_TYPES,
             **({"page_mode": "PAGE_ONLY"} if known[i]["resource_type"] == "NOTION_PAGE" else {})} for i in ids])
        roots = scope.validate_profile_input({"name": "Onboarding", "change_reason": "ONBOARDING_SELECTION",
            "budgets": {"bytes": ONBOARDING_SELECTION_MAX_BYTES, "requests": ONBOARDING_SELECTION_MAX_REQUESTS, "seconds": ONBOARDING_SELECTION_MAX_SECONDS}, "selected_roots": roots})["selected_roots"]
        if {r["resource_id"] for r in roots} != set(ids):
            raise onboarding_model.OnboardingError("ONBOARDING_RESOURCES_INVALID")
        for root in roots:
            item = known[root["resource_id"]]
            problem = scope._root_problem(root, item)
            if problem:
                raise onboarding_model.OnboardingError(problem)
            if root.get("descendant_ids"):
                children = {r["provider_resource_id"] for r in listed if r["source_key"] == item["source_key"]
                            and r.get("parent_id") == item["provider_resource_id"] and scope.selectable(r)
                            and r["resource_type"] == "NOTION_PAGE"}
                if set(root["descendant_ids"]) - children:
                    raise onboarding_model.OnboardingError("ONBOARDING_RESOURCES_INVALID")
        # Credential inventory targets may include Organizations whose repositories
        # the operator does not want to scan. The selected resource IDs, not every
        # discovered source, define the exposure scope.
        return public(SessionStore(bound).save(row, {**row["data"], "selected_resources": sorted(ids),
            "selected_roots": roots, "state": "SELECTED"}))


def _candidate(data):
    """세션 데이터를 권한 확인·연결 만들기에 쓰는 연결 후보 모양으로 (고른 대상이 하나면 그 대상, 여럿이면 roots)"""
    chosen = [root for root in data.get("roots", []) if root["id"] in data.get("selected_targets", [])]
    context = data["target"]
    target = {**context, **chosen[0]["target"]} if len(chosen) == 1 and set(chosen[0].get("purposes", data["purposes"])) == set(data["purposes"]) else {
        **context, "version": 2, "roots": [{k: r[k] for k in ("id", "target", "purposes") if k in r} for r in chosen]}
    return {k: data[k] for k in ("provider", "edition", "auth_method", "secret_refs", "purposes")} | {
        "target": target, "plans": {}, "checks": data.get("checks") or {}, "status": "CHECKED",
        "disabled_purposes": list(data.get("disabled_purposes") or [])}


def complete(repo, settings, sid, body, actor):
    """
    세션을 끝내고 SaaS·클라우드 연결을 만들거나 바꾼다 (한 트랜잭션)

    1. 인증만 하는 완료(authentication_only): 계획·대상 없이 자격증명 소유자만 만든다
    2. 주기 검사: SaaS·클라우드가 선언한 주기 칸과 설치의 일정 잠금
    3. 권한·SaaS·클라우드 준비 확인
    4. 연결 만들기(편집이면 대상 바꾸기)와 준비 자식, 기능 켜기
    5. 노출 수집의 선택을 범위 프로필로 승인(_save_scopes)

    이미 끝난 세션이면 만든 연결을 다시 돌려준다.

    Args:
        repo: Repository
        settings: 설정
        sid: 세션 ID
        body: browser_key·expected_revision·name, 선택적으로 schedules·change_scans·authentication_only
        actor: 요청한 관리자

    Returns:
        dict: 만들거나 바꾼 SaaS·클라우드 연결의 보기
    """
    with atomic(repo) as bound:
        row = _get(bound, sid, actor, body, terminal=True, lock=True)
        if row["data"]["state"] == "COMPLETED":
            return service.view(bound, connection_record(bound, row["data"]["connection_id"]))
        if row["data"]["state"] == "EXPIRED":
            raise onboarding_model.OnboardingError("ONBOARDING_SESSION_EXPIRED", 409)
        _expected(row, body)
        # 1. 인증만 하는 완료: 인증이 확인된 새 연결이면 대상을 불러오거나 권한을 확인한 뒤에도 연결 정보만 저장할 수 있다
        # (맨 위 대상 App을 옮기고 설치하기 전). 세션의 기능·계획은 저장하지 않는다. 화면이 몇 단계에 있는지가 아니라 세션이 가진
        # 것으로 판단한다: 새 연결 세션(고치는 세션 아님 — 회사 관리자의 세션인지는 경로와 _get이 본다), 작업자가 확인한 인증 주체
        # (App ID·계정 등 — 최소 식별), 인증 방식의 필수 인증 정보가 봉인돼 있음. 하나라도 없는 불완전한 세션은 저장하지 않는다
        if body.get("authentication_only") is True:
            data = row["data"]
            if (data["state"] not in {"AUTHENTICATED", "LISTED", "CHECKED", "SELECTED", "FAILED"}
                    or data.get("authentication", {}).get("status") != "GRANTED" or data.get("editing")
                    or not data["authentication"].get("subject") or not _credential_sealed(data)):
                raise onboarding_model.OnboardingError("ONBOARDING_AUTHENTICATION_ONLY_UNAVAILABLE", FailureReason.CONFLICT)
            if set(body) - {"browser_key", "expected_revision", "name", "authentication_only"}:
                raise onboarding_model.OnboardingError("ONBOARDING_AUTHENTICATION_ONLY_INVALID")
            name = body.get("name")
            if not isinstance(name, str) or not onboarding_model.DISPLAY_TEXT.fullmatch(name.strip()):
                raise onboarding_model.OnboardingError("NAME_INVALID")
            # 인증만 한 자격증명 소유자에는 승인된 수집 대상·자식·범위·일정·권한 기록이 없다. 켜려면 여전히 새로 묶은
            # 세션과 아래의 일반 대상·접근 확인이 필요하다
            candidate = {k: data[k] for k in ("provider", "edition", "auth_method", "secret_refs", "target")}
            candidate.update(name=name.strip(), purposes=[], plans={}, status="CHECKED",
                             checks={"authentication_only": True, "checked_at": _now().isoformat()})
            record = ProviderConnectionStore(bound).create(candidate, actor)
            service.audit(bound, record["id"], actor, "PROVIDER_CONNECTION_AUTHENTICATED", record["provider"])
            _oauth_connected(bound, data, record["id"], actor)
            SessionStore(bound).save(row, {"state": "COMPLETED", "connection_id": str(record["id"])})
            _audit(bound, row, "ONBOARDING_COMPLETED")
            return service.view(bound, record)
        if row["data"]["state"] != "SELECTED":
            raise onboarding_model.OnboardingError("ONBOARDING_REVIEW_REQUIRED", FailureReason.CONFLICT)
        # 2. 주기 검사
        schedules = body.get("schedules", {})
        if not isinstance(schedules, dict) or set(schedules) - set(row["data"]["purposes"]):
            raise onboarding_model.OnboardingError("ONBOARDING_SCHEDULE_INVALID")
        # 새 범위가 SaaS·클라우드가 알려 줄 때 바뀐 것을 스캔할지(없으면 SaaS·클라우드가 할 수 있는 곳에서는 스캔한다)
        if not isinstance(body.get("change_scans", True), bool):
            raise onboarding_model.OnboardingError("ONBOARDING_CHANGE_SCANS_INVALID")
        plans = {p: dict(plan) for p, plan in row["data"]["plans"].items()}
        descriptor = catalog.descriptor(row["data"]["provider"])
        for purpose, selected in schedules.items():
            # 원래의 숫자 하나가 기본 주기다. 맵이면 SaaS·클라우드가 같은 마지막 검토에서 따로 정하는 주기들을 보일 수 있다
            chosen = selected if isinstance(selected, dict) else {"schedule_minutes": selected}
            roots = targets.records_of(_candidate(row["data"]), purpose)
            fields = {f["name"]: f for f in catalog.schedule_fields(descriptor["provider"], purpose)
                      if (not f.get("editions") or row["data"]["edition"] in f["editions"])
                      and any(catalog.applies(f, root["target"]) for root in roots)}
            for name, minutes in chosen.items():
                field = fields.get(name)
                exposure = purpose == "exposure" and name in {"schedule_minutes", "full_scan_minutes"}
                full = exposure and name == "full_scan_minutes"
                if full and minutes is None:
                    continue  # 설치 기본값(스캔할 때가 됐을 때의 값)을 쓴다
                if minutes is None and field is not None and "default" not in field and not field.get("required"):
                    plans[purpose].pop(name, None)
                    continue
                if (not exposure and field is None or type(minutes) is not int
                        or minutes != 0 and not (SCAN_FULL_MIN_MINUTES if full else SCAN_SCHEDULE_MIN_MINUTES) <= minutes <= (SCAN_FULL_MAX_MINUTES if full else SCAN_SCHEDULE_MAX_MINUTES if exposure else field.get("max", ONBOARDING_DEFAULT_MAX_SCHEDULE_MINUTES))):
                    raise onboarding_model.OnboardingError("ONBOARDING_SCHEDULE_INVALID")
                if field is not None:
                    plans[purpose][name] = onboarding_model.field_value(field, minutes)
        # 3. 권한·SaaS·클라우드 준비 확인
        # 주기를 바꿔도 SaaS·클라우드 접근은 바뀌지 않는다. 기존 권한 관문은 선언한 주기만 무시하고, 대상·값 읽기 선택은 모두
        # 고정된 채로 둔다
        row = {**row, "data": {**row["data"], "plans": plans}}
        candidate = _candidate(row["data"])
        permissions.require(candidate, row["data"]["plans"])
        name = body.get("name")
        if not isinstance(name, str) or not onboarding_model.DISPLAY_TEXT.fullmatch(name.strip()):
            raise onboarding_model.OnboardingError("NAME_INVALID")
        candidate["name"] = name.strip()
        module = catalog.module(candidate["provider"])
        for root in targets.records_of(candidate):
            ready = getattr(module, "ready", None)
            if callable(ready):
                ready(bound, settings, root)
        # 4. 연결 만들기(편집이면 대상 바꾸기)
        if row["data"].get("editing"):
            # 잠그고 읽는다: 작업자가 쓸 때 갱신한 GitLab OAuth 토큰 쌍(revision을 올리지 않는다)을 옛 값으로 되돌리지 않는다
            record = connection_record(bound, row["data"]["editing"], lock=True)
            if record["revision"] != row["data"]["owner_revision"]:
                raise onboarding_model.OnboardingError("PROVIDER_CONNECTION_CHANGED", FailureReason.CONFLICT)
            if record.get("checks", {}).get("authentication_only") is True and not record["plans"]:
                # 이 세션에서 더한 자격(supplement)도 이 확인을 지난 후보 그대로 옮긴다(하위 수집은 아직 없다). 세션에 없는 역할은
                # 연결 것을 둔다: GitLab OAuth 고치는 세션은 토큰 쌍 사본을 갖지 않는다(다시 연결했으면 세션의 새 쌍이 바꾼다)
                dropped = service.own_roles_of(record, _dropped(row["data"]))
                record = ProviderConnectionStore(bound).update(record["id"], record["revision"], actor,
                    **{k: candidate[k] for k in ("target", "name", "purposes", "plans", "checks", "status")},
                    secret_refs={role: ref for role, ref in {**record["secret_refs"], **candidate["secret_refs"]}.items()
                                 if role not in dropped})
                service.credential_supplemented(bound, record, row["data"].get("supplemented"), actor)
                service.credential_dropped(bound, record, _dropped(row["data"]), actor)
            else:
                # 이 세션에서 더한 자격(supplement)이 연결의 보류 기능에만 쓰일 수 있다: 그 보류 기능을 이 세션이 확인하지 않았으면 그
                # 자격 자체·연결 대상이 확인되지 않은 채 바뀐다. 바꾸지 않고 그 기능도 확인하라고 답한다(연결 인증 설정의 PUT …/credential은
                # 후보 확인이 보류 기능까지 본다)
                unchecked = [p for p in record["checks"].get("held_purposes") or [] if p not in row["data"]["plans"]]
                if row["data"].get("supplemented") and unchecked:
                    raise onboarding_model.OnboardingError(f"PERMISSION_CHECK_REQUIRED:{unchecked[0]}", FailureReason.CONFLICT)
                result = service.replace_targets(bound, settings, record, candidate, row["data"]["plans"], actor,
                                                 allow_removal=bool(row["data"].get("feature_edit")), drop=_dropped(row["data"]))
                _save_scopes(bound, row, result, actor, schedules=schedules, change_scans=body.get("change_scans", True))
                previous_held = record["checks"].get("held_purposes") or []
                if row["data"].get("feature_edit"):
                    requested = set(contracts.legacy_purposes(row["data"]["features"]))
                    previous_held = [purpose for purpose in previous_held if purpose in requested]
                result = _held(bound, settings, row, result, actor, previous_held)
                _oauth_connected(bound, row["data"], result["id"], actor)
                SessionStore(bound).save(row, {"state": "COMPLETED", "connection_id": result["id"]})
                _audit(bound, row, "ONBOARDING_COMPLETED")
                return result
        else:
            record = ProviderConnectionStore(bound).create(candidate, actor)
            service.audit(bound, record["id"], actor, "PROVIDER_CONNECTION_CREATED", record["provider"])
        prepare = getattr(module, "prepare", None)
        if callable(prepare):
            from cremore.engine.onboarding import child_record_engine as children

            selected_sources = {resource["source_key"] for resource in row["data"].get("resources", [])
                                if resource["id"] in row["data"].get("selected_resources", [])}
            for root in targets.records_of(record):
                for purpose, child in children.children_of(prepare(root)):
                    if (purpose == "exposure" and child.get("kind") == "content"
                            and _content_key(child) not in selected_sources):
                        continue
                    child_service.create(bound, settings, record, purpose, child, actor)
        result = service.activate(bound, settings, record["id"], {"purposes": row["data"]["plans"]}, actor)
        # 5. 노출 수집의 선택을 범위 프로필로 승인
        _save_scopes(bound, row, result, actor, schedules=schedules, change_scans=body.get("change_scans", True))
        result = _held(bound, settings, row, result, actor)
        _oauth_connected(bound, row["data"], result["id"], actor)
        SessionStore(bound).save(row, {"state": "COMPLETED", "connection_id": result["id"]})
        _audit(bound, row, "ONBOARDING_COMPLETED")
        return result


def _oauth_connected(repo, data, connection_id, actor) -> None:
    """이 세션이 GitLab OAuth 토큰을 교환했으면(새로 연결·다시 연결) 감사 connection.oauth_connected — 호스트만(토큰 없음)"""
    if data.get("oauth_exchanged"):
        service.audit(repo, connection_id, actor, "connection.oauth_connected", f"host={data['target']['host']}")


def _credential_sealed(data) -> bool:
    """인증 방식이 꼭 받는 칸(이 제품에 있는 것)이 있으면 그 주 자격증명이 세션에 봉인돼 있는지"""
    method = service.auth_method(data["provider"], [], data["auth_method"], data["edition"])
    required = any(not field.get("optional") for field in method.get("fields") or []
                   if not field.get("editions") or data["edition"] in field["editions"])
    return not required or "credential" in (data.get("secret_refs") or {})


def _held(repo, settings, row, result, actor, previous=()):
    """권한이 모자라 이번에 켜지 못한 핵심 기능(과 previous — 고치는 연결이 갖고 있던 보류, 첫 수집 저장이면 그 인증의
    핵심 기능)을 저장한 연결의 보류로 남긴다: 연동 현황이 그 까닭을 계속 보이고, 권한이 확인되면 켜진다(service.hold).
    이미 켠 기능은 hold가 건너뛴다. 보류할 것이 없으면 result 그대로"""
    held = [*previous, *(row["data"].get("held_purposes") or [])]
    return {**result, **service.hold(repo, settings, result["id"], held, actor)} if held else result


def _save_scopes(repo, row, result, actor, *, schedules=None, change_scans=True):
    """노출 자식마다 선택을 범위 프로필로 승인한다. 새 프로필은 SaaS·클라우드가 알려 줄 수 있으면 바뀐 것을 스캔하고
    (``change_scans``로 끈다), 있던 프로필은 이름·예산·실행 설정을 지킨다"""
    from cremore.engine.model.domain_model import ScopeCatalog, ScopeProfile
    from cremore.engine.scanning import scope_engine as scope
    from cremore.engine.scanning import trigger_plan_engine as triggers
    from cremore.engine.store.catalog_store import CatalogStore

    data = row["data"]
    selected = set(data.get("selected_resources", []))
    selections = {r["resource_id"]: r for r in data.get("selected_roots", [])}
    for link in ProviderConnectionStore(repo).children(result["id"]):
        if link["kind"] not in {"content", "aws_account"} or "exposure" not in data["purposes"]:
            continue
        kind = "aws" if link["kind"] == "aws_account" else "source"
        source = (repo.get_aws_account if kind == "aws" else repo.get_connection)(uuid.UUID(link["child_id"]))
        if kind == "source" and source.status == "DISABLED":
            continue
        # 초안의 설명 키가 자식을 가리킨다. 표시 이름으로는 대상을 가리키지 않는다
        from cremore.engine.source.source_registry_engine import PROVIDERS

        key = "aws:" + source.account_id if kind == "aws" else _content_key({
            "source_type": PROVIDERS[source.provider].SOURCE_TYPE, "config": source.config})
        if kind == "source":
            evidence = data.get("source_evidence", {}).get(key)
            if not evidence or evidence.get("status") != "ACTIVE":
                raise onboarding_model.OnboardingError("AUTHENTICATION_REQUIRED", FailureReason.CONFLICT)
            source = repo.update_connection(source.id, credential_evidence=evidence, status="ACTIVE", last_verified_at=_now())
        listed = [r for r in data.get("resources", []) if r["source_key"] == key]
        remap = {r["id"]: scope.resource_id(kind, source.id, r["resource_type"], r["provider_resource_id"]) for r in listed}
        resources, roots = [], []
        for item in listed:
            projected = {k: v for k, v in item.items() if k != "source_key"}
            projected["id"] = remap[item["id"]]
            if "parent_id" in projected:
                projected["parent_id"] = remap.get(projected["parent_id"], projected["parent_id"])
            if "known_root_ids" in projected:
                projected["known_root_ids"] = [remap.get(i, i) for i in projected["known_root_ids"]]
            resources.append(projected)
            if item["id"] in selected:
                roots.append({**selections[item["id"]], "resource_id": projected["id"]})
        if not roots:
            # An inventory target can remain connected without approving any of
            # its repositories for exposure scanning.
            continue
        snapshot = str(uuid.uuid4())
        auth = scope.auth_revision(kind, source)
        CatalogStore(repo).refresh(ScopeCatalog(kind=kind, connection_id=source.id, snapshot_id=snapshot,
            auth_revision=auth, completeness=data["completeness"], refreshed_at=_now()), resources)
        existing = repo.list_scope_profiles(kind, source.id)
        if len(existing) > 1:
            raise onboarding_model.OnboardingError("ONBOARDING_MULTIPLE_SCOPES_USE_EDITOR", FailureReason.CONFLICT)
        preserved = {key: getattr(existing[0], key) for key in
            ("name", "budgets", "excluded_ids", "include_new_resources", "schedule_minutes", "full_scan_minutes",
             "event_mode")} if existing else {}
        if not existing:
            preserved = new_scope_defaults(resources, roots)
        cadence = (schedules or {}).get("exposure", {})
        cadence = cadence if isinstance(cadence, dict) else {"schedule_minutes": cadence}
        chosen = {r["resource_id"] for r in roots}
        events = change_scans and any(triggers.change_triggered(r["resource_type"]) for r in resources if r["id"] in chosen)
        fields = scope.validate_profile_input({"name": result["name"], "change_reason": "ONBOARDING_SELECTION",
            "selected_roots": roots, "catalog_snapshot_id": snapshot,
            "budgets": dict(scope.DEFAULT_BUDGET), "event_mode": "ENABLED" if events else "DISABLED",
            "schedule_minutes": data["plans"]["exposure"].get("schedule_minutes", 0), **preserved,
            **cadence})
        fields.pop("expected_version")
        if row["data"].get("editing") and {str(p.id): p.version for p in existing} != row["data"]["profile_versions"].get(str(source.id), {}):
            raise onboarding_model.OnboardingError("SCOPE_VERSION_CONFLICT", FailureReason.CONFLICT)
        if existing:
            current = existing[0]
            saved = repo.update_scope_profile(current.id, expected_version=current.version, version=current.version + 1,
                state="PAUSED" if current.state == "PAUSED" else "READY", auth_revision=auth, approved_by=actor, approved_at=_now(), **fields)
            if saved is None:
                raise onboarding_model.OnboardingError("SCOPE_VERSION_CONFLICT", FailureReason.CONFLICT)
        else:
            repo.create_scope_profile(ScopeProfile(kind=kind, connection_id=source.id, state="READY",
                auth_revision=auth, approved_by=actor, approved_at=_now(), **fields))
        service.audit(repo, result["id"], actor, "ONBOARDING_SCOPE_APPROVED", str(source.id))


def new_scope_defaults(resources: list[dict], roots: list[dict]) -> dict:
    """
    새로 만드는 범위의 새 리소스 설정: 앞으로 생기는 저장소·프로젝트·버킷도 읽고(기본 켬), 지금 목록에서 고르지 않은 것은
    끈 것으로 두어 승인한 선택 밖을 읽지 않는다. 새 리소스가 없는 종류(Notion)는 빈 dict(저장 기본값 그대로).
    이미 승인한 범위는 이 함수를 쓰지 않는다(저장된 값 그대로, 관리자가 켠다)

    Args:
        resources: 이 범위의 목록 항목(카탈로그 리소스)
        roots: 고른 루트(resource_id)

    Returns:
        dict: include_new_resources·excluded_ids, 또는 빈 dict
    """
    from cremore.engine.scanning import scope_engine as scope

    if not any(r.get("resource_type") in scope.NEW_RESOURCE_TYPES for r in resources):
        return {}
    chosen = {r["resource_id"] for r in roots}
    return {"include_new_resources": True, "excluded_ids": sorted(
        r["id"] for r in resources
        if r.get("resource_type") in scope.NEW_RESOURCE_TYPES and r["id"] not in chosen and scope.selectable(r))}


def _content_key(child):
    """콘텐츠 자식의 대상 키 (소스 종류와 좌표 설정의 target_id)"""
    from cremore.engine.onboarding.child_record_engine import content_coordinate
    from cremore.engine.source.source_registry_engine import BY_SOURCE

    return targets.target_id({"source_type": child["source_type"],
        "config": content_coordinate(BY_SOURCE[child["source_type"]], child.get("config") or {})})


def _existing_selection(repo, data):
    """이미 승인된 선택을 이 초안의 리소스 ID로 바꾼다 (목록에 없으면 ONBOARDING_EXISTING_SCOPE_NOT_LISTED)"""
    from cremore.engine.scanning import scope_engine as scope
    from cremore.engine.source.source_registry_engine import PROVIDERS

    selected = []
    for link in ProviderConnectionStore(repo).children(data["editing"]):
        if link["kind"] == "aws_account":
            # AWS 계정의 범위(S3 버킷·EC2 서버 리전)도 미리 고른다 — 기능만 고치는 AWS 세션(edit)
            account = repo.get_aws_account(uuid.UUID(link["child_id"]))
            if account is None:
                continue
            owner, key = ("aws", account.id), "aws:" + account.account_id
        elif link["kind"] == "content":
            source = repo.get_connection(uuid.UUID(link["child_id"]))
            if source is None:
                continue
            owner = ("source", source.id)
            key = _content_key({"source_type": PROVIDERS[source.provider].SOURCE_TYPE, "config": source.config})
        else:
            continue
        listed = [r for r in data["resources"] if r["source_key"] == key]
        if not listed:
            continue
        profiles = repo.list_scope_profiles(*owner)
        if len(profiles) > 1:
            raise onboarding_model.OnboardingError("ONBOARDING_MULTIPLE_SCOPES_USE_EDITOR", FailureReason.CONFLICT)
        remap = {scope.resource_id(*owner, r["resource_type"], r["provider_resource_id"]): r["id"] for r in listed}
        # 서버 검사를 끄는 세션은 서버 리전을 나열하지 않는다 — 그 저장된 리전만 빼고(막지 않고) 나머지를 미리 고른다
        servers_off = owner[0] == "aws" and not any(r["resource_type"] == "EC2_SERVERS" for r in listed)
        if servers_off:
            from cremore.engine.aws.onboarding_engine import REGION_OPTIONS

            servers = {scope.resource_id(*owner, "EC2_SERVERS", f"{account.account_id}/{option['id']}") for option in REGION_OPTIONS}
        else:
            servers = set()
        s3_off = owner[0] == "aws" and data.get("plans", {}).get("exposure", {}).get("s3_scan") is False
        for profile in profiles:
            buckets = set()
            if s3_off:
                from cremore.engine.store.catalog_store import CatalogStore

                stored = CatalogStore(repo).selected(*owner, [r["resource_id"] for r in profile.selected_roots])
                # 나열되지 않은 루트를 S3로 추정하지 않고, 같은 계정의 저장 목록에서 유형을 확인한다.
                buckets = {r["id"] for r in stored.items if r.get("resource_type") == "S3_BUCKET"} if stored else set()
            for root in profile.selected_roots:
                if root["resource_id"] in servers or root["resource_id"] in buckets:
                    continue
                if root["resource_id"] not in remap:
                    raise onboarding_model.OnboardingError("ONBOARDING_EXISTING_SCOPE_NOT_LISTED", FailureReason.CONFLICT)
                selected.append({**root, "resource_id": remap[root["resource_id"]]})
    data.update(selected_roots=selected, selected_resources=[r["resource_id"] for r in selected])


def _end(repo, row, state):
    """세션을 끝 상태로 두고 감사 행을 남긴다"""
    row = SessionStore(repo).save(row, {"state": state})
    _audit(repo, row, "ONBOARDING_" + state)
    return public(row)


def cancel(repo, sid, body, actor):
    """
    세션 취소 (이미 끝났으면 그대로 돌려준다)

    Args:
        repo: Repository
        sid: 세션 ID
        body: browser_key
        actor: 요청한 관리자

    Returns:
        dict: 세션의 공개 모양
    """
    with atomic(repo) as bound:
        row = _get(bound, sid, actor, body, terminal=True)
        if row["data"]["state"] in TERMINAL:
            return public(row)
        return _end(bound, row, "CANCELLED")


def expire(repo, now):
    """
    만료 시각이 지난 열린 세션을 EXPIRED로 끝낸다 (판이 충돌한 세션은 다음 회차에)

    Args:
        repo: Repository
        now: 지금 시각
    """
    for row in SessionStore(repo).expired(now):
        try:
            with atomic(repo) as bound:
                current = SessionStore(bound).get(row["id"], lock=True)
                if current and current["expires_at"] <= now and current["data"]["state"] not in TERMINAL:
                    _end(bound, current, "EXPIRED")
        except ProviderConnectionConflictError as exc:
            logger.debug("expire: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            continue


def stale(row, job, payload):
    """
    세션 작업이 맡은 판·상태가 아닌지 (작업자가 SaaS·클라우드를 부르기 전에 본다)

    Args:
        row: 세션 행 (없으면 None)
        job: 작업
        payload: 작업 payload (onboarding_session_id·revision)

    Returns:
        bool: 세션이 없거나, 판·상태·작업 ID가 다르면 True
    """
    return (row is None or row["revision"] != payload["revision"] or row["data"]["state"] != "WORKING"
            or row["data"].get("job_id") != str(job.id))


def session_limits(row, candidate=None):
    """
    세션 작업 하나의 요청 수·초 상한

    권한 확인(inspect)은 SaaS·클라우드가 답한 만큼(계정·리전 수) 호출과 초(호출마다 ONBOARDING_SECONDS_PER_EXTRA_REQUEST)를 더한다.
    초안이 만료되기 전에 멈춰야 처음부터 다시가 아니라 시간 한도로 답한다.

    Args:
        row: 세션 행 (expires_at)
        candidate: 권한 확인의 연결 후보 (inspect가 아니면 None)

    Returns:
        dict: {"requests", "seconds"}
    """
    limits = {"requests": ONBOARDING_JOB_MAX_REQUESTS, "seconds": ONBOARDING_JOB_MAX_SECONDS}
    if candidate is not None:
        extra = check.extra_budget(candidate)
        limits["requests"] += extra
        left = (row["expires_at"] - _now()).total_seconds() - ONBOARDING_EXPIRY_MARGIN_SECONDS
        limits["seconds"] = max(limits["seconds"], min(limits["seconds"] + extra * ONBOARDING_SECONDS_PER_EXTRA_REQUEST, left))
    return limits


def inspect_candidate(data):
    """권한 확인(inspect)에 쓰는 연결 후보 (요청한 계획을 확인 기록에 넣은 것)"""
    candidate = _candidate(data)
    candidate["checks"] = {"requested_plans": data["plans"]}
    return candidate


def apply_answer(data, action, answer, candidate=None, resources=None):
    """
    SaaS·클라우드의 답을 세션 데이터에 반영한다(DB 없음). 답의 모양 검사도 여기서 한다

    Args:
        data: 바꿀 세션 데이터
        action: authenticate·discover·inspect
        answer: provider_answer의 답
        candidate: inspect의 연결 후보
        resources: 노출 수집 리소스를 채우는 함수 (없으면 노출 용도의 권한 확인을 받지 않는다)
    """
    if action == "authenticate":
        data["authentication"] = check.clean([{"permission": "authentication", **answer}], [{"id": "authentication"}])[0]
        data["state"] = "AUTHENTICATED" if data["authentication"]["status"] == "GRANTED" else "AUTH_FAILED"
    elif action == "discover":
        found = {r["id"]: r for r in data.get("roots", [])}
        found.update({r["id"]: r for r in _roots(data, answer["roots"])})
        if len(found) > ONBOARDING_MAX_TARGETS:
            raise onboarding_model.OnboardingError("ONBOARDING_TARGET_LIMIT")
        data["roots"] = _rescoped(data, list(found.values()))
        data["previous_target_ids"] = [r["id"] for r in data["roots"] if r["target"] in data.get("previous_targets", [])]
        data["discovery_cursor"] = answer.get("cursor")
        data["completeness"] = answer["completeness"] if answer["completeness"] in {"COMPLETE", "PARTIAL"} else "PARTIAL"
        data["state"] = "LISTED"
    elif action == "inspect":
        _fill_found(data, answer["results"])
        data["checks"] = {"requested_plans": data["plans"], "results": answer["results"],
            "checked_at": _now().isoformat(), "digest": onboarding_model.check_digest(candidate), "stale": False}
        candidate["checks"] = data["checks"]
        if not permissions.blockers(candidate, data["plans"]) and "exposure" in data["purposes"]:
            if resources is None:
                raise onboarding_model.OnboardingError("AUTH_FIRST_SCOPE_NOT_SUPPORTED")
            resources(candidate)
        data["snapshot_id"] = str(uuid.uuid4())
        data["state"] = "CHECKED"
    else:
        raise onboarding_model.OnboardingError("ONBOARDING_ACTION_INVALID")


def _fill_found(data, results):
    """
    권한 확인이 찾은 값이 하나뿐이면 비운 계획 칸을 채운다(모든 SaaS·클라우드)

    칸이 ``filled_by_check``를 선언할 때만 채운다: 그 확인이 찾은 값으로 이미 읽었으므로 채운 계획이 확인한 계획이다(지문은
    채운 뒤에 만든다). 여럿이면 채우지 않는다 — 화면이 답의 ``found``에서 고르게 한다.

    Args:
        data: 세션 데이터 (plans를 바꾼다)
        results: 권한 확인 답 {용도: {items}}
    """
    descriptor = catalog.descriptor(data["provider"])
    for purpose, result in (results or {}).items():
        plan = (data.get("plans") or {}).get(purpose)
        if not isinstance(plan, dict) or not isinstance(result, dict):
            continue
        fields = {field["name"]: field for field in descriptor["purposes"].get(purpose, {}).get("plan") or []
                  if field.get("filled_by_check")}
        for item in result.get("items") or []:
            for name, values in (item.get("found") or {}).items():
                if name in fields and plan.get(name) in (None, "") and len(values) == 1:
                    plan[name] = onboarding_model.field_value(fields[name], values[0])


def finish_session(repo, row, job, data, context=None):
    """
    작업이 아직 그 세션의 것일 때만 결과를 저장하고 작업을 끝낸다 (만료됐으면 EXPIRED로 끝낸다)

    Args:
        repo: 임대를 확인한 트랜잭션에 묶인 저장소
        row: 작업이 시작할 때 본 세션 행
        job: 작업
        data: 저장할 세션 데이터
        context: 작업자의 CheckContext (게시 직전 승인 재확인 before_publish, 없으면 None)
    """
    # 완료 API도 세션→AWS 계정 순서다. 최종 승인 검증이 같은 순서로 잠금을 잡게 한다.
    current = SessionStore(repo).get(row["id"], lock=context is not None and callable(context.before_publish))
    current_job = repo.get_job(job.id)
    if (current and current["revision"] == row["revision"] and current["data"].get("state") == "WORKING"
            and current["data"].get("job_id") == str(job.id)
            and not (current_job and current_job.status in {"CANCELLED", "CANCELLING"})):
        if current["expires_at"] <= _now():
            _end(repo, current, "EXPIRED")
        else:
            if context is not None and callable(context.before_publish):
                try:
                    context.before_publish(repo)
                except LeaseLostError:
                    raise
                except Exception as exc:
                    logger.debug("run: publication approval changed", exc_info=True, extra=STACK_ONLY)
                    data.update(state="FAILED", error=check.error_code(exc), checks={}, resources=[],
                                selected_resources=[], source_evidence={}, snapshot_id=None)
            SessionStore(repo).save(current, data)
    repo.complete_job(job.id, objects=0, findings=0)


# 연결 마법사 확인 작업 한 구간에서 긴 목록 읽기에 쓰는 몫(나머지는 저장·확인 여유)
LISTING_SLICE_SHARE = 0.5


def run(worker, job, *, write_context=None, task=None):
    """
    세션 작업 하나 실행 (authenticate·discover·inspect)

    상한(session_limits)과 임대 안에서 돌고, DB 잠금을 잡은 채로 SaaS·클라우드를 부르지 않는다. 실패하면 고정 코드만 남긴다.

    Args:
        worker: 작업자
        job: 작업 (payload의 onboarding_session_id·revision·action)
        write_context: 임대를 확인하는 쓰기 트랜잭션을 여는 함수 (없으면 저장소를 그대로 쓴다)
        task: 구간을 이어서 실행할 작업 임대. 진행 중이면 True를 반환한다.
    """
    payload = job.payload
    row = SessionStore(worker.repo).get(payload["onboarding_session_id"])
    write = write_context or (lambda: nullcontext(worker.repo))
    if stale(row, job, payload):
        with write() as repo:
            repo.complete_job(job.id, objects=0, findings=0)
        return
    data = dict(row["data"])
    started, requests = time.monotonic(), 0
    limits = session_limits(row)

    def current_session(repo):
        current = SessionStore(repo).get(row["id"])
        current_job = repo.get_job(job.id)
        if (current is None or current["revision"] != row["revision"] or current["expires_at"] <= _now()
                or current["data"].get("state") != "WORKING" or current["data"].get("job_id") != str(job.id)
                or (current_job and current_job.status in {"CANCELLED", "CANCELLING"})):
            raise onboarding_model.OnboardingError("ONBOARDING_SESSION_CHANGED", FailureReason.CONFLICT)
        return current

    def alive():
        nonlocal row
        with write() as repo:
            row = current_session(repo)
        if time.monotonic() - started > limits["seconds"]:
            raise onboarding_model.OnboardingError("ONBOARDING_TIME_LIMIT")

    def before_request():
        nonlocal requests
        alive()
        requests += 1
        if requests > limits["requests"]:
            raise onboarding_model.OnboardingError("ONBOARDING_REQUEST_LIMIT")

    secrets, pending, context = {}, False, None
    try:
        alive()
        if data["provider"] not in catalog.providers():
            raise onboarding_model.OnboardingError("PROVIDER_UNKNOWN")
        module = catalog.module(data["provider"])
        guarded = data["provider"] == "github" and data["target"].get("scope") == "personal"
        if guarded:
            before_request()
        try:
            secrets = check.open_secrets(worker, data)
        finally:
            if guarded:
                alive()
        with ExitStack() as stack:
            # 기존 bounded_request가 이 클라이언트의 stream·request를 부른다. 쪽 넘김·재시도를 포함해 요청마다 예산을
            # 빼고 확인한다
            def client_factory(**kwargs):
                client = worker.http_client_factory(**kwargs)
                stack.callback(client.close)
                return check.GuardedClient(client, before_request)

            context = check.CheckContext(worker.repo, worker.settings, client_factory,
                getattr(worker, "aws_role_checker", None), getattr(worker, "aws_sessions", None), write=write,
                before_request=before_request)
            action = payload["action"]
            candidate = None
            if action == "authenticate" and data.get("oauth_code"):
                # GitLab OAuth: 승인 코드를 여기서(작업자 — 격리 설치는 수집기 역할) 한 번 교환한다. API는 GitLab에 나가지 않는다
                from cremore.service import gitlab_oauth_service

                secrets["credential"] = gitlab_oauth_service.exchange(worker, data, client_factory())
            if action == "inspect":
                candidate = inspect_candidate(data)
                if task is not None:
                    from cremore.engine.store.task_store import TaskStore

                    binding = {"version": 1, "job_id": str(job.id), "session_id": str(row["id"]),
                               "revision": row["revision"], "digest": onboarding_model.check_digest(candidate)}
                    state = deepcopy((task.get("checkpoint") or {}).get("onboarding_check") or {})
                    if state.get("binding") != binding:
                        state = {"binding": binding}
                    saved = deepcopy(state)
                    context.continuation = state

                    def save_checkpoint():
                        nonlocal row, saved
                        with write() as repo:
                            row = current_session(repo)
                            TaskStore(repo).amend_checkpoint(task["id"], task["token"], {"onboarding_check": state})
                            # 페이지나 배치 위치가 달라졌을 때만 수명을 늘린다. 반복된 대기는 초안을 살려두지 않는다.
                            if state != saved:
                                row = SessionStore(repo).renew(row, job.id, TTL)
                        saved = deepcopy(state)

                    context.save_checkpoint = save_checkpoint
                limits.update(session_limits(row, candidate))
                # 이 구간의 절반을 쓰면 긴 목록은 자리를 저장하고 멈춘다(느린 서버의 한 쪽이 남은 절반을 넘지 않게)
                context.deadline = started + limits["seconds"] * LISTING_SLICE_SHARE

            def resources(candidate):
                data["resources"], data["completeness"], data["source_evidence"] = _resources(worker, candidate, row["id"], context)
                if data.get("editing"):
                    _existing_selection(worker.repo, data)

            answer = check.provider_answer(module, data, action, secrets, context, candidate)
            apply_answer(data, action, answer, candidate, resources)
            if action == "authenticate" and _checks_on_sign_in(data):
                _check_on_sign_in(module, data, secrets, context, resources, row, limits)
        alive()
    except check.CheckPending:
        if task is None or context is None or not callable(context.save_checkpoint):
            raise
        context.save_checkpoint()
        pending = True
    except Exception as exc:  # 응답이나 토큰이 아니라 고정 코드만 남긴다
        logger.debug("run: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        data.update(state="FAILED", error=check.error_code(exc))
    finally:
        for envelope in secrets.values():
            envelope.clear()
    if pending:
        # defer는 임대를 해제하므로 fenced 트랜잭션 밖에서 실행한다.
        TaskStore(worker.repo).defer(task["id"], task["token"], check.CheckPending.code,
                                    delay_seconds=ONBOARDING_CHECK_YIELD_SECONDS)
        return True
    with write() as repo:
        finish_session(repo, row, job, data, context)


def _checks_on_sign_in(data):
    """서술자가 "연결 확인" 한 번(check_on_sign_in)을 선언했고, 기능으로 만든 세션이 방금 인증을 마쳤는가"""
    return (catalog.descriptor(data["provider"]).get("check_on_sign_in") is True and data["state"] == "AUTHENTICATED"
            and bool(data.get("features")))


def _check_on_sign_in(module, data, secrets, context, resources, row, limits):
    """
    "연결 확인" 한 번: 인증에 이어 같은 작업·예산 안에서 대상을 찾고(discover), 대상이 ONBOARDING_MAX_CHECK_TARGETS개 이하면
    모두 골라 기본 계획으로 권한 확인·리소스 목록까지 한다(CHECKED). 더 많으면 대상 목록(LISTED)에서 멈춰 화면이 고르게 한다.
    실패는 부르는 쪽(run)의 except가 FAILED와 고정 코드로 남긴다

    Args:
        module: SaaS·클라우드 onboarding 모듈
        data: 세션 데이터 (바꾼다)
        secrets: 열린 자격증명 봉투
        context: CheckContext
        resources: 노출 수집 리소스를 채우는 함수
        row: 작업이 시작할 때 본 세션 행
        limits: 이 작업의 상한(권한 확인이 더 쓰는 만큼 늘린다)
    """
    given = [p for p in contracts.legacy_purposes(data["features"])
             if p in catalog.descriptor(data["provider"])["purposes"]] or None
    data.update(purposes=_checked_purposes(data, given), held_purposes=[], plans={}, checks={}, resources=[],
                selected_targets=[], selected_resources=[], snapshot_id=None, roots=[], discovery_cursor=None)
    apply_answer(data, "discover", check.provider_answer(module, data, "discover", secrets, context))
    if len(data["roots"]) > ONBOARDING_MAX_CHECK_TARGETS:
        return
    data["selected_targets"] = sorted(root["id"] for root in data["roots"])
    base = _candidate(data)
    data["plans"] = {purpose: targets.normalize_plan(base, purpose, {}) for purpose in data["purposes"]}
    candidate = inspect_candidate(data)
    limits.update(session_limits(row, candidate))
    apply_answer(data, "inspect", check.provider_answer(module, data, "inspect", secrets, context, candidate),
                 candidate, resources)


def _roots(data, roots):
    """SaaS·클라우드가 찾은 대상을 검사해 대상 키로 정리한다 (ONBOARDING_MAX_TARGETS개까지)"""
    descriptor = catalog.descriptor(data["provider"])
    module = catalog.module(data["provider"])
    if not isinstance(roots, list) or len(roots) > ONBOARDING_MAX_TARGETS:
        raise onboarding_model.OnboardingError("ONBOARDING_TARGETS_INVALID")
    out = {}
    for root in roots:
        values = onboarding_model.validated_fields(descriptor.get("target") or [], root["target"], data["edition"])
        values = (onboarding_model.by_method(module.target, data["provider"], data["edition"], values, method=data.get("auth_method"))
                  if hasattr(module, "target") else values)
        key = targets.target_id(values)
        # 표시 이름은 길이를 제한한 메타데이터일 뿐, 대상이나 엔드포인트를 고르지 않는다
        label = str(root.get("label") or key)[:200]
        if any(ord(c) < 32 for c in label):
            label = key
        out[key] = {"id": key, "target": values, "label": label}
        if root.get("moves") is True:
            out[key]["moves"] = True  # 예전 접근 방식에서 옮겨지는 대상(AWS 역할 방식 온보딩) — 화면이 '옮김'으로 보인다
        if "purposes" in root:
            supported = root["purposes"]
            if (not isinstance(supported, list) or not supported or any(p not in data["purposes"] for p in supported)):
                raise onboarding_model.OnboardingError("ONBOARDING_TARGETS_INVALID")
            out[key]["purposes"] = sorted(set(supported))
        options = root.get("plan_options")
        if options:
            fields = {f["name"] for spec in descriptor["purposes"].values() for f in spec.get("plan") or []
                      if f["kind"] in {"list", "choices"}}
            if (not isinstance(options, dict) or set(options) - fields
                    or any(not isinstance(items, list) or len(items) > 500
                           or any(not isinstance(i, str) or not onboarding_model.LIST_ITEM.fullmatch(i) for i in items)
                           for items in options.values())):
                raise onboarding_model.OnboardingError("ONBOARDING_OPTIONS_INVALID")
            out[key]["plan_options"] = options
    return list(out.values())


def _resources(worker, record, sid, context):
    """노출 수집 자식마다 자격증명을 확인하고 스캔할 수 있는 리소스를 나열한다 (요청 예산 ONBOARDING_LISTING_MAX_REQUESTS, 항목 ONBOARDING_MAX_RESOURCES개까지)"""
    from cremore.engine.collector.collector_base_engine import RequestBudget
    from cremore.engine.model.domain_model import Connection
    from cremore.engine.scanning.catalog_dispatch_engine import list_resources
    from cremore.engine.secretstore.secret_resolver_engine import inject_secret
    from cremore.engine.source.connection_checker import job_payload_for, validate_connection
    from cremore.engine.source.source_registry_engine import BY_SOURCE

    listed, complete, evidence = [], "COMPLETE", {}
    module = catalog.module(record["provider"])
    resolver = worker.metadata_secret_resolver
    if (getattr(worker.settings, "isolated_deployment", False)
            or any(str(ref).startswith("sealed:v3:") for ref in record["secret_refs"].values())):
        from cremore.engine.secretstore.isolation_key_engine import binding_for_record

        # 이 소스는 위에서 확인한 초안에서 만든 것이라 저장된 자식이 아직 없다. 작업·봉투 머리가 아니라 그 소유자에
        # 묶는다
        resolver = resolver.bound(binding_for_record(record))
    budget = RequestBudget(limit=ONBOARDING_LISTING_MAX_REQUESTS)
    list_scope = getattr(module, "list_onboarding_scope", None)
    if callable(list_scope):
        return list_scope(record, sid, context, budget)
    for child in targets.described(module, record, "exposure", record["checks"]["requested_plans"]["exposure"]):
        if child["kind"] != "content":
            raise onboarding_model.OnboardingError("AUTH_FIRST_SCOPE_NOT_SUPPORTED")
        source_module = BY_SOURCE[child["source_type"]]
        # GitLab OAuth를 고치는 세션은 토큰 쌍 사본이 없다: 앱 Secret 역할로 연결의 지금 토큰을 쓴다(gitlab_oauth_service.TokenResolver)
        refs = record["secret_refs"]
        source = Connection(provider=source_module.PROVIDER, name=child["name"], config=child.get("config") or {},
                            secret_ref=refs.get("credential") or (refs.get("secret") if record["auth_method"] == OAUTH_METHOD else None))
        validate_connection(source)
        key = _content_key({**child, "config": source.config})
        payload = {**job_payload_for(source), "provider": source.provider, "connection_kind": "source",
                   "connection_id": str(uuid.uuid5(sid, key)), "secret_ref": source.secret_ref}
        payload = inject_secret("catalog-refresh", payload, resolver,
                                github_client_factory=context.http_client, http_client_factory=context.http_client)
        try:
            identity = source_module.check_credential(payload, http_client_factory=context.http_client)
            if identity.status != "ACTIVE":
                raise onboarding_model.OnboardingError("AUTHENTICATION_REQUIRED", FailureReason.CONFLICT)
            evidence[key] = identity.as_evidence(_now().isoformat())
            # 긴 목록(GitLab 그룹 프로젝트)은 작업 구간의 시간 안에서 읽을 만큼 읽고 자리를 이 작업의 checkpoint에 둔 뒤 다음 구간이
            # 잇는다(CheckPending — 다 읽기 전에는 목록을 내지 않는다). 구간을 저장할 수 없는 실행이면 한 번에 읽는다
            resumable = context is not None and isinstance(context.continuation, dict) and callable(context.save_checkpoint)
            progress = context.continuation.setdefault("listing", {}).setdefault(key, {}) if resumable else None
            items, completeness = list_resources(payload, http_client=context.http_client, request_budget=budget,
                                                 progress=progress, deadline=context.deadline if resumable else None)
            if completeness == "PENDING":
                context.save_checkpoint()
                raise check.CheckPending()
            listed.extend({**i, "source_key": key} for i in items)
            if len(listed) > ONBOARDING_MAX_RESOURCES:
                raise onboarding_model.OnboardingError("ONBOARDING_RESOURCE_LIMIT")
            if completeness != "COMPLETE":
                complete = "PARTIAL"
        finally:
            payload.pop("token", None)
    return listed, complete, evidence
