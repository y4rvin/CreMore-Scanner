"""SaaS·클라우드 연결과 하위 레코드의 생성·변경·활성화를 같은 호출 맥락에서 조립한다.

1. SaaS·클라우드 설명과 소유권을 검증한다.
2. 종류별 엔진을 호출하고 기존 bound 트랜잭션을 유지한다.
3. 연결 링크와 감사 기록을 함께 갱신한다.
"""

from __future__ import annotations

import json
import logging
import uuid

from cremore.engine.onboarding.child_record_engine import (
    ChildError,
    content_coordinate,
    described_children,
    secret_refs,
)
from cremore.engine.onboarding.connection_store import ProviderConnectionStore, active_plans
from cremore.utils.failure import FailureReason
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

def _released(repo, kind, child_id, connection) -> bool:
    """``connection``이 이 레코드를 가져갈 수 있는지: 주인이 없거나 자기 자신이거나, 주인이 꺼졌을 때

    Args:
        repo: 현재 작업이 사용하는 저장소.
        kind: 하위 레코드의 종류.
        child_id: 하위 레코드 ID.
        connection: 자격증명과 대상 계획을 소유한 SaaS·클라우드 연결.

    Returns:
        bool: 소유자가 없거나 같은 연결이거나 이전 소유자가 비활성이면 True.
    """
    store = ProviderConnectionStore(repo)
    owner = store.parent_of(kind, child_id)
    if owner is None or str(owner) == str(connection["id"]):
        return True
    record = store.get(owner)
    return record is None or record["status"] == "DISABLED"


def _audit(repo, target_type, target_id, actor, action, note=None):
    """감사 행을 남김 (record_finding_event)

    Args:
        repo: 현재 작업이 사용하는 저장소.
        target_type: 감사 대상의 종류.
        target_id: 감사 대상 ID.
        actor: 변경과 감사에 남길 주체.
        action: 기록할 변경 사건 이름.
        note: 가림 처리된 감사 설명.

    Returns:
        None: 현재 저장소에 감사 사건을 기록한다.
    """
    from cremore.engine.model.domain_model import FindingEvent

    repo.record_finding_event(FindingEvent(target_type=target_type, target_id=target_id, actor=actor,
                                           event_type=action, note=note))


def _content(repo, settings, connection, child, slots, actor):
    """콘텐츠 source를 만들거나 꺼진 연결의 같은 좌표 source를 넘겨받고, 자격증명 점검을 대기열에 넣음

    Args:
        repo: 현재 작업이 사용하는 저장소.
        settings: 봉인·실행 정책을 제공하는 설치 설정.
        connection: 자격증명과 대상 계획을 소유한 SaaS·클라우드 연결.
        child: SaaS·클라우드 계획이 설명한 하위 대상.
        slots: 하위 인증 슬롯과 부모 비밀 역할의 대응.
        actor: 변경과 감사에 남길 주체.

    Returns:
        tuple: 콘텐츠 연결 ID, 표시 이름, 추가 토큰(None).
    """
    from cremore.engine.model.actor_model import actor_uuid
    from cremore.engine.model.domain_model import Connection
    from cremore.engine.source.connection_checker import ConnectionValidationError as Invalid
    from cremore.engine.source.connection_checker import queue_credential_check, validate_connection
    from cremore.engine.source.source_registry_engine import BY_SOURCE

    module = BY_SOURCE.get(child.get("source_type"))
    if module is None:
        raise ChildError("CONTENT_SOURCE_UNKNOWN")
    conn = Connection(provider=module.PROVIDER, name=str(child.get("name") or connection["name"])[:120],
                      config=dict(child.get("config") or {}), secret_ref=secret_refs(connection, slots).get("secret_ref"))
    try:
        validate_connection(conn)
    except Invalid as exc:
        logger.debug("_content: handled exception", exc_info=True, extra=STACK_ONLY)
        raise ChildError(str(exc)) from None
    names = {existing.name: existing for existing in repo.list_connections() if existing.provider == conn.provider}
    # 이름은 바뀌거나 관련 없는 대상끼리 같을 수 있다. source 이력·범위는 정규화한 SaaS·클라우드 설정이 같을 때만 이어받는다
    coordinate = lambda config: {key: value for key, value in content_coordinate(module, config).items() if key != "auth_kind"}
    taken = next((existing for existing in sorted(repo.list_connections(), key=lambda row: (row.created_at, str(row.id)))
                  if existing.provider == conn.provider and coordinate(existing.config) == coordinate(conn.config)
                  and _released(repo, "content", existing.id, connection)), None)
    if taken is not None and _released(repo, "content", taken.id, connection):
        # 꺼진 연결이 스캔하던 source: 탐지 결과와 스캔 이력은 그대로 남는다
        created = repo.update_connection(taken.id, config=conn.config, secret_ref=conn.secret_ref, status="PENDING",
                                         credential_evidence=None, last_error=None, last_verified_at=None)
    else:
        if conn.name in names:
            # 켜진 연결이 이 이름의 source를 스캔하고 있으므로 이 source 이름 뒤에 번호를 붙인다
            base = conn.name[:112]
            free = next((f"{base} ({n})" for n in range(2, 100) if f"{base} ({n})" not in names), None)
            if free is None:
                raise ChildError("CONTENT_SOURCE_ALREADY_EXISTS", FailureReason.CONFLICT)
            conn = conn.model_copy(update={"name": free})
        try:
            created = repo.create_connection(conn)
        except ValueError:
            logger.debug("_content: handled exception", exc_info=True, extra=STACK_ONLY)
            raise ChildError("CONTENT_SOURCE_ALREADY_EXISTS", FailureReason.CONFLICT) from None
    queue_credential_check(repo, created, actor_uuid(actor))
    return created.id, created.name, None


def _aws_account(repo, settings, connection, child, slots, actor):
    """AWS 계정을 등록하거나 넘겨받고, 확인을 마친 스캐너 신원은 검증 결과를 기록하고 Identity Center 계정은 검증을 대기열에 넣음

    Args:
        repo: 현재 작업이 사용하는 저장소.
        settings: 봉인·실행 정책을 제공하는 설치 설정.
        connection: 자격증명과 대상 계획을 소유한 SaaS·클라우드 연결.
        child: SaaS·클라우드 계획이 설명한 하위 대상.
        slots: 하위 인증 슬롯과 부모 비밀 역할의 대응.
        actor: 변경과 감사에 남길 주체.

    Returns:
        tuple: AWS 계정 ID, 표시 이름, 추가 토큰(None).
    """
    from cremore.engine.aws import account_access_checker as aws_access
    from cremore.engine.aws.account_registration_engine import AccountRefusedError, register_account

    approved = aws_access.approval(repo, aws_access.SCANNER)
    body = dict(child.get("account") or {})
    role_draft = (connection["auth_method"] == "role" and not connection.get("plans")
                  and "role_accounts" in connection["target"].get("auth", {}))
    existing = next((a for a in repo.list_aws_accounts() if a.account_id == str(body.get("account_id", ""))), None)
    if role_draft and existing is not None:
        # 스냅숏 확인과 완료 커밋까지 행을 잠가 둔다. 그 뒤에 관리자가 끈 것을 이 이전이 덮어쓰면 안 된다
        existing = repo.get_aws_account(existing.id, for_update=True)
    discovery = None
    if role_draft:
        from cremore.engine.aws.onboarding_role_checker import registration

        discovery = registration(connection, body.get("account_id"), repo, settings)
    if existing is not None:
        moving = (connection["target"]["auth"]["role_accounts"].get(existing.account_id)
                  if role_draft and existing.access != aws_access.ROLE else None)
        _aws_account_taken(repo, connection, existing, body, moving=moving, actor=actor)
        account = repo.get_aws_account(existing.id)
    else:
        try:
            account = register_account(repo, settings, approved, body, discovery=discovery)
        except AccountRefusedError as exc:
            logger.debug("_aws_account: handled exception", exc_info=True, extra=STACK_ONLY)
            raise ChildError(exc.detail.split(":", 1)[0].strip(), exc.reason) from None
    checked_revision = connection["target"].get("auth", {}).get("scanner_approval_revision")
    if (account.access == aws_access.RUNTIME_IDENTITY or role_draft) and checked_revision is not None:
        from cremore.engine.onboarding.permission_requirement_engine import require

        require(connection, connection["checks"]["requested_plans"])
        if not aws_access.record_validation(repo, account, aws_access.SCANNER, access_revision=account.access_revision,
                approval_revision=checked_revision, current_approval_revision=(approved or {}).get("revision"),
                status="VALID", detail="SCANNER_ROLE_ASSUMED" if role_draft else "RUNTIME_IDENTITY_CONFIRMED"):
            raise ChildError("AWS_SCANNER_IDENTITY_CHANGED", FailureReason.CONFLICT)
    # Identity Center 계정은 기다릴 스택이 없으므로 바로 검증한다
    if (account.access == aws_access.SSO_PERMISSION_SET and approved is not None
            and aws_access.validation_refusal(account, aws_access.SCANNER, approved) is None):
        aws_access.queue_validation(repo, account, aws_access.SCANNER, approved["revision"],
                                    aws_access.pending_validations(repo))
    return account.id, account.name, None


def _aws_account_taken(repo, connection, account, body, *, moving=None, actor=None):
    """이미 등록된 계정을 같은 접근 방식으로 넘겨받음 (ExternalId는 그대로)

    역할 방식 온보딩이 확인한 계정이 예전 방식(이 설치의 AWS 신원·Identity Center)으로 등록돼 있으면 기록·발견·이력을
    그대로 두고 접근 방식만 확인한 역할로 옮긴다(계정 승격과 같다 — 스캐너 판이 올라 예전 검증은 무효가 된다).

    Args:
        repo: 현재 작업이 사용하는 저장소.
        connection: 자격증명과 대상 계획을 소유한 SaaS·클라우드 연결.
        account: 현재 저장된 AWS 계정.
        body: 새 소유 연결이 선언한 AWS 접근 설정.
        moving: 역할 방식 초안이 이 계정에 고정한 역할 설정(옮길 때만)
        actor: 옮기면 감사에 남길 주체

    Returns:
        tuple: 기존 ExternalId를 유지하며 인수한 계정 ID, 이름, 추가 토큰(None).
    """
    from cremore.engine.aws import account_access_checker as aws_access
    from cremore.engine.aws.onboarding_role_checker import MOVABLE_ACCESS

    if not _released(repo, "aws_account", account.id, connection):
        raise ChildError("ACCOUNT_ALREADY_REGISTERED", FailureReason.CONFLICT)
    access = body.get("access") or aws_access.ROLE
    wanted = body.get("sso_role_name")
    if moving and account.access in MOVABLE_ACCESS and access == aws_access.ROLE:
        changes = {"access": aws_access.ROLE, "sso_role_name": None, "scanner_role_arn": moving["scanner_role_arn"],
                   "external_id": moving["external_id"], "enabled": True,
                   # 할당 스윕이 이 기록을 더 소유하지 않게 한다(계정 승격과 같다)
                   **({"source": "MANUAL"} if account.source == "SSO" else {})}
        if body.get("environment"):
            changes["environment"] = str(body["environment"])
        moved = repo.update_aws_account(account.id, **aws_access.access_changes(account, changes))
        _audit(repo, "aws_account", account.id, actor, "AWS_ACCOUNT_ACCESS_MOVED_TO_ROLE",
               f"{account.access} -> ROLE by PROVIDER_CONNECTION {connection['id']}")
        return moved.id, moved.name, None
    if account.access != access or (wanted and account.sso_role_name != wanted):
        # 접근 방식이 다르면 신뢰 관계가 다르다. 그 변경은 계정 화면에서 의도적으로 한다
        raise ChildError("ACCOUNT_REGISTERED_WITH_ANOTHER_ACCESS", FailureReason.CONFLICT)
    changes = {"enabled": True}
    if body.get("environment"):
        changes["environment"] = str(body["environment"])
    account = repo.update_aws_account(account.id, **changes)
    return account.id, account.name, None


def _collection(repo, connection, child, slots, actor, *, schema):
    """schema 1·2 수집을 만들고 같은 트랜잭션에 감사 행을 남김 (수집기 토큰도 돌려준다)

    Args:
        repo: 현재 작업이 사용하는 저장소.
        connection: 자격증명과 대상 계획을 소유한 SaaS·클라우드 연결.
        child: SaaS·클라우드 계획이 설명한 하위 대상.
        slots: 하위 인증 슬롯과 부모 비밀 역할의 대응.
        actor: 변경과 감사에 남길 주체.
        schema: 생성할 수집 계약 버전.

    Returns:
        tuple: 수집 연결 ID, 이름, 새로 발급한 토큰(기존 연결이면 None).
    """
    from cremore.engine.coverage.coverage_error import CoverageError
    from cremore.engine.store.transaction import bind_repository

    if schema == 2:
        from cremore.engine.coverage.metadata_model import MetadataConnectionSpec as Spec
        from cremore.engine.coverage.metadata_store import MetadataStore as Store
        from cremore.engine.coverage.provider_registry_engine import validate_spec
    else:
        from cremore.engine.coverage.coverage_model import ConnectionSpec as Spec
        from cremore.engine.coverage.coverage_store import CoverageStore as Store

        def validate_spec(_spec):
            return None
    try:
        spec = Spec.model_validate({**dict(child.get("spec") or {}),
                                    **({"secret_refs": secret_refs(connection, slots)} if schema == 2 else {})})
        validate_spec(spec)
    except (ValueError, CoverageError) as exc:
        logger.debug("_collection: handled exception", exc_info=True, extra=STACK_ONLY)
        raise ChildError(getattr(exc, "code", None) or "COLLECTION_SPEC_INVALID") from None
    store = Store(repo)
    with store.transaction() as conn:
        bound = bind_repository(repo, conn)
        try:
            row, token = Store(bound).create(spec, actor)
        except CoverageError as exc:
            logger.debug("_collection: handled exception", exc_info=True, extra=STACK_ONLY)
            raise ChildError(str(exc), FailureReason.CONFLICT) from None
        _audit(bound, "coverage_connection", row["id"], actor,
               "METADATA_CONNECTION_CREATED" if schema == 2 else "COVERAGE_CONNECTION_CREATED",
               "PROVIDER_CONNECTION " + str(connection["id"]))
    return row["id"], spec.name, token


def _aws_inventory(repo, settings, connection, child, slots, actor):
    """AWS 계정의 인벤토리 수집(IAM, 설정에 따라 CloudTrail)을 만들거나 찾음 (각각 coverage로 잇는다)

    Args:
        repo: 현재 작업이 사용하는 저장소.
        settings: 봉인·실행 정책을 제공하는 설치 설정.
        connection: 자격증명과 대상 계획을 소유한 SaaS·클라우드 연결.
        child: SaaS·클라우드 계획이 설명한 하위 대상.
        slots: 하위 인증 슬롯과 부모 비밀 역할의 대응.
        actor: 변경과 감사에 남길 주체.

    Returns:
        list[tuple]: 수집 ID, 이름, 토큰(None), 하위 종류(coverage)의 목록.
    """
    from cremore.engine.aws.inventory_schedule_store import (
        ensure_aws_inventory_connections,
        ensure_iam_connection,
    )

    account = next((a for a in repo.list_aws_accounts() if a.account_id == child.get("account_id")), None)
    if account is None:
        raise ChildError("AWS_ACCOUNT_NOT_REGISTERED")
    rows = ([ensure_iam_connection(repo, account, actor)] if child.get("iam_only") else
            ensure_aws_inventory_connections(repo, account, actor))
    return [(row["id"], row["spec"].get("name"), None, "coverage") for row in rows]


_CREATORS = {
    "content": _content,
    "aws_account": _aws_account,
    "metadata": lambda repo, settings, connection, child, slots, actor: _collection(
        repo, connection, child, slots, actor, schema=2),
    "coverage": lambda repo, settings, connection, child, slots, actor: _collection(
        repo, connection, child, slots, actor, schema=1),
    "aws_inventory": _aws_inventory,
}

_COLLECTIONS = ("metadata", "coverage")


def create(repo, settings, connection, purpose, child, actor) -> list[dict]:
    """
    SaaS·클라우드가 설명한 레코드를 만들고 ``connection``에 이음

    꺼진 SaaS·클라우드 연결이 소유한 레코드는 이 연결로 옮기고, 켜진 연결이 소유한 레코드는 거절한다.

    1. 종류(kind)별 생성기로 레코드를 만들거나 넘겨받음
    2. 만든 레코드마다 소유 연결에 잇기
        2-1. 주인이 없으면 새로 이음
        2-2. 꺼진 연결이 주인이면 이 연결로 옮기고 감사 행을 남김 (켜진 다른 연결이 주인이면 거절)
    3. 레코드마다 응답 행(수집기 토큰은 한 번만)을 모음

    Args:
        repo: 저장소
        settings: 설정
        connection: SaaS·클라우드 연결 레코드
        purpose: 용도
        child: SaaS·클라우드가 설명한 레코드 (kind·secret_slots와 종류별 필드)
        actor: 요청한 사람

    Returns:
        list[dict]: 레코드마다 kind·id·purpose·name. ``collector_token``은 고객 환경에서 실행 결과가 오는 수집에 한 번만
        들어 있다

    Raises:
        ChildError: CHILD_KIND_UNKNOWN·RECORD_OWNED_BY_ANOTHER_CONNECTION(409) 또는 종류별 생성 오류
    """
    kind = child.get("kind")
    creator = _CREATORS.get(kind)
    if creator is None:
        raise ChildError("CHILD_KIND_UNKNOWN")
    slots = dict(child.get("secret_slots") or {})
    # 1. 종류별 생성
    made = creator(repo, settings, connection, child, slots, actor)
    store, out = ProviderConnectionStore(repo), []
    for child_id, name, token, *linked in made if isinstance(made, list) else [made]:
        # 2. 소유 연결에 잇기
        link_kind = linked[0] if linked else kind
        owner = store.parent_of(link_kind, child_id)
        if owner is None:
            # 2-1. 주인이 없음
            store.link(connection["id"], purpose, link_kind, child_id, slots)
        elif str(owner) != str(connection["id"]):
            # 2-2. 다른 연결이 주인: 꺼졌을 때만 넘겨받는다
            if not _released(repo, link_kind, child_id, connection):
                raise ChildError("RECORD_OWNED_BY_ANOTHER_CONNECTION", FailureReason.CONFLICT)
            store.relink(connection["id"], purpose, link_kind, child_id, slots)
            _audit(repo, "provider_connection", connection["id"], actor, "PROVIDER_CONNECTION_RECORD_TAKEN_OVER",
                   f"{link_kind} {child_id} from {owner}")
        # 3. 응답 행
        row ={"kind": link_kind, "id": str(child_id), "purpose": purpose, "name": name}
        if token and child.get("collector_token"):
            row["collector_token"] = token
        out.append(row)
    return out


def repoint(repo, connection, actor) -> list[str]:
    """
    소유한 레코드를 모두 SaaS·클라우드 연결의 현재 자격증명으로 다시 가리킴

    콘텐츠 source는 자격증명을 처음 넣었을 때처럼 PENDING으로 돌아가 새 자격증명 점검을 대기열에 넣고(꺼진 source는
    꺼진 채로), 수집은 다음 실행부터 새 참조를 쓴다.

    Args:
        repo: 저장소
        connection: SaaS·클라우드 연결 레코드
        actor: 요청한 사람

    Returns:
        list[str]: 바꾸지 못한 레코드 ID (없어졌거나 동시에 바뀜)
    """
    from cremore.engine.coverage.coverage_error import CoverageError
    from cremore.engine.coverage.coverage_store import CoverageStore
    from cremore.engine.model.actor_model import actor_uuid
    from cremore.engine.source.connection_checker import queue_credential_check

    failed = []
    for link in ProviderConnectionStore(repo).children(connection["id"]):
        refs = secret_refs(connection, link["secret_slots"])
        if not link["secret_slots"]:
            continue
        child_id = uuid.UUID(link["child_id"])
        if link["kind"] == "content":
            source = repo.get_connection(child_id)
            if source is None:
                failed.append(link["child_id"])
                continue
            state = "DISABLED" if source.status == "DISABLED" else "PENDING"
            updated = repo.update_connection(child_id, expected_status=source.status,
                                             secret_ref=refs.get("secret_ref"), status=state,
                                             credential_evidence=None, last_error=None, last_verified_at=None)
            if updated is None:
                failed.append(link["child_id"])
            elif state != "DISABLED":
                queue_credential_check(repo, updated, actor_uuid(actor))
            continue
        store = CoverageStore(repo)
        row = store.get(child_id)
        if row is None:
            failed.append(link["child_id"])
            continue
        if (row["spec"].get("secret_refs") or {}) == refs:
            # 참조가 같다(다른 레코드가 쓰는 선택 토큰이 더해졌을 뿐): 새 revision은 이 레코드의 현재 근거를 오래된
            # 것처럼 보이게 할 뿐이다(cremore.engine.coverage.metadata_correlation_engine)
            continue
        spec_type = _spec_type(row)
        try:
            spec = spec_type.model_validate({**row["spec"], "secret_refs": refs})
            store.change(child_id, row["revision"], actor, spec=spec)
        except (ValueError, CoverageError) as exc:
            logger.warning("repoint: child %s not updated: %s", link["child_id"], type(exc).__name__,
                           exc_info=True, extra=STACK_ONLY)
            failed.append(link["child_id"])
    return failed


def _identity(child, purpose):
    """수집의 영속 식별 키: (종류, SaaS·클라우드, 식별 용도, 바뀌지 않는 대상 좌표 JSON)

    Args:
        child: SaaS·클라우드 계획이 설명한 하위 대상.
        purpose: SaaS·클라우드 연결에서 선택한 기능 용도.

    Returns:
        tuple: 종류·SaaS·클라우드·용도·고정 좌표로 만든 식별 키.
    """
    from cremore.engine.onboarding import connection_catalog_engine as catalog

    spec = child.get("spec") or {}
    provider = spec.get("provider")
    if provider in catalog.providers():
        identity = getattr(catalog.module(provider), "collection_identity_purpose", None)
        if callable(identity):
            purpose = identity(spec, purpose)
    if spec.get("schema_version") == 2:
        target = {key: spec.get(key) for key in ("origin", "edition", "scopes")}
        target["scopes"] = sorted(target["scopes"] or [], key=lambda s: json.dumps(s, sort_keys=True))
    else:
        target = {key: spec.get(key) or "" for key in ("account_id", "endpoint")}
        target["mounts"] = sorted(m.get("name", "") for m in spec.get("mounts") or [])
    return child.get("kind"), spec.get("provider"), purpose, json.dumps(target, sort_keys=True)


def _apply_change(stored, before, after):
    """``before``에서 ``after``로 바뀐 것만 ``stored``에 적용

    새 계획이 뺀 키는 지우고, 더하거나 바꾼 키는 넣고, 두 계획 모두 말하지 않는 키(나중에 정한 것, 예: 고른 조직)는
    남긴다. 객체(options)는 한 단계 아래로 비교한다.

    Args:
        stored: 현재 저장된 설정.
        before: 변경 전 선언 설정.
        after: 변경 후 선언 설정.

    Returns:
        dict: 선언에서 바뀐 부분만 반영한 저장 설정.
    """
    out = dict(stored)
    for key in set(before) | set(after):
        old, new = before.get(key), after.get(key)
        if old == new:
            continue
        if isinstance(old, dict) and isinstance(new, dict) and isinstance(out.get(key), dict):
            out[key] = _apply_change(out[key], old, new)
        elif key in after:
            out[key] = new
        else:
            out.pop(key, None)
    return out


def _named(stored, desired):
    """``stored``에서 ``desired``가 말하는 키만 남김 (객체는 한 단계씩 아래로)

    Args:
        stored: 현재 저장된 설정.
        desired: 남겨야 할 키를 정의한 선언 설정.

    Returns:
        dict: 선언이 소유한 키만 남긴 저장 설정.
    """
    return {key: _named(stored[key], value) if isinstance(value, dict) and isinstance(stored.get(key), dict)
            else stored.get(key) for key, value in desired.items()}


def update(repo, settings, connection, before, after, actor) -> list[dict]:
    """
    바뀐 계획을 ``connection``이 소유한 수집에 적용 (다음 실행부터)

    ``before``·``after``는 이전·새 계획에 대해 ``children()``이 설명하는 것이다. 둘 다 설명하는 수집은 그 사이의 변경만
    받고, 만든 뒤에 정한 것과 실행 여부는 남는다. 바뀐 자격증명 칸은 현재 참조를 받는다. 새 계획만 설명하는 수집은
    만들거나 그 설명으로 다시 켜고, 이전 계획만 설명하는 수집은 끄기만 하고 지우지 않는다. 둘 다 설명하지 않는 수집(AWS
    계정의 인벤토리)과 다른 레코드는 그대로 둔다. 수집은 SaaS·클라우드와 바뀌지 않는 대상 좌표로 식별한다.

    ``before``가 None이면 계획이나 자격증명에서 나온 기능이 바뀌었을 때 ``after``를 저장된 것에 다시 적용한다: ``after``가
    말하는 키와 현재 자격증명 참조는 모두 넣고, 그 밖의 값과 멈춤은 남기며, 아무것도 끄지 않는다.

    Args:
        repo: 저장소
        settings: 설정
        connection: SaaS·클라우드 연결 레코드
        before: 이전 계획의 (용도, 설명) 목록 또는 None
        after: 새 계획의 (용도, 설명) 목록
        actor: 요청한 사람

    Returns:
        list[dict]: 만들거나 바꾸거나 끈 레코드

    Raises:
        ChildError: COLLECTION_TARGET_AMBIGUOUS(409)·COLLECTION_SPEC_INVALID 또는 수집 변경 충돌(409)
    """
    from cremore.engine.coverage.coverage_error import CoverageError
    from cremore.engine.coverage.coverage_store import CoverageStore
    from cremore.engine.coverage.provider_registry_engine import validate_spec

    collections = CoverageStore(repo)
    owned = {}
    for link in ProviderConnectionStore(repo).children(connection["id"]):
        if link["kind"] in _COLLECTIONS:
            row = collections.get(uuid.UUID(link["child_id"]))
            if row is not None:
                key = _identity({"kind": link["kind"], "spec": row["spec"]}, link["purpose"])
                if key in owned:
                    raise ChildError("COLLECTION_TARGET_AMBIGUOUS", FailureReason.CONFLICT)
                owned[key] = (link, row)
    old = {_identity(child, purpose): child for purpose, child in before or [] if child.get("kind") in _COLLECTIONS}
    new = {_identity(child, purpose): (purpose, child) for purpose, child in after if child.get("kind") in _COLLECTIONS}
    changed = []

    def changed_one(link, row, action, **extra):
        _audit(repo, "coverage_connection", row["id"], actor, action, "PROVIDER_CONNECTION " + str(connection["id"]))
        changed.append({"kind": link["kind"], "id": str(row["id"]), "purpose": link["purpose"],
                        "name": row["spec"].get("name"), **extra})

    for key, (purpose, child) in new.items():
        if key not in owned:
            changed.extend(create(repo, settings, connection, purpose, child, actor))
            continue
        link, row = owned[key]
        slots = child.get("secret_slots") or {}
        if link["purpose"] != purpose or link["secret_slots"] != slots:
            ProviderConnectionStore(repo).relink(connection["id"], purpose, link["kind"], row["id"], slots)
            link = {**link, "purpose": purpose}
        kept = _wanted_collection(link, row, after if before is None else before)  # 예전 AWS 인벤토리도 포함, 명시적인 멈춤은 지킨다
        desired = child.get("spec") or {}
        previous = _named(row["spec"], desired) if before is None else old.get(key, {}).get("spec") or {}
        spec = _apply_change(row["spec"], previous, desired)
        if row["spec"].get("schema_version") == 2 and (before is None or link["secret_slots"] != slots):
            spec["secret_refs"] = secret_refs(connection, slots)
        if desired.get("schedule_source") == "connection" and previous.get("schedule_minutes") != desired.get("schedule_minutes"):
            spec["schedule_source"] = "connection"
        try:
            typed = _spec_type(row).model_validate(spec)
        except ValueError:
            logger.debug("update: handled exception", exc_info=True, extra=STACK_ONLY)
            raise ChildError("COLLECTION_SPEC_INVALID") from None
        if typed.model_dump() == row["spec"] and (kept or row["enabled"]):
            continue
        try:
            if row["spec"].get("schema_version") == 2:
                validate_spec(typed)
            row, _token = collections.change(row["id"], row["revision"], actor, spec=typed,
                                             enabled=None if kept else True)
        except CoverageError as exc:
            logger.debug("update: handled exception", exc_info=True, extra=STACK_ONLY)
            raise ChildError(str(exc), FailureReason.CONFLICT) from None
        changed_one(link, row, "COLLECTION_PLAN_CHANGED", enabled=row["enabled"])
    for key, (link, row) in owned.items():
        if key in old and not _wanted_collection(link, row, after) and row["enabled"]:
            try:
                row, _token = collections.change(row["id"], row["revision"], actor, enabled=False)
            except CoverageError as exc:
                logger.debug("update: handled exception", exc_info=True, extra=STACK_ONLY)
                raise ChildError(str(exc), FailureReason.CONFLICT) from None
            changed_one(link, row, "COLLECTION_TURNED_OFF_BY_PLAN", enabled=False)
    return changed


def _spec_type(row):
    """수집 행의 spec 모델 (schema 2면 MetadataConnectionSpec, 아니면 ConnectionSpec)

    Args:
        row: 저장된 수집 연결 행.

    Returns:
        type: 해당 schema 버전의 수집 spec 모델.
    """
    if row["spec"].get("schema_version") == 2:
        from cremore.engine.coverage.metadata_model import MetadataConnectionSpec

        return MetadataConnectionSpec
    from cremore.engine.coverage.coverage_model import ConnectionSpec

    return ConnectionSpec


def reconcile_features(repo, settings, before, after, actor):
    """
    기능 스위치 하나가 바꾼 능력만 맞춤

    Args:
        repo: 저장소
        settings: 설정
        before: 바뀌기 전 SaaS·클라우드 연결 레코드
        after: 바뀐 뒤 SaaS·클라우드 연결 레코드
        actor: 요청한 사람

    Returns:
        list[dict]: 바뀐 레코드, 연결이 꺼졌으면 빈 목록
    """
    from cremore.engine.coverage.coverage_store import CoverageStore
    from cremore.engine.onboarding import connection_catalog_engine as catalog

    if after["status"] == "DISABLED":
        return []
    old, new = active_plans(before), active_plans(after)
    module = catalog.module(after["provider"])
    described_before = described_children(module, before, old)
    described_after = described_children(module, after, new)
    if after["provider"] != "aws":
        if ("exposure" in old) != ("exposure" in new):
            return reconcile_targets(repo, settings, after, described_before, described_after, actor)
        return update(repo, settings, after, described_before, described_after, actor)
    changed = update(repo, settings, after, described_before, described_after, actor)
    # AWS 계정 하나가 모든 기능에 스캐너 신원을 준다. 노출만 멈춘다고 그 계정을 거친 metadata·인벤토리 접근까지 멈추면
    # 안 된다
    for link in ProviderConnectionStore(repo).children(after["id"]):
        cid = uuid.UUID(link["child_id"])
        if link["kind"] == "aws_account":
            account = repo.get_aws_account(cid)
            if account is None:
                raise ChildError("AWS_ACCOUNT_NOT_REGISTERED", FailureReason.CONFLICT)
        elif link["purpose"] == "inventory" and ("inventory" in old) != ("inventory" in new):
            store = CoverageStore(repo)
            row = store.get(cid)
            if row is None:
                raise ChildError("COLLECTION_NOT_FOUND", FailureReason.CONFLICT)
            desired = "inventory" in new and _wanted_collection(link, row, described_after)
            if row["enabled"] != desired:
                store.change(cid, row["revision"], actor, enabled=desired)
                changed.append({"kind": link["kind"], "id": str(cid), "purpose": link["purpose"], "enabled": desired})
    return changed


def _wanted_collection(link, row, described):
    """설명 목록이 이 수집을 원하는지 (같은 식별 키, 또는 그 계정의 aws_inventory 설명)

    Args:
        link: 부모와 하위 수집의 연결 행.
        row: 저장된 수집 연결 행.
        described: SaaS·클라우드가 선언한 하위 대상 목록.

    Returns:
        bool: 선언 목록이 현재 수집을 계속 포함하면 True.
    """
    key = _identity({"kind": link["kind"], "spec": row["spec"]}, link["purpose"])
    if key in {_identity(child, purpose) for purpose, child in described if child["kind"] in _COLLECTIONS}:
        return True
    return any(child["kind"] == "aws_inventory" and child["account_id"] == row["spec"].get("account_id")
               and row["spec"].get("provider") in ({"aws_iam"} if child.get("iam_only") else {"aws_iam", "aws_cloudtrail"})
               for _purpose, child in described)


def reconcile_targets(repo, settings, connection, before, after, actor):
    """
    고른 루트를 맞춤 (source 이력·승인 기록은 지우지 않는다)

    새 설명에 없는 수집은 끄고, 콘텐츠 source는 같은 좌표면 다시 쓰고(설정이 바뀌었으면 새 점검), 없으면 만들고, 이전
    설명에만 있던 source는 끈다.

    Args:
        repo: 저장소
        settings: 설정
        connection: SaaS·클라우드 연결 레코드
        before: 이전 (용도, 설명) 목록
        after: 새 (용도, 설명) 목록
        actor: 요청한 사람

    Returns:
        list[dict]: 만들거나 바꾸거나 끈 레코드

    Raises:
        ChildError: TARGET_EDIT_NOT_SUPPORTED 또는 수집 변경 충돌(409)
    """
    from cremore.engine.coverage.coverage_error import CoverageError
    from cremore.engine.coverage.coverage_store import CoverageStore
    from cremore.engine.model.actor_model import actor_uuid
    from cremore.engine.source.connection_checker import queue_credential_check
    from cremore.engine.source.source_registry_engine import BY_SOURCE, PROVIDERS

    changed = update(repo, settings, connection, before, after, actor)
    wanted_collections = {_identity(child, purpose) for purpose, child in after if child["kind"] in _COLLECTIONS}
    collections = CoverageStore(repo)
    for link in ProviderConnectionStore(repo).children(connection["id"]):
        if link["kind"] not in _COLLECTIONS:
            continue
        row = collections.get(uuid.UUID(link["child_id"]))
        # 기존 수집 API는 좌표를 따로 고칠 수 있다. 최종 선택 밖으로 고친 행은 이전 SaaS·클라우드 대상과 더 이상 맞지 않더라도
        # 멈춰야 하며, 그 관측은 그대로 남는다
        if row and row["enabled"] and _identity({"kind": link["kind"], "spec": row["spec"]}, link["purpose"]) not in wanted_collections:
            try:
                row, _token = collections.change(row["id"], row["revision"], actor, enabled=False)
            except CoverageError as exc:
                logger.debug("reconcile_targets: handled exception", exc_info=True, extra=STACK_ONLY)
                raise ChildError(str(exc), FailureReason.CONFLICT) from None
            _audit(repo, "coverage_connection", row["id"], actor, "COLLECTION_TURNED_OFF_BY_PLAN",
                   "PROVIDER_CONNECTION " + str(connection["id"]))
            changed.append({"kind": link["kind"], "id": str(row["id"]), "purpose": link["purpose"],
                            "name": row["spec"].get("name"), "enabled": False})
    wanted = []
    links = ProviderConnectionStore(repo).children(connection["id"])
    for purpose, child in after:
        if child["kind"] == "content":
            provider = BY_SOURCE[child["source_type"]]
            config = provider.validate_config(dict(child.get("config") or {}))
            kept = next((source for link in links if link["kind"] == "content"
                         and (source := repo.get_connection(uuid.UUID(link["child_id"]))) is not None
                         and source.provider == provider.PROVIDER
                         and content_coordinate(provider, source.config) == content_coordinate(provider, config)), None)
            if kept is not None:
                if kept.status == "DISABLED" or kept.config != config:
                    # 멈춤은 승인된 신원을 바꾸거나 남겨 둔 범위를 무효로 만들지 않는다. 설정이 바뀌었을 때만 새 근거가
                    # 필요하다
                    evidence = {"credential_evidence": None, "last_verified_at": None} if kept.config != config else {}
                    kept = repo.update_connection(kept.id, config=config, status="PENDING", last_error=None,
                                                  **evidence)
                    queue_credential_check(repo, kept, actor_uuid(actor))
                wanted.append(str(kept.id))
                continue
            made = create(repo, settings, connection, purpose, child, actor)
            wanted.extend(item["id"] for item in made)
            changed.extend(made)
        elif child["kind"] not in _COLLECTIONS:
            raise ChildError("TARGET_EDIT_NOT_SUPPORTED")
    old = {(BY_SOURCE[child["source_type"]].PROVIDER,
            json.dumps(content_coordinate(BY_SOURCE[child["source_type"]],
                BY_SOURCE[child["source_type"]].validate_config(dict(child.get("config") or {}))), sort_keys=True))
           for _purpose, child in before if child["kind"] == "content"}
    for link in ProviderConnectionStore(repo).children(connection["id"]):
        if link["kind"] != "content" or link["child_id"] in wanted:
            continue
        source = repo.get_connection(uuid.UUID(link["child_id"]))
        if source and (source.provider, json.dumps(content_coordinate(PROVIDERS[source.provider], source.config), sort_keys=True)) in old:
            repo.update_connection(source.id, status="DISABLED")
            _audit(repo, "source", source.id, actor, "SOURCE_REMOVED_FROM_PROVIDER_TARGETS")
    return changed


def disconnect(repo, connection, actor) -> None:
    """연결 삭제 전에 하위 수집을 중지하고 인증 정보를 비운다. 이력 행은 보존한다.

    Args:
        repo: 부모 삭제와 같은 트랜잭션에 묶인 저장소.
        connection: 삭제할 SaaS·클라우드 연결.
        actor: 삭제한 관리자.

    Raises:
        ChildError: 수집 설정이 동시에 바뀌어 전체 삭제를 되돌려야 할 때.
    """
    from cremore.engine.coverage.coverage_error import CoverageError
    from cremore.engine.coverage.coverage_store import CoverageStore

    for link in ProviderConnectionStore(repo).children(connection["id"], lock=True):
        child_id = uuid.UUID(link["child_id"])
        if link["kind"] == "content":
            repo.update_connection(child_id, status="DISABLED", secret_ref=None,
                                   credential_evidence=None, last_verified_at=None, last_error=None)
        elif link["kind"] == "aws_account":
            repo.update_aws_account(child_id, enabled=False)
        else:
            store = CoverageStore(repo)
            row = store.get(child_id)
            # 사라진 하위 행은 중지할 수집도 없다. 남아 있는 관측·감사 기록만 보존한다.
            if row is None:
                continue
            spec = _spec_type(row).model_validate({**row["spec"],
                **({"secret_refs": {}} if row["spec"].get("schema_version") == 2 else {})})
            try:
                # revision과 토큰을 함께 바꿔 진행 중인 실행과 예전 외부 수집기도 무효화한다.
                store.change(child_id, row["revision"], actor, spec=spec, enabled=False, rotate=True)
            except CoverageError as exc:
                raise ChildError(str(exc), FailureReason.CONFLICT) from None


def set_enabled(repo, connection, enabled: bool, actor) -> list[str]:
    """
    소유한 레코드를 모두 멈추거나 다시 켬

    Args:
        repo: 저장소
        connection: SaaS·클라우드 연결 레코드
        enabled: 다시 켤지
        actor: 요청한 사람

    Returns:
        list[str]: 바꾸지 못한 레코드 ID
    """
    from cremore.engine.coverage.coverage_error import CoverageError
    from cremore.engine.coverage.coverage_store import CoverageStore
    from cremore.engine.model.actor_model import actor_uuid
    from cremore.engine.source.connection_checker import queue_credential_check

    # 뺀 루트·선택지도 이력과 갱신을 위해 계속 소유하지만, 연결을 다시 켤 때 그것을 조용히 다시 승인하면 안 된다
    active_sources = None
    active = None
    if enabled:
        from cremore.engine.onboarding import connection_catalog_engine as catalog
        from cremore.engine.source.source_registry_engine import BY_SOURCE, PROVIDERS

        active = described_children(catalog.module(connection["provider"]), connection, active_plans(connection))
        active_sources = {(BY_SOURCE[child["source_type"]].PROVIDER,
            json.dumps(content_coordinate(BY_SOURCE[child["source_type"]],
                BY_SOURCE[child["source_type"]].validate_config(dict(child.get("config") or {}))), sort_keys=True))
            for _purpose, child in active if child["kind"] == "content"}
    failed = []
    for link in ProviderConnectionStore(repo).children(connection["id"]):
        child_id = uuid.UUID(link["child_id"])
        if (enabled and connection["provider"] == "aws" and link["kind"] != "aws_account"
                and link["purpose"] not in active_plans(connection)):
            continue
        if link["kind"] == "content":
            conn = repo.get_connection(child_id)
            if conn and active_sources is not None and (conn.provider, json.dumps(content_coordinate(
                    PROVIDERS[conn.provider], conn.config), sort_keys=True)) not in active_sources:
                continue
            if conn is None:
                failed.append(link["child_id"])
            elif not enabled and conn.status != "DISABLED":
                repo.update_connection(child_id, status="DISABLED")
            elif enabled and conn.status == "DISABLED":
                updated = repo.update_connection(child_id, status="PENDING", last_error=None)
                queue_credential_check(repo, updated, actor_uuid(actor))
        elif link["kind"] == "aws_account":
            if repo.update_aws_account(child_id, enabled=enabled) is None:
                failed.append(link["child_id"])
        else:
            store = CoverageStore(repo)
            row = store.get(child_id)
            if row and active is not None and not _wanted_collection(link, row, active):
                continue
            if row is None:
                failed.append(link["child_id"])
            elif row["enabled"] != enabled:
                try:
                    store.change(child_id, row["revision"], actor, enabled=enabled)
                except CoverageError as exc:
                    logger.warning("set_enabled: child %s not changed: %s", link["child_id"], type(exc).__name__,
                                   exc_info=True, extra=STACK_ONLY)
                    failed.append(link["child_id"])
    return failed
