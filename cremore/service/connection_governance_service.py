"""
연결 목록과 연결 하나의 설정 진행 (소스 연결과 AWS 계정)

1. 연결 목록: 검색·SaaS·클라우드 묶음으로 거르고 쪽으로 나눈다 (사용을 중지한 연결은 기록만 남기고 목록에서 뺀다)
2. 연결 하나의 기능과 설정 진행: 저장된 근거(선언·인증·카탈로그·범위·실행·관리자 메모)만 읽는다
3. 관리자 메모 저장(아무것도 실행하지 않는다), SaaS·클라우드 신원 확인 요청, 비밀이 아닌 선언 저장
"""

from __future__ import annotations

from cremore.engine.aws import account_access_checker as aws_access
from cremore.engine.scanning import scope_engine as _scope
from cremore.engine.source.source_contract_model import PROVIDER_FAMILIES
from cremore.engine.source.source_lookup_engine import SOURCE_TO_PROVIDER, scope_ref
from cremore.service import aws_service, connection_service, scope_service
from cremore.service import connection_setup_service as connection_setup
from cremore.service.governance_view_service import (
    DeclarationError,
    clean_declaration,
    governance_item_aws,
    governance_item_source,
)
from cremore.service.service_error import ServiceError
from cremore.utils.failure import FailureReason
from cremore.utils.time_format import isoformat, utc_now


def connections_page(ctx, q: str, provider: str, offset: int, limit: int) -> dict:
    """
    연결(소스 연결과 AWS 계정)을 검색한 한 쪽

    1. 쪽·SaaS·클라우드 입력 검사
    2. 중지하지 않은 연결과 AWS 계정을 한 목록으로, 늘 같은 순서로
    3. 검색 → SaaS·클라우드별 개수 → SaaS·클라우드 거르기 → 쪽

    Args:
        ctx: AppContext
        q: 검색어 (이름·SaaS·클라우드·범위·ID, 200자까지)
        provider: SaaS·클라우드 또는 SaaS·클라우드 묶음 (비우면 전체)
        offset: 건너뛸 개수 (0 이상)
        limit: 쪽 크기 (1~200)

    Returns:
        dict: 이 쪽의 연결, 같은 조건의 전체 개수, SaaS·클라우드별 개수, 다음 쪽이 있는지
    """
    repo, settings = ctx.repo, ctx.settings
    # 1. 쪽·SaaS·클라우드 입력 검사
    if offset < 0 or limit < 1 or limit > 200:
        raise ServiceError(FailureReason.INVALID, "offset must be >= 0 and limit between 1 and 200")
    needle = q.strip().lower()[:200]
    wanted = provider.strip().lower()
    allowed_providers = set(SOURCE_TO_PROVIDER.values()) | set(PROVIDER_FAMILIES.values())
    if wanted and wanted not in allowed_providers:
        raise ServiceError(FailureReason.INVALID, f"provider must be one of {sorted(allowed_providers)}")
    selected_providers = {name for name, family in PROVIDER_FAMILIES.items() if family == wanted} | {wanted}

    # 2. 중지하지 않은 연결과 AWS 계정을 한 목록으로
    approvals = aws_service.approvals(ctx)
    rows: list[tuple[str, str, str, dict]] = []
    for conn in repo.list_connections():
        # 기록과 감사 이력은 두고, 사용을 중지한 연결은 운영 목록을 세고·검색하고·쪽으로 나누기 전에 뺀다
        if (conn.credential_evidence or {}).get("revoked_at"):
            continue
        scope = scope_ref(conn)
        text = " ".join(str(v) for v in (conn.name, conn.provider, scope, conn.id,
                                          PROVIDER_FAMILIES.get(conn.provider, ""))).lower()
        rows.append(((conn.provider or "").lower(), (conn.name or "").lower(), str(conn.id),
                     {"text": text, "item": lambda c=conn: governance_item_source(c)}))
    for acct in repo.list_aws_accounts():
        text = " ".join(str(v) for v in (acct.name, acct.account_id, acct.environment, acct.id)).lower()
        rows.append(("aws", (acct.name or "").lower(), str(acct.id),
                     {"text": text, "item": lambda a=acct: governance_item_aws(a, settings, approvals)}))
    # 순서가 늘 같아야 요청을 넘나드는 offset 쪽 나누기가 뜻을 가진다
    rows.sort(key=lambda row: (row[0], row[1], row[2]))

    # 3. 검색 → SaaS·클라우드별 개수 → SaaS·클라우드 거르기 → 쪽
    matched = [row for row in rows if not needle or needle in row[3]["text"]]
    counts: dict[str, int] = {}
    for row in matched:
        counts[row[0]] = counts.get(row[0], 0) + 1
    scoped = [row for row in matched if not wanted or row[0] in selected_providers]
    page = scoped[offset:offset + limit]
    return {
        "connections": [row[3]["item"]() for row in page],
        "limit": limit,
        "offset": offset,
        "returned": len(page),
        "total": len(scoped),
        "has_more": offset + len(page) < len(scoped),
        # 예전 클라이언트를 위해 둔다. has_more와 같은 값이다
        "truncated": offset + len(page) < len(scoped),
        # 검색 뒤, SaaS·클라우드 거르기 전의 SaaS·클라우드별 개수. 거르기 선택지가 걸러 낼 것을 감추지 않고 개수를 보일 수 있다
        "provider_counts": counts,
        "filtered": bool(needle or wanted),
    }


def _governance_item(ctx, kind: str, target) -> dict:
    return (governance_item_source(target) if kind == "source"
            else governance_item_aws(target, ctx.settings, aws_service.approvals(ctx)))


def _authenticated_at(ctx, kind: str, target) -> str | None:
    """
    SaaS·클라우드가 이 연결의 자격증명을 마지막으로 받아들인 시각

    저장된 비밀은 인증이 아니고, 거절된 확인도 인증이 아니다. SaaS·클라우드가 받아들인 확인만 센다.
    """
    if kind == "source":
        evidence = target.credential_evidence or {}
        return evidence.get("checked_at") if evidence.get("status") == "ACTIVE" else None
    validation = aws_access.effective_validation(target, aws_access.SCANNER,
                                                 aws_service.approvals(ctx).get(aws_access.SCANNER))
    return isoformat(validation["validated_at"]) if validation["status"] == "VALID" else None


def _catalog_job_status(repo, catalog) -> str:
    """카탈로그 새로 고침 작업의 상태 (요청한 적이 없거나 작업이 없으면 NOT_REQUESTED)"""
    if catalog is None or catalog.refresh_job_id is None:
        return "NOT_REQUESTED"
    job = repo.get_job(catalog.refresh_job_id)
    if job is None:
        return "NOT_REQUESTED"
    return {"QUEUED": "QUEUED", "RUNNING": "RUNNING", "SUCCEEDED": "COMPLETED",
            "FAILED": "FAILED", "CANCELLING": "RUNNING",
            "CANCELLED": "CANCELLED"}.get(job.status, "NOT_REQUESTED")


def _setup_evidence(ctx, kind: str, target) -> dict:
    """연결의 설정 진행. 저장된 근거만 읽는다"""
    repo, catalog_store = ctx.repo, ctx.catalog_store
    _t, _provider, enabled, auth, cid = scope_service.scope_target(ctx, kind, str(target.id))
    catalog = catalog_store.header(kind, cid)
    known = 0
    if catalog is not None and catalog.snapshot_id:
        _c, _items, known, _cursor = catalog_store.page(kind, cid, _scope.normalize_query({}))
    declaration = (target.config or {}).get("declaration") if kind == "source" else target.declaration
    return connection_setup.evidence(
        kind=kind, connection_id=cid, enabled=enabled, declaration=declaration,
        authenticated_at=_authenticated_at(ctx, kind, target),
        # 여기의 v1 연결은 모두 콘텐츠 연결이다. 메타데이터 전용 연결은 콘텐츠 카탈로그가 없고 이 종류가 아니다
        management_only=False,
        catalog=catalog, known_count=known, catalog_job_status=_catalog_job_status(repo, catalog),
        auth=auth, profiles=scope_service.profiles_with_state(ctx, kind, cid, auth, enabled),
        checkpoint=(repo.get_setting(connection_setup.checkpoint_key(kind, cid)) or {}).get("value"),
        iso=isoformat, **dict(zip(("recent_run", "recent_failure"),
                                  connection_setup.runs_of(scope_service.scope_runs(repo, kind, cid), isoformat),
                                  strict=True)))


def capabilities(ctx, kind: str, connection_id: str) -> dict:
    """
    연결 하나의 기능(구현 여부와 사유)과 설정 진행

    Args:
        ctx: AppContext
        kind: "source" 또는 "aws"
        connection_id: 대상 ID

    Returns:
        dict: 거버넌스 항목 + onboarding(설정 진행 근거)
    """
    target = scope_service.resolve(ctx, kind, connection_id)
    return {**_governance_item(ctx, kind, target), "onboarding": _setup_evidence(ctx, kind, target)}


def save_setup(ctx, kind: str, connection_id: str, body: dict, actor: str) -> dict:
    """
    관리자가 본 설정 진행 메모를 그때의 근거에 묶어 저장

    아무것도 실행하지 않는다. 인증·범위 승인·스캔 시작·일정 켜기를 하지 못한다.

    Args:
        ctx: AppContext
        kind: "source" 또는 "aws"
        connection_id: 대상 ID
        body: 화면이 보낸 메모 (본 근거의 다이제스트 포함)
        actor: 저장한 사람

    Returns:
        dict: 거버넌스 항목 + onboarding, 근거가 바뀌었으면 409, 지원하지 않는 선택이면 422
    """
    target = scope_service.resolve(ctx, kind, connection_id)
    current = _setup_evidence(ctx, kind, target)
    try:
        saved = connection_setup.validate_checkpoint(
            body, current, {row["id"] for row in current["profiles"]})
    except ValueError as exc:
        raise ServiceError(FailureReason.CONFLICT if str(exc) != 'SETUP_CHOICE_NOT_SUPPORTED' else FailureReason.INVALID, str(exc)) from None
    saved["saved_by"] = actor
    saved["saved_at"] = utc_now().isoformat()
    ctx.repo.put_setting(connection_setup.checkpoint_key(kind, target.id), saved, actor)
    return {**_governance_item(ctx, kind, target), "onboarding": _setup_evidence(ctx, kind, target)}


def probe(ctx, kind: str, connection_id: str, actor: str) -> dict:
    """
    SaaS·클라우드에 이 연결이 누구인지 묻는다 (SaaS·클라우드마다 읽기 전용 신원 호출 하나, 콘텐츠·범위는 건드리지 않는다)

    AWS 계정은 역할 검증, 소스 연결은 자격증명 확인 작업이다.

    Args:
        ctx: AppContext
        kind: "source" 또는 "aws"
        connection_id: 대상 ID
        actor: 요청한 사람

    Returns:
        dict: 다시 읽은 대상의 거버넌스 항목 + onboarding
    """
    target = scope_service.resolve(ctx, kind, connection_id)
    if kind == "aws":
        aws_service.validate_account(ctx, str(target.id))
    else:
        connection_service.check_credential(ctx.repo, target.id, actor)
    target = scope_service.resolve(ctx, kind, connection_id)
    return {**_governance_item(ctx, kind, target), "onboarding": _setup_evidence(ctx, kind, target)}


def declare(ctx, kind: str, connection_id: str, body: dict) -> dict:
    """
    관리자의 비밀이 아닌 선언 저장 (제품·인증 방식·환경·용도). 선언은 관측한 근거가 아니다

    Args:
        ctx: AppContext
        kind: "source" 또는 "aws"
        connection_id: 대상 ID
        body: 선언 (허용한 필드만, 잘못되면 422)

    Returns:
        dict: 바뀐 대상의 거버넌스 항목 + onboarding
    """
    repo = ctx.repo
    target = scope_service.resolve(ctx, kind, connection_id)
    try:
        declaration = clean_declaration(body)
    except DeclarationError as exc:
        raise ServiceError(FailureReason.INVALID, str(exc)) from None
    if kind == "source":
        updated = repo.update_connection(target.id, config={**target.config, "declaration": declaration})
    else:
        updated = repo.update_aws_account(target.id, declaration=declaration)
    return {**_governance_item(ctx, kind, updated), "onboarding": _setup_evidence(ctx, kind, updated)}
