"""
schema 1 AWS 인벤토리 수집 연결

1. 지문 계약: 탐지 규칙을 최신으로 맞추고 엔진·정책 다이제스트로 계약을 만든다
2. 연결 변경·실행 기록: schema 1 AWS 연결만 다룬다
3. 수집 요청: AWS 인벤토리 작업을 넣는다
4. AWS 계정 인벤토리: 조회, 새로 고침(세션 거절 확인 -> 수집 연결 맞추기 -> 연결마다 작업 넣기)
5. 수집기: 토큰 확인 -> 설정·규칙 전달 -> 실행 시작·배치 추가·종료
"""

from __future__ import annotations

from cremore.engine.coverage.coverage_model import Contract
from cremore.engine.coverage.coverage_store import CoverageError, CoverageStore
from cremore.engine.coverage.vault_correlation_engine import public_connection
from cremore.service.service_error import ServiceError
from cremore.utils.failure import FailureReason


def _contract(ctx):
    """탐지 규칙을 최신으로 맞춘 엔진·정책 다이제스트의 지문 계약"""
    orchestrator = ctx.orchestrator
    orchestrator.refresh_rules()
    return Contract(engine_digest=orchestrator.engine.detection_digest, policy_digest=orchestrator.coverage_policy_digest).model_dump()


def _require_v1(row):
    # 없는 행은 route마다의 기존 상태를 그대로 둔다(authorize는 COLLECTOR_UNAUTHORIZED, change는 NOT_FOUND,
    # 작업 넣기는 DISABLED_OR_MISSING). 여기서는 schema 2 행만 거절한다
    if row is not None and row["spec"].get("schema_version", 1) != 1:
        raise CoverageError("COVERAGE_SCHEMA_MISMATCH")
    return row


def authorize_collector(repo, connection_id, token) -> dict:
    """
    수집기 토큰이 이 schema 1 연결의 것인지 확인

    Args:
        repo: Repository
        connection_id: 수집 연결 ID
        token: X-Cremore-Collector-Token 헤더 값

    Returns:
        dict: 그 연결 행

    Raises:
        CoverageError: 토큰이 맞지 않거나(COLLECTOR_UNAUTHORIZED) schema 1 연결이 아닐 때(COVERAGE_SCHEMA_MISMATCH)
    """
    store = CoverageStore(repo)
    row = store.get(connection_id)
    store.authorize(row, token)
    _require_v1(row)
    return row


def change_connection(repo, connection_id, actor, *, revision, spec, enabled, rotate_token) -> dict:
    """
    schema 1 수집 연결의 설정·켜짐 변경과 수집기 토큰 교체

    Args:
        repo: Repository
        connection_id: 수집 연결 ID
        actor: 바꾼 관리자
        revision: 바꾸기 전 연결 판 (다르면 CONNECTION_REVISION_CONFLICT)
        spec: 새 ConnectionSpec (없으면 None)
        enabled: 켜기/끄기 (없으면 None)
        rotate_token: 수집기 토큰을 새로 만들지

    Returns:
        dict: 연결의 공개 모양과 새 수집기 토큰(교체하지 않았으면 None)
    """
    store = CoverageStore(repo)
    _require_v1(store.get(connection_id))
    row, token = store.change(connection_id, revision, actor, spec=spec, enabled=enabled, rotate=rotate_token)
    return {**public_connection(row), "collector_token": token}


def connection_runs(repo, connection_id, *, limit) -> dict:
    """
    schema 1 수집 연결의 실행 기록 (최신순)

    Args:
        repo: Repository
        connection_id: 수집 연결 ID
        limit: 최대 개수

    Returns:
        dict: {"items": 실행마다 상태·사유·항목 수·완전성·시각}
    """
    store = CoverageStore(repo)
    if _require_v1(store.get(connection_id)) is None:
        raise CoverageError("CONNECTION_NOT_FOUND")
    rows = store.connection_runs(connection_id, limit=limit)
    return {"items": [{**row, "id": str(row["id"]), "connection_id": str(row["connection_id"]),
                       "started_at": row["started_at"].isoformat() if row["started_at"] else None,
                       "finished_at": row["finished_at"].isoformat() if row["finished_at"] else None} for row in rows]}


def request_collection(ctx, connection_id, actor="api"):
    """
    schema 1 수집 연결 하나의 수집 작업 넣기

    Args:
        ctx: AppContext
        connection_id: 수집 연결 ID
        actor: 요청한 사람

    Returns:
        dict: 넣은(또는 이미 있던) AWS 인벤토리 작업
    """
    from cremore.engine.aws import account_access_checker as aws_access
    from cremore.engine.aws.inventory_schedule_store import enqueue_aws_inventory
    repo = ctx.repo
    row = CoverageStore(repo).get(connection_id)
    _require_v1(row)
    try:
        return enqueue_aws_inventory(repo, ctx.settings, ctx.aws_sessions, connection_id, actor=actor)
    except aws_access.AccessBlockedError as exc:
        raise ServiceError(FailureReason.CONFLICT, exc.code) from None


def _account_and_connections(repo, account_id):
    """등록한 AWS 계정 하나와 그 계정의 schema 1 IAM·CloudTrail 수집 연결 (계정이 없으면 404)"""
    account = repo.get_aws_account(account_id)
    if not account:
        raise ServiceError(FailureReason.NOT_FOUND, "ACCOUNT_NOT_FOUND")
    rows = [row for row in CoverageStore(repo).list_connections() if row["spec"].get("schema_version", 1) == 1
            and row["spec"]["provider"] in ("aws_iam", "aws_cloudtrail") and row["spec"]["account_id"] == account.account_id]
    return account, rows


def aws_inventory(ctx, account_id, *, offset, limit, snapshot_revision) -> dict:
    """
    AWS 계정 하나의 자격증명 인벤토리 한 쪽

    Args:
        ctx: AppContext
        account_id: 등록한 AWS 계정의 ID (CreMore UUID)
        offset: 쪽 시작 위치
        limit: 쪽 크기
        snapshot_revision: 넘겨 보는 동안 고정할 스냅샷 판 (없으면 "")

    Returns:
        dict: 인벤토리 응답 (계정이 없으면 404 ACCOUNT_NOT_FOUND)
    """
    from cremore.engine.aws.inventory_view_store import inventory_response
    account, _ = _account_and_connections(ctx.repo, account_id)
    return inventory_response(ctx.repo, account, settings=ctx.settings, offset=offset, limit=limit,
                              snapshot_revision=snapshot_revision)


def refresh_aws_inventory(ctx, account_id, actor) -> dict:
    """
    AWS 계정 하나의 인벤토리 다시 수집

    1. 계정 세션이 이 계정의 scanner 사용을 거절하지 않는지 확인
    2. 계정의 IAM·CloudTrail 수집 연결을 맞추고, 꺼진 연결이 있으면 거절
    3. 연결마다 수집 작업을 넣는다

    Args:
        ctx: AppContext
        account_id: 등록한 AWS 계정의 ID (CreMore UUID)
        actor: 요청한 사람

    Returns:
        dict: 작업을 넣은 뒤의 인벤토리 응답
    """
    from cremore.engine.aws import account_access_checker as aws_access
    from cremore.engine.aws.inventory_schedule_store import (
        ensure_aws_inventory_connections,
    )
    from cremore.engine.aws.inventory_view_store import inventory_response
    repo, settings, aws_sessions = ctx.repo, ctx.settings, ctx.aws_sessions
    # 1. 계정 세션이 이 계정의 scanner 사용을 거절하지 않는지 확인
    account, _ = _account_and_connections(repo, account_id)
    if aws_sessions is None:
        raise ServiceError(FailureReason.CONFLICT, "AWS_SESSION_UNAVAILABLE")
    code, _, _ = aws_sessions.refusal(account.account_id, aws_access.SCANNER)
    if code:
        raise ServiceError(FailureReason.CONFLICT, code)
    # 2. 수집 연결 맞추기
    connections = ensure_aws_inventory_connections(repo, account, actor)
    if any(not row["enabled"] for row in connections):
        raise CoverageError("CONNECTION_DISABLED_OR_MISSING")
    # 3. 연결마다 수집 작업 넣기
    for connection in connections:
        request_collection(ctx, connection["id"], actor)
    return inventory_response(repo, account, settings=settings)


def collector_config(ctx, connection_id) -> dict:
    """
    고객 환경 수집기가 읽는 연결 설정과 탐지 규칙

    Args:
        ctx: AppContext
        connection_id: 수집 연결 ID (토큰은 확인한 뒤)

    Returns:
        dict: 연결 설정·판, 지문 계약, 켜진 규칙(탐지기 컴파일에 필요한 필드만), 꺼진 탐지기
    """
    repo = ctx.repo
    row = CoverageStore(repo).get(connection_id)
    expected = _contract(ctx)
    # 탐지기 컴파일에 필요한 필드만 보낸다. 표본·메모·고객 콘텐츠는 보내지 않는다
    rules = [{key: getattr(rule, key) for key in ("id", "name", "pattern", "keywords", "severity", "scope_sources", "include_globs", "exclude_globs", "exclude_words")}
             for rule in repo.list_rules() if rule.enabled and rule.purpose == "secret"]
    from cremore.engine.detection import rule_switch_store as switches

    # 수집기는 계약을 계산한 것과 같은 탐지기를 컴파일한다
    return {"connection_id": connection_id, "spec": row["spec"], "revision": row["revision"], "contract": expected,
            "rules": rules, "disabled_detectors": sorted(switches.disabled(repo))}


def start_run(ctx, connection_id, *, revision, request_id, contract, token) -> dict:
    """
    수집기의 실행 시작 (같은 요청 ID는 같은 실행을 돌려준다)

    Args:
        ctx: AppContext
        connection_id: 수집 연결 ID
        revision: 수집기가 아는 연결 판
        request_id: 수집기가 정한 요청 ID (UUID 문자열)
        contract: 수집기가 계산한 지문 계약 (지금 서버 계약과 같아야 한다)
        token: 수집기 토큰

    Returns:
        dict: 실행 (요청 ID가 UUID가 아니면 422 INVALID_REQUEST_ID)
    """
    if contract != _contract(ctx):
        raise CoverageError("FINGERPRINT_CONTRACT_MISMATCH")
    try:
        return CoverageStore(ctx.repo).start(connection_id, revision, request_id, contract, token=token)
    except ValueError as exc:
        if isinstance(exc, CoverageError):
            raise
        raise ServiceError(FailureReason.INVALID, "INVALID_REQUEST_ID") from None


def append_batch(repo, connection_id, run_id, batch, token) -> None:
    """
    수집기의 관측 배치 하나 저장 (같은 배치 재전송은 멱등)

    Args:
        repo: Repository
        connection_id: 수집 연결 ID
        run_id: 실행 ID
        batch: Batch (번호와 관측 목록)
        token: 수집기 토큰
    """
    CoverageStore(repo).append(connection_id, run_id, batch, token=token)


def finish_run(repo, connection_id, run_id, outcome, token) -> dict:
    """
    수집기의 실행 종료

    Args:
        repo: Repository
        connection_id: 수집 연결 ID
        run_id: 실행 ID
        outcome: Finish (배치 수·항목 수·상태·사유)
        token: 수집기 토큰

    Returns:
        dict: 끝난 실행
    """
    return CoverageStore(repo).finish(connection_id, run_id, outcome, token=token)
