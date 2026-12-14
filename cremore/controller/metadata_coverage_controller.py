"""
schema 2 메타데이터 수집 controller

1. SaaS·클라우드 목록, 수집 연결 목록·하나·설정 진행·실행 기록
2. GitHub 수집 결과: 내보내기 행, 조직 목록, 감사 로그 연결, 설치 다시 확인
3. 연결 변경과 수집 요청·일시정지·재개·중지
4. 고객 환경 수집기(collector 토큰)의 설정 읽기와 실행 시작·배치·종료
5. 인벤토리·SaaS·클라우드 이벤트·발견의 발급 근거, 실행 기록·내보내기·비교 (비공개 다이제스트는 내보내지 않는다)
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Header, Query, Request
from pydantic import Field

from cremore.config import (
    API_METADATA_EXPORT_PAGE_SIZE,
    API_METADATA_HISTORY_PAGE_SIZE,
    API_METADATA_RECORD_PAGE_SIZE,
)
from cremore.controller.activity_audit_middleware import identify
from cremore.controller.activity_audit_middleware import machine as machine_actor
from cremore.controller.control_dependency import Person, operator
from cremore.controller.dependency import app_context
from cremore.engine.coverage.metadata_model import (
    MetadataBatch,
    MetadataConnectionSpec,
    MetadataFinish,
    MetadataModel,
    MetadataStart,
    ObjectKind,
    Provider,
    Purpose,
)
from cremore.service import metadata_coverage_service

router = APIRouter()


class MetadataChange(MetadataModel):
    """수집 연결 변경 본문: 기대하는 판(revision), 바꿀 설정·켜짐, 수집기 토큰 교체 여부"""

    revision: int = Field(ge=1)
    spec: MetadataConnectionSpec | None = None
    enabled: bool | None = None
    rotate_token: bool = False


class CollectRequest(MetadataModel):
    """수집 요청 본문: 다시 수집이면 기준 실행과 다시 할 작업·미확인 대상 포함 여부·범위"""

    retry_from_run: str | None = Field(default=None, pattern=r"^[0-9a-fA-F-]{36}$")
    operations: list[str] = Field(default_factory=list, max_length=100)
    include_unverified: bool = False
    scope_id: str | None = Field(default=None, max_length=512)


class GitHubInstallationCheck(MetadataModel):
    """GitHub 앱 설치 다시 확인 본문: 조직 하나 (없으면 설치 목록 전체)"""

    org: str | None = Field(default=None, pattern=r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")


def machine(connection_id: uuid.UUID, request: Request, x_cremore_collector_token: str = Header(default="", max_length=1024),
            ctx=Depends(app_context)):
    """
    수집기 토큰 의존성: 이 schema 2 연결의 토큰이면 그 토큰을 돌려준다. 감사 행위자는 그 연결의 수집기

    Args:
        connection_id: 수집 연결 ID
        request: 요청 (감사 행위자를 둔다)
        x_cremore_collector_token: X-Cremore-Collector-Token 헤더 값
        ctx: AppContext

    Returns:
        str: 확인한 수집기 토큰, 맞지 않으면 CoverageError
    """
    if request.scope.get("state", {}).get("collector_pre_auth") == ("2", connection_id, x_cremore_collector_token):
        return x_cremore_collector_token
    row = metadata_coverage_service.authorize_collector(ctx.repo, connection_id, x_cremore_collector_token)
    identify(request, machine_actor("collector-connection", connection_id, (row.get("spec") or {}).get("name")))
    return x_cremore_collector_token


"""
메타데이터 SaaS·클라우드
/api/v2/coverage/providers
"""
@router.get("/api/v2/coverage/providers")
def providers(_who: Person = Depends(operator)):
    """
    온보딩이 제안할 수 있는 메타데이터 SaaS·클라우드 목록

    Args:
        _who: 수행자 (값은 쓰지 않는다)

    Returns:
        dict: {'schema_version': 2, 'items': 어댑터가 설치된 SaaS·클라우드}
    """
    return metadata_coverage_service.provider_catalog()


"""
메타데이터 수집 연결
/api/v2/coverage/connections
"""
@router.get("/api/v2/coverage/connections")
def connections(_who: Person = Depends(operator), ctx=Depends(app_context)):
    """
    schema 2 수집 연결 목록 (자격증명 참조는 설정 여부만 보인다)

    Args:
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: {'schema_version': 2, 'items': 연결마다 공개 모양·마지막 실행·작업·일시정지 여부}
    """
    return metadata_coverage_service.list_connections(ctx.repo)


# 메타데이터 수집 연결 하나
# /api/v2/coverage/connections/{connection_id}
@router.get("/api/v2/coverage/connections/{connection_id}")
def connection(connection_id: uuid.UUID, _who: Person = Depends(operator), ctx=Depends(app_context)):
    """
    schema 2 수집 연결 하나 (관리자 전용, 자격증명 참조의 공개 표시 포함)

    Args:
        connection_id: 수집 연결 ID
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 연결의 공개 모양·마지막 실행·작업·일시정지 여부
    """
    return metadata_coverage_service.get_connection(ctx.repo, connection_id)


"""
수집 연결의 설정 진행
/api/v2/coverage/connections/{connection_id}/setup
"""
@router.get("/api/v2/coverage/connections/{connection_id}/setup")
def connection_setup_evidence(connection_id: uuid.UUID, _who: Person = Depends(operator), ctx=Depends(app_context)):
    """
    수집 연결의 설정 진행 근거

    Args:
        connection_id: 수집 연결 ID
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: {'schema_version': 2, 'connection_id', 'onboarding': 단계별 근거}
    """
    return metadata_coverage_service.setup_evidence(ctx.repo, connection_id)


@router.post("/api/v2/coverage/connections/{connection_id}/setup")
def save_connection_setup(connection_id: uuid.UUID, body: dict, who: Person = Depends(operator),
                          ctx=Depends(app_context)):
    """
    관리자가 직접 적은 설정 진행 메모를 저장한다. 아무것도 실행하지 않는다.

    Args:
        connection_id: 수집 연결 ID
        body: 설정 진행 메모 (지금 근거와 맞는지 검사한다)
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 저장한 뒤의 설정 진행 근거
    """
    return metadata_coverage_service.save_setup_note(ctx.repo, connection_id, body, who.subject)


"""
수집 연결의 실행 기록
/api/v2/coverage/connections/{connection_id}/runs
"""
@router.get("/api/v2/coverage/connections/{connection_id}/runs")
def connection_runs(connection_id: uuid.UUID, offset: int = Query(default=0, ge=0),
                    limit: int = Query(default=API_METADATA_HISTORY_PAGE_SIZE, ge=1, le=500), _who: Person = Depends(operator),
                    ctx=Depends(app_context)):
    """
    schema 2 수집 연결의 실행 기록 한 쪽

    Args:
        connection_id: 수집 연결 ID
        offset: 건너뛸 개수 (0 이상, 기본 0)
        limit: 쪽 크기 (1~500, 기본 50)
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: {'items', 'total', 'offset', 'limit'}
    """
    return metadata_coverage_service.connection_runs(ctx.repo, connection_id, offset=offset, limit=limit)


"""
GitHub 수집 결과
/api/v2/coverage/connections/{connection_id}/github-*
"""
@router.get("/api/v2/coverage/connections/{connection_id}/github-export-rows")
def github_export_rows(connection_id: uuid.UUID, offset: int = Query(default=0, ge=0),
                       limit: int = Query(default=API_METADATA_HISTORY_PAGE_SIZE, ge=1, le=100),
                       credential_type: str | None = Query(default=None, pattern=r"^[a-z_]{1,40}$"),
                       run_id: uuid.UUID | None = None, _who: Person = Depends(operator), ctx=Depends(app_context)):
    """
    GitHub 내보내기 스냅샷의 관측 행 한 쪽 (안정 ID가 없는 관측이며 고유 자격증명 수가 아니다)

    쪽 넘김은 실행 하나에 고정해 동시 수집이 두 스냅샷을 섞지 않는다. 예전·바뀐 범위는 없음이 아니라 과거로 표시한다.

    Args:
        connection_id: 수집 연결 ID
        offset: 건너뛸 개수 (0 이상, 기본 0)
        limit: 쪽 크기 (1~100, 기본 50)
        credential_type: 자격증명 종류로 거르기
        run_id: 넘겨 보는 동안 고정할 실행 (없으면 마지막 끝난 인벤토리 실행)
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 행 한 쪽, 고른 실행, 그 실행이 지금 판·범위의 것인지
    """
    return metadata_coverage_service.github_export_rows(ctx.repo, connection_id, offset=offset, limit=limit,
                                                        credential_type=credential_type, run_id=run_id)


# GitHub 수집이 아는 조직 목록
# /api/v2/coverage/connections/{connection_id}/github-organizations
@router.get("/api/v2/coverage/connections/{connection_id}/github-organizations")
def github_organizations(connection_id: uuid.UUID, offset: int = Query(default=0, ge=0),
                         limit: int = Query(default=API_METADATA_HISTORY_PAGE_SIZE, ge=1, le=100), _who: Person = Depends(operator),
                         ctx=Depends(app_context)):
    """
    GitHub 수집이 아는 조직 목록 한 쪽 (설치 다시 확인 결과를 덧씌운다)

    Args:
        connection_id: 수집 연결 ID
        offset: 건너뛸 개수 (0 이상, 기본 0)
        limit: 쪽 크기 (1~100, 기본 50)
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 조직 한 쪽, 기준 실행, 설치 확인 실행, 발견·앱 정보
    """
    return metadata_coverage_service.github_organizations(ctx.repo, connection_id, offset=offset, limit=limit)


# GitHub 인벤토리와 감사 로그를 이은 행
# /api/v2/coverage/connections/{connection_id}/github-audit-links
@router.get("/api/v2/coverage/connections/{connection_id}/github-audit-links")
def github_audit_links(connection_id: uuid.UUID,
                       relation: str | None = Query(default=None, pattern=r"^(target|associated|unmatched)$"),
                       credential_type: str | None = Query(default=None, pattern=r"^[a-z_]{1,40}$"),
                       offset: int = Query(default=0, ge=0), limit: int = Query(default=API_METADATA_RECORD_PAGE_SIZE, ge=1, le=500),
                       _who: Person = Depends(operator), ctx=Depends(app_context)):
    """
    같은 승인 범위의 끝난 인벤토리·감사 로그 스냅샷을 정확히 이은 행 한 쪽

    Args:
        connection_id: 수집 연결 ID
        relation: target·associated·unmatched로 거르기
        credential_type: 자격증명 종류로 거르기
        offset: 건너뛸 개수 (0 이상, 기본 0)
        limit: 쪽 크기 (1~500, 기본 100)
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 행 한 쪽, 쓴 원천 실행, 관계·종류별 수
    """
    return metadata_coverage_service.github_audit_links(ctx.repo, connection_id, relation=relation,
                                                        credential_type=credential_type, offset=offset, limit=limit)


# GitHub 앱 설치 다시 확인
# /api/v2/coverage/connections/{connection_id}/github-installation-check
@router.post("/api/v2/coverage/connections/{connection_id}/github-installation-check", status_code=202)
def github_installation_check(connection_id: uuid.UUID, body: GitHubInstallationCheck,
                              who: Person = Depends(operator), ctx=Depends(app_context)):
    """
    이 앱의 조직 하나 설치(또는 설치 목록)만 다시 읽는 작업을 넣는다. 다른 것은 수집하지 않는다.

    고를 수 있는 조직은 이 판의 마지막 수집이 본 조직뿐이다. 작업은 설치 확인 계획을 가진 보통 메타데이터 작업이다.

    Args:
        connection_id: 수집 연결 ID
        body (GitHubInstallationCheck): 다시 읽을 조직 (없으면 설치 목록 전체)
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: {'job_id', 'status'}, 202
    """
    return metadata_coverage_service.github_installation_check(ctx.repo, connection_id, body.org, who.subject)


"""
메타데이터 수집 연결 변경
/api/v2/coverage/connections/{connection_id}
"""
@router.patch("/api/v2/coverage/connections/{connection_id}")
def change(connection_id: uuid.UUID, body: MetadataChange, who: Person = Depends(operator),
           ctx=Depends(app_context)):
    """
    수집 연결의 설정·켜짐 변경과 수집기 토큰 교체 (판이 맞을 때만)

    Args:
        connection_id: 수집 연결 ID
        body (MetadataChange): 수집 연결 변경 본문: 기대하는 판(revision), 바꿀 설정·켜짐, 수집기 토큰 교체 여부
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 연결의 공개 모양(참조 표시 포함)과 새 수집기 토큰 (교체하지 않았으면 None)
    """
    return metadata_coverage_service.change_connection(ctx, connection_id, who.subject, revision=body.revision,
                                                       spec=body.spec, enabled=body.enabled,
                                                       rotate_token=body.rotate_token)


"""
수집 요청·일시정지·재개·중지
/api/v2/coverage/connections/{connection_id}/collect
"""
@router.post("/api/v2/coverage/connections/{connection_id}/collect", status_code=202)
def collect(connection_id: uuid.UUID, body: CollectRequest | None = None, who: Person = Depends(operator),
            ctx=Depends(app_context)):
    """
    수집 작업을 넣는다. 진행 중인 작업이 있으면 그 작업에 합류한다.

    Args:
        connection_id: 수집 연결 ID
        body (CollectRequest): 다시 수집이면 기준 실행과 작업·범위 (생략하면 새 수집)
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: {'job_id', 'status', 'joined_existing'}, 202
    """
    request = body or CollectRequest()
    return metadata_coverage_service.request_collection(
        ctx.repo, connection_id, who.subject, retry_from_run=request.retry_from_run, operations=request.operations,
        include_unverified=request.include_unverified, scope_id=request.scope_id)


# 수집 일시정지
# /api/v2/coverage/connections/{connection_id}/collect/pause
@router.post("/api/v2/coverage/connections/{connection_id}/collect/pause")
def pause_collection(connection_id: uuid.UUID, who: Person = Depends(operator), ctx=Depends(app_context)):
    """
    진행 중인 수집을 지금 요청 뒤에 멈춘다. 실행과 체크포인트는 열린 채로 둔다.

    Args:
        connection_id: 수집 연결 ID
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: {'job_id', 'status', 'paused': True}
    """
    return metadata_coverage_service.pause_collection(ctx.repo, connection_id, who.subject)


# 수집 재개
# /api/v2/coverage/connections/{connection_id}/collect/resume
@router.post("/api/v2/coverage/connections/{connection_id}/collect/resume")
def resume_collection(connection_id: uuid.UUID, who: Person = Depends(operator), ctx=Depends(app_context)):
    """
    멈춘 수집이 마지막으로 저장한 쪽부터 같은 실행을 이어 가게 한다

    Args:
        connection_id: 수집 연결 ID
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: {'job_id', 'status', 'paused': False}
    """
    return metadata_coverage_service.resume_collection(ctx.repo, connection_id, who.subject)


# 수집 중지
# /api/v2/coverage/connections/{connection_id}/collect/stop
@router.post("/api/v2/coverage/connections/{connection_id}/collect/stop")
def stop_collection(connection_id: uuid.UUID, who: Person = Depends(operator), ctx=Depends(app_context)):
    """
    수집을 다음 요청에서 끝낸다. 실행은 중지로 닫히고 저장한 것은 남는다.

    Args:
        connection_id: 수집 연결 ID
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: {'job_id', 'status'} (취소를 요청한 뒤의 작업 상태)
    """
    return metadata_coverage_service.stop_collection(ctx.repo, connection_id, who.subject)


"""
schema 2 수집기 (collector 토큰)
/api/v2/coverage/collector/{connection_id}
"""
@router.get("/api/v2/coverage/collector/{connection_id}")
def config(connection_id: uuid.UUID, _token=Depends(machine), ctx=Depends(app_context)):
    """
    고객 환경 수집기가 읽는 연결 설정 (자격증명 참조는 비운다)

    Args:
        connection_id: 수집 연결 ID
        _token: 수집기 토큰 (이 연결의 토큰인지 machine 의존성이 확인한 값)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 연결 판·설정, 인증 칸 이름, 계약, 제한 사항
    """
    return metadata_coverage_service.collector_config(ctx.repo, connection_id)


# 수집기의 실행 시작
# /api/v2/coverage/collector/{connection_id}/runs
@router.post("/api/v2/coverage/collector/{connection_id}/runs")
def start(connection_id: uuid.UUID, body: MetadataStart, token=Depends(machine), ctx=Depends(app_context)):
    """
    수집기의 실행 시작 (같은 요청 ID는 같은 실행을 돌려준다)

    Args:
        connection_id: 수집 연결 ID
        body (MetadataStart): 수집기가 아는 연결 판, 요청 ID, 계약
        token: 수집기 토큰 (이 연결의 토큰인지 machine 의존성이 확인한 값)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 시작한 (또는 같은 요청 ID로 이미 있던) 실행
    """
    return metadata_coverage_service.start_run(ctx.repo, connection_id, revision=body.revision,
                                               request_id=body.request_id, contract=body.contract.model_dump(),
                                               token=token)


# 수집기의 기록 배치 저장
# /api/v2/coverage/collector/{connection_id}/runs/{run_id}/batches
@router.put("/api/v2/coverage/collector/{connection_id}/runs/{run_id}/batches")
def append(connection_id: uuid.UUID, run_id: uuid.UUID, body: MetadataBatch, token=Depends(machine),
           ctx=Depends(app_context)):
    """
    수집기의 기록 배치 하나 저장 (같은 배치 재전송은 멱등)

    Args:
        connection_id: 수집 연결 ID
        run_id: 실행 ID
        body (MetadataBatch): 배치 번호와 기록 목록
        token: 수집기 토큰 (이 연결의 토큰인지 machine 의존성이 확인한 값)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: {'accepted': True, 'index': 저장한 배치 번호}
    """
    metadata_coverage_service.append_batch(ctx.repo, connection_id, run_id, body, token)
    return {"accepted": True, "index": body.index}


# 수집기의 실행 종료
# /api/v2/coverage/collector/{connection_id}/runs/{run_id}/finish
@router.post("/api/v2/coverage/collector/{connection_id}/runs/{run_id}/finish")
def finish(connection_id: uuid.UUID, run_id: uuid.UUID, body: MetadataFinish, token=Depends(machine),
           ctx=Depends(app_context)):
    """
    수집기의 실행 종료

    Args:
        connection_id: 수집 연결 ID
        run_id: 실행 ID
        body (MetadataFinish): 배치 수·항목 수·상태·사유
        token: 수집기 토큰 (이 연결의 토큰인지 machine 의존성이 확인한 값)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 끝난 실행
    """
    return metadata_coverage_service.finish_run(ctx.repo, connection_id, run_id, body, token)


"""
메타데이터 인벤토리
/api/v2/coverage/inventory
"""
@router.get("/api/v2/coverage/inventory")
def inventory(offset: int = Query(default=0, ge=0), limit: int = Query(default=API_METADATA_RECORD_PAGE_SIZE, ge=1, le=500),
              provider: Provider | None = None, object_kind: ObjectKind | None = None, purpose: Purpose | None = None,
              connection_id: uuid.UUID | None = None, q: str = Query(default="", max_length=256),
              principal: Person = Depends(operator), ctx=Depends(app_context)):
    """
    메타데이터 인벤토리 한 쪽

    Args:
        offset: 건너뛸 개수 (0 이상, 기본 0)
        limit: 쪽 크기 (1~500, 기본 100)
        provider: SaaS·클라우드로 거르기
        object_kind: 대상 종류로 거르기
        purpose: 용도로 거르기
        connection_id: 수집 연결로 거르기
        q: 찾을 글자 (최대 256자)
        principal: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 공개 모양의 엔터티 한 쪽과 수·면
    """
    return metadata_coverage_service.inventory_page(ctx.repo, offset=offset, limit=limit,
                                                    provider=provider, object_kind=object_kind, purpose=purpose,
                                                    connection_id=connection_id, q=q)


# 메타데이터 엔터티 하나
# /api/v2/coverage/inventory/{entity_id}
@router.get("/api/v2/coverage/inventory/{entity_id}")
def detail(entity_id: uuid.UUID, offset: int = Query(default=0, ge=0), limit: int = Query(default=API_METADATA_RECORD_PAGE_SIZE, ge=1, le=500),
           principal: Person = Depends(operator), ctx=Depends(app_context)):
    """
    엔터티 하나와 그 기록 한 쪽 (감춘 용도는 없는 것으로 답한다)

    Args:
        entity_id: 엔터티 ID
        offset: 기록 쪽의 시작 위치 (0 이상, 기본 0)
        limit: 기록 쪽 크기 (1~500, 기본 100)
        principal: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 공개 모양의 엔터티·수집 연결·기록
    """
    return metadata_coverage_service.entity_detail(ctx.repo, entity_id, offset=offset, limit=limit)


"""
SaaS·클라우드 이벤트 기록
/api/v2/coverage/events
"""
@router.get("/api/v2/coverage/events")
def events(offset: int = Query(default=0, ge=0), limit: int = Query(default=API_METADATA_RECORD_PAGE_SIZE, ge=1, le=500),
           provider: Provider | None = None, connection_id: uuid.UUID | None = None,
           event_type: str = Query(default="", max_length=128), principal: Person = Depends(operator),
           ctx=Depends(app_context)):
    """
    SaaS·클라우드 자신의 이벤트 기록 한 쪽 (CreMore 감사 기록과 따로)

    Args:
        offset: 건너뛸 개수 (0 이상, 기본 0)
        limit: 쪽 크기 (1~500, 기본 100)
        provider: SaaS·클라우드로 거르기
        connection_id: 수집 연결로 거르기
        event_type: 이벤트 종류로 거르기 (최대 128자)
        principal: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 이벤트 한 쪽
    """
    return metadata_coverage_service.provider_events(ctx.repo, offset=offset, limit=limit,
                                                     provider=provider, connection_id=connection_id,
                                                     event_type=event_type)


"""
발견의 발급 근거
/api/v2/coverage/findings/{finding_id}
"""
@router.get("/api/v2/coverage/findings/{finding_id}")
def finding(finding_id: uuid.UUID, offset: int = Query(default=0, ge=0),
            limit: int = Query(default=API_METADATA_HISTORY_PAGE_SIZE, ge=1, le=500), _who: Person = Depends(operator), ctx=Depends(app_context)):
    """
    발견 하나의 발급 근거

    Args:
        finding_id: 발견 ID
        offset: 건너뛸 개수 (0 이상, 기본 0)
        limit: 쪽 크기 (1~500, 기본 50)
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 발급 근거 표시만 (비공개 비교 자료는 없다)
    """
    return metadata_coverage_service.finding_evidence(ctx.repo, finding_id, offset=offset, limit=limit)


"""
메타데이터 수집 실행 기록·내보내기·비교
/api/v2/coverage/runs/{run_id}
"""
@router.get("/api/v2/coverage/runs/{run_id}", operation_id="run")
def run(run_id: uuid.UUID, offset: int = Query(default=0, ge=0), limit: int = Query(default=API_METADATA_RECORD_PAGE_SIZE, ge=1, le=500),
        record_type: str = Query(default="", pattern=r"^(?:entity_observation|relation|provider_event|operation_report)?$"), incomplete_only: bool = False,
        principal: Person = Depends(operator), ctx=Depends(app_context)):
    """
    수집 실행 하나와 그 기록 한 쪽

    Args:
        run_id: 실행 ID
        offset: 기록 쪽의 시작 위치 (0 이상, 기본 0)
        limit: 기록 쪽 크기 (1~500, 기본 100)
        record_type: 기록 종류로 거르기 (빈 글이면 전부)
        principal: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 공개 모양의 실행과 기록
    """
    return metadata_coverage_service.run_detail(ctx.repo, run_id, offset=offset, limit=limit,
                                                record_type=record_type, incomplete_only=incomplete_only)


# 수집 실행 내보내기
# /api/v2/coverage/runs/{run_id}/export
@router.get("/api/v2/coverage/runs/{run_id}/export")
def export(run_id: uuid.UUID, offset: int = Query(default=0, ge=0), limit: int = Query(default=API_METADATA_EXPORT_PAGE_SIZE, ge=1, le=500),
           format: str = Query(default="records", pattern=r"^(records|native)$"), principal: Person = Depends(operator),
           ctx=Depends(app_context)):
    """
    수집 실행 하나의 공개 모양 내보내기 (공통 기록 records 또는 SaaS·클라우드 고유 모양 native)

    Args:
        run_id: 실행 ID
        offset: records 형식의 쪽 시작 위치 (0 이상, 기본 0)
        limit: records 형식의 쪽 크기 (1~500, 기본 250)
        format: 내보내기 형식: 'records'는 공통 기록 한 쪽, 'native'는 크기를 제한한 SaaS·클라우드 고유 모양 (기본 'records')
        principal: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 공개 모양의 내보내기
    """
    return metadata_coverage_service.export_run(ctx.repo, run_id, offset=offset, limit=limit,
                                                format=format)


# 두 수집 실행 비교
# /api/v2/coverage/runs/{run_id}/compare/{other_id}
@router.get("/api/v2/coverage/runs/{run_id}/compare/{other_id}")
def compare(run_id: uuid.UUID, other_id: uuid.UUID, scope_id: str | None = Query(default=None, max_length=512),
            principal: Person = Depends(operator), ctx=Depends(app_context)):
    """
    같은 연결·판·계약의 두 끝난 실행 비교

    Args:
        run_id: 앞 실행 ID
        other_id: 뒤 실행 ID
        scope_id: 비교할 범위 하나, 없으면 전체 (최대 512자)
        principal: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 공개 모양의 비교 결과
    """
    return metadata_coverage_service.compare_runs(ctx.repo, run_id, other_id, scope_id=scope_id)
