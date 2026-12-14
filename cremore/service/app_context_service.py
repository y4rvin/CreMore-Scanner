"""
API 프로세스가 한 번 조립해 요청마다 넘기는 service·engine 묶음(AppContext)

1. 시작 준비(prepare)
    1-1. DB 연결·스키마 맞추기
2. 설치 설정이 허용하는 SaaS·클라우드 연동 생성기 고르기(integrations)
    2-1. 격리 배포면 받은 키가 api 역할의 것인지 확인
    2-2. AWS 계정 세션·조사 생성기와 작업 진행 상태 조회 묶기
3. 설정 점검 후 AppContext 조립(build)
    3-1. 이 API가 쓰는 감사 행에 쓰는 순간의 MAC을 단다
    3-2. 인라인 스캔이 작업자와 같은 지문 키·검증 설정으로 돌게 스캔 service를 만든다
    3-3. 격리 배포의 AWS 읽기는 수집기에 맡기고, 주입하지 않은 AWS 신원·발견 조회는 기본 구현을 쓴다

controller는 dependency.app_context로 AppContext를 꺼내 service에 넘긴다.
저장소·캐시의 상태는 각 객체가 가진다. 이 묶음은 무엇을 쓸지만 고정한다.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from cremore.engine import settings_checker
from cremore.engine.detection.detection_engine import EngineConfig
from cremore.engine.detection.verifier_engine import VerifierConfig
from cremore.engine.store.catalog_store import CatalogStore
from cremore.engine.store.repository import Repository
from cremore.engine.store.schema_startup_engine import DatabaseSchemaError
from cremore.service import audit_integrity_service as audit_integrity
from cremore.service import aws_service, schema_upgrade_service
from cremore.service.scan_orchestration_service import ScanOrchestrationService
from cremore.utils.database import Database
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True, kw_only=True)
class AppContext:
    """API 프로세스의 저장소·설정과 SaaS·클라우드 연동 생성기(없으면 그 기능은 꺼짐)"""

    repo: Any
    settings: Any
    orchestrator: Any
    catalog_store: Any
    aws_sessions: Any = None
    task_states: Callable | None = None
    aws_role_validator: Callable | None = None
    aws_identity_probe: Callable | None = None
    aws_discovery_probe: Callable | None = None
    aws_discovery_sweep: Callable | None = None
    potential_access_factory: Callable | None = None
    secret_metadata_factory: Callable | None = None
    usage_service_factory: Callable | None = None
    # 이 API 프로세스의 AWS 신원 조회 결과를 목적별로 잠깐(15초) 둔다
    identity_cache: dict = field(default_factory=dict)
    artifact_upload_gate: asyncio.Semaphore = field(default_factory=lambda: asyncio.Semaphore(2))


def prepare(settings) -> Repository:
    """
    API 프로세스 시작 준비

    스키마는 저장소의 정의가 기준이다. 없는 테이블·컬럼만 만들므로(멱등) 새 DB에 따로 마이그레이션할 필요가 없다.
    제약 변경·데이터 이전(db-upgrade)이 남았으면 기동은 계속하고 /api/*가 503 SCHEMA_UPGRADE_REQUIRED를 낸다
    (main.py 미들웨어가 schema_revision을 직접 읽는다).

    Args:
        settings: 설정

    Returns:
        Repository: 스키마를 맞춘 DB의 저장소
    """
    # 1-1. DB 연결과 스키마 맞추기
    engine = Database.engine(settings.sqlalchemy_url)
    try:
        schema_upgrade_service.ensure(settings, engine, runtime_role="api")
    except DatabaseSchemaError as exc:
        if str(exc) != "SCHEMA_UPGRADE_REQUIRED":
            raise
        logger.warning("SCHEMA_UPGRADE_REQUIRED: run python -m cremore.main_admin db-upgrade")
    repo = Repository(engine, settings=settings)
    return repo


def task_states(repo):
    """
    실행 하나의 작업별 진행 상태 조회 함수

    Args:
        repo: 저장소

    Returns:
        Callable | None: run_id -> 작업 상태 목록, 작업 저장소를 열 수 없으면 None(진행 표시는 선택 기능)
    """
    try:
        from cremore.engine.store.task_store import TaskStore
        store = TaskStore(repo)
    except Exception as exc:  # 진행 표시는 선택 기능이다
        logger.debug("task_states: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return None
    return lambda run_id: store.run_states(run_id)


def integrations(settings, repo) -> dict:
    """
    이 설치 설정이 허용하는 SaaS·클라우드 연동 생성기 (build의 키워드 인자)

    Args:
        settings: 설정
        repo: 저장소

    Returns:
        dict: aws_sessions·조사 생성기·task_states
    """
    # 2-1. 격리 배포면 이 프로세스가 받은 키가 api 역할의 것인지 먼저 확인한다
    if getattr(settings, "isolated_deployment", False):
        from cremore.engine.secretstore.isolation_key_engine import validate_process_keys
        validate_process_keys(settings, "api")
    # 2-2. AWS 계정 세션과 읽기 전용 조사 생성기, 작업 진행 상태 조회
    return {**aws_service.investigation_factories(settings, repo), "task_states": task_states(repo)}


def build(repo, settings, *, aws_sessions=None, task_states=None, aws_role_validator=None, aws_identity_probe=None,
          aws_discovery_probe=None, aws_discovery_sweep=None, potential_access_factory=None,
          secret_metadata_factory=None, usage_service_factory=None) -> AppContext:
    """
    설정을 점검하고 API 프로세스의 AppContext를 조립

    ``aws_role_validator(account)``는 이 프로세스에서 구성원 계정 스캐너 역할을 확인한다. 없으면 그 확인은 역할을 실제로
    맡는 작업자에게 대기열로 넘긴다. ``aws_identity_probe(role_arn=None, sso_region=None)``는 이 API 프로세스의 AWS 신원,
    ``aws_discovery_probe(source, approved)``는 발견 원본이 지금 등록할 수 있는 계정(관리자가 연결 창을 열 때만, 읽기 전용),
    ``aws_discovery_sweep(source, approved, queue_validation)``은 요청한 등록 한 번이다. AWS 조사는 모두 그 계정의
    세션(aws_sessions)에서 돌고, 생성기는 그 세션으로 service를 만든다.

    Args:
        repo: 저장소
        settings: 설정
        aws_sessions: 계정별 AWS 세션 (격리 배포면 승인 선언만 여는 DeclaredSessions로 바뀐다)
        task_states: run_id -> 작업 상태 목록 조회 함수 (없으면 진행 표시 없음)
        aws_role_validator: 구성원 계정 스캐너 역할 확인 함수 (없으면 작업자에게 넘긴다)
        aws_identity_probe: 이 프로세스의 AWS 신원 조회 함수 (없으면 기본 구현)
        aws_discovery_probe: 발견 원본이 지금 등록할 수 있는 계정을 읽는 함수 (없으면 기본 구현)
        aws_discovery_sweep: 요청한 등록 한 번을 돌리는 함수 (없으면 기본 구현)
        potential_access_factory: 계정 세션으로 IAM 잠재 권한 평가 service를 만드는 함수 (없으면 그 조사는 꺼짐)
        secret_metadata_factory: (세션, 리전)으로 소스 연결 비밀 하나의 메타데이터 조회 service를 만드는 함수
            (없으면 꺼짐)
        usage_service_factory: 계정 세션으로 사용 기록(CloudTrail 이벤트·IAM 마지막 사용) 조사 service를 만드는 함수
            (없으면 꺼짐)
        (main은 integrations의 결과를 키워드 인자로 넘긴다)

    Returns:
        AppContext: 요청마다 controller가 service에 넘길 묶음
    """
    settings.validate_safety("api")
    settings_checker.check(settings)
    # 3-1. 감사 행 MAC
    audit_integrity.attach(repo, settings)
    # 3-2. 인라인 스캔도 작업자와 같은 지문 키·검증 스위치를 설정에서 읽는다
    orchestrator = ScanOrchestrationService(
        repo,
        config=EngineConfig(
            fingerprint_key=settings.fingerprint_key_bytes,
            # 아는 GitHub 호스트는 스캔마다 등록한 연결에서 다시 읽는다(scan_switch_store.verify_config_for)
            verify=VerifierConfig(enabled=settings.verification_enabled),
            scan_engine=settings.detection_scan_engine,
        ),
        rule_provider=repo.list_rules,
    )
    # 3-3. AWS 세션과 기본 조회
    if getattr(settings, "isolated_deployment", False):
        from cremore.service.aws_request_service import DeclaredSessions
        aws_sessions = DeclaredSessions(repo, settings)
    if aws_identity_probe is None:
        aws_identity_probe = aws_service.default_identity_probe(settings)
    if aws_discovery_probe is None:
        aws_discovery_probe = aws_service.default_discovery_probe(settings)
    if aws_discovery_sweep is None:
        aws_discovery_sweep = aws_service.default_discovery_sweep(settings, repo)
    return AppContext(
        repo=repo, settings=settings, orchestrator=orchestrator,
        catalog_store=CatalogStore(repo), aws_sessions=aws_sessions,
        task_states=task_states, aws_role_validator=aws_role_validator, aws_identity_probe=aws_identity_probe,
        aws_discovery_probe=aws_discovery_probe, aws_discovery_sweep=aws_discovery_sweep,
        potential_access_factory=potential_access_factory, secret_metadata_factory=secret_metadata_factory,
        usage_service_factory=usage_service_factory,
        artifact_upload_gate=asyncio.Semaphore(settings.artifact_max_concurrent_uploads))
