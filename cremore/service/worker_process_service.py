"""
작업자 프로세스 조립과 실행 (cremore-worker)

1. 시작 준비: 설정 점검, DB 연결, 실행 역할의 스키마 맞추기(prepare)
2. 작업자 조립(build_worker): 설치 설정이 허용하는 SaaS·클라우드 클라이언트·조사·발견 생성기를 WorkerService에 넘긴다
    2-1. 제어(control) 역할은 스캔하지 않으므로 클라이언트 없이 만든다
    2-2. 연결 비밀은 작업할 때 봉인을 풀어 쓰고, 작업·연결에 남기지 않는다
3. 실행(serve): 스캔하는 역할은 작업 실행 프로세스를 감독하고, 전용 역할은 루프 하나를 돈다
    3-1. Slack 알림은 컨테이너당 한 스레드에서만 보낸다(작업 실행 프로세스에서는 보내지 않는다)
"""

from __future__ import annotations

import logging

from cremore.config import WORKER_HTTP_TIMEOUT_SECONDS
from cremore.engine import settings_checker
from cremore.engine.aws import sdk_client_engine as aws_sdk
from cremore.engine.secretstore.sealing_key_engine import credential_sealing_keys, sealing_keys
from cremore.utils.http_client import create_client
from cremore.utils.logger import STACK_ONLY, configure_logging

logger = logging.getLogger(__name__)


def prepare(settings):
    """
    작업자 프로세스 시작 준비

    작업자가 API보다 먼저 뜰 수 있으므로 스키마를 직접 맞춘다(멱등). 작업자마다 한 번이고, 작업 실행 프로세스는
    그 뒤에 떠서 마이그레이션하지 않는다.

    Args:
        settings: 작업자 설정 (get_settings("worker"))

    Returns:
        Repository: 스키마를 맞춘 DB의 저장소
    """
    from cremore.engine.operations.process_role_checker import execution_role
    from cremore.engine.store.repository import Repository
    from cremore.service.schema_upgrade_service import ensure
    from cremore.utils.database import Database

    # 1. 설정 점검, DB 연결, 실행 역할의 스키마 맞추기
    settings_checker.check(settings)
    engine = Database.engine(settings.sqlalchemy_url)
    ensure(settings, engine, runtime_role=execution_role(settings))  # 버전이 낮으면 기동하지 않는다(HTTP 표면 없음)
    return Repository(engine, settings=settings)


def build_worker(settings, repo, *, collection_only=False, check_only=False):
    """
    설치 하나의 작업자에 선택 기능(SaaS·클라우드 클라이언트·조사·발견 생성기)을 잇는다

    DB 없이도 조립을 확인할 수 있게 :func:`prepare`와 나눈다: 잘못된 모양으로 넘긴 service는 트리거 예외를 모두 삼키는
    폴링 루프 안에서 실패하고, 그러면 멈추는 대신 조용해진다.

    Args:
        settings: 작업자 설정
        repo: 저장소
        collection_only: 추가 실행기는 발급 목록·메타데이터 수집과 알림이 가리킨 사람 다시 읽기만 맡는다.
        check_only: True면 연동 권한·AWS 역할 확인과 탐지 저장만 맡는다.

    Returns:
        WorkerService: 조립한 작업자 (제어 역할이면 클라이언트 없이)
    """
    # 2. 설치 설정이 허용하는 SaaS·클라우드 클라이언트·조사·발견 생성기를 WorkerService에 넘긴다
    from cremore.engine.operations.process_role_checker import execution_role
    role = execution_role(settings)
    if getattr(settings, "isolated_deployment", False):
        from cremore.engine.secretstore.isolation_key_engine import validate_process_keys
        validate_process_keys(settings, role)
    # 2-1. 제어 역할은 스캔하지 않으므로 클라이언트 없이
    if role == "control":
        from cremore.service.worker_service import WorkerService
        return WorkerService(repo, settings=settings, collection_only=collection_only, check_only=check_only)
    from cremore.engine.aws.readonly_operation_checker import readonly_client
    from cremore.engine.source.collector_builder_engine import installation_mib
    from cremore.service.collector_factory_service import build_collector
    from cremore.service.scan_orchestration_service import ScanOrchestrationService
    from cremore.service.worker_service import WorkerService

    def scanner_client(service, **kwargs):
        """
        읽기 전용 작업만 허용하도록 감싼 boto3 클라이언트

        Args:
            service: AWS 서비스 이름 (예: 'sts', 'organizations')
            **kwargs: boto3.client에 넘길 인자 (예: region_name)

        Returns:
            읽기 전용 클라이언트
        """
        return readonly_client(aws_sdk.client(service, **kwargs), service)
    # 선택 기능: 발견한 AWS 주체의 권한을 정리된 IAM 잠재 접근으로 점수 매긴다. 읽기 전용이지만 스캐너 자격증명으로
    # IAM을 부른다
    from cremore.engine.aws.account_session_engine import AccountSessions, boto3_client_factory

    worker_ref: dict = {}

    def worker_identity(purpose, fresh):
        """
        AWS 세션 관리자가 묻는 작업자의 신원 (스캐너 신원만 답한다)

        Args:
            purpose: 신원 용도 (작업자는 'scanner'만 답한다)
            fresh: True면 캐시를 쓰지 않고 다시 확인한다

        Returns:
            dict: 작업자의 AWS 신원, 답할 수 없으면 {"state": "ERROR", ...}
        """
        # 작업자는 스캔만 한다: 알리고 유지하는 신원은 스캐너 신원이다
        worker = worker_ref.get("worker")
        if purpose != "scanner" or worker is None:
            return {"state": "ERROR", "error_code": "PURPOSE_NOT_AVAILABLE_IN_WORKER"}
        return worker.aws_identity(refresh=fresh) or {"state": "ERROR"}

    aws_sessions = AccountSessions(repo, settings, client_factory=boto3_client_factory(settings), identity=worker_identity)
    from cremore.engine.aws.account_access_checker import require_current_access
    from cremore.engine.aws.worker_session_engine import ContentSessions

    aws_content_sessions = ContentSessions(aws_sessions, require_current_access)
    from cremore.engine.aws.investigation.potential_access_engine import provider_from_sessions

    # 주체마다 작업자의 신원이 아니라 그 주체의 계정에서 평가한다. 권한이 없으면 평가하지 않은 신호로 남는다
    provider = provider_from_sessions(aws_sessions, settings.aws_region)

    # 수집기가 쓰는 SDK·HTTP 클라이언트는 작업마다 필요할 때 만든다: 인라인 작업만 있으면 boto3·httpx 없이도 작업자가 뜬다
    def s3_client_factory(job):
        """
        작업의 승인된 AWS 계정으로 S3 클라이언트를 만든다

        Args:
            job: 스캔 작업 (payload의 region, 없으면 설정의 리전. s3_endpoint가 있으면 그 S3 주소·주소 종류로 —
                주소를 적었으면 서명 리전은 주소의 리전)

        Returns:
            S3 클라이언트

        Raises:
            ValueError: AWS_S3_ENDPOINT_INVALID — payload의 S3 주소를 다시 검사해 받지 않을 때
        """
        from cremore.engine.aws.s3_endpoint_engine import client_options

        p = job.payload or {}
        endpoint = client_options(p.get("s3_endpoint"))
        region = endpoint.pop("region", None) or p.get("region") or settings.aws_region
        return aws_content_sessions.client(job, "s3", region, **({"endpoint": endpoint} if endpoint else {}))

    def s3_partition_factory(job):
        """
        작업의 AWS 계정이 속한 파티션을 승인 근거에서 읽는다

        Args:
            job: 스캔 작업

        Returns:
            str: 파티션 (aws·aws-cn·aws-us-gov·aws-eusc), 승인이 막혔으면 AccessBlockedError
        """
        from cremore.engine.aws import account_access_checker as aws_access

        aws_content_sessions.require_current(job)
        code, _account, approved = aws_sessions.refusal((job.payload or {}).get("account_id"), aws_access.SCANNER)
        partition = approved.get("partition") if isinstance(approved, dict) else None
        if code or partition not in ("aws", "aws-cn", "aws-us-gov", "aws-eusc"):
            raise aws_access.AccessBlockedError(code or "AWS_PARTITION_UNAVAILABLE")
        return partition

    from cremore.engine.aws import server_scan_key_store

    def server_client_factory(job, service, region):
        """
        작업의 승인된 AWS 계정에서 서버 검사 역할 client를 만든다(따로 켜는 EC2 서버 안 키 검사)

        Args:
            job: 스캔 작업
            service: 'ssm'·'ec2'·'s3'
            region: 서버 리전

        Returns:
            서버 검사 작업만 부르는 client
        """
        return aws_content_sessions.server_client(job, service, region)

    def http_client_factory(**options):
        """
        HTTP 클라이언트를 만든다 (제한 30초)

        Args:
            **options: httpx.Client에 넘길 인자 (예: verify)

        Returns:
            httpx.Client
        """

        # 발급처·서명 조회는 연결의 TLS 설정(verify=...)을 넘긴다
        return create_client(timeout=WORKER_HTTP_TIMEOUT_SECONDS, **options)

    # 2-2. 연결의 secret_ref(CreMore가 봉인한 토큰)는 스캔할 때 푼다. 원문은 작업이나 연결에 절대 저장하지 않는다
    from cremore.engine.secretstore.secret_resolver_engine import SecretResolver
    from cremore.service.gitlab_oauth_service import TokenResolver

    # GitLab OAuth 연결의 봉투는 접근 토큰으로 열린다(쓸 때 갱신 — 이 작업자가 토큰 주소를 부른다)
    secret_resolver = TokenResolver(SecretResolver(sealing_key=credential_sealing_keys(settings)
                                                   if getattr(settings, "isolated_deployment", False) else sealing_keys(settings)),
                                    repo, settings, http_client_factory)

    def resolver_for(job):
        """
        작업의 연결 비밀을 푸는 해석기 (격리 배포면 연결 소유 근거를 확인한 해석기)

        Args:
            job: 스캔 작업

        Returns:
            SecretResolver
        """
        if not getattr(settings, "isolated_deployment", False):
            return secret_resolver
        from cremore.engine.onboarding.credential_access_checker import resolver_for_child
        return resolver_for_child(repo, "content", job.connection_id, secret_resolver,
                                  payload=job.payload, settings=settings, job_kind=job.kind)

    def collector_factory(job):
        """
        작업에 맞는 수집기를 만든다 (연결 비밀은 스캔할 때 푼다)

        Args:
            job: 스캔 작업

        Returns:
            Collector (파일 크기 상한은 관리자가 고른 설치 상한 — 수집기를 만들 때마다 읽어 다시 시작이 필요 없다)
        """
        return build_collector(
            job,
            s3_client_factory=s3_client_factory,
            s3_partition_factory=s3_partition_factory,
            http_client_factory=http_client_factory,
            secret_resolver=resolver_for(job),
            max_object_bytes=installation_mib(repo) << 20,
            server_client_factory=server_client_factory,
            server_scan_keys=lambda: server_scan_key_store.keys(repo, settings),
        )

    # 연결 자신의 자격증명으로 하는 읽기 전용 신원 확인(작업 종류 credential-check). 토큰은 여기서 풀고 저장하지 않는다
    def credential_checker(job):
        """
        작업의 연결 자신의 자격증명으로 읽기 전용 신원 확인을 한다

        Args:
            job: credential-check 작업

        Returns:
            확인 결과 (run_credential_check가 돌려주는 값)
        """
        from cremore.service.credential_check_service import run_credential_check

        return run_credential_check(
            job.payload or {},
            http_client_factory=http_client_factory,
            # 확인은 생성기에 payload를 넘기고, 스캔 생성기는 작업을 받는다
            s3_client_factory=lambda _payload: s3_client_factory(job),
            sts_client_factory=lambda: aws_content_sessions.client(job, "sts", settings.aws_region),
            secret_resolver=resolver_for(job),
        )

    # 일시적인 값 읽기를 허락하는 것은 대기열 작업의 표시가 아니라 소스 소유자의 켜진 계획이다
    def secret_scanning_reader(job):
        """
        secret scanning 알림을 읽는다 (값 읽기는 소스 소유자의 켜진 계획이 허락할 때만)

        Args:
            job: secret scanning 작업

        Returns:
            github_alert_service.read의 결과
        """
        from cremore.service.github_alert_service import read

        return read(worker_ref["worker"], job, resolver_for=resolver_for,
                    http_client_factory=http_client_factory)

    # 승인된 저장소·공간에서 지난 확인 뒤로 바뀐 것(변경 피드, cremore.service.change_feed_service).
    # 자격증명은 스캔처럼 여기서 푼다
    def change_reader(payload, roots, states, request_budget):
        """
        승인된 저장소·공간에서 지난 확인 뒤로 바뀐 것을 읽는다 (변경 피드)

        Args:
            payload: 변경 피드 작업의 payload
            roots: 승인된 루트
            states: 루트마다 지난 확인 상태
            request_budget: 요청 예산

        Returns:
            루트마다 바뀐 것 (read_changes가 돌려주는 값)
        """
        from cremore.engine.collector.collector_base_engine import guard_requests
        from cremore.engine.scanning.change_feed_engine import read_changes
        from cremore.engine.secretstore.secret_resolver_engine import inject_secret
        from cremore.engine.store.scan_store import ScanStore

        resolved_for_change = secret_resolver
        if getattr(settings, "isolated_deployment", False):
            from cremore.engine.onboarding.credential_access_checker import resolver_for_child
            resolved_for_change = resolver_for_child(repo, "content", payload.get("connection_id"),
                                                     secret_resolver, payload=payload, settings=settings, job_kind="scope")
        resolved = inject_secret("scope", payload, resolved_for_change, github_client_factory=http_client_factory)
        # 연결의 스캔과 함께 DB를 통해 속도를 맞춘다(Notion은 초당 2.5회와 Retry-After)
        with guard_requests(None, pacing=ScanStore(repo)):
            # 루트마다 요청 두어 개를 기다리므로 실행기 수만큼 동시에 읽는다(느린 회사 GitLab에서 하나씩은 분당 약 40개)
            return read_changes(resolved, roots, states, http_client=http_client_factory, request_budget=request_budget,
                                concurrency=settings.effective_worker_concurrency)

    # Notion 실행의 계획은 승인된 페이지의 머리 정보를 검색 한 번으로 읽는다(cremore.service.scan_runtime_service).
    # 자격증명은 스캔처럼 여기서 풀고, 런타임이 DB를 통해 그 순회의 속도를 맞춘다
    def plan_reader(job, read, roots, request_budget):
        """
        Notion 실행 계획이 승인된 페이지의 머리 정보를 검색 한 번으로 읽는다

        Args:
            job: scope 작업
            read: SaaS·클라우드의 plan_metadata 훅
            roots: 승인된 페이지 루트
            request_budget: 요청 예산

        Returns:
            페이지 ID별 머리 정보
        """
        from cremore.engine.secretstore.secret_resolver_engine import inject_secret

        payload = inject_secret(job.kind, job.payload or {}, resolver_for(job), github_client_factory=http_client_factory)
        with http_client_factory() as client:
            return read(payload, roots, http_client=client, request_budget=request_budget)

    def key_range_reader(job, bucket, request_budget):
        """
        버킷 전체 나열을 나눌 키 구간 경계를 그 버킷의 인벤토리 보고서에서 찾는다(작업 계정의 읽기 전용 S3 client)

        Args:
            job: scope 작업
            bucket: 버킷 이름
            request_budget: 요청 예산

        Returns:
            list[str]: 경계 키, 보고서가 없으면 빈 목록
        """
        from cremore.engine.aws.s3_key_range_engine import boundaries

        return boundaries(s3_client_factory(job), bucket, request_budget)

    # 대시보드 스캔 범위 카탈로그를 위한 메타데이터만의 리소스 목록(작업 종류 catalog-refresh): 버킷·저장소·페이지,
    # 콘텐츠는 절대 읽지 않는다
    def catalog_lister(job):
        """
        범위 카탈로그를 위한 메타데이터만의 리소스 목록 (콘텐츠는 읽지 않는다)

        Args:
            job: catalog-refresh 작업

        Returns:
            리소스 목록 (버킷·저장소·페이지)
        """
        from cremore.engine.scanning.catalog_dispatch_engine import list_resources
        from cremore.engine.secretstore.secret_resolver_engine import inject_secret

        payload = inject_secret(
            "catalog-refresh",
            job.payload or {},
            resolver_for(job),
            github_client_factory=http_client_factory,
        )
        if payload.get("provider") == "aws":
            from datetime import UTC, datetime

            from cremore.engine.aws.s3_source_engine import list_resources as aws_resources
            from cremore.engine.aws.server_source_engine import list_resources as server_resources
            from cremore.engine.collector.collector_base_engine import RequestBudget

            now, partition = datetime.now(UTC), s3_partition_factory(job)
            # S3 검사를 끈 계정(EC2 서버만)은 버킷을 나열하지 않는다
            items, completeness = aws_resources(
                payload, payload["connection_kind"], payload["connection_id"],
                s3_client=lambda: s3_client_factory(job), s3_partition=partition,
                now=now, request_budget=RequestBudget(),
            ) if payload.get("s3_scan") is not False else ([], "COMPLETE")
            if payload["connection_kind"] != "aws" or payload.get("reference"):
                return items, completeness
            # 서버 검사를 켠 계정은 리전마다 서버 항목도(AWS를 부르지 않는다 — 서버는 실행마다 찾는다)
            servers, _complete = server_resources({**payload, "partition": partition}, payload["connection_kind"],
                                                  payload["connection_id"], now=now)
            return items + servers, completeness
        return list_resources(
            payload, s3_client=lambda: s3_client_factory(job), http_client=http_client_factory
        )

    from cremore.engine.detection.detection_engine import EngineConfig
    from cremore.engine.detection.verifier_engine import VerifierConfig

    # 엔진은 자기 VerifierConfig가 켜져 있을 때만 검증한다. 스캔마다의 `verify` 표시만으로는 모자란다. 키를 건 지문도
    # 마찬가지다
    orchestrator = ScanOrchestrationService(
        repo,
        config=EngineConfig(
            fingerprint_key=settings.fingerprint_key_bytes,
            # 아는 GitHub 호스트는 스캔마다 등록한 연결에서 다시 읽는다(scan_switch_store.verify_config_for)
            verify=VerifierConfig(enabled=settings.verification_enabled),
            scan_engine=settings.detection_scan_engine,
        ),
        potential_access_provider=provider,
        rule_provider=repo.list_rules,  # 운영자 규칙은 작업마다 컴파일한다
    )
    # 소스 스캔 클라이언트와 일부러 나눈다: 운영자가 확인한 CreMore 전용 큐는 이 소비자만 만진다. 연결된 큐가 있는 첫
    # 폴링에서 만들므로 큐가 없는 작업자는 그 리전을 풀지 않고, 큐를 연결한 관리자는 아무것도 다시 시작하지 않아도 된다
    _sqs = {}

    def sqs_client():
        """
        변경 알림 대기열을 읽는 SQS 클라이언트 (첫 호출 때 만들어 다시 쓴다)

        Returns:
            SQS 클라이언트
        """

        if "client" not in _sqs:
            _sqs["client"] = aws_sdk.client("sqs", region_name=settings.aws_region)
        return _sqs["client"]

    def lifecycle_sqs_client(region):
        """
        계정 수명 주기 이벤트 대기열용 SQS 클라이언트 (리전마다 하나를 다시 쓴다)

        Args:
            region: AWS 리전 (예: 'ap-northeast-2')

        Returns:
            SQS 클라이언트
        """
        if region not in _sqs:
            _sqs[region] = aws_sdk.client("sqs", region_name=region)
        return _sqs[region]

    def control_tower_client(account_id, region):
        """
        Control Tower를 읽는 클라이언트 (관리 계정의 스캐너 세션으로)

        Args:
            account_id: 관리 계정 번호 (예: '123456789012')
            region: AWS 리전

        Returns:
            Control Tower 클라이언트
        """
        from cremore.engine.aws import account_access_checker as aws_access
        # Organizations 구성원이라고 관리 계정 API에 접근할 수 있는 것은 아니다
        return aws_sessions.open(account_id, aws_access.SCANNER).client("controltower", region)
    from cremore.engine.aws import scanner_identity_engine as aws_identity
    from cremore.engine.aws.investigation.role_validation_checker import validate_account_access

    def aws_identity_probe():
        """
        이 프로세스의 SDK 자격증명 체인이 실제로 가리키는 AWS 신원

        Returns:
            dict: STS·IAM으로 확인한 신원과 credential_source
        """

        session = aws_sdk.session()
        region = settings.aws_region
        local = aws_identity.local_sso_session()
        identity = aws_identity.describe(readonly_client(session.client("sts", region_name=region), "sts"),
                                         readonly_client(session.client("iam", region_name=region), "iam"),
                                         sso_region=local["region"], sso_start_url=local["start_url"])
        identity["credential_source"] = aws_identity.server_workload_source(session)
        return identity

    def sso_probe(account):
        """
        SSO_PERMISSION_SET 계정을 그 계정을 스캔하는 프로세스에서 증명한다

        확인마다 만들므로 호스트에서 `aws sso login`으로 새로 받은 토큰을 작업자를 다시 시작하지 않고 쓴다.

        Args:
            account: 확인할 AWS 계정

        Returns:
            RoleValidation: 확인 결과 (리전·캐시·로그인 문제는 코드와 함께 INVALID)
        """

        from cremore.engine.aws import account_access_checker as aws_access
        from cremore.engine.aws import sso_assignment_engine as aws_sso
        from cremore.engine.aws.investigation.role_validation_checker import (
            RoleValidation,
            validate_sso_access,
        )

        approved = aws_access.approval(repo, aws_access.SCANNER)
        try:
            region = aws_sso.region_for(approved)
            token = aws_sso.access_token()
        except aws_sso.SsoRegionUnknownError:
            logger.debug("sso_probe: handled with a fallback", exc_info=True, extra=STACK_ONLY)
            return RoleValidation("INVALID", "no Identity Center Region is configured",
                                  code="IDENTITY_CENTER_REGION_REQUIRED")
        except aws_sso.SsoCacheNotWritableError:
            # 계정에 관한 사실이 아니다: 캐시를 다시 쓸 수 없다
            logger.debug("sso_probe: handled with a fallback", exc_info=True, extra=STACK_ONLY)
            return RoleValidation("INVALID", "the Identity Center token cache is not writable",
                                  code="SSO_CACHE_NOT_WRITABLE")
        except aws_identity.AwsLoginRequiredError:
            logger.debug("sso_probe: handled with a fallback", exc_info=True, extra=STACK_ONLY)
            return RoleValidation("INVALID", "the Identity Center sign-in expired", code="AWS_LOGIN_REQUIRED")

        def sts_for(credentials):
            """
            받은 임시 자격증명 자신의 STS 클라이언트 (스캐너의 것은 허브를 알려 준다)

            Args:
                credentials: AccessKeyId·SecretAccessKey·SessionToken을 가진 dict

            Returns:
                STS 클라이언트
            """
            # 받은 세션 자신의 클라이언트. 스캐너의 것은 허브를 알려 준다
            return aws_sdk.client("sts", region_name=settings.aws_region,
                                aws_access_key_id=credentials["AccessKeyId"],
                                aws_secret_access_key=credentials["SecretAccessKey"],
                                aws_session_token=credentials["SessionToken"])

        return validate_sso_access(account, scanner_client("sso", region_name=region), token, sts_for)

    def aws_role_checker(account):
        """
        계정 접근(역할 또는 SSO 권한 세트)을 증명한다

        Args:
            account: 확인할 AWS 계정

        Returns:
            RoleValidation: 확인 결과
        """
        return validate_account_access(account, scanner_client("sts", region_name=settings.aws_region),
                                       sso_probe=sso_probe)

    # 선택 기능: 위임 관리자 계정에서 조직의 계정 목록을 읽어 새 계정을 손으로 더하지 않아도 스캔에 등록한다.
    # 스윕을 돌릴지는 폴링마다 읽는 관리자의 대시보드 스위치다
    def org_client_factory():
        """
        조직의 계정 목록을 읽는 Organizations 클라이언트

        Returns:
            읽기 전용 Organizations 클라이언트
        """
        return scanner_client("organizations", region_name=settings.aws_region)

    worker_ref["worker"] = worker = WorkerService(
        repo,
        orchestrator=orchestrator,
        collector_factory=collector_factory,
        verify=settings.verification_enabled,
        credential_checker=credential_checker,
        secret_scanning_reader=secret_scanning_reader,
        catalog_lister=catalog_lister,
        settings=settings,
        collection_only=collection_only,
        check_only=check_only,
        sqs_client_factory=sqs_client,
        aws_identity_probe=aws_identity_probe,
        aws_role_checker=aws_role_checker,
        org_client_factory=org_client_factory,
        control_tower_client_factory=control_tower_client,
        lifecycle_sqs_client_factory=lifecycle_sqs_client,
        aws_sessions=aws_sessions,
        aws_content_sessions=aws_content_sessions,
        metadata_secret_resolver=secret_resolver,
        change_reader=change_reader,
        http_client_factory=http_client_factory,
        plan_reader=plan_reader,
        key_range_reader=key_range_reader,
    )
    return worker


def task_runner(stop, wake, liveness, slot) -> None:
    """
    스캔하는 작업자의 작업 실행 프로세스 하나 (자기 설정·엔진·저장소·작업자를 가진, 띄운 프로세스)

    Args:
        stop: 멈춤 신호
        wake: 깨우기 값 (감독자가 볼 것이 있을 때 바꾼다)
        liveness: 생존 신호
        slot: 실행 프로세스 번호
    """
    import signal

    # Ctrl+C는 프로세스 그룹 전체에 간다. 감독자가 실행 프로세스를 순서대로 멈춘다
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    configure_logging()
    log = logger
    try:
        from cremore.config import get_settings
        from cremore.engine.store.repository import Repository
        from cremore.service.process_supervisor_service import run_task_loop
        from cremore.utils.database import Database

        settings = get_settings("worker")
        settings_checker.check(settings)
        repo = Repository(Database.engine(settings.sqlalchemy_url), settings=settings)
        # 일반 → 수집 전용 → 짧은 작업(권한 확인·탐지 저장) 전용 순서로 독립 프로세스를 배정한다.
        collection_end = settings.effective_worker_concurrency + settings.worker_collection_concurrency
        collection_only = settings.effective_worker_concurrency <= slot < collection_end
        check_only = slot >= collection_end
        worker = build_worker(settings, repo, collection_only=collection_only, check_only=check_only)
        log.info("task runner %d ready (collection_only=%s, check_only=%s)", slot, collection_only, check_only)
        run_task_loop(worker, stop, wake, liveness)
    except Exception as exc:  # 예외 문구에는 SQL 매개변수가 실릴 수 있다. 감독자가 실행 프로세스를 다시 띄운다
        # 빠져나간 예외에 multiprocessing이 다시 띄울 때마다 찍을 스택트레이스 대신 이것만 남긴다
        log.exception("task runner %d stopped: %s", slot, type(exc).__name__, extra=STACK_ONLY)
        raise SystemExit(1) from None


def serve(settings, repo, worker) -> None:
    """
    작업자 실행: 작업을 맡는 역할(mixed·collector)은 작업 실행 프로세스를 감독하고, 제어 역할은 루프 하나를 돈다

    Args:
        settings: 작업자 설정
        repo: 저장소
        worker: build_worker가 만든 작업자
    """
    # 3. 스캔하는 역할은 작업 실행 프로세스를 감독하고, 전용 역할은 루프 하나를 돈다
    if worker.execution_role not in ("mixed", "collector"):
        worker.run_forever(heartbeat_path=settings.worker_heartbeat_file)
        return
    from cremore.config import GITHUB_HISTORY_CLONE_DIR
    from cremore.engine.collector.clone_disk_engine import CloneDisk, CloneUnavailableError

    try:  # 이력 pack 자리: 죽은 실행이 남긴 받다 만 것·보관 시간이 지난 것을 시작 때 지우고 남은 공간을 한 줄 남긴다
        disk = CloneDisk(GITHUB_HISTORY_CLONE_DIR)
        disk.prepare()
        enough, note = disk.describe()
        logger.log(logging.INFO if enough else logging.WARNING, note)
    except CloneUnavailableError:  # 자리를 쓸 수 없다(이미지 밖 설치): 그 이력 검사는 API 방식으로 걷는다
        logger.info("history pack volume unavailable; GitHub history scans walk the API")
    from cremore.service.process_supervisor_service import ProcessSupervisor as Supervisor
    from cremore.service.worker_service import ALERT_GRACE_SECONDS, ALERT_ROLES, ALERT_SECONDS

    concurrency = (settings.effective_worker_concurrency + settings.worker_collection_concurrency
                   + settings.worker_check_concurrency)
    supervisor = Supervisor(worker, concurrency, target=task_runner, heartbeat_path=settings.worker_heartbeat_file)
    worker.stopping = supervisor.stopping  # 제어 루프의 긴 트리거 실행(다시 평가)이 신호 뒤 묶음 사이에 멈춘다
    if worker.execution_role in ALERT_ROLES:
        # 3-1. Slack 알림은 자기 스레드에서 약 1초마다 보낸다: 컨테이너당 하나이고 작업 실행 프로세스에서는 보내지 않는다.
        # 종료할 때는 진행 중인 회차에 새로 보내지 말라고 알리고 보내는 중인 메시지를 기다린다
        alerts = supervisor.alongside(
            "slack-alerts", ALERT_SECONDS,
            lambda: worker.deliver_alerts(stop=lambda: supervisor.stopping() or alerts.stopped.is_set()),
            grace=ALERT_GRACE_SECONDS)
    supervisor.run()
