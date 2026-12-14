"""
명시적으로 등록한 소스 모듈로 기존 수집기를 조립

1. 작업자가 넘긴 비밀 해석기로 작업 payload에 연결 자격증명을 넣는다
2. 작업 종류로 소스 모듈을 찾아 그 모듈이 수집기를 만든다 (inline은 본문 하나, scope는 승인한 루트마다)

비밀 해석기와 공유 예산은 작업자가 가진다. 생성자 인자와 승인한 루트 변환은 소스마다 가지며, 모듈은 호출한 쪽이
이미 넘긴 클라이언트만 받는다.
"""

from __future__ import annotations

from collections.abc import Callable

from cremore.config import COLLECTOR_MAX_OBJECT_BYTES as DEFAULT_MAX_OBJECT_BYTES
from cremore.config import (
    COLLECTOR_MAX_REQUESTS,
    COLLECTOR_SCOPE_MAX_REQUESTS,
)
from cremore.engine.collector.collector_base_engine import Collector, CollectorError, RequestBudget
from cremore.engine.model.domain_model import ScanJob
from cremore.engine.source.source_contract_model import SCOPE_ONLY_JOB_KINDS
from cremore.engine.source.source_registry_engine import BY_JOB_KIND, BY_RESOURCE_TYPE

S3ClientFactory = Callable[[ScanJob], object]
HTTPClientFactory = Callable[[], object]


def build_collector(
    job: ScanJob,
    *,
    s3_client_factory: S3ClientFactory | None = None,
    s3_partition_factory: Callable[[ScanJob], str] | None = None,
    http_client_factory: HTTPClientFactory | None = None,
    secret_resolver: object | None = None,
    max_object_bytes: int = DEFAULT_MAX_OBJECT_BYTES,
    server_client_factory: Callable[[ScanJob, str, str], object] | None = None,
    server_scan_keys: Callable[[], list] | None = None,
) -> Collector:
    """
    작업 하나의 수집기 만들기

    Args:
        job: 스캔 작업
        s3_client_factory: 작업마다 S3 클라이언트를 만드는 함수 (AWS 소스만)
        s3_partition_factory: 작업마다 AWS 파티션(예: 'aws')을 알려 주는 함수 (AWS 소스만)
        http_client_factory: HTTP 클라이언트 생성기 (GitHub 앱 설치 토큰을 받을 때도 쓴다)
        secret_resolver: 연결 자격증명을 여는 비밀 해석기 (작업자가 넘긴다)
        max_object_bytes: 객체 하나의 최대 크기 (0보다 커야 한다)
        server_client_factory: (작업, 서비스, 리전) -> 서버 검사 역할 client (EC2 서버 루트만)
        server_scan_keys: () -> 서버 출력을 여는 CreMore 키 (EC2 서버 루트만)

    Returns:
        Collector: 작업 종류에 맞는 수집기, 모르는 종류면 ValueError
    """
    if max_object_bytes <= 0:
        raise ValueError("max_object_bytes must be positive")
    # 승인한 범위가 없는 작업은 자격증명을 풀거나 앱 토큰을 요청하기 전에 거절한다
    if job.kind in SCOPE_ONLY_JOB_KINDS:
        raise CollectorError("SCOPE_APPROVAL_REQUIRED")
    from cremore.engine.secretstore.secret_resolver_engine import inject_secret

    # 1. 연결 자격증명 넣기
    payload = inject_secret(job.kind, job.payload or {}, secret_resolver,
                            github_client_factory=http_client_factory)
    clients = {"s3_client_factory": s3_client_factory, "http_client_factory": http_client_factory,
               "max_object_bytes": max_object_bytes}
    # 2. 작업 종류의 소스 모듈이 수집기를 만든다
    module = BY_JOB_KIND.get(job.kind)
    if module is not None:
        if module.PROVIDER == "aws":
            clients["s3_partition_factory"] = s3_partition_factory
        return module.build_collector(job, payload, **clients)
    if job.kind == "scope":
        return _build_scoped(job, payload, s3_partition_factory=s3_partition_factory,
                             server_client_factory=server_client_factory, server_scan_keys=server_scan_keys, **clients)
    raise ValueError(f"unknown job kind {job.kind!r}")


def _build_scoped(
    job: ScanJob,
    p: dict,
    *,
    s3_client_factory=None,
    s3_partition_factory=None,
    http_client_factory=None,
    max_object_bytes: int = DEFAULT_MAX_OBJECT_BYTES,
    server_client_factory=None,
    server_scan_keys=None,
) -> Collector:
    """
    승인한 루트마다 수집기 하나를 만들고 프로필의 예산(요청·바이트·시간)을 함께 쓰게 묶는다

    Args:
        job: 범위 스캔 작업
        p: 자격증명을 넣은 작업 payload (roots·budgets·max_requests)
        s3_client_factory: 작업마다 S3 클라이언트를 만드는 함수 (build_collector와 같다)
        s3_partition_factory: 작업마다 AWS 파티션을 알려 주는 함수 (build_collector와 같다)
        http_client_factory: HTTP 클라이언트 생성기 (build_collector와 같다)
        max_object_bytes: 객체 하나의 최대 크기 (build_collector와 같다)
        server_client_factory: 서버 검사 역할 client를 만드는 함수 (build_collector와 같다)
        server_scan_keys: 서버 출력을 여는 키를 주는 함수 (build_collector와 같다)

    Returns:
        Collector: 루트 수집기를 묶은 ScopedCollector (등록되지 않은 리소스 종류의 루트는 건너뛴다)
    """
    from cremore.engine.collector.scoped_collector_sync import ScopedCollector

    budgets = p.get("budgets") or {}
    request_budget = RequestBudget(min(int(budgets.get("requests", COLLECTOR_MAX_REQUESTS)), int(p.get("max_requests", COLLECTOR_SCOPE_MAX_REQUESTS))))
    parts: list[Collector] = []
    for root in p.get("roots") or []:
        module = BY_RESOURCE_TYPE.get(root.get("resource_type"))
        if module is not None:
            extra = ({"s3_partition_factory": s3_partition_factory} if module.PROVIDER == "aws"
                     else {"s3_partition_factory": s3_partition_factory, "server_client_factory": server_client_factory,
                           "server_scan_keys": server_scan_keys}
                     if module.PROVIDER == "ec2" else {})
            parts.append(module.build_root(job, p, root, s3_client_factory=s3_client_factory,
                http_client_factory=http_client_factory, max_object_bytes=max_object_bytes,
                request_budget=request_budget, **extra))
    return ScopedCollector(parts, budget_bytes=budgets.get("bytes"), budget_seconds=budgets.get("seconds"))
