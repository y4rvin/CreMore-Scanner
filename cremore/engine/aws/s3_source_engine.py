"""Amazon S3 콘텐츠 소스 모듈: 버킷·prefix 범위와 수집기 조립"""


from cremore.config import AWS_IAM_CONSOLE_URL, TRIGGER_HISTORY_S3_INTERVAL
from cremore.engine.source.source_contract_model import SOURCE_CONTRACTS

_CONTRACT = SOURCE_CONTRACTS['aws']

PROVIDER = _CONTRACT.provider
SOURCE_TYPE = _CONTRACT.source_type
JOB_KINDS = _CONTRACT.job_kinds
RESOURCE_TYPES = _CONTRACT.resource_types
SCOPE_KIND = _CONTRACT.scope_kind
FILTERS = ("account_id", "region")
CAPABILITY_ORDER = 0
TOKEN_AUTH = _CONTRACT.token_auth
ACCESS_CONTEXT_SCOPE = "location"
CONTEXT_AWS_SESSION = True
# 예전 객체 버전 검사를 다 따라잡은 뒤 다시 보는 간격(처음부터 다시 나열해 길다)
HISTORY_INTERVAL = TRIGGER_HISTORY_S3_INTERVAL
# 예산으로 멈춘 스캔을 객체 키 커서(start_after)에서 잇는다
RESUMABLE = True
CAPABILITY = {"id": "s3", "name": "Amazon S3", "command": "s3", "kind": "BATCH",
    "description": "Objects under bucket[/prefix], read with the scanner's own AWS identity.",
    "credential_env": [], "external_credential_env": [],
    "profile_runnable": True, "requires_compatibility": False}
REVOCATION_GUIDANCE = (
    ("This connection used the scanner's own AWS identity; nothing is revoked at AWS. Review the "
     "scanner role's trust and permissions in IAM if it should no longer reach this bucket."),
    AWS_IAM_CONSOLE_URL)


def validate_config(cfg):
    """
    연결 설정 검사

    Args:
        cfg: 연결 설정 (bucket 필수)

    Returns:
        dict: 그대로의 설정

    Raises:
        ValueError: bucket이 없을 때
    """
    if not cfg.get("bucket"):
        raise ValueError("aws connection requires config: bucket")
    return cfg


def job_payload(cfg):
    """
    스캔 작업 payload

    Args:
        cfg: 연결 설정

    Returns:
        dict: bucket·prefix·region·account_id
    """
    return {"bucket": cfg["bucket"], "prefix": cfg.get("prefix", ""),
            "region": cfg.get("region", ""), "account_id": cfg.get("account_id", "")}


def job_kind(cfg):
    """
    스캔 작업 종류

    Args:
        cfg: 연결 설정

    Returns:
        str: "s3"
    """
    return "s3"


def exposure_context(payload, location, *, http_client, members=True, aws_sessions=None, check_scope=None):
    """
    노출 위치의 접근 맥락(버킷 정책·ACL 주체, s3_policy_context_engine.read에 맡긴다)

    Args:
        payload: 작업 payload
        location: 노출 위치
        http_client: 쓰지 않는다
        members: False면 주체를 읽지 않는다
        aws_sessions: 계정 세션 생성기
        check_scope: 범위·승인 확인 함수

    Returns:
        dict: codeowners·author·members 맥락
    """
    from cremore.engine.aws.s3_policy_context_engine import read

    return read(payload, location, aws_sessions=aws_sessions, check_scope=check_scope, members=members)


def scope_ref(cfg):
    """
    범위 참조 이름

    Args:
        cfg: 연결 설정

    Returns:
        str: 'bucket/prefix', prefix가 없으면 'bucket'
    """
    return f"{cfg.get('bucket', '')}/{cfg['prefix']}" if cfg.get("prefix") else cfg.get("bucket", "")


def build_collector(job, payload, *, s3_client_factory=None, http_client_factory=None,
                    max_object_bytes=None, s3_partition_factory=None):
    """
    작업 전체(루트 없음)의 S3 수집기

    Args:
        job: 작업
        payload: 작업 payload (bucket·prefix·account_id·region·watermark_since·failed_keys·watched_keys·start_after)
        s3_client_factory: 작업 -> S3 client (없으면 ValueError)
        http_client_factory: 쓰지 않는다
        max_object_bytes: 객체 크기 상한
        s3_partition_factory: 작업 -> AWS 파티션 (없으면 'aws')

    Returns:
        S3Collector: 수집기
    """
    from cremore.engine.aws.s3_collector_sync import S3Collector
    from cremore.engine.source.collector_builder_engine import object_limit

    if s3_client_factory is None:
        raise ValueError("s3 job requires an s3 client factory")
    partition = s3_partition_factory(job) if s3_partition_factory is not None else "aws"
    return S3Collector(
        s3_client_factory(job), bucket=payload["bucket"], prefix=payload.get("prefix", ""),
        account_id=payload.get("account_id", ""), region=payload.get("region", ""),
        partition=partition,
        max_object_bytes=object_limit(max_object_bytes), lazy=bool(payload.get("_lazy")),
        watermark_since=payload.get("watermark_since"), failed_keys=payload.get("failed_keys"),
        watched_keys=payload.get("watched_keys"), start_after=payload.get("start_after", ""))


def build_root(job, payload, root, *, s3_client_factory=None, http_client_factory=None,
               max_object_bytes=None, request_budget=None, s3_partition_factory=None):
    """
    승인된 루트 하나의 S3 수집기(인벤토리 포인터가 있으면 S3 Inventory 수집기)

    Args:
        job: 작업
        payload: 작업 payload
        root: 승인된 루트 (provider_resource_id·prefixes·excluded_prefixes·exact_keys·inventory 등)
        s3_client_factory: 작업 -> S3 client (없으면 ValueError)
        http_client_factory: 쓰지 않는다
        max_object_bytes: 객체 크기 상한
        request_budget: 함께 쓰는 요청 예산
        s3_partition_factory: 작업 -> AWS 파티션 (없으면 'aws')

    Returns:
        S3Collector | S3InventoryCollector | S3HistoryCollector: 수집기
    """
    from cremore.engine.aws.s3_collector_sync import S3Collector
    from cremore.engine.source.collector_builder_engine import object_limit

    if s3_client_factory is None:
        raise ValueError("scope job with an S3 root requires an s3 client factory")
    partition = s3_partition_factory(job) if s3_partition_factory is not None else "aws"
    if payload.get("scan_mode") == "HISTORY":
        # 이력 검사: 지금 버전이 아닌 예전 객체 버전을 루트 상태의 진행에서 잇는다
        from cremore.engine.aws.s3_history_collector_sync import S3HistoryCollector

        return S3HistoryCollector(
            s3_client_factory(job), bucket=root["provider_resource_id"],
            account_id=root.get("account_id") or payload.get("account_id", ""),
            region=root.get("region") or payload.get("region", ""), partition=partition,
            prefixes=[] if root.get("all_current_objects") else (root.get("prefixes") or []),
            excluded_prefixes=root.get("excluded_prefixes") or [],
            max_object_bytes=object_limit(max_object_bytes), request_budget=request_budget,
            lazy=bool(payload.get("_lazy")), history_state=root.get("history_state"),
            seconds=(payload.get("budgets") or {}).get("seconds"))
    if root.get("inventory"):
        from cremore.engine.aws.s3_inventory_sync import S3InventoryCollector

        pointer = root["inventory"]
        return S3InventoryCollector(
            s3_client_factory(job), bucket=root["provider_resource_id"],
            manifest_bucket=pointer["manifest_bucket"], manifest_key=pointer["manifest_key"],
            prior_manifest_key=pointer.get("prior_manifest_key"),
            prefixes=[] if root.get("all_current_objects") else root.get("prefixes") or [],
            excluded_prefixes=root.get("excluded_prefixes") or [],
            known_finding_keys=root.get("watched_keys") or [], failed_keys=root.get("failed_keys") or [],
            region=root.get("region") or payload.get("region", ""),
            account_id=root.get("account_id") or payload.get("account_id", ""),
            partition=partition,
            max_object_bytes=object_limit(max_object_bytes), request_budget=request_budget)
    from cremore.config import AWS_S3_READ_CONCURRENCY
    from cremore.engine.source.source_option_engine import object_bytes, read_concurrency

    # 연결 고급 설정(노출 탐지 계획 — trigger_plan_engine.aws_payload가 기본과 다른 칸만 싣는다)
    options = payload.get("options")
    collector = S3Collector(
        s3_client_factory(job), bucket=root["provider_resource_id"],
        account_id=root.get("account_id") or payload.get("account_id", ""),
        region=root.get("region") or payload.get("region", ""),
        partition=partition,
        prefixes=[] if root.get("all_current_objects") else (root.get("prefixes") or []),
        excluded_prefixes=root.get("excluded_prefixes") or [], keys=root.get("exact_keys") or [],
        max_object_bytes=object_bytes(object_limit(max_object_bytes), options), request_budget=request_budget,
        lazy=bool(payload.get("_lazy")), watermark_since=root.get("watermark_since"),
        key_after=root.get("key_after"), key_until=root.get("key_until"),
        failed_keys=root.get("failed_keys"), watched_keys=root.get("watched_keys"),
        start_after=root.get("start_after", ""))
    collector.read_concurrency = read_concurrency(AWS_S3_READ_CONCURRENCY, options)
    return collector


def list_resources(payload, kind, cid, *, s3_client=None, http_client=None, now, request_budget, s3_partition="aws"):
    """
    범위 선택용 S3 버킷 목록

    Args:
        payload: 연결·원본 설정
        kind: 목록 종류 (예: 'source')
        cid: 연결 ID
        s3_client: S3 client를 만드는 함수 (없으면 NEEDS_CONFIGURATION)
        http_client: 쓰지 않는다
        now: 기준 시각
        request_budget: 요청 예산
        s3_partition: AWS 파티션

    Returns:
        tuple: (버킷 항목 목록, 'COMPLETE' 또는 'PARTIAL')
    """
    from cremore.engine.aws.s3_catalog_engine import catalog_resources
    from cremore.engine.collector.collector_base_engine import CollectorError

    if s3_client is None:
        raise CollectorError("NEEDS_CONFIGURATION", "no S3 client")
    return catalog_resources(payload, kind, cid, s3_client(), now, request_budget, partition=s3_partition)


def check_credential(payload, *, http_client_factory=None, s3_client_factory=None, sts_client_factory=None):
    """
    스캐너 신원과 버킷 접근 확인(credential_checker.check_s3에 맡긴다)

    Args:
        payload: 작업 payload (bucket)
        http_client_factory: 쓰지 않는다
        s3_client_factory: payload -> S3 client
        sts_client_factory: STS client 생성기

    Returns:
        CredentialCheck: 확인 결과

    Raises:
        ValueError: S3·STS client 생성기가 없을 때
    """
    from cremore.engine.aws.credential_checker import check_s3

    if s3_client_factory is None or sts_client_factory is None:
        raise ValueError("aws credential check requires s3 and sts client factories")
    return check_s3(sts_client_factory(), s3_client_factory(payload), str(payload.get("bucket", "")))
