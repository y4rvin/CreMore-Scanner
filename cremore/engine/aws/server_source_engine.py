"""
EC2 서버 콘텐츠 소스 모듈: AWS 계정 연결에서 따로 켜는 서버 안 키 검사의 범위 항목·수집기 조립

리소스는 계정·리전 하나의 서버들(EC2_SERVERS — ID "<계정>/<리전>"). 서버는 생겼다 없어지므로 하나씩 고르지 않고 실행마다
그 리전의 서버를 다시 찾는다(빼고 싶은 서버는 범위의 뺄 경로에 인스턴스 ID). 혼자 쓰는 연결은 없다: AWS 계정 연결의 노출 탐지
계획(server_scan)이 켰을 때 그 계정의 범위 목록에 리전마다 항목이 생긴다.
"""

from cremore.engine.source.source_contract_model import SOURCE_CONTRACTS

_CONTRACT = SOURCE_CONTRACTS["ec2"]

PROVIDER = _CONTRACT.provider
SOURCE_TYPE = _CONTRACT.source_type
JOB_KINDS = _CONTRACT.job_kinds
RESOURCE_TYPES = _CONTRACT.resource_types
SCOPE_KIND = _CONTRACT.scope_kind
FILTERS = ("account_id", "region")
CAPABILITY_ORDER = 8
TOKEN_AUTH = _CONTRACT.token_auth
# 끝까지 읽은 서버에서 보이지 않은 경로와 종료·사라진 서버의 노출을 수집기의 나열(listed_paths)로 닫는다
CONFIRMS_REMOVALS = True
CAPABILITY = {"id": "ec2", "name": "Amazon EC2 servers", "command": "ec2", "kind": "BATCH",
    "description": ("Configuration files inside EC2 servers, read by CreMore's fixed read-only Systems Manager document "
                    "(turned on separately on an AWS account connection)."),
    "credential_env": [], "external_credential_env": [], "profile_runnable": False, "requires_compatibility": False}
REVOCATION_GUIDANCE = (
    ("This scan used the account's CreMoreServerScan role; nothing is revoked at AWS. To stop it, turn off server "
     "scanning and set EnableServerScan=false on the account role stack."),
    "https://docs.aws.amazon.com/systems-manager/latest/userguide/run-command.html")


def config_of(payload) -> dict:
    """작업 payload의 서버 검사 설정({"regions": [...], "tagged": bool}), 켜지 않았으면 빈 값"""
    value = (payload or {}).get("server_scan")
    return value if isinstance(value, dict) else {}


def validate_config(cfg):
    """혼자 쓰는 연결은 없다(늘 ValueError) — 서버 검사는 AWS 계정 연결에서 켠다"""
    raise ValueError("ec2 servers are scanned through an AWS account connection")


def job_payload(cfg):
    """혼자 쓰는 연결이 없어 쓰지 않는다(빈 payload)"""
    return {}


def job_kind(cfg):
    """작업 종류(늘 'ec2' — 실제 검사는 범위 작업으로 돈다)"""
    return "ec2"


def scope_ref(cfg):
    """설정의 범위 문자열(없음)"""
    return ""


def build_collector(job, payload, *, s3_client_factory=None, http_client_factory=None, max_object_bytes=None):
    """범위 없는 옛 작업은 받지 않는다(늘 CollectorError SCOPE_APPROVAL_REQUIRED)"""
    from cremore.engine.collector.collector_base_engine import CollectorError

    raise CollectorError("SCOPE_APPROVAL_REQUIRED")


def split_root(root_id: str) -> tuple[str, str]:
    """
    루트 ID를 (계정, 리전)으로

    Examples:
        split_root("123456789012/ap-northeast-2") -> ("123456789012", "ap-northeast-2")
    """
    account, _, region = str(root_id or "").partition("/")
    return account, region


def build_root(job, payload, root, *, s3_client_factory=None, http_client_factory=None, max_object_bytes=None,
               request_budget=None, s3_partition_factory=None, server_client_factory=None, server_scan_keys=None, now=None):
    """
    계정·리전 하나의 서버 검사 수집기

    Args:
        job: 검사 작업
        payload: 작업 payload (account_id·server_scan{regions, tagged}·budgets)
        root: 범위 루트 (provider_resource_id = "<계정>/<리전>", excluded_paths, exact_paths)
        s3_partition_factory: 작업 -> AWS 파티션
        server_client_factory: (작업, 서비스, 리전) -> 서버 검사 역할 client (필수)
        server_scan_keys: () -> 출력을 여는 CreMore 키(server_scan_key_store.keys — 작업자가 넘긴다)
        now: 지금 시각(시험에서 바꾼다)
        max_object_bytes: 파일 하나의 크기 상한
        request_budget: 함께 쓰는 요청 예산

    Returns:
        ServerScanCollector: 수집기

    Raises:
        CollectorError: 서버 검사를 끈 계정(SERVER_SCAN_DISABLED), 연결의 계정·리전 밖 루트(OUT_OF_CONNECTION_SCOPE),
            출력을 열 키를 열지 못함(SERVER_SCAN_KEY_UNAVAILABLE)
    """
    from cremore.engine.aws.server_scan_sync import ServerScanCollector, output_bucket
    from cremore.engine.collector.collector_base_engine import CollectorError
    from cremore.engine.source.collector_builder_engine import object_limit

    if server_client_factory is None:
        raise ValueError("scope job with an EC2 root requires a server client factory")
    config = config_of(payload)
    if not config:
        raise CollectorError("SERVER_SCAN_DISABLED")
    account, region = split_root(root.get("provider_resource_id"))
    if account != str(payload.get("account_id") or "") or region not in (config.get("regions") or []):
        raise CollectorError("OUT_OF_CONNECTION_SCOPE", "region")
    partition = s3_partition_factory(job) if s3_partition_factory is not None else "aws"
    # 루트가 지난 실행에서 남긴 상태(마지막 서버 검사 시각·한 번 보이지 않은 위치 — scan_root_service의 durable_state)
    state = root.get("durable_state") if isinstance(root.get("durable_state"), dict) else {}
    try:
        keys = list(server_scan_keys()) if server_scan_keys is not None else []
    except Exception as exc:  # 봉인을 열 수 없음(키 저장소 설정): 서버에 아무것도 보내지 않는다
        raise CollectorError("SERVER_SCAN_KEY_UNAVAILABLE", type(exc).__name__) from exc
    return ServerScanCollector(
        lambda service: server_client_factory(job, service, region), account_id=account, region=region,
        partition=partition, root_id=root["provider_resource_id"], bucket=output_bucket(account, region),
        tagged=config.get("tagged") is True, excluded_paths=root.get("excluded_paths") or [],
        exact_paths=root.get("exact_paths"), max_object_bytes=object_limit(max_object_bytes),
        request_budget=request_budget, seconds=(payload.get("budgets") or {}).get("seconds"),
        run_label=f"{job.id or 'run'}/{region}", keys=keys, state=state,
        full_scan_only=_incremental(payload) and (_recent(state.get("last_server_scan"), now) or _backing_off(state, now)))


def _incremental(payload) -> bool:
    """
    증분 요청(예약 DELTA — 몇 분마다)인지. 증분 요청은 루트 상태 때문에 전체 읽기로 바뀐 실행도 마지막 서버 검사가 하루 안이면
    보내지 않는다(build_root — 전체 검사를 끈 범위도 하루에 한 번은 보낸다). 나이로 RECONCILE이 된 실행은 늘 보낸다

    Examples:
        _incremental({"requested_mode": "DELTA", "scan_mode": "BASELINE"}) -> True
        _incremental({"requested_mode": "DELTA", "scan_mode": "RECONCILE"}) -> False
    """
    requested = payload.get("requested_mode", payload.get("scan_mode"))
    return requested == "DELTA" and payload.get("scan_mode") != "RECONCILE"


def _within(stamp, seconds: float, now=None) -> bool:
    """stamp(ISO 8601, 시간대 있음)가 지금부터 seconds 안인지(없거나 못 읽으면 아님 — 증분 실행도 보낸다)"""
    import datetime as dt

    try:
        last = dt.datetime.fromisoformat(str(stamp))
    except (TypeError, ValueError):
        return False
    if last.tzinfo is None:
        return False
    return ((now or dt.datetime.now(dt.UTC)) - last).total_seconds() < seconds


def _recent(stamp, now=None) -> bool:
    """마지막 서버 검사가 AWS_SERVER_SCAN_INCREMENTAL_MAX_AGE_SECONDS 안인지"""
    from cremore.config import AWS_SERVER_SCAN_INCREMENTAL_MAX_AGE_SECONDS

    return _within(stamp, AWS_SERVER_SCAN_INCREMENTAL_MAX_AGE_SECONDS, now)


def _backing_off(state: dict, now=None) -> bool:
    """
    보낸 뒤 실패한 시도를 기다리는 중인지: 이어진 실패 n번이면 마지막 시도에서 한 시간 × 2^(n-1), 하루까지(그 사이 증분 실행은
    보내지 않는다 — 실패한 실행이 몇 분마다 모든 서버에 다시 보내지 않게)

    Examples:
        _backing_off({"last_attempt": <30분 전>, "attempt_failures": 1}) -> True
        _backing_off({"last_attempt": <3시간 전>, "attempt_failures": 2}) -> False
    """
    from cremore.config import (
        AWS_SERVER_SCAN_INCREMENTAL_MAX_AGE_SECONDS,
        AWS_SERVER_SCAN_RETRY_FIRST_SECONDS,
    )

    failures = state.get("attempt_failures")
    if not isinstance(failures, int) or isinstance(failures, bool) or failures < 1:
        return False
    wait = min(AWS_SERVER_SCAN_RETRY_FIRST_SECONDS * 2 ** min(failures - 1, 16), AWS_SERVER_SCAN_INCREMENTAL_MAX_AGE_SECONDS)
    return _within(state.get("last_attempt"), wait, now)


def list_resources(payload, kind, cid, *, now, **_):
    """
    범위 화면의 항목: 서버 검사를 켠 계정의 리전마다 하나(AWS를 부르지 않는다 — 서버는 실행마다 찾는다)

    Returns:
        tuple: ([EC2_SERVERS 항목], 'COMPLETE'), 서버 검사를 켜지 않았으면 ([], 'COMPLETE')
    """
    from cremore.engine.scanning.resource_model import resource

    account = str(payload.get("account_id") or "")
    regions = config_of(payload).get("regions") or []
    partition = str(payload.get("partition") or "aws")
    return [resource(kind, cid, "EC2_SERVERS", f"{account}/{region}", f"EC2 · {region}",
                     f"arn:{partition}:ec2:{region}:{account}:instance/*", "aws", now=now, account_id=account or None,
                     region=region) for region in regions], "COMPLETE"


def check_credential(payload, **_):
    """혼자 쓰는 연결이 없어 쓰지 않는다(늘 ValueError) — 권한 확인은 AWS 계정 연결의 확인이 한다"""
    raise ValueError("ec2 servers are checked through an AWS account connection")
