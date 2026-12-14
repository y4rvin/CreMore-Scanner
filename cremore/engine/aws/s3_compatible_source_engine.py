"""
S3 호환 저장소(MinIO·Ceph·오브젝트 스토리지) 콘텐츠 소스: 연결의 접근 키로 버킷 객체를 읽는다

1. 클라이언트: 저장소 주소·리전·주소 방식(path·virtual)·서명 방식(v4·v2)과 봉인한 접근 키로 S3 클라이언트를 만들어 읽기 전용
   허용 목록으로 감싼다. AWS 계정·파티션·ARN·ExpectedBucketOwner·인벤토리 보고서는 쓰지 않는다
2. 수집기: AWS S3 수집기(s3_collector_sync.S3Collector)의 나열·읽기를 그대로 쓰고 객체의 원천만 s3_compatible로, 위치는 저장소
   주소로 나눈다(같은 이름의 버킷이 다른 저장소에 있어도 섞이지 않는다)
3. 범위 화면의 버킷 목록: ListBuckets, 연결에 버킷 이름을 적었으면 그 버킷마다 HeadBucket(목록 권한이 없는 키)
4. 주소 방식 알아채기: 가상 호스트 방식 HeadBucket이 되면 virtual, 아니면 경로 방식(IP 주소는 늘 경로 방식)

AWS SDK는 이 폴더에서만 쓴다(07 계층 규칙) — S3 API를 쓰는 저장소라 AWS 폴더에 둔다.
"""

from __future__ import annotations

import ipaddress
import logging
import re
from urllib.parse import urlsplit, urlunsplit

from cremore.config import S3_COMPATIBLE_READ_CONCURRENCY
from cremore.engine.aws.s3_collector_sync import S3Collector
from cremore.engine.source.source_contract_model import SOURCE_CONTRACTS
from cremore.engine.source.source_option_engine import object_bytes, read_concurrency, read_options
from cremore.utils.failure import error_code
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

_CONTRACT = SOURCE_CONTRACTS["s3_compatible"]

PROVIDER = _CONTRACT.provider
SOURCE_TYPE = _CONTRACT.source_type
JOB_KINDS = _CONTRACT.job_kinds
RESOURCE_TYPES = _CONTRACT.resource_types
SCOPE_KIND = _CONTRACT.scope_kind
FILTERS = ()
CAPABILITY_ORDER = 5
TOKEN_AUTH = _CONTRACT.token_auth
# 예산으로 멈춘 스캔을 객체 키 커서(start_after)에서 잇는다(AWS S3 수집기와 같다)
RESUMABLE = True
CAPABILITY = {"id": "s3_compatible", "name": "S3-compatible storage", "command": "s3_compatible", "kind": "BATCH",
    "description": "Objects in buckets of an S3-compatible store (MinIO, Ceph, object storage), read with the connection's access key.",
    "credential_env": [], "external_credential_env": [], "profile_runnable": False, "requires_compatibility": False}
REVOCATION_GUIDANCE = (
    ("Stopping use here does not revoke the access key at the storage. Delete or disable the key in the storage's "
     "user or access key settings."),
    None)
DEFAULT_REGION = "us-east-1"
ADDRESSING_STYLES = ("path", "virtual")
SIGNATURE_VERSIONS = ("v4", "v2")
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOST = re.compile(rf"{_LABEL}(?:\.{_LABEL})*")
BUCKET = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{1,254}")
KEY = re.compile(r"[\x21-\x7e]{1,256}")
REGION = re.compile(r"[A-Za-z0-9._-]{1,64}")
# 인스턴스 메타데이터·링크 로컬(클라우드 자격이 있는 주소)은 저장소일 수 없다
_METADATA = (ipaddress.ip_network("169.254.0.0/16"), ipaddress.ip_network("fe80::/10"),
             ipaddress.ip_network("fd00:ec2::254/128"))
_CONFIG_KEYS = {"endpoint", "insecure_http", "region", "addressing_style", "signature_version", "buckets", "options"}


def endpoint(value, *, plain=False) -> str:
    """
    저장소 주소를 'https://호스트[:포트]'로 (scheme이 없으면 https — 평문을 확인했으면 http, 기본 포트는 지움, 호스트 소문자)

    Args:
        value: 저장소 주소
        plain: 관리자가 평문 http를 확인했는지(insecure_http). 확인한 연결만 http 주소를 받는다

    Raises:
        ValueError: S3_COMPATIBLE_ENDPOINT_INVALID — https·http 밖의 scheme, 경로·질의·사용자 정보, 틀린 호스트·포트,
            링크 로컬·메타데이터 주소. S3_COMPATIBLE_PLAIN_HTTP_UNCONFIRMED — http 주소인데 확인하지 않음

    Examples:
        endpoint("MinIO.corp:9000") -> "https://minio.corp:9000"
        endpoint("https://[fd00::5]:443/") -> "https://[fd00::5]"
        endpoint("minio:9000", plain=True) -> "http://minio:9000"
    """
    text = str(value or "").strip().rstrip("/")
    try:
        parts = urlsplit(text if "://" in text else ("http://" if plain else "https://") + text)
        port = parts.port
    except ValueError:
        raise ValueError("S3_COMPATIBLE_ENDPOINT_INVALID") from None
    host, scheme = (parts.hostname or "").lower(), parts.scheme.lower()
    if (scheme not in ("https", "http") or parts.username is not None or parts.password is not None or parts.path
            or parts.query or parts.fragment or not host or "://" in text.partition("://")[2]):
        raise ValueError("S3_COMPATIBLE_ENDPOINT_INVALID")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is None and not _HOST.fullmatch(host) or ip is not None and any(ip in net for net in _METADATA):
        raise ValueError("S3_COMPATIBLE_ENDPOINT_INVALID")
    if scheme == "http" and not plain:
        raise ValueError("S3_COMPATIBLE_PLAIN_HTTP_UNCONFIRMED")
    shown = f"[{host}]" if ip is not None and ip.version == 6 else host
    return f"{scheme}://" + shown + (f":{port}" if port and port != (80 if scheme == "http" else 443) else "")


def instance(url: str) -> str:
    """노출 위치를 나누는 저장소 이름(호스트[:포트] — scheme은 빼서 http에서 https로 옮겨도 같은 이름)"""
    return url.partition("://")[2]


def path_only(url: str) -> bool:
    """IP 주소 저장소는 가상 호스트 방식(<버킷>.<호스트>)이 될 수 없다"""
    host = urlsplit(url).hostname or ""
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def client(payload):
    """
    연결 하나의 S3 클라이언트(읽기 전용 허용 목록으로 감쌈)

    Args:
        payload: endpoint·region·addressing_style·signature_version과 풀린 접근 키(access_key_id·secret_access_key),
            http 주소면 insecure_http(참)

    Returns:
        ReadOnlyClient: 감싼 S3 클라이언트

    Raises:
        ValueError: S3_COMPATIBLE_PLAIN_HTTP_UNCONFIRMED — http 주소인데 평문 확인이 없음
    """
    from botocore.config import Config

    if urlsplit(payload["endpoint"]).scheme != "https" and payload.get("insecure_http") is not True:
        raise ValueError("S3_COMPATIBLE_PLAIN_HTTP_UNCONFIRMED")

    from cremore.engine.aws.readonly_operation_checker import readonly_client
    from cremore.engine.aws.sdk_client_engine import session

    # 읽기만 하므로 체크섬은 저장소가 요구할 때만 계산·검증한다(AWS 밖의 S3 호환 저장소 권장 설정 —
    # https://docs.aws.amazon.com/sdkref/latest/guide/feature-dataintegrity.html)
    config = Config(signature_version="s3" if payload.get("signature_version") == "v2" else "s3v4",
                    s3={"addressing_style": payload.get("addressing_style") or "path"},
                    request_checksum_calculation="when_required", response_checksum_validation="when_required",
                    retries={"total_max_attempts": 3}, connect_timeout=10, read_timeout=60)
    sdk = session(aws_access_key_id=payload.get("access_key_id") or "",
                  aws_secret_access_key=payload.get("secret_access_key") or "",
                  region_name=payload.get("region") or DEFAULT_REGION)
    s3 = sdk.client("s3", endpoint_url=payload["endpoint"], config=config)
    if payload.get("signature_version") == "v2":
        s3.meta.events.register("before-sign.s3", _send_signed_bucket_path)
    return readonly_client(s3, "s3")


def _send_signed_bucket_path(request, **kwargs):
    """
    서명 v2: SDK는 버킷만 있는 요청(HeadBucket·ListObjects)을 '/<버킷>/'으로 서명하고 경로 방식에서는 '/<버킷>'으로 보낸다.
    받은 경로로 서명을 재는 저장소(MinIO)는 그 요청을 SignatureDoesNotMatch로 거절하므로 서명한 경로 그대로 보낸다

    Examples:
        GET http://minio:9000/data?list-type=2 (서명 경로 /data/) -> GET http://minio:9000/data/?list-type=2
    """
    parts = urlsplit(request.url)
    signed = getattr(request, "auth_path", None)
    if isinstance(signed, str) and signed.endswith("/") and parts.path == signed[:-1]:
        request.url = urlunsplit(parts._replace(path=signed))


class S3CompatibleCollector(S3Collector):
    """S3 호환 저장소 버킷 하나: 나열·읽기는 S3 수집기 그대로, 객체의 원천은 s3_compatible이고 위치는 저장소 주소로 나눈다"""

    def __init__(self, s3_client, bucket: str, *, source_instance: str, **kwargs) -> None:
        super().__init__(s3_client, bucket, **kwargs)
        self.source_instance = source_instance

    def _object(self, key, listed, exposure, modified=""):
        collected = super()._object(key, listed, exposure, modified)
        ref = collected.resource
        ref.source_type, ref.resource_arn = SOURCE_TYPE, ""
        ref.metadata["source_instance"] = self.source_instance
        return collected


def validate_config(cfg):
    """
    소스 설정 확인(endpoint 필수 — 정규화한 주소, http 주소는 insecure_http(참만), addressing_style·signature_version은 고른
    값, buckets는 버킷 이름 목록, options는 연결 고급 설정). 틀리면 ValueError

    Returns:
        dict: 그 설정
    """
    if (set(cfg) - _CONFIG_KEYS or cfg.get("insecure_http", True) is not True
            or endpoint(cfg.get("endpoint"), plain=cfg.get("insecure_http") is True) != cfg.get("endpoint")):
        raise ValueError("s3_compatible connection requires a normalized 'endpoint'")
    if cfg.get("addressing_style", "path") not in ADDRESSING_STYLES \
            or cfg.get("signature_version", "v4") not in SIGNATURE_VERSIONS \
            or not isinstance(cfg.get("region", DEFAULT_REGION), str) \
            or not isinstance(cfg.get("buckets", []), list) \
            or any(not isinstance(b, str) or not BUCKET.fullmatch(b) for b in cfg.get("buckets", [])):
        raise ValueError("s3_compatible connection has an unknown addressing, signature, region or bucket")
    read_options(cfg.get("options"))
    return cfg


def job_payload(cfg):
    """검사 작업 payload: 설정 그대로(주소·평문 확인·리전·주소 방식·서명 방식·버킷 이름·고급 설정)"""
    return {"endpoint": cfg["endpoint"], **({"insecure_http": True} if cfg.get("insecure_http") is True else {}),
            "region": cfg.get("region") or DEFAULT_REGION,
            "addressing_style": cfg.get("addressing_style", "path"), "signature_version": cfg.get("signature_version", "v4"),
            **({"buckets": list(cfg["buckets"])} if cfg.get("buckets") else {}),
            **({"options": cfg["options"]} if cfg.get("options") else {})}


def job_kind(cfg):
    """작업 종류(늘 's3_compatible')"""
    return "s3_compatible"


def scope_ref(cfg):
    """설정의 범위 문자열(저장소 주소)"""
    return instance(str(cfg.get("endpoint") or ""))


def onboarding_coordinate(cfg):
    """연결 설정이 다시 만들 때 같은 소스로 보는 좌표: 저장소 주소만(주소 방식·서명·버킷 이름·고급 설정을 바꿔도 같은 소스)"""
    return {"endpoint": cfg.get("endpoint")}


def build_collector(job, payload, *, s3_client_factory=None, http_client_factory=None, max_object_bytes=None):
    """범위 없는 옛 작업은 받지 않는다(늘 CollectorError SCOPE_APPROVAL_REQUIRED) — 범위 승인 작업은 build_root가 만든다"""
    from cremore.engine.collector.collector_base_engine import CollectorError

    raise CollectorError("SCOPE_APPROVAL_REQUIRED")


def build_root(job, payload, root, *, s3_client_factory=None, http_client_factory=None,
               max_object_bytes=None, request_budget=None):
    """
    승인한 버킷 하나의 수집기(S3 수집기와 같은 범위 칸 — 포함·제외 접두어, 정확한 키, 이어 읽기 커서·실패 키·감시 키)

    Args:
        job: 검사 작업
        payload: 접근 키가 풀린 작업 payload (endpoint·region·addressing_style·signature_version·options)
        root: 범위 루트 (provider_resource_id = 버킷 이름)
        s3_client_factory: 쓰지 않는다(AWS 계정 세션의 클라이언트)
        http_client_factory: 쓰지 않는다
        max_object_bytes: 객체 크기 상한
        request_budget: 함께 쓰는 요청 예산

    Returns:
        S3CompatibleCollector: 수집기
    """
    from cremore.engine.source.collector_builder_engine import object_limit

    options = payload.get("options")
    collector = S3CompatibleCollector(
        client(payload), bucket=root["provider_resource_id"], source_instance=instance(payload["endpoint"]),
        region=payload.get("region") or DEFAULT_REGION,
        prefixes=[] if root.get("all_current_objects") else (root.get("prefixes") or []),
        excluded_prefixes=root.get("excluded_prefixes") or [], keys=root.get("exact_keys") or [],
        max_object_bytes=object_bytes(object_limit(max_object_bytes), options), request_budget=request_budget,
        lazy=bool(payload.get("_lazy")), watermark_since=root.get("watermark_since"),
        failed_keys=root.get("failed_keys"), watched_keys=root.get("watched_keys"), start_after=root.get("start_after", ""))
    collector.read_concurrency = read_concurrency(S3_COMPATIBLE_READ_CONCURRENCY, options)
    return collector


def head(s3, bucket: str) -> tuple[bool, str | None]:
    """HeadBucket으로 버킷이 보이는지와 실패 코드(SaaS·클라우드 오류 코드 — 문구는 남기지 않는다)"""
    try:
        s3.head_bucket(Bucket=bucket)
        return True, None
    except Exception as exc:  # 보이지 않음과 안전한 코드로만 남긴다
        logger.debug("head: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return False, error_code(exc)


def list_bucket_names(s3, budget=None) -> list[str]:
    """
    ListBuckets 전체(쪽 넘김 — 저장소가 ContinuationToken을 주면 따라간다)

    Raises:
        Exception: SDK 오류 그대로(부르는 쪽이 코드로 나눈다), 같은 쪽이 다시 오면 CollectorError S3_LIST_INCOMPLETE
    """
    from cremore.engine.collector.collector_base_engine import CollectorError

    names, cursor, seen = [], None, set()
    while True:
        if budget is not None:
            budget.consume()
        listed = s3.list_buckets(**({"ContinuationToken": cursor} if cursor else {}))
        names += [b["Name"] for b in listed.get("Buckets") or [] if isinstance(b, dict) and b.get("Name")]
        cursor = listed.get("ContinuationToken")
        if not cursor:
            return names
        if cursor in seen:
            raise CollectorError("S3_LIST_INCOMPLETE", "repeated bucket page")
        seen.add(cursor)


def list_resources(payload, kind, cid, *, s3_client=None, http_client=None, now, request_budget):
    """
    범위 화면의 버킷 목록: 연결에 적은 버킷 이름이 있으면 그 버킷마다 HeadBucket(보이지 않으면 DENIED), 없으면 ListBuckets

    Returns:
        tuple: (버킷 항목 목록, 'COMPLETE' — 목록을 읽지 못하면 CollectorError S3_LIST_FAILED)
    """
    from cremore.engine.collector.collector_base_engine import CollectorError
    from cremore.engine.scanning.resource_model import resource

    s3, where = client(payload), instance(payload["endpoint"])

    def item(name, visible=True, reason=None):
        return resource(kind, cid, "S3_COMPATIBLE_BUCKET", name, name, f"{where}/{name}", where, now=now,
                        list_visibility="VISIBLE" if visible else "DENIED", reason_code=reason)

    reference = payload.get("reference")
    named = [reference] if reference else payload.get("buckets") or []
    if named:
        out = []
        for name in named:
            request_budget.consume()
            visible, code = head(s3, name)
            out.append(item(name, visible, None if visible else
                            "INSUFFICIENT_PERMISSION" if code in ("403", "AccessDenied", "Forbidden") else code))
        return out, "PARTIAL" if reference else "COMPLETE"
    try:
        names = list_bucket_names(s3, request_budget)
    except CollectorError:
        raise
    except Exception as exc:
        logger.warning("list_resources: operation could not complete", exc_info=True, extra=STACK_ONLY)
        raise CollectorError("S3_LIST_FAILED", error_code(exc)) from exc
    return [item(name) for name in names], "COMPLETE"


def check_credential(payload, *, http_client_factory=None, s3_client_factory=None, sts_client_factory=None):
    """
    연결 자격증명 확인: 적은 버킷 하나의 HeadBucket, 없으면 ListBuckets

    Returns:
        CredentialCheck: ACTIVE(저장소 주소), REJECTED(키 거절·접근 거부) 또는 INDETERMINATE
    """
    from cremore.engine.collector.credential_result_model import (
        ACTIVE,
        INDETERMINATE,
        REJECTED,
        CredentialCheck,
    )

    s3 = client(payload)
    buckets = payload.get("buckets") or []
    try:
        if buckets:
            visible, code = head(s3, buckets[0])
            if not visible:
                raise _Refused(code)
        else:
            s3.list_buckets()
    except Exception as exc:  # noqa: BLE001 -- 오류 문구에 주소가 실릴 수 있어 코드만 남긴다
        code = exc.code if isinstance(exc, _Refused) else error_code(exc)
        refused = code in REFUSED_CODES
        return CredentialCheck(REJECTED if refused else INDETERMINATE, error=code)
    return CredentialCheck(ACTIVE, owner=instance(payload["endpoint"]))


class _Refused(Exception):
    """HeadBucket이 버킷을 보이지 않음(코드만 든다)"""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


# 키 자체나 권한이 거절된 답(그 밖은 일시 실패로 본다)
REFUSED_CODES = frozenset({"403", "AccessDenied", "Forbidden", "InvalidAccessKeyId", "SignatureDoesNotMatch",
                           "InvalidToken", "AuthorizationHeaderMalformed"})
