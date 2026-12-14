"""
연결 마법사의 S3 호환 저장소(cremore.engine.onboarding) — MinIO·Ceph·오브젝트 스토리지, 판 하나

1. 대상: 저장소 주소 하나(endpoint — scheme 없이 적으면 https, 사설망 주소도 받고 링크 로컬·메타데이터 주소는 거절, 평문 http는
   확인 칸 insecure_http를 체크한 연결만)와 리전(선택). 인증 전에 받는다(auth_first — 찾을 대상은 그 저장소 하나)
2. 자격: 접근 키·비밀 키(봉인 역할 credential — 두 칸을 함께 봉인한다). 기능은 노출 탐지 하나
3. 인증: ListBuckets 한 번으로 저장소가 그 키를 받는지만 본다(목록 권한이 없어 거절돼도 키는 받은 것이다, 서명 v4가 받아들여지지
   않으면 v2로 한 번 더)
4. 권한 확인: 버킷 목록(ListBuckets — 없어도 된다, 그때는 계획에 버킷 이름을 적는다)과 객체 읽기(버킷 하나에서 주소 방식을
   알아채고 ListObjectsV2 한 쪽). 알아챈 주소 방식은 계획 칸 addressing_style에 채운다(found). 서명 v4를 받지 않는 저장소는
   서명 방식 v2를 found로 실어 다시 확인하게 한다
5. 하위 수집: 콘텐츠 원천 s3_compatible(주소·리전·주소 방식·서명 방식·버킷 이름·연결 고급 설정)

AWS 연결의 "액세스 키를 받지 않는다" 규칙은 AWS 계정 연결의 것이라 여기에는 없다 — 읽기 자격은 콘솔에 넣고 봉인한다.
"""

from __future__ import annotations

import logging

from cremore.engine.aws import s3_compatible_source_engine as source
from cremore.engine.source.source_option_engine import options_from_plan, plan_fields
from cremore.utils.failure import error_code
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

EDITION = "standard"
MAX_NAMED_BUCKETS = 100
# 저장소가 닿지 않음(DNS·연결·TLS·시간 초과) — 가상 호스트 방식의 <버킷>.<호스트>가 없을 때도 이렇다
_UNREACHABLE = frozenset({"EndpointConnectionError", "ConnectTimeoutError", "ConnectionClosedError", "SSLError",
                          "ReadTimeoutError", "ProxyConnectionError", "ConnectionError"})
_NOT_FOUND = frozenset({"404", "NoSuchBucket", "NotFound"})
_KEY_REJECTED = frozenset({"InvalidAccessKeyId", "SignatureDoesNotMatch", "InvalidToken", "AuthorizationHeaderMalformed"})
_DENIED = frozenset({"403", "AccessDenied", "Forbidden"})
DESCRIPTORS = [{
    "provider": "s3_compatible",
    "label": "S3-compatible storage", "label_ko": "S3 호환 저장소",
    "category": "cloud",
    "editions": [{"id": EDITION, "label": "MinIO, Ceph, object storage", "label_ko": "MinIO·Ceph·오브젝트 스토리지"}],
    "target": [
        {"name": "endpoint", "label": "Storage address (https://minio.corp:9000)", "label_ko": "저장소 주소(https://minio.corp:9000)",
         "kind": "text", "required": True},
        # 평문 http 저장소(MinIO 기본 설정 등): 관리자가 체크해야 http://로 읽는다(S3_COMPATIBLE_PLAIN_HTTP_UNCONFIRMED)
        {"name": "insecure_http", "label": "Read over an unencrypted connection (http://)",
         "label_ko": "암호화되지 않은 연결(http://)로 읽기", "kind": "bool",
         "description": "Only for storage without HTTPS. Requests and files travel unencrypted.",
         "description_ko": "HTTPS가 없는 저장소에만 씁니다. 요청과 파일이 암호화되지 않은 채 오갑니다."},
        {"name": "region", "label": "Region (us-east-1 when empty)", "label_ko": "리전(비우면 us-east-1)",
         "kind": "text"}],
    "purposes": {
        "exposure": {
            "feature_label": "Find exposed credentials in bucket objects",
            "feature_label_ko": "버킷 객체에서 노출된 키·토큰 찾기",
            "scans": [{"id": "objects", "label": "Bucket objects", "label_ko": "버킷 객체",
                       "description": "Objects in the buckets you choose.", "description_ko": "고른 버킷의 객체입니다."}],
            "permissions": [
                {"id": "list_buckets", "label": "List buckets (s3:ListAllMyBuckets — or name the buckets below)",
                 "label_ko": "버킷 목록 읽기(s3:ListAllMyBuckets — 없으면 아래에 버킷 이름을 적습니다)", "required": False},
                {"id": "read_objects", "label": "List and read objects (s3:ListBucket, s3:GetObject)",
                 "label_ko": "객체 나열·읽기(s3:ListBucket·s3:GetObject)"}],
            "plan": [
                {"name": "buckets", "kind": "list", "item_kind": "text",
                 "label": "Bucket names (one per line, only when the key cannot list buckets)",
                 "label_ko": "버킷 이름(한 줄에 하나 — 키가 버킷 목록을 읽지 못할 때만)"},
                {"name": "addressing_style", "kind": "text", "filled_by_check": True,
                 "label": "Addressing style (filled by the check: path or virtual)",
                 "label_ko": "주소 방식(연결 확인이 채웁니다 — path 또는 virtual)"},
                {"name": "signature_version", "kind": "choice", "default": "v4", "label": "Signature", "label_ko": "서명 방식",
                 "options": [{"id": "v4", "label": "Signature Version 4", "label_ko": "서명 v4"},
                             {"id": "v2", "label": "Signature Version 2 (older storage)", "label_ko": "서명 v2(오래된 저장소)"}]},
                *(field for field in plan_fields() if field["name"] != "requests_per_second")]}},
    "auth_methods": [
        {"id": "access_key", "label": "Access key", "label_ko": "접근 키", "renewal": "NONE", "purposes": ["exposure"],
         "auth_first": {"context": ["endpoint", "insecure_http", "region"]},
         "fields": [{"name": "access_key_id", "label": "Access key", "label_ko": "접근 키", "kind": "text"},
                    {"name": "secret_access_key", "label": "Secret key", "label_ko": "비밀 키", "kind": "secret", "secret": True}]}],
}]


class OnboardingValueError(ValueError):
    """온보딩 입력을 받아들일 수 없음(오류 코드)"""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def target(provider, edition, values):
    """
    연결 대상: 정규화한 저장소 주소와 리전(비우면 us-east-1). 평문 http는 insecure_http 체크가 있어야 하고(http:// 주소,
    또는 scheme 없이 적은 주소에 체크) 대상에 insecure_http 참으로 남는다

    Raises:
        OnboardingValueError: S3_COMPATIBLE_ENDPOINT_INVALID(주소)·S3_COMPATIBLE_PLAIN_HTTP_UNCONFIRMED(http인데 체크 없음)·
            S3_COMPATIBLE_REGION_INVALID(리전 꼴)

    Examples:
        ("s3_compatible", "standard", {"endpoint": "minio.corp:9000"}) -> {"endpoint": "https://minio.corp:9000", "region": "us-east-1"}
        ("s3_compatible", "standard", {"endpoint": "minio:9000", "insecure_http": True})
            -> {"endpoint": "http://minio:9000", "insecure_http": True, "region": "us-east-1"}
    """
    try:
        url = source.endpoint(values.get("endpoint"), plain=values.get("insecure_http") is True)
    except ValueError as exc:
        raise OnboardingValueError(str(exc)) from None
    region = str(values.get("region") or "").strip() or source.DEFAULT_REGION
    if not source.REGION.fullmatch(region):
        raise OnboardingValueError("S3_COMPATIBLE_REGION_INVALID")
    return {"endpoint": url, **({"insecure_http": True} if url.startswith("http://") else {}), "region": region}


# 인증 전 맥락도 저장소 주소(와 평문 확인)·리전뿐이므로 target을 그대로 쓴다
auth_context = target


def credential(provider, method, fields):
    """
    접근 키·비밀 키를 봉인할 자격으로({"credential": {access_key_id, secret_access_key}})

    Raises:
        OnboardingValueError: S3_COMPATIBLE_KEY_INVALID(비었거나 출력 가능한 ASCII 밖의 글자)
    """
    pair = {name: str(fields.get(name) or "").strip() for name in ("access_key_id", "secret_access_key")}
    if not all(source.KEY.fullmatch(value) for value in pair.values()):
        raise OnboardingValueError("S3_COMPATIBLE_KEY_INVALID")
    return {"credential": pair}


def plan_problem(roots, purpose, plan):
    """버킷 이름 꼴이 틀렸거나 너무 많으면 S3_COMPATIBLE_BUCKET_INVALID"""
    names = plan.get("buckets") or []
    if len(names) > MAX_NAMED_BUCKETS or any(not source.BUCKET.fullmatch(name) for name in names):
        return "S3_COMPATIBLE_BUCKET_INVALID"
    return None


def _payload(connection, plan, secrets, addressing):
    """확인용 클라이언트 payload(대상·계획·풀린 접근 키)"""
    pair = secrets.get("credential") or {}
    plain = {"insecure_http": True} if connection["target"].get("insecure_http") is True else {}
    return {"endpoint": connection["target"]["endpoint"], **plain,
            "region": connection["target"].get("region") or source.DEFAULT_REGION,
            "addressing_style": addressing, "signature_version": plan.get("signature_version") or "v4",
            "access_key_id": pair.get("access_key_id") or "", "secret_access_key": pair.get("secret_access_key") or ""}


def _refusal(permission, code) -> dict:
    """SDK 오류 코드를 확인 항목으로: 닿지 않음 ERROR, 키 거절·접근 거부·없는 버킷 MISSING, 그 밖 NOT_REPORTED"""
    if code in _UNREACHABLE:
        return {"permission": permission, "status": "ERROR", "detail": "S3_COMPATIBLE_UNREACHABLE"}
    if code in _KEY_REJECTED:
        return {"permission": permission, "status": "MISSING", "detail": "S3_COMPATIBLE_KEY_REJECTED"}
    if code in _DENIED:
        return {"permission": permission, "status": "MISSING",
                "detail": "S3_COMPATIBLE_LIST_BUCKETS_DENIED" if permission == "list_buckets" else "S3_COMPATIBLE_ACCESS_DENIED"}
    if code in _NOT_FOUND and permission == "read_objects":
        return {"permission": permission, "status": "MISSING", "detail": "S3_COMPATIBLE_BUCKET_NOT_FOUND"}
    return {"permission": permission, "status": "NOT_REPORTED", "detail": "S3_COMPATIBLE_ADDRESSING_UNDETECTED"}


def _list_buckets(connection, secrets, signature) -> str | None:
    """ListBuckets 한 번의 실패 코드(되면 None)"""
    try:
        source.client(_payload(connection, {"signature_version": signature}, secrets, "path")).list_buckets()
        return None
    except Exception as exc:  # 코드로만 나눈다(문구에 주소가 실릴 수 있다)
        logger.debug("_list_buckets: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return error_code(exc)


def _accepted(code) -> bool:
    """저장소가 그 서명과 키를 받았는지(목록 권한이 없어 거절돼도 받은 것이다)"""
    return code is None or code in _DENIED


def _v2_retry(connection, secrets, code) -> str | None:
    """
    서명 v4가 받아들여지지 않았으면(닿지 않음·버킷 없음 밖의 거절) 서명 v2 ListBuckets의 답, 아니면 v4 답 그대로. v4를 모르는
    오래된 저장소(Ceph Hammer RGW는 v4 요청을 키와 상관없이 400 InvalidArgument로, 다른 곳은 키 거절로 답한다)도 v2로는 키를
    알아본다. 버킷 없음(NoSuchBucket)은 저장소가 v4 서명을 받은 뒤의 답이라 다시 묻지 않는다

    Returns:
        str | None: 받아들여진 v2 답이나 v2의 키 거절, 그 밖에는 v4 코드
    """
    if _accepted(code) or code in _UNREACHABLE or code == "NoSuchBucket":
        return code
    retried = _list_buckets(connection, secrets, "v2")
    return retried if _accepted(retried) or retried in _KEY_REJECTED else code


def authenticate(connection, secrets, context):
    """
    접근 키로 ListBuckets를 한 번 불러 봄(버킷은 권한 확인에서 본다). 목록 권한이 없어 거절돼도(AccessDenied) 저장소가 키를
    알아본 것이라 받는다. 서명 v4가 받아들여지지 않으면 v2로 한 번 더(오래된 저장소 — 서명 방식은 계획에서 고른다)

    Returns:
        dict: {"status": "GRANTED", "subject": 저장소 주소}, 키 거절·S3 API가 답하지 않는 주소·버킷으로 읽힌 호스트 이름은 MISSING,
            닿지 않으면 ERROR와 그 코드
    """
    code = _v2_retry(connection, secrets, _list_buckets(connection, secrets, "v4"))
    if _accepted(code):
        return {"status": "GRANTED", "subject": connection["target"]["endpoint"]}
    if code in _UNREACHABLE:
        return {"status": "ERROR", "detail": "S3_COMPATIBLE_UNREACHABLE"}
    if code in _KEY_REJECTED:
        return {"status": "MISSING", "detail": "S3_COMPATIBLE_KEY_REJECTED"}
    if code == "NoSuchBucket":
        # ListBuckets에는 버킷이 없다: 가상 호스트 이름을 설정한 저장소(Ceph RGW rgw_dns_name)가 그 밖의 호스트 이름을 버킷
        # 이름으로 읽었다 — 저장소에 설정된 이름이나 IP로 적어야 한다
        return {"status": "MISSING", "detail": "S3_COMPATIBLE_HOST_READ_AS_BUCKET"}
    # S3 오류가 아닌 답(웹 콘솔 쪽 HTML·404 등): 그 주소에서 S3 API가 답하지 않는다
    return {"status": "MISSING", "detail": "S3_COMPATIBLE_ADDRESS_WRONG"}


def discover(connection, secrets, context):
    """
    연결 대상 후보: 입력한 저장소 하나

    Returns:
        tuple: ([{"target", "label"}], "COMPLETE")
    """
    given = connection["target"]
    selected = {"endpoint": given["endpoint"], **({"insecure_http": True} if given.get("insecure_http") is True else {}),
                "region": given.get("region") or source.DEFAULT_REGION}
    return [{"target": selected, "label": source.instance(given["endpoint"])}], "COMPLETE"


def addressing(connection, plan, secrets, bucket) -> tuple[str | None, str | None]:
    """
    버킷 하나로 주소 방식 알아채기: 가상 호스트 방식 HeadBucket과 ListObjectsV2 한 쪽(답의 버킷 이름이 그 버킷)이 되면 'virtual',
    아니면 경로 방식 HeadBucket이 되면 'path'(IP 주소 저장소는 경로 방식만)

    Returns:
        tuple: (주소 방식 또는 None, 경로 방식의 실패 코드)
    """
    url = connection["target"]["endpoint"]
    if not source.path_only(url):
        s3 = source.client(_payload(connection, plan, secrets, "virtual"))
        visible, _code = source.head(s3, bucket)
        # 가상 호스트 이름을 설정하지 않은 저장소(Ceph RGW)는 <버킷>.<호스트>로 온 요청을 저장소 전체 요청으로 받아 HEAD에도 목록에도
        # 200을 준다(목록은 버킷 목록이라 객체가 0개로 읽힌다). 나열한 답이 그 버킷의 것일 때만 가상 호스트 방식이다
        if visible and _lists(s3, bucket):
            return "virtual", None
    visible, code = source.head(source.client(_payload(connection, plan, secrets, "path")), bucket)
    return ("path", None) if visible else (None, code)


def _lists(s3, bucket) -> bool:
    """ListObjectsV2 한 쪽의 답이 그 버킷의 것인지(답의 Name)"""
    try:
        return s3.list_objects_v2(Bucket=bucket, MaxKeys=1).get("Name") == bucket
    except Exception:  # 나열하지 못하면 경로 방식으로 다시 본다
        logger.debug("_lists: handled with a fallback", exc_info=True, extra=STACK_ONLY)
        return False


def check(connection, purpose, secrets, context):
    """
    노출 탐지 권한 확인: list_buckets(ListBuckets — 계획에 버킷 이름이 있으면 없어도 된다), read_objects(적은 버킷마다, 없으면
    목록의 첫 버킷에서 주소 방식을 알아채고 ListObjectsV2 한 쪽 — found에 addressing_style). 서명 v4로 고른 계획이 v4를 받지 않는
    저장소면 두 줄 모두 MISSING S3_COMPATIBLE_SIGNATURE_V2_REQUIRED(found에 signature_version v2)

    Returns:
        list[dict]: 권한 확인 항목
    """
    plan = connection.get("checks", {}).get("requested_plans", {}).get(purpose, connection.get("plans", {}).get(purpose, {}))
    named = list(plan.get("buckets") or [])
    try:
        listed = source.list_bucket_names(source.client(_payload(connection, plan, secrets, "path")))
        rows = [{"permission": "list_buckets", "status": "GRANTED"}]
    except Exception as exc:  # 코드로만 나눈다(문구에 주소가 실릴 수 있다)
        logger.debug("check: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        code = error_code(exc)
        retried = code if plan.get("signature_version") == "v2" else _v2_retry(connection, secrets, code)
        if _accepted(retried) and not _accepted(code):
            # 서명 v4를 받지 않는 저장소(인증은 v2로 지났다): 서명 방식 v2를 찾은 값으로 실어 화면이 칸을 바꾸고 다시 확인하게 한다
            row = {"status": "MISSING", "detail": "S3_COMPATIBLE_SIGNATURE_V2_REQUIRED"}
            return [{"permission": "list_buckets", **row, "found": {"signature_version": ["v2"]}},
                    {"permission": "read_objects", **row}]
        listed, refusal = [], _refusal("list_buckets", retried)
        if refusal["status"] == "ERROR" or refusal["detail"] == "S3_COMPATIBLE_KEY_REJECTED":
            # 저장소가 닿지 않거나 키가 거절되면 객체 읽기도 같은 답이다
            return [refusal, {**refusal, "permission": "read_objects"}]
        rows = [refusal]
    buckets = named or listed[:1]
    if not buckets:
        return rows + [{"permission": "read_objects", "status": "MISSING", "detail": "S3_COMPATIBLE_BUCKET_REQUIRED"}]
    style, code = addressing(connection, plan, secrets, buckets[0])
    if style is None:
        return rows + [_refusal("read_objects", code)]
    s3 = source.client(_payload(connection, plan, secrets, style))
    for bucket in buckets:
        try:
            s3.list_objects_v2(Bucket=bucket, MaxKeys=1)
        except Exception as exc:  # 코드로만 나눈다
            logger.debug("check: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            return rows + [_refusal("read_objects", error_code(exc))]
    return rows + [{"permission": "read_objects", "status": "GRANTED", "found": {"addressing_style": [style]}}]


def children(connection, purpose, plan):
    """
    하위 수집: 콘텐츠 원천 s3_compatible 하나(주소 방식은 확인이 채운 값, 비었으면 경로 방식)

    Returns:
        list[dict]: 하위 수집 정의
    """
    target_ = connection.get("target") or {}
    style = plan.get("addressing_style") if plan.get("addressing_style") in source.ADDRESSING_STYLES else "path"
    options = options_from_plan(plan)
    config = {"endpoint": target_.get("endpoint"),
              **({"insecure_http": True} if target_.get("insecure_http") is True else {}),
              "region": target_.get("region") or source.DEFAULT_REGION,
              "addressing_style": style, "signature_version": plan.get("signature_version") or "v4",
              **({"buckets": list(plan["buckets"])} if plan.get("buckets") else {}),
              **({"options": options} if options else {})}
    name = source.instance(str(target_.get("endpoint") or ""))
    return [{"kind": "content", "purpose": "exposure", "source_type": source.SOURCE_TYPE,
             "name": f"S3 호환 · {name}" if name else "S3 호환", "config": config, "secret_slots": {"secret_ref": "credential"}}]
