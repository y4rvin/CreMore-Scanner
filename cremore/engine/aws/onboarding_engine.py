"""
연결 마법사(cremore.engine.onboarding)의 AWS 모듈

AWS 연결은 한 가지 방식으로 닿는 계정 묶음이다: CloudFormation이 배포하는 구성원 역할(권장), 운영자의 IAM Identity
Center 권한 세트, 이 설치 자신의 계정에 대한 자기 신원, 또는 인벤토리 용도에 한해 고객 AWS 환경에서 도는
CreMore CLI(수집기 토큰으로 보고하므로 값도 AWS 접근도 CreMore에 오지 않는다). 계정은 연결을 만들 때 등록한다
(구성원 역할의 ExternalId는 스택을 배포하기 전에 있어야 한다). 그래서 점검이 계정 화면처럼 작업자에서 계정마다
증명한 뒤 스캐너 세션으로 용도마다 목록 하나를 읽는다.

모든 사용은 승인된 스캐너 신원으로 읽고 여기서는 자격증명을 저장하지 않는다. 자격증명 인벤토리는 설치의 AWS
인벤토리 설정을 따른다(IAM, 그 설정이 켜면 CloudTrail도).

마법사가 부르는 모듈 함수: target·credential(입력 정리), ready·prepare(승인 신원 확인과 계정 등록), check(작업자의
권한 점검), plan_problem·permission_plan·children(계획을 수집 연결로), adoptable(나중에 발견된 계정 받아들이기).
DESCRIPTORS가 마법사 화면을 정한다.
"""

from __future__ import annotations

import re
import uuid
from copy import deepcopy
from dataclasses import replace

from cremore.config import (
    AWS_COLLECTION_DEFAULT_MINUTES,
    AWS_COLLECTION_MAX_MINUTES,
    AWS_IAM_POLICY_CHECK_MAX_REQUESTS,
    AWS_ONBOARDING_SIMULATION_RESOURCES,
    AWS_SERVER_SCAN_DOCUMENT,
    AWS_SERVER_SCAN_KEY_PREFIX,
    AWS_SERVER_SCAN_ROLE,
    AWS_USAGE_WINDOW_DAYS,
)
from cremore.engine.aws import inventory_option_checker as inventory_options
from cremore.engine.aws import s3_endpoint_engine as s3_endpoint
from cremore.engine.aws import server_scan_key_store
from cremore.engine.aws.feature_contract_model import (
    CONTRACTS,  # noqa: F401 -- 연결 설정 카탈로그가 읽는다
)
from cremore.engine.aws.onboarding_client_engine import BoundClient
from cremore.engine.source import source_option_engine as source_option

_PERMISSION_SET = re.compile(r"[\w+=,.@-]{1,32}")
_KMS_KEY = re.compile(r"arn:aws[a-z-]*:kms:[a-z0-9-]+:[0-9]{12}:key/[A-Za-z0-9-]{1,128}")
_SIMULATED = AWS_ONBOARDING_SIMULATION_RESOURCES  # SimulatePrincipalPolicy 호출당 리소스 수(결과 한 쪽이 통째로 돌아오게)
# 기존 trail 경로(계정 역할 템플릿의 TrailBucket·TrailPrefix·TrailKmsKeyArn과 같은 모양)
_TRAIL_BUCKET = re.compile(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]")
_TRAIL_PREFIX = re.compile(r"(?:[A-Za-z0-9_+=.@-]+/)*AWSLogs(?:/o-[a-z0-9]{10,32})?")
_TRAIL_KMS = re.compile(r"arn:aws(?:-cn|-us-gov|-eusc)?:kms:[a-z0-9-]+:[0-9]{12}:key/(?:[a-f0-9-]{36}|mrk-[a-f0-9]{32})")
# 권한 확인이 기본 암호화를 읽는 버킷 수(계정마다 ListBuckets 첫 쪽). 찾은 키는 계정 역할 스택의 KmsKeyArns가 된다
_KMS_LOOKUP_BUCKETS = 50
# 버킷 기본 암호화의 KMSMasterKeyID가 키 ID만일 때(단일·다중 리전 키)
_KMS_KEY_ID = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}|mrk-[a-f0-9]{32}")
# 지운 계획 항목(이름 → 옮길 이름, 없으면 None): 저장된 계획에 남아 있어도 확인·재적용을 막지 않고 버린다
# (target_engine.normalize_plan). 고정값이거나 읽지 않는 칸이다
RETIRED_PLAN_FIELDS = {"inventory": {"appsync_event_apis": None, "cloudtrail_days": None}}


def feature_plan(purpose, plan, options):
    """연동에서 고른 값 읽기·생성 근거 선택을 실제 AWS 수집 계획에 적용한다."""
    if plan is not None and not isinstance(plan, dict):
        return plan
    plan = dict(plan or {})
    if purpose == "exposure" and "exposure" in options:
        # 어디를 검사할지(기능 체크의 노출 탐지 선택): S3 버킷 객체(기본 켬 — 선택이 없는 옛 연결도 켬)와 EC2 서버 안
        # 파일(기본 끔). 끈 쪽의 칸(S3 주소, 서버 리전·대상)은 뺀다
        chosen = options.get("exposure") or {}
        buckets, servers = chosen.get("s3_scan") is not False, chosen.get("server_scan") is True
        plan.update(s3_scan=buckets, server_scan=servers)
        if not buckets:
            plan.pop("s3_endpoint_url", None)
            plan.pop("s3_endpoint_variant", None)
        if not servers:
            plan.pop("server_scan_regions", None)
            plan.pop("server_scan_targets", None)
    elif purpose == "inventory":
        creator = (options.get("inventory") or {}).get("creator") is True
        plan.update(value_match=False, cloudtrail_usage=creator, cloudtrail_region_mode="independent",
                    iam_owner_tags=True, iam_service_credentials=True)
        if creator and not plan.get("cloudtrail_regions"):
            plan["cloudtrail_regions"] = ["us-east-1"]
        if not creator:
            plan.update(cloudtrail_regions=[], cloudtrail_source="event_history")
        if plan.get("cloudtrail_source") != "s3_history":
            plan.pop("trail_bucket", None)
            plan.pop("trail_prefix", None)
            plan.pop("trail_kms_key_arn", None)
    return plan


def trail_fields(plan):
    """기존 조직 trail의 승인 경로를 하나의 수집 연결에 고정한다."""
    if plan.get("cloudtrail_source") != "s3_history":
        return {}
    return {"cloudtrail_source": "s3_history", "trail_bucket": plan.get("trail_bucket", ""),
            "trail_prefixes": [plan.get("trail_prefix", "")]}


def normalize_target_plan(roots, purpose, given):
    """
    CloudTrail 전용 선택과 구형 공유 리전 계획의 뜻을 구분해 저장한다.

    표식 없는 구형 계획은 명시 목록 우선·공유 인벤토리 리전 규칙을 그대로 따른다. 새 선택은 켠 경우에만
    IAM 전역 이벤트 리전을 더하고, 끈 경우에는 목록도 비워 구형 읽기 코드가 다시 켜지 못하게 한다.
    구형 작성자가 새 표식과 목록을 생략해도 이미 저장한 독립 범위를 인벤토리 리전으로 바꾸지 않는다.

    Args:
        roots: 계획의 대상 레코드
        purpose: 용도
        given: 입력 계획

    Returns:
        tuple[dict, dict]: (칸 검사를 받을 계획, 구형 명시 목록을 보존할 항목)
    """
    from cremore.engine.onboarding.onboarding_model import OnboardingError

    if purpose == "exposure":
        # S3 주소는 붙여 넣은 꼴(*.vpce-…·scheme 없음)을 버킷 주소로 바꿔 저장하고, 주소 종류와 함께 고르면 거절한다
        try:
            options = s3_endpoint.client_options(given)
        except ValueError as exc:
            raise OnboardingError(str(exc)) from None
        return ({**given, "s3_endpoint_url": options["endpoint_url"]} if "endpoint_url" in options else given), {}
    if purpose != "inventory":
        return given, {}
    given = dict(given)
    explicit_mode = "cloudtrail_region_mode" in given
    if explicit_mode and given["cloudtrail_region_mode"] != "independent":
        raise OnboardingError("FIELD_INVALID:cloudtrail_region_mode")
    if not explicit_mode:
        previous = [root.get("plans", {}).get(purpose, {}) for root in roots]
        if any(plan.get("cloudtrail_region_mode") == "independent" for plan in previous):
            first = previous[0]
            if any((plan.get("cloudtrail_region_mode"), plan.get("cloudtrail_regions"), plan.get("cloudtrail_usage"))
                   != (first.get("cloudtrail_region_mode"), first.get("cloudtrail_regions"), first.get("cloudtrail_usage"))
                   for plan in previous):
                raise OnboardingError("TARGETS_REQUIRE_DIFFERENT_OPTIONS")
            given["cloudtrail_region_mode"] = "independent"
            for name in ("cloudtrail_regions", "cloudtrail_usage"):
                if name not in given:
                    given[name] = first.get(name, [] if name == "cloudtrail_regions" else False)
    independent = given.get("cloudtrail_region_mode") == "independent"
    if not independent and "cloudtrail_regions" not in given:
        return given, {}
    regions = given.get("cloudtrail_regions", [])
    # 공유 리전 40개에 IAM 리전이 더해진 구형 범위도 명시 목록으로 옮길 수 있어야 한다.
    if (not isinstance(regions, list) or len(regions) > 50
            or any(not isinstance(region, str) or not REGION.fullmatch(region) for region in regions)):
        raise OnboardingError("FIELD_INVALID:cloudtrail_regions")
    if independent:
        if given.get("cloudtrail_usage") is True and not regions:
            raise OnboardingError("AWS_CLOUDTRAIL_NEEDS_REGIONS")
        given["cloudtrail_regions"] = cloudtrail_regions(given)
        if len(given["cloudtrail_regions"]) > 50:
            raise OnboardingError("FIELD_INVALID:cloudtrail_regions")
        return given, {}
    return {name: value for name, value in given.items() if name != "cloudtrail_regions"}, (
        {"cloudtrail_regions": list(regions)} if regions else {})

_SCANNER = {"id": "scanner_access", "label": "Scanner access to the account", "label_ko": "계정 스캐너 접근",
            "methods": ["role", "sso", "runtime"]}
_CLI = "customer_cli"
PROBES = {
    "exposure": (("list_buckets", "s3", "list_buckets", {}, "List S3 buckets", "S3 버킷 목록"),),
    # ListUsers만 묻는다. 키·자격증명 보고서·마지막 사용은 수집이 따로 알리는 별도 IAM 작업이다
    "inventory": (("iam_read", "iam", "list_users", {"MaxItems": 1}, "List IAM users (iam:ListUsers)", "IAM 사용자 목록(iam:ListUsers)"),
                  ("cloudtrail_read", "cloudtrail", "lookup_events", {"MaxResults": 1},
                   "Look up CloudTrail events", "CloudTrail 이벤트 조회")),
}
# 참고용 목록이다. 확인용 허용 목록이나 계정이 리전을 켰다는 근거가 아니다
REGION_OPTIONS = [{"id": region, "label": region, "label_ko": region} for region in (
    "af-south-1", "ap-east-1", "ap-east-2", "ap-northeast-1", "ap-northeast-2", "ap-northeast-3",
    "ap-south-1", "ap-south-2", "ap-southeast-1", "ap-southeast-2", "ap-southeast-3", "ap-southeast-4",
    "ap-southeast-5", "ap-southeast-6", "ap-southeast-7", "ca-central-1", "ca-west-1", "cn-north-1", "cn-northwest-1",
    "eu-central-1", "eu-central-2", "eu-north-1", "eu-south-1", "eu-south-2", "eu-west-1", "eu-west-2", "eu-west-3",
    "eusc-de-east-1",
    "il-central-1", "me-central-1", "me-south-1", "mx-central-1", "sa-east-1", "us-east-1", "us-east-2",
    "us-gov-east-1", "us-gov-west-1", "us-west-1", "us-west-2",
)]
_SCHEDULE = {"name": "schedule_minutes", "kind": "number", "label": "Collect every (minutes, 0 = on demand)",
             "label_ko": "수집 주기(분, 0이면 요청할 때만)", "default": AWS_COLLECTION_DEFAULT_MINUTES, "min": 0, "max": AWS_COLLECTION_MAX_MINUTES}

_VALUE_MATCH = {"name": "value_match", "kind": "bool", "default": False,
                "label": "Compare secret values (read in memory, only keyed fingerprints are kept)",
                "label_ko": "비밀값 대조(값은 메모리에서만 읽고 지문만 남김)"}


# 인벤토리가 나열하는 것과 종류마다 담는 키 메타데이터
# (support 순서: id, name, created, expires, scopes, creator, owner, last_used, state)
INVENTORY_TYPES = [
    # 살아 있는 세션은 만료 전까지 쓸 수 있다. 목록은 만료되지 않은 것만 보인다(cremore.service.credential_record_service)
    {"id": "sts_session", "label": "Observed STS session issuance", "label_ko": "STS 세션 발급 관측",
     "description": "Session key IDs, roles and expiry observed in the approved CloudTrail window; not a complete list of live sessions.",
     "description_ko": "승인한 CloudTrail 기간에서 관측한 세션 키 ID·역할·만료입니다. 현재 유효한 세션 전체 목록은 아닙니다.",
     "permission": "cloudtrail_read", "credential_type": "AWS_STS_SESSION",
     "match": [{"credential_type": ["AWS_STS_SESSION"]}], "support": "YPPPNNPNN", "reasons": {
         "name": ["충돌 없는 세션 이름이 있을 때 표시합니다", "Shows an unambiguous observed session name"],
         "created": ["발급 이벤트가 제공한 시각입니다", "Only the issuance time returned by the event"],
         "expires": ["발급 이벤트가 제공한 만료 시각입니다", "Only the expiration returned by the event"],
         "scopes": ["발급 이벤트는 실효 권한을 제공하지 않습니다", "Issuance events do not report effective permissions"],
         "creator": ["세션 역할은 생성한 사람을 뜻하지 않습니다", "The session role does not identify a human creator"],
         "owner": ["관측한 발급 역할이며 사람 소유자 확인이 아닙니다", "Observed issuing role, not a verified human owner"],
         "state": ["발급 관측만으로 현재 사용 가능 여부를 확정하지 않습니다", "Issuance does not establish current validity"],
         "last_used": ["발급 이벤트는 사용 기록이 아닙니다", "An issuance event does not prove use"]}},
    {"id": "access_key", "label": "IAM user access key", "label_ko": "IAM 사용자 액세스 키",
     "description": "Key ID, status, creation date and last use.", "description_ko": "키 ID·상태·생성일과 마지막 사용 시각입니다.",
     "permission": "iam_read", "credential_type": "AWS_ACCESS_KEY",
     "match": [{"credential_type": ["AWS_ACCESS_KEY"]}], "support": "YNYNPPYYY", "reasons": {
         "name": ["액세스 키에는 이름이 없습니다", "Access keys have no name"],
         "expires": ["액세스 키에는 만료일이 없습니다", "Access keys do not expire"],
         "scopes": ["IAM 정책 메타데이터 수집을 켜면 사용자·그룹 정책과 권한 경계를 읽습니다. 리소스 정책·SCP·조건을 합친 실효 권한은 아닙니다", "Reads user/group policies and permission boundaries when IAM policy metadata collection is enabled; not effective permissions including resource policies, SCPs and conditions"],
         "creator": ["선택한 리전·기간의 CloudTrail CreateAccessKey 이벤트에서 키 ID가 일치할 때 확인합니다", "Matched by key ID to CloudTrail CreateAccessKey events in the selected regions and time window"]}},
    {"id": "ssh_public_key", "role": "public", "label": "IAM SSH public key", "label_ko": "IAM SSH 공개키",
     "description": "Per-user SSH key IDs and public-key digests; private keys are never read.",
     "description_ko": "사용자별 SSH 키 ID·공개키 지문이며 개인키는 읽지 않습니다.",
     "permission": "iam_read", "credential_type": "AWS_SSH_PUBLIC_KEY",
     "match": [{"credential_type": ["AWS_SSH_PUBLIC_KEY"]}], "support": "YYYNNNYNY", "reasons": {
         "expires": ["만료일을 주지 않습니다", "No expiry is returned"],
         "scopes": ["서비스 권한을 증명하지 않습니다", "Does not establish service permissions"],
         "creator": ["업로드 주체는 반환하지 않습니다", "Uploader identity is not returned"],
         "last_used": ["마지막 사용을 주지 않습니다", "No last use is returned"]}},
    {"id": "signing_certificate", "role": "public", "label": "IAM signing certificate", "label_ko": "IAM 서명 인증서",
     "description": "Per-user signing certificate IDs and SPKI digests; a match identifies the public key, not certificate bytes.",
     "description_ko": "사용자별 서명 인증서 ID·SPKI 지문이며 일치는 인증서 바이트가 아닌 공개키를 식별합니다.",
     "permission": "iam_read", "credential_type": "AWS_SIGNING_CERTIFICATE",
     "match": [{"credential_type": ["AWS_SIGNING_CERTIFICATE"]}], "support": "YYYYNNYNY", "reasons": {
         "scopes": ["서비스 권한을 증명하지 않습니다", "Does not establish service permissions"],
         "creator": ["업로드 주체는 반환하지 않습니다", "Uploader identity is not returned"],
         "last_used": ["마지막 사용을 주지 않습니다", "No last use is returned"]}},
]


def _choice(option, label, label_ko):
    return {"id": option, "label": label, "label_ko": label_ko}


# IAM 사용자 키 밖의 인벤토리(ConnectionSpec.resource_inventories): 메타데이터·공개키·인증서
RESOURCE_CHOICES = [
    _choice("roles_anywhere", "IAM Roles Anywhere trust anchors, profiles, CRLs and seen client certificates",
            "IAM Roles Anywhere 트러스트 앵커·프로필·CRL·사용된 클라이언트 인증서"),
    _choice("ec2_key_pairs", "EC2 key pairs (public keys)", "EC2 키 페어(공개키)"),
    _choice("iam_server_certificates", "IAM server certificates", "IAM 서버 인증서"),
    _choice("cloudfront_public_keys", "CloudFront public keys", "CloudFront 공개키"),
    _choice("iot_certificates", "AWS IoT certificates", "AWS IoT 인증서"),
    _choice("acm_certificates", "ACM certificates", "ACM 인증서"),
]
# 값을 메모리에서 읽어 keyed HMAC으로만 남기는 서비스 키(ConnectionSpec.service_key_values)
SERVICE_KEY_CHOICES = [
    _choice("api_gateway", "API Gateway API keys", "API Gateway API 키"),
    _choice("appsync", "AppSync GraphQL API keys", "AppSync GraphQL API 키"),
    _choice("cognito_client_secrets", "Cognito app client secrets", "Cognito 앱 클라이언트 시크릿"),
    _choice("location", "Amazon Location API keys", "Amazon Location API 키"),
    _choice("appsync_events", "AppSync Event API keys", "AppSync Event API 키"),
]
_NO_SCOPES = ["서비스 권한을 증명하지 않습니다", "Does not establish service permissions"]
_NO_CREATOR = ["생성 주체를 반환하지 않습니다", "The creator is not returned"]
_NO_OWNER = ["사람 소유자를 반환하지 않습니다", "No human owner is returned"]
_NO_USE = ["마지막 사용을 반환하지 않습니다", "No last use is returned"]
_NO_EXPIRY = ["만료일을 반환하지 않습니다", "No expiry is returned"]
_NO_STATE = ["상태 값을 반환하지 않습니다", "No status is returned"]
_DERIVED_STATE = ["만료 시각에서만 상태를 판단합니다", "State is judged from the expiry only"]


def _resource_type(type_id, credential_type, label, label_ko, description, description_ko, field, option, support,
                   role=None, **reasons):
    """서비스 인벤토리 유형 설명(INVENTORY_TYPES 항목)"""
    return {"id": type_id, "label": label, "label_ko": label_ko, "description": description,
            "description_ko": description_ko, "credential_type": credential_type,
            "role": role or ("credential" if field == "service_key_values" else "public"),
            "permission": "service_key_values_read" if field == "service_key_values" else "resource_inventory_read",
            "plan": [{"field": "value_match"}] if field == "service_key_values" else [{"always": True}],
            "match": [{"credential_type": [credential_type]}],
            "support": support, "reasons": reasons}


INVENTORY_TYPES += [
    _resource_type("roles_anywhere_trust_anchor", "AWS_ROLES_ANYWHERE_TRUST_ANCHOR", "Roles Anywhere trust anchor",
                   "Roles Anywhere 트러스트 앵커",
                   "Trust anchors with the SPKI digest of each certificate in a certificate bundle; an exposed CA private key matches exactly.",
                   "인증서 번들의 각 인증서 SPKI 지문을 가진 트러스트 앵커입니다. 노출된 CA 개인키와 정확히 대조합니다.",
                   "resource_inventories", "roles_anywhere", "YYYPNNNNY",
                   # 번들 CA 개인키가 새면 그 앵커의 역할을 위임받는 인증서를 찍어낼 수 있다
                   role="credential",
                   expires=["인증서 번들 앵커만 인증서 만료일이 있습니다", "Only certificate-bundle anchors carry a certificate expiry"],
                   scopes=_NO_SCOPES, creator=_NO_CREATOR, owner=_NO_OWNER, last_used=_NO_USE),
    _resource_type("roles_anywhere_certificate", "AWS_ROLES_ANYWHERE_CERTIFICATE", "Roles Anywhere client certificate",
                   "Roles Anywhere 클라이언트 인증서",
                   "Client certificates Roles Anywhere saw for a subject (GetSubject), with SPKI digests and when last seen.",
                   "Roles Anywhere가 주체(subject)별로 관측한 클라이언트 인증서의 SPKI 지문과 마지막 관측 시각입니다.",
                   "resource_inventories", "roles_anywhere", "YPNYNNNYY",
                   name=["인증서 주체 DN을 이름으로 씁니다", "The certificate subject DN is used as the name"],
                   created=["발급 시각 대신 인증서 유효 시작만 있습니다", "Only the certificate's validity start is given"],
                   scopes=_NO_SCOPES, creator=_NO_CREATOR, owner=_NO_OWNER),
    _resource_type("ec2_key_pair", "AWS_EC2_KEY_PAIR", "EC2 key pair", "EC2 키 페어",
                   "Key pair IDs, names and the public key's SSH/SPKI digests (DescribeKeyPairs with IncludePublicKey).",
                   "키 페어 ID·이름과 공개키 SSH/SPKI 지문입니다(IncludePublicKey를 켠 DescribeKeyPairs).",
                   "resource_inventories", "ec2_key_pairs", "YYYNNNNNN", expires=_NO_EXPIRY, scopes=_NO_SCOPES,
                   creator=_NO_CREATOR, owner=_NO_OWNER, last_used=_NO_USE, state=_NO_STATE),
    _resource_type("iam_server_certificate", "AWS_IAM_SERVER_CERTIFICATE", "IAM server certificate", "IAM 서버 인증서",
                   "Server certificates with expiry and the SPKI digest of the certificate body; IAM never returns the private key.",
                   "서버 인증서의 만료일과 인증서 본문 SPKI 지문입니다. IAM은 개인키를 돌려주지 않습니다.",
                   "resource_inventories", "iam_server_certificates", "YYYYNNNNP", scopes=_NO_SCOPES,
                   creator=_NO_CREATOR, owner=_NO_OWNER, last_used=_NO_USE, state=_DERIVED_STATE),
    _resource_type("cloudfront_public_key", "AWS_CLOUDFRONT_PUBLIC_KEY", "CloudFront public key", "CloudFront 공개키",
                   "Public keys for signed URLs and cookies with their SPKI digests.",
                   "서명 URL·쿠키용 공개키와 SPKI 지문입니다.",
                   "resource_inventories", "cloudfront_public_keys", "YYYNNNNNN", expires=_NO_EXPIRY, scopes=_NO_SCOPES,
                   creator=_NO_CREATOR, owner=_NO_OWNER, last_used=_NO_USE, state=_NO_STATE),
    _resource_type("iot_certificate", "AWS_IOT_CERTIFICATE", "IoT certificate", "IoT 인증서",
                   "Device certificates with status, validity and SPKI digests; IoT issues a private key only once, at creation.",
                   "기기 인증서의 상태·유효기간·SPKI 지문입니다. IoT는 개인키를 생성 시 한 번만 줍니다.",
                   "resource_inventories", "iot_certificates", "YNYYNNNNY",
                   name=["인증서에는 이름이 없습니다", "Certificates have no name"], scopes=_NO_SCOPES,
                   creator=_NO_CREATOR, owner=_NO_OWNER, last_used=_NO_USE),
    _resource_type("acm_certificate", "AWS_ACM_CERTIFICATE", "ACM certificate", "ACM 인증서",
                   "Certificates of every key type with status, validity, export state and the SPKI digest of issued ones.",
                   "모든 키 유형의 인증서 상태·유효기간·내보내기 여부와, 발급된 인증서의 SPKI 지문입니다.",
                   "resource_inventories", "acm_certificates", "YYYYNNNNY", scopes=_NO_SCOPES,
                   creator=_NO_CREATOR, owner=_NO_OWNER, last_used=_NO_USE),
    _resource_type("api_gateway_api_key", "AWS_API_GATEWAY_API_KEY", "API Gateway API key", "API Gateway API 키",
                   "API keys with their stages; each value is read in memory and kept only as a keyed fingerprint for exact matching.",
                   "API 키와 연결된 스테이지입니다. 값은 메모리에서만 읽어 정확한 대조용 키 지문으로만 보관합니다.",
                   "service_key_values", "api_gateway", "YYYNPNNNY", expires=_NO_EXPIRY, creator=_NO_CREATOR,
                   scopes=["API가 반환한 연결 스테이지(stageKeys)만 표시합니다. 사용량 계획 전체나 최종 API 접근 권한은 아닙니다", "Shows linked stages returned as stageKeys, not complete usage plans or effective API access"],
                   owner=_NO_OWNER, last_used=_NO_USE),
    {**_resource_type("appsync_api_key", "AWS_APPSYNC_API_KEY", "AppSync GraphQL/Event API key", "AppSync GraphQL/Event API 키",
                     "GraphQL and named Event API keys with expiry, retained only as keyed fingerprints.",
                     "GraphQL·명시한 Event API의 키와 만료일입니다. 키는 설치 키 지문으로만 보관합니다.",
                     "service_key_values", "appsync", "YPNYNNNNP",
                     name=["키 대신 API 이름을 씁니다", "The API name is used"],
                     created=["생성일을 반환하지 않습니다", "No creation time is returned"], scopes=_NO_SCOPES,
                     creator=_NO_CREATOR, owner=_NO_OWNER, last_used=_NO_USE, state=_DERIVED_STATE),
     "plan": [{"field": "value_match"}]},
    _resource_type("cognito_client_secret", "AWS_COGNITO_CLIENT_SECRET", "Cognito app client secret",
                   "Cognito 앱 클라이언트 시크릿",
                   "Confidential app clients' secrets, read in memory and kept only as keyed fingerprints; a second rotated secret is never returned.",
                   "기밀 앱 클라이언트 시크릿을 메모리에서 읽어 키 지문으로만 보관합니다. 회전용 두 번째 시크릿 값은 반환되지 않습니다.",
                   "service_key_values", "cognito_client_secrets", "YYYNPNNNN", expires=_NO_EXPIRY,
                   scopes=["OAuth를 켠 앱 클라이언트의 설정된 허용 범위입니다. 개별 발급 토큰의 범위나 실효 권한은 아닙니다", "Configured allowed scopes for an OAuth-enabled app client, not scopes or effective permissions of an individual issued token"],
                   creator=_NO_CREATOR, owner=_NO_OWNER, last_used=_NO_USE, state=_NO_STATE),
    _resource_type("location_api_key", "AWS_LOCATION_API_KEY", "Amazon Location API key", "Amazon Location API 키",
                   "API keys with expiry and allowed actions; each value is read in memory and kept only as a keyed fingerprint.",
                   "API 키의 만료일과 허용 작업입니다. 값은 메모리에서만 읽어 키 지문으로만 보관합니다.",
                   "service_key_values", "location", "YYYYYNNNP", creator=_NO_CREATOR, owner=_NO_OWNER,
                   last_used=_NO_USE, state=_DERIVED_STATE),
]

SERVICE_KEY_CHOICES.extend(_choice(code, en, ko) for code, en, ko in inventory_options.VALUES)
INVENTORY_TYPES.extend(
    _resource_type(kind, credential_type, en, ko,
                   "Explicitly approved service inventory; secret values are kept only as keyed HMACs.",
                   "명시 승인한 서비스 인벤토리입니다. 비밀값은 설치 HMAC으로만 보관합니다.",
                   field, choice, "YPYNNNNNP" if credential_type == "AWS_LIGHTSAIL_DB_PASSWORD" else "YPNNNNNNP",
                   name=["SaaS·클라우드가 명시 반환한 이름만 표시합니다", "Only names explicitly returned by the provider"],
                   **({} if credential_type == "AWS_LIGHTSAIL_DB_PASSWORD" else {
                       "created": ["키 생성 시각을 반환하지 않습니다", "No credential creation time is returned"]}),
                   expires=_NO_EXPIRY, scopes=_NO_SCOPES,
                   creator=_NO_CREATOR, owner=_NO_OWNER, last_used=_NO_USE,
                   state=["관리 secret 가용성·암호 단계·만료 관측이며 인증 성공이 아닙니다",
                          "Observed managed-secret availability, password stage or expiry; not authentication success"])
    for kind, credential_type, choice, field in inventory_options.TYPE_CHOICES
    for code, en, ko in inventory_options.RESOURCES + inventory_options.VALUES if code == choice)


def _permissions(purpose):
    """용도별 권한 항목 설명(스캐너 접근, 값·인벤토리 읽기, 용도별 확인 요청)"""
    values = []
    if purpose == "exposure":
        # 막지 않는다: 버킷 기본 암호화의 고객 관리 KMS 키를 찾아 계정 역할 스택 명령에 싣는다(_kms_lookup)
        values.append({"id": "kms_lookup", "label": "Find bucket KMS keys (s3:GetEncryptionConfiguration)",
                       "label_ko": "버킷 KMS 키 찾기(s3:GetEncryptionConfiguration)", "methods": ["role", "sso", "runtime"],
                       "option": "s3_scan", "required": False})
        # 따로 켜는 EC2 서버 안 키 검사: 계정별 수집 역할에서만(서버 검사 역할이 그 역할만 신뢰한다)
        values.append({"id": "server_scan_run",
                       "label": "Run only CreMore's read-only document on servers (ssm:SendCommand)",
                       "label_ko": "서버에서 CreMore 읽기 전용 문서만 실행(ssm:SendCommand)", "methods": ["role"],
                       "option": "server_scan"})
    if purpose == "inventory":
        # 막지 않는다: Event History로 읽는 계획에서 기존 S3 trail을 찾아 화면이 미리 채운다(_trail_lookup)
        values.append({"id": "trail_lookup", "label": "Find existing trails (cloudtrail:DescribeTrails)",
                       "label_ko": "기존 trail 찾기(cloudtrail:DescribeTrails)", "methods": ["role", "sso", "runtime"],
                       "option": "cloudtrail_usage", "required": False})
        values.append({"id": "trail_objects", "label": "Read the account’s CloudTrail files in the configured S3 path",
                       "label_ko": "지정한 S3 경로의 계정별 CloudTrail 파일 읽기", "methods": ["role", "sso", "runtime"],
                       "nonempty": "trail_bucket"})
        values.append({"id": "iam_policy_read", "label": "Read IAM user and group policy metadata",
                       "label_ko": "IAM 사용자·그룹 정책 메타데이터 조회", "methods": ["role", "sso", "runtime"],
                       "option": "iam_policy_metadata"})
        values.extend([
            {"id": "resource_inventory_read", "label": "Read public keys and certificates to link exposed private keys",
             "label_ko": "노출 개인키 연결용 공개키·인증서 읽기", "methods": ["role", "sso", "runtime"]},
            {"id": "service_key_values_read", "label": "Read service-key values for fingerprint comparison (only when value comparison is enabled)",
             "label_ko": "서비스 키 지문 대조용 값 읽기(비밀값 대조를 켠 경우에만 필요)", "methods": ["role", "sso", "runtime"],
             "option": "value_match", "nonempty": "inventory_regions"},
            {"id": "named_inventory_read", "label": "Read explicitly approved service resources, values and log queries",
             "label_ko": "명시 승인한 서비스 리소스·값·로그 쿼리 읽기", "methods": ["role", "sso", "runtime"],
             "nonempty": "service_resource_arns"},
            {"id": "key_owner_lookup", "label": "sts:GetAccessKeyInfo and iam:GetAccessKeyLastUsed for exposed key IDs",
             "label_ko": "노출된 키 ID의 sts:GetAccessKeyInfo·iam:GetAccessKeyLastUsed", "methods": ["role", "sso", "runtime"]}])
        values.extend([
            {"id": "root_audit_read", "label": "Admin sts:AssumeRoot (policy simulation only)",
             "label_ko": "관리자 sts:AssumeRoot(정책 시뮬레이션만)",
             "required": False}])
    return [_SCANNER] + values + [{"id": key, "label": label, "label_ko": label_ko,
                         "methods": ["role", "sso", "runtime"],
                         **({"option": "cloudtrail_usage", "nonempty": "cloudtrail_regions"} if key == "cloudtrail_read" else {}),
                         # S3 검사를 끈 노출 탐지(EC2 서버만)는 버킷 목록을 묻지 않는다
                         **({"option": "s3_scan"} if key == "list_buckets" else {})}
                         for key, _service, _call, _args, label, label_ko in PROBES[purpose]]


def permission_subjects(connection, purpose, permission, plan):
    """
    권한 항목을 확인할 대상 계정

    Args:
        connection: SaaS·클라우드 연결 레코드
        purpose: 용도 (예: 'inventory')
        permission: 권한 항목 ID (예: 'root_audit_read')
        plan: 연결 계획

    Returns:
        list[str]: root 감사 권한은 관리 계정(없으면 빈 목록), 그 밖은 연결의 계정들
    """
    if permission == "root_audit_read":
        return [plan["root_audit_account_id"]] if plan.get("root_audit_account_id") else []
    return connection["target"]["accounts"]


def cloudtrail_regions(plan) -> list[str]:
    """
    Event History를 읽을 리전: 독립 선택 또는 구형 공유 계획에 IAM 전역 이벤트 리전을 더한다.

    새 독립 선택은 토글이 켜져야 한다. 표식 없이 저장된 구형 명시 목록은 기존처럼 토글과 무관하게
    그대로 쓴다. 그 목록에 IAM 리전을 뒤늦게 더하면 재적용만으로 승인 범위가 넓어지므로 추가하지 않는다.

    Args:
        plan: 발급 목록 계획

    Returns:
        list[str]: 읽을 리전, 새 선택이 꺼졌거나 선택 리전이 없으면 빈 목록

    Examples:
        {"cloudtrail_usage": True, "inventory_regions": ["ap-northeast-2"]} -> ["ap-northeast-2", "us-east-1"]
    """
    independent = plan.get("cloudtrail_region_mode") == "independent"
    if not independent and plan.get("cloudtrail_regions"):
        return list(plan["cloudtrail_regions"])
    regions = list(plan.get("cloudtrail_regions" if independent else "inventory_regions") or [])
    if plan.get("cloudtrail_usage") is not True or not regions:
        return []
    # IAM 같은 전역 서비스의 이벤트는 파티션마다 한 리전에 남는다
    home = ("us-gov-west-1" if all(r.startswith("us-gov-") for r in regions)
            else "cn-north-1" if all(r.startswith("cn-") for r in regions) else "us-east-1")
    return sorted({*regions, home})


def _plan(connection, purpose):
    """점검이 답할 계획: 요청한 계획, 없으면 저장된 계획"""
    plan = connection.get("checks", {}).get("requested_plans", {}).get(purpose, connection.get("plans", {}).get(purpose, {}))
    return permission_plan(connection, purpose, plan)


def permission_plan(connection, purpose, plan, *, account=None):
    """
    공개 계획을 기존 수집기 설정으로 옮김(폐기한 계획 키는 보지 않는다)

    Args:
        connection: SaaS·클라우드 연결 레코드
        purpose: 용도 ('exposure'·'inventory')
        plan: 마법사 계획
        account: 이 계정 범위로 좁힐 계정 ID (없으면 좁히지 않음)

    Returns:
        dict: 수집기 필드를 더한 계획 (inventory는 인벤토리·서비스 키 값·소유자 조회·root 감사·CloudTrail), 노출 용도는
            S3 검사 여부(s3_scan — 칸이 없는 옛 계획은 켬)
    """
    from cremore.engine.coverage.coverage_model import AWS_GLOBAL_INVENTORIES, AWS_NAMED_SERVICES

    if purpose == "exposure":
        return {**plan, "s3_scan": plan.get("s3_scan") is not False}
    match = plan.get("value_match", True) is True
    if purpose != "inventory":
        return plan
    if account is not None:
        scope = inventory_options.scope_fields(plan, account)
        query_arns = {source["resource_arn"] for source in scope.pop("log_query_sources")}
        plan = {**plan, **scope,
                "log_query_sources": [source for source in plan.get("log_query_sources", [])
                                      if source.split("|")[1] in query_arns]}
        if not plan["log_query_sources"]:
            plan["resource_inventories"] = []
    regional = bool(plan.get("inventory_regions"))
    resources = [c["id"] for c in RESOURCE_CHOICES if regional or c["id"] in AWS_GLOBAL_INVENTORIES]
    resources += [c for c in plan.get("resource_inventories", []) if c == "log_queries"]
    services = {arn.split(":")[2] for arn in plan.get("service_resource_arns", []) if len(arn.split(":")) >= 6}
    values = []
    if match and regional:
        values = [c["id"] for c in SERVICE_KEY_CHOICES if c["id"] not in AWS_NAMED_SERVICES]
        values += [code for code, *_ in inventory_options.VALUES if services & set(AWS_NAMED_SERVICES[code])]
    scope = {} if match else {
        "service_resource_arns": [arn for arn in plan.get("service_resource_arns", [])
                                  if "log_queries" in resources and arn.split(":")[2:3] in (["cloudtrail"], ["logs"], ["athena"])],
    }
    return {**plan, **scope, "value_match": match, "public_credentials": True,
            "iam_policy_metadata": plan.get("iam_policy_metadata") is True,
            "resource_inventories": resources, "service_key_values": values,
            "appsync_event_apis": [],
            "access_key_owner_lookup": connection.get("auth_method") != _CLI,
            "root_credential_audit": bool(plan.get("root_audit_account_id")),
            "cloudtrail_regions": (trails := cloudtrail_regions(plan)),
            "cloudtrail_usage": bool(trails),
            "cloudtrail": bool(trails), "cloudtrail_creation_only": False,
            "cloudtrail_session_token_fingerprints": match and bool(trails)}


def plan_problem(roots, purpose, plan):
    """
    계획이 결코 읽을 수 없는 것을 계획의 모든 대상에 한 번에 확인

    cremore.engine.onboarding.target_engine.normalize_plan이 부른다.

    Args:
        roots: 계획의 대상 연결 레코드 목록
        purpose: 용도 ('inventory'·'exposure' 등)
        plan: 마법사 계획

    Returns:
        str | None: 문제 코드 (예: 'AWS_REGIONS_INVALID'), 문제가 없으면 None
    """
    requested_cloudtrail = plan.get("cloudtrail_usage") is True
    if purpose == "exposure" and plan.get("s3_scan") is False and plan.get("server_scan") is not True:
        return "FEATURE_OPTION_REQUIRED"  # 검사할 곳(S3 버킷 객체·EC2 서버 안 파일)이 하나도 없다
    if purpose == "exposure" and plan.get("server_scan") is True:
        # 서버 검사는 계정별 수집 역할에서만(서버 검사 역할이 그 역할만 신뢰한다), 리전은 모양만 본다
        if any(root["auth_method"] != "role" for root in roots):
            return "SERVER_SCAN_NEEDS_ROLE_ACCESS"
        if any(not REGION.fullmatch(str(region)) for region in plan.get("server_scan_regions") or []):
            return "AWS_REGIONS_INVALID"
    plan = permission_plan(roots[0], purpose, plan)
    if code := _approved_plan_problem(roots, purpose, plan):
        return code
    if purpose == "inventory":
        if trail_fields(plan):
            from cremore.engine.coverage.coverage_model import ConnectionSpec

            if not requested_cloudtrail or any(root["auth_method"] == _CLI for root in roots):
                return "AWS_TRAIL_REQUIRES_SERVER_COLLECTION"
            if plan.get("trail_kms_key_arn") and not _TRAIL_KMS.fullmatch(plan["trail_kms_key_arn"]):
                return "AWS_TRAIL_SCOPE_INVALID"
            try:
                ConnectionSpec(name="CloudTrail", provider="aws_cloudtrail", account_id=roots[0]["target"]["accounts"][0],
                               regions=plan["cloudtrail_regions"], window_days=AWS_USAGE_WINDOW_DAYS, **trail_fields(plan))
            except ValueError:
                return "AWS_TRAIL_SCOPE_INVALID"
        # 리전을 적으면 지금 Event History 수집이 선택된다. children()이 거절할 리전은 저장하기 전에 여기서 실패시킨다
        if any(not REGION.fullmatch(region) for region in plan.get("cloudtrail_regions") or []):
            return "AWS_REGIONS_INVALID"
        if requested_cloudtrail and not plan["cloudtrail_regions"]:
            return "AWS_CLOUDTRAIL_NEEDS_REGIONS"
        from cremore.engine.coverage.coverage_model import ConnectionSpec

        names = ("resource_inventories", "service_key_values", "access_key_owner_lookup",
                 "appsync_event_apis")
        try:
            for root in roots:
                for account in root["target"]["accounts"]:
                    scoped = permission_plan(root, purpose, plan, account=account)
                    own = {name: scoped[name] for name in names}
                    from cremore.engine.coverage.coverage_model import AWS_NAMED_INVENTORIES

                    named = set(own.get("resource_inventories", []) + own.get("service_key_values", [])) & AWS_NAMED_INVENTORIES
                    if named:
                        own = {**own, **inventory_options.scope_fields(scoped, account)}
                    ConnectionSpec(name="AWS scope check", provider="aws_iam", account_id=account,
                                   regions=plan.get("inventory_regions") or [], **own)
        except ValueError:
            logger.debug("plan_problem: operation could not complete", exc_info=True, extra=STACK_ONLY)
            return "AWS_SERVICE_SCOPE_INVALID"
    return None


# 서버 검사 역할이 다른 리전에도 닿는지 볼 때 쓰는 리전(계획에 없는 첫 것)
_OTHER_REGIONS = ("us-east-1", "eu-west-1", "ap-southeast-1")


def server_scan_items(connection, purpose, session, open_role, region, public_keys=()):
    """
    따로 켜는 EC2 서버 안 키 검사의 권한: 서버 검사 역할을 넘겨받고(신뢰와 ExternalId) 그 역할 정책을 시뮬레이션한 뒤, 고른
    리전마다 그 리전의 문서가 템플릿이 그린 그대로인지 읽어 본다

    1. 고정 문서(AWS_SERVER_SCAN_DOCUMENT)를 고른 리전마다 보낼 수 있다(그 리전의 요청으로, 스택이 만든 문서로)
    2. 음성 대조: 다른 문서(AWS-RunShellScript·AWS-RunPowerShellScript·AWS-RunRemoteScript·AWS-RunDocument·계정의 다른
       문서)나 고르지 않은 리전으로는 보낼 수 없다 — 하나라도 허용이면 쓰지 않는다(SERVER_SCAN_ROLE_TOO_BROAD)
    3. 결과 읽기(ssm:ListCommandInvocations·ec2:DescribeInstances)와 그 리전 출력 버킷 읽기
    4. 문서 확인(server_scan_sync.pinned_document): 없음·바뀜·CreMore 공개 키가 아님이면 그 코드로 MISSING

    시뮬레이션은 리소스 정책·SCP 밖의 몇 가지를 빼므로 GRANTED는 역할 정책이 그 일을 허용한다는 뜻이다. 서버에서 무엇도 돌리지
    않는다.

    Args:
        connection: SaaS·클라우드 연결 레코드
        purpose: 용도 (exposure만 항목이 있다)
        session: 계정의 스캐너 세션
        open_role: () -> (서버 검사 역할 ARN, 그 역할 세션) — 위임으로 신뢰를 증명한다
        region: 설치의 AWS 리전(계획이 리전을 고르지 않았을 때)
        public_keys: CreMore 공개 키(문서가 이 키로 출력을 봉인해야 한다)

    Returns:
        list[dict]: server_scan_run 항목 하나, 서버 검사를 켜지 않았으면 빈 목록
    """
    plan = _plan(connection, purpose)
    if purpose != "exposure" or connection["auth_method"] == _CLI or plan.get("server_scan") is not True:
        return []
    from cremore.engine.aws import account_access_checker as aws_access
    from cremore.engine.aws.scanner_identity_engine import AwsLoginRequiredError
    from cremore.engine.aws.server_scan_sync import (
        check_output_bucket,
        output_bucket,
        pinned_document,
    )
    from cremore.engine.collector.collector_base_engine import CollectorError

    account = session.account_id

    def item(status, detail=None):
        detail = detail.replace("VALUE_READER_", "SERVER_SCAN_") if detail else None
        return [{"permission": "server_scan_run", "status": status, "subject": account, **({"detail": detail} if detail else {})}]

    try:
        role_arn, server = open_role()
    except aws_access.AccessBlockedError as exc:
        logger.debug("server_scan_items: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return item("MISSING", exc.code)
    except AwsLoginRequiredError:
        logger.debug("server_scan_items: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return item("ERROR", "AWS_LOGIN_REQUIRED")
    partition = role_arn.split(":")[1]
    regions = sorted(set(plan.get("server_scan_regions") or [region]))
    iam = session.client("iam")

    def simulated(action, arn, where):
        # 역할 정책의 조건 값: 요청 리전, 문서를 만든 스택(사람이 만든 같은 이름 문서에는 없다)
        context = [{"ContextKeyName": "aws:RequestedRegion", "ContextKeyValues": [where], "ContextKeyType": "string"},
                   {"ContextKeyName": "ssm:resourceTag/aws:cloudformation:stack-id", "ContextKeyType": "string",
                    "ContextKeyValues": [f"arn:{partition}:cloudformation:{where}:{account}:stack/cremore-server-scan/check"]}]
        return _simulated(iam, role_arn, action, [arn], context_entries=context)

    def document(where):
        return f"arn:{partition}:ssm:{where}:{account}:document/{AWS_SERVER_SCAN_DOCUMENT}"

    # 1. 고정 문서와 결과·출력 읽기(리전마다)
    for where in regions:
        for action, arn in (("ssm:SendCommand", document(where)), ("ssm:GetDocument", document(where)),
                            ("ssm:ListCommandInvocations", "*"), ("ec2:DescribeInstances", "*"),
                            ("s3:GetObjectVersion", f"arn:{partition}:s3:::{output_bucket(account, where)}/{AWS_SERVER_SCAN_KEY_PREFIX}check"),
                            ("s3:GetBucketTagging", f"arn:{partition}:s3:::{output_bucket(account, where)}")):
            status, detail = simulated(action, arn, where)
            if status != "GRANTED":
                return item(status, detail)
    # 2. 음성 대조: 다른 문서나 고르지 않은 리전은 하나도 허용되지 않아야 한다
    other = next(r for r in _OTHER_REGIONS if r not in regions)
    refused = [(f"arn:{partition}:ssm:{regions[0]}::document/{name}", regions[0])
               for name in ("AWS-RunShellScript", "AWS-RunPowerShellScript", "AWS-RunRemoteScript", "AWS-RunDocument")]
    refused += [(f"arn:{partition}:ssm:{regions[0]}:{account}:document/CreMoreCheckOtherDocument", regions[0]),
                (document(other), other), (f"arn:{partition}:ec2:{other}:{account}:instance/i-00000000000000000", other)]
    for arn, where in refused:
        if simulated("ssm:SendCommand", arn, where)[0] == "GRANTED":
            logger.warning("[!] server scan role may run other documents or reach other Regions")
            return item("MISSING", "SERVER_SCAN_ROLE_TOO_BROAD")
    # 3. 그 리전의 문서가 템플릿이 그린 그대로인지(CreMore 공개 키로 봉인하는지), 출력 버킷이 같은 스택의 것인지
    for where in regions:
        try:
            pinned = pinned_document(server.client("ssm", where), account, public_keys)
            check_output_bucket(server.client("s3", where), output_bucket(account, where), pinned.stack_id)
        except CollectorError as exc:
            logger.debug("server_scan_items: document check failed", exc_info=True, extra=STACK_ONLY)
            return item("ERROR" if exc.code == "SERVER_COMMAND_FAILED" else "MISSING", exc.code)
        except aws_access.AccessBlockedError as exc:
            logger.debug("server_scan_items: document check blocked", exc_info=True, extra=STACK_ONLY)
            return item("MISSING", exc.code)
    return item("GRANTED")


def _simulated(iam, role_arn, action, resources, *, before_request=None, context_entries=None):
    """모든 리소스에 대한 ``action``의 (상태, 세부)(리소스마다의 시뮬레이션 결정으로 정한다)"""
    decided = {}
    try:
        for start in range(0, len(resources), _SIMULATED):
            if before_request:
                before_request()
            try:
                page = iam.simulate_principal_policy(
                    PolicySourceArn=role_arn, ActionNames=[action], ResourceArns=resources[start:start + _SIMULATED],
                    **({"ContextEntries": context_entries} if context_entries else {}))
            finally:
                if before_request:
                    before_request()
            if page.get("IsTruncated"):
                raise ValueError("SIMULATION_TRUNCATED")
            for result in page["EvaluationResults"]:
                for each in result.get("ResourceSpecificResults") or [{
                        "EvalResourceName": result["EvalResourceName"], "EvalResourceDecision": result["EvalDecision"],
                        "MissingContextValues": result.get("MissingContextValues"),
                        "MatchedStatements": result.get("MatchedStatements")}]:
                    decision = "unknown" if each.get("MissingContextValues") or result.get("MissingContextValues") else each["EvalResourceDecision"]
                    if decision in ("implicitDeny", "explicitDeny") and any(
                            (each.get(field, result.get(field)) or {}).get(allowed) is False
                            for field, allowed in (
                                ("PermissionsBoundaryDecisionDetail", "AllowedByPermissionsBoundary"),
                                ("OrganizationsDecisionDetail", "AllowedByOrganizations"))):
                        decision = "explicitDeny"
                    decided[each["EvalResourceName"]] = decision
    except Exception as exc:  # 확인 밖으로는 고정 코드만 나간다
        logger.debug("_simulated: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        if getattr(exc, "code", None) in _CHECK_STOPS:
            return "NOT_REPORTED", exc.code
        return "NOT_REPORTED", "VALUE_READER_SIMULATION_DENIED" if access_denied(exc) else "VALUE_READER_SIMULATION_FAILED"
    decisions = [decided.get(resource) for resource in resources]
    if "explicitDeny" in decisions:  # 권한 경계·SCP나 다른 거부로, 스택 목록으로는 풀리지 않는다
        return "MISSING", "VALUE_READER_POLICY_EXPLICITLY_DENIED"
    if "implicitDeny" in decisions:
        return "MISSING", "VALUE_READER_POLICY_DENIES"
    if "unknown" in decisions:
        return "NOT_REPORTED", "VALUE_READER_SIMULATION_NEEDS_CONTEXT"
    if all(decision == "allowed" for decision in decisions):
        return "GRANTED", None
    return "NOT_REPORTED", "VALUE_READER_SIMULATION_FAILED"  # 자기 답이 없는 리소스가 있다


def _first(response, field):
    rows = response.get(field) if isinstance(response, dict) else None
    return rows[0] if isinstance(rows, list) and rows and isinstance(rows[0], dict) else None


def policy_permission_items(connection, purpose, session, context):
    """선택한 IAM 정책 수집을 사용자 한 명의 실제 조회로 점검한다.

    Args:
        connection: 요청한 수집 계획을 가진 연결.
        purpose: 점검할 용도. inventory에서 정책 수집을 켠 경우에만 읽는다.
        session: 승인된 계정의 스캐너 세션.
        context: 점검 맥락. 세션의 client가 요청 예산·승인 검사를 수행한다.

    Returns:
        list[dict]: 정책 권한 상태. 정책 내용·사용자 이름·SaaS·클라우드 오류 문구는 반환하지 않는다.
    """
    if purpose != "inventory" or not _plan(connection, purpose).get("iam_policy_metadata"):
        return []
    from cremore.engine.aws.investigation.identity_policy_sync import collect_identity_policies

    item = {"permission": "iam_policy_read", "subject": session.account_id}
    client, calls, interrupted = session.client("iam"), 0, None

    class BoundedIAM:
        def __getattr__(self, name):
            def call(**kwargs):
                nonlocal calls, interrupted
                if interrupted is not None:
                    raise interrupted
                calls += 1
                if calls > AWS_IAM_POLICY_CHECK_MAX_REQUESTS:
                    interrupted = OnboardingValueError("IAM_POLICY_CHECK_LIMIT")
                    raise interrupted
                try:
                    return getattr(client, name)(**kwargs)
                except Exception as exc:
                    if getattr(exc, "code", None) in _CHECK_STOPS:
                        interrupted = exc
                    raise
            return call

    try:
        iam = BoundedIAM()
        response = iam.list_users(MaxItems=1)
        users = response.get("Users") if isinstance(response, dict) else None
        if not isinstance(users, list) or len(users) > 1:
            raise ValueError("INVALID_USERS")
        if not users:
            return [{**item, "status": "NOT_REPORTED", "detail": "IAM_POLICY_NO_USER_TO_CHECK"}]
        arn = users[0]["Arn"]
        if not isinstance(arn, str) or not re.fullmatch(r"arn:aws[a-z-]*:iam::" + session.account_id + r":user/[\w+=,.@/-]+", arn):
            raise ValueError("INVALID_USER_ACCOUNT")
        result = collect_identity_policies(iam, arn)
        if interrupted is not None:
            raise interrupted
        if result["collection_status"] == "COMPLETE":
            return [{**item, "status": "GRANTED"}]
        denied = any(e["error_code"] in ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation")
                     for e in result.get("errors", []))
    except Exception as exc:
        logger.debug("policy_permission_items: policy read check failed", exc_info=True, extra=STACK_ONLY)
        code = getattr(exc, "code", None)
        if code in _CHECK_STOPS or code == "IAM_POLICY_CHECK_LIMIT":
            return [{**item, "status": "ERROR", "detail": code}]
        denied = access_denied(exc)
    return [{**item, "status": "MISSING" if denied else "ERROR",
             "detail": "IAM_POLICY_READ_DENIED" if denied else "IAM_POLICY_READ_FAILED"}]


def _own_key(iam):
    """이 계정의 IAM 사용자 하나와 그 액세스 키 ID, 없으면 (None, None)(ID만, 비밀은 읽지 않는다)"""
    user = _first(iam.list_users(MaxItems=1), "Users")
    if user is None:
        return None, None
    key = _first(iam.list_access_keys(UserName=user["UserName"], MaxItems=1), "AccessKeyMetadata")
    return user, (key or {}).get("AccessKeyId")




def _probe_roles_anywhere(client):
    for call in ("list_trust_anchors", "list_profiles", "list_crls", "list_subjects"):
        getattr(client("rolesanywhere"), call)()




# 선택지가 만드는 목록마다 예산 안의 읽기 하나(중첩 목록은 부모가 있을 때만). 응답은 버리며, 값 읽기 목록이 돌려준
# 값은 수집이 지문을 만든 뒤 버리는 것과 똑같이 읽지 않고 버린다
_RESOURCE_PROBES = {
    "roles_anywhere": _probe_roles_anywhere,
    "ec2_key_pairs": lambda client: client("ec2").describe_key_pairs(),
    "iam_server_certificates": lambda client: client("iam", None).list_server_certificates(MaxItems=1),
    "cloudfront_public_keys": lambda client: client("cloudfront", None).list_public_keys(MaxItems="1"),
    "iot_certificates": lambda client: client("iot").list_certificates(pageSize=1),
    "acm_certificates": lambda client: client("acm").list_certificates(MaxItems=1),
}


def _probe_appsync(client):
    appsync = client("appsync")
    if api := _first(appsync.list_graphql_apis(maxResults=1), "graphqlApis"):
        appsync.list_api_keys(apiId=api["apiId"], maxResults=1)


def _probe_appsync_events(client, plan):
    appsync = client("appsync")
    api = _first(appsync.list_apis(maxResults=1), "apis")
    if api:
        appsync.list_api_keys(apiId=api["apiId"], maxResults=1)


def _probe_cognito(client):
    cognito = client("cognito-idp")
    pool = _first(cognito.list_user_pools(MaxResults=1), "UserPools")
    app = pool and _first(cognito.list_user_pool_clients(UserPoolId=pool["Id"], MaxResults=1), "UserPoolClients")
    if app:
        cognito.describe_user_pool_client(UserPoolId=pool["Id"], ClientId=app["ClientId"])


def _probe_location(client):
    location = client("location")
    if entry := _first(location.list_keys(MaxResults=1), "Entries"):
        location.describe_key(KeyName=entry["KeyName"])


_VALUE_PROBES = {
    # includeValues=false: 같은 /apikeys에 대한 apigateway:GET이지만 응답에 키 값이 없다
    "api_gateway": lambda client: client("apigateway").get_api_keys(limit=1, includeValues=False),
    "appsync": _probe_appsync, "appsync_events": _probe_appsync_events,
    "cognito_client_secrets": _probe_cognito, "location": _probe_location,
}


def _probe_key_owner(client, session_key_id):
    _user, own = _own_key(client("iam", None))
    # 실제로 있는 키 ID로 묻는다. AWS는 형식만 맞는 문서 예시 키를 ValidationError로 거절해, 장기 키가
    # 없는 계정(권장 구성)은 이 확인을 통과하지 못했다. 이 세션 자신의 키 ID는 어느 계정·인증 방식에서나 있다
    client("sts", None).get_access_key_info(AccessKeyId=session_key_id or own)
    if own is None:
        # IAM 사용자 장기 키가 없다: iam:GetAccessKeyLastUsed는 임시 키에 답하지 않으므로 묻지 않고, 수집이 키를
        # 물을 때 거절되면 그때 알린다
        return "IAM_LAST_USED_NOT_PROBED"
    client("iam", None).get_access_key_last_used(AccessKeyId=own)
    return None


def inventory_permission_items(connection, purpose, session, context, secrets=None):
    """
    켰을 때만 도는 인벤토리 자신의 읽기를 계정마다 예산 안의 호출 몇 번으로 증명

    활성화가 고른 리전을 모두 허가하므로 리전별 선택지는 고른 리전마다(전역 선택지는 한 번) 읽는다. 권한은 모든
    읽기가 답했을 때만 GRANTED이고, 첫 거절에서 MISSING이 된다. 밖으로는 코드만 나가며 응답·값·이름·SaaS·클라우드 문구는
    남기지 않는다.

    Args:
        connection: SaaS·클라우드 연결 레코드
        purpose: 용도 (inventory만 항목이 있다)
        session: 계정의 스캐너 세션
        context: 점검 맥락 (settings·before_request)
        secrets: 이름 있는 인벤토리 점검에 넘길 비밀 (없으면 None)

    Returns:
        list[dict]: 권한 항목 (resource_inventory_read·service_key_values_read·key_owner_lookup·named_inventory_read)
    """
    plan = _plan(connection, purpose)
    if purpose != "inventory" or connection["auth_method"] == _CLI:
        return []
    plan = permission_plan(connection, purpose, plan, account=session.account_id)
    from cremore.engine.aws import resource_inventory_sync as resource_inventory
    from cremore.engine.aws.readonly_operation_checker import (
        INVENTORY_OPERATIONS,
        SERVICE_KEY_OPERATIONS,
    )
    from cremore.engine.coverage.coverage_model import AWS_GLOBAL_INVENTORIES

    regions = list(plan.get("inventory_regions") or []) or [getattr(context.settings, "aws_region", None) or "us-east-1"]

    def bound(where, used):
        def client(service, region=where):
            used.append(service)
            if service in SERVICE_KEY_OPERATIONS:
                return session.client(service, region, operations=INVENTORY_OPERATIONS)
            return session.client(service, region)
        return client

    resources, values = dict(_RESOURCE_PROBES), dict(_VALUE_PROBES)
    values["appsync_events"] = lambda client: _probe_appsync_events(client, plan)

    def reads(choices, probes):
        return [(probes[c], [None] if c in AWS_GLOBAL_INVENTORIES else regions) for c in choices or [] if c in probes]

    asked = [("resource_inventory_read", reads(plan.get("resource_inventories"), resources)),
             ("service_key_values_read", reads(plan.get("service_key_values"), values)),
             ("key_owner_lookup", [(lambda client: _probe_key_owner(client, session.access_key_id()), [None])]
              if plan.get("access_key_owner_lookup") is True else [])]
    out = inventory_options.permission_items(connection, plan, session, context, secrets)
    if trail_fields(plan):
        from cremore.engine.aws.cloudtrail_trail_sync import check_trail_access

        try:
            for region in plan["cloudtrail_regions"]:
                check_trail_access(session.client("s3", region), plan["trail_bucket"], plan["trail_prefix"], session.account_id, region)
            out.append({"permission": "trail_objects", "status": "GRANTED", "subject": session.account_id})
        except Exception as exc:
            logger.debug("CloudTrail bucket check failed", exc_info=True, extra=STACK_ONLY)
            status, detail = _failure(exc)
            out.append({"permission": "trail_objects", "status": status, "detail": detail, "subject": session.account_id})
    for permission, probes in asked:
        if not probes:
            field = {"resource_inventory_read": "resource_inventories",
                     "service_key_values_read": "service_key_values"}.get(permission)
            if field and any(choice in (plan.get(field) or []) for choice in
                             (code for code, *_labels in inventory_options.RESOURCES + inventory_options.VALUES)):
                named_result = next((row for row in out if row["permission"] == "named_inventory_read"), None)
                if named_result:
                    out.append({**named_result, "permission": permission})
            continue
        item = {"permission": permission, "subject": session.account_id}
        status, details = "GRANTED", []
        try:
            for probe, places in probes:
                for where in places:
                    used = []
                    try:
                        # 확인 함수는 할 말이 있을 때만 코드를 돌려준다. 읽은 응답은 여기서 버린다
                        detail = probe(bound(where, used))
                    except Exception as exc:
                        logger.warning("inventory_permission_items: operation could not complete", exc_info=True, extra=STACK_ONLY)
                        if used and resource_inventory.not_offered(exc, used[-1], where):
                            continue  # 그 리전에는 이 서비스가 없어 읽을 것이 없다
                        raise
                    if isinstance(detail, str):
                        details.append(detail)
        except Exception as exc:  # 확인 밖으로는 고정 코드만 나간다
            logger.debug("inventory_permission_items: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            status, detail = _failure(exc)
            details = [detail]
        out.append({**item, "status": status, **({"detail": details[0]} if details else {})})
    return out


def _simulation_principal(session, before_request=None):
    """세션의 시뮬레이션 주체 ARN(assumed-role 세션이면 그 역할의 실제 ARN)"""
    def read(service, operation, **kwargs):
        if before_request:
            before_request()
        try:
            return getattr(session.client(service), operation)(**kwargs)
        finally:
            if before_request:
                before_request()

    arn = read("sts", "get_caller_identity")["Arn"]
    if ":assumed-role/" in arn:
        name = arn.split(":assumed-role/", 1)[1].split("/", 1)[0]
        arn = read("iam", "get_role", RoleName=name)["Role"]["Arn"]
    if not re.fullmatch(r"arn:aws(?:-us-gov|-cn|-eusc)?:iam::[0-9]{12}:(?:role|user)/.+", arn):
        raise ValueError("AWS_APPROVED_READ_PLAN_INVALID")
    return arn


def approved_permission_items(connection, purpose, session, context):
    """
    비밀을 열거나 보고서를 만들거나 발견한 값을 보내지 않고, 명시 승인한 읽기 권한을 시뮬레이션

    Args:
        connection: SaaS·클라우드 연결 레코드
        purpose: 용도 (inventory만 항목이 있다)
        session: 계정의 스캐너 세션
        context: 점검 맥락 (aws_sessions·before_request)

    Returns:
        list[dict]: 권한 항목 (root_audit_read), 승인한 읽기가 없거나 CLI면 빈 목록
    """
    from cremore.engine.aws import account_access_checker as aws_access

    plan = _plan(connection, purpose)
    names = (*_IAM_APPROVED_FIELDS, *_TRAIL_APPROVED_FIELDS) if purpose == "inventory" else ()
    if connection["auth_method"] == _CLI or not any(plan.get(name) for name in names):
        return []
    account = session.account_id
    before_request = getattr(context, "before_request", None)
    out = []
    if purpose == "inventory" and plan.get("root_credential_audit"):
        source = plan.get("root_audit_account_id", "")
        try:
            if before_request:
                before_request()
            code, registered, approval = context.aws_sessions.refusal(source, aws_access.SCANNER, fresh=True)
            if before_request:
                before_request()
            if code or not registered or not registered.enabled or not approval:
                raise ValueError("AWS_ROOT_ADMIN_NOT_APPROVED")
            if source == account or not re.fullmatch(r"[a-z]{2}-[a-z]+-[0-9]+", plan.get("root_audit_region", "")):
                raise ValueError("AWS_APPROVED_READ_PLAN_INVALID")
            if before_request:
                before_request()
            admin = context.aws_sessions.open(source, aws_access.SCANNER)
            principal = _simulation_principal(admin, before_request)
            if not principal.startswith(f"arn:aws:iam::{source}:"):
                raise ValueError("AWS_APPROVED_READ_PLAN_INVALID")
            status, detail = _simulated(
                admin.client("iam"), principal, "sts:AssumeRoot",
                [f"arn:aws:iam::{target}:root" for target in connection["target"]["accounts"]],
                before_request=before_request, context_entries=[{
                    "ContextKeyName": "sts:TaskPolicyArn", "ContextKeyType": "string",
                    "ContextKeyValues": ["arn:aws:iam::aws:policy/root-task/IAMAuditRootUserCredentials"]}])
            if before_request:
                before_request()
            code, _registered, _approval = context.aws_sessions.refusal(source, aws_access.SCANNER, fresh=True)
            if before_request:
                before_request()
            if code:
                raise ValueError("AWS_ROOT_ADMIN_NOT_APPROVED")
        except Exception as exc:  # 온보딩 중에는 root 세션을 만들지 않는다
            logger.debug("approved_permission_items: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            status, detail = "NOT_REPORTED", "AWS_ROOT_ADMIN_NOT_APPROVED"
        out.append({"permission": "root_audit_read", "subject": source, "status": status,
                    **({"detail": detail} if detail else {})})
    return out


_IAM_APPROVED_FIELDS = (
    "root_credential_audit", "root_audit_account_id", "root_audit_region",
)
_TRAIL_APPROVED_FIELDS = (
    "cloudtrail_session_token_fingerprints",
)


def _approved_fields(plan, account, provider):
    """계정·수집기마다 명시 승인한 읽기 필드"""
    names = _IAM_APPROVED_FIELDS if provider == "aws_iam" else _TRAIL_APPROVED_FIELDS
    out = {name: plan[name] for name in names if name in plan}
    return out


def _approved_plan_problem(roots, purpose, plan):
    """명시 승인한 읽기 계획(root 감사·세션 토큰 지문)의 문제 코드, 없으면 None"""
    from cremore.engine.coverage.coverage_model import AWS_NAMED_INVENTORIES, ConnectionSpec

    error = "AWS_APPROVED_READ_PLAN_INVALID"
    names = (*_IAM_APPROVED_FIELDS, *_TRAIL_APPROVED_FIELDS)
    if purpose != "inventory" or not any(plan.get(name) for name in names):
        return None
    accounts = {account for root in roots for account in root["target"]["accounts"]}
    if plan.get("root_credential_audit"):
        if any(root["auth_method"] == _CLI for root in roots):
            return "AWS_ROOT_AUDIT_NEEDS_SERVER_COLLECTION"
        if (plan.get("root_audit_account_id") in accounts
                or not re.fullmatch(r"[a-z]{2}-[a-z]+-[0-9]+", plan.get("root_audit_region", ""))
                or plan["root_audit_region"].startswith(("cn-", "us-gov-", "eusc-"))):
            return error
    try:
        if any(plan.get(name) for name in _TRAIL_APPROVED_FIELDS) and (
                not plan.get("cloudtrail") or plan.get("cloudtrail_creation_only", True)):
            return error
        for account in accounts:
            for provider in ("aws_iam", "aws_cloudtrail"):
                fields = _approved_fields(plan, account, provider)
                if not any(fields.values()):
                    continue
                regions = plan.get("inventory_regions" if provider == "aws_iam" else "cloudtrail_regions") or []
                # 이름 있는 서비스 인벤토리는 자기 리소스 범위를 가지며 children()이 확인한다
                inventories = [name for name in plan.get("resource_inventories") or [] if name not in AWS_NAMED_INVENTORIES]
                ConnectionSpec.model_validate({
                    "name": "Approved AWS reads", "provider": provider, "account_id": account, "regions": regions,
                    **({"resource_inventories": inventories} if provider == "aws_iam" else {}),
                    **fields})
    except (ValueError, TypeError, KeyError):
        logger.debug("_approved_plan_problem: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return error
    return None


DESCRIPTORS = [{
    "provider": "aws",
    "label": "Amazon Web Services", "label_ko": "Amazon Web Services",
    "category": "cloud",
    "editions": [{"id": "cloud", "label": "AWS", "label_ko": "AWS"}],
    "target": [
        {"name": "accounts", "label": "Account IDs", "label_ko": "계정 ID", "kind": "list", "required": True,
         "hint": "123456789012, 210987654321"},
        {"name": "adopt_discovered", "label": "Take in accounts that discovery registers",
         "label_ko": "자동 발견으로 등록되는 계정도 포함", "kind": "bool", "default": False},
    ],
    "purposes": {
        "exposure": {"permissions": _permissions("exposure"),
                     "scans": [{"id": "objects", "label": "Bucket objects (only when S3 scanning is on)",
                                "label_ko": "버킷 객체(S3 검사를 켰을 때만)",
                                "description": "Objects in the buckets or prefixes in scope, read with CreMore's AWS identity. "
                                               "The CloudFormation collection role can read every bucket; CreMore keeps "
                                               "to the scope. SSE-KMS objects also need kms:Decrypt (the template's "
                                               "EnableKmsDecrypt and KmsKeyArns).",
                                "description_ko": "검사 범위에 넣은 버킷·접두사의 객체를 CreMore의 AWS 신원으로 읽습니다. "
                                                  "CloudFormation 수집 역할은 모든 버킷을 읽을 수 있고 범위는 CreMore가 지킵니다. "
                                                  "SSE-KMS로 암호화한 객체는 kms:Decrypt(템플릿의 EnableKmsDecrypt·KmsKeyArns)도 필요합니다."},
                               {"id": "servers", "label": "Files inside EC2 servers (only when server scanning is on)",
                                "label_ko": "EC2 서버 안 파일(서버 검사를 켰을 때만)",
                                "description": "Systems Manager runs CreMore's fixed read-only document on the servers. It reads "
                                               "only the listed configuration files and changes nothing; the output goes to a "
                                               "bucket in your account and CreMore deletes it after reading.",
                                "description_ko": "Systems Manager가 서버에서 CreMore의 고정 읽기 전용 문서를 실행합니다. 정한 "
                                                  "설정 파일만 읽고 아무것도 바꾸지 않습니다. 출력은 고객 계정의 버킷에 남고 "
                                                  "CreMore가 읽은 뒤 지웁니다."}],
                     "plan": [
                         {"name": "s3_scan", "kind": "bool", "default": True,
                          "label": "Scan objects in S3 buckets", "label_ko": "S3 버킷 객체 검사",
                          "description": "Turn off to scan only EC2 servers; the account role stack then gets EnableS3Scan=false "
                                         "and no read access to your buckets.",
                          "description_ko": "끄면 EC2 서버만 검사합니다. 계정 역할 스택은 EnableS3Scan=false로 버킷 읽기 권한을 "
                                            "받지 않습니다."},
                         {"name": "server_scan", "kind": "bool", "default": False,
                          "label": "Scan files inside EC2 servers", "label_ko": "EC2 서버 안 파일 검사",
                          "description": "Runs a command on your servers through Systems Manager, so it is off by default. "
                                         "Needs EnableServerScan=true on the account role stack and the server-scan.yaml stack.",
                          "description_ko": "Systems Manager로 서버에서 명령을 실행하므로 기본은 꺼져 있습니다. 계정 역할 "
                                            "스택의 EnableServerScan=true와 server-scan.yaml 스택이 필요합니다."},
                         {"name": "server_scan_targets", "kind": "choice", "default": "all",
                          "label": "Servers to scan", "label_ko": "검사할 서버",
                          "description": "Match the stack's ServerScanTargets.",
                          "description_ko": "스택의 ServerScanTargets와 같게 고르세요.",
                          "options": [_choice("all", "All servers Systems Manager manages", "Systems Manager가 관리하는 모든 서버"),
                                      _choice("tagged", "Only servers tagged cremore-server-scan=true",
                                              "cremore-server-scan=true 태그를 붙인 서버만")]},
                         {"name": "server_scan_regions", "kind": "list", "default": [], "options": REGION_OPTIONS,
                          "label": "Server regions", "label_ko": "서버 리전",
                          "description": "Empty means this installation's AWS region. Each region needs the server-scan.yaml "
                                         "stack, and the role reaches only the regions in its ServerScanRegions.",
                          "description_ko": "비우면 이 설치의 AWS 리전입니다. 리전마다 server-scan.yaml 스택이 필요하고, 역할은 "
                                            "ServerScanRegions의 리전에만 닿습니다."},
                         {"name": "s3_endpoint_url", "kind": "text", "label": "S3 address (interface VPC endpoint)",
                          "label_ko": "S3 주소(인터페이스 VPC 엔드포인트)",
                          "hint": "*.vpce-0123456789abcdef0-abcd1234.s3.us-east-1.vpce.amazonaws.com",
                          "description": "Only when S3 scanning is on. Leave empty to use the standard S3 address (a VPC endpoint with private DNS needs nothing here). Paste the endpoint's DNS name from the VPC console as is; only buckets in that endpoint's Region are read through it.",
                          "description_ko": "S3 검사를 켰을 때만 씁니다. 비워 두면 S3 기본 주소를 씁니다(사설 DNS를 켠 VPC 엔드포인트는 적지 않아도 됩니다). VPC 콘솔의 엔드포인트 DNS 이름을 그대로 붙여 넣으세요. 그 주소로는 엔드포인트 리전의 버킷을 읽습니다."},
                         {"name": "s3_endpoint_variant", "kind": "choice", "default": "standard",
                          "label": "S3 address type", "label_ko": "S3 주소 종류",
                          "description": "Only when S3 scanning is on. FIPS and dual-stack apply to the standard address only. For a FIPS VPC endpoint, paste its s3-fips address above.",
                          "description_ko": "S3 검사를 켰을 때만 씁니다. FIPS·IPv6 겸용은 기본 주소에만 씁니다. FIPS VPC 엔드포인트는 위 칸에 s3-fips 주소를 넣으세요.",
                          "options": [_choice("standard", "Standard", "기본"), _choice("fips", "FIPS", "FIPS"),
                                      _choice("dualstack", "IPv4 and IPv6 (dual-stack)", "IPv6 겸용"),
                                      _choice("fips_dualstack", "FIPS, IPv4 and IPv6", "FIPS + IPv6 겸용")]},
                         # 연결 고급 설정(S3 수집기에는 속도 조절기가 없어 속도 상한은 두지 않는다)
                         *(field for field in source_option.plan_fields() if field["name"] != "requests_per_second")]},
        "inventory": {"permissions": _permissions("inventory"), "types": INVENTORY_TYPES,
            "plan": [{"name": "iam_policy_metadata", "kind": "bool", "default": True,
                      "label": "Collect IAM policy metadata", "label_ko": "IAM 정책 메타데이터 수집",
                      "description": "Reads user/group policy names, action summaries and permission boundaries with issued keys. This does not prove effective access and reads no secret values. Recheck and apply an existing connection to enable it.",
                      "description_ko": "발급 키와 함께 사용자·그룹 정책 이름, 작업 요약, 권한 경계를 읽습니다. 실효 접근 권한 판정이 아니며 비밀값은 읽지 않습니다. 기존 연결은 이 옵션을 켜고 권한을 다시 확인한 뒤 적용하세요."},
                     {**_VALUE_MATCH,
                      "label": "Compare secret values (optional; read in memory, only keyed fingerprints are kept)",
                      "label_ko": "비밀값 대조(선택 · 값은 메모리에서만 읽고 지문만 남김)",
                      "description": "Optional for IAM key IDs, policies, dates and status. Requires service-key value read permissions only for exact fingerprint comparison. If denied, turn this off or grant only the intended services and resources (CloudFormation: EnableServiceKeyValueRead).",
                      "description_ko": "IAM 키 ID·정책·생성일·상태 수집에는 필요하지 않습니다. 서비스 키 값을 정확히 대조할 때만 값 읽기 권한이 필요합니다. 거절되면 이 옵션을 끄거나 의도한 서비스·리소스에만 권한을 부여하세요(CloudFormation: EnableServiceKeyValueRead)."},
                     {"name": "resource_inventories", "kind": "choices", "default": [],
                      "options": [_choice("log_queries", "Run approved existing log queries (may incur costs)",
                                          "승인한 기존 로그 쿼리 실행(비용 발생 가능)")],
                      "label": "Optional log queries", "label_ko": "선택적 로그 쿼리",
                      "description": "Queries existing approved log sources. Public-key inventories are collected automatically in the regions in scope.",
                      "description_ko": "승인한 기존 로그 출처를 조회합니다. 공개키 인벤토리는 범위에 지정한 리전에서 자동 수집합니다."},
                     {"name": "iam_owner_tags", "kind": "bool", "default": False, "hidden": True,
                      "label": "Use IAM owner tags", "label_ko": "IAM 주인 태그 사용"},
                     {"name": "iam_service_credentials", "kind": "bool", "default": False, "hidden": True,
                      "label": "Collect service-specific credentials", "label_ko": "서비스별 자격증명 수집"},
                     {"name": "inventory_regions", "kind": "list", "default": [], "options": REGION_OPTIONS,
                      "label": "Credential collection regions", "label_ko": "자격증명 수집 리전",
                      "description": "Public-key inventories and enabled value comparison use these regions independently of CloudTrail. Choose only regions you use; each adds AWS calls. Empty means global IAM and CloudFront metadata only.",
                      "description_ko": "공개키 인벤토리와 켜 둔 값 대조에 사용할 리전입니다. CloudTrail 리전과 별도로 선택합니다. 쓰는 리전만 고르세요(고른 리전마다 AWS 호출이 늘어납니다). 비우면 IAM·CloudFront 전역 메타데이터만 읽습니다."},
                     {"name": "cloudtrail_source", "kind": "choice", "default": "event_history",
                      "options": [_choice("s3_history", "Existing trail in S3 (recommended)", "기존 S3 trail (권장)"),
                                  _choice("event_history", "Event History only", "Event History만 사용")],
                      "label": "CloudTrail log source", "label_ko": "CloudTrail 로그 출처"},
                     {"name": "trail_kms_key_arn", "kind": "text", "label": "Trail KMS key ARN", "label_ko": "trail KMS 키 ARN"},
                     {"name": "trail_bucket", "kind": "text", "label": "Trail bucket", "label_ko": "trail 로그 버킷"},
                     {"name": "trail_prefix", "kind": "text", "label": "Trail prefix through AWSLogs or organization ID",
                      "label_ko": "로그 경로 (AWSLogs 또는 조직 ID까지)"},
                     {"name": "cloudtrail_usage", "kind": "bool", "default": False,
                      "label": "Also collect CloudTrail usage (last 90 days)",
                      "label_ko": "CloudTrail 사용 기록도 수집(최근 90일)",
                      "description": "Reads management-event usage and STS issuance from Event History in the CloudTrail regions below. CloudTrail answers two requests per second per region, so many regions take long.",
                      "description_ko": "아래에서 선택한 CloudTrail 리전의 Event History에서 관리 이벤트 사용·STS 발급 근거를 읽습니다. CloudTrail은 리전당 초당 2회만 답하므로 리전이 많으면 오래 걸립니다."},
                     {"name": "cloudtrail_regions", "kind": "list", "default": [], "options": REGION_OPTIONS,
                      "label": "CloudTrail collection regions", "label_ko": "CloudTrail 수집 리전",
                      "description": "Choose at least one region when CloudTrail is enabled. New selections also include the partition's IAM event region (us-east-1 for standard AWS), once. Credential collection regions are unchanged.",
                      "description_ko": "CloudTrail을 켜면 하나 이상 선택하세요. 새 선택에는 파티션의 IAM 전역 이벤트 리전(일반 AWS는 us-east-1)을 중복 없이 추가합니다. 자격증명 수집 리전은 바뀌지 않습니다."},
                     {"name": "cloudtrail_region_mode", "kind": "choice", "hidden": True,
                      "label": "CloudTrail region selection mode", "label_ko": "CloudTrail 리전 선택 방식",
                      "options": [{"id": "independent", "label": "Independent", "label_ko": "별도 선택"}]},
                     _SCHEDULE]},
    },
    "auth_methods": [
        {"id": "role", "label": "Use per-account collection roles (recommended)", "label_ko": "계정별 수집 역할 사용(권장)",
         "renewal": "AUTOMATIC", "purposes": ["exposure", "inventory"], "fields": [],
         "auth_first": {"context": []}},
        {"id": "sso", "label": "IAM Identity Center permission set", "label_ko": "IAM Identity Center 권한 세트",
         "renewal": "EXPIRES", "new_setup": False, "purposes": ["exposure", "inventory"],
         "fields": [{"name": "permission_set", "label": "Permission set name", "label_ko": "권한 세트 이름",
                     "kind": "text", "public": True, "optional": True}]},
        {"id": "runtime", "label": "Use current server permissions directly (single account)", "label_ko": "현재 서버 권한 직접 사용(단일 계정)",
         "renewal": "AUTOMATIC", "new_setup": False, "advanced": True, "purposes": ["exposure", "inventory"], "fields": [],
         "auth_first": {"context": []}},
        {"id": _CLI, "label": "CreMore CLI in your AWS environment", "label_ko": "고객 AWS 환경의 CreMore CLI",
         "renewal": "NONE", "new_setup": False, "advanced": True, "purposes": ["inventory"], "fields": []},
    ],
}]

def _approved_option(name, kind, label, label_ko, description, description_ko):
    """명시 승인 계획 항목의 마법사 필드 설명"""
    return {"name": name, "kind": kind, "default": False if kind == "bool" else [] if kind == "list" else "",
            "label": label, "label_ko": label_ko, "description": description, "description_ko": description_ko}


DESCRIPTORS[0]["purposes"]["inventory"]["plan"].extend([
    _approved_option("root_audit_account_id", "text", "Registered admin account", "등록된 관리자 계정",
                     "Enabled management/delegated admin source account, different from every target.", "모든 대상과 다른 활성화된 관리/위임 관리자 원본 계정입니다."),
    _approved_option("root_audit_region", "text", "Regional STS endpoint region", "리전별 STS 엔드포인트 리전",
                     "Commercial AWS regional STS only; no global endpoint.", "일반 AWS 리전별 STS만 사용하며 전역 엔드포인트는 제외합니다."),
])
DESCRIPTORS[0]["purposes"]["inventory"]["plan"].extend(inventory_options.PLAN)




def target(provider, edition, values):
    """
    마법사의 대상 입력 정리

    Args:
        provider: SaaS·클라우드 ('aws')
        edition: 에디션 ('cloud')
        values: 입력 (accounts·environment·adopt_discovered)

    Returns:
        dict: accounts(중복 제거)·environment·adopt_discovered

    Raises:
        OnboardingValueError: 계정이 없거나 500개를 넘거나 12자리 계정 ID가 아닐 때 (AWS_ACCOUNT_IDS_INVALID)
    """
    accounts = values.get("accounts") or []
    if not accounts or len(accounts) > 500 or any(not ACCOUNT_ID.fullmatch(a) for a in accounts):
        raise OnboardingValueError("AWS_ACCOUNT_IDS_INVALID")
    return {"accounts": list(dict.fromkeys(accounts)), "environment": values.get("environment", ""),
            "adopt_discovered": bool(values.get("adopt_discovered"))}


def credential(provider, method, fields):
    """
    자격증명 입력 확인(AWS 연결은 비밀을 저장하지 않는다)

    Args:
        provider: SaaS·클라우드 ('aws')
        method: 인증 방식 (예: 'sso')
        fields: 입력 필드 (permission_set)

    Returns:
        dict: 저장할 비밀, 늘 빈 dict

    Raises:
        OnboardingValueError: 권한 세트 이름 형식이 아닐 때 (AWS_PERMISSION_SET_INVALID)
    """
    name = (fields.get("permission_set") or "").strip()
    if name and not _PERMISSION_SET.fullmatch(name):
        raise OnboardingValueError("AWS_PERMISSION_SET_INVALID")
    return {}


def ready(repo, settings, connection):
    """
    연결을 만들어도 되는지 확인

    계정에는 관리자가 승인한 신원으로만 닿고, 설치 자신의 신원은 자기 계정 하나에만 닿는다. 계정마다의 거절(이미
    쓰임·다른 접근 방식·권한 세트 없음)은 등록할 때 나오며 전부 등록되거나 하나도 등록되지 않는다.

    Args:
        repo: 저장소
        settings: 설정
        connection: SaaS·클라우드 연결 레코드

    Raises:
        OnboardingValueError: 신원이 승인되지 않았거나 바뀌었을 때, 실행 신원인데 계정이 하나가 아닐 때, 역할 계정
            설정이 바뀌었을 때
    """
    from cremore.engine.aws import account_access_checker as aws_access

    if connection["auth_method"] == _CLI:
        return  # 고객 자신의 환경이 읽는다. CreMore는 어떤 계정에도 닿지 않는다
    approved = aws_access.approval(repo, aws_access.SCANNER)
    if approved is None:
        raise OnboardingValueError("AWS_SCANNER_IDENTITY_NOT_APPROVED")
    if not connection.get("id") and connection["auth_method"] in {"role", "runtime"}:
        from cremore.engine.aws.scanner_identity_engine import require_server_workload

        require_server_workload(approved)
    checked_revision = connection["target"].get("auth", {}).get("scanner_approval_revision")
    if checked_revision is not None and checked_revision != approved["revision"]:
        raise OnboardingValueError("AWS_SCANNER_IDENTITY_CHANGED")
    accounts = connection["target"]["accounts"]
    if connection["auth_method"] == "runtime" and len(accounts) != 1:
        raise OnboardingValueError("RUNTIME_IDENTITY_IS_ONE_ACCOUNT")
    if (not connection.get("id") and connection["auth_method"] == "role"
            and "role_accounts" in connection["target"].get("auth", {})):
        from cremore.engine.aws.onboarding_discovery_sync import role_account

        for account_id in accounts:
            role_account(connection, account_id, repo, settings)


def prepare(connection):
    """
    모든 계정을 지금 등록할 항목

    구성원 역할의 ExternalId는 그 스택보다 먼저 있어야 한다.

    Args:
        connection: SaaS·클라우드 연결 레코드

    Returns:
        list[dict]: 계정 등록 항목 (kind 'aws_account'), CLI 연결이면 빈 목록
    """
    from cremore.engine.aws import account_access_checker as aws_access

    if connection["auth_method"] == _CLI:
        return []

    access = {"role": aws_access.ROLE, "sso": aws_access.SSO_PERMISSION_SET,
              "runtime": aws_access.RUNTIME_IDENTITY}[connection["auth_method"]]
    purpose = connection["purposes"][0]
    permission_set = (connection["target"].get("auth") or {}).get("permission_set")
    role_accounts = connection["target"].get("auth", {}).get("role_accounts", {})
    return [{"kind": "aws_account", "purpose": purpose,
             "account": {"account_id": account_id, "name": account_id,
                         "environment": connection["target"].get("environment", ""), "access": access,
                         **({"name": role_accounts[account_id]["name"],
                             "scanner_role_arn": role_accounts[account_id]["scanner_role_arn"]}
                            if account_id in role_accounts else {}),
                         **({"sso_role_name": permission_set} if permission_set else {})}}
            for account_id in connection["target"]["accounts"]]


def adoptable(repo, connection):
    """
    발견이 이 연결의 접근 방식으로 등록한 계정(연결이 받아들인다, cremore.service.onboarding_adoption_service)

    권한 세트 연결은 Identity Center sweep, 구성원 역할 연결은 Organizations sweep(StackSet의 공용 ExternalId)이 등록한
    계정이다. 관리자가 끈 계정은 빠진다.

    Args:
        repo: 저장소
        connection: SaaS·클라우드 연결 레코드

    Returns:
        list[dict]: 받아들일 계정 항목 (kind 'aws_account'), role·sso 연결이 아니면 빈 목록
    """
    from cremore.engine.aws import account_access_checker as aws_access

    method = connection["auth_method"]
    if method not in ("role", "sso"):
        return []
    source, access = ("SSO", aws_access.SSO_PERMISSION_SET) if method == "sso" else ("ORGANIZATION", aws_access.ROLE)
    permission_set = (connection["target"].get("auth") or {}).get("permission_set")
    return [{"kind": "aws_account", "id": account.id,
             "target": {**connection["target"], "accounts": [account.account_id]}}
            for account in repo.list_aws_accounts()
            if account.source == source and account.access == access and account.enabled
            and not (permission_set and account.sso_role_name != permission_set)]


def _accounts(context):
    """연결의 하위 AWS 계정 행"""
    for link in context.children:
        if link["kind"] == "aws_account":
            account = context.repo.get_aws_account(uuid.UUID(link["child_id"]))
            if account is not None:
                yield account


def _prove(account, context):
    """
    계정 화면과 같은 확인을 작업자에서 하고 작업 lease 아래에서 기록

    용도가 몇 개를 묻든 점검 한 번에 계정마다 한 번만 한다.
    """
    if account.id in context.memo:
        return context.memo[account.id]
    context.memo[account.id] = result = _prove_once(account, context)
    return result


def _prove_once(account, context):
    """계정 하나의 역할 확인과 그 결과 기록(revision이 그대로일 때만)"""
    from cremore.engine.aws import account_access_checker as aws_access

    approved = aws_access.approval(context.repo, aws_access.SCANNER)
    refusal = aws_access.validation_refusal(account, aws_access.SCANNER, approved)
    if refusal:
        return "MISSING", refusal
    if context.aws_role_checker is None:
        return "ERROR", "WORKER_AWS_NOT_CONFIGURED"
    result = context.aws_role_checker(account)
    code = result.code or ("SCANNER_ROLE_ASSUMED" if result.status == "VALID" else "ASSUME_ROLE_DENIED")
    with context.write() as repo:
        latest = aws_access.approval(repo, aws_access.SCANNER)
        aws_access.record_validation(repo, account, aws_access.SCANNER, access_revision=account.access_revision,
                                     approval_revision=approved["revision"],
                                     current_approval_revision=(latest or {}).get("revision"),
                                     status=result.status, detail=code)
    return ("GRANTED", None) if result.status == "VALID" else ("MISSING", code)




# 점검이 스스로 멈춘 이유(호출·시간 한도, 초안·연결이 바뀜)는 권한 문제가 아니므로 그 코드 그대로 보인다
_CHECK_STOPS = frozenset({"ONBOARDING_REQUEST_LIMIT", "ONBOARDING_TIME_LIMIT", "ONBOARDING_SESSION_CHANGED",
                          "ONBOARDING_CONNECTION_CHANGED"})


def _failure(exc):
    """확인 호출 실패의 (상태, 세부 코드): 거절은 MISSING·ACCESS_DENIED, 점검이 멈춘 것은 그 코드, 나머지는 REQUEST_FAILED"""
    if access_denied(exc):
        return "MISSING", "ACCESS_DENIED"
    code = getattr(exc, "code", None)
    return "ERROR", code if code in _CHECK_STOPS else "REQUEST_FAILED"


# 권한 확인이 부르는 AWS 읽기의 넉넉한 수 (계정마다, 계정·리전마다). 계정마다 신원 증명·역할 맡기·IAM과 전역
# 인벤토리·키 소유자 조회(노출은 신원 증명과 S3 버킷 목록, 검사 범위 목록에서 한 번 더), 인벤토리는 리전마다 공개키·인증서
# 읽기(Roles Anywhere 4·EC2·IoT·ACM)와 서비스 키 목록(부모가 있으면 한 번 더).
# CloudTrail은 리전마다 하나. 노출은 버킷 KMS 키 찾기(버킷 목록 한 쪽과 버킷마다 기본 암호화)도
_CHECK_CALLS = {"exposure": (5 + _KMS_LOOKUP_BUCKETS, 0), "inventory": (11, 17)}


def check_budget(record) -> int:
    """
    권한 확인 한 번에 기본 예산보다 더 필요한 AWS 호출 수

    확인 작업은 기본 상한(cremore.config.ONBOARDING_JOB_MAX_REQUESTS·ONBOARDING_JOB_MAX_SECONDS)에 이만큼을 더한다
    (cremore.service.onboarding_check_service.extra_budget).
    대상의 계정 수 × 용도마다 고른 리전 수로 정하므로 리전을 많이 고를수록 확인이 오래 걸린다.

    Args:
        record: SaaS·클라우드 연결 레코드나 초안 후보 (requested_plans가 있으면 그 계획)

    Returns:
        int: 더 필요한 호출 수 (0 이상)
    """
    from cremore.engine.onboarding import target_engine as targets

    extra = 0
    for one in targets.records_of(record):
        accounts = len(one["target"].get("accounts") or []) or 1
        for purpose in one["purposes"]:
            if purpose not in _CHECK_CALLS:
                continue
            plan = _plan(one, purpose)
            regions = plan.get("inventory_regions")
            trails = plan.get("cloudtrail_regions") if purpose == "inventory" else None
            fixed, per_region = _CHECK_CALLS[purpose]
            if purpose == "inventory" and plan.get("iam_policy_metadata"):
                fixed += AWS_IAM_POLICY_CHECK_MAX_REQUESTS
            if purpose == "exposure" and plan.get("s3_scan") is False:
                fixed -= _KMS_LOOKUP_BUCKETS + 2  # S3 검사를 끄면 버킷 목록·범위 목록·KMS 키 찾기를 부르지 않는다
            if purpose == "exposure" and plan.get("server_scan") is True:
                # 서버 검사 역할 넘겨받기 하나, 음성 대조 시뮬레이션 일곱, 리전마다 시뮬레이션 여섯과 문서 읽기 둘·버킷 태그 하나
                fixed += 8 + 11 * len(set(plan.get("server_scan_regions") or [None]))
            extra += accounts * (fixed + per_region * len(set(regions or [])) + len(trails or []))
    return extra


def _publication_guard(context, session, *, draft=None):
    """이번 실행에서 사용한 접근 근거를 모아 결과 게시 트랜잭션에 검증을 연결한다.

    Args:
        context: 모든 대상의 접근 근거와 게시 전 검증을 공유하는 확인 맥락.
        session: 이번 대상의 승인된 계정 세션.
        draft: 등록 전 초안이면 승인 판과 역할 설정을 가진 대상 레코드.

    Returns:
        None: 맥락의 메모와 before_publish 콜백을 갱신한다.
    """
    state = context.memo.setdefault("aws_publication", {"accounts": {}, "drafts": {}, "changed": False})
    if draft is None:
        previous = state["accounts"].setdefault(session.account_id, session.pin)
        state["changed"] |= previous != session.pin
    else:
        key = getattr(context, "scope_key", "") + ":" + session.account_id
        auth = draft["target"].get("auth", {})
        pinned_auth = {"scanner_approval_revision": auth.get("scanner_approval_revision")}
        if draft["auth_method"] == "role":
            pinned_auth.update(role_config=deepcopy(auth.get("role_config")),
                               role_accounts={session.account_id: deepcopy((auth.get("role_accounts") or {}).get(session.account_id))})
        snapshot = {"auth_method": draft["auth_method"], "target": {
            "accounts": [session.account_id], "auth": pinned_auth}}
        previous = state["drafts"].setdefault(key, snapshot)
        state["changed"] |= previous != snapshot
    context.before_publish = lambda repo: _require_publication_access(repo, context.settings, state)


def _require_publication_access(repo, settings, state):
    """AWS I/O 없이 모든 계정의 로컬 접근·승인을 잠근 채 결과 게시까지 보호한다.

    Args:
        repo: 결과를 게시할 fenced 트랜잭션에 묶인 저장소.
        settings: 조직 역할 설정을 해석하는 애플리케이션 설정.
        state: 이번 확인에서 사용한 계정별 pin과 초안별 승인·역할 설정.

    Returns:
        None: 모든 접근 근거가 현재 상태와 같으면 반환한다.

    Raises:
        AccessBlockedError: 등록 계정의 접근이나 승인이 바뀌었을 때.
        OnboardingValueError: 초안의 승인·역할 설정이나 이번 확인의 pin이 바뀌었을 때.
    """
    from cremore.engine.aws import account_access_checker as aws_access
    from cremore.engine.aws import organization_setting_store as org_settings
    from cremore.engine.aws.onboarding_role_checker import role_account
    from cremore.utils.database import Database

    if state["changed"]:
        raise OnboardingValueError("AWS_ACCESS_REVISION_CHANGED")
    accounts = set(state["accounts"])
    accounts.update(account for draft in state["drafts"].values() for account in draft["target"]["accounts"])
    setting_keys = {aws_access.APPROVAL_KEYS[aws_access.SCANNER]}
    if any(draft["auth_method"] == "role" for draft in state["drafts"].values()):
        setting_keys.add(org_settings.KEY)
    # 계정마다 공통 승인 행을 먼저 잠그면 다음 계정 잠금과 역전될 수 있다. 전체 계정→설정 순서를 고정한다.
    with repo.engine.begin() as conn:
        for account in sorted(accounts):
            Database.execute(conn, aws_access.LOCK_AWS_ACCOUNT_QUERY, {"account_id": account}).all()
        for key in sorted(setting_keys):
            Database.execute(conn, aws_access.LOCK_SETTING_QUERY, {"key": key}).all()
    for account, pin in sorted(state["accounts"].items()):
        aws_access.require_current_access(repo, account, pin, settings)
    approved = aws_access.approval(repo, aws_access.SCANNER)
    for draft in state["drafts"].values():
        expected = draft["target"]["auth"].get("scanner_approval_revision")
        if approved is None or expected != approved["revision"]:
            raise OnboardingValueError("AWS_SCANNER_IDENTITY_CHANGED")
        if draft["auth_method"] == "role":
            for account in draft["target"]["accounts"]:
                role_account(draft, account, repo, settings)


def _probe_client(session, service, region, plan):
    """확인 요청의 client: S3는 노출 탐지 계획이 고른 주소로 부른다(그 주소로 닿는지도 함께 확인한다)"""
    if service != "s3":
        return session.client(service, None if service == "iam" else region)
    endpoint = s3_endpoint.client_options(plan)
    return session.client(service, endpoint.pop("region", None) or region, **({"endpoint": endpoint} if endpoint else {}))


def check(connection, purpose, secrets, context):
    """
    작업자의 권한 점검

    하위 계정이 아직 없는 초안이면 check_draft로, CLI 연결이면 NOT_REPORTED로 답한다. 그 밖은 계정마다 스캐너 접근을
    증명한 뒤 용도별 읽기를 실제로 부른다.

    Args:
        connection: SaaS·클라우드 연결 레코드
        purpose: 용도 ('exposure'·'inventory')
        secrets: 인벤토리 점검에 넘길 비밀
        context: 점검 맥락 (children·aws_sessions·aws_role_checker·memo·write 등)

    Returns:
        list[dict]: 권한 항목 (실패는 고정 detail 코드만)
    """
    if "scanner_approval_revision" in connection["target"].get("auth", {}) and not context.children:

        return check_draft(connection, purpose, context, secrets=secrets)
    from cremore.engine.aws import account_access_checker as aws_access

    if connection["auth_method"] == _CLI:
        return [{"permission": key, "status": "NOT_REPORTED", "detail": "CUSTOMER_CLI_REPORTS_ON_UPLOAD"}
                for key, *_rest in PROBES[purpose]]
    from cremore.engine.aws import resource_inventory_sync as resource_inventory

    items = []
    region = getattr(context.settings, "aws_region", None) or "us-east-1"
    plan = _plan(connection, purpose)
    probes = [
        probe for probe in PROBES[purpose]
        if (probe[0] != "cloudtrail_read" or plan.get("cloudtrail_regions"))
        and (probe[0] != "list_buckets" or plan.get("s3_scan") is not False)]
    for account in _accounts(context):
        if account.account_id not in connection["target"]["accounts"]:
            continue  # 공유 연결의 다른 대상·용도에 속한 계정은 이 점검에서 호출하지 않는다.
        status, detail = _prove(account, context)
        items.append({"permission": "scanner_access", "status": status, "subject": account.account_id,
                      **({"detail": detail} if detail else {})})
        if status != "GRANTED":
            items.extend({"permission": key, "status": "NOT_REPORTED", "detail": "SCANNER_ACCESS_REQUIRED",
                          "subject": account.account_id} for key, *_rest in probes)
            continue
        try:
            session = context.aws_sessions.open(account.account_id, aws_access.SCANNER)
        except aws_access.AccessBlockedError as exc:
            logger.debug("check: operation could not complete", exc_info=True, extra=STACK_ONLY)
            items.extend({"permission": key, "status": "MISSING", "detail": exc.code, "subject": account.account_id}
                         for key, *_rest in probes)
            continue
        _publication_guard(context, session)
        # 등록된 계정의 세션도 초안처럼 요청마다 연결 취소와 공유 예산을 확인한다. 캐시된 원본은 바꾸지 않는다.
        def factory(*args, raw_factory=session._factory):
            return BoundClient(raw_factory(*args), context)

        unbound_session = session
        session = replace(session, _factory=factory)
        items.extend(_trail_lookup(connection, purpose, session, region))
        items.extend(inventory_permission_items(connection, purpose, session, context, secrets))
        items.extend(policy_permission_items(connection, purpose, session, context))
        # 승인 시뮬레이션은 요청 전후 직접 검사하므로 래퍼로 예산을 중복 차감하지 않는다.
        items.extend(approved_permission_items(connection, purpose, unbound_session, context))

        def server_role(account=account):
            from cremore.engine.aws.account_session_engine import value_reader_arn

            # 신뢰를 증명하고 문서만 읽는다(서버에서 아무것도 돌리지 않는다)
            server = context.aws_sessions.server_scanner(account.account_id, "check")
            return value_reader_arn(account.scanner_role_arn, account.account_id, AWS_SERVER_SCAN_ROLE), server
        items.extend(server_scan_items(connection, purpose, session, server_role, region,
                                       server_scan_key_store.public_keys(context.repo)))
        for key, service, call, arguments, _label, _label_ko in probes:
            for where in (plan["cloudtrail_regions"] if service == "cloudtrail" else [region]):
                try:
                    getattr(_probe_client(session, service, where, plan), call)(**arguments)
                    items.append({"permission": key, "status": "GRANTED", "subject": account.account_id})
                except Exception as exc:  # 고정 코드(ACCESS_DENIED·REQUEST_FAILED·점검이 멈춘 코드)만 남긴다
                    logger.debug("check: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
                    if resource_inventory.not_offered(exc, service, None if service == "iam" else where):
                        continue  # 그 리전에는 이 서비스가 없다
                    status, detail = _failure(exc)
                    items.append({"permission": key, "status": status, "detail": detail, "subject": account.account_id})
        # 막는 확인 요청을 다 부른 뒤에: 버킷 수만큼 부르는 찾기가 그 요청의 예산을 쓰지 않게
        items.extend(_kms_lookup(purpose, session, region, plan))
    return items


# 같은 SaaS·클라우드가 발견과 계정·수집 설명을 함께 소유한다
import logging

from cremore.engine.aws.onboarding_contract_model import (
    ACCOUNT_ID,
    REGION,
    OnboardingValueError,
    access_denied,
)
from cremore.engine.aws.onboarding_discovery_sync import (  # noqa: F401 -- 온보딩 catalog가 이름으로 부른다
    authenticate,
    discover,
    list_onboarding_scope,
)
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)




def _trail_lookup(connection, purpose, session, region):
    """
    CloudTrail 사용 기록을 Event History로 읽는 계획이면 기존 S3 trail을 찾는다(cloudtrail:DescribeTrails)

    기본 includeShadowTrails라 구성원 계정에도 조직 trail의 사본이 보인다(DescribeTrails 문서). 조직 trail > 여러 리전 trail >
    이름 순으로 하나를 골라 답의 found에 로그 출처·버킷·경로(AWSLogs, 조직 trail이면 조직 ID까지 — 로그 파일 위치 문서)·KMS
    키를 싣는다. 화면이 칸을 미리 채우고 관리자가 다시 확인한다: 그 버킷의 읽기(버킷 정책·스택의 TrailBucket)는 다음 확인의
    trail_objects가 본다. 조직 ID를 모르면(발견이 읽지 못함) 조직 trail은 고르지 않는다. 막지 않는 항목이다.

    Args:
        connection: 연결 레코드나 초안 (target.auth.organization_id — 발견이 남긴 조직 ID)
        purpose: 용도 (inventory만)
        session: 계정 세션
        region: 부를 리전(이 설치의 AWS 리전)

    Returns:
        list[dict]: trail_lookup 답 하나(찾으면 found), 이 계획이 묻지 않으면 빈 목록
    """
    plan = _plan(connection, purpose) if purpose == "inventory" else {}
    if plan.get("cloudtrail_usage") is not True or plan.get("cloudtrail_source") == "s3_history":
        return []
    result = {"permission": "trail_lookup", "subject": session.account_id}
    try:
        trails = session.client("cloudtrail", region).describe_trails().get("trailList") or []
    except Exception as exc:
        logger.debug("_trail_lookup: trails unavailable", exc_info=True, extra=STACK_ONLY)
        status, detail = _failure(exc)
        return [{**result, "status": status, "detail": detail}]
    organization = (connection["target"].get("auth") or {}).get("organization_id")
    usable = []
    for trail in trails if isinstance(trails, list) else []:
        if not isinstance(trail, dict) or not _TRAIL_BUCKET.fullmatch(str(trail.get("S3BucketName"))):
            continue
        whole = trail.get("IsOrganizationTrail") is True
        if whole and not organization:
            continue
        path = "/".join(part for part in (str(trail.get("S3KeyPrefix") or "").strip("/"), "AWSLogs", organization if whole else "") if part)
        if not _TRAIL_PREFIX.fullmatch(path):
            continue
        key = trail.get("KmsKeyId") if isinstance(trail.get("KmsKeyId"), str) and _TRAIL_KMS.fullmatch(trail["KmsKeyId"]) else ""
        usable.append(((not whole, trail.get("IsMultiRegionTrail") is not True, str(trail.get("Name"))), trail["S3BucketName"], path, key))
    if not usable:
        return [{**result, "status": "GRANTED"}]
    _rank, bucket, path, key = min(usable)
    return [{**result, "status": "GRANTED", "found": {"cloudtrail_source": ["s3_history"], "trail_bucket": [bucket],
                                                      "trail_prefix": [path], **({"trail_kms_key_arn": [key]} if key else {})}}]


def _kms_lookup(purpose, session, region, plan):
    """
    노출 탐지 계획이면 버킷 기본 암호화에 적힌 고객 관리 KMS 키를 찾는다(s3:GetEncryptionConfiguration)

    ListBuckets 첫 쪽(_KMS_LOOKUP_BUCKETS개 — 쪽을 나누어 불러야 버킷 리전이 함께 온다, ListBuckets 문서)의 버킷마다
    GetBucketEncryption을 그 버킷 리전에서 부른다. SSE-KMS·DSSE-KMS 규칙의 KMSMasterKeyID는 키 ID·별칭·키 ARN 가운데
    하나이고 없으면 AWS 관리 키(aws/s3)다(ServerSideEncryptionByDefault 문서): 키 ARN은 그대로, 키 ID는 버킷 리전·이 계정으로
    ARN을 만들고, 별칭(풀려면 kms:DescribeKey가 든다)과 AWS 관리 키는 뺀다. 연결 대상 현황의 계정 스택 명령이 답의 키를
    EnableKmsDecrypt·KmsKeyArns로 싣는다(kms_parameters). 막지 않는 항목이다.

    한계: 버킷이 _KMS_LOOKUP_BUCKETS개보다 많으면 첫 쪽만 본다. 별칭으로 적은 키, 기본 암호화가 아닌 객체마다 고른 키는
    찾지 못한다 — 그런 키는 스택의 KmsKeyArns에 직접 더한다.

    Args:
        purpose: 용도 (exposure만)
        session: 계정 세션 (확인 예산·취소를 거치는 client)
        region: 이 설치의 AWS 리전(버킷 목록을 부르는 곳)
        plan: 노출 탐지 계획 (S3 주소를 고른 연결은 그 주소로 부른다)

    Returns:
        list[dict]: kms_lookup 답 하나(찾으면 found), 노출 탐지가 아니거나 S3 검사를 껐으면 빈 목록
    """
    from cremore.engine.aws.inventory_value_engine import partition

    if purpose != "exposure" or plan.get("s3_scan") is False:
        return []
    result = {"permission": "kms_lookup", "subject": session.account_id}
    try:
        buckets = _probe_client(session, "s3", region, plan).list_buckets(MaxBuckets=_KMS_LOOKUP_BUCKETS).get("Buckets") or []
    except Exception as exc:
        logger.debug("_kms_lookup: buckets unavailable", exc_info=True, extra=STACK_ONLY)
        status, detail = _failure(exc)
        return [{**result, "status": status, "detail": detail}]
    clients, keys, denied, read = {}, set(), 0, 0
    for bucket in buckets[:_KMS_LOOKUP_BUCKETS] if isinstance(buckets, list) else []:
        name = bucket.get("Name") if isinstance(bucket, dict) else None
        where = bucket.get("BucketRegion") if isinstance(bucket, dict) else None
        where = where if isinstance(where, str) and REGION.fullmatch(where) else None
        if not isinstance(name, str) or not name:
            continue
        try:
            if (where or region) not in clients:
                clients[where or region] = _probe_client(session, "s3", where or region, plan)
            rules = ((clients[where or region].get_bucket_encryption(Bucket=name)
                      .get("ServerSideEncryptionConfiguration") or {}).get("Rules") or [])
        except Exception as exc:
            logger.debug("_kms_lookup: bucket encryption unavailable", exc_info=True, extra=STACK_ONLY)
            if getattr(exc, "code", None) in _CHECK_STOPS:
                return [{**result, "status": "ERROR", "detail": exc.code}]
            if access_denied(exc):
                denied += 1
            continue  # 기본 암호화 설정이 없거나 그 리전에서 읽지 못한 버킷은 건너뛴다
        read += 1
        for rule in rules if isinstance(rules, list) else []:
            default = (rule.get("ApplyServerSideEncryptionByDefault") or {}) if isinstance(rule, dict) else {}
            key = default.get("KMSMasterKeyID") if default.get("SSEAlgorithm") in ("aws:kms", "aws:kms:dsse") else None
            if isinstance(key, str) and _KMS_KEY.fullmatch(key):
                keys.add(key)
            elif isinstance(key, str) and where and _KMS_KEY_ID.fullmatch(key):
                keys.add(f"arn:{partition(where)}:kms:{where}:{session.account_id}:key/{key}")
    if not read and denied:
        return [{**result, "status": "MISSING", "detail": "ACCESS_DENIED"}]
    # 답의 found는 칸마다 값 20개까지다(permission_check_engine.clean)
    return [{**result, "status": "GRANTED", **({"found": {"kms_key_arns": sorted(keys)[:20]}} if keys else {})}]


def kms_parameters(items, account_id) -> dict:
    """
    노출 탐지 권한 확인이 그 계정 버킷의 기본 암호화에서 찾은 고객 관리 KMS 키를 계정 역할 스택 매개변수로

    Args:
        items: 연결의 노출 탐지 권한 확인 답 (kms_lookup 답의 found.kms_key_arns)
        account_id: 스택을 배포할 계정 ID

    Returns:
        dict: {"EnableKmsDecrypt": "true", "KmsKeyArns": 쉼표로 이은 키 ARN}, 찾은 키가 없으면 빈 dict
    """
    keys = sorted({arn for item in items or [] if isinstance(item, dict) and item.get("permission") == "kms_lookup"
                   and item.get("subject") == account_id
                   for arn in (item.get("found") or {}).get("kms_key_arns") or []
                   if isinstance(arn, str) and _KMS_KEY.fullmatch(arn)})
    return {"EnableKmsDecrypt": "true", "KmsKeyArns": ",".join(keys)} if keys else {}


def children(connection, purpose, plan):
    """
    계획을 수집 연결(하위 항목)로 만듦

    Args:
        connection: SaaS·클라우드 연결 레코드
        purpose: 용도 ('exposure'·'inventory')
        plan: 마법사 계획

    Returns:
        list[dict]: coverage 하위 항목 (inventory는 계정마다 IAM과 켰으면 CloudTrail), 노출 용도면 빈 목록

    Raises:
        OnboardingValueError: 리전·범위가 잘못됐거나 CLI 연결이 서버 전용 기능을 고를 때
    """
    accounts = connection["target"]["accounts"]
    cli = connection["auth_method"] == _CLI
    if purpose == "exposure":
        return []  # 등록된 계정에서 S3 범위를 고른다
    plan = permission_plan(connection, purpose, plan)
    if purpose == "inventory" and cli and plan.get("root_credential_audit"):
        raise OnboardingValueError("AWS_ROOT_AUDIT_NEEDS_SERVER_COLLECTION")
    if purpose == "inventory":
        chosen = plan
        policy = {name: plan[name] for name in (
            "public_credentials", "resource_inventories", "service_key_values", "access_key_owner_lookup",
            "appsync_event_apis", "iam_policy_metadata")}
        if plan.get("iam_owner_tags") is True:
            policy["iam_owner_tags"] = True
        if plan.get("iam_service_credentials") is True:
            policy["iam_service_credentials"] = True
        from cremore.engine.coverage.coverage_model import AWS_GLOBAL_INVENTORIES

        if set(policy.get("resource_inventories") or []) - AWS_GLOBAL_INVENTORIES or policy.get("service_key_values"):
            regions = plan.get("inventory_regions") or []
            if not regions or any(not REGION.fullmatch(region) for region in regions):
                raise OnboardingValueError("AWS_REGIONS_INVALID")
            policy["regions"] = list(dict.fromkeys(regions))
        from cremore.engine.coverage.coverage_model import AWS_NAMED_INVENTORIES

        named = set((policy.get("resource_inventories") or []) + (policy.get("service_key_values") or [])) & AWS_NAMED_INVENTORIES
        if named:
            if cli:
                raise OnboardingValueError("AWS_NAMED_INVENTORY_NEEDS_SERVER")
            policy["window_days"] = AWS_USAGE_WINDOW_DAYS
        scheduled = {"schedule_minutes": plan["schedule_minutes"], "schedule_source": "connection"} if "schedule_minutes" in plan and not cli else {}
        trails = []
        if plan.get("cloudtrail"):
            regions = plan.get("cloudtrail_regions") or []
            if not regions or any(not REGION.fullmatch(region) for region in regions):
                raise OnboardingValueError("AWS_REGIONS_INVALID")
            trails = [{"kind": "coverage", "purpose": purpose, "collector_token": cli, "spec": {
                "name": f"CloudTrail {account_id}", "provider": "aws_cloudtrail", "account_id": account_id,
                "regions": regions, "window_days": AWS_USAGE_WINDOW_DAYS,
                **trail_fields(plan), "cloudtrail_event_name": "CreateAccessKey" if plan.get("cloudtrail_creation_only") else "",
                **_approved_fields(plan, account_id, "aws_cloudtrail"), **scheduled}} for account_id in accounts]
        if cli:
            return [{"kind": "coverage", "purpose": purpose, "collector_token": True, "spec": {
                "name": f"IAM {account_id}", "provider": "aws_iam", "account_id": account_id,
                "credential_report": True, "last_used": True, **policy,
                **_approved_fields(chosen, account_id, "aws_iam")}}
                for account_id in accounts] + trails
        out = []
        for account_id in accounts:
            try:
                scoped = permission_plan(connection, purpose, plan, account=account_id)
                own = {**policy, **{name: scoped[name] for name in ("resource_inventories", "service_key_values")}}
                scope = inventory_options.scope_fields(scoped, account_id) if named else {}
                if named:
                    from cremore.engine.coverage.coverage_model import ConnectionSpec

                    ConnectionSpec(name="AWS scope validation", provider="aws_iam", account_id=account_id,
                                   **own, **scope)
            except (ValueError, TypeError, KeyError):
                logger.debug("children: operation could not complete", exc_info=True, extra=STACK_ONLY)
                raise OnboardingValueError("AWS_SERVICE_SCOPE_INVALID") from None
            child = {"kind": "coverage", "purpose": purpose, "spec": {
                "name": f"IAM {account_id}", "provider": "aws_iam", "account_id": account_id,
                "credential_report": True, "last_used": True,
                **own, **scope, **scheduled, **_approved_fields(chosen, account_id, "aws_iam")}}
            out.append(child)
        return out + trails
    return []


def check_draft(record, purpose, context, secrets=None):
    """
    초안의 용도별 권한 점검

    스캐너 접근을 먼저 확인하고, 이름 있는 인벤토리·승인 목록·서버 검사 항목과 용도별 확인 요청(PROBES)을
    리전마다 실제로 부른다.

    Args:
        record: 온보딩 초안 레코드
        purpose: 용도 (예: 'exposure'·'inventory')
        context: 온보딩 맥락
        secrets: 인벤토리 점검에 넘길 비밀 (없으면 None)

    Returns:
        list[dict]: 권한 항목 (status GRANTED·MISSING·ERROR·NOT_REPORTED, 실패는 고정 detail 코드만)
    """
    from cremore.engine.aws import account_access_checker as aws_access
    from cremore.engine.aws import resource_inventory_sync as resource_inventory
    from cremore.engine.aws.onboarding_discovery_sync import open_session
    from cremore.engine.aws.onboarding_role_checker import open_server_role

    try:
        session = open_session(record, context)
    except aws_access.AccessBlockedError as exc:
        # 서비스 권한을 시험하기 전에 역할 진입이 실패했다. 읽기마다 탓하지 않고 계정과 그 의존 실패를 남긴다
        logger.debug("check_draft: operation could not complete", exc_info=True, extra=STACK_ONLY)
        account = record["target"]["accounts"][0]
        status = "MISSING" if exc.code == "ASSUME_ROLE_DENIED" else "ERROR"
        return [{"permission": p["id"], "subject": account,
                 "status": status if p["id"] == "scanner_access" else "NOT_REPORTED",
                 "detail": exc.code if p["id"] == "scanner_access" else "SCANNER_ACCESS_REQUIRED"}
                for p in _permissions(purpose)]
    account = session.account_id
    _publication_guard(context, session, draft=record)
    out = [{"permission": "scanner_access", "status": "GRANTED", "subject": account},
           *inventory_permission_items(record, purpose, session, context, secrets),
           *policy_permission_items(record, purpose, session, context),
           *approved_permission_items(record, purpose, session, context),
           *server_scan_items(record, purpose, session, lambda: open_server_role(record, context, session),
                              context.settings.aws_region, server_scan_key_store.public_keys(context.repo)),
           *_trail_lookup(record, purpose, session, context.settings.aws_region)]
    plan = permission_plan(record, purpose, record.get("checks", {}).get("requested_plans", {}).get(purpose, {}))
    for key, service, call, args, *_labels in PROBES[purpose]:
        if key == "cloudtrail_read" and not plan.get("cloudtrail_regions") or key == "list_buckets" and plan.get("s3_scan") is False:
            continue
        regions = plan.get("cloudtrail_regions") if service == "cloudtrail" else plan.get("regions")
        for region in regions or [context.settings.aws_region]:
            try:
                getattr(_probe_client(session, service, region, plan), call)(**args)
                out.append({"permission": key, "status": "GRANTED", "subject": account})
            except Exception as exc:  # 안전한 상태 코드만 남긴다
                logger.debug("check_draft: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
                if resource_inventory.not_offered(exc, service, None if service == "iam" else region):
                    continue  # 그 리전에는 이 서비스가 없다
                status, detail = _failure(exc)
                out.append({"permission": key, "status": status, "subject": account, "detail": detail})
    out.extend(_kms_lookup(purpose, session, context.settings.aws_region, plan))
    return out
