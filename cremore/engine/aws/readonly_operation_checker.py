"""
스캐너 신원의 정확한 SDK 작업 경계(고치는 작업은 절대 하지 않는다)

client를 감싸 허용 목록의 작업만 부르게 한다. 목록 밖 작업은 경고를 남기고 ReadOnlyViolation으로 거절한다.

* READ_OPERATIONS: 스캐너 기본 읽기(비밀 값을 읽지 않는다)
* SERVICE_KEY_OPERATIONS·INVENTORY_OPERATIONS: 명시적으로 고른 서비스 키 인벤토리만 쓰는 값 읽기
* ROOT_AUDIT_OPERATIONS: 승인한 중앙 root 감사만 쓰는 고정 작업
* SERVER_SCAN_OPERATIONS: 따로 켜는 EC2 서버 안 키 검사의 역할 세션만 쓰는 작업(고정 문서 보내기와 그 출력 읽고 지우기 —
  SERVER_SCAN_ARGUMENT_CHECKS가 그 계정 기준으로 인자까지 막는다)
"""

from __future__ import annotations

import logging
import re
from types import MappingProxyType

from cremore.utils.boto_log_filter import quiet_sdk_logs

logger = logging.getLogger(__name__)

READ_OPERATIONS = {
    "s3": frozenset({
        "list_buckets", "head_bucket", "get_bucket_location", "list_objects_v2",
        "list_object_versions", "get_object", "head_object", "get_object_tagging",
        "get_bucket_versioning", "get_bucket_tagging", "get_bucket_policy_status",
        "get_public_access_block",
        "get_bucket_policy", "get_bucket_acl", "get_object_acl",
        # 버킷 전체 나열을 키 구간으로 나눌 인벤토리 보고서 찾기(cremore.engine.aws.s3_key_range_engine)
        "list_bucket_inventory_configurations",
        # 권한 확인이 버킷 기본 암호화의 고객 관리 KMS 키를 찾는다(cremore.engine.aws.onboarding_engine._kms_lookup)
        "get_bucket_encryption",
    }),
    "iam": frozenset({
        "get_access_key_last_used", "list_access_keys", "get_user", "list_user_tags",
        "list_users", "generate_credential_report", "get_credential_report",
        "list_ssh_public_keys", "get_ssh_public_key", "list_signing_certificates",
        "list_service_specific_credentials",
        "simulate_principal_policy", "get_role",
        # 켰을 때만 도는 인벤토리(cremore.engine.aws.iam_inventory_sync·resource_inventory_sync): 메타데이터와 공개 인증서
        "list_server_certificates", "get_server_certificate",
        # 신원 정책 문서(cremore.engine.aws.investigation.identity_policy_sync)
        "list_user_policies", "get_user_policy", "list_attached_user_policies", "list_groups_for_user",
        "list_group_policies", "get_group_policy", "list_attached_group_policies", "list_role_policies",
        "get_role_policy", "list_attached_role_policies", "get_policy", "get_policy_version",
    }),
    # get_access_key_info는 키 ID만 받아 그 계정을 알려 준다(켰을 때만 도는 소유자 조회)
    "sts": frozenset({"assume_role", "get_caller_identity", "get_access_key_info"}),
    # IAM Identity Center 할당 발견과 자격증명 발급. 위의 sts:assume_role처럼 get_role_credentials는 데이터를 읽지 않고
    # 세션을 만들며, 그 계정에서 아무것도 바꾸지 않는다
    "sso": frozenset({"list_accounts", "list_account_roles", "get_role_credentials"}),
    # describe_trails: 권한 확인이 기존 S3 trail을 찾는다(설정 메타데이터만)
    "cloudtrail": frozenset({"lookup_events", "start_query", "get_query_results", "describe_trails"}),
    "ec2": frozenset({"describe_regions", "describe_key_pairs"}),
    # 켰을 때만 도는 공개키·메타데이터 인벤토리(cremore.engine.aws.resource_inventory_sync). 비밀을 돌려주는 것은 없다
    "rolesanywhere": frozenset({"list_trust_anchors", "list_profiles", "list_crls", "list_subjects", "get_subject"}),
    "lightsail": frozenset({"get_relational_databases", "get_relational_database"}),
    "cloudfront": frozenset({"list_public_keys"}),
    "iot": frozenset({"list_certificates", "describe_certificate"}),
    "acm": frozenset({"list_certificates", "get_certificate"}),
    "cognito-idp": frozenset({"list_user_pools", "list_user_pool_clients"}),
    "secretsmanager": frozenset({
        "describe_secret", "list_secret_version_ids", "get_resource_policy",
    }),
    # get_key_policy: 키 정책이 IAM 정책의 키 사용 허용을 허락하는지(investigation/potential_access_engine.py)
    "kms": frozenset({"get_key_policy"}),
    # 위임 관리자 계정에서 하는 읽기 전용 계정 발견
    "organizations": frozenset({
        "list_accounts", "describe_account",
        "list_accounts_for_parent", "list_organizational_units_for_parent", "list_roots", "describe_organization",
    }),
    "controltower": frozenset({"list_baselines", "list_enabled_baselines", "get_enabled_baseline"}),
    "rds": frozenset({"describe_db_instances", "describe_db_clusters"}),
    "redshift": frozenset({"describe_clusters"}),
    "redshift-serverless": frozenset({"list_namespaces"}),
    # 고정 메타데이터 조회만. Athena는 이미 끝난 결과만 읽고 쿼리를 시작하지 않는다
    "logs": frozenset({"start_query", "get_query_results"}),
    "athena": frozenset({"get_query_execution", "get_query_results"}),
}


# IAM 연결에서 켠 서비스 키 선택지만(함께 쓰는 발견 읽기 포함) 이 집합을 쓴다. 돌려받은 키 값은 메모리에만 있고
# resource_inventory_sync는 설치 키 HMAC만 남긴다
SERVICE_KEY_OPERATIONS = {
    "apigateway": frozenset({"get_api_keys"}),
    "appsync": frozenset({"list_graphql_apis", "list_apis", "list_api_keys"}),
    "cognito-idp": READ_OPERATIONS["cognito-idp"] | {"describe_user_pool_client"},
    "location": frozenset({"list_keys", "describe_key"}),
    "lightsail": frozenset({"get_relational_database_master_user_password"}),
    "amplify": frozenset({"list_apps", "get_app", "list_branches", "get_branch", "list_webhooks", "get_webhook"}),
    "ivs": frozenset({"list_channels", "list_stream_keys", "get_stream_key"}),
}

# 명시적인 인벤토리 선택지만 이 합집합을 쓴다. 일반 스캐너 읽기는 여전히 비밀 값을 읽을 수 없다
INVENTORY_OPERATIONS = READ_OPERATIONS | {
    service: READ_OPERATIONS.get(service, frozenset()) | names
    for service, names in SERVICE_KEY_OPERATIONS.items()
}

# 명시적으로 승인한 중앙 root 감사 경로만 이 고정 작업 세션을 만들 수 있다
ROOT_AUDIT_OPERATIONS = {
    "sts": frozenset({"assume_root"}),
    "iam": frozenset({"list_access_keys", "list_signing_certificates"}),
}


# EC2 서버 안 키 검사(따로 켜는 기능)의 역할 세션만 이 집합을 쓴다. 이 집합의 client는 작업마다 인자까지 막는다
# (SERVER_SCAN_ARGUMENT_CHECKS — 그 계정의 고정 문서·출력 버킷·출력 접두사만). 스캐너 세션(READ_OPERATIONS)은 이 작업을
# 부를 수 없다
SERVER_SCAN_OPERATIONS = {
    "ssm": frozenset({"send_command", "list_command_invocations", "describe_instance_information",
                      "describe_document", "get_document"}),
    "ec2": frozenset({"describe_instances"}),
    "s3": frozenset({"list_object_versions", "get_object", "delete_object", "get_bucket_tagging", "get_bucket_versioning",
                     "get_bucket_policy"}),
    "sts": frozenset({"get_caller_identity"}),
}


# 봉인 키 복호화는 일반 스캐너와 별도인 고정 권한이다.
KMS_SEALING_OPERATIONS = MappingProxyType({"kms": frozenset({"decrypt"})})

# 호출자가 허용 목록을 제자리에서 넓힐 수 없도록 고정한다.
READ_OPERATIONS = MappingProxyType(READ_OPERATIONS)
SERVICE_KEY_OPERATIONS = MappingProxyType(SERVICE_KEY_OPERATIONS)
INVENTORY_OPERATIONS = MappingProxyType(INVENTORY_OPERATIONS)
ROOT_AUDIT_OPERATIONS = MappingProxyType(ROOT_AUDIT_OPERATIONS)
SERVER_SCAN_OPERATIONS = MappingProxyType(SERVER_SCAN_OPERATIONS)


# 허용 목록 밖의 AWS 작업 호출(거절)
class ReadOnlyViolationError(PermissionError):
    """허용 목록 밖의 작업 호출. 기존 외부 오류 코드는 유지한다."""

    code = "ReadOnlyViolation"


_INVOKED_AFTER = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
_INSTANCE_ID = re.compile(r"i-[0-9a-f]{8,17}")


def _only(kwargs, allowed) -> bool:
    return not set(kwargs) - set(allowed)


# 서버 검사 스택이 리전마다 만드는 출력 버킷 cremore-server-scan-<계정 ID>-<리전>(이 모듈은 DB를 끌어오지 않게 둔다 — 값 대조 서비스도 쓴다)
SERVER_SCAN_BUCKET = re.compile(r"cremore-server-scan-([0-9]{12})-([a-z]{2,4}(?:-[a-z]+)+-[0-9]+)")


def _own_bucket(name, account_id) -> bool:
    """그 계정의 서버 검사 출력 버킷 이름인지(다른 계정·다른 이름의 버킷은 거절)"""
    found = SERVER_SCAN_BUCKET.fullmatch(str(name or ""))
    return bool(found and account_id and found.group(1) == account_id)


def _own_key(key) -> bool:
    from cremore.config import AWS_SERVER_SCAN_KEY_PREFIX

    key = str(key or "")
    return key.startswith(AWS_SERVER_SCAN_KEY_PREFIX) and ".." not in key.split("/")


def _fixed_document(kwargs, account_id) -> bool:
    """
    SendCommand가 고정 문서의 확인한 판(번호와 내용 해시)을 매개변수 없이, 서버 하나에, 그 계정의 출력 버킷·접두사로만
    보내는지($LATEST·$DEFAULT처럼 움직이는 판이나 해시 없는 호출은 거절 — 문서를 바꿔도 바꾼 판이 돌지 않는다)
    """
    from cremore.config import AWS_SERVER_SCAN_DOCUMENT

    ids = kwargs.get("InstanceIds")
    return (_only(kwargs, ("DocumentName", "DocumentVersion", "DocumentHash", "DocumentHashType", "InstanceIds",
                           "TimeoutSeconds", "MaxConcurrency", "MaxErrors", "OutputS3BucketName", "OutputS3KeyPrefix",
                           "Comment"))
            and kwargs.get("DocumentName") == AWS_SERVER_SCAN_DOCUMENT
            and bool(re.fullmatch(r"[1-9][0-9]{0,9}", str(kwargs.get("DocumentVersion") or "")))
            and bool(re.fullmatch(r"[0-9a-f]{64}", str(kwargs.get("DocumentHash") or "")))
            and kwargs.get("DocumentHashType") == "Sha256"
            and isinstance(ids, list) and len(ids) == 1 and bool(_INSTANCE_ID.fullmatch(str(ids[0])))
            and _own_bucket(kwargs.get("OutputS3BucketName"), account_id) and _own_key(kwargs.get("OutputS3KeyPrefix")))


def _our_invocations(kwargs, account_id) -> bool:
    """
    ListCommandInvocations는 고정 문서로 그 시각 뒤에 보낸 것만(DocumentName·InvokedAfter 거르기 둘 다), 출력 내용(Details)
    없이 — 계정의 다른 명령 목록이나 출력 앞부분을 읽지 못한다
    """
    from cremore.config import AWS_SERVER_SCAN_DOCUMENT

    filters = kwargs.get("Filters")
    if not _only(kwargs, ("Filters", "MaxResults", "NextToken")) or not isinstance(filters, list) or len(filters) != 2:
        return False
    given = {str(item.get("key")): str(item.get("value")) for item in filters if isinstance(item, dict) and set(item) == {"key", "value"}}
    return (set(given) == {"DocumentName", "InvokedAfter"} and given["DocumentName"] == AWS_SERVER_SCAN_DOCUMENT
            and bool(_INVOKED_AFTER.fullmatch(given["InvokedAfter"])))


def _the_document(kwargs, account_id) -> bool:
    """DescribeDocument·GetDocument는 고정 문서만"""
    from cremore.config import AWS_SERVER_SCAN_DOCUMENT

    return (_only(kwargs, ("Name", "DocumentVersion", "DocumentFormat"))
            and kwargs.get("Name") == AWS_SERVER_SCAN_DOCUMENT)


def _own_listing(kwargs, account_id) -> bool:
    """ListObjectVersions가 그 계정의 출력 버킷의 출력 접두사 아래만 나열하는지"""
    return (_only(kwargs, ("Bucket", "Prefix", "KeyMarker", "VersionIdMarker", "MaxKeys", "ExpectedBucketOwner"))
            and _own_bucket(kwargs.get("Bucket"), account_id) and _own_key(kwargs.get("Prefix")))


def _own_output(kwargs, account_id) -> bool:
    """GetObject·DeleteObject가 그 계정의 출력 버킷의 출력 접두사 아래 한 판만 읽고 지우는지(판 ID 필수)"""
    return (_only(kwargs, ("Bucket", "Key", "VersionId", "ExpectedBucketOwner")) and bool(kwargs.get("VersionId"))
            and _own_bucket(kwargs.get("Bucket"), account_id) and _own_key(kwargs.get("Key")))


def _own_bucket_only(kwargs, account_id) -> bool:
    """버킷 설정 읽기(태그·판 관리·정책)는 그 계정의 출력 버킷만"""
    return _only(kwargs, ("Bucket", "ExpectedBucketOwner")) and _own_bucket(kwargs.get("Bucket"), account_id)


# 서버 검사 client의 인자 검사(서비스, 작업) -> 검사 함수(인자, 계정). 거짓이면 작업 거절과 같게 막는다. 인자를 받지 않는
# 읽기(서버 목록)는 검사하지 않는다
SERVER_SCAN_ARGUMENT_CHECKS = MappingProxyType({
    ("ssm", "send_command"): _fixed_document, ("ssm", "list_command_invocations"): _our_invocations,
    ("ssm", "describe_document"): _the_document, ("ssm", "get_document"): _the_document,
    ("s3", "list_object_versions"): _own_listing, ("s3", "get_object"): _own_output, ("s3", "delete_object"): _own_output,
    ("s3", "get_bucket_tagging"): _own_bucket_only, ("s3", "get_bucket_versioning"): _own_bucket_only,
    ("s3", "get_bucket_policy"): _own_bucket_only})
# 쓰는 작업: 어느 허용 목록으로 감쌌든(어떤 목록에 이 작업이 들어가도) 서버 검사 인자 검사를 받는다
WRITE_CHECKS = MappingProxyType({key: check for key, check in SERVER_SCAN_ARGUMENT_CHECKS.items()
                                 if key in {("ssm", "send_command"), ("s3", "delete_object")}})


class ReadOnlyClient:
    """허용 목록의 작업만 부르게 감싼 AWS client(호출 중에는 SDK 로그를 조용히 한다)"""

    def __init__(self, client, service: str, operations=READ_OPERATIONS, account_id: str | None = None) -> None:
        if service not in operations:
            raise ValueError("unsupported scanner AWS service")
        self._client = client
        self.service = service
        self._allowed = operations[service]
        # 서버 검사 client는 모든 인자 검사를, 다른 목록도 쓰는 작업(send_command·delete_object)의 검사를 받는다. 계정을 모르면
        # 인자 검사가 있는 작업은 모두 거절된다
        self._checks = SERVER_SCAN_ARGUMENT_CHECKS if operations is SERVER_SCAN_OPERATIONS else WRITE_CHECKS
        self.account_id = account_id

    def _check(self, operation: str) -> None:
        """허용 목록 밖의 작업이면 [!] 경고를 남기고 ReadOnlyViolation으로 거절"""
        if operation not in self._allowed:
            logger.warning("[!] AWS read-only guard refused %s.%s", self.service, operation)
            raise ReadOnlyViolationError(f"scanner operation denied: {self.service}.{operation}")

    def __getattr__(self, operation: str):
        self._check(operation)
        call = getattr(self._client, operation)
        argument_check = self._checks.get((self.service, operation))

        def invoke(*args, **kwargs):
            if argument_check is not None and (args or not argument_check(kwargs, self.account_id)):
                logger.warning("[!] AWS read-only guard refused the arguments of %s.%s", self.service, operation)
                raise ReadOnlyViolationError(f"scanner operation arguments denied: {self.service}.{operation}")
            with quiet_sdk_logs():
                return call(*args, **kwargs)

        return invoke

    def get_paginator(self, operation: str):
        """
        허용 목록의 작업이면 그 paginator

        Args:
            operation: 작업 이름 (예: 'list_objects_v2')

        Returns:
            Paginator: SDK paginator

        Raises:
            ReadOnlyViolationError: 허용 목록 밖의 작업일 때
        """
        self._check(operation)
        if (self.service, operation) in self._checks:  # paginator는 인자 검사를 거치지 않는다: 인자를 검사하는 작업은 직접 부른다
            logger.warning("[!] AWS read-only guard refused a paginator for %s.%s", self.service, operation)
            raise ReadOnlyViolationError(f"scanner operation paginator denied: {self.service}.{operation}")
        return self._client.get_paginator(operation)

    def can_paginate(self, operation: str) -> bool:
        """
        허용 목록의 작업이면 쪽 나눔을 지원하는지

        Args:
            operation: 작업 이름

        Returns:
            bool: SDK의 can_paginate 결과

        Raises:
            ReadOnlyViolationError: 허용 목록 밖의 작업일 때
        """
        self._check(operation)
        return self._client.can_paginate(operation)


def readonly_client(client, service: str, operations=READ_OPERATIONS, account_id: str | None = None) -> ReadOnlyClient:
    """
    client를 읽기 전용 허용 목록으로 감쌈

    이미 감싼 client는 같은 서비스·같은 허용 목록일 때만 그대로 쓴다(더 넓은 목록으로 다시 감쌀 수 없다).

    Args:
        client: AWS SDK client
        service: 서비스 이름 (예: 's3')
        operations: 서비스 -> 허용 작업 집합 (기본 READ_OPERATIONS)
        account_id: 서버 검사 client의 계정(출력 버킷·문서 인자를 이 계정 것으로만 받는다)

    Returns:
        ReadOnlyClient: 감싼 client

    Raises:
        ValueError: 지원하지 않는 서비스이거나 이미 감싼 client의 서비스·허용 목록·계정이 다를 때
    """
    if isinstance(client, ReadOnlyClient):
        if client.service != service or client._allowed != operations.get(service) or (
                account_id is not None and client.account_id != account_id):
            raise ValueError("scanner AWS service mismatch")
        return client
    return ReadOnlyClient(client, service, operations, account_id)
