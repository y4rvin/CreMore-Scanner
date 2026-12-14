"""
계정의 승인된 스캐너로 읽는 예산 안의 S3 정책·ACL 주체(IAM 평가기가 아니다)

1. 입력과 스캐너 세션 확인(계정·버킷·키·범위 확인 함수)
2. 버킷 정책에서 그 객체의 GetObject(Version)를 허용·거부하는 주체
3. 버킷 ACL과 객체 ACL의 READ·FULL_CONTROL 주체
4. 퍼블릭 액세스 차단 설정
5. 다시 확인해, 그사이 승인·범위가 바뀌었으면 읽은 주체를 모두 버린다

부여(grant)는 실효 권한이 아니다. IAM 정책·그룹 구성원·서명 URL·네트워크·KMS는 평가하지 않고 한계(limitations)로
알린다.
"""

import fnmatch
import json
import logging
import re

from cremore.engine.aws import account_access_checker as aws_access
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

_ACCOUNT = re.compile(r"[0-9]{12}")
_BUCKET = re.compile(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]")


def _matches(value, pattern):
    # IAM 리소스 와일드카드는 '*'와 '?'뿐이다. 대괄호는 객체 키의 글자 그대로다
    return fnmatch.fnmatchcase(value, pattern.replace("[", "[[]"))


def anonymous_read(policy, partition, bucket, key) -> bool:
    """
    버킷 정책 문서만으로 그 객체를 누구나(Principal "*") 조건 없이 읽을 수 있는지(GetObject 허용, 같은 객체의 조건 없는 거부 없음)

    조건이 붙은 문장·부정 문장(NotPrincipal 등)·변수가 든 리소스는 공개로 치지 않는다(평가하지 않는다). 공개 차단 설정·ACL·
    계정 단위 공개 차단은 여기서 보지 않는다 — 부르는 쪽이 버킷의 공개 차단을 본다.

    Args:
        policy: 버킷 정책 JSON 문자열
        partition: AWS 파티션
        bucket: 버킷 이름
        key: 객체 키

    Returns:
        bool: 조건 없는 익명 읽기 허용이 있고 거부가 없으면 참
    """
    try:
        statements = json.loads(policy).get("Statement", [])
    except (ValueError, TypeError, AttributeError):
        return False
    statements = [statements] if isinstance(statements, dict) else statements if isinstance(statements, list) else []
    resource = f"arn:{partition}:s3:::{bucket}/{key}"
    allowed = denied = False
    for statement in statements[:100]:
        if (not isinstance(statement, dict) or statement.get("Condition")
                or any(field in statement for field in ("NotPrincipal", "NotResource", "NotAction"))):
            continue
        principal = statement.get("Principal")
        anyone = principal == "*" or (isinstance(principal, dict) and principal.get("AWS") in ("*", ["*"]))
        resources, actions = statement.get("Resource", []), statement.get("Action", [])
        resources = [resources] if isinstance(resources, str) else resources if isinstance(resources, list) else []
        actions = [actions] if isinstance(actions, str) else actions if isinstance(actions, list) else []
        if not anyone or not any(isinstance(r, str) and "${" not in r and _matches(resource, r) for r in resources):
            continue
        if not any(isinstance(a, str) and _matches("s3:getobject", a.lower()) for a in actions):
            continue
        allowed |= statement.get("Effect") == "Allow"
        denied |= statement.get("Effect") == "Deny"
    return allowed and not denied


def read(payload, location, *, aws_sessions, check_scope, members=True):
    """
    S3 객체 하나를 읽을 수 있다고 정책·ACL이 말하는 주체

    Args:
        payload: 원본 설정 (account_id·bucket·region)
        location: 노출 위치 (repository는 버킷, path는 키, object_version)
        aws_sessions: 계정 세션 생성기
        check_scope: 범위·승인 확인 함수 (요청마다 부른다)
        members: False면 주체를 읽지 않는다

    Returns:
        dict: codeowners·author(UNSUPPORTED)와 members(status OBSERVED·FORBIDDEN·UNAVAILABLE·BLOCKED, people,
            truncated, limitations)
    """
    out = {"codeowners": {"status": "UNSUPPORTED"}, "author": {"status": "UNSUPPORTED"}}
    if not members:
        return out
    result = {"basis": "AWS_S3_POLICY_ACL", "evidence_kind": "PROVIDER_GRANTS", "visibility": "UNKNOWN",
        "limitations": ["GRANT_IS_NOT_EFFECTIVE_PERMISSION", "IAM_POLICIES_NOT_EVALUATED", "GROUP_MEMBERS_NOT_EXPANDED",
        "SIGNED_URLS_NOT_ENUMERATED", "CURRENT_POLICY_NOT_HISTORICAL", "NETWORK_AND_KMS_NOT_EVALUATED"]}
    # 1. 입력과 스캐너 세션
    account, bucket, key = payload.get("account_id"), location.get("repository"), location.get("path")
    if (not isinstance(account, str) or not _ACCOUNT.fullmatch(account) or not isinstance(bucket, str)
            or not _BUCKET.fullmatch(bucket) or payload.get("bucket") != bucket or not isinstance(key, str)
            or not key or len(key) > 1024 or not aws_sessions or not callable(check_scope)):
        logger.warning("[!] S3 access context blocked by scanner authorization")
        return {**out, "members": {**result, "status": "BLOCKED", "limitations": ["AWS_APPROVED_SCANNER_REQUIRED"]}}
    try:
        check_scope()
        session = aws_sessions.open(account, aws_access.SCANNER)
        code, _current, approved = aws_sessions.refusal(account, aws_access.SCANNER)
        partition = approved.get("partition") if isinstance(approved, dict) else None
        if code or partition not in ("aws", "aws-cn", "aws-us-gov", "aws-eusc"):
            raise ValueError("AWS_PARTITION_UNAVAILABLE")
        client = session.client("s3", payload.get("region") or None)
    except Exception as failure:  # 자격증명이 실릴 수 있는 오류가 아니라 고정 권한 코드만 드러낸다
        logger.debug("read: %s handled with a fallback", type(failure).__name__, exc_info=True, extra=STACK_ONLY)
        logger.warning("[!] S3 access context blocked by scanner authorization")
        return {**out, "members": {**result, "status": "BLOCKED", "limitations": ["AWS_APPROVED_SCANNER_REQUIRED"]}}

    def check():
        check_scope()
        code, current, approved = aws_sessions.refusal(account, aws_access.SCANNER)
        if code or session.account_id != account or session.pin != aws_access.validation_key(current, aws_access.SCANNER, approved["revision"]):
            raise ValueError("AWS_ACCOUNT_SETTINGS_CHANGED")

    people, partial, failures, observed = [], False, [], 0
    def add(ident, kind, permission, effect, role):
        nonlocal partial
        if not isinstance(ident, str) or not 0 < len(ident) <= 256 or len(people) >= 300:
            partial = True
            return
        people.append({"login": ident, "principal_id": ident, "principal_kind": kind, "name": None,
            "role": role, "permission": permission, "effect": effect, "read_access": "UNKNOWN"})

    def read_call(operation, **kwargs):
        nonlocal observed
        check()
        try:
            body = getattr(client, operation)(Bucket=bucket, ExpectedBucketOwner=account, **kwargs)
            if not isinstance(body, dict):
                raise TypeError("MALFORMED")
            observed += 1
            return body
        except Exception as exc:  # 응답 문구를 남기지 않고 SDK·네트워크 실패를 정리한다
            logger.debug("read.read_call: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            response = getattr(exc, "response", None)
            error = response.get("Error") if isinstance(response, dict) else None
            code = error.get("Code") if isinstance(error, dict) else None
            if code in ("NoSuchBucketPolicy", "NoSuchPublicAccessBlockConfiguration"):
                observed += 1
                return {"_absent": True}
            failures.append("FORBIDDEN" if code in ("AccessDenied", "AccessDeniedException", "403") else "UNAVAILABLE")
            return {}

    try:
        # 2. 버킷 정책
        policy_body = read_call("get_bucket_policy")
        raw_policy = policy_body.get("Policy")
        partial |= raw_policy is None and not policy_body.get("_absent")
        if raw_policy is not None:
            if not isinstance(raw_policy, str) or len(raw_policy) > 1 << 20:
                partial = True
            else:
                try:
                    policy = json.loads(raw_policy)
                    statements = policy.get("Statement", []) if isinstance(policy, dict) else None
                    statements = [statements] if isinstance(statements, dict) else statements
                    if not isinstance(statements, list):
                        raise TypeError("MALFORMED")
                    partial |= len(statements) > 100
                    for statement in statements[:100]:
                        if not isinstance(statement, dict) or statement.get("Effect") not in ("Allow", "Deny"):
                            partial = True
                            continue
                        if any(field in statement for field in ("NotPrincipal", "NotResource", "NotAction")):
                            result["limitations"].append("NEGATED_POLICY_NOT_EVALUATED")
                            continue
                        resources, actions = statement.get("Resource", []), statement.get("Action", [])
                        resources = [resources] if isinstance(resources, str) else resources
                        actions = [actions] if isinstance(actions, str) else actions
                        if not isinstance(resources, list) or not isinstance(actions, list):
                            partial = True
                            continue
                        partial |= len(resources) > 100 or len(actions) > 32
                        resource = f"arn:{partition}:s3:::{bucket}/{key}"
                        if any(not isinstance(value, str) or len(value) > 2048 or "${" in value for value in resources[:100]):
                            result["limitations"].append("POLICY_RESOURCE_NOT_EVALUATED")
                            partial = True
                        applicable = any(isinstance(value, str) and len(value) <= 2048 and "${" not in value and _matches(resource, value)
                            for value in resources[:100])
                        reads = [action for action in actions[:32] if isinstance(action, str) and len(action) <= 256
                            and (_matches("s3:getobject", action.lower()) or _matches("s3:getobjectversion", action.lower()))]
                        if not applicable or not reads:
                            continue
                        if statement.get("Condition"):
                            result["limitations"].append("CONDITIONAL_GRANTS_NOT_EVALUATED")
                        principals = statement.get("Principal")
                        principals = {"AWS": principals} if isinstance(principals, (str, list)) else principals
                        if not isinstance(principals, dict):
                            partial = True
                            continue
                        for principal_type, values in list(principals.items())[:5]:
                            values = [values] if isinstance(values, str) else values
                            if not isinstance(values, list):
                                partial = True
                                continue
                            partial |= len(values) > 100
                            for ident in values[:100]:
                                kind = "PUBLIC" if ident == "*" else "SERVICE_PRINCIPAL" if principal_type == "Service" else "UNKNOWN"
                                for action in reads:
                                    add(ident, kind, action, statement["Effect"].upper(), "bucket_policy")
                except (ValueError, TypeError):
                    logger.debug("read: operation could not complete", exc_info=True, extra=STACK_ONLY)
                    partial = True
        # 3. 버킷·객체 ACL
        for operation in ("get_bucket_acl", "get_object_acl"):
            version = location.get("object_version")
            kwargs = {"Key": key, **({"VersionId": version} if isinstance(version, str) and version else {})} if operation == "get_object_acl" else {}
            body = read_call(operation, **kwargs)
            grants = body.get("Grants")
            if not isinstance(grants, list):
                partial = True
                continue
            partial |= len(grants) > 100
            for grant in grants[:100]:
                subject = grant.get("Grantee") if isinstance(grant, dict) else None
                permission = grant.get("Permission") if isinstance(grant, dict) else None
                if not isinstance(subject, dict):
                    partial = True
                    continue
                if permission not in ("READ", "FULL_CONTROL"):
                    continue
                ident = subject.get("ID") or subject.get("URI") or subject.get("EmailAddress")
                kind = "PUBLIC" if ident == "http://acs.amazonaws.com/groups/global/AllUsers" else (
                    "AUTHENTICATED" if ident == "http://acs.amazonaws.com/groups/global/AuthenticatedUsers" else "UNKNOWN")
                add(ident, kind, permission, "ALLOW", "object_acl" if operation == "get_object_acl" else "bucket_acl")
                if operation == "get_bucket_acl":
                    result["limitations"].append("BUCKET_ACL_IS_NOT_OBJECT_READ")
        # 4. 퍼블릭 액세스 차단
        block_body = read_call("get_public_access_block")
        block = block_body.get("PublicAccessBlockConfiguration")
        partial |= not isinstance(block, dict) and not block_body.get("_absent")
        if isinstance(block, dict) and any(block.get(flag) is True for flag in (
                "BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")):
            result["limitations"].append("PUBLIC_ACCESS_BLOCK_ENABLED")
        # 5. 마지막 재확인
        check()
    except Exception as failure:  # 스캐너·범위가 철회되면 앞서 읽은 주체를 모두 버린다
        logger.debug("read: %s handled with a fallback", type(failure).__name__, exc_info=True, extra=STACK_ONLY)
        logger.warning("[!] S3 access context blocked by scanner authorization")
        return {**out, "members": {**result, "status": "BLOCKED", "limitations": ["AWS_AUTHORIZATION_CHANGED"]}}
    if any(p["principal_kind"] in ("PUBLIC", "AUTHENTICATED") for p in people):
        result["limitations"].append("PUBLIC_GRANT_NOT_EFFECTIVE_ACCESS")
    if failures:
        result["limitations"].append("ACCESS_LIST_PERMISSION_REQUIRED" if "FORBIDDEN" in failures else "ACCESS_LIST_UNAVAILABLE")
    return {**out, "members": {**result, "status": ("FORBIDDEN" if "FORBIDDEN" in failures else "UNAVAILABLE") if failures else "OBSERVED",
        "people": people, "truncated": partial or bool(failures) or observed != 4,
        "limitations": list(dict.fromkeys(result["limitations"]))}}
