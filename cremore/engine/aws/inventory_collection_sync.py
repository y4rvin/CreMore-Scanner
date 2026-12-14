"""IAM·리소스·root 인벤토리의 전체 수집 순서를 조립한다.

1. 사용자·키·자격증명 보고서와 선택한 IAM 정책 메타데이터를 읽는다.
2. 선택한 리소스와 root 감사를 실행한다.
3. 중단 사유와 작업 보고를 반환한다.
"""

import logging
import re
from datetime import UTC, datetime

from cremore.config import AWS_IAM_INVENTORY_PAGE_SIZE
from cremore.engine.aws.iam_inventory_sync import (
    InventoryOperation,
    credential_report,
    iam_pages,
    identity_policies,
    inventory_failure,
    last_used,
    owner_lookup,
    public_credentials,
    service_credentials,
    time_text,
    user_credentials,
)
from cremore.engine.aws.inventory_value_engine import partition
from cremore.engine.coverage.collection_budget_engine import Collection, CollectionLimitError
from cremore.engine.coverage.coverage_model import Observation, in_scope
from cremore.engine.identity.identity_digest_engine import Digester
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)
_OWNER_ID = re.compile(r"[A-Za-z0-9._@+\-]{1,256}")

def collect_iam(spec, client, *, checkpoint=None, now=None, fingerprint_key=None,
                client_for=None, owner_candidates=None, root_admin=None):
    """
    비밀 값을 가져오지 않고 IAM 발급 목록과 자격증명 보고서를 모음

    ``client_for(service, region)``는 연결의 다른 인벤토리와 소유자 조회가 쓰는 읽기 전용 client를 준다(전역
    서비스는 region None). ``owner_candidates``는 저장된 인벤토리에 없는 노출 AKIA ID다. 이 선택들이 읽는 서비스 키
    값은 메모리에서 keyed HMAC으로만 남는다.

    Args:
        spec: 수집 명세 (account_id·credential_report·last_used·iam_policy_metadata·public_credentials 등)
        client: IAM client
        checkpoint: SaaS·클라우드 요청 전후에 lease·승인·범위를 확인하는 함수
        now: 확인 시각 (없으면 지금)
        fingerprint_key: 값 지문 키
        client_for: (service, region) -> 읽기 전용 client (없으면 다른 인벤토리·소유자 조회를 못 함)
        owner_candidates: 소유자를 조회할 노출 AKIA ID
        root_admin: root 감사에 쓸 관리(위임) 계정 스캐너 세션을 여는 함수

    Returns:
        Collection: 관측과 작업별 OPERATION 보고, 부분 수집 사유
    """
    from cremore.engine.aws import resource_inventory_sync as resource_inventory
    from cremore.engine.aws.root_audit_engine import collect_root_audit, root_operations
    out = Collection(spec, checkpoint=checkpoint)
    users = InventoryOperation("LIST_USERS")
    keys = InventoryOperation("LIST_ACCESS_KEYS")
    report = InventoryOperation("CREDENTIAL_REPORT", spec.credential_report)
    used = InventoryOperation("GET_ACCESS_KEY_LAST_USED", spec.last_used)
    policies = InventoryOperation("IAM_IDENTITY_POLICIES", spec.iam_policy_metadata)
    ssh = InventoryOperation("LIST_SSH_PUBLIC_KEYS", spec.public_credentials)
    certificates = InventoryOperation("LIST_SIGNING_CERTIFICATES", spec.public_credentials)
    service_keys = InventoryOperation("LIST_SERVICE_CREDENTIALS", spec.iam_service_credentials)
    owners = InventoryOperation("LOOKUP_ACCESS_KEY_OWNERS", spec.access_key_owner_lookup)
    resources = resource_inventory.operations(spec)
    root = root_operations(spec)
    operations = (users, keys, report, used) + (
        (ssh, certificates) if spec.public_credentials else ()) + ((policies,) if policies.requested else ()) + (
        (service_keys,) if service_keys.requested else ()) + tuple(
            resources.values()) + ((owners,) if owners.requested else ()) + root
    users_by_name = {}
    interrupted = None
    current = users

    def follow(op):
        nonlocal current
        current = op

    try:
        # 1. 사용자와 사용자별 키·공개 자격증명
        owner_digest = Digester(fingerprint_key) if spec.iam_owner_tags and fingerprint_key else None
        _collect_users(spec, out, client, users, keys, ssh, certificates, users_by_name, follow, owner_digest, service_keys)
        # 2. 자격증명 보고서
        if report.requested:
            current = report
            credential_report(out, client, report)
        # 3. 마지막 사용
        if used.requested:
            current = used
            last_used(out, client, used, time_text(now or datetime.now(UTC)))
        if policies.requested:
            current = policies
            identity_policies(out, client, policies, time_text(now or datetime.now(UTC)))
        account_partition = next((arn.split(":")[1] for arn in users_by_name.values()),
                                 partition(spec.regions[0]) if spec.regions else "aws")
        # 4. 다른 서비스 인벤토리
        if resources:
            if client_for is None:
                for op in resources.values():
                    op.fail(out, "RESOURCE_CLIENT_UNAVAILABLE")
            else:
                resource_inventory.collect_resources(
                    out, client_for, resources, fingerprint_key=fingerprint_key, now=time_text(now or datetime.now(UTC)),
                    account_partition=account_partition, track=follow)
        # 5. 노출 키 소유자 조회
        if owners.requested:
            current = owners
            owner_lookup(out, client, client_for("sts", None) if client_for else None, owners,
                          owner_candidates, users_by_name, account_partition)
        # 6. root 감사
        if root:
            collect_root_audit(out, root_admin, root, now=now)
    except CollectionLimitError as exc:
        logger.debug("collect_iam: operation could not complete", exc_info=True, extra=STACK_ONLY)
        interrupted = str(exc)
        current.fail(out, interrupted)
    # 7. 끝내지 못한 작업의 사유와 작업별 OPERATION 보고
    if interrupted:
        for op in operations:
            if op.requested and not op.completed and not op.failures:
                op.fail(out, interrupted)
    if users.failures:
        keys.fail(out, "IAM_USER_ENUMERATION_INCOMPLETE")
        for op in (ssh, certificates, service_keys):
            if op.requested:
                op.fail(out, "IAM_USER_ENUMERATION_INCOMPLETE")
    if used.requested and (users.failures or keys.failures):
        used.fail(out, "IAM_KEY_ENUMERATION_INCOMPLETE")
    if policies.requested and (users.failures or keys.failures):
        policies.fail(out, "IAM_KEY_ENUMERATION_INCOMPLETE")
    for op in operations:
        if len(out.items) >= spec.max_records:
            out.reasons.add("OPERATION_REPORT_LIMIT")
            break
        out.add(Observation(reference="account/" + spec.account_id, account_id=spec.account_id,
                            evidence="OPERATION", operation=op.report()))
    return out


def _owner_hint(out, client, user, operation, digester):
    """정한 owner 태그 한 값의 지문만 남긴다."""
    try:
        tags = iam_pages(out, operation, client.list_user_tags, "Tags", UserName=user, MaxItems=AWS_IAM_INVENTORY_PAGE_SIZE)
        values = {tag["Value"] for tag in tags if isinstance(tag, dict) and tag.get("Key") == "owner"
                  and isinstance(tag.get("Value"), str) and _OWNER_ID.fullmatch(tag["Value"])}
    except CollectionLimitError:
        raise
    except Exception:
        logger.debug("IAM owner tag lookup failed", exc_info=True, extra=STACK_ONLY)
        return {}
    hint = digester(values.pop()) if len(values) == 1 else None
    return {"iam_owner_hint": hint, "iam_owner_hint_key_id": digester.key_id} if hint else {}


def _collect_users(spec, out, client, users, keys, ssh, certificates, users_by_name, track, owner_digest, service_keys):
    """사용자별 읽기와 현재 작업 추적을 한 단계로 묶는다."""
    try:
        for user in iam_pages(out, users, client.list_users, "Users", MaxItems=AWS_IAM_INVENTORY_PAGE_SIZE):
            track(users)
            try:
                location = {"reference": user["Arn"], "account_id": spec.account_id, "principal_arn": user["Arn"]}
                valid = Observation(**location, evidence="UNRESOLVED", reason="CHECKING_SCOPE")
                if (not in_scope(spec, valid) or not isinstance(user["UserName"], str)
                        or user["Arn"].rsplit("/", 1)[-1] != user["UserName"] or ":user/" not in user["Arn"]):
                    raise ValueError("USER_SCOPE_MISMATCH")
            except Exception as error:  # 잘못된 사용자로 이 계정의 범위를 넓힐 수 없다
                logger.debug("collect_iam: %s handled with a fallback", type(error).__name__, exc_info=True, extra=STACK_ONLY)
                users.fail(out, "PROVIDER_SCOPE_MISMATCH")
                continue
            users.records += 1
            users_by_name[user["UserName"]] = user["Arn"]
            track(keys)
            hints = _owner_hint(out, client, user["UserName"], users, owner_digest) if owner_digest else {}
            user_credentials(out, client, user, {**location, **hints}, keys)
            if service_keys.requested:
                track(service_keys)
                service_credentials(out, client, user, location, service_keys)
            for op, is_ssh in ((ssh, True), (certificates, False)):
                if op.requested:
                    track(op)
                    public_credentials(out, client, user, location, op, ssh=is_ssh)
            track(users)
        users.completed += 1
    except CollectionLimitError:
        raise
    except Exception as exc:  # 사용자 나열이 거절돼도 보고서가 근거를 줄 수 있다
        logger.debug("collect_iam: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        users.fail(out, inventory_failure(exc, "IAM_USER_LIST_FAILED"))
