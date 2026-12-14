"""
CreMore가 AWS 계정을 읽기 전용 스캔에 확인하거나 써도 되는지 판단

스캐너는 운영자가 승인한 신원을 가지며, 그 ``revision``은 승인할 때마다 커진다.

확인 결과는 ``<revision>:<approval_revision>`` 키로 저장하고(``revision``은 스캐너 접근 revision) 두 값이 모두
그대로일 때만 유효하다. 스캐너 역할·ExternalId가 바뀌거나 새로 승인하면 일괄 재기록 없이 이전 결과가
"재확인 필요"가 된다. 결과는 compare-and-set으로 쓰므로 이전 revision에서 시작한 확인이 새 결과를 덮어쓰지 못한다.

조직 차단은 마지막으로 끝까지 마친 조직 동기화가 저장한 사실(상태·소속·배포 범위)로 계산한다. 차단을 "해제"하는
값은 없으므로 ACTIVE 상태가 배포 범위 이탈 차단을 풀 수 없다.
"""

from __future__ import annotations

import datetime as _dt

from sqlalchemy import bindparam, select

from cremore.config import (
    AWS_ACCESS_JOB_READ_LIMIT,
)
from cremore.engine.aws import scanner_identity_engine as aws_identity
from cremore.engine.model.domain_model import ScanJob
from cremore.engine.store.schema import aws_accounts, installation_settings
from cremore.utils.database import Database

LOCK_AWS_ACCOUNT_QUERY = select(aws_accounts.c.id).where(
    aws_accounts.c.account_id == bindparam("account_id")).with_for_update()
LOCK_SETTING_QUERY = select(installation_settings.c.key).where(
    installation_settings.c.key == bindparam("key")).with_for_update()
# 작업의 접근 다시 확인은 읽는 쪽 잠금(FOR SHARE)이다: 같은 계정을 읽는 검사·수집끼리는 서로 막지 않고, 계정·승인을 바꾸는
# 쓰기(UPDATE·DELETE)와는 차례가 하나로 정해진다. 배타 잠금이면 한 계정의 버킷 루트가 커밋마다 줄을 섰다
SHARE_AWS_ACCOUNT_QUERY = LOCK_AWS_ACCOUNT_QUERY.with_for_update(read=True)
SHARE_SETTING_QUERY = LOCK_SETTING_QUERY.with_for_update(read=True)

SCANNER = "scanner"
PURPOSES = (SCANNER,)
ROLE = "ROLE"
RUNTIME_IDENTITY = "RUNTIME_IDENTITY"
# Identity Center가 운영자 자신의 권한 세트로 이 계정 자격증명을 내주므로 계정에 배포하는 것이 없다
# (cremore/engine/aws/sso_assignment_engine.py). 스캐너 전용
SSO_PERMISSION_SET = "SSO_PERMISSION_SET"
APPROVAL_KEYS = {SCANNER: aws_identity.APPROVED_IDENTITY_KEY}
# 권한 세트를 바꾸면 역할 ARN을 바꾼 것만큼 CreMore가 닿는 범위가 달라진다
ACCESS_FIELDS = {SCANNER: ("access", "scanner_role_arn", "external_id", "sso_role_name")}
REVISION_FIELDS = {SCANNER: "access_revision"}
_TERMINAL_ORG_STATES = ("CLOSED",)


class AccessBlockedError(Exception):
    """지금 이 목적으로 계정을 쓸 수 없음(밖에 보여도 안전한 코드만 담는다)"""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def approval(repo, purpose: str) -> dict | None:
    """
    목적별로 대시보드에서 승인한 신원과 그 revision

    Args:
        repo: 저장소
        purpose: 목적 (예: 'scanner')

    Returns:
        dict | None: 승인 신원(kind·partition·account_id·principal_arn·trust·revision 등), 승인이 없으면 None
    """
    record = repo.get_setting(APPROVAL_KEYS[purpose])
    if record:
        value = dict(record["value"])
        value.setdefault("revision", 1)
        return value
    return None


def save_approval(repo, purpose: str, identity: dict, actor: str) -> dict:
    """
    승인한 신원을 새 확인 revision과 함께 저장

    Args:
        repo: 저장소
        purpose: 목적 (예: 'scanner')
        identity: 승인할 신원 (정해진 키만 저장한다)
        actor: 승인한 사용자

    Returns:
        dict: 저장한 승인 값(새 revision 포함)
    """
    value = {key: identity.get(key) for key in (
        "kind", "partition", "account_id", "principal_arn", "match_key",
        "permission_set", "sso_region", "sso_start_url", "trust", "credential_source")}
    return repo.put_revisioned_setting(APPROVAL_KEYS[purpose], value, actor)["value"]


def access_revision(account, purpose: str) -> int:
    """
    계정의 목적별 접근 revision

    Args:
        account: AWS 계정 행
        purpose: 목적 (예: 'scanner')

    Returns:
        int: 접근 설정이 바뀔 때마다 커지는 revision
    """
    return getattr(account, REVISION_FIELDS[purpose])


def validation_key(account, purpose: str, approval_revision: int) -> str:
    """
    확인 결과를 묶는 키

    Args:
        account: AWS 계정 행
        purpose: 목적 (예: 'scanner')
        approval_revision: 승인 revision

    Returns:
        str: ``<접근 revision>:<승인 revision>``

    Examples:
        접근 revision 3, 승인 revision 2 -> '3:2'
    """
    return f"{access_revision(account, purpose)}:{approval_revision}"


def _configured(account, purpose: str) -> bool:
    """
    계정에 목적에 맞는 접근 방식이 설정됐는지

    Args:
        account: AWS 계정 행
        purpose: 목적 (스캐너만 지원)

    Returns:
        bool: 스캐너가 아니면 False. RUNTIME_IDENTITY는 항상, SSO_PERMISSION_SET은 역할 이름이 있을 때,
            ROLE은 역할 ARN과 ExternalId가 모두 있을 때 True
    """
    if purpose != SCANNER:
        return False
    if account.access == RUNTIME_IDENTITY:
        return True
    if account.access == SSO_PERMISSION_SET:
        return bool(account.sso_role_name)
    return bool(account.scanner_role_arn and account.external_id)


def effective_validation(account, purpose: str, approved: dict | None) -> dict:
    """
    지금 revision에서 유효한 확인 결과

    Args:
        account: AWS 계정 행
        purpose: 목적 (예: 'scanner')
        approved: 승인 신원 (approval 결과, 없으면 None)

    Returns:
        dict: status·detail·validated_at. 저장된 결과가 지금 revision에서 나왔으면 그 결과,
            아니면 필요한 일(NOT_CONFIGURED, PENDING + IDENTITY_NOT_APPROVED·REVALIDATION_REQUIRED)
    """
    if not _configured(account, purpose):
        return {"status": "NOT_CONFIGURED", "detail": None, "validated_at": None}
    if approved is None:
        return {"status": "PENDING", "detail": "IDENTITY_NOT_APPROVED", "validated_at": None}
    stored_key = account.validation_key
    if stored_key != validation_key(account, purpose, approved["revision"]):
        return {"status": "PENDING", "detail": "REVALIDATION_REQUIRED" if stored_key else None,
                "validated_at": None}
    return {"status": account.validation_status, "detail": account.validation_detail,
            "validated_at": account.validated_at}


def org_blocks(account) -> list[str]:
    """
    지금 사용을 막는 발견 사실 전부(각각 따로 평가)

    한계: SSO로 발견한 계정도 "마지막으로 끝까지 마친 동기화가 아직 이 계정을 나열했다"는 뜻으로
    ``org_present``를 다시 쓴다. 이름은 ORGANIZATION이지만 같은 사실이며, 컬럼 이름을 바꾸는 비용은 세 번째 발견
    원본이 생길 때 치른다. ``org_state``는 Identity Center에 대응하는 값이 없어 조직 계정에만 읽으므로, 아무도
    알려 주지 않는 수명 상태로 SSO 계정이 막히지 않는다.

    Args:
        account: AWS 계정 행

    Returns:
        list[str]: 차단 코드 목록 (예: ['ORG_ACCOUNT_REMOVED', 'OUT_OF_DEPLOYMENT_SCOPE']),
            조직·SSO 발견 계정이 아니거나 막는 사실이 없으면 빈 목록
    """
    if account.source not in ("ORGANIZATION", "SSO"):
        return []
    blocks = []
    if account.org_present is False:
        blocks.append("ORG_ACCOUNT_REMOVED" if account.source == "ORGANIZATION" else "SSO_ASSIGNMENT_REMOVED")
    if account.source == "ORGANIZATION":
        if account.org_state is None:
            blocks.append("ORG_STATE_UNKNOWN")
        elif account.org_state != "ACTIVE":
            blocks.append(f"ORG_ACCOUNT_{account.org_state}")
    if account.in_deployment_scope is False:
        blocks.append("OUT_OF_DEPLOYMENT_SCOPE")
    return blocks


def validation_refusal(account, purpose: str, approved: dict | None) -> str | None:
    """
    확인을 시도조차 할 수 없는 이유

    이전 VALID 결과는 요구하지 않는다.

    Args:
        account: AWS 계정 행
        purpose: 목적 (예: 'scanner')
        approved: 승인 신원 (없으면 None)

    Returns:
        str | None: 거절 코드 (예: 'IDENTITY_NOT_APPROVED'), 확인할 수 있으면 None
    """
    if not _configured(account, purpose):
        return "ACCESS_NOT_CONFIGURED"
    if approved is None:
        return "IDENTITY_NOT_APPROVED"
    if account.source == "ORGANIZATION" and (account.org_present is False or account.org_state in _TERMINAL_ORG_STATES):
        return "ORG_ACCOUNT_GONE"
    if account.source == "SSO" and account.org_present is False:
        # 할당이 사라졌다. 확인해 봐야 그 사실을 다시 증명할 뿐이다
        return "SSO_ASSIGNMENT_GONE"
    return None


def use_refusal(account, purpose: str, approved: dict | None) -> str | None:
    """
    지금 이 목적으로 계정을 쓸 수 없는 이유

    요청마다 다시 평가한다.

    Args:
        account: AWS 계정 행
        purpose: 목적 (예: 'scanner')
        approved: 승인 신원 (없으면 None)

    Returns:
        str | None: 거절 코드 (예: 'ACCOUNT_DISABLED', 'REVALIDATION_REQUIRED'), 쓸 수 있으면 None
    """
    if not account.enabled:
        return "ACCOUNT_DISABLED"
    if blocks := org_blocks(account):
        return blocks[0]
    result = effective_validation(account, purpose, approved)
    if result["status"] == "NOT_CONFIGURED":
        return "ACCESS_NOT_CONFIGURED"
    if result["status"] != "VALID":
        return result["detail"] or "ACCOUNT_NOT_VALIDATED"
    return None


def record_validation(repo, account, purpose: str, *, access_revision: int, approval_revision: int,
                      current_approval_revision: int | None, status: str, detail: str) -> bool:
    """
    확인 결과를 그 결과가 나온 revision이 지금도 그대로일 때만 저장

    Args:
        repo: 저장소
        account: AWS 계정 행
        purpose: 목적 (예: 'scanner')
        access_revision: 확인을 시작할 때의 접근 revision
        approval_revision: 확인을 시작할 때의 승인 revision
        current_approval_revision: 지금 승인 revision (승인이 없으면 None)
        status: 확인 상태 (예: 'VALID')
        detail: 결과 코드

    Returns:
        bool: 저장했으면 True, revision이 바뀌어 버렸으면 False
    """
    if current_approval_revision != approval_revision:
        return False
    # 한계: 승인 revision은 행 CAS 안이 아니라 바로 앞에서 비교한다. 새 승인과 경합한 결과가 저장돼도
    # effective_validation이 읽을 때마다 키를 다시 확인하므로 효력이 없다
    stored = repo.update_aws_account_if_revision(
        account.id, REVISION_FIELDS[purpose], access_revision, validation_status=status, validation_detail=detail,
        validated_at=_dt.datetime.now(_dt.UTC), validation_key=f"{access_revision}:{approval_revision}")
    return stored is not None


def _job_payload(account, purpose: str, approval_revision: int) -> dict:
    """
    역할 확인 작업의 payload

    Args:
        account: AWS 계정 행
        purpose: 목적 (예: 'scanner')
        approval_revision: 승인 revision

    Returns:
        dict: aws_account_id·purpose·access_revision·approval_revision
    """
    return {"aws_account_id": str(account.id), "purpose": purpose,
            "access_revision": access_revision(account, purpose), "approval_revision": approval_revision}


def pending_validations(repo) -> dict:
    """
    대기·실행 중인 역할 확인 작업

    Args:
        repo: 저장소

    Returns:
        dict: 정렬한 payload 항목 튜플 -> 작업 ID
    """
    # 한계: 최신 작업 500개만 본다. 그 밖의 중복은 무해하다(결과는 CAS로 쓴다)
    return {tuple(sorted((job.payload or {}).items())): str(job.id) for job in repo.list_jobs(AWS_ACCESS_JOB_READ_LIMIT)
            if job.kind == aws_identity.ROLE_CHECK_JOB and job.status in ("QUEUED", "RUNNING")}


def queue_validation(repo, account, purpose: str, approval_revision: int, pending: dict | None = None) -> str:
    """
    (계정, 목적, revision)마다 확인 작업 하나를 대기열에 넣음

    같은 확인이 이미 대기 중이면 그 작업을 다시 쓴다.

    Args:
        repo: 저장소
        account: AWS 계정 행
        purpose: 목적 (예: 'scanner')
        approval_revision: 승인 revision
        pending: pending_validations 결과 (여러 계정을 넣을 때 재사용, 새로 넣은 작업도 여기에 더한다)

    Returns:
        str: 대기열의 작업 ID
    """
    wanted = _job_payload(account, purpose, approval_revision)
    pending = pending_validations(repo) if pending is None else pending
    key = tuple(sorted(wanted.items()))
    if key not in pending:
        pending[key] = str(repo.enqueue_job(ScanJob(kind=aws_identity.ROLE_CHECK_JOB, payload=wanted)).id)
    return pending[key]


def access_changes(account, changes: dict) -> dict:
    """
    목적이 믿는 필드가 실제로 바뀌면 그 목적의 revision을 올린 변경

    Args:
        account: AWS 계정 행
        changes: 계정에 쓸 변경 (필드 -> 새 값)

    Returns:
        dict: changes에 바뀐 목적의 revision 필드를 더한 사본
    """
    out = dict(changes)
    for purpose, fields in ACCESS_FIELDS.items():
        if any(field in changes and changes[field] != getattr(account, field) for field in fields):
            out[REVISION_FIELDS[purpose]] = access_revision(account, purpose) + 1
    return out


def require_current_access(repo, account_id, pin, settings, *, scheduled_spec=None, feature_spec=None):
    """
    작업이 고정한 접근 상태가 지금도 그대로인지 확인

    lease 트랜잭션 안에서만 부른다. 여기서는 신원 조회나 SaaS·클라우드 I/O를 하지 않는다. 계정 행과 승인 설정 행을 읽는 쪽
    잠금으로 잡은 뒤(예약 실행이면 인벤토리 설정도) 다시 평가한다 — 바꾸는 쪽은 이 트랜잭션이 끝날 때까지 기다린다.

    Args:
        repo: 저장소
        account_id: AWS 계정 ID (12자리)
        pin: 작업을 만들 때 고정한 확인 키 (validation_key 결과)
        settings: 설정
        scheduled_spec: 예약 실행이면 그 실행 명세 (예약 거절 조건도 확인)
        feature_spec: 기능 중지를 확인할 실행 명세

    Raises:
        AccessBlockedError: 기능이 중지됐거나, 계정·승인·확인 키가 바뀌었거나, 예약 실행이 거절될 때
    """
    with repo.engine.begin() as conn:
        Database.execute(conn, SHARE_AWS_ACCOUNT_QUERY, {"account_id": account_id}).all()
        Database.execute(conn, SHARE_SETTING_QUERY, {"key": APPROVAL_KEYS[SCANNER]}).all()
    account = next((row for row in repo.list_aws_accounts() if row.account_id == account_id), None)
    if feature_spec is not None:
        from cremore.engine.coverage.aws_inventory_policy_engine import feature_refusal

        if code := feature_refusal(repo, feature_spec):
            raise AccessBlockedError(code)
    approved = approval(repo, SCANNER)
    if (account is None or approved is None or use_refusal(account, SCANNER, approved)
            or validation_key(account, SCANNER, approved["revision"]) != pin):
        raise AccessBlockedError("AWS_ACCESS_REVISION_CHANGED")
    if scheduled_spec is not None:
        from cremore.engine.coverage.aws_inventory_policy_engine import scheduled_refusal
        if code := scheduled_refusal(repo, scheduled_spec):
            raise AccessBlockedError(code)
