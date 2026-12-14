"""
켰을 때만 하는 중앙 root 감사(고정 작업만 허용하는 짧은 구성원 계정 세션만 쓴다)

1. 대상 계정·관리 계정·리전이 범위 안인지 확인한다 (둘은 달라야 하고 중국 리전은 쓰지 않음)
2. 관리 계정의 스캐너 세션으로 AssumeRoot를 불러 대상 계정의 root 감사 세션을 받는다
3. root의 액세스 키를 나열한다
4. root의 서명 인증서를 나열한다
5. 끝나면 root 자격증명을 메모리에서 지우고, 끝내지 못한 작업은 ROOT_AUDIT_INCOMPLETE로 남긴다
"""
from __future__ import annotations

import logging
import re
from datetime import UTC, datetime

from cremore.engine.aws.account_session_engine import assume_root_audit
from cremore.engine.aws.iam_inventory_sync import (
    InventoryOperation,
    inventory_failure,
    public_credentials,
    user_credentials,
)
from cremore.engine.coverage.collection_budget_engine import CollectionLimitError
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)


def root_operations(spec):
    """
    root 감사의 작업 집계

    Args:
        spec: 수집 명세 (root_credential_audit)

    Returns:
        tuple: ASSUME_ROOT·ROOT_LIST_ACCESS_KEYS·ROOT_LIST_SIGNING_CERTIFICATES 작업, 켜지 않았으면 빈 튜플
    """
    if not spec.root_credential_audit:
        return ()
    return tuple(InventoryOperation(name) for name in (
        "ASSUME_ROOT", "ROOT_LIST_ACCESS_KEYS", "ROOT_LIST_SIGNING_CERTIFICATES"))


def collect_root_audit(out, open_admin, operations, *, now=None):
    """
    구성원 계정 root의 액세스 키·서명 인증서를 감사

    IAM 실행의 예산을 함께 쓴다. 그 checkpoint는 승인된 두 계정(대상 계정과 관리 계정)을 모두 고정해야 한다.
    ``open_admin()``은 명시적으로 지정한 관리·위임 계정의 스캐너 세션을 돌려주며 root 신원이 아니다. 작업자가
    callback 안에서 그 승인과 고정을 확인하며, callback은 요청 예약과 checkpoint가 성공한 뒤에만 불린다. root
    자격증명은 끝나면 메모리에서 지운다.

    Args:
        out: IAM 실행의 Collection
        open_admin: 관리 계정 스캐너 세션을 여는 함수
        operations: root_operations 결과
        now: 현재 시각 (없으면 지금)
    """
    if not out.spec.root_credential_audit:
        return
    assume, keys, certificates = operations
    current = assume
    root = None
    clock = (lambda: now) if now is not None else (lambda: datetime.now(UTC))
    try:
        # 1. 대상·관리 계정과 리전이 범위 안인지 확인
        spec = out.spec
        if (not re.fullmatch(r"[0-9]{12}", spec.root_audit_account_id)
                or spec.root_audit_account_id == spec.account_id or open_admin is None
                or not re.fullmatch(r"[a-z]{2}-[a-z]+-[0-9]+", spec.root_audit_region)
                or spec.root_audit_region.startswith("cn-")):
            raise ValueError("ROOT_AUDIT_SCOPE_INVALID")
        # 2. 관리 계정 세션으로 AssumeRoot
        admin = out.call(open_admin)
        if admin.account_id != spec.root_audit_account_id:
            raise ValueError("ROOT_AUDIT_ADMIN_MISMATCH")
        root = assume_root_audit(admin, spec.account_id, spec.root_audit_region,
            request=lambda fn: out.call(assume.track(fn)), now=clock)
        assume.completed += 1
        principal = f"arn:aws:iam::{spec.account_id}:root"
        location = {"reference": principal, "account_id": spec.account_id, "principal_arn": principal}
        client = root.client("iam")
        # 3. root의 액세스 키
        current = keys
        user_credentials(out, client, None, location, keys)
        # 4. root의 서명 인증서
        current = certificates
        public_credentials(out, client, None, location, certificates, ssh=False)
    except CollectionLimitError as exc:
        logger.debug("collect_root_audit: operation could not complete", exc_info=True, extra=STACK_ONLY)
        current.fail(out, str(exc))
    except Exception as exc:  # STS 자격증명 응답이나 SDK 오류 본문을 절대 담지 않는다
        logger.debug("collect_root_audit: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        current.fail(out, inventory_failure(exc, "ROOT_AUDIT_FAILED"))
    finally:
        # 5. root 자격증명을 지우고 끝내지 못한 작업을 표시
        if root is not None:
            root.credentials.clear()
        for op in operations:
            if not op.completed and not op.failures:
                op.fail(out, "ROOT_AUDIT_INCOMPLETE")
