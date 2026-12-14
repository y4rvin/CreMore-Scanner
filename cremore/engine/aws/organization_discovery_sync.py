"""
읽기 전용 AWS Organizations 계정 발견

관리자가 sweep을 켜면(``cremore/engine/aws/organization_setting_store.py``) 작업자가 위임 관리자 계정에서 조직의
계정을 나열하고 새 계정을 등록한다(``source = ORGANIZATION``). 그래서 대시보드에 손으로 넣지 않아도 된다. 계정마다
조직 사실(``org_state``·``org_present``·``in_deployment_scope``)을 기록하면 ``cremore.engine.aws.account_access_checker``가
이를 사용·확인 차단으로 바꾼다. 정지됐거나 조직을 떠났거나 설정한 OU 밖인 계정은 행을 지우지 않고 스캔을 막는다.
계정 수명 주기는 응답의 ``State``(없으면 예전 ``Status``)로 정하며, 정할 수 없는 상태는 그대로 기록하고 거짓
ACTIVE로 두지 않는다.

1. 공유 ExternalId가 없으면 건너뛴다
2. 조직의 모든 계정을 나열한다(OU 제한이 있으면 그 OU 아래 계정도)
3. 계정마다 제외, 새 계정 등록(ACTIVE이고 범위 안일 때만), 조직 출처 계정의 사실 갱신
4. 이번 완전한 동기화에 없는 조직 출처 계정은 조직을 떠난 것으로 표시한다
5. OU 경로 맥락을 새로 고친다

발견은 OU 집합(하위 OU 포함)으로 제한할 수 있고, 켜면 새 계정의 스캐너 역할 확인을 바로 대기열에 넣어 곧바로 READY가
되게 한다. Organizations를 읽고 로컬 계정 목록에 쓰기만 하며 AWS를 바꾸거나 계정 행을 지우지 않는다.
"""

from __future__ import annotations

import logging

from cremore.config import (
    AWS_SCANNER_ROLE_NAME,
)
from cremore.engine.model.domain_model import AwsAccount
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

# CloudFormation 템플릿이 만드는 구성원 스캐너 역할 이름과 같다
SCANNER_ROLE_NAME = AWS_SCANNER_ROLE_NAME


def _account_state(acct: dict) -> str | None:
    """
    계정의 수명 주기 상태, 응답에 없으면 None

    Organizations는 더 자세한 ``State``(PENDING_ACTIVATION·ACTIVE·SUSPENDED·PENDING_CLOSURE·CLOSED)를, 예전 응답은 더
    좁은 ``Status``(ACTIVE·SUSPENDED·PENDING_CLOSURE)를 돌려준다. ``State``가 우선이며, 없거나 빈 값은 None으로 두어
    상태를 정할 수 없는 계정으로 다룬다.
    """

    value = acct.get("State") or acct.get("Status")
    return str(value) if value else None


def list_org_accounts(org_client) -> list[dict]:
    """
    조직의 모든 계정(쪽 나눔)

    Args:
        org_client: Organizations client

    Returns:
        list[dict]: ``{id, name, state}`` 목록 (state는 응답에 없으면 None)
    """

    out: list[dict] = []
    for page in org_client.get_paginator("list_accounts").paginate():
        for acct in page.get("Accounts", []):
            account_id = str(acct.get("Id") or "")
            if account_id:
                out.append({"id": account_id,
                            "name": str(acct.get("Name") or account_id),
                            "state": _account_state(acct)})
    return out


def accounts_under_ous(org_client, ou_ids) -> set[str]:
    """
    주어진 OU 아래(하위 OU 포함)의 계정 ID

    Args:
        org_client: Organizations client
        ou_ids: OU ID 목록 (예: ['ou-ab12-cdefgh34'])

    Returns:
        set[str]: 계정 ID 집합
    """

    seen: set[str] = set()
    stack = list(ou_ids)
    found: set[str] = set()
    while stack:
        parent = stack.pop()
        if parent in seen:
            continue
        seen.add(parent)
        for page in org_client.get_paginator("list_accounts_for_parent").paginate(ParentId=parent):
            for acct in page.get("Accounts", []):
                if acct.get("Id"):
                    found.add(str(acct["Id"]))
        for page in org_client.get_paginator("list_organizational_units_for_parent").paginate(ParentId=parent):
            for ou in page.get("OrganizationalUnits", []):
                if ou.get("Id"):
                    stack.append(str(ou["Id"]))
    return found


def reconcile_org_accounts(repo, org_client, config: dict, *, queue_validation=None) -> dict:
    """
    범위 안의 새 조직 계정을 등록하고 아는 계정의 조직 사실을 새로 고침

    ``config``는 ``organization_setting_store``가 돌려주는 유효 설정으로
    ``external_id``·``ou_ids``·``excludes``를 쓴다. 이 모듈은 설정을 직접 읽지 않는다.
    ``queue_validation``(켰을 때만)은 새로 등록한 계정마다 불러 스캐너 역할을 바로
    확인하게 한다. 잘못된 계정 하나가 sweep을 멈추지 않는다.

    Args:
        repo: 저장소
        org_client: Organizations client
        config: 유효 조직 설정 (external_id·ou_ids·excludes)
        queue_validation: 계정 -> 역할 확인 대기열 넣기 (없으면 넣지 않음)

    Returns:
        dict: 로그용 요약 (registered·changed·skipped, ExternalId가 없으면 error)
    """

    # 1. 공유 ExternalId 확인
    external_id = str((config or {}).get("external_id") or "").strip()
    if not external_id:
        # StackSet의 공유 ExternalId가 없으면 등록한 계정을 위임받을 수 없어, 등록해 봐야 깨진 행만 생긴다
        logger.warning("org discovery skipped: no shared ExternalId has been set")
        return {"registered": [], "changed": [], "skipped": 0, "error": "no_external_id"}

    from cremore.engine.aws import account_access_checker as aws_access

    # 등록할 계정의 파티션은 승인한 신원의 것이다(중국·GovCloud 조직도 같은 파티션)
    partition = (aws_access.approval(repo, aws_access.SCANNER) or {}).get("partition") or "aws"
    excluded = frozenset((config or {}).get("excludes") or ())
    ou_ids = frozenset((config or {}).get("ou_ids") or ())
    # 2. 계정 나열 (None은 "OU 제한 없음", 집합이면 그 OU의 계정만 범위 안이다)
    scoped = accounts_under_ous(org_client, ou_ids) if ou_ids else None

    listed = {a["id"]: a for a in list_org_accounts(org_client)}
    existing = {a.account_id: a for a in repo.list_aws_accounts()}
    registered: list[str] = []
    changed: list[str] = []
    skipped = 0

    # 3. 계정마다 제외·등록·갱신
    for account_id, info in listed.items():
        if account_id in excluded:
            skipped += 1
            known = existing.get(account_id)
            if known is not None and known.source == "ORGANIZATION":
                want = {"org_state": info["state"], "org_present": True, "in_deployment_scope": False}
                diff = {key: value for key, value in want.items() if getattr(known, key) != value}
                if diff and repo.update_aws_account(known.id, **diff):
                    changed.append(account_id)
            continue
        in_scope = scoped is None or account_id in scoped
        state = info["state"]  # Organizations가 상태를 주지 않으면 None
        known = existing.get(account_id)
        if known is None:
            # 지금 쓸 수 있는 계정(ACTIVE이고 범위 안)만 들인다. 다른 상태나 정할 수 없는 상태
            # (SUSPENDED·CLOSED·PENDING_*·None)는 기다린다
            if state != "ACTIVE" or not in_scope:
                continue
            try:
                created = repo.create_aws_account(AwsAccount(
                    account_id=account_id,
                    name=info["name"],
                    environment="",
                    scanner_role_arn=f"arn:{partition}:iam::{account_id}:role/{SCANNER_ROLE_NAME}",
                    external_id=external_id,
                    source="ORGANIZATION",
                    org_state=state,
                    org_present=True,
                    in_deployment_scope=(True if scoped is not None else None),
                ))
            except Exception as exc:  # 잘못된 계정 하나가 sweep을 멈추지 못한다
                logger.warning("org discovery could not register %s: %s", account_id, type(exc).__name__, exc_info=True, extra=STACK_ONLY)
                continue
            registered.append(account_id)
            if queue_validation is not None:
                try:
                    queue_validation(created)
                except Exception as exc:  # 확인은 최선 노력의 후속 작업이다
                    logger.warning("could not queue validation for %s: %s", account_id, type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        elif known.source == "ORGANIZATION":
            # 조직 출처 계정만 갱신하고 손으로 등록한 계정은 덮어쓰지 않는다. 상태가 None이면 거짓 ACTIVE가 아니라
            # ORG_STATE_UNKNOWN이 된다
            want = {"org_state": state, "org_present": True,
                    "in_deployment_scope": in_scope if scoped is not None else None}
            diff = {k: v for k, v in want.items() if getattr(known, k) != v}
            if diff and repo.update_aws_account(known.id, **diff):
                changed.append(account_id)
            # 처음에 없던 StackSet 역할은 다음 sweep·이벤트에서 다시 확인한다
            if queue_validation is not None and state == "ACTIVE" and in_scope and known.enabled:
                approved = aws_access.approval(repo, aws_access.SCANNER)
                current = repo.get_aws_account(known.id)
                if aws_access.effective_validation(current, aws_access.SCANNER, approved)["status"] != "VALID":
                    try:
                        queue_validation(current)
                    except Exception as exc:  # 계정 하나가 대조를 멈추면 안 된다
                        logger.warning("could not queue validation for %s: %s", account_id, type(exc).__name__, exc_info=True, extra=STACK_ONLY)

    # 4. 이번 완전한 동기화에 없는 조직 출처 계정은 조직을 떠났다
    for account_id, acct in existing.items():
        if (acct.source == "ORGANIZATION" and account_id not in listed and acct.org_present is not False
                and repo.update_aws_account(acct.id, org_present=False)):
            changed.append(account_id)

    # 5. OU 경로 맥락
    from cremore.engine.aws.organization_context_store import refresh_org_context
    refresh_org_context(repo, org_client)

    if registered or changed:
        logger.info("org discovery: registered %d, changed %d, skipped %d",
                    len(registered), len(changed), skipped)
    return {"registered": registered, "changed": changed, "skipped": skipped}
