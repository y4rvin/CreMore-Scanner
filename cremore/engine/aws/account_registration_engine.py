"""AWS 계정 등록: 승인된 접근 방식으로만 계정 행을 만들고, 거절 사유를 코드로 돌려준다"""

from __future__ import annotations

import secrets

from cremore.config import (
    AWS_SCANNER_ROLE_NAME,
)
from cremore.engine.aws import account_access_checker as aws_access
from cremore.engine.aws import organization_setting_store as aws_org_settings
from cremore.engine.aws import sso_assignment_engine as aws_sso
from cremore.engine.aws import sso_setting_store as aws_sso_settings
from cremore.engine.model.domain_model import AwsAccount
from cremore.utils.failure import FailureReason

SCANNER_ROLE_NAME = AWS_SCANNER_ROLE_NAME


class AccountRefusedError(Exception):
    """접근 방식이 받을 수 없는 계정(``detail``은 고정 코드로 시작한다)"""

    code = "AccountRefused"

    def __init__(self, reason: FailureReason, detail: str):
        super().__init__(detail)
        self.reason, self.detail = reason, detail


def _account_refusal(repo, settings, approved: dict | None, body: dict, *, known=None) -> AccountRefusedError | None:
    """
    계정을 그 접근 방식으로 등록할 수 없는 이유

    접근 방식을 안전하게 만드는 조건은 모두 계정 행이 생기기 전에 여기서 확인한다.

    Args:
        repo: 저장소
        settings: 설정
        approved: 승인된 스캐너 신원 (없으면 None)
        body: 등록 요청 (account_id·access·sso_role_name 등)
        known: 등록된 계정 ID 집합 (호출자가 이미 가졌으면 넘김, 없으면 저장소에서 읽음)

    Returns:
        AccountRefusedError | None: 거절(HTTP 상태와 코드), 등록할 수 있으면 None
    """
    account_id = str(body.get("account_id", "")).strip()
    if not account_id.isdigit() or len(account_id) != 12:
        return AccountRefusedError(FailureReason.INVALID, "ACCOUNT_ID_INVALID: account_id must be a 12-digit AWS account id")
    known = {a.account_id for a in repo.list_aws_accounts()} if known is None else known
    if account_id in known:
        return AccountRefusedError(FailureReason.CONFLICT, f"ACCOUNT_ALREADY_REGISTERED: account {account_id} is already registered")
    access = body.get("access") or aws_access.ROLE
    if access == aws_access.RUNTIME_IDENTITY:
        # 명시적 단일 계정 방식: 승인한 신원 자신의 계정만 직접 쓰며, 모든 차단·보류는 그대로 적용된다
        if approved is None or approved.get("account_id") != account_id:
            return AccountRefusedError(FailureReason.CONFLICT, "RUNTIME_IDENTITY_ACCOUNT_MISMATCH: only the approved AWS identity's own "
                                       "account can be used without a member role")
        return None
    if access == aws_access.SSO_PERMISSION_SET:
        # Identity Center가 운영자 자신의 할당으로 이 계정 자격증명을 내주므로 배포하는 것이 없다
        if approved is None:
            return AccountRefusedError(FailureReason.CONFLICT, "IDENTITY_NOT_APPROVED: approve the AWS identity CreMore runs as first")
        if approved.get("kind") != "IDENTITY_CENTER":
            return AccountRefusedError(FailureReason.CONFLICT, "NOT_AN_IDENTITY_CENTER_IDENTITY: CreMore must itself run as an IAM Identity "
                                       "Center permission set to reach accounts this way")
        if not approved.get("sso_start_url"):
            # 승인된 디렉터리가 없으면 계정을 고정할 대상이 없고,
            # cremore/engine/aws/account_session_engine.py가 모든 세션을 거절한다
            return AccountRefusedError(FailureReason.CONFLICT, "IDENTITY_CENTER_START_URL_REQUIRED: re-approve the AWS identity so the "
                                       "Identity Center instance is recorded; accounts are pinned to it")
        role = _permission_set(repo, settings, body)
        if not role:
            return AccountRefusedError(FailureReason.CONFLICT, "PERMISSION_SET_NOT_CHOSEN: choose the IAM Identity Center permission set "
                                       "CreMore may use before connecting accounts this way")
        if not aws_sso.PERMISSION_SET.fullmatch(role):
            return AccountRefusedError(FailureReason.INVALID, "PERMISSION_SET_NAME_INVALID: sso_role_name must be an IAM Identity Center permission set name")
        return None
    if access != aws_access.ROLE:
        return AccountRefusedError(FailureReason.INVALID, "ACCESS_MODE_INVALID: access must be ROLE, RUNTIME_IDENTITY or SSO_PERMISSION_SET")
    return None


def _permission_set(repo, settings, body) -> str:
    chosen = aws_sso_settings.permission_set(settings, repo)["name"] or ""
    return str(body.get("sso_role_name") or chosen or "").strip()


def register_account(repo, settings, approved: dict | None, body: dict, *, discovery: dict | None = None) -> AwsAccount:
    """
    AWS 계정 하나를 그 접근 방식으로 등록

    Args:
        repo: 저장소
        settings: 설정
        approved: 승인된 스캐너 신원 (없으면 None)
        body: 등록 요청 (account_id·name·environment·access·scanner_role_arn·sso_role_name)
        discovery: 발견 흐름이 정한 값 (external_id·in_deployment_scope·source 'ORGANIZATION'|'MANUAL', ROLE 방식만)

    Returns:
        AwsAccount: 만든 계정 행

    Raises:
        AccountRefusedError: 접근 방식이 받을 수 없거나 discovery 값이 잘못됐을 때
    """
    refusal = _account_refusal(repo, settings, approved, body)
    if refusal is not None:
        raise refusal
    account_id = str(body["account_id"]).strip()
    access = body.get("access") or aws_access.ROLE
    if discovery is not None and (access != aws_access.ROLE
            or set(discovery) - {"external_id", "in_deployment_scope", "source"}
            or not {"external_id", "in_deployment_scope"} <= set(discovery)
            or discovery.get("source", "ORGANIZATION") not in {"ORGANIZATION", "MANUAL"}
            or not isinstance(discovery["external_id"], str)
            or not aws_org_settings.EXTERNAL_ID.fullmatch(discovery["external_id"])
            or (discovery["in_deployment_scope"] is not None and discovery["in_deployment_scope"] is not True)):
        raise AccountRefusedError(FailureReason.INVALID, "AWS_DISCOVERY_SETTINGS_INVALID")
    name = str(body.get("name", "")).strip() or account_id
    environment = str(body.get("environment", "") or "")
    if access == aws_access.RUNTIME_IDENTITY:
        return repo.create_aws_account(AwsAccount(account_id=account_id, name=name, environment=environment,
                                                  access=aws_access.RUNTIME_IDENTITY))
    if access == aws_access.SSO_PERMISSION_SET:
        # source=SSO로 두어 할당 sweep이 이 행의 존재를 맡는다. 나중에 할당이 사라지면 조용히 실패하지 않고 차단된다
        return repo.create_aws_account(AwsAccount(account_id=account_id, name=name, environment=environment,
                                                  access=aws_access.SSO_PERMISSION_SET,
                                                  sso_role_name=_permission_set(repo, settings, body),
                                                  source="SSO", org_present=True))
    aws_partition = (approved or {}).get("partition") or "aws"
    acct = AwsAccount(
        account_id=account_id,
        name=name,
        environment=environment,
        scanner_role_arn=body.get("scanner_role_arn")
        or f"arn:{aws_partition}:iam::{account_id}:role/{SCANNER_ROLE_NAME}",
        # 역할 신뢰 정책에 넣는 confused-deputy 방어값이다. 비밀이 아닌 고유 식별자이며 빠른 생성 링크에도 보인다
        external_id=discovery["external_id"] if discovery is not None else secrets.token_urlsafe(24),
        **({"source": "ORGANIZATION", "org_state": "ACTIVE", "org_present": True,
            "in_deployment_scope": discovery["in_deployment_scope"]}
           if discovery is not None and discovery.get("source", "ORGANIZATION") == "ORGANIZATION" else {}),
    )
    return repo.create_aws_account(acct)
