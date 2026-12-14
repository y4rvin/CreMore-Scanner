"""
구성원 계정 스캐너 역할 확인(읽기 전용 STS)

AWS 계정 온보딩은 플랫폼이 구성원 계정의 스캐너 역할을 위임받을 수 있다는 것 *그리고* 위임된 신원이 관리자가
등록한 바로 그 계정에 있다는 것을 증명하며 끝난다. 둘 다 중요하다: 위임은 되지만 다른 계정에 있는 역할이면 잘못
입력한 계정 ID로 엉뚱한 계정들을 스캔하게 된다.

``sts:AssumeRole``(계정별 ExternalId 포함)과 ``sts:GetCallerIdentity``만 부르고, 권한 세트 계정은 Identity Center
자격증명 발급(sso:GetRoleCredentials)도 부른다. 계정에서는 아무것도 읽지 않는다.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass

from cremore.config import (
    AWS_ASSUMED_SESSION_SECONDS,
)
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class RoleValidation:
    """계정 접근 확인 결과(상태·설명·위임된 ARN·고정 코드)"""

    status: str  # VALID | INVALID
    detail: str = ""
    assumed_arn: str = ""
    # 밖에 보여도 안전한 고정 사유: SCANNER_ROLE_ASSUMED |
    # RUNTIME_ACCOUNT_CONFIRMED | SSO_ROLE_ASSUMED | NO_ROLE_RECORDED | NO_EXTERNAL_ID |
    # NO_PERMISSION_SET_RECORDED | AWS_LOGIN_REQUIRED | ASSUME_ROLE_DENIED |
    # SSO_ROLE_NOT_ASSIGNED | PERMISSION_SET_MISMATCH | ACCOUNT_MISMATCH |
    # CALLER_IDENTITY_FAILED | ACCESS_NOT_CONFIGURED | WORKER_AWS_NOT_CONFIGURED
    code: str = ""


def _validate_scanner_role(role_arn: str, external_id: str, expected_account: str,
                          sts_client, *, session_name: str = "cremore-role-validation") -> RoleValidation:
    """
    ``role_arn``을 위임받고 그 신원이 ``expected_account``에 있는지 확인

    Args:
        role_arn: 스캐너 역할 ARN
        external_id: 계정의 ExternalId
        expected_account: 관리자가 등록한 계정 ID (12자리)
        sts_client: 호출하는 신원의 STS client
        session_name: RoleSessionName

    Returns:
        RoleValidation: VALID(SCANNER_ROLE_ASSUMED) 또는 INVALID와 사유 코드
    """

    if not role_arn:
        logger.warning("[!] AWS account role validation refused")
        return RoleValidation("INVALID", "no scanner role ARN recorded for this account", code="NO_ROLE_RECORDED")
    if not external_id:
        logger.warning("[!] AWS account role validation refused")
        return RoleValidation("INVALID", "no ExternalId recorded for this account", code="NO_EXTERNAL_ID")
    kwargs = {"RoleArn": role_arn, "RoleSessionName": session_name, "DurationSeconds": AWS_ASSUMED_SESSION_SECONDS}
    kwargs["ExternalId"] = external_id
    try:
        assumed = sts_client.assume_role(**kwargs)
    except Exception as exc:  # SDK 실패는 안전한 코드를 단 확인 실패가 된다
        logger.debug("validate_scanner_role: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        from cremore.engine.aws.scanner_identity_engine import is_login_required
        from cremore.utils.failure import error_code

        code = "AWS_LOGIN_REQUIRED" if is_login_required(exc) else "ASSUME_ROLE_DENIED"
        logger.warning("[!] AWS account role validation refused")
        return RoleValidation("INVALID", f"assume role failed: {error_code(exc)}", code=code)
    arn = ((assumed or {}).get("AssumedRoleUser") or {}).get("Arn", "")
    account = _account_from_arn(arn)
    if not account:
        # sts_client.get_caller_identity()로 대신하지 않는다: 그 client는 *호출하는* 신원이라 역할의 계정이 아니라
        # 허브 계정을 알려 준다
        logger.warning("[!] AWS account role validation refused")
        return RoleValidation("INVALID", "assume role returned no assumed identity", code="CALLER_IDENTITY_FAILED")
    if account != expected_account:
        return RoleValidation(
            "INVALID",
            f"assumed identity belongs to account {account or 'unknown'}, not {expected_account}",
            assumed_arn=arn,
            code="ACCOUNT_MISMATCH",
        )
    return RoleValidation("VALID", "role assumed; identity is in the registered account", arn, code="SCANNER_ROLE_ASSUMED")


def _validate_runtime_account(expected_account: str, sts_client) -> RoleValidation:
    """
    RUNTIME_IDENTITY 계정: 지금 쓰는 신원이 그 계정에 있는지 증명

    계정만 확인하며 스캔 권한은 증명하지 않는다.

    Args:
        expected_account: 관리자가 등록한 계정 ID (12자리)
        sts_client: 실행 신원의 STS client

    Returns:
        RoleValidation: VALID(RUNTIME_ACCOUNT_CONFIRMED) 또는 INVALID와 사유 코드
    """

    try:
        identity = sts_client.get_caller_identity()
    except Exception as exc:  # 자격증명 실패는 모두 결과 상태로 알린다
        logger.debug("validate_runtime_account: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        from cremore.engine.aws.scanner_identity_engine import is_login_required
        from cremore.utils.failure import error_code

        code = "AWS_LOGIN_REQUIRED" if is_login_required(exc) else "CALLER_IDENTITY_FAILED"
        logger.warning("[!] AWS account role validation refused")
        return RoleValidation("INVALID", f"caller identity failed: {error_code(exc)}", code=code)
    account = str((identity or {}).get("Account") or "")
    if account != expected_account:
        logger.warning("[!] AWS account role validation refused")
        return RoleValidation("INVALID", f"runtime identity is in account {account or 'unknown'}, not {expected_account}",
                              code="ACCOUNT_MISMATCH")
    return RoleValidation("VALID", "runtime identity is in the registered account", str(identity.get("Arn") or ""),
                          code="RUNTIME_ACCOUNT_CONFIRMED")


def validate_sso_access(account, sso, token: str, sts_factory) -> RoleValidation:
    """
    SSO_PERMISSION_SET 계정: 자격증명을 발급받아 그것이 무엇인지 증명

    두 사실이 모두 필요하다. 자격증명이 관리자가 등록한 계정에 있어야 하고, 위임된 역할이 이 행이 가리키는 권한
    세트의 예약 역할이어야 한다. 할당은 다른 권한 세트로 바뀔 수 있고 이름만으로는 알아채지 못한다.

    ``sts_factory(credentials)``는 발급받은 세션의 STS client를 만든다. 호출하는 신원 자신의 client면 허브 계정을
    알려 주므로 안 된다.

    Args:
        account: AWS 계정 행 (account_id·sso_role_name)
        sso: Identity Center(SSO) client
        token: Identity Center 액세스 토큰
        sts_factory: 자격증명 -> STS client

    Returns:
        RoleValidation: VALID(SSO_ROLE_ASSUMED) 또는 INVALID와 사유 코드 (예외를 올리지 않는다)
    """

    from cremore.engine.aws import sso_assignment_engine as aws_sso
    from cremore.engine.aws.scanner_identity_engine import (
        AwsLoginRequiredError,
        is_login_required,
    )
    from cremore.utils.failure import error_code

    role_name = (getattr(account, "sso_role_name", "") or "").strip()
    if not role_name:
        logger.warning("[!] AWS account role validation refused")
        return RoleValidation("INVALID", "no permission set recorded for this account",
                              code="NO_PERMISSION_SET_RECORDED")
    try:
        credentials = aws_sso.role_credentials(sso, token, account.account_id, role_name)
    except AwsLoginRequiredError:
        # 계정에 대한 사실이 아니다: 만료된 것은 운영자의 로그인이다
        logger.debug("validate_sso_access: operation could not complete", exc_info=True, extra=STACK_ONLY)
        logger.warning("[!] AWS account role validation refused")
        return RoleValidation("INVALID", "the Identity Center sign-in expired", code="AWS_LOGIN_REQUIRED")
    except aws_sso.SsoRoleUnavailableError as exc:
        logger.debug("validate_sso_access: operation could not complete", exc_info=True, extra=STACK_ONLY)
        logger.warning("[!] AWS account role validation refused")
        return RoleValidation("INVALID", str(exc), code="SSO_ROLE_NOT_ASSIGNED")
    except Exception as exc:  # 호출자에게 예외를 올리지 않는다
        logger.debug("validate_sso_access: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        code = "AWS_LOGIN_REQUIRED" if is_login_required(exc) else "SSO_ROLE_NOT_ASSIGNED"
        logger.warning("[!] AWS account role validation refused")
        return RoleValidation("INVALID", f"credential vending failed: {error_code(exc)}", code=code)
    try:
        identity = sts_factory(credentials).get_caller_identity()
    except Exception as exc:  # 자격증명 실패는 모두 결과 상태로 알린다
        logger.debug("validate_sso_access: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        code = "AWS_LOGIN_REQUIRED" if is_login_required(exc) else "CALLER_IDENTITY_FAILED"
        logger.warning("[!] AWS account role validation refused")
        return RoleValidation("INVALID", f"caller identity failed: {error_code(exc)}", code=code)
    arn = str((identity or {}).get("Arn") or "")
    account_id = str((identity or {}).get("Account") or "") or _account_from_arn(arn)
    if account_id != account.account_id:
        logger.warning("[!] AWS account role validation refused")
        return RoleValidation("INVALID",
                              f"vended identity belongs to account {account_id or 'unknown'}, not {account.account_id}",
                              assumed_arn=arn, code="ACCOUNT_MISMATCH")
    if not _is_reserved_sso_role(arn, role_name):
        logger.warning("[!] AWS account role validation refused")
        return RoleValidation("INVALID", f"credentials are not the reserved role of permission set {role_name}",
                              assumed_arn=arn, code="PERMISSION_SET_MISMATCH")
    return RoleValidation("VALID", "Identity Center vended this account's permission set", arn,
                          code="SSO_ROLE_ASSUMED")


def validate_account_access(account, sts_client, *, sso_probe=None) -> RoleValidation:
    """
    계정 하나의 스캐너 접근을 그 접근 방식에 맞게 확인

    ``sso_probe(account) -> RoleValidation``은 Identity Center client와 토큰이 있는 프로세스만 넘긴다. 없으면 SSO
    계정은 계정에 대한 사실이 아니라 그 상황(WORKER_AWS_NOT_CONFIGURED)을 알린다.

    Args:
        account: AWS 계정 행
        sts_client: 호출하는 신원의 STS client
        sso_probe: 권한 세트 계정 확인 함수

    Returns:
        RoleValidation: 확인 결과
    """

    if account.access == "RUNTIME_IDENTITY":
        return _validate_runtime_account(account.account_id, sts_client)
    if account.access == "SSO_PERMISSION_SET":
        if sso_probe is None:
            logger.warning("[!] AWS account role validation refused")
            return RoleValidation("INVALID", "this process has no Identity Center client configured",
                                  code="WORKER_AWS_NOT_CONFIGURED")
        return sso_probe(account)
    return _validate_scanner_role(account.scanner_role_arn or "", account.external_id or "", account.account_id, sts_client)


def _account_from_arn(arn: str) -> str:
    """ARN의 계정 ID 칸 (칸이 모자라면 빈 문자열)"""
    parts = arn.split(":")
    return parts[4] if len(parts) > 4 else ""


# arn:aws:sts::<account>:assumed-role/AWSReservedSSO_<permission set>_<16 hex>/<user>
# 권한 세트 이름에도 "_"가 들어갈 수 있으므로 탐욕적 그룹이 맞다: AWS가 붙이는 16자 접미사만 남길 만큼만 되돌아간다
_SSO_ASSUMED = re.compile(r"^arn:aws[a-z-]*:sts::\d{12}:assumed-role/AWSReservedSSO_(.+)_[0-9a-f]{16}/")


def _is_reserved_sso_role(arn: str, permission_set: str) -> bool:
    """ARN이 그 권한 세트의 Identity Center 예약 역할(AWSReservedSSO_<권한 세트>_…)의 세션인지"""
    match = _SSO_ASSUMED.match(arn or "")
    return bool(match) and match[1] == permission_set
