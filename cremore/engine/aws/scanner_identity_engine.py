"""
CreMore 자신이 실행되는 AWS 신원과, 구성원 스캐너 역할이 그 신원을 신뢰하는 방식

CreMore는 AWS 로그인을 다루지 않는다. API와 작업자는 각자 프로세스에서 SDK 기본 자격증명 체인을 푼다: 단일
컴퓨터(Docker Compose)에서는 운영자가 마운트한 AWS CLI 로그인이고, 서버에서는 워크로드의 역할이다. 이 모듈은
``sts:GetCallerIdentity``를 다음으로 바꾼다.

* **안정된 주체**: IAM 사용자나 역할 ARN(STS 세션 ARN은 아니다)
* **match key**: API와 작업자가 같은 신원으로 도는지 증명하고, 운영자가 승인한 신원에서 바뀌었는지 찾는 데 쓴다
* 구성원 스캐너 역할 템플릿을 배포할 때 넣는 **신뢰(trust)**

IAM Identity Center 역할은 AWS 문서대로 신뢰한다: 계정 root를 주체로 두고 ``aws:PrincipalArn``을 ``ArnLike``로 예약
경로·Identity Center 리전·정확한 권한 세트 이름에 고정하며, 16자 접미사(역할을 다시 만들면 바뀐다)는 ``?``
와일드카드로 맞춰 더 긴 권한 세트 이름은 맞지 않게 한다. 일반 IAM 역할의 경로는 ``iam:GetRole``로 찾거나 정확히 받으며,
경로 와일드카드로 넓히지 않는다.
"""

from __future__ import annotations

import logging
import re
from urllib.parse import quote, urlencode

from cremore.config import (
    AWS_IDENTITY_ROLE_MAX_PAGES,
)
from cremore.utils.failure import error_code
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

_SESSION = re.compile(r"^arn:(aws[a-z-]*):sts::(\d{12}):assumed-role/([^/]+)/(.+)$")
_USER = re.compile(r"^arn:(aws[a-z-]*):iam::(\d{12}):user/(.+)$")
_ROOT = re.compile(r"^arn:(aws[a-z-]*):iam::(\d{12}):root$")
_ROLE = re.compile(r"^arn:(aws[a-z-]*):iam::(\d{12}):role/(?:[A-Za-z0-9+=,.@_/-]*/)?([A-Za-z0-9+=,.@_-]{1,64})$")
_SSO_ROLE = re.compile(r"^AWSReservedSSO_([A-Za-z0-9+=,.@_-]{1,32})_([0-9a-f]{16})$")
_SSO_PATH = re.compile(r"^role/aws-reserved/sso\.amazonaws\.com/(?:([a-z]{2,4}(?:-[a-z]+)+-\d)/)?AWSReservedSSO_")
REGION = re.compile(r"^[a-z]{2,4}(?:-[a-z]+)+-\d$")
# 디렉터리 인스턴스를 가리키는 Identity Center 포털 URL. 승인한 값과 비교하므로 https URL만 받는다: 잘못된 값은 또
# 하나의 일치 대상이 되지 않고 빠져야 한다
_START_URL = re.compile(r"^https://[A-Za-z0-9][A-Za-z0-9.-]{0,254}(?:/[^\s]*)?$")

# 권한이나 역할이 없는 것과 달리, 새로 로그인(aws sso login·aws login·aws configure)하면 고쳐지는 자격증명 실패
_LOGIN_ERRORS = {
    "UnauthorizedSSOTokenError", "SSOTokenLoadError", "TokenRetrievalError", "SSOError",
    "NoCredentialsError", "PartialCredentialsError", "CredentialRetrievalError",
    "ExpiredToken", "ExpiredTokenException", "InvalidClientTokenId", "RequestExpired",
}
SUPPORTED = ("IDENTITY_CENTER", "IAM_USER", "IAM_ROLE")
# API와 작업자가 함께 쓰는 installation_settings 키
WORKER_IDENTITY_KEY = "aws_identity:worker"
# 콘솔 'AWS 신원 다시 확인'의 요청({"request": 무작위 표지}) — 작업자가 읽고 곧바로 다시 확인해 보고에 그 표지를 싣는다
REFRESH_REQUEST_KEY = "aws_identity:refresh"
APPROVED_IDENTITY_KEY = "aws_scanner_identity"
ROLE_CHECK_JOB = "aws-role-check"


class AwsLoginRequiredError(Exception):
    """실행 환경 자신의 AWS 로그인이 만료됐거나 없음(AWS 작업은 기다려야 한다)"""

    code = "AWS_LOGIN_REQUIRED"


def is_login_required(exc: BaseException | str | None) -> bool:
    """
    예외(원인 사슬 포함)나 저장된 오류 코드가 로그인이 필요하다는 뜻인지

    Args:
        exc: 예외, 오류 코드 문자열, 또는 None

    Returns:
        bool: 새로 로그인하면 고쳐지는 실패면 True
    """
    if isinstance(exc, str):
        return exc in _LOGIN_ERRORS or exc in (AwsLoginRequiredError.code, AwsLoginRequiredError.__name__, "AwsLoginRequired")
    seen = set()
    while exc is not None and id(exc) not in seen:
        seen.add(id(exc))
        if isinstance(exc, AwsLoginRequiredError) or error_code(exc) in _LOGIN_ERRORS or any(
            cls.__name__ in _LOGIN_ERRORS for cls in type(exc).__mro__
        ):
            return True
        exc = exc.__cause__ or exc.__context__
    return False


def collection_error_code(exc: BaseException) -> str:
    """
    수집 결과를 직렬화해도 스캐너 로그인 실패를 알아볼 수 있게 하는 오류 코드

    Args:
        exc: 예외

    Returns:
        str: 로그인이 필요하면 AWS_LOGIN_REQUIRED, 아니면 error_code 결과
    """
    return AwsLoginRequiredError.code if is_login_required(exc) else error_code(exc)


def local_credential_sources(profile: str = "") -> dict:
    """
    AWS를 부르지 않고 이 프로세스가 볼 수 있는 AWS CLI 설정

    ``describe``는 자격증명이 없다는 것만 알리고 *왜* 없는지는 말하지 못하는데, 원인마다 고치는 방법이 다르다. 1인
    운영 설치에서 흔한 원인은 ``AWS_CONFIG_DIR``을 설정하지 않아 컨테이너의 ``~/.aws``에 빈 자리표시자만 마운트되고
    로그인할 것이 없는 경우다.

    존재 여부와 프로필 *이름*만 읽으며 자격증명 파일 내용은 읽지 않는다.

    "마운트됐지만 읽을 수 없음"을 따로 두는 이유는 흔한 Linux 첫 실행이기 때문이다: ``~/.aws``는 모드 700이고 컨테이너는
    기본 uid 65532라서 ``CREMORE_UID``/``CREMORE_GID`` 없이는 그 안의 파일을 하나도 읽지 못한다. 마운트하지 않은
    디렉터리와 고치는 방법이 다른데, 파일 존재만 보면 둘이 똑같이 보인다.

    Args:
        profile: 확인할 프로필 이름 (없으면 프로필을 확인하지 않음)

    Returns:
        dict: config_present·credentials_present·profiles·requested_profile·sso_cache_entries·home_readable과
            reason(AWS_CONFIG_NOT_MOUNTED·AWS_CONFIG_UNREADABLE·PROFILE_NOT_IN_CONFIG·NO_CACHED_SIGN_IN, 로컬 설정이
            쓸 만해 보이면 None)
    """
    out: dict = {"config_present": False, "credentials_present": False, "profiles": [],
                 "requested_profile": (profile or "").strip() or None, "sso_cache_entries": 0,
                 "home_readable": None, "reason": None}
    try:
        import os
        from pathlib import Path

        import botocore.session

        # 일부러 boto3 세션이 아니라 botocore를 쓴다: AWS_PROFILE이 없는 프로필을 가리키면 boto3 세션을 만들 때
        # ProfileNotFound가 나는데, 이 함수는 그 상태를 알리려고 있지 거기에 걸리려고 있지 않다
        session = botocore.session.get_session()
        config_file = Path(os.path.expanduser(session.get_config_variable("config_file") or ""))
        creds_file = Path(os.path.expanduser(session.get_config_variable("credentials_file") or ""))
        out["config_present"] = config_file.is_file()
        out["credentials_present"] = creds_file.is_file()
        out["profiles"] = sorted(session.full_config.get("profiles", {}))
        cache = config_file.parent / "sso" / "cache"
        out["sso_cache_entries"] = len(list(cache.glob("*.json"))) if cache.is_dir() else 0
        # 있는데 나열할 수 없는 디렉터리는 uid 불일치다
        home = config_file.parent
        if home.is_dir():
            try:
                next(home.iterdir(), None)
                out["home_readable"] = True
            except PermissionError:
                logger.debug("local_credential_sources: operation could not complete", exc_info=True, extra=STACK_ONLY)
                out["home_readable"] = False
    except Exception as exc:  # 진단이 실패의 원인이 되면 안 된다
        logger.debug("local_credential_sources: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return out
    if out["home_readable"] is False:
        out["reason"] = "AWS_CONFIG_UNREADABLE"
    elif not out["config_present"] and not out["credentials_present"]:
        # 아무것도 없다: Compose에서는 AWS_CONFIG_DIR bind mount를 설정하지 않은 경우다
        out["reason"] = "AWS_CONFIG_NOT_MOUNTED"
    elif out["requested_profile"] and out["requested_profile"] not in out["profiles"]:
        out["reason"] = "PROFILE_NOT_IN_CONFIG"
    elif not out["sso_cache_entries"] and not out["credentials_present"]:
        out["reason"] = "NO_CACHED_SIGN_IN"
    return out


def local_sso_session() -> dict:
    """
    활성 AWS CLI 프로필의 Identity Center 세션: 리전·시작 URL·이름

    각각 없을 수 있다. 값은 프로필 자신의 ``sso_region``·``sso_start_url`` 키를 먼저, 그다음 그 프로필이 가리키는
    ``sso-session`` 블록에서 읽는다. 형식이 맞는 리전이나 https URL이 아니면 알리지 않고 버린다: 관리자가 승인한 값과
    비교하므로 잘못된 설정은 일치 범위를 좁혀야지 넓히면 안 된다.

    Returns:
        dict: region·start_url·session_name (없으면 None)
    """
    out: dict = {"region": None, "start_url": None, "session_name": None}
    try:
        import boto3

        session = boto3.Session()._session
        scoped = session.get_scoped_config() or {}
        region, start_url = scoped.get("sso_region"), scoped.get("sso_start_url")
        name = scoped.get("sso_session")
        if name:
            block = session.full_config.get("sso_sessions", {}).get(name) or {}
            region = region or block.get("sso_region")
            start_url = start_url or block.get("sso_start_url")
            out["session_name"] = str(name)
        if isinstance(region, str) and REGION.fullmatch(region):
            out["region"] = region
        if isinstance(start_url, str) and _START_URL.fullmatch(start_url.strip()):
            out["start_url"] = start_url.strip()
    except Exception as exc:  # CLI 설정이 없는 것도 정상 상태다
        logger.debug("local_sso_session: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return {"region": None, "start_url": None, "session_name": None}
    return out


def local_sso_region() -> str | None:
    """
    활성 AWS CLI 프로필이 가리키는 Identity Center 리전

    Returns:
        str | None: 리전, 없으면 None
    """
    return local_sso_session()["region"]


def server_workload_source(session=None) -> str | None:
    """
    사람의 로그인과 무관하다고 증명할 수 있는 SDK 자격증명 갱신 경로

    이 함수 밖으로는 고정된 원본 이름만 나가며 자격증명 재료나 프로필 내용은 나가지 않는다. Roles Anywhere는 운영자가
    고정한 예산 안의 브리지로만 알아보며, 임의의 credential_process는 받지 않는다.

    Args:
        session: boto3 세션 (없으면 기본 세션)

    Returns:
        str | None: 'iam-role'·'container-role'·'assume-role-with-web-identity'·'roles-anywhere', 증명할 수 없으면 None
    """
    try:
        if session is None:
            import boto3

            session = boto3.Session()
        method = getattr(session.get_credentials(), "method", None)
        supported = {"iam-role", "container-role", "assume-role-with-web-identity"}
        if method in supported:
            return method
        if method not in {"assume-role", "custom-process"}:
            return None
        profiles = session._session.full_config.get("profiles", {})
        profile, seen = session.profile_name, set()
        for _ in range(AWS_IDENTITY_ROLE_MAX_PAGES):
            if profile in seen:
                return None
            seen.add(profile)
            config = profiles.get(profile, {})
            if any(k in config for k in ("sso_session", "sso_start_url", "aws_access_key_id", "mfa_serial")):
                return None
            if config.get("credential_process"):
                from cremore.engine.aws.roles_anywhere_engine import SOURCE, trusted_process

                return SOURCE if trusted_process(config["credential_process"]) else None
            if config.get("role_arn") and config.get("web_identity_token_file"):
                return "assume-role-with-web-identity"
            source = config.get("credential_source")
            if source in {"Ec2InstanceMetadata", "EcsContainer"}:
                return "iam-role" if source == "Ec2InstanceMetadata" else "container-role"
            profile = config.get("source_profile")
            if not profile:
                return None
    except Exception as exc:  # 출처를 모르면 무인 갱신이 된다고 내세우면 안 된다
        logger.debug("server_workload_source: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return None
    return None


def require_server_workload(identity):
    """
    무인 갱신되는 서버 워크로드 IAM 역할 신원인지 확인

    Args:
        identity: 신원 (kind·credential_source)

    Raises:
        OnboardingValueError: 서버 워크로드 IAM 역할이 아닐 때 (AWS_SERVER_WORKLOAD_IDENTITY_REQUIRED)
    """
    if identity.get("kind") != "IAM_ROLE" or identity.get("credential_source") not in {
            "iam-role", "container-role", "assume-role-with-web-identity", "roles-anywhere"}:
        from cremore.engine.aws.onboarding_contract_model import OnboardingValueError

        raise OnboardingValueError("AWS_SERVER_WORKLOAD_IDENTITY_REQUIRED")


def describe(sts, iam=None, *, sso_region: str | None = None, role_arn: str | None = None,
             sso_start_url: str | None = None) -> dict:
    """
    이 client들이 실행되는 신원을 확인하고 분류(예외를 올리지 않는다)

    Args:
        sts: STS client
        iam: 역할 경로를 찾을 IAM client (없으면 찾지 않음)
        sso_region: Identity Center 리전 (역할 경로에 리전이 없을 때 씀)
        role_arn: 운영자가 준 정확한 역할 ARN (iam:GetRole을 못 할 때, 없으면 Roles Anywhere 설정의 role_arn)
        sso_start_url: Identity Center 시작 URL

    Returns:
        dict: state(READY·LOGIN_REQUIRED·NO_CREDENTIALS·ERROR)·caller_arn·account_id·
            kind(ROOT·IAM_USER·IDENTITY_CENTER·IAM_ROLE·UNSUPPORTED)·match_key·principal_arn·trust·requires 등
    """
    try:
        caller = sts.get_caller_identity()
    except Exception as exc:  # 자격증명 실패는 모두 결과 상태로 알린다
        logger.debug("describe: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        state = "LOGIN_REQUIRED" if is_login_required(exc) else "ERROR"
        if error_code(exc) == "NoCredentialsError":
            state = "NO_CREDENTIALS"
        return {"state": state, "error_code": error_code(exc)}
    caller_arn = str(caller.get("Arn") or "")
    out = {"state": "READY", "caller_arn": caller_arn, "account_id": str(caller.get("Account") or ""),
           "kind": "UNSUPPORTED", "match_key": None, "principal_arn": None, "trust": None, "requires": None}

    if m := _ROOT.fullmatch(caller_arn):
        out.update(kind="ROOT", partition=m[1])
        return out
    if m := _USER.fullmatch(caller_arn):
        out.update(kind="IAM_USER", partition=m[1], principal_arn=caller_arn, match_key=f"user:{caller_arn}",
                   trust={"type": "IamUser", "principal_arn": caller_arn})
        return out
    m = _SESSION.fullmatch(caller_arn)
    if not m:
        return out
    partition, account, role_name = m[1], m[2], m[3]
    out["partition"] = partition
    looked_up = _role_arn(iam, role_name)

    if sso := _SSO_ROLE.fullmatch(role_name):
        permission_set = sso[1]
        region = None
        if looked_up and (path := _SSO_PATH.match(looked_up.split(":", 5)[5])):
            region = path[1] or "us-east-1"
        region = region or (sso_region if sso_region and REGION.fullmatch(sso_region) else None)
        out.update(kind="IDENTITY_CENTER", permission_set=permission_set,
                   match_key=f"identity-center:{partition}:{account}:{permission_set}")
        # 이 로그인이 온 디렉터리 인스턴스. match_key에는 넣지 않는다(실행 신원은 권한 세트만으로 식별된다). 같은
        # 프로필 이름이 다른 Identity Center 인스턴스를 가리키게 바뀔 수 있어서 SSO_PERMISSION_SET 계정을 여기에 고정한다
        if isinstance(sso_start_url, str) and _START_URL.fullmatch(sso_start_url.strip()):
            out["sso_start_url"] = sso_start_url.strip()
        if not region:
            out["requires"] = "IDENTITY_CENTER_REGION"
            return out
        # 신원 원본이 us-east-1에 있으면 AWS는 리전 구간을 뺀다
        segment = "" if region == "us-east-1" else f"{region}/"
        base = f"arn:{partition}:iam::{account}:role/aws-reserved/sso.amazonaws.com/{segment}AWSReservedSSO_{permission_set}_"
        out.update(sso_region=region, principal_arn=looked_up or f"{base}{sso[2]}",
                   trust={"type": "IdentityCenter", "account_id": account, "principal_pattern": base + "?" * 16})
        return out

    out.update(kind="IAM_ROLE", role_name=role_name, match_key=f"role:{partition}:{account}:{role_name}")
    exact = looked_up
    for candidate in (role_arn, None if exact or role_arn else _roles_anywhere_role()):
        given = _ROLE.fullmatch(candidate.strip()) if isinstance(candidate, str) else None
        if not exact and given and given[1] == partition and given[2] == account and given[3] == role_name:
            exact = candidate.strip()
    if not exact:
        out["requires"] = "ROLE_ARN"
        return out
    out.update(principal_arn=exact, trust={"type": "IamRole", "principal_arn": exact})
    return out


def _roles_anywhere_role() -> str | None:
    """Roles Anywhere 브리지 설정(AWS_ROLES_ANYWHERE_CONFIG)의 role_arn, 설정이 없거나 읽지 못하면 None

    운영자가 마운트한 설정이며 세션의 계정·역할 이름과 같을 때만 쓴다(describe가 맞춰 본다).
    """
    from cremore.config import roles_anywhere_config_path
    from cremore.engine.aws.roles_anywhere_engine import targets

    path = roles_anywhere_config_path()
    return targets(path)["role_arn"] if path else None


def _role_arn(iam, role_name: str) -> str | None:
    """iam:GetRole로 찾은 역할의 실제 ARN(경로 포함), 못 찾으면 None"""
    if iam is None:
        return None
    try:
        return str(iam.get_role(RoleName=role_name)["Role"]["Arn"])
    except Exception as exc:  # iam:GetRole이 없는 것은 예상된 일이다. 호출자가 대신할 값을 쓴다
        logger.debug("_role_arn: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return None


def approvable(identity: dict) -> str | None:
    """
    이 신원을 스캐너 신원으로 승인할 수 없는 이유

    Args:
        identity: describe 결과

    Returns:
        str | None: 이유 코드 (예: 'ROOT_CREDENTIALS_REFUSED', 'ROLE_ARN_REQUIRED'), 승인할 수 있으면 None
    """
    if identity.get("state") != "READY":
        return identity.get("state") or "UNKNOWN"
    if identity.get("kind") == "ROOT":
        return "ROOT_CREDENTIALS_REFUSED"
    if identity.get("kind") not in SUPPORTED:
        return "UNSUPPORTED_IDENTITY"
    if identity.get("requires"):
        return f"{identity['requires']}_REQUIRED"
    return None


# 연동 기능 -> deploy/cloudformation/member-account-role.yaml의 켜는 매개변수
FEATURE_FLAGS = {"inventory": "EnableInventory", "exposure": "EnableExposure"}


def stack_parameters(trust: dict, *, target_account: str, external_id: str, role_name: str,
                     features=None, options=None) -> dict:
    """
    deploy/cloudformation/member-account-role.yaml 스택 파라미터

    Args:
        trust: 승인 신원의 신뢰 (type IdentityCenter·IamRole·IamUser)
        target_account: 대상 계정 ID
        external_id: 계정의 ExternalId
        role_name: 구성원 스캐너 역할 이름
        features: 고른 기능 (없으면 inventory·exposure)
        options: 기능 선택 (inventory.creator → EnableCreatorLookup, exposure.server_scan → EnableServerScan,
            exposure.s3_scan False → EnableS3Scan=false)

    Returns:
        dict: TargetAccountId·MemberScannerRoleName·ExternalId와 신뢰 파라미터, 고른 기능의 Enable*
    """
    flags = FEATURE_FLAGS
    selected = {"inventory", "exposure"} if features is None else set(features)
    options = options or {}
    return {
        "TargetAccountId": target_account,
        "MemberScannerRoleName": role_name,
        "ExternalId": external_id,
        **_trust_parameters(trust),
        **{flag: "true" for feature, flag in flags.items() if feature in selected},
        **({"EnableCreatorLookup": "true"} if (options.get("inventory") or {}).get("creator") else {}),
        # 따로 켜는 EC2 서버 안 키 검사(노출 탐지의 선택): 서버 검사 역할·고정 문서·출력 버킷
        **({"EnableServerScan": "true"} if "exposure" in selected and (options.get("exposure") or {}).get("server_scan") else {}),
        # S3 검사를 끈 노출 탐지(EC2 서버만): 고객 버킷 읽기 권한을 빼는 스위치(템플릿 기본은 켬)
        **({"EnableS3Scan": "false"} if "exposure" in selected and (options.get("exposure") or {}).get("s3_scan") is False else {}),
    }


def _trust_parameters(trust: dict) -> dict:
    """신뢰 종류에 맞는 TrustedPrincipal* 스택 파라미터"""
    kind = trust["type"]
    if kind == "IdentityCenter":
        return {"TrustedPrincipalType": kind, "IdentityCenterAccountId": trust["account_id"],
                "TrustedPrincipalPattern": trust["principal_pattern"]}
    if kind == "IamRole":
        return {"CollectorBaseRoleArn": trust["principal_arn"]}
    return {"TrustedPrincipalType": kind, "TrustedPrincipalArn": trust["principal_arn"]}


def cli_command(params: dict, *, region: str, template_file: str, stack_name: str) -> str:
    """
    bash·zsh·PowerShell에서 모두 유효한 한 줄 배포 명령(작은따옴표로 ``?``를 글자 그대로 둔다)

    Args:
        params: 스택 파라미터
        region: 배포 리전
        template_file: 템플릿 파일 이름 (예: 'member-account-role.yaml')
        stack_name: 스택 이름

    Returns:
        str: aws cloudformation deploy 명령
    """
    overrides = " ".join(f"'{key}={value}'" for key, value in params.items())
    return (f"aws cloudformation deploy --region {region} --stack-name {stack_name} "
            f"--template-file {template_file} --capabilities CAPABILITY_NAMED_IAM "
            f"--parameter-overrides {overrides}")


def hub_policy(partition: str, role_name: str, *, accounts=(), organizations=()) -> dict:
    """
    승인 신원의 최소 권한 정책

    이 이름의 구성원 역할만 위임받게 한다. 등록된 계정이 모두 속한 조직이 있으면 그 조직으로(``aws:ResourceOrgID``,
    조직 동기화로 새로 생긴 계정도 덮는다), 아니면 등록된 계정으로(``aws:ResourceAccount``, security-account.yaml의
    MemberAccountIds와 같다) 제한한다. 계정을 등록하기 전에는 역할 이름만으로 제한하며, 구성원 역할의 신뢰는 여전히
    CreMore 신원과 그 계정의 ExternalId를 요구한다.

    Args:
        partition: AWS 파티션
        role_name: 구성원 스캐너 역할 이름
        accounts: 등록된 계정 ID
        organizations: 등록된 계정의 조직 ID

    Returns:
        dict: IAM 정책 문서
    """
    statement = {
        "Sid": "AssumeCreMoreScannerRoles",
        "Effect": "Allow",
        "Action": "sts:AssumeRole",
        "Resource": f"arn:{partition}:iam::*:role/{role_name}",
    }
    if organizations:
        statement["Condition"] = {"StringEquals": {"aws:ResourceOrgID": sorted(set(organizations))}}
    elif accounts:
        statement["Condition"] = {"StringEquals": {"aws:ResourceAccount": sorted(set(accounts))}}
    return {"Version": "2012-10-17", "Statement": [statement]}


# CreMore가 계정 안에서 하는 읽기 전용 작업. 구성원 역할 템플릿(deploy/cloudformation/member-account-role.yaml)과 SDK
# 허용 목록(cremore/engine/aws/readonly_operation_checker.py)에 맞춰 둔다. iam:UpdateAccessKey는 일부러 뺀다
SCANNER_ACTIONS = (
    "sts:GetCallerIdentity",
    "s3:ListAllMyBuckets", "s3:ListBucket", "s3:ListBucketVersions",
    "s3:GetObject", "s3:GetObjectVersion", "s3:GetObjectTagging",
    "s3:GetBucketLocation", "s3:GetBucketTagging", "s3:GetBucketVersioning",
    "s3:GetBucketPolicyStatus", "s3:GetBucketPublicAccessBlock",
    # 자격증명이 발견된 곳을 누가 읽을 수 있는지(cremore.engine.aws.s3_policy_context_engine)
    "s3:GetBucketPolicy", "s3:GetBucketAcl", "s3:GetObjectAcl",
    # 버킷 전체 나열을 키 구간으로 나눌 인벤토리 보고서 찾기(없어도 검사는 나열 하나로 된다)
    "s3:GetInventoryConfiguration",
    # 권한 확인이 버킷 기본 암호화의 고객 관리 KMS 키를 찾아 스택 명령에 싣는다(없어도 검사는 된다)
    "s3:GetEncryptionConfiguration",
    "iam:GetUser", "iam:ListUsers", "iam:ListUserTags", "iam:ListAccessKeys",
    "iam:GetAccessKeyLastUsed", "iam:GenerateCredentialReport", "iam:GetCredentialReport",
    "iam:ListSSHPublicKeys", "iam:GetSSHPublicKey", "iam:ListSigningCertificates",
    "iam:ListUserPolicies", "iam:GetUserPolicy", "iam:ListAttachedUserPolicies",
    "iam:ListGroupsForUser", "iam:ListGroupPolicies", "iam:GetGroupPolicy", "iam:ListAttachedGroupPolicies",
    "iam:GetRole", "iam:ListRolePolicies", "iam:GetRolePolicy", "iam:ListAttachedRolePolicies",
    "iam:GetPolicy", "iam:GetPolicyVersion",
    "iam:SimulatePrincipalPolicy",
    "cloudtrail:LookupEvents", "ec2:DescribeRegions",
    # 연결이 가리키는 비밀 하나의 메타데이터와 비밀 정책(cremore.engine.aws.investigation)
    "secretsmanager:DescribeSecret", "secretsmanager:ListSecretVersionIds", "secretsmanager:GetResourcePolicy",
    # 키 정책이 IAM 정책의 키 사용 허용을 허락하는지(cremore.engine.aws.investigation.potential_access_engine)
    "kms:GetKeyPolicy",
    # IAM 연결에서 켰을 때만 도는 인벤토리(resource_inventories·access_key_owner_lookup): 메타데이터·공개키·인증서만,
    # 소유자 조회는 키 ID만. 서비스 키 값은 여기 없다: 템플릿은 EnableServiceKeyValueRead(기본 true)로,
    # 서버 권한·권한 세트 방식은 permission_set_policy가 따로 준다
    "iam:ListServerCertificates", "iam:GetServerCertificate", "sts:GetAccessKeyInfo",
    "rolesanywhere:ListTrustAnchors", "rolesanywhere:ListProfiles", "rolesanywhere:ListCrls",
    "rolesanywhere:ListSubjects", "rolesanywhere:GetSubject",
    "ec2:DescribeKeyPairs", "cloudfront:ListPublicKeys",
    "iot:ListCertificates", "iot:DescribeCertificate", "acm:ListCertificates", "acm:GetCertificate",
)


def permission_set_policy(partition: str = "aws") -> dict:
    """
    SSO_PERMISSION_SET 접근에 IAM Identity Center 권한 세트가 필요로 하는 정책(현재 서버 권한 방식도 같은 정책)

    이 접근 방식에 ``hub_policy``는 맞지 않는다: 위임받는 것이 없으므로 ``sts:AssumeRole``은 쓸모가 없고, 그것만 가진
    권한 세트는 첫 객체 읽기에서 실패한다. 여기서는 권한 세트가 *곧* 각 계정의 접근이므로 읽기 전용 작업 자체를 담는다.

    선택 조사도 넣는다. 관리자가 나중에 켤 수 있는 대시보드 스위치이기 때문이다. CreMore는 스위치가 꺼 둔 것을 부르지
    않으며, 어느 쪽이든 SDK 허용 목록이 이 집합 밖의 작업을 거절한다.

    발급 목록 수집의 비밀값 대조(기본 켬)가 읽는 서비스 키 값(API Gateway·AppSync·Cognito·Amazon Location)은 템플릿의
    EnableServiceKeyValueRead와 같은 작업으로 준다. 이 방식에는 템플릿이 없기 때문이다. 키 값은 메모리에서 지문으로만 남는다.

    Args:
        partition: 승인한 신원의 AWS 파티션 (API Gateway 키 ARN에 쓴다)

    Returns:
        dict: IAM 정책 문서 (SCANNER_ACTIONS를 모든 리소스에, 서비스 키 값 읽기를 그 리소스에 허용)
    """
    return {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "CreMoreReadOnlyScanning",
            "Effect": "Allow",
            "Action": list(SCANNER_ACTIONS),
            "Resource": "*",
        }, {
            "Sid": "CreMoreServiceKeyValues",
            "Effect": "Allow",
            "Action": "apigateway:GET",
            "Resource": f"arn:{partition}:apigateway:*::/apikeys",
        }, {
            "Sid": "CreMoreServiceKeyLists",
            "Effect": "Allow",
            "Action": ["appsync:ListGraphqlApis", "appsync:ListApis", "appsync:ListApiKeys", "cognito-idp:ListUserPools",
                       "cognito-idp:ListUserPoolClients", "cognito-idp:DescribeUserPoolClient", "geo:ListKeys",
                       "geo:DescribeKey"],
            "Resource": "*",
        }],
    }


STACK_NAME = "cremore-scanner"


def console_host(partition: str, region: str) -> str:
    """
    파티션과 리전의 AWS 콘솔 호스트 이름

    Args:
        partition: AWS 파티션 (aws·aws-cn·aws-us-gov·aws-eusc)
        region: 리전 (예: 'us-east-1')

    Returns:
        str: 콘솔 호스트

    Examples:
        ("aws", "us-east-1") -> 'us-east-1.console.aws.amazon.com'
        ("aws-cn", "cn-north-1") -> 'cn-north-1.console.amazonaws.cn'
    """
    if partition == "aws-cn":
        return f"{region}.console.amazonaws.cn"
    if partition == "aws-us-gov":
        return f"{region}.console.amazonaws-us-gov.com"
    if partition == "aws-eusc":  # AWS European Sovereign Cloud (예: eusc-de-east-1.console.amazonaws-eusc.eu)
        return f"{region}.console.amazonaws-eusc.eu"
    return f"{region}.console.aws.amazon.com"


def quick_create_url(settings, approved: dict, params: dict) -> str:
    """
    AWS 문서의 형식(#/stacks/create/review)을 따르는 CloudFormation 빠른 생성 링크

    AWS는 Amazon S3에 있는 템플릿만 받는다.

    Args:
        settings: 설정 (aws_region·aws_onboarding_template_url)
        approved: 승인한 스캐너 신원 (partition으로 콘솔 호스트를 고른다)
        params: 스택 매개변수 (param_<이름>으로 붙인다)

    Returns:
        str: 콘솔의 빠른 생성 URL
    """

    region = settings.aws_region
    query = {"templateURL": settings.aws_onboarding_template_url, "stackName": STACK_NAME,
             **{f"param_{key}": value for key, value in params.items()}}
    host = console_host(approved.get("partition") or "aws", region)
    return (f"https://{host}/cloudformation/home?region={quote(region)}"
            f"#/stacks/create/review?{urlencode(query)}")
