"""
조사가 계정의 읽기 전용 AWS 세션을 얻는 유일한 곳

``AccountSessions.open(account_id, purpose)``는 부를 때마다 다시 평가한다.

1. 계정이 등록돼 있다 (아니면 ``ACCOUNT_NOT_CONNECTED``)
2. 목적에 승인된 신원이 있다 (아니면 ``IDENTITY_NOT_APPROVED``)
3. 계정을 그 목적으로 쓸 수 있다 (``cremore.engine.aws.account_access_checker.use_refusal``)
4. 이 프로세스가 지금 그 승인 신원으로 돈다 (``AWS_LOGIN_REQUIRED`` / ``AWS_IDENTITY_CHANGED``)
5. 세션이 정말 그 계정 안에 있다
    5-1. RUNTIME_IDENTITY는 실행 신원 자신의 계정인지 확인한다
    5-2. SSO_PERMISSION_SET은 Identity Center 인스턴스도 고정한다. 같은 프로필 이름이 다른 디렉터리를 가리키게
         바뀌면 같은 승인으로 다른 계정 묶음을 내주기 때문이다
    5-3. ROLE은 계정의 ExternalId로 목적의 구성원 역할을 위임받고, 위임된 ARN의 계정을 확인한다

캐시하는 것은 스캐너 자격증명뿐이며 키는 목적·계정·접근 방식·역할 또는 권한 세트·ExternalId·두 revision이다.
캐시가 있어도 위 확인은 부를 때마다 먼저 돈다. 스캐너 client는 읽기 전용으로 감싼다.
"""

from __future__ import annotations

import datetime as _dt
import logging
import re
from collections.abc import Callable
from dataclasses import dataclass

from cremore.config import (
    AWS_ASSUMED_SESSION_SECONDS,
    AWS_IDENTITY_PROBE_TTL_SECONDS,
    AWS_S3_MAX_ATTEMPTS,
)
from cremore.config import AWS_SESSION_CACHE_MARGIN as _CACHE_MARGIN
from cremore.engine.aws import account_access_checker as aws_access
from cremore.engine.aws.readonly_operation_checker import (
    INVENTORY_OPERATIONS,
    READ_OPERATIONS,
    ROOT_AUDIT_OPERATIONS,
    SERVER_SCAN_OPERATIONS,
    readonly_client,
)
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

_ACCOUNT_IN_ARN = re.compile(r"^arn:aws[a-z-]*:[a-z0-9-]+:[a-z0-9-]*:(\d{12}):")
ROLE_NAME = re.compile(r"[A-Za-z0-9+=,.@_-]{1,64}")
# 스캐너에서 서버 검사 역할로 연쇄 위임한 세션의 AccountSession.via(client는 SERVER_SCAN_OPERATIONS만)
SERVER_SCAN_ROLE = "SERVER_SCAN_ROLE"
ROOT_AUDIT = "ROOT_AUDIT"
ROOT_AUDIT_POLICY = "arn:aws:iam::aws:policy/root-task/IAMAuditRootUserCredentials"
ClientFactory = Callable[..., object]  # (purpose, service, region, creds[, endpoint]) — endpoint는 줄 때만 넘긴다
IdentityProbe = Callable[[str, bool], dict]  # (purpose, fresh) -> cremore.engine.aws.scanner_identity_engine.describe(...)


def account_of_arn(arn: str | None) -> str | None:
    """
    ARN에 든 12자리 계정 ID

    Args:
        arn: ARN (예: 'arn:aws:sts::123456789012:assumed-role/Scanner/cremore-scanner')

    Returns:
        str | None: 계정 ID, ARN이 계정을 담지 않으면 None

    Examples:
        arn:aws:iam::123456789012:role/R -> '123456789012'
        arn:aws:s3:::bucket -> None
    """
    match = _ACCOUNT_IN_ARN.match(arn or "")
    return match[1] if match else None


@dataclass
class AccountSession:
    """계정 하나의 읽기 전용 세션(목적·경로·임시 자격증명, 자격증명은 메모리에만 둔다)"""

    account_id: str
    purpose: str
    via: str  # ROLE | RUNTIME_IDENTITY | SSO_PERMISSION_SET | SERVER_SCAN_ROLE | ROOT_AUDIT
    credentials: dict | None
    _factory: ClientFactory
    # 이 세션을 허가한 "<access_revision>:<approval_revision>"
    pin: str = ""

    def client(self, service: str, region: str | None = None, *, operations=None, endpoint=None):
        """
        이 세션의 읽기 전용 client

        ROOT_AUDIT 세션은 iam의 고정 root 감사 작업만 허용한다.

        Args:
            service: AWS 서비스 이름 (예: 'iam')
            region: 리전 (없으면 client 생성기의 기본 리전)
            operations: 고정 READ·INVENTORY·ROOT_AUDIT 프로필 (없으면 READ). 임의 작업 집합은 거절한다.
            endpoint: S3 주소 인자(s3_endpoint_engine.client_options에서 region을 뺀 것 — 없으면 SDK 기본 주소)

        Returns:
            ReadOnlyClient: 허용 목록 밖의 호출을 막는 client

        Raises:
            ValueError: ROOT_AUDIT 세션으로 iam이 아닌 서비스를 열 때
        """
        if self.via == ROOT_AUDIT and service != "iam":
            raise ValueError("ROOT_AUDIT_SERVICE_DENIED")
        if self.via == SERVER_SCAN_ROLE:  # 목적이나 호출자가 무엇을 넘기든 서버 검사 client만
            return readonly_client(self._factory(self.purpose, service, region, self.credentials), service,
                                   SERVER_SCAN_OPERATIONS, self.account_id)
        if self.via != ROOT_AUDIT and operations is not None and not any(
                operations is profile for profile in (READ_OPERATIONS, INVENTORY_OPERATIONS, ROOT_AUDIT_OPERATIONS)):
            logger.warning("[!] AWS session refused an unknown operation profile")
            raise ValueError("AWS_OPERATION_PROFILE_DENIED")
        client = self._factory(self.purpose, service, region, self.credentials, *((endpoint,) if endpoint else ()))
        if self.via == ROOT_AUDIT:
            return readonly_client(client, service, {"iam": ROOT_AUDIT_OPERATIONS["iam"]})
        return readonly_client(client, service, operations) if operations else readonly_client(client, service)

    def access_key_id(self) -> str | None:
        """
        이 세션이 요청에 서명하는 액세스 키 ID (비밀이 아닌 절반)

        위임받은 자격증명이 없으면(RUNTIME_IDENTITY) boto3_client_factory처럼 기본 자격증명 체인에서 읽는다.

        Returns:
            str | None: 키 ID (자격증명을 찾지 못하면 None)
        """
        if self.credentials:
            return self.credentials.get("AccessKeyId")
        import boto3

        found = boto3.Session().get_credentials()
        return found.get_frozen_credentials().access_key if found else None

    def evidence(self) -> dict:
        """
        이 세션으로 모은 것에 함께 남기는 근거

        Returns:
            dict: collected_account_id·collected_via
        """
        return {"collected_account_id": self.account_id, "collected_via": self.via}


class AccountSessions:
    """계정별 읽기 전용 AWS 세션을 여는 곳(확인은 매번, 스캐너 자격증명은 만료 전까지 캐시)"""

    def __init__(self, repo, settings, *, client_factory: ClientFactory, identity: IdentityProbe,
                 now: Callable[[], _dt.datetime] | None = None) -> None:
        self.repo, self.settings = repo, settings
        self.client_factory, self.identity = client_factory, identity
        self.now = now or (lambda: _dt.datetime.now(_dt.UTC))
        self._cache: dict[tuple, dict] = {}

    def _account(self, account_id: str):
        return next((a for a in self.repo.list_aws_accounts() if a.account_id == account_id), None)

    def refusal(self, account_id: str | None, purpose: str, *, fresh: bool = False) -> tuple[str | None, object, dict | None]:
        """
        계정을 지금 이 목적으로 열 수 없는 이유와 그 계정·승인 신원

        신원 조회 말고는 AWS를 부르지 않는다.

        Args:
            account_id: AWS 계정 ID (12자리, 없으면 ACCOUNT_OWNER_UNKNOWN)
            purpose: 목적 (예: 'scanner')
            fresh: True면 캐시를 건너뛰고 신원을 다시 조회

        Returns:
            tuple: (거절 코드 또는 None, 계정 행 또는 None, 승인 신원 또는 None)
        """
        if not account_id:
            return "ACCOUNT_OWNER_UNKNOWN", None, None
        # 1. 등록된 계정
        account = self._account(account_id)
        if account is None:
            return "ACCOUNT_NOT_CONNECTED", None, None
        # 2. 승인된 신원
        approved = aws_access.approval(self.repo, purpose)
        if approved is None:
            return "IDENTITY_NOT_APPROVED", account, None
        # 3. 목적에 쓸 수 있는 계정
        if code := aws_access.use_refusal(account, purpose, approved):
            return code, account, approved
        # 4. 이 프로세스가 지금 승인 신원으로 도는지
        current = self.identity(purpose, fresh)
        if current.get("state") in ("LOGIN_REQUIRED", "NO_CREDENTIALS"):
            return "AWS_LOGIN_REQUIRED", account, approved
        if current.get("state") != "READY":
            return "AWS_IDENTITY_UNAVAILABLE", account, approved
        if approved.get("match_key"):
            matches = current.get("match_key") == approved["match_key"]
        else:  # match_key가 없는 예전 승인: 정확한 역할 ARN
            matches = current.get("principal_arn") == approved.get("principal_arn")
        if not matches:
            return "AWS_IDENTITY_CHANGED", account, approved
        # 5. 세션이 그 계정 안에 있는지 (ROLE은 위임할 때 assume_role_credentials가 확인)
        if account.access == aws_access.RUNTIME_IDENTITY and current.get("account_id") != account.account_id:
            return "ACCOUNT_MISMATCH", account, approved
        if account.access == aws_access.SSO_PERMISSION_SET:
            if not account.sso_role_name:
                return "ACCESS_NOT_CONFIGURED", account, approved
            # match_key는 CreMore가 실행되는 권한 세트만 증명하고, 어느 디렉터리가 다른 계정을 내주는지는
            # 말해 주지 않는다. 그래서 디렉터리를 따로 고정한다
            approved_url = approved.get("sso_start_url")
            if not approved_url:
                return "AWS_SSO_SESSION_UNKNOWN", account, approved
            if current.get("sso_start_url") != approved_url:
                return "AWS_SSO_SESSION_CHANGED", account, approved
        return None, account, approved

    def open(self, account_id: str | None, purpose: str) -> AccountSession:
        """
        계정의 읽기 전용 세션을 엶

        부를 때마다 모듈 설명의 확인을 다시 한다.

        Args:
            account_id: AWS 계정 ID (12자리)
            purpose: 목적 (예: 'scanner')

        Returns:
            AccountSession: 그 계정의 세션

        Raises:
            AccessBlockedError: 확인을 하나라도 통과하지 못할 때 (코드는 refusal과 같다)
        """
        return self._open(account_id, purpose)[0]

    def server_scanner(self, account_id: str | None, label: str) -> AccountSession:
        """
        스캐너 세션에서 위임받은 이 계정의 서버 검사 역할 세션(따로 켜는 EC2 서버 안 키 검사)

        스캐너 세션을 ``open``과 같은 확인으로 먼저 열고, 구성원 역할(ROLE) 접근만 연쇄하며, 캐시하지
        않는다(900초). 역할 이름은 계정 역할 스택의 고정 이름이다.

        Args:
            account_id: AWS 계정 ID (12자리)
            label: RoleSessionName에 넣는 실행 이름('cremore-server-<label>', 64자까지)

        Returns:
            AccountSession: via가 SERVER_SCAN_ROLE인 세션 (client는 SERVER_SCAN_OPERATIONS만)

        Raises:
            AccessBlockedError: 스캐너 세션을 열 수 없거나, ROLE 접근이 아니거나(SERVER_SCAN_NEEDS_ROLE_ACCESS), 위임이
                거절될 때(SERVER_SCAN_ASSUME_DENIED)
        """
        from cremore.config import AWS_SERVER_SCAN_ROLE

        scanner, account = self._open(account_id, aws_access.SCANNER, role_only=True)
        role_arn = value_reader_arn(account.scanner_role_arn, account.account_id, AWS_SERVER_SCAN_ROLE)
        return chain_server_scanner(scanner, role_arn, account.external_id, label,
                                    region=getattr(self.settings, "aws_region", None), now=self.now)

    def _open(self, account_id: str | None, purpose: str, *, role_only: bool = False) -> tuple[AccountSession, object]:
        """refusal을 통과한 계정의 세션과 계정 행(스캐너 자격증명은 만료 여유 전까지 캐시)"""
        code, account, approved = self.refusal(account_id, purpose)
        if code:
            logger.warning("[!] AWS account session refused: %s", code)
            raise aws_access.AccessBlockedError(code)
        if role_only and account.access != aws_access.ROLE:
            # 무엇이든 발급·캐시하기 전에 거절한다. 서버 검사 역할은 구성원 스캐너 역할만 신뢰한다
            raise aws_access.AccessBlockedError("SERVER_SCAN_NEEDS_ROLE_ACCESS")
        pin = aws_access.validation_key(account, purpose, approved["revision"])
        if account.access == aws_access.RUNTIME_IDENTITY:
            return AccountSession(account.account_id, purpose, aws_access.RUNTIME_IDENTITY, None, self.client_factory,
                                  pin), account
        via = aws_access.SSO_PERMISSION_SET if account.access == aws_access.SSO_PERMISSION_SET else aws_access.ROLE
        if via == aws_access.SSO_PERMISSION_SET:
            role, external_id = account.sso_role_name, None
        else:
            role = account.scanner_role_arn
            external_id = account.external_id
        # 권한 세트는 캐시 키에서 역할 ARN 자리를 쓴다. 두 접근 방식은 같은 승인 revision을 키로 만료·교체를 함께 쓴다
        key = (purpose, str(account.id), account.access, role, external_id,
               aws_access.access_revision(account, purpose), approved["revision"])
        cached = self._cache.get(key)
        if cached is None or cached["Expiration"] - _CACHE_MARGIN <= self.now():
            cached = (self._vend(account, purpose, approved) if via == aws_access.SSO_PERMISSION_SET
                      else self._assume(account, purpose, role))
            self._cache = {k: v for k, v in self._cache.items() if k[:2] != key[:2]}
            self._cache[key] = cached
        return AccountSession(account.account_id, purpose, via, cached, self.client_factory, pin), account

    def _vend(self, account, purpose: str, approved: dict) -> dict:
        """
        이 계정 권한 세트의 Identity Center 자격증명

        여기서는 계정을 증명하지 않는다. ``refusal``이 이미 했고, 저장된 확인 결과가 발급된 역할이 정말 그 계정에
        있음을 증명했다. 계정이 다른 자격증명이었다면 그 확인에서 먼저 실패했을 것이다.
        """
        from cremore.engine.aws import sso_assignment_engine as aws_sso
        from cremore.engine.aws.scanner_identity_engine import (
            AwsLoginRequiredError,
            is_login_required,
        )

        try:
            region = aws_sso.region_for(approved)
            token = aws_sso.access_token()
            sso = self.client_factory(purpose, "sso", region, None)
            return aws_sso.role_credentials(sso, token, account.account_id, account.sso_role_name, now=self.now)
        except AwsLoginRequiredError:
            raise
        except aws_sso.SsoRegionUnknownError as exc:
            logger.debug("_vend: operation could not complete", exc_info=True, extra=STACK_ONLY)
            raise aws_access.AccessBlockedError("IDENTITY_CENTER_REGION_REQUIRED") from exc
        except aws_sso.SsoCacheNotWritableError as exc:
            # 할당은 정상이고 토큰 캐시를 다시 쓸 수 없을 뿐이다
            logger.debug("_vend: operation could not complete", exc_info=True, extra=STACK_ONLY)
            raise aws_access.AccessBlockedError("SSO_CACHE_NOT_WRITABLE") from exc
        except aws_sso.SsoRoleUnavailableError as exc:
            logger.debug("_vend: operation could not complete", exc_info=True, extra=STACK_ONLY)
            raise aws_access.AccessBlockedError("SSO_ROLE_NOT_ASSIGNED") from exc
        except Exception as exc:  # SDK 실패는 안전한 코드로 알린다
            logger.warning("_vend: operation could not complete", exc_info=True, extra=STACK_ONLY)
            if is_login_required(exc):
                raise AwsLoginRequiredError() from exc
            raise aws_access.AccessBlockedError("SSO_ROLE_NOT_ASSIGNED") from exc

    def _assume(self, account, purpose: str, role_arn: str) -> dict:
        sts = self.client_factory(purpose, "sts", getattr(self.settings, "aws_region", None), None)
        return assume_role_credentials(sts, account.account_id, role_arn, account.external_id, purpose, now=self.now)


def value_reader_arn(scanner_role_arn: str | None, account_id: str, role_name: str) -> str:
    """
    스캐너 역할과 같은 파티션에 있는 계정의 다른 역할(서버 검사 역할) ARN

    Args:
        scanner_role_arn: 계정의 스캐너 역할 ARN
        account_id: AWS 계정 ID (12자리)
        role_name: 역할 이름

    Returns:
        str: 역할 ARN

    Raises:
        AccessBlockedError: 스캐너 역할이 없거나 역할 이름이 IAM 역할 이름 형식이 아닐 때

    Examples:
        ('arn:aws:iam::123456789012:role/Scanner', '123456789012', 'Reader') -> 'arn:aws:iam::123456789012:role/Reader'
    """
    if not scanner_role_arn or not ROLE_NAME.fullmatch(role_name or ""):
        raise aws_access.AccessBlockedError("VALUE_READER_ROLE_INVALID")
    return f"arn:{scanner_role_arn.split(':')[1]}:iam::{account_id}:role/{role_name}"


def chain_server_scanner(scanner: AccountSession, role_arn: str, external_id, label: str, *, region, now) -> AccountSession:
    """
    ``scanner`` 자격증명과 계정의 ExternalId로 서버 검사 역할(CreMoreServerScan)을 위임받음 — 등록된 계정의 수집·확인과
    등록 전 초안의 확인이 함께 쓴다

    Args:
        scanner: ROLE 접근으로 연 스캐너 세션
        role_arn: 서버 검사 역할 ARN
        external_id: 계정의 ExternalId
        label: RoleSessionName에 넣는 이름('cremore-server-<label>', 64자까지)
        region: STS 리전
        now: 현재 시각 함수

    Returns:
        AccountSession: via가 SERVER_SCAN_ROLE인 세션 (client는 그 계정 기준 SERVER_SCAN_OPERATIONS만)

    Raises:
        AccessBlockedError: 스캐너 ROLE 세션이 아니거나(SERVER_SCAN_NEEDS_ROLE_ACCESS) 위임이 거절될 때(SERVER_SCAN_ASSUME_DENIED)
    """
    if scanner.purpose != aws_access.SCANNER or scanner.via != aws_access.ROLE:
        raise aws_access.AccessBlockedError("SERVER_SCAN_NEEDS_ROLE_ACCESS")
    creds = assume_role_credentials(scanner.client("sts", region), scanner.account_id, role_arn, external_id,
                                    scanner.purpose, now=now, session_name=f"cremore-server-{label}"[:64],
                                    denied="SERVER_SCAN_ASSUME_DENIED")
    return AccountSession(scanner.account_id, scanner.purpose, SERVER_SCAN_ROLE, creds, scanner._factory, scanner.pin)


def assume_root_audit(admin: AccountSession, target: str, region: str, *, request, now) -> AccountSession:
    """
    캐시하지 않는 고정 정책 root 감사 세션

    ``request``가 실행의 예산과 승인을 예약·재확인한 뒤 AssumeRoot를 부른다.

    Args:
        admin: 관리 계정의 스캐너 세션 (ROLE·RUNTIME_IDENTITY·SSO_PERMISSION_SET)
        target: root 감사할 구성원 계정 ID (12자리, admin 계정과 달라야 함)
        region: STS 리전 (예: 'us-east-1', 중국 리전 제외)
        request: 예산·승인을 확인하며 호출을 실행하는 함수
        now: 현재 시각 함수

    Returns:
        AccountSession: target 계정의 ROOT_AUDIT 세션 (iam의 고정 root 감사 작업만, 900초)

    Raises:
        AccessBlockedError: 범위가 잘못됐을 때 (ROOT_AUDIT_SCOPE_INVALID)
        ValueError: 응답의 만료 시각이나 자격증명 모양이 잘못됐을 때
    """
    from cremore.engine.aws.readonly_operation_checker import ROOT_AUDIT_OPERATIONS

    if (admin.purpose != aws_access.SCANNER
            or admin.via not in (aws_access.ROLE, aws_access.RUNTIME_IDENTITY, aws_access.SSO_PERMISSION_SET)
            or not re.fullmatch(r"[0-9]{12}", target or "") or target == admin.account_id
            or not re.fullmatch(r"[a-z]{2}-[a-z]+-[0-9]+", region or "") or region.startswith("cn-")):
        raise aws_access.AccessBlockedError("ROOT_AUDIT_SCOPE_INVALID")

    def assume():
        return admin.client("sts", region, operations=ROOT_AUDIT_OPERATIONS).assume_root(
            TargetPrincipal=target, TaskPolicyArn={"arn": ROOT_AUDIT_POLICY}, DurationSeconds=AWS_ASSUMED_SESSION_SECONDS)

    response = request(assume)
    raw = response["Credentials"]
    expiration = raw["Expiration"]
    received = now()
    if (not isinstance(expiration, _dt.datetime) or expiration.tzinfo is None
            or not received < expiration <= received + _dt.timedelta(seconds=AWS_ASSUMED_SESSION_SECONDS)):
        raise ValueError("INVALID_ROOT_EXPIRATION")
    if any(not isinstance(raw.get(key), str) or not raw[key]
           for key in ("AccessKeyId", "SecretAccessKey", "SessionToken")):
        raise ValueError("INVALID_ROOT_CREDENTIALS")
    creds = {key: raw[key] for key in ("AccessKeyId", "SecretAccessKey", "SessionToken", "Expiration")}
    return AccountSession(target, aws_access.SCANNER, ROOT_AUDIT, creds, admin._factory, admin.pin)


def assume_role_credentials(sts, account_id, role_arn, external_id, purpose, *, now, session_name=None,
                            denied="ASSUME_ROLE_DENIED"):
    """
    역할을 위임받고 위임된 ARN이 그 계정인지 확인(등록된 세션과 등록 전 초안이 함께 쓰는 읽기 전용 STS 증명)

    호출자가 먼저 스캐너 승인과 대상의 신뢰 설정을 확인해야 한다. 자격증명은 작업자 메모리에만 둔다.

    Args:
        sts: STS client
        account_id: 기대하는 AWS 계정 ID (12자리)
        role_arn: 위임받을 역할 ARN
        external_id: 계정의 ExternalId
        purpose: 목적 (기본 RoleSessionName 'cremore-<purpose>'에 씀)
        now: 현재 시각 함수
        session_name: RoleSessionName (없으면 'cremore-<purpose>')
        denied: 위임이 거절됐을 때 쓸 코드

    Returns:
        dict: AccessKeyId·SecretAccessKey·SessionToken·Expiration (응답에 만료 시각이 없으면 지금 + 900초)

    Raises:
        AwsLoginRequiredError: AWS 로그인이 필요할 때
        AccessBlockedError: 위임이 거절되거나(denied) 위임된 ARN의 계정이 다를 때(ACCOUNT_MISMATCH)
    """
    from cremore.engine.aws.scanner_identity_engine import AwsLoginRequiredError, is_login_required

    try:
        result = sts.assume_role(RoleArn=role_arn, RoleSessionName=session_name or f"cremore-{purpose}",
                                 DurationSeconds=AWS_ASSUMED_SESSION_SECONDS, ExternalId=external_id)
    except Exception as exc:  # 안전한 코드로 알린다
        logger.warning("assume_role_credentials: operation could not complete", exc_info=True, extra=STACK_ONLY)
        if is_login_required(exc):
            raise AwsLoginRequiredError() from exc
        logger.warning("[!] AWS role assumption refused: %s", denied)
        raise aws_access.AccessBlockedError(denied) from exc
    if account_of_arn((result.get("AssumedRoleUser") or {}).get("Arn")) != account_id:
        logger.warning("[!] AWS assumed role account did not match the approved account")
        raise aws_access.AccessBlockedError("ACCOUNT_MISMATCH")
    creds = result["Credentials"]
    expiration = creds.get("Expiration")
    if not isinstance(expiration, _dt.datetime):
        expiration = now() + _dt.timedelta(seconds=AWS_ASSUMED_SESSION_SECONDS)
    return {"AccessKeyId": creds["AccessKeyId"], "SecretAccessKey": creds["SecretAccessKey"],
            "SessionToken": creds["SessionToken"], "Expiration": expiration}


def boto3_client_factory(settings) -> ClientFactory:
    """
    목적의 기본 신원이나 위임받은 자격증명으로 boto3 client를 만드는 함수

    Args:
        settings: 설정 (기본 리전 aws_region)

    Returns:
        ClientFactory: (purpose, service, region, credentials[, endpoint]) -> boto3 client, 자격증명이 없으면 기본 신원.
            endpoint는 S3 주소(endpoint_url) 또는 주소 종류(use_fips_endpoint·use_dualstack_endpoint)
    """

    def factory(purpose: str, service: str, region: str | None, credentials: dict | None, endpoint: dict | None = None):
        import boto3

        if credentials:
            session = boto3.Session(aws_access_key_id=credentials["AccessKeyId"],
                                    aws_secret_access_key=credentials["SecretAccessKey"],
                                    aws_session_token=credentials["SessionToken"])
        else:
            session = boto3.Session()
        from botocore.config import Config

        from cremore.config import AWS_S3_READ_CONCURRENCY

        extra, options = {}, {}
        if service == "s3":
            # 루트의 읽기 스레드가 연결을 기다리지 않게 풀을 넉넉히, 503 SlowDown·쓰로틀은 지수 백오프로 다시 보낸다
            options = {"max_pool_connections": max(AWS_S3_READ_CONCURRENCY, 16) + 4,
                       "retries": {"mode": "standard", "max_attempts": AWS_S3_MAX_ATTEMPTS}}
        if endpoint and endpoint.get("endpoint_url"):
            extra["endpoint_url"] = endpoint["endpoint_url"]
        elif endpoint:
            options.update(use_fips_endpoint=endpoint.get("use_fips_endpoint") is True,
                           use_dualstack_endpoint=endpoint.get("use_dualstack_endpoint") is True)
        if options:
            extra["config"] = Config(**options)
        return session.client(service, region_name=region or settings.aws_region, **extra)

    return factory


def identity_probe(client_factory: ClientFactory, *, ttl_seconds: float = AWS_IDENTITY_PROBE_TTL_SECONDS) -> IdentityProbe:
    """
    목적별 기본 신원 조회 함수

    ``fresh``가 아니면 결과를 잠깐 캐시한다.

    Args:
        client_factory: client 생성기
        ttl_seconds: 캐시 유지 시간(초)

    Returns:
        IdentityProbe: (purpose, fresh) -> scanner_identity_engine.describe 결과,
            조회에 실패하면 {'state': 'ERROR', 'error_code': ...}
    """
    import time

    from cremore.engine.aws import scanner_identity_engine as aws_identity
    from cremore.utils.failure import error_code

    cache: dict[str, tuple[float, dict]] = {}

    def probe(purpose: str, fresh: bool) -> dict:
        now = time.monotonic()
        hit = cache.get(purpose)
        if not fresh and hit and now - hit[0] < ttl_seconds:
            return hit[1]
        try:
            local = aws_identity.local_sso_session()
            value = aws_identity.describe(readonly_client(client_factory(purpose, "sts", None, None), "sts"),
                                          readonly_client(client_factory(purpose, "iam", None, None), "iam"),
                                          sso_region=local["region"], sso_start_url=local["start_url"])
            if purpose == aws_access.SCANNER:
                value["credential_source"] = aws_identity.server_workload_source()
        except Exception as exc:  # SDK나 프로필이 없는 것도 결과 상태로 알린다
            logger.debug("identity_probe.probe: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            value = {"state": "ERROR", "error_code": error_code(exc)}
        cache[purpose] = (now, value)
        return value

    return probe
