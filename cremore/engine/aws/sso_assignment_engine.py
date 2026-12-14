"""
로그인 하나로 IAM Identity Center 할당을 통해 구성원 계정에 들어가는 방법

``ROLE`` 접근은 CreMore 자신의 CloudFormation이 넣은 역할을 위임받아 구성원 계정에 닿는다. ``SSO_PERMISSION_SET``은
Identity Center가 운영자 자신의 할당으로 이미 내주는 자격증명으로 닿으므로 배포하는 것이 없다: ``sso:ListAccounts``가
계정 목록이고 ``sso:GetRoleCredentials``가 들어가는 길이다.

이 선택은 일부러 좁게 한 것이다.

* 이 컴퓨터에 캐시된 대화형 ``aws sso login`` 토큰이 필요하다. 그 뒤 1시간짜리 액세스 토큰은 사람 없이 갱신되지만
  **쓸 수 있는** 캐시일 때만(botocore가 교체된 refresh 토큰까지 파일을 다시 쓴다), 그리고 client 등록이 만료될
  때까지(약 90일)만 된다. 그 뒤에는 사람이 다시 로그인해야 한다. 그래서 1인 운영(Docker Compose)에서만
  쓴다
* CreMore가 닿는 범위는 정확히 운영자 자신의 권한 세트이며 CreMore가 정의한 읽기 전용 역할이 아니다. 그래서
  ``cremore.engine.aws.readonly_operation_checker``가 계속 경계이고, 권한 세트가 실제로 가진 권한은 가정하지 않고 알린다
* 토큰은 수명이 짧아(보통 1시간) 만료되면 ``AWS_LOGIN_REQUIRED``로 알리고 AWS 작업은 역할과 똑같이 기다린다

STS 경로와 모양이 다른 두 가지를 여기서 맞춰, 호출자는 무엇이 자격증명을 만들었는지 몰라도 된다:
``sso:GetRoleCredentials``는 ``expiration``을 epoch **밀리초**로 알리고(``sts:AssumeRole``은 datetime), 자격증명 키가
camelCase다. 리전도 다르다: 토큰은 Identity Center 인스턴스가 있는 리전에서만 유효하고, 그 리전은 버킷을 읽는
``AWS_REGION``이 아닌 경우가 흔하다.
"""

from __future__ import annotations

import datetime as _dt
import errno
import logging
import re
from collections.abc import Callable

from cremore.config import AWS_SSO_FALLBACK_LIFETIME as _FALLBACK_LIFETIME
from cremore.engine.aws.scanner_identity_engine import AwsLoginRequiredError, is_login_required
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

# Identity Center가 예약 역할 이름에 넣는 권한 세트 이름: AWS 문서의 권한 세트 문자 집합과 32자 한도
PERMISSION_SET = re.compile(r"^[A-Za-z0-9+=,.@_-]{1,32}$")


class SsoRoleUnavailableError(Exception):
    """Identity Center가 이 (계정, 권한 세트) 쌍의 자격증명을 내주지 않음"""

    code = "SSO_ROLE_NOT_ASSIGNED"


class SsoRegionUnknownError(Exception):
    """Identity Center 리전을 몰라 ``sso`` client를 만들 수 없음"""

    code = "IDENTITY_CENTER_REGION_REQUIRED"


class SsoCacheNotWritableError(Exception):
    """
    토큰 캐시에 쓸 수 없어 로그인을 갱신할 수 없음

    botocore는 1시간짜리 액세스 토큰을 갱신할 때마다 ``~/.aws/sso/cache``를 다시 쓰고, 교체된 refresh 토큰도 거기에
    저장한다. 그래서 읽기 전용 마운트(Kubernetes Secret, 읽기 전용 홈)는 갱신할 때가 되면 ``EROFS``로 실패한다. 이것은
    로그인 만료도 할당 철회도 아니므로 그 어느 쪽으로도 알리면 안 된다.
    """

    code = "SSO_CACHE_NOT_WRITABLE"


def access_token(profile: str = "") -> str:
    """
    활성 프로필의 ``sso-session``에 캐시된 Identity Center 토큰

    botocore가 캐시(``~/.aws/sso/cache``)를 맡고 세션이 유효한 동안 토큰을 갱신한다. 덕분에 호스트에서 새로 한
    ``aws sso login``이 다시 시작하지 않아도 실행 중인 컨테이너에 닿는다.

    Args:
        profile: AWS CLI 프로필 이름 (없으면 기본 프로필)

    Returns:
        str: 액세스 토큰

    Raises:
        AwsLoginRequiredError: 토큰이 없거나 만료됐을 때
        SsoCacheNotWritableError: 갱신할 캐시에 쓸 수 없을 때
    """
    import boto3
    import botocore.tokens

    try:
        session = boto3.Session(profile_name=profile) if profile else boto3.Session()
        # boto3는 botocore 세션을 비공개로 둔다. cremore.engine.aws.scanner_identity_engine도 같은 방식으로 읽는다
        token = botocore.tokens.create_token_resolver(session._session).load_token()
        value = token.get_frozen_token().token if token is not None else None
    except AwsLoginRequiredError:
        raise
    except OSError as exc:
        # 갱신은 캐시를 다시 쓰므로 읽기 전용이거나 쓸 수 없는 캐시는 여기서 멈춘다
        logger.debug("access_token: operation could not complete", exc_info=True, extra=STACK_ONLY)
        if exc.errno in (errno.EROFS, errno.EACCES, errno.EPERM):
            raise SsoCacheNotWritableError(str(exc)) from exc
        raise
    except Exception as exc:  # 만료되거나 없는 캐시도 결과 상태로 알린다
        logger.warning("access_token: operation could not complete", exc_info=True, extra=STACK_ONLY)
        if is_login_required(exc):
            raise AwsLoginRequiredError() from exc
        raise
    if not value:
        # 캐시된 토큰이 전혀 없다: 운영자가 로그인한 적이 없거나 지워졌다
        raise AwsLoginRequiredError()
    return str(value)


def region_for(approved: dict | None = None) -> str:
    """
    부를 Identity Center 리전: 승인 신원의 리전, 없으면 이 프로필의 리전

    승인 값이 우선이므로 로컬 설정을 고쳐 승인과 사용 사이에 CreMore를 다른 리전의 Identity Center로 조용히 옮길 수 없다.

    Args:
        approved: 승인 신원 (sso_region)

    Returns:
        str: 리전

    Raises:
        SsoRegionUnknownError: 어디에도 리전이 없을 때
    """
    from cremore.engine.aws import scanner_identity_engine as aws_identity

    region = (approved or {}).get("sso_region")
    if not isinstance(region, str) or not region:
        region = aws_identity.local_sso_region()
    if not region:
        raise SsoRegionUnknownError()
    return region


def client(region: str):
    """
    스캔 리전이 아니라 Identity Center 리전의 ``sso`` client

    Args:
        region: Identity Center 리전

    Returns:
        object: boto3 sso client

    Raises:
        SsoRegionUnknownError: 리전이 비었을 때
    """
    import boto3

    if not region:
        raise SsoRegionUnknownError()
    return boto3.Session().client("sso", region_name=region)


def role_credentials(sso, token: str, account_id: str, role_name: str,
                     now: Callable[[], _dt.datetime] | None = None) -> dict:
    """
    (계정, 권한 세트) 하나의 STS 모양 자격증명

    Args:
        sso: sso client
        token: Identity Center 액세스 토큰
        account_id: AWS 계정 ID
        role_name: 권한 세트 이름
        now: 현재 시각 함수 (만료 시각 정리에 씀)

    Returns:
        dict: AccessKeyId·SecretAccessKey·SessionToken·Expiration(datetime)

    Raises:
        AwsLoginRequiredError: 만료된 것이 로그인일 때
        SsoRoleUnavailableError: Identity Center가 그 쌍을 거절할 때(할당이 지워졌거나 처음부터 없었다)
    """
    clock = now or (lambda: _dt.datetime.now(_dt.UTC))
    try:
        payload = sso.get_role_credentials(accessToken=token, accountId=account_id, roleName=role_name)
    except AwsLoginRequiredError:
        raise
    except Exception as exc:  # 로그인 필요 또는 역할 없음으로 알린다
        logger.warning("role_credentials: operation could not complete", exc_info=True, extra=STACK_ONLY)
        if is_login_required(exc):
            raise AwsLoginRequiredError() from exc
        raise SsoRoleUnavailableError(f"{role_name} is not available in {account_id}") from exc
    creds = (payload or {}).get("roleCredentials") or {}
    key, secret, session = creds.get("accessKeyId"), creds.get("secretAccessKey"), creds.get("sessionToken")
    if not (key and secret and session):
        raise SsoRoleUnavailableError("Identity Center returned no usable credentials")
    return {"AccessKeyId": str(key), "SecretAccessKey": str(secret), "SessionToken": str(session),
            "Expiration": _expiry(creds.get("expiration"), clock)}


def _expiry(value, clock: Callable[[], _dt.datetime]) -> _dt.datetime:
    """여기서 ``expiration``은 STS가 돌려주는 datetime과 달리 epoch 밀리초다"""
    if isinstance(value, _dt.datetime):  # 대역(stub)이거나 앞으로 API가 바뀐 경우
        return value if value.tzinfo else value.replace(tzinfo=_dt.UTC)
    if isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0:
        try:
            moment = _dt.datetime.fromtimestamp(value / 1000, _dt.UTC)
        except (OverflowError, OSError, ValueError):
            logger.debug("_expiry: operation could not complete", exc_info=True, extra=STACK_ONLY)
            moment = None
        # 다른 단위의 값은 한참 지난 시각으로 읽힌다. 아래로 넘어가면 이미 죽은 자격증명을 캐시에 고정하는 대신
        # 호출마다 한 번 다시 발급한다
        if moment is not None and moment > clock():
            return moment
    return clock() + _FALLBACK_LIFETIME
