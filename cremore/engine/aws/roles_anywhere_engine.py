"""
운영자가 고정한 AWS 서명 도우미로 가는 예산 안의 credential_process 브리지(IAM Roles Anywhere)

임시 자격증명은 표준 출력으로 SDK만 받는다. 설정·인증서·키는 배포 관리자 몫이며 대시보드 요청으로 바꿀 수 없다.
도우미의 출력이나 표준 오류는 로그에도 저장소에도 남기지 않는다.

1. 설정 읽기(load): 갱신마다 마운트된 파일을 다시 읽고 도우미 SHA-256·파일 권한·인증서와 키 쌍·유효 기간을 확인한다
2. 도우미 실행(_run): 셸·표준 입력·표준 오류 없이, 시간과 출력 크기를 제한해 메모리로만 받는다
3. 출력 확인(credentials): Version 1 JSON의 네 값과 만료(지금+60초 뒤부터 12시간 안)를 확인한다
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import stat
import subprocess
import sys
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.request import getproxies_environment, proxy_bypass_environment

from cremore.config import (
    AWS_ROLES_ANYWHERE_EXPIRING_DAYS,
    AWS_ROLES_ANYWHERE_EXPIRY_MARGIN_SECONDS,
    AWS_ROLES_ANYWHERE_MAX_SESSION_HOURS,
    AWS_ROLES_ANYWHERE_OUTPUT_MAX_BYTES,
    AWS_ROLES_ANYWHERE_READER_JOIN_SECONDS,
    AWS_ROLES_ANYWHERE_SESSION_SECONDS_ARG,
    roles_anywhere_config_path,
)
from cremore.config import ROLES_ANYWHERE_HELPER_TIMEOUT_SECONDS as TIMEOUT
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

SOURCE = "roles-anywhere"
MAX_OUTPUT = AWS_ROLES_ANYWHERE_OUTPUT_MAX_BYTES
_ARN = re.compile(r"arn:(aws(?:-[a-z]+)*):rolesanywhere:([a-z0-9-]+):(\d{12}):(trust-anchor|profile)/([a-f0-9-]{36})\Z")
_ROLE = re.compile(r"arn:(aws(?:-[a-z]+)*):iam::(\d{12}):role/[A-Za-z0-9+=,.@_/-]{1,512}\Z")


class RolesAnywhereError(ValueError):
    """Roles Anywhere 브리지 실패(고정 코드)"""

    def __init__(self, code):
        self.code = code
        super().__init__(code)


def _file(path, *, private=False):
    """절대 경로의 일반 파일인지와 POSIX 소유자·권한 확인(private면 다른 사용자 권한도 없어야 한다)"""
    if not isinstance(path, str) or not Path(path).is_absolute() or any(ord(c) < 32 for c in path):
        raise RolesAnywhereError("AWS_ROLES_ANYWHERE_PATH_INVALID")
    result = Path(path).resolve(strict=True)
    info = result.stat()
    if not stat.S_ISREG(info.st_mode):
        raise RolesAnywhereError("AWS_ROLES_ANYWHERE_FILE_INVALID")
    if os.name == "posix" and (info.st_uid not in {0, os.getuid()} or info.st_mode & 0o022
                               or private and info.st_mode & 0o007):
        raise RolesAnywhereError("AWS_ROLES_ANYWHERE_FILE_PERMISSIONS")
    return result


def _load(path):
    """
    브리지 설정을 읽고 확인해 도우미 실행 인자를 만듦

    갱신마다 마운트된 파일을 다시 읽으므로 Kubernetes Secret 교체도 반영된다.

    Args:
        path: 브리지 설정 JSON 경로 (helper·helper_sha256·certificate·private_key·trust_anchor_arn·profile_arn·role_arn)

    Returns:
        tuple: (도우미 실행 인자 목록, 인증서 만료 시각)

    Raises:
        RolesAnywhereError: 설정·경로·권한·대상 ARN·도우미 해시·인증서·키 쌍·유효 기간이 맞지 않을 때
    """
    try:
        config_path = _file(path)
        with config_path.open("rb") as handle:
            raw = handle.read(16385)
        if len(raw) > 16384:
            raise RolesAnywhereError("AWS_ROLES_ANYWHERE_CONFIG_INVALID")
        config = json.loads(raw)
        fields = {"helper", "helper_sha256", "certificate", "private_key", "trust_anchor_arn", "profile_arn", "role_arn"}
        if not isinstance(config, dict) or set(config) != fields:
            raise RolesAnywhereError("AWS_ROLES_ANYWHERE_CONFIG_INVALID")
        anchor, profile, role = (_ARN.fullmatch(config["trust_anchor_arn"]),
                                 _ARN.fullmatch(config["profile_arn"]), _ROLE.fullmatch(config["role_arn"]))
        if (not anchor or not profile or not role or anchor[4] != "trust-anchor" or profile[4] != "profile"
                or anchor.groups()[:3] != profile.groups()[:3] or (role[1], role[2]) != (anchor[1], anchor[3])):
            raise RolesAnywhereError("AWS_ROLES_ANYWHERE_TARGET_INVALID")
        helper = _file(config["helper"])
        digest = config["helper_sha256"]
        if not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest) or helper.stat().st_size > 256 << 20:
            raise RolesAnywhereError("AWS_ROLES_ANYWHERE_HELPER_INVALID")
        with helper.open("rb") as handle:
            actual = hashlib.file_digest(handle, "sha256").hexdigest()
        if actual != digest:
            raise RolesAnywhereError("AWS_ROLES_ANYWHERE_HELPER_CHANGED")
        certificate = _file(config["certificate"])
        key = _file(config["private_key"], private=True)
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization

        with certificate.open("rb") as handle:
            cert_bytes = handle.read(65537)
        with key.open("rb") as handle:
            key_bytes = handle.read(65537)
        if max(len(cert_bytes), len(key_bytes)) > 65536:
            raise RolesAnywhereError("AWS_ROLES_ANYWHERE_CERTIFICATE_INVALID")
        cert = x509.load_pem_x509_certificate(cert_bytes)
        private = serialization.load_pem_private_key(key_bytes, password=None)
        public_args = (serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        if private.public_key().public_bytes(*public_args) != cert.public_key().public_bytes(*public_args):
            raise RolesAnywhereError("AWS_ROLES_ANYWHERE_KEY_MISMATCH")
        now = datetime.now(UTC)
        if not cert.not_valid_before_utc <= now < cert.not_valid_after_utc:
            raise RolesAnywhereError("AWS_ROLES_ANYWHERE_CERTIFICATE_EXPIRED_OR_NOT_YET_VALID")
        # 원래 마운트 경로를 넘겨 인증서를 원자적으로 교체해도 반영되게 한다
        args = [str(helper), "credential-process", "--certificate", config["certificate"],
                "--private-key", config["private_key"], "--trust-anchor-arn", config["trust_anchor_arn"],
                "--profile-arn", config["profile_arn"], "--role-arn", config["role_arn"],
                "--region", anchor[2], "--session-duration", AWS_ROLES_ANYWHERE_SESSION_SECONDS_ARG]
        # 도우미는 --with-proxy가 있어야 HTTPS_PROXY를 쓴다(회사 송신 프록시만 열린 망). NO_PROXY에 든 주소면 직접
        if getproxies_environment().get("https") and not proxy_bypass_environment(f"rolesanywhere.{anchor[2]}.amazonaws.com"):
            args.append("--with-proxy")
        return args, cert.not_valid_after_utc
    except RolesAnywhereError:
        raise
    except (OSError, ValueError, TypeError, KeyError):
        logger.debug("load: operation could not complete", exc_info=True, extra=STACK_ONLY)
        raise RolesAnywhereError("AWS_ROLES_ANYWHERE_CONFIG_INVALID") from None


def _run(args):
    """셸·표준 입력·표준 오류 전달 없이 도우미를 실행하고, 시간 제한 안에서 표준 출력을 메모리로만 받음"""
    try:
        with subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              shell=False, creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0) as process:
            output = []

            def read():
                value = process.stdout.read(MAX_OUTPUT + 1)
                output.append(value)
                if len(value) > MAX_OUTPUT:
                    process.kill()

            reader = threading.Thread(target=read, daemon=True)
            reader.start()
            try:
                process.wait(timeout=TIMEOUT)
            except subprocess.TimeoutExpired:
                logger.debug("_run: operation could not complete", exc_info=True, extra=STACK_ONLY)
                process.kill()
                process.wait()
                raise RolesAnywhereError("AWS_ROLES_ANYWHERE_HELPER_TIMEOUT") from None
            finally:
                reader.join(timeout=AWS_ROLES_ANYWHERE_READER_JOIN_SECONDS)
            if not output or len(output[0]) > MAX_OUTPUT:
                raise RolesAnywhereError("AWS_ROLES_ANYWHERE_HELPER_OUTPUT_INVALID")
            if process.returncode:
                raise RolesAnywhereError("AWS_ROLES_ANYWHERE_HELPER_FAILED")
            return output[0]
    except OSError:
        logger.debug("_run: operation could not complete", exc_info=True, extra=STACK_ONLY)
        raise RolesAnywhereError("AWS_ROLES_ANYWHERE_HELPER_UNAVAILABLE") from None


def credentials(path):
    """
    도우미로 받은 임시 자격증명(SDK credential_process 출력 모양)

    Args:
        path: 브리지 설정 JSON 경로

    Returns:
        dict: Version 1·AccessKeyId·SecretAccessKey·SessionToken·Expiration

    Raises:
        RolesAnywhereError: 설정·도우미·출력이 잘못됐거나 만료가 범위 밖일 때
    """
    args, _expires = _load(path)
    try:
        result = json.loads(_run(args))
        if not isinstance(result, dict) or result.get("Version") != 1:
            raise ValueError
        out = {name: result[name] for name in ("AccessKeyId", "SecretAccessKey", "SessionToken", "Expiration")}
        if any(not isinstance(value, str) or not value or len(value) > 16384
               or any(ord(c) < 33 or ord(c) > 126 for c in value) for value in out.values()):
            raise ValueError
        expiration = datetime.fromisoformat(out["Expiration"])
        if expiration.tzinfo is None or not datetime.now(UTC) + timedelta(seconds=AWS_ROLES_ANYWHERE_EXPIRY_MARGIN_SECONDS) < expiration <= datetime.now(UTC) + timedelta(hours=AWS_ROLES_ANYWHERE_MAX_SESSION_HOURS):
            raise ValueError
        return {"Version": 1, **out}
    except RolesAnywhereError:
        raise
    except (ValueError, TypeError, KeyError):
        logger.debug("credentials: operation could not complete", exc_info=True, extra=STACK_ONLY)
        raise RolesAnywhereError("AWS_ROLES_ANYWHERE_HELPER_OUTPUT_INVALID") from None


def targets(path) -> dict:
    """
    설치 진단에 보일 브리지 설정의 대상 ARN(값은 검사하지 않고 읽기만 — 읽지 못한 칸은 None)

    Args:
        path: 브리지 설정 JSON 경로

    Returns:
        dict: trust_anchor_arn·profile_arn·role_arn
    """
    try:
        with open(path, "rb") as handle:
            config = json.loads(handle.read(16385))
    except (OSError, ValueError):
        logger.debug("targets: operation could not complete", exc_info=True, extra=STACK_ONLY)
        config = {}
    out = {}
    for name in ("trust_anchor_arn", "profile_arn", "role_arn"):
        value = config.get(name) if isinstance(config, dict) else None
        out[name] = value if isinstance(value, str) and len(value) <= 2048 else None
    return out


HELPER_MAX_BYTES = 256 << 20  # _load가 받는 도우미 크기 상한과 같다


def fetch_helper(path, url, digest, *, client=None) -> None:
    """
    서명 도우미를 받아 SHA-256을 대조한 뒤 0555로 둔다(Kubernetes initContainer — 관리 구역의 송신 프록시를 그대로 쓴다)

    Args:
        path: 둘 자리(비어 있는 볼륨)
        url: https 받는 주소(AWS 공식 주소 또는 회사 미러)
        digest: 기대하는 SHA-256(소문자 16진수 64자)
        client: 시험용 httpx 클라이언트

    Raises:
        RolesAnywhereError: AWS_HELPER_DOWNLOAD_FAILED(주소·망·크기) · AWS_HELPER_UNVERIFIED(해시가 다름)
    """
    from cremore.utils.http_client import create_client

    if not str(url).startswith("https://") or not re.fullmatch(r"[a-f0-9]{64}", str(digest)):
        raise RolesAnywhereError("AWS_HELPER_DOWNLOAD_FAILED")
    target, hasher = Path(path), hashlib.sha256()
    temporary = target.with_name(f".{target.name}.tmp")
    try:
        with (client or create_client(timeout=TIMEOUT, follow_redirects=False)) as http, http.stream("GET", url) as response:
            if response.status_code != 200:
                raise RolesAnywhereError("AWS_HELPER_DOWNLOAD_FAILED")
            size = 0
            with temporary.open("wb") as handle:
                for chunk in response.iter_bytes():
                    size += len(chunk)
                    if size > HELPER_MAX_BYTES:
                        raise RolesAnywhereError("AWS_HELPER_DOWNLOAD_FAILED")
                    hasher.update(chunk)
                    handle.write(chunk)
        if hasher.hexdigest() != digest:
            raise RolesAnywhereError("AWS_HELPER_UNVERIFIED")
        temporary.chmod(0o555)
        os.replace(temporary, target)
    except RolesAnywhereError:
        temporary.unlink(missing_ok=True)
        raise
    except Exception:  # 망·TLS·프록시·쓰기 실패: 받지 못했다(이유는 로그에만)
        logger.debug("fetch_helper: operation could not complete", exc_info=True, extra=STACK_ONLY)
        temporary.unlink(missing_ok=True)
        raise RolesAnywhereError("AWS_HELPER_DOWNLOAD_FAILED") from None


def trusted_process(command):
    """
    credential_process 명령이 우리 고정 브리지인지(임시 자격증명을 내는 임의 프로그램은 아니다)

    Args:
        command: AWS config의 credential_process 명령 문자열

    Returns:
        bool: 이 Python 인터프리터로 ``-m cremore.main_roles_anywhere --config <AWS_ROLES_ANYWHERE_CONFIG>``를
            부르고 그 설정이 지금 유효하면 True
    """
    path = roles_anywhere_config_path()
    if not path or not isinstance(command, str):
        return False
    try:
        from botocore.compat import compat_shell_split

        args = compat_shell_split(command)
        # 브리지 진입점은 cremore.main_roles_anywhere다(deploy/compose/identity/roles-anywhere.aws-config와 같은 명령)
        expected = ["-m", "cremore.main_roles_anywhere", "--config", path]
        interpreter = bool(args) and Path(args[0]).is_absolute() and os.path.normcase(os.path.realpath(args[0])) == os.path.normcase(os.path.realpath(sys.executable))
        return interpreter and args[1:] == expected and bool(_load(path))
    except (ValueError, OSError):
        logger.debug("trusted_process: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return False


def diagnostic(identity=None):
    """
    Roles Anywhere 브리지 진단

    Args:
        identity: 지금 신원 조회 결과 (ERROR·LOGIN_REQUIRED·NO_CREDENTIALS면 갱신 실패로 본다)

    Returns:
        dict | None: state(READY·EXPIRING(30일 안 만료)·ERROR)·certificate_expires_at·renewal·error_code,
            AWS_ROLES_ANYWHERE_CONFIG가 없으면 None
    """
    path = roles_anywhere_config_path()
    if not path:
        return None
    try:
        _, expires = _load(path)
        if identity and identity.get("state") in {"ERROR", "LOGIN_REQUIRED", "NO_CREDENTIALS"}:
            return {"state": "ERROR", "error_code": "AWS_ROLES_ANYWHERE_RENEWAL_FAILED",
                    "certificate_expires_at": expires.isoformat()}
        return {"state": "EXPIRING" if expires < datetime.now(UTC) + timedelta(days=AWS_ROLES_ANYWHERE_EXPIRING_DAYS) else "READY",
                "certificate_expires_at": expires.isoformat(), "renewal": "SDK_CREDENTIAL_PROCESS"}
    except RolesAnywhereError as exc:
        logger.debug("diagnostic: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return {"state": "ERROR", "error_code": exc.code}


def sts_checks(value: dict, region: str | None, base_role: str, member: tuple[str, str] | None = None) -> dict:
    """
    받은 임시 자격으로 STS에 묻는다(설치 점검 — 받은 자격과 넘겨받은 세션은 버린다): 지금 신원(GetCallerIdentity)과, 그 신원이 기본 역할
    세션이고 member가 있으면 그 계정 역할 넘겨받기(15분 세션)

    Args:
        value: credentials()가 돌려준 임시 자격(AccessKeyId·SecretAccessKey·SessionToken)
        region: STS 지역(트러스트 앵커의 지역)
        base_role: 기대하는 기본 역할 이름(신원이 그 역할 세션이 아니면 넘겨받기를 해 보지 않는다)
        member: (계정 역할 ARN, ExternalId) — 없으면 넘겨받기를 해 보지 않는다

    Returns:
        dict: {"caller": 지금 신원 ARN 또는 None(STS에 닿지 못함·거절), "member": None | "ok" | "failed" | {"refused": AWS 오류 메시지}}
    """
    import boto3
    from botocore.exceptions import BotoCoreError, ClientError

    sts = boto3.client("sts", region_name=region, endpoint_url=f"https://sts.{region}.amazonaws.com",
                       aws_access_key_id=value["AccessKeyId"], aws_secret_access_key=value["SecretAccessKey"],
                       aws_session_token=value["SessionToken"])
    try:
        caller = sts.get_caller_identity()["Arn"]
    except (BotoCoreError, ClientError):
        logger.debug("collector session check failed", exc_info=True, extra=STACK_ONLY)
        return {"caller": None, "member": None}
    if member is None or f":assumed-role/{base_role}/" not in caller:
        return {"caller": caller, "member": None}
    try:
        sts.assume_role(RoleArn=member[0], RoleSessionName="cremore-preflight", ExternalId=member[1], DurationSeconds=900)
        return {"caller": caller, "member": "ok"}
    except ClientError as exc:
        logger.debug("member role check refused", exc_info=True, extra=STACK_ONLY)
        return {"caller": caller, "member": {"refused": str(exc.response.get("Error", {}).get("Message", ""))}}
    except BotoCoreError:
        logger.debug("member role check failed", exc_info=True, extra=STACK_ONLY)
        return {"caller": caller, "member": "failed"}
