"""
애플리케이션 설정 (환경변수 + 운영 상수)

설정은 이 파일 한 곳에만 둔다. 다른 모듈은 값을 직접 적지 않고 여기 이름을 import 한다.
1. 작업 폴더의 ``.env``를 읽는다(개발 PC의 저장소 루트. 이미지에는 ``.env``가 들어가지 않는다)
    1-1. 빈 AWS_PROFILE·AWS_DEFAULT_PROFILE은 지운다(정하지 않은 것과 같게)
    1-2. 회사 CA 묶음(CREMORE_EXTRA_CA_FILE)을 공용 신뢰 목록에 더한다(cremore.utils.extra_ca)
2. 환경변수를 Settings로 읽고 형식·안전 조건을 검사(get_settings)
    2-1. 봉인 키·트리거 고정값처럼 engine이 해석해야 하는 검사는 진입점이 engine/settings_checker로 이어서 한다
3. SIEM 내보내기 파일 설정(JSON) 모델
4. 외부 API 주소·시간 제한·재시도·페이지/요청 예산·주기·임대 기간 상수
5. 진입점·도구가 읽는 환경변수(이름이 정해진 값마다 함수 하나, 설정이 이름을 대는 비밀은 env_value)

시작 검사는 CreMore가 책임지는 것만 본다(키를 건 지문, 내장 자격증명 없음, 값 형식). DB 접속 주소는 기본값이 없고, 주소가
없거나 비밀번호(주소 안이든 키 파일이든)가 비었거나 자리표시면 `코드: 안내` 한 줄로 멈춘다(resolve_database_url).
네트워크·TLS·DB 전송·IdP 설계는 설치하는 조직의 선택이다.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import math
import os
from datetime import timedelta
from functools import lru_cache
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from cremore.utils import extra_ca
from cremore.utils.https_url import https_origin

# .env 파일: 없으면 환경변수만 쓴다. 이미지는 .env를 담지 않으므로(.dockerignore) 컨테이너는 배포가 넣어 준 값만 쓴다
ENV_FILE = os.environ.get("CREMORE_ENV_FILE", ".env")
# 설치 도구의 배포 파일 경로. 이름을 모아 setup과 설정 읽기가 같은 파일을 보게 한다.
SETUP_PROJECT_DIR = "/project"
SETUP_EXAMPLE_ENV_FILE = ".env.example"
SETUP_PUBLIC_ENV_FILE = ".env.public"
SETUP_SECRETS_DIR = "secrets"
COMPOSE_FILE = "docker-compose.yml"
# 키 파일 폴더: Compose 설치는 secrets/의 키마다 파일 하나를 여기 넣는다(파일 이름 = 환경변수 이름). 환경변수에 값이 있으면
# 그쪽이 앞서고, 비어 있으면 파일을 읽는다. 키가 환경변수·docker inspect에 남지 않는다.
# Kubernetes 차트는 다른 폴더(CREMORE_SECRETS_DIR)에 붙인다: /var/run은 /run이라, /run/secrets에 붙인 읽기 전용 Secret 안에는
# EKS가 서비스 계정 토큰(/var/run/secrets/eks.amazonaws.com/…)을 붙일 자리를 만들 수 없다
SECRETS_DIR = os.environ.get("CREMORE_SECRETS_DIR") or "/run/secrets"
# 키 파일로 받는 설정: 필드 -> 파일 이름. 다른 설정은 빈 값도 뜻이 있어 대신 읽지 않는다
KEY_FILES = {"fingerprint_key": "FINGERPRINT_KEY", "audit_chain_key": "AUDIT_CHAIN_KEY",
             "postgres_password": "POSTGRES_PASSWORD", "sealing_key": "SEALING_KEY",
             "slack_signing_secret": "SLACK_SIGNING_SECRET",
             # 회전한 이전 키 목록. 비교·검증에만 쓴다
             "fingerprint_key_previous": "FINGERPRINT_KEY_PREVIOUS",
             "sealing_passphrase_salt": "SEALING_PASSPHRASE_SALT",
             "audit_chain_key_previous": "AUDIT_CHAIN_KEY_PREVIOUS",
             "audit_collector_key_previous": "AUDIT_COLLECTOR_KEY_PREVIOUS"}


def key_file(name: str) -> str:
    """키 파일 값 (없거나 읽을 수 없으면 빈 값)

    Args:
        name: 설치 secrets 디렉터리에서 읽을 키 파일 이름.

    Returns:
        str: 앞뒤 공백을 뺀 키 파일 내용. 파일이 없거나 읽을 수 없으면 빈 문자열.
    """
    try:
        with open(os.path.join(SECRETS_DIR, name), encoding="utf-8") as file:
            return file.read().strip()
    except OSError:
        return ""


def unreadable_key_files() -> list[str]:
    """있는데 이 프로세스가 읽지 못하는 키 파일 이름(주인·권한이 컨테이너 사용자와 다름 — 백업에서 root 0600으로 되돌린 사본 등)"""
    found = []
    for name in KEY_FILES.values():
        try:
            with open(os.path.join(SECRETS_DIR, name), encoding="utf-8"):
                pass
        except FileNotFoundError:
            continue
        except OSError:
            found.append(name)
    return found


KEY_FILE_HINT = ("the container user cannot read these files in secrets/ (owner or mode): run setup again "
                 "(docker compose -f deploy/compose/setup.yml run --rm setup) - it gives them to the container user with mode 600")


def public_host() -> str:
    """팀 설치의 대시보드 호스트 이름 (PUBLIC_HOST: Compose 공개 overlay의 .env.public, 격리 설치)

    CreMore가 보내는 탐지 알림 링크는 https://<이 호스트>로 시작한다. 혼자 쓰는 설치(이 PC의 localhost)는
    비어 있고 링크 대신 Credential ID를 보낸다.

    Returns:
        str: 공개 대시보드 호스트. 공개 설치가 아니면 빈 문자열.
    """
    return os.environ.get("PUBLIC_HOST", "").strip()


def console_origin(settings) -> str:
    """
    콘솔 주소: https://<PUBLIC_HOST>, 비우면 루프백이 아닌 CREMORE_BIND_ADDRESS의 https 주소, 둘 다 없으면
    http://127.0.0.1:<CONSOLE_PORT>(이 서버에서만 쓰는 기본 설치)

    Args:
        settings: Settings (cremore_bind_address·console_port)

    Returns:
        str: 콘솔 origin
    """
    host = public_host() or (bind_host(settings) or "")
    return f"https://{host}" if host else f"http://127.0.0.1:{settings.console_port}"


def bind_host(settings) -> str | None:
    """CREMORE_BIND_ADDRESS가 루프백이 아닌 IP면 Host 이름 모양(IPv6는 대괄호), 루프백이거나 IP가 아니면 None"""
    try:
        address = ipaddress.ip_address(str(getattr(settings, "cremore_bind_address", "") or "").strip())
    except ValueError:
        return None
    if address.is_loopback or address.is_unspecified:
        return None
    return f"[{address}]" if address.version == 6 else str(address)


def hook_origin(settings) -> tuple[str | None, str | None]:
    """SaaS·클라우드 알림(Notion 웹훅·Slack 이벤트)과 사내 SVN 커밋 알림을 받는 주소 (HOOK_PUBLIC_HOST)

    값은 HTTPS origin 하나다(https://hooks.example.com). 포트는 HTTPS 기본 443이나 명시한 :443만 받는다 — CreMore 배포는 바깥 443을
    앞단에서 받아 안쪽 8443으로 넘긴다(다른 포트는 설정 오류, 상세 사유는 hook_address_detail). SaaS·클라우드별 경로는 서버가 붙이므로
    사용자 정보·경로·쿼리·fragment가 있으면 받지 않는다. 관리 콘솔 주소(PUBLIC_HOST)나 요청의 Host로 대신하지 않는다.
    한계: 형식만 본다 — 바깥에서 그 주소의 받기 경로에 실제로 닿는지는 도입 전 점검(preflight_service.hook_routes)이 본다.

    Args:
        settings: Settings (hook_public_host)

    Returns:
        tuple: (origin 또는 None, 문제 코드 또는 None). 비어 있으면 (None, None) — 받기 주소를 두지 않은 설치.
            값은 있는데 HTTPS origin이 아니거나 포트가 443이 아니면 (None, "CHANGE_HOOK_ADDRESS_INVALID")
    """
    return _hook_address(settings)[:2]


def hook_address_detail(settings) -> str | None:
    """HOOK_PUBLIC_HOST가 설정 오류(CHANGE_HOOK_ADDRESS_INVALID)일 때 그 상세 사유: PORT_NOT_443(443이 아닌 포트를 적었다),
    NOT_AN_HTTPS_ORIGIN(그 밖의 모양). 비었거나 맞으면 None"""
    return _hook_address(settings)[2]


def _hook_address(settings) -> tuple[str | None, str | None, str | None]:
    """(origin, 문제 코드, 상세 사유) — hook_origin·hook_address_detail의 본체"""
    value = str(getattr(settings, "hook_public_host", "") or "").strip()
    if not value:
        return None, None, None
    try:
        _, host, port = https_origin(value)
        parts = urlsplit(value)
        if (parts.path or "?" in value or "#" in value
                or not all(c.isascii() and (c.isalnum() or c in ".-:") for c in host)):
            raise ValueError("HTTPS_ENDPOINT_REQUIRED")
    except ValueError:
        return None, "CHANGE_HOOK_ADDRESS_INVALID", "NOT_AN_HTTPS_ORIGIN"
    if port != 443:
        return None, "CHANGE_HOOK_ADDRESS_INVALID", "PORT_NOT_443"
    return f"https://{f'[{host}]' if ':' in host else host}", None, None


def secret_source(name: str) -> str:
    """
    설정 값이 어디서 왔는지 (지금 프로세스 기준)

    Args:
        name: 환경변수 이름 (예: 'FINGERPRINT_KEY')

    Returns:
        str: 'FILE'(키 파일), 아니면 'ENVIRONMENT'
    """
    return "FILE" if not os.environ.get(name, "").strip() and key_file(name) else "ENVIRONMENT"


# AWS SDK 프로필
# Compose can supply an empty profile name, which botocore tries to look up.
# Remove blank values before creating sessions so child processes inherit
# the same default profile selection.
for _name in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE"):
    if _name in os.environ and not os.environ[_name].strip():
        del os.environ[_name]

# 회사 CA 묶음(CREMORE_EXTRA_CA_FILE): 같은 까닭으로 모든 진입점이 HTTPS 클라이언트보다 먼저 import하는 이 모듈에서 공용 신뢰
# 목록에 더한다(정하지 않았으면 아무것도 하지 않는다). 자식 프로세스는 바꾼 환경을 물려받는다
extra_ca.apply()

# Process environment (설정 밖의 코드는 환경변수를 직접 열지 않고 아래 함수를 부른다)
# AWS SDK가 서버 워크로드 신원을 찾는 환경변수: 어떤 신원을 쓸 수 없는지 알릴 때만 본다
AWS_SDK_IDENTITY_ENV = ("AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_CONTAINER_CREDENTIALS_FULL_URI",
                        "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_EC2_METADATA_DISABLED", "AWS_PROFILE")
# Roles Anywhere 브리지 설정 파일 경로를 담는 환경변수
ROLES_ANYWHERE_CONFIG_ENV = "AWS_ROLES_ANYWHERE_CONFIG"
# 이미지 안의 CloudFormation 템플릿 폴더 (CREMORE_CLOUDFORMATION_DIR이 없을 때)
CLOUDFORMATION_DIR_DEFAULT = "/app/cloudformation"
AWS_MEMBER_TEMPLATE_FILE = "member-account-role.yaml"
# 따로 켜는 EC2 서버 안 키 검사의 두 번째 스택(서버 검사 역할·고정 문서·출력 버킷)
AWS_SERVER_SCAN_TEMPLATE_FILE = "server-scan.yaml"
AWS_MEMBER_TEMPLATE_FALLBACK_DIR = Path(__file__).resolve().parents[1] / "deploy" / "cloudformation"
# 계정 역할의 변수형 Terraform 파일 셋: 이미지 안 폴더, 없으면 저장소의 deploy/terraform/aws-account-role
AWS_TERRAFORM_DIRS = (Path("/app/terraform/aws-account-role"),
                      Path(__file__).resolve().parents[1] / "deploy" / "terraform" / "aws-account-role")


def env_value(name: str, default: str = "") -> str:
    """
    설정이 이름을 대는 환경변수 값

    SIEM 목적지·토큰 갱신기 설정은 비밀이 든 환경변수의 이름만 적는다. 값은 여기서 읽어 다른 모듈이 환경을 직접 열지 않는다.

    Args:
        name: 환경변수 이름 (예: 'SPLUNK_HEC_TOKEN')
        default: 없을 때 값

    Returns:
        str: 값, 없으면 default
    """
    return os.environ.get(name, default)


def slack_bolt_oauth_environment_present() -> bool:
    """Bolt가 환경변수만 보고 파일 OAuth 저장소를 자동 구성할 상황인지. 값은 공개하지 않는다."""
    return "SLACK_CLIENT_ID" in os.environ and "SLACK_CLIENT_SECRET" in os.environ


def aws_sdk_environment() -> dict[str, str]:
    """
    AWS SDK가 서버 워크로드 신원을 찾는 환경변수 값

    Returns:
        dict[str, str]: AWS_SDK_IDENTITY_ENV의 이름마다 값 (없으면 빈 문자열)
    """
    return {name: os.environ.get(name, "") for name in AWS_SDK_IDENTITY_ENV}


def roles_anywhere_config_path() -> str | None:
    """
    Roles Anywhere 브리지 설정 파일 경로 (운영자가 AWS_ROLES_ANYWHERE_CONFIG로 고정한다)

    Returns:
        str | None: 경로, 정하지 않았으면 None
    """
    return os.environ.get(ROLES_ANYWHERE_CONFIG_ENV)


def cloudformation_dir() -> str:
    """
    CloudFormation 템플릿을 먼저 찾을 폴더

    Returns:
        str: CREMORE_CLOUDFORMATION_DIR, 없으면 CLOUDFORMATION_DIR_DEFAULT
    """
    return os.environ.get("CREMORE_CLOUDFORMATION_DIR", CLOUDFORMATION_DIR_DEFAULT)


# 자리표시·알려진 기본값 비밀번호(소문자로 바꾸고 영숫자만 남겨 비교한다). 예시 값을 그대로 쓴 설치는 시작하지 않는다
PLACEHOLDER_PASSWORDS = frozenset({"changeme", "replaceme", "password", "passwd", "secret", "example", "placeholder",
                                   "cremore", "postgres"})


class DatabaseUrlError(ValueError):
    """DB 접속 주소·비밀번호를 쓸 수 없다. 문구는 `코드: 안내` 한 줄이고 주소·비밀번호 값은 담지 않는다"""

    def __init__(self, code: str, hint: str):
        super().__init__(f"{code}: {hint}")
        self.code = code


def database_password_problem(password: str) -> str | None:
    """
    DB 비밀번호의 문제 코드

    Args:
        password: 접속 주소 안의 비밀번호나 비밀번호 파일 내용

    Returns:
        str | None: 비었으면 DATABASE_PASSWORD_REQUIRED, CHANGE_ME·<password>·${VAR}·xxxx 같은 자리표시나 알려진 기본값이면
            DATABASE_PASSWORD_PLACEHOLDER, 쓸 수 있으면 None
    """
    value = password.strip()
    if not value:
        return "DATABASE_PASSWORD_REQUIRED"
    word = "".join(c for c in value.lower() if c.isascii() and c.isalnum())
    if word in PLACEHOLDER_PASSWORDS or len(set(value)) == 1 or (value[0], value[-1]) == ("<", ">") \
            or value.startswith(("${", "{{")):
        return "DATABASE_PASSWORD_PLACEHOLDER"
    return None


def client_certificate_login(url: str) -> bool:
    """
    DB 접속 주소가 클라이언트 인증서로 로그인하는지(주소에 sslcert·sslkey가 둘 다 있다) — 그 로그인은 비밀번호 없이 받는다

    Args:
        url: DB 접속 주소

    Returns:
        bool: sslcert·sslkey가 모두 비어 있지 않으면 True(읽을 수 없는 주소는 False)

    Examples:
        "postgresql://app@db/cremore?sslmode=verify-full&sslcert=/c/app.crt&sslkey=/c/app.key" -> True
    """
    from sqlalchemy.engine import make_url
    from sqlalchemy.exc import ArgumentError

    try:
        query = make_url(url.strip()).query if url.strip() else {}
    except (ArgumentError, ValueError):
        return False
    return all(query.get(key) for key in ("sslcert", "sslkey"))


def resolve_database_url(url: str, password: str, name: str = "DATABASE_URL") -> str:
    """
    DB 접속 주소를 SQLAlchemy psycopg 형식으로 맞추고, 주소에 비밀번호가 없으면 password(키 파일 POSTGRES_PASSWORD)를 붙인다.
    비밀번호가 비어도 주소가 클라이언트 인증서로 로그인하면(client_certificate_login) 받는다

    Args:
        url: 접속 주소 (DATABASE_URL·SIEM_DATABASE_URL)
        password: 주소에 비밀번호가 없을 때 붙일 비밀번호
        name: 안내에 쓸 설정 이름

    Returns:
        str: postgresql+psycopg:// 로 시작하는 URL

    Raises:
        DatabaseUrlError: DATABASE_URL_REQUIRED(없거나 읽을 수 없는 주소), DATABASE_PASSWORD_REQUIRED·
            DATABASE_PASSWORD_PLACEHOLDER(주소 안이든 파일이든 쓸 비밀번호가 비었거나 자리표시)
    """
    from sqlalchemy.engine import make_url
    from sqlalchemy.exc import ArgumentError

    url = url.strip()
    if url.startswith("postgres://"):
        url = "postgresql://" + url[len("postgres://") :]
    if url.startswith("postgresql://"):
        url = "postgresql+psycopg://" + url[len("postgresql://") :]
    url = url.replace("+asyncpg", "+psycopg")
    try:
        parsed = make_url(url) if url else None
    except ArgumentError:  # 문구에 주소(비밀번호 포함)가 들어 있어 버린다
        parsed = None
    if parsed is None:
        raise DatabaseUrlError("DATABASE_URL_REQUIRED", f"set {name} to postgresql+psycopg://<user>@<host>:5432/<database>")
    if parsed.username and not parsed.password and password.strip():
        parsed = parsed.set(password=password.strip())
        url = parsed.render_as_string(hide_password=False)
    if (parsed.password or not client_certificate_login(url)) and (problem := database_password_problem(parsed.password or "")):
        raise DatabaseUrlError(problem, f"put the database password of {name} in /run/secrets/POSTGRES_PASSWORD "
                                        "(a file readable by the service user), not an empty or example value, "
                                        "or sign in with a client certificate (sslcert and sslkey in the address)")
    return url


def _postgres_password() -> str:
    """POSTGRES_PASSWORD 환경변수, 비었으면 키 파일 (Settings와 같은 차례)"""
    return os.environ.get("POSTGRES_PASSWORD", "").strip() or key_file("POSTGRES_PASSWORD")


def admin_database_url() -> str:
    """
    관리 작업(cremore.main_admin)이 쓸 DB 주소

    Returns:
        str: DATABASE_URL에 비밀번호가 없으면 POSTGRES_PASSWORD(키 파일)를 붙인 주소

    Raises:
        DatabaseUrlError: 주소가 없거나 비밀번호가 비었거나 자리표시일 때
    """
    return resolve_database_url(os.environ.get("DATABASE_URL", ""), _postgres_password())


def collector_token() -> str:
    """
    고객 수집 CLI가 CreMore API에 낼 수집기 토큰

    Returns:
        str: CREMORE_COLLECTOR_TOKEN, 없으면 빈 문자열
    """
    return os.environ.get("CREMORE_COLLECTOR_TOKEN", "")


def collector_fingerprint_key() -> bytes:
    """
    고객 AWS 수집 CLI가 지문을 만들 키 (환경변수로만 받는다)

    Returns:
        bytes: FINGERPRINT_KEY를 16진수로 푼 값

    Raises:
        ValueError: 16진수가 아닐 때
    """
    return bytes.fromhex(os.environ.get("FINGERPRINT_KEY", ""))


def github_app_id() -> str:
    """
    GitHub 수집 CLI의 App ID(또는 Client ID), --app-id가 없을 때 쓴다

    Returns:
        str: GITHUB_APP_ID, 없으면 빈 문자열
    """
    return os.environ.get("GITHUB_APP_ID", "")


def github_app_private_key_base64() -> str:
    """
    GitHub 수집 CLI의 App PEM 키(Base64), --private-key-file이 없을 때 쓴다

    Returns:
        str: GITHUB_APP_PRIVATE_KEY_BASE64, 없으면 빈 문자열
    """
    return os.environ.get("GITHUB_APP_PRIVATE_KEY_BASE64", "")


def siem_database_url() -> str:
    """
    SIEM 내보내기가 대기열을 읽을 DB 주소 (스캐너 설정 없이 이 값만 받는다)

    Returns:
        str: SIEM_DATABASE_URL에 비밀번호가 없으면 POSTGRES_PASSWORD(키 파일 — SIEM 역할의 비밀번호)를 붙인 주소

    Raises:
        DatabaseUrlError: 주소가 없거나 비밀번호가 비었거나 자리표시일 때
    """
    return resolve_database_url(os.environ.get("SIEM_DATABASE_URL", ""), _postgres_password(), "SIEM_DATABASE_URL")


def siem_isolated() -> bool:
    """
    SIEM 내보내기가 격리 배포에서 도는지

    Returns:
        bool: ISOLATED_DEPLOYMENT가 'true'나 '1'이면 True
    """
    return os.environ.get("ISOLATED_DEPLOYMENT", "false").lower() in {"true", "1"}


def siem_heartbeat_file() -> str:
    """
    SIEM 내보내기의 생존 표시 파일

    Returns:
        str: SIEM_HEARTBEAT_FILE, 없으면 SIEM_HEARTBEAT_FILE_DEFAULT
    """
    return os.environ.get("SIEM_HEARTBEAT_FILE", SIEM_HEARTBEAT_FILE_DEFAULT)


# Logging
# 로그 레벨. DEBUG면 처리해 넘긴 예외의 스택트레이스(비밀처럼 보이는 값은 가림)도 남는다
LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR")
LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO").strip().upper() or "INFO"
if LOG_LEVEL not in LOG_LEVELS:
    raise ValueError("LOG_LEVEL must be one of DEBUG, INFO, WARNING, ERROR")

# Server
# 앱 이름과 판: OpenAPI 문서와 /healthz에 보인다
APP_NAME = "CreMore"
APP_VERSION = "0.1.0"
# API_BIND에서 빠진 주소·포트의 기본값
API_DEFAULT_HOST = "127.0.0.1"
API_DEFAULT_PORT = 8080
# 이미지의 기본 사용자 (Dockerfile·web/Dockerfile의 USER). 설치 폴더 주인이 root면 setup이 키 파일을 이 사용자에게 준다
IMAGE_USER_ID = 65532


def _cgroup_cpus() -> float | None:
    """
    컨테이너에 걸린 CPU 한도를 CPU 개수로 계산

    Returns:
        float | None: cgroup v2 cpu.max(없으면 v1 CFS quota) 기준 CPU 수, 한도가 없으면 None
    """
    try:
        quota, period = Path("/sys/fs/cgroup/cpu.max").read_text().split()[:2]
    except (OSError, ValueError):
        try:
            quota = Path("/sys/fs/cgroup/cpu/cpu.cfs_quota_us").read_text().strip()
            period = Path("/sys/fs/cgroup/cpu/cpu.cfs_period_us").read_text().strip()
        except OSError:
            return None
    try:
        return int(quota) / int(period) if quota not in ("max", "-1") else None
    except (ValueError, ZeroDivisionError):
        return None


def _usable_cpus() -> int:
    """
    이 프로세스가 실제로 쓸 수 있는 CPU 수

    os.cpu_count()는 컨테이너 안에서도 호스트 전체를 알려 주므로 affinity와 cgroup 한도를 함께 본다.

    Returns:
        int: 1 이상의 CPU 수
    """
    cpus = len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else (os.cpu_count() or 2)
    limit = _cgroup_cpus()
    return max(1, min(cpus, math.ceil(limit))) if limit else cpus


# 작업자 검사 실행기 수의 자동 값(WORKER_CONCURRENCY=0)이 실행기 하나에 잡는 메모리와, 감독 프로세스·수집·확인 실행기 몫으로
# 남기는 메모리. 실행기 하나의 실측 최대 RSS(Rust 엔진 408~481 MiB)에 여유를 둔다
WORKER_RUNNER_MEMORY_BYTES = 768 << 20
WORKER_BASE_MEMORY_BYTES = 1 << 30


def _usable_memory() -> int | None:
    """
    이 프로세스가 쓸 수 있는 메모리(바이트): 컨테이너 메모리 한도(cgroup v2 memory.max, 없으면 v1 memory.limit_in_bytes)와
    지금 남은 메모리(/proc/meminfo MemAvailable) 중 작은 것

    Returns:
        int | None: 바이트. 둘 다 읽지 못하면(리눅스가 아님) None
    """
    values = []
    for path in ("/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"):
        try:
            text = Path(path).read_text().strip()
        except OSError:
            continue
        if text.isdigit() and int(text) < 1 << 60:  # v1의 한도 없음은 아주 큰 수다
            values.append(int(text))
        break
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemAvailable:"):
                values.append(int(line.split()[1]) * 1024)
                break
    except (OSError, ValueError, IndexError):
        pass
    return min(values) if values else None


def auto_worker_concurrency(cpus: int, memory: int | None) -> int:
    """
    WORKER_CONCURRENCY를 비워 둔 때의 실행기 수: 쓸 수 있는 CPU 수까지, 쓸 수 있는 메모리에서 감독·수집·확인 몫을 빼고 실행기
    하나의 메모리 예산으로 나눈 수까지(많아야 32). min(4, CPU)보다 줄이지 않는다(메모리를 모르면 그 값)

    한계: 메모리가 모자라도 min(4, CPU)만큼은 띄운다 — 작은 메모리 한도의 컨테이너는 WORKER_CONCURRENCY를 적어 낮춘다

    Examples:
        auto_worker_concurrency(16, 8 << 30) -> 9
        auto_worker_concurrency(16, 64 << 30) -> 16
        auto_worker_concurrency(16, 1 << 30) -> 4
        auto_worker_concurrency(2, None) -> 2
    """
    by_memory = (memory - WORKER_BASE_MEMORY_BYTES) // WORKER_RUNNER_MEMORY_BYTES if memory else 0
    return max(min(4, cpus), min(32, cpus, by_memory))


def key_bytes(value: str, name: str) -> bytes | None:
    """
    16진수 문자열 키를 바이트로 해석

    Args:
        value: 환경변수 값 (앞뒤 공백 허용)
        name: 오류 메시지에 쓸 환경변수 이름

    Returns:
        bytes | None: 32바이트 이상 키, 값이 비어 있으면 None

    Examples:
        key_bytes("11" * 32, "SEALING_KEY") -> b"\\x11" * 32
    """
    value = value.strip()
    if not value:
        return None
    try:
        decoded = bytes.fromhex(value)
    except ValueError as exc:
        raise ValueError(f"{name} must be strict hexadecimal") from exc
    if len(decoded) < 32:
        raise ValueError(f"{name} must decode to at least 32 bytes")
    return decoded


class Settings(BaseSettings):
    """
    환경변수 설정

    환경변수 이름(alias)·기본값·범위는 배포 파일과 맞물려 있으므로 바꾸지 않는다.
    """

    model_config = SettingsConfigDict(env_prefix="", extra="ignore", case_sensitive=False, env_file=ENV_FILE)

    # Server
    api_bind: str = Field(default=f"{API_DEFAULT_HOST}:{API_DEFAULT_PORT}", alias="API_BIND")
    isolated_deployment: bool = Field(default=False, alias="ISOLATED_DEPLOYMENT")
    worker_execution_role: Literal["mixed", "collector", "control"] = Field(
        default="mixed", alias="WORKER_EXECUTION_ROLE")
    # API 프로세스 안의 TLS(선택). 내부 PKI 인증서를 여기 마운트해 서비스 사이 구간도 암호화한다.
    api_tls_cert_file: str = Field(default="", alias="TLS_CERT_FILE")
    api_tls_key_file: str = Field(default="", alias="TLS_KEY_FILE")

    # 콘솔·API를 열 주소(IP 하나). 루프백이 아니면 설치 도구가 그 주소에 HTTPS 앞단만 연다. 0.0.0.0·::는 받지 않는다
    cremore_bind_address: str = Field(default="127.0.0.1", alias="CREMORE_BIND_ADDRESS")
    # 그 주소의 HTTPS 앞단 인증서(internal: Caddy 내부 CA, files: 회사 인증서). 설치 진단 bind_address가 앞단이 켜졌는지 본다
    public_tls: str = Field(default="", alias="PUBLIC_TLS")
    # 감사 출발 주소를 붙인 앞단 수: 0이면 TCP 상대 주소, n이면 X-Forwarded-For의 오른쪽에서 n번째 값(Caddy·인그레스 뒤면 1)
    cremore_trusted_proxy_hops: int = Field(default=0, ge=0, alias="CREMORE_TRUSTED_PROXY_HOPS")
    # Helm이 api에 넘기는 관리 네임스페이스(Host 허용 이름 api.<네임스페이스>.svc·.svc.cluster.local). Compose에서는 비어 있다
    cremore_namespace: str = Field(default="", alias="CREMORE_NAMESPACE")

    # Fingerprint
    # 16진수 HMAC 키. 지문에 키를 걸어 다른 설치의 지문과 대조되지 않게 한다.
    fingerprint_key: str = Field(default="", alias="FINGERPRINT_KEY")
    # 감사 기록 MAC 키(cremore/engine/store/audit_chain_engine.py), 32바이트 이상 16진수. 비우면 FINGERPRINT_KEY에서 만든다.
    # FINGERPRINT_KEY가 API·작업자 밖(고객 측 수집기)으로도 가는 설치는 따로 정한다.
    # 감사 기록이 있는 동안 바꾸지 않는다: 다른 키로 보면 봉인된 행이 모두 바뀐 것으로 읽힌다.
    audit_chain_key: str = Field(default="", alias="AUDIT_CHAIN_KEY")
    # keys split-audit가 남기는 이전 감사 체인 루트(HKDF 전, 16진, 쉼표·줄바꿈으로 여럿)와 이전 수집기 감사 키
    audit_chain_key_previous: str = Field(default="", alias="AUDIT_CHAIN_KEY_PREVIOUS", repr=False)
    audit_collector_key_previous: str = Field(default="", alias="AUDIT_COLLECTOR_KEY_PREVIOUS", repr=False)
    # 회전한 이전 지문 키(16진수, 줄이나 쉼표로 구분, 최근 것이 앞). 비교·검증에 쓴다
    fingerprint_key_previous: str = Field(default="", alias="FINGERPRINT_KEY_PREVIOUS", repr=False)
    # 암호 문구 봉인의 salt 고정 값(keys reseal이 만든다). 지문 키 회전 전 검사에서 본다
    sealing_passphrase_salt: str = Field(default="", alias="SEALING_PASSPHRASE_SALT", repr=False)

    # Sealing (CreMore가 보관하는 연결 자격증명)
    # 저장된 연결 자격증명을 봉인하는 마스터 키. 비우면 FINGERPRINT_KEY에서 만든다(키가 없던 시절과 같음).
    # 따로 두면 절대 바뀌면 안 되는 지문 키와, 교체할 수 있는 봉인 키가 갈라진다.
    sealing_key: str = Field(default="", alias="SEALING_KEY")
    # 이미 봉인된 자격증명을 열 수만 있고 새로 봉인하지는 않는 키(쉼표 구분). 키를 옮기는 동안 예전 키를 들고 있는다.
    sealing_key_previous: str = Field(default="", alias="SEALING_KEY_PREVIOUS")
    # 같은 마스터 키를 이 디스크 대신 AWS KMS가 보관할 때: 여기 값은 암호문이고 여는 데 CMK의 kms:Decrypt가 필요하다.
    sealing_kms_key_id: str = Field(default="", alias="SEALING_KMS_KEY_ID")
    sealing_key_ciphertext: str = Field(default="", alias="SEALING_KEY_CIPHERTEXT")
    sealing_key_ciphertext_previous: str = Field(default="", alias="SEALING_KEY_CIPHERTEXT_PREVIOUS")
    # 같은 마스터 키를 입력한 암호 문구에서 만들 때. 프로세스 설정만으로는 디스크에 남지 않았음을 증명할 수 없다.
    sealing_passphrase: str = Field(default="", alias="SEALING_PASSPHRASE")
    sealing_passphrase_previous: str = Field(default="", alias="SEALING_PASSPHRASE_PREVIOUS")
    sealing_public_keys_file: str = Field(default="", alias="SEALING_PUBLIC_KEYS_FILE")
    sealing_private_keys_file: str = Field(default="", alias="SEALING_PRIVATE_KEYS_FILE")
    control_sealing_key: str = Field(default="", alias="CONTROL_SEALING_KEY", repr=False)
    # 격리 설치 keys reseal: 이전 제어 키(열기 전용, 쉼표로 여럿)
    control_sealing_key_previous: str = Field(default="", alias="CONTROL_SEALING_KEY_PREVIOUS", repr=False)

    @model_validator(mode="after")
    def _key_files(self):
        """비어 있는 키를 키 파일(/run/secrets/<이름>)에서 채운다 (환경변수 값이 있으면 그대로)"""
        for field, name in KEY_FILES.items():
            if not getattr(self, field).strip() and (value := key_file(name)):
                setattr(self, field, value)
        return self

    @property
    def audit_chain_key_bytes(self) -> bytes | None:
        """감사 기록 MAC 키(없으면 None)

        Returns:
            bytes | None: 감사 MAC 키 바이트. 설정되지 않았으면 None.
        """
        return key_bytes(self.audit_chain_key, "AUDIT_CHAIN_KEY")

    @property
    def fingerprint_keys_previous(self) -> list[bytes]:
        """회전한 이전 지문 키 목록(최근 것이 앞)"""
        return [bytes.fromhex(v) for v in self.fingerprint_key_previous.replace(",", "\n").split() if v.strip()]

    @property
    def fingerprint_key_bytes(self) -> bytes | None:
        """지문 키. 대소문자만 다른 16진수도 거절해 키 표기가 하나로 고정되게 한다.

        Returns:
            bytes | None: 16진수 검증을 마친 지문 키. 설정되지 않았으면 None.
        """
        value = self.fingerprint_key.strip()
        if not value:
            return None
        try:
            decoded = bytes.fromhex(value)
        except ValueError as exc:
            raise ValueError("FINGERPRINT_KEY must be strict hexadecimal") from exc
        if decoded.hex() != value.lower():
            raise ValueError("FINGERPRINT_KEY must be strict hexadecimal")
        return decoded

    # Slack Events API 수신기. 공개 TLS는 reverse proxy가 종료하고 이 주소로 전달한다.
    slack_events_bind: str = Field(default="127.0.0.1:8081", alias="SLACK_EVENTS_BIND")
    # 앱 단위 수신 설정은 API와 수신기에 동일하게 배포한다. 사용자는 입력·교체할 수 없다.
    slack_app_id: str = Field(default="", alias="SLACK_APP_ID")
    slack_signing_secret: str = Field(default="", alias="SLACK_SIGNING_SECRET", repr=False)
    slack_events_url: str = Field(default="", alias="SLACK_EVENTS_URL")
    # 빈 값은 기존 설치 호환용. 새 배포/개발 실행기는 명시적으로 환경을 고정한다.
    slack_app_environment: str = Field(default="", alias="SLACK_APP_ENVIRONMENT")
    slack_production_app_id: str = Field(default="", alias="SLACK_PRODUCTION_APP_ID")
    slack_production_events_url: str = Field(default="", alias="SLACK_PRODUCTION_EVENTS_URL")

    # 공식 Slack 앱 설치용 서버 자격증명. 브라우저에 Client Secret을 보내지 않는다.
    slack_client_id: str = Field(default="", alias="SLACK_CLIENT_ID")
    slack_client_secret: str = Field(default="", alias="SLACK_CLIENT_SECRET", repr=False)
    slack_oauth_redirect_uri: str = Field(default="", alias="SLACK_OAUTH_REDIRECT_URI")

    # 다른 서버의 고객 쪽 수집기가 결과를 올리는 API 전용 이름
    api_public_host: str = Field(default="", alias="API_PUBLIC_HOST")
    # Notion 웹훅·Slack 이벤트·사내 SVN 커밋 알림을 받는 HTTPS origin. 비면 알림 받기 미구성(hook_origin이 검사한다)
    hook_public_host: str = Field(default="", alias="HOOK_PUBLIC_HOST")
    # 서버 기본 신원: 수집 쪽 서버 인증서(AWS Roles Anywhere·GCP X.509 연합이 함께 쓴다, 쓸 때마다 파일을 다시 읽는다)와 회사 규칙의 CN,
    # GCP Workload Identity Federation(X.509)의 신원 공급자 이름·수집 서비스 계정
    server_identity_cert_file: str = Field(default="", alias="CREMORE_SERVER_IDENTITY_CERT_FILE")
    server_identity_key_file: str = Field(default="", alias="CREMORE_SERVER_IDENTITY_KEY_FILE")
    server_identity_renewal: Literal["cert_manager", "company_pki", "manual"] = Field(
        default="manual", alias="CREMORE_SERVER_IDENTITY_RENEWAL")
    server_identity_cn: str = Field(default="", alias="CREMORE_SERVER_IDENTITY_CN")
    gcp_x509_audience: str = Field(default="", alias="CREMORE_GCP_X509_AUDIENCE")
    gcp_x509_service_account: str = Field(default="", alias="CREMORE_GCP_X509_SERVICE_ACCOUNT")
    # 회사 CA 묶음(PEM, 회사 CA만). 프로세스가 시작할 때 공용 신뢰 목록에 더한다(cremore.utils.extra_ca). 빈 파일이면 주지 않은 것
    extra_ca_file: str = Field(default="", alias="CREMORE_EXTRA_CA_FILE")
    console_port: int = Field(default=3100, alias="CONSOLE_PORT")
    # 이 서버의 루프백에 연 API 호스트 포트(같은 서버의 두 번째 설치는 다른 값)
    api_port: int = Field(default=18080, alias="API_PORT")
    # 안쪽에서 api를 부르는 주소(web·CLI). 그 호스트 이름이 api의 Host 허용 이름이 된다
    cremore_api_url: str = Field(default="", alias="CREMORE_API_URL")
    # Worker
    # 작업자는 HTTP 포트가 없다. 폴링할 때마다 이 파일을 갱신하고 liveness probe가 신선도를 본다.
    worker_heartbeat_file: str = Field(
        default="/tmp/cremore-worker.heartbeat", alias="WORKER_HEARTBEAT_FILE"
    )
    # 스캔 작업자 한 개의 작업 실행 프로세스 수(각자 작업 하나씩). 0이면 CPU 수와 쓸 수 있는 메모리로 정한다
    # (effective_worker_concurrency)
    worker_concurrency: int = Field(default=0, ge=0, le=32, alias="WORKER_CONCURRENCY")
    # 긴 콘텐츠 스캔과 별도로 목록 수집을 진행할 추가 실행기. 기존 실행기는 모든 작업을 계속 맡는다.
    worker_collection_concurrency: int = Field(default=1, ge=0, le=4, alias="WORKER_COLLECTION_CONCURRENCY")
    # 긴 스캔·수집이 모든 실행기를 점유해도 여러 SaaS의 연동 확인과 올린 배포물의 탐지 저장을 동시에 진행한다.
    worker_check_concurrency: int = Field(default=2, ge=0, le=4, alias="WORKER_CHECK_CONCURRENCY")
    # SVN 저장소 읽기: 묶음 svn cat 하나의 파일 수·바이트와 동시 묶음 수(메모리는 대략 동시 수 × 바이트)
    svn_cat_batch_files: int = Field(default=500, ge=1, le=2000, alias="SVN_CAT_BATCH_FILES")
    svn_cat_batch_bytes: int = Field(default=64 << 20, ge=1 << 20, le=256 << 20, alias="SVN_CAT_BATCH_BYTES")
    svn_cat_parallel: int = Field(default=2, ge=1, le=8, alias="SVN_CAT_PARALLEL")
    svn_spool_entries: int = Field(default=2_000_000, ge=1, le=10_000_000, alias="SVN_SPOOL_ENTRIES")
    svn_spool_xml_bytes: int = Field(default=512 << 20, ge=1 << 20, le=2 << 30, alias="SVN_SPOOL_XML_BYTES")
    # file:// SVN 저장소를 읽어도 되는 폴더(쉼표로 나눈 컨테이너 안 절대 경로 — 작업자에 읽기 전용으로 붙인 곳). 비면 file://을 받지 않는다
    svn_file_roots_text: str = Field(default="", alias="SVN_FILE_ROOTS")

    @property
    def svn_file_roots(self) -> list[str]:
        """file:// SVN 저장소를 읽어도 되는 폴더(절대 경로만)"""
        return [root.strip() for root in self.svn_file_roots_text.split(",") if root.strip().startswith("/")]

    @property
    def effective_worker_concurrency(self) -> int:
        """실제로 띄울 작업 실행 프로세스 수

        자동 값은 쓸 수 있는 CPU 수까지 띄우되 쓸 수 있는 메모리(컨테이너 한도·지금 남은 메모리)에서 감독·수집·확인 몫을 뺀 만큼
        실행기 하나의 메모리 예산으로 나눈 수를 넘지 않는다(많아야 32). min(4, CPU 수)보다 줄이지 않는다.

        Returns:
            int: 명시한 실행기 수 또는 CPU·메모리에 따른 기본값.
        """
        if self.worker_concurrency:
            return self.worker_concurrency
        return auto_worker_concurrency(_usable_cpus(), _usable_memory())

    # 전달이 끝난 SIEM 이벤트를 보관하는 일수. 0이면 탐지·연결 이벤트를 계속 보관한다.
    # heartbeat·테스트 이벤트는 모든 목적지가 받은 뒤 일주일이면 지운다.
    siem_event_retention_days: int = Field(default=0, ge=0, le=3650, alias="SIEM_EVENT_RETENTION_DAYS")
    # 수집 기록(발급 목록·서비스 감사 이벤트의 실행·레코드)은 실행이 끝난 뒤 이 기간이 지나면 지운다(가장 최근의 완료 실행은 남긴다).
    metadata_retention_days: int = Field(default=365, ge=30, le=3650, alias="CREMORE_METADATA_RETENTION_DAYS")
    # install.ps1 -Check가 .env에 쓰는 Windows Hyper-V 예약 대역 "start-end,start-end". 비면 진단 항목을 뺀다.
    # 설치 진단 hyperv_port_range가 console_port와 api_port를 이 대역과 비교한다
    hyperv_excluded_port_ranges: str = Field(default="", alias="HYPERV_EXCLUDED_PORT_RANGES")

    # Database
    # 기본값이 없다: 설치가 DATABASE_URL을 준다(코드에 박힌 접속 아이디·비밀번호를 두지 않는다)
    database_url: str = Field(default="", alias="DATABASE_URL")
    # DATABASE_URL에 비밀번호가 없으면 넣는 비밀번호(Compose는 키 파일 POSTGRES_PASSWORD로 준다)
    postgres_password: str = Field(default="", alias="POSTGRES_PASSWORD", repr=False)

    @property
    def sqlalchemy_url(self) -> str:
        """
        DSN을 SQLAlchemy 동기 psycopg 드라이버 형식으로 맞춤 (resolve_database_url)

        Returns:
            str: postgresql+psycopg:// 로 시작하는 URL

        Raises:
            DatabaseUrlError: 주소가 없거나 비밀번호가 비었거나 자리표시일 때

        Examples:
            postgres://u:<p>@h/db -> postgresql+psycopg://u:<p>@h/db
            postgresql://u@h/db + POSTGRES_PASSWORD=<p> -> postgresql+psycopg://u:<p>@h/db
        """
        return resolve_database_url(self.database_url, self.postgres_password)

    # 이미 있는 S3 Inventory 보고서, 연결UUID/버킷 -> 보고서 위치(JSON). 넣으면 대시보드에서 고정으로 보인다.
    scan_inventory_manifests: str = Field(default="{}", alias="SCAN_INVENTORY_MANIFESTS")
    # 노출 탐지의 후보 찾기 엔진. rust는 네이티브 모듈(cremore_scan)을 쓰고, 불러오지 못하면 python으로 돈다(한 번 기록).
    # 결과가 같아 바꿔도 다시 스캔하지 않는다
    detection_scan_engine: Literal["python", "rust"] = Field(default="python", alias="DETECTION_SCAN_ENGINE")
    # 큰 배포물(256 MiB 이상)을 나눠 꺼내고 탐지할 프로세스 수. 1(기본)이면 나누지 않는다 — 5.6 GB 측정에서 여러 프로세스가
    # 한 프로세스보다 느렸다. 결과는 수와 상관없이 같고, 프로세스마다 탐지 엔진 하나만큼 메모리를 더 쓴다
    artifact_scan_processes: int = Field(default=1, ge=1, le=256, alias="ARTIFACT_SCAN_PROCESSES")
    # CI/콘솔 배포물은 설치 환경에 맞춰 조정할 수 있다. 기본값은 한 작업이 디스크·메모리를 무한 점유하지 않도록 둔다.
    artifact_max_input_bytes: int = Field(default=64 << 30, ge=1, alias="ARTIFACT_MAX_INPUT_BYTES")
    artifact_max_spool_bytes: int = Field(default=16 << 30, ge=1, alias="ARTIFACT_MAX_SPOOL_BYTES")
    artifact_max_zip_entries: int = Field(default=250_000, ge=1, alias="ARTIFACT_MAX_ZIP_ENTRIES")
    artifact_max_zip_directory_bytes: int = Field(default=32 << 20, ge=46, alias="ARTIFACT_MAX_ZIP_DIRECTORY_BYTES")
    artifact_max_upload_bytes: int = Field(default=64 << 30, ge=1, alias="ARTIFACT_MAX_UPLOAD_BYTES")
    artifact_upload_timeout_seconds: int = Field(default=3600, ge=1, alias="ARTIFACT_UPLOAD_TIMEOUT_SECONDS")
    artifact_max_concurrent_uploads: int = Field(default=2, ge=1, le=64, alias="ARTIFACT_MAX_CONCURRENT_UPLOADS")

    # Verification (발견한 자격증명을 발급처에 확인)
    # 기본 켬이고 관리자가 대시보드에서 켜고 끈다. disabled면 대시보드와 관계없이 설치 전체에서 잠근다.
    # 발견한 토큰을 쓰는 일(검증, 닿는 범위 확인, 발견한 App 개인키 확인, 다른 GitHub 호스트 재시도)을 모두 함께 잠근다.
    verification_mode: str = Field(
        default="enabled", alias="CREDENTIAL_VERIFICATION_MODE"
    )  # enabled(허용) | disabled(잠금)

    # AWS
    aws_region: str = Field(default="us-east-1", alias="AWS_REGION")
    # deploy/cloudformation/member-account-role.yaml의 S3 URL(선택). 넣으면 CloudFormation 빠른 생성 링크를 함께 준다.
    aws_onboarding_template_url: str = Field(default="", alias="AWS_ONBOARDING_TEMPLATE_URL")

    @property
    def verification_enabled(self) -> bool:
        """설치가 발견한 자격증명의 발급처 확인을 허용하는지

        Returns:
            bool: 발급처 확인 모드가 enabled이면 True.
        """
        return self.verification_mode == "enabled"

    def validate_safety(self, component: str = "api") -> None:
        """
        시작할 때 안전하지 않은 조합을 거절(fail closed)

        봉인 키와 트리거 고정값처럼 engine이 해석하는 검사는 진입점이 engine.settings_checker로 이어서 한다.

        Args:
            component: "api", "worker" 또는 "slack-events"(API 서버가 아니라 여는 주소는 보지 않고 TLS 쌍만 본다)
        """
        if component not in ("api", "worker", "slack-events"):
            raise ValueError("component must be 'api', 'worker' or 'slack-events'")
        # 키 파일을 읽지 못하면 빈 키로 보여 "키가 짧다"로 원인이 가려진다: 읽지 못한다는 코드 한 줄로 먼저 멈춘다
        if unreadable := unreadable_key_files():
            raise SystemExit(f"KEY_FILE_UNREADABLE: {', '.join(unreadable)} - {KEY_FILE_HINT}")
        # 설치 하나는 회사 하나다. 고객별 설치 설정이 남아 있으면 무시하고 뜨지 않는다: 그대로 뜨면 여러 조직의 로그인이
        # 이 설치의 DB 하나로 들어온다
        if os.environ.get("CREMORE_CUSTOMERS_FILE", "").strip():
            raise ValueError("CREMORE_CUSTOMERS_FILE was removed: one installation serves one company. "
                             "Run a separate installation per company and unset CREMORE_CUSTOMERS_FILE")
        if self.verification_mode not in ("disabled", "enabled"):
            raise ValueError("CREDENTIAL_VERIFICATION_MODE must be 'disabled' or 'enabled'")
        # 키를 건 지문은 CreMore의 책임이다: 키가 없으면 유출된 DB로 비밀값 추측을 확인할 수 있고, 나중에 키를 넣으면
        # 저장된 대조가 모두 고아가 된다.
        key = self.fingerprint_key_bytes
        if key is None or len(key) < 32:
            raise ValueError("FINGERPRINT_KEY requires at least 32 random bytes as hex "
                             "(Compose: docker compose -f deploy/compose/setup.yml run --rm setup)")
        key_bytes(self.control_sealing_key, "CONTROL_SEALING_KEY")
        audit_key = self.audit_chain_key_bytes  # 잘못된 키는 첫 감사 기록이 아니라 시작에서 멈춘다
        if self.isolated_deployment:
            if component == "worker" and self.worker_execution_role == "collector":
                if audit_key is not None:
                    raise ValueError("ISOLATED_COLLECTOR_AUDIT_CHAIN_KEY_FORBIDDEN")
            elif audit_key is None or audit_key == key:
                raise ValueError("ISOLATED_AUDIT_CHAIN_KEY_REQUIRED_AND_DISTINCT")
        if component in ("api", "slack-events") and bool(self.api_tls_cert_file) != bool(self.api_tls_key_file):
            raise ValueError("TLS_CERT_FILE and TLS_KEY_FILE must be configured together")
        # 로그인 없는 콘솔·API를 모든 인터페이스에 열지 않는다: 여는 주소는 IP 하나이고 0.0.0.0·::는 받지 않는다
        if component == "api":
            try:
                bind = ipaddress.ip_address(self.cremore_bind_address.strip())
            except ValueError:
                raise ValueError("CREMORE_BIND_ADDRESS must be one IP address") from None
            if bind.is_unspecified:
                raise ValueError("CREMORE_BIND_ADDRESS cannot be 0.0.0.0 or ::; use one internal IP")
        # 템플릿 URL은 CloudFormation 빠른 생성 링크만 더한다(스캐너 신원은 대시보드에서 승인).
        if component == "api" and self.aws_onboarding_template_url:
            template = urlsplit(self.aws_onboarding_template_url)
            if template.scheme != "https" or not template.hostname:
                raise ValueError("AWS_ONBOARDING_TEMPLATE_URL must be HTTPS")


# 지운 환경변수. 이제 아무 일도 하지 않으므로, 값이 남아 있으면 잠금이 풀린 줄 모르는 일이 없게 시작할 때 알린다
RETIRED_ENV = ("AUTH_MODE", "API_TOKEN", "API_ADMIN_TOKEN", "LEARNED_FP_MODE", "LEARNED_FP_THRESHOLD", "LEARNED_FP_MIN_SAMPLES", "LEARNED_FP_MAX_CONFIDENCE",
               "GATE_BLOCK_ENABLED", "GATE_MAX_WINDOW", "GATE_MAX_BLOCK_RULES", "GATE_MAX_BLOCK_PER_DAY", "GATE_DISABLE_BLOCK_FILE",
               "REHEARSAL_MODE_DEFAULT", "REHEARSAL_BLOCK_ENABLED", "REHEARSAL_REVOKE_ENABLED", "REHEARSAL_EMERGENCY_ENABLED",
               "REHEARSAL_REVOKE_GRACE_DAYS", "BUSINESS_CALENDAR_FILE", "REPASTE_WATCH_DAYS", "SCAN_SIGNING_KEY_FILE",
               "SCAN_SIGNING_PREVIOUS_PUBLIC_KEYS_FILE", "MCP_EXPOSE_LOCATORS", "OPRF_DAILY_LIMIT", "WATCHDOG_URL",
               "WATCHDOG_API_TOKEN_FILE", "WATCHDOG_ID", "WATCHDOG_ZONE", "WATCHDOG_HEARTBEAT_TOKEN_FILE", "WATCHDOG_STORE",
               "WATCHDOG_CONNECTIONS_FILE", "WATCHDOG_ALERT_URL", "GATE_ID", "GATE_TOKEN_FILE", "GATE_BIND",
               "CREDENTIAL_CAPABILITY_PROBE_MODE", "CREDENTIAL_CROSS_HOST_VERIFICATION",
               "IAM_POTENTIAL_ACCESS_MODE", "AWS_SECRETS_INVENTORY_MODE", "AWS_USAGE_LOOKUP_MODE",
               "SCAN_SCHEDULES_MODE", "SCAN_SQS_MODE", "SCAN_CHANGE_FEEDS_MODE", "SCAN_SQS_QUEUE_URL",
               "SCAN_SQS_PROFILE_ID", "SCAN_SQS_DEDICATED_ACKNOWLEDGED",
               "AWS_ORG_DISCOVERY_MODE", "AWS_ORG_DISCOVERY_EXTERNAL_ID", "AWS_ORG_DISCOVERY_INTERVAL_MINUTES",
               "AWS_ORG_DISCOVERY_EXCLUDE_ACCOUNTS", "AWS_ORG_DISCOVERY_OU_IDS", "AWS_SSO_DISCOVERY_MODE",
               "AWS_SSO_DISCOVERY_PERMISSION_SET", "AWS_SSO_DISCOVERY_INTERVAL_MINUTES",
               "AWS_SSO_DISCOVERY_EXCLUDE_ACCOUNTS", "PROFILE", "OPERATIONS_HEARTBEAT_MINUTES", "MAX_INPUT_BYTES",
               "MAX_OBJECT_SIZE_MB", "GITHUB_ENTERPRISE_HOSTS", "CREMORE_CUSTOMER_ID")


def server_options(bind: str, default_port: int, settings: Settings) -> dict:
    """서버 주소와 선택적 TLS 설정을 실행 인자로 바꾼다.

    Args:
        bind: 환경 설정에서 읽은 host:port.
        default_port: 포트를 생략했을 때 쓰는 프로세스별 기본값.
        settings: 인증서·개인 키 경로를 담은 설치 설정.

    Returns:
        dict: uvicorn에 전달할 host·port와, 두 파일이 모두 있으면 TLS 경로.
    """
    host, _, port = bind.partition(":")
    options = {"host": host or API_DEFAULT_HOST, "port": int(port or default_port)}
    if settings.api_tls_cert_file and settings.api_tls_key_file:
        options.update(ssl_certfile=settings.api_tls_cert_file, ssl_keyfile=settings.api_tls_key_file)
    return options


@lru_cache
def warn_retired_settings() -> None:
    """퇴역env는 값 없이 이름만 알린다. 실제 키가 없는 gate 호스트에서도 같은 경고를 쓴다."""
    if retired := sorted(name for name in RETIRED_ENV if os.environ.get(name, "").strip()):
        logging.getLogger(__name__).warning("removed settings are ignored: %s", ", ".join(retired))


@lru_cache
def get_settings(component: str = "api") -> Settings:
    """
    환경변수 설정을 한 번 읽고 형식·안전 조건을 검사

    Args:
        component: "api", "worker" 또는 "slack-events"

    Returns:
        Settings: 검사를 통과한 설정 (프로세스당 하나)

    Raises:
        SystemExit: DB 접속 주소·비밀번호를 쓸 수 없을 때 `코드: 안내` 한 줄로 멈춘다(DatabaseUrlError)
    """
    settings = Settings()
    settings.validate_safety(component)
    try:
        resolve_database_url(settings.database_url, settings.postgres_password)
    except DatabaseUrlError as exc:
        raise SystemExit(str(exc)) from None
    warn_retired_settings()
    return settings


# SIEM export (내보내기 프로세스만 읽는 JSON 파일 설정: 스캐너 설정·키·수집 자격증명은 없다)
SIEM_CONFIG_MAX_BYTES = 131072


class SiemDestination(BaseModel):
    """SIEM 목적지 하나"""

    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)
    id: str = Field(pattern=r"^[a-z][a-z0-9_-]{0,63}$")
    provider: str = Field(pattern=r"^[a-z][a-z0-9_-]{0,63}$")
    options: dict[str, object] = Field(default_factory=dict, max_length=32)
    # native: CreMore 스키마 v1. ocsf: 맞는 클래스가 있는 이벤트(탐지·관리 작업)는 OCSF 1.3.0,
    # 나머지는 native 그대로(cremore/engine/siem/event_format_engine.py).
    format: Literal["native", "ocsf"] = "native"

    @model_validator(mode="after")
    def encodings_agree(self):
        """ocsf 형식에 CEF·LEEF 메시지 형식을 함께 고르지 못하게 한다 (SIEM_FORMAT_CONFLICT)

        Returns:
            SiemDestination: 형식 조합 검사를 통과한 현재 목적지.
        """
        if self.format == "ocsf" and self.options.get("message_format") in ("cef", "leef"):
            # CEF·LEEF는 native 이벤트를 싣는 형식이지 OCSF를 싣지 않는다.
            raise ValueError("SIEM_FORMAT_CONFLICT")
        return self


class SiemExportConfig(BaseModel):
    """SIEM 내보내기 설정 파일 전체"""

    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)
    schema_version: int = 1
    destinations: list[SiemDestination] = Field(min_length=1, max_length=32)
    allow_plugins: list[str] = Field(default_factory=list, max_length=32)
    poll_seconds: float = Field(default=5.0, ge=0.2, le=3600)
    batch_size: int = Field(default=100, ge=1, le=1000)
    # 0이면 계속 재시도(대기 상한 1시간)해 SIEM 장애가 저절로 풀린다. 양수면 그만큼 실패한 이벤트를 보류하고
    # 관리자가 풀어 준다(POST /api/v1/siem/destinations/{id}/release-held).
    max_attempts: int = Field(default=0, ge=0, le=1000)

    @model_validator(mode="after")
    def unique_destinations(self):
        """설정 판(1만), 목적지 ID 중복, allow_plugins(중복 없이 목적지가 쓰는 provider만)를 검사

        Returns:
            SiemExportConfig: 설정 판·목적지·플러그인 중복 검사를 통과한 현재 설정.
        """
        if self.schema_version != 1:
            raise ValueError("SIEM_CONFIG_VERSION_UNSUPPORTED")
        if len({item.id for item in self.destinations}) != len(self.destinations):
            raise ValueError("SIEM_DESTINATION_DUPLICATE")
        external = set(self.allow_plugins)
        if len(external) != len(self.allow_plugins) or not external.issubset(
            {item.provider for item in self.destinations}
        ):
            raise ValueError("SIEM_PLUGIN_ENABLEMENT_INVALID")
        return self


def load_siem_config(path: str) -> SiemExportConfig:
    """
    SIEM 내보내기 설정 파일을 읽고 검사

    Args:
        path: JSON 설정 파일 경로

    Returns:
        SiemExportConfig: 검사를 통과한 설정
    """
    try:
        with Path(path).open("rb") as source:
            raw = source.read(SIEM_CONFIG_MAX_BYTES + 1)
        if len(raw) > SIEM_CONFIG_MAX_BYTES:
            raise ValueError("SIEM_CONFIG_TOO_LARGE")
        return SiemExportConfig.model_validate(json.loads(raw))
    except (OSError, ValueError):
        # pydantic·JSON 오류 메시지에 설정 속 자격증명이 그대로 실릴 수 있어 고정 코드만 남긴다.
        raise ValueError("SIEM_CONFIG_INVALID") from None


# Detection (탐지 엔진 표지: 결과·내보내기에 남는 이름과 판)
DETECTION_ENGINE_NAME = "cremore-native"
DETECTION_ENGINE_VERSION = "0.1.0"


# External API (외부 API 주소)
# github.com의 REST API
GITHUB_API_URL = "https://api.github.com"
# github.com 웹 주소
GITHUB_WEB_URL = "https://github.com"
# github.com 개인 토큰 설정 화면 (공개 저장소 연결 안내)
GITHUB_TOKEN_SETTINGS_URL = "https://github.com/settings/tokens"
# Notion 공개 API
NOTION_API_URL = "https://api.notion.com"
# Notion 웹 주소(페이지 링크는 뒤에 /<페이지 ID>)와 통합 관리 화면(연결 안내)
NOTION_WEB_URL = "https://www.notion.so"
NOTION_INTEGRATIONS_URL = "https://www.notion.so/my-integrations"
# AWS 콘솔: S3 객체 링크(뒤에 /<버킷>?prefix=...)와 IAM 화면(S3 연결 안내)
AWS_S3_CONSOLE_OBJECT_URL = "https://s3.console.aws.amazon.com/s3/object"
AWS_IAM_CONSOLE_URL = "https://console.aws.amazon.com/iam/"
# Slack Web API(메서드 이름을 뒤에 붙인다)
SLACK_API_URL = "https://slack.com/api/"
SLACK_OAUTH_AUTHORIZE_URL = "https://slack.com/oauth/v2/authorize"
SLACK_OAUTH_RETURN_PATH = "/slack/oauth"
SLACK_OAUTH_TTL = timedelta(minutes=10)
# history scope는 실시간 이벤트와 끊긴 구간·지난 기간 다시 읽기(conversations.history)에 쓴다. 사용자 토큰·관리자 권한은 요청하지 않는다.
# 담당자 DM은 users:read.email로 수신자를 찾고 im:write로 대화를 연 뒤 기존 chat:write로 발송한다. files:read는 감시 채널에
# 올린 파일을 받아 검사한다(없으면 파일만 건너뛴다).
SLACK_OAUTH_BOT_SCOPES = ("channels:read", "groups:read", "chat:write", "channels:join", "users:read",
                         "channels:history", "groups:history", "im:write", "users:read.email", "files:read")
# 봇 토큰을 실어 보내도 되는 Slack 파일 호스트(주소의 호스트와 정확히 같아야 한다 —
# https://docs.slack.dev/messaging/working-with-files/). 한계: GovSlack 같은 다른 Slack 파일 호스트는 받지 않는다
SLACK_FILE_HOSTS = ("files.slack.com",)
# 봇 토큰 권한(auth.test의 x-oauth-scopes)을 다시 묻는 간격(초) — 다시 설치해 권한이 늘면 이 안에 파일을 읽기 시작한다
SLACK_DLP_SCOPE_CACHE_SECONDS = 300
# Slack 연결 화면은 한 번에 한 페이지만 조회한다. 메시지 이력은 읽지 않는다.
SLACK_SETUP_CHANNEL_LIMIT = 100
SLACK_SETUP_LABEL_MAX_LENGTH = 200
SLACK_SETUP_CURSOR_MAX_LENGTH = 2048
# 실시간 DLP: 원문은 제한된 메모리 큐에서만 처리한다. 끊긴 구간(수신기 재시작·큐 가득 참·늦은 이벤트·처리 실패)과 채널을
# 넣을 때의 지난 기간은 slack_dlp_gaps에 남기고 따로 스레드가 conversations.history로 다시 읽는다.
SLACK_DLP_QUEUE_SIZE = 128
# 채널을 감시에 넣을 때 다시 읽는 지난 기간(일): 고를 수 있는 값·기본(30일)·상한
SLACK_DLP_BACKFILL_CHOICES = (0, 7, 30, 90)
SLACK_DLP_BACKFILL_DEFAULT_DAYS = 30
SLACK_DLP_BACKFILL_DAYS = 90
# 감시 대상으로 받는 본문 상한(UTF-8, HTTP 본문 상한과 같다). 넘으면 검사하지 않고 감사·경고로 남긴다
SLACK_DLP_MAX_TEXT_BYTES = 262144
# 본문은 이 크기의 창으로 나눠 검사한다. 창끼리 겹쳐 이보다 짧은 비밀은 창 경계에 걸려도 한 창 안에 온전히 든다
SLACK_DLP_SCAN_WINDOW_BYTES = 65536
SLACK_DLP_SCAN_OVERLAP_BYTES = 16384
SLACK_DLP_EVENT_MAX_AGE_SECONDS = 600
# 20개 제품 제한 대신 대규모 요청/설정의 메모리 안전 상한만 둔다.
SLACK_DLP_MAX_CHANNELS = 1000
SLACK_CHANNEL_JOIN_BATCH_SIZE = 10
SLACK_CHANNEL_INVENTORY_MAX_PAGES = 100
SLACK_DLP_MAX_ATTEMPTS = 5
SLACK_DLP_HTTP_MAX_BYTES = 262144
SLACK_DLP_SIGNATURE_MAX_AGE_SECONDS = 300
SLACK_DLP_RECEIVER_START_SECONDS = 5
SLACK_DLP_EVENTS_PATH = "/api/v1/hooks/slack"
# SLACK_EVENTS_BIND에서 빠진 수신기 포트의 기본값
SLACK_EVENTS_DEFAULT_PORT = 8081
SLACK_DLP_QUEUE_POLL_SECONDS = 0.1
SLACK_DLP_RUNTIME_POLL_SECONDS = 1
SLACK_DLP_SHUTDOWN_WAIT_SECONDS = 15
SLACK_DLP_HEARTBEAT_FRESH_SECONDS = 15
SLACK_DLP_MAX_GAPS = 20
SLACK_DLP_MAX_INTERVALS = 100
SLACK_DLP_PRUNE_INTERVAL_SECONDS = 3600
SLACK_DLP_RECEIPT_RETENTION_DAYS = 7
SLACK_DLP_CLEAN_RETENTION_DAYS = 1
SLACK_DLP_RECENT_MESSAGE_LIMIT = 30
SLACK_DLP_MAX_DETECTIONS = 30
SLACK_DLP_FUTURE_TOLERANCE_SECONDS = 30
SLACK_DLP_AUTHOR_CACHE_SIZE = 512
SLACK_DLP_AUTHOR_CACHE_SECONDS = 300
SLACK_DLP_AUTHOR_MAX_LENGTH = 120
SLACK_DLP_POST_PACING_SECONDS = 1.1
SLACK_DLP_MAX_RETRY_DELAY_SECONDS = 3600
SLACK_DLP_RETRY_BACKOFF_BASE = 2
SLACK_DLP_MAX_WARNING_ITEMS = 10
SLACK_DLP_LEASE_NAMESPACE = 913071
SLACK_DLP_LEASE_KEY = 1
# 제어면 스케줄러 리더 잠금과 바퀴 간격(초)
CONTROL_SCHEDULER_LEASE_NAMESPACE = 913072
CONTROL_SCHEDULER_LEASE_KEY = 1
CONTROL_SCHEDULER_SECONDS = 30
SLACK_DLP_PERMANENT_ERRORS = frozenset({
    "SLACK_INVALID_AUTH", "SLACK_TOKEN_REVOKED", "SLACK_TOKEN_EXPIRED",
    "SLACK_CHANNEL_NOT_FOUND", "SLACK_NOT_IN_CHANNEL", "SLACK_IS_ARCHIVED", "SLACK_MISSING_SCOPE",
    "SLACK_DLP_CHANNEL_NOT_READY", "SLACK_CANNOT_REPLY_TO_MESSAGE", "SLACK_THREAD_NOT_FOUND",
})
SLACK_TOKEN_DOCS_URL = "https://docs.slack.dev/authentication/tokens/"
# Slack 메시지 후보 룰은 실시간 입력에만 추가한다. 길이는 검사 예산이지 발급 보장이 아니다.
SLACK_MESSAGE_CANDIDATE_MAX_LENGTH = 1000
SLACK_MESSAGE_RULE_DOCS = {
    "slack": SLACK_TOKEN_DOCS_URL,
    "openai": "https://developers.openai.com/api/reference/overview",
    "google": "https://docs.cloud.google.com/docs/authentication/api-keys",
    "gitlab": "https://docs.gitlab.com/security/tokens/",
    "npm": "https://docs.npmjs.com/about-access-tokens/",
    "stripe": "https://docs.stripe.com/keys",
    "sendgrid": "https://www.twilio.com/docs/sendgrid/api-reference/api-key-permissions",
    "telegram": "https://core.telegram.org/bots/api#authorizing-your-bot",
    "jwt": "https://www.rfc-editor.org/rfc/rfc7519",
    "bearer": "https://www.rfc-editor.org/rfc/rfc6750",
    "generic": "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html",
    "database": "https://www.postgresql.org/docs/current/libpq-connect.html#LIBPQ-CONNSTRING-URIS",
}
SLACK_MESSAGE_PLACEHOLDER_VALUES = frozenset({
    "changeme", "password", "example", "example123", "your-password", "your_password",
})
SLACK_CLIENT_URL = "https://app.slack.com/client"
SLACK_DLP_CONSOLE_PATH = "/?view=sources&service=slack&slack_tab=monitor"

# Slack 알림 표현 (동적 값은 plain_text, 강조는 고정 문구에만 적용)
SLACK_MESSAGE_HEADER_MAX = 150
SLACK_MESSAGE_TEXT_MAX = 3000
SLACK_MESSAGE_FIELD_MAX = 2000
SLACK_MESSAGE_FIELDS_PER_BLOCK = 4
SLACK_MESSAGE_COLORS = {"CRITICAL": "#D92D20", "HIGH": "#EA580C", "MEDIUM": "#D69E00",
                        "LOW": "#2563EB", "INFO": "#0D9488", "UNKNOWN": "#64748B"}


# Timeout (외부 호출·작업 시간 제한, 초)
# 제품 밖 수집 CLI(cremore-coverage, GitHub 수집기)의 CreMore·GitHub API 요청 한 번
COLLECTOR_CLI_HTTP_TIMEOUT_SECONDS = 30.0
# SMTP·Slack 호출 한 번
CONTACT_CALL_TIMEOUT_SECONDS = 10.0
# 연락 발송 한 번 전체. 그때까지 닿지 못한 대상은 보내지 못함으로 보고한다
CONTACT_SEND_BUDGET_SECONDS = 60.0
# Slack 알림 호출 한 번
SLACK_ALERT_TIMEOUT_SECONDS = 10.0
# 알림 전달 한 번이 발송 순서를 기다리는 최대 시간. 더 긴 대기(Slack 429)는 그 회차를 끝낸다
SLACK_ALERT_MAX_WAIT_SECONDS = 2.5
# IAM Roles Anywhere credential_process 도우미 실행 한 번
ROLES_ANYWHERE_HELPER_TIMEOUT_SECONDS = 30
# S3 Inventory 보고서 읽기 한 번
S3_INVENTORY_MAX_SECONDS = 300
# CloudTrail Lake·CloudWatch·Athena 로그 쿼리 한 번
AWS_LOG_QUERY_MAX_SECONDS = 30
# IAM 자격증명 보고서를 처음 요청하면 AWS가 몇 초 동안 만든다. 수집 한 번이 완성을 기다리는 최대 시간과 다시 묻는 간격.
# 넘기면 CREDENTIAL_REPORT_PENDING으로 남기고 다음 수집이 채운다
AWS_CREDENTIAL_REPORT_WAIT_SECONDS = 30
AWS_CREDENTIAL_REPORT_POLL_SECONDS = 3
# GitHub 응답과 본문 읽기를 기다리는 시간. 압축 해제와 파일 검사는 GITHUB_ARCHIVE_TOTAL_SECONDS에만 센다
GITHUB_ARCHIVE_READ_SECONDS = 120
# 저장소 압축 파일 하나의 전체 처리 시간
GITHUB_ARCHIVE_TOTAL_SECONDS = 30 * 60
# GitHub Enterprise 내보내기 파일 내려받기
GITHUB_EXPORT_DOWNLOAD_SECONDS = 300
# 작업자 루프에서 GitHub 자동 설치가 쓰는 몫. 나머지는 다음 회차에 한다
GITHUB_ENTERPRISE_BUDGET_SECONDS = 20
# 그중 원본 하나의 몫
GITHUB_ENTERPRISE_SOURCE_SECONDS = 15
# 남은 시간이 이보다 적으면 다음 원본은 다음 회차로 미룬다
GITHUB_ENTERPRISE_MIN_SOURCE_SECONDS = 3
# Scale the read budget with the number of due roots, between the pass minimum
# and maximum. Start the timer after planning. When the budget expires, defer
# remaining roots to the next pass, which reads the oldest ones first.
CHANGE_FEED_PASS_SECONDS = 20
CHANGE_FEED_ROOT_SECONDS = 0.25
# 한계: 상한은 작업자 생존 확인(heartbeat 파일 180초)의 절반이다 — 회차가 끝나야 제어 루프가 다음 생존 신호를 쓴다. 루트는 실행기
# 수만큼 동시에 읽으므로 한 주기(기본 5분)에 보는 루트 수는 루트당 읽기 시간과 SaaS·클라우드의 요청 간격에 달렸다. 넘는 루트는
# 다음 회차에 가장 먼저 읽히고 주기가 그만큼 길어진다
CHANGE_FEED_PASS_MAX_SECONDS = 90


# Retry (재시도)
# 고객 측 수집 CLI가 CreMore API 요청을 보내는 최대 횟수. 같은 요청을 다시 보내므로 실행·묶음이 새로 생기지 않는다
COLLECTOR_CLI_ATTEMPTS = 3
# 속도 제한을 기다리며 GET을 다시 시도하는 최대 횟수
HTTP_PACED_ATTEMPTS = 10
# 그동안 기다리는 속도 제한 대기 시간 합계. 넘으면 거절을 그대로 돌려준다
HTTP_PACED_COOLDOWN_SECONDS = 120.0
# 로그 쿼리 결과를 다시 확인하는 최대 횟수
AWS_LOG_QUERY_MAX_POLLS = 10


# Rate limit (요청 간격)
# GitHub 2차 속도 제한(엔드포인트당 분당 약 900점, 동시 100요청) 아래로 두려고 출처·자격증명당 초당 10요청. 작업자의 페이싱 저장소가 모든 프로세스에 함께 건다
GITHUB_REQUEST_INTERVAL_SECONDS = 0.1
# 연결 하나의 요청 간격(초당 2.5회)
NOTION_REQUEST_INTERVAL_SECONDS = 0.4
# GitLab.com 수집 토큰 하나의 요청 간격(GitLab.com 인증 API 한도 분당 2,000회에 맞춤 — 그 밖의 한도는 429·RateLimit 응답으로 기다린다)
GITLAB_REQUEST_INTERVAL_SECONDS = 0.03
# GitLab.com 저장소 파일(지금 내용)을 동시에 읽는 요청 수
GITLAB_PROJECT_READ_CONCURRENCY = 8
# 자체 운영·Dedicated GitLab의 기본 요청 간격(초당 10회)과 동시 읽기: 가장 작은 참조 구성(1,000명)의 목표 API 부하가 초당 20회라
# (https://docs.gitlab.com/administration/reference_architectures/) 회사 GitLab 한 대에 그 절반 아래로 둔다. 연결 고급 설정이 바꾼다
GITLAB_SELF_MANAGED_REQUEST_INTERVAL_SECONDS = 0.1
GITLAB_SELF_MANAGED_READ_CONCURRENCY = 4
# 회사 GitLab으로 가는 모든 요청의 User-Agent(GitLab 관리자가 접근 로그에서 CreMore의 요청을 알아보게 — 기본 python-httpx 대신)
GITLAB_USER_AGENT = f"CreMore/{APP_VERSION}"
# GitLab이 바쁠 때(시간 초과·연결 끊김·5xx·기다려도 남은 429) 같은 읽기를 다시 보내는 횟수와 첫 대기(초, 두 배씩 — 그동안 그 토큰의 모든 읽기가 멈춘다)
GITLAB_BUSY_RETRIES = 2
GITLAB_BUSY_BACKOFF_SECONDS = 5.0
# Slack 알림 메시지 간격
SLACK_ALERT_PACING_SECONDS = 1.1


# Budget (페이지·요청·배치 예산)
# 이보다 큰 객체 하나는 건너뛴다. 자격증명은 작고, 수 GB 파일을 메모리에 읽을 가치는 없다
COLLECTOR_MAX_OBJECT_BYTES = 50 * 1024 * 1024
# SVN 저장소 읽기: svn 클라이언트(이미지의 별도 실행 파일), 변경 피드 호출 하나의 시간 상한(초),
# 이름만 보고 받지 않는 미디어 확장자(형식 판정이 어차피 미디어로 건너뛰는 이미지·소리·영상·글꼴만 — 게임 엔진 자산은 받는다).
# 한계: 확장자가 미디어인데 내용이 글인 파일은 읽지 않는다
SVN_PROGRAM = "/usr/bin/svn"
# svn+ssh 터널의 ssh·서버 키 받기, Kerberos 티켓 받기(이미지의 별도 실행 파일)
SVN_SSH_PROGRAM = "/usr/bin/ssh"
SVN_SSH_KEYSCAN_PROGRAM = "/usr/bin/ssh-keyscan"
# svn+ssh 세션의 svn·ssh에만 붙이는 실행 uid의 계정 대리(이미지 빌드 단계의 deploy/docker/uid-account.c)
SVN_SSH_ACCOUNT_LIBRARY = "/usr/lib/cremore-uid-account.so"
SVN_KINIT_PROGRAM = "/usr/bin/kinit"
SVN_FEED_CALL_SECONDS = 15
SVN_SKIP_SUFFIXES = ("png", "jpg", "jpeg", "gif", "bmp", "tif", "tiff", "ico", "webp", "heic", "avif", "psd", "mp3", "wav",
                     "ogg", "flac", "m4a", "mid", "midi", "mp4", "mov", "mkv", "webm", "avi", "otf", "woff", "woff2")
# 이력 한 실행의 양(연결 설정 "예전 판 한 번에 읽는 양"): 판 수, 파일 수
SVN_HISTORY_AMOUNTS = {"500": (500, 20_000), "2000": (2_000, 50_000), "5000": (5_000, 100_000)}
# API가 받는 요청 본문 하나의 최대 크기(배포물 올리기는 흘려 받아 이 한도 밖)
MAX_INPUT_BYTES = 8 << 20
# 배포물 검사의 탐지 저장을 작업자에게 맡긴 api가 결과를 기다리는 시간과 다시 보는 간격. 넘으면 대기 응답을 준다
SCAN_SAVE_WAIT_SECONDS, SCAN_SAVE_POLL_SECONDS = 30.0, 0.5
COLLECTOR_MAX_CHUNK_BYTES = 1 << 20
# 알림 하나가 세려고 읽는 자격증명의 열린 위치 수. 넘으면 "1,000+"로 보인다
ALERT_PLACES_READ = 1000
# 수집기 한 번의 기본 요청 예산
COLLECTOR_MAX_REQUESTS = 10_000
# 대상 목록(버킷·저장소·페이지) 한 번에 담는 항목 수. 넘으면 그 목록은 PARTIAL이다
CATALOG_MAX_LISTED = 1_000_000
# 조직 정보 조회 한 번의 요청 예산
AWS_ORG_CONTEXT_MAX_REQUESTS = 5000
# 조직 정보 조회 한 번의 항목 예산
AWS_ORG_CONTEXT_MAX_ITEMS = 100000
# CloudTrail 이벤트 기록이 담는 기간(90일)
AWS_USAGE_WINDOW_DAYS = 90
# 사용 기록 화면 한 쪽의 이벤트 수
AWS_USAGE_PAGE_SIZE = 50
# 새로 고침 한 번이 읽는 리전 수. 모든 선택 리전을 켠 계정에서도 한 번의 비용을 묶는다
AWS_USAGE_REGION_LIMIT = 25
# 리전당 읽는 이벤트 수
AWS_USAGE_EVENTS_PER_REGION = 1000
# 사용 기록 조회 한 번의 요청 예산
AWS_USAGE_MAX_REQUESTS = 10_000
# 정확히 세는 출발 주소 수. 그 밖의 주소에서 온 이벤트는 sources_untracked에만 더한다
AWS_USAGE_MAX_SOURCES = 256
# 사용 기록 수집 한 차례의 페이지 수
CREDENTIAL_USAGE_PAGES_PER_TURN = 20
# secret scanning 알림 페이지 수
GITHUB_SECRET_SCANNING_MAX_PAGES = 10
# 알림 한 페이지의 항목 수
GITHUB_SECRET_SCANNING_PER_PAGE = 100
# 팀 구성원 목록 페이지 수
GITHUB_MEMBER_MAX_PAGES = 3
# 구성원 한 페이지의 항목 수
GITHUB_MEMBER_PAGE_SIZE = 100
# 조직·설치 1,000개까지
GITHUB_ENTERPRISE_INSTALL_MAX_PAGES = 10
# 감사 로그 조회 한 번의 페이지 수
GITHUB_AUDIT_PAGE_CAP = 100
# 변경 피드 한 회차가 보는 범위 프로필 수
CHANGE_FEED_MAX_PROFILES = 1000
# 루트 하나의 변경 조회 요청 수
CHANGE_FEED_REQUESTS_PER_ROOT = 60
# 소유자 맥락 수집 한 번의 요청 수
OWNERSHIP_MAX_CONTEXT_REQUESTS = 700
# 소유자 맥락 스윕 한 번이 보는 탐지 수
OWNERSHIP_SWEEP_BATCH = 20
# 감사 체인 봉인 한 묶음의 행 수
AUDIT_SEAL_BATCH = 1000
# 한 회차의 묶음 수(최대 10,000행). 나머지는 다음 회차에 봉인한다
AUDIT_SEAL_BATCHES = 10
# 감사 체인 검증 한 쪽의 행 수
AUDIT_VERIFY_PAGE = 2000
# 알림 전달 한 회차가 가져오는 이벤트 수
SLACK_ALERT_BATCH = 100
# 깨끗한 객체를 한 쓰기 트랜잭션에 묶는 수
SCAN_BATCH_OBJECTS = 64
# 미리 읽어 두는 객체 수
SCAN_PREFETCH_WINDOW = 16
# 미리 읽어 둘 수 있는 바이트 합계
SCAN_PREFETCH_MAX_BYTES = 256 << 20
# 유지 보수 회차 한 번에 원본마다 설치·연결하는 조직 수
GITHUB_ENTERPRISE_PER_TICK = 5
# 대기열에 둘 수 있는 설치 수
GITHUB_ENTERPRISE_MAX_QUEUED = 1000
# Notion 블록을 함께 읽는 스레드 수
NOTION_FETCH_WORKERS = 3


# Heartbeat (생존 신호 파일 기본 경로: Compose 상태 검사가 이 파일의 수정 시각을 본다)
SIEM_HEARTBEAT_FILE_DEFAULT = "/tmp/cremore-siem.heartbeat"


# Interval (주기)
# 작업자 하나가 SIEM에 platform.heartbeat를 남기는 주기(분). 끊기면 SIEM 규칙이 경보를 낸다
OPERATIONS_HEARTBEAT_MINUTES = 5
# 운영 상태 평가 주기
OPERATIONS_EVALUATOR_INTERVAL_SECONDS = 60
# 보관 기간 정리 주기
RETENTION_INTERVAL_SECONDS = 3600
# 감사 체인 전체 검증 주기
AUDIT_ANCHOR_SECONDS = 3600
# 소유자 맥락 스윕 주기
OWNERSHIP_SWEEP_SECONDS = 600
# 커서부터 모든 이벤트를 다시 읽는 주기. 그 사이에는 새 이벤트만 읽는다
SLACK_ALERT_FULL_READ_SECONDS = 30
# 보관 중인 기록 전체에서 SLACK_ALERT_LAG보다 늦게 커밋된 쓰기를 찾는 주기
SLACK_ALERT_SWEEP_SECONDS = 3600
# GitHub Enterprise 내보내기 주기
GITHUB_EXPORT_INTERVAL = timedelta(hours=24)
# 변경 피드 기본 주기(분)
CHANGE_FEED_DEFAULT_MINUTES = 5
# Okta API 토큰 목록 수집 주기(분)
OKTA_INVENTORY_SCHEDULE_MINUTES = 1440
OKTA_AUDIT_SCHEDULE_MINUTES = 60

ENTRA_INVENTORY_SCHEDULE_MINUTES = 1440
ENTRA_AUDIT_SCHEDULE_MINUTES = 60
# AWS Organizations 계정 발견을 다시 도는 주기(분)
AWS_ORG_DISCOVERY_INTERVAL_MINUTES = 60
# 일시 정지한 수집을 다시 보는 주기
METADATA_PAUSE_RECHECK_SECONDS = 30
# 깨끗한 객체 묶음을 쓰는 최대 간격
SCAN_BATCH_SECONDS = 1.0
# 루트 실행의 시간 한도보다 이만큼 앞에서 배포물 읽기를 멈추고, 찾은 것·배포물 안 이어 읽을 자리·다 읽은 곳을 저장한 뒤
# 실행을 마친다(한도에 걸려 끊기면 그 배포물에서 찾은 것과 자리를 잃는다)
SCAN_WRAP_UP_SECONDS = 60
# 쓰기 사이에 취소·승인을 다시 읽는 최소 간격
RUNTIME_CHECK_SECONDS = 1.0
# 재개 가능한 스윕이 뒤에 기다리는 변경 스캔을 찾아 양보하는 주기
RUNTIME_YIELD_SECONDS = 5.0
# Notion 계획의 검색 순회가 진행 시각을 저장하는 최소 간격. 중단되면 이만큼과 요청 하나만 잃는다
RUNTIME_WALK_SAVE_SECONDS = 5.0


# Lease and lifetime (임대·유효 기간)
# 알림 전달 임대. 한 회차(속도를 맞춘 메시지 몇 개, 각각 SLACK_ALERT_TIMEOUT_SECONDS)보다 길다
SLACK_ALERT_LEASE_SECONDS = 300
# 스캔 작업 임대
RUNTIME_LEASE_SECONDS = 120
# 수집 회차는 시작 후 이 안에 끝나야 한다. 그 뒤 묶음과 종료는 거절한다
COVERAGE_RUN_LIFETIME = timedelta(hours=6)
# 사용 기록 수집 한 번의 최대 경과 시간
CREDENTIAL_USAGE_MAX_ELAPSED = timedelta(hours=6)
# 일시 정지 만료 여유
METADATA_PAUSE_EXPIRY_MARGIN = timedelta(minutes=10)
# GitHub가 거절·실패·지연하면 그 원본이 기다리는 시간
GITHUB_ENTERPRISE_PAUSE = timedelta(minutes=15)
# 이보다 오래 점유된 설치는 다시 대기열에 넣는다
GITHUB_ENTERPRISE_LEASE = timedelta(minutes=10)
# 엔터프라이즈 조직 목록을 재사용하는 시간
GITHUB_ENTERPRISE_LISTING_TTL = timedelta(minutes=10)
# 실패한 설치 기록 보관 기간
GITHUB_ENTERPRISE_FAILED_KEPT = timedelta(days=30)
# 권한 확인 결과를 믿는 시간
ONBOARDING_CHECK_MAX_AGE = timedelta(minutes=30)
# 연결 마법사 세션 유효 기간
ONBOARDING_SESSION_TTL = timedelta(minutes=30)
# 연결 마법사·권한 확인 작업 하나의 기본 상한. 권한 확인은 SaaS·클라우드가 계정·리전 수만큼 더한다(check_budget)
ONBOARDING_JOB_MAX_REQUESTS = 100
ONBOARDING_JOB_MAX_SECONDS = 120
# 분할 권한 점검이 다른 작업에도 실행 기회를 준 뒤 다시 임대되는 간격(초).
ONBOARDING_CHECK_YIELD_SECONDS = 1
# 더 필요하다고 답한 호출 하나마다 늘리는 시간 한도(초)
ONBOARDING_SECONDS_PER_EXTRA_REQUEST = 1
# SaaS·클라우드가 찾은 대상, 한 번에 권한을 확인할 대상, 노출 검사 범위로 나열·선택할 리소스의 최대 수
ONBOARDING_MAX_TARGETS = 10000
ONBOARDING_MAX_CHECK_TARGETS = 100
ONBOARDING_MAX_RESOURCES = 10000
# 노출 검사 리소스 목록 조회 한 번(자식 연결 전체)의 요청 예산
ONBOARDING_LISTING_MAX_REQUESTS = 100
# 늘린 시간 한도도 초안 만료 이만큼 전에 멈춰, 만료로 처음부터 다시가 아니라 시간 한도로 답한다
ONBOARDING_EXPIRY_MARGIN_SECONDS = 30
# 스캔 계획 유효 기간
SCOPE_PLAN_TTL = timedelta(minutes=15)
# 범위 선택 초안 유효 기간
SCOPE_DRAFT_TTL = timedelta(minutes=30)
# 계획이 거절된 범위(멈춘 연결, 바뀐 승인)를 같은 열린 슬롯에 다시 계획하지 않는 시간. 프로세스 메모리에만 두고 슬롯을 소비하지 않는다
TRIGGER_REFUSAL_SECONDS = 300
# 같은 이벤트를 하나로 모으는 시간
TRIGGER_DEBOUNCE_SECONDS = 5
# 이벤트 작업을 모으는 기본 대기
EVENT_DEBOUNCE_SECONDS = 2
# 이벤트 작업을 늦추는 최대 시간
EVENT_MAX_DELAY_SECONDS = 10
# 알림이 위치 점수를 기다리는 시간. 지나면 점수 없이 보낸다
SLACK_ALERT_SETTLE_SECONDS = 60
# 오탐 종료가 유지돼야 하는 시간. 학습한 프로필이 금방 다시 열 수 있다
SLACK_ALERT_FP_SETTLE_SECONDS = 10
# 알림을 잠시 미루는 시간
SLACK_ALERT_DEFER_SECONDS = 2
# 만료 전 세션 캐시를 버리는 여유
AWS_SESSION_CACHE_MARGIN = timedelta(minutes=5)
# Identity Center가 쓸 수 있는 만료를 주지 않을 때만 가정한다. 잘못된 값이 죽은 자격증명을 붙잡지 않게 짧게 둔다
AWS_SSO_FALLBACK_LIFETIME = timedelta(minutes=15)
# 설치 토큰을 만료 전에 새로 받는 여유
GITHUB_TOKEN_REFRESH_SKEW = timedelta(seconds=120)


# Tolerance (지연·시계 오차·겹침 허용치)
# 늦게 커밋된 쓰기(또는 시계가 늦은 호스트)를 순서대로 읽어 주는 허용치
SLACK_ALERT_LAG = timedelta(minutes=5)
# 빠른 읽기는 지난 읽기의 마지막 이벤트보다 이만큼 앞에서 시작한다
SLACK_ALERT_OVERLAP = timedelta(seconds=5)
# 변경분 스캔이 지난 기준 시각보다 앞서 읽는 겹침
RUNTIME_DELTA_OVERLAP = timedelta(minutes=5)
# 양보한 스윕은 재개 실행으로 끝난다. 마지막 전체 스캔이 이만큼 최근인 루트에서만 양보해, 이벤트가 끊이지 않는 루트에서도 스윕이 적어도 이 주기로 끝까지 돈다
RUNTIME_YIELD_RECONCILE_SECONDS = 3 * 86400
# 감사 로그를 지난 커서보다 앞서 읽는 겹침
GITHUB_AUDIT_OVERLAP = timedelta(minutes=10)
# Notion 검색 색인이 페이지 수정 시각보다 늦을 수 있는 시간
NOTION_SEARCH_LAG = timedelta(minutes=10)
# 작업자 시계와 Notion 시계의 차이 허용치
NOTION_CLOCK_SKEW = timedelta(seconds=60)
# 이보다 오래된 검색 메타데이터로는 페이지가 바뀌지 않았다고 판단하지 않는다(런타임 겹침보다 길면 안 된다)
NOTION_META_FRESH = timedelta(minutes=5)
# 우리 시계보다 이만큼 앞선 observed_at은 고장 난 시계로 본다
NOTION_AHEAD_LIMIT = timedelta(seconds=30)
# 검색 창이 커서(지난 폴링 시작)보다 앞서 닿는 범위. 색인 지연·시계 오차·수정 시각 반올림을 합한 12분보다 넉넉하게 둔다
NOTION_SEARCH_OVERLAP = timedelta(minutes=15)
# 이보다 오래 읽지 않은 루트는 통째로 읽는다. 관리자가 정할 수 있는 가장 긴 피드 주기(하루)보다 길다
NOTION_SEARCH_MAX_WINDOW = timedelta(days=2)
# 주기에 이만큼을 더한 동안 보지 않은 루트는 읽히지 않는 것으로 보고 실패 연속 기록을 새로 시작한다
CHANGE_FEED_LOOK_SLACK = timedelta(hours=1)


# Alert and retention (경보·보관 기준)
# 소유자 맥락을 다시 모으는 기한
OWNERSHIP_CONTEXT_MAX_AGE = timedelta(days=7)
# SIEM 내보내기는 보통 몇 초 안에 비운다. 이만큼 밀리면 목적지가 늦은 것이다
OPERATIONS_BACKLOG_AFTER = timedelta(minutes=15)
# 내보내기는 회차마다(기본 5초) 상태 행을 쓴다. 2분 동안 없으면 돌지 않거나 DB에 닿지 못한다
OPERATIONS_EXPORTER_SEEN_WITHIN = timedelta(minutes=2)
# 일정이 있는 콘텐츠 연결은 주기 세 번을 놓치면 오래된 것으로 보되, 하루보다 빨리는 그렇게 보지 않는다
OPERATIONS_STALE_FLOOR_HOURS = 24
# 변경 피드가 이만큼 계속 실패하면 운영 경보. 성공할 때까지 실패한 루트의 변경 스캔이 기다린다
OPERATIONS_FEED_ALERT_AFTER = timedelta(hours=1)
# 작업자 상태 보고를 믿는 시간
OPERATIONS_WORKER_REPORT_TTL = timedelta(seconds=300)
# 작업자는 1분마다 신호를 낸다. 세 번 빠지면 프로세스가 없거나 멈춘 것이다
HEARTBEAT_ALIVE_WITHIN = timedelta(minutes=3)
# 생존 신호 기록 보관 기간
HEARTBEAT_RETAIN = timedelta(hours=24)
# heartbeat·테스트 이벤트는 모든 목적지가 받은 뒤 이 기간이 지나면 지운다
RETENTION_SHORT_LIVED_FOR = timedelta(days=7)
# 내보내기가 이만큼 보고하지 않은 목적지는 없어진 것으로 본다
RETENTION_ACTIVE_WITHIN = timedelta(days=30)
# Subversion 커밋 직후 알림 받기: 출발 주소마다(인증 전)·설치 전체(인증 뒤)의 분당 받는 수
CHANGE_HOOK_MAX_PER_MINUTE = 600


# Worker process (작업자 프로세스)
# 작업 실행 프로세스 감시 주기
WORKER_TICK_SECONDS = 0.5
# 대기열이 비었을 때 쉬는 가장 짧은 시간. 그 뒤로는 감독자가 깨울 때까지 쉰다
WORKER_IDLE_SECONDS = 2.0
# 깨우지 않아도 작업 실행기가 대기열을 다시 보는 시간
WORKER_IDLE_MAX_SECONDS = 60.0
# 생존 신호가 이만큼 끊긴 실행 프로세스는 다시 띄운다
WORKER_STALE_SECONDS = 30 * 60
# 다시 띄우기 대기 상한
WORKER_BACKOFF_CAP_SECONDS = 60.0
# 정지 신호 뒤 기다리는 시간. 한 틱·종료 단계와 합쳐 Compose의 30초 정지 기간 안에 든다
WORKER_GRACE_SECONDS = 5.0
# 작업자의 AWS 신원 확인 결과 캐시
WORKER_IDENTITY_TTL_SECONDS = 60.0
# Slack 알림 전달 주기
WORKER_ALERT_SECONDS = 1.0
# 정지할 때 진행 중인 알림 회차를 기다리는 시간. 발송 순서 대기와 Slack 응답 하나를 덮고 30초 정지 기간 안에 든다
WORKER_ALERT_GRACE_SECONDS = 15.0
# 콘텐츠 읽기가 작업자 자신의 AWS 신원을 다시 증명하는 최소 간격(STS·IAM 호출 두 번과 설정 쓰기가 든다). 작업자의 신원 캐시(60초)보다 짧게 둔다
AWS_FRESH_IDENTITY_SECONDS = 45.0
# 증명 직후 이만큼 안의 발급은 다시 증명하지 않는다
AWS_RECENT_PROOF_SECONDS = 5.0


# ----- 운영 값 (코드에 흩어져 있던 값을 그대로 모음) -----

# HTTP·프로세스·도구 공통
# HTTP·프로세스·관리 진입점·목록 기본값
# 외부 HTTP 응답을 메모리에 담을 최대 바이트 수
HTTP_MAX_RESPONSE_BYTES = 8 << 20
# 별도 호출 조율기가 없을 때 읽기 요청의 최대 시도 횟수
HTTP_RETRY_ATTEMPTS = 3
# 공통 HTTP 재시도에 쓸 총 시간(초)
HTTP_RETRY_BUDGET_SECONDS = 10
# Retry-After가 없을 때 지수 대기 배수
HTTP_RETRY_BACKOFF_BASE = 2
# HTTP 스트림을 한 번에 읽는 바이트 수
HTTP_READ_CHUNK_BYTES = 64 << 10
# 토큰 엔드포인트 응답을 읽을 최대 바이트 수
OAUTH_MAX_RESPONSE_BYTES = 64 << 10
# 수명을 반환하지 않는 토큰 응답에 적용할 기본 수명(초)
OAUTH_DEFAULT_LIFETIME_SECONDS = 300
# Slack Web API 응답을 읽을 최대 바이트 수
SLACK_API_MAX_RESPONSE_BYTES = 1 << 20
# Slack API의 재시도 대기 상한(초)
SLACK_API_MAX_RETRY_AFTER_SECONDS = 86400
# 실행기 연속 실패가 이 횟수에 이르면 생존 신호를 중단한다
WORKER_UNHEALTHY_FAILURES = 5
# 실행기 연속 실패가 이 횟수에 이르면 재시작을 위해 종료한다
WORKER_EXIT_FAILURES = 8
# 보조 작업의 실패 후 대기 배수
WORKER_REPEAT_BACKOFF_FACTOR = 2
# 실행기 재시작의 지수 대기 배수
WORKER_RUNNER_BACKOFF_BASE = 2.0
# 응답 없는 실행기를 종료할 때 기다리는 초
WORKER_STALE_STOP_SECONDS = 5.0
# 정상 종료 유예 후 남은 실행기를 끝낼 때 기다리는 초
WORKER_FINAL_STOP_SECONDS = 3.0
# 본문 크기 제한에서 JSON 포장에 허용할 여유 바이트 수
API_JSON_OVERHEAD_BYTES = 64 << 10
# 관리 CLI가 대상으로 삼는 기본 데이터베이스 스키마
ADMIN_DATABASE_SCHEMA = "cremore"
# 기본 설치(설치 계정 하나가 표를 가짐)의 표가 있는 스키마. db-privileges siem의 기본값
SHARED_DATABASE_SCHEMA = "public"
# 이 리소스 목록을 처음 요청할 때 반환할 행 수
API_AUDIT_PAGE_SIZE = 200
# 이 리소스 목록을 처음 요청할 때 반환할 행 수
API_COVERAGE_RUN_PAGE_SIZE = 50
# 이 리소스 목록을 처음 요청할 때 반환할 행 수
API_AWS_INVENTORY_PAGE_SIZE = 5000
# 이 리소스 목록을 처음 요청할 때 반환할 행 수
API_SEARCH_GROUP_LIMIT = 10
# 이 리소스 목록을 처음 요청할 때 반환할 행 수
API_CREDENTIAL_PAGE_SIZE = 200
# 이 리소스 목록을 처음 요청할 때 반환할 행 수
API_FINDING_PAGE_SIZE = 200
# 이 리소스 목록을 처음 요청할 때 반환할 행 수
API_METADATA_HISTORY_PAGE_SIZE = 50
# 이 리소스 목록을 처음 요청할 때 반환할 행 수
API_METADATA_RECORD_PAGE_SIZE = 100
# 이 리소스 목록을 처음 요청할 때 반환할 행 수
API_METADATA_EXPORT_PAGE_SIZE = 250
# 이 리소스 목록을 처음 요청할 때 반환할 행 수
API_SCAN_PAGE_SIZE = 100
# 이 리소스 목록을 처음 요청할 때 반환할 행 수
API_CONNECTION_VERIFICATION_PAGE_SIZE = 20
# 이 리소스 목록을 처음 요청할 때 반환할 행 수
API_CONNECTION_PAGE_SIZE = 50

# 저장소·커버리지
# 감사 봉인 대기 목록을 읽을 기본 최대 행 수
AUDIT_UNSEALED_LIMIT = 10000
# 감사 체인 밖의 행을 읽을 기본 최대 수
AUDIT_OUTSIDE_CHAIN_LIMIT = 100
# 최근 감사 이벤트 목록의 기본 페이지 크기
AUDIT_RECENT_LIMIT = 200
# 카탈로그 갱신 한 번에 쓸 기본 묶음 크기
CATALOG_STORE_BATCH_SIZE = 500
# 카탈로그 쓰기 트랜잭션의 최대 묶음 크기
CATALOG_STORE_MAX_BATCH_SIZE = 1000
# 경합으로 작업을 다시 넣을 때의 최대 시도 횟수
TASK_ENQUEUE_ATTEMPTS = 4
# 스캔 작업의 기본 임대 시간(초)
TASK_LEASE_SECONDS = 120
# 스캔 작업 실패 후 허용할 최대 실행 시도 횟수
TASK_MAX_ATTEMPTS = 3
# 보류한 스캔 작업의 기본 재시도 지연(초)
TASK_DEFER_SECONDS = 60
# 완료 여부를 판정할 실행의 최대 묶음 크기
TASK_FINALIZE_LIMIT = 100
# 임대를 얻기 위해 한 번에 잠그는 작업 후보 수
TASK_CLAIM_CANDIDATES = 16
# 최근 작업 목록의 기본 페이지 크기
JOB_LIST_LIMIT = 100
# 연결별 범위 실행 조회의 기본 페이지 크기
JOB_SCOPE_RUN_LIMIT = 200
# 스캔 실행 목록의 기본 페이지 크기
JOB_RUN_PAGE_SIZE = 100
# 범위 프로필 순회에서 읽을 기본 페이지 크기
SCOPE_PROFILE_PAGE_SIZE = 100
# 트리거 수신 기록 정리 한 번에 지울 최대 행 수
TRIGGER_RECEIPT_PRUNE_LIMIT = 10000
# 탐지 캐시에 남길 목표 최대 행 수
SCAN_CACHE_MAX_ENTRIES = 2_000_000
# 탐지 캐시 보존 기간(일)
SCAN_CACHE_RETENTION_DAYS = 14
# 탐지 캐시 정리 한 번에 지울 최대 행 수
SCAN_CACHE_PRUNE_BATCH = 1000
# 설치에서 migration 용도로 사용하는 기본 데이터베이스 역할 이름
DATABASE_MIGRATION_ROLE = "cremore_migration"
# 설치에서 api 용도로 사용하는 기본 데이터베이스 역할 이름
DATABASE_API_ROLE = "cremore_api"
# 설치에서 collector 용도로 사용하는 기본 데이터베이스 역할 이름
DATABASE_COLLECTOR_ROLE = "cremore_collector"
# 설치에서 control 용도로 사용하는 기본 데이터베이스 역할 이름
DATABASE_CONTROL_ROLE = "cremore_control"
# 설치에서 siem 용도로 사용하는 기본 데이터베이스 역할 이름
DATABASE_SIEM_ROLE = "cremore_siem"
# CreMore 테이블을 두는 기본 데이터베이스 스키마 이름
DATABASE_SCHEMA_NAME = "cremore"
# 커버리지 수집이 기본으로 저장할 최대 레코드 수
COVERAGE_MAX_RECORDS = 50000
# 커버리지 수집 결과가 최신으로 인정되는 기본 기간(시간)
COVERAGE_FRESHNESS_HOURS = 24
# AWS 인벤토리 수집이 메모리에서 읽을 값 하나의 기본 최대 바이트 수
COVERAGE_MAX_VALUE_BYTES = 1048576
# 수집한 값 하나에서 순회할 JSON 노드 수와 문자열 지문의 최대 문자 수
COVERAGE_VALUE_SCALAR_LIMIT = 1024
COVERAGE_VALUE_SCALAR_MAX_CHARS = 16384
# AWS 인벤토리 수집이 확인할 기본 기간(일)
COVERAGE_WINDOW_DAYS = 7
# 메타데이터 수집의 기본 최대 대상 수
METADATA_MAX_TARGETS = 50
# 메타데이터 외부 목록 요청의 기본 페이지 크기
METADATA_PAGE_SIZE = 100
# 메타데이터 수집의 기본 초당 요청 수
METADATA_REQUESTS_PER_SECOND = 2.0
# 메타데이터 요청이 한 번에 사용할 기본 버스트 수
METADATA_REQUEST_BURST = 2
# 메타데이터 요청 한 번의 기본 시간 제한(초)
METADATA_HTTP_TIMEOUT_SECONDS = 30.0
# 메타데이터 요청의 기본 최대 재시도 횟수
METADATA_MAX_RETRIES = 4
# 메타데이터 수집이 허용할 연속 속도 제한 응답 수
METADATA_MAX_CONSECUTIVE_RATE_LIMITS = 3
# 메타데이터 요청 재시도 사이 최소 대기(초)
METADATA_RETRY_MIN_SECONDS = 1.0
# 메타데이터 요청 응답의 기본 최대 바이트 수
METADATA_MAX_RESPONSE_BYTES = 1048576
# 메타데이터 수집의 기본 최대 페이지 수
METADATA_MAX_PAGES = 10000
# 메타데이터 수집 보류 응답의 기본 재시도 지연(초)
METADATA_RETRY_AFTER_SECONDS = 60
# 발급·노출 비교 보고서에서 읽을 최대 레코드 수
COVERAGE_REPORT_LIMIT = 100000
# 발급·노출 비교에서 연결 근거로 읽을 최대 인벤토리 수
COVERAGE_INVENTORY_LINK_LIMIT = 100
# 지문 연결 조회 한 번의 최대 묶음 크기
COVERAGE_FINGERPRINT_BATCH_SIZE = 500
# 메타데이터 연결 근거 조회의 최대 인벤토리 행 수
METADATA_CORRELATION_MAX_INVENTORY_ROWS = 10000
# 메타데이터 연결 근거 조회의 최대 활동 요약 수
METADATA_CORRELATION_MAX_ACTIVITY_SUMMARIES = 1000
# 연결 근거에 사용할 수집 작업 보고의 최대 행 수
METADATA_OPERATION_REPORT_LIMIT = 500
# GitHub 내보내기 요청의 기본 최소 재시도 대기(초)
GITHUB_EXPORT_RETRY_MIN_SECONDS = 86400
# GitHub 내보내기 요청에서 허용할 최대 재시도 대기(초)
GITHUB_EXPORT_RETRY_MAX_SECONDS = 604800
# 커버리지 연결별 실행 목록의 기본 페이지 크기
COVERAGE_RUN_LIST_LIMIT = 50
# 메타데이터 이벤트 필터에 제시할 최대 값 수
METADATA_EVENT_FACET_LIMIT = 100
# 최신 실행 보고를 확인할 기본 수(초과 확인 포함)
METADATA_RECENT_REPORT_LIMIT = 101
# 메타데이터 지문·활동 연결 조회의 기본 최대 행 수
METADATA_MATCH_LIMIT = 1000
# 메타데이터 저장소 목록의 기본 페이지 크기
METADATA_STORE_PAGE_SIZE = 100
# 메타데이터 레코드 전수 순회에서 읽을 페이지 크기
METADATA_RECORD_ITERATION_PAGE_SIZE = 250
# 메타데이터 실행 요약에 포함할 최대 보고 수
METADATA_SOURCE_REPORT_LIMIT = 1000
# 메타데이터 실행 요약에 허용할 최대 바이트 수
METADATA_SOURCE_REPORT_BYTES = 256000
# 감사 체인에 넣을 후보를 읽는 묶음 크기
AUDIT_PENDING_BATCH_SIZE = 500
# 감사 이벤트 ID 조회 한 번의 최대 묶음 크기
AUDIT_EVENT_LOOKUP_BATCH_SIZE = 500
# 스캔 상태·캐시 ID 조회 한 번의 최대 묶음 크기
SCAN_STORE_LOOKUP_BATCH_SIZE = 500
# 발급·노출 비교 보고 목록의 기본 페이지 크기
COVERAGE_REPORT_PAGE_SIZE = 100
# 노출과 메타데이터 연결 근거의 기본 페이지 크기
METADATA_FINDING_LINK_PAGE_SIZE = 50
# SaaS·클라우드 요청 사이 간격으로 허용할 최대 시간(초)
SCAN_REQUEST_MAX_INTERVAL_SECONDS = 60

# 연락·IdP·수집기·인증
# SaaS·클라우드 속도 제한으로 공유 요청이 멈추는 최대 시간(초)
COLLECTOR_MAX_COOLDOWN_SECONDS = 3600
# 요청 간격 캐시가 계속 커지지 않도록 제한하는 항목 수
COLLECTOR_PACER_CACHE_SIZE = 1024
# 긴 요청 대기 중 취소 여부를 다시 확인하는 간격(초)
COLLECTOR_PACER_SLEEP_SECONDS = 1.0
# 미리 읽기 작업이 취소를 확인하는 간격(초)
SCAN_READ_AHEAD_POLL_SECONDS = 0.1
# 미리 읽기 소유 스레드의 콜백 대기 간격(초)
SCAN_READ_AHEAD_PUMP_SECONDS = 0.05
# 한 수신자에게 발송할 수 있는 시간당 알림 수
CONTACT_HOURLY_RECIPIENTS = 200
# 소유 근거의 외부 조회 한 번에 허용할 시간(초)
OWNERSHIP_HTTP_TIMEOUT_SECONDS = 15
# 소유 근거 조회에서 직접 확인할 위치 수
OWNERSHIP_MAX_LOCATIONS = 5
# 소유 근거의 다음 구성원 페이지에 허용할 최대 번호
OWNERSHIP_MEMBER_MAX_PAGE = 100
# Okta API 버전
OKTA_API_VERSION = "v1"
# Okta 토큰 발급 응답의 최대 바이트 수
OKTA_TOKEN_MAX_RESPONSE_BYTES = 64 << 10
# Okta 인증 시도 횟수
OKTA_AUTH_ATTEMPTS = 3
# Okta 읽기 요청 시도 횟수(DPoP nonce를 바꿔 한 번 더)
OKTA_DIRECTORY_ATTEMPTS = 2
# Okta·Microsoft Graph 읽기 요청에 보내는 클라이언트 식별자
IDENTITY_USER_AGENT = "CreMore-Identity/1.0"
# Okta API 토큰 목록 수집의 기본 페이지 크기(저장 묶음)
OKTA_DIRECTORY_PAGE_SIZE = 200
# Slack 웹훅을 보낼 수 있는 SaaS·클라우드 호스트
SLACK_WEBHOOK_HOSTS = ("hooks.slack.com", "hooks.slack-gov.com")
# 신원 디렉터리 수집 실패의 기본 재시도 대기(초)
IDENTITY_RETRY_AFTER_SECONDS = 60
# 신원 디렉터리 수집 실패의 최대 재시도 대기(초)
IDENTITY_RETRY_MAX_SECONDS = 3600
# Okta 클라이언트 인증 JWT의 수명(초)
OKTA_CLIENT_ASSERTION_SECONDS = 300
# Microsoft Entra ID(전역 클라우드)의 로그인 주소와 Microsoft Graph 주소
ENTRA_LOGIN_ORIGIN = "https://login.microsoftonline.com"
ENTRA_GRAPH_ORIGIN = "https://graph.microsoft.com"
# Entra 토큰 발급 응답의 최대 바이트 수
ENTRA_TOKEN_MAX_RESPONSE_BYTES = 64 << 10
# Entra 클라이언트 인증 JWT의 수명(초, Microsoft 권고 5~10분 안)
ENTRA_CLIENT_ASSERTION_SECONDS = 300
# CreMore가 만드는 Entra 앱 등록 인증서의 수명(일)
ENTRA_CERTIFICATE_DAYS = 365
# 소유 근거를 계산할 때 읽을 최대 위치 레코드 수
OWNERSHIP_MAX_LOCATION_RECORDS = 100
# 소유 근거에 포함할 최대 사람 수
OWNERSHIP_MAX_PEOPLE = 300
# 소유 근거의 구성원 페이지를 모을 최대 사람 수
OWNERSHIP_MAX_PAGED_PEOPLE = 10_000
# 소유 근거에 포함할 최대 소유자 수
OWNERSHIP_MAX_OWNERS = 50

# 탐지·스캔·연결 마법사
# 발견한 자격증명을 SaaS·클라우드에 확인하는 요청의 제한 시간(초)
DETECTION_VERIFIER_TIMEOUT_SECONDS = 10.0
# 같은 키를 다시 확인하기까지의 시간(초) — 요청 한 번으로 확인하는 서비스 검증기만, 작업자 프로세스 안에서 센다
VERIFICATION_RECHECK_SECONDS = 24 * 3600
# 다시 확인 주기 동안 기억하는 키 수 상한(엔진 하나)
VERIFICATION_RECHECK_MAX_KEYS = 20000
# 자체 주기가 없는 스캔 범위의 전체 스캔 주기(분)
SCAN_FULL_DEFAULT_MINUTES = 1440
# 전체 스캔 슬롯을 시작하는 UTC 기준 하루 중 분
SCAN_FULL_START_MINUTE_UTC = 1020
# 설치가 보관하는 Notion 웹훅 구독의 최대 수
NOTION_WEBHOOK_SUBSCRIPTION_LIMIT = 100
# Notion 웹훅 구독 확인을 기다리는 유효 기간(분)
NOTION_WEBHOOK_SETUP_TTL_MINUTES = 30
# 목록 질의의 고른 ID·선택 초안(목록에서 맞는 것 모두 고르기)의 최대 수(범위 저장·계획·실행에는 상한이 없다)
SCAN_SCOPE_MAX_ROOTS = 10_000
# 새로 생기는 리소스도 읽는 범위가 있는 연결의 목록을 다시 읽는 간격(분 — 작업자가 목록 새로 고침 작업을 넣는다)
SCOPE_CATALOG_REFRESH_MINUTES = 60
# 스캔 범위 카탈로그 한 페이지의 최대 항목 수
SCAN_SCOPE_MAX_PAGE_SIZE = 200
# 스캔 범위 카탈로그 한 페이지의 기본 항목 수
SCAN_SCOPE_DEFAULT_PAGE_SIZE = 50
# 스캔 범위 하나에 허용하는 최대 읽기 바이트 예산
SCAN_SCOPE_MAX_BYTES = 1 << 40
# 스캔 범위 하나에 허용하는 최대 외부 요청 예산
SCAN_SCOPE_MAX_REQUESTS = 10_000_000
# 스캔 범위 하나에 허용하는 최대 실행 시간 예산(초)
SCAN_SCOPE_MAX_SECONDS = 7 * 24 * 3600
# 스캔 범위 하나의 기본 읽기 바이트 예산
SCAN_SCOPE_DEFAULT_BYTES = 536_870_912_000
# 스캔 범위 하나의 기본 외부 요청 예산
SCAN_SCOPE_DEFAULT_REQUESTS = 2_000_000
# 스캔 범위 하나의 기본 실행 시간 예산(초)
SCAN_SCOPE_DEFAULT_SECONDS = 21_600
# 스캔 범위의 최대 일정 주기(분)
SCAN_SCHEDULE_MAX_MINUTES = 43_200
# 스캔 범위의 최소 일정 주기(분)
SCAN_SCHEDULE_MIN_MINUTES = 5
# 범위별 전체 스캔에 허용하는 최소 주기(분)
SCAN_FULL_MIN_MINUTES = 60
# 범위별 전체 스캔에 허용하는 최대 주기(분)
SCAN_FULL_MAX_MINUTES = 1440
# 루트 스캔이 상태 확인과 마무리를 위해 남기는 요청 예산
SCAN_ROOT_RESERVE_REQUESTS = 64
# 전체 스캔 시작을 분산하는 최대 시간(분)
SCAN_FULL_SPREAD_MAX_MINUTES = 240
# 온보딩 권한 확인 HTTP 응답의 최대 바이트 수
ONBOARDING_PROBE_RESPONSE_MAX_BYTES = 1 << 20
# 만료된 온보딩 세션을 한 번에 읽는 최대 행 수
ONBOARDING_EXPIRED_SESSION_BATCH = 100

# AWS
# 계정 접근 작업을 중복 확인할 때 읽는 최대 작업 수
AWS_ACCESS_JOB_READ_LIMIT = 500
# 계정 등록과 조직 발견이 함께 쓰는 스캐너 역할 이름
AWS_SCANNER_ROLE_NAME = "CreMoreCollector"
# 스캐너와 루트 감사용 임시 세션 요청 수명(초)
AWS_ASSUMED_SESSION_SECONDS = 900
# 신원 확인 응답을 다시 쓰는 캐시 수명(초)
AWS_IDENTITY_PROBE_TTL_SECONDS = 15.0
# CloudTrail LookupEvents 속도 제한을 지키는 호출 간격(초)
AWS_LOOKUP_EVENTS_INTERVAL_SECONDS = 0.55
# 이벤트의 순수 메모리 처리 중 임대·승인을 다시 확인하는 최대 간격(초)
AWS_CLOUDTRAIL_LOCAL_CHECKPOINT_INTERVAL_SECONDS = 1.0
# 수집 진척을 작업 상태에 남기는 간격(초). 리전·단계가 바뀌면 즉시 남긴다
AWS_CLOUDTRAIL_PROGRESS_INTERVAL_SECONDS = 5.0
# CloudTrail 작업 한 회차가 점유할 최대 페이지 수·시간. 다음 회차는 같은 작업에서 이어 간다.
AWS_CLOUDTRAIL_PAGES_PER_TURN = 25
# 서로 다른 리전의 AWS I/O만 병렬화한다. 상태·승인·DB 저장은 호출한 실행기 하나가 맡는다.
AWS_CLOUDTRAIL_REGION_CONCURRENCY = 4
AWS_CLOUDTRAIL_TURN_SECONDS = 30
AWS_CLOUDTRAIL_DEFER_SECONDS = 1
# 처음에는 최근 15분부터 읽어 첫 결과를 먼저 반영하고, 나머지 선택 기간은 백그라운드에서 읽는다.
AWS_CLOUDTRAIL_RECENT_SECONDS = 15 * 60
# 비정상 cursor 반복 검사에 보관할 최근 위치 수. 전체 페이지 수에 따라 상태가 커지지 않게 한다.
AWS_CLOUDTRAIL_CURSOR_HISTORY_SIZE = 128
# 최근 기록은 지연 전달을 고려해 겹쳐 읽는다. 하루마다 최근 RECONCILE_DAYS일을, FULL_RECONCILE_SECONDS마다 한 번
# 선택한 전체 기간(최대 90일)을 다시 대조한다. 전체 대조는 이벤트가 많은 계정에서 몇 시간씩 걸린다
AWS_CLOUDTRAIL_REFRESH_OVERLAP_SECONDS = 15 * 60
AWS_CLOUDTRAIL_RECONCILE_SECONDS = 24 * 60 * 60
AWS_CLOUDTRAIL_RECONCILE_DAYS = 7
AWS_CLOUDTRAIL_FULL_RECONCILE_SECONDS = 7 * 24 * 60 * 60
# Event History가 제공하는 최대 기간 밖의 새 색인 관측은 제어 작업자가 정리한다.
AWS_CLOUDTRAIL_RETENTION_DAYS = 90
# 지금 쓰지 않는 epoch(연결 판·계약·접근 승인이 바뀌기 전)의 관측을 남겨 두는 기간. 그 안에 같은 범위로 돌아오면
# 예전 epoch를 이어 쓴다. 그 뒤에는 아무도 읽지 않으므로 제어 작업자가 지운다
AWS_CLOUDTRAIL_STALE_EPOCH_DAYS = 7
# CloudTrail 객체 응답을 한 번에 읽는 바이트 수
AWS_CLOUDTRAIL_READ_CHUNK_BYTES = 65536
# S3 객체 목록 한 페이지의 최대 객체 수
AWS_S3_LIST_PAGE_SIZE = 1000
# Amplify 브랜치와 웹훅 목록 한 페이지의 항목 수
AWS_AMPLIFY_PAGE_SIZE = 50
# Control Tower 기준선 목록 한 페이지의 항목 수
AWS_CONTROL_TOWER_PAGE_SIZE = 100
# Control Tower 수명 주기 큐를 한 번에 읽는 메시지 수
AWS_CONTROL_TOWER_EVENT_BATCH = 10
# Control Tower 큐 수신에서 기다리는 시간(초)
AWS_CONTROL_TOWER_QUEUE_WAIT_SECONDS = 0
# 처리 중인 Control Tower 큐 메시지를 숨기는 시간(초)
AWS_CONTROL_TOWER_VISIBILITY_SECONDS = 60
# Control Tower 큐 이벤트 본문의 최대 바이트 수
AWS_CONTROL_TOWER_EVENT_MAX_BYTES = 65536
# 새 이벤트 ID를 더하기 전에 보존하는 이전 ID 수
AWS_CONTROL_TOWER_PREVIOUS_EVENT_IDS = 127
# RDS와 Redshift 자격증명 목록 한 페이지의 항목 수
AWS_DATABASE_INVENTORY_PAGE_SIZE = 100
# IAM 자격증명과 서버 인증서 목록 한 페이지의 항목 수
AWS_IAM_INVENTORY_PAGE_SIZE = 100
# IAM 소유자 확인 한 회차의 최대 조회 수
AWS_IAM_OWNER_LOOKUP_LIMIT = 100
# IAM 목록을 한 번에 순회하는 최대 페이지 수
AWS_IAM_MAX_PAGES = 100
# 인벤토리 확인 작업의 최대 외부 요청 수
AWS_INVENTORY_CHECK_MAX_REQUESTS = 200
# 인벤토리 확인 작업에서 읽는 최대 기록 수
AWS_INVENTORY_CHECK_MAX_RECORDS = 1000
# AWS 정기 수집의 기본 주기(분)
AWS_COLLECTION_DEFAULT_MINUTES = 1440
# AWS 정기 수집에 허용하는 최소 주기(분)
AWS_COLLECTION_MIN_MINUTES = 5
# AWS 정기 수집에 허용하는 최대 주기(분)
AWS_COLLECTION_MAX_MINUTES = 10080
# 인벤토리 응답을 조립할 때 읽는 최대 관측 수
AWS_INVENTORY_MAX_OBSERVATIONS = 250000
# 인벤토리 관측이 최신으로 간주되는 기본 시간(시간)
AWS_INVENTORY_FRESHNESS_HOURS = 24
# 리전 하나의 사용 기록 응답을 담는 최대 바이트 수
AWS_USAGE_REGION_MAX_BYTES = 1024 * 1024
# 리전 발견에 실패했을 때 사용 기록을 확인하는 대체 리전
AWS_USAGE_FALLBACK_REGIONS = ("us-east-1", "us-east-2", "us-west-1", "us-west-2", "eu-west-1", "eu-central-1",
    "ap-northeast-1", "ap-northeast-2", "ap-southeast-1", "ap-southeast-2")
# 리전별 사용 기록을 동시에 읽는 최대 작업자 수
AWS_USAGE_WORKERS = 8
# 사용 기록 조회 한 번이 리전마다 읽는 최대 페이지 수
AWS_USAGE_REGION_MAX_PAGES = 100
# 잠재 접근 조회용 세션을 다시 쓰는 캐시 수명(초)
AWS_POTENTIAL_ACCESS_TTL_SECONDS = 600.0
# 비밀 하나의 버전 메타데이터에서 읽는 최대 페이지 수
AWS_SECRET_METADATA_MAX_PAGES = 10
# Secrets Manager 비밀과 버전 목록 한 페이지의 항목 수
AWS_SECRETS_MANAGER_PAGE_SIZE = 100
# 비밀 하나에서 읽는 버전 메타데이터의 최대 항목 수
AWS_SECRET_METADATA_MAX_VERSIONS = 1000
# 사용 기록 화면에서 보관하는 최근 이벤트 수
AWS_USAGE_RECENT_EVENTS = 100
# IVS 채널 목록 한 페이지의 항목 수
AWS_IVS_CHANNEL_PAGE_SIZE = 100
# IVS 스트림 키 목록 한 페이지의 항목 수
AWS_IVS_STREAM_KEY_PAGE_SIZE = 50
# 로그 쿼리 결과 한 페이지와 요청 결과의 최대 항목 수
AWS_LOG_QUERY_PAGE_SIZE = 1000
# 진행 중인 로그 쿼리 결과를 다시 확인하는 간격(초)
AWS_LOG_QUERY_POLL_SECONDS = 1
# 권한 확인의 IAM 시뮬레이션 한 번에 묶는 리소스 수
AWS_ONBOARDING_SIMULATION_RESOURCES = 20
AWS_IAM_POLICY_CHECK_MAX_REQUESTS = 100
# 온보딩 조직 계정 발견에서 읽는 최대 페이지 수
AWS_ONBOARDING_ACCOUNT_MAX_PAGES = 10
# Organizations 계정 목록 한 페이지의 항목 수
AWS_ORGANIZATIONS_ACCOUNT_PAGE_SIZE = 20
# CloudFront 공개 키 목록 한 페이지의 항목 수(문자열 계약)
AWS_CLOUDFRONT_PUBLIC_KEY_PAGE_SIZE = "100"
# IoT 인증서 목록 한 페이지의 항목 수
AWS_IOT_CERTIFICATE_PAGE_SIZE = 250
# ACM 인증서 목록 한 페이지의 항목 수
AWS_ACM_CERTIFICATE_PAGE_SIZE = 1000
# API Gateway 키 목록 한 페이지의 항목 수
AWS_API_GATEWAY_KEY_PAGE_SIZE = 500
# AppSync API와 키 목록 한 페이지의 항목 수
AWS_APPSYNC_PAGE_SIZE = 25
# Cognito 풀과 클라이언트 목록 한 페이지의 항목 수
AWS_COGNITO_PAGE_SIZE = 60
# Location 키 목록 한 페이지의 항목 수
AWS_LOCATION_KEY_PAGE_SIZE = 100
# Roles Anywhere 도우미 출력의 최대 바이트 수
AWS_ROLES_ANYWHERE_OUTPUT_MAX_BYTES = 32768
# Roles Anywhere 도우미에 넘기는 세션 수명(초 문자열)
AWS_ROLES_ANYWHERE_SESSION_SECONDS_ARG = "3600"
# 도우미 출력 읽기 스레드 종료를 기다리는 시간(초)
AWS_ROLES_ANYWHERE_READER_JOIN_SECONDS = 1
# 도우미가 반환한 세션 만료에 요구하는 최소 여유(초)
AWS_ROLES_ANYWHERE_EXPIRY_MARGIN_SECONDS = 60
# 도우미가 반환한 세션의 최대 허용 수명(시간)
AWS_ROLES_ANYWHERE_MAX_SESSION_HOURS = 12
# 인증서 만료 임박 상태를 표시하는 남은 기간(일)
AWS_ROLES_ANYWHERE_EXPIRING_DAYS = 30
# S3 버킷 목록 한 페이지의 항목 수
AWS_S3_BUCKET_PAGE_SIZE = 1000
# 이어 하는 S3 스캔이 삭제 확인에 쓰는 최대 HEAD 요청 수
AWS_S3_REMOVAL_CHECK_LIMIT = 1000
# S3 요청 하나의 최대 시도 수(SDK standard 재시도 — 503 SlowDown·쓰로틀은 지수 백오프와 지터로 다시 보낸다)
AWS_S3_MAX_ATTEMPTS = 10
# 사내 S3 호환 저장소(MinIO 등)는 회사 서버라 동시 읽기를 고정값으로 둔다(연결 고급 설정으로 바꾼다)
S3_COMPATIBLE_READ_CONCURRENCY = 8
# S3 객체 본문을 동시에 읽는 최대 요청 수(루트 하나): CREMORE_S3_READ_CONCURRENCY(1~64)를 주면 그 값, 아니면 CPU 수의 두 배
# (8~32). 연결 고급 설정의 동시 읽기가 이 값을 바꾼다
AWS_S3_READ_CONCURRENCY = (int(os.environ["CREMORE_S3_READ_CONCURRENCY"])
                           if os.environ.get("CREMORE_S3_READ_CONCURRENCY", "").isdigit()
                           and 1 <= int(os.environ["CREMORE_S3_READ_CONCURRENCY"]) <= 64
                           else max(8, min(32, 2 * _usable_cpus())))
# S3 수집 실행이 재시도를 위해 기억하는 최대 실패 키 수
AWS_S3_FAILED_KEY_LIMIT = 10_000
# S3 객체 하나를 범위 GET 조각으로 받아 검사할 수 있는 크기 상한(넘으면 '크기 초과'로 센다), 조각 크기·겹침(조각 경계에 걸친 값을 놓치지
# 않게 앞 조각의 끝을 다시 받는다), 조각 검사를 기다리는 키를 기억하는 수
AWS_S3_MAX_OBJECT_BYTES = 1 << 30
AWS_S3_CHUNK_BYTES = 16 << 20
AWS_S3_CHUNK_OVERLAP_BYTES = 64 << 10
AWS_S3_CHUNK_KEY_LIMIT = 1000
# EC2 서버 안 키 검사(Systems Manager Run Command): 서버 검사 스택이 만드는 고정 이름들 — 템플릿과 같아야 한다
# (deploy/cloudformation/server-scan.yaml, 계정 역할 스택 member-account-role.yaml은 넘겨받기만 허용한다)
AWS_SERVER_SCAN_DOCUMENT = "CreMore-ServerScan"
AWS_SERVER_SCAN_ROLE = "CreMoreServerScan"
AWS_SERVER_SCAN_BUCKET_PREFIX = "cremore-server-scan-"  # + 계정 ID
AWS_SERVER_SCAN_KEY_PREFIX = "server-scan/"
AWS_SERVER_SCAN_TAG = "cremore-server-scan"  # 값 "true" — 태그 붙인 서버만 검사하는 스택의 대상
# 명령은 서버마다 하나다(명령 ID를 그 서버만 안다 — 다른 서버가 출력 자리를 짐작해 덮어쓰지 못한다). 전달 대기 한도(초,
# TimeoutSeconds 30~2592000 — 이 안에 시작하지 못한 서버는 돌지 않는다)
AWS_SERVER_SCAN_DELIVERY_SECONDS = 600
# 명령 결과를 다시 묻는 첫 간격·최대 간격(초 — 아무 서버도 끝나지 않았거나 요청이 막히면 두 배로 늘린다)과 마지막 명령을
# 보낸 뒤 결과를 기다리는 최대 시간(초 — 문서의 실행 한도 600초 + 여유)
AWS_SERVER_SCAN_POLL_SECONDS = 5
AWS_SERVER_SCAN_POLL_MAX_SECONDS = 30
AWS_SERVER_SCAN_WAIT_SECONDS = 900
# 명령을 보낼 때 요청이 막히면 다시 해 보는 횟수
AWS_SERVER_SCAN_SEND_RETRIES = 3
# 실행을 시작할 때 지우는 지난 출력의 나이(초 — 전달 대기 600초 + 실행 600초를 넘긴 것만: 같은 리전의 다른 실행 몫은 남는다)
AWS_SERVER_SCAN_SWEEP_SECONDS = 1800
# 서버 하나의 출력에 실을 수 있는 파일 수(문서의 MAX_FILES와 같다)·경로 길이(바이트)·건너뛴 파일 줄 수
AWS_SERVER_SCAN_MAX_FILES = 2000
AWS_SERVER_SCAN_MAX_PATH_BYTES = 4096
AWS_SERVER_SCAN_MAX_SKIPPED = 100_000
# 루트 상태에 남기는 '한 번 보이지 않은 노출 위치' 표시의 최대 수(넘는 것은 다음 실행에서 다시 센다 — 루트 상태 64 KiB 안)
AWS_SERVER_SCAN_MAX_MISSES = 2_000
# 증분 실행(예약 DELTA)이 서버에 보내지 않는 기간(초): 마지막 서버 검사가 이보다 오래면 증분 실행도 보낸다(전체 검사를 끈 범위)
AWS_SERVER_SCAN_INCREMENTAL_MAX_AGE_SECONDS = 86_400
# 보낸 뒤 실패한 서버 검사 시도를 증분 실행이 다시 보내기까지 기다리는 첫 시간(초): 실패할 때마다 두 배, 위 하루까지
AWS_SERVER_SCAN_RETRY_FIRST_SECONDS = 3_600
# 서버가 봉인에 적은 시각과 CreMore 시각의 허용 차(초): AWS는 서명 시각이 5분 넘게 어긋난 요청을 받지 않으므로
# (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv.html) 출력을 올린 서버와 AWS를 부르는 CreMore는
# 각각 AWS 시각에서 5분 안이다 — 둘 사이는 10분 안. 이보다 먼저 봉인한 출력은 지난 출력을 다시 넣은 것으로 본다
AWS_SERVER_SCAN_CLOCK_SKEW_SECONDS = 600
# 서버 하나의 출력(base64 글자) 상한과 풀어 낸 내용 상한 — 문서가 원본 8 MiB까지만 싣는다(base64·압축 여유 포함)
AWS_SERVER_SCAN_OUTPUT_MAX_BYTES = 16 << 20
AWS_SERVER_SCAN_DECODED_MAX_BYTES = 24 << 20
# S3 Inventory 매니페스트 응답의 최대 바이트 수
AWS_S3_INVENTORY_MANIFEST_MAX_BYTES = 4 << 20
# S3 Inventory 압축 다운로드의 최대 바이트 수
AWS_S3_INVENTORY_COMPRESSED_MAX_BYTES = 4 << 30
# S3 Inventory 압축 해제 결과의 최대 바이트 수
AWS_S3_INVENTORY_EXPANDED_MAX_BYTES = 8 << 30
# S3 Inventory 실행이 읽는 최대 파일 수
AWS_S3_INVENTORY_MAX_FILES = 10_000
# S3 Inventory 실행이 읽는 최대 객체 행 수
AWS_S3_INVENTORY_MAX_ROWS = 10_000_000
# S3 Inventory 비교용 임시 DB의 최대 바이트 수
AWS_S3_INVENTORY_SQLITE_MAX_BYTES = 2 << 30
# S3 Inventory 임시 DB에 한 번에 쓰는 객체 행 수
AWS_S3_INVENTORY_WRITE_BATCH = 128
# 버킷 전체 나열을 나누는 키 구간: 최대 조각 수, 조각 하나에 맞추는 보고서 압축 크기(조각 수 어림), 표본으로 읽는 데이터 파일
# 수와 파일마다 읽는 행 수(보고서는 경계를 고르는 데만 쓴다 — cremore.engine.aws.s3_key_range_engine)
AWS_S3_KEY_RANGE_MAX_PARTS = 64
AWS_S3_KEY_RANGE_REPORT_BYTES_PER_PART = 2 << 20
AWS_S3_KEY_RANGE_SAMPLE_FILES = 16
AWS_S3_KEY_RANGE_SAMPLE_ROWS = 5_000
# 인벤토리 보고서가 없는 버킷은 나열 쪽을 읽어 이 수의 키마다 경계를 둔다(이보다 객체가 적으면 나누지 않는다)
AWS_S3_KEY_RANGE_LISTING_PART_KEYS = 10_000
# 버킷 하나의 경계를 정할 때 쓰는 요청 상한(보고서 읽기와 나열 쪽 — 최대 조각 수 × 조각 키 수를 덮는다. 넘으면 읽은 데까지
# 경계를 두고 마지막 조각이 나머지 전부)
AWS_S3_KEY_RANGE_MAX_REQUESTS = 700
# 실행 신원 역할을 확인할 때 읽는 최대 페이지 수
AWS_IDENTITY_ROLE_MAX_PAGES = 20
# 발견한 자격증명을 확인하는 STS 호스트
AWS_STS_VERIFIER_HOST = "sts.amazonaws.com"
# 자격증명 확인용 STS 요청에 서명하는 리전
AWS_STS_VERIFIER_REGION = "us-east-1"

# GitHub
# GitHub 일반 REST API와 Enterprise Server의 API 버전
GITHUB_API_VERSION = "2022-11-28"
# GitHub Cloud 메타데이터 수집의 REST API 버전
GITHUB_METADATA_API_VERSION = "2026-03-10"
# GitHub 메타데이터 수집 요청의 User-Agent
GITHUB_COVERAGE_USER_AGENT = "CreMore-Coverage/1.0"
# GitHub App 키 확인 요청의 제한 시간(초)
GITHUB_APP_KEY_TIMEOUT_SECONDS = 10
# GitHub App 키 확인 응답의 최대 바이트 수
GITHUB_APP_KEY_RESPONSE_MAX_BYTES = 65536
# GitHub 토큰 확인 요청의 제한 시간(초)
GITHUB_TOKEN_CHECK_TIMEOUT_SECONDS = 10.0
# GitHub Enterprise 설치 확인 요청의 제한 시간(초)
GITHUB_ENTERPRISE_REQUEST_TIMEOUT_SECONDS = 10.0
# GitHub Enterprise 설치 확인 연결의 제한 시간(초)
GITHUB_ENTERPRISE_CONNECT_TIMEOUT_SECONDS = 5.0
# GitHub 연결과 인증 확인 HTTP 응답의 최대 바이트 수
GITHUB_SETUP_RESPONSE_MAX_BYTES = 1 << 20
# GitHub App JWT 발급 시각을 앞당기는 시계 여유(초)
GITHUB_APP_JWT_CLOCK_SKEW_SECONDS = 60
# GitHub App JWT의 발급 요청 시점 이후 수명(초)
GITHUB_APP_JWT_EXPIRY_SECONDS = 540
# GitHub App 설치 목록 한 페이지의 항목 수
GITHUB_INSTALLATION_PAGE_SIZE = 100
# GitHub에 App 만들기 흐름(state)이 쓰일 수 있는 시간 — GitHub의 code는 한 시간이지만 흐름은 짧게 한 번만
GITHUB_APP_MANIFEST_TTL = timedelta(minutes=10)
# GitHub CODEOWNERS 파일 다운로드의 최대 바이트 수
GITHUB_CODEOWNERS_MAX_BYTES = 3 * 1024 * 1024
# GitHub 파일 소유자 맥락 JSON 응답의 최대 바이트 수
GITHUB_FILE_CONTEXT_RESPONSE_MAX_BYTES = 4 << 20
# GitHub 저장소 압축 다운로드의 최대 바이트 수
GITHUB_ARCHIVE_COMPRESSED_MAX_BYTES = 256 << 20
# GitHub 저장소 압축 해제 결과의 최대 바이트 수
GITHUB_ARCHIVE_EXPANDED_MAX_BYTES = 1 << 30
# GitHub 저장소 압축 파일의 최대 멤버 수
GITHUB_ARCHIVE_MAX_MEMBERS = 200_000
# GitHub 저장소 압축 다운로드에 허용하는 파일 호스트
GITHUB_ARCHIVE_DOWNLOAD_HOST = "codeload.github.com"
# GitHub Actions 실행 로그·산출물 받기 주소가 리다이렉트로 가는 저장소 호스트(github.com만 — 송신 허용 목록에도 싣는다).
# GET https://api.github.com/meta 의 domains.actions_inbound.full_domains(2026-11-28 읽음)에서 로그·산출물 저장소를 골랐다:
# results-receiver와 productionresultssa<N>.blob.core.windows.net(문서: "uploading/downloading job summaries, logs, workflow
# artifacts, and caches" — https://docs.github.com/en/actions/reference/runners/self-hosted-runners), domains.actions의
# pipelinesghubeus<N>. 받기가 어느 호스트로 가는지는 문서에 없다(확인 못 함(추정))
GITHUB_ACTIONS_DOWNLOAD_HOSTS = (
    "results-receiver.actions.githubusercontent.com",
    *(f"productionresultssa{n}.blob.core.windows.net" for n in (*range(20), *range(30, 50), *range(100, 200))),
    *(f"pipelinesghubeus{n}.actions.githubusercontent.com" for n in (*range(1, 16), *range(20, 27))),
)
# GitHub Actions 실행을 한 번 검사에서 읽는 수(오래된 것부터 — 남은 것은 다음 검사가 잇는다)
GITHUB_ACTIONS_RUNS_PER_SCAN = 500
# 아직 끝나지 않은 GitHub Actions 실행을 다음 검사에서 다시 볼 수(넘으면 그 실행의 생성 시각에서 다시 나열한다)
GITHUB_ACTIONS_PENDING_RUNS = 100
# 끝나지 않은 GitHub Actions 실행을 기다리는 기간 — 실행 하나는 35일까지 돈다(https://docs.github.com/en/actions/reference/limits)
GITHUB_ACTIONS_RUN_MAX_AGE = timedelta(days=35)
# GitHub 파일 다운로드에서 허용하는 리다이렉트 요청 시도 수
GITHUB_DOWNLOAD_REDIRECT_ATTEMPTS = 4
# GitHub 내보내기 다운로드에 남기는 최소 호출 제한 시간(초)
GITHUB_EXPORT_MIN_TIMEOUT_SECONDS = .1
# GitHub 내보내기가 준비되지 않았을 때 다시 확인하는 간격(초)
GITHUB_EXPORT_RETRY_SECONDS = 30
# GitHub 메타데이터 수집의 재시도 대기 상한(초)
GITHUB_METADATA_MAX_RETRY_SECONDS = 3600
# GitHub 메타데이터 속도 제한에서 기본으로 기다리는 시간(초)
GITHUB_METADATA_RETRY_SECONDS = 60
# GitHub 요청 한도 초기화 시각에 더하는 여유(초)
GITHUB_RATE_RESET_MARGIN_SECONDS = 5
# GitHub 내보내기 속도 제한 응답의 대기 상한(초)
GITHUB_EXPORT_MAX_RETRY_SECONDS = 604800
# GitHub 재시도 대기 중 취소 확인 간격(초)
GITHUB_METADATA_CANCEL_CHECK_SECONDS = 1.0
# GitHub 감사 수집에서 기간이 없을 때 조회하는 일수
GITHUB_AUDIT_DEFAULT_LOOKBACK_DAYS = 180
# GitHub 감사의 Git 이벤트를 조회할 수 있는 최대 과거 일수
GITHUB_AUDIT_GIT_LOOKBACK_DAYS = 7
# GitHub 메타데이터 수집 한 회차의 최대 하위 작업 수
GITHUB_METADATA_MAX_TASKS = 2000
# GitHub 메타데이터 목록 한 페이지의 기본 및 최대 항목 수
GITHUB_METADATA_PAGE_SIZE = 100
# GitHub secret scanning 수집 결과의 최대 바이트 수
GITHUB_SECRET_SCANNING_RESULT_MAX_BYTES = 8 * 1024 * 1024
# GitHub 감사 커서가 중복 제거를 위해 기억하는 최대 이벤트 수
GITHUB_AUDIT_CURSOR_SEEN_LIMIT = 10000
# GitHub 감사 연결 결과의 최대 항목 수
GITHUB_AUDIT_LINK_LIMIT = 50_000
# GitHub 감사 연결 결과의 최대 바이트 수
GITHUB_AUDIT_LINK_MAX_BYTES = 8 * 1024 * 1024
# GitHub CSV 내보내기 다운로드의 최대 바이트 수
GITHUB_EXPORT_MAX_BYTES = 256 << 20
# GitHub CSV 내보내기에서 읽는 최대 행 수
GITHUB_EXPORT_MAX_ROWS = 2_000_000
# GitHub 개인 연결 확인이 초당 보내는 최대 요청 수
GITHUB_ONBOARDING_REQUESTS_PER_SECOND = 10
# GitHub 개인 연결 확인에서 한 번에 허용하는 요청 수
GITHUB_ONBOARDING_BURST = 1
# GitHub 개인 연결 확인 요청의 제한 시간(초)
GITHUB_ONBOARDING_TIMEOUT_SECONDS = 10
# GitHub 내보내기 연결 확인의 최대 요청 수
GITHUB_EXPORT_CHECK_MAX_REQUESTS = 10
# GitHub 정기 수집의 기본 주기(분)
GITHUB_COLLECTION_DEFAULT_MINUTES = 1440
# GitHub 정기 수집에 허용하는 최소 주기(분)
GITHUB_COLLECTION_MIN_MINUTES = 5
# GitHub 정기 수집에 허용하는 최대 주기(분)
GITHUB_COLLECTION_MAX_MINUTES = 10080
# GitHub 감사 수집의 기본 주기(분)
GITHUB_AUDIT_SCHEDULE_MINUTES = 60
# GitHub 연결 마법사가 제안하는 감사 조회 기간(일)
GITHUB_ONBOARDING_AUDIT_DAYS = 30
# GitHub 연결 마법사가 허용하는 최대 감사 조회 기간(일)
GITHUB_AUDIT_MAX_LOOKBACK_DAYS = 180
# GitHub 연결 마법사의 대상 목록 최대 페이지 수
GITHUB_ONBOARDING_MAX_PAGES = 100
# GitHub 연결 마법사의 대상 목록 한 페이지의 항목 수
GITHUB_ONBOARDING_PAGE_SIZE = 100
# GitHub 저장소 본문을 동시에 읽는 요청 수
GITHUB_REPOSITORY_READ_CONCURRENCY = 8
# GitHub 조직 수집의 기본 최대 저장소 수
GITHUB_COLLECTION_MAX_REPOSITORIES = 1000
# GitHub 저장소 목록 한 페이지의 항목 수
GITHUB_REPOSITORY_PAGE_SIZE = 100
# GitHub 이력 검사가 한 번에 처리하는 커밋 수 (모든 브랜치 합계, 남은 것은 다음 실행이 잇는다)
GITHUB_HISTORY_COMMITS_PER_RUN = 300
# GitHub 커밋 하나에서 읽는 바뀐 파일 수 상한 (API가 한 커밋에 주는 최대 3000개 안에서)
GITHUB_HISTORY_MAX_FILES_PER_COMMIT = 3000
# 이력 전체 검사가 pack을 잠시 두는 작업자 볼륨 자리(compose의 worker에만 붙는다)
GITHUB_HISTORY_CLONE_DIR = "/var/lib/cremore/history-clone"
# 그 볼륨에 둘 pack 전체의 상한
GITHUB_HISTORY_CLONE_MAX_BYTES = 50 << 30
# 저장소 하나의 상한. 받기 전 어림 필요량이 넘으면 그 저장소는 API 방식으로 이력을 걷는다
GITHUB_HISTORY_CLONE_REPO_MAX_BYTES = 20 << 30
# 볼륨에 늘 남길 빈 공간(볼륨 크기의 10%가 더 크면 그것)
GITHUB_HISTORY_CLONE_FREE_BYTES = 5 << 30
# 걷기가 도중에 멈춘 pack을 남겨 두는 시간(초). 지나면 지운다
GITHUB_HISTORY_CLONE_KEEP_SECONDS = 24 * 3600
# 발견한 GitHub 토큰의 권한 확인 최대 요청 수
GITHUB_VERIFICATION_MAX_PROBES = 5
# GitHub Cloud의 공용 웹 호스트
GITHUB_PUBLIC_WEB_HOST = "github.com"
# GitHub Cloud의 공용 REST API 호스트
GITHUB_PUBLIC_API_HOST = "api.github.com"
# GitHub Cloud 웹 주소로 정규화할 별칭 호스트
GITHUB_PUBLIC_WEB_ALIAS_HOST = "www.github.com"

# Notion·SIEM·Slack·비밀 저장소·문서 추출
# Notion 연결 확인과 페이지 검색에 쓰는 API 버전
NOTION_CONTENT_API_VERSION = "2022-06-28"
# Notion 본문 수집에 쓰는 API 버전
NOTION_COLLECTION_API_VERSION = "2026-03-11"
# Notion 목록 API의 요청당 페이지 크기
NOTION_PAGE_SIZE = 100
# Notion 문맥 확인에 쓸 최대 요청 수
NOTION_CONTEXT_MAX_REQUESTS = 4
# Notion 일시 오류 재시도의 최대 시도 횟수
NOTION_REQUEST_ATTEMPTS = 3
# Notion 한 요청이 재시도로 기다릴 총 예산(초)
NOTION_RETRY_WAIT_SECONDS = 10
# Notion 요청 콜백 큐가 취소를 확인하는 간격(초)
NOTION_DISPATCH_POLL_SECONDS = 0.1
# Notion 소유 스레드의 요청 콜백 대기 시간(초)
NOTION_DISPATCH_PUMP_SECONDS = 0.05
# 지나치게 오래된 Notion 웹훅을 거절할 기준
NOTION_WEBHOOK_MAX_AGE_DAYS = 3
# Notion 웹훅에서 허용하는 미래 시계 오차
NOTION_WEBHOOK_FUTURE_TOLERANCE_MINUTES = 5
# SIEM 출력 요청 한 번의 기본 시간 제한(초)
SIEM_SINK_TIMEOUT_SECONDS = 10
# SIEM 출력 요청에 허용하는 최대 시간 제한(초)
SIEM_SINK_MAX_TIMEOUT_SECONDS = 30
# SIEM HTTP 목적지 응답의 최대 바이트 수
SIEM_HTTP_MAX_RESPONSE_BYTES = 64 << 10
# SIEM Slack 웹훅 응답의 최대 바이트 수
SIEM_SLACK_MAX_RESPONSE_BYTES = 4096
# SIEM Slack 출력이 보내는 클라이언트 식별자
SIEM_SLACK_USER_AGENT = "CreMore-Slack/0.1"
# SIEM 목적지의 Retry-After가 요청할 수 있는 최대 대기(초)
SIEM_RETRY_AFTER_MAX_SECONDS = 86400
# SIEM OAuth 토큰을 만료 전에 갱신할 최대 여유(초)
SIEM_OAUTH_REFRESH_MARGIN_SECONDS = 60
# SIEM OAuth 갱신 요청의 기본 시간 제한(초)
SIEM_OAUTH_TIMEOUT_SECONDS = 10.0
# SIEM 전송기가 한 번에 선점할 기본 이벤트 수
SIEM_OUTBOX_CLAIM_LIMIT = 100
# SIEM 전송 이벤트의 기본 임대 시간(초)
SIEM_OUTBOX_LEASE_SECONDS = 60
# SIEM 재전송의 기본 지연(초)
SIEM_OUTBOX_RETRY_SECONDS = 30
# SIEM 보존 정리 한 번에 지울 기본 이벤트 수
SIEM_OUTBOX_PRUNE_LIMIT = 5000
# 파서 프로세스를 교체하기 전 처리할 최대 문서 수
EXTRACTION_RECYCLE_DOCUMENTS = 500
# 파서 제한 시간 뒤 서버 정지로 판단하기까지 여유(초)
EXTRACTION_SERVER_MARGIN_SECONDS = 30.0
# 파서 응답을 기다리며 취소를 확인하는 간격(초)
EXTRACTION_POLL_SECONDS = 0.2
# 파서 프로세스 정리를 기다릴 최대 시간(초)
EXTRACTION_SHUTDOWN_SECONDS = 1
# SIEM 이벤트 임대가 유지될 수 있는 최대 시간(초)
SIEM_OUTBOX_MAX_LEASE_SECONDS = 86400
# SIEM 이벤트 재전송을 미룰 최대 시간(초)
SIEM_OUTBOX_MAX_RETRY_SECONDS = 604800
# SIEM 이벤트 임대를 되돌리며 미룰 최대 시간(초)
SIEM_OUTBOX_MAX_DEFER_SECONDS = 86400
# TLS 연결을 닫기 전 남은 데이터를 읽을 최대 횟수
SIEM_SYSLOG_DRAIN_READS = 64
# Notion 검색 예산을 계산할 기준 페이지 크기
NOTION_SEARCH_BUDGET_PAGE_SIZE = 100
# 승인된 페이지 검색에 허용할 페이지 수 대비 요청 배수
NOTION_SEARCH_BUDGET_MULTIPLIER = 3
# Notion 검색 예산에 추가로 허용할 요청 수
NOTION_SEARCH_BUDGET_EXTRA_REQUESTS = 10
# 이 깊이까지의 블록은 요청 상한 없이 끝까지 읽는다(더 깊은 블록은 그 뒤에 너비 우선으로)
NOTION_MAX_BLOCK_DEPTH = 2
# 더 깊은 블록을 읽는 요청의 페이지당 상한(닿으면 그 페이지를 일부 — PAGE_REQUEST_LIMIT — 로 센다)
NOTION_PAGE_MAX_REQUESTS = 2000

# 서비스 (a~l)
# Service operations (서비스 실행과 조회 운영 값)
# 개별 알림으로 보낼 최대 발견 수
SLACK_ALERT_SINGLE_UP_TO = 3
# 요약 알림 하나에 담는 발견 수
SLACK_ALERT_DIGEST_SIZE = 15
# 알림 임대 만료 전에 남기는 여유(초)
SLACK_ALERT_PASS_MARGIN_SECONDS = 30
# Slack 웹훅 응답을 읽는 최대 바이트 수
SLACK_ALERT_MAX_RESPONSE_BYTES = 4096
# 알림 읽기 커서를 다시 저장하는 간격(초)
SLACK_ALERT_CURSOR_SAVE_SECONDS = 60
# Slack 대기 지시가 없을 때 공유 자리를 식히는 시간(초)
SLACK_ALERT_COOLDOWN_DEFAULT_SECONDS = 10
# Slack 공유 자리 대기의 상한(초)
SLACK_ALERT_COOLDOWN_MAX_SECONDS = 3600
# Slack 알림 재시도 대기의 상한(초)
SLACK_ALERT_BACKOFF_MAX_SECONDS = 3600
# Slack 알림 재시도 대기의 시작값(초)
SLACK_ALERT_BACKOFF_BASE_SECONDS = 5
# Slack 알림 재시도마다 대기를 늘리는 배수
SLACK_ALERT_BACKOFF_FACTOR = 2
# Slack 알림 재시도 지수의 상한
SLACK_ALERT_BACKOFF_MAX_EXPONENT = 10
# Slack 알림에서 여는 콘솔 자격증명 경로
SLACK_ALERT_EXPOSED_LINK_PATH = "/?view=exposed&id=credential%3A"
# 감사 체인 검사 결과를 재사용하는 시간(초)
AUDIT_WALK_CACHE_SECONDS = 60
# 감사 화면의 이상 징후: 하루 개인정보 조회·내려받기 행 수, 하루에 본 사람 수 합(안내서 2.9.5 결함사례의 1,000명), 기간 안의 거절·실패 수
AUDIT_SIGNAL_BULK_READS = 50
AUDIT_SIGNAL_BULK_ROWS = 1000
AUDIT_SIGNAL_FAILURES = 10
AUDIT_REVIEW_EVERY_DAYS = 30  # 감사 기록 점검 주기 기본값(안내서 2.9.5의 월 1회 — 현행 고시는 내부 관리계획이 정한다)
AUDIT_EXPORT_MAX_ROWS = 10_000  # 감사 기록 내려받기 한 번의 최대 행 수
AUDIT_CLOCK_SKEW_WARN_MS = 1000  # API와 DB 시각 차가 이보다 크면 시간 동기화 확인 필요로 보인다
AUDIT_WORK_HOURS = (8, 20)  # 업무시간 [시작, 끝) 시 — 평일 이 밖과 주말의 사람 행위를 이상 징후로 보인다
# 감사 봉인 전 확인하는 대기 이벤트 수 상한
AUDIT_PENDING_CHECK_LIMIT = 10000
# 감사 검사 결과에 표시할 문제 수 상한
AUDIT_PROBLEM_LIST_LIMIT = 100
# 감사 체인을 걷는 동안 메모리에 보관할 문제 수 상한
AUDIT_PROBLEM_RETAIN_LIMIT = 10000
# AWS 조회 작업 결과를 보관하는 최대 바이트 수
AWS_REQUEST_MAX_RESULT_BYTES = 1_000_000
# 중복 AWS 조회 작업을 찾을 때 읽는 작업 수
AWS_REQUEST_ACTIVE_JOB_LOOKUP_LIMIT = 500
# 동시에 대기할 수 있는 AWS 조회 작업 수
AWS_REQUEST_MAX_ACTIVE_JOBS = 10
# AWS 계정 조회 결과 수 상한
AWS_REQUEST_ACCOUNT_LIMIT = 500
# AWS 조회 작업 한 회차의 시간 예산(초)
AWS_REQUEST_MAX_SECONDS = 300
# AWS 조회 작업 한 회차의 요청 예산
AWS_REQUEST_MAX_REQUESTS = 1000
# 연결 화면에 반환하는 발견 계정 수 상한
AWS_DISCOVERABLE_ACCOUNT_LIMIT = 500
# 작업자 AWS 신원 보고를 유효하게 보는 기간(초)
AWS_IDENTITY_REPORT_MAX_AGE_SECONDS = 300
# AWS 신원 조회 결과를 재사용하는 기간(초)
AWS_IDENTITY_LOOKUP_CACHE_SECONDS = 15
# 콘솔 'AWS 신원 다시 확인'이 작업자의 새 보고를 기다리는 최대 시간(초) — 작업자는 트리거 조회(5초)마다 요청을 읽는다
AWS_IDENTITY_REFRESH_WAIT_SECONDS = 20
# 변경 감시 프로필을 한 번에 읽는 개수
CHANGE_FEED_PROFILE_PAGE_SIZE = 100
# 범위 수집기의 개별 요청 예산 기본 상한
COLLECTOR_SCOPE_MAX_REQUESTS = 100_000
# 고객 측 AWS 수집기가 호출하는 API 경로
COVERAGE_COLLECTOR_API_PATH = "/api/v1/coverage/collector/"
# 고객 측 수집기 API 응답의 최대 바이트 수
COLLECTOR_CLI_MAX_RESPONSE_BYTES = 4 << 20
# 고객 측 수집기 API 재시도 대기 배수
COLLECTOR_CLI_BACKOFF_FACTOR = 2
# API가 자격증명 목록 계산 결과를 다시 쓰는 시간(초). 화면 여러 개가 몇 초마다 읽어도 계산은 이 간격에 한 번이다.
# 이 API로 무언가를 바꾸면 바로 버린다. worker가 쓴 결과(새 스캔)는 늦어도 이 시간 뒤에 보인다
CREDENTIAL_RECORDS_CACHE_SECONDS = 15
# CloudTrail 조회(건수·리전 집계·본문)를 같은 상태 version에서 다시 쓰는 최대 시간(초)과, 남겨 둘 본문 수 상한.
# 상태가 바뀌면 바로 새로 읽는다. 시간 상한은 version을 올리지 않는 보존 기간 삭제를 반영하려는 것이다
CLOUDTRAIL_VIEW_CACHE_SECONDS = 60
CLOUDTRAIL_VIEW_CACHE_MAX_ITEMS = 5000
# 발견 목록에서 노출 초과 여부까지 확인할 조회 수
FINDING_EXPOSURE_FETCH_LIMIT = 10_001
# 발견 목록 한 번에 조합하는 노출 수 상한
FINDING_EXPOSURE_TOTAL_LIMIT = 10_000
# 발견 목록 응답의 최대 바이트 수
FINDING_LIST_MAX_RESPONSE_BYTES = 8 * 1024 * 1024
# 자격증명 사용 기록을 조사하는 리전 수 상한
CREDENTIAL_USAGE_REGION_LIMIT = 100
# 동시 변경된 발견 주석 쓰기의 재시도 횟수
FINDING_ANNOTATION_WRITE_ATTEMPTS = 3
# 수집 재개 시 SaaS·클라우드 대기 지시가 없을 때 기다리는 시간(초)
GITHUB_COLLECTOR_RETRY_DEFAULT_SECONDS = 60
# 고객 측 GitHub 수집기가 호출하는 API 경로
GITHUB_COLLECTOR_API_PATH = "/api/v2/coverage/collector/"
# 수집 레코드 묶음의 직렬화 여유 바이트 수
GITHUB_COLLECTOR_BATCH_OVERHEAD_BYTES = 100
# 수집 레코드 묶음 한 번의 최대 바이트 수
GITHUB_COLLECTOR_BATCH_MAX_BYTES = 1_999_900
# 엔터프라이즈 조직 조회 문자열의 최대 길이
GITHUB_ENTERPRISE_QUERY_MAX_CHARACTERS = 900
# 엔터프라이즈 권한 집계 캐시에 보관할 실행 수
GITHUB_ENTERPRISE_AUTH_CACHE_SIZE = 32
# 엔터프라이즈 수집 작업을 분배하는 간격(초)
GITHUB_ENTERPRISE_SWEEP_SECONDS = 60
# 누적 실패를 운영 경고로 올리는 횟수
OPERATIONS_FAILURES_BEFORE_BACKLOG = 5
# 연결 자격증명 만료가 임박했다고 판단하는 기간
OPERATIONS_EXPIRY_URGENT_WINDOW = timedelta(days=3)
# 연결 자격증명 만료를 미리 경고하는 기간
OPERATIONS_EXPIRY_WARNING_WINDOW = timedelta(days=14)
# 수집 간격의 몇 배가 지나면 오래된 결과로 판단할지 정하는 배수
OPERATIONS_STALE_INTERVAL_FACTOR = 3
# 발급자 증거 조회 요청의 시간 제한(초)
ISSUER_LOOKUP_HTTP_TIMEOUT_SECONDS = 10
# Service limits (서비스 조회와 실행 한도)
# 다음 자격증명 사용 기록 페이지를 읽기 전 대기(초)
CREDENTIAL_USAGE_PAGE_DEFER_SECONDS = 1
# 자격증명 요약에서 표시하는 범위 프로필 수 상한
CREDENTIAL_SCOPE_PROFILE_DISPLAY_LIMIT = 100
# 자격증명 구성요소 연계 조회의 후보 수 상한
CREDENTIAL_COMPONENT_LINK_LIMIT = 50

# 서비스 (m~z)
# Service operations (서비스 실행과 조회 운영 값)
# 메타데이터 수집을 다시 시도하기 전 대기(초)
METADATA_COLLECTION_RETRY_SECONDS = 60
# GitHub 연계 판단에서 확인할 이전 수집 실행 수
METADATA_GITHUB_HISTORY_RUN_LIMIT = 100
# GitHub 연계 판단에서 읽을 레코드 수 상한
METADATA_GITHUB_CHECK_RECORD_LIMIT = 10_000
# GitHub 연계 판단에서 읽을 레코드 바이트 상한
METADATA_GITHUB_CHECK_BYTE_LIMIT = 8_000_000
# 메타데이터 연결 상태를 판단할 최근 실행 수
METADATA_RECENT_RUN_LIMIT = 50
# 권한 확인 결과 저장의 동시 변경 재시도 횟수
ONBOARDING_CHECK_WRITE_ATTEMPTS = 3
# 발견 담당자 맥락을 조사하는 최대 기간
OWNERSHIP_COLLECTION_MAX_ELAPSED = timedelta(hours=1)
# 다음 담당자 맥락 페이지로 넘기기 전 대기(초)
OWNERSHIP_PAGE_DEFER_SECONDS = 1
# 담당자 조사 스윕에서 후보를 미리 읽는 묶음 배수
OWNERSHIP_SWEEP_LOOKAHEAD_FACTOR = 5
# SaaS·클라우드 연결 확인 요청의 시간 제한(초)
PROVIDER_CONNECTION_HTTP_TIMEOUT_SECONDS = 30
# 엔터프라이즈 연결 확인 캐시의 최대 항목 수
GITHUB_ENTERPRISE_CHECK_CACHE_SIZE = 100
# 엔터프라이즈 연결 확인 결과를 재사용하는 시간(초)
GITHUB_ENTERPRISE_CHECK_CACHE_SECONDS = 30
# 재평가 작업 한 번의 기본 발견 수
RESCORE_DEFAULT_BATCH_SIZE = 100
# 재평가 작업 한 번의 최대 발견 수
RESCORE_MAX_BATCH_SIZE = 1000
# 작업자 주기(WORKER_TRIGGER_POLL_SECONDS)마다 재평가 묶음을 이어 도는 시간 예산(초) — 기준·정책 판을 바꾼 뒤 따라잡는 속도
RESCORE_RUN_SECONDS = 2.0
# 남은 요청 예산에서 한 번에 예약하는 몫의 분모
SCAN_REQUEST_RESERVATION_DIVISOR = 16
# 변경 스캔에 양보한 루트 작업의 대기(초)
SCAN_YIELD_DEFER_SECONDS = 1
# 임대 수명 안에 갱신을 시도하는 횟수
RUNTIME_LEASE_RENEWAL_DIVISOR = 3
# 임대 갱신 스레드 종료를 기다리는 시간(초)
RUNTIME_LEASE_THREAD_JOIN_SECONDS = 1
# 스캔에서 수집 순서를 유지하며 미리 읽는 객체 수
SCAN_OBJECT_LOOKAHEAD = 64
# 소스 자격증명 만료를 미리 경고하는 기간
SOURCE_CREDENTIAL_EXPIRY_WARNING = timedelta(hours=24)
# SIEM 이벤트 전달 임대 기간(초)
SIEM_DELIVERY_LEASE_SECONDS = 60
# SIEM 전달 재시도 대기의 상한(초)
SIEM_DELIVERY_BACKOFF_MAX_SECONDS = 3600
# SIEM 전달 재시도 대기의 시작값(초)
SIEM_DELIVERY_BACKOFF_BASE_SECONDS = 5
# SIEM 전달 재시도 대기 배수
SIEM_DELIVERY_BACKOFF_FACTOR = 2
# SIEM 전달 재시도 지수의 상한
SIEM_DELIVERY_BACKOFF_MAX_EXPONENT = 9
# SIEM SaaS·클라우드가 지시하는 재시도 대기의 상한(초)
SIEM_DELIVERY_RETRY_AFTER_MAX_SECONDS = 86400
# 재개 가능한 범위 작업을 한 번에 읽는 개수
TRIGGER_RESUMABLE_BATCH_SIZE = 200
# 정책 변경 스윕에서 한 번에 확인할 범위 프로필 수
TRIGGER_POLICY_SWEEP_BATCH_SIZE = 100
# 이력 검사(커밋 이력·예전 버전)를 예약할 때 한 번에 확인할 범위 프로필 수
TRIGGER_HISTORY_BATCH_SIZE = 100
# 이력을 다 따라잡은 루트의 이력 검사 간격
TRIGGER_HISTORY_INTERVAL = timedelta(hours=1)
# 아직 따라잡는 중(남은 이력이 있는)인 루트의 다음 이력 검사까지 기다리는 시간
TRIGGER_HISTORY_CONTINUE_AFTER = timedelta(minutes=5)
# 이력 검사 실행 하나가 맡는 루트 수 상한 (오래 시도하지 않은 루트부터, 루트마다 요청 예산을 나눠 쓴다)
TRIGGER_HISTORY_ROOTS_PER_RUN = 10
# S3 예전 버전을 다 훑은 버킷이 처음부터 다시 훑는 간격 (새로 생긴 예전 버전만 내려받는다)
TRIGGER_HISTORY_S3_INTERVAL = timedelta(days=1)
# 이력 검사가 읽지 못한 쪽·커밋 파일 목록·객체를 실행마다 다시 읽는 횟수 상한 (넘으면 읽지 못한 것으로 세고 넘어간다)
HISTORY_READ_ATTEMPTS = 3
# 이력 검사가 다음 실행에서 다시 읽을 객체 수 상한
HISTORY_RETRY_LIMIT = 50
# 다시 읽을 객체 목록의 인코딩 크기 상한 (루트 상태의 수집기 상태 한도 64KB 안에 진행이 들어가게)
HISTORY_RETRY_BYTES = 16_384
# GitLab 이력 검사가 실행 사이에 다시 쓰는 파일 머리 결과((정확한 커밋 SHA, 경로) → blob ID — 정상 응답만)의 개수·인코딩 크기 상한
# (루트 상태의 history_heads — 넘으면 오래 쓰지 않은 것부터 잊는다. 잊어도 다시 묻는 것뿐이다)
HISTORY_HEAD_CACHE_MAX = 4000
HISTORY_HEAD_CACHE_BYTES = 262_144
# 이력 검사가 걷는 브랜치·태그 head 목록({ref 키: 커밋 SHA})의 인코딩 크기 상한 — 진행 상태(done·clone)에 그대로 남는다. 기본 브랜치,
# 나머지 브랜치, 태그를 이름 차례로 넣고 넘는 ref는 읽지 못한 것으로 센다(키가 16자라 약 4,000개)
HISTORY_REFS_BYTES = 262_144
# 이력 검사 진행(루트 상태의 history.progress)의 인코딩 크기 상한 — ref 목록(done·clone 둘)과 다시 읽을 목록이 들어가게
HISTORY_STATE_BYTES = 1_048_576
# API로 걷는 이력이 기본 브랜치가 아닌 브랜치·태그에서 읽은 커밋을 기억하는 수 — 여러 브랜치·태그가 함께 가진 커밋을 다음 실행에서도
# 다시 읽지 않는다(진행 상태에 커밋 SHA 앞 12자씩, 넘으면 오래된 것부터 잊는다 — 잊으면 다시 읽을 뿐이다)
HISTORY_SEEN_COMMITS = 5000
# S3 이력 검사가 실행마다 읽는 예전 객체 버전 수 상한 (넘은 쪽은 다음 실행이 잇는다)
AWS_S3_HISTORY_VERSIONS_PER_RUN = 2000
# 트리거 수신 이력을 한 번에 지우는 개수
TRIGGER_RECEIPT_PRUNE_BATCH_SIZE = 10_000
# 중복 트리거를 판정할 수신 이력 보존 기간
TRIGGER_RECEIPT_RETENTION = timedelta(days=15)
# 트리거 큐에서 한 번에 받는 메시지 수
TRIGGER_QUEUE_BATCH_SIZE = 10
# 트리거 큐 수신 요청의 서버 대기(초)
TRIGGER_QUEUE_WAIT_SECONDS = 0
# 트리거 큐에서 처리 중 메시지를 감추는 기간(초)
TRIGGER_QUEUE_VISIBILITY_SECONDS = 60
# 작업자가 만드는 HTTP 클라이언트의 기본 시간 제한(초)
WORKER_HTTP_TIMEOUT_SECONDS = 30.0
# 권한이 확인된 작업을 다시 시도할 대기(초)
WORKER_GRANTED_RETRY_SECONDS = 1
# 권한 대기 작업을 다시 시도할 간격(초)
WORKER_PERMISSION_RETRY_SECONDS = 10
# AWS 신원 승인을 기다리는 작업의 재시도 간격(초)
WORKER_IDENTITY_RETRY_SECONDS = 60
# 자격증명 사용 기록 작업의 최대 실행 시간(초)
WORKER_CREDENTIAL_USAGE_MAX_SECONDS = 3600
# 작업자의 트리거 확인 간격(초)
WORKER_TRIGGER_POLL_SECONDS = 5
# 작업자 정리 작업의 실행 간격(초)
WORKER_MAINTENANCE_SECONDS = 60
# 조직 이벤트에 따른 계정 발견 재시도 간격(초)
AWS_ORG_EVENT_RETRY_SECONDS = 60
# Service limits (서비스 조회와 실행 한도)
# 선택한 스캔 루트를 검증할 때의 바이트 예산
ONBOARDING_SELECTION_MAX_BYTES = 104857600
# 선택한 스캔 루트를 검증할 때의 요청 예산
ONBOARDING_SELECTION_MAX_REQUESTS = 1000
# 선택한 스캔 루트를 검증할 때의 시간 예산(초)
ONBOARDING_SELECTION_MAX_SECONDS = 600
# SaaS·클라우드가 따로 한도를 제시하지 않는 수집 주기의 상한(분)
ONBOARDING_DEFAULT_MAX_SCHEDULE_MINUTES = 10080
# 운영 화면 작업 집계의 초과 여부까지 읽는 개수
OPERATIONS_JOB_FETCH_LIMIT = 501
# 운영 화면에서 집계할 작업 수 상한
OPERATIONS_JOB_DISPLAY_LIMIT = 500
# 운영 화면에 표시할 작업자 생존 신호 수 상한
OPERATIONS_WORKER_DISPLAY_LIMIT = 20
# 운영 화면에 표시할 경고 수 상한
OPERATIONS_ALERT_DISPLAY_LIMIT = 100
# 연결 범위의 최근 실행 이력을 한 번에 읽는 개수
SCAN_SCOPE_RUN_HISTORY_LIMIT = 200
# 범위 요약에 표시하는 프로필 수 상한
SCAN_SCOPE_PROFILE_DISPLAY_LIMIT = 200
# 설정용 범위 프로필을 한 번에 읽는 개수
SCAN_SCOPE_SETTING_PAGE_SIZE = 100
# 트리거 설정에 표시할 범위 프로필 수 상한
SCAN_SCOPE_SETTING_PROFILE_LIMIT = 200
# 스캔 실행 이력에서 한 번에 읽는 작업 수
SCAN_JOB_HISTORY_LIMIT = 200
