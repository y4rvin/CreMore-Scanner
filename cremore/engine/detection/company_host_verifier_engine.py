"""
회사 서버(자체 설치)에서 쓰는 키의 확인 — 회사가 등록한 허용 주소 안에서만

자체 설치 서비스(Vault·Mattermost·Drone·Octopus·OpenShift·SonarQube Server·GitHub Enterprise Server)의 키는 주소를 키로 알 수
없다. 같은 파일에 공식 이름표(``VAULT_ADDR``·``SONAR_HOST_URL`` 등)로 적힌 주소가 있고, 그 주소가 환경 설정의 확인 허용 주소
(``VerifierConfig.allowed_hosts`` — 호스트 또는 호스트:포트, 호스트만 적으면 모든 포트)에 있으며 HTTPS일 때만 그 주소로 한 번
보낸다. 목록 밖이면 부르지 않는다(``HOST_NOT_ALLOWED``). DB 접속 정보는 확인이 곧 로그인이라 '로그인해서 확인'도 켜져 있어야
한다(PostgreSQL·Redis — 인증까지만 하고 끊는다, 그 밖의 DB는 드라이버가 없어 확인하지 않는다).

서비스별 근거 주소는 각 ServiceCheck의 doc에 있다.
"""

from __future__ import annotations

import base64
import hashlib
import logging
import re
import socket
import ssl
import threading
import time
import urllib.parse
from dataclasses import replace

from cremore.engine.detection.service_check_engine import (
    Fallback,
    Reply,
    Request,
    ServiceCheck,
    ServiceVerifier,
    register_checks,
    result,
    scope_names,
)
from cremore.engine.detection.verifier_engine import (
    VerificationResult,
    VerificationState,
    VerifierConfig,
    register,
    verifier_for,
)
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

VERIFIED, REJECTED, INDETERMINATE = VerificationState.VERIFIED, VerificationState.REJECTED, VerificationState.INDETERMINATE
UNSUPPORTED = VerificationState.UNSUPPORTED
_PATH = re.compile(r"(?:/[A-Za-z0-9._~-]{1,64}){0,4}")


def company_base(url: str, config: VerifierConfig, *, scheme: str = "https") -> str | VerificationResult:
    """
    짝 주소가 허용 주소 안이면 그 기준 주소(스킴://호스트[:포트][/경로]), 아니면 부르지 않는 까닭

    Args:
        url: 같은 파일에 적힌 주소
        config: 검증 설정 (allowed_hosts)
        scheme: 받는 스킴

    Returns:
        str | VerificationResult: 기준 주소, 또는 결과
    """
    parts = urllib.parse.urlsplit(url.strip())
    host = (parts.hostname or "").lower()
    try:
        port = parts.port
    except ValueError:
        return result(UNSUPPORTED, "KEY_FORMAT")
    if not host or parts.username or parts.query or not _PATH.fullmatch(parts.path.rstrip("/")):
        return result(UNSUPPORTED, "KEY_FORMAT")
    if parts.scheme != scheme:
        return result(UNSUPPORTED, "HTTPS_REQUIRED")
    netloc = f"{host}:{port}" if port else host
    if host not in config.allowed_hosts and netloc not in config.allowed_hosts:
        return result(UNSUPPORTED, "HOST_NOT_ALLOWED")
    return f"{parts.scheme}://{netloc}{parts.path.rstrip('/')}"


def _company(path: str, shape: str, headers):
    """같은 파일의 주소(문맥 company_url)가 허용 주소 안일 때만 그 주소의 path에 GET"""
    pattern = re.compile(shape)

    def build(secret: str, context: dict, config: VerifierConfig):
        if not pattern.fullmatch(secret):
            return result(UNSUPPORTED, "KEY_FORMAT")
        url = context.get("company_url") or ""
        if not url:
            return result(UNSUPPORTED, "PAIR_NOT_FOUND")
        base = company_base(url, config)
        if isinstance(base, VerificationResult):
            return base
        return Request("GET", base + path, {**headers(secret), "Accept": "application/json"})
    return build


def _status(owner_kind: str, *, reject=(401,), ok=lambda data: True, scopes=lambda data: ""):
    """200(ok 참) 유효(scopes는 응답에서 권한 이름을 꺼내는 함수), reject 무효, 그 밖은 결론 없음"""
    def read(reply: Reply):
        if reply.status == 200 and ok(reply.data):
            return result(VERIFIED, owner_kind=owner_kind, scopes=scopes(reply.data))
        if reply.status in reject:
            return result(REJECTED, f"HTTP_{reply.status}")
        return result(INDETERMINATE, f"HTTP_{reply.status}")
    return read


def _sourcegraph_request(secret: str, context: dict, config: VerifierConfig):
    """같은 파일의 SRC_ENDPOINT가 허용 주소면 그 자체 설치 서버로, 아니면 접두 토큰(sgp_)만 sourcegraph.com으로"""
    if not re.fullmatch(r"sgp_(?:[a-fA-F0-9]{16}|local)_[a-fA-F0-9]{40}|sgp_[a-fA-F0-9]{40}|[a-fA-F0-9]{40}", secret):
        return result(UNSUPPORTED, "KEY_FORMAT")
    base = "https://sourcegraph.com"
    if context.get("company_url"):
        base = company_base(context["company_url"], config)
        if isinstance(base, VerificationResult):
            return base
        context["sourcegraph_self_hosted"] = "1"
    elif not secret.startswith("sgp_") or secret.startswith("sgp_local_"):
        return result(UNSUPPORTED, "PAIR_NOT_FOUND")
    return Request("POST", base + "/.api/graphql", {"Authorization": "token " + secret, "Content-Type": "application/json"},
                   b'{"query":"query{currentUser{username}}"}')


def _sourcegraph_read(reply: Reply):
    """사용자가 오면 유효. 401은 회사 서버에서만 무효(sourcegraph.com의 401은 자체 설치 토큰일 수 있다)"""
    user = reply.data.get("data", {}).get("currentUser") if isinstance(reply.data, dict) and isinstance(reply.data.get("data"), dict) else None
    if reply.status == 200 and isinstance(user, dict):
        return result(VERIFIED, owner_kind="sourcegraph_user")
    if reply.status == 401 and reply.context.get("sourcegraph_self_hosted"):
        return result(REJECTED, "HTTP_401")
    return result(INDETERMINATE, f"HTTP_{reply.status}")


CHECKS = (
    # 갱신하지 않는 자기 토큰 읽기. 무효·폐기는 403(문서)
    ServiceCheck("vault", ("gitleaks-vault-service-token-v1", "gitleaks-vault-batch-token-v1"), (),
                 _company("/v1/auth/token/lookup-self", r"hv[sb]\.[A-Za-z0-9_-]{20,500}|[sb]\.[A-Za-z0-9]{24}",
                          lambda secret: {"X-Vault-Token": secret}),
                 # 토큰에 붙은 정책과 신원 정책(root면 전체 권한)
                 _status("vault_token", reject=(403,), scopes=lambda data: ", ".join(filter(None, (
                     scope_names(data, "data.policies"), scope_names(data, "data.identity_policies"))))),
                 "https://developer.hashicorp.com/vault/api-docs/auth/token"),
    ServiceCheck("mattermost", ("gitleaks-mattermost-access-token-v1",), (),
                 _company("/api/v4/users/me", r"[A-Za-z0-9]{26}", lambda secret: {"Authorization": "Bearer " + secret}),
                 # 사용자 roles(빈칸으로 이은 system_user·system_admin 등)
                 _status("mattermost_user", scopes=lambda data: scope_names(data, "roles")),
                 "https://developers.mattermost.com/api-documentation/"),
    ServiceCheck("drone", ("gitleaks-droneci-access-token-v1",), (),
                 _company("/api/user", r"[A-Za-z0-9]{32}", lambda secret: {"Authorization": "Bearer " + secret}),
                 _status("drone_user", scopes=lambda data: "admin" if isinstance(data, dict) and data.get("admin") is True else ""),
                 "https://docs.drone.io/api/user/user_info/"),
    ServiceCheck("octopus", ("gitleaks-octopus-deploy-api-key-v1",), (),
                 _company("/api/users/me", r"API-[A-Z0-9]{26}", lambda secret: {"X-Octopus-ApiKey": secret}),
                 _status("octopus_user"), "https://octopus.com/docs/octopus-rest-api"),
    ServiceCheck("openshift", ("gitleaks-openshift-user-token-v1",), (),
                 _company("/apis/user.openshift.io/v1/users/~", r"sha256~[A-Za-z0-9_-]{43}",
                          lambda secret: {"Authorization": "Bearer " + secret}),
                 _status("openshift_user"),
                 "https://docs.redhat.com/en/documentation/openshift_container_platform/4.17/html/user_and_group_apis/user-user-openshift-io-v1"),
    # SonarQube Server(자체 설치) 토큰: valid 참만 유효, 거짓은 무효(그 서버의 응답이다). 접두 없는 토큰은 Cloud 검증기가 본다
    ServiceCheck("sonarqube_server", (), (),
                 _company("/api/authentication/validate", r"(?:squ|sqp|sqa)_[a-z0-9]{40}", lambda secret: {"Authorization": "Bearer " + secret}),
                 lambda reply: result(VERIFIED, owner_kind="sonarqube_token") if isinstance(reply.data, dict) and reply.data.get("valid") is True
                 else result(REJECTED, "SONAR_INVALID") if isinstance(reply.data, dict) and reply.data.get("valid") is False
                 else result(INDETERMINATE, f"HTTP_{reply.status}"),
                 "https://docs.sonarsource.com/sonarqube-server/latest/extension-guide/web-api/"),
    ServiceCheck("sourcegraph", ("gitleaks-sourcegraph-access-token-v1",), ("sourcegraph.com",), _sourcegraph_request, _sourcegraph_read,
                 "https://sourcegraph.com/docs/api/graphql"),
)

def _host_only(url: str) -> str:
    """주소의 스킴://호스트[:포트][/경로] — DSN(https://<공개 키>@<호스트>/<프로젝트>)은 사용자 칸을 떼고 호스트만"""
    parts = urllib.parse.urlsplit(url.strip())
    if parts.username is None:
        return url
    return f"{parts.scheme}://{parts.netloc.rpartition('@')[2]}"


def _company_bearer(path: str, shape: str, headers: dict[str, str] | None = None):
    """같은 파일의 그 서비스 주소(문맥 company_url)가 허용 주소 안일 때만 그 주소의 path에 Bearer GET (자체 설치판이 있는 SaaS 키)"""
    pattern = re.compile(shape)

    def build(secret: str, context: dict, config: VerifierConfig):
        if not pattern.fullmatch(secret):
            return result(UNSUPPORTED, "KEY_FORMAT")
        if not context.get("company_url"):
            return result(UNSUPPORTED, "PAIR_NOT_FOUND")
        base = company_base(_host_only(context["company_url"]), config, scheme="https")
        if isinstance(base, VerificationResult):
            return base
        return Request("GET", "{0.scheme}://{0.netloc}".format(urllib.parse.urlsplit(base)) + path,
                       {"Authorization": "Bearer " + secret, "Accept": "application/json", **(headers or {})})
    return build


# 자체 설치판이 있는 SaaS 키: SaaS(sentry.io·app.terraform.io)가 유효를 주지 못했을 때 같은 파일의 회사 서버로(Fallback)
# Sentry: 현재 자격 조회 GET /api/0/(인증은 선택 — 토큰으로 인증됐을 때만 auth가 있다), 401 무효. 자체 설치에도 있다(문서)
SENTRY_COMPANY = ServiceCheck(
    "sentry", (), (), _company_bearer("/api/0/", r"(?:sntryu_)?[a-f0-9]{64}"),
    _status("sentry_user", ok=lambda data: isinstance(data, dict) and isinstance(data.get("auth"), dict),
            scopes=lambda data: scope_names(data, "auth.scopes")),
    "https://docs.sentry.io/api/users/retrieve-the-current-credentials/")
# Terraform Enterprise: HCP Terraform과 같은 API(계정 정보), 401 무효
TFE_COMPANY = ServiceCheck(
    "hcp_terraform", (), (),
    _company_bearer("/api/v2/account/details", r"[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_=-]{60,70}",
                    {"Content-Type": "application/vnd.api+json"}),
    _status("terraform_user"), "https://developer.hashicorp.com/terraform/enterprise/api-docs")


# 기본 꺼짐(로그인해서 확인): 관리 콘솔 로그인
INTRUSIVE_CHECKS = (
    ServiceCheck("ghes", ("github-ghes-management-password-context-v1",), (),
                 lambda secret, ctx, cfg: _ghes_request(secret, ctx, cfg), _status("ghes_management"),
                 "https://docs.github.com/en/enterprise-server@3.22/rest/enterprise-admin/manage-ghes",
                 intrusive="관리 콘솔에 로그인한다(실패가 반복되면 잠긴다)"),
)


def _ghes_request(secret: str, context: dict, config: VerifierConfig):
    """관리 API(8443)의 판 조회, Basic api_key:<비밀번호>"""
    url = context.get("company_url") or ""
    if not url:
        return result(UNSUPPORTED, "PAIR_NOT_FOUND")
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    base = company_base(f"https://{host}:8443", config)
    if isinstance(base, VerificationResult):
        return base
    return Request("GET", base + "/manage/v1/version",
                   {"Authorization": "Basic " + base64.b64encode(f"api_key:{secret}".encode()).decode(), "Accept": "application/json"})


# 클라우드 DB 주소를 구분해 TLS를 강제한다. 공개 도메인 접미사만으로 송신을 승인하지 않는다.
CLOUD_DB_SUFFIXES = (
    ".rds.amazonaws.com", ".rds.amazonaws.com.cn", ".cache.amazonaws.com",           # Amazon RDS·Aurora·ElastiCache
    ".postgres.database.azure.com", ".mysql.database.azure.com", ".database.windows.net",  # Azure DB·Azure SQL
    ".redis.cache.windows.net",                                                        # Azure Cache for Redis
    ".mongodb.net",                                                                    # MongoDB Atlas
    ".psdb.cloud",                                                                     # PlanetScale
    ".neon.tech", ".supabase.co", ".supabase.com", ".aivencloud.com", ".cockroachlabs.cloud", ".tidbcloud.com",
    ".db.ondigitalocean.com", ".upstash.io", ".redis-cloud.com", ".redislabs.com",
)
DEFAULT_PORTS = {"postgresql": 5432, "redis": 6379, "mysql": 3306, "mongodb": 27017, "sqlserver": 1433}


def db_kind(scheme: str) -> str:
    """접속 문자열의 스킴을 DB 종류로 (postgresql·redis·mysql·mongodb·sqlserver, 모르면 "")"""
    name = scheme.lower().split("+")[0]
    return {"postgres": "postgresql", "postgresql": "postgresql", "redis": "redis", "rediss": "redis", "mysql": "mysql",
            "mariadb": "mysql", "mongodb": "mongodb", "mssql": "sqlserver", "sqlserver": "sqlserver"}.get(name, "")


def cloud_db_host(host: str) -> bool:
    return host.endswith(CLOUD_DB_SUFFIXES)


class DatabaseLogin:
    """
    DB 접속 정보: 같은 접속 문자열(또는 같은 접두 이름표)의 호스트가 운영자가 허용한 주소 안이면
    인증까지만 하고 끊는다(PostgreSQL·Redis·MySQL·MariaDB·MongoDB·SQL Server). 기본 꺼짐

    확인이 곧 로그인이라 서비스에 로그인 기록이 남고, 실패가 쌓이면 계정이 잠길 수 있다. 질의는 하지 않는다(MongoDB는 ping 한 번).
    문서: https://www.postgresql.org/docs/current/protocol-flow.html, https://redis.io/docs/latest/commands/auth/,
    https://dev.mysql.com/doc/dev/mysql-server/latest/page_protocol_connection_phase.html,
    https://www.mongodb.com/docs/manual/reference/command/ping/,
    https://learn.microsoft.com/en-us/sql/relational-databases/errors-events/mssqlserver-18456-database-engine-error
    """

    service, recheck, billable, intrusive = "database", True, False, True

    def verify(self, *, secret: str, identifier: str, config: VerifierConfig, client=None, context=None,
               connect_pg=None, open_socket=None, connect_mysql=None, connect_mongo=None, connect_mssql=None) -> VerificationResult:
        if not config.enabled:
            return VerificationResult(VerificationState.NOT_ATTEMPTED)
        ctx = context or {}
        scheme, host, port = ctx.get("db_scheme") or "", (ctx.get("db_host") or "").lower(), ctx.get("db_port") or ""
        kind = db_kind(scheme)
        if not kind or not host:
            return result(UNSUPPORTED, "DATABASE_NOT_SUPPORTED" if scheme else "PAIR_NOT_FOUND")
        port = int(port) if port.isdigit() else DEFAULT_PORTS[kind]
        cloud = cloud_db_host(host)
        if host not in config.allowed_hosts and f"{host}:{port}" not in config.allowed_hosts:
            return result(UNSUPPORTED, "HOST_NOT_ALLOWED")
        if kind == "redis" and cloud and not scheme.lower().startswith("rediss"):
            return result(UNSUPPORTED, "TLS_REQUIRED")
        user = ctx.get("db_user") or ""
        if kind == "postgresql":
            found = self._postgres(host, port, ctx, secret, cloud, config.timeout, connect_pg)
        elif kind == "redis":
            found = self._redis(host, port, ctx, secret, scheme.lower().startswith("rediss"), config.timeout, open_socket)
        elif kind == "mysql":
            found = self._mysql(host, port, user, secret, cloud, config.timeout, connect_mysql)
        elif kind == "mongodb":
            found = self._mongo(host, port, user, secret, ctx, scheme.lower().startswith("mongodb+srv"), config.timeout, connect_mongo)
        else:
            found = self._mssql(host, port, user, secret, cloud, config.timeout, connect_mssql)
        found.called_host = f"{host}:{port}"
        return found

    @staticmethod
    def _failed(user: str) -> VerificationResult:
        """인증 실패: 사용자 이름을 알 때만 무효(모르면 기본 사용자로 시도한 것이라 비밀번호가 틀린 증거가 아니다)"""
        return result(REJECTED, "DB_AUTHENTICATION_FAILED") if user else result(INDETERMINATE, "DB_USER_UNKNOWN")

    @staticmethod
    def _unreachable() -> VerificationResult:
        return result(INDETERMINATE, "PROVIDER_UNREACHABLE")

    def _mysql(self, host, port, user, password, tls, timeout, connect=None) -> VerificationResult:
        """MySQL·MariaDB: 로그인까지만(DB를 고르지 않는다 — 1044는 인증은 된 것). 1045만 인증 실패"""
        import certifi
        import pymysql
        connect = connect or pymysql.connect
        try:
            connection = connect(host=host, port=port, user=user or "root", password=password, connect_timeout=max(1, int(timeout)),
                                 read_timeout=max(1, int(timeout)), **({"ssl": {"ca": certifi.where()}} if tls else {}))
            connection.close()
        except pymysql.err.OperationalError as exc:
            code = exc.args[0] if exc.args else None
            if code == 1045:
                return self._failed(user)
            if code == 1044:
                return result(VERIFIED, owner_kind="mysql_login")
            logger.debug("DatabaseLogin: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            return self._unreachable()
        except Exception as exc:  # 연결 실패는 무효의 증거가 아니다
            logger.debug("DatabaseLogin: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            return self._unreachable()
        return result(VERIFIED, owner_kind="mysql_login")

    def _mongo(self, host, port, user, password, ctx, srv, timeout, connect=None) -> VerificationResult:
        """MongoDB: 인증 뒤 ping 한 번(데이터를 읽지 않는다). 오류 코드 18(AuthenticationFailed)만 인증 실패

        사용자 이름이 없으면 부르지 않는다: 인증 없이도 ping은 통과해 틀린 비밀번호를 유효로 볼 수 있다(실제 서버로 확인)
        """
        if not user:
            return result(INDETERMINATE, "DB_USER_UNKNOWN")
        import pymongo
        import pymongo.errors
        connect = connect or pymongo.MongoClient
        source = ctx.get("db_auth_source") or ctx.get("db_name") or "admin"
        target = f"mongodb+srv://{host}/" if srv else host
        client = None
        try:
            client = connect(target, **({} if srv else {"port": port}), username=user, password=password, authSource=source,
                             serverSelectionTimeoutMS=int(timeout * 1000), connectTimeoutMS=int(timeout * 1000),
                             socketTimeoutMS=int(timeout * 1000), directConnection=False, appname="CreMore")
            client.admin.command("ping")
        except pymongo.errors.OperationFailure as exc:
            if getattr(exc, "code", None) == 18:
                return self._failed(user)
            logger.debug("DatabaseLogin: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            return self._unreachable()
        except Exception as exc:  # 연결·이름 풀이 실패는 무효의 증거가 아니다
            logger.debug("DatabaseLogin: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            return self._unreachable()
        finally:
            if client is not None:
                try:
                    client.close()
                except Exception as exc:  # 닫기는 최선만 다한다
                    logger.debug("DatabaseLogin: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return result(VERIFIED, owner_kind="mongodb_login")

    def _mssql(self, host, port, user, password, tls, timeout, connect=None) -> VerificationResult:
        """SQL Server·Azure SQL: 로그인까지만. 18456(Login failed)만 인증 실패"""
        import certifi
        import pytds
        connect = connect or pytds.connect
        try:
            connection = connect(dsn=host, port=port, user=user or "sa", password=password, database="master",
                                 login_timeout=max(1, int(timeout)), timeout=max(1, int(timeout)), appname="CreMore",
                                 **({"cafile": certifi.where(), "validate_host": True} if tls else {}))
            connection.close()
        except pytds.tds_base.Error as exc:
            if getattr(exc, "msg_no", None) == 18456 or getattr(exc, "number", None) == 18456 or "Login failed for user" in str(exc):
                return self._failed(user)
            logger.debug("DatabaseLogin: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            return self._unreachable()
        except Exception as exc:  # 연결 실패는 무효의 증거가 아니다
            logger.debug("DatabaseLogin: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            return self._unreachable()
        return result(VERIFIED, owner_kind="sqlserver_login")

    @staticmethod
    def _postgres(host, port, ctx, password, tls, timeout, connect=None) -> VerificationResult:
        """PostgreSQL: 인증까지만. 벤더 클라우드 DB 주소면 TLS를 강제한다(require — 평문으로 내려가 비밀번호를 보내지 않는다)"""
        import psycopg
        connect = connect or psycopg.connect
        try:
            with connect(host=host, port=port, user=ctx.get("db_user") or "postgres", password=password,
                         dbname=ctx.get("db_name") or "postgres", connect_timeout=max(1, int(timeout)),
                         sslmode="require" if tls else "prefer"):
                pass
        except psycopg.OperationalError as exc:
            # 인증 실패(28P01·28000)만 무효 — 메시지에 비밀번호는 없지만 남기지 않는다
            if getattr(exc, "sqlstate", None) in ("28P01", "28000") or "password authentication failed" in str(exc):
                return DatabaseLogin._failed(ctx.get("db_user") or "")
            logger.debug("DatabaseLogin: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            return result(INDETERMINATE, "PROVIDER_UNREACHABLE")
        except Exception as exc:  # 연결 실패는 무효의 증거가 아니다
            logger.debug("DatabaseLogin: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            return result(INDETERMINATE, "PROVIDER_UNREACHABLE")
        return result(VERIFIED, owner_kind="postgresql_login")

    @staticmethod
    def _redis(host, port, ctx, password, tls, timeout, open_socket=None) -> VerificationResult:
        user = ctx.get("db_user") or ""
        args = [b"AUTH", *([user.encode()] if user else []), password.encode()]
        command = b"*%d\r\n" % len(args) + b"".join(b"$%d\r\n%s\r\n" % (len(a), a) for a in args)
        try:
            raw = (open_socket or socket.create_connection)((host, port), timeout=timeout)
            sock = ssl.create_default_context().wrap_socket(raw, server_hostname=host) if tls else raw
            with sock:
                sock.sendall(command)
                answer = sock.recv(256)
        except Exception as exc:  # 연결 실패는 무효의 증거가 아니다. 비밀번호가 실린 명령을 드러내지 않는다
            logger.debug("DatabaseLogin: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            return result(INDETERMINATE, "PROVIDER_UNREACHABLE")
        if answer.startswith(b"+OK"):
            return result(VERIFIED, owner_kind="redis_login")
        if answer.startswith((b"-WRONGPASS", b"-ERR invalid password", b"-ERR invalid username-password")):
            return result(REJECTED, "DB_AUTHENTICATION_FAILED")
        if answer.startswith(b"-ERR AUTH <password> called without any password configured"):
            return result(INDETERMINATE, "DB_NO_PASSWORD_CONFIGURED")
        return result(INDETERMINATE, "REDIS_UNEXPECTED")


class RdsIamLogin:
    """
    RDS IAM 인증 토큰: 토큰 앞의 DB 주소(<db>.<id>.<지역>.rds.amazonaws.com:<포트>)와 DBUser로 로그인(비밀번호 = 토큰 전체,
    벤더 클라우드 DB 주소라 TLS 강제)까지만 하고 끊는다. DB 종류는 기본 포트로만(5432 PostgreSQL·3306 MySQL — 토큰에 종류가 없다),
    그 밖 포트는 결론 없음. 기본 꺼짐(로그인). 만료(서명 + 15분)는 앞에서 먼저 본다(signed_value_verifier_engine.ExpiryFirst)

    문서: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/UsingWithRDS.IAMDBAuth.Connecting.html
    """

    service, recheck, billable, intrusive = "database", True, False, True

    def __init__(self, login=None) -> None:
        self.login = login or DatabaseLogin()

    def verify(self, *, secret: str, identifier: str, config: VerifierConfig, client=None, context=None) -> VerificationResult:
        if not config.enabled:
            return VerificationResult(VerificationState.NOT_ATTEMPTED)
        parts = urllib.parse.urlsplit("https://" + secret)
        try:
            host, port = (parts.hostname or "").lower(), parts.port
        except ValueError:
            return result(UNSUPPORTED, "KEY_FORMAT")
        user = urllib.parse.parse_qs(parts.query).get("DBUser", [""])[0]
        if not host.endswith((".rds.amazonaws.com", ".rds.amazonaws.com.cn")) or not user:
            return result(UNSUPPORTED, "KEY_FORMAT")
        kind = {5432: "postgresql", 3306: "mysql"}.get(port or 0, "")
        if not kind:
            return result(INDETERMINATE, "DATABASE_KIND_UNKNOWN")
        return self.login.verify(secret=secret, identifier=identifier, config=config, client=client,
                                 context={"db_scheme": kind, "db_host": host, "db_port": str(port), "db_user": user})


class QuotedPasswordLogin:
    """
    Terraform provider "postgresql"·"mysql" 블록의 password(gitleaks 규칙이 따옴표째 잡는다): 따옴표를 떼고 DatabaseLogin으로 — 같은
    블록의 host·port·username(문맥 db_*)이 회사가 등록한 허용 주소일 때만. 기본 꺼짐(로그인)
    """

    service, recheck, billable, intrusive = "database", True, False, True

    def __init__(self, login=None) -> None:
        self.login = login or DatabaseLogin()

    def verify(self, *, secret: str, identifier: str, config: VerifierConfig, client=None, context=None) -> VerificationResult:
        value = secret.strip()
        if len(value) > 1 and value[0] == value[-1] == '"':
            value = value[1:-1]
        return self.login.verify(secret=value, identifier=identifier, config=config, client=client, context=context)


_LOGIN_PORTS = {"ftp": 21, "ftp_tls": 21, "smtp": 25, "smtp_ssl": 465}


class ProtocolLogin:
    """
    위치 인자 로그인 호출(.login("사용자", "비밀번호"))의 받는 쪽이 같은 파일의 표준 라이브러리 FTP·SMTP 연결(따옴표 호스트)이고 그 호스트가
    회사가 등록한 허용 주소일 때만, TLS를 먼저 맺고(FTP는 AUTH TLS, SMTP는 SMTPS 또는 STARTTLS — 못 맺으면 비밀번호를 보내지 않는다)
    인증까지만 하고 끊는다. 기본 꺼짐(로그인 — 실패가 쌓이면 계정이 잠길 수 있다)

    판정: FTP PASS 230 유효·530 무효(RFC 959 — 530 Not logged in), SMTP AUTH 성공 유효·535 무효(RFC 4954 — Authentication credentials
    invalid), 그 밖 결론 없음. 문서: https://www.rfc-editor.org/rfc/rfc959, https://www.rfc-editor.org/rfc/rfc4217,
    https://www.rfc-editor.org/rfc/rfc4954, https://www.rfc-editor.org/rfc/rfc3207
    """

    service, recheck, billable, intrusive = "company_login", True, False, True

    def verify(self, *, secret: str, identifier: str, config: VerifierConfig, client=None, context=None,
               open_ftp=None, open_smtp=None) -> VerificationResult:
        if not config.enabled:
            return VerificationResult(VerificationState.NOT_ATTEMPTED)
        ctx = context or {}
        kind, host, user = ctx.get("login_kind") or "", (ctx.get("login_host") or "").lower(), ctx.get("login_user") or ""
        if kind not in _LOGIN_PORTS or not host or not user:
            return result(UNSUPPORTED, "PAIR_NOT_FOUND")
        port = int(ctx["login_port"]) if (ctx.get("login_port") or "").isdigit() else _LOGIN_PORTS[kind]
        if host not in config.allowed_hosts and f"{host}:{port}" not in config.allowed_hosts:
            return result(UNSUPPORTED, "HOST_NOT_ALLOWED")
        if kind.startswith("ftp"):
            found = self._ftp(host, port, user, secret, config.timeout, open_ftp)
        else:
            found = self._smtp(host, port, kind == "smtp_ssl", user, secret, config.timeout, open_smtp)
        found.called_host = f"{host}:{port}"
        return found

    @staticmethod
    def _ftp(host, port, user, password, timeout, open_ftp=None) -> VerificationResult:
        """AUTH TLS 뒤 USER(331을 기다린다)·PASS 한 번 — 230 유효, 530 무효"""
        import ftplib
        ftp = None
        try:
            ftp = (open_ftp or ftplib.FTP_TLS)(context=ssl.create_default_context(), timeout=timeout)
            ftp.connect(host, port, timeout=timeout)
            try:
                ftp.auth()
            except Exception as exc:  # TLS를 못 맺으면 비밀번호를 보내지 않는다
                logger.debug("ProtocolLogin: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
                return result(INDETERMINATE, "TLS_NOT_AVAILABLE")
            asked = ftp.sendcmd("USER " + user)
            if not asked.startswith("331"):
                return result(INDETERMINATE, "FTP_" + asked[:3] if asked[:3].isdigit() else "FTP_UNEXPECTED")
            try:
                done = ftp.sendcmd("PASS " + password)
            except ftplib.error_perm as exc:
                code = str(exc)[:3]
                return result(REJECTED, "FTP_530") if code == "530" else result(INDETERMINATE, "FTP_" + code if code.isdigit() else "FTP_UNEXPECTED")
            return result(VERIFIED, owner_kind="ftp_login") if done.startswith("230") else result(INDETERMINATE, "FTP_" + done[:3])
        except Exception as exc:  # 연결 실패·USER 거절은 무효의 증거가 아니다. 비밀번호가 실린 명령을 드러내지 않는다
            logger.debug("ProtocolLogin: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            return result(INDETERMINATE, "PROVIDER_UNREACHABLE")
        finally:
            if ftp is not None:
                try:
                    ftp.close()
                except Exception as exc:  # 닫기는 최선만 다한다
                    logger.debug("ProtocolLogin: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)

    @staticmethod
    def _smtp(host, port, implicit_tls, user, password, timeout, open_smtp=None) -> VerificationResult:
        """SMTPS 또는 STARTTLS 뒤 AUTH — 성공 유효, 535 무효"""
        import smtplib
        tls = ssl.create_default_context()
        server = None
        try:
            if open_smtp is not None:
                server = open_smtp(host, port, timeout, implicit_tls)
            elif implicit_tls:
                server = smtplib.SMTP_SSL(host, port, timeout=timeout, context=tls)
            else:
                server = smtplib.SMTP(host, port, timeout=timeout)
            server.ehlo()
            if not implicit_tls:
                if not server.has_extn("starttls"):
                    return result(INDETERMINATE, "TLS_NOT_AVAILABLE")
                server.starttls(context=tls)
                server.ehlo()
            server.login(user, password)
        except smtplib.SMTPAuthenticationError as exc:
            return result(REJECTED, "SMTP_535") if exc.smtp_code == 535 else result(INDETERMINATE, f"SMTP_{int(exc.smtp_code)}")
        except smtplib.SMTPNotSupportedError:
            return result(INDETERMINATE, "SMTP_AUTH_NOT_OFFERED")
        except Exception as exc:  # 연결·TLS 실패는 무효의 증거가 아니다
            logger.debug("ProtocolLogin: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            return result(INDETERMINATE, "PROVIDER_UNREACHABLE")
        finally:
            if server is not None:
                try:
                    server.close()
                except Exception as exc:  # 닫기는 최선만 다한다
                    logger.debug("ProtocolLogin: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return result(VERIFIED, owner_kind="smtp_login")


_HEADER_NAME = re.compile(r"[A-Za-z0-9-]{1,64}")


def _company_https(url: str, config: VerifierConfig) -> str | VerificationResult:
    """같은 명령·설정에 적힌 URL이 HTTPS이고 회사가 등록한 허용 주소(호스트 또는 호스트:포트)일 때만 그 URL, 아니면 부르지 않는 까닭"""
    parts = urllib.parse.urlsplit(url)
    try:
        host, port = (parts.hostname or "").lower(), parts.port
    except ValueError:
        return result(UNSUPPORTED, "KEY_FORMAT")
    if not url:
        return result(UNSUPPORTED, "PAIR_NOT_FOUND")
    if parts.scheme != "https" or parts.username or (host not in config.allowed_hosts and f"{host}:{port}" not in config.allowed_hosts):
        return result(UNSUPPORTED, "HOST_NOT_ALLOWED")
    return url


def _curl_head_request(secret: str, context: dict, config: VerifierConfig):
    """같은 curl 명령의 URL(HTTPS, 회사가 등록한 허용 주소)에 같은 머리글 그대로 HEAD — 리다이렉트는 따르지 않는다"""
    if not _HEADER_NAME.fullmatch(context.get("curl_header_name") or ""):
        return result(UNSUPPORTED, "PAIR_NOT_FOUND")
    url = _company_https(context.get("curl_url") or "", config)
    if isinstance(url, VerificationResult):
        return url
    return Request("HEAD", url, {context["curl_header_name"]: (context.get("curl_header_prefix") or "") + secret})


def _curl_head_read(reply: Reply):
    """2xx 유효, 401 무효(유효한 인증 자격이 없음 — RFC 9110 15.5.2), 그 밖(3xx·403 등)은 결론 없음"""
    if 200 <= reply.status < 300:
        return result(VERIFIED, owner_kind="company_request")
    if reply.status == 401:
        return result(REJECTED, "HTTP_401")
    return result(INDETERMINATE, f"HTTP_{reply.status}")


CURL_HEAD = ServiceCheck("company_request", (), (), _curl_head_request, _curl_head_read,
                         "https://www.rfc-editor.org/rfc/rfc9110#section-15.5.2",
                         intrusive="찾은 머리글로 회사 서버에 HEAD 요청을 보낸다(로그인 시도)")


def curl_login(secret: str, context: dict) -> str | None:
    """
    curl -u 값의 "사용자:비밀번호": idpw 규칙은 값이 비밀번호뿐이라 사용자는 문맥 curl_user, gitleaks 규칙은 값이 "사용자:비밀번호"
    (따옴표째). 사용자나 비밀번호가 비었거나(비밀번호를 묻는 꼴) 셸 변수($)면 None
    """
    if context.get("curl_user"):
        user, password = context["curl_user"], secret
    else:
        value = secret.strip()
        if len(value) > 1 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        user, sep, password = value.partition(":")
        user, password = user.strip("\"'"), password.strip("\"'") if sep else ""
    if not user or not password or "$" in user + password:
        return None
    return f"{user}:{password}"


def _curl_basic_request(secret: str, context: dict, config: VerifierConfig):
    """curl -u 사용자:비밀번호를 같은 명령의 URL(HTTPS, 회사가 등록한 허용 주소)에 Basic으로 HEAD — curl의 기본 인증 방식"""
    url = _company_https(context.get("curl_url") or "", config)
    if isinstance(url, VerificationResult):
        return url
    login = curl_login(secret, context)
    if login is None:
        return result(UNSUPPORTED, "KEY_FORMAT")
    return Request("HEAD", url, {"Authorization": "Basic " + base64.b64encode(login.encode()).decode()})


CURL_BASIC = ServiceCheck("company_request", (), (), _curl_basic_request, _curl_head_read, "https://curl.se/docs/manpage.html#-u",
                          intrusive="찾은 사용자·비밀번호로 회사 서버에 HEAD 요청을 보낸다(로그인 시도)")
# 같은 로그인을 두 규칙이 잡아도 이 시간 안에는 회사 서버에 한 번만 묻는다
CURL_LOGIN_MEMO_SECONDS = 600.0
_CURL_LOGIN_MEMO_MAX = 256


class CurlLogin:
    """
    curl -u 로그인: gitleaks·idpw 두 규칙이 같은 명령을 잡는다(값이 "사용자:비밀번호"와 비밀번호뿐이라 지문이 달라 엔진의 같은 키
    기억으로는 둘로 센다). 같은 주소·같은 로그인은 CURL_LOGIN_MEMO_SECONDS 동안 한 번만 묻고 결과를 같이 쓴다 — 로그인 실패가
    두 번 쌓이지 않게. 기억은 메모리의 해시뿐이다

    한계: 기억은 이 프로세스 안에서만이다(작업자를 다시 띄우면 다시 묻는다)
    """

    service, recheck, billable, intrusive = "company_request", True, False, True

    def __init__(self) -> None:
        self.check = ServiceVerifier(CURL_BASIC)
        self._recent: dict[str, tuple[float, VerificationResult]] = {}
        self._lock = threading.Lock()

    def verify(self, *, secret: str, identifier: str, config: VerifierConfig, client=None, context=None) -> VerificationResult:
        ctx = context or {}
        login = curl_login(secret, ctx)
        key = hashlib.sha256(f"{ctx.get('curl_url') or ''}\n{login}".encode()).hexdigest() if login and config.enabled else ""
        with self._lock:
            seen = self._recent.get(key)
        if seen is not None and time.monotonic() - seen[0] < CURL_LOGIN_MEMO_SECONDS:
            return replace(seen[1], facts=dict(seen[1].facts), called_host="")
        found = self.check.verify(secret=secret, identifier=identifier, config=config, client=client, context=ctx)
        if key and found.called_host:
            with self._lock:
                if len(self._recent) >= _CURL_LOGIN_MEMO_MAX:
                    self._recent.pop(next(iter(self._recent)))
                self._recent[key] = (time.monotonic(), replace(found, facts=dict(found.facts)))
        return found


# NuGet SaaS 피드 호스트(그 서비스가 정한 주소 — 회사 서버 주소에 적지 않아도 된다). JFrog Cloud는 <이름>.jfrog.io
NUGET_FEED_HOSTS = ("pkgs.dev.azure.com", "nuget.pkg.github.com")


def _nuget_request(secret: str, context: dict, config: VerifierConfig):
    """
    nuget.config ClearTextPassword: 같은 소스의 v3 서비스 목록(…/index.json)에 Username·비밀번호 Basic GET. 주소는 HTTPS이고
    회사가 등록한 허용 주소이거나 SaaS 피드 호스트일 때만. 환경 변수 참조(%NAME%)는 값이 아니다
    """
    if "%" in secret or not 1 <= len(secret) <= 1024:
        return result(UNSUPPORTED, "KEY_FORMAT")
    url, user = context.get("nuget_url") or "", context.get("nuget_user") or ""
    if not url or not user:
        return result(UNSUPPORTED, "PAIR_NOT_FOUND")
    parts = urllib.parse.urlsplit(url)
    try:
        host, port = (parts.hostname or "").lower(), parts.port
    except ValueError:
        return result(UNSUPPORTED, "KEY_FORMAT")
    if parts.scheme != "https":
        return result(UNSUPPORTED, "HTTPS_REQUIRED")
    if parts.username or parts.query or not parts.path.lower().endswith("/index.json"):
        return result(UNSUPPORTED, "NUGET_V3_ONLY")
    if not (host in config.allowed_hosts or f"{host}:{port}" in config.allowed_hosts or host in NUGET_FEED_HOSTS
            or host.endswith(".jfrog.io")):
        return result(UNSUPPORTED, "HOST_NOT_ALLOWED")
    return Request("GET", url, {"Authorization": "Basic " + base64.b64encode(f"{user}:{secret}".encode()).decode(),
                                "Accept": "application/json"})


# NuGet 서버 API: 401은 "The provided credentials are invalid"(공식 상태 코드 표)
NUGET_FEED = ServiceCheck("nuget", ("gitleaks-nuget-config-password-v1",), NUGET_FEED_HOSTS, _nuget_request, _status("nuget_feed"),
                          "https://learn.microsoft.com/en-us/nuget/api/overview#http-status-codes",
                          intrusive="패키지 피드에 로그인한다(서비스 목록 index.json을 받고 버린다)")


class JwtOrCompanyHead:
    """
    요청 머리글에 실린 값(curl -H, Authorization Bearer): JWT면 JWT 확인(만료·발급자 공개 키), JWT가 아니고 같은 curl 명령에 URL이
    있으면 '로그인해서 확인'이 켜졌을 때만 그 URL이 회사가 등록한 허용 주소일 때 같은 머리글로 HEAD(CURL_HEAD), 아니면 JWT 확인의 결과
    """

    billable, intrusive = False, False

    def __init__(self, jwt_check, head) -> None:
        self.jwt, self.head = jwt_check, head
        self.service, self.recheck = jwt_check.service, jwt_check.recheck

    def verify(self, *, secret: str, identifier: str, config: VerifierConfig, client=None, context=None) -> VerificationResult:
        found = self.jwt.verify(secret=secret, identifier=identifier, config=config, client=client, context=context)
        if found.error_code != "KEY_FORMAT" or not (context or {}).get("curl_url"):
            return found
        if not config.intrusive:
            return result(VerificationState.NOT_ATTEMPTED, "INTRUSIVE_CHECK_OFF")
        return self.head.verify(secret=secret, identifier=identifier, config=config, client=client, context=context)


class _SonarRoute:
    """SonarQube 토큰: 자체 설치 접두(squ_·sqp_·sqa_)는 회사 서버로, 그 밖은 SonarQube Cloud 검증기로"""

    def __init__(self, cloud, server) -> None:
        self.cloud, self.server = cloud, server
        self.service, self.recheck, self.billable, self.intrusive = "sonar", True, False, False

    def verify(self, *, secret: str, **kwargs):
        target = self.server if secret.startswith(("squ_", "sqp_", "sqa_")) else self.cloud
        return target.verify(secret=secret, **kwargs)


def register_all() -> None:
    """회사 서버 키·DB 접속 정보의 검증기를 등록(SaaS 검증기 다음에 불러야 SonarQube Cloud 검증기를 잇는다)"""
    register_checks(CHECKS + INTRUSIVE_CHECKS + (NUGET_FEED,))
    sonar = next(check for check in CHECKS if check.service == "sonarqube_server")
    cloud = verifier_for("gitleaks-sonar-api-token-v1")
    if cloud is not None and not isinstance(cloud, _SonarRoute):
        register("gitleaks-sonar-api-token-v1", _SonarRoute(cloud, ServiceVerifier(sonar)))
    # 자체 설치판이 있는 SaaS 키(SaaS 검증기 다음): SaaS가 유효를 주지 못하면 같은 파일의 회사 서버로
    for detector_id, check in (("gitleaks-sentry-user-token-v1", SENTRY_COMPANY), ("gitleaks-sentry-access-token-v1", SENTRY_COMPANY),
                               ("gitleaks-hashicorp-tf-api-token-v1", TFE_COMPANY)):
        saas = verifier_for(detector_id)
        if saas is not None and not isinstance(saas, Fallback):
            register(detector_id, Fallback(saas, ServiceVerifier(check)))
    curl = CurlLogin()
    for detector_id in ("gitleaks-curl-auth-user-v1", "idpw-curl-user-v1"):
        register(detector_id, curl)
    register("idpw-login-call-v1", ProtocolLogin())
    login = DatabaseLogin()
    register("gitleaks-hashicorp-tf-password-v1", QuotedPasswordLogin(login))
    for detector_id in ("idpw-connection-uri-v1", "idpw-connection-jdbc-v1", "idpw-connection-keyvalue-v1", "idpw-password-assignment-v1",
                        "gitleaks-planetscale-password-v1"):
        register(detector_id, login)


__all__ = (
    "CHECKS",
    "CURL_BASIC",
    "CURL_HEAD",
    "CURL_LOGIN_MEMO_SECONDS",
    "INTRUSIVE_CHECKS",
    "NUGET_FEED",
    "NUGET_FEED_HOSTS",
    "SENTRY_COMPANY",
    "TFE_COMPANY",
    "CurlLogin",
    "DatabaseLogin",
    "JwtOrCompanyHead",
    "ProtocolLogin",
    "QuotedPasswordLogin",
    "RdsIamLogin",
    "company_base",
    "curl_login",
    "register_all",
)
