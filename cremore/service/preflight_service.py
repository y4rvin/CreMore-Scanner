"""
도입 전 점검: 이 서버의 설정으로 회사 인프라(DB·송신 프록시·SaaS·클라우드 주소)에 실제로 닿아 본다

설치 진단(GET /api/v1/operations/setup)은 밖으로 부르지 않는다. 이 점검은 설치 전과 설치 뒤에 관리자가 돌려(install.sh --check,
install.ps1 -Check) 그 대신 닿아 본다. 판정은 설치 진단과 같은 코드를 쓴다.

1. DB: 설정한 주소로 한 번 붙어 지금 연결의 TLS를 본다(database_tls와 같은 판정). 못 붙으면 DATABASE_UNREACHABLE. 주소가 없거나
   비밀번호가 비었거나 자리표시면 붙어 보지 않고 그 코드(DATABASE_URL_REQUIRED·DATABASE_PASSWORD_REQUIRED·_PLACEHOLDER)
2. 회사 CA 묶음(internal_ca)·수집 쪽 서버 인증서(server_identity_collector): 설치 진단과 같은 판정
0. 키 파일: /run/secrets에 있는데 이 컨테이너 사용자가 읽지 못하는 키 파일마다 KEY_FILE_UNREADABLE
3. 나가는 길: 허용 주소마다 송신 프록시로 CONNECT한 뒤 TLS를 맺어 본다(요청은 보내지 않는다). HTTPS_PROXY·NO_PROXY와 회사 CA를
   더한 신뢰 목록을 쓴다. TLS가 아닌 주소(svn://·svn+ssh://·http://)는 TCP 연결(프록시면 CONNECT 200)까지만 보고, svn://·
   svn+ssh://는 SVN 클라이언트처럼 프록시 없이 직접 닿아 본다. 허용 주소는 DB에 표가 있으면 설치 진단의 egress_path 목록, 없으면
   (설치 전) 설정에서 만든 것
4. 알림 받기(HOOK_PUBLIC_HOST가 있을 때): SVN·Notion(·Slack) 받기 경로마다 바깥 주소로 한 번 보내 로그인 화면·앞단 거절 없이 CreMore가
   답하는지
5. AWS 서버 기본 신원(수집 쪽 Roles Anywhere 설정이 있을 때): 도우미로 임시 자격을 받아 STS 신원이 수집 기본 역할인지, 등록한
   계정의 수집 역할 하나를 넘겨받을 수 있는지(원천 신원·세션 태그 권한까지)

결과는 항목마다 {state, code, target}, 고칠 방법이 있으면 hint. 비밀·자격 값은 싣지 않는다(대상은 host·host:port·ARN만).
"""

from __future__ import annotations

import datetime as dt
import logging
import os
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from urllib.request import getproxies_environment, proxy_bypass_environment

from cremore.utils.logger import STACK_ONLY

TIMEOUT_SECONDS = 5  # 주소 하나에 닿아 보는 시간(연결·CONNECT·TLS 각각)
PROBE_WORKERS = 64  # 동시에 닿아 보는 주소 수(허용 주소가 이보다 적으면 모두 한꺼번에 — 주소 하나가 IPv4·IPv6 여러 개면 그만큼 더 기다린다)
HEAD_MAX = 8192  # 프록시 CONNECT 응답 머리의 상한
DIRECT_SCHEMES = ("svn", "svn+ssh", "ssh")  # 송신 프록시를 쓰지 않는 주소(SVN 클라이언트, SSH 개인 키 확인)
logger = logging.getLogger(__name__)


def _authority(url: str) -> tuple[str, int] | None:
    """송신 프록시 주소(http://host:port)의 (host, port). 비거나 모양이 아니면 None"""
    from urllib.parse import urlsplit

    parts = urlsplit(url or "")
    if not parts.hostname:
        return None
    return parts.hostname, parts.port or (443 if parts.scheme == "https" else 80)


def _head(sock) -> bytes:
    """프록시 응답 머리(빈 줄까지, 상한 HEAD_MAX)"""
    data = b""
    while b"\r\n\r\n" not in data and len(data) < HEAD_MAX:
        chunk = sock.recv(1024)
        if not chunk:
            break
        data += chunk
    return data


def probe(host: str, port: int, *, proxy: tuple[str, int] | None, context: ssl.SSLContext,
          timeout: float = TIMEOUT_SECONDS, tls: bool = True) -> str:
    """
    주소 하나에 (프록시를 거쳐) TLS를 맺어 본다. HTTP 요청은 보내지 않는다

    Args:
        tls: False면 TCP 연결(프록시면 CONNECT 200)까지만 본다(svn://·svn+ssh://·http:// 주소)

    Returns:
        str: EGRESS_REACHABLE · EGRESS_PROXY_UNREACHABLE(프록시에 못 닿음) · EGRESS_PROXY_REFUSED(프록시가 CONNECT를 거절) ·
            EGRESS_UNREACHABLE(그 주소에 못 닿음) · EGRESS_TLS_UNTRUSTED(인증서를 믿지 못함 — TLS를 검사하는 프록시 등)
    """
    try:
        sock = socket.create_connection(proxy or (host, port), timeout=timeout)
    except OSError:
        return "EGRESS_PROXY_UNREACHABLE" if proxy else "EGRESS_UNREACHABLE"
    with sock:
        if proxy:
            authority = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
            try:
                sock.sendall(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode())
                status = _head(sock).split(b"\r\n", 1)[0].split()
            except OSError:
                return "EGRESS_PROXY_REFUSED"
            if status[1:2] != [b"200"]:
                return "EGRESS_PROXY_REFUSED"
        if not tls:
            return "EGRESS_REACHABLE"
        try:
            with context.wrap_socket(sock, server_hostname=host):
                pass
        except ssl.SSLCertVerificationError:
            return "EGRESS_TLS_UNTRUSTED"
        except OSError:
            return "EGRESS_UNREACHABLE"
    return "EGRESS_REACHABLE"


def _context(cafile: str | None) -> ssl.SSLContext:
    context = ssl.create_default_context(cafile=cafile) if cafile else ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def management_context() -> ssl.SSLContext:
    """관리 쪽 신뢰: 공용 신뢰 목록 + 회사 CA(cremore.config를 불러올 때 SSL_CERT_FILE을 합친 묶음으로 바꿨다)"""
    return _context(os.environ.get("SSL_CERT_FILE") or None)


VERIFICATION_HINT = ("used only to check found keys with this service: until it is reachable, keys of this service stay "
                     "inconclusive; collection and detection are not affected")


def _hosts(settings, repo) -> list[dict]:
    """허용 주소: DB에 표가 있으면 설치 진단과 같은 목록(저장한 연결 포함), 없으면 설정에서 만든 것"""
    from cremore.service import egress_service

    if repo is not None:
        try:
            from cremore.engine.onboarding.connection_store import ProviderConnectionStore

            return egress_service.allowlist(repo, settings, ProviderConnectionStore(repo).list(), scheme=True)
        except Exception:  # 표가 없는 DB(설치 전): 설정에서 만든 목록으로
            logger.debug("allowlist from settings only", exc_info=True, extra=STACK_ONLY)
    return egress_service.allowlist(None, settings, [], scheme=True)


AWS_HINTS = {
    "AWS_ROLES_ANYWHERE_PATH_INVALID": "the Roles Anywhere files are not where the service reads them: run cremore-setup /project "
                                       "--identity install again",
    "AWS_ROLES_ANYWHERE_FILE_INVALID": "the Roles Anywhere files are not where the service reads them: run cremore-setup /project "
                                       "--identity install again",
    "AWS_ROLES_ANYWHERE_CONFIG_INVALID": "roles-anywhere.json or a file it names could not be read: run cremore-setup /project "
                                         "--identity install again, then run the check again",
    "AWS_ROLES_ANYWHERE_TARGET_INVALID": "the trust anchor, profile and role ARNs are not from one stack: save the security account "
                                         "stack outputs to secrets/identity/stack-outputs.json again, then cremore-setup /project "
                                         "--identity install",
    "AWS_ROLES_ANYWHERE_FILE_PERMISSIONS": "run cremore-setup /project --identity install again (it sets the owner and permissions)",
    "AWS_ROLES_ANYWHERE_HELPER_INVALID": "the signing helper is not the verified file: run cremore-setup /project --identity check",
    "AWS_ROLES_ANYWHERE_HELPER_CHANGED": "the signing helper is not the verified file: run cremore-setup /project --identity check",
    "AWS_ROLES_ANYWHERE_HELPER_UNAVAILABLE": "the signing helper did not start: it must be the Linux file for this server's CPU "
                                             "(Compose: cremore-setup /project --identity check; Kubernetes: "
                                             "serverIdentity.signingHelper url and sha256 for the node's CPU)",
    "AWS_ROLES_ANYWHERE_HELPER_OUTPUT_INVALID": "the signing helper did not return temporary credentials: run cremore-setup "
                                                "/project --identity check",
    "AWS_ROLES_ANYWHERE_CERTIFICATE_INVALID": "the certificate or key file is not PEM: run cremore-setup /project --identity check",
    "AWS_ROLES_ANYWHERE_KEY_MISMATCH": "the certificate is not for this server's key: run cremore-setup /project --identity check",
    "AWS_ROLES_ANYWHERE_HELPER_FAILED": "Roles Anywhere refused the certificate or is not reachable: check that the security account "
                                        "stack trusts this CA (CompanyCaBundle) and CN, and open rolesanywhere.<region>.amazonaws.com "
                                        "on the company proxy",
    "AWS_ROLES_ANYWHERE_HELPER_TIMEOUT": "open rolesanywhere.<region>.amazonaws.com on the company proxy (HTTPS_PROXY)",
    "AWS_ROLES_ANYWHERE_CERTIFICATE_EXPIRED_OR_NOT_YET_VALID": "renew the certificate, then cremore-setup /project --identity install",
    "AWS_COLLECTOR_SESSION_FAILED": "STS did not answer: open sts.<region>.amazonaws.com on the company proxy",
    "AWS_COLLECTOR_SESSION_UNEXPECTED": "the session is not the collector base role: role_arn in roles-anywhere.json must be the "
                                        "CollectorBaseRoleArn output (run --identity install with the current stack-outputs.json)",
    "AWS_MEMBER_ROLE_UNSET": "register an AWS account in the console (Integrations > AWS), then run the check again",
    "AWS_MEMBER_ROLE_NOT_TRUSTED": "the account role does not trust this session: deploy it with CollectorBaseRoleArn from the "
                                   "security account stack and the console ExternalId",
    "AWS_MEMBER_ROLE_SESSION_TAGS": "the role chain refuses the certificate's source identity or session tags "
                                    "(sts:SetSourceIdentity / sts:TagSession): update the {stack} with the template of this release",
}


HOOK_ZERO = "00000000-0000-0000-0000-000000000000"  # 어느 받기 주소에도 없는 ID(CreMore는 거절로 답하고 아무것도 받지 않는다)
HOOK_HINTS = {
    "HOOK_ROUTE_LOGIN_REQUIRED": "a sign-in in front of CreMore (Cloudflare Access and the like) answered this receive path: "
                                 "let only the receive paths through without sign-in - CreMore checks each one's secret or signature",
    "HOOK_ROUTE_NOT_ROUTED": "the front end does not send this receive path to CreMore: route it to the hooks listener "
                             "(Compose compose.hooks-host.yml, Kubernetes management.hooksIngress)",
    "HOOK_ROUTE_UNCHECKED": "this server cannot reach its own public address: from outside, POST to this address must get "
                            "a CreMore error (not a sign-in page)",
}


def hook_routes(settings, *, client=None) -> list[dict]:
    """
    알림 받기 주소(HOOK_PUBLIC_HOST)의 받기 경로가 바깥에서 로그인 없이 CreMore에 닿는지(토큰 없이·없는 ID로 한 번 — 아무것도 받지 않는다)

    Args:
        settings: Settings(hook_public_host·slack_signing_secret)
        client: 시험용 httpx 클라이언트

    Returns:
        list[dict]: 경로마다 {state, code, target, hint}. HOOK_PUBLIC_HOST가 없으면 []
    """
    from cremore.config import hook_origin
    from cremore.utils.http_client import create_client

    origin, _problem = hook_origin(settings)
    if not origin:
        return []
    routes = [("POST", "/api/v1/hooks/svn"), ("POST", f"/api/v1/hooks/notion/{HOOK_ZERO}")]
    if getattr(settings, "slack_signing_secret", ""):
        routes.append(("POST", "/api/v1/hooks/slack"))
    items = []
    with client or create_client(timeout=TIMEOUT_SECONDS, follow_redirects=False) as http:
        for method, path in routes:
            try:
                response = http.request(method, origin + path, content=b"{}" if method == "POST" else None,
                                        headers={"Content-Type": "application/json"})
            except Exception:  # 이 서버에서 자기 공개 주소에 닿지 못함(이유는 로그에만)
                logger.debug("hook route check failed", exc_info=True, extra=STACK_ONLY)
                code = "HOOK_ROUTE_UNCHECKED"
            else:
                html = response.headers.get("content-type", "").startswith("text/html")
                location = response.headers.get("location", "")
                code = ("HOOK_ROUTE_LOGIN_REQUIRED" if response.is_redirect or "oauth2" in location or (html and response.status_code in (401, 403))
                        else "HOOK_ROUTE_NOT_ROUTED" if html else "HOOK_ROUTE_OPEN")
            state = {"HOOK_ROUTE_OPEN": "OK", "HOOK_ROUTE_UNCHECKED": "WARN"}.get(code, "FAIL")
            items.append({"state": state, "code": code, "target": f"{method} {origin}{path}", "hint": HOOK_HINTS.get(code, "")})
    return items


def _denied(message: str) -> tuple[str, str]:
    """AssumeRole 거절 문장에서 고칠 곳: 원천 신원·세션 태그면 어느 스택인지(신원 정책 = 보안 계정, 리소스 정책 = 계정 역할)"""
    if "sts:SetSourceIdentity" in message or "sts:TagSession" in message:
        stack = ("security account stack (cremore-roles-anywhere)" if "identity-based policy" in message else
                 "account role stack or StackSet (member-account-role.yaml)" if "resource-based policy" in message else
                 "security account stack (cremore-roles-anywhere) and the account role stack or StackSet")
        return "AWS_MEMBER_ROLE_SESSION_TAGS", AWS_HINTS["AWS_MEMBER_ROLE_SESSION_TAGS"].format(stack=stack)
    return "AWS_MEMBER_ROLE_NOT_TRUSTED", AWS_HINTS["AWS_MEMBER_ROLE_NOT_TRUSTED"]


def aws_identity(repo) -> list[dict]:
    """
    AWS 서버 기본 신원을 실제로 써 본다(수집 쪽 Roles Anywhere 설정이 있을 때만). 받은 임시 자격은 버린다

    Args:
        repo: Repository(설치 전이면 None — 계정 역할 항목은 건너뛴다)

    Returns:
        list[dict]: {state, code, target, hint}
    """
    from cremore.config import roles_anywhere_config_path

    path = roles_anywhere_config_path()
    if not path:
        return []
    from cremore.engine.aws.roles_anywhere_engine import (
        RolesAnywhereError,
        credentials,
        sts_checks,
        targets,
    )

    def item(state, code, target, **hint):
        return {"state": state, "code": code, "target": target, "hint": "" if state == "OK" else
                hint.get("hint", AWS_HINTS.get(code, ""))}

    try:
        value = credentials(path)
    except RolesAnywhereError as exc:
        return [item("FAIL", exc.code, "collector")]
    arns = targets(path)
    region = (arns["trust_anchor_arn"] or "").split(":")[3] or None
    base = (arns["role_arn"] or "").rsplit("/", 1)[-1]
    account = None if repo is None else next((a for a in _aws_accounts(repo) if a.scanner_role_arn and a.external_id), None)
    checked = sts_checks(value, region, base, (account.scanner_role_arn, account.external_id) if account else None)
    who = checked["caller"]
    if who is None:
        return [item("FAIL", "AWS_COLLECTOR_SESSION_FAILED", "collector")]
    if f":assumed-role/{base}/" not in who:
        return [item("FAIL", "AWS_COLLECTOR_SESSION_UNEXPECTED", who)]
    items = [item("OK", "AWS_COLLECTOR_SESSION_READY", who)]
    if repo is None:
        return items
    if account is None:
        items.append(item("TODO", "AWS_MEMBER_ROLE_UNSET", "collector"))
    elif checked["member"] == "ok":
        items.append(item("OK", "AWS_MEMBER_ROLE_ASSUMED", account.scanner_role_arn))
    elif isinstance(checked["member"], dict):
        code, text = _denied(checked["member"]["refused"])
        items.append(item("FAIL", code, account.scanner_role_arn, hint=text))
    else:
        items.append(item("FAIL", "AWS_COLLECTOR_SESSION_FAILED", account.scanner_role_arn))
    return items


def _aws_accounts(repo) -> list:
    try:
        return repo.list_aws_accounts()
    except Exception:  # 표가 없는 DB(설치 전)
        logger.debug("aws accounts unavailable", exc_info=True, extra=STACK_ONLY)
        return []


def run(settings, *, now: dt.datetime | None = None) -> list[dict]:
    """
    도입 전 점검 한 번

    Args:
        settings: cremore.config.Settings(이 서버의 설정)
        now: 인증서 판정 시각(시험)

    Returns:
        list[dict]: {state: OK·WARN·TODO·FAIL, code, target}
    """
    from cremore.config import KEY_FILE_HINT, unreadable_key_files
    from cremore.service import egress_service, operations_service, server_identity_service

    # 이 컨테이너 사용자가 읽지 못하는 키 파일(서비스는 그 파일로 뜨지 못한다)
    items: list[dict] = [{"state": "FAIL", "code": "KEY_FILE_UNREADABLE", "target": f"secrets/{name}", "hint": KEY_FILE_HINT}
                         for name in unreadable_key_files()]

    def add(_check_id, state, code, **extra):
        target = extra.get("host") or extra.get("target")
        items.append({"state": state, "code": code, "target": target})

    from sqlalchemy.engine import make_url

    from cremore.config import DatabaseUrlError

    repo, host = None, ""
    try:
        from cremore.engine.store.repository import Repository
        from cremore.utils.database import Database

        url = settings.sqlalchemy_url
        host = make_url(url).host or ""
        engine = Database.engine(url)
        operations_service._database_tls(SimpleNamespace(engine=engine), add)
        repo = Repository(engine)
    except DatabaseUrlError as exc:  # 주소가 없거나 비밀번호가 비었거나 자리표시: 붙어 보기 전에 코드로 알린다
        items.append({"state": "FAIL", "code": exc.code, "target": "database"})
    except Exception:  # 주소·비밀번호·망·TLS 어느 것이든: 붙지 못했다(이유는 로그에만 — 주소에 비밀이 있을 수 있다)
        logger.warning("DATABASE_UNREACHABLE", exc_info=True, extra=STACK_ONLY)
        # 같은 서버의 동봉 DB는 설치 전에는 아직 없다(설치 뒤 설치 진단이 본다). 회사 DB만 못 붙으면 FAIL
        if host and not host.startswith("/") and host.lower() not in operations_service.SAME_HOST_DATABASES:
            items.append({"state": "FAIL", "code": "DATABASE_UNREACHABLE", "target": host})
    egress_service._internal_ca(settings, add)
    server_identity_service._collector(settings, lambda _id, state, code, **_: items.append(
        {"state": state, "code": code, "target": "collector"}), now or dt.datetime.now(dt.UTC))
    management = _authority(getproxies_environment().get("https", ""))
    trusted = management_context()
    hosts = _hosts(settings, repo)
    # 주소마다 따로(동시에) 닿아 본다: 바깥길을 막은 망(Kubernetes 기본 NetworkPolicy)에서는 주소마다 TIMEOUT_SECONDS를 기다려,
    # 차례로 하면 허용 주소 48개에 4분 넘게 걸려 helm test의 기본 5분을 넘겼다. 결과 차례는 목록 그대로
    # TLS가 아닌 주소(svn·svn+ssh·http)는 TCP 연결까지만, SVN 클라이언트가 프록시를 쓰지 않는 svn·svn+ssh는 직접 닿아 본다
    with ThreadPoolExecutor(max_workers=PROBE_WORKERS) as pool:
        codes = list(pool.map(lambda entry: probe(
            entry["host"], entry["port"], context=trusted, tls=entry["scheme"] == "https",
            proxy=None if entry["scheme"] in DIRECT_SCHEMES or proxy_bypass_environment(entry["host"]) else management),
            hosts))
    for entry, code in zip(hosts, codes):
        # 찾은 키 확인용 주소는 닿지 않아도 그 서비스의 확인만 결론 없음이 된다(서비스 장애·지역 차단으로도 일어난다) — 경고
        verify_only = entry.get("feature") == egress_service.VERIFICATION_FEATURE
        state = "OK" if code == "EGRESS_REACHABLE" else "WARN" if verify_only else "FAIL"
        items.append({"state": state, "code": code, "target": f"{entry['side']} {entry['host']}:{entry['port']}",
                      **({"hint": VERIFICATION_HINT} if state == "WARN" else {})})
    return items + hook_routes(settings) + aws_identity(repo)
