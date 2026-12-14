"""
svn 세션 열기(cremore_scan.SvnSession): 주소 사전 검사, 송신 프록시·회사 CA·로그인 방법의 값 모으기, 작업자 상한

svn 실행·XML 해석·묶음 읽기는 Rust 모듈이 한다. 여기서는 그 모듈에 넘길 값만 정한다:
1. 주소 사전 검사: 프록시를 거치지 않는 호스트면 이름을 풀어 루프백·링크 로컬·메타데이터 주소를 막는다(사설 대역은 받는다 — 회사
   서버). file://은 설치가 허락한 폴더(SVN_FILE_ROOTS) 아래만, 계정을 정했으면 저장소의 svnserve 접근 규칙(file_access)대로
2. 송신 프록시: 연결 설정의 프록시(access.proxy — 사용자 이름·암호는 봉인한 자격), 없으면 HTTPS_PROXY(사용자 정보가 있으면 svn에만
   그 기본 인증). NO_PROXY에 걸리면 직접. svn://·svn+ssh://는 프록시를 쓰지 않는다
3. 회사 CA: 설치(CREMORE_EXTRA_CA_FILE)와 연결 설정(올린 PEM, 또는 연결 확인에서 고정한 지문 — 서버가 보낸 사슬에서 그 지문의
   인증서를 골라 쓴다)
4. 로그인 방법(봉인 자격의 login): 암호, 로그인 없이, svn+ssh 키(고정한 서버 키 지문과 같은 키만 믿는다), Kerberos keytab,
   클라이언트 인증서(PKCS#12)

한계: 사전 검사 뒤 svn이 이름을 다시 풀어 그 사이에 바뀐 주소로 갈 수 있다(TOCTOU). 연결 설정의 주소는 회사가 정한 서버라 받는다.
한계: NO_PROXY의 CIDR 항목은 svn의 http-proxy-exceptions가 받지 않아 버린다(그 대역의 이름은 프록시로 간다).
한계: 고정한 CA 지문을 풀려면 서버의 인증서 사슬을 직접 받는다(프록시 뒤 서버는 CA 파일을 올린다).
"""

from __future__ import annotations

import base64
import configparser
import hashlib
import ipaddress
import os
import re
import socket
import ssl
import sys
import time
import unicodedata
import urllib.request
from urllib.parse import unquote, urlsplit

from cremore.config import (
    SVN_FEED_CALL_SECONDS,
    SVN_KINIT_PROGRAM,
    SVN_PROGRAM,
    SVN_SSH_ACCOUNT_LIBRARY,
    SVN_SSH_KEYSCAN_PROGRAM,
    SVN_SSH_PROGRAM,
    get_settings,
)
from cremore.engine.collector.collector_base_engine import CollectorError
from cremore.utils import extra_ca, network_addresses

DEFAULT_PORTS = {"svn": 3690, "https": 443, "http": 80, "svn+ssh": 22}
TLS_SECONDS = 10  # 서버 인증서 사슬·호스트 키를 받는 시간 상한
_PEM = re.compile(rb"-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----")
# 받은 서버 키를 다시 쓰는 시간: OpenSSH 9.8부터 서버는 로그인하지 않는 연결(ssh-keyscan)이 잦은 출발 주소를 한동안 끊는다
# (PerSourcePenalties noauth) — 세션마다 받으면 작업자가 막힌다
HOST_KEYS_SECONDS = 3600
# 한계: 프로세스 안에만 둔다(호스트 수는 연결 설정의 svn+ssh 서버 수뿐이다)
_HOST_KEYS: dict[str, tuple[float, list[str]]] = {}


def _exceptions(no_proxy: str) -> list[str]:
    """NO_PROXY 항목을 svn http-proxy-exceptions 꼴로(.a.b → *.a.b, a.b → a.b와 *.a.b, CIDR·*·빈 값은 버린다)"""
    out: list[str] = []
    for entry in (part.strip().lower() for part in no_proxy.split(",")):
        entry = entry.split(":", 1)[0] if entry.count(":") == 1 else entry
        if not entry or entry == "*" or "/" in entry:
            continue
        try:
            ipaddress.ip_address(entry)
            out.append(entry)
            continue
        except ValueError:
            pass
        name = entry.lstrip(".")
        out += [f"*.{name}"] if entry.startswith(".") else [name, f"*.{name}"]
    return list(dict.fromkeys(out))


def proxy_for(url: str, access: dict | None = None, account: dict | None = None):
    """
    그 주소로 쓸 송신 프록시, 예외 목록, 프록시 기본 인증

    Args:
        url: 저장소 주소
        access: 연결 설정의 닿는 방법(proxy — "호스트:포트")
        account: 풀린 자격(proxy_username·proxy_password)

    Returns:
        tuple: ((프록시 호스트, 포트) 또는 None, http-proxy-exceptions 항목, (사용자 이름, 암호) 또는 None)
    """
    access, account = access or {}, account or {}
    parts = urlsplit(url)
    if parts.scheme not in ("https", "http"):
        return None, [], None
    given = (account.get("proxy_username"), account.get("proxy_password"))
    auth = given if all(given) else None
    if access.get("proxy"):
        host, port = access["proxy"].rsplit(":", 1)
        return (host, int(port)), [], auth
    proxies = urllib.request.getproxies_environment()
    proxy = proxies.get("https")
    if not proxy or urllib.request.proxy_bypass_environment(parts.hostname or "", proxies):
        return None, [], None
    target = urlsplit(proxy if "://" in proxy else f"http://{proxy}")
    if not target.hostname:
        return None, [], None
    if target.username and target.password and auth is None:  # 설치 프록시의 사용자 정보는 svn에만 쓴다
        auth = (unquote(target.username), unquote(target.password))
    return (target.hostname, target.port or 80), _exceptions(proxies.get("no") or ""), auth


def check_address(url: str, proxied: bool) -> None:
    """프록시를 거치지 않는 호스트의 주소 사전 검사(닿으면 안 되는 주소면 CollectorError SVN_ADDRESS_REFUSED). file://은 폴더 검사"""
    if url.startswith("file://"):
        check_file_root(url)
        return
    if proxied:
        return
    host = urlsplit(url).hostname or ""
    if network_addresses.allowed(network_addresses.resolve(host) or _system_addresses(host), allow_internal=True) is None:
        raise CollectorError("SVN_ADDRESS_REFUSED")


def _system_addresses(host: str) -> set[str]:
    """시스템 이름 풀이(hosts 파일 포함 — Compose extra_hosts·Kubernetes hostAliases로만 넣은 사내 이름)의 주소. svn도 이것으로 푼다"""
    try:
        return {str(info[4][0]).split("%", 1)[0] for info in socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)}
    except (OSError, UnicodeError):
        return set()


def _under_file_roots(path: str) -> bool:
    """경로가 설치가 허락한 폴더(SVN_FILE_ROOTS) 아래인지(심볼릭 링크를 따라간 실제 경로로)"""
    roots = [os.path.realpath(root) for root in get_settings("worker").svn_file_roots]
    path = os.path.realpath(path)
    return any(path == root or path.startswith(root.rstrip("/") + "/") for root in roots)


def check_file_root(url: str) -> None:
    """file:// 저장소가 설치가 허락한 폴더(SVN_FILE_ROOTS — 작업자에 읽기 전용으로 붙인 곳) 아래인지"""
    if not _under_file_roots(urlsplit(url).path):
        raise CollectorError("SVN_FILE_ROOT_REFUSED")


AUTHZ_BYTES = 1 << 20  # svnserve.conf·권한 파일 하나의 상한


def _ini(path: str):
    """svn 설정 꼴 파일 하나(INI — 이름은 대소문자 그대로, 주석은 #, 들여 쓴 줄은 앞 값에 잇는다, [DEFAULT]도 보통 구역)"""
    with open(path, "rb") as handle:
        raw = handle.read(AUTHZ_BYTES + 1)
    if len(raw) > AUTHZ_BYTES:
        raise ValueError("authz")
    parser = configparser.ConfigParser(interpolation=None, strict=False, delimiters=("=",), comment_prefixes=("#",),
                                       default_section="\0")
    parser.optionxform = str
    parser.read_string(raw.decode("utf-8"))
    return parser


def _conf_file(conf_dir: str, value: str) -> str:
    """svnserve.conf가 가리키는 파일(conf 폴더 기준 상대 경로 또는 절대 경로 — 설치가 허락한 폴더 아래만, 저장소 안 파일은 받지 않는다)"""
    if value.startswith("^/") or "://" in value:
        raise ValueError("authz in repository")
    path = os.path.join(conf_dir, value)
    if not _under_file_roots(path):
        raise ValueError("authz outside file roots")
    return path


def _authz(repository: str, user: str):
    """저장소 폴더의 svnserve 접근 규칙을 그 계정에 적용한 경로 판정(file_access)"""
    conf_dir = os.path.join(repository, "conf")
    general = _ini(os.path.join(conf_dir, "svnserve.conf"))

    def setting(name, default=""):
        return general.get("general", name, fallback=default).strip()

    if setting("auth-access", "write") == "none":
        return lambda path: False
    if not setting("authz-db"):
        return lambda path: True
    rules = _ini(_conf_file(conf_dir, setting("authz-db")))
    groups = _ini(_conf_file(conf_dir, setting("groups-db"))) if setting("groups-db") else rules
    if any(name.startswith(":glob:") for name in rules.sections()):
        raise ValueError("glob sections")
    members = {name: [item.strip() for item in value.split(",") if item.strip()]
               for name, value in (groups.items("groups") if groups.has_section("groups") else [])}
    aliases = {name: value.strip() for name, value in (rules.items("aliases") if rules.has_section("aliases") else [])}

    def member(entry: str, seen: frozenset = frozenset()) -> bool:
        if entry.startswith("@"):
            name = entry[1:]
            return name not in seen and any(member(item, seen | {name}) for item in members.get(name, []))
        if entry.startswith("&"):
            return aliases.get(entry[1:]) == user
        return entry == user

    def applies(key: str) -> bool:
        if key.startswith("~"):
            return not applies(key[1:])
        return key in ("*", "$authenticated") or (key != "$anonymous" and member(key))

    name = os.path.basename(repository.rstrip("/"))
    decided: dict[tuple[bool, str], bool] = {}  # (저장소 이름 구역인가, 경로) → 그 계정에 맞는 규칙이 읽기를 주는가
    for section in rules.sections():
        if section.startswith("/"):
            specific, path = False, section
        elif ":/" in section:
            owner, path = section.split(":/", 1)
            if owner != name:
                continue
            specific, path = True, "/" + path
        else:  # [groups]·[aliases]
            continue
        granted = [value for key, value in rules.items(section) if applies(key.strip())]
        if granted:
            decided[(specific, unicodedata.normalize("NFC", path.rstrip("/") or "/"))] = any("r" in value for value in granted)

    def readable(path: str) -> bool:
        current = "/" + unicodedata.normalize("NFC", path).strip("/")
        while True:
            for specific in (True, False):
                if (specific, current) in decided:
                    return decided[(specific, current)]
            if current == "/":
                return False
            current = current.rsplit("/", 1)[0] or "/"

    return readable


def file_access(payload: dict):
    """
    file:// 저장소를 연결 설정의 계정(access.file_user)이 svnserve로 읽을 수 있는 경로만 읽게: 저장소 conf/svnserve.conf의
    auth-access·authz-db(·groups-db)를 그 계정에 적용한다. 경로에서 위로 올라가며 그 계정에 맞는 규칙이 있는 첫 구역이 정하고(같은
    경로면 저장소 이름 구역이 먼저), 한 구역 안에서는 맞는 규칙의 권한을 합친다(그룹·별칭·*·$authenticated·~ 반대). 규칙이 없는
    경로는 읽지 않는다

    한계: svn 1.10의 glob 구역([:glob:…])과 저장소 안 권한 파일(authz-db = ^/…)은 받지 않는다(SVN_AUTHZ_UNREADABLE).

    Returns:
        Callable[[str], bool] | None: 저장소 안 경로(앞 "/" 없이)를 읽을 수 있는가. 계정을 정하지 않았거나 file://이 아니면 None(모든 경로)

    Raises:
        CollectorError: SVN_AUTHZ_UNREADABLE — svnserve.conf·권한 파일을 읽지 못함, 설치가 허락한 폴더 밖, 받지 않는 꼴
    """
    user = (payload.get("access") or {}).get("file_user")
    url = str(payload.get("url") or "")
    if not user or not url.startswith("file://"):
        return None
    try:
        return _authz(urlsplit(url).path, user)
    except (OSError, ValueError, configparser.Error):
        raise CollectorError("SVN_AUTHZ_UNREADABLE") from None


def server_certificates(url: str) -> list[dict]:
    """
    https 서버가 보낸 인증서 사슬(검증하지 않고 받아 지문을 보이는 데만 쓴다 — 무엇을 믿을지는 관리자가 지문으로 정한다)

    Returns:
        list[dict]: 사슬 차례로 {"fingerprint": SHA-256 hex, "subject", "until": 만료일, "pem", "self_signed", "ca": CA 인증서인가,
            "names": 인증서의 이름(SAN의 DNS·IP, 없으면 CN)}
    """
    from cryptography import x509

    parts = urlsplit(url)
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((parts.hostname, parts.port or 443), timeout=TLS_SECONDS) as raw, \
                context.wrap_socket(raw, server_hostname=parts.hostname) as tls:
            chain = (tls.get_unverified_chain() if hasattr(tls, "get_unverified_chain") else None) or [
                tls.getpeercert(binary_form=True)]
    except (OSError, ssl.SSLError):
        raise CollectorError("SVN_CONNECT_FAILED") from None
    out = []
    for item in chain:
        der = item if isinstance(item, bytes) else ssl.PEM_cert_to_DER_cert(item.public_bytes())
        cert = x509.load_der_x509_certificate(der)
        try:
            is_ca = cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
        except x509.ExtensionNotFound:
            is_ca = False
        try:
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            names = [*san.get_values_for_type(x509.DNSName), *(str(ip) for ip in san.get_values_for_type(x509.IPAddress))]
        except x509.ExtensionNotFound:
            names = [str(attr.value) for attr in cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)]
        out.append({"fingerprint": hashlib.sha256(der).hexdigest(), "subject": cert.subject.rfc4514_string()[:200],
                    "until": cert.not_valid_after_utc.date().isoformat(), "pem": ssl.DER_cert_to_PEM_cert(der),
                    "self_signed": cert.subject == cert.issuer, "ca": is_ca, "names": names[:20]})
    return out


def ssh_fingerprint(line: str) -> str:
    """ssh 호스트 키 줄(`<종류> <base64>`)의 지문 `SHA256:<base64>`(ssh-keygen -l과 같은 꼴)"""
    blob = base64.b64decode(line.split(" ", 1)[1])
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")


def host_keys(url: str, *, fresh: bool = False) -> list[str]:
    """svn+ssh 서버의 호스트 키 줄(로그인하지 않는다). 받은 것은 HOST_KEYS_SECONDS 동안 다시 쓰고, fresh면 새로 받는다"""
    import cremore_scan

    parts = urlsplit(url)
    host, port = parts.hostname or "", parts.port or DEFAULT_PORTS["svn+ssh"]
    kept = _HOST_KEYS.get((host, port))
    if kept and not fresh and time.monotonic() - kept[0] < HOST_KEYS_SECONDS:
        return list(kept[1])
    try:
        keys = list(cremore_scan.svn_host_keys(SVN_SSH_KEYSCAN_PROGRAM, host, TLS_SECONDS, port))
    except (OSError, ValueError) as exc:
        raise CollectorError(str(exc) if str(exc).startswith("SVN_") else "SVN_CONNECT_FAILED") from None
    _HOST_KEYS[(host, port)] = (time.monotonic(), keys)
    return list(keys)


def _krb5_conf(principal: str, kdc: str | None) -> str:
    """keytab의 principal 영역으로 만든 krb5.conf(KDC는 DNS로 찾고, 연결 설정에 KDC가 있으면 그것)"""
    realm = principal.rsplit("@", 1)[-1].upper()
    text = (f"[libdefaults]\n default_realm = {realm}\n dns_lookup_kdc = true\n dns_lookup_realm = false\n"
            " rdns = false\n udp_preference_limit = 1\n")
    if kdc:
        text += f"[realms]\n {realm} = {{\n  kdc = {kdc}\n }}\n"
    return text


def ca_pems(url: str, access: dict | None = None) -> list[str]:
    """svn과 부모 목록 요청이 믿을 회사 CA(PEM): 설치(CREMORE_EXTRA_CA_FILE), 연결 설정에 올린 PEM, 고정한 지문(서버 사슬에서 그
    지문의 인증서)"""
    access = access or {}
    extra = os.environ.get("CREMORE_EXTRA_CA_FILE")
    pems = [pem.decode("ascii") for pem in ((extra_ca.certificates(extra) or []) if extra else [])]
    pems += [match.decode("ascii") for match in _PEM.findall(access.get("ca_pem", "").encode())]
    if access.get("ca_fingerprint") and url.startswith("https://"):
        pems += [cert["pem"] for cert in server_certificates(url) if cert["fingerprint"] == access["ca_fingerprint"]]
    return pems


def config_for(url: str, access: dict | None = None, account: dict | None = None) -> dict:
    """Rust 세션의 config(proxy·proxy_exceptions·proxy_auth·ca_pems·ssl_cert_file·client_cert·ssh·kerberos)"""
    access, account = access or {}, account or {}
    proxy, exceptions, auth = proxy_for(url, access, account)
    check_address(url, proxy is not None)
    pems = ca_pems(url, access)
    config = {"proxy": proxy, "proxy_exceptions": exceptions, "ca_pems": pems,
              "ssl_cert_file": os.environ.get("SSL_CERT_FILE") or None}
    if auth:
        config["proxy_auth"] = (auth[0], auth[1].encode())
    login = account.get("login")
    if login == "client_cert":
        config["client_cert"] = (base64.b64decode(account["client_cert"]), account.get("client_cert_password", "").encode())
    elif login in ("ssh_key", "ssh_password"):
        if not access.get("ssh_fingerprint"):
            raise CollectorError("SVN_SSH_HOST_KEY_UNCONFIRMED")
        def pinned(lines):
            return [line for line in lines if ssh_fingerprint(line) == access["ssh_fingerprint"]]

        # 다시 쓴 키에 고정한 것이 없으면(그 사이 서버 키가 바뀜) 한 번 새로 받아 본다
        keys = pinned(host_keys(url)) or pinned(host_keys(url, fresh=True))
        if not keys:
            raise CollectorError("SVN_SSH_HOST_KEY_CHANGED")
        config["ssh"] = {"program": SVN_SSH_PROGRAM, "user": account["username"], "host_keys": keys}
        if login == "ssh_key":
            config["ssh"]["key"] = account["ssh_key"].encode()
        else:  # SSH 암호: 이 Python이 askpass 도우미로 설정 폴더의 0600 파일에서 읽어 ssh에 준다
            config["ssh"].update(password=account["password"].encode(), askpass=sys.executable)
        # 실행 uid의 계정이 이미지에 없어도(uid를 바꾼 설치) ssh가 시작하게 — 이 세션의 svn·ssh에만
        if os.path.isfile(SVN_SSH_ACCOUNT_LIBRARY):
            config["ssh"]["account_library"] = SVN_SSH_ACCOUNT_LIBRARY
    elif login == "kerberos":
        config["kerberos"] = {"kinit": SVN_KINIT_PROGRAM, "keytab": base64.b64decode(account["keytab"]),
                              "principal": account["principal"],
                              "krb5_conf": _krb5_conf(account["principal"], access.get("kdc"))}
    return config


def limits(*, feed: bool = False, options: dict | None = None) -> dict:
    """작업자 설정의 묶음 상한(변경 피드는 호출 시간도 짧게). 연결 설정(options)의 동시 읽기 수·속도 상한이 있으면 그것"""
    settings = get_settings("worker")
    options = options or {}
    out = {"batch_files": settings.svn_cat_batch_files, "batch_bytes": settings.svn_cat_batch_bytes,
           "parallel": options.get("parallel") or settings.svn_cat_parallel,
           "spool_entries": settings.svn_spool_entries, "spool_xml_bytes": settings.svn_spool_xml_bytes}
    if options.get("files_per_second"):
        out["files_per_second"] = options["files_per_second"]
    if feed:
        out["call_seconds"] = SVN_FEED_CALL_SECONDS
    return out


def svn_account(payload: dict) -> tuple[str, str]:
    """svn에 넘길 사용자 이름·암호(암호·클라이언트 인증서 로그인만 — 로그인 없이·svn+ssh·Kerberos는 둘 다 빈 값)"""
    login = (payload.get("account") or {}).get("login") or ("password" if payload.get("password") else "anonymous")
    if login not in ("password", "client_cert"):
        return "", ""
    return str(payload.get("username") or ""), str(payload.get("password") or "")


def open_session(payload: dict, *, feed: bool = False, url: str | None = None):
    """
    연결 payload(url·자격·access)로 svn 세션을 연다

    Args:
        payload: 자격증명이 풀린 작업 payload
        feed: 변경 피드 호출인지(시간 상한 SVN_FEED_CALL_SECONDS)
        url: 세션의 저장소 주소(기본 payload의 url — 연결 마법사는 입력한 주소)

    Returns:
        cremore_scan.SvnSession: 세션 (부르는 쪽이 close())

    Raises:
        CollectorError: SVN_UNAVAILABLE(모듈이 없음)·SVN_ADDRESS_REFUSED·SVN_FILE_ROOT_REFUSED·SVN_ACCOUNT_INVALID·SVN_URL_INVALID·
            SVN_SSH_HOST_KEY_UNCONFIRMED·SVN_SSH_HOST_KEY_CHANGED·SVN_CONNECT_FAILED
    """
    url = url or payload["url"]
    try:
        import cremore_scan
    except ImportError:
        raise CollectorError("SVN_UNAVAILABLE") from None
    session_class = getattr(cremore_scan, "SvnSession", None)
    if session_class is None:
        raise CollectorError("SVN_UNAVAILABLE")
    username, password = svn_account(payload)
    if url.startswith("http://") and not (payload.get("access") or {}).get("plain_http"):
        raise CollectorError("SVN_PLAIN_HTTP_UNCONFIRMED")
    # 한계: Python 쪽 암호·키 문자열은 지우지 못한다(토큰과 같다). Rust 쪽 사본은 놓을 때 지운다
    try:
        return session_class(SVN_PROGRAM, url, username, password.encode(),
                             config_for(url, payload.get("access"), payload.get("account")),
                             limits(feed=feed, options=payload.get("options")))
    except (KeyError, ValueError) as exc:
        code = str(exc)
        raise CollectorError("SVN_ACCOUNT_INVALID" if code in ("SVN_CONFIG_INVALID",) or isinstance(exc, KeyError)
                             or not code.startswith("SVN_") else code) from None
