"""
연결 설정의 Subversion(cremore.engine.onboarding): 회사 SVN 저장소를 읽기 전용 계정으로 읽는 연결

가장 흔한 경우의 입력은 세 칸이다: SVN 주소, 사용자 이름, 암호. "연결 확인" 한 번이 인증 → 저장소 찾기 → 권한 확인·저장소 목록을
차례로 한다(서술자 check_on_sign_in — 연결 마법사 작업이 같은 작업·예산 안에서 잇는다). svn 실행은 Rust cremore_scan.SvnSession이 한다.
- 저장소 안 깊은 경로를 넣었으면 저장소 루트로 바꾼다
- https 부모 주소(mod_dav_svn의 SVNListParentPath)면 그 목록의 저장소마다 대상 하나다. 목록 기능은 기본이 꺼짐이다
- 목록 기능이 없는 서버(svnserve 부모 svn://host)는 저장소 이름 칸(repositories)으로 여러 저장소를 받는다
- 로그인 방법은 사람이 고르지 않고 알아챈다: 주소가 svn+ssh://면 SSH 키, 사용자 이름·암호가 비면 로그인 없이, keytab을 올렸으면
  Kerberos, 클라이언트 인증서(.p12)를 올렸으면 그것(화면이 알아챌 수 없는 것만 "다른 로그인 방법"으로 고른다)
- 연결 확인이 관리자의 확인을 받아야 하는 것은 MISSING과 코드로 돌려준다: 평문 http(SVN_PLAIN_HTTP_UNCONFIRMED), svn+ssh 서버
  키 지문(SVN_SSH_HOST_KEY_UNCONFIRMED — found.ssh_fingerprint), 서버 인증서를 낸 회사 CA(SVN_CA_UNCONFIRMED —
  found.ca_fingerprint·ca_name·ca_until), Windows 통합 인증만(SVN_WINDOWS_AUTH_ONLY — keytab 칸), 프록시 로그인(SVN_PROXY_AUTH_REQUIRED).
  화면이 확인한 값을 맥락 칸(숨은 대상 칸)에 넣어 다시 확인한다
svn 호출마다 연결 마법사의 요청 예산(before_request)을 쓴다.
"""

from __future__ import annotations

import base64
import binascii
import logging
import re
import ssl
import struct
from urllib.parse import quote, urlsplit

from cremore.config import SVN_HISTORY_AMOUNTS
from cremore.engine.collector.collector_base_engine import CollectorError
from cremore.engine.svn import feature_contract_model, session_engine
from cremore.engine.svn.repository_collector_sync import call, layout, top_names
from cremore.engine.svn.source_engine import canonical_url, instance
from cremore.utils.http_client import bounded_request
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

CONTRACTS = feature_contract_model.CONTRACTS
PARENT_MAX = 100  # 부모 목록에서 info로 확인할 저장소 수
PARENT_BYTES = 1 << 20  # 부모 목록 응답 상한
# 부모 목록 읽기가 회사 CA 인증서의 keyUsage 확장 없음으로 실패함(상태 자리에 넣는다)
KEY_USAGE_MISSING = "CA_KEY_USAGE"
# 부모 목록 읽기가 송신 프록시의 로그인 요구(407)로 실패함
PROXY_AUTH = "PROXY_AUTH"
KEYTAB_MAX = CERT_MAX = feature_contract_model.FILE_MAX
_NAME = re.compile(r"[A-Za-z0-9._-]{1,200}")
_HTML_ENTRY = re.compile(r'<li><a href="([A-Za-z0-9._-]{1,200})/">')
_XML_ENTRY = re.compile(r'<dir\s[^>]*href="([A-Za-z0-9._-]{1,200})/"')
_USERNAME = re.compile(r"[\x21-\x7e]{1,256}")
_PRINCIPAL = re.compile(r"[A-Za-z0-9._/$-]{1,255}@[A-Za-z0-9.-]{1,255}")
# 이 코드면 svn이 서버까지 가지 못했거나 그 계정 탓이 아니다: 부모 목록으로 돌지 않는다
_STOPS = frozenset({"SVN_AUTH_FAILED", "SVN_TLS_UNTRUSTED", "SVN_ADDRESS_REFUSED", "SVN_PROXY_AUTH_UNSUPPORTED",
                    "SVN_UNAVAILABLE", "SVN_TIMEOUT", "SVN_ACCOUNT_INVALID", "SVN_URL_INVALID", "SVN_KERBEROS_FAILED",
                    "SVN_SSH_HOST_KEY_CHANGED", "SVN_SSH_HOST_KEY_UNCONFIRMED", "SVN_FILE_ROOT_REFUSED",
                    "SVN_PLAIN_HTTP_UNCONFIRMED"})
# 연결 설정(고급 설정)의 기본값 — 지금 동작(탐지가 줄지 않는다). 기본과 다른 칸만 소스 설정 options에 들어간다
OPTION_DEFAULTS = {"parallel": "0", "files_per_second": "0", "history_amount": "500", "max_file_mib": "0", "externals": "off"}
# 지운 계획 칸(이름 → 옮길 이름, 없으면 None): 저장된 계획에 남아 있어도 확인·재적용을 막지 않고 버린다
# (target_engine.normalize_plan). 예전 판은 다른 소스처럼 늘 검사한다(끄는 칸 없음)
RETIRED_PLAN_FIELDS = {"exposure": {"history": None}}
# 연결이 서버에 닿는 방법(숨은 맥락 칸 — 연결 확인에서 관리자가 확인한 값, 소스 설정 access로 간다)
ACCESS_FIELDS = ("plain_http", "ca_fingerprint", "ca_pem", "ssh_fingerprint", "proxy", "kdc", "file_user")


def _option(option_id, label, label_ko):
    return {"id": option_id, "label": label, "label_ko": label_ko}


def _hidden(name, label, label_ko, kind="text", **extra):
    return {"name": name, "label": label, "label_ko": label_ko, "kind": kind, "hidden": True, **extra}


DESCRIPTORS = [{
    "provider": "svn", "label": "Subversion (SVN)", "label_ko": "Subversion(SVN)", "category": "code",
    "editions": [{"id": "server", "label": "Subversion server", "label_ko": "Subversion 서버"}],
    "check_on_sign_in": True,
    "target": [{"name": "url", "label": "SVN address", "label_ko": "SVN 주소", "kind": "text", "required": True,
                "hint": "https://svn.example.local/svn",
                "description": "Enter the repository collection address to find every repository under it. "
                               "To scan one repository only, enter that repository's address.",
                "description_ko": "저장소 모음 주소를 넣으면 그 아래 저장소를 모두 찾습니다. 저장소 하나만 검사하려면 그 저장소 주소를 넣으세요."},
               _hidden("repositories", "Repository names (one per line)", "저장소 이름(한 줄에 하나)", "list", item_kind="text"),
               _hidden("plain_http", "Unencrypted connection", "암호화되지 않은 연결", "choice",
                       options=[_option("yes", "Read over an unencrypted connection", "암호화되지 않은 연결로 읽기")]),
               _hidden("ca_fingerprint", "Trusted company CA", "믿는 회사 CA"),
               _hidden("ca_pem", "Company CA certificate", "회사 CA 인증서", "multiline"),
               _hidden("ssh_fingerprint", "SSH server key", "SSH 서버 키"),
               _hidden("proxy", "Outbound proxy (host:port)", "송신 프록시(호스트:포트)"),
               _hidden("kdc", "Kerberos KDC", "Kerberos KDC"),
               _hidden("file_user", "Follow the access rules of this account", "이 계정의 접근 규칙 따르기")],
    "purposes": {"exposure": {
        "permissions": [{"id": "repository_read", "label": "Read the repository", "label_ko": "저장소 읽기"}],
        "scans": [{"id": "repository_files", "label": "Files at the latest revision and in earlier revisions", "label_ko": "최신 판과 예전 판의 파일"}],
        "plan": [{"name": "schedule_minutes", "kind": "number", "label": "Full scan every (minutes, 0 = on demand)",
                  "label_ko": "전체 검사 주기(분, 0이면 요청할 때만)", "default": 1440, "min": 0, "max": 10080},
                 *[{**field, "default": OPTION_DEFAULTS[field["name"]]} for field in (
                     {"name": "parallel", "kind": "choice", "label": "Files read at the same time", "label_ko": "동시 읽기",
                      "options": [_option("0", "Installation default", "설치 기본값"),
                                  *(_option(str(n), f"{n} at a time", f"{n}개씩") for n in (1, 2, 4, 8))]},
                     {"name": "files_per_second", "kind": "choice", "label": "Speed limit", "label_ko": "속도 상한",
                      "description": "Lower it to reduce load on the SVN server during working hours.",
                      "description_ko": "업무 시간에 SVN 서버 부담을 줄이려면 낮춥니다.",
                      "options": [_option("0", "No limit", "제한 없음"),
                                  *(_option(str(n), f"{n:,} files per second", f"초당 {n:,}개") for n in (1000, 500, 200, 50))]},
                     {"name": "history_amount", "kind": "choice", "label": "Earlier revisions per run",
                      "label_ko": "예전 판 한 번에 읽는 양",
                      "options": [_option(key, f"{revisions:,} revisions · {files:,} files",
                                          f"판 {revisions:,}개 · 파일 {files:,}개")
                                  for key, (revisions, files) in SVN_HISTORY_AMOUNTS.items()]},
                     {"name": "externals", "kind": "choice", "label": "svn:externals", "label_ko": "svn:externals",
                      "description": "Also read the same-server repositories that svn:externals pull in, at the folder they appear in.",
                      "description_ko": "svn:externals가 끌어오는 같은 서버의 저장소도 그 폴더 자리에서 읽습니다.",
                      "options": [_option("off", "Do not follow", "따라가지 않음"),
                                  _option("on", "Follow same-server definitions (finds more)", "같은 서버의 정의는 따라가기(찾는 것이 늡니다)")]},
                     {"name": "max_file_mib", "kind": "choice", "label": "File size limit", "label_ko": "파일 크기 상한",
                      "options": [_option("0", "Installation limit", "설치 상한"),
                                  *(_option(str(n), f"{n} MiB (finds less)", f"{n} MiB(찾는 것이 줄어듭니다)")
                                    for n in (25, 10, 5, 1))]},
                 )]]}},
    "auth_methods": [{"id": "account", "label": "Read-only account", "label_ko": "읽기 전용 계정", "renewal": "NONE",
                      "purposes": ["exposure"],
                      "auth_first": {"context": ["url", "repositories", *ACCESS_FIELDS]},
                      "fields": feature_contract_model.ACCOUNT_FIELDS}],
}]


class OnboardingValueError(ValueError):
    """온보딩 입력을 받아들일 수 없음(오류 코드)"""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _url(value) -> str:
    """붙여 넣은 주소를 다듬어 표준 꼴로(svn://·https://·http://·svn+ssh://·file:// — 모양이 틀리면 SVN_URL_INVALID)"""
    text = str(value or "").strip().rstrip("/")
    try:
        return canonical_url(text)
    except ValueError:
        raise OnboardingValueError("SVN_URL_INVALID") from None


def _fingerprint_hex(value) -> str:
    text = re.sub(r"[\s:]", "", str(value or "")).lower()
    if not re.fullmatch(r"[0-9a-f]{64}", text):
        raise OnboardingValueError("SVN_CA_FINGERPRINT_INVALID")
    return text


def _pem(value) -> str:
    """올린 회사 CA(PEM 인증서 하나 이상)를 다시 쓴 꼴로"""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    try:
        certs = x509.load_pem_x509_certificates(str(value).encode())
    except ValueError:
        raise OnboardingValueError("SVN_CA_INVALID") from None
    return "".join(cert.public_bytes(serialization.Encoding.PEM).decode("ascii") for cert in certs)


def _context(values) -> dict:
    """맥락 칸(주소 + 저장소 이름 + 닿는 방법)을 검사해 표준 꼴로"""
    url = _url(values.get("url"))
    out = {"url": url}
    names = values.get("repositories") or []
    if isinstance(names, str):
        names = [item for item in re.split(r"[\s,]+", names) if item]
    repositories = []
    for name in names:
        full = _url(name) if "://" in str(name) else f"{url.rstrip('/')}/{name}" if _NAME.fullmatch(str(name)) else None
        if full is None or instance(full) != instance(url):  # 같은 서버의 저장소만(자격이 그 서버에 묶인다)
            raise OnboardingValueError("SVN_REPOSITORY_NAME_INVALID")
        repositories.append(full)
    if repositories:
        out["repositories"] = list(dict.fromkeys(repositories))[:PARENT_MAX]
    if values.get("plain_http") == "yes":
        out["plain_http"] = "yes"
    if values.get("ca_fingerprint"):
        out["ca_fingerprint"] = _fingerprint_hex(values["ca_fingerprint"])
    if values.get("ca_pem"):
        out["ca_pem"] = _pem(values["ca_pem"])
    if values.get("ssh_fingerprint"):
        fingerprint = str(values["ssh_fingerprint"]).strip()
        if not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", fingerprint):
            raise OnboardingValueError("SVN_SSH_FINGERPRINT_INVALID")
        out["ssh_fingerprint"] = fingerprint
    for name, pattern in (("proxy", r"[A-Za-z0-9.-]{1,253}:[0-9]{1,5}"), ("kdc", r"[A-Za-z0-9.-]{1,253}(?::[0-9]{1,5})?")):
        if values.get(name):
            text = str(values[name]).strip()
            if not re.fullmatch(pattern, text):
                raise OnboardingValueError(f"SVN_{name.upper()}_INVALID")
            out[name] = text
    # file://의 접근 규칙 계정(다른 주소 꼴이면 버린다 — 주소를 바꾸기 전에 넣은 값)
    file_user = str(values.get("file_user") or "").strip()
    if file_user and url.startswith("file://"):
        if not _USERNAME.fullmatch(file_user):
            raise OnboardingValueError("SVN_ACCOUNT_INVALID")
        out["file_user"] = file_user
    return out


def access_of(target) -> dict:
    """대상의 닿는 방법을 소스 설정 access 꼴로(평문 http는 True)"""
    out = {name: target[name] for name in ACCESS_FIELDS if target.get(name)}
    if out.get("plain_http"):
        out["plain_http"] = True
    return out


def auth_context(provider, edition, values):
    """
    인증 전 맥락: 입력한 SVN 주소(저장소·저장소 안 경로·부모 — 저장소는 인증 뒤에 찾는다)와 연결 확인에서 확인한 값

    Returns:
        dict: {"url": 표준 꼴 주소, (있으면) repositories·plain_http·ca_fingerprint·ca_pem·ssh_fingerprint·proxy·kdc}
    """
    return _context(values)


def target(provider, edition, values):
    """
    찾은 저장소의 연결 대상(저장소 루트 주소와 닿는 방법)

    Returns:
        dict: 맥락과 같은 꼴(저장소 이름 칸은 버린다)
    """
    out = _context(values)
    out.pop("repositories", None)
    return out


def _keytab_principals(data: bytes) -> list[str]:
    """MIT 꼴 keytab(0x0502)의 principal들(한 번씩, 차례대로). 모양이 틀리면 ValueError"""
    if data[:2] != b"\x05\x02":
        raise ValueError("keytab")
    at, out = 2, []
    while at + 4 <= len(data):
        (size,) = struct.unpack_from(">i", data, at)
        at += 4
        if size < 0:  # 지운 항목 자리
            at += -size
            continue
        entry, at = data[at:at + size], at + size
        (count,) = struct.unpack_from(">H", entry, 0)
        offset, parts = 2, []
        for _ in range(count + 1):
            (length,) = struct.unpack_from(">H", entry, offset)
            parts.append(entry[offset + 2:offset + 2 + length].decode("utf-8"))
            offset += 2 + length
        realm, components = parts[0], parts[1:]
        name = "/".join(components) + "@" + realm
        if name not in out:
            out.append(name)
    if at != len(data) or not out:
        raise ValueError("keytab")
    return out


def _ssh_key(text: str, passphrase: str) -> str:
    """SSH 개인 키(OpenSSH·PEM, 암호가 걸렸으면 풀어서 — OpenSSH 꼴의 암호는 bcrypt 모듈이 푼다)를 암호 없는 OpenSSH 꼴로
    — 봉인해 둔다. 받지 못하는 키 종류(보안 키 sk-* 등)도 SVN_SSH_KEY_INVALID"""
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives import serialization

    data, password = text.strip().encode() + b"\n", passphrase.encode() or None
    try:
        key = (serialization.load_ssh_private_key(data, password) if b"OPENSSH PRIVATE KEY" in data
               else serialization.load_pem_private_key(data, password))
        return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                 serialization.NoEncryption()).decode("ascii")
    except (ValueError, TypeError, UnsupportedAlgorithm):
        raise OnboardingValueError("SVN_SSH_KEY_INVALID") from None


def _decoded(text: str, limit: int, code: str) -> bytes:
    try:
        data = base64.b64decode(str(text).strip(), validate=True)
    except (binascii.Error, ValueError):
        raise OnboardingValueError(code) from None
    if not data or len(data) > limit:
        raise OnboardingValueError(code)
    return data


def _line(value, code) -> str:
    text = str(value or "")
    if len(text) > 1024 or any(ch in text for ch in "\r\n\0"):
        raise OnboardingValueError(code)
    return text


def credential(provider, method, fields, target=None):
    """
    입력한 자격의 모양을 검사해 연결 자격증명으로 만듦(로그인 방법은 들어온 칸으로 정한다 — SSH 키 > SSH 암호 > keytab > 클라이언트
    인증서 > 사용자 이름·암호 > 로그인 없이). 사용자 이름은 공백 없는 인쇄 문자, 암호는 1-1024자에 개행·NUL 없음(svn에 stdin 한 줄로 넘긴다)

    Args:
        target: 연결 마법사의 맥락(주소가 svn+ssh면 SSH 키나 SSH 암호가 있어야 한다)

    Returns:
        dict: {"credential": {"login", …칸}}, 틀리면 OnboardingValueError(SVN_ACCOUNT_INVALID·SVN_SSH_KEY_INVALID·
            SVN_SSH_KEY_REQUIRED·SVN_KERBEROS_KEYTAB_INVALID·SVN_CLIENT_CERT_INVALID)
    """
    get = lambda name: fields.get(name) if isinstance(fields.get(name), str) else ""
    username, password = get("username").strip(), get("password")

    def account():
        if (not _USERNAME.fullmatch(username) or not 1 <= len(password) <= 1024
                or any(ch in password for ch in "\r\n\0")):
            raise OnboardingValueError("SVN_ACCOUNT_INVALID")
        return {"username": username, "password": password}

    if get("ssh_key"):
        if not _USERNAME.fullmatch(username):
            raise OnboardingValueError("SVN_ACCOUNT_INVALID")
        out = {"login": "ssh_key", "username": username, "ssh_key": _ssh_key(get("ssh_key"), get("ssh_key_passphrase"))}
    elif get("ssh_password"):
        if not _USERNAME.fullmatch(username):
            raise OnboardingValueError("SVN_ACCOUNT_INVALID")
        out = {"login": "ssh_password", "username": username, "password": _line(get("ssh_password"), "SVN_ACCOUNT_INVALID")}
    elif str((target or {}).get("url") or "").strip().lower().startswith("svn+ssh://"):
        # svn+ssh는 SSH 키나 SSH 암호로만 로그인한다(사용자 이름만으로는 할 일을 알린다)
        raise OnboardingValueError("SVN_SSH_KEY_REQUIRED")
    elif get("keytab"):
        data = _decoded(get("keytab"), KEYTAB_MAX, "SVN_KERBEROS_KEYTAB_INVALID")
        try:
            principals = _keytab_principals(data)
        except (ValueError, struct.error, UnicodeDecodeError):
            raise OnboardingValueError("SVN_KERBEROS_KEYTAB_INVALID") from None
        principal = get("principal").strip() or principals[0]
        if principal not in principals or not _PRINCIPAL.fullmatch(principal):
            raise OnboardingValueError("SVN_KERBEROS_KEYTAB_INVALID")
        out = {"login": "kerberos", "keytab": base64.b64encode(data).decode("ascii"), "principal": principal}
    elif get("client_cert"):
        from cryptography.hazmat.primitives.serialization import pkcs12

        data = _decoded(get("client_cert"), CERT_MAX, "SVN_CLIENT_CERT_INVALID")
        secret = _line(get("client_cert_password"), "SVN_CLIENT_CERT_INVALID")
        try:
            key, cert, _extra = pkcs12.load_key_and_certificates(data, secret.encode() or None)
        except (ValueError, TypeError):
            raise OnboardingValueError("SVN_CLIENT_CERT_INVALID") from None
        if key is None or cert is None:
            raise OnboardingValueError("SVN_CLIENT_CERT_INVALID")
        out = {"login": "client_cert", "client_cert": base64.b64encode(data).decode("ascii"),
               "client_cert_password": secret, **(account() if username or password else {})}
    elif username or password:
        out = {"login": "password", **account()}
    else:
        out = {"login": "anonymous"}
    if get("proxy_username") or get("proxy_password"):
        proxy_user, proxy_password = get("proxy_username").strip(), _line(get("proxy_password"), "SVN_ACCOUNT_INVALID")
        if not _USERNAME.fullmatch(proxy_user) or not proxy_password:
            raise OnboardingValueError("SVN_ACCOUNT_INVALID")
        out.update(proxy_username=proxy_user, proxy_password=proxy_password)
    return {"credential": out}


def _account(secrets) -> dict:
    """세션 payload의 자격 칸(옛 봉인 값은 사용자 이름·암호뿐이라 암호 로그인으로 본다)"""
    account = dict(secrets.get("credential") or {})
    account.setdefault("login", "password" if account.get("password") else "anonymous")
    return {"username": account.get("username") or "", "password": account.get("password") or "", "account": account}


def _open(secrets, url, target=None):
    """그 주소의 svn 세션(세션 열기 실패는 그 코드의 OnboardingValueError)"""
    try:
        return session_engine.open_session({"url": url, **_account(secrets), "access": access_of(target or {})}, url=url)
    except CollectorError as exc:
        raise OnboardingValueError(exc.code) from None


def _call(context, function, *args):
    """svn 호출 하나(연결 마법사 예산을 먼저 쓴다)"""
    before = getattr(context, "before_request", None)
    if callable(before):
        before()
    return call(function, *args)


def _key_usage_missing(exc) -> bool:
    """
    전송 실패가 CA 인증서의 keyUsage 확장 없음 때문인지(Python의 엄격 검사가 거절한다 — svn의 OpenSSL 기본 검사는 받는다)

    Args:
        exc: 요청이 낸 예외(원인 사슬을 따라간다)
    """
    seen = set()
    while exc is not None and id(exc) not in seen:
        seen.add(id(exc))
        if isinstance(exc, ssl.SSLCertVerificationError) and "key usage" in str(exc.verify_message or "").lower():
            return True
        exc = exc.__cause__ or exc.__context__
    return False


def _parent_list(url, secrets, context, target=None) -> tuple[int | str | None, str, list[str]]:
    """
    https 부모 주소의 저장소 목록(GET <주소>/ — Basic 인증, 리다이렉트 따르지 않음, 응답 1 MiB까지)

    mod_dav_svn이 내는 HTML(<li><a href="이름/">)과 SVNIndexXSLT의 XML(<dir name=… href="이름/"/>)을 둘 다 읽는다.

    Returns:
        tuple: (HTTP 상태, 전송 실패면 None, 회사 CA에 keyUsage가 없어 실패했으면 KEY_USAGE_MISSING, 프록시가 로그인을 요구하면
            PROXY_AUTH; WWW-Authenticate 머리(소문자); 저장소 이름 PARENT_MAX개까지)
    """
    access = access_of(target or {})
    account = _account(secrets)
    proxy, _, proxy_auth = session_engine.proxy_for(url, access, account["account"])
    session_engine.check_address(url, proxy is not None)
    basic = base64.b64encode(f"{account['username']}:{account['password']}".encode()).decode("ascii")
    options = {}
    # svn이 믿는 회사 CA(연결 확인에서 고정한 지문·올린 파일)를 이 요청도 믿는다 — 기본 신뢰 묶음에 더한다
    pems = session_engine.ca_pems(url, access) if url.startswith("https://") else []
    if pems:
        options["verify"] = ssl.create_default_context()
        options["verify"].load_verify_locations(cadata="\n".join(pems))
    # 연결 설정의 송신 프록시(와 그 계정)도 svn과 같이 쓴다 — 설치의 HTTPS_PROXY는 클라이언트가 환경에서 읽는다
    if access.get("proxy") and proxy:
        login = f"{quote(proxy_auth[0], safe='')}:{quote(proxy_auth[1], safe='')}@" if proxy_auth else ""
        options["proxy"] = f"http://{login}{proxy[0]}:{proxy[1]}"
    client = context.http_client(**options)
    try:
        response = bounded_request(client, "GET", url + "/", max_response_bytes=PARENT_BYTES, follow_redirects=False,
                                   headers={"Authorization": "Basic " + basic})
    except Exception as exc:  # 전송 실패는 문구가 아니라 까닭 하나로만 남긴다
        logger.debug("_parent_list: %s handled", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        if type(exc).__name__ == "ProxyError" and "407" in str(exc):
            return PROXY_AUTH, "", []
        return (KEY_USAGE_MISSING if _key_usage_missing(exc) else None), "", []
    finally:
        client.close()
    challenge = ",".join(response.headers.get_list("www-authenticate")).lower() if hasattr(response.headers, "get_list") \
        else str(response.headers.get("www-authenticate") or "").lower()
    if response.status_code != 200:
        return response.status_code, challenge, []
    text = response.text
    names = list(dict.fromkeys(_HTML_ENTRY.findall(text) + _XML_ENTRY.findall(text)))
    return response.status_code, challenge, [name for name in names if _NAME.fullmatch(name) and name not in (".", "..")][:PARENT_MAX]


def _windows_only(challenge: str) -> bool:
    """401 머리에 Basic이 없고 Negotiate·NTLM만 있는가"""
    return "basic" not in challenge and ("negotiate" in challenge or "ntlm" in challenge)


def _confirm_ssh(url) -> dict:
    """svn+ssh 서버 키 지문을 보이고 확인을 받는다(로그인하지 않는다)"""
    try:
        keys = session_engine.host_keys(url, fresh=True)
    except CollectorError as exc:
        return {"status": "ERROR", "detail": exc.code}
    fingerprints = list(dict.fromkeys(session_engine.ssh_fingerprint(line) for line in keys))
    return {"status": "MISSING", "detail": "SVN_SSH_HOST_KEY_UNCONFIRMED", "found": {"ssh_fingerprint": fingerprints[:20]}}


def _name_matches(host: str, names: list[str]) -> bool:
    """주소의 호스트가 인증서의 이름 하나와 맞는지(대소문자 무시, 와일드카드는 맨 앞 한 칸만 — *.corp.local)"""
    host = host.lower().rstrip(".")
    for name in (str(item).lower().rstrip(".") for item in names):
        if name == host or (name.startswith("*.") and "." in host and host.split(".", 1)[1] == name[2:]):
            return True
    return False


def _confirm_ca(url) -> dict:
    """서버 인증서를 낸 회사 CA(사슬 맨 위의 자체 서명 인증서, 서버가 루트를 보내지 않으면 사슬 맨 위의 발급 CA)의 이름·지문을 보이고
    확인을 받는다. 서버가 CA를 하나도 보내지 않으면 CA 파일을 올리게 한다(SVN_TLS_UNTRUSTED)"""
    try:
        chain = session_engine.server_certificates(url)
    except CollectorError:
        chain = []
    names = chain[0].get("names") if chain else None
    if names is not None and not _name_matches(urlsplit(url).hostname or "", names):
        # CA를 믿어도 풀리지 않는다(주소를 IP나 다른 이름으로 넣었다): 인증서의 이름을 보인다
        return {"status": "ERROR", "detail": "SVN_TLS_NAME_MISMATCH", "found": {"tls_names": names[:10]}}
    roots = [cert for cert in chain if cert["self_signed"]] or [cert for cert in chain[1:] if cert.get("ca")]
    if not roots:
        return {"status": "ERROR", "detail": "SVN_TLS_UNTRUSTED"}
    root = roots[-1]
    return {"status": "MISSING", "detail": "SVN_CA_UNCONFIRMED",
            "found": {"ca_fingerprint": [root["fingerprint"]], "ca_name": [root["subject"]], "ca_until": [root["until"]]}}


def authenticate(connection, secrets, context):
    """
    계정으로 입력한 주소의 정보(svn info)를 읽어 봄. https면 부모 목록(Basic)으로도 확인한다. 관리자의 확인이 필요한 것(평문 http·
    svn+ssh 서버 키·회사 CA)은 확인받을 값과 함께 MISSING으로 돌려준다

    Returns:
        dict: {"status": "GRANTED", "subject": 서버}, 아니면 MISSING(SVN_AUTH_FAILED·SVN_WINDOWS_AUTH_ONLY·SVN_PLAIN_HTTP_UNCONFIRMED·
            SVN_SSH_HOST_KEY_UNCONFIRMED·SVN_CA_UNCONFIRMED·SVN_PROXY_AUTH_REQUIRED) 또는 ERROR(코드 — 저장소가 없으면
            SVN_NOT_A_REPOSITORY, 부모 목록이 keyUsage 없는 회사 CA로 막히면 SVN_CA_KEY_USAGE_MISSING)
    """
    target_values = connection["target"]
    url = target_values["url"]
    if url.startswith("http://") and target_values.get("plain_http") != "yes":
        return {"status": "MISSING", "detail": "SVN_PLAIN_HTTP_UNCONFIRMED"}
    if url.startswith("svn+ssh://"):
        if (secrets.get("credential") or {}).get("login") not in ("ssh_key", "ssh_password"):
            return {"status": "MISSING", "detail": "SVN_SSH_KEY_REQUIRED"}
        if not target_values.get("ssh_fingerprint"):
            return _confirm_ssh(url)
    try:
        session = _open(secrets, url, target_values)
    except OnboardingValueError as exc:
        if exc.code in ("SVN_SSH_HOST_KEY_CHANGED",):
            return {**_confirm_ssh(url), "detail": exc.code}
        return {"status": "ERROR", "detail": exc.code}
    code = "SVN_NOT_FOUND"
    try:
        # 목록이 없는 서버의 부모 주소(svn://host — 저장소가 아니다)면 저장소 이름 칸의 저장소로 로그인을 본다
        for candidate in [url, *(target_values.get("repositories") or [])]:
            try:
                _call(context, session.info, candidate)
                return {"status": "GRANTED", "subject": instance(url)}
            except CollectorError as exc:
                code = exc.code
                if code != "SVN_NOT_FOUND":
                    break
    finally:
        session.close()
    if code == "SVN_TLS_UNTRUSTED" and url.startswith("https://") and not target_values.get("ca_pem"):
        return _confirm_ca(url)
    if url.startswith(("https://", "http://")) and code not in _STOPS - {"SVN_AUTH_FAILED"}:
        before = getattr(context, "before_request", None)
        if callable(before):
            before()
        status, challenge, _names = _parent_list(url, secrets, context, target_values)
        if status == 200 and code != "SVN_AUTH_FAILED":
            return {"status": "GRANTED", "subject": instance(url)}
        # keytab으로 로그인하면 svn은 Kerberos로 닿는다: 부모 목록(기본 인증으로만 읽는다)의 401은 계정 탓이 아니다 — 저장소
        # 주소나 저장소 이름 칸으로(svn의 답이 SVN_NOT_FOUND면 아래의 SVN_NOT_A_REPOSITORY)
        kerberos = (secrets.get("credential") or {}).get("login") == "kerberos"
        if status == 401 and _windows_only(challenge) and not kerberos:
            return {"status": "MISSING", "detail": "SVN_WINDOWS_AUTH_ONLY"}
        if status == KEY_USAGE_MISSING and code != "SVN_AUTH_FAILED":
            return {"status": "ERROR", "detail": "SVN_CA_KEY_USAGE_MISSING"}
        if status == PROXY_AUTH:
            return {"status": "MISSING", "detail": "SVN_PROXY_AUTH_REQUIRED"}
    if code in ("SVN_AUTH_FAILED", "SVN_KERBEROS_FAILED"):
        return {"status": "MISSING", "detail": code}
    # 서버에는 닿았지만 그 주소에 저장소가 없다(https면 부모 목록도 아니다)
    return {"status": "ERROR", "detail": "SVN_NOT_A_REPOSITORY" if code == "SVN_NOT_FOUND" else code}


def _root_of(context, session, url) -> str | None:
    """그 주소의 저장소 루트(svn info), 저장소가 아니거나 없으면 None"""
    try:
        _, root, *_ = _call(context, session.info, url)
    except CollectorError as exc:
        if exc.code in _STOPS:
            raise OnboardingValueError(exc.code) from None
        return None
    return root


def discover(connection, secrets, context):
    """
    입력한 주소의 저장소: 저장소(또는 그 안의 경로)면 그 저장소 루트 하나, 저장소 이름 칸이 있으면 그 저장소들, https 부모면 목록의
    이름마다 info로 응답한 저장소. 찾은 대상은 맥락의 닿는 방법을 그대로 갖는다

    Returns:
        tuple: (대상 목록, 'COMPLETE', None)

    Raises:
        OnboardingValueError: SVN_NOT_A_REPOSITORY(저장소를 찾지 못함 — 저장소 이름이 없는 svnserve 부모도),
            SVN_CA_KEY_USAGE_MISSING(부모 목록을 keyUsage 없는 회사 CA 때문에 읽지 못함), 연결·인증 고정 코드
    """
    target_values = connection["target"]
    url = target_values["url"]
    keep = {name: target_values[name] for name in ACCESS_FIELDS if target_values.get(name)}

    def found(root):
        return {"label": root, "target": {"url": root, **keep}}

    session = _open(secrets, url, target_values)
    try:
        roots = []
        for candidate in [url, *(target_values.get("repositories") or [])]:
            root = _root_of(context, session, candidate)
            if root is not None and root not in [item["target"]["url"] for item in roots]:
                roots.append(found(root))
        if roots or not url.startswith(("https://", "http://")):
            if not roots:
                raise OnboardingValueError("SVN_NOT_A_REPOSITORY")
            return roots, "COMPLETE", None
        before = getattr(context, "before_request", None)
        if callable(before):
            before()
        status, _challenge, names = _parent_list(url, secrets, context, target_values)
        if status == KEY_USAGE_MISSING:
            raise OnboardingValueError("SVN_CA_KEY_USAGE_MISSING")
        for name in names:
            child = f"{url}/{name}"
            if _root_of(context, session, child) == child:
                roots.append(found(child))
        if not roots:
            raise OnboardingValueError("SVN_NOT_A_REPOSITORY")
        return roots, "COMPLETE", None
    finally:
        session.close()


def check(connection, purpose, secrets, context):
    """
    저장소 하나의 권한 확인 repository_read: 맨 위를 나열할 수 있으면 GRANTED(subject = 표준 구조면 'standard', 아니면 'custom')

    Returns:
        list[dict]: 권한 확인 항목 — 경로 권한이 없으면 MISSING SVN_ACCESS_DENIED, 그 밖의 실패는 NOT_REPORTED(코드)
    """
    if purpose != "exposure":
        raise OnboardingValueError("SVN_PURPOSE_INVALID")
    url = connection["target"]["url"]
    session = _open(secrets, url, connection["target"])
    try:
        _, _root, _uuid, head, *_ = _call(context, session.info, url)
        list(_call(context, session.list, [""], head, False))
        names = top_names(session, head)
        before = getattr(context, "before_request", None)
        if callable(before):
            before()
    except CollectorError as exc:
        status = "MISSING" if exc.code in ("SVN_ACCESS_DENIED", "SVN_AUTH_FAILED") else "NOT_REPORTED"
        return [{"permission": "repository_read", "status": status, "detail": exc.code}]
    finally:
        session.close()
    try:  # file://의 접근 규칙 계정: 그 규칙을 지금 읽을 수 있는지
        session_engine.file_access({"url": url, "access": access_of(connection["target"])})
    except CollectorError as exc:
        return [{"permission": "repository_read", "status": "NOT_REPORTED", "detail": exc.code}]
    if url.startswith("svn://"):
        # 막지 않는 안내: svnserve는 암호를 평문으로 보내지 않지만(CRAM-MD5) 저장소 내용은 암호화하지 않는다
        return [{"permission": "repository_read", "status": "GRANTED", "subject": layout(names) or "custom",
                 "detail": "SVN_UNENCRYPTED_PROTOCOL"}]
    return [{"permission": "repository_read", "status": "GRANTED", "subject": layout(names) or "custom"}]


def options_from_plan(plan) -> dict:
    """
    고급 설정 값을 소스 설정 options로(기본값과 다른 칸만 — 기본은 지금 동작)

    Examples:
        options_from_plan({"parallel": "4", "history_amount": "500"}) -> {"parallel": 4}
    """
    plan = plan or {}
    out = {key: int(plan[key]) for key in ("parallel", "files_per_second", "max_file_mib") if str(plan.get(key) or "0") != "0"}
    if plan.get("externals") == "on":
        out["externals"] = True
    if (plan.get("history_amount") or "500") != "500":
        out["history_amount"] = plan["history_amount"]
    return out


def children(connection, purpose, plan):
    """
    저장소 하나의 콘텐츠 검사 원천(읽기 전용 계정 — 역할 credential). 고급 설정은 소스 설정 options, 닿는 방법은 access로

    Returns:
        list[dict]: 하위 수집 정의
    """
    if purpose != "exposure":
        raise OnboardingValueError("SVN_PURPOSE_INVALID")
    url = connection["target"]["url"]
    options, access = options_from_plan(plan), access_of(connection["target"])
    return [{"kind": "content", "purpose": "exposure", "source_type": "svn", "name": f"SVN · {url}",
             "config": {"url": url, **({"options": options} if options else {}), **({"access": access} if access else {})},
             "secret_slots": {"secret_ref": "credential"}}]
