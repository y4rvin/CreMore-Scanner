"""
찾은 비밀 옆의 짝 값 묶기 (외부 호출 없음)

혼자서는 부를 수 없는 비밀(앱 ID·키 ID·이메일·계정 ID·서브도메인·지역이 함께 있어야 하는 것)의 짝을 비밀 앞뒤
``WINDOW`` 바이트에서 이름표와 값 모양으로 찾는다. 짝마다 서로 다른 값이 정확히 하나일 때만 묶는다(둘 이상이면 어느 것이
짝인지 모르므로 그 짝은 없는 것으로 본다). 묶은 값은 검증 문맥(메모리)에만 있고 결과·로그에 남기지 않는다.
이름표는 서비스 공식 SDK·CLI·Terraform 환경 변수 이름과 흔한 설정 이름이다(근거는 검증기의 doc).

한계: 이름표 없이 놓인 짝 값, 다른 파일에 있는 짝 값은 묶지 않는다
"""

from __future__ import annotations

import json
import logging
import re
import urllib.parse
from collections.abc import Callable
from datetime import datetime, timedelta, timezone

from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

def unique_object(pairs):
    """중복 필드가 있는 JSON 객체를 거절하는 object_pairs_hook"""
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError("DUPLICATE_CONTEXT_FIELD")
        result[name] = value
    return result


def flat_object(view: bytes, start: int, end: int, reach: int, limit: int) -> dict | None:
    """start~end를 감싸는 중첩 없는 JSON 객체 하나(앞뒤 reach 안의 중괄호, 크기 limit 이하, 같은 칸 두 번이면 거절)"""
    left = view.rfind(b"{", max(0, start - reach), start)
    right = view.find(b"}", end, min(len(view), end + reach))
    if left < 0 or right < 0 or right - left > limit:
        return None
    block = view[left:right + 1]
    if b"{" in block[1:] or b"}" in block[:-1]:
        return None
    try:
        value = json.loads(block, object_pairs_hook=unique_object)
    except (ValueError, UnicodeError):
        logger.debug("flat_object: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return None
    return value if isinstance(value, dict) else None


WINDOW = 2048
# 모양만으로 그 서비스 값임이 분명한 짝(AKIA·LTAI·벤더 도메인 주소)과 서비스 이름이 든 이름표는 같은 소스(보기) 전체에서 찾는다
WIDE_LIMIT = 1 << 20


class Wide:
    """같은 소스 전체에서 찾는 짝 정규식(흔한 이름표의 짝은 키 가까이에서만 — 다른 앱의 값을 잘못 묶지 않게)"""

    def __init__(self, pattern: re.Pattern[bytes]) -> None:
        self.pattern = pattern

    def finditer(self, data: bytes):
        return self.pattern.finditer(data)
# 이름표 뒤 대입(=, :, =>, 머리글 콜론)과 따옴표·공백
_ASSIGN = rb"""["']?\]?[ \t]*(?:=>|=|:)[ \t]*["'`]?"""
_EMAIL = r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}"
_URL = r"https?://[A-Za-z0-9.-]{1,253}(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~-]{1,64}){0,4}/?"
_GUID = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"


def part(labels: str, shape: str, *, wide: bool = False):
    """
    이름표 뒤의 값 하나를 잡는 정규식 (값은 그룹 1)

    Args:
        labels: 이름표 정규식 (대소문자 무시)
        shape: 값 모양 정규식

    Returns:
        re.Pattern[bytes]: 정규식
    """
    pattern = re.compile(rb"(?i:(?<![A-Za-z0-9])(?:" + labels.encode() + rb"))" + _ASSIGN
                         + rb"(" + shape.encode() + rb")(?![A-Za-z0-9_-])")
    return Wide(pattern) if wide else pattern


def paired(required: dict[str, re.Pattern[bytes]], optional: dict[str, re.Pattern[bytes]] | None = None
           ) -> Callable[[bytes, int, int, str], dict[str, str]]:
    """
    짝 값 찾기 함수 (검증 문맥 — 필수 짝이 하나라도 없거나 여럿이면 빈 dict)

    Args:
        required: 문맥 이름 → 정규식 (모두 있어야 묶는다)
        optional: 문맥 이름 → 정규식 (값이 하나일 때만 더한다)

    Returns:
        Callable: (원문, 비밀 시작, 비밀 끝, 비밀) → 문맥
    """
    def find(view: bytes, start: int, end: int, secret: str) -> dict[str, str]:
        around = view[max(0, start - WINDOW):end + WINDOW]
        whole = view[:WIDE_LIMIT]
        found: dict[str, str] = {}
        for name, pattern in {**required, **(optional or {})}.items():
            values = {next(group for group in match.groups() if group).decode("ascii", "ignore")
                      for match in pattern.finditer(whole if isinstance(pattern, Wide) else around)} - {secret}
            if len(values) == 1:
                found[name] = values.pop()
            elif name in required:
                return {}
        return found
    return find


def shape(value: str, *, wide: bool = True):
    """이름표 없이 값 모양만으로 찾는 짝(벤더 도메인 호스트 등 — 모양 자체가 짝임을 말한다, 같은 소스 전체에서)"""
    pattern = re.compile(rb"(?<![A-Za-z0-9.-])(" + value.encode() + rb")(?![A-Za-z0-9.-])")
    return Wide(pattern) if wide else pattern


def either(first, second):
    """두 정규식 가운데 하나(값은 처음 잡힌 그룹, 둘 다 같은 소스 전체면 전체에서)"""
    pattern = re.compile(b"(?:" + first.pattern + b")|(?:" + second.pattern + b")")
    return Wide(pattern) if isinstance(first, Wide) and isinstance(second, Wide) else pattern


_CONN_URI = re.compile(rb"(?:jdbc:)?(postgres(?:ql)?|rediss?|mysql|mariadb|mongodb(?:\+srv)?|mssql|sqlserver)(?:\+[a-z0-9]{1,16})?://"
                       rb"(?:([^:@/\s]{1,128}):)?([^@\s]{1,512})@([A-Za-z0-9.-]{1,253})(?::([0-9]{1,5}))?(?:,[^/\s]{1,512})?"
                       rb"(?:/([A-Za-z0-9_.-]{1,128}))?(?:/?\?([^\s\"'<>]{1,512}))?")
_CONN_KV = {"host": rb"(?:host|server|data source|address|addr|network address)", "port": rb"port",
            "user": rb"(?:user(?:name| id)?|uid)", "db": rb"(?:database|databasename|initial catalog|dbname)"}
_SQLSERVER_URL = re.compile(rb"(?i)jdbc:sqlserver://([A-Za-z0-9.-]{1,253})(?::([0-9]{1,5}))?")
# 같은 문자열에 적힌 DB 종류 이름(앞선 것이 이긴다)과 기본 포트
_KIND_WORDS = ((rb"redis", "redis"), (rb"postgres|npgsql|pgsql", "postgresql"), (rb"sqlserver|mssql|sqlsrv|database\.windows\.net", "sqlserver"),
               (rb"mysql|mariadb", "mysql"), (rb"mongo", "mongodb"), (rb"^pg$", "postgresql"))
_KIND_PORTS = {"6379": "redis", "6380": "redis", "5432": "postgresql", "5433": "postgresql", "1433": "sqlserver", "3306": "mysql",
               "27017": "mongodb"}


def _kind_of(text: bytes, port: str) -> str:
    """문자열의 DB 종류 이름, 없으면 기본 포트로 (모르면 "")"""
    for pattern, kind in _KIND_WORDS:
        if re.search(rb"(?i)" + pattern, text):
            return kind
    return _KIND_PORTS.get(port, "")


def connection_parts(view: bytes, start: int, end: int, secret: str) -> dict[str, str]:
    """
    비밀번호가 든 DB 접속 문자열의 나머지(스킴·사용자·호스트·포트·DB 이름) — URI·JDBC는 비밀번호 자리를 감싸는 그 문자열,
    키=값 꼴(Host=…;Password=…)은 같은 줄

    Returns:
        dict[str, str]: db_scheme·db_user·db_host·db_port·db_name, 못 읽으면 {}
    """
    line_start = view.rfind(b"\n", 0, start) + 1
    line_end = view.find(b"\n", end)
    line = view[line_start:line_end if line_end >= 0 else len(view)][:4096]
    for found in _CONN_URI.finditer(line):
        if urllib.parse.unquote(found.group(3).decode("utf-8", "ignore")) == secret:
            scheme, user, _pw, host, port, name, options = (g.decode("utf-8", "ignore") if g else "" for g in found.groups())
            source = urllib.parse.parse_qs(options).get("authSource", [""])[0]
            return {k: v for k, v in (("db_scheme", scheme), ("db_user", urllib.parse.unquote(user)), ("db_host", host),
                                      ("db_port", port), ("db_name", name),
                                      ("db_auth_source", source if re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", source) else "")) if v}
    found = {}
    for name, label in _CONN_KV.items():
        match = re.search(rb"(?i)(?:^|[;\s\"'])" + label + rb"\s*=\s*([^;\"'\s]{1,253})", line)
        if match:
            found[name] = match.group(1).decode("utf-8", "ignore")
    host, _, port = found.get("host", "").removeprefix("tcp:").partition(",")
    jdbc = _SQLSERVER_URL.search(line)
    if jdbc and not host:
        host, port = jdbc.group(1).decode("ascii"), (jdbc.group(2) or b"").decode("ascii")
    port = found.get("port", port)
    # DB 종류: 문자열의 이름(postgres·npgsql·redis·sqlserver·mysql·mongodb) 또는 기본 포트
    kind = _kind_of(line, port)
    if not host or not kind:
        return {}
    return {k: v for k, v in (("db_scheme", kind), ("db_user", found.get("user", "")),
                              ("db_host", host.split(":")[0]), ("db_port", port), ("db_name", found.get("db", "")))
            if v}


_PASS_LABEL = re.compile(rb"(?i)(db|database|postgres(?:ql)?|pg|redis|mysql|mariadb|mongo(?:db)?|mssql|sqlserver)_?pass(?:word|wd)?"
                         rb"[\"']?\s*(?::=|[:=])\s*[\"'`]?$")
_DIALECT = re.compile(rb"(?i)(?:connection|dialect|engine|driver|type|adapter)[\"']?\s*[:=]\s*[\"']?"
                      rb"(pgsql|postgres(?:ql)?|redis|mysql|mariadb|mongodb|sqlsrv|mssql|sqlserver)")


def password_db_parts(view: bytes, start: int, end: int, _secret: str, kind: str = "") -> dict[str, str]:
    """
    DB 비밀번호 이름표(DB_PASSWORD·POSTGRES_PASSWORD·REDIS_PASSWORD …) 옆의 같은 접두 이름표 묶음(_HOST·_PORT·_USER·_NAME)

    DB 종류는 kind(값이 종류를 알려 줄 때), 아니면 접두(postgres·pg·redis), 같은 곳의 DB_CONNECTION=pgsql 같은 이름표나
    기본 포트에서 읽는다(모르면 {}).

    Returns:
        dict[str, str]: db_scheme·db_host·db_port·db_user·db_name, 못 읽으면 {}
    """
    label = _PASS_LABEL.search(view[max(0, start - 96):start])
    if not label:
        return {}
    prefix = label.group(1).lower()
    window = view[max(0, start - WINDOW):end + WINDOW]

    def value(names: bytes, shape: bytes) -> str:
        found = re.search(rb"(?i)(?<![A-Za-z0-9])" + re.escape(prefix) + rb"_?(?:" + names + rb")[\"']?\s*(?::=|[:=])\s*[\"'`]?("
                          + shape + rb")", window)
        return found.group(1).decode("ascii", "ignore") if found else ""

    host = value(rb"host(?:name)?|server|addr(?:ess)?", rb"[A-Za-z0-9.-]{1,253}")
    port = value(rb"port", rb"[0-9]{1,5}")
    dialect = _DIALECT.search(window)
    hint = dialect.group(1).lower() if dialect else b""
    # DB 종류: 이름표 접두, 같은 곳의 DB_CONNECTION=pgsql 같은 이름표, 기본 포트 차례로
    kind = kind or (_kind_of(prefix if prefix not in (b"db", b"database") else hint, port)
                    if (prefix not in (b"db", b"database") or hint) else _KIND_PORTS.get(port, ""))
    if not host or not kind:
        return {}
    return {k: v for k, v in (("db_scheme", kind), ("db_host", host), ("db_port", port),
                              ("db_user", value(rb"user(?:name)?", rb"[A-Za-z0-9_.@-]{1,128}")),
                              ("db_name", value(rb"name|database|db", rb"[A-Za-z0-9_.-]{1,128}"))) if v}


# PlanetScale 호스트 → DB 종류(Vitess는 MySQL, Postgres·Neki는 PostgreSQL). pscale_pw_ 비밀번호는 둘 다 쓴다
_PLANETSCALE_HOSTS = ((".connect.psdb.cloud", "mysql"), (".horizon.psdb.cloud", "postgresql"),
                      (".private-pg.psdb.cloud", "postgresql"), (".direct.psdb.cloud", "postgresql"))


def planetscale_password_parts(view: bytes, start: int, end: int, secret: str) -> dict[str, str]:
    """
    PlanetScale 비밀번호(pscale_pw_): 그 비밀번호가 든 접속 문자열, 아니면 같은 접두 이름표(DATABASE_HOST·DATABASE_USERNAME)의
    호스트·사용자. DB 종류는 호스트 모양으로 정한다(*.connect.psdb.cloud는 MySQL, *.horizon·private-pg·direct.psdb.cloud는
    PostgreSQL — 같은 접두 비밀번호를 둘 다 쓴다). 그 밖 호스트는 {}

    문서: https://planetscale.com/docs/vitess/connecting/connection-strings,
    https://planetscale.com/docs/postgres/connecting/quickstart
    """
    parts = connection_parts(view, start, end, secret) or password_db_parts(view, start, end, secret, kind="planetscale")
    host = parts.get("db_host", "").lower()
    kind = next((kind for suffix, kind in _PLANETSCALE_HOSTS if host.endswith(suffix)), "")
    return {**parts, "db_scheme": kind} if kind else {}


def discord_webhook_id(view: bytes, start: int, _end: int, _secret: str) -> dict[str, str]:
    """웹훅 토큰 바로 앞 URL 조각(``/api/webhooks/<ID>/``)의 웹훅 ID"""
    found = re.search(rb"/api/webhooks/([0-9]{17,20})/$", view[max(0, start - 64):start])
    return {"discord_webhook_id": found.group(1).decode()} if found else {}


# PKCS#12 비밀번호 이름표: 설정(Gradle·Spring·Java keystore·흔한 p12/pfx/인증서 이름)과 OpenSSL `-passout|-passin|-password pass:`
_P12_PASSWORD = re.compile(
    rb"(?i)(?<![A-Za-z0-9_])(?:(?:key[._-]?)?store[._-]?pass(?:word)?|key[._-]?pass(?:word)?|(?:p12|pkcs12|pfx|cert(?:ificate)?)"
    rb"[._-]?pass(?:word)?)[\"']?\]?(?:[ \t]*(?:=>|=|:)[ \t]*|[ \t]+)[\"'`]?([^\s\"'`]{1,128})"
    rb"|-pass(?:out|in|word)[ \t]+pass:([^\s\"'`]{1,128})")


def pkcs12_passwords(view: bytes, _start: int, _end: int, secret: str) -> dict[str, list[str]]:
    """같은 파일(1 MiB까지)의 PKCS#12 비밀번호 이름표 값, 서로 다른 것 둘까지 (사전 대입·추측은 하지 않는다)"""
    found: list[str] = []
    for match in _P12_PASSWORD.finditer(view[:WIDE_LIMIT]):
        value = (match.group(1) or match.group(2)).decode("utf-8", "ignore")
        if value and value != secret and value not in found:
            found.append(value)
            if len(found) == 2:
                break
    return {"pkcs12_passwords": found} if found else {}


def value_label(view: bytes, start: int, _end: int, _secret: str) -> dict[str, str]:
    """값 바로 앞의 이름표(대입 기호·따옴표 앞 이름, 소문자 — 예: coinbase_access_token)"""
    head = view[max(0, start - 96):start].rstrip(b"\"'` \t=:>,|?")
    label = re.split(rb"[^A-Za-z0-9_.-]", head)[-1][-64:]
    return {"value_label": label.decode("ascii").lower()} if label else {}


# 시간대 없는 시각을 읽는 가장 늦은 시간대(UTC−12): 어느 시간대의 값이어도 실제보다 일찍 만료로 보지 않는다
_LATEST_ZONE = timezone(timedelta(hours=-12))


def cafe24_token_context(view: bytes, start: int, end: int, secret: str) -> dict[str, str]:
    """
    이 접근 토큰을 담은 Cafe24 토큰 응답 객체(access_token이 이 값)의 expires_at(Access Token 만료 시간)

    문서 예시는 시간대가 없다(``2021-03-01T14:00:00.000``) — 시간대가 문서에 없어 가장 늦은 시간대로 읽는다.
    근거: https://apidocs.cafe24.com/docs/guide/oauth2-authentication
    """
    value = flat_object(view, start, end, 4096, 16384)
    at = value.get("expires_at") if value is not None and value.get("access_token") == secret else None
    if not isinstance(at, str) or len(at) > 64:
        return {}
    try:
        ends = datetime.fromisoformat(at.strip())
    except ValueError:
        return {}
    return {"cafe24_expires_at": (ends if ends.tzinfo else ends.replace(tzinfo=_LATEST_ZONE)).isoformat()}


def value_continues(view: bytes, _start: int, end: int, _secret: str) -> dict[str, str]:
    """값 바로 뒤가 토큰 글자면(더 긴 토큰의 앞부분만 잡혔다 — 뒤 경계가 없는 규칙) {"value_continues": "1"}"""
    return {"value_continues": "1"} if re.match(rb"[A-Za-z0-9_.-]", view[end:end + 1]) else {}


_SCIM_URL = re.compile(rb"https://[A-Za-z0-9.:-]{1,260}(?:/[A-Za-z0-9._~-]{1,64}){0,3}?/api/scim/v2/groups/[A-Za-z0-9_.%/-]{1,512}")


def gitlab_scim_context(view: bytes, start: int, end: int, secret: str) -> dict[str, str]:
    """GitLab SCIM 토큰: 같은 소스의 그룹 SCIM 주소(서로 다른 값이 하나일 때만, 뒤의 /Users 등은 뗀다)와 값 뒤 이어짐"""
    urls = {re.split(rb"/(?:Users|Groups|ServiceProviderConfig|ResourceTypes|Schemas)\b", m.group(0))[0].rstrip(b"/")
            for m in _SCIM_URL.finditer(view[:WIDE_LIMIT])}
    found = {"gitlab_scim_url": urls.pop().decode("ascii")} if len(urls) == 1 else {}
    return {**found, **value_continues(view, start, end, secret)}


# Confluent 클러스터 REST 주소·클러스터 ID(모양만으로 그 값임이 분명하다)
_CONFLUENT_CLUSTER = {"confluent_rest": shape(r"pkc-[a-z0-9]{1,32}\.[a-z0-9-]{1,32}\.[a-z0-9]{1,16}\.confluent\.cloud"),
                      "confluent_cluster": shape(r"lkc-[a-z0-9]{1,32}")}
_TFE_HOST = re.compile(rb"(?i)(?:tfe_?hostname[\"']?[ \t]*[:=][ \t]*[\"']?|tfe_?address[\"']?[ \t]*[:=][ \t]*[\"']?https://"
                       rb"|(?<![A-Za-z0-9_])hostname[ \t]*=[ \t]*\"|(?<![A-Za-z0-9_])credentials[ \t]+\")([A-Za-z0-9.-]{1,253}(?::[0-9]{1,5})?)")
_HCP_TERRAFORM = {"app.terraform.io", "app.eu.terraform.io"}


def tfe_host(view: bytes, start: int, end: int, _secret: str) -> dict[str, str]:
    """
    Terraform 토큰 옆의 Terraform Enterprise 호스트(TFE_HOSTNAME·TFE_ADDRESS, cloud 블록 hostname, CLI credentials "<호스트>" 블록) —
    HCP Terraform이 아닌 서로 다른 호스트가 하나일 때만 company_url로
    """
    around = view[max(0, start - WINDOW):end + WINDOW]
    hosts = {m.group(1).decode("ascii").lower() for m in _TFE_HOST.finditer(around)} - _HCP_TERRAFORM
    return {"company_url": "https://" + hosts.pop()} if len(hosts) == 1 else {}


_EKS_CLUSTER = re.compile(rb"(?:--cluster-(?:name|id)[\s\"',=\-]{1,16}|(?<![A-Za-z0-9_])cluster[_-]?(?:name|id)[\"']?[ \t]*[:=][ \t]*[\"']?"
                          rb"|arn:aws[a-z-]{0,16}:eks:[a-z0-9-]{1,32}:[0-9]{12}:cluster/)([A-Za-z0-9][A-Za-z0-9_-]{0,99})(?![A-Za-z0-9_-])")


def eks_cluster(view: bytes, start: int, end: int, _secret: str) -> dict[str, str]:
    """EKS 토큰 옆의 클러스터 이름(aws eks get-token --cluster-name, aws-iam-authenticator -i·cluster_id, 클러스터 ARN) — 하나일 때만"""
    around = view[max(0, start - WINDOW):end + WINDOW]
    names = {m.group(1).decode("ascii") for m in _EKS_CLUSTER.finditer(around)}
    return {"eks_cluster": names.pop()} if len(names) == 1 else {}


_CURL_HEADER = re.compile(rb"(?i)((?:proxy-)?authorization|x-(?:[a-z]+-)?(?:api-?)?(?:key|token)|(?:api-?)?(?:key|token))"
                          rb"[ \t]{0,5}:[ \t]{0,5}((?:basic|bearer|token|api-token)[ \t]+)?$")
_CURL_URL = re.compile(rb"""(?<![A-Za-z0-9])https?://[^\s"'`<>\\]{1,2048}""")


def _curl_url(view: bytes, start: int, end: int) -> str:
    """값이 든 curl 명령(앞쪽 2 KiB 안의 마지막 curl부터, 줄 이음(역슬래시) 없는 줄 끝까지)의 URL — 서로 다른 것이 하나일 때만, 아니면 빈 문자열"""
    begin = view.rfind(b"curl", max(0, start - WINDOW), start)
    if begin < 0 or not re.match(rb"curl\b", view[begin:begin + 5]):
        return ""
    stop = end
    for _ in range(8):   # 줄 이음(\)은 여덟 줄까지
        stop = view.find(b"\n", stop)
        if stop == -1 or not view[:stop].rstrip(b"\r").endswith(b"\\"):
            break
        stop += 1
    command = view[begin:len(view) if stop == -1 else stop]
    urls = {m.group(0).rstrip(b".,;)").decode("ascii", "ignore") for m in _CURL_URL.finditer(command)}
    return urls.pop() if len(urls) == 1 else ""


def curl_request(view: bytes, start: int, end: int, _secret: str) -> dict[str, str]:
    """
    값이 든 curl 명령의 URL(서로 다른 것이 하나일 때만)과 값 바로 앞 머리글(이름과 Basic·Bearer 같은 방식 낱말 그대로).
    curl 명령 안이 아니면 {}
    """
    header = _CURL_HEADER.search(view[max(0, start - 64):start])
    url = _curl_url(view, start, end) if header else ""
    if not url:
        return {}
    return {"curl_url": url, "curl_header_name": header.group(1).decode("ascii"),
            "curl_header_prefix": (header.group(2) or b"").decode("ascii")}


# curl 서버 로그인 -u·--user(묶은 짧은 옵션 -su 포함) 바로 뒤. -U·--proxy-user는 프록시 로그인이라 잡지 않는다.
# 값이 비밀번호만이면(idpw 규칙) 앞의 "사용자:"를 함께 읽는다
_CURL_USER_FLAG = re.compile(rb"(?<![A-Za-z0-9-])(?:-[A-Za-z]{0,11}u[ \t]*|--user(?:[ \t]+|=))[\"']?"
                             rb"(?:([^\s:\"'`$\\;|&<>]{1,128}):)?$")


def curl_user_request(view: bytes, start: int, end: int, _secret: str) -> dict[str, str]:
    """
    curl -u·--user 값(서버 로그인): 같은 curl 명령의 URL(하나일 때만)과, 값이 비밀번호만이면 그 앞의 사용자 이름. 아니면 {}

    근거: https://curl.se/docs/manpage.html#-u (-u user:password, 기본 인증 방식은 Basic)
    """
    flag = _CURL_USER_FLAG.search(view[max(0, start - 192):start])
    url = _curl_url(view, start, end) if flag else ""
    if not url:
        return {}
    return {"curl_url": url, **({"curl_user": flag.group(1).decode("utf-8", "ignore")} if flag.group(1) else {})}


# 위치 인자 로그인 호출(받는쪽.login("사용자", "비밀번호"))의 받는 쪽: 같은 파일의 표준 라이브러리 FTP·SMTP 연결(호스트는 따옴표 리터럴)
_LOGIN_CALL = re.compile(rb"(?<![A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_]{0,63})\.login\([ \t]*[\"']([^\"'\r\n]{1,64})[\"'][ \t]*,[ \t]*[\"']$")
_LOGIN_TARGET = (rb"(?:(ftplib|smtplib)\.)?(FTP_TLS|FTP|SMTP_SSL|SMTP)\([ \t]*(?:host[ \t]*=[ \t]*)?[\"']([A-Za-z0-9.-]{1,253})[\"']"
                 rb"(?:[ \t]*,[ \t]*(?:port[ \t]*=[ \t]*)?([0-9]{1,5}))?")


def login_call_target(view: bytes, start: int, _end: int, _secret: str) -> dict[str, str]:
    """
    받는쪽.login("사용자", "비밀번호")의 받는 쪽 프로토콜·호스트: 앞쪽 2 KiB 안에서 그 이름에 마지막으로 넣은(받는쪽 = …, with … as 받는쪽)
    ftplib.FTP·FTP_TLS·smtplib.SMTP·SMTP_SSL 연결(그 모듈 이름이 파일에 있어야 한다 — from ftplib import FTP도 받는다). 아니면 {}
    """
    call = _LOGIN_CALL.search(view[max(0, start - 160):start])
    if not call:
        return {}
    name = re.escape(call.group(1))
    before = view[max(0, start - WINDOW):start]
    bound = [m for pattern in (rb"(?<![A-Za-z0-9_])" + name + rb"[ \t]*=[ \t]*" + _LOGIN_TARGET,
                               rb"(?<![A-Za-z0-9_])" + _LOGIN_TARGET + rb"[^\r\n)]{0,128}\)[ \t]*as[ \t]+" + name + rb"(?![A-Za-z0-9_])")
             for m in re.finditer(pattern, before)]
    if not bound:
        return {}
    last = max(bound, key=lambda m: m.start())
    module = b"ftplib" if last.group(2).startswith(b"FTP") else b"smtplib"
    if (last.group(1) or module) != module or module not in view[:WIDE_LIMIT]:
        return {}
    return {"login_kind": last.group(2).decode().lower(), "login_host": last.group(3).decode().lower(),
            "login_port": (last.group(4) or b"").decode(), "login_user": call.group(2).decode("utf-8", "ignore")}


def generic_password_context(view: bytes, start: int, end: int, secret: str) -> dict[str, str]:
    """형식 없는 비밀번호 후보: DB 이름표 묶음, curl -u 명령의 URL·사용자, .login 호출의 FTP·SMTP 받는 쪽(맞는 것만 채운다)"""
    return {**password_db_parts(view, start, end, secret), **curl_user_request(view, start, end, secret),
            **login_call_target(view, start, end, secret)}


def _xml_name(name: str) -> str:
    """XML 요소 이름의 _xHHHH_ 표기를 글자로(nuget.config는 소스 이름의 공백을 _x0020_으로 적는다)"""
    return re.sub(r"_x([0-9A-Fa-f]{4})_", lambda m: chr(int(m.group(1), 16)), name)


_NUGET_CLEAR = re.compile(rb"(?i)<add\s+key=\"cleartextpassword\"\s*value=\"$")
_NUGET_ELEMENT = re.compile(rb"<([A-Za-z_][A-Za-z0-9_.-]{0,127})>")
_NUGET_USER = re.compile(rb"(?i)<add\s+key=\"username\"\s*value=\"([^\"%]{1,256})\"")


def nuget_source(view: bytes, start: int, end: int, _secret: str) -> dict[str, str]:
    """
    nuget.config ClearTextPassword: 감싼 소스 이름 요소(packageSourceCredentials 아래)의 Username과 packageSources의 같은 이름 주소.
    Password(암호화 — 그 PC·사용자만 풀 수 있다)는 쓸 수 없어 {}

    근거: https://learn.microsoft.com/en-us/nuget/reference/nuget-config-file#packagesourcecredentials
    """
    if not _NUGET_CLEAR.search(view[max(0, start - 64):start]):
        return {}
    opened = [m for m in _NUGET_ELEMENT.finditer(view[max(0, start - WINDOW):start]) if m.group(1) != b"packageSourceCredentials"]
    if not opened:
        return {}
    tag = opened[-1].group(1)
    close = view.find(b"</" + tag + b">", end, end + WINDOW)
    if close < 0:
        return {}
    users = {m.group(1) for m in _NUGET_USER.finditer(view[max(0, start - WINDOW):start][opened[-1].end():] + view[end:close])}
    name = re.escape(_xml_name(tag.decode("ascii")).encode())
    urls = {m.group(1) for m in re.finditer(rb"(?i)<add\s+key=\"" + name + rb"\"\s*value=\"(https?://[^\"\s]{1,1024})\"", view[:WIDE_LIMIT])}
    if len(users) != 1 or len(urls) != 1:
        return {}
    return {"nuget_user": users.pop().decode("utf-8", "ignore"), "nuget_url": urls.pop().decode("ascii", "ignore")}


# Terraform provider 블록(DB 로그인 자원): provider 이름 → DB 종류
_TF_PROVIDER = re.compile(rb"(?m)^[ \t]*provider[ \t]+\"(postgresql|mysql)\"[ \t]*\{")
_TF_ATTR = re.compile(rb"(?m)^[ \t]*(host|port|username|database|endpoint)[ \t]*=[ \t]*\"?([A-Za-z0-9_.@:-]{1,253})\"?[ \t]*$")


def terraform_db_provider(view: bytes, start: int, end: int, _secret: str) -> dict[str, str]:
    """
    Terraform provider "postgresql"·"mysql" 블록 안의 password: 같은 블록의 host·port·username·database(PostgreSQL) 또는
    endpoint "호스트:포트"·username(MySQL). 블록 밖이거나 값이 하나가 아니면 {}

    근거: https://raw.githubusercontent.com/cyrilgdn/terraform-provider-postgresql/main/website/docs/index.html.markdown, https://raw.githubusercontent.com/petoju/terraform-provider-mysql/master/website/docs/index.html.markdown
    """
    blocks = list(_TF_PROVIDER.finditer(view[max(0, start - WINDOW):start]))
    if not blocks:
        return {}
    begin = max(0, start - WINDOW) + blocks[-1].start()
    depth, stop = 0, -1
    for at in range(begin, min(len(view), begin + 2 * WINDOW)):
        depth += {123: 1, 125: -1}.get(view[at], 0)
        if depth == 0 and view[at] == 125:
            stop = at
            break
    if stop < end:
        return {}
    attrs: dict[bytes, set[bytes]] = {}
    for m in _TF_ATTR.finditer(view[begin:stop]):
        attrs.setdefault(m.group(1), set()).add(m.group(2))
    if any(len(values) > 1 for values in attrs.values()):
        return {}
    kind = blocks[-1].group(1).decode()
    one = {k.decode(): v.pop().decode("ascii", "ignore") for k, v in attrs.items()}
    if kind == "mysql":
        endpoint = one.get("endpoint", "")
        host, _, port = endpoint.rpartition(":") if ":" in endpoint else (endpoint, "", "")
    else:
        host, port = one.get("host", ""), one.get("port", "")
    found = {"db_scheme": kind, "db_host": host, "db_port": port if port.isdigit() else "", "db_user": one.get("username", ""),
             "db_name": one.get("database", "") if kind == "postgresql" else ""}
    return {k: v for k, v in found.items() if v} if host else {}


def k8s_tls_not_after(view: bytes, start: int, end: int, _secret: str) -> dict[str, str]:
    """
    Kubernetes Secret 문서(--- 사이)가 type kubernetes.io/tls면 같은 문서 data의 tls.crt(base64 PEM)의 notAfter(UTC ISO).
    아니거나 읽지 못하면 {}

    근거: https://raw.githubusercontent.com/kubernetes/website/main/content/en/docs/concepts/configuration/secret.md (TLS Secrets)
    """
    head = view.rfind(b"\n---", 0, start)
    tail = view.find(b"\n---", end)
    doc = view[head + 1 if head >= 0 else 0:tail if tail >= 0 else len(view)][:1 << 16]
    if not re.search(rb"(?m)^type:[ \t]*[\"']?kubernetes\.io/tls[\"']?[ \t]*$", doc):
        return {}
    certs = set(re.findall(rb"(?m)^[ \t]+tls\.crt:[ \t]*[\"']?([A-Za-z0-9+/]{16,60000}={0,2})[\"']?[ \t]*$", doc))
    if len(certs) != 1:
        return {}
    import base64
    import binascii

    from cryptography import x509
    try:
        cert = x509.load_pem_x509_certificate(base64.b64decode(certs.pop(), validate=True))
    except (ValueError, binascii.Error):
        logger.debug("k8s_tls_not_after: certificate unreadable", exc_info=True, extra=STACK_ONLY)
        return {}
    return {"k8s_tls_not_after": cert.not_valid_after_utc.isoformat()}
_AWS_SECRET_LABEL = r"(?:aws_?)?secret_?access_?key(?:_?id)?|aws_?secret(?:_?key)?|secretaccesskey"
_AWS_SECRET_SHAPE = r"[A-Za-z0-9/+]{40}"
# AWS 이름표 뒤의 값, 또는 Kubernetes·Compose 환경 목록의 이름·값 두 줄(``- name: AWS_SECRET_ACCESS_KEY`` 다음 줄 ``value: …``)
_AWS_SECRET_NAMED = Wide(re.compile(
    part(_AWS_SECRET_LABEL, _AWS_SECRET_SHAPE).pattern + rb"|(?<![A-Za-z0-9])(?i:name)[\"']?[ \t]*:[ \t]*[\"']?(?i:"
    + _AWS_SECRET_LABEL.encode() + rb")[\"']?[ \t]*\r?\n[ \t]*(?i:value)[\"']?[ \t]*:[ \t]*[\"']?("
    + _AWS_SECRET_SHAPE.encode() + rb")(?![A-Za-z0-9_-])"))
_AWS_SECRET_PAIR = paired({"aws_secret": _AWS_SECRET_NAMED})
# S3 호환 저장소 설정(``accessKey``·``secretKey``)의 흔한 이름표: 키 가까이에서만
_AWS_SECRET_NEAR = paired({"aws_secret": part(r"secret_?key", _AWS_SECRET_SHAPE)})


def aws_secret_pair(view: bytes, start: int, end: int, secret: str) -> dict[str, str]:
    """AWS 키 ID의 짝 비밀 키: AWS 이름표(같은 소스 전체)가 하나도 없을 때만 흔한 secretKey 이름표를 키 가까이에서 찾는다"""
    if _AWS_SECRET_NAMED.pattern.search(view[:WIDE_LIMIT]):
        return _AWS_SECRET_PAIR(view, start, end, secret)
    return _AWS_SECRET_NEAR(view, start, end, secret)


EMAIL = _EMAIL
_AWS_REGION = rb"(?:us|eu|ap|sa|ca|me|af|il|mx|cn)-(?:gov-)?[a-z]{2,16}-[0-9]"
_NHN_HOST = shape(r"(?:sms|email)\.api\.nhncloudservice\.com")
CONTEXTS = {
    # Alibaba: AccessKey ID(LTAI…) — 공식 SDK ALIBABA_CLOUD_ACCESS_KEY_ID
    "ALIBABA_SECRET_KEY": paired({"alibaba_key_id": part(r"[a-z_]*access_?key_?id|accesskeyid|alibaba[a-z_]*id",
                                                         r"LTAI[A-Za-z0-9]{12,30}", wide=True)}),
    # Tencent: SecretId(AKID…) — 공식 SDK TENCENTCLOUD_SECRET_ID
    "TENCENT_CLOUD_SECRET_KEY": paired({"tencent_secret_id": part(r"[a-z_]*secret_?id|secretid", r"AKID[A-Za-z0-9]{10,64}", wide=True)}),
    # Cloudflare 전역 키: 계정 이메일 — Wrangler CLOUDFLARE_EMAIL
    "CLOUDFLARE_GLOBAL_API_KEY": paired({"cloudflare_email": part(r"cloudflare_?(?:api_?)?email|cf_?(?:api_?)?email|x-auth-email|email",
                                                                  _EMAIL)}),
    # Algolia: Application ID — CLI ALGOLIA_APPLICATION_ID
    "ALGOLIA_API_KEY": paired({"algolia_app_id": part(r"algolia_?app(?:lication)?_?id|app_?id|appid|x-algolia-application-id",
                                                      r"[A-Za-z0-9]{6,16}")}),
    # ClickHouse Cloud: key ID — Terraform CLICKHOUSE_CLOUD_API_KEY(옛 CLICKHOUSE_TOKEN_KEY)
    "CLICKHOUSE_CLOUD_API_SECRET_KEY": paired({"clickhouse_key_id": part(r"clickhouse_?(?:cloud_?)?api_?key(?:_?id)?|clickhouse_?token_?key|token_?key|key_?id",
                                                                         r"[A-Za-z0-9]{16,40}")}),
    # Confluent Cloud: API key — Terraform CONFLUENT_CLOUD_API_KEY
    "CONFLUENT_SECRET_KEY": paired({"confluent_key": part(r"confluent_?(?:cloud_?)?api_?key|sasl\.username|api_?key",
                                                          r"[A-Za-z0-9]{16}")}, _CONFLUENT_CLUSTER),
    # Contentful: space ID
    "CONTENTFUL_DELIVERY_API_TOKEN": paired({"contentful_space": part(r"contentful_?space_?id|space_?id|space", r"[a-z0-9]{8,32}")}),
    # 채널톡: access key와 secret(둘 다 규칙이 잡는다)
    "CHANNEL_TALK_ACCESS_SECRET": paired({"channel_access_key": part(r"channel_?(?:talk_?)?access_?key|x-access-key",
                                                                     r"[A-Za-z0-9]{8,64}")}),
    # Zendesk: 서브도메인과 이메일
    "ZENDESK_SECRET_KEY": paired({"zendesk_subdomain": part(r"zendesk_?subdomain|zendesk_?domain|subdomain", r"[a-z0-9][a-z0-9-]{0,62}"),
                                  "zendesk_email": part(r"zendesk_?(?:email|user(?:name)?)|email", _EMAIL)}),
    # PlanetScale 서비스 토큰 ID — CLI PLANETSCALE_SERVICE_TOKEN_ID
    "PLANETSCALE_API_TOKEN": paired({}, {"planetscale_token_id": part(r"planetscale_?service_?token_?id|service_?token_?id",
                                                                      r"[a-z0-9]{8,32}")}),
    # Twilio: API key secret과 Account SID — 공식 예제 TWILIO_API_SECRET·TWILIO_ACCOUNT_SID
    "TWILIO_API_KEY": paired({"twilio_secret": part(r"twilio_?api_?secret|api_?secret", r"[A-Za-z0-9]{32}"),
                              "twilio_account": part(r"twilio_?account_?sid|account_?sid", r"AC[0-9a-fA-F]{32}")}),
    # Datadog 앱 키: API 키(필수)와 사이트(선택) — DD_API_KEY·DD_SITE
    "DATADOG_ACCESS_TOKEN": paired({"datadog_api_key": part(r"(?:dd|datadog)_?api_?key|dd-api-key", r"[A-Za-z0-9]{32}")},
                                   {"datadog_site": part(r"dd_?site|datadog_?site", r"[a-z0-9.]{9,24}")}),
    # Datadog API 키 단독: 사이트(선택)
    "DATADOG_API_KEY": paired({}, {"datadog_site": part(r"dd_?site|datadog_?site", r"[a-z0-9.]{9,24}")}),
    # Sumo Logic: access ID(필수)와 배포 지역(선택) — Terraform SUMOLOGIC_ACCESSID·SUMOLOGIC_ENVIRONMENT
    "SUMOLOGIC_ACCESS_TOKEN": paired({"sumo_access_id": part(r"sumo(?:logic)?_?access_?id|access_?id", r"su[A-Za-z0-9]{12}")},
                                     {"sumo_region": part(r"sumo(?:logic)?_?(?:environment|deployment|region)", r"[a-z0-9]{2,4}")}),
    # Etsy: keystring에 붙일 shared secret
    "ETSY_ACCESS_TOKEN": paired({"etsy_secret": part(r"etsy_?(?:shared_?|api_?|client_?)?secret|shared_?secret", r"[a-z0-9]{8,64}")}),
    "DISCORD_WEBHOOK_TOKEN": discord_webhook_id,
    # SES SMTP 비밀번호: SMTP 사용자 이름(IAM 키 ID)과 SES SMTP 호스트(지역) — 호스트는 이름표 없이 모양으로
    "AWS_SES_SMTP_CREDENTIAL": paired({"ses_smtp_user": part(r"(?:smtp|ses|mail)_?user(?:_?name)?|username|user", r"AKIA[A-Z0-9]{16}"),
                                       "ses_smtp_host": shape(r"email-smtp\.[a-z0-9-]{6,24}\.amazonaws\.com")}),
    # --- 가짜 코드로 client secret 판정(짝 client id), 벤더 도메인 짝, client_credentials 짝
    "GITHUB_CLIENT_SECRET": paired({"github_client_id": part(r"github_?(?:oauth_?)?(?:app_?)?client_?id|client_?id",
                                                             r"Iv1\.[0-9a-f]{16}|Iv23[A-Za-z0-9]{16}|Ov23[A-Za-z0-9]{16}|[0-9a-f]{20}")}),
    "GOOGLE_OAUTH_CLIENT_SECRET": paired({"google_client_id": shape(r"[0-9]{6,20}-[a-z0-9]{32}\.apps\.googleusercontent\.com")}),
    "KAKAO_OAUTH_CLIENT_SECRET": paired({"kakao_client_id": part(r"kakao_?(?:rest_?)?(?:api_?)?(?:key|client_?id)|client_?id|rest_?api_?key",
                                                                 r"[0-9a-f]{32}")}),
    "FACEBOOK_SECRET": paired({"facebook_app_id": part(r"(?:facebook|fb)_?app_?id|app_?id", r"[0-9]{15,16}")}),
    "DROPBOX_API_TOKEN": paired({"dropbox_app_secret": part(r"dropbox_?app_?secret|app_?secret", r"[a-z0-9]{15}")}),
    "DYNATRACE_API_TOKEN": paired({"dynatrace_env": shape(r"[a-z0-9]{8}\.(?:live|apps)\.dynatrace\.com")}),
    **dict.fromkeys(("SENDBIRD_ACCESS_TOKEN", "SENDBIRD_API_TOKEN"), paired({"sendbird_app_id": either(
        part(r"sendbird_?app_?id|app_?id|application_?id", _GUID), re.compile(rb"api-(" + _GUID.encode() + rb")\.sendbird\.com"))})),
    "PLAYFAB_SECRET_KEY": paired({"playfab_title": either(part(r"playfab_?title_?id|title_?id", r"[A-Za-z0-9]{4,6}"),
                                                           re.compile(rb"(?<![A-Za-z0-9])([A-Za-z0-9]{4,6})\.playfabapi\.com"))}),
    **dict.fromkeys(("SHOPIFY_ACCESS_TOKEN", "SHOPIFY_CUSTOM_ACCESS_TOKEN", "SHOPIFY_PRIVATE_APP_ACCESS_TOKEN"),
                    paired({"shopify_shop": shape(r"[a-z0-9][a-z0-9-]{0,60}\.myshopify\.com")})),
    "OKTA_ACCESS_TOKEN": paired({"okta_org": shape(r"[a-z0-9][a-z0-9-]{0,62}\.(?:okta|oktapreview|okta-emea)\.com")}),
    "DATABRICKS_API_TOKEN": paired({"databricks_host": shape(
        r"[a-z0-9][a-z0-9-]{0,62}\.cloud\.databricks\.com|adb-[0-9]{6,20}\.[0-9]{1,3}\.azuredatabricks\.net|[0-9]{6,20}\.[0-9]\.gcp\.databricks\.com")}),
    **dict.fromkeys(("JFROG_API_KEY", "JFROG_IDENTITY_TOKEN", "ARTIFACTORY_API_KEY", "ARTIFACTORY_REFERENCE_TOKEN"),
                    paired({"jfrog_host": shape(r"[a-z0-9][a-z0-9-]{0,62}\.jfrog\.io")})),
    **dict.fromkeys(("GRAFANA_API_KEY", "GRAFANA_SERVICE_ACCOUNT_TOKEN"),
                    paired({"grafana_stack": shape(r"[a-z0-9][a-z0-9-]{0,62}\.grafana\.net")})),
    "ASANA_CLIENT_SECRET": paired({"asana_client_id": part(r"asana_?client_?id|client_?id", r"[0-9]{16}")}),
    "LINEAR_CLIENT_SECRET": paired({"linear_client_id": part(r"linear_?client_?id|client_?id", r"[a-f0-9]{32}")}),
    "LINKEDIN_CLIENT_SECRET": paired({"linkedin_client_id": part(r"linkedin_?client_?id|client_?id", r"[a-z0-9]{12,16}")}),
    "SLACK_SESSION_TOKEN": paired({"slack_d_cookie": shape(r"xoxd-[A-Za-z0-9%/+=_-]{20,400}")}),
    "ADOBE_CLIENT_SECRET": paired({"adobe_client_id": part(r"adobe_?(?:api_?)?(?:client_?id|key)|client_?id|api_?key", r"[a-f0-9]{32}")}),
    "BITBUCKET_CLIENT_SECRET": paired({"bitbucket_key": part(r"bitbucket_?(?:oauth_?)?(?:client_?id|key)|client_?id|oauth_?key",
                                                             r"[A-Za-z0-9]{18}")}),
    "DISCORD_CLIENT_SECRET": paired({"discord_client_id": part(r"discord_?(?:client|app(?:lication)?)_?id|client_?id", r"[0-9]{17,20}")}),
    "INTRA42_CLIENT_SECRET": paired({"intra42_uid": shape(r"u-s4t2ud-[a-f0-9]{64}")}),
    "EPIC_EOS_CLIENT_SECRET": paired({"epic_client_id": part(r"(?:eos_?|epic_?)?client_?id", r"[A-Za-z0-9]{20,40}")}),
    "BAIDU_AI_SECRET_KEY": paired({"baidu_api_key": part(r"client_id|baidu_?(?:ai_?)?api_?key|qianfan_?(?:ak|api_?key)|api_?key|ak",
                                                         r"[A-Za-z0-9]{24}")}),
    "PORTONE_V1_API_SECRET": paired({"portone_imp_key": part(r"imp_?key|portone_?(?:v1_?)?(?:api_?)?key|iamport_?(?:api_?)?key",
                                                             r"[0-9]{10,20}")}),
    # --- 따로 잡힌 키-값의 짝(같은 소스 전체): AWS 비밀 키만 ↔ 키 ID, 식별자 규칙 ↔ 그 서비스의 비밀
    "AWS_SECRET_ACCESS_KEY": paired({"aws_key_id": shape(r"(?:AKIA|ASIA)[A-Z0-9]{16}")}),
    **dict.fromkeys(("AWS_ACCESS_KEY_ID", "AWS_ACCESS_TOKEN_IDENTIFIER"), aws_secret_pair),
    "ALIBABA_ACCESS_KEY_ID_IDENTIFIER": paired({"alibaba_secret": part(
        r"(?:alibaba|aliyun|alicloud)[a-z_]*secret|access_?key_?secret|accesskeysecret", r"[A-Za-z0-9]{30}", wide=True)}),
    "NCP_IAM_ACCESS_KEY_ID": paired({"ncp_secret": part(r"(?:ncp|ncloud)_?(?:iam_?)?(?:secret_?key|key_?secret)|secretkey|keysecret",
                                                        r"[A-Za-z0-9_]{16,64}")}),
    "SOLAPI_API_KEY": paired({"solapi_secret": part(r"(?:solapi|coolsms)_?api_?secret|api_?secret", r"[A-Z0-9]{20,64}")}),
    "KUCOIN_ACCESS_TOKEN": paired({"kucoin_secret": part(r"kucoin_?(?:api_?)?secret|kc_?api_?secret|api_?secret", _GUID),
                                   "kucoin_passphrase": part(r"kucoin_?(?:api_?)?passphrase|kc_?api_?passphrase|passphrase",
                                                             r"[A-Za-z0-9!@#$%^&*._-]{6,64}")}),
    "CONFLUENT_ACCESS_TOKEN": paired({"confluent_secret": part(r"confluent_?(?:cloud_?)?api_?secret|sasl\.password|api_?secret",
                                                               r"[A-Za-z0-9]{64}")}, _CONFLUENT_CLUSTER),
    # 자체 설치판이 있는 SaaS 키: 같은 파일의 그 서비스 주소(SENTRY_URL·DSN, TFE 호스트) — 회사가 등록한 허용 주소일 때만 쓰인다
    **dict.fromkeys(("SENTRY_USER_TOKEN", "SENTRY_ACCESS_TOKEN"), paired({}, {"company_url": part(
        r"sentry_?(?:url|dsn)|dsn", r"https://(?:[0-9a-f]{32}(?::[0-9a-f]{32})?@)?[A-Za-z0-9.-]{1,253}(?::[0-9]{1,5})?"
        r"(?:/[A-Za-z0-9._~-]{1,64}){0,4}/?", wide=True)})),
    "HASHICORP_TF_API_TOKEN": tfe_host,
    # curl 머리글·Bearer 값: 같은 curl 명령의 URL과 머리글(회사가 등록한 허용 주소일 때만 쓰인다)
    **dict.fromkeys(("CURL_AUTH_HEADER", "HTTP_BEARER_TOKEN", "BEARER_TOKEN"), curl_request),
    # EKS 토큰: 같은 파일(kubeconfig)의 클러스터 이름(서명된 x-k8s-aws-id 머리글 값)
    "AWS_EKS_AUTH_TOKEN": eks_cluster,
    "SUMOLOGIC_ACCESS_ID_IDENTIFIER": paired({"sumo_key": part(r"sumo(?:logic)?_?access_?key|access_?key", r"[A-Za-z0-9]{64}")},
                                             {"sumo_region": part(r"sumo(?:logic)?_?(?:environment|deployment|region)", r"[a-z0-9]{2,4}")}),
    "CHANNEL_TALK_ACCESS_KEY": paired({"channel_secret": part(r"channel_?(?:talk_?)?access_?secret|x-access-secret", r"[A-Za-z0-9]{8,64}")}),
    "NAVER_CLIENT_ID": paired({"naver_secret": part(r"naver_?(?:developers_?)?client_?secret|x-naver-client-secret",
                                                    r"[A-Za-z0-9_-]{8,128}")}),
    "PLAID_CLIENT_ID_IDENTIFIER": paired({"plaid_secret": part(r"plaid_?secret(?:_?key)?|secret", r"[a-z0-9]{30}")},
                                         {"plaid_env": part(r"plaid_?env", r"sandbox|production")}),
    "SENDBIRD_ACCESS_ID_IDENTIFIER": paired({"sendbird_token": part(r"sendbird_?(?:master_?)?(?:api_?)?token|(?:master_?)?api_?token",
                                                                    r"[A-Za-z0-9]{40}")}),
    "PORTONE_V1_API_KEY": paired({"portone_imp_secret": part(r"imp_?secret|portone_?(?:v1_?)?(?:api_?)?secret|iamport_?(?:api_?)?secret",
                                                             r"[A-Za-z0-9]{20,128}")}),
    "DISCORD_CLIENT_ID_IDENTIFIER": paired({"discord_secret": part(r"discord_?client_?secret|client_?secret", r"[A-Za-z0-9=_-]{32}")}),
    "ADOBE_CLIENT_ID_IDENTIFIER": paired({"adobe_secret": part(r"adobe_?(?:api_?)?client_?secret|client_?secret", r"p8e-[A-Za-z0-9_-]{32}")}),
    "BITBUCKET_CLIENT_ID_IDENTIFIER": paired({"bitbucket_secret": part(r"bitbucket_?(?:oauth_?)?(?:client_?)?secret|client_?secret|oauth_?secret",
                                                                       r"[A-Za-z0-9=_-]{32,64}")}),
    "LINKEDIN_CLIENT_ID_IDENTIFIER": paired({"linkedin_secret": part(r"linkedin_?client_?secret|client_?secret", r"[A-Za-z0-9]{16}")}),
    "ASANA_CLIENT_ID_IDENTIFIER": paired({"asana_secret": part(r"asana_?client_?secret|client_?secret", r"[a-z0-9]{32}")}),
    # --- 회사 서버 주소(같은 파일의 공식 이름표 — 허용 주소 안일 때만 검증기가 보낸다)
    **dict.fromkeys(("VAULT_BATCH_TOKEN", "VAULT_SERVICE_TOKEN"), paired({"company_url": part(r"vault_?addr(?:ess)?|vault_?url", _URL, wide=True)})),
    "MATTERMOST_ACCESS_TOKEN": paired({"company_url": part(r"mattermost_?(?:server_?|site_?)?url|mm_?(?:server_?)?url", _URL, wide=True)}),
    "DRONECI_ACCESS_TOKEN": paired({"company_url": part(r"drone_?(?:server|url|host)", _URL, wide=True)}),
    "OCTOPUS_DEPLOY_API_KEY": paired({"company_url": part(r"octopus_?(?:cli_?)?(?:server_?)?(?:url|host)", _URL, wide=True)}),
    "OPENSHIFT_USER_TOKEN": paired({"company_url": part(r"openshift_?(?:server|url|api(?:_?url)?)|--server|server", _URL)}),
    "SONAR_API_TOKEN": paired({}, {"company_url": part(r"sonar_?host_?url|sonar\.host\.url", _URL, wide=True)}),
    "GITHUB_GHES_MANAGEMENT_PASSWORD": paired({"company_url": part(r"ghes_?(?:url|host)|github_?(?:enterprise_?)?(?:url|host)|ghe_?(?:url|host)",
                                                                   _URL, wide=True)}),
    "DB_CONNECTION_STRING": connection_parts,
    "DATABASE_PASSWORD": connection_parts,
    # 같은 파일의 DB_HOST·DB_USER 같은 이름표 묶음(비밀번호 이름표와 같은 접두일 때만), curl -u 명령의 URL, .login 호출의 FTP·SMTP 받는 쪽
    "GENERIC_PASSWORD": generic_password_context,
    # 같은 명령·설정 파일·블록의 주소(회사가 등록한 허용 주소일 때만 쓰인다)
    "CURL_AUTH_USER": curl_user_request,
    "NUGET_CONFIG_PASSWORD": nuget_source,
    "HASHICORP_TF_PASSWORD": terraform_db_provider,
    "KUBERNETES_SECRET_YAML": k8s_tls_not_after,
    # Cognito refresh 토큰: 앱 클라이언트 ID(26자)와 사용자 풀 지역(규칙이 잡는 풀 ID·주소 안)
    "AWS_COGNITO_REFRESH_TOKEN": paired({
        "cognito_client_id": part(r"(?:cognito_?)?(?:app_?)?client_?id|user_?pool_?web_?client_?id|aws_user_pools_web_client_id",
                                  r"[a-z0-9]{26}"),
        "cognito_region": re.compile(rb"(?:cognito-idp\.|\.auth\.)(" + _AWS_REGION + rb")\.amazon|(?<![A-Za-z0-9-])("
                                     + _AWS_REGION + rb")_[A-Za-z0-9]{1,55}(?![A-Za-z0-9])")}),
    # Yandex 정적 키: 규칙이 잡는 40자 값이 비밀 키(공식 문서: 키 ID 25자·비밀 키 40자, 둘 다 YC로 시작) — 짝은 키 ID
    "YANDEX_AWS_ACCESS_TOKEN_IDENTIFIER": paired({"yandex_key_id": part(
        r"(?:aws_)?access_?key(?:_?id)?|key_?id|(?:yc|yandex)_?(?:storage_?|s3_?|static_?)?(?:access_?)?key_?id", r"YC[A-Za-z0-9_-]{23}")}),
    # Freemius(WordPress SDK 초기화 배열): 같은 배열의 제품 id·public_key
    "FREEMIUS_SECRET_KEY": paired({
        "freemius_id": re.compile(rb"[\"']id[\"'][ \t]*=>[ \t]*[\"']?([0-9]{1,12})(?![0-9])"),
        "freemius_public_key": re.compile(rb"[\"']public_key[\"'][ \t]*=>[ \t]*[\"'](pk_[A-Za-z0-9]{20,40})[\"']")}),
    "PLANETSCALE_PASSWORD": planetscale_password_parts,
    # --- 짝(필수 짝이 여럿이면 묶지 않는다)
    "AWS_SSO_CLIENT_SECRET": paired({"sso_client_id": part(r"client_?id", r"[A-Za-z0-9_-]{20,128}")},
                                    {"aws_region": part(r"region", r"[a-z]{2}(?:-gov)?-[a-z]{4,9}-[0-9]")}),
    "AWS_COGNITO_CLIENT_SECRET": paired({"cognito_client_id": part(r"(?:cognito_?)?(?:app_?)?client_?id|user_?pool_?web_?client_?id",
                                                                   r"[a-z0-9]{26}"),
                                         "cognito_domain": shape(r"[a-z0-9-]{1,63}\.auth\.[a-z0-9-]{4,20}\.amazoncognito\.com", wide=False)}),
    "GITLAB_OAUTH_APP_SECRET": paired({"gitlab_app_id": part(r"(?:gitlab_?)?(?:app(?:lication)?_?id|client_?id|uid)", r"[a-f0-9]{64}")}),
    "ONESIGNAL_API_KEY": paired({"onesignal_app_id": part(r"onesignal_?app_?id|app_?id", _GUID)}),
    "AWS_ECR_AUTHORIZATION_TOKEN": paired({"ecr_host": shape(r"[0-9]{12}\.dkr\.ecr(?:-fips)?\.[a-z0-9-]{4,20}\.amazonaws\.com(?:\.cn)?",
                                                             wide=False)}),
    "AWS_CODECOMMIT_PASSWORD": paired({"codecommit_user": part(r"(?:codecommit_?)?(?:git_?)?user(?:_?name)?",
                                                               r"[A-Za-z0-9+=,.@_-]{1,64}-at-[0-9]{12}"),
                                       "codecommit_repo": shape(r"https://git-codecommit\.[a-z0-9-]{4,20}\.amazonaws\.com/v1/repos/"
                                                                r"[A-Za-z0-9._-]{1,100}")}),
    "GITLAB_DEPLOY_TOKEN": paired({"gitlab_deploy_user": shape(r"gitlab\+deploy-token-[0-9]{1,12}", wide=False),
                                   "gitlab_project_url": shape(r"gitlab\.com/[A-Za-z0-9_.-]{1,255}(?:/[A-Za-z0-9_.-]{1,255}){1,8}", wide=False)}),
    "GITLAB_FEATURE_FLAG_CLIENT_TOKEN": paired({"gitlab_unleash_url": shape(r"https://gitlab\.com/api/v4/feature_flags/unleash/[0-9]{1,12}")}),
    "CAFE24_ACCESS_TOKEN": paired({"cafe24_mall": either(shape(r"[a-z0-9]{3,32}(?=\.cafe24api\.com)", wide=False),
                                                         part(r"cafe24_?mall_?id|mall_?id", r"[a-z0-9]{3,32}"))}),
    "LOOKER_CLIENT_ID_IDENTIFIER": paired({"looker_secret": part(r"looker_?client_?secret|client_?secret", r"[a-z0-9]{24}"),
                                           "looker_host": shape(r"[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63})?\.(?:cloud\.)?looker\.com")}),
    "LOOKER_CLIENT_SECRET": paired({"looker_client_id": part(r"looker_?client_?id|client_?id", r"[A-Za-z0-9]{20}"),
                                    "looker_host": shape(r"[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63})?\.(?:cloud\.)?looker\.com")}),
    "PLAID_API_TOKEN": paired({"plaid_client_id": part(r"plaid_?client_?id|client_?id", r"[a-f0-9]{24}"),
                               "plaid_secret": part(r"plaid_?secret(?:_?key)?|secret", r"[a-z0-9]{30}")}),
    "AGORA_CUSTOMER_SECRET": paired({"agora_customer_id": part(r"agora_?customer_?(?:id|key)|customer_?(?:id|key)", r"[A-Za-z0-9]{16,128}")}),
    "NAVER_CLOUD_API_KEY": paired({"naver_maps_key_id": part(r"x-ncp-apigw-api-key-id|ncp_?(?:api_?)?key_?id|ncp_?client_?id|"
                                                             r"naver_?maps?_?client_?id", r"[A-Za-z0-9]{8,64}")}),
    "NAVER_MAPS_CLIENT_ID": paired({"naver_maps_key": part(r"x-ncp-apigw-api-key|ncp_?(?:api_?)?key|ncp_?client_?secret|"
                                                           r"naver_?maps?_?client_?secret", r"[A-Za-z0-9]{16,128}")}),
    # Mailgun 웹훅 서명 키: 같은 파일의 private API 키
    "MAILGUN_SIGNING_KEY": paired({"mailgun_private_key": part(r"mailgun_?(?:private_?)?(?:api_?)?key|mailgun_?secret",
                                                               r"key-[a-f0-9]{32}|[a-f0-9]{32}-[a-f0-9]{8}-[a-f0-9]{8}", wide=True)}),
    "HUBSPOT_API_KEY": paired({"hubspot_app_id": part(r"hubspot_?app_?id|app_?id", r"[0-9]{3,12}")}),
    **dict.fromkeys(("SETTLEMINT_APPLICATION_ACCESS_TOKEN", "SETTLEMINT_PERSONAL_ACCESS_TOKEN", "SETTLEMINT_SERVICE_ACCESS_TOKEN"),
                    paired({"settlemint_url": shape(r"https://[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){0,4}\.settlemint\.com"
                                                    r"(?:/[A-Za-z0-9._~-]{1,64}){0,4}")})),
    "TWITTER_API_SECRET": paired({"twitter_api_key": part(r"(?:twitter|x)_?(?:api_?|consumer_?)key|consumer_?key|api_?key", r"[A-Za-z0-9]{25}")}),
    "TWITTER_API_KEY": paired({"twitter_api_secret": part(r"(?:twitter|x)_?(?:api_?|consumer_?)secret|consumer_?secret|api_?secret",
                                                          r"[A-Za-z0-9]{50}")}),
    "SOURCEGRAPH_ACCESS_TOKEN": paired({}, {"company_url": part(r"src_?endpoint|sourcegraph_?(?:url|endpoint)", _URL, wide=True)}),
    # GCP 서비스 계정 키: 같은 JSON의 client_email
    "GCP_SERVICE_ACCOUNT_KEY": paired({"gcp_client_email": part(r"client_email", _EMAIL)}),
    # Entra 앱 비밀: 테넌트 ID와 앱(client) ID — Azure SDK AZURE_TENANT_ID·AZURE_CLIENT_ID
    "AZURE_AD_CLIENT_SECRET": paired({"entra_tenant": part(r"(?:azure|arm|entra)_?tenant_?id|tenant_?id|tenant", _GUID),
                                      "entra_client": part(r"(?:azure|arm|entra)_?client_?id|client_?id|app_?id|application_?id", _GUID)}),
    # Atlassian API 토큰: 이메일과 사이트(https://<site>.atlassian.net)
    "ATLASSIAN_API_TOKEN": paired({"atlassian_email": part(r"(?:jira|confluence|atlassian)_?(?:email|user(?:name)?)|email", _EMAIL),
                                   "atlassian_site": part(r"(?:jira|confluence|atlassian)_?(?:base_?)?(?:url|site|host)|url",
                                                          r"https://[a-z0-9][a-z0-9-]{0,61}\.atlassian\.net")}),
    # NAVER Developers: client ID
    "NAVER_CLIENT_SECRET": paired({"naver_client_id": part(r"naver_?(?:developers_?)?client_?id|x-naver-client-id",
                                                           r"[A-Za-z0-9_-]{8,64}")}),
    # NCP: access key
    "NCP_IAM_SECRET_KEY": paired({"ncp_access_key": part(r"(?:ncp|ncloud)_?(?:iam_?)?access_?key(?:_?id)?|x-ncp-iam-access-key|accesskey",
                                                         r"[A-Za-z0-9_]{16,64}")}),
    # SOLAPI: API key
    "SOLAPI_API_SECRET": paired({"solapi_key": part(r"(?:solapi|coolsms)_?api_?key|api_?key", r"[A-Z0-9]{12,40}")}),
    # Plaid: client ID(필수)와 환경(선택) — 공식 퀵스타트 PLAID_CLIENT_ID·PLAID_ENV
    "PLAID_SECRET_KEY": paired({"plaid_client_id": part(r"plaid_?client_?id|client_?id", r"[a-f0-9]{24}")},
                               {"plaid_env": part(r"plaid_?env", r"sandbox|production")}),
    # KuCoin: API key와 passphrase
    "KUCOIN_SECRET_KEY": paired({"kucoin_key": part(r"kucoin_?(?:api_?)?key|kc_?api_?key|api_?key", r"[a-f0-9]{24}"),
                                 "kucoin_passphrase": part(r"kucoin_?(?:api_?)?passphrase|kc_?api_?passphrase|passphrase",
                                                           r"[A-Za-z0-9!@#$%^&*._-]{6,64}")}),
    # Codecov: 같은 파일의 Codecov 주소(자체 설치면 codecov.io로 보내지 않는다)
    "CODECOV_ACCESS_TOKEN": paired({}, {"codecov_url": part(r"codecov_?(?:api_?)?(?:url|host|endpoint)", _URL, wide=True)}),
    # NHN Cloud: appkey ↔ secret key, 서비스는 같은 파일의 API 주소 호스트(SMS·Email만)
    "NHN_CLOUD_APPKEY": paired({"nhn_secret_key": part(r"nhn_?(?:cloud_?)?secret_?key|x-secret-key", r"[A-Za-z0-9]{8,64}"),
                                "nhn_host": _NHN_HOST}),
    "NHN_CLOUD_SECRET_KEY": paired({"nhn_appkey": either(part(r"nhn_?(?:cloud_?)?app_?key|x-tc-app-key", r"[A-Za-z0-9]{8,64}"),
                                                         re.compile(rb"(?i:/appkeys/)([A-Za-z0-9]{8,64})(?![A-Za-z0-9_-])")),
                                    "nhn_host": _NHN_HOST}),
    # Coinbase: 값 바로 앞 이름표(access·refresh 토큰을 가른다)
    "COINBASE_ACCESS_TOKEN": value_label,
    # Twitch: 30자 값은 접근 토큰·client ID·secret이 같은 모양 — 이름표로 401을 가른다
    "TWITCH_API_TOKEN": value_label,
    # GitLab 피드 토큰: gitleaks 규칙은 앞 20자만 잡는다 — 경로 묶음·라우팅 토큰의 앞부분이면 401을 무효로 보지 않는다
    "GITLAB_FEED_TOKEN": value_continues,
    # GitLab SCIM 토큰: 같은 소스의 그룹 SCIM 주소(gitleaks 규칙은 앞 20자만 잡아 값 뒤 이어짐도 함께)
    "GITLAB_SCIM_TOKEN": gitlab_scim_context,
    # PKCS#12 키 묶음: 같은 파일의 비밀번호 이름표 값
    "KEYSTORE_CONTENT_CANDIDATE": pkcs12_passwords,
}
