"""
회사 GitLab 서버 주소 하나의 규칙: 호스트(DNS 이름·점 없는 사내 이름·IPv4·[IPv6]), 기본이 아닌 포트, 하위 경로 설치(relative URL
root), 평문 http

연결 대상의 host 칸은 이 꼴의 "주소"다(scheme 없이 — 예: gitlab.corp.example, gitlab.corp.example:8443, corp.example/gitlab,
gitlab:8929/gitlab(사내 DNS·컨테이너 망의 한 낱말 이름), 10.0.0.5:8443, [fd00::5]). 평문 http 서버는 대상에 insecure_http(참)가
함께 있고(관리자가 확인한 것만), 기준 주소는 origin(대상) + '/api/v4'다. 기본 포트(https 443·http 80)는 지워 옛 연결과 같은 값이 된다(리소스 ID·계정 참조가 그대로 이어진다). 호스트는 소문자,
하위 경로는 받은 대로(GitLab의 relative URL root는 대소문자를 가린다). 사용자 정보·질의·조각·'..'·인스턴스 메타데이터 주소는 받지 않는다.
"""

from __future__ import annotations

import ipaddress
import re

_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
# 점 없는 한 낱말(사내 DNS 검색 도메인·컨테이너 망 이름)도 받는다. 숫자뿐인 이름은 IP 꼴이라 _bad_ip가 거절한다
_DNS = rf"{_LABEL}(?:\.{_LABEL})*"
_IPV4 = r"(?:\d{1,3}\.){3}\d{1,3}"
_IPV6 = r"\[[0-9a-f:.]{2,45}\]"
_PORT = r"(?::(?:[1-9][0-9]{0,4}))?"
_PATH = r"(?:/(?!\.\.?(?:/|$))[A-Za-z0-9._~-]{1,100}){0,8}"
ADDRESS = rf"(?:{_DNS}|{_IPV4}|{_IPV6}){_PORT}{_PATH}"
ADDRESS_RE = re.compile(ADDRESS)
ORIGIN_RE = re.compile(rf"https?://{ADDRESS}")
# 인스턴스 메타데이터·링크 로컬(클라우드 자격이 새는 주소) — 회사 GitLab일 수 없다
_METADATA = (ipaddress.ip_network("169.254.0.0/16"), ipaddress.ip_network("fe80::/10"),
             ipaddress.ip_network("fd00:ec2::254/128"))


def parse(value) -> tuple[str, bool]:
    """
    입력한 서버 주소를 (연결 대상의 host 값, 평문 http인가)로(scheme 뺌, 끝 / 뺌, 호스트 소문자, 기본 포트 뺌)

    Raises:
        ValueError: GITLAB_HOST_INVALID — 꼴이 틀림, http·https 밖의 scheme, 포트 범위 밖, 메타데이터 주소

    Examples:
        parse("https://GitLab.Corp.Example:443/") -> ("gitlab.corp.example", False)
        parse("corp.example:8443/GitLab") -> ("corp.example:8443/GitLab", False)
        parse("http://gitlab.corp:80") -> ("gitlab.corp", True)
        parse("https://gitlab:8929/gitlab") -> ("gitlab:8929/gitlab", False)
    """
    text = str(value or "").strip().rstrip("/")
    scheme, sep, rest = text.partition("://")
    if sep and scheme.lower() not in ("http", "https") or "://" in rest:
        raise ValueError("GITLAB_HOST_INVALID")
    plain, text = (scheme.lower() == "http", rest) if sep else (False, text)
    authority, slash, path = text.partition("/")
    match = re.fullmatch(r"(\[[^\]]*\]|[^:]*)(?::(\d+))?", authority)
    if not match:
        raise ValueError("GITLAB_HOST_INVALID")
    host, port = match.group(1).lower(), match.group(2)
    if port is not None and not 1 <= int(port) <= 65535:
        raise ValueError("GITLAB_HOST_INVALID")
    default = 80 if plain else 443
    address = host + (f":{int(port)}" if port and int(port) != default else "") + (slash + path if path else "")
    if not ADDRESS_RE.fullmatch(address) or _bad_ip(host):
        raise ValueError("GITLAB_HOST_INVALID")
    return address, plain


def origin(target) -> str:
    """
    연결 대상(host, 평문이면 insecure_http 참)의 origin — 기준 주소는 여기에 '/api/v4'

    Examples:
        origin({"host": "corp.example:8443/gitlab"}) -> "https://corp.example:8443/gitlab"
        origin({"host": "gitlab.corp", "insecure_http": True}) -> "http://gitlab.corp"
    """
    return ("http://" if target.get("insecure_http") is True else "https://") + target["host"]


def _bad_ip(host: str) -> bool:
    """IP 꼴인데 IP가 아니거나(999.1.1.1, 시스템 이름 풀이가 IP로 읽는 0xa9fea9fe·0x7f.1 꼴) 메타데이터·링크 로컬 주소인가"""
    literal = host.strip("[]")
    numeric = host.startswith("[") or re.fullmatch(r"(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+))*", host)
    try:
        ip = ipaddress.ip_address(literal)
    except ValueError:
        return bool(numeric)
    return any(ip in network for network in _METADATA if ip.version == network.version)


def hostname(address: str, plain: bool = False) -> tuple[str, int]:
    """주소의 (호스트, 포트) — 송신 허용 목록에 쓴다(포트가 없으면 https 443, 평문 http 80)"""
    authority, default = address.partition("/")[0], 80 if plain else 443
    if authority.startswith("["):
        host, _, rest = authority[1:].partition("]")
        return host, int(rest[1:]) if rest.startswith(":") else default
    host, _, port = authority.partition(":")
    return host, int(port) if port else default
