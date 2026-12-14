"""
GitHub 호스트를 REST API 기준 주소와 웹 기준 주소로 바꿈

발견한 GitHub 토큰에는 호스트가 없으므로 검증·권한 확인·"원본 열기" 링크는 토큰과 검사한 저장소가 어느 GitHub에
속하는지 따로 알아야 한다. 호스트는 검사 중인 연결(config.github_host)에서 오며, 검사한 콘텐츠에서 가져오지 않는다.

* github.com(Enterprise Cloud, 기본값): API https://api.github.com, 웹 https://github.com
* ghe.com 하위 호스트: API https://api.HOST, 웹 https://HOST
* GitHub Enterprise Server(자체 설치): API https://HOST/api/v3, 웹 https://HOST — HOST는 DNS 이름·IPv4·[IPv6]에 443이 아닌 포트가
  붙을 수 있다(부하 분산기 뒤의 Server). 443과 포트 없는 주소는 같은 값이라 옛 연결의 github_host·계정 참조가 그대로 이어진다
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

from cremore.config import GITHUB_API_URL as PUBLIC_API
from cremore.config import (
    GITHUB_PUBLIC_API_HOST,
    GITHUB_PUBLIC_WEB_ALIAS_HOST,
    GITHUB_PUBLIC_WEB_HOST,
)
from cremore.config import GITHUB_WEB_URL as PUBLIC_WEB

_HOST = re.compile(r"^[a-z0-9]([a-z0-9-]{0,62})(\.[a-z0-9]([a-z0-9-]{0,62}))+$")
_PUBLIC = (GITHUB_PUBLIC_WEB_HOST, GITHUB_PUBLIC_API_HOST, GITHUB_PUBLIC_WEB_ALIAS_HOST)
# 인스턴스 메타데이터·링크 로컬(클라우드 자격이 새는 주소) — 회사 GitHub일 수 없다
_METADATA = (ipaddress.ip_network("169.254.0.0/16"), ipaddress.ip_network("fe80::/10"),
             ipaddress.ip_network("fd00:ec2::254/128"))


def normalize_host(value: str | None) -> str:
    """
    운영자가 준 GitHub 주소에서 호스트(와 443이 아닌 포트)만 남김

    경로·계정 정보가 없는 https 주소만 받는다. 호스트는 DNS 이름·IPv4·[IPv6]이고 Enterprise Server에만 443이 아닌 포트가 붙는다
    (github.com·GHE.com은 443만). 메타데이터·링크 로컬 주소는 받지 않는다. 아니면 ValueError를 올려, 잘못된 연결 설정이 검증기에게
    임의 URL을 부르게 두지 않고 닫힌 쪽으로 실패하게 한다.

    Args:
        value: 운영자 입력 주소 (예: 'ghe.example.com', 'https://ghe.example.com:8443', 'https://api.acme.ghe.com')

    Returns:
        str: 소문자 호스트(IPv6는 [ ]로, 443이 아닌 포트는 :포트를 붙임), github.com이면 ""

    Examples:
        'https://GHE.example.com:443/' -> 'ghe.example.com'
        'ghe.example.com:8443' -> 'ghe.example.com:8443'
        '[FD00::5]:8443' -> '[fd00::5]:8443'
        'api.acme.ghe.com' -> 'acme.ghe.com'
        'api.github.com' -> ''
    """
    raw = str(value or "").strip()
    if not raw:
        return ""
    parts = urlsplit(raw if "://" in raw else f"https://{raw}")
    try:
        port = parts.port
    except ValueError:  # 포트 범위 밖
        raise ValueError("GITHUB_HOST_INVALID") from None
    if parts.scheme != "https" or parts.username or parts.password:
        raise ValueError("GITHUB_HOST_MUST_BE_PLAIN_HTTPS")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise ValueError("GITHUB_HOST_MUST_NOT_INCLUDE_A_PATH")
    host = (parts.hostname or "").lower()
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
        if not _HOST.fullmatch(host) or re.fullmatch(r"[0-9.]+", host):  # 999.1.1.1 같은 IP 꼴도 아니다
            raise ValueError("GITHUB_HOST_INVALID") from None
    if ip is not None and any(ip in net for net in _METADATA if ip.version == net.version):
        raise ValueError("GITHUB_HOST_INVALID")
    if port == 0 or (host in _PUBLIC or host.endswith(".ghe.com")) and port not in (None, 443):
        raise ValueError("GITHUB_HOST_INVALID")
    if host in _PUBLIC:
        return ""
    if host.startswith("api.") and host.endswith(".ghe.com"):
        return host[4:]
    return (f"[{host}]" if ip is not None and ip.version == 6 else host) + (f":{port}" if port not in (None, 443) else "")


def endpoint(host: str) -> tuple[str, int]:
    """
    정규화한 호스트의 (호스트 이름 또는 IP, 포트) — 송신 허용 목록·압축 파일을 받을 origin에 쓴다

    Examples:
        'ghe.example.com:8443' -> ('ghe.example.com', 8443)
        '[fd00::5]' -> ('fd00::5', 443)
    """
    parts = urlsplit("https://" + host)
    return parts.hostname or "", parts.port or 443


def api_base(host: str | None) -> str:
    """
    호스트의 REST API 기준 주소

    Args:
        host: GitHub 호스트 (없으면 github.com)

    Returns:
        str: API 기준 주소

    Examples:
        None -> 'https://api.github.com'
        'acme.ghe.com' -> 'https://api.acme.ghe.com'
        'ghe.example.com' -> 'https://ghe.example.com/api/v3'
    """
    normalized = normalize_host(host)
    if normalized.endswith(".ghe.com"):
        return f"https://api.{normalized.removeprefix('api.')}"
    return PUBLIC_API if not normalized else f"https://{normalized}/api/v3"


def web_base(host: str | None) -> str:
    """
    호스트의 웹 기준 주소

    Args:
        host: GitHub 호스트 (없으면 github.com)

    Returns:
        str: 웹 기준 주소 (예: 'https://github.com', 'https://ghe.example.com')
    """
    normalized = normalize_host(host)
    return PUBLIC_WEB if not normalized else f"https://{normalized}"


def host_from_api_base(api: str) -> str:
    """
    api_base로 만든 API 기준 주소에서 호스트 이름을 되찾음

    Args:
        api: API 기준 주소 (예: 'https://ghe.example.com/api/v3')

    Returns:
        str: 호스트 이름, github.com이거나 형식이 맞지 않으면 ""

    Examples:
        'https://api.acme.ghe.com' -> 'acme.ghe.com'
        'https://ghe.example.com:8443/api/v3' -> 'ghe.example.com:8443'
    """
    if not api or api == PUBLIC_API:
        return ""
    try:
        return normalize_host(api.removeprefix("https://").split("/", 1)[0])
    except ValueError:
        return ""
