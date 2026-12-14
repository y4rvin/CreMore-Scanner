"""
제한된 외부 읽기에 쓰는 공통 주소 분류

공인 주소는 언제나 닿을 수 있고, 사설 주소(사내망)는 호출한 쪽이 내부 주소를 허용할 때만 닿는다(``allow_internal``,
예: 명시적으로 설정한 GHES origin). loopback, link-local(169.254.169.254의 클라우드 메타데이터 포함), multicast,
unspecified, "this network"(0.0.0.0/8), reserved 주소와 클라우드가 메타데이터·호스트 서비스를 두는 플랫폼 주소에는
절대 닿지 않는다. IPv4를 담은 IPv6 주소(mapped, 6to4, 잘 알려진 NAT64 접두사)는 그 IPv4 주소로 판단하고,
Teredo·로컬용 NAT64·site-local은 거절한다. Python의 ``is_global``만으로는 부족하다: multicast와 NAT64가 거기서는
global이다.
"""

from __future__ import annotations

import ipaddress

PUBLIC, INTERNAL = "public", "internal"

# 호출한 쪽이 무엇을 허용하든 거절한다. link-local·loopback은 아래에서 종류로 거절하고, 여기는 종류로 걸러지지
# 않는 주소다.
_PLATFORM = tuple(ipaddress.ip_network(net) for net in (
    "0.0.0.0/8",           # "this network": 사이트가 아니고, 어떤 시스템은 자기 자신에 연결한다
    "168.63.129.16/32",    # Azure 호스트 주소(WireServer, 플랫폼 DNS): 모양은 공인 주소다
    "100.100.100.200/32",  # Alibaba Cloud 인스턴스 메타데이터, 공유 대역 100.64.0.0/10 안
    "fd00:ec2::/64",       # IPv6의 AWS: 인스턴스 메타데이터(::254), DNS(::253), EKS Pod Identity(::23)
    "fd20:ce::254/128",    # IPv6의 Google Cloud 메타데이터 서버
    "64:ff9b:1::/48",      # 로컬용 NAT64: 접두사 길이(곧 IPv4가 놓인 자리)를 네트워크가 정한다
    "fec0::/10",           # 폐기된 site-local
))
_NAT64 = ipaddress.ip_network("64:ff9b::/96")  # 잘 알려진 접두사: IPv4 주소는 마지막 32비트


def _embedded(ip: ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
    """IPv6 주소에 담긴 IPv4 주소(mapped·6to4·NAT64), 없으면 None"""
    if ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    if ip.sixtofour is not None:
        return ip.sixtofour
    if ip in _NAT64:
        return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return None


def classify(address) -> str | None:
    """
    주소 하나의 분류

    Args:
        address: IP 주소 (문자열 또는 ipaddress 객체)

    Returns:
        str | None: PUBLIC·INTERNAL, 절대 연결하지 않는 주소면 None

    Examples:
        "8.8.8.8" -> "public"
        "10.0.0.5" -> "internal"
        "169.254.169.254" -> None
    """
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return None
    if any(ip in net for net in _PLATFORM):
        return None
    if ip.version == 6:
        if ip.teredo is not None:
            return None
        inner = _embedded(ip)
        if inner is not None:
            return classify(inner)
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
        return None
    return PUBLIC if ip.is_global else INTERNAL  # RFC 1918, unique-local, 공유(CGNAT) 대역 등


def allowed(addresses, *, allow_internal: bool) -> str | None:
    """
    이름이 풀린 주소들 전체의 판정

    Args:
        addresses: 이름이 풀린 주소 목록
        allow_internal: 내부 주소를 허용할지

    Returns:
        str | None: 모두 공인이면 PUBLIC, 내부 주소가 있고 허용하면 INTERNAL, 하나라도 닿으면 안 되는 주소가
            있으면 None(다른 곳으로도 풀리는 이름은 통째로 거절한다)
    """
    kinds = [classify(address) for address in addresses]
    if not kinds or None in kinds or (INTERNAL in kinds and not allow_internal):
        return None
    return INTERNAL if INTERNAL in kinds else PUBLIC


def resolve(host: str) -> set[str]:
    """
    이름을 A·AAAA로 푼 주소들(IP 리터럴이면 그 자신). 풀리지 않으면(없는 이름·시간 초과 등) 빈 집합 — allowed가 거절한다

    Args:
        host: 호스트 이름(포트 없음)

    Returns:
        set[str]: 주소 문자열
    """
    try:
        return {str(ipaddress.ip_address(host))}
    except ValueError:
        pass
    import dns.exception
    import dns.resolver

    # 한계: http_client.pinned_request 등의 같은 루프는 시간 초과를 예외로 올려 보내는 쪽이라 그대로 둔다
    addresses = set()
    try:  # 이름 풀이 설정이 없는 곳(resolv.conf 없음 등)도 빈 집합으로 — 예외로 새지 않는다
        resolver = dns.resolver.Resolver()
    except dns.exception.DNSException:
        return addresses
    for family in ("A", "AAAA"):
        try:
            addresses.update(str(r) for r in resolver.resolve(host + ".", family, lifetime=2.0))
        except dns.exception.DNSException:
            continue
    return addresses

def system_resolve(host: str) -> set[str]:
    """
    시스템 이름 풀이(hosts 파일 포함 — Compose extra_hosts·Kubernetes hostAliases로만 넣은 사내 이름)의 주소. 10진·8진·16진으로
    적은 IP(2130706433·0177.0.0.1)도 운영 체제가 푸는 그대로 받는다

    Args:
        host: 호스트 이름(포트 없음)

    Returns:
        set[str]: 주소 문자열, 풀리지 않으면 빈 집합
    """
    import socket

    try:
        return {str(info[4][0]).split("%", 1)[0] for info in socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)}
    except (OSError, UnicodeError):
        return set()


def addresses_of(host: str) -> set[str]:
    """DNS로 푼 주소와 시스템 이름 풀이의 주소 모두(한쪽만 다른 곳을 가리키면 allowed가 통째로 거절한다)"""
    return resolve(host) | system_resolve(host)


_URL_CHECKS: dict[tuple[str, bool], float] = {}
URL_CHECK_SECONDS = 60.0  # 같은 호스트의 '허용' 판정을 다시 쓰는 시간(요청마다 이름을 다시 풀지 않게 — 거절은 담지 않는다)


def _no_proxy(host: str, value: str) -> bool:
    """NO_PROXY가 이 호스트를 빼는지('*', 이름·.도메인 접미, IP, CIDR — httpx보다 넓게 빼서 주소를 직접 검사한다: 안전 쪽)"""
    for entry in (item.strip().lower() for item in value.split(",")):
        if not entry:
            continue
        if entry == "*":
            return True
        try:
            network = ipaddress.ip_network(entry.strip("[]"), strict=False)
            if host.strip("[]") and ipaddress.ip_address(host.strip("[]")) in network:
                return True
            continue
        except ValueError:
            pass
        name = entry.split(":", 1)[0].lstrip(".").removeprefix("*.")
        if name and (host == name or host.endswith("." + name)):
            return True
    return False


def proxied(url: str) -> bool:
    """
    이 주소로 가는 요청이 환경의 송신 프록시를 거치는지(<scheme>_PROXY, 없으면 ALL_PROXY, NO_PROXY의 '*'·이름·도메인 접미·IP·CIDR).
    httpx 0.28.1보다 엄격하다(안전 쪽): CIDR·도메인 꼭대기가 든 NO_PROXY를 httpx는 프록시로 보내도 여기서는 프록시 밖으로 보아
    주소를 직접 검사한다

    Examples:
        HTTPS_PROXY=http://proxy:3128, NO_PROXY=10.0.0.0/8 -> proxied("https://10.1.2.3") is False
    """
    import os
    from urllib.parse import urlsplit

    parts = urlsplit(str(url or ""))
    host = (parts.hostname or "").lower()
    env = {key.lower(): value for key, value in os.environ.items() if key.lower().endswith("_proxy") and value}
    if not host or not (env.get(f"{parts.scheme}_proxy") or env.get("all_proxy")):
        return False
    return not _no_proxy(host, env.get("no_proxy", ""))


OK, REFUSED, UNRESOLVED = "OK", "REFUSED", "UNRESOLVED"


def url_verdict(url: str, *, allow_internal: bool = True) -> str:
    """
    요청 때 주소 판정: OK(보낸다), REFUSED(닿으면 안 되는 주소로 풀림 — 주소를 고친다), UNRESOLVED(이름이 풀리지 않음 — 보내지 않고
    '닿지 않음'으로 끝낸다. 검사 때 풀리지 않던 이름이 연결 때 메타데이터로 풀리는 틈을 닫는다). 송신 프록시를 거치는 주소는
    프록시가 이름을 풀므로 OK. OK 판정만 (호스트, 사설 허용)마다 URL_CHECK_SECONDS 동안 다시 쓴다(거절·풀리지 않음은 담지 않는다)

    한계: 검사와 실제 연결 사이에 이름이 바뀌는 것(DNS rebinding)은 막지 않는다 — 리다이렉트는 따르지 않는다.

    Examples:
        url_verdict("https://git.corp.example") -> "OK"  (사설 주소로 풀림)
        url_verdict("http://127.0.0.1:3000") -> "REFUSED"
        url_verdict("https://no-such-host.invalid") -> "UNRESOLVED"
    """
    import time
    from urllib.parse import urlsplit

    host = (urlsplit(str(url or "")).hostname or "").lower()
    if not host:
        return REFUSED
    if proxied(url):
        return OK
    key, now = (host, allow_internal), time.monotonic()
    if now - _URL_CHECKS.get(key, float("-inf")) < URL_CHECK_SECONDS:
        return OK
    addresses = addresses_of(host)
    if not addresses:
        return UNRESOLVED
    if allowed(addresses, allow_internal=allow_internal) is None:
        return REFUSED
    _URL_CHECKS[key] = now
    return OK


def url_allowed(url: str, *, allow_internal: bool = True) -> bool:
    """
    사내 서버 주소 하나로 지금 나가도 되는지(url_verdict가 OK일 때만 — 거절·풀리지 않음은 보내지 않는다). 까닭을 가를 필요가 없는
    곳(Jenkins 산출물 저장소로 따라가기)이 쓴다

    Examples:
        url_allowed("https://git.corp.example") -> True  (사설 주소로 풀림)
        url_allowed("https://no-such-host.invalid") -> False
    """
    return url_verdict(url, allow_internal=allow_internal) == OK
