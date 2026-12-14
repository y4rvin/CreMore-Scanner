"""
Jenkins 원격 API 읽기(https://www.jenkins.io/doc/book/using/remote-access-api/)

1. 서버 주소: https(포트·하위 경로 받음 — https://jenkins.corp:8443/ci), 평문 http는 확인한 연결(plain)만, 링크 로컬·사용자 정보·
   질의는 거절
2. 인증: 사용자 + API 토큰의 HTTP Basic을 첫 요청부터 싣는다 — Jenkins는 인증을 되묻지 않고 바로 403을 준다
   (https://www.jenkins.io/doc/book/system-administration/authenticating-scripted-clients/)
3. 닫힌 읽기 목록(CALLS)의 GET만 보내고 리다이렉트는 따르지 않는다. 자격증명 목록(credentials)·쓰기 호출은 목록에 없다
4. 목록은 tree 질의와 {M,N} 범위로 쪽마다 읽는다(depth 대신 tree, 배열은 {M,N}: M번째부터 N번째 앞까지 —
   https://github.com/jenkinsci/jenkins/blob/master/core/src/main/resources/hudson/model/Api/index.jelly)
"""

from __future__ import annotations

import base64
import ipaddress
import re
from urllib.parse import quote, urlsplit

import httpx

from cremore.engine.collector.collector_base_engine import CollectorError
from cremore.utils import network_addresses
from cremore.utils.http_client import bounded_request

PAGE = 100
JSON_LIMIT = 4 * 1024 * 1024
_SEGMENT = r"job/[^/?#]+/"
CALLS = (
    ("api", re.compile(rf"(?:{_SEGMENT})*api/json\Z")),            # 서버·폴더·작업 정보(tree 질의)
    ("me", re.compile(r"me/api/json\Z")),                           # 토큰 주인(연결 확인)
    ("build", re.compile(rf"(?:{_SEGMENT})+[0-9]+/api/json\Z")),    # 빌드 매개변수·산출물 목록·지문
    ("log", re.compile(rf"(?:{_SEGMENT})+[0-9]+/consoleText\Z")),   # 빌드 로그(끝난 빌드의 전체 글 — Run.doConsoleText)
    ("config", re.compile(rf"(?:{_SEGMENT})+config\.xml\Z")),       # 작업 설정(Job/ExtendedRead 권한)
    ("artifact", re.compile(rf"(?:{_SEGMENT})+[0-9]+/artifact/(?:[^/?#]+/)*[^/?#]+\Z")),  # 빌드 산출물 하나(Run.doArtifact)
    ("artifact_dir", re.compile(rf"(?:{_SEGMENT})+[0-9]+/artifact/\Z")),  # 빌드 산출물 폴더(목록이 빈 까닭 묻기 — 없음 404)
)
USER = re.compile(r"[^\s:\x00-\x1f]{1,256}\Z")
# 10진·8진·16진으로 적은 IP(2130706433·0177.0.0.1 — 운영 체제마다 달리 풀린다)
_NUMERIC_HOST = re.compile(r"(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+))*")
TOKEN = re.compile(r"[!-~]{8,256}\Z")


def server_url(value, *, plain=False) -> str:
    """
    Jenkins 서버 주소를 정규화한다(끝 / 없음, 기본 포트 지움, scheme 없이 적으면 https — plain이면 http)

    Raises:
        ValueError: JENKINS_URL_INVALID(꼴·링크 로컬·사용자 정보·질의)·JENKINS_PLAIN_HTTP_UNCONFIRMED(http인데 확인 없음)

    Examples:
        "jenkins.corp:8443/ci/" -> "https://jenkins.corp:8443/ci"
        "http://ci.corp" (plain=True) -> "http://ci.corp"
    """
    text = str(value or "").strip()
    if "://" not in text:
        text = ("http://" if plain else "https://") + text
    try:
        parts = urlsplit(text)
        port = parts.port
        host = parts.hostname or ""
    except ValueError:
        raise ValueError("JENKINS_URL_INVALID") from None
    if (parts.scheme not in ("https", "http") or not host or parts.username or parts.password or parts.query
            or parts.fragment or len(text) > 512 or any(ord(ch) <= 32 for ch in text)):
        raise ValueError("JENKINS_URL_INVALID")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None  # 호스트 이름
    # IP로 적었으면 닿아도 되는 곳인지(loopback·link-local·메타데이터·플랫폼 주소는 거절, 사설 주소는 받는다 — 공용 분류기).
    # 이름은 요청 때 푼 주소로 본다(get)
    if (address is not None and network_addresses.classify(address) is None) or (
            address is None and _NUMERIC_HOST.fullmatch(host.lower())):
        raise ValueError("JENKINS_URL_INVALID")
    if parts.scheme == "http" and not plain:
        raise ValueError("JENKINS_PLAIN_HTTP_UNCONFIRMED")
    default = 443 if parts.scheme == "https" else 80
    netloc = (f"[{host}]" if ":" in host else host) + (f":{port}" if port and port != default else "")
    return f"{parts.scheme}://{netloc}{parts.path.rstrip('/')}"


ARTIFACT_HOSTS_MAX = 20  # 연결 하나에 적을 수 있는 산출물 저장소 주소 수


def storage_origins(values, *, plain=False) -> list[str]:
    """
    산출물 저장소 주소(Artifact Manager on S3 등이 받기를 넘기는 곳)를 정규화한 origin 목록으로(scheme://호스트[:포트] — 경로 없음,
    scheme 없이 적으면 https, 평문 http는 연결이 http를 확인했을 때만, 겹친 것은 하나)

    Raises:
        ValueError: JENKINS_ARTIFACT_HOST_INVALID(꼴·경로·링크 로컬·사용자 정보·질의·개수)·JENKINS_PLAIN_HTTP_UNCONFIRMED

    Examples:
        ["my-bucket.s3.ap-northeast-2.amazonaws.com"] -> ["https://my-bucket.s3.ap-northeast-2.amazonaws.com"]
        ["http://minio.lan:9000"] (plain=True) -> ["http://minio.lan:9000"]
    """
    if values is None:
        return []
    if not isinstance(values, list | tuple) or len(values) > ARTIFACT_HOSTS_MAX:
        raise ValueError("JENKINS_ARTIFACT_HOST_INVALID")
    out = []
    for value in values:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("JENKINS_ARTIFACT_HOST_INVALID")
        try:
            origin = server_url(value, plain=plain)
        except ValueError as exc:
            if str(exc) == "JENKINS_PLAIN_HTTP_UNCONFIRMED":
                raise
            raise ValueError("JENKINS_ARTIFACT_HOST_INVALID") from None
        if urlsplit(origin).path:  # 저장소는 호스트로 고른다(받기 주소의 경로는 버킷·키라 매번 다르다)
            raise ValueError("JENKINS_ARTIFACT_HOST_INVALID")
        out.append(origin)
    return sorted(set(out))


def origin_of(url: str) -> str | None:
    """주소의 정규화한 origin(storage_origins와 같은 꼴), 꼴이 틀리면 None"""
    parts = urlsplit(str(url or ""))
    try:
        return server_url(f"{parts.scheme}://{parts.netloc}", plain=True) if parts.scheme and parts.netloc else None
    except ValueError:
        return None


def job_url(path: list[str]) -> str:
    """작업·폴더 경로(이름 목록)의 상대 주소 앞부분: ["팀", "배포"] -> "job/%ED%8C%80/job/%EB%B0%B0%ED%8F%AC/" """
    return "".join(f"job/{quote(name, safe='')}/" for name in path)


def authorization(user: str, token: str) -> str:
    """Basic 머리 값(사용자:API 토큰)"""
    return "Basic " + base64.b64encode(f"{user}:{token}".encode()).decode()


def get(client, base: str, relative: str, auth: str, *, limit: int = JSON_LIMIT, budget=None, params=None, headers=None):
    """
    닫힌 목록의 GET 하나(429·바쁜 서버는 다시)

    Args:
        client: httpx 호환 클라이언트(리다이렉트를 따르지 않는다)
        base: 정규화한 서버 주소
        relative: 서버 주소 뒤의 상대 경로(CALLS 가운데 하나와 맞아야 한다)
        auth: authorization()의 값
        limit: 응답 크기 상한
        budget: 실행의 요청 예산(RequestBudget, 없으면 세지 않음)
        params: 질의(tree 등)
        headers: 더 보낼 머리(Range 등)

    Returns:
        응답(status_code·headers·content·json())

    Raises:
        ValueError: 목록에 없는 호출
        CollectorError: JENKINS_UNREACHABLE(전송 실패)·JENKINS_ADDRESS_REFUSED(서버 이름이 닿으면 안 되는 주소로 풀림)
        HTTPResponseTooLargeError: 상한을 넘는 응답
    """
    if not any(pattern.fullmatch(relative) for _name, pattern in CALLS):
        raise ValueError("JENKINS_CALL_NOT_ALLOWED")
    verdict = network_addresses.url_verdict(base)
    if verdict == network_addresses.UNRESOLVED:  # 이름이 풀리지 않는다: 보내지 않고 닿지 않음으로(닫힌 쪽)
        raise CollectorError("JENKINS_UNREACHABLE", "name")
    if verdict != network_addresses.OK:  # loopback·link-local·메타데이터로 풀리는 이름(사설 주소는 받는다)
        raise CollectorError("JENKINS_ADDRESS_REFUSED", "address")
    try:
        return bounded_request(client, "GET", f"{base}/{relative}", max_response_bytes=limit, retry_429=True,
                               before_attempt=budget.consume if budget is not None else None, params=params,
                               headers={"Authorization": auth, "Accept": "application/json, text/plain, */*", **(headers or {})},
                               follow_redirects=False)
    except (httpx.HTTPError, OSError) as exc:  # 전송 오류 문구에 주소가 실릴 수 있어 이름만
        raise CollectorError("JENKINS_UNREACHABLE", type(exc).__name__) from None


def page(client, base, relative, auth, field, inner, *, start=0, budget=None):
    """
    tree 질의의 배열 한 쪽: field[inner]{start,start+PAGE}

    Returns:
        list[dict] | None: 그 쪽의 항목(모양이 틀린 항목은 뺀다), 그 속성이 없으면 None(작업에는 jobs가 없다 — 폴더는 비어도 있다)

    Raises:
        CollectorError: JENKINS_TOKEN_REJECTED(401·403)·JENKINS_NOT_FOUND(404)·JENKINS_LIST_FAILED(그 밖의 상태·모양)
    """
    response = get(client, base, relative, auth, budget=budget,
                   params={"tree": f"{field}[{inner}]{{{start},{start + PAGE}}}"})
    if response.status_code in (401, 403):
        raise CollectorError("JENKINS_TOKEN_REJECTED", f"HTTP {response.status_code}")
    if response.status_code == 404:
        raise CollectorError("JENKINS_NOT_FOUND", "HTTP 404")
    if response.status_code != 200:
        raise CollectorError("JENKINS_LIST_FAILED", f"HTTP {response.status_code}")
    try:
        body = response.json()
        items = body.get(field)
    except (ValueError, AttributeError):
        raise CollectorError("JENKINS_LIST_FAILED", "MALFORMED_RESPONSE") from None
    if field not in body:
        return None
    return [item for item in items if isinstance(item, dict)] if isinstance(items, list) else []
