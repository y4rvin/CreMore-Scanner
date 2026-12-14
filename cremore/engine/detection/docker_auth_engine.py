"""
Docker 설정(config.json)의 수동 해석 (자격증명 helper 이름은 데이터일 뿐, 명령으로 실행하지 않는다)

auths 항목에 직접 적힌 자격증명(auth의 비밀번호·identitytoken·registrytoken)을 꺼내 탐지 엔진이 스캔할 보기
(표지 줄 + 비밀 바이트)로 만들고, 탐지 결과의 보기에서 비밀 종류·registry를 안전한 사실로 되읽는다.
"""
from __future__ import annotations

import base64
import binascii
import json
import logging
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

MARKER = "cremore-docker-auth-v1"
MAX_CONFIG_BYTES = 1 << 20
MAX_SECRET_BYTES = 8192
MAX_ENTRIES = 256
KINDS = ("password", "identitytoken", "registrytoken")


@dataclass(frozen=True)
class DockerCredential:
    """Docker 설정에서 꺼낸 자격증명 하나 (secret·username은 repr에 나오지 않는다)"""

    registry: str
    kind: str
    secret: bytes = field(repr=False)
    username: str = field(default="", repr=False)


def _valid_registry(value: object) -> bool:
    """
    registry 이름이 안전한 호스트 형식인지 확인

    허용 문자만 쓰고, http(s) 호스트에 계정·쿼리·조각이 없으며, 경로는 없음·/·/v1/·/v2/ 중 하나, 포트는 1~65535여야 한다.

    Args:
        value: auths의 키 (예: 'ghcr.io', 'https://index.docker.io/v1/')

    Returns:
        bool: 안전한 registry 이름이면 True
    """
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9.:/\[\]-]{1,512}", value):
        return False
    try:
        parsed = urlsplit(value if "://" in value else "https://" + value)
        return bool(parsed.hostname and parsed.scheme in ("http", "https")
                    and not parsed.username and not parsed.password and not parsed.query and not parsed.fragment
                    and parsed.path in ("", "/", "/v1/", "/v2/")
                    and (parsed.port is None or 1 <= parsed.port <= 65535))
    except ValueError as exc:
        logger.debug("valid_registry: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return False


def _unique(pairs):
    """중복 키가 있는 JSON 객체를 거절하는 object_pairs_hook"""
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("DOCKER_CONFIG_INVALID")
        result[key] = value
    return result


def parse_config(data: bytes) -> dict:
    """
    Docker 설정 바이트를 JSON 객체로 해석

    Args:
        data: 설정 파일 바이트 (최대 1 MiB)

    Returns:
        dict: 설정 객체

    Raises:
        ValueError: DOCKER_CONFIG_INVALID (크기 초과·JSON 오류·중복 키·객체가 아님)
    """
    if not isinstance(data, bytes) or len(data) > MAX_CONFIG_BYTES:
        raise ValueError("DOCKER_CONFIG_INVALID")
    try:
        config = json.loads(data, object_pairs_hook=_unique)
    except (ValueError, UnicodeError, RecursionError) as exc:
        logger.debug("parse_config: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        raise ValueError("DOCKER_CONFIG_INVALID") from None
    if not isinstance(config, dict):
        raise ValueError("DOCKER_CONFIG_INVALID")  # noqa: TRY004 -- 믿을 수 없는 입력에는 코드로 정한 오류를 돌려준다
    return config


def _secret(value: object) -> bytes:
    if not isinstance(value, str):
        return b""
    try:
        raw = value.encode("utf-8")
    except UnicodeError as exc:
        logger.debug("_secret: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return b""
    return raw if 0 < len(raw) <= MAX_SECRET_BYTES else b""


def inline_credentials(config: dict, registry: str | None = None) -> list[DockerCredential]:
    """
    설정의 auths에 직접 적힌 자격증명을 꺼냄

    auth는 base64 "사용자:비밀번호"로 풀어 비밀번호만 비밀로 쓰고, identitytoken·registrytoken은 값을 그대로 쓴다.
    registry 이름이 안전하지 않은 항목은 건너뛴다.

    Args:
        config: parse_config가 돌려준 설정
        registry: 이 registry만 (None이면 전부)

    Returns:
        list[DockerCredential]: registry 이름순 자격증명, auths가 객체가 아니거나 MAX_ENTRIES개를 넘으면 빈 목록
    """
    auths = config.get("auths", {})
    if not isinstance(auths, dict) or len(auths) > MAX_ENTRIES:
        return []
    result = []
    for server, entry in sorted(auths.items()):
        if (registry is not None and server != registry) or not _valid_registry(server) or not isinstance(entry, dict):
            continue
        auth = entry.get("auth")
        if isinstance(auth, str) and len(auth) <= 2 * MAX_SECRET_BYTES:
            try:
                decoded = base64.b64decode(auth, validate=True).decode("utf-8")
                username, separator, password = decoded.partition(":")
                password = password.strip("\x00")
            except (binascii.Error, UnicodeError, ValueError) as exc:
                logger.debug("inline_credentials: %s handled with a fallback", type(exc).__name__, exc_info=True,
                             extra=STACK_ONLY)
                separator = ""
            if separator and (raw := _secret(password)):
                result.append(DockerCredential(server, "password", raw, username))
        for kind in KINDS[1:]:
            if raw := _secret(entry.get(kind)):
                result.append(DockerCredential(server, kind, raw))
    return result


def _detection_view(credential: DockerCredential) -> bytes:
    """
    탐지 엔진이 스캔할 보기: 표지 줄 + 비밀 바이트

    Args:
        credential: Docker 자격증명

    Returns:
        bytes: b"cremore-docker-auth-v1 <종류> <registry>\\n" + 비밀
    """
    return f"{MARKER} {credential.kind} {credential.registry}\n".encode("ascii") + credential.secret


def decode_docker_auth(data: bytes, *, registry_filter):
    """
    스캔 덩어리가 Docker 설정이면 자격증명마다 "docker-auth" 보기를 만듦

    registry 이름은 safe_fact_text를 통과할 때만 그대로 두고 아니면 "-"로 바꾼다(registry 자리에 비밀이 실리지 않게).

    Args:
        data: 스캔할 바이트
        registry_filter: registry에 비밀이 없는지 검사하는 주입 함수.

    Returns:
        list[DecodedView]: 자격증명별 보기, Docker 설정이 아니거나 해석에 실패하면 빈 목록
    """
    from cremore.engine.detection.text_decoder_engine import DecodedView

    if not isinstance(data, bytes) or b'"auths"' not in data:  # 모든 스캔 덩어리가 지나가므로 Docker auths 맵만 해석
        return []
    try:
        credentials = inline_credentials(parse_config(data))
    except ValueError as exc:
        logger.debug("decode_docker_auth: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return []
    secrets = tuple(item.secret.decode("utf-8") for item in credentials)
    registries = {item.registry for item in credentials}
    safe = {registry: registry if registry_filter(registry, secrets=secrets) is not None else "-"
            for registry in registries}
    return [DecodedView(_detection_view(DockerCredential(safe[item.registry], item.kind, item.secret)), "docker-auth")
            for item in credentials]
