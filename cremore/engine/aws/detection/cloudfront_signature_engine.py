"""
외부 호출 없이 하는 CloudFront 서명 URL·쿠키 정책 해석(보호된 리소스는 요청하지 않는다)

https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/private-content-creating-signed-url-custom-policy.html
정책 바이트를 정확히 증명하는 것은 서명뿐이다. 쿠키 속성은 리소스를 증명하지 않는다.
"""

from __future__ import annotations

import base64
import binascii
import fnmatch
import ipaddress
import json
import logging
import re
from urllib.parse import unquote, urlsplit

from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

KEY_ID = re.compile(r"[A-Za-z0-9]{1,128}")
_HOST = re.compile(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?")
_FIELDS = frozenset({"Expires", "Policy", "Signature", "Key-Pair-Id", "Hash-Algorithm"})
MAX_LENGTH = 16384


def _decode(value):
    """CloudFront식 URL 안전 base64('-'·'~'·'_')를 디코딩"""
    if not re.fullmatch(r"[A-Za-z0-9~_-]{1,16384}", value):
        raise ValueError("INVALID_ENCODING")
    return base64.b64decode(value.translate(str.maketrans("-~_", "+/=")), validate=True)


def _unique(pairs):
    """중복 키가 있는 JSON·필드를 거절하는 pairs 변환 함수"""
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("DUPLICATE_FIELD")
        result[key] = value
    return result


def _url(value):
    """리소스 URL을 검증해 분해 (http(s)·호스트 형식이어야 하고 계정 정보·포트·조각은 없어야 함)"""
    if not isinstance(value, str) or not value or len(value) > MAX_LENGTH or re.search(r"[\s\\\x00-\x1f\x7f]", value):
        raise ValueError("INVALID_RESOURCE")
    parts = urlsplit(value)
    if (parts.scheme not in ("https", "http") or not parts.hostname or not _HOST.fullmatch(parts.hostname)
            or parts.username or parts.password or parts.port is not None or parts.fragment):
        raise ValueError("INVALID_RESOURCE")
    return parts


def _epoch(value):
    """정책의 시각(epoch 초)이 양의 정수인지 확인"""
    if type(value) is not int or not 0 < value <= 9223372036854775807:
        raise ValueError("INVALID_TIME")
    return value


def _glob(value, pattern):
    """세미콜론으로 나눈 조각마다 와일드카드 패턴과 맞는지 확인 (조각 수가 같아야 함)"""
    values, patterns = value.split(";"), pattern.split(";")
    return len(values) == len(patterns) and all(
        fnmatch.fnmatchcase(part, match.replace("[", "[[]")) for part, match in zip(values, patterns, strict=True))


def _resource_matches(pattern, resource):
    """정책 Resource 패턴이 리소스 URL과 맞는지(리소스를 모르면 패턴 형식만 확인하고 True)"""
    if pattern in (None, "*"):
        return True
    if not isinstance(pattern, str) or len(pattern) > MAX_LENGTH or re.search(r"[\s\\\x00-\x1f\x7f#]", pattern):
        raise ValueError("INVALID_RESOURCE")
    if "://" not in pattern:
        if not pattern.startswith("*"):
            raise ValueError("INVALID_RESOURCE")
        pattern = "*://" + pattern
    scheme, rest = pattern.split("://", 1)
    domain, slash, path = rest.partition("/")
    if scheme not in ("http", "https", "*") or not domain or not re.fullmatch(r"[A-Za-z0-9.*?-]+", domain):
        raise ValueError("INVALID_RESOURCE")
    path, question, query = ("/" + path if slash else "").partition("?")
    if domain.endswith("*") and not slash:
        path, query = "/*", "*"
    elif path.endswith("*") and not question:
        query = "*"
    if resource is None:
        return True
    parts = _url(resource)
    # 와일드카드는 프로토콜·도메인·경로·쿼리 경계나 리터럴 세미콜론을 넘지 못한다
    return all(_glob(value, match) for value, match in ((parts.scheme, scheme), (parts.netloc, domain),
               (parts.path, path), (parts.query, query)))


def _policy(raw, resource):
    """사용자 지정 정책을 엄격히 해석해 (호스트, DateLessThan, DateGreaterThan)를 돌려줌"""
    body = json.loads(raw, object_pairs_hook=_unique)
    if not isinstance(body, dict) or set(body) != {"Statement"}:
        raise ValueError("INVALID_POLICY")
    statements = body["Statement"]
    if not isinstance(statements, list) or len(statements) != 1 or not isinstance(statements[0], dict):
        raise ValueError("INVALID_POLICY")
    statement = statements[0]
    if set(statement) - {"Resource", "Condition"}:
        raise ValueError("INVALID_POLICY")
    if "Resource" in statement and not isinstance(statement["Resource"], str):
        raise ValueError("INVALID_RESOURCE")
    condition = statement.get("Condition")
    if not isinstance(condition, dict) or set(condition) - {"DateLessThan", "DateGreaterThan", "IpAddress"}:
        raise ValueError("INVALID_POLICY")
    times = {}
    for name in ("DateLessThan", "DateGreaterThan"):
        value = condition.get(name)
        if name not in condition and name == "DateGreaterThan":
            continue
        if not isinstance(value, dict) or set(value) != {"AWS:EpochTime"}:
            raise ValueError("INVALID_TIME")
        times[name] = _epoch(value["AWS:EpochTime"])
    if times.get("DateGreaterThan", 0) >= times["DateLessThan"]:
        raise ValueError("INVALID_TIME")
    if "IpAddress" in condition:
        value = condition["IpAddress"]
        if not isinstance(value, dict) or set(value) != {"AWS:SourceIp"} or not isinstance(value["AWS:SourceIp"], str):
            raise ValueError("INVALID_IP")
        if "/" not in value["AWS:SourceIp"] or ipaddress.ip_network(value["AWS:SourceIp"], strict=False).version != 4:
            raise ValueError("INVALID_IP")
    pattern = statement.get("Resource")
    if not _resource_matches(pattern, resource):
        raise ValueError("RESOURCE_MISMATCH")
    hostname = _url(resource).hostname if resource else ""
    if not hostname and isinstance(pattern, str):
        try:
            hostname = _url("https://" + pattern[4:] if pattern.startswith("*://") else pattern).hostname
        except ValueError as exc:
            # 와일드카드 도메인은 명시한 리소스 맥락이 있어야 하며, 호스트를 추정해 승인하지 않는다
            logger.debug("_policy: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
    return hostname, times["DateLessThan"], times.get("DateGreaterThan")


def parse(secret, *, resource=None):
    """
    CloudFront 서명 URL이나 서명 쿠키 묶음(Policy 또는 Expires, Signature, Key-Pair-Id)을 해석

    쿠키는 첫 줄에 정확한 리소스 URL이 올 수 있다. 리소스 맥락이 없는 canned 쿠키는 탐지되지만 검증할 수 없다.

    Args:
        secret: 서명 URL, 또는 (리소스 URL 한 줄 뒤에 올 수 있는) CloudFront-* 쿠키 줄
        resource: 리소스 URL (쿠키에 함께 오지 않았을 때)

    Returns:
        dict | None: kind('cloudfront_url'|'cloudfront_cookie')·hostname·kid·policy(서명한 정책 바이트, 리소스를
            모르는 canned 쿠키는 None)·signature·hash·expires·started, 형식이 맞지 않으면 None
    """
    if not isinstance(secret, str) or not 0 < len(secret) <= MAX_LENGTH:
        return None
    try:
        first, newline, rest = secret.strip().partition("\n")
        cookie = "CloudFront-" in secret and (bool(newline) or not first.startswith(("https://", "http://")))
        if cookie:
            if newline and first.startswith(("https://", "http://")):
                resource, secret = first, rest
            fields = []
            for item in re.split(r"[;\r\n]+", secret):
                item = item.strip()
                item = re.sub(r"^(?:Set-Cookie|Cookie):\s*", "", item, flags=re.IGNORECASE)
                if not item.startswith("CloudFront-"):
                    continue
                key, equal, value = item.removeprefix("CloudFront-").partition("=")
                if not equal or key not in _FIELDS:
                    raise ValueError("INVALID_COOKIE")
                fields.append((key, value))
            params = _unique(fields)
            kind = "cloudfront_cookie"
        else:
            parts = _url(secret)
            fields, retained = [], []
            for item in parts.query.split("&"):
                key, equal, value = item.partition("=")
                decoded = unquote(key, errors="strict")
                if decoded in _FIELDS:
                    if not equal:
                        raise ValueError("INVALID_QUERY")
                    fields.append((decoded, unquote(value, errors="strict")))
                else:
                    retained.append(item)
            params = _unique(fields)
            resource = secret.split("?", 1)[0] + (("?" + "&".join(retained)) if retained else "")
            kind = "cloudfront_url"
        if not {"Signature", "Key-Pair-Id"} <= params.keys() or (("Policy" in params) == ("Expires" in params)):
            return None
        if not KEY_ID.fullmatch(params["Key-Pair-Id"]) or params.get("Hash-Algorithm", "SHA1") not in ("SHA1", "SHA256"):
            return None
        signature = _decode(params["Signature"])
        if not 8 <= len(signature) <= 512:
            return None
        if resource is not None:
            _url(resource)
        if "Policy" in params:
            policy = _decode(params["Policy"])
            hostname, expires, started = _policy(policy, resource)
        else:
            if not re.fullmatch(r"[0-9]{1,19}", params["Expires"]):
                return None
            expires, started = _epoch(int(params["Expires"])), None
            hostname = _url(resource).hostname if resource else ""
            policy = (json.dumps({"Statement": [{"Resource": resource, "Condition": {
                "DateLessThan": {"AWS:EpochTime": expires}}}]}, separators=(",", ":"), ensure_ascii=False).encode()
                if resource else None)
        return {"kind": kind, "hostname": hostname, "kid": params["Key-Pair-Id"], "policy": policy,
                "signature": signature, "hash": params.get("Hash-Algorithm", "SHA1"), "expires": expires,
                "started": started}
    except (ValueError, TypeError, KeyError, binascii.Error, UnicodeError, RecursionError):
        logger.debug("parse: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return None
