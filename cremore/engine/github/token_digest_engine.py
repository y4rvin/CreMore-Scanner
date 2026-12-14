"""
GitHub가 문서화한 토큰 해시(SHA-256)를 설치 키로 다시 지문화한 비교값

발견한 토큰으로 인증하지 않는 수동 대조다.
"""

import hashlib
import hmac

SCHEME = "github-token-sha256/hmac-sha256-v1"
DOMAIN = b"cremore/github-token-sha256/v1\x00"


def comparison_fingerprint(provider_digest: bytes, key: bytes) -> str:
    """
    토큰의 SHA-256 digest를 설치 키 HMAC-SHA256 지문으로 바꿈

    Args:
        provider_digest: 토큰의 SHA-256 digest 32바이트 (GitHub hashed_token을 디코드한 값)
        key: 설치 지문 키 (32바이트 이상)

    Returns:
        str: 16진수 HMAC 지문
    """
    if not isinstance(provider_digest, bytes) or len(provider_digest) != 32:
        raise ValueError("GITHUB_INVALID_PROVIDER_DIGEST")
    if not isinstance(key, bytes) or len(key) < 32:
        raise ValueError("GITHUB_COMPARISON_KEY_REQUIRED")
    return hmac.new(key, DOMAIN + provider_digest, hashlib.sha256).hexdigest()


def token_fingerprint(token: bytes, key: bytes) -> str:
    """
    관측한 토큰 바이트를 그대로 해시해 comparison_fingerprint와 같은 형태의 지문을 만듦

    토큰으로 인증하지 않고 값을 보관하지도 않는다.

    Args:
        token: 발견한 토큰 바이트
        key: 설치 지문 키

    Returns:
        str: 16진수 HMAC 지문
    """
    return comparison_fingerprint(hashlib.sha256(token).digest(), key)


# 접두사로 아는 토큰 종류. ghs_·ghr_에는 종류를 붙이지 않는다
_FAMILIES = (("github_pat_", "fine_grained_pat"), ("ghp_", "classic_pat"),
             ("gho_", "oauth_app_user_token"), ("ghu_", "github_app_user_token"))


def issuer_facts(facts: dict, secret: bytes, match: bytes, key: bytes) -> None:
    """
    GitHub 토큰의 발급자 비교 재료(토큰 지문, 접두사로 아는 토큰 종류)를 facts에 더함

    Args:
        facts: 탐지 결과의 issuer_comparison (여기에 키를 더한다)
        secret: 발견한 토큰 바이트
        match: 탐지기가 잡은 전체 일치 (쓰지 않는다)
        key: 설치 지문 키 (32바이트 이상)
    """
    facts["github_token_digest"] = token_fingerprint(secret, key)
    text = secret.decode("utf-8", "replace")
    family = next((family for prefix, family in _FAMILIES if text.startswith(prefix)), None)
    if family:
        facts["github_token_family"] = family
