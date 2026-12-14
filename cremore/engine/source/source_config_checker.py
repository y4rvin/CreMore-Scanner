"""소스 설정 검사 규칙: SaaS·클라우드 API 주소와 소스 경로"""

from urllib.parse import urlsplit


def https_base(value):
    """
    SaaS·클라우드 API 주소 검사(https, 사용자 정보·쿼리·프래그먼트·점 경로·백분율 인코딩 없음)

    Args:
        value: 주소

    Returns:
        str: 끝 슬래시를 뗀 주소, 맞지 않으면 ValueError

    Examples:
        "https://ghe.example.com/api/v3/" -> "https://ghe.example.com/api/v3"
    """
    if not isinstance(value, str) or len(value) > 2048 or any(ord(c) < 33 for c in value):
        raise ValueError("INVALID_PROVIDER_ENDPOINT")
    parsed = urlsplit(value)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment
            or any(part in (".", "..") for part in parsed.path.split("/")) or "%" in parsed.path or "\\" in value):
        raise ValueError("HTTPS_PROVIDER_ENDPOINT_REQUIRED")
    return value.rstrip("/")


def path(value, *, literal=False):
    """
    소스 경로 검사(제어 문자·백슬래시·점 구간 없음)

    Args:
        value: 경로
        literal: True면 앞뒤 슬래시를 그대로 둔다

    Returns:
        str: 경로, 맞지 않으면 ValueError(INVALID_SOURCE_PATH)

    Examples:
        "/docs/" -> "docs"
    """
    if not isinstance(value, str) or len(value) > 1024 or any(ord(c) < 32 for c in value) or "\\" in value or any(p in (".", "..") for p in value.split("/")):
        raise ValueError("INVALID_SOURCE_PATH")
    return value if literal else value.strip("/")
