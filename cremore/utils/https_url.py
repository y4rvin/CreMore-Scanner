"""인증 신뢰 자료를 받는 HTTPS 주소의 공통 검사.

1. URL 구문에서 제어 문자·사용자 정보·프래그먼트를 거절한다.
2. HTTPS origin을 같은 규칙으로 정규화해 설정과 실제 전송 경계에서 쓴다.
"""

from urllib.parse import urlsplit


def https_origin(url: str) -> tuple[str, str, int]:
    """인증된 전송을 사용하는 URL의 origin을 구한다.

    Args:
        url: 경로와 쿼리를 포함할 수 있는 HTTPS URL.

    Returns:
        tuple[str, str, int]: scheme·소문자 호스트·실제 포트. 잘못된 주소는 ValueError.
    """
    # 2048자는 기존 endpoint 구문 한도다. config도 이 검사를 쓰므로 여기서 config를 import하지 않는다.
    if not isinstance(url, str) or len(url) > 2048 or any(ord(c) <= 32 for c in url) or "\\" in url:
        raise ValueError("HTTPS_ENDPOINT_REQUIRED")
    parsed = urlsplit(url)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or parsed.fragment or parsed.port == 0):
        raise ValueError("HTTPS_ENDPOINT_REQUIRED")
    return "https", parsed.hostname.lower(), parsed.port or 443
