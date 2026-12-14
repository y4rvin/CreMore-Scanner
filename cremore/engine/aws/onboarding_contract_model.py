"""AWS 온보딩과 신원 검사에서 함께 쓰는 입력·오류 계약.

1. 계정과 리전 형식을 고정한다.
2. SaaS·클라우드 거절을 고정 코드로 구분한다.
"""

import re

ACCOUNT_ID = re.compile(r"[0-9]{12}")
REGION = re.compile(r"[a-z]{2,4}(?:-[a-z]+)+-[0-9]+")


class OnboardingValueError(ValueError):
    """온보딩 입력·상태 거절(고정 코드)"""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def access_denied(exc):
    """SDK 오류가 온보딩 권한 거절인지 고정 오류 코드로 구분한다.

    Args:
        exc: SaaS·클라우드 호출에서 발생한 예외. response가 없으면 거절로 간주하지 않는다.

    Returns:
        bool: 알려진 AWS 권한 거절 코드이면 True.
    """
    code = str(getattr(exc, "response", {}).get("Error", {}).get("Code", "")) if hasattr(exc, "response") else ""
    return code in ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "AuthorizationError")
