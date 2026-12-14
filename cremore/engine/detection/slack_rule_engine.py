"""Slack 토큰 형식 룰.

1. SaaS·클라우드 접두사와 기존 길이·문자 경계를 탐지 정의로 만든다.
2. 공통 탐지 엔진에 정의만 제공하며 네트워크 유효성 검증은 하지 않는다.
"""

from cremore.config import SLACK_TOKEN_DOCS_URL
from cremore.engine.detection.rule_catalog_engine import prefix_detector


def slack_definitions():
    """기존 Slack 접두사 휴리스틱을 공통 엔진의 정의로 반환한다.

    Returns:
        list[Definition]: OAuth 토큰과 앱 수준 토큰 정의. 일치는 실제 사용 가능성을 뜻하지 않는다.
    """
    return [prefix_detector(
        "slack-oauth-token-v1", "Slack OAuth token", "slack", "SLACK_OAUTH_TOKEN",
        ("xoxb-", "xoxp-", "xoxe.", "xoxe-"),
        r"(?:xox[bp]-[A-Za-z0-9-]{20,250}|xoxe[.-][A-Za-z0-9.-]{20,400})", SLACK_TOKEN_DOCS_URL,
        description="Slack 실시간 메시지에서 xoxb-/xoxp- 뒤 20~250자 또는 xoxe./xoxe- 뒤 20~400자의 "
                    "토큰 후보를 찾습니다. 허용 문자와 앞뒤 경계를 검사하는 휴리스틱이며 발급·유효성은 검증하지 않습니다."),
        prefix_detector("slack-app-token-v1", "Slack app-level token", "slack", "SLACK_APP_TOKEN",
                        ("xapp-",), r"xapp-[A-Za-z0-9-]{30,400}", SLACK_TOKEN_DOCS_URL,
                        description="Slack 실시간 메시지에서 xapp- 뒤 영숫자·하이픈 30~400자의 앱 수준 토큰 후보를 "
                                    "찾습니다. 앞뒤 경계를 검사하며 발급·유효성은 검증하지 않습니다.")]
