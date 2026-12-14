"""AWS 인벤토리의 순수 파티션·시각 변환.

1. 리전 접두사로 파티션을 고른다.
2. SDK 시각을 길이 제한이 있는 ISO 값으로 바꾼다.
"""

from datetime import UTC, datetime

from cremore.engine.coverage.collection_budget_engine import iso


def partition(region: str) -> str:
    """
    리전의 AWS 파티션

    Args:
        region: 리전 (예: 'us-east-1')

    Returns:
        str: 파티션

    Examples:
        'us-gov-west-1' -> 'aws-us-gov'
        'cn-north-1' -> 'aws-cn'
        'eusc-de-east-1' -> 'aws-eusc'
        'us-east-1' -> 'aws'
    """
    return ("aws-us-gov" if region.startswith("us-gov-") else "aws-cn" if region.startswith("cn-")
            else "aws-eusc" if region.startswith("eusc-") else "aws")


def timestamp_text(value):
    """SDK datetime이나 epoch 초를 시간대 있는 ISO 시각으로(그 밖의 값은 빈 문자열)

    Args:
        value: SDK datetime이나 epoch 초 값.

    Returns:
        str: 시간대가 있는 40자 이하 ISO 시각. 지원하지 않는 형식·시간대 누락이면 빈 문자열.
            epoch가 datetime의 범위를 넘으면 변환 예외가 전파된다.
    """
    if isinstance(value, int | float) and not isinstance(value, bool):
        value = datetime.fromtimestamp(value, UTC)
    text = iso(value) if isinstance(value, datetime) else ""
    if text and datetime.fromisoformat(text).tzinfo is None:
        return ""
    return text if len(text) <= 40 else ""
