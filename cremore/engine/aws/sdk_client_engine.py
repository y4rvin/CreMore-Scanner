"""AWS SDK 기본 생성 경계.

1. SDK의 기본 자격증명 체인과 호출자가 넘긴 옵션을 그대로 사용한다.
2. 읽기 허용 범위와 계정 위임은 기존 호출자가 감싼 검사기에 맡긴다.
"""
def client(service, **kwargs):
    """AWS 서비스 클라이언트 생성.

    Args:
        service: SDK 서비스 이름.
        **kwargs: boto3.client의 기존 옵션.

    Returns:
        SDK 클라이언트.
    """
    import boto3
    return boto3.client(service, **kwargs)

def session(**kwargs):
    """AWS 세션 생성.

    Args:
        **kwargs: boto3.Session의 기존 옵션.

    Returns:
        SDK 세션.
    """
    import boto3
    return boto3.Session(**kwargs)
