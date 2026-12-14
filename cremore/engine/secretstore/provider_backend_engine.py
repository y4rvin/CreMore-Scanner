"""
봉인·비밀 해석이 쓰는 SaaS·클라우드 원천(AWS KMS, GitHub App 토큰)의 등록: 봉인 키·비밀 해석은 이 함수로만 SaaS·클라우드 모듈에 닿는다

1. 함수 하나가 SaaS·클라우드 모듈 하나를 돌려준다. SaaS·클라우드 모듈은 함수를 부를 때 처음 불러온다(KMS를 쓰지 않는 설치는 AWS
   모듈을 불러오지 않는다)
"""


def aws_kms():
    """AWS KMS가 보관한 봉인 마스터 키"""
    from cremore.engine.aws import kms_sealing_engine

    return kms_sealing_engine


def github_app_auth():
    """GitHub App 설치 토큰 원천"""
    from cremore.engine.github import app_auth_engine

    return app_auth_engine
