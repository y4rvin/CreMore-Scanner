"""
위험 검증 기록이 쓰는 SaaS·클라우드 증거 모듈(AWS 권한)의 등록: 검증 기록은 이 함수로만 SaaS·클라우드 모듈에 닿는다

1. 함수 하나가 SaaS·클라우드 모듈 하나를 돌려준다. SaaS·클라우드 모듈은 함수를 부를 때 처음 불러온다
"""


def aws_permission_evidence():
    """AWS 권한 시뮬레이션 근거(저장한 권한 스냅숏·위험 신호)"""
    from cremore.engine.aws.investigation import permission_evidence_engine

    return permission_evidence_engine
