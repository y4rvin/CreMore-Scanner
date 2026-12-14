"""
커버리지 대조가 쓰는 SaaS·클라우드 모듈의 등록: 발급·메타데이터 대조는 이 함수로만 SaaS·클라우드 모듈에 닿는다

1. 함수 하나가 SaaS·클라우드 모듈 하나를 돌려준다. SaaS·클라우드 모듈은 함수를 부를 때 처음 불러온다 — SaaS·클라우드 모듈이 coverage를 다시
   import하므로, 부르는 쪽은 모듈 머리에서 쓰던 것은 모듈 머리에서, 함수 안에서 쓰던 것은 그 함수 안에서 부른다
2. GitHub: 토큰 지문 방식, 자격증명 대조, 감사 토큰 다리, App 신원 연결, 비밀 스캔 알림 연결, 연결 선택지 계약
3. AWS: account access approval and CloudTrail lookup
"""


def github_token_digest():
    """GitHub 토큰 지문(지문 방식 SCHEME)"""
    from cremore.engine.github import token_digest_engine

    return token_digest_engine


def github_credential_correlation():
    """GitHub SSO 승인 행과 정확히 이어진 classic PAT의 같은 토큰 판정·SSO 감사 신호"""
    from cremore.engine.github.metadata import credential_correlation_engine

    return credential_correlation_engine


def github_audit_bridge():
    """GitHub 감사 로그 토큰 ID 다리"""
    from cremore.engine.github.metadata import audit_bridge_engine

    return audit_bridge_engine


def github_identity_link():
    """GitHub App 신원 연결"""
    from cremore.engine.github.metadata import identity_link_engine

    return identity_link_engine


def github_alert_link():
    """GitHub 비밀 스캔 알림 연결"""
    from cremore.engine.github import alert_link_engine

    return alert_link_engine


def github_option_contract():
    """GitHub 연결 선택지 계약(메타데이터 연결 spec 검사)"""
    from cremore.engine.github.metadata import option_contract_engine

    return option_contract_engine


def aws_account_access():
    """AWS 계정 접근 승인(scanner 거절 이유)"""
    from cremore.engine.aws import account_access_checker

    return account_access_checker


def aws_cloudtrail_view():
    """AWS CloudTrail 조회 저장소"""
    from cremore.engine.aws import cloudtrail_view_store

    return cloudtrail_view_store
