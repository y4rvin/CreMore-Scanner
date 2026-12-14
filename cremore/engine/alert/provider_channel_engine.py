"""
알림·연락 채널 SaaS(Slack 앱)의 등록: 알림 전송·알림 메시지·연락 경로·시작 설정 검사는 이 함수로만 Slack 앱 모듈에 닿는다

1. 함수 하나가 SaaS·클라우드 모듈 하나를 돌려준다. Slack 앱 모듈이 알림·연락 설정 저장소를 다시 import하므로 함수를 부를 때 처음
   불러온다 — 부르는 쪽은 모듈 머리에서 쓰던 것은 모듈 머리에서, 함수 안에서 쓰던 것은 그 함수 안에서 부른다
2. 메시지 카드(알림 메시지 블록), 설치 수명(인증이 무효가 된 봇 설정 끄기), 앱 환경(저장한 앱·시작 설정 검사)
"""


def slack_card():
    """Slack 메시지 카드(필드·심각도·메시지 블록)"""
    from cremore.engine.slack import message_card_engine

    return message_card_engine


def slack_installation():
    """Slack 앱 설치 수명(무효 인증 코드·설치 끄기)"""
    from cremore.engine.slack import installation_lifecycle_engine

    return installation_lifecycle_engine


def slack_environment():
    """Slack 앱 환경(저장한 앱 확인·시작 설정 검사)"""
    from cremore.engine.slack import app_environment_engine

    return app_environment_engine
