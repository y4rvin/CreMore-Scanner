"""
콘텐츠 소스 SaaS·클라우드 규칙(Notion)의 등록: 탐지 결과 표시·목록 저장·스캔 범위·스캔 트리거는 이 함수로만 SaaS·클라우드 모듈에 닿는다

1. 함수 하나가 SaaS·클라우드 모듈 하나를 돌려준다. SaaS·클라우드 모듈을 함수를 부를 때 처음 불러온다 — 부르는 쪽은 모듈 머리에서 쓰던
   것은 모듈 머리에서, 함수 안에서 쓰던 것은 그 함수 안에서 부른다
2. Notion: 페이지 표시(안전한 제목·주소)와 목록 항목 보호, 페이지 ID 정규화, 확인한 웹훅 구독 목록
"""


def notion_content():
    """Notion 페이지 표시·목록 항목 보호"""
    from cremore.engine.notion import content_engine

    return content_engine


def notion_page_identity():
    """Notion 페이지 ID 정규화"""
    from cremore.engine.notion import page_identity_engine

    return page_identity_engine


def notion_webhooks():
    """Notion 웹훅 구독 목록"""
    from cremore.engine.notion import notion_webhook_store

    return notion_webhook_store
