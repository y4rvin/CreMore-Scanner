"""
DB 계층 없이 import할 수 있는 coverage 오류 타입

coverage_store는 SQLAlchemy를 import한다. 이 오류를 던지거나 잡기만 하는 SaaS·클라우드 라이브러리와 수집기 runtime이
import만으로 DB 계층 전체를 불러오지 않도록 따로 둔다. coverage_store.CoverageError는 이 클래스를 다시 내보내므로
두 import 경로는 같은 객체를 가리킨다.
"""


class CoverageError(ValueError):
    """coverage 계층의 오류. 메시지에 CONNECTION_NOT_FOUND 같은 오류 코드를 담는다"""
