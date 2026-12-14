"""격리 문서 리더가 공유하는 중단·손상 예외."""

class LimitReachedError(Exception):
    """한도에 닿아 읽기를 멈춤 (사유는 Reader.reason에 남는다)"""


class InvalidDocumentError(Exception):
    """문서 구조가 맞지 않음"""
