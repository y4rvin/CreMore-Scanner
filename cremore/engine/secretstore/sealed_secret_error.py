"""봉인 방식에 독립적인 비밀 개봉 오류 계약."""

class SealedSecretError(ValueError):
    """봉인한 자격증명을 만들거나 열 수 없음 (오류 문구에 비밀 값은 싣지 않는다)"""
