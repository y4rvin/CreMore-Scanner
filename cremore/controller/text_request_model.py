"""댓글과 저장하지 않는 초안 검사에서 공유하는 입력 모델.

1. 두 HTTP 자원의 글 길이·추가 필드 거절 규칙을 한 곳에서 유지한다.
"""

from pydantic import BaseModel, ConfigDict, Field

from cremore.service.finding_annotation_service import MAX_TEXT


class TextBody(BaseModel):
    """글 하나 (댓글·초안 검사)"""

    model_config = ConfigDict(extra="forbid")
    text: str = Field(min_length=1, max_length=MAX_TEXT)
