"""쪽 넘김이 끝까지 됐다는 근거를 명시하는 예산 안의 IAM 읽기"""

from __future__ import annotations

from cremore.config import (
    AWS_IAM_MAX_PAGES,
)


class IamPaginationError(ValueError):
    """쪽 넘김이 끝나지 않았거나 순환한 오류(IAM_PAGINATION_INCOMPLETE)"""

    code = "IAM_PAGINATION_INCOMPLETE"


def iam_pages(call, **kwargs):
    """
    IAM 목록 쪽을 한 번씩 돌려줌

    Args:
        call: IAM 목록 함수 (예: client.list_users)
        **kwargs: call에 넘길 인자 (Marker는 여기서 붙인다)

    Returns:
        Iterator[dict]: 쪽 응답

    Raises:
        IamPaginationError: 응답 모양이 잘못됐거나, Marker가 비었거나 반복되거나, 100쪽을 넘을 때
    """
    marker, seen = None, set()
    for _ in range(AWS_IAM_MAX_PAGES):
        page = call(**kwargs, **({"Marker": marker} if marker else {}))
        if not isinstance(page, dict) or type(page.get("IsTruncated", False)) is not bool:
            raise IamPaginationError(IamPaginationError.code)
        yield page
        if not page.get("IsTruncated", False):
            return
        marker = page.get("Marker")
        if not isinstance(marker, str) or not marker or len(marker) > 4096 or marker in seen:
            raise IamPaginationError(IamPaginationError.code)
        seen.add(marker)
    raise IamPaginationError(IamPaginationError.code)
