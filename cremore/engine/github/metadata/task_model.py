"""GitHub 수집 작업의 순수 값 생성.

1. 입력 맥락을 복사한다.
2. 페이지 처리기와 Actions 읽기에 같은 작업 모양을 제공한다.
"""

from copy import deepcopy


def task(enterprise, org, kind, path, *, auth="org", paginated=True, collection_key=None,
         context=None, priority=50):
    """
    수집 작업 하나

    Args:
        enterprise: 엔터프라이즈 slug
        org: 조직 이름
        kind: 작업 종류
        path: 요청 경로
        auth: 쓸 토큰 종류 (기본 'org')
        paginated: 페이지가 있는 목록인지
        collection_key: 응답 dict에서 목록을 꺼낼 키
        context: 작업 맥락 (복사해 넣는다)
        priority: 우선순위 (작을수록 먼저)

    Returns:
        dict: 작업
    """
    return {"kind": kind, "scope": org, "org": org, "enterprise": enterprise, "auth": auth,
            "path": path, "paginated": paginated, "collection_key": collection_key,
            "context": deepcopy(context or {}), "priority": priority}
