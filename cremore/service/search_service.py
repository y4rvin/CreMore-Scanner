"""
목록 검색 (대시보드와 다른 API 소비자가 함께 쓴다)

검색 묶음(연결·AWS 계정·발견·자산·관리 객체)마다 목록으로 볼 수 있는 것을 찾는다. 거르기·정렬·자르기·세기는 저장소가 한다.
"""

from __future__ import annotations

from cremore.engine.onboarding import connection_catalog_engine


def _managed_object_search(repo, needle: str, limit: int, offset=0):
    """
    schema 2 발급 목록을 검색 결과로

    관측이 실제로 기록한 객체만 찾으므로 결과는 늘 수집이 본 것이다. 거르기와 세기는 저장소가 한다.

    Args:
        repo: Repository
        needle: 찾을 글 (소문자, 200자까지)
        limit: 최대 개수

    Returns:
        tuple: (결과 목록, 전체 수)
    """
    from cremore.engine.coverage.metadata_store import MetadataStore

    page = MetadataStore(repo).inventory(q=needle, limit=limit, offset=offset, details=False, exclude_purposes=())
    items = [{"kind": "managed_object", "id": str(row["id"]), "label": row["object_id"],
              "provider": row["provider"],
              # tenant는 SaaS·클라우드가 확인했을 때만 보인다. 아니면 "이 객체가 어디 있나"의 정직한 답은 origin이다
              "context": row["tenant"] if row["tenant_confirmed"] else row["origin"],
              "detail": row["object_kind"]}
             for row in page["items"]]
    return items, page["total"]


def search_payload(repo, q: str, limit: int, *, kind: str | None = None, offset: int = 0) -> dict:
    """
    목록으로 볼 수 있는 객체를 맥락과 함께 찾는다

    거르기·정렬·자르기·세기는 저장소에서 하므로, 답이 모든 행을 먼저 메모리에 읽는 데 기대지 않는다.

    Args:
        repo: Repository
        q: 찾을 글 (앞뒤 공백을 지우고 소문자로, 200자까지)
        limit: 묶음마다 최대 개수

    Returns:
        dict: query·limit·groups(묶음마다 찾았는지·전체 수·결과, 부분 카탈로그면 partial)
    """

    needle = q.strip().lower()[:200]

    def group(kind: str, search):
        """
        검색 묶음 하나의 결과

        Args:
            kind: 묶음 종류
            search: (항목 목록, 전체 수[, 부분 카탈로그인지])를 돌려주는 검색 함수

        Returns:
            dict: kind·permitted·searched·reason·total·items (카탈로그가 부분이면 partial)
        """
        items, total, *rest = search()
        found = {"kind": kind, "permitted": True, "searched": True, "reason": "", "total": total, "items": items}
        if rest and rest[0]:
            # 카탈로그가 부분이면 여기 없다는 것이 없다는 증거가 아니다
            found["partial"] = True
        return found

    return {
        "query": needle,
        "limit": limit,
        "groups": [group(name, search) for name, search in (
            ("provider_connection", lambda: repo.search_provider_connections(
                needle, limit, connection_catalog_engine.providers(), offset)),
            ("connection", lambda: repo.search_connections(needle, limit, offset)),
            ("aws_account", lambda: repo.search_aws_accounts(needle, limit, offset)),
            ("finding", lambda: repo.search_findings(needle, limit, offset)),
            ("asset", lambda: repo.search_assets(needle, limit, offset)),
            ("managed_object", lambda: _managed_object_search(repo, needle, limit, offset)),
        ) if kind is None or name == kind],
    }
