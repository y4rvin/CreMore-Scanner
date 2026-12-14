"""발견 맥락(담당자·작성자·접근 권한) 저장(finding_contexts)과 화면에 보이는 모양"""

from __future__ import annotations

import copy
import uuid

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert

from cremore.engine.store.schema import finding_contexts
from cremore.utils.database import Database
from cremore.utils.time_format import utc_now

_UPSERT_CONTEXT = pg_insert(finding_contexts)
UPSERT_CONTEXT_QUERY = _UPSERT_CONTEXT.on_conflict_do_update(
    index_elements=[finding_contexts.c.finding_id],
    set_={name: _UPSERT_CONTEXT.excluded[name] for name in ("status", "body", "summary", "collected_at", "updated_at")})


def _contexts_query(columns, chunk, unfinished=False):
    """보관 중인 모든 맥락(chunk None) 또는 ``chunk`` 안 finding의 ``columns`` 조회문(고르는 컬럼이 호출마다 다르다).
    unfinished면 다 읽은(COMPLETE) 맥락은 뺀다"""
    statement = select(finding_contexts.c.finding_id, *(finding_contexts.c[name] for name in columns))
    if unfinished:
        statement = statement.where(finding_contexts.c.status != "COMPLETE")
    return statement if chunk is None else statement.where(finding_contexts.c.finding_id.in_(chunk))


class ContextStore:
    """
    발견 맥락(finding_contexts) 읽기·쓰기

    Args:
        repo: 저장소
    """

    def __init__(self, repo):
        self.repo, self.engine = repo, repo.engine

        self.table = finding_contexts

    def _read(self, columns, finding_ids=None, *, unfinished=False) -> dict:
        """이 finding들(None이면 전부)의 ``{finding_id: {column: value}}``, 조회 한 번에 id 500개씩(unfinished면 COMPLETE 빼고)"""
        wanted = None if finding_ids is None else list({uuid.UUID(str(value)) for value in finding_ids})
        out = {}
        with self.engine.connect() as conn:
            for chunk in [None] if wanted is None else [wanted[start:start + 500] for start in range(0, len(wanted), 500)]:
                for row in Database.execute(conn, _contexts_query(columns, chunk, unfinished)).mappings():
                    out[row["finding_id"]] = {name: row[name] for name in columns}
        return out

    def get(self, finding_id):
        """
        finding 하나의 맥락 행 전체

        Args:
            finding_id: finding id

        Returns:
            dict | None: finding_id·status·body·summary·collected_at·updated_at, 없으면 None
        """
        found = self._read(("status", "body", "summary", "collected_at", "updated_at"), [finding_id])
        row = found.get(uuid.UUID(str(finding_id)))
        return None if row is None else {"finding_id": uuid.UUID(str(finding_id)), **row}

    def summaries(self, finding_ids) -> dict:
        """
        자격증명 행에 보이는 요약만 읽음(본문은 읽지 않는다)

        Args:
            finding_ids: finding id 목록

        Returns:
            dict: finding_id -> summary
        """
        return {key: row["summary"] for key, row in self._read(("summary",), finding_ids).items()}

    def ages(self) -> dict:
        """
        보관 중인 모든 맥락의 수집 시각(정리 작업은 본문을 읽지 않는다)

        Returns:
            dict: finding_id -> collected_at
        """
        return {key: row["collected_at"] for key, row in self._read(("collected_at",)).items()}

    def unread_sources(self, finding_ids, sources) -> set:
        """
        맥락을 읽을 때 그 소스가 맥락을 몰라 읽지 않은 위치(context_status UNSUPPORTED)가 남았는데, 그 소스(sources)가 이제
        맥락을 읽는 finding — 7일 신선도를 기다리지 않고 다시 읽을 것

        한계: 다 읽지 않은 맥락의 본문을 정리 차례(10분)마다 읽는다(COMPLETE는 읽지 않는다)

        Args:
            finding_ids: 볼 finding id(맥락이 아직 신선한 열린 발견)
            sources: 맥락을 읽는 소스 종류

        Returns:
            set: 다시 읽을 finding id
        """
        rows = self._read(("body",), finding_ids, unfinished=True)
        return {key for key, row in rows.items() if any(
            location.get("context_status") == "UNSUPPORTED" and location.get("source_type") in sources
            for location in (row["body"] or {}).get("locations") or [])}

    def save(self, finding_id, status, body, now=None) -> dict:
        """
        finding 하나의 맥락을 저장(있으면 바꾼다)하고 요약도 함께 만듦

        Args:
            finding_id: finding id
            status: 수집 상태
            body: 맥락 본문 (locations·repositories 등)
            now: 저장 시각 (없으면 지금)

        Returns:
            dict: 저장한 행
        """
        now = now or utc_now()
        row = {"finding_id": uuid.UUID(str(finding_id)), "status": status, "body": body,
               "summary": summary({"body": body, "collected_at": now}), "collected_at": now, "updated_at": now}
        with self.engine.begin() as conn:
            Database.execute(conn, UPSERT_CONTEXT_QUERY, row)
        return row


def _iso(value):
    """datetime이면 ISO 문자열, 아니면 그대로"""
    return value.isoformat() if hasattr(value, "isoformat") else value


def review_context(row) -> dict:
    """
    소유자 검토의 CODEOWNERS 부분: 첫 위치의 소유자

    Args:
        row: 맥락 행 (없으면 None)

    Returns:
        dict: status·basis·file_match·candidates와 저장소·CODEOWNERS 경로·수집 시각, 수집 전이면 NOT_COLLECTED
    """
    if row is None:
        return {"status": "NOT_COLLECTED", "basis": "CODEOWNERS_DECLARATION", "file_match": False, "candidates": []}
    first = next(iter(row["body"].get("locations") or []), None)
    if first is None:
        return {"status": "UNSUPPORTED", "basis": "CODEOWNERS_DECLARATION", "file_match": False, "candidates": [],
                "collected_at": _iso(row["collected_at"])}
    codeowners = first.get("codeowners") or {}
    # 역할 소유자(@@maintainer)는 배정할 팀도 사람도 아니다
    owners = [item for item in codeowners.get("owners") or [] if item["kind"] != "role"]
    status = codeowners.get("status") or "UNAVAILABLE"
    return {"status": "OBSERVED" if status in ("OBSERVED", "NO_MATCH") else status, "basis": "CODEOWNERS_DECLARATION",
            "file_match": bool(owners),
            "candidates": [{"owner": item["owner"], "kind": "TEAM" if item["kind"] == "team" else "USER", "line": item["line"]}
                           for item in owners],
            "repository": first.get("repository"), "codeowners_path": codeowners.get("path"),
            "collected_at": _iso(row["collected_at"])}


def public(row, job=None) -> dict:
    """
    분석가에게 보이는 맥락 전체: 위치마다 소유자·작성자, 저장소마다 사람들

    Args:
        row: 맥락 행 (없으면 None)
        job: 진행 중인 수집 작업 (있으면 job_id·job_status를 덧붙인다)

    Returns:
        dict: status·locations·repositories·reasons·collected_at
    """
    running = {"job_id": str(job.id), "job_status": job.status} if job is not None else {}
    if row is None:
        return {"status": "NOT_COLLECTED", "locations": [], "repositories": [], "reasons": [], "collected_at": None,
                **running}
    return {"status": row["status"], **copy.deepcopy(row["body"]), "collected_at": _iso(row["collected_at"]), **running}


def _author_name(author: dict):
    """작성자 줄의 보일 이름: 작성자 이름, 없으면 로그인(서비스 쪽 이름 — 회사 사람과 잇지 않는다)"""
    return author.get("name") or author.get("login")


def summary(row) -> dict | None:
    """
    자격증명 행에 싣는 요약(뷰어도 읽는다)

    CODEOWNERS 소유자, 파일별 작성자, 첫 저장소에서 SaaS·클라우드가 알려 준 사람 수를 담는다. 작성자는 이름(없으면 로그인)만
    쓰고 이메일은 넣지 않는다. JSON으로 바로 쓸 수 있게 작성자는 ``[repository, path, name]`` 행으로 둔다.

    Args:
        row: 맥락 행 (없으면 None)

    Returns:
        dict | None: owner·authors(·author_sources)·access, row가 없으면 None
    """
    if row is None:
        return None
    body = row["body"]
    # 파일의 CODEOWNERS가 지정한 사람, 없으면 팀. 그렇게 적힌 파일과 함께 둔다
    declared = [(location, owner) for location in body.get("locations") or []
                for owner in (location.get("codeowners") or {}).get("owners") or []]
    found = next((item for item in declared if item[1]["kind"] in ("account", "email")), None) \
        or next((item for item in declared if item[1]["kind"] == "team"), None)
    authors = [[location.get("repository"), location.get("path"), _author_name(location.get("author") or {})]
               for location in body.get("locations") or [] if (location.get("author") or {}).get("status") == "OBSERVED"]
    author_sources = [[location.get("source_type"), location["source_connection_id"], location.get("repository"),
                       location.get("path"), _author_name(location.get("author") or {})]
                      for location in body.get("locations") or []
                      if location.get("source_connection_id") and (location.get("author") or {}).get("status") == "OBSERVED"]
    repository = next(iter(body.get("repositories") or []), None)
    return {"owner": {"name": None if found[1]["kind"] == "team" else found[1]["owner"],
                      "team": found[1]["owner"] if found[1]["kind"] == "team" else None,
                      "where": f"{found[0].get('repository')} · {(found[0].get('codeowners') or {}).get('path')}"}
            if found else None,
            "authors": authors, **({"author_sources": author_sources} if author_sources else {}),
            "access": {"count": len(repository.get("people") or []), "truncated": bool(repository.get("truncated")),
                       "basis": repository.get("basis"), "repository": repository.get("repository"),
                       "access_key": repository.get("access_key"), "evidence_kind": repository.get("evidence_kind"),
                       "completeness": repository.get("completeness"), "status": repository.get("status"),
                       "collected_at": _iso(row["collected_at"])}
            if repository and (repository.get("status") == "OBSERVED" or repository.get("people")) else None}
