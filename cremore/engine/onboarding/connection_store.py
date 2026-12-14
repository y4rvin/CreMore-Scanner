"""
SaaS·클라우드 연결과 그 연결이 소유한 레코드

SaaS·클라우드 연결은 SaaS·클라우드 신원 하나와 자격증명 하나다. 무엇에 쓰는지는 기존 저장소(콘텐츠 연결, AWS 계정, coverage·metadata
연결)에 있고, ``provider_connection_children``이 SaaS·클라우드 연결이 그중 어느 레코드를 소유하는지 적는다. 그래서 자격증명을
바꾸거나 연결을 끄면 소유한 레코드 모두에 닿는다.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import uuid

from sqlalchemy import (
    JSON,
    DateTime,
    String,
    Uuid,
    and_,
    bindparam,
    cast,
    delete,
    insert,
    select,
    update,
)

from cremore.engine.coverage.coverage_store import CoverageStore
from cremore.engine.store.schema import (
    aws_accounts,
    connections,
    coverage_connections,
    provider_connection_children,
    provider_connections,
)
from cremore.engine.store.transaction import atomic as atomic_transaction
from cremore.utils.database import Database

CHILD_KINDS = ("content", "aws_account", "metadata", "coverage")

SELECT_CONNECTION_QUERY = select(provider_connections).where(provider_connections.c.id == bindparam("id"))
SELECT_CONNECTION_FOR_UPDATE_QUERY = SELECT_CONNECTION_QUERY.with_for_update()
SELECT_CONNECTIONS_QUERY = select(provider_connections)
DELETE_CONNECTION_QUERY = delete(provider_connections).where(
    provider_connections.c.id == bindparam("id"), provider_connections.c.revision == bindparam("revision"))
DELETE_CHILD_LINKS_QUERY = delete(provider_connection_children).where(
    provider_connection_children.c.provider_connection_id == bindparam("id"))
# 연결 행의 필드를 열 이름과 같은 이름의 매개변수로 받는다
INSERT_CHILD_QUERY = insert(provider_connection_children)
# UPDATE는 열 이름을 SET 값에 쓰므로 필터의 바인드 이름은 따로 짓는다
RELINK_CHILD_QUERY = update(provider_connection_children).where(
    provider_connection_children.c.kind == bindparam("link_kind"),
    provider_connection_children.c.child_id == bindparam("link_child_id")).values(
    provider_connection_id=bindparam("provider_connection_id", type_=Uuid),
    purpose=bindparam("purpose", type_=String(16)), secret_slots=bindparam("secret_slots", type_=JSON),
    created_at=bindparam("created_at", type_=DateTime(timezone=True)))
# 작업자가 스스로 바꾸는 자격 갱신 상태(revision은 그대로 — set_renewal)
SET_RENEWAL_QUERY = update(provider_connections).where(provider_connections.c.id == bindparam("connection_key")).values(
    secret_refs=bindparam("secret_refs", type_=JSON), checks=bindparam("checks", type_=JSON),
    updated_at=bindparam("updated_at", type_=DateTime(timezone=True)))
SELECT_CHILDREN_QUERY = select(provider_connection_children).where(
    provider_connection_children.c.provider_connection_id == bindparam("provider_connection_id"))
SELECT_CHILDREN_FOR_UPDATE_QUERY = SELECT_CHILDREN_QUERY.with_for_update()
# 한 종류의 하위 레코드와 소유 연결의 켜짐·멈춘 용도 (paused_children)
SELECT_KIND_OWNERS_QUERY = (select(provider_connection_children.c.child_id, provider_connections.c.status,
                                   provider_connections.c.disabled_purposes)
                            .select_from(provider_connection_children.join(
                                provider_connections,
                                provider_connection_children.c.provider_connection_id == provider_connections.c.id))
                            .where(provider_connection_children.c.kind == bindparam("kind")))
# 고른 연결 종류가 소유한 콘텐츠 하위 레코드(원천을 함께 쓰는 카드의 화면 이름 — content_owner_kinds)
SELECT_CONTENT_OWNER_KINDS_QUERY = (select(provider_connection_children.c.child_id, provider_connections.c.provider)
                                    .select_from(provider_connection_children.join(
                                        provider_connections,
                                        provider_connection_children.c.provider_connection_id == provider_connections.c.id))
                                    .where(provider_connection_children.c.kind == "content",
                                           provider_connections.c.provider.in_(bindparam("providers", expanding=True))))
# 목록에서도 수집 종류를 구별해야 한다. 비밀 참조가 있는 spec 전체 대신 표시용 필드만 한 번에 읽는다.
SELECT_CHILD_SUMMARIES_QUERY = (
    select(
        provider_connection_children.c.kind,
        provider_connection_children.c.child_id.label("id"),
        provider_connection_children.c.purpose,
        coverage_connections.c.id.label("collection_id"),
        coverage_connections.c.spec["name"].as_string().label("name"),
        coverage_connections.c.spec["provider"].as_string().label("provider"),
        coverage_connections.c.enabled,
        coverage_connections.c.revision,
        # 콘텐츠·계정도 화면이 부르는 이름은 같이 읽는다(없으면 수집 고르기 창이 내부 ID를 보였다)
        connections.c.name.label("content_name"),
        aws_accounts.c.name.label("account_name"),
        aws_accounts.c.account_id,
    ).select_from(provider_connection_children.outerjoin(coverage_connections, and_(
        provider_connection_children.c.kind.in_(("coverage", "metadata")),
        provider_connection_children.c.child_id == cast(coverage_connections.c.id, String),
    )).outerjoin(connections, and_(
        provider_connection_children.c.kind == "content",
        provider_connection_children.c.child_id == cast(connections.c.id, String),
    )).outerjoin(aws_accounts, and_(
        provider_connection_children.c.kind == "aws_account",
        provider_connection_children.c.child_id == cast(aws_accounts.c.id, String),
    ))).where(provider_connection_children.c.provider_connection_id == bindparam("provider_connection_id"))
    .order_by(provider_connection_children.c.created_at, provider_connection_children.c.kind,
              provider_connection_children.c.child_id)
)
SELECT_PARENT_QUERY = select(provider_connection_children).where(
    provider_connection_children.c.kind == bindparam("kind"),
    provider_connection_children.c.child_id == bindparam("child_id"))


def _insert_connection_query(row):
    """``row``에 호출하는 쪽의 레코드 필드가 들어 있으므로 열 목록이 그것을 따른다"""
    return insert(provider_connections).values(**row)


def _update_connection_query(connection_id, revision, values):
    """``values``는 호출하는 쪽의 변경과 다음 revision이므로 SET 목록이 그것을 따른다 (revision이 같을 때만 바뀐다)"""
    return update(provider_connections).where(provider_connections.c.id == connection_id,
                                              provider_connections.c.revision == revision).values(**values)


# 작업자가 set_renewal로 남기는 GitLab OAuth 갱신 거절 표시(거절된 토큰 쌍 봉투의 SHA-256 — gitlab_oauth_service). set_renewal은 revision을
# 올리지 않으므로, 낡게 읽은 checks로 쓰는 다른 쓰기가 이 표시를 지우지 않게 한다
_REFUSED_PAIR = "oauth_refresh_failed"


def _keep_refusal(conn, connection_id, changes) -> dict:
    """그 거절된 쌍을 그대로 두는 checks 쓰기는 거절 표시와 그 연결 이유를 옮긴다(쌍을 바꾸는 쓰기 — 다시 연결 — 는 지운다)"""
    checks = dict(changes["checks"] or {})
    current = _row(Database.first(conn, SELECT_CONNECTION_FOR_UPDATE_QUERY, {"id": connection_id}))
    stored = ((current or {}).get("checks") or {})
    pair = ((current or {}).get("secret_refs") or {}).get("credential")
    kept = (changes.get("secret_refs") or (current or {}).get("secret_refs") or {}).get("credential")
    if not pair or kept != pair or stored.get(_REFUSED_PAIR) != hashlib.sha256(pair.encode()).hexdigest():
        return checks
    return {**checks, _REFUSED_PAIR: stored[_REFUSED_PAIR], "error": stored.get("error") or checks.get("error")}


class ProviderConnectionConflictError(ValueError):
    """읽은 뒤에 레코드가 바뀜 (revision 불일치)"""


def atomic(repo):
    """
    블록 전체를 한 트랜잭션으로 커밋 (공용 트랜잭션 API를 온보딩 쪽 진입점에서 그대로 쓰게 한다)

    Args:
        repo: 저장소

    Returns:
        Iterator[Repository]: 같은 트랜잭션에 묶인 저장소 (``with``로 쓰는 컨텍스트 매니저)
    """
    return atomic_transaction(repo)


def _now():
    return _dt.datetime.now(_dt.UTC)


def _row(row):
    """DB 행을 dict로 (disabled_purposes는 늘 목록)"""
    return None if row is None else {**dict(row), "disabled_purposes": list(row.get("disabled_purposes") or [])}


def active_plans(record):
    """
    명시적으로 멈추지 않은 계획 (멈춘 계획의 설정도 지우지 않고 남긴다)

    Args:
        record: SaaS·클라우드 연결 레코드

    Returns:
        dict: 용도 -> 계획
    """
    disabled = set(record.get("disabled_purposes") or [])
    return {purpose: plan for purpose, plan in (record.get("plans") or {}).items() if purpose not in disabled}


def child_feature_enabled(repo, kind, child_id, purpose):
    """
    여러 기능이 함께 쓰는 하위 레코드의 실행 가드 (그 레코드 자신의 켜짐 표시는 여러 기능에 걸쳐 있다)

    Args:
        repo: 저장소
        kind: 하위 레코드 종류 ("aws"면 aws_account, 그 밖은 content로 본다)
        child_id: 하위 레코드 ID
        purpose: 확인할 용도

    Returns:
        bool: 소유한 SaaS·클라우드 연결이 없거나, 연결이 꺼지지 않았고 그 용도를 멈추지 않았으면 True
    """
    store = ProviderConnectionStore(repo)
    owner = store.parent_of("aws_account" if kind == "aws" else "content", child_id)
    record = store.get(owner) if owner else None
    return record is None or (record["status"] != "DISABLED" and purpose not in (record.get("disabled_purposes") or []))


def owner_plan(repo, kind, child_id, purpose) -> dict:
    """
    하위 레코드를 소유한 SaaS·클라우드 연결의 그 용도 계획

    Args:
        repo: 저장소
        kind: 하위 레코드 종류 ("aws"면 aws_account, 그 밖은 content로 본다)
        child_id: 하위 레코드 ID
        purpose: 용도

    Returns:
        dict: 그 계획, 소유 연결이 없거나 그 용도를 멈췄으면 빈 dict
    """
    store = ProviderConnectionStore(repo)
    owner = store.parent_of("aws_account" if kind == "aws" else "content", child_id)
    record = store.get(owner) if owner else None
    return dict(active_plans(record).get(purpose) or {}) if record else {}


def owner_check_items(repo, kind, child_id, purpose) -> list[dict]:
    """
    하위 레코드를 소유한 SaaS·클라우드 연결이 그 용도에서 마지막으로 받은 권한 확인 답

    Args:
        repo: 저장소
        kind: 하위 레코드 종류 ("aws"면 aws_account, 그 밖은 content로 본다)
        child_id: 하위 레코드 ID
        purpose: 용도

    Returns:
        list[dict]: 답(permission·status·subject·found), 소유 연결이 없거나 그 용도를 확인하지 않았으면 빈 목록
    """
    store = ProviderConnectionStore(repo)
    owner = store.parent_of("aws_account" if kind == "aws" else "content", child_id)
    record = store.get(owner) if owner else None
    result = (((record or {}).get("checks") or {}).get("results") or {}).get(purpose)
    return list(result.get("items") or []) if isinstance(result, dict) else []


def content_owner_kinds(repo, providers) -> dict[str, str]:
    """
    고른 연결 종류가 소유한 콘텐츠 하위 레코드(원천 연결) ID와 그 연결 종류를 쿼리 한 번으로

    Args:
        repo: 저장소
        providers: 볼 연결 종류(예: ("forgejo",))

    Returns:
        dict[str, str]: 원천 연결 ID -> 소유 연결의 종류, 고른 종류가 없으면 빈 dict
    """
    if not providers:
        return {}
    with repo.engine.connect() as conn:
        rows = Database.rows(conn, SELECT_CONTENT_OWNER_KINDS_QUERY, {"providers": list(providers)})
    return {str(row["child_id"]): row["provider"] for row in rows}


def paused_children(repo, kind, purpose) -> set[str]:
    """
    child_feature_enabled가 False인 하위 레코드 ID를 쿼리 한 번으로 (여러 레코드를 함께 볼 때)

    Args:
        repo: 저장소
        kind: 하위 레코드 종류 ("aws"면 aws_account, 그 밖은 content로 본다)
        purpose: 확인할 용도

    Returns:
        set[str]: 소유 연결이 꺼졌거나 그 용도를 멈춘 하위 레코드 ID
    """
    with repo.engine.connect() as conn:
        rows = Database.rows(conn, SELECT_KIND_OWNERS_QUERY, {"kind": "aws_account" if kind == "aws" else "content"})
    return {str(row["child_id"]) for row in rows
            if row["status"] == "DISABLED" or purpose in (row["disabled_purposes"] or [])}


class ProviderConnectionStore:
    """SaaS·클라우드 연결 저장소 (provider_connections·provider_connection_children)"""

    def __init__(self, repo):
        self.repo, self.engine = repo, repo.engine

        self.table, self.children_table = provider_connections, provider_connection_children

    # --- SaaS·클라우드 연결 -------------------------------------------------------------

    def create(self, record: dict, actor: str) -> dict:
        """
        새 SaaS·클라우드 연결을 DRAFT로 만듦

        Args:
            record: 연결 필드 (기본값을 덮어쓴다)
            actor: 만든 사람

        Returns:
            dict: 저장한 행
        """
        now = _now()
        row = {"id": uuid.uuid4(), "checks": {}, "plans": {}, "disabled_purposes": [], "status": "DRAFT", "revision": 1, "created_by": actor,
               "updated_by": actor, "created_at": now, "updated_at": now, **record}
        with self.engine.begin() as conn:
            Database.execute(conn, _insert_connection_query(row))
        return dict(row)

    def get(self, connection_id, *, lock=False) -> dict | None:
        """
        SaaS·클라우드 연결 하나

        Args:
            connection_id: 연결 ID (UUID 또는 문자열)
            lock: 바깥 트랜잭션이 끝날 때까지 부모 행을 잠글지.

        Returns:
            dict | None: 연결 레코드, 없으면 None
        """
        connection_id = uuid.UUID(str(connection_id))
        with self.engine.connect() as conn:
            query = SELECT_CONNECTION_FOR_UPDATE_QUERY if lock else SELECT_CONNECTION_QUERY
            return _row(Database.first(conn, query, {"id": connection_id}))

    def list(self, *, provider: str | None = None, auth_method: str | None = None) -> list[dict]:
        """
        SaaS·클라우드 연결(주면 그 SaaS·클라우드·인증 방식만)

        Returns:
            list[dict]: 만든 시각·ID 순서
        """
        query = SELECT_CONNECTIONS_QUERY
        if provider is not None:
            query = query.where(provider_connections.c.provider == provider)
        if auth_method is not None:
            query = query.where(provider_connections.c.auth_method == auth_method)
        with self.engine.connect() as conn:
            rows = [_row(row) for row in Database.rows(conn, query)]
        return sorted(rows, key=lambda row: (row["created_at"], str(row["id"])))

    def update(self, connection_id, revision: int, actor: str, **changes) -> dict:
        """
        레코드가 아직 ``revision``이면 ``changes``를 적용하고 revision을 하나 올림

        Args:
            connection_id: 연결 ID
            revision: 읽었을 때의 revision
            actor: 바꾼 사람
            **changes: 바꿀 필드

        Returns:
            dict: 바뀐 행

        Raises:
            ProviderConnectionConflictError: PROVIDER_CONNECTION_CHANGED (그사이 다른 쪽이 바꿨을 때)
        """
        connection_id = uuid.UUID(str(connection_id))
        values = {**changes, "revision": revision + 1, "updated_by": actor, "updated_at": _now()}
        with self.engine.begin() as conn:
            if "checks" in changes:
                values["checks"] = _keep_refusal(conn, connection_id, changes)
            done = Database.execute(conn, _update_connection_query(connection_id, revision, values))
            if done.rowcount != 1:
                raise ProviderConnectionConflictError("PROVIDER_CONNECTION_CHANGED")
            return dict(Database.execute(conn, SELECT_CONNECTION_QUERY, {"id": connection_id}).mappings().one())

    def set_renewal(self, connection_id, *, secret_refs: dict, checks: dict) -> None:
        """
        작업자가 스스로 바꾸는 자격 갱신 상태(GitLab OAuth 토큰 쌍과 갱신 실패 표시)만 씀 — revision을 올리지 않는다
        (사람이 고친 것이 아니다: 열린 고치기 세션·화면이 가진 판을 낡게 만들지 않는다). 부르는 쪽이 이 행을 잠근 트랜잭션에서 부른다

        Args:
            connection_id: 연결 ID
            secret_refs: 새 봉인 참조 전체
            checks: 새 확인 상태 전체
        """
        with self.engine.begin() as conn:
            Database.execute(conn, SET_RENEWAL_QUERY, {"connection_key": uuid.UUID(str(connection_id)),
                                                       "secret_refs": secret_refs, "checks": checks, "updated_at": _now()})

    def delete(self, connection_id, revision: int) -> None:
        """
        읽었던 판의 SaaS·클라우드 연결과 소유 링크를 지움 (하위 수집 이력은 남긴다)

        Args:
            connection_id: 연결 ID
            revision: 하위 수집을 중지할 때 읽었던 판

        Raises:
            ProviderConnectionConflictError: PROVIDER_CONNECTION_CHANGED
        """
        connection_id = uuid.UUID(str(connection_id))
        with self.engine.begin() as conn:
            done = Database.execute(conn, DELETE_CONNECTION_QUERY, {"id": connection_id, "revision": revision})
            if done.rowcount != 1:
                raise ProviderConnectionConflictError("PROVIDER_CONNECTION_CHANGED")
            Database.execute(conn, DELETE_CHILD_LINKS_QUERY, {"id": connection_id})

    # --- 소유한 레코드 -----------------------------------------------------------

    def link(self, connection_id, purpose: str, kind: str, child_id, secret_slots: dict | None = None) -> None:
        """
        하위 레코드를 SaaS·클라우드 연결에 이음

        Args:
            connection_id: SaaS·클라우드 연결 ID
            purpose: 이 레코드가 맡는 용도
            kind: content·aws_account·metadata·coverage 중 하나
            child_id: 하위 레코드 ID
            secret_slots: 하위 레코드의 비밀 칸 -> 연결의 자격증명 역할 (예: {'secret_ref': 'credential'})

        Raises:
            ValueError: PROVIDER_CONNECTION_CHILD_KIND
        """
        if kind not in CHILD_KINDS:
            raise ValueError("PROVIDER_CONNECTION_CHILD_KIND")
        row = {"kind": kind, "child_id": str(child_id), "provider_connection_id": uuid.UUID(str(connection_id)),
               "purpose": purpose, "secret_slots": dict(secret_slots or {}), "created_at": _now()}
        with self.engine.begin() as conn:
            Database.execute(conn, INSERT_CHILD_QUERY, row)
            if kind in ("metadata", "coverage"):
                # INSERT도 중복 링크와 기다릴 수 있다. 삭제 경로와 같이 하위 링크 → 수집 연결 순서를 지킨다.
                CoverageStore(self.repo).get_row(conn, "connections", uuid.UUID(str(child_id)), lock=True)

    def relink(self, connection_id, purpose: str, kind: str, child_id, secret_slots: dict | None = None) -> None:
        """
        이어 둔 레코드를 다른 SaaS·클라우드 연결로 옮김 (이전 소유 연결이 꺼졌을 때)

        Args:
            connection_id: 새 SaaS·클라우드 연결 ID
            purpose: 용도
            kind: 하위 레코드 종류
            child_id: 하위 레코드 ID
            secret_slots: 비밀 칸 -> 자격증명 역할
        """
        values = {"provider_connection_id": uuid.UUID(str(connection_id)), "purpose": purpose,
                  "secret_slots": dict(secret_slots or {}), "created_at": _now()}
        with self.engine.begin() as conn:
            Database.execute(conn, RELINK_CHILD_QUERY, {**values, "link_kind": kind, "link_child_id": str(child_id)})
            if kind in ("metadata", "coverage"):
                CoverageStore(self.repo).get_row(conn, "connections", uuid.UUID(str(child_id)), lock=True)

    def children(self, connection_id, *, lock=False) -> list[dict]:
        """
        SaaS·클라우드 연결이 소유한 하위 레코드의 연결 행

        Args:
            connection_id: SaaS·클라우드 연결 ID
            lock: 삭제 트랜잭션에서 소유권 이전과 겹치지 않게 링크를 잠글지

        Returns:
            list[dict]: 만든 시각·종류·ID 순서
        """
        connection_id = uuid.UUID(str(connection_id))
        with self.engine.connect() as conn:
            query = SELECT_CHILDREN_FOR_UPDATE_QUERY if lock else SELECT_CHILDREN_QUERY
            rows = Database.rows(conn, query, {"provider_connection_id": connection_id})
        return sorted(rows, key=lambda row: (row["created_at"], row["kind"], row["child_id"]))

    def child_summaries(self, connection_id) -> list[dict]:
        """연결 목록의 하위 수집 이름·종류를 추가 조회 없이 읽는다.

        Args:
            connection_id: SaaS·클라우드 연결 ID.

        Returns:
            list[dict]: 기존 종류·ID·용도와 수집의 공개 이름·SaaS·클라우드·상태·판, 콘텐츠의 이름, 계정의 이름·계정 번호.
                사라진 수집은 MISSING으로 표시한다.
        """
        with self.engine.connect() as conn:
            rows = Database.rows(conn, SELECT_CHILD_SUMMARIES_QUERY,
                                 {"provider_connection_id": uuid.UUID(str(connection_id))})
        result = []
        for row in rows:
            item = {key: row[key] for key in ("kind", "id", "purpose")}
            if row["kind"] == "content" and row["content_name"] is not None:
                item["name"] = row["content_name"]
            if row["kind"] == "aws_account" and row["account_id"] is not None:
                item.update(name=row["account_name"], account_id=row["account_id"])
            if row["kind"] in ("coverage", "metadata"):
                item.update(name=row["name"], state="MISSING")
                if row["collection_id"] is not None:
                    item.update(provider=row["provider"], revision=row["revision"],
                                state="ENABLED" if row["enabled"] else "DISABLED")
            result.append(item)
        return result

    def parent_of(self, kind: str, child_id) -> uuid.UUID | None:
        """
        하위 레코드를 소유한 SaaS·클라우드 연결 ID

        Args:
            kind: 하위 레코드 종류
            child_id: 하위 레코드 ID

        Returns:
            uuid.UUID | None: 소유 연결 ID, 없으면 None
        """
        key = (kind, str(child_id))
        with self.engine.connect() as conn:
            row = Database.first(conn, SELECT_PARENT_QUERY, {"kind": kind, "child_id": key[1]})
        return None if row is None else row["provider_connection_id"]
