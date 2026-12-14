"""
SaaS·클라우드 연결이 소유한 레코드 (이미 그것을 돌리는 저장소에 둔다)

SaaS·클라우드 모듈이 레코드마다 설명하면(``children``·``prepare``) 이 모듈이 알맞은 곳에 만들고 연결에 잇는다.

* ``content`` -- 콘텐츠 source 연결(스캔 범위 카탈로그·프로필·스캔). ``source_type``·``name``·``config``를 가지며 자격증명
  점검을 바로 대기열에 넣는다.
* ``aws_account`` -- 접근 방식이 정해진 AWS 계정(``account``: account_id·name·environment·access·sso_role_name). AWS
  온보딩이 늘 하던 방식으로 등록한다.
* ``metadata`` -- schema 2 수집(``secret_refs`` 없는 ``spec``).
* ``coverage`` -- schema 1 인벤토리 수집(``secret_refs`` 없는 ``spec``).
* ``aws_inventory`` -- AWS 계정의 IAM 수집(설치의 AWS 인벤토리 설정이 그렇게 정하면 CloudTrail도). 인벤토리 스케줄러가
  쓰는 같은 함수로 만들거나 찾고(``account_id``), 각각 ``coverage``로 잇는다.

``secret_slots``는 레코드의 자격증명 칸을 SaaS·클라우드 연결의 역할에 대응시킨다(콘텐츠 source는 ``{"secret_ref": "credential"}``).
모든 칸이 SaaS·클라우드 연결과 같은 봉인 envelope를 가리키므로, 새 자격증명은 비밀을 복사하지 않고 칸을 다시 가리켜 적용한다.

레코드는 한 번에 SaaS·클라우드 연결 하나만 소유한다. 꺼진 SaaS·클라우드 연결의(또는 주인 없는) 레코드는 새 연결이 그것을 설명하면
넘겨받는다 -- 정규화한 설정 좌표가 같은 콘텐츠 source, 같은 접근 방식의 같은 AWS 계정 -- 그래서 다시 연결해도 이력과
(AWS면) ExternalId가 남는다. 켜진 다른 연결이 소유한 레코드는 절대 넘겨받지 않는다.
"""

from __future__ import annotations

import uuid

from cremore.engine.onboarding import connection_catalog_engine as catalog
from cremore.engine.onboarding import target_engine as targets
from cremore.utils.failure import FailureReason


class ChildError(ValueError):
    """SaaS·클라우드가 설명한 레코드를 만들 수 없음 (``code``는 고정 오류 코드)"""

    def __init__(self, code: str, reason: FailureReason = FailureReason.INVALID):
        super().__init__(code)
        self.code, self.reason = code, reason


def secret_refs(connection, slots):
    """비밀 칸 -> SaaS·클라우드 연결의 현재 비밀 참조

    Args:
        connection: 비밀 참조를 소유한 SaaS·클라우드 연결.
        slots: 하위 인증 슬롯에서 부모 비밀 역할로의 대응.

    Returns:
        dict: 하위 슬롯별 현재 봉인 비밀 참조.
    """
    refs = connection["secret_refs"]
    return {slot: refs[role] for slot, role in (slots or {}).items() if role in refs}


def content_coordinate(module, config):
    """
    콘텐츠 source의 안정 좌표 (SaaS·클라우드는 중복된 인증 힌트만 뺄 수 있다)

    Args:
        module: 콘텐츠 source 모듈 (onboarding_coordinate가 있으면 그것으로 정규화)
        config: source 설정

    Returns:
        dict: 좌표로 쓸 설정(연결 고급 설정 options는 읽는 방식만 바꾸므로 빼서, 바꿔도 같은 source를 잇는다)
    """
    normalize = getattr(module, "onboarding_coordinate", None)
    coordinate = normalize(config) if callable(normalize) else dict(config)
    coordinate.pop("options", None)
    return coordinate


def describe(repo, link) -> dict:
    """
    소유한 레코드의 지금 상태: 이름과 실행 여부

    Args:
        repo: 저장소
        link: 연결 행 (kind·child_id·purpose)

    Returns:
        dict: kind·id·purpose·name·state와 종류별 정보, 레코드가 없으면 state=MISSING
    """
    kind, child_id = link["kind"], link["child_id"]
    out = {"kind": kind, "id": child_id, "purpose": link["purpose"], "name": None, "state": "MISSING"}
    if kind == "content":
        conn = repo.get_connection(uuid.UUID(child_id))
        if conn is not None:
            out.update(name=conn.name, state=conn.status, source_type=_source_type(conn.provider))
    elif kind == "aws_account":
        account = repo.get_aws_account(uuid.UUID(child_id))
        if account is not None:
            out.update(name=account.name, state="ENABLED" if account.enabled else "DISABLED",
                       account_id=account.account_id, access=account.access,
                       validation=account.validation_status)
    else:
        from cremore.engine.coverage.coverage_store import CoverageStore

        row = CoverageStore(repo).get(uuid.UUID(child_id))
        if row is not None:
            out.update(name=row["spec"].get("name"), state="ENABLED" if row["enabled"] else "DISABLED",
                       provider=row["spec"].get("provider"), revision=row["revision"])
    return out


def _source_type(provider):
    """SaaS·클라우드의 콘텐츠 source_type (모르면 SaaS·클라우드 이름)"""
    from cremore.engine.source.source_registry_engine import PROVIDERS

    module = PROVIDERS.get(provider)
    return module.SOURCE_TYPE if module else provider


def points_at_credential(repo, connection, link) -> bool:
    """
    소유한 레코드가 이미 SaaS·클라우드 연결의 현재 자격증명을 쓰는지

    Args:
        repo: 저장소
        connection: SaaS·클라우드 연결 레코드
        link: 연결 행

    Returns:
        bool: 같은 참조를 쓰거나, 레코드가 없거나, AWS 계정이면 True
    """
    from cremore.engine.coverage.coverage_store import CoverageStore

    expected = secret_refs(connection, link["secret_slots"])
    if link["kind"] == "content":
        conn = repo.get_connection(uuid.UUID(link["child_id"]))
        return conn is None or conn.secret_ref == expected.get("secret_ref")
    if link["kind"] in ("metadata", "coverage"):
        row = CoverageStore(repo).get(uuid.UUID(link["child_id"]))
        return row is None or (row["spec"].get("secret_refs") or {}) == expected
    return True


def children_of(described):
    """
    SaaS·클라우드 설명을 (용도, 설명) 쌍으로 꺼냄

    Args:
        described: SaaS·클라우드 children이 돌려준 설명 목록 (purpose 포함)

    Returns:
        Iterator[tuple]: (용도, 설명)

    Raises:
        ChildError: CHILD_PURPOSE_UNKNOWN
    """
    for child in described or []:
        purpose = child.get("purpose")
        if purpose not in catalog.PURPOSES:
            raise ChildError("CHILD_PURPOSE_UNKNOWN")
        yield purpose, child


def described_children(module, record, plans):
    """
    ``plans``의 모든 용도를 4단계 한 번에 골랐을 때의 설명

    용도마다 앞서 처리한 계획을 함께 넘기므로, 두 용도가 함께 쓰는 레코드는 두 계획을 모두 본 설명으로 한 번 나온다.

    Args:
        module: SaaS·클라우드 onboarding 모듈
        record: SaaS·클라우드 연결 레코드
        plans: 용도 -> 계획

    Returns:
        list[tuple]: (용도, 설명) 목록
    """
    out, saved = [], {}
    for purpose, plan in plans.items():
        # SaaS·클라우드에 보이는 능력을 지금 도는 기능으로 좁히기 전에, 대상 v2를 설정한 모든 용도에 대해 검사한다
        for root in targets.records_of(record, purpose):
            current = {**root, "purposes": [p for p in root["purposes"] if p in plans],
                       "plans": saved, "activating": plans}
            out.extend(children_of(targets.described(module, current, purpose, plan)))
        saved = {**saved, purpose: plan}
    return out
