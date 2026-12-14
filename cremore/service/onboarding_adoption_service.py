"""
계정 발견이 등록한 레코드를 그것을 요청한 SaaS·클라우드 연결에 받아들이기

대상(target)에 ``adopt_discovered``가 있는 AWS 연결은 Identity Center·Organizations 스윕이 그 접근 방식으로
등록한 계정을 받아들인다. 계정마다 연결에 묶이고, 연결이 저장한 4단계 계획이 자기 계정에 만드는 것(인벤토리 수집)을
똑같이 받는다. SaaS·클라우드 모듈은 받아들일 레코드를 ``adoptable(repo, connection) -> [{kind, id, target}]``로
내놓는다(``target``은 그 레코드로 좁힌 연결의 대상). 이미 어느 SaaS·클라우드 연결이 가진 레코드는 다시 받아들이지 않는다.
"""

from __future__ import annotations

import logging

from cremore.engine.onboarding import connection_catalog_engine as catalog
from cremore.engine.onboarding.connection_store import ProviderConnectionStore, active_plans
from cremore.engine.store.transaction import atomic
from cremore.service import onboarding_child_service as child_service
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)


def adopt(repo, settings, actor: str = "system") -> list[dict]:
    """
    지난 호출 뒤 계정 발견이 등록한 레코드를 SaaS·클라우드 연결에 받아들인다

    1. 켜져 있고 계획이 있으며 adopt_discovered를 고른 연결마다 SaaS·클라우드 모듈의 adoptable 후보를 받는다
    2. 이미 어느 연결이 가진 레코드는 건너뛴다
    3. 레코드마다 한 트랜잭션에서 준비 자식·계획 자식을 만들고 감사 행을 남긴다
       (하나가 실패해도 나머지는 계속하고, 다음 호출이 다시 시도한다)

    Args:
        repo: Repository
        settings: 설정
        actor: 기록에 남길 행위자 (기본 "system")

    Returns:
        list[dict]: 받아들인 것마다 {"provider_connection_id", "kind", "id"}
    """
    from cremore.engine.model.domain_model import FindingEvent

    store = ProviderConnectionStore(repo)
    adopted = []
    # 1. 받아들이는 연결과 그 후보
    for record in store.list():
        if record["status"] != "ACTIVE" or not active_plans(record) or not record["target"].get("adopt_discovered"):
            continue
        module = catalog.module(record["provider"])
        offer = getattr(module, "adoptable", None)
        if not callable(offer):
            continue
        for item in offer(repo, record):
            # 2. 이미 어느 연결이 가진 레코드
            if store.parent_of(item["kind"], item["id"]) is not None:
                continue
            # 3. 레코드 하나를 한 트랜잭션에서 받아들인다
            narrowed = {**record, "target": item["target"]}
            try:
                with atomic(repo) as bound:
                    prepare = getattr(module, "prepare", None)
                    for child in (prepare(narrowed) if callable(prepare) else []):
                        child_service.create(bound, settings, record, child["purpose"], child, actor)
                    for purpose, plan in active_plans(record).items():
                        for child in module.children(narrowed, purpose, plan):
                            child_service.create(bound, settings, record, child["purpose"], child, actor)
                    bound.record_finding_event(FindingEvent(
                        target_type="provider_connection", target_id=record["id"], actor=actor,
                        event_type="PROVIDER_CONNECTION_RECORD_ADOPTED", note=f"{item['kind']} {item['id']}"))
            except (child_service.ChildError, ValueError) as exc:
                # 받아들이지 못한 레코드 하나가 나머지를 막지 않는다. 다음 호출이 다시 시도한다
                logger.warning("adopting %s for a provider connection failed: %s", item["kind"],
                               getattr(exc, "code", None) or type(exc).__name__, exc_info=True, extra=STACK_ONLY)
                continue
            adopted.append({"provider_connection_id": str(record["id"]), "kind": item["kind"], "id": str(item["id"])})
    return adopted
